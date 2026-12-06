from __future__ import annotations

import hashlib
import hmac
import json
import math
import time
import urllib.error
import urllib.request
from collections.abc import Callable
from dataclasses import asdict, dataclass, replace
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Protocol
from uuid import uuid4

from .poi import (
    NodeInference,
    PoIConsensusResult,
    verify_poi_consensus,
    verify_poi_receipt,
    with_canonical_output,
)
from .redaction import redact_mapping, redact_sensitive_text, sanitize_untrusted_text
from .telemetry import SLAPolicy, SLAReport, evaluate_sla

_TRANSIENT_HTTP_CODES = frozenset({429, 502, 503, 504})


class NodeClient(Protocol):
    """Protocol for querying a Cortensor inference miner node."""

    node_id: str

    def infer(self, prompt: str, *, model: str, metadata: dict[str, Any]) -> NodeInference:
        ...


class HttpCortensorClient:
    """Zero-dependency HTTP client for Cortensor OpenAI-compatible router/miner endpoints."""

    def __init__(
        self,
        node_id: str,
        endpoint_url: str,
        *,
        timeout_s: float = 15.0,
        max_retries: int = 0,
        base_backoff_s: float = 0.05,
        max_backoff_s: float = 0.5,
        sleep_fn: Callable[[float], None] = time.sleep,
        max_response_bytes: int = 1_048_576,
    ) -> None:
        if timeout_s <= 0.0:
            raise ValueError("timeout_s must be > 0")
        if max_retries < 0:
            raise ValueError("max_retries must be >= 0")
        if base_backoff_s < 0.0 or max_backoff_s < base_backoff_s:
            raise ValueError("invalid backoff bounds")
        if max_response_bytes < 1:
            raise ValueError("max_response_bytes must be >= 1")
        self.node_id = node_id
        self.endpoint_url = endpoint_url.rstrip("/")
        self.timeout_s = timeout_s
        self.max_retries = max_retries
        self.base_backoff_s = base_backoff_s
        self.max_backoff_s = max_backoff_s
        self.max_response_bytes = max_response_bytes
        self._sleep = sleep_fn

    def _parse_response(self, raw_bytes: bytes, latency_ms: float) -> NodeInference:
        raw = json.loads(raw_bytes.decode("utf-8"))
        if not isinstance(raw, dict):
            raise ValueError("malformed JSON response: expected object")
        choices = raw.get("choices")
        if not isinstance(choices, list) or not choices or not isinstance(choices[0], dict):
            raise ValueError("malformed JSON response: missing choices[0]")
        message = choices[0].get("message")
        if not isinstance(message, dict) or not isinstance(message.get("content"), str):
            raise ValueError("malformed JSON response: missing message.content string")
        usage = raw.get("usage")
        if usage is None:
            cost = 0.0
        elif isinstance(usage, dict):
            cost = float(usage.get("cost_usd", 0.0))
        else:
            raise ValueError("malformed JSON response: usage must be object")
        if not math.isfinite(cost) or cost < 0.0:
            raise ValueError("malformed JSON response: non-finite or negative cost_usd")
        return NodeInference(
            node_id=self.node_id,
            output=message["content"],
            latency_ms=latency_ms,
            cost_usd=cost,
            success=True,
        )

    def infer(self, prompt: str, *, model: str, metadata: dict[str, Any]) -> NodeInference:
        body = json.dumps(
            {
                "model": model,
                "messages": [{"role": "user", "content": prompt}],
                "metadata": metadata,
            }
        ).encode("utf-8")

        t0 = time.monotonic()
        last_error = "unknown_error"
        for attempt in range(self.max_retries + 1):
            req = urllib.request.Request(
                f"{self.endpoint_url}/v1/chat/completions",
                data=body,
                headers={"Content-Type": "application/json"},
                method="POST",
            )
            try:
                with urllib.request.urlopen(req, timeout=self.timeout_s) as resp:
                    # Bounded read: a hostile miner must not be able to exhaust guard memory.
                    raw_bytes = resp.read(self.max_response_bytes + 1)
                if len(raw_bytes) > self.max_response_bytes:
                    last_error = "response_too_large"
                    break
                latency_ms = (time.monotonic() - t0) * 1000.0
                return self._parse_response(raw_bytes, latency_ms)
            except urllib.error.HTTPError as exc:
                last_error = f"http_{exc.code}"
                if exc.code in _TRANSIENT_HTTP_CODES and attempt < self.max_retries:
                    delay = min(self.max_backoff_s, self.base_backoff_s * (2**attempt))
                    self._sleep(delay)
                    continue
                break
            except (urllib.error.URLError, TimeoutError) as exc:
                last_error = str(exc)
                if attempt < self.max_retries:
                    delay = min(self.max_backoff_s, self.base_backoff_s * (2**attempt))
                    self._sleep(delay)
                    continue
                break
            except Exception as exc:  # noqa: BLE001
                last_error = str(exc)
                break

        latency_ms = (time.monotonic() - t0) * 1000.0
        return NodeInference(
            node_id=self.node_id,
            output="",
            latency_ms=latency_ms,
            cost_usd=0.0,
            success=False,
            error=last_error,
        )


class RouterFailoverClient:
    """Circuit-breaker failover wrapper across an ordered list of Cortensor router nodes."""

    def __init__(
        self,
        node_id: str,
        routers: list[NodeClient],
        *,
        failure_threshold: int = 2,
        cooldown_s: float = 30.0,
        clock_fn: Callable[[], float] = time.monotonic,
    ) -> None:
        if not routers:
            raise ValueError("at least one router client is required")
        if failure_threshold < 1:
            raise ValueError("failure_threshold must be >= 1")
        if cooldown_s <= 0.0:
            raise ValueError("cooldown_s must be > 0")
        self.node_id = node_id
        self.routers = list(routers)
        self.failure_threshold = failure_threshold
        self.cooldown_s = cooldown_s
        self._clock = clock_fn
        self._failures: dict[int, int] = {i: 0 for i in range(len(self.routers))}
        self._open_until: dict[int, float] = {i: 0.0 for i in range(len(self.routers))}

    def is_circuit_open(self, router_index: int) -> bool:
        """Return True if the router at router_index is currently tripped open."""
        return self._clock() < self._open_until[router_index]

    def infer(self, prompt: str, *, model: str, metadata: dict[str, Any]) -> NodeInference:
        t0 = time.monotonic()
        errors: list[str] = []
        attempted = 0

        for idx, router in enumerate(self.routers):
            if self.is_circuit_open(idx):
                errors.append(f"{router.node_id}:circuit_open")
                continue
            attempted += 1
            try:
                resp = router.infer(prompt, model=model, metadata=metadata)
            except Exception as exc:  # noqa: BLE001
                resp = NodeInference(
                    node_id=router.node_id,
                    output="",
                    latency_ms=0.0,
                    cost_usd=0.0,
                    success=False,
                    error=str(exc),
                )

            if resp.success:
                self._failures[idx] = 0
                self._open_until[idx] = 0.0
                return NodeInference(
                    node_id=self.node_id,
                    output=resp.output,
                    latency_ms=resp.latency_ms,
                    cost_usd=resp.cost_usd,
                    success=True,
                    error=None,
                )

            self._failures[idx] += 1
            if self._failures[idx] >= self.failure_threshold:
                self._open_until[idx] = self._clock() + self.cooldown_s
            errors.append(f"{router.node_id}:{resp.error or 'failed'}")

        latency_ms = (time.monotonic() - t0) * 1000.0
        prefix = "all_circuits_open" if attempted == 0 else "all_routers_failed"
        return NodeInference(
            node_id=self.node_id,
            output="",
            latency_ms=latency_ms,
            cost_usd=0.0,
            success=False,
            error=f"{prefix}:{'|'.join(errors)}",
        )


@dataclass(frozen=True, slots=True)
class SessionAuditRecord:
    """Verifiable, secret-scrubbed audit dossier record for one inference turn."""

    session_id: str
    timestamp_utc: str
    model: str
    sanitized_prompt: str
    prompt_redactions: int
    output_redactions: int
    metadata_redactions: int
    poi: PoIConsensusResult
    sla: SLAReport
    sanitized_metadata: dict[str, Any]
    record_digest: str = ""

    def verify_receipt(self, key: bytes | None = None) -> bool:
        """Verify the PoI receipt and that it is bound to this session's prompt, model, and metadata.

        Without a key the digest is plain SHA-256: it catches edits and receipts swapped
        between sessions, but anyone can recompute it. Pass the minion's receipt_key to
        check an HMAC-SHA256 seal that only the key holder can produce.
        """
        if not verify_poi_receipt(self.poi):
            return False
        return hmac.compare_digest(compute_record_digest(self, key=key), self.record_digest)

    def to_json(self) -> str:
        return json.dumps(asdict(self), sort_keys=True)


def compute_record_digest(record: SessionAuditRecord, *, key: bytes | None = None) -> str:
    """Digest over every audit field, so a valid PoI receipt cannot be replayed onto another session."""
    body = asdict(record)
    body.pop("record_digest", None)
    # Strict JSON: no str() fallback, whose output for sets or objects is not stable across processes.
    payload = json.dumps(body, sort_keys=True, allow_nan=False).encode("utf-8")
    if key is not None:
        return hmac.new(key, payload, hashlib.sha256).hexdigest()
    return hashlib.sha256(payload).hexdigest()


def _failed(node_id: str, error: str) -> NodeInference:
    return NodeInference(node_id=node_id, output="", latency_ms=0.0, cost_usd=0.0, success=False, error=error)


def _is_telemetry_number(value: Any) -> bool:
    return (
        isinstance(value, (int, float))
        and not isinstance(value, bool)
        and math.isfinite(value)
        and value >= 0.0
    )


def _validate_node_response(node_id: str, resp: Any) -> NodeInference:
    """Fail closed on anything a well-behaved client would never return.

    A malformed response becomes a failed, non-voting node instead of crashing the
    whole fan-out (single-node denial of service) or voting with bad telemetry.
    """
    if not isinstance(resp, NodeInference):
        return _failed(node_id, f"malformed_response:type:{type(resp).__name__}")
    if not isinstance(resp.success, bool):
        return _failed(node_id, "malformed_response:success_not_bool")
    output = "" if resp.output is None else resp.output
    if not isinstance(output, str):
        return _failed(node_id, "malformed_response:output_not_str")
    if not _is_telemetry_number(resp.latency_ms) or not _is_telemetry_number(resp.cost_usd):
        return _failed(node_id, "malformed_response:invalid_telemetry")
    error = resp.error if resp.error is None or isinstance(resp.error, str) else str(resp.error)
    return NodeInference(
        node_id=node_id,
        output=output,
        latency_ms=float(resp.latency_ms),
        cost_usd=float(resp.cost_usd),
        success=resp.success,
        error=error,
    )


def _require_json_metadata(metadata: dict[str, Any]) -> None:
    """Reject metadata that cannot be sealed and exported deterministically, before any node is billed."""
    if not isinstance(metadata, dict):
        raise ValueError("metadata must be a JSON object")
    try:
        json.dumps(metadata, sort_keys=True, allow_nan=False)
    except (TypeError, ValueError) as exc:
        raise ValueError(f"metadata must be JSON-serializable with finite numbers: {exc}") from exc


class SentinelMinion:
    """Autonomous Cortensor/OpenMinion guard wrapping inference with redaction, PoI, and SLA."""

    def __init__(
        self,
        nodes: list[NodeClient],
        *,
        model: str = "cortensor-default",
        min_quorum_ratio: float = 0.6,
        min_valid_nodes: int = 2,
        sla_policy: SLAPolicy | None = None,
        receipt_key: bytes | None = None,
    ) -> None:
        if not nodes:
            raise ValueError("at least one node client is required")
        node_ids = [(n.node_id or "").strip().casefold() for n in nodes]
        if any(not nid for nid in node_ids) or len(set(node_ids)) != len(node_ids):
            raise ValueError("duplicate node_id in node clients")
        self.nodes = list(nodes)
        self.model = model
        self.min_quorum_ratio = min_quorum_ratio
        self.min_valid_nodes = min_valid_nodes
        self.sla_policy = sla_policy or SLAPolicy()
        self._receipt_key = receipt_key
        self.history: list[SessionAuditRecord] = []

    def run_verified_inference(
        self,
        prompt: str,
        *,
        metadata: dict[str, Any] | None = None,
        session_id: str | None = None,
    ) -> SessionAuditRecord:
        """Redact prompt/metadata, fan out to Cortensor nodes, verify PoI, and record SLA."""
        metadata = {} if metadata is None else metadata
        _require_json_metadata(metadata)
        clean_prompt, _ = sanitize_untrusted_text(prompt)
        safe_prompt, prompt_redactions = redact_sensitive_text(clean_prompt)
        safe_meta, meta_redactions = redact_mapping(metadata)

        raw_responses = [self._query_node(node, safe_prompt, safe_meta) for node in self.nodes]

        output_redactions = 0
        vote_responses: list[NodeInference] = []
        scrubbed_responses: list[NodeInference] = []
        for resp in raw_responses:
            clean_out, _ = sanitize_untrusted_text(resp.output)
            safe_out, out_count = redact_sensitive_text(clean_out)
            # Votes use the control-stripped but unredacted text. Redaction maps distinct
            # secrets, keys, or addresses to the same "[REDACTED]" token and would turn
            # disagreeing miners into a false quorum.
            vote_responses.append(replace(resp, output=clean_out))
            safe_err = (
                redact_sensitive_text(sanitize_untrusted_text(resp.error)[0])[0]
                if resp.error
                else None
            )
            output_redactions += out_count
            scrubbed_responses.append(
                NodeInference(
                    node_id=resp.node_id,
                    output=safe_out,
                    latency_ms=resp.latency_ms,
                    cost_usd=resp.cost_usd,
                    success=resp.success,
                    error=safe_err,
                )
            )

        vote = verify_poi_consensus(
            vote_responses,
            min_quorum_ratio=self.min_quorum_ratio,
            min_valid_nodes=self.min_valid_nodes,
        )
        canonical = None
        if vote.consensus_reached:
            winner = vote.agreeing_nodes[0]
            canonical = next(r.output.strip() for r in scrubbed_responses if r.node_id == winner)
        poi = with_canonical_output(vote, canonical)
        sla = evaluate_sla(scrubbed_responses, self.sla_policy)

        record = SessionAuditRecord(
            session_id=session_id or f"ses_{uuid4().hex[:12]}",
            timestamp_utc=datetime.now(timezone.utc).isoformat(),
            model=self.model,
            sanitized_prompt=safe_prompt,
            prompt_redactions=prompt_redactions,
            output_redactions=output_redactions,
            metadata_redactions=meta_redactions,
            poi=poi,
            sla=sla,
            sanitized_metadata=safe_meta,
        )
        record = replace(record, record_digest=compute_record_digest(record, key=self._receipt_key))
        self.history.append(record)
        return record

    def _query_node(self, node: NodeClient, prompt: str, metadata: dict[str, Any]) -> NodeInference:
        """Query one node. The vote is attributed to the configured client, never to the id it reports."""
        try:
            resp = node.infer(prompt, model=self.model, metadata=metadata)
        except Exception as exc:  # noqa: BLE001
            # One faulty client must not abort the whole fan-out.
            return _failed(node.node_id, f"client_exception:{type(exc).__name__}:{exc}")
        return _validate_node_response(node.node_id, resp)

    def export_dossier_jsonl(self, path: str | Path) -> Path:
        """Write all session audit records to a JSONL dossier file."""
        target = Path(path)
        target.parent.mkdir(parents=True, exist_ok=True)
        with target.open("w", encoding="utf-8") as fh:
            for record in self.history:
                fh.write(record.to_json() + "\n")
        return target
