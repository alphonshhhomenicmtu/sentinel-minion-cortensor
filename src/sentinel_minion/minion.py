from __future__ import annotations

import json
import time
import urllib.request
from dataclasses import asdict, dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Protocol
from uuid import uuid4

from .poi import NodeInference, PoIConsensusResult, verify_poi_consensus
from .redaction import redact_mapping, redact_sensitive_text
from .telemetry import SLAPolicy, SLAReport, evaluate_sla


class NodeClient(Protocol):
    """Protocol for querying a Cortensor inference miner node."""

    node_id: str

    def infer(self, prompt: str, *, model: str, metadata: dict[str, Any]) -> NodeInference:
        ...


class HttpCortensorClient:
    """Zero-dependency HTTP client for Cortensor OpenAI-compatible router/miner endpoints."""

    def __init__(self, node_id: str, endpoint_url: str, *, timeout_s: float = 15.0) -> None:
        self.node_id = node_id
        self.endpoint_url = endpoint_url.rstrip("/")
        self.timeout_s = timeout_s

    def infer(self, prompt: str, *, model: str, metadata: dict[str, Any]) -> NodeInference:
        body = json.dumps(
            {
                "model": model,
                "messages": [{"role": "user", "content": prompt}],
                "metadata": metadata,
            }
        ).encode("utf-8")
        req = urllib.request.Request(
            f"{self.endpoint_url}/v1/chat/completions",
            data=body,
            headers={"Content-Type": "application/json"},
            method="POST",
        )
        t0 = time.monotonic()
        try:
            with urllib.request.urlopen(req, timeout=self.timeout_s) as resp:
                raw = json.loads(resp.read().decode("utf-8"))
            latency_ms = (time.monotonic() - t0) * 1000.0
            content = raw["choices"][0]["message"]["content"]
            cost = float(raw.get("usage", {}).get("cost_usd", 0.0))
            return NodeInference(
                node_id=self.node_id,
                output=str(content),
                latency_ms=latency_ms,
                cost_usd=cost,
                success=True,
            )
        except Exception as exc:  # noqa: BLE001
            latency_ms = (time.monotonic() - t0) * 1000.0
            return NodeInference(
                node_id=self.node_id,
                output="",
                latency_ms=latency_ms,
                cost_usd=0.0,
                success=False,
                error=str(exc),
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

    def to_json(self) -> str:
        return json.dumps(asdict(self), sort_keys=True)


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
    ) -> None:
        if not nodes:
            raise ValueError("at least one node client is required")
        self.nodes = list(nodes)
        self.model = model
        self.min_quorum_ratio = min_quorum_ratio
        self.min_valid_nodes = min_valid_nodes
        self.sla_policy = sla_policy or SLAPolicy()
        self.history: list[SessionAuditRecord] = []

    def run_verified_inference(
        self,
        prompt: str,
        *,
        metadata: dict[str, Any] | None = None,
        session_id: str | None = None,
    ) -> SessionAuditRecord:
        """Redact prompt/metadata, fan out to Cortensor nodes, verify PoI, and record SLA."""
        safe_prompt, prompt_redactions = redact_sensitive_text(prompt)
        safe_meta, meta_redactions = redact_mapping(metadata or {})

        raw_responses = [
            node.infer(safe_prompt, model=self.model, metadata=safe_meta) for node in self.nodes
        ]

        output_redactions = 0
        scrubbed_responses: list[NodeInference] = []
        for resp in raw_responses:
            safe_out, out_count = redact_sensitive_text(resp.output)
            safe_err = redact_sensitive_text(resp.error)[0] if resp.error else None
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

        poi = verify_poi_consensus(
            scrubbed_responses,
            min_quorum_ratio=self.min_quorum_ratio,
            min_valid_nodes=self.min_valid_nodes,
        )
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
        self.history.append(record)
        return record

    def export_dossier_jsonl(self, path: str | Path) -> Path:
        """Write all session audit records to a JSONL dossier file."""
        target = Path(path)
        target.parent.mkdir(parents=True, exist_ok=True)
        with target.open("w", encoding="utf-8") as fh:
            for record in self.history:
                fh.write(record.to_json() + "\n")
        return target
