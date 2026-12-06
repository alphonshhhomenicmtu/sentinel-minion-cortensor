from __future__ import annotations

import hashlib
import hmac
import json
from collections import Counter
from dataclasses import dataclass, replace


@dataclass(frozen=True, slots=True)
class NodeInference:
    """Single Cortensor miner inference response with telemetry."""

    node_id: str
    output: str
    latency_ms: float
    cost_usd: float
    success: bool = True
    error: str | None = None


@dataclass(frozen=True, slots=True)
class PoIConsensusResult:
    """Result of multi-node Proof-of-Inference (PoI) quorum verification."""

    consensus_reached: bool
    canonical_output: str | None
    agreement_ratio: float
    quorum_count: int
    total_nodes: int
    agreeing_nodes: tuple[str, ...]
    divergent_nodes: tuple[str, ...]
    poi_digest: str


def _normalize_output(text: str) -> str:
    # Non-string outputs from a buggy client are treated as empty (non-voting), never crash.
    return " ".join(text.strip().split()) if isinstance(text, str) else ""


def compute_poi_digest(
    *,
    consensus_reached: bool,
    canonical_output: str | None,
    agreeing_nodes: tuple[str, ...],
    divergent_nodes: tuple[str, ...],
    agreement_ratio: float,
    quorum_count: int,
    total_nodes: int,
) -> str:
    """Compute a deterministic SHA-256 evidence digest for a PoI consensus outcome."""
    canonical_norm = _normalize_output(canonical_output) if (consensus_reached and canonical_output is not None) else None
    payload = json.dumps(
        {
            "consensus_reached": consensus_reached,
            "canonical": canonical_norm,
            "agreeing": tuple(agreeing_nodes),
            "divergent": tuple(divergent_nodes),
            "ratio": round(agreement_ratio, 6),
            "quorum_count": quorum_count,
            "total_nodes": total_nodes,
        },
        sort_keys=True,
    ).encode("utf-8")
    return hashlib.sha256(payload).hexdigest()


def verify_poi_receipt(result: PoIConsensusResult) -> bool:
    """Verify that a PoIConsensusResult's poi_digest matches its canonical fields."""
    expected = compute_poi_digest(
        consensus_reached=result.consensus_reached,
        canonical_output=result.canonical_output,
        agreeing_nodes=result.agreeing_nodes,
        divergent_nodes=result.divergent_nodes,
        agreement_ratio=result.agreement_ratio,
        quorum_count=result.quorum_count,
        total_nodes=result.total_nodes,
    )
    return hmac.compare_digest(expected, result.poi_digest)


def _canonical_node_id(node_id: str) -> str:
    return (node_id or "").strip().casefold()


def with_canonical_output(result: PoIConsensusResult, canonical_output: str | None) -> PoIConsensusResult:
    """Swap in a display-safe canonical output (for example a redacted one) and re-seal the digest."""
    if not result.consensus_reached:
        canonical_output = None
    updated = replace(result, canonical_output=canonical_output)
    return replace(
        updated,
        poi_digest=compute_poi_digest(
            consensus_reached=updated.consensus_reached,
            canonical_output=updated.canonical_output,
            agreeing_nodes=updated.agreeing_nodes,
            divergent_nodes=updated.divergent_nodes,
            agreement_ratio=updated.agreement_ratio,
            quorum_count=updated.quorum_count,
            total_nodes=updated.total_nodes,
        ),
    )


def verify_poi_consensus(
    responses: list[NodeInference],
    *,
    min_quorum_ratio: float = 0.6,
    min_valid_nodes: int = 2,
) -> PoIConsensusResult:
    """Verify multi-node PoI consensus, rejecting Sybil duplicate IDs and ambiguous ties.

    The quorum ratio is measured against every queried node, not only the ones that
    answered. Otherwise failed or silent miners shrink the denominator and a
    minority of the fleet (for example 2 of 5) can declare a canonical output.
    """
    if not (0.0 < min_quorum_ratio <= 1.0):
        raise ValueError("min_quorum_ratio must be in (0.0, 1.0]")
    if min_valid_nodes < 1:
        raise ValueError("min_valid_nodes must be >= 1")

    # "node-1" and " Node-1" are the same miner for Sybil purposes.
    node_ids = [_canonical_node_id(r.node_id) for r in responses]
    if any(not nid for nid in node_ids):
        raise ValueError("empty node_id in responses")
    if len(set(node_ids)) != len(node_ids):
        raise ValueError("duplicate node_id in responses")

    valid = [r for r in responses if r.success is True and bool(_normalize_output(r.output))]
    if len(valid) < min_valid_nodes:
        divergent = tuple(sorted(r.node_id for r in responses))
        digest = compute_poi_digest(
            consensus_reached=False,
            canonical_output=None,
            agreeing_nodes=(),
            divergent_nodes=divergent,
            agreement_ratio=0.0,
            quorum_count=0,
            total_nodes=len(responses),
        )
        return PoIConsensusResult(
            consensus_reached=False,
            canonical_output=None,
            agreement_ratio=0.0,
            quorum_count=0,
            total_nodes=len(responses),
            agreeing_nodes=(),
            divergent_nodes=divergent,
            poi_digest=digest,
        )

    normalized_map = {r.node_id: _normalize_output(r.output) for r in valid}
    counts = Counter(normalized_map.values())
    ranked = counts.most_common()
    top_norm, top_count = ranked[0]
    is_tie = len(ranked) > 1 and ranked[1][1] == top_count
    ratio = top_count / len(responses)

    reached = (not is_tie) and (ratio >= min_quorum_ratio) and (top_count >= min_valid_nodes)
    agreeing = (
        tuple(sorted(r.node_id for r in valid if normalized_map[r.node_id] == top_norm))
        if reached
        else ()
    )
    divergent = tuple(sorted(r.node_id for r in responses if r.node_id not in agreeing))
    # Take the canonical text from the first agreeing node in sorted id order, so the
    # result (not only the digest) is identical however the responses were ordered.
    canonical = (
        next(r.output.strip() for r in valid if r.node_id == agreeing[0])
        if reached
        else None
    )

    poi_digest = compute_poi_digest(
        consensus_reached=reached,
        canonical_output=canonical,
        agreeing_nodes=agreeing,
        divergent_nodes=divergent,
        agreement_ratio=ratio,
        quorum_count=top_count,
        total_nodes=len(responses),
    )

    return PoIConsensusResult(
        consensus_reached=reached,
        canonical_output=canonical,
        agreement_ratio=ratio,
        quorum_count=top_count,
        total_nodes=len(responses),
        agreeing_nodes=agreeing,
        divergent_nodes=divergent,
        poi_digest=poi_digest,
    )
