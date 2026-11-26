from __future__ import annotations

import hashlib
import json
from collections import Counter
from dataclasses import dataclass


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
    return " ".join((text or "").strip().split())


def verify_poi_consensus(
    responses: list[NodeInference],
    *,
    min_quorum_ratio: float = 0.6,
    min_valid_nodes: int = 2,
) -> PoIConsensusResult:
    """Verify multi-node PoI consensus and flag divergent/Byzantine miners."""
    if not (0.0 < min_quorum_ratio <= 1.0):
        raise ValueError("min_quorum_ratio must be in (0.0, 1.0]")
    if min_valid_nodes < 1:
        raise ValueError("min_valid_nodes must be >= 1")

    valid = [r for r in responses if r.success]
    if len(valid) < min_valid_nodes:
        digest = hashlib.sha256(b"NO_QUORUM").hexdigest()
        return PoIConsensusResult(
            consensus_reached=False,
            canonical_output=None,
            agreement_ratio=0.0,
            quorum_count=0,
            total_nodes=len(responses),
            agreeing_nodes=(),
            divergent_nodes=tuple(r.node_id for r in responses),
            poi_digest=digest,
        )

    normalized_map = {r.node_id: _normalize_output(r.output) for r in valid}
    counts = Counter(normalized_map.values())
    top_norm, top_count = counts.most_common(1)[0]
    ratio = top_count / len(valid)

    agreeing = tuple(sorted(r.node_id for r in valid if normalized_map[r.node_id] == top_norm))
    reached = ratio >= min_quorum_ratio and top_count >= min_valid_nodes
    if not reached:
        agreeing = ()
    divergent = tuple(sorted(r.node_id for r in responses if r.node_id not in agreeing))

    canonical = next((r.output.strip() for r in valid if normalized_map[r.node_id] == top_norm), None)
    digest_payload = json.dumps(
        {
            "canonical": top_norm if reached else None,
            "agreeing": agreeing,
            "divergent": divergent,
            "ratio": round(ratio, 6),
        },
        sort_keys=True,
    ).encode("utf-8")
    poi_digest = hashlib.sha256(digest_payload).hexdigest()

    return PoIConsensusResult(
        consensus_reached=reached,
        canonical_output=canonical if reached else None,
        agreement_ratio=ratio,
        quorum_count=top_count,
        total_nodes=len(responses),
        agreeing_nodes=agreeing,
        divergent_nodes=divergent,
        poi_digest=poi_digest,
    )
