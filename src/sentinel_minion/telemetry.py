from __future__ import annotations

import math
from dataclasses import dataclass

from .poi import NodeInference


@dataclass(frozen=True, slots=True)
class SLAPolicy:
    """Latency, cost, and availability SLA bounds for an inference session."""

    max_p95_latency_ms: float = 2500.0
    max_total_cost_usd: float = 0.05
    min_success_ratio: float = 0.67


@dataclass(frozen=True, slots=True)
class SLAReport:
    """Evaluated SLA telemetry for a multi-node session."""

    passed: bool
    p95_latency_ms: float
    total_cost_usd: float
    success_ratio: float
    violations: tuple[str, ...]


def evaluate_sla(responses: list[NodeInference], policy: SLAPolicy) -> SLAReport:
    """Evaluate latency, cost, and success-rate SLAs across node responses."""
    if not responses:
        return SLAReport(
            passed=False,
            p95_latency_ms=0.0,
            total_cost_usd=0.0,
            success_ratio=0.0,
            violations=("no_node_responses",),
        )

    violations: list[str] = []
    valid_latencies: list[float] = []
    valid_costs: list[float] = []

    for r in responses:
        try:
            if isinstance(r.latency_ms, bool) or isinstance(r.cost_usd, bool):
                raise TypeError("bool is not telemetry")
            lat = float(r.latency_ms)
            cost = float(r.cost_usd)
        except (TypeError, ValueError):
            # Unparseable telemetry is a violation, never a crash of the whole report.
            lat = cost = math.nan
        if not math.isfinite(lat) or lat < 0.0 or not math.isfinite(cost) or cost < 0.0:
            violations.append(f"invalid_telemetry:{r.node_id}")
        else:
            valid_latencies.append(lat)
            valid_costs.append(cost)

    if valid_latencies:
        latencies = sorted(valid_latencies)
        idx = min(len(latencies) - 1, max(0, math.ceil(0.95 * len(latencies)) - 1))
        p95 = latencies[idx]
    else:
        p95 = 0.0

    total_cost = sum(valid_costs)
    success_ratio = sum(1 for r in responses if r.success is True) / len(responses)

    if p95 > policy.max_p95_latency_ms:
        violations.append(f"p95_latency_exceeded:{p95:.2f}>{policy.max_p95_latency_ms:.2f}")
    if total_cost > policy.max_total_cost_usd:
        violations.append(f"cost_exceeded:{total_cost:.6f}>{policy.max_total_cost_usd:.6f}")
    if success_ratio < policy.min_success_ratio:
        violations.append(f"success_ratio_below_min:{success_ratio:.3f}<{policy.min_success_ratio:.3f}")

    return SLAReport(
        passed=len(violations) == 0,
        p95_latency_ms=p95,
        total_cost_usd=total_cost,
        success_ratio=success_ratio,
        violations=tuple(violations),
    )
