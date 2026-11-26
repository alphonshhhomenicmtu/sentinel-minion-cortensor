from __future__ import annotations

import json
from dataclasses import dataclass
from typing import Any

import pytest

from sentinel_minion import (
    NodeInference,
    SLAPolicy,
    SentinelMinion,
    evaluate_sla,
    redact_mapping,
    redact_sensitive_text,
    verify_poi_consensus,
)


@dataclass
class _StubNode:
    node_id: str
    output: str
    latency_ms: float = 120.0
    cost_usd: float = 0.002
    success: bool = True
    error: str | None = None
    last_prompt: str | None = None

    def infer(self, prompt: str, *, model: str, metadata: dict[str, Any]) -> NodeInference:
        self.last_prompt = prompt
        return NodeInference(
            node_id=self.node_id,
            output=self.output,
            latency_ms=self.latency_ms,
            cost_usd=self.cost_usd,
            success=self.success,
            error=self.error,
        )


def test_redact_json_api_key():
    out, count = redact_sensitive_text('{"api_key": "super_secret_12345"}')
    assert "super_secret_12345" not in out
    assert count == 1


def test_redact_json_github_token():
    tok = "ghp_1234567890abcdef1234567890abcdef1234"
    out, count = redact_sensitive_text(f'{{"token":"{tok}"}}')
    assert tok not in out
    assert count >= 1


def test_redact_plain_hf_and_slack_tokens():
    hf = "hf_abcdefghijklmnopqrstuvwxyz123456"
    sl = "xoxb-1234567890-abcdef123456"
    out, count = redact_sensitive_text(f"tokens: {hf} {sl}")
    assert hf not in out
    assert sl not in out
    assert count == 2


def test_redact_base64_bearer_tail():
    out, count = redact_sensitive_text("Authorization: Bearer abcdefghij12345+/==")
    assert "+/==" not in out
    assert "abcdefghij12345" not in out
    assert count == 1


def test_redact_mapping_nested_sequences():
    payload = {
        "api_key": "raw_key_value",
        "headers": [{"Authorization": "Bearer secret_bearer_token_999"}],
        "safe": "hello",
    }
    redacted, count = redact_mapping(payload)
    assert redacted["api_key"] == "[REDACTED]"
    assert redacted["headers"][0]["Authorization"] == "[REDACTED]"
    assert redacted["safe"] == "hello"
    assert count == 2


def test_poi_consensus_reached_with_byzantine_outlier():
    responses = [
        NodeInference("node-a", "42 USDC", 100.0, 0.001),
        NodeInference("node-b", "  42   USDC ", 150.0, 0.001),
        NodeInference("node-c", "999 USDC", 110.0, 0.001),
    ]
    res = verify_poi_consensus(responses, min_quorum_ratio=0.6, min_valid_nodes=2)
    assert res.consensus_reached is True
    assert res.canonical_output == "42 USDC"
    assert res.agreeing_nodes == ("node-a", "node-b")
    assert res.divergent_nodes == ("node-c",)
    assert len(res.poi_digest) == 64


def test_poi_consensus_fails_when_below_quorum():
    responses = [
        NodeInference("node-a", "A", 100.0, 0.001),
        NodeInference("node-b", "B", 100.0, 0.001),
        NodeInference("node-c", "C", 100.0, 0.001),
    ]
    res = verify_poi_consensus(responses, min_quorum_ratio=0.6, min_valid_nodes=2)
    assert res.consensus_reached is False
    assert res.canonical_output is None
    assert len(res.divergent_nodes) == 3


def test_poi_consensus_fails_when_insufficient_valid_nodes():
    responses = [
        NodeInference("node-a", "A", 100.0, 0.001, success=True),
        NodeInference("node-b", "", 100.0, 0.0, success=False, error="timeout"),
    ]
    res = verify_poi_consensus(responses, min_quorum_ratio=0.5, min_valid_nodes=2)
    assert res.consensus_reached is False


def test_poi_invalid_parameters_raise():
    with pytest.raises(ValueError):
        verify_poi_consensus([], min_quorum_ratio=0.0)
    with pytest.raises(ValueError):
        verify_poi_consensus([], min_valid_nodes=0)


def test_sla_passes_within_bounds():
    responses = [
        NodeInference("n1", "ok", 200.0, 0.01),
        NodeInference("n2", "ok", 400.0, 0.01),
        NodeInference("n3", "ok", 300.0, 0.01),
    ]
    report = evaluate_sla(responses, SLAPolicy(max_p95_latency_ms=500.0, max_total_cost_usd=0.05))
    assert report.passed is True
    assert report.violations == ()


def test_sla_detects_latency_cost_and_availability_violations():
    responses = [
        NodeInference("n1", "ok", 3000.0, 0.04, success=True),
        NodeInference("n2", "", 100.0, 0.03, success=False, error="502"),
    ]
    report = evaluate_sla(
        responses,
        SLAPolicy(max_p95_latency_ms=1000.0, max_total_cost_usd=0.05, min_success_ratio=0.8),
    )
    assert report.passed is False
    assert len(report.violations) == 3


def test_sla_empty_responses():
    report = evaluate_sla([], SLAPolicy())
    assert report.passed is False
    assert report.violations == ("no_node_responses",)


def test_minion_preflight_redacts_before_node_sees_prompt():
    n1 = _StubNode("n1", "verified")
    n2 = _StubNode("n2", "verified")
    minion = SentinelMinion([n1, n2])
    rec = minion.run_verified_inference(
        'Check {"api_key": "secret_leak_abc"}',
        metadata={"token": "ghp_1234567890abcdef1234567890abcdef1234"},
    )
    assert "secret_leak_abc" not in (n1.last_prompt or "")
    assert "secret_leak_abc" not in rec.sanitized_prompt
    assert rec.prompt_redactions == 1
    assert rec.metadata_redactions == 1
    assert rec.sanitized_metadata["token"] == "[REDACTED]"


def test_minion_postflight_redacts_node_outputs():
    n1 = _StubNode("n1", "Result with sk-abcdefghijklmnopqrstuvwxyz1234")
    n2 = _StubNode("n2", "Result with sk-abcdefghijklmnopqrstuvwxyz1234")
    minion = SentinelMinion([n1, n2])
    rec = minion.run_verified_inference("hello")
    assert "sk-abcdefghijklmnopqrstuvwxyz1234" not in (rec.poi.canonical_output or "")
    assert rec.output_redactions == 2


def test_minion_exports_clean_jsonl_dossier(tmp_path):
    n1 = _StubNode("n1", "consensus_ok", latency_ms=120.0, cost_usd=0.001)
    n2 = _StubNode("n2", "consensus_ok", latency_ms=140.0, cost_usd=0.001)
    minion = SentinelMinion([n1, n2])
    minion.run_verified_inference("Verify block 123")
    out_file = minion.export_dossier_jsonl(tmp_path / "dossier" / "audit.jsonl")
    lines = out_file.read_text(encoding="utf-8").strip().splitlines()
    assert len(lines) == 1
    parsed = json.loads(lines[0])
    assert parsed["poi"]["consensus_reached"] is True
    assert parsed["sla"]["passed"] is True


def test_minion_requires_at_least_one_node():
    with pytest.raises(ValueError):
        SentinelMinion([])
