"""Regression tests for the 2026-12-06 red-team pass: fail-closed node handling,
canonical-output determinism, bounded HTTP reads, and JSON-safe dossiers."""

from __future__ import annotations

import json
import math
from dataclasses import dataclass
from datetime import datetime
from typing import Any

import pytest

from sentinel_minion import (
    HttpCortensorClient,
    NodeInference,
    SentinelMinion,
    redact_sensitive_text,
    verify_poi_consensus,
)


@dataclass
class _RawNode:
    """A client that returns whatever it is given, including malformed objects."""

    node_id: str
    resp: Any

    def infer(self, prompt: str, *, model: str, metadata: dict[str, Any]) -> Any:
        return self.resp


def _honest(node_id: str, output: str = "YES") -> _RawNode:
    return _RawNode(node_id, NodeInference(node_id=node_id, output=output, latency_ms=10.0, cost_usd=0.001))


MALFORMED = {
    "not_a_node_inference": {"output": "YES"},
    "none": None,
    "int_output": NodeInference(node_id="x", output=123, latency_ms=1.0, cost_usd=0.0),
    "str_latency": NodeInference(node_id="x", output="YES", latency_ms="fast", cost_usd=0.0),
    "none_latency": NodeInference(node_id="x", output="YES", latency_ms=None, cost_usd=0.0),
    "nan_latency": NodeInference(node_id="x", output="YES", latency_ms=math.nan, cost_usd=0.0),
    "negative_cost": NodeInference(node_id="x", output="YES", latency_ms=1.0, cost_usd=-0.5),
    "bool_latency": NodeInference(node_id="x", output="YES", latency_ms=True, cost_usd=0.0),
    "int_error": NodeInference(node_id="x", output="", latency_ms=1.0, cost_usd=0.0, success=False, error=500),
    "truthy_str_success": NodeInference(node_id="x", output="YES", latency_ms=1.0, cost_usd=0.0, success="false"),
}


@pytest.mark.parametrize("name", sorted(MALFORMED))
def test_one_malformed_node_fails_closed_without_aborting_or_voting(name: str):
    minion = SentinelMinion([_honest("a"), _honest("b"), _honest("c"), _RawNode("x", MALFORMED[name])])
    record = minion.run_verified_inference("is the sky blue?")

    # The run completes and the malformed node is a failed, non-voting node.
    assert "x" not in record.poi.agreeing_nodes
    assert "x" in record.poi.divergent_nodes
    assert record.poi.total_nodes == 4
    assert record.poi.consensus_reached is True  # 3 of 4 honest nodes still agree.
    assert record.poi.agreement_ratio == pytest.approx(0.75)
    assert record.verify_receipt()
    json.loads(record.to_json())


def test_malformed_nodes_cannot_supply_the_deciding_vote():
    # Two honest "YES", two honest "NO", and one node with NaN telemetry voting "YES".
    # Counting the malformed vote would turn a 2-2 split into a 3-2 "consensus".
    nan_yes = NodeInference(node_id="x", output="YES", latency_ms=math.nan, cost_usd=0.0)
    minion = SentinelMinion(
        [_honest("a"), _honest("b"), _honest("c", "NO"), _honest("d", "NO"), _RawNode("x", nan_yes)],
        min_quorum_ratio=0.6,
    )
    record = minion.run_verified_inference("q")
    assert record.poi.consensus_reached is False
    assert record.poi.canonical_output is None


def test_canonical_output_is_independent_of_response_order():
    r1 = NodeInference(node_id="n2", output="Paris  is the capital", latency_ms=1.0, cost_usd=0.0)
    r2 = NodeInference(node_id="n1", output="Paris is the capital", latency_ms=1.0, cost_usd=0.0)
    forward = verify_poi_consensus([r1, r2])
    backward = verify_poi_consensus([r2, r1])
    assert forward.canonical_output == backward.canonical_output == "Paris is the capital"
    assert forward == backward


def test_non_json_metadata_is_rejected_before_any_node_is_queried():
    honest = [_honest("a"), _honest("b")]
    calls: list[str] = []

    @dataclass
    class _Counting:
        node_id: str

        def infer(self, prompt: str, *, model: str, metadata: dict[str, Any]) -> NodeInference:
            calls.append(self.node_id)
            return NodeInference(node_id=self.node_id, output="YES", latency_ms=1.0, cost_usd=0.0)

    minion = SentinelMinion([_Counting("a"), _Counting("b")])
    for bad in ({"when": datetime(2026, 1, 1)}, {"tags": {"b", "a"}}, {"blob": b"\x00"}, {"x": math.inf}):
        with pytest.raises(ValueError):
            minion.run_verified_inference("q", metadata=bad)
    assert calls == []
    assert minion.history == []
    del honest


def test_dossier_export_round_trips_after_valid_metadata(tmp_path):
    minion = SentinelMinion([_honest("a"), _honest("b")])
    minion.run_verified_inference("q", metadata={"tags": ["a", "b"], "nested": {"n": 1, "t": (1, 2)}})
    path = minion.export_dossier_jsonl(tmp_path / "d.jsonl")
    rows = [json.loads(line) for line in path.read_text().splitlines()]
    assert rows[0]["sanitized_metadata"]["nested"]["t"] == [1, 2]


def test_http_client_caps_response_size(monkeypatch):
    class _HugeResp:
        def __enter__(self):
            return self

        def __exit__(self, *args):
            return False

        def read(self, amt: int | None = None) -> bytes:
            body = json.dumps({"choices": [{"message": {"content": "A" * 5_000_000}}]}).encode()
            return body if amt is None else body[:amt]

    monkeypatch.setattr("urllib.request.urlopen", lambda req, timeout: _HugeResp())
    client = HttpCortensorClient("http-1", "http://localhost:8080", max_response_bytes=1_048_576)
    res = client.infer("ping", model="m1", metadata={})
    assert res.success is False
    assert res.error == "response_too_large"

    with pytest.raises(ValueError):
        HttpCortensorClient("http-1", "http://localhost:8080", max_response_bytes=0)


def _kv(key: str, sep: str, value: str) -> str:
    # Built at runtime so secret scanners do not flag these synthetic fixtures.
    return key + sep + value


@pytest.mark.parametrize(
    ("text", "secret"),
    [
        (_kv("db_password", "=", "hunter2-prod"), "hunter2-prod"),
        (_kv("access_token", "=", "placeholder-" + "a1b2"), "placeholder-a1b2"),
        (_kv("client_secret", ": ", "placeholder-" + "c3d4"), "placeholder-c3d4"),
        (_kv("AWS_SECRET_ACCESS_KEY", "=", "EXAMPLE/" + "KEY"), "EXAMPLE/KEY"),
        ('{"refresh_token": "rt live value"}', "rt live value"),
        ("GITHUB-TOKEN='abc def 123'", "abc def 123"),
        ("Authorization: Basic dXNlcjpwYXNzd29yZA==", "dXNlcjpwYXNzd29yZA=="),
        ('{"authorization": "Basic dXNlcjpwYXNz"}', "dXNlcjpwYXNz"),
        ("authorization=Digest username-and-response-hash", "username-and-response-hash"),
    ],
)
def test_compound_credential_keys_and_basic_auth_are_redacted(text: str, secret: str):
    # Before this fix `\b(token|secret|password)\b` never matched inside snake_case keys,
    # because `_` is a word character, so these secrets reached untrusted miners verbatim.
    out, count = redact_sensitive_text(text)
    assert secret not in out
    assert count >= 1


def test_compound_key_redaction_reaches_miners_scrubbed():
    seen: list[str] = []

    @dataclass
    class _Spy:
        node_id: str

        def infer(self, prompt: str, *, model: str, metadata: dict[str, Any]) -> NodeInference:
            seen.append(prompt)
            return NodeInference(node_id=self.node_id, output="ok", latency_ms=1.0, cost_usd=0.0)

    minion = SentinelMinion([_Spy("a"), _Spy("b")])
    record = minion.run_verified_inference("connect with db_password=hunter2-prod and Authorization: Basic dXNlcjpwYXNz")
    assert all("hunter2-prod" not in p and "dXNlcjpwYXNz" not in p for p in seen)
    assert "hunter2-prod" not in record.to_json()


@pytest.mark.parametrize(
    "text",
    [
        "The tokenizer splits text into tokens: 512 max.",
        "Basic arithmetic is required.",
        "Use a secret-sharing scheme.",
        "passwords should be rotated",
    ],
)
def test_prose_without_credentials_is_left_alone(text: str):
    out, count = redact_sensitive_text(text)
    assert out == text
    assert count == 0
