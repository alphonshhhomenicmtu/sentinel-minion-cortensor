# Sentinel Minion — Verifiable PoI Audit & Redaction Guard

A lean, zero-dependency Python autonomous agent built on **OpenMinion 0.1** patterns for the **Cortensor** decentralized inference network (Cortensor Hackathon #5).

## Core Capabilities

1. **Deterministic Secret Redaction Guard (`redaction.py`)**:
   - Hardened against JSON-quoted credentials (`{"api_key": "..."}`), GitHub/HuggingFace/Slack token prefixes (`ghp_`, `github_pat_`, `hf_`, `xox*-`), OpenAI-style `sk-` keys, and base64/OAuth2 `Bearer` tokens (`+/=`).
   - Applied both pre-flight (before prompts leave the host to Cortensor miners) and post-flight (before writing audit dossiers).
2. **Multi-Node Proof-of-Inference (PoI) Consensus (`poi.py`)**:
   - Queries `N` Cortensor inference nodes, normalizes responses, computes quorum agreement, flags divergent/Byzantine miners, and produces a deterministic SHA-256 `poi_digest`.
3. **Latency & Cost SLA Telemetry (`telemetry.py`)**:
   - Evaluates per-node and session-level latency (`p95_latency_ms <= max_latency_ms`), total cost (`total_cost_usd <= max_cost_usd`), and quorum availability.
4. **JSONL Audit Dossier Export (`minion.py`)**:
   - Emits tamper-evident, secret-scrubbed JSONL audit records for downstream compliance, replay, or OpenMinion handoff.

## Quickstart

```bash
pytest -v
```
