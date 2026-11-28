# Sentinel Minion — Verifiable PoI Audit & Redaction Guard

A lean, zero-dependency Python autonomous agent built on **OpenMinion 0.1** patterns for the **Cortensor** decentralized inference network (DoraHacks Cortensor Hackathon #5).

## Live Links
- **Live Interactive Web Inspector**: https://alphonshhhomenicmtu.github.io/sentinel-minion-cortensor/
- **Architecture Deck (PDF)**: https://alphonshhhomenicmtu.github.io/sentinel-minion-cortensor/sentinel-minion-deck.pdf ([`docs/sentinel-minion-deck.pdf`](docs/sentinel-minion-deck.pdf))
- **GitHub Repository**: https://github.com/alphonshhhomenicmtu/sentinel-minion-cortensor
- **Demo Video (YouTube, 1080p)**: https://www.youtube.com/watch?v=uKIHzoATPuA
- **Demo Video (Google Drive Mirror)**: https://drive.google.com/file/d/1g80vj1v6TWWjy1Xu75PaicCfiE176CKZ/view?usp=sharing

## Core Capabilities

1. **Deterministic Secret Redaction Guard (`src/sentinel_minion/redaction.py`)**:
   - Hardened against JSON-quoted credentials, including multi-word secrets (`{"api_key": "correct horse battery"}`), numeric sensitive fields (`api_key: 12345`), GitHub/HuggingFace/Slack token prefixes (`ghp_`, `github_pat_`, `hf_`, `xoxc-` / `xox*-`), OpenAI-style `sk-` keys, and base64/OAuth2 `Bearer` tokens (`+/=`).
   - Applied both pre-flight (before prompts leave the host to Cortensor miners) and post-flight (before writing audit dossiers).
2. **Multi-Node Proof-of-Inference (PoI) Consensus (`src/sentinel_minion/poi.py`)**:
   - Queries `N` Cortensor inference nodes, normalizes responses, rejects Sybil duplicate `node_id`s, empty/whitespace outputs, and ambiguous consensus ties, flags divergent/Byzantine miners, and produces a tamper-evident SHA-256 `poi_digest` verifiable via `verify_poi_receipt()`.
3. **Router Failover, Circuit Breaker & Backoff (`src/sentinel_minion/minion.py`)**:
   - `RouterFailoverClient` wraps ordered Cortensor router endpoints with per-router circuit breakers (`failure_threshold`, `cooldown_s`), while `HttpCortensorClient` enforces strict JSON schema validation, finite cost checks, and bounded exponential backoff on transient `429`/`502`/`503`/`504` responses.
4. **Latency & Cost SLA Telemetry (`src/sentinel_minion/telemetry.py`)**:
   - Enforces `p95_latency_ms <= max_latency_ms`, `total_cost_usd <= max_cost_usd`, quorum availability, and rejects `NaN`/`Inf`/negative telemetry.
5. **JSONL Audit Dossier Export (`src/sentinel_minion/minion.py`)**:
   - Emits tamper-evident, secret-scrubbed, control-character/prompt-delimiter-sanitized JSONL audit records for downstream compliance, replay, or OpenMinion handoff.
6. **Zero-Dependency Static Web Inspector (`web/index.html`)**:
   - Browser-native secret redaction tester, deterministic PoI consensus simulator (hardcoded local miner fixtures, not a live router receipt), SLA telemetry viewer, and 3 upstream bugfix patch cards.

## Quickstart & Tests

```bash
uv run --with pytest pytest -v
# 41 passed in 0.08s
```
