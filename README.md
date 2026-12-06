# Sentinel Minion — Verifiable PoI Audit & Redaction Guard

A lean, zero-dependency Python autonomous guard built on **OpenMinion 0.1** patterns for the **Cortensor** decentralized inference network (**DoraHacks Cortensor Hackathon #5**, ID `2418`, Default Track `4697`).

## Live Links
- **Live Interactive Web Inspector (GitHub Pages)**: [https://alphonshhhomenicmtu.github.io/sentinel-minion-cortensor/](https://alphonshhhomenicmtu.github.io/sentinel-minion-cortensor/)
- **Architecture Deck (PDF)**: [https://alphonshhhomenicmtu.github.io/sentinel-minion-cortensor/sentinel-minion-deck.pdf](https://alphonshhhomenicmtu.github.io/sentinel-minion-cortensor/sentinel-minion-deck.pdf) ([`docs/sentinel-minion-deck.pdf`](docs/sentinel-minion-deck.pdf))
- **GitHub Repository**: [https://github.com/alphonshhhomenicmtu/sentinel-minion-cortensor](https://github.com/alphonshhhomenicmtu/sentinel-minion-cortensor)
- **Demo Video (YouTube, 1080p)**: [https://www.youtube.com/watch?v=uKIHzoATPuA](https://www.youtube.com/watch?v=uKIHzoATPuA)
- **Demo Video (Google Drive Mirror)**: [https://drive.google.com/file/d/1g80vj1v6TWWjy1Xu75PaicCfiE176CKZ/view?usp=sharing](https://drive.google.com/file/d/1g80vj1v6TWWjy1Xu75PaicCfiE176CKZ/view?usp=sharing)

---

## Core Capabilities

1. **Deterministic Secret Redaction Guard (`src/sentinel_minion/redaction.py`)**:
   - Hardened against JSON-quoted credentials, including multi-word secrets (`{"api_key": "correct horse battery"}`), numeric/scalar sensitive fields (`{"api_key": 12345}`), compound snake/kebab-case keys (`db_password=`, `access_token=`, `client_secret:`, `AWS_SECRET_ACCESS_KEY=`), `Authorization: Basic`/`Digest` headers, GitHub/HuggingFace/Slack token prefixes (`ghp_`, `github_pat_`, `hf_`, `xox[a-z]-`), OpenAI-style `sk-` keys, and base64/OAuth2 `Bearer` tokens (`+/=`).
   - Applied both pre-flight (before prompts and metadata leave the host to Cortensor miners) and post-flight (before writing audit dossiers).
2. **Multi-Node Proof-of-Inference (PoI) Consensus (`src/sentinel_minion/poi.py`)**:
   - Queries `N` configurable Cortensor inference endpoints (one pluggable `HttpCortensorClient` per OpenAI-compatible `/v1/chat/completions` URL, or any `NodeClient`), normalizes responses, rejects Sybil duplicate `node_id`s, empty/whitespace outputs, and ambiguous consensus ties, flags divergent/Byzantine miners, and produces a tamper-evident SHA-256 `poi_digest` verifiable via `verify_poi_receipt()`.
   - Quorum is measured against every queried node (failed or silent miners count against it), Sybil checks are case/whitespace-insensitive, votes are cast on control-stripped but unredacted outputs so redaction cannot merge two different secrets into a false quorum, and each vote is attributed to the configured client rather than the `node_id` a miner reports.
   - Fail-closed node handling: a client that returns a non-`NodeInference` object, a non-string output, a non-boolean `success`, or non-finite/negative/non-numeric telemetry becomes a failed, non-voting node. It can neither crash the fan-out nor supply a deciding vote. The canonical output is chosen by sorted node id, so the whole result is identical under any response order.
   - Every `SessionAuditRecord` carries a `record_digest` over the session, prompt, model, metadata, PoI, and SLA fields, so a valid PoI block cannot be replayed onto another session. Pass `receipt_key=` to `SentinelMinion` for an HMAC-SHA256 seal and check it with `record.verify_receipt(key)`.
3. **Router Failover, Circuit Breaker & Backoff (`src/sentinel_minion/minion.py`)**:
   - `RouterFailoverClient` wraps ordered Cortensor router endpoints with per-router circuit breakers (`failure_threshold`, `cooldown_s`), while `HttpCortensorClient` enforces strict JSON schema validation, a bounded response read (`max_response_bytes`, default 1 MiB), finite non-negative cost checks, and bounded exponential backoff on transient `429`/`502`/`503`/`504` responses.
4. **Latency & Cost SLA Telemetry (`src/sentinel_minion/telemetry.py`)**:
   - Enforces `p95_latency_ms <= max_latency_ms`, `total_cost_usd <= max_cost_usd`, quorum availability, and rejects `NaN`/`Inf`/negative telemetry.
5. **JSONL Audit Dossier Export (`src/sentinel_minion/minion.py`)**:
   - Emits tamper-evident, secret-scrubbed, control-character/prompt-delimiter-sanitized JSONL audit records for downstream compliance, replay, or OpenMinion handoff.
6. **Zero-Dependency Static Web Inspector (`web/index.html`)**:
   - Browser-native secret redaction tester (mirrors Python's compound-key, `Authorization: Basic`, and `xox[a-z]-` rules), deterministic PoI consensus simulator (**hardcoded 4-miner local fixture, not a live Cortensor router receipt**), SLA telemetry viewer, and 3 upstream patch summary cards.

---

## OpenMinion 0.1 SDK Workflow

Sentinel Minion wraps the OpenMinion 0.1 request/audit lifecycle in four deterministic stages with zero third-party runtime dependencies:

```python
from sentinel_minion import (
    HttpCortensorClient,
    RouterFailoverClient,
    SLAPolicy,
    SentinelMinion,
)

# Configure ordered failover routers per logical miner slot (OpenAI-compatible /v1/chat/completions)
nodes = [
    RouterFailoverClient(
        node_id="miner-01",
        routers=[
            HttpCortensorClient("r1-a", "https://router-a.example", max_retries=2),
            HttpCortensorClient("r1-b", "https://router-b.example", max_retries=2),
        ],
    ),
    HttpCortensorClient("miner-02", "https://router-c.example", max_retries=2),
    HttpCortensorClient("miner-03", "https://router-d.example", max_retries=2),
]

minion = SentinelMinion(
    nodes=nodes,
    model="cortensor-default",
    min_quorum_ratio=0.6,
    min_valid_nodes=2,
    sla_policy=SLAPolicy(max_p95_latency_ms=1500.0, max_total_cost_usd=0.05),
)

demo_key = "sk-" + "demo" * 4
demo_slack = "-".join(["xoxc", "demo1234", "56789012"])

record = minion.run_verified_inference(
    prompt=f'Analyze policy with {{"api_key": "{demo_key}"}}',
    metadata={"caller_token": demo_slack},
)
assert record.verify_receipt() is True
minion.export_dossier_jsonl("audit/session.jsonl")
```

1. **Sanitize & Redact (Pre-Flight)**: `sanitize_untrusted_text()` strips control chars/prompt delimiters; `redact_sensitive_text()` and `redact_mapping()` scrub secrets before any miner sees the prompt or metadata.
2. **Fan-Out & Failover**: Each miner client queries its Cortensor endpoint with bounded `429`/`5xx` backoff and per-router circuit breaking.
3. **Verify Quorum & SLA**: `verify_poi_consensus()` drops empty/duplicate-ID votes and ties, isolates outliers, and hashes the canonical receipt into `poi_digest`; `evaluate_sla()` enforces latency/cost/quorum ceilings.
4. **Scrub & Persist (Post-Flight)**: Miner outputs and errors are scrubbed again before `export_dossier_jsonl()` writes tamper-evident audit lines.

---

## Building Blocks Tested (Cortensor #5 Rubric)

| OpenMinion / Cortensor Building Block | How We Exercised It | What Worked | Rough Edges / Bugs Found |
|---|---|---|---|
| **Secret Redaction (`openminion/base/redaction.py`)** | Adversarial payload matrix: JSON-quoted keys, multi-word passphrases, scalar/numeric secrets, `ghp_`/`github_pat_`/`hf_`/`xox[a-z]-`, base64 `Bearer` tails | Regex architecture is fast and zero-dependency | Unpatched upstream missed JSON-quoted keys, multi-word quoted values, numeric sensitive fields, non-OpenAI token prefixes, and base64 `+/=` Bearer suffixes (fixed in local Patch `0003` & `redaction.py`) |
| **Installer & Upgrader (`cortensor/installer`)** | Inspected and reproduced Linux/macOS install & upgrade flows in isolated temp roots | Clear shell layout for `cortensord` and IPFS setup | `upgrade-linux.sh` mismatched `$HOME` vs `CORTENSOR_USER=deploy`, left `$CORTENSOR_LOGS` undefined, skipped `cp` error checks; `install-*.sh` clobbered `.env` and used `pkill -f` self-kill patterns (fixed in local Patches `0001` & `0002`) |
| **Multi-Node Inference & PoI Consensus** | Built deterministic quorum evaluator with Sybil duplicate-ID, empty-output, tie-split, and receipt-tamper test vectors | Canonical SHA-256 `poi_digest` makes offline audit verification trivial | Ambiguous 2-2 splits and whitespace-only outputs must explicitly fail quorum rather than picking an arbitrary tie winner |
| **Router Resiliency & Telemetry SLAs** | Tested `429`/`502`/`503`/`504` backoff, circuit-breaker trip/cooldown recovery, and malformed JSON / `NaN` / `Inf` cost telemetry | Standard-library `urllib` + circuit breaker keeps runtime footprint at 0 external deps | Malformed usage payloads or non-finite costs can silently poison SLA averages unless explicitly rejected |

---

## What We Learned (Actionable Product Feedback)

1. **Harden Default Redaction Before Egress**: Decentralized miners are untrusted third parties. OpenMinion's default redactor should scrub JSON-serialized keys (including spaces and numeric values), `xox[a-z]-` Slack tokens, GitHub/HuggingFace prefixes, and base64 `+/=` Bearer tails by default—both pre-flight and post-flight.
2. **Make Installer Upgrades Idempotent & Safe for Operator Keys**: Never overwrite an existing `.env` file on re-install, always quote path variables (`"$DIR"`), resolve `CORTENSOR_USER` home directories consistently across `install` and `upgrade`, and replace `pkill -f` with `pkill -x` so operators' parent shells or editors are never terminated.
3. **Standardize Canonical PoI Receipt Schemas**: A shared canonical JSON schema for normalized miner responses, outlier lists, and SHA-256 `poi_digest` receipts lets any OpenMinion agent export verifiable compliance dossiers without custom glue code.

---

## Local Upstream Patch Packet (`upstream_patches/`)

The `upstream_patches/` directory contains **3 local verified patch diffs and standalone reproducers** (prepared against clean upstream clones; **not yet merged upstream PRs**):

- [`upstream_patches/UPSTREAM_BUG_REPORTS_AND_PRS.md`](upstream_patches/UPSTREAM_BUG_REPORTS_AND_PRS.md) — Root-cause analysis & fix summaries
- [`upstream_patches/0001-fix-upgrade-cross-user-home-and-unchecked-cp.patch`](upstream_patches/0001-fix-upgrade-cross-user-home-and-unchecked-cp.patch) + [`repro_01_upgrade_home_mismatch.sh`](upstream_patches/repro_01_upgrade_home_mismatch.sh)
- [`upstream_patches/0002-fix-installer-env-overwrite-and-pkill-self-kill.patch`](upstream_patches/0002-fix-installer-env-overwrite-and-pkill-self-kill.patch) + [`repro_02_env_overwrite_pkill.sh`](upstream_patches/repro_02_env_overwrite_pkill.sh)
- [`upstream_patches/0003-fix-openminion-redaction-json-keys-tokens-bearer.patch`](upstream_patches/0003-fix-openminion-redaction-json-keys-tokens-bearer.patch) + [`test_repro_03_openminion_redaction.py`](upstream_patches/test_repro_03_openminion_redaction.py)

---

## Quickstart & Tests

```bash
uv run --with pytest pytest -v
# 76 passed in 0.1s
```

## License

Apache-2.0
