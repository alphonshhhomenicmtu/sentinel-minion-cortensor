# Red-Team Audit Round 2: Sentinel Minion (2026-12-06)

Scope: `src/sentinel_minion/{minion,poi,redaction,telemetry}.py`, `web/index.html`.
Focus: whether one bad node fails closed, whether the verifier is deterministic, and whether secrets leak to miners or into dossiers.

Every finding below was reproduced with a failing test before it was fixed. The new regression suite is `tests/test_redteam_20261206.py`.

Result after fixes: `pytest -q tests` 76/76 (47 before this pass), gitleaks 0 leaks. A headless Chrome check of the web console passed all 9 redaction cases and both PoI simulations, with 0 page errors. The `upstream_patches/test_repro_03_*` suite still targets the unpatched upstream checkout. It was not changed.

## Findings

### P1 (fixed): secrets under compound keys reached untrusted miners

The credential pattern was `\b(?:api[_-]?key|token|secret|password)\b`. `_` is a word character, so `\btoken\b` never matches inside `access_token`. These values were sent to third-party miners verbatim and written into dossiers:

- `db_password=...`
- `access_token=...`
- `client_secret: ...`
- `AWS_SECRET_ACCESS_KEY=...`
- `{"refresh_token": "..."}`

`Authorization: Basic <base64>` (and `Digest`) was never redacted either, because only `Bearer` was handled.

Fix:
- The key pattern now allows up to 6 snake/kebab-case segments on either side of the sensitive word, with bounded repetition. A 120 KB adversarial input redacts in 0.24 s.
- A new `Authorization: Basic|Digest` rule is anchored on the header name, so prose such as "Basic arithmetic" is left alone.
- `web/index.html` mirrors both rules.

Tests: 9 leak cases, an end-to-end check that the prompt a miner receives is scrubbed, and 4 prose cases that must stay untouched (`tokens: 512`, `secret-sharing`, `passwords`, `Basic arithmetic`).

### P1 (fixed): one malformed node response crashed the whole run

The previous pass handled clients that raise exceptions. It did not handle clients that return garbage. Each of these aborted `run_verified_inference` for every node, which is a single-node denial of service:

- returning `None` or a `dict`
- `output=123`
- `latency_ms="fast"` or `None`
- `error=500`

Fix: `_validate_node_response` turns any of these into a failed, non-voting node with a `malformed_response:*` error.
Test: `test_one_malformed_node_fails_closed_without_aborting_or_voting`, with 10 parametrized shapes. Each run completes with 3 of 4 honest nodes in agreement, and the receipt verifies.

### P1 (fixed): nodes with invalid telemetry or a truthy non-bool `success` still voted

A response with `latency_ms=NaN` was flagged by the SLA as `invalid_telemetry`, but it still counted in the PoI vote. `success="false"` (a non-empty string) also counted as success. With 2 YES, 2 NO, and one NaN-latency YES, the malformed node turned a 2-2 split into a 3-2 "consensus".

Fix:
- Malformed telemetry now fails the node before voting.
- `verify_poi_consensus` and `evaluate_sla` require `success is True`.
- `evaluate_sla` reports unparseable telemetry as a violation instead of raising.

Test: `test_malformed_nodes_cannot_supply_the_deciding_vote`.

### P2 (fixed): the canonical output depended on response order

`verify_poi_consensus` took the canonical text from the first agreeing response in input order. `"Paris  is the capital"` and `"Paris is the capital"` produced the same digest but a different `canonical_output`, depending on which miner answered first. The output is now taken from the first agreeing node in sorted id order.
Test: `test_canonical_output_is_independent_of_response_order` asserts that the full results are equal.

### P2 (fixed): non-JSON metadata produced dossiers that could not be exported or re-verified

Metadata containing a `set`, `datetime`, `bytes`, or `inf` was accepted. Every node was queried and billed, and then `export_dossier_jsonl` raised `TypeError`. `compute_record_digest` used `default=str`, so a set's string form (which varies with hash seed) made the seal impossible to reproduce in another process.

Fix:
- Metadata must be strict JSON with finite numbers. This is checked before any node is queried.
- The record digest uses strict JSON with `allow_nan=False`.

Tests: `test_non_json_metadata_is_rejected_before_any_node_is_queried`, `test_dossier_export_round_trips_after_valid_metadata`.

### P2 (fixed): HTTP responses were read without a size limit

`HttpCortensorClient` called `resp.read()` with no limit, so a hostile miner could exhaust the guard's memory. Reads are now capped at `max_response_bytes` (default 1 MiB). A larger body fails the node with `response_too_large` and is not retried.
Test: `test_http_client_caps_response_size`. The two existing HTTP fakes now accept `read(amt)`, as `http.client.HTTPResponse` does. Before this change, the malformed-JSON test passed only by accident.

## Reviewed, no change

- The total-node quorum denominator, tie rejection, case-insensitive Sybil ids, client-bound vote attribution, and session-bound HMAC receipts from round 1 still hold.
- The router circuit breaker resets on success and opens after `failure_threshold` failures.

## Residual risks

1. **P2:** the unkeyed `poi_digest` and `record_digest` only show self-consistency. Use `receipt_key` or sign dossiers externally.
2. **P3:** redaction is pattern-based. A secret that has no key or known token prefix (for example a bare 40-character hex string) is not detected.
3. **P3:** the web PoI simulator is still a fixed 4-miner fixture.
