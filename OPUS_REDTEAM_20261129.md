# Red-Team Audit: Sentinel Minion (2026-11-29)

Scope: `src/sentinel_minion/poi.py`, `minion.py`, `telemetry.py`, and the redaction/consensus pipeline.
One bounded manual pass focused on quorum math, Sybil identity, how redaction interacts with consensus, and receipt binding.

Result after fixes: `pytest -q tests` 47/47. The `upstream_patches/test_repro_03_*` suite is meant to fail against an unpatched upstream OpenMinion checkout, and its result is the same before and after this change.

## Findings

### P1 (fixed): quorum ratio ignored failed nodes

`agreement_ratio` was `top_count / len(valid)`. Failed, timed-out, or empty miners dropped out of the denominator. In a 5-node fleet where 3 nodes time out, 2 colluding miners scored 2/2 = 100% and set the canonical output, even though only 40% of the fleet agreed.

Fix: the ratio is now `top_count / len(responses)`, so every queried node counts. `min_valid_nodes` still applies on top of this.
Test: `test_poi_quorum_counts_failed_nodes_in_denominator`.

### P1 (fixed): redaction could produce a false consensus

`run_verified_inference` redacted miner outputs before voting. Different secrets, keys, or bearer tokens all collapse to `[REDACTED]`, so `use sk-aaa...` and `use sk-bbb...` were counted as the same answer.

Fix: votes are cast on outputs that have control characters stripped but are not redacted. The stored canonical output is the redacted text of the winning node, and `with_canonical_output()` re-seals the digest. Raw secrets never reach the record or the dossier.
Tests: `test_minion_redaction_does_not_manufacture_consensus`, `test_minion_canonical_output_stays_redacted_when_miners_agree`.

### P1 (fixed): a reported node_id could spoof votes or crash the run, and Sybil checks were case-sensitive

- The vote was attributed to `resp.node_id`, the id the client reported. A buggy or hostile client could report another node's id. That raised `duplicate node_id` and aborted every inference, which is a single-node denial of service. It could also take a seat that belonged to another node.
- A `NodeClient.infer` that raised an exception aborted the whole fan-out.
- `"node-1"` and `" NODE-1"` passed the duplicate check as two different nodes.

Fix: `_query_node` attributes each response to the configured client's `node_id` and turns client exceptions into failed votes. Duplicate checks in `verify_poi_consensus` and `SentinelMinion.__init__` use stripped, case-folded ids and reject empty ids.
Tests: `test_minion_attributes_votes_to_configured_client_and_survives_crashes`, `test_poi_rejects_case_and_whitespace_sybil_node_ids`.

### P1 (fixed): receipts were not bound to their session

`verify_receipt()` only checked that the PoI block was internally consistent. A valid PoI block from session A could be pasted into session B, or the prompt, model, or metadata could be edited, and the record still verified.

Fix: each `SessionAuditRecord` now carries a `record_digest` over every field. `verify_receipt()` checks both the PoI digest and the record digest. An optional `SentinelMinion(receipt_key=...)` switches the record seal to HMAC-SHA256, so only the key holder can produce it. Without a key the seal is plain SHA-256: it is tamper-evident, but anyone can recompute it.
Test: `test_receipt_is_bound_to_session_and_supports_hmac_key`.

## Reviewed, no change

- Tie handling (2-2 splits fail), empty and whitespace votes, digest determinism under reordered responses, and the constant-time digest comparison are all correct.
- Telemetry rejects NaN, infinite, and negative values. The success ratio already counts every node.
- Router failover resets the breaker on success and opens it after `failure_threshold` failures. Half-open recovery after cooldown works as designed.

## Residual risks

1. **P2:** the unkeyed `poi_digest` is self-consistency only. Downstream consumers should use `receipt_key` or sign dossiers externally.
2. **P2:** `sanitize_untrusted_text` strips prompt delimiters before voting, so `<|system|>X` and `X` count as the same answer. This is acceptable for routing, but noted for strict-equality use cases.
3. **P3:** the web console's PoI simulator is still a hard-coded 4-miner fixture with a `>= 3` vote rule, which is consistent with the new total-node denominator. The deck PDF still states the old test count and was not regenerated.
