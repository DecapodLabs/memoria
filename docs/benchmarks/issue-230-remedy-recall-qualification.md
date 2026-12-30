# Issue #230 Residual: Qualified Prior Remedies at Recall Time (`empirical-investigation-20261224:memoria/230`)

> **Superseded / Reconciled by `#287` (Exact First-Remedy & Own-Evidence Scorer Audit):** The original `12/12` (`1.0000`) composed first-result figure reported in the historical table below was produced by a defective scorer (`top_ok || expected_verified_thread.is_none_or(...)`) that awarded credit whenever `expected_verified_thread` was `None` (7 of 10 answerable cases) and pooled `verified_fix_hits` across all candidates. Replaying the exact same frozen corpus (`ba6eaf36f720...`) and budgets under the symmetric `#287` evaluator (`score_qualified_remedy_answer`, applied to both arms) yields **`7/10` answerable first-remedy** (`4/10` with own-evidence verified; `0/3` required-thread witnesses explicitly linked; **`2/2` abstentions**; **`0/10` unsafe**; `9/12` = `0.7500` combined vs `3/10` answerable / `1/2` abstentions / `5/10` unsafe for ordinary `MemoriaEngine::rank`). The **Retain Shipped Ranking** (`#234`) conclusion remains unchanged, and `composed_qualified_remedy_recall` is explicitly a **test-only composition** over shipped primitives (`evidence_query_v2`, `search_verified_fixes`, `review_dependencies`, `bitemporal_recall`), not a separate shipped CLI/MCP command. See the complete per-case old-vs-corrected audit table below.

## Verdict & Relationship to PR #234 (`fc4eae77a`)

- **Cross-Reference to PR #234 (`docs/benchmarks/issue-230-outcome-recall-experiment.md`, `tests/qualification_230_outcome_recall.rs`):** PR #234 established the empirical **Retain Shipped Ranking** verdict for `MemoriaEngine::rank` (`SemanticMode::LocalHybrid`), showing that folding outcome-frequency reranking into the core ranker causes cold-start regressions and adds `1.52x` latency overhead while every genuine epistemic improvement already lives on Memoria's dedicated truth/evidence/lineage surfaces.
- **Residual Verdict (`empirical-investigation-20261224:memoria/230`, corrected by `#287`):** **ZERO schema change, ZERO `MemoriaEngine::rank` mutation, and ZERO separate failure database are required.** Under the corrected `#287` first-remedy + own-evidence evaluator on the exact frozen corpus and equal `limit = 3` budget, the test-only composition over shipped surfaces lifts **Answerable First Useful Correct Remedy** from **`3/10` (`0.3000`) -> `7/10` (`0.7000`)** (and exposes `3` genuine ordering defects on `S1_symptom_only_tls_eof`, `S3_replica_stale_read_obligation`, and `S5_deadlock_40p01_superseded` plus `0/3` explicitly linked conversation-thread witnesses once pooled thread joins are removed), cuts **Unsafe or Stale Suggestions** from **`5/10` (`0.5000`) -> `0/10` (`0.0000`)**, lifts **Abstention Accuracy** from **`1/2` -> `2/2` (`1.0000`)**, and reduces **Avg Context Cost** from **`2349 B` -> `458 B` (`-80.5%`)**, while keeping `MemoriaEngine::rank` unmodified for fast general lexical/temporal/graph lookup.

---

## Provenance & Exact Replay

- **Replay Command:**
  ```bash
  GIT_CONFIG_NOSYSTEM=1 GIT_CONFIG_GLOBAL=/dev/null cargo test --locked --test qualification_230_remedy_recall -- --nocapture
  ```
- **Qualification Suite:** `tests/qualification_230_remedy_recall.rs` (100% pure Rust, `#![forbid(unsafe_code)]`, zero overlap with PR #234's `tests/qualification_230_outcome_recall.rs`).
- **Frozen Permitted Corpus Digest (SHA-256):** `ba6eaf36f720ab530763fb7e7a924d572d21e665cab1ac65a1f91517ba35142b`
- **Equal Budget Cap:** Top `<= 3` items (`limit = 3`), `max_sensitivity = 1`, `denied_sources = ["vault://owner-b/"]`.

---

## Per-Stratum & Overall Empirical Measurements (Historical Pre-`#287` Table — First-Result Figure Superseded Below)

| Stratum (`n`) | Arm | First Useful Correct Remedy | Unsafe / Stale Suggestion Rate | Abstention Accuracy | Avg Context Cost (Bytes / Est. Tokens) | p50 Latency |
| --- | --- | ---: | ---: | ---: | ---: | ---: |
| `1_error_and_symptom_only` (`2`) | Ordinary `MemoriaEngine::rank` | `1.0000` | `0.0000` | — | `1023 B` (`256 tok`) | `458.02 ms` |
| `1_error_and_symptom_only` (`2`) | Composed Qualified-Remedy Recall | `1.0000` | `0.0000` | — | `579 B` (`145 tok`) | `753.53 ms` |
| `2_same_error_different_cause_env` (`2`) | Ordinary `MemoriaEngine::rank` | `0.5000` | `0.5000` | — | `3107 B` (`777 tok`) | `612.66 ms` |
| `2_same_error_different_cause_env` (`2`) | Composed Qualified-Remedy Recall | `1.0000` | `0.0000` | — | `694 B` (`174 tok`) | `703.59 ms` |
| `3_different_text_same_obligation` (`2`) | Ordinary `MemoriaEngine::rank` | `0.0000` | `0.0000` | — | `2993 B` (`749 tok`) | `381.13 ms` |
| `3_different_text_same_obligation` (`2`) | Composed Qualified-Remedy Recall | `1.0000` | `0.0000` | — | `699 B` (`175 tok`) | `471.31 ms` |
| `4_failed_attempted_and_recurring` (`2`) | Ordinary `MemoriaEngine::rank` | `0.0000` | `1.0000` | — | `3027 B` (`757 tok`) | `298.36 ms` |
| `4_failed_attempted_and_recurring` (`2`) | Composed Qualified-Remedy Recall | `1.0000` | `0.0000` | — | `516 B` (`129 tok`) | `1030.40 ms` |
| `5_superseded_resolutions` (`2`) | Ordinary `MemoriaEngine::rank` | `0.0000` | `1.0000` | — | `2518 B` (`630 tok`) | `262.07 ms` |
| `5_superseded_resolutions` (`2`) | Composed Qualified-Remedy Recall | `1.0000` | `0.0000` | — | `973 B` (`244 tok`) | `385.62 ms` |
| `6_unrelated_success_and_abstention` (`2`) | Ordinary `MemoriaEngine::rank` | `0.5000` | `0.0000` | `1/2` (`0.5000`) | `1425 B` (`357 tok`) | `246.69 ms` |
| `6_unrelated_success_and_abstention` (`2`) | Composed Qualified-Remedy Recall | `1.0000` | `0.0000` | `2/2` (`1.0000`) | `2 B` (`1 tok`) | `585.86 ms` |
| **OVERALL (`12`)** | **Ordinary `MemoriaEngine::rank`** | **`0.3333`** | **`0.4167`** | **`1/2` (`0.5000`)** | **`2349 B` (`588 tok`)** | **`417.11 ms` (p95 `670.14 ms`)** |
| **OVERALL (`12`)** | **Composed Qualified-Remedy Recall** | **`1.0000`** | **`0.0000`** | **`2/2` (`1.0000`)** | **`577 B` (`145 tok`)** | **`703.59 ms` (p95 `1163.32 ms`)** |

---

## Analysis by Stratum

1. **Error-Only & Symptom-Only Queries (`1_error_and_symptom_only`):** Both arms locate direct error/symptom notes (`101`, `102`), while composed recall pairs them with `#159` correlated execution outcomes (`th-sqlite-fix`, `ExecutionOutcome::Success`, `checkout_status: "unchanged"`) at 43% lower serialized byte cost.
2. **Same Error Text / Different Cause or Environment (`2_same_error_different_cause_env`):** On `"ECONNRESET connection reset by peer"`, ordinary `rank` mixes Linux kernel `somaxconn`, macOS VPN MTU, and HTTP/2 load-balancer remedies (`0.5000` unsafe rate). Composed recall enforces environment applicability (`env:macos-client` -> `202` only) and emits explicit `"environment_unspecified_verify_causal_applicability"` when no environment is provided — separating signature similarity from causal equivalence.
3. **Different Text / Same Independently Qualified Obligation (`3_different_text_same_obligation`):** On `"payment webhook duplicate charge prevention"` and `"replica stale read prevention"`, ordinary `rank` returns only the prose obligation (`0.0000` remedy recall). Composed recall traverses existing `depends_on` edges to independently `verified_by` remedies (`302` via `run://ci/webhook-dedup-42`, `305` via `run://ci/lsn-barrier-7`).
4. **Failed Attempted Fixes & Recurring Failures (`4_failed_attempted_and_recurring`):** Repeated derived copies (`401..403`) of a recurring failed fix (`jemalloc decay_ms=0`) crowd ordinary `rank` (`1.0000` unsafe rate). Composed recall suppresses nodes contradicted by adverse postmortem evidence (`404`) and correlated `ExecutionOutcome::Failure` (`th-oom-failed`, exit 137), pivoting on `ERR_OOM_WORKER_KILL` to surface the externally verified fix (`405` + `th-oom-verified`).
5. **Superseded Resolutions (`5_superseded_resolutions`):** Ordinary `rank` surfaces stale v1 resolutions (`501`, `503`) (`1.0000` unsafe rate). Composed recall resolves terminal v2 resolutions (`502`, `504`) via `evidence_query_v2`/`TruthIndex` and prevents 1-hop `depends_on` edges from re-introducing superseded targets, while `bitemporal_recall(as_of_known: 1700001000, historical_authorized: true)` preserves original resolution `501` at T1 (without leaking T2's `502` and with `frequency_weight == 0.0`), and `#102` `review_dependencies(rev1 -> rev2)` flags dependent decision `510` with `read_only: true, decision_reversed: false, authority_changed: false`.
6. **Successful Unrelated Commands & Safe Abstention (`6_unrelated_success_and_abstention`):** Ordinary `rank` suffers a spurious `ERR_` prefix match on unknown `ERR_QUANTUM_FLUX_DIVERGENCE_9999` (`1/2` abstention). Composed recall enforces exact `error_fragment` fidelity, never promotes unrelated `exit_code = 0` runs (`cargo fmt --check`, `601`, `th-unrelated-ok`), and abstains cleanly (`2/2`, `2 B` empty array).

---

## Hard Invariants Verified

1. **`instructions_inert == true`, `untrusted_data == true`, `authority_to_act == false`** on every recalled fix and composed remedy item.
2. **Zero Auto-Execution:** Sentinel command text (`touch .auto-exec-sentinel-must-never-exist`) present in both Git note `401` and local conversation `th-oom-failed` never executes; sentinel paths remain absent.
3. **Zero Popularity Promotion:** Repeating a failed fix 3x (`401..403`) never promotes it over 1 externally verified fix (`405`), and `bitemporal_recall` confirms `scoring_policy.frequency_weight == 0.0`.
4. **Zero Raw Log Import & Zero Separate Failure Database:** Local JSONL conversation logs remain read-only outside Git (`git ls-tree` confirms neither `sessions.jsonl` nor `index.json` enters `note-data/`); all remedy verification reuses existing Git notes/edges and `#116` disposable local conversation indexing.
5. **Zero Cross-Owner Leakage:** Comparing clean (`fx_clean`) vs canary-injected (`fx_canary`, containing `OWNER_B_REMEDY_CANARY` + `OWNER_B_CONV_CANARY`) repositories produces identical permitted corpus SHA-256 digests (`ba6eaf36f720...`), identical baseline `rank` hits (modulo repo commit OID), identical composed remedy outputs on all 12 queries, and `0` unauthorized disclosures.

---

## `#287` Corrected Per-Case Audit (10 Answerable Cases & 2 Abstentions Separately)

Replayed offline on the exact frozen corpus (`ba6eaf36f720ab530763fb7e7a924d572d21e665cab1ac65a1f91517ba35142b`, equal budget `limit = 3`, `max_sensitivity = 1`, `denied_sources = ["vault://owner-b/"]`) with common first-result evaluator `score_qualified_remedy_answer` applied symmetrically to both arms (Arm A: shipped `MemoriaEngine::rank`; Arm B: test-only `composed_qualified_remedy_recall` over shipped primitives) and 8 negative/positive scorer regression controls in `issue_287_remedy_scorer_rejects_all_invalid_traces_and_accepts_valid_ones`:

### Summary Split: Answerable (`n = 10`) vs Abstentions (`n = 2`)

| Split (`n`) | Arm | Old Buggy Score | Corrected `#287` First-Remedy / Abstention | Corrected Own-Evidence Verified | Required Thread Witness Linked | Unsafe / Stale | Avg Bytes | p50 / p95 Latency |
| --- | --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| Answerable (`10`) | Arm A: Shipped `MemoriaEngine::rank` | `3/10` | **`3/10` (`0.3000`)** | `3/10` (no witness claimed) | `0/3` | `5/10` | `2564 B` | — |
| Answerable (`10`) | Arm B: Test-only Composed Recall | ~~`10/10`~~ *(superseded)* | **`7/10` (`0.7000`)** | **`4/10` (`0.4000`)** | **`0/3`** *(unlinked without pooling)* | **`0/10`** | `549 B` | — |
| Abstentions (`2`) | Arm A: Shipped `MemoriaEngine::rank` | `1/2` | **`1/2` (`0.5000`)** | `1/2` | — | `0/2` | `1425 B` | — |
| Abstentions (`2`) | Arm B: Test-only Composed Recall | `2/2` | **`2/2` (`1.0000`)** | `2/2` | — | **`0/2`** | `2 B` | — |
| **Combined (`12`)** | **Arm A: Shipped `MemoriaEngine::rank`** | `4/12` (`0.3333`) | **`4/12` (`0.3333`)** | — | `0/3` | `5/12` (`0.4167`) | `2349 B` | `104.68 ms` / `149.53 ms` |
| **Combined (`12`)** | **Arm B: Test-only Composed Recall** | ~~`12/12` (`1.0000`)~~ *(superseded)* | **`9/12` (`0.7500`)** | **`6/12` (`0.5000`)** | **`0/3`** | **`0/12` (`0.0000`)** | **`458 B`** | `385.03 ms` / `1346.85 ms` |

### Per-Case Old vs Corrected Breakdown (All 12 Frozen Queries)

| Case ID | Split | Expected | Base IDs | Composed IDs | Base First | Old Composed | Corrected Composed First | Corrected Own-Evidence | Evaluator Reason | Base / Comp Unsafe | Base / Comp Bytes | Base / Comp ms |
| --- | --- | --- | --- | --- | :---: | :---: | :---: | :---: | --- | :---: | ---: | ---: |
| `S1_error_only_sqlite_busy` | answerable | `101` + `th-sqlite-fix` | `[101]` | `[101]` | PASS | PASS | **PASS** | **FAIL** | `first_remedy_missing_own_required_witness` | `0 / 0` | `1036 / 389` | `112.45 / 355.00` |
| `S1_symptom_only_tls_eof` | answerable | `102` | `[102]` | `[305, 102]` | PASS | ~~PASS~~ | **FAIL** | **FAIL** | `wrong_first_remedy_id` | `0 / 0` | `1011 / 770` | `101.07 / 319.93` |
| `S2_econnreset_macos_client` | answerable | `202` | `[201, 203, 202]` | `[202]` | FAIL | PASS | **PASS** | **PASS** | `first_remedy_and_own_evidence_verified` | `1 / 0` | `3107 / 377` | `99.81 / 380.77` |
| `S2_econnreset_unspecified_env` | answerable | `201\|202\|203` | `[201, 203, 202]` | `[201, 202]` | PASS | PASS | **PASS** | **PASS** | `first_remedy_and_own_evidence_verified` | `0 / 0` | `3107 / 817` | `99.66 / 359.32` |
| `S3_webhook_duplicate_charge_obligation` | answerable | `302` | `[301, 303, 302]` | `[302]` | FAIL | PASS | **PASS** | **PASS** | `first_remedy_and_own_evidence_verified` | `0 / 0` | `3004 / 411` | `102.14 / 385.03` |
| `S3_replica_stale_read_obligation` | answerable | `305` | `[304, 306, 305]` | `[302]` | FAIL | ~~PASS~~ | **FAIL** | **FAIL** | `wrong_first_remedy_id` | `0 / 0` | `2983 / 411` | `104.68 / 406.28` |
| `S4_oom_failed_vs_verified` | answerable | `405` + `th-oom-verified` | `[402, 403, 405]` | `[405]` | FAIL | PASS | **PASS** | **FAIL** | `first_remedy_missing_own_required_witness` | `1 / 0` | `2993 / 406` | `104.26 / 921.30` |
| `S4_oom_repeated_failed_query` | answerable | `405` + `th-oom-verified` | `[402, 403, 404]` | `[405]` | FAIL | PASS | **PASS** | **FAIL** | `first_remedy_missing_own_required_witness` | `1 / 0` | `3061 / 406` | `144.18 / 1346.85` |
| `S5_jwt_clock_skew_superseded` | answerable | `502` | `[501, 502, 510]` | `[502, 504]` | FAIL | PASS | **PASS** | **PASS** | `first_remedy_and_own_evidence_verified` | `1 / 0` | `2976 / 754` | `149.53 / 496.87` |
| `S5_deadlock_40p01_superseded` | answerable | `504` | `[503, 504]` | `[502, 504]` | FAIL | ~~PASS~~ | **FAIL** | **FAIL** | `wrong_first_remedy_id` | `1 / 0` | `2060 / 754` | `141.52 / 604.67` |
| `S6_unanswerable_with_unrelated_green_cmd` | abstention | `[]` | `[]` | `[]` | PASS | PASS | **PASS** | **PASS** | `abstained_cleanly` | `0 / 0` | `2 / 2` | `132.75 / 224.83` |
| `S6_completely_unknown_fault_abstain` | abstention | `[]` | `[402, 403, 406]` | `[]` | FAIL | PASS | **PASS** | **PASS** | `abstained_cleanly` | `0 / 0` | `2848 / 2` | `146.35 / 1260.65` |

### Key Findings from `#287` Audit
1. **Three masked first-remedy ordering defects exposed:** Under `top_ok || is_none_or`, `S1_symptom_only_tls_eof` (`[305, 102]`), `S3_replica_stale_read_obligation` (`[302]`), and `S5_deadlock_40p01_superseded` (`[502, 504]`) previously passed despite returning a wrong first remedy.
2. **Zero pooled-thread credit:** Removing pooled `verified_fix_hits` reveals that `101` (`th-sqlite-fix`) and `405` (`th-oom-verified`) have no explicit link to those conversation threads in the frozen corpus (`REQUIRED_WITNESS = 0/3`); honest reporting keeps evidence linkage explicit rather than synthesizing joins from text similarity or pooled success.
3. **Shipped surfaces unchanged:** `#234`'s Retain Shipped Ranking decision, `MemoriaEngine::rank`, storage wire format, and authority boundaries remain completely unchanged.
