# Issue #230 Residual: Qualified Prior Remedies at Recall Time (`empirical-investigation-20261224:memoria/230`)

## Verdict & Relationship to PR #234 (`fc4eae77a`)

- **Cross-Reference to PR #234 (`docs/benchmarks/issue-230-outcome-recall-experiment.md`, `tests/qualification_230_outcome_recall.rs`):** PR #234 established the empirical **Retain Shipped Ranking** verdict for `MemoriaEngine::rank` (`SemanticMode::LocalHybrid`), showing that folding outcome-frequency reranking into the core ranker causes cold-start regressions and adds `1.52x` latency overhead while every genuine epistemic improvement already lives on Memoria's dedicated truth/evidence/lineage surfaces.
- **Residual Verdict (`empirical-investigation-20261224:memoria/230`):** **ZERO schema change, ZERO `MemoriaEngine::rank` mutation, and ZERO separate failure database are required.** Composing Memoria's already-shipped surfaces — `#159` (`search_verified_fixes`), `#102` (`review_dependencies`), `#110` (`bitemporal_recall`), and `#101`/`#82` (`evidence_query_v2`/`TruthIndex`) — lifts **First Useful Correct Remedy** from **`0.3333` (`4/12`) -> `1.0000` (`12/12`)**, reduces **Unsafe or Stale Suggestion Rate** from **`0.4167` (`5/12`) -> `0.0000` (`0/12`)**, lifts **Abstention Accuracy** from **`1/2` -> `2/2` (`1.0000`)**, and reduces **Context Cost** by **`75.4%`** (`2349 B` / `588` tokens -> `577 B` / `145` tokens), while keeping `MemoriaEngine::rank` unmodified for fast general lexical/temporal/graph lookup.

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

## Per-Stratum & Overall Empirical Measurements (12 Frozen Queries Across All 6 Strata)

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
