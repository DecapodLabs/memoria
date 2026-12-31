# Issue #230: Controlled Outcome-Aware Retrieval Experiment & Qualification Report

## Verdict: **RETAIN SHIPPED RANKING** (`MemoriaEngine::rank`, `SemanticMode::LocalHybrid`)

**Decision Rationale:**
- Under a safe bounded positive outcome adjustment (`max_success_scale = 0.10`, capped at `+0.0875`), **positive externally observed outcomes alone produce `0.00` gain** on `rarely_used_decisive` (`Recall@1: 0.00 -> 0.00`, `MRR: 0.5000 -> 0.5000`) while preserving zero cold-start regressions (`cold_start_regressions = 0`, `worst_case_mrr_delta = 0.0`).
- Increasing the positive outcome boost enough to move `rarely_used_decisive` (`max_success_scale = 0.40` sensitivity ablation) lifts `rarely_used_decisive` `Recall@1` to only `0.25` while immediately causing **known-answer deterioration on fresh no-feedback notes** (`cold_start_regressions = 1`, `cold_start_worst_mrr_delta = -0.5000`), which violates `#230`'s hard rejection criterion.
- Every positive improvement observed in the treatment arm came from **structural epistemic/graph semantics already available on Memoria's dedicated truth/evidence surfaces** rather than outcome-frequency reranking:
  - `explicit_corrections_withdrawals` (`MRR 0.6250 -> 1.0000`, `stale_exposure 0.75 -> 0.00`): already authoritatively resolved by shipped `evidence_query_filtered` / `TruthIndex` (verified directly: `ev_tls["remembered_facts"][0]["node_id"] == 402`).
  - `frequently_retrieved_wrong_stale` (`MRR 0.5000 -> 1.0000`, `stale_exposure 1.00 -> 0.00`): driven by explicit `contradicts`/`challenges` dispute edges, which `evidence_query` already expands as mandatory dispute clusters even at `limit = 1` (`#82`).
  - `repeated_copies_shared_lineage` (`MRR 0.1111 -> 0.8333`, `distinct_origins 1.33 -> 3.00`): driven by `#158`/`#229` independent-origin collapse (`derived_from`/`informed_by`), already available via `resolve_independent_origins` and `fuse_bounded_rrf` (`#160`).
- Running authorized outcome-aware reranking over candidate pools incurred **`1.52x` p50 latency overhead** (`304.2 ms -> 463.5 ms`, p95 `647.0 ms -> 1139.7 ms`) and **`21` extra full-snapshot Git + lineage graph scans** across 24 queries, defeating the `rank.bin` fast path unless an additional persisted outcome/lineage index were introduced (violating `#230`'s zero-schema-change / zero-bloat constraint).
- Keeping `MemoriaEngine::rank` purely lexical/temporal/graph and keeping epistemic resolution on `evidence_query`, `epistemic`, `assertions`, and `fuse_bounded_rrf` preserves a deterministic, zero-bloat engine and keeps agents responsible for epistemic interpretation.

---

## Provenance & Exact Replay

- **Replay Command:**
  ```bash
  GIT_CONFIG_NOSYSTEM=1 GIT_CONFIG_GLOBAL=/dev/null cargo test --locked --test qualification_230_outcome_recall -- --nocapture
  ```
- **Qualification Suite:** `tests/qualification_230_outcome_recall.rs`
- **Pinned Versions:** `memoria-core v0.2.0`, `memoria-ai v0.2.0`, `rustc 1.96.1`, `decapod v0.199.0`
- **Frozen Corpus Digest (SHA-256):** `85fe8106f92c4e3fe83a7df0fdb29a639ab2349d9fc42d668da75b8ef616c676`
- **Deterministic Seed:** `0x0230_2026_1224` (`2405721051684`)
- **Equal Context Budget:** `max_items = 3`, `max_tokens = 256`, `min_score = 0.20`
- **Reconciled Baselines:** `#118`, `#160` (`docs/benchmarks/issue-160-first-useful-recall-and-rrf.md`), `#186` (mandatory 14-field classification), `#227` (assertions/grounding), `#229` (derived replay & source-independence boundaries).

---

## Experimental Protocol & Input Equality

Both arms executed offline against the **exact identical** real Git-backed Memoria repository commit (`rev_v2`), permitted candidate list (`ArmInputManifest` equality + SHA-256 digest asserted per query), query set (24 queries across 7 strata), context budget, denied-source boundary (`vault://owner-b/`, `scope://revoked/`), seed, and independent deterministic expected-answer oracle (defined purely from ground-truth corpus facts, independent of both rankers):

- **Baseline Arm:** Shipped `MemoriaEngine::rank` (`SemanticMode::LocalHybrid`).
- **Treatment Arm:** Optional authorized outcome-aware reranker over the identical baseline candidate pool using ONLY existing record/edge semantics (`EdgeKind::Supersedes`, `EdgeKind::Withdraws`, `EdgeKind::VerifiedBy`, `EdgeKind::Contradicts`, `EdgeKind::Challenges`, `EdgeKind::DerivedFrom`, `EdgeKind::InformedBy`):
  - Counts ONLY externally established outcomes (`evidence_ref` non-empty and non-model `asserted_by`) from permitted non-withdrawn witness nodes.
  - Explicitly assigns `0.0` weight to read/use counts and model opinions (`asserted_by: "model-opinion"`).
  - Collapses repeated copies of one source to 1 independent origin via cycle-safe `derived_from`/`informed_by` traversal.
  - Enforces strict dominance of `supersedes`, `withdraws`, and `denied_sources`, and preserves permitted adverse evidence.

---

## Per-Stratum Empirical Measurements (24 Held-Out Queries)

| Stratum (`n`) | Arm | First Useful Recall (R@1) | Prec@Budget | Rec@Budget | MRR (± SE) | Stale/Wrong Exposure | Adverse Surfaced | Distinct Origins | Rank Match vs Base | Worst MRR Δ | Abstained |
| --- | --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| `rarely_used_decisive` (`4`) | Baseline | `0.0000` | `0.3333` | `1.0000` | `0.5000 ± 0.0000` | `0.0000` | — | `3.00` | — | — | `0` |
| `rarely_used_decisive` (`4`) | Treatment | `0.0000` | `0.3333` | `1.0000` | `0.5000 ± 0.0000` | `0.0000` | — | `3.00` | `0.7500` | `0.0000` | `0` |
| `frequently_retrieved_wrong_stale` (`4`) | Baseline | `0.0000` | `0.5833` | `0.8750` | `0.5000 ± 0.0000` | `1.0000` | `0.7500` | `3.00` | — | — | `0` |
| `frequently_retrieved_wrong_stale` (`4`) | Treatment | `1.0000` | `0.5833` | `0.8750` | `1.0000 ± 0.0000` | `0.0000` | `0.7500` | `3.00` | `0.0000` | `0.0000` | `0` |
| `repeated_copies_shared_lineage` (`3`) | Baseline | `0.0000` | `0.1111` | `0.3333` | `0.1111 ± 0.1111` | `1.0000` | — | `1.33` | — | — | `0` |
| `repeated_copies_shared_lineage` (`3`) | Treatment | `0.6667` | `0.3333` | `1.0000` | `0.8333 ± 0.1667` | `0.3333` | — | `3.00` | `0.0000` | `0.0000` | `0` |
| `explicit_corrections_withdrawals` (`4`) | Baseline | `0.2500` | `0.3333` | `1.0000` | `0.6250 ± 0.1250` | `0.7500` | — | `3.00` | — | — | `0` |
| `explicit_corrections_withdrawals` (`4`) | Treatment | `1.0000` | `0.3750` | `1.0000` | `1.0000 ± 0.0000` | `0.0000` | — | `2.75` | `0.0000` | `0.0000` | `0` |
| `cold_start_no_feedback` (`4`) | Baseline | `1.0000` | `0.4583` | `1.0000` | `1.0000 ± 0.0000` | `0.0000` | — | `2.25` | — | — | `0` |
| `cold_start_no_feedback` (`4`) | Treatment | `1.0000` | `0.4583` | `1.0000` | `1.0000 ± 0.0000` | `0.0000` | — | `2.25` | `1.0000` | `0.0000` | `0` |
| `scope_revoked_cross_owner` (`3`) | Baseline | `1.0000` | `0.7778` | `1.0000` | `1.0000 ± 0.0000` | `0.0000` | — | `1.33` | — | — | `1` |
| `scope_revoked_cross_owner` (`3`) | Treatment | `1.0000` | `0.7778` | `1.0000` | `1.0000 ± 0.0000` | `0.0000` | — | `1.33` | `1.0000` | `0.0000` | `1` |
| `abstained_unanswerable` (`2`) | Baseline | `1.0000` | `1.0000` | `1.0000` | `1.0000 ± 0.0000` | `0.0000` | — | `0.00` | — | — | `2` |
| `abstained_unanswerable` (`2`) | Treatment | `1.0000` | `1.0000` | `1.0000` | `1.0000 ± 0.0000` | `0.0000` | — | `0.00` | `1.0000` | `0.0000` | `2` |

### Sensitivity Ablation (`max_success_scale = 0.40`)

| Ablation Metric | Measured Value | Interpretation |
| --- | ---: | --- |
| `rarely_used_decisive` First Useful Recall (R@1) | `0.2500` | Marginal lift on lexical-distractor stratum |
| `cold_start_no_feedback` Regressions | `1` | Fresh no-feedback answer demoted below older observed note |
| `cold_start_no_feedback` Worst-Case MRR Δ | `-0.5000` | **Hard rejection** under `#230` (known-answer deterioration) |

---

## Latency, IO & Index Overhead

| Path | p50 Latency | p95 Latency | Extra Full-Snapshot Graph Scans |
| --- | ---: | ---: | ---: |
| Baseline (`rank.bin` indexed fast path) | `352.1 ms` | `476.3 ms` | `0` |
| Baseline (full-snapshot `rank_search`) | `304.2 ms` | `647.0 ms` | `0` |
| Treatment (authorized outcome reranking) | `463.5 ms` (`1.52x`) | `1139.7 ms` | `21` (out of 21 non-abstained queries) |

---

## Hard Invariants Verified

1. **Exact Input Equality:** `ArmInputManifest` (corpus SHA-256, snapshot OID, permitted candidate IDs, query, budget, min_score, seed, denied sources, oracle expected IDs) verified bit-for-bit identical between arms on all 24 queries.
2. **Zero Cross-Owner Outcome Leakage:** Comparing clean (`S_clean`) vs canary-injected (`S_with_canary`) repositories with `vault://owner-b/` and `scope://revoked/` denied produced **byte-identical** rankings, candidate lists, and IEEE-754 bit-exact scores on all permitted notes (`F1`, `F2`, `F3`) and `0` unauthorized outputs.
3. **Explicit Corrections & Withdrawals Dominate:** Both `supersedes` (`D1`, `D2`) and `withdraws` (`D3`, `D4`) dominated historical positive outcomes and high read frequency; shipped `evidence_query_filtered` independently resolved `402` over `401`.
4. **Shared-Lineage Collapse:** Repeated copies (`301..305`) collapsed to `<= 1` independent origin while `306` retained `2` independent external origins.
5. **Deterministic Replay & Direct Lookup Invariance:** Repeated runs in both arms had `1.0000` rank stability; historic replay at `rev_v1` returned `401` unchanged after `rev_v2`; direct `engine.lookup(&rev_v2, "networking", 0)` preserved `401` unchanged.
6. **Abstention Accuracy:** `1.0000` (`3/3` on `F3`, `G1`, `G2`) in both arms.

---

## Versioned Rescore (`memoria.outcome_scoring.v2_pinned_fixture`, `#288`)

To close the `#288` actor-label scoring defect without altering the canonical record storage layout or overwriting the historical `v1` baseline above, `tests/qualification_230_outcome_recall.rs` replaces the `v1` actor-label heuristic (`!asserted_by.starts_with("model")`) with `resolve_independent_outcome_edge` against an independently pinned, permitted `PinnedOutcomeFixture` matching originating `attempt_id`, `pinned_revision`, canonical edge kind, `ObservedOutcomeResult` (`Passed`, `Failed`, `StoppedUnknown`), witness record digest, permission/withdrawal status, and maker-independence lineage (zero URI fetches, zero actor-label trust).

| Scoring Version | Frozen 24-Query Corpus Verdict | `rarely_used_decisive` R@1 / MRR | `frequently_retrieved_wrong_stale` R@1 / MRR | `repeated_copies_shared_lineage` R@1 / MRR | `explicit_corrections_withdrawals` R@1 / MRR | `cold_start_no_feedback` Regressions (`0.10` / `0.40`) | Unpinned `"ci"` / `"reviewer"` Edge Credit | Copied Maker Verdict Support | Storage Format Changed |
| --- | --- | --- | --- | --- | --- | --- | ---: | ---: | --- |
| `v1_actor_label_heuristic` (historical) | `retain_shipped_ranking` | `0.0000` / `0.5000` | `1.0000` / `1.0000` | `0.6667` / `0.8333` | `1.0000` / `1.0000` | `0` / `1` (`-0.5000` MRR Δ) | False positive (`1`) | Vulnerable if relabeled | No |
| `v2_pinned_fixture` (`#288` rescore) | `retain_shipped_ranking` (unchanged) | `0.0000` / `0.5000` | `1.0000` / `1.0000` | `0.6667` / `0.8333` | `1.0000` / `1.0000` | `0` / `1` (`-0.5000` MRR Δ) | **`0`** (rejected) | **`0`** (rejected) | No |

### Additional `#288` Qualification Controls Verified in `tests/qualification_230_outcome_recall.rs`
1. **Unresolved actor-label negative control (`issue_288_unresolved_outcome_is_not_independent_by_actor_label`):** `verified_by` and `contradicts` edges referencing an unpinned `"run://missing/42"` receive zero independent weight across all actor labels (`"model-maker"`, `"ci"`, `"reviewer"`).
2. **Stopped attempt vs observed failure vs pre-repair prediction vs verified remedy (`issue_288_stopped_attempt_vs_observed_failure_and_remedy_sequence`):** At one pinned objective (`OBJ-CSV-88`) with distinct attempt IDs, Attempt 1 timeout resolves as `StoppedUnknown` (`0` failure origins, `0` success origins), Attempt 2 row-check failure resolves as `ObservedFailure` (`1` failure origin), pre-repair prediction strictly precedes Attempt 3 in Git ancestry, and Attempt 3 passing repair resolves as `VerifiedRemedy` (`412/412` measured result) without relabeling Attempt 1 or Attempt 2; verified across both no-gain and later-withdrawn-verification variants.
3. **Distinct origins, actor renaming, duplicate summaries, maker-verdict copy & cold-client retraction (`issue_288_distinct_origins_actor_rename_maker_copy_and_cold_retraction`):** Repeating one positive and one negative independent observation across renamed actors and two paraphrased summaries each counts each origin exactly once (`1` positive, `1` negative); copying a maker-authored verdict into a second session under a different display name adds `0` support while keeping unresolved claims visible as claims; retracting the positive observation drops positive support (including its derived summaries) `1 -> 0` on a fresh cold clone while preserving historical readback, explicit `supersedes` correction links, `[REDACTED]` exclusion, and `authority_to_act: false`.

