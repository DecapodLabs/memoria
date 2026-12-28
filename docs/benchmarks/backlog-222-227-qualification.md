# Memoria Backlog `#222`–`#227` Qualification Report

**Base revision:** `0472ff740889599991890b5ab0fbe90474f846a3` (`main`)
**Scope:** Standalone pure-Rust (`#![forbid(unsafe_code)]`) implementation and adversarial qualification of `#222`, `#223`, `#224`, `#225`, `#226`, `#227` and linked deltas in `#120`, `#121`, `#122`, `#134`, `#136`, `#137`, `#170`, and `#174`.
**Architecture invariants preserved:**
- `crates/memoria-core` retains zero `decapod` dependency (`cargo tree -p memoria-core --locked`: `serde 1.0.230` + `serde_json 1.0.157` only).
- Fixed 256-byte v2 wire datagram layout (`VERSION = 2`) and mandatory 14-dimension classification (`PRESENCE_MASK = 0x3fff`) remain unchanged.
- Derived representations are deterministic, revision-pinned, rebuildable, and scope-aware with fail-closed sensitivity/grant filtering.

---

## 1. Capability Implementation Summary

| Pillar / Issues | Core Modules & Entrypoints | Key Verified Guarantees |
| --- | --- | --- |
| **#225** Declarative Inert Intake Profiles | `crates/memoria-core/src/intake_profiles.rs`, `src/main.rs` (`profile-list`, `profile-select`, `profile-preview`, `profile-apply`, `profile-export`, `profile-import`) | 9 self-validated built-in inert profiles (`source`, `observation`, `question`, `hypothesis`, `reference`, `decision`, `meeting`, `commitment`, `neutral`); rejects executable directives, unknown properties, and fabricated `Confidence::Verified|Strong` or `Sensitivity::PublicSafe` defaults; ambiguity ties fall back to `neutral`; strict `source_metadata` vs `user_statement` separation; non-retroactive profile version provenance in `AuxiliaryRecord`. |
| **#226, #174** Lossless Exchange & Lossy Projections | `crates/memoria-core/src/exchange.rs`, `lifecycle.rs` (`PermittedExportView`), `src/main.rs` (`exchange-export`, `exchange-lossy`, `exchange-import`) | Lossless `memoria.exchange.v1` envelope + SHA-256 manifest carrying raw 256-byte wire hex, 14D fields, typed edges, pruned dictionaries/aliases, `attention`, `bitemporal`, `attachments`, `auxiliary`, and permitted `disputes`; explicit `is_backup: false` on lossy `graph_json`/`csv`/`text`; safe schema-admitted importer rejecting lossy/tampered/CAS-mismatched inputs before ref mutation; `ExternalUntrusted` trust downgrade + separate `source_captured_at`/`imported_at`; bit-exact `OwnerRestore` round-trip verification. |
| **#224, #121, #170** Typed Views & Bounded Context Packs | `crates/memoria-core/src/views.rs`, `reading_list.rs`, `review.rs`, `src/main.rs` (`view-list`, `view-save`, `view-eval`, `context-pack`) | Versioned inert `ViewDescriptor` (`memoria.view.v1`), nested Boolean predicates (`Unknown` distinct from known `0` e.g. `Priority::P0`), fail-closed sensitivity/grant pre-filtering before counting/grouping/sorting, bounded checked computed expressions (rejecting div-by-zero & overflow), snapshot+query-pinned cursors (`STALE_OR_MISMATCHED_CURSOR`), JSON/CSV/text-table/directed-graph parity, canonical reading-list/topic-time/correction-timeline views, and budget-bounded `context-pack` separating `stable_facts` from `session_summaries`. |
| **#223** Structural Graph Analysis & Maintenance Convergence | `crates/memoria-core/src/graph_analysis.rs`, `src/main.rs` (`graph-analyze`, `graph-diff`, `graph-integrity`, `graph-maintenance-review`) | Pinned accepted-revision neighborhoods, semantic-class shortest paths excluding bookkeeping/navigation/aggregate edges and decoy administrative hubs by default, connected components, exact Tarjan bridges & articulation points, degree/hubs, bounded harmonic centrality, topic cohesion, Glacier-aware `graph-diff`, non-aborting raw Git `audit_graph_integrity` strictly separated from report-only impact-ranked `generate_maintenance_review`, and 5-class `evaluate_maintenance_convergence`. |
| **#227, #134, #136, #137, #120, #122** Assertions, Draft Grounding, Anchors & Extraction | `crates/memoria-core/src/assertions.rs`, `share_intake.rs`, `cited_retrieval.rs`, `src/relevance.rs`, `src/main.rs` (`assertions`, `ground-draft`, `extract-document`) | Revision-pinned `AssertionRecord` projection with quantitative unit/denominator/approximate parsing, `#158` independent-origin collapse, `HumanReviewed` SHA-256 staleness invalidation; report-only `check_draft_grounding` (`advisory_only: true`, `rewrote_draft: false`) detecting unit/denominator mismatch, wrong attribution, approx-vs-exact, omitted scope/qualifier, fabricated verification (`#134`), stale reviews, reversals, unsupported absolutes, and `unknown_requires_agent_judgment`; `#120`/`#136` `SelectionAnchor` (`no_full_page_fetch: true`) + deterministic `reresolve_selection_anchor`; `#122` decoupled local `extract_authorized_document`; `#137` Glacier-capable `Snapshot::load` + hindsight-gated `why_then` + non-destructive `dismiss_association_in`. |

---

## 2. Independent External Oracle & Negative Controls (`#222`)

Executed `python3 tests/qualification222/oracle_verify.py target/release/memoria` against the compiled `--release` binary (`memoria-ai 0.2.0`) using an independent Python 3 implementation (`struct` binary wire parser + independent BFS/component/Tarjan bridge oracle over a bare + two-clone Git fixture):

| Classification Bucket | Count |
| --- | ---: |
| `detected` | 9 |
| `survivor` | 0 |
| `invalid` | 0 |
| `equivalent` | 0 |
| `timeout` | 0 |
| `indeterminate` | 0 |

Verified cases:
1. `oracle_wire_datagram_decode_two_clone` — all 5 raw 256-byte v2 wire datagrams independently decoded and SHA-256-verified in clone 2.
2. `oracle_graph_path_components_bridges_decoy_hub` — exact agreement between independent Python oracle and `memoria graph-analyze` on semantic path `[1, 2, 3]`, 1 component, bridge `[2, 3]`, and decoy hub `[99]` exclusion.
3. `nc_executable_profile` — rejected with `PROFILE_FORBIDDEN_DIRECTIVE`.
4. `nc_fabricated_verification_profile` — rejected with `PROFILE_FABRICATED_VERIFICATION`.
5. `nc_stale_mismatched_cursor` — rejected with `STALE_OR_MISMATCHED_CURSOR`.
6. `nc_lossy_as_lossless_import` — rejected with `LOSSY_PROJECTION_NOT_LOSSLESS_IMPORT`.
7. `nc_tampered_wire_datagram` — rejected with `MANIFEST_SHA256_MISMATCH`.
8. `nc_wrong_attribution_and_unit_mismatch` — report-only `ground-draft` flagged both `unit_or_denominator_mismatch` and `wrong_attribution` with `advisory_only: true, rewrote_draft: false`.
9. `nc_canonical_refs_unchanged_after_rejections` — `git show-ref` byte-identical before and after every rejected write/import.

---

## 3. Regression & Performance Qualification

- **Full Workspace Suite (`cargo test --locked --workspace`):** Passed across all library, binary, and integration test targets (0 failures), including all 6 adversarial integration tests in `tests/knowledge_qualification/qualification_223_227.rs`, `tests/knowledge_qualification/qualification_222_negative_controls.rs`, `tests/scale_qualification_50m.rs` (`scale_engine_invariants_ci` + `scale_history_dependencies_and_provenance_qualification_10k`), `tests/collaboration/share_reading_cited.rs`, `tests/recall/bitemporal_known_answer.rs`, `tests/capture_and_lineage/lifecycle.rs`, `tests/recall/evolving_relevance_132.rs`, `tests/collaboration/selective_publish_and_follow_196_195.rs`, and `tests/epistemic_reconciliation_138_168.rs`.
- **Capture Latency Regression (`tests/capture_and_lineage/capture_latency.rs`, 500 nodes, 25 durable single-note captures):**
  - Pre-change baseline (debug): `p50 = 460,260 us`, `p95 = 627,379 us` (PASS)
  - Post-change (debug): `p50 = 488,716 us`, `p95 = 745,337 us` (PASS)
  - Post-change (`--release`): `p50 = 432,126 us`, `p95 = 455,715 us` (PASS)
- **Cold Interface Discovery (`target/release/memoria --version`, `discover`, `profile-list`):** Verified against the compiled release binary with all 9 built-in profiles and all new commands discoverable without reading source code.
- **Draft Grounding Benchmark (`tests/knowledge_qualification/qualification_223_227.rs`):** 8-claim adversarial matrix scored `precision = 1.0`, `recall = 1.0`, `unknown = 0` on deterministic fixtures.

---

## 4. Honest Limitations & Boundaries

- Deterministic grounding checks (`assertions.rs`) are strictly report-only and cannot resolve nuanced natural-language entailment outside lexical/numeric/unit/attribution/scope/lifecycle structure; partial-overlap cases emit `unknown_requires_agent_judgment` rather than fabricating certification.
- Native mobile OS Share Extension packaging (physical iOS device UI in `#120`) remains an external platform harness concern outside `crates/memoria-core`.
- Progressive 50M-record opt-in benchmark (`#[ignore]` in `tests/scale_qualification_50m.rs`) requires dedicated multi-hour disk/CPU resources; this run verified `scale_engine_invariants_ci` and the 10K history/dependency/provenance suite without modifying `scale_store.rs` hot paths.
