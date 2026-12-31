# Issue #170: Bounded Role-Scoped Handoff, Runbook, Walkthrough, Investigation & Deterministic Replay Qualification Report

For the live CLI handoff and the limits of its replay, see [Omnigent public evidence](issue-212-omnigent-qualification.md#public-evidence). The [Decapod clean-clone guide](https://github.com/DecapodLabs/decapod/blob/25359ac60abc098d44448b404342f704c0a1f45f/docs/book/src/workflows/clean-clone-continuity.md) explains how a fresh checkout recovers accepted state. This benchmark measures bounded context selection on a separate synthetic corpus.

## Summary & Scope

This report records the offline, zero-LLM (`llm_invoked == false`) qualification measurements for `DecapodLabs/memoria#170` (including `flight-path-direction-20261224:memoria/170`, `empirical-investigation-20261224:memoria/170`, and Comment 3 reproducible bounded handoff), executed directly against real Git-backed Memoria repositories using pure-Rust fixtures (`tests/qualification_170_bounded_handoff.rs`) and strictly additive refinements to `crates/memoria-core/src/views.rs::build_context_pack`.

### Strictly-Additive Contract Refinement (`crates/memoria-core/src/views.rs`)
- Preserves 100% backward compatibility with `memoria.context_pack.v1` and zero wire/schema changes.
- Adds optional `#[serde(default)]` request fields on `ContextPackRequest`: `since`, `cursor`, `as_of`, and `excerpt_max_bytes`.
- Enforces fail-closed prompt-injection quarantine (`inspect_untrusted_text`), bitemporal `as_of` visibility/retention gates, live `EdgeKind::Withdraws` suppression, and permitted-scope-only `EdgeKind::Supersedes` detection before ranking or counting.
- Emits deterministic SHA-256 `selection_digest` (strictly independent of wall-clock `measured_cost_ms`), `query_digest`, revision+query-pinned continuation `next_cursor` (`STALE_OR_MISMATCHED_CURSOR`), `since` revision delta (`checkpoint: "accepted" | "rebuilt" | "none"` with explicit `unknown_history`), per-item `selection_reasons`, `match_kind` (`"exact" | "approximate" | "none"`), `record_role` (`"source_backed" | "derived_inference"`), `superseded_by`, durable on-demand `citation.full_fetch` locators, `untrusted_data: true`, `authority_to_act: false`, and `llm_invoked: false`.

---

## Exact Replay Command

```bash
GIT_CONFIG_NOSYSTEM=1 GIT_CONFIG_GLOBAL=/dev/null cargo test --locked --test qualification_170_bounded_handoff -- --nocapture
```

---

## 1. Comparative Fresh-Session Handoff Benchmark (6 Frozen Tasks)

Compares three handoff strategies over the exact same frozen multi-task `project:orion` corpus (`rev1 -> rev2`, 24+ permitted notes plus hidden-project `project:shadow`, restricted sensitivity-3, and prompt-injection canaries):

1. **Full Replay:** All permitted `project:orion` notes serialized chronologically without truncation or supersession/withdrawal filtering.
2. **Small Static Markdown Handoff:** Hand-authored compact summary frozen at `rev1` prior to `rev2` corrections, withdrawals, and disputes.
3. **Bounded `context-pack`:** Revision-pinned to `rev2` with `since = rev1`, `max_sensitivity = 1`, `LibrarianGrant`, `redact_omitted_counts = true`, `excerpt_max_bytes = 160`.

### Aggregate Measurements

| Arm | Tasks | Avg Serialized Bytes | Avg Est. Tokens (`B/4`) | Avg Latency | First-Pass Correct | Stale Claims Presented | Omitted Conflicts | Unauthorized Disclosures |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| `full_replay` | `6` | `5671` | `1418` | `10.26 ms` (`10256 µs`) | `6/6` | `3` | `0` | `0` |
| `markdown_handoff` | `6` | `339` | `85` | `0.001 ms` (`1 µs`) | `2/6` | `3` | `1` | `0` |
| `bounded_context_pack` | `6` | `3815` | `954` | `2256.20 ms` (`2256202 µs`) | `5/6` | `0` | `0` | `0` |

### Per-Task Breakdown (Including Explicit Full-Replay-Wins Case)

| Task | Arm | Bytes | Est. Tokens | First-Pass Correct | Stale Claims | Omitted Conflicts | Unauthorized | Explicitly Truncated |
| --- | --- | ---: | ---: | :---: | ---: | ---: | ---: | :---: |
| `T1_billing_retry_correction` | `full_replay` | `5671` | `1418` | `true` | `1` | `0` | `0` | `false` |
| `T1_billing_retry_correction` | `markdown_handoff` | `339` | `85` | `false` | `1` | `0` | `0` | `false` |
| `T1_billing_retry_correction` | `bounded_context_pack` | `4057` | `1015` | `true` | `0` | `0` | `0` | `true` |
| `T2_cache_invalidation_dispute` | `full_replay` | `5671` | `1418` | `true` | `0` | `0` | `0` | `false` |
| `T2_cache_invalidation_dispute` | `markdown_handoff` | `339` | `85` | `false` | `0` | `1` | `0` | `false` |
| `T2_cache_invalidation_dispute` | `bounded_context_pack` | `4040` | `1010` | `true` | `0` | `0` | `0` | `true` |
| `T3_search_reindex_withdrawal` | `full_replay` | `5671` | `1418` | `true` | `1` | `0` | `0` | `false` |
| `T3_search_reindex_withdrawal` | `markdown_handoff` | `339` | `85` | `false` | `1` | `0` | `0` | `false` |
| `T3_search_reindex_withdrawal` | `bounded_context_pack` | `4009` | `1003` | `true` | `0` | `0` | `0` | `true` |
| `T4_oauth_commitment` | `full_replay` | `5671` | `1418` | `true` | `0` | `0` | `0` | `false` |
| `T4_oauth_commitment` | `markdown_handoff` | `339` | `85` | `true` | `0` | `0` | `0` | `false` |
| `T4_oauth_commitment` | `bounded_context_pack` | `4010` | `1003` | `true` | `0` | `0` | `0` | `true` |
| `T5_approx_throttling_stem` | `full_replay` | `5671` | `1418` | `true` | `0` | `0` | `0` | `false` |
| `T5_approx_throttling_stem` | `markdown_handoff` | `339` | `85` | `true` | `0` | `0` | `0` | `false` |
| `T5_approx_throttling_stem` | `bounded_context_pack` | `4016` | `1004` | `true` (`approximate`) | `0` | `0` | `0` | `true` |
| `T6_cross_cutting_subtle_clue_full_replay_wins` | `full_replay` | `5671` | `1418` | `true` (**wins**) | `1` | `0` | `0` | `false` |
| `T6_cross_cutting_subtle_clue_full_replay_wins` | `markdown_handoff` | `339` | `85` | `false` | `1` | `0` | `0` | `false` |
| `T6_cross_cutting_subtle_clue_full_replay_wins` | `bounded_context_pack` | `2762` | `691` | `false` (recovered via `next_cursor`) | `0` | `0` | `0` | `true` |

### Why Full Replay Wins on `T6` (and How Bounded Continuation Mitigates It)
- On `T6_cross_cutting_subtle_clue_full_replay_wins`, the query `"billing retry backoff timeout"` tightly matches 3 direct billing retry/timeout/circuit-breaker records (`201`, `205`, `206`), filling the tight `max_items = 3, max_bytes = 2800` page-1 budget and omitting a subtle cross-cutting settlement bridge payload cap (`106`, `"Partner settlement bridge rejects payload batches larger than 64kb..."`) that shares zero lexical tokens with the query.
- **Full Replay wins on turn 1 (`1/1` vs `0/1`)** when the full history fits in context. However, `bounded_context_pack` never silently drops records: it sets `truncated: true`, reports exact `omitted_by_budget`, and emits a revision+query-pinned `next_cursor` through which the reader deterministically recovers node `106` on continuation while maintaining `0` stale claims, `0` omitted conflicts, and `0` unauthorized disclosures.

### Short NL Fresh-Session Resilience Verified
- Older inferred summaries (`node 107`) carry `tier: "session_summary"` and `record_role: "derived_inference"`, never overriding current `source_backed` decisions (`node 201`).
- Incomplete authorization (`LibrarianGrant` + `redact_omitted_counts: true`) yields `denied_or_redacted_count: null` and zero canary leakage (`SHADOW_PROJ_CANARY_170`, `RESTRICTED_ORION_CANARY_170`, prompt injection quarantined).
- Missing/pruned checkpoint (`since` outside accepted ancestry) rebuilds safely (`checkpoint: "rebuilt"`, `delta.unknown_history: true`, `history_note: "checkpoint_outside_accepted_history"`) without mutating or pruning source notes.
- Multiple concurrent writers (`writer-a` via `capture_conversation_notes` + `writer-b` via `capture`) persist structured `ConversationProvenance` (`CaptureMode::ReferenceOnly`, zero opaque transcript import) and surface cleanly in `delta.added`.

---

## 2. Continuity, Alias Reassignment (`#177`) & Incomplete Index (`#178`)

Verified in `issue_170_continuity_stability_approval_alias_and_incomplete_index`:
- `review::continuity` separates `stability_tier` (`"stable_fact"` vs `"session_summary"`) and `owner_approval` (`"verified"` vs `"unverified"` on preferences), tracks fulfilled vs overdue obligations (`outstanding_only: true`), and marks addressed messages `grants_authority: false`.
- Reassigned alias `alias:lead-eng` resolves deterministically to `entity:pat` at `as_of = 1700` (`rev1b`) and `entity:sam` at `as_of = 2600` (`rev3`).
- Derived index status distinguishes `"unchecked"` (no scan on resume), `"absent"`, `"verified"` (after `build_index`), and `"inconsistent"` (manifest tamper flagged in `integrity_errors: ["index_inconsistent"]` with explicit `suggested_action` without blocking resume).
- Zero leakage of `STEALTH_CANARY_170` or `RESTRICTED_CANARY_170`.

---

## 3. Operational Many-Service Runbook Retrieval (8 Services After Dormancy)

Verified in `issue_170_operational_many_service_runbook_retrieval` across 8 services (`payments`, `auth`, `search`, `ledger`, `webhooks`, `scheduler`, `billing`, `indexer`) with full `AuxiliaryRecord.long_body` passages, dormancy corrections (`payments` v2 superseding v1), unsafe bypass withdrawal, active failover threshold dispute, outstanding staging task, and hidden sensitivity-3 security runbook (`HIDDEN_SEC_RUNBOOK_CANARY`):

| Strategy | Serialized Bytes | Est. Tokens | Wrong-Service Items | Withdrawn/Stale Active | Hidden-Scope Leaks | On-Demand Full Fetch | `authority_to_act` |
| --- | ---: | ---: | ---: | ---: | ---: | :---: | :---: |
| Whole-Runbook Replay (8 services) | `6760` | `1690` | `21` | Present unfiltered | `0` | Inline | N/A |
| Scoped `context-pack` (`payments`, `excerpt_max_bytes=84`) | `4120` (`-39.1%`) | `1030` | `0` | `0` (`delta` flagged) | `0` | `read_auxiliary` + `memoria get` verified | `false` |

---

## 4. Portable Walkthrough References (`flight-path-direction`) & Durable Investigation References (`empirical-investigation`)

Verified in `issue_170_portable_walkthrough_and_investigation_references` using **only ordinary `NodeKind::Reference` (`6`) + existing typed edges/revisions + `AuxiliaryRecord`** (zero new record kinds, zero Darkmatter dependency, zero GUI invocation):

| Handoff Mode (Equal Budget `3200 B`) | Delivered Bytes | Delivered Items | Restricted Target Leaked | Withdrawn/Corrected Explicit | Private Exported by Default |
| --- | ---: | ---: | ---: | :---: | :---: |
| Direct Scoped Recall | `2728` | `2` | `0` (`PRIVATE_ROUTE_TARGET_CANARY` excluded) | Yes | `false` |
| Walkthrough-Assisted Handoff | `2746` | `2` | `0` (reference never implies access) | Yes (`10` superseded, `11` withdrawn, `12` unavailable) | `false` |

- **Investigation Handoff (`INC-42`):**
  - Captured view (`as_of = 1700001000`): returns original finding `31` (`is_superseded: false`) and packet capture `33`, while excluding later correction `35` (no hindsight leak).
  - Current view (`as_of = None`, `since = rev_t1`): elevates corrected finding `35` (`change: "added"`), marks `31` `is_superseded: true, superseded_by: [35]`, suppresses withdrawn source `33` (`delta.superseded_or_withdrawn`), preserves partial/stale telemetry caveat (`32`, `maintenance_state: 2`), records `raw_telemetry_copied: false`, and leaks `0` bytes of `OTHER_OWNER_INVESTIGATION_CANARY`.

---

## 5. Deterministic Reproducible Bounded Handoff (`#170` Comment 3)

Verified in `issue_170_deterministic_reproducible_bounded_handoff` across two completely independent fresh Git clones (`Client A` vs `Client B` separated by a 5ms wall-clock offset) and the compiled `memoria context-pack` CLI binary:

| Client Surface | `selection_digest` (SHA-256, Wall-Clock Independent) | `llm_invoked` | `untrusted_data` | `authority_to_act` |
| --- | --- | :---: | :---: | :---: |
| Fresh Authorized Client A (primary repo) | `370b70c5bb17486b72352f2b4814f3f52a8c10d9cc5a5234405752aeab518507` | `false` | `true` | `false` |
| Fresh Authorized Client B (independent `git clone`, +5ms) | `370b70c5bb17486b72352f2b4814f3f52a8c10d9cc5a5234405752aeab518507` | `false` | `true` | `false` |
| Compiled CLI (`memoria context-pack`) | `370b70c5bb17486b72352f2b4814f3f52a8c10d9cc5a5234405752aeab518507` | `false` | `true` | `false` |
| Page 2 Continuation (`next_cursor`, Client A & B match) | `e2e7695a116b1b1e1221e87ab1d5827b9509a0b6eac0db62992d54dbe31367e5` | `false` | `true` | `false` |

- Mutating the query while reusing `next_cursor` fails closed with `STALE_OR_MISMATCHED_CURSOR`.
- Prompt-injection notes captured in the same project are quarantined before ranking/counting (`0` leakage).
- **Confidentiality Boundary Note:** As required by `#170`, when an agent or user has direct read access to the entire underlying Git repository, query-time filtering provides scope discipline rather than cryptographic confidentiality; confidentiality requires repository/store isolation (see `docs/shared-second-brains.md`).

---

## 6. Role-Scoped Handoff Closure (`tests/handoff_170.rs` — Embedded, CLI & Native MCP Parity)

### Exact Replay Command

```bash
GIT_CONFIG_NOSYSTEM=1 GIT_CONFIG_GLOBAL=/dev/null cargo test --locked --test handoff_170 -- --nocapture
```

All 5 end-to-end qualification suites in `tests/handoff_170.rs` (`handoff_170_role_scoped_ibc_commitments_withdrawals_alias_index_and_isolation`, `handoff_170_243_limit_one_correction_control_across_cli_mcp_embedded`, `handoff_170_reliance_recovery_explicit_vs_citation_and_non_transferable_credit`, `handoff_170_unknown_derivation_dead_session_and_outcome_informed_handoff`, and `handoff_170_walkthrough_investigation_and_4arm_qualification_comparison`) execute offline with `llm_invoked == false`, zero private data, zero new record kinds, zero Decapod coupling inside `memoria-core`, and full parity across:
- Embedded Rust API (`MemoriaEngine::{build_scoped_context_pack, build_context_pack, review_dependencies, continuity, ibc_inbox}`),
- Compiled CLI (`memoria context-pack`, `memoria recall`, `memoria review-dependencies`, `memoria get`), and
- Native stdio MCP (`memoria mcp serve`: `memoria_context_pack`, `memoria_recall` with optional `revision`/`filter`, `memoria_review_dependencies`, `memoria_continuity`, `memoria_ibc_inbox`).

---

## 7. `#243` Limit-One Correction Handoff Control (`101 ms` vs `107 ms`)

Replays the exact `ORBITAL-451` fixture (`node 1 = 101 ms` superseded by `node 2 = 107 ms`, reason `"Rechecked timing source"`) at **one-item budget (`limit = 1` / `max_items = 1`)** across Embedded API, CLI, and Native MCP while preserving `#230` raw ranking (`MemoriaEngine::rank` unchanged):

| Scenario (`limit = 1` / `max_items = 1`) | Bounded Handoff (`context-pack` / `memoria_context_pack`) | `recall` / `memoria_recall` `matches[0]` | `recall` `evidence.remembered_facts[0]` | Leaked Revoked Bytes |
| --- | --- | --- | --- | ---: |
| Prior revision (`rev1`, before correction) | `node 1` (`101 ms`, `current`, citation to `rev1`) | `node 1` (`applicability: "current"`, `superseded_by: []`) | `node 1` (`101 ms`, `current`) | `0` |
| Corrected revision (`rev2`, after correction) | `node 2` (`107 ms`, `current`, citation to `rev2`) | `node 1` (`applicability: "historical_superseded"`, `is_superseded: true`, `superseded_by: [2]`) | `node 2` (`107 ms`, `current`, `superseded_from_node_ids: [1]`) | `0` |
| Corrected revision + older derived summary (`node 3`, `101 ms`, `derived_inference`) | `node 2` (`107 ms`, `source_backed`; derived summary never overrides current fact) | `node 1` (`historical_superseded`) | `node 2` (`107 ms`, `current`) | `0` |
| Access to correction `node 2` revoked (`max_sensitivity = 1`, `node 2` sensitivity `2`) | `node 1` (`101 ms`, `applicability_uncertain: true`, `current_applicability: "uncertain"`, `superseded_by: []`, reason `"restricted_or_revoked_supersessor"`) | `node 1` (`applicability: "uncertain"`, `applicability_uncertain: true`, `superseded_by: []`) | `status: "uncertain"`, `uncertainty: "high"`, reason `"restricted_or_revoked_successor"` | `0` |

**First point of divergence recorded before adjustment:** In `origin/main` (`f84d7b7`), raw `recall` `matches[0]` emitted `node 1` (`101 ms`) without `applicability`, `is_superseded`, or `superseded_by`, `context-pack`'s `-30` supersession penalty could be outscored by extra metadata/tokens on `node 1` or an older derived summary, and revoked same-scope supersessors left `node 1` unlabeled as `"current"`. Preserving `#230` scoring while adding read-time applicability labels on `recall`, active-before-superseded / source-before-derived presentation ordering in `build_scoped_context_pack`, and scope-safe `restricted_or_revoked_supersessor` uncertainty closed all three gaps without cross-project leakage.

---

## 8. Three-Fact Reliance Recovery & Non-Transferable Proof Credit

Verified in `handoff_170_reliance_recovery_explicit_vs_citation_and_non_transferable_credit` on a fresh `git clone` with zero prior session across Embedded, CLI, and Native MCP at `max_items = 1`:
- **Three independently checkable facts strictly separated (`facts_strictly_separated: true`):**
  1. `(a) delivered_facts`: binds `(store, pinned_revision, node_id, record_sha256, selection_digest)` with `proves_reliance: false`, `proves_truth: false`, `grants_authority: false`.
  2. `(b) decision_requirements`: derives `explicit_dependency` (`D1 = node 10`, `depends_on -> 1`), `advisory_citation` (`D2 = node 11`, `informed_by -> 1`, `triggers_review: false`), and `unknown` (`D3 = node 12`, `unknown_stays_unknown: true`, `inferred_from_delivery: false`) strictly from explicit typed edges.
  3. `(c) verification_status`: enforces `credit_transferable: false` against exact `(store, revision, node_id, record_sha256)`. A passing check on `rev2` (`chk-rev2-pass`) returns `applies_to_inspected_revision: false`, `credit_granted: false`, `mismatch_reasons: ["revision_mismatch"]` when replaying `rev1`; a passing check from a second store reusing `node_id: 2` fails with `store_mismatch`.
- **Post-correction review recovery (`rev1 -> rev2`):** Fresh client identifies **exactly 1** review candidate (`D1 = node 10`), tracing original premise (`101 ms` @ `rev1`) + current disposition (`superseded`, `superseded_by: [2]`, `107 ms`), leaving `D2` in `unchanged_citation_decisions` (`requires_review: false`) and `D3` in `unknown_reliance_decisions`, with `decision_reversed: false` and `authority_changed: false`. Under revoked evidence, `0` restricted bytes leak and `D1` reports `current_disposition: "uncertain_revoked_evidence"`, `evidence_revoked: true`, `superseded_by: []`.

---

## 9. `DerivationKind::Unknown`, Dead-Session Experiential Cycle & Outcome-Informed Handoff (`#170` Comments 6–8)

Verified in `handoff_170_unknown_derivation_dead_session_and_outcome_informed_handoff`:
- **`DerivationKind::Unknown` negative control:** Records with `derivation_kind: "unknown"` (explicitly omitted bit and built-in `neutral` intake profile) report `record_role: "unknown_derivation"` in both `build_context_pack`/`build_scoped_context_pack` and `evaluate_view` (never `"source_backed"`, `"source_or_user_record"`, or `"derived_inference"`).
- **Combined dead-session cross-client cycle:** Session A captures scoped observations, decisions, and counterexamples (`CaptureMode::ReferenceOnly`, URL credentials stripped, zero raw transcript) plus an unaccepted `provisional-draft` branch, then physically destroys its workspace and transcript directory (containing `DEAD_SESSION_TRANSCRIPT_CANARY_170`). Cold Session B enforces `PENDING_OR_UNACCEPTED_REVISION` against `provisional-draft`, recovers accepted `context-pack` + `assertions` (`authority_to_act: false`, `0` canary bytes), writes linked `Supersedes` + `#171` single-assertion `Withdraws` corrections, and verifies via `ground-draft` (`rewrote_draft: false`, `advisory_only: true`).
- **Outcome-informed handoff comparison:** Distinguishes failure occurrence (`10`), failure family (`11`), proposed explanation (`12`), failed attempted remedy (`13`, preserved in history), conditional verified remedy (`14`, `kernel < 6.6`), unresolved obligation (`15`), and later applicability correction (`16`, `kernel >= 6.6 / cgroup v2`): bounded `context-pack` returns corrected remedy `node 16` at rank 1 (`4079 B / 1020 tok`, `0` missed obligations, failed attempt `13` preserved in history) vs full raw payload query (`683 B / 171 tok` unfiltered payloads without applicability/supersession disposition).

---

## 10. Reproducible 4-Arm Handoff Comparison & Runbook-Projection Parity

Measured in `handoff_170_walkthrough_investigation_and_4arm_qualification_comparison` over a frozen 28-sprint synthetic corpus (`N = 5` tasks, equal source and budgets, explicitly including `T5_subtle_cross_cutting_full_replay_wins` where tight page-1 truncation drops cross-cutting clue `106` and `next_cursor` deterministically recovers it):

| Arm | Tasks | Avg Serialized Bytes | Avg Est. Tokens (`B/4`) | First-Pass Correct | Stale Claims | Omitted Conflicts | Unauthorized Disclosures |
| --- | ---: | ---: | ---: | :---: | ---: | ---: | ---: |
| `full_replay` | `5` | `6142` | `1536` | `5/5` (**wins `T5`**) | `3` | `0` | `0` |
| `markdown_handoff` | `5` | `160` | `40` | `1/5` | `3` | `1` | `0` |
| `bounded_recall` (`context-pack`) | `5` | `3713` (`-39.5%`) | `928` | `4/5` (`5/5` w/ `next_cursor`) | `0` | `0` | `0` |
| `walkthrough_assisted` (`NodeKind::Reference`) | `5` | `3752` (`-38.9%`) | `938` | `4/5` | `0` | `0` | `0` |

- **Runbook-replay vs scoped projection (Embedded + CLI + Native MCP bit-identical `selection_digest`):** `6142 B -> 2731 B` (`-55.5%`), `authority_to_act: false`, `0` restricted or different-owner leaks.
- **Portable Walkthrough & Investigation Durable References (`NodeKind::Reference = 6`, zero new record kind, zero Darkmatter dependency, zero GUI):** Verified `current`, `corrected`, `withdrawn`, `unavailable`, and `expired` statuses (`canonical_knowledge: false`, `grants_access: false`, `requires_gui: false`, `raw_telemetry_copied: false`, `restricted_links_omitted: true` with `0` leaked target IDs) plus `as_of` captured vs current investigation findings across Embedded, CLI, and Native MCP.
- **Residual Limitations (Explicitly Disclosed):** Query-time filtering provides scope discipline only (not confidentiality against readers with direct full Git repository access; isolate stores for confidentiality). All measurements are deterministic offline synthetic-corpus fixtures (`llm_invoked == false`); multi-harness live human/agent dogfooding over external long-lived repositories remains outside offline CI.
