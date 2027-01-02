# Semantics

## Project Purpose
Git-native, agent-curated private second brain: capture, catalogue, retrieve, correct, resurface, snapshot and recover personal knowledge in a repository you own, governed by Decapod

## Authoring Scope and Evidence
Project: Memoria. This is an initial authoring scaffold, not an implementation attestation.

Describe the configured project from purpose to architecture to implementation depth. Start with the whole product: its users, problem, outcomes, and boundaries; then explain the system and its components, interfaces, state, operations, security, and proof. Ground factual prose in the repository's config, README/product documentation, source paths and symbols, contracts, and tests. Distinguish implemented behavior, intended behavior, assumptions, and unresolved gaps. A narrow task changes the relevant part of this whole-project account; it must not replace project-wide identity with the latest task, release workflow, or tooling. Record task-specific scope and evidence in the current change's governance record. Templates and declared capabilities are authoring/proof obligations, not evidence that a runtime guarantee exists. Preserve authored prose during generated refreshes. If configured metadata and explicit project-level sections are absent, leave project identity unknown and ask for or author grounded context rather than promoting an arbitrary legacy/task line.

Use the seeded context below as a starting point to verify against repository sources. Replace example diagrams, suggested controls, targets, tables, and blank fields with source-grounded prose; mark non-applicable topics with a reason. Do not adopt a store, queue, server, CI provider, replay guarantee, or service level merely because it appears in a template.

## State Machines
Describe the project's actual entities, states, transitions, and externally
observable behavior. Cite implementation symbols and tests; do not substitute
the agent's task lifecycle for the product's state model.

## Invariants
| Invariant | Scope | Implementation Source | Proof or Gap |
|---|---|---|---|
| Schema 2 has a 16-byte little-endian header and 1–240 UTF-8 payload bytes | `note-data/<id>` | `src/lib.rs` stores a u32 descriptor, u16 presence mask, u32 source and time IDs, u8 version and u8 length | `tests/datagram.rs` |
| The mask distinguishes unknown values from zero across 14 dimensions | Node metadata | `src/lib.rs` reserves mask bits 14–15 and rejects nonzero absent fields | `tests/metadata.rs` |

## Event Sourcing Schema
Only applicable if the repository actually implements event sourcing. Otherwise
record that it is not applicable; this example is not a replay guarantee.
| Field | Type | Description |
|---|---|---|
| event_id | string | globally unique event id |
| aggregate_id | string | entity/workflow id |
| event_type | string | semantic transition |
| payload | object | transition data |
| recorded_at | timestamp | append time |

## Replay Semantics
- Replay order:
- Conflict resolution:
- Snapshot cadence:
- Determinism proof strategy:

## Error Code Semantics
- Namespace:
- Stable compatibility window:
- Mapping to retry/degrade behavior:

## Domain Rules
- **Context-preserving composition, atomic envelopes, correlated portfolios & stage-bound lifecycle (`#339`, `#341`–`#351`, `#354`, `#355`):**
  - **Evidential context vs classification & authorization:** `ContextScope` (`Unknown`, `Empty`, `Explicit(ContextWorldSet)`, opt-in `Universal`) over a pinned `(schema_id, schema_version)` is strictly orthogonal to `#186`'s 14 classification dimensions and `#199` authorization. `Unknown` never widens to universal; correlated multi-axis sets are never marginalized unless proven rectangular (`ContextSchema::is_rectangular`); transitive required dependencies narrow effective scope monotonically (`S(r) = C(r) ∩ ⋂_{d ∈ D(r)} S(d)`).
  - **Atomic admission vs independent lifetime (`#341`, `#343`):** A `ContributionEnvelope` is admitted into `A(L)` all-or-none iff it is structurally valid, non-equivocating (by both `op_id` and `record_id`), and closed over external prerequisites (cross-envelope cycles remain blocked even when record dependencies are acyclic). Late withdrawal invalidates the target and transitive dependents while preserving historical admission, independent siblings (unless explicit `joint_lifetime_group` is declared), and surviving alternative proof clauses.
  - **Correlated proof portfolios & context-local disagreement (`#355`):** DNF OR-of-AND `ProofPortfolio` clauses retain exact role bindings and declaring writer/record attribution without collapsing to role marginals. Explicit positive/contrary assertions over a comparable `claim_key` partition finite universe `U` into disjoint `positive_only`, `contrary_only`, `joint_conflict`, and `neither` (`neither_is_not_falsity: true`, `proves_truth: false`), supporting optional skeptical projection without global suppression or conflict-ignoring.
  - **Stage-bound receipts, conditional authority & optional read floors (`#348`, `#349`, `#350`, `#351`):** `OperationStage` distinguishes `LocallyDurable`, `RemoteWriterPublished`, `AcceptedFrontierIncluded`, `BlockedPendingPrerequisite`, `RejectedConflict`, `EquivocationQuarantined`, and `Indeterminate` only after independent readback. Independent observation appends commute across disjoint writer lanes without a global lock; conditional mutations (`expected_accepted_oid`, `expected_active_target`, `exclusive_invariant_key`) validate atomically at acceptance without rebasing stale predicates. Optional `SessionFrontierFloor` enforces monotonic historical accepted coverage independently of non-monotone current applicability and fails closed on revoked authorization, store/epoch mismatch, or unaccepted subfrontiers.
- Preserve scope, units, dates and negation. Split compound claims into linked datagrams and retain authorized evidence separately (#44).
- In the u32 descriptor, bits 0–15 hold weights, 16–29 classify the node and 30–31 track maintenance. P0 is immediate, P1 normal and P2 deferred (#45).
- Resolve names and aliases to stable numeric label IDs. Pin the Git revision when reproducing a lookup (#38).
- **Explicit truth, Glacier continuity, multilingual tokenization & dispute resolution (#82, #138, #168, #172):** `crates/memoria-core/src/retrieval.rs` (`TruthIndex::resolve_claim`, `evidence_query`, `evidence_query_v2`, `resurface_context`, exact Gregorian `parse_timestamp_str`, Unicode case-folding + CJK 2-char bigram `tokenize`) and `crates/memoria-core/src/epistemic.rs` (`discover_semantic_contradictions`, `list_disputes`, `get_dispute`, `compute_correction_advisories`) resolve explicit `supersedes`/`corrects` chains (bounded to 16 hops / 64 visited nodes, cycle-safe), withdrawals (`withdraws`), active `contradicts`/`disputes` edges, branching concurrent supersessions, unlinked semantic contradictions (with inverted-index boilerplate pruning for 4,100+ Glacier corpora), Decapod-verified `resolves` receipts (`KernelResolutionReceipt`, preserved across Glacier `.adj` rollover), `partial_exception` refinements, and `reopens` transitions at the requested revision before final answer selection. Semantic discovery separates `GenuineDisagreement` from `TemporalDifference`, `ScopeDifference`, `PartialException`, and `ContextualDifference`; `DisputeView` transitions deterministically across `open`, `open_unlinked_semantic`, `unresolved_contradictory_authorities`, `resolved`, `resolved_with_partial_exception`, and `reopened` while preserving original competing assertions and historical snapshot replay across flat and Glacier revisions. Dependency-aware correction advisories traverse only `DependsOn | DerivedFrom`, deduplicate diamond paths and duplicate/out-of-order deliveries, keep non-propagating citations (`InformedBy`, `SupportedBy`, `VerifiedBy`) separate, distinguish `nomenclature_only_no_invalidation` from `substantive_correction`, and never auto-invalidate dependents or mutate Decapod authority. `src/sync.rs` and `glacier_cli.rs` perform deterministic 3-way `bitemporal` and tombstone merge across concurrent branches. Ranking relevance (`relevance_score`) remains distinct from factual certainty (`factual_status`: `current`, `disputed`, `uncertain_chain`); active disputes surface competing claims even at `limit=1` (`continuation_available: true`), and raw historical search remains available at pinned revisions. Never infer corrections from recency, popularity, signer identity, or lexical rank alone.
- **Serialized context budget accounting (#86)**: `src/retrieval.rs::resurface_context` applies one deterministic offline estimator (`ceil(utf8_bytes / 4)` over compact serialized JSON, distinguished from model-specific tokenizers via `budget_estimator` and `estimator_note`) across both the fixed response envelope (`envelope_tokens`) and complete selected item objects (including `source`, `time`, `reasons`, `revision`, escaped characters, and multilingual UTF-8). Whole evidence and citations are preserved without truncation; oversized candidates are skipped deterministically so smaller eligible candidates still fit, and empty results report a machine-readable `empty_reason`.
- **Evidence freshness vs note age (#85 design investigation)**: Empirical comparison (`tests/retrieval.rs::issue_85_freshness_design_investigation_age_vs_evidence_change`) demonstrates that age-only classification produces false alarms on unchanged/relocated enduring artifacts and misses same-day edits to cited passages. `src/retrieval.rs::evaluate_evidence_freshness` ships a pure, read-only, offline evaluator separating `capture_time`, `last_observation_time`, `source_identity`, and `content_identity` (SHA-256) with zero canonical storage schema changes, zero background crawling, and zero read-path mutations: identical bytes at a new path report `unchanged_relocated`, edits outside a cited passage report `changed_outside_citation`, unavailable sources remain `unverified_missing`, and a changed document never by itself disproves a claim (`disproves_claim: false`).
- **Paraphrased recall & Elasticsearch-like temporal search (#71)**: `src/retrieval.rs::rank_search` extends `LocalHybrid` offline with deterministic suffix stemming (`stem_token`), stopword filtering, discounted concept-equivalence expansion (`0.65` weight), trigram cosine similarity, strict `time_from`/`time_to` temporal filtering, label/alias filtering, and bounded cycle-safe graph-evidence propagation (`include_graph_hops`, emitting `graph_path`). On the frozen 54-intent benchmark (`tests/retrieval.rs::bench71`, 18 held-out intents × 3 paraphrases), `LocalHybrid` achieves 1.000 literal control recall, 0.796 held-out Recall@5 (vs 0.000 literal, 0.667 lexical BM25), 0.637 MRR, 0.000 absent-query false-positive rate, and 1.000 temporal boundary accuracy with zero canonical storage overhead.
- **Inter-Bot Communications (IBC) delivery, thread, alias & cursor semantics (#169)**: `crates/memoria-core/src/ibc.rs` and `src/ops.rs::{ibc_send, ibc_reply, ibc_ack, ibc_inbox, ibc_thread, ibc_cursor_get, ibc_cursor_set}` partition directed messages (`record_class: "directed_message"`, `durable_knowledge: false`) from durable knowledge on the same Git-native graph. Message delivery states strictly separate `unread`, `read` (observed in one reader's local `.git/memoria-ibc/cursors/<sha256(reader_id)>.json` only — never an acknowledgment or work claim), `acknowledged` (durable exact-revision `acknowledges` edge pinned to `(target_node_id, target_revision, target_record_sha256)`), `answered` (durable exact-revision `answers` edge), and `withdrawn`. When a message is superseded by a correction, prior acknowledgments remain bound to the superseded revision under `stale_acknowledgments` (`settles_current_revision: false`) while the newer revision remains `awaiting_ack`, and stale replies remain attached to the original thread with `stale_target: true`. Temporal scoped aliases resolve at message creation time (`t_msg`) and query time (`as_of`) so renamed entities retain thread continuity while reassigned handles never inherit prior holders' messages and ambiguous aliases abstain (`abstained_ambiguous_recipient`). Directed messages and proposed branch claims never mutate owner preferences (`PREFERENCE_PROMOTION_UNAUTHORIZED`), never grant execution authority (`grants_authority: false`), and never establish exclusive ownership (`establishes_ownership: false`).

## Idempotency Contracts
| Operation | Idempotency Key | Duplicate Behavior |
|---|---|---|
| Actual operation and source | Declared key, if any | Observed duplicate behavior and proof |

## Transition Contract
| Current State | Trigger | Preconditions | State Mutation | Emitted Evidence | Next State |
|---|---|---|---|---|---|
| | | | | | |

## Invariant Violation Response
- Which invariant is checked before mutation?
- Which invariant is checked after persistence?
- Is the failed operation retried, rejected, compensated, or escalated?
- What evidence distinguishes a rejected operation from an incomplete one?
- Which state remains canonical if derived state disagrees?

## Determinism and Replay Boundary
- Inputs included in a replay:
- Inputs deliberately excluded (wall clock, randomness, external state):
- Ordering and conflict resolution in `src/lib.rs` use three-way comparison per optional field. Identical or disjoint edits merge. Divergent changes to the same field return a conflict, including clear versus set.
- Snapshot/checkpoint policy:
- Proof that replay is equivalent to the original outcome:

## Backward-Compatibility Semantics
- Legacy states accepted:
- Legacy states rewritten:
- States that require a migration:
- Agent instruction emitted before a breaking transition:
- Rollback behavior if migration or replay fails:

## Language Note
- Primary language inferred: Rust

<!-- decapod:codebase-contract:start -->

## Codebase Contract Snapshot

- State/schema/migration modules (3): `crates/memoria-core/src/decapod_state.rs`, `crates/memoria-core/src/schema.rs`, `crates/memoria-core/tests/object_store_and_state_machine.rs`
<!-- decapod:codebase-contract:end -->

<!-- decapod:codebase-attestation:start -->

## Codebase Attestation

- Repository signal fingerprint: `309d502ee4d22643339a43b211d929d4a92bbec495901a3e997e0cb2c04c55b5`
- Significant implementation surfaces: `.github/` (7 files), `Cargo.lock/` (1 files), `Cargo.toml/` (1 files), `README.md/` (1 files), `crates/` (71 files), `docs/` (1 files), `packaging/` (8 files), `platforms/` (3 files), `src/` (13 files), `tests/` (78 files)
- Refreshed from the current codebase by `decapod rpc --op specs.refresh`
<!-- decapod:codebase-attestation:end -->
