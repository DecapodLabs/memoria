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
- Preserve scope, units, dates and negation. Split compound claims into linked datagrams and retain authorized evidence separately (#44).
- In the u32 descriptor, bits 0–15 hold weights, 16–29 classify the node and 30–31 track maintenance. P0 is immediate, P1 normal and P2 deferred (#45).
- Resolve names and aliases to stable numeric label IDs. Pin the Git revision when reproducing a lookup (#38).
- **Explicit truth and dispute resolution (#82)**: `src/retrieval.rs` (`TruthIndex::resolve_claim`, `evidence_query`, `resurface_context`) resolves explicit `supersedes`/`corrects` chains (bounded to 16 hops / 64 visited nodes, cycle-safe) and active `contradicts`/`disputes` edges plus `MaintenanceState`/`Attention` at the requested revision before final answer selection. Ranking relevance (`relevance_score`) remains distinct from factual certainty (`factual_status`: `current`, `disputed`, `uncertain_chain`); active disputes surface both conflicting claims even at `limit=1` (`status="disputed"`), broken/cyclic chains report `status="uncertain"`, and raw historical search remains available at pinned revisions. Never infer corrections from recency or lexical rank alone.
- **Serialized context budget accounting (#86)**: `src/retrieval.rs::resurface_context` applies one deterministic offline estimator (`ceil(utf8_bytes / 4)` over compact serialized JSON, distinguished from model-specific tokenizers via `budget_estimator` and `estimator_note`) across both the fixed response envelope (`envelope_tokens`) and complete selected item objects (including `source`, `time`, `reasons`, `revision`, escaped characters, and multilingual UTF-8). Whole evidence and citations are preserved without truncation; oversized candidates are skipped deterministically so smaller eligible candidates still fit, and empty results report a machine-readable `empty_reason`.
- **Evidence freshness vs note age (#85 design investigation)**: Empirical comparison (`tests/retrieval.rs::issue_85_freshness_design_investigation_age_vs_evidence_change`) demonstrates that age-only classification produces false alarms on unchanged/relocated enduring artifacts and misses same-day edits to cited passages. `src/retrieval.rs::evaluate_evidence_freshness` ships a pure, read-only, offline evaluator separating `capture_time`, `last_observation_time`, `source_identity`, and `content_identity` (SHA-256) with zero canonical storage schema changes, zero background crawling, and zero read-path mutations: identical bytes at a new path report `unchanged_relocated`, edits outside a cited passage report `changed_outside_citation`, unavailable sources remain `unverified_missing`, and a changed document never by itself disproves a claim (`disproves_claim: false`).
- **Paraphrased recall & Elasticsearch-like temporal search (#71)**: `src/retrieval.rs::rank_search` extends `LocalHybrid` offline with deterministic suffix stemming (`stem_token`), stopword filtering, discounted concept-equivalence expansion (`0.65` weight), trigram cosine similarity, strict `time_from`/`time_to` temporal filtering, label/alias filtering, and bounded cycle-safe graph-evidence propagation (`include_graph_hops`, emitting `graph_path`). On the frozen 54-intent benchmark (`tests/retrieval.rs::bench71`, 18 held-out intents × 3 paraphrases), `LocalHybrid` achieves 1.000 literal control recall, 0.796 held-out Recall@5 (vs 0.000 literal, 0.667 lexical BM25), 0.637 MRR, 0.000 absent-query false-positive rate, and 1.000 temporal boundary accuracy with zero canonical storage overhead.
- **Offline Git-native occurrence lineage (#100)**: `src/lineage.rs::note_lineage` identifies each occurrence by `(repo, commit, logical_id, content_ref)` so reverted identical bytes (`A -> B -> A`) remain distinct occurrences (`recurs_prior_content: true`). It preserves concurrent merge parents without timestamp winners, distinguishes unresolved forks from explicit merge reconciliations, flags deletions and ID collisions, separates `claimed_attribution`, `commit_authorship`, and `verified_evidence` (`git_ancestry_confers_no_trust: true`), reports shallow clones and `trusted_checkpoint` divergence without making claims about omitted history when no checkpoint is supplied, and fails closed under `#83/#84` `max_sensitivity` with zero hidden content or identifiers.
- **Explicit dependencies vs citations & optional attachments (#101)**: `src/edges.rs::EdgeKind` distinguishes propagating explicit dependencies (`depends_on`/`requires`, `derived_from`) from non-propagating citations (`informed_by`/`cites`), supporting evidence (`supported_by`), unverified witness claims (`verified_by`), authoritative revisions (`supersedes`/`corrects`), disputes (`contradicts`/`disputes`), and preserved custom/legacy edge kinds. Optional edge provenance fields and node `attachments` remain strictly outside fixed 256-byte `Datagram` records; similarity never mutates the graph; `src/retrieval.rs::evidence_query_v2` returns permitted current disposition, revision paths, forks, contrary evidence, and missing context within `#86` budgets and `#83/#84` privacy.
- **Read-only reverse-dependency review (#102)**: `src/review.rs::review_dependencies` compares two explicit Git revisions (`from_rev`, `to_rev`), separating `explicit_correction`, `unresolved_dispute`, `changed_evidence`, `missing_evidence`, and non-invalidating `age_signals`. It follows declared dependencies (`depends_on`, `derived_from`) in reverse only — never propagating through citations, chronological proximity, topic overlap, or quarantined untrusted instructions — and enforces depth, visit, byte, disclosure, and pagination bounds with stable ordering, explicit `coverage.partial` reporting, and zero writes or decision reversals.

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

- State/schema/migration modules (0): none detected
<!-- decapod:codebase-contract:end -->

<!-- decapod:codebase-attestation:start -->

## Codebase Attestation

- Repository signal fingerprint: `4736612f9537c3f1b3337a4eed6acacbc0d653055946684a1e3b49f113f98cec`
- Significant implementation surfaces: `.github/` (3 files), `Cargo.lock/` (1 files), `Cargo.toml/` (1 files), `README.md/` (1 files), `docs/` (1 files), `src/` (19 files), `tests/` (22 files)
- Refreshed from the current codebase by `decapod rpc --op specs.refresh`
<!-- decapod:codebase-attestation:end -->
