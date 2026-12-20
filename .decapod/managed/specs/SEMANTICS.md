# Semantics

## Node metadata v1 (#45)

Count from the least significant bit of a Rust `u64`. Bits 0–47 hold 21 knowledge weights. Bits 48–63 are the **metacognitive word**. Each row's mask is ((1u64 << width) - 1) << offset. The row number is the presence bit. Codes increase from left to right.

| Bit in presence | Dimension | Offset | Width | Codes | Meanings |
|---:|---|---:|---:|---|---|
| 0 | importance | 0 | 2 | 1–3 | Minor, Useful, Essential |
| 1 | priority | 2 | 2 | 0–2 | P0, P1, P2 |
| 2 | relation_weight | 4 | 3 | 0–5 | Incidental, Mention, Reference, Recurring, Central, Anchor |
| 3 | relation_depth | 7 | 2 | 0–3 | SelfOnly, OneHop, TwoHops, ThreeHops |
| 4 | source_value | 9 | 3 | 0–5 | Negligible, Minor, Useful, Significant, Precious, Irreplaceable |
| 5 | source_reliability | 12 | 3 | 0–5 | Untrusted, Dubious, Weak, Plausible, Reliable, Authoritative |
| 6 | confidence | 15 | 3 | 0–5 | Unsupported, Speculative, Weak, Plausible, Strong, Verified |
| 7 | specificity | 18 | 2 | 0–3 | General, Topical, Focused, Exact |
| 8 | completeness | 20 | 2 | 0–3 | Fragment, Partial, Substantial, Complete |
| 9 | durability | 22 | 2 | 0–3 | Fleeting, ShortTerm, LongTerm, Enduring |
| 10 | novelty | 24 | 2 | 0–2 | Familiar, Incremental, New |
| 11 | actionability | 26 | 2 | 0–3 | Informational, Possible, Planned, Ready |
| 12 | sensitivity | 28 | 2 | 0–3 | Public, Internal, Confidential, Restricted |
| 13 | replaceability | 30 | 2 | 0–2 | Unique, Recoverable, Replaceable |
| 14 | complexity | 32 | 2 | 0–3 | Simple, Composite, Complex, Intricate |
| 15 | dependency | 34 | 2 | 0–3 | Independent, Optional, Required, Critical |
| 16 | influence | 36 | 3 | 0–5 | Negligible, Individual, Group, Project, Organization, Broad |
| 17 | applicability | 39 | 2 | 0–3 | Narrow, Local, General, Universal |
| 18 | maturity | 41 | 2 | 0–3 | Draft, Emerging, Established, Proven |
| 19 | controversy | 43 | 2 | 0–3 | Consensus, Debated, Disputed, Polarized |
| 20 | resurfacing_value | 45 | 3 | 0–5 | Negligible, Low, Occasional, Useful, High, Essential |
| 21 | processing_state | 48 | 2 | 0–3 | Raw, Catalogued, Enriched, Reconciled |
| 22 | epistemic_state | 50 | 2 | 0–3 | Observed, Reported, Inferred, Corroborated |
| 23 | retrieval_role | 52 | 2 | 0–3 | Standalone, Supporting, Contextual, Foundational |
| 24 | maintenance_state | 54 | 2 | 0–3 | Current, ReviewNeeded, Stale, Superseded |
| 25 | conflict_state | 56 | 2 | 0–3 | NoneKnown, Suspected, Detected, Resolved |
| 26 | resolution_state | 58 | 2 | 0–3 | Unresolved, Partial, Resolved, Reopened |
| 27 | context_state | 60 | 2 | 0–3 | Isolated, Linked, Contextualized, Integrated |
| 28 | attention_state | 62 | 2 | 0–3 | Dormant, Available, Active, Pinned |

Importance includes utility, source value includes sentimental value, durability increases as volatility falls and confidence increases as verification need falls. P0 means critical/immediate, P1 normal and P2 deferred. Relation depth is a hop budget. Relation weight describes the node's referential value. Source reliability concerns the source, confidence concerns the assertion. Operational states are categorical. No weight or state grants access or constitutes evidence.

Use a separate version byte (1) and a u32 presence map with bits 29–31 clear. Absent slots must contain zero. Reject unsupported versions, reserved codes and noncanonical encodings. The Rust exchange record is 13 bytes in version, presence, payload order with little-endian integers. This decision does not fix the graph database format. Preserve immutable evidence and assignment provenance independently.

Compare known values explicitly, including literal zero. Test absence separately. Combine predicates with AND and OR, filter only the selected revision, and keep labels, edges and ranking policies independent. Three-way merge compares each optional field against its base. Accept disjoint or identical edits, report conflicting fields atomically and retry on a moved Git base. Never merge packed values by bitwise OR.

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
| Identify a project-specific invariant | | | |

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
- Business rule 1:
- Business rule 2:
- Business rule 3:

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
- Ordering and conflict resolution:
- Snapshot/checkpoint policy:
- Proof that replay is equivalent to the original outcome:

## Backward-Compatibility Semantics
- Legacy states accepted:
- Legacy states rewritten:
- States that require a migration:
- Agent instruction emitted before a breaking transition:
- Rollback behavior if migration or replay fails:

## Language Note
- Primary language inferred: markdown

<!-- decapod:codebase-contract:start -->

## Codebase Contract Snapshot

- State/schema/migration modules (0): none detected
<!-- decapod:codebase-contract:end -->

<!-- decapod:codebase-attestation:start -->

## Codebase Attestation

- Repository signal fingerprint: `d42b60afad486dada3fcd4d6ebf5deffb195c54e3bceeb48b6c62a949b2ebca2`
- Significant implementation surfaces: `.github/` (1 files), `Cargo.lock/` (1 files), `Cargo.toml/` (1 files), `README.md/` (1 files), `src/` (1 files), `tests/` (2 files)
- Refreshed from the current codebase by `decapod rpc --op specs.refresh`
<!-- decapod:codebase-attestation:end -->
