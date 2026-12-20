# Semantics

## Knowledge datagrams (#44 and #45)

Count from bit zero. Each optional dimension has one presence bit. Clear slots must contain zero. Presence bits 14 and 15 are reserved. Durability uses logical values 1–4 encoded as 0–3. Importance uses 1–3 and priority uses P0 immediate, P1 normal and P2 deferred. Other rows start at zero. Rows 8–13 are categorical.

| Presence | Field | Offset | Width | Values |
|---|---|---|---|---|
| 0 | importance | 0 | 2 | Minor, Useful, Essential |
| 1 | priority | 2 | 2 | P0, P1, P2 |
| 2 | relation_weight | 4 | 2 | Incidental, Related, ValuableReference, Foundational |
| 3 | relation_depth | 6 | 2 | SelfOnly, OneHop, TwoHops, ThreeHops |
| 4 | source_value | 8 | 2 | Incidental, Useful, Significant, Irreplaceable |
| 5 | confidence | 10 | 2 | Unsupported, Plausible, Strong, Verified |
| 6 | durability | 12 | 2 | Fleeting, ShortTerm, LongTerm, Enduring |
| 7 | sensitivity | 14 | 2 | PublicSafe, Internal, Confidential, Restricted |
| 8 | node_kind | 16 | 4 | Note, Fact, Idea, Question, Task, Event, Reference, Collection, Decision, Obligation, Instruction, Observation, Hypothesis, Preference, Goal, Principle |
| 9 | source_kind | 20 | 3 | Personal, Conversation, Document, Publication, Media, Observation, System, Other |
| 10 | knowledge_kind | 23 | 3 | Declarative, Procedural, Conceptual, Experiential, Relational, Causal, Conditional, Predictive |
| 11 | temporal_kind | 26 | 2 | Timeless, Historical, Current, Prospective |
| 12 | derivation_kind | 28 | 2 | Original, Extracted, Synthesized, Inferred |
| 13 | maintenance_state | 30 | 2 | Current, ReviewNeeded, Stale, Superseded |

Use little-endian descriptor u32 at byte 0, mask u16 at 4, source and temporal dictionary IDs u32 at 6 and 10 (zero means absent), version 2 at 14, byte length at 15, exact unpadded UTF-8 from 16. Reject v1, invalid references, blank text, surplus bytes and truncation. Reclassify legacy nodes from evidence under explicit review. No automatic reinterpretation. Keep IDs stable, merge optional values independently and reject divergent concurrent edits. Confidence and sensitivity confer no authority.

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

- Repository signal fingerprint: `ad455cf5c7ab912031e660e9609bedd59a8bb1b0009d8aadebb3fb4d93a713f5`
- Significant implementation surfaces: `.github/` (1 files), `Cargo.lock/` (1 files), `Cargo.toml/` (1 files), `README.md/` (1 files), `src/` (3 files), `tests/` (4 files)
- Refreshed from the current codebase by `decapod rpc --op specs.refresh`
<!-- decapod:codebase-attestation:end -->
