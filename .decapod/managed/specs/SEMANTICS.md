# Semantics

## Knowledge datagrams

Each schema 2 datagram stores one assertion in at most 256 bytes. Its 16-byte header is followed by exactly the declared number of UTF-8 bytes. The stable node ID lives in the extensionless filename. The [Rust codec](../../../src/lib.rs) encodes each integer explicitly in little-endian order.

| Byte offset | Field | Encoding |
|---:|---|---|
| 0 | Metadata descriptor | u32 |
| 4 | Presence mask | u16 |
| 6 | Source ID | u32, zero if absent |
| 10 | Temporal context ID | u32, zero if absent |
| 14 | Schema version | u8, currently 2 |
| 15 | Payload length | u8, 1–240 |
| 16 | Assertion | UTF-8 without padding |

Preserve scope, units, dates, exceptions and negation. If one input contains several claims, write linked records. Keep authorized source evidence separately. When the meaning cannot fit, reject the capture or decompose it explicitly. Never silently truncate.

## Node metadata

The low 16 bits contain weights. The next 14 bits classify the node. The top two bits track maintenance state. Rows follow [#45](https://github.com/DecapodLabs/memoria/issues/45).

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

## State Machines

Attention belongs to the tracked graph independently of the packed descriptor. A missing attention entry means active. Explicit updates survive corrections. Dormant notes can resurface on a label match. Deferred notes also require the caller’s clock to reach the specified Unix second. Dismissal and resolution suppress resurfacing until another explicit update. The reader can always query old revisions. Age never deletes evidence. Stale and superseded assertions stay available for explicit lookup but do not trigger suggestions.

Capture creates a pending commit. Review determines whether it can be integrated. A correction preserves identity and creates a new revision. A distinct claim can supersede an earlier node through a typed edge. Maintenance state is descriptive and never deletes prior evidence.

## Invariants

- Presence bits 14 and 15 stay clear. An absent field carries zero bits. P0 is a known value when its presence bit is set.
- Compare weights by their logical values. Match classifications by equality. Confidence cannot establish truth and sensitivity cannot grant access.
- Reject malformed headers, blank text, invalid UTF-8, dangling IDs, reserved codes and trailing bytes. Refuse schema 1. Reclassify legacy assertions from evidence under review.
- Compare each optional field to the common base for three-way merges. Accept disjoint or identical updates. Report conflicting fields together. Labels and explicit relationships remain independent of the descriptor.

See [the wire contract](https://github.com/DecapodLabs/memoria/issues/44) and [golden byte tests](../../../tests/datagram.rs).

<!-- decapod:codebase-contract:start -->

## Codebase Contract Snapshot

- State/schema/migration modules (0): none detected
<!-- decapod:codebase-contract:end -->

<!-- decapod:codebase-attestation:start -->

## Codebase Attestation

- Repository signal fingerprint: `698247f2af4b48f3d0abd0819699637ffa378863348a4148785e56d129ed888d`
- Significant implementation surfaces: `.github/` (1 files), `Cargo.lock/` (1 files), `Cargo.toml/` (1 files), `README.md/` (1 files), `docs/` (1 files), `src/` (3 files), `tests/` (4 files)
- Refreshed from the current codebase by `decapod rpc --op specs.refresh`
<!-- decapod:codebase-attestation:end -->
