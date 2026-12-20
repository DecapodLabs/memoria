# Node metadata

Target descriptor contract: [issue #45](https://github.com/DecapodLabs/memoria/issues/45). This supersedes the experimental 64-bit layout; release qualification is pending.

A little-endian u32 encodes 14 integer dimensions: 16 weighting bits, 14 classification bits and two maintenance bits. A separate u16 presence mask distinguishes absent values from known zero. Classification values are enum discriminants, not ordinal scores.

| Presence bit | Dimension | Bit offset | Width | Values / code meanings |
|---:|---|---:|---:|---|
| 0 | importance | 0 | 2 | 1–3: Minor, Useful, Essential (0 reserved when present) |
| 1 | priority | 2 | 2 | 0–2: P0 Critical/immediate, P1 Normal, P2 Deferred (3 reserved) |
| 2 | relation_weight | 4 | 2 | 0–3: Incidental, Related, Valuable reference, Foundational |
| 3 | relation_depth | 6 | 2 | 0–3: Self only, one, two, three graph hops |
| 4 | source_value | 8 | 2 | 0–3: Incidental, Useful, Significant, Irreplaceable |
| 5 | confidence | 10 | 2 | 0–3: Unsupported, Plausible, Strong, Verified |
| 6 | durability | 12 | 2 | logical 1–4: Fleeting, Short-term, Long-term, Enduring; packed code = value minus 1 |
| 7 | sensitivity | 14 | 2 | 0–3: Public-safe, Internal, Confidential, Restricted |
| 8 | node_kind | 16 | 4 | Note, Fact, Idea, Question, Task, Event, Reference, Collection, Decision, Obligation, Instruction, Observation, Hypothesis, Preference, Goal, Principle |
| 9 | source_kind | 20 | 3 | Personal, Conversation, Document, Publication, Media, Observation, System, Other |
| 10 | knowledge_kind | 23 | 3 | Declarative, Procedural, Conceptual, Experiential, Relational, Causal, Conditional, Predictive |
| 11 | temporal_kind | 26 | 2 | Timeless, Historical, Current, Prospective |
| 12 | derivation_kind | 28 | 2 | Original, Extracted, Synthesized, Inferred |
| 13 | maintenance_state | 30 | 2 | Current, ReviewNeeded, Stale, Superseded |

Presence bits 14–15 must be zero. Unknown fields have a clear presence bit and a zero slot; known zero is valid for dimensions that define it. The schema version is external to the descriptor. Classification codes follow their listed order starting at zero.

Support equality, ordinal ranges, absence predicates, arbitrary conjunctions/disjunctions and contextual ranking; P0 precedes P1 and P2. Do not infer significance from categorical code magnitude or truth from confidence. Sensitivity metadata does not constitute access control.

Three-way merge operates on decoded optional values, accepting identical or disjoint changes and rejecting divergent edits to the same field. Never combine packed words with bitwise OR. Semantic tags remain separate numeric label IDs.
