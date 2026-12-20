# Architecture

## Project Purpose
Git-native, agent-curated private second brain: capture, catalogue, retrieve, correct, resurface, snapshot and recover personal knowledge in a repository you own, governed by Decapod

## Authoring Scope and Evidence
Project: Memoria. This is an initial authoring scaffold, not an implementation attestation.

Describe the configured project from purpose to architecture to implementation depth. Start with the whole product: its users, problem, outcomes, and boundaries; then explain the system and its components, interfaces, state, operations, security, and proof. Ground factual prose in the repository's config, README/product documentation, source paths and symbols, contracts, and tests. Distinguish implemented behavior, intended behavior, assumptions, and unresolved gaps. A narrow task changes the relevant part of this whole-project account; it must not replace project-wide identity with the latest task, release workflow, or tooling. Record task-specific scope and evidence in the current change's governance record. Templates and declared capabilities are authoring/proof obligations, not evidence that a runtime guarantee exists. Preserve authored prose during generated refreshes. If configured metadata and explicit project-level sections are absent, leave project identity unknown and ask for or author grounded context rather than promoting an arbitrary legacy/task line.

Use the seeded context below as a starting point to verify against repository sources. Replace example diagrams, suggested controls, targets, tables, and blank fields with source-grounded prose; mark non-applicable topics with a reason. Do not adopt a store, queue, server, CI provider, replay guarantee, or service level merely because it appears in a template.

## Direction
Repository-native files plus natural-language agent operation on existing Decapod primitives; no daemon, cloud, embeddings, connectors or custom binary in the MVP

## System Overview
Explain how Memoria's main components fulfill the project purpose above.
Start at the whole-system boundary, then trace the primary workflows down to
implementation paths and symbols. Explain why the boundaries exist and which
tradeoffs or limitations they create. Link to evidence for each factual claim.

## Current Facts
- Runtime/languages: markdown
- Detected surfaces/framework hints: to be confirmed
- Product type: application

## Architecture Map
Document the actual component boundaries and source paths in this repository.
Do not infer a directory layout from the project's language or product type.

## Data Flows
Trace real inputs through the owning components to observable outcomes.
Name each source path or symbol, state owner if any, and failure boundary;
distinguish verified behavior from proposed changes and unresolved questions.

## Strongest Existing Primitives
- Define the strongest existing primitives in the codebase (e.g., helper utilities, base controllers, data access layers).

## Topology
Illustrative shape only; replace with the observed whole-project topology.
```text
Actor / Input -> Project Entrypoint -> Component Boundary -> Observable Outcome
```

## Store Boundaries
Describe state ownership and consistency only where supported by source evidence;
if the project has no persistent store, say so and identify the relevant sources.

## Happy Path Sequence
Illustrative shape only; replace with a source-grounded end-to-end workflow.
```text
Actor -> Project: Input (confirm contract)
Project -> Actor: Outcome (confirm behavior)
```

## Error Path
Trace an actual failure from its origin to the caller-visible result and recovery.
Do not assume database transactions, automatic retries, or side-effect rollback.

## Execution Path
- Ingress parse + validation:
- Policy/interlock checks:
- Core execution + persistence:
- Verification and artifact emission:

## Concurrency and Runtime Model
- Execution model:
- Isolation boundaries:
- Backpressure strategy:
- Shared state synchronization:

## Deployment Topology
- Runtime units:
- Region/zone model:
- Rollout strategy (blue/green/canary):
- Rollback trigger and blast-radius scope:

## Data and Contracts
- Inbound contracts (CLI/API/events):
- Outbound dependencies (datastores/queues/external APIs):
- Data ownership boundaries:
- Schema evolution + migration policy:

## Component Responsibility Matrix
| Component/Path | Responsibility | Owns State | Calls | Must Not Do | Failure Boundary |
|---|---|---|---|---|---|
| Entrypoint | Parse, authenticate, and normalize input | Request context | Core boundary | Apply domain mutations directly | Typed input error |
| Core/domain | Enforce invariants and execute the workflow | Domain state | Interfaces and stores | Bypass policy or validation | Transaction/error result |
| Persistence adapter | Commit and retrieve canonical state | Store representation | Database/queue | Become a second source of truth | Retryable storage error |
| Verification | Produce evidence for promotion | Proof artifacts | Test/runtime surfaces | Declare success without checks | Failed/unsupported proof |

## State and Data Lifecycle
| Data/Artifact | Created By | Source of Truth | Retention | Consistency | Recovery |
|---|---|---|---|---|---|
| User/domain state | | | | | |
| Derived/read state | | | | | |
| Audit/provenance evidence | | | | | |
| Temporary execution state | | | | | |

## Failure Containment
- For each boundary, describe what can fail and which side effects remain.
- Cite the code and tests for rejection, retry, rollback, or compensation claims.
- Record unsupported guarantees and unresolved recovery gaps explicitly.
- Distinguish product runtime failures from delivery/proof failures in
  [VALIDATION.md](./VALIDATION.md).

## Change Propagation Checklist
- [ ] Component ownership remains singular and explicit.
- [ ] Inbound/outbound calls and data flow are still represented.
- [ ] New state has an owner, lifecycle, and migration path.
- [ ] Failure containment and rollback behavior were re-evaluated.
- [ ] Architecture and interface diagrams still describe the implementation.

## ADR Register
| ADR | Title | Status | Rationale | Date |
|---|---|---|---|---|
| ADR-001 | Initial topology choice | Proposed | Define first stable architecture | YYYY-MM-DD |

## Delivery Plan (first 3 slices)
- Slice 1 (ship first):
- Slice 2:
- Slice 3:

## Risks and Mitigations
| Risk | Likelihood | Impact | Mitigation |
|---|---|---|---|
| Contract drift across components | Medium | High | Spec + schema checks in CI |
| Runtime saturation under peak load | Medium | High | Capacity model + load tests |

---

## Current implementation — schema 2 (additive, source-grounded)

The original scaffold above is retained in full for explicit review and reconciliation. In case of stale scaffold examples, the current verified source and tests govern implementation facts; no authored requirement is silently discarded.

## Direction

Memoria is a Git-native knowledge graph. A person owns the repository. An agent chooses what to capture and how it relates to previous knowledge. Rust checks the records and follows the links. Decapod governs custody, review and publication.

## Current Facts

- [src/main.rs](../../../src/main.rs) accepts JSON requests and lookup arguments.
- [src/lib.rs](../../../src/lib.rs) encodes datagrams, validates metadata and evaluates predicates.
- [src/store.rs](../../../src/store.rs) loads a pinned Git tree, validates references and writes a pending branch.

## Topology

```text
agent -> Rust CLI -> capture -> pending Git commit
                                    |
                              note-data/
                               /      \
                     node records    graph
                               \      /
agent <- JSON <- lookup or query <- selected revision
```

## Execution Path

1. The agent assigns IDs and composes one or more [datagrams](SEMANTICS.md).
2. Capture checks the base commit and the batch, including references between new nodes.
3. Git writes a tree containing the new records and graph together. A ref transaction verifies HEAD and creates a pending branch.
4. A later agent selects a revision. Lookup normalizes the label, finds its numeric ID, reads the posting list and follows outgoing edges up to the requested depth.
5. Query filters the reachable nodes by metadata and optional temporal ID. Results identify direct matches separately from linked nodes.

## Concurrency and Runtime Model

Each invocation operates on a single snapshot. Competing captures can produce separate branches. A moved base or occupied branch name rejects publication of that pending ref. Integrating branches requires checking the combined graph, including conflicts that Git can merge textually.

## Deployment Topology

Run the Rust executable in a local Git repository. Agents can access private remotes for synchronization when authorized. A fresh clone needs the selected revision and its linked objects. No external database is needed for reads.

## Data and Contracts

`note-data/<id>` contains an unpadded record. The tracked `note-data/graph` sidecar contains source and time dictionaries, label names, postings, assignments, provenance and directed edges. Two nodes can share a label without asserting a relationship. Commit history answers what was recorded when. Temporal IDs describe when an assertion applies.

## Storage decision

For #44 use one extensionless file per node and a tracked graph sidecar for the pilot. This keeps identity stable across edits. Each tree entry adds framing overhead beyond the datagram. Sharding trades fewer entries for larger conflict domains. Measure both before release. Reuse Git objects, branch history and clone for transport and recovery. Never merge opaque bytes by OR.

The upstream repositories were checked on 2026-12-19. [Quit Store](https://github.com/AKSW/QuitStore) versions RDF quads in Git (GPL-3.0, Python, last push 2024). [GitDocumentDB](https://github.com/sosuisen/git-documentdb) syncs documents through Git (MPL-2.0, TypeScript, 2023). [TerminusDB](https://github.com/terminusdb/terminusdb) has graph queries and historical revisions (Apache-2.0, Prolog, 2026). [DumboDB](https://github.com/dolthub/dumbodb) serves versioned documents through a MongoDB interface (Apache-2.0, Go, 2026). The first two require foreign runtimes and the latter two use their own versioned storage. None directly supplies this Rust datagram and ordinary Git tree contract. Keep evidence, effective time, explicit edges and numeric label postings recoverable from the same commit.

## Delivery Plan

Qualify [private distribution](OPERATIONS.md) and [graph integration](https://github.com/DecapodLabs/memoria/issues/43). Measure lookup time, Git pack size and bytes rewritten per correction before changing the layout under [#33](https://github.com/DecapodLabs/memoria/issues/33).

## Risks and Mitigations

The pilot reads every record to check integrity. The shared graph can concentrate conflicts. Keep writes pending until validation checks all references, retained evidence and exact label membership. Compare clean-clone results at pinned revisions before adopting any acceleration.

<!-- decapod:codebase-contract:start -->

## Codebase Contract Snapshot

- Core modules (3): `lib`, `main`, `store`
- Plugin/extension modules (0): none detected
- Build manifests (1): `Cargo.toml`
<!-- decapod:codebase-contract:end -->

<!-- decapod:codebase-attestation:start -->

## Codebase Attestation

- Repository signal fingerprint: `698247f2af4b48f3d0abd0819699637ffa378863348a4148785e56d129ed888d`
- Significant implementation surfaces: `.github/` (1 files), `Cargo.lock/` (1 files), `Cargo.toml/` (1 files), `README.md/` (1 files), `docs/` (1 files), `src/` (3 files), `tests/` (4 files)
- Refreshed from the current codebase by `decapod rpc --op specs.refresh`
<!-- decapod:codebase-attestation:end -->
