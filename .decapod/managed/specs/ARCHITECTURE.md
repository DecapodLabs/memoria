# Architecture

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

- Repository signal fingerprint: `192a832652253059f2f35cf5745dab512528913c4fc3683032276a82fe8c0998`
- Significant implementation surfaces: `.github/` (1 files), `Cargo.lock/` (1 files), `Cargo.toml/` (1 files), `README.md/` (1 files), `docs/` (1 files), `src/` (3 files), `tests/` (4 files)
- Refreshed from the current codebase by `decapod rpc --op specs.refresh`
<!-- decapod:codebase-attestation:end -->
