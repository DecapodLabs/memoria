# Memoria documentation

[Memoria](../../../README.md) stores a private knowledge graph in Git. An agent supplies a concise assertion, classifications and links to evidence. Rust checks those records and writes a pending commit. Another agent can recover the graph from that revision without the original conversation.

## Start here

| Goal | Living specification |
|---|---|
| Try capture, lookup and a historical query | [Local pilot](INTERFACES.md#local-pilot) |
| Understand what Memoria remembers | [Intent](INTENT.md) |
| Trace a label to a note and follow its links | [Architecture](ARCHITECTURE.md) |
| Decode the header and all 14 metadata fields | [Datagrams and metadata](SEMANTICS.md) |
| Prepare a private instance and protect its history | [Distribution and operations](OPERATIONS.md) |
| Handle evidence and untrusted inputs | [Security](SECURITY.md) |
| Check the pilot’s coverage and release gates | [Validation](VALIDATION.md) |

## Record ownership

A private instance keeps its records in `note-data/`. These specifications describe how to operate on those records. Routine captures and corrections leave the specifications unchanged. Separate engineering work updates the contract when the behavior changes.

## Governance

The [agent contract](../../../AGENTS.md) governs engineering work. Decapod tracks the plan, claims, evidence and checkpoints in `.decapod/governance.json`. Keep runtime databases, credentials, sessions and workspaces local. An instance must establish its own authority before writing data.

<!-- decapod:codebase-contract:start -->

## Codebase Contract Snapshot

- Tracked significant codebase files: 12 across `.github/` (1), `Cargo.lock/` (1), `Cargo.toml/` (1), `README.md/` (1), `docs/` (1), `src/` (3), `tests/` (4)
- Core modules: 3 | Workflows: 1 | Integration targets: 4
<!-- decapod:codebase-contract:end -->

<!-- decapod:codebase-attestation:start -->

## Codebase Attestation

- Repository signal fingerprint: `698247f2af4b48f3d0abd0819699637ffa378863348a4148785e56d129ed888d`
- Significant implementation surfaces: `.github/` (1 files), `Cargo.lock/` (1 files), `Cargo.toml/` (1 files), `README.md/` (1 files), `docs/` (1 files), `src/` (3 files), `tests/` (4 files)
- Refreshed from the current codebase by `decapod rpc --op specs.refresh`
<!-- decapod:codebase-attestation:end -->
