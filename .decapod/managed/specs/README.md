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

- Tracked significant codebase files: 3 across `.github/` (1), `README.md/` (1), `docs/` (1)
- Core modules: 0 | Workflows: 1 | Integration targets: 0
<!-- decapod:codebase-contract:end -->

<!-- decapod:codebase-attestation:start -->

## Codebase Attestation

- Repository signal fingerprint: `7471b1a12fd9dc5806e844a0f85e91e60cae000ec3ec1d9a2a0dd30798b873a0`
- Significant implementation surfaces: `.github/` (1 files), `README.md/` (1 files), `docs/` (1 files)
- Refreshed from the current codebase by `decapod rpc --op specs.refresh`
<!-- decapod:codebase-attestation:end -->
