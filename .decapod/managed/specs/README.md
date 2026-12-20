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

## Canonical `.decapod/` Layout
- `.decapod/data/`: canonical control-plane state (SQLite + ledgers).
- `.decapod/managed/Dockerfile.decapod`: Decapod's project-specific execution image; Decapod runs inside it and may add project build dependencies such as Go, Python, or system packages. Glibc is the default; `--image-profile alpine` selects the GHCR `-alpine`-tagged musl image.
- `.decapod/managed/specs/`: **Living project specs** for humans and agents.
- `Dockerfile` at the project root remains the product application's container image and is the artifact users package and deploy.
- `.decapod/managed/context/`: ignored, current-run deterministic context capsules.
- `.decapod/managed/policy/`: ignored, current-run JIT context policy material; use `.decapod/policy/` for a durable override.
- `.decapod/managed/artifacts/`: ignored, current-run provenance/custody/inventory/diagnostic outputs.
- `.decapod/governance.json`: the sole tracked governance document, with a compact baseline, current plan and trajectory, validation evidence, active claims, explicit unresolved obligations, and cumulative current-PR checkpoints.
- `decapod workspace ensure` seeds the fresh work-branch governance template from the claimed task; repeated calls preserve current work. `decapod govern artifacts begin-pr --id <change> --base-branch <base>` is the explicit recovery boundary. Accepted claims remain recoverable in Git; template generation never supplies successful validation.
- `decapod govern artifacts checkpoint --id <checkpoint> --summary "..." --proof-ref <evidence>` records proof after staging authored work; stage the governance document next and commit both. Publication verifies the complete authored commit range.
- Historical observation sections remain readable as archived evidence; they do not authorize current work.
- `.decapod/managed/artifacts/inventory/`: deterministic release inventory.
- `.decapod/managed/artifacts/diagnostics/`: opt-in diagnostics artifacts.
- `.decapod/workspaces/`: isolated todo-scoped git worktrees.

## Specification Status
- This directory is a set of reviewable contracts, not a generated status dump.
- Generated facts are bounded to the marked attestation/capability blocks; prose
  outside those blocks is authored project intent and must be reviewed like code.
- Each change should update the spec that owns its changed behavior and record
  the proof expected for that change.

## Per-Change Maintenance Loop
1. Identify the changed intent, component, interface, state transition, proof
   obligation, operational procedure, or trust boundary.
2. Update the owning spec before implementation is considered complete.
3. Record compatibility, migration, rollback, and evidence consequences.
4. Run the validation gates and refresh only the Decapod-owned attestation and
   manifest fields.
5. Review the resulting diff as part of the change; a fingerprint-only refresh
   is not a substitute for an authored contract update.

## Day-0 Onboarding Checklist
- [ ] Replace all placeholders in all 8 spec files.
- [ ] Confirm primary user outcome and acceptance criteria in [INTENT.md](./INTENT.md).
- [ ] Confirm topology and runtime model in [ARCHITECTURE.md](./ARCHITECTURE.md).
- [ ] Document all inbound/outbound contracts in [INTERFACES.md](./INTERFACES.md).
- [ ] Define validation gates and CI proof surfaces in [VALIDATION.md](./VALIDATION.md).
- [ ] Define state machines and invariants in [SEMANTICS.md](./SEMANTICS.md).
- [ ] Define SLOs, alerting, and incident process in [OPERATIONS.md](./OPERATIONS.md).
- [ ] Define threat model and auth/authz decisions in [SECURITY.md](./SECURITY.md).
- [ ] Ensure architecture diagram, docs, changelog, and tests are mapped to promotion gates.
- [ ] Run all validation/test commands and attach evidence artifacts.

<!-- decapod:codebase-contract:start -->

## Codebase Contract Snapshot

- Tracked significant codebase files: 2 across `.github/` (1), `README.md/` (1)
- Core modules: 0 | Workflows: 1 | Integration targets: 0
<!-- decapod:codebase-contract:end -->

<!-- decapod:codebase-attestation:start -->

## Codebase Attestation

- Repository signal fingerprint: `dfe317777f6420a587e1ddbfa9deb54a04a86682994ba94a21495fd0c405afb5`
- Significant implementation surfaces: `.github/` (1 files), `README.md/` (1 files)
- Refreshed from the current codebase by `decapod rpc --op specs.refresh`
<!-- decapod:codebase-attestation:end -->
