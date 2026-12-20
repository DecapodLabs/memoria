# Intent

## Product Outcome

A person can tell an agent something worth remembering, switch agents, and later ask what changed and why. The answer should identify the source, the date it applies to and any linked correction. A private Git clone carries the knowledge across sessions.

## Scope

The [local pilot](INTERFACES.md#local-pilot) supports agent-prepared assertions, classifications, labels, typed relationships, corrections and historical retrieval. The agent turns natural language into structured input. Memoria checks the records and persists them together. Git retains previous revisions.

## Constraints

- Keep the software public and each person's records private.
- Record authorized evidence separately from the agent’s interpretation.
- Keep the graph usable offline without a mandatory model, daemon or graphical interface.
- Preserve a pending capture until integration succeeds or its owner resolves a conflict.

## Acceptance Criteria

A fresh agent must be able to recover a known assertion from a clean clone by label, explain its links, and retrieve an earlier revision after correction. The [validation plan](VALIDATION.md) separates this pilot from release qualification. Private template generation and independent end-to-end qualification remain open under [#35](https://github.com/DecapodLabs/memoria/issues/35).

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
