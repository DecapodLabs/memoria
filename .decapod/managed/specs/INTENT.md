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

- Tracked significant codebase files: 3 across `.github/` (1), `README.md/` (1), `docs/` (1)
- Core modules: 0 | Workflows: 1 | Integration targets: 0
<!-- decapod:codebase-contract:end -->

<!-- decapod:codebase-attestation:start -->

## Codebase Attestation

- Repository signal fingerprint: `7471b1a12fd9dc5806e844a0f85e91e60cae000ec3ec1d9a2a0dd30798b873a0`
- Significant implementation surfaces: `.github/` (1 files), `README.md/` (1 files), `docs/` (1 files)
- Refreshed from the current codebase by `decapod rpc --op specs.refresh`
<!-- decapod:codebase-attestation:end -->
