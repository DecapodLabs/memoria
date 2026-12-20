# Validation

## Proof Surfaces

The [local pilot](INTERFACES.md#local-pilot) uses synthetic data and separate Git repositories. Each Rust suite exercises a different part of the contract.

| Suite | Evidence |
|---|---|
| [Datagram](../../../tests/datagram.rs) | Exact header bytes, UTF-8 boundaries, version refusal and reference checks |
| [Metadata](../../../tests/metadata.rs) | Reserved encodings, optional fields, field pairs, seeded queries and atomic merge conflicts |
| [History](../../../tests/history.rs) | Concurrent ref updates, retry against the winner, historical reads and a clone |
| [Journey](../../../tests/journey.rs) | Real CLI capture, classification, commit, disconnected clone, lookup, correction and recovery |

## Promotion Gates

Run `decapod validate` on the committed candidate against its accepted target. Resolve every blocking finding through supported governance procedures before creating a PR or releasing. Pilot tests establish only the covered behavior. [Release qualification](https://github.com/DecapodLabs/memoria/issues/41) still requires independent private instances, fresh agent harnesses, governed integration and recovery.

## Evidence Artifacts

Record the candidate and accepted Git IDs, tool versions, checks and limitations in Decapod. For data-only trials compare the spec tree before and after validation. Verify the recovered payload, all known metadata values, sources, dates, labels and typed edges. Keep real records and private identifiers out of published evidence.

## Regression Guardrails

Use a frozen 20-node corpus to check direct and linked retrieval, absent metadata and abstention. Exercise the exact due second, explicit dismissal, reactivation, historical label membership and stale assertions. Recover from a clone without access to its source repository. Reject an unexpected tree ID, absent revision and attempts to overwrite a checkpoint.

Exercise `memoria verify` on a clean clone. Include a stale parent, a modified specification, a rewritten source and inconsistent postings. Require a nonzero exit on each invalid commit. The data check complements the repository's governance and merge gates.

Reject stale bases and invalid references. Include conflicting writes and a mixed note and policy edit as negative controls. Verify that corrections preserve historical answers. Keep schema 1 test results separate from schema 2 acceptance. Measure storage and query performance under [#33](https://github.com/DecapodLabs/memoria/issues/33) before making scale claims.

<!-- decapod:codebase-contract:start -->

## Codebase Contract Snapshot

- CI workflows (1): `.github/workflows/decapod-validate.yml`
- Integration test targets (4): `tests/datagram.rs`, `tests/history.rs`, `tests/journey.rs`, `tests/metadata.rs`
<!-- decapod:codebase-contract:end -->

<!-- decapod:codebase-attestation:start -->

## Codebase Attestation

- Repository signal fingerprint: `698247f2af4b48f3d0abd0819699637ffa378863348a4148785e56d129ed888d`
- Significant implementation surfaces: `.github/` (1 files), `Cargo.lock/` (1 files), `Cargo.toml/` (1 files), `README.md/` (1 files), `docs/` (1 files), `src/` (3 files), `tests/` (4 files)
- Refreshed from the current codebase by `decapod rpc --op specs.refresh`
<!-- decapod:codebase-attestation:end -->
