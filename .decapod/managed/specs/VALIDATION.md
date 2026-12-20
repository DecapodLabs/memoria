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

Reject stale bases and invalid references. Include conflicting writes and a mixed note and policy edit as negative controls. Verify that corrections preserve historical answers. Keep schema 1 test results separate from schema 2 acceptance. Measure storage and query performance under [#33](https://github.com/DecapodLabs/memoria/issues/33) before making scale claims.

<!-- decapod:codebase-contract:start -->

## Codebase Contract Snapshot

- CI workflows (1): `.github/workflows/decapod-validate.yml`
- Integration test targets (4): `tests/datagram.rs`, `tests/history.rs`, `tests/journey.rs`, `tests/metadata.rs`
<!-- decapod:codebase-contract:end -->

<!-- decapod:codebase-attestation:start -->

## Codebase Attestation

- Repository signal fingerprint: `6403a848d55e41d2434b88dcc61c3570275f2b55e7393c063dcf41853f5895e2`
- Significant implementation surfaces: `.github/` (1 files), `Cargo.lock/` (1 files), `Cargo.toml/` (1 files), `README.md/` (1 files), `src/` (3 files), `tests/` (4 files)
- Refreshed from the current codebase by `decapod rpc --op specs.refresh`
<!-- decapod:codebase-attestation:end -->
