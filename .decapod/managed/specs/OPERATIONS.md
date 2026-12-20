# Operations

## Distribution and private instances

The [local pilot](INTERFACES.md#local-pilot) is available for synthetic testing. [Private template installation](https://github.com/DecapodLabs/memoria/issues/4) still needs qualification. Never put personal knowledge in the public development repository or a public fork.

The README installation link opens GitHub’s new repository form. Verify the template is DecapodLabs/memoria, the owner is correct and visibility is Private before creating the repository. Check the resulting repository is independent and has no upstream push remote. The provider-independent alternative starts from a reviewed distribution tree in a fresh local Git repository without a remote. A clean distribution must include portable Decapod configuration, generated agent entrypoints and the living specs. Exclude development authority, task journals, credentials, runtime databases, workspaces and personal content.

### Private instance checklist

1. Verify repository identity, ownership, visibility and remotes before capture. A local-only instance needs no remote. Block publication to an unverified destination.
2. Check the inherited contracts and local Decapod readiness. The agent initializes missing local runtime state and verifies the backend. Keep the pending note through setup.
3. Confirm the instance has independent custody and a recoverable base. Check actual branch protections and the review path before integrating changes.
4. Use synthetic data to test capture, lookup from a fresh clone, correction, backup and restore. Verify that software upgrades and rollback preserve project customizations and private records.

## Data-only gate

Require a nonempty data payload confined to regular, non-executable files under `note-data/`. Examine both sides of renames. Refuse mixed edits, symlinks, submodules and changes to specifications. Use extensionless record names. Keep original filenames as data.

Compare the Git tree IDs of `.decapod/managed/specs` at the accepted base and candidate. Verify that validation leaves those files byte-for-byte unchanged. Record substantive `unchanged-with-reason` reviews for applicable specs against the exact diff. A changed base or candidate requires fresh checks. Keep custody, integrity checks and merge protections active.

## Service Level Objectives

The pilot has no published availability or latency guarantee. Report a capture as pending until its revision is integrated. A successful recovery must reproduce the original assertion, context, labels and edges at the requested revision.

## Monitoring

Check exit status, returned commit ID, pending branch and graph integrity. Limit diagnostics to the information needed for recovery. Keep private payloads out of CI and public issues.

## Incident Response

If capture is interrupted, inspect the pending branch before retrying. If the base has advanced, keep both histories and reconcile against the new base. For recovery, use a separate clone or verified Git bundle, inspect the intended revision and repeat [lookup](INTERFACES.md#lookup-and-correction). Preserve the original until the recovered graph is verified.

<!-- decapod:codebase-contract:start -->

## Codebase Contract Snapshot

- Operational/deployment/workflow surfaces (1): `.github/workflows/decapod-validate.yml`
<!-- decapod:codebase-contract:end -->

<!-- decapod:codebase-attestation:start -->

## Codebase Attestation

- Repository signal fingerprint: `698247f2af4b48f3d0abd0819699637ffa378863348a4148785e56d129ed888d`
- Significant implementation surfaces: `.github/` (1 files), `Cargo.lock/` (1 files), `Cargo.toml/` (1 files), `README.md/` (1 files), `docs/` (1 files), `src/` (3 files), `tests/` (4 files)
- Refreshed from the current codebase by `decapod rpc --op specs.refresh`
<!-- decapod:codebase-attestation:end -->
