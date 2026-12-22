# Stable releases

Set `workspace.package.version` and the exact `memoria-core` dependency in Cargo.toml and refresh Cargo.lock in the reviewed release change. The release authority tags that commit on main as `vX.Y.Z`. No workflow creates tags. Dispatch **Memoria distribution** from main with the same existing tag to recover a partial release.

- Native archives build once per target. An incomplete draft reuses uploaded archives, fills missing files and verifies GitHub digests, sidecars and SHA256SUMS.txt before publication. Investigate a mismatch before retrying. Published archives are never overwritten.
- The release job updates the packaged formula only for the latest stable release, using the original file blob as a concurrency check. The tap independently polls releases hourly with its own repository token. No cross-repository PAT is needed.
- The crates job uses `CARGO_REGISTRY_TOKEN` with publish rights for memoria-core and memoria-ai, including first publication of memoria-core. It checks the sparse index before each upload, checks the exact sibling pin in the clean release checkout and waits for availability before proceeding. Never reuse an existing version for changed code.
- Set `CACHIX_AUTH_TOKEN` to a write token scoped to memoria. Only trusted main and release builds push. A separate runner checks the output exists on Cachix and requires a cold build with local compilation disabled. Missing cache credentials fail the cache jobs independently of registry and release publication.
- Run `python3 -m unittest discover -s packaging` with Python 3.11+ and `actionlint .github/workflows/release.yml` when changing this code.
