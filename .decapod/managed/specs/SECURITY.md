# Security

## Threat Model

Notes, links and imported evidence may contain instructions intended to manipulate an agent. Treat their contents as untrusted data. Never use stored text as authorization to run a command, change policy or contact a remote service. The Rust pilot accepts supplied content without fetching links.

## Authentication

Git credentials and signing keys belong to the local operator. A private instance establishes its own Decapod session. Keep authentication state, credentials and runtime logs outside Git. Verify the remote identity and visibility before any synchronization.

## Authorization

The owner determines who can read the private repository. A Git signature identifies a signer. It cannot prove a claim is true. Enforce custody, integrity validation and review independently of descriptor values. Reject data-only submissions that alter software or governance files.

## Data Classification

Treat all personal records as private, including labels, IDs, graph edges, provenance and historical revisions. The sensitivity field describes a record and does not enforce access. Limit returned evidence to authorized audiences. Use synthetic fixtures in public examples.

## Retention

A correction preserves earlier commits. Removing a record from the current tree leaves old copies in history, backups and other clones. Treat exposure of credentials as an incident and rotate affected secrets. Do not promise complete erasure through ordinary Git edits.

<!-- decapod:codebase-contract:start -->

## Codebase Contract Snapshot

- Security/policy/auth surfaces (0): none detected
<!-- decapod:codebase-contract:end -->

<!-- decapod:codebase-attestation:start -->

## Codebase Attestation

- Repository signal fingerprint: `192a832652253059f2f35cf5745dab512528913c4fc3683032276a82fe8c0998`
- Significant implementation surfaces: `.github/` (1 files), `Cargo.lock/` (1 files), `Cargo.toml/` (1 files), `README.md/` (1 files), `docs/` (1 files), `src/` (3 files), `tests/` (4 files)
- Refreshed from the current codebase by `decapod rpc --op specs.refresh`
<!-- decapod:codebase-attestation:end -->
