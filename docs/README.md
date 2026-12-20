# Memoria documentation

The [living specifications](../.decapod/managed/specs/README.md) are the documentation for this revision.

- [Try the local pilot](../.decapod/managed/specs/INTERFACES.md#local-pilot)
- [Prepare a private instance](../.decapod/managed/specs/OPERATIONS.md)
- [Update an existing template fork](../.decapod/managed/specs/OPERATIONS.md#updating-an-existing-template-fork)
- [Understand the graph](../.decapod/managed/specs/ARCHITECTURE.md)
- [Read the datagram and metadata contract](../.decapod/managed/specs/SEMANTICS.md)

## Release `v0.1.0` Qualification Summary

Memoria `v0.1.0` ships as a pure-Rust (`#![forbid(unsafe_code)]`), offline-first, Git-backed temporal graph database with only `serde` and `serde_json` as direct dependencies and zero background daemons or external databases.

| Subsystem | Module | CLI Surfaces | Verification |
|---|---|---|---|
| Core datagrams & graph store | `src/lib.rs`, `src/store.rs` | `discover`, `status`, `capture`, `query`, `lookup`, `verify`, `resurface`, `snapshot`, `recover` | `tests/datagram.rs`, `tests/metadata.rs`, `tests/history.rs`, `tests/journey.rs`, `tests/capture_latency.rs` |
| Archival & selective search | `src/archive.rs`, `src/codec.rs` | `archive`, `archive-status`, `index` | `tests/archival.rs` |
| Private sync & PR publication | `src/config.rs`, `src/sync.rs`, `src/pr_publish.rs` | `config`, `verify-data`, `sync` | `tests/sync.rs`, `tests/protected_pr.rs` |
| Template-fork upgrades | `src/upgrade.rs` | `upgrade`, `upgrade-dry-run`, `verify-upgrade` | `tests/upgrade.rs` |
| Lifecycle & exit | `src/lifecycle.rs` | `export`, `privacy-audit`, `redact`, `dedupe`, `contradictions` | `tests/lifecycle.rs` |
| Ingest & lossless blobs | `src/ingest.rs` | `inbox-list`, `import-bookmarks`, `import-messages`, `check-url`, `blob-put`, `blob-verify` | `tests/ingest.rs` |
| Ranked retrieval & confinement | `src/retrieval.rs` | `rank`, `resurface-context`, `evidence`, `scan-injection` | `tests/retrieval.rs` |
| Independent qualification | — | Full E2E multi-writer, dependency, spec-isolation & recovery checks | `tests/qualification.rs` |

### Documented `v2` Boundaries & Known Limits
- **Single-note 52,000-node latency (`#60`):** `141.34 ms` p50 / `158.48 ms` p95 (`6.99 ops/s`) on 1,000 `--release` warm captures. Crossing `<100 ms` p95 at 52k nodes requires a future `v3` sharded tree/graph layout.
- **Local `decapod validate` host contract (`#54`):** Blocked upstream on `DecapodLabs/decapod#2597`/`#2594`; Linux GitHub Actions CI (`Decapod Validate` + `Memoria`) validates every PR cleanly.
