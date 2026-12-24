# Contributing to Memoria

Thank you for your interest in contributing to Memoria.

## Development Setup

Memoria is a pure-Rust workspace (`memoria-ai` CLI + `crates/memoria-core`) with `#![forbid(unsafe_code)]` and minimal dependencies (`serde` and `serde_json` only).

```bash
cargo fmt --check
cargo test --locked
```

## Contribution Guidelines

- **Keep changes focused and verifiable:** Every behavioral change should include deterministic offline tests under `tests/` or unit tests in the relevant crate.
- **Preserve core invariants:**
  - Zero `unsafe` code (`#![forbid(unsafe_code)]`).
  - Zero network clients, daemons, or external database dependencies in `crates/memoria-core`.
  - Keep canonical personal data strictly under `note-data/` and derived caches under `<git-common-dir>/memoria/`.
  - Never include real personal data, credentials, private repository URLs, or local machine paths in tests, benchmarks, or documentation.
- **Docs & links:** Update relevant guides in `docs/` when CLI flags, schemas, or boundaries change, and ensure relative Markdown links resolve cleanly.
- **Governance:** Agents and maintainers working in this repository follow the Decapod workflow documented in [AGENTS.md](AGENTS.md) and validate candidates with `decapod validate` before merging.

## Security & Privacy Issues

If you discover a security or privacy boundary issue, please open a private security advisory on GitHub rather than posting exploit details in a public issue.

## License

By contributing, you agree that your contributions will be licensed under the [MIT License](LICENSE).
