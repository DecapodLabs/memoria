# Interfaces

## Project Purpose
Git-native, agent-curated private second brain: capture, catalogue, retrieve, correct, resurface, snapshot and recover personal knowledge in a repository you own, governed by Decapod

## Authoring Scope and Evidence
Project: Memoria. This is an initial authoring scaffold, not an implementation attestation.

Describe the configured project from purpose to architecture to implementation depth. Start with the whole product: its users, problem, outcomes, and boundaries; then explain the system and its components, interfaces, state, operations, security, and proof. Ground factual prose in the repository's config, README/product documentation, source paths and symbols, contracts, and tests. Distinguish implemented behavior, intended behavior, assumptions, and unresolved gaps. A narrow task changes the relevant part of this whole-project account; it must not replace project-wide identity with the latest task, release workflow, or tooling. Record task-specific scope and evidence in the current change's governance record. Templates and declared capabilities are authoring/proof obligations, not evidence that a runtime guarantee exists. Preserve authored prose during generated refreshes. If configured metadata and explicit project-level sections are absent, leave project identity unknown and ask for or author grounded context rather than promoting an arbitrary legacy/task line.

Use the seeded context below as a starting point to verify against repository sources. Replace example diagrams, suggested controls, targets, tables, and blank fields with source-grounded prose; mark non-applicable topics with a reason. Do not adopt a store, queue, server, CI provider, replay guarantee, or service level merely because it appears in a template.

## Contract Principles
- Prefer explicit schemas over implicit behavior.
- Every mutating interface defines idempotency semantics.
- Every failure path maps to a typed, documented error code.

## Generated Contract Depth
Generated interface specs should include:
- API/CLI contracts with request/response schemas.
- Read/write ownership for each storage path.
- Idempotency and retry behavior for mutations.
- Typed failure classes and recovery instructions.

## API / RPC Contracts
| Interface | Method | Request Schema | Response Schema | Errors | Idempotency |
|---|---|---|---|---|---|
| `TODO` | `TODO` | `TODO` | `TODO` | `TODO` | `TODO` |

## Event Consumers
| Consumer | Event | Ordering Requirement | Retry Policy | DLQ Policy |
|---|---|---|---|---|
| `TODO` | `TODO` | `TODO` | `TODO` | `TODO` |

## Outbound Dependencies
| Dependency | Purpose | SLA | Timeout | Circuit-Breaker |
|---|---|---|---|---|
| `TODO` | `TODO` | `TODO` | `TODO` | `TODO` |

## Inbound Contracts
- API / RPC entrypoints:
- CLI surfaces:
- Event/webhook consumers:
- Repository-detected surfaces: Rust CLI (`src/main.rs`)

## Data Ownership
- Source-of-truth tables/collections:
- Cross-boundary read models:
- Consistency expectations:

## Error Taxonomy Example (application)
```ts
export enum ApiErrorCode {
  Validation = "validation_failed",
  UpstreamTimeout = "upstream_timeout",
  Conflict = "conflict"
}
```

## Failure Semantics
Retry a pending capture with the same branch and base after a lost response. Memoria returns the original commit only when the verified parent and complete resulting tree agree. A different tree or stale base fails. Source links remain inert evidence and are never fetched by capture.

Each directed relationship is unique by origin, kind and target at a revision. Set `backlinks` to true in a query to traverse incoming edges. The result retains each original outgoing edge and its node provenance. Traversal visits a node once even in a cycle.

| Failure Class | Retry/Backoff | Client Contract | Observability |
|---|---|---|---|
| Validation | No retry | 4xx typed error | warn log + metric |
| Dependency timeout | Exponential backoff | 503 with retryable code | error log + alert |
| Conflict | Conditional retry | 409 with conflict detail | info log + metric |

## Timeout Budget
| Hop | Budget (ms) | Notes |
|---|---|---|
| Client -> Edge/API | 500 | Includes auth + routing |
| API -> Domain | 300 | Includes validation |
| Domain -> Store/Dependency | 200 | Includes retry overhead |

## Interface Versioning
- Version strategy (`v1`, date-based, semver):
- Backward-compatibility guarantees:
- Deprecation window and removal policy:

## CLI and Machine-Readable Contract
Run `memoria discover` before opening a repository. Use `memoria status REV` to check the committed graph and count nodes without exposing note text. An empty graph is valid for first capture. Check repository privacy and Decapod readiness separately.

`memoria query` accepts schema version 2, a revision, one selector, hop count, metadata filter and optional time ID. A string `label` resolves a name or alias. An integer `label` selects the stable ID. Alternatively, `text` matches all lowercase alphanumeric words in a node payload at the requested revision. Lexical searches return a null label ID. Only initial matches have `direct` set. For pagination set `limit` to 1–256. Use the returned full commit as the next revision and pass `next_after` as `after` with the same filters. A null continuation ends the result set. Errors return JSON on stderr and exit 1.

| Surface | Invocation/Shape | Reads | Writes | Output Stability | Proof |
|---|---|---|---|---|---|
| Human CLI | `memoria lookup REV LABEL HOPS` | Git revision, label and 0–3 hops | None | JSON | `tests/journey.rs` |
| JSON/automation | `memoria capture` | JSON on stdin and expected base | Pending branch | JSON with commit and branch | `tests/journey.rs` |
| Template upgrade | `memoria upgrade BASE UPSTREAM BRANCH` | Local `HEAD` (`BASE`) and fetched `UPSTREAM` commit | Pending branch `refs/heads/memoria/<BRANCH>` (or none if `up_to_date`) | JSON with status, commit, upstream, `note_data_tree`, and `nodes` | `tests/upgrade.rs` |
| Upgrade verification | `memoria verify-upgrade BASE UPSTREAM CANDIDATE` | `BASE`, `UPSTREAM`, and candidate commit | None | JSON with `base`, `upstream`, `commit`, `note_data_tree`, and `nodes` | `tests/upgrade.rs` |
| RPC/plugin | | | | | |
| Event/file boundary | | | | | |

### Template Fork Upgrade Contract
`memoria upgrade BASE UPSTREAM BRANCH` (`src/store.rs::upgrade`, dispatched by `src/main.rs`) requires repository-root execution, validates `BASE == HEAD`, validates existing `note-data/` via `Snapshot::load`, rejects any upstream submodule (`160000` gitlink or `.gitmodules`), and builds a Git tree containing all `UPSTREAM` root entries except `note-data` plus `BASE`'s `note-data` tree OID verbatim. If the resulting tree equals `BASE^{tree}`, it returns `{"status":"up_to_date",...}` without creating a branch. Otherwise it commits a single-parent commit on `BASE`, verifies it with `verify_upgrade`, and atomically creates `refs/heads/memoria/<BRANCH>` without modifying `HEAD` or the working tree. Retrying with the same `BASE`, `UPSTREAM`, and `BRANCH` is idempotent; reusing the branch name for a different tree fails.

`memoria verify-upgrade BASE UPSTREAM CANDIDATE` (`src/store.rs::verify_upgrade`) verifies that `CANDIDATE` has single parent `BASE`, introduces no submodules, matches the exact composed tree of `UPSTREAM` (outside `note-data/`) plus `BASE`'s `note-data/` tree OID, changes at least one non-`note-data` path, and loads the preserved `note-data/` graph cleanly.

### Local pilot
Run `cargo test --locked --test journey` with Rust and Git. The test captures linked notes in a temporary repository, clones the pending branch and checks historical lookup offline. For private data, validate the pending branch with `memoria verify BASE CANDIDATE` before review. Capture leaves HEAD and the working tree unchanged.

## Compatibility Matrix
| Contract | Current Version | Consumers | Additive Changes | Breaking Changes | Migration Trigger |
|---|---|---|---|---|---|
| Request/input | | | | | |
| Response/output | | | | | |
| Persisted data | | | | | |
| Events/artifacts | | | | | |

## Observability Contract
- Correlation/request identity:
- Structured fields required on success:
- Structured fields required on failure:
- Audit events for sensitive mutations:
- Metrics and traces that prove latency, retries, and outcomes:

## Interface Change Review
- [ ] The owner and source of truth are named for every changed field.
- [ ] Retry, idempotency, timeout, and conflict behavior are explicit.
- [ ] Consumers can distinguish validation, authorization, conflict,
  dependency, and internal failures.
- [ ] Backward compatibility or migration instructions are published.

<!-- decapod:codebase-contract:start -->

## Codebase Contract Snapshot

- CLI/RPC/protocol surfaces (2): `src/lib.rs`, `src/main.rs`
- Manifest authority path: `.decapod/managed/.manifest.json`
<!-- decapod:codebase-contract:end -->

<!-- decapod:codebase-attestation:start -->

## Codebase Attestation

- Repository signal fingerprint: `823b1bba0b89e68daeb98effbb7112a6f1bc487da9ae8621d1213d1e2e1fcef0`
- Significant implementation surfaces: `.github/` (3 files), `Cargo.lock/` (1 files), `Cargo.toml/` (1 files), `README.md/` (1 files), `docs/` (1 files), `src/` (3 files), `tests/` (5 files)
- Refreshed from the current codebase by `decapod rpc --op specs.refresh`
<!-- decapod:codebase-attestation:end -->
