## Read-only index checks

The check_index flag requests a bounded read. The result distinguishes absence, incomplete coverage, inconsistent derived data and verified bindings.

## Omission and identity replay

continuity accepts outstanding_only. Obligation rows report searched responses. Identity candidates cite their own assertions and supporting records at the pinned revision.

## Scoped continuity and linked evidence

continuity accepts project and as_of, with optional role, recipient, revision and checkpoint. remember accepts versioned links and an outgoing preview. revise accepts an expected store, revision, node ID and record digest.

## Backlog `#222`–`#227` & Linked Capture/Read-Model CLI & Embedded Surfaces

Advertised in `memoria discover` (`crates/memoria-core/src/store.rs`), exposed via `src/main.rs` (supporting piped stdin JSON, `--input <JSON>`, `--file <PATH>`, fail-fast interactive TTY rejection, and `<subcommand> --help`), and exposed on `MemoriaEngine` (`crates/memoria-core/src/engine.rs`):
- **Intake Profiles (`#225`):** `profile-list`, `profile-select`, `profile-preview`, `profile-apply`, `profile-export <PROFILE_ID>`, `profile-import` (`memoria.intake_profile.v1`).
- **Authorized Document Extraction & Anchored Share Intake (`#120`, `#122`):** `extract-document` (`memoria.authorized_extract.v1`), `share-enqueue`, `share-queue`, `share-drain`, `reading-save`, `reading-state`, `reading-search`, `cited-recall`, plus `MemoriaEngine::enqueue_anchored_share` and `share_intake::reresolve_selection_anchor`.
- **Lossless Exchange & Lossy Projections (`#226`):** `exchange-export` (`memoria.exchange.v1`), `exchange-lossy <graph_json|csv|text>` (`memoria.lossy_projection.v1`, `is_backup: false`), `exchange-import` (dry-run & schema-admitted apply with `CollisionPolicy` and `ImportTrustMode`).
- **Typed Views & Bounded Context Packs (`#224`, `#121`, `#170`):** `view-list`, `view-save`, `view-eval` (`memoria.view.v1`, JSON/CSV/text-table/graph-JSON with `STALE_OR_MISMATCHED_CURSOR` enforcement), `context-pack` (`memoria.context_pack.v1`, backward-compatibly accepting optional `since`, `cursor`, `as_of`, and `excerpt_max_bytes` on `ContextPackRequest`, and emitting deterministic wall-clock-independent `selection_digest`, `query_digest`, `checkpoint`, `delta` (`added`, `updated`, `superseded_or_withdrawn`, `unknown_history`), `next_cursor`, `truncated`, per-item `selection_reasons`, `match_kind`, `record_role`, `superseded_by`, `citation.full_fetch`, `untrusted_data: true`, `authority_to_act: false`, and `llm_invoked: false`).
- **Qualified Prior Remedy Recall Composition (`#230` residual):** Composes existing read-only contracts (`evidence-v2`, `bitemporal-recall`, `review-dependencies`, and `search_verified_fixes`) without changing the wire datagram, `MemoriaEngine::rank`, or CLI command schemas; preserves `instructions_inert: true`, `untrusted_data: true`, and `authority_to_act: false`.
- **Structural Graph Analysis & Maintenance Convergence (`#223`):** `graph-analyze`, `graph-diff <FROM_REV> <TO_REV>`, `graph-integrity <REV>`, `graph-maintenance-review` (`memoria.graph_analysis.v1`), plus `MemoriaEngine::evaluate_maintenance_convergence`.
- **Time-Qualified Assertions & Report-Only Draft Grounding (`#227`, `#134`):** `assertions` (`memoria.assertions.v1`), `ground-draft` (`memoria.grounding_report.v1`, `advisory_only: true`, `rewrote_draft: false`).

## Governed Epistemic Reconciliation & Graph-Backed PRISM CLI Interfaces (`#138`, `#168`)

Exposed on `memoria` (`src/main.rs`) and advertised by `memoria discover` (`src/store.rs`):
- `memoria semantic-contradictions [REV]` (or stdin JSON `SemanticContradictionRequest`): Read-only discovery of previously unlinked semantic contradictions (`memoria.semantic_contradictions.v1`), classifying `genuine_disagreement`, `explicitly_linked`, `temporal_difference`, `scope_difference`, `partial_exception`, and `contextual_difference`, enforcing `accepted_tip` ancestry when supplied, and quarantining prompt-injection assertions.
- `memoria disputes [REV]` / `memoria dispute-get [REV DISPUTE_ID]` (or stdin JSON `DisputeQuery`): Durable connected-component dispute projection (`memoria.disputes.v1`) addressable by stable `dispute:<min_node_id>`, participating node, participant, or subject across revisions, preserving competing assertions, `#158` independent-origin accounting, restricted-evidence omission counts, partial exceptions, non-authoritative proposals, rejected unauthorized attempts, Decapod-verified resolutions, late evidence, reopen events, and 1-result budget continuation.
- `memoria correction-advisories` (stdin JSON `CorrectionAdvisoryRequest`): Dependency-aware correction advisories (`memoria.correction_advisories.v1`) over `DependsOn | DerivedFrom` only, separating non-propagating citations (`InformedBy`, `SupportedBy`, `VerifiedBy`), collapsing diamond paths and duplicate/out-of-order deliveries, distinguishing `nomenclature_only_no_invalidation` from `substantive_correction`, flagging stale checkpoints, and failing closed on revoked recipients without mutating Decapod authority.
- `memoria prism-graph` / `memoria prism-graph-mediated` (stdin JSON `GraphPrismRequest`; mediated variant requires `MEMORIA_HOST_AUTHORITY_FILE`): Provenance-backed PRISM (`memoria.prism_graph.v1`) reading accepted Git graph state directly (with selective Glacier archive reads and optional `io_stats` on `memoria.scale.v1` commits), ignoring `caller_supplied_labels`, preserving material dissent even at `max_reasons = 1`, and returning `ordinary_retrieval_top_ids` for direct `#138` comparison. Paired 3-arm (`rank`, `prism-relevance`, `prism-graph`) and 10-scenario benchmarks run via `tests/qualification138/measure.py --scenarios` and are documented alongside live `#138`/`#168`/`#172`/`#212` results in `docs/benchmarks/issue-138-168-172-qualification.md`.
- `memoria epistemic-open`, `epistemic-exchange`, `epistemic-consume-approval`, `epistemic-admit`, `epistemic-reopen`, `epistemic-verify`: Thin CLI delegations to `src/decapod_kernel.rs` operating exclusively on the embedded `decapod` binary (`todo`, `workspace ensure`, `govern policy grant|consume`, `govern health claim|proof|inspect`, `obligation add|complete`).

## Independent publication evidence & walkthrough contract (`#167`, `#173`)

`memoria provenance`, `memoria recall` (per match), and `memoria evidence-v2` (per `remembered_facts` item, accounted in `#86` byte/token budgets) emit the canonical `memoria.inclusion.v1` `evidence` object directly consumable by `memoria verify-provenance` alongside optional `trusted_revision` and `receipt`. `verify-provenance` emits `signature_status` (`verified`, `unsigned`, `unverified_no_trust_policy`, `untrusted_or_revoked`, `introduction_changed`, `introduction_unavailable`), `agent_binding_status` (`explicit_owner_bound`, `shared_or_unbound_signer`, `revoked_or_unverified_signer`, `not_configured`), `asserted_source_proves_writer: false`, `trust_policy` (configuration flags and SHA-256 digests only; `certificate_service_used: false`; zero paths/keys), `current_applicability`, `epistemic_status`, `superseded_by`, and `disputed_with` evaluated at the verified snapshot (`signature_establishes_truth: false`). Explicit `recall` and `provenance` against a non-`main` proposal revision emit `pending_proposal: true` and `proposal_review_label: "pending_unaccepted_proposal"` while preserving `snapshot: "explicit_unverified"`. User-facing walkthrough and client-path docs (`docs/examples.md#inter-bot-communications-walkthrough`, `docs/interchangeable-librarian.md`, `docs/cli-reference.md`, `README.md`) reflect shipped `v0.3.0` CLI + native stdio MCP (`memoria mcp serve`) paths, preserve the canonical 14-field classification form parsed by `tests/sync.rs::dock_walkthrough`, and execute verbatim via `tests/verifiable_recall_and_walkthrough_167_173.rs`.

## Versioned Scoped Edits, Withdrawal & Client Policy Reporting Contract (`#171`)

- **CLI & `ops` extensions (`src/ops.rs`, `src/main.rs`):**
  - `memoria remember` and `memoria revise` accept nested `expected` (`{store, revision, node_id, record_sha256}` with aliases `expected_store`, `expected_revision`, `expected_version`, `expected_record_sha256`) or matching flat fields, optional linked evidence (`evidence_ref`, `links`), and explicit owner authorization (`owner_authorized`, structured `owner_authorization: {approved, owner_id, approval_ref?, store_id?}`).
  - Pinned conflicts return deterministic JSON (`status: "conflict"`, `conflict_code`: `store_mismatch | target_id_mismatch | unrelated_revision | target_missing | target_redacted | target_withdrawn | target_superseded | target_modified | record_digest_mismatch | edit_scope_changed`, `no_silent_overwrite: true`, `retry_safe: false`).
  - Near-match `revise` by `query` without an `expected` pin abstains with `abstention_reason: "confirm_target_version"`, `review_required: true`, `auto_update_permitted: false`, and `review_candidates` (each carrying an `expected_pin`). `remember` returns same-scope, sensitivity-bounded `near_match_candidates` with `auto_updated_existing: false`.
  - `memoria withdraw` (stdin JSON `WithdrawRequest`) withdraws exactly one logical assertion (`logical_root_id`, `withdrawn_node_ids`, `withdrawn_chunk_count`, `unrelated_assertions_preserved: true`, `derived_index_refreshed`, `derived_view_updated`) and returns an explicit `distinction` object separating withdrawal from revision/supersession, hard redaction, and historical erasure. `memoria provenance` emits `lifecycle_kind` and `withdrawal` metadata cleanly separating `withdrawn`, `superseded`, `redacted`, `disputed`, and `current`.
- **Native stdio MCP parity (`src/mcp.rs`):** Advertises `memoria_withdraw` (gated by `--allow-writes`, denied in read-only mode with `read_only_session_denied`) alongside `#171` fields on `memoria_remember` and `memoria_revise`; classifies deterministic error codes (`preference_promotion_unauthorized`, `sensitive_input_rejected`, `untrusted_instruction_rejected`, `store_binding_denied`, `read_only_role_denied`, `ambiguous_target`, `expected_pin_invalid`).
- **Client enforcement capability report (`memoria.edit_policy_enforcement.v1`):** Surfaced on `memoria discover`, `memoria client-capabilities`, `memoria mcp schema`, and `MemoriaEngine::edit_policy_enforcement()`, explicitly enumerating enforced paths (`memoria_cli_ops`, `memoria_mcp_stdio`, `memoria_core_scoped_edits`) and unenforced paths (`low_level_capture_cli`, `direct_git_push`, `unmediated_chat_clients`) together with residual mitigations.

# Interfaces

## Release delivery (#175, #185)

The product name is Memoria. The crate memoria-ai installs the memoria executable. Both workspace packages inherit one release version and the CLI requires exactly that version of memoria-core. The version command returns name, crate_name and version in JSON. Stable release archives contain the executable and ship with individual SHA-256 files and an aggregate SHA256SUMS.txt.

## Project Purpose
Git-native, agent-curated private second brain: capture, catalogue, retrieve, correct, resurface, snapshot and recover personal knowledge in a repository you own, governed by Decapod

## Standalone CLI Contract & Agent-Run Operations (`src/ops.rs`, `src/main.rs`, `src/sync.rs`, `#127`–`#128`, `#142`–`#144`)

- **Global options & discovery:** `--store <PATH>` / `--repo <PATH>` (and `MEMORIA_STORE` env var) select any store directory without `cd`. `--input <JSON>` and `--file <PATH>` supply request JSON without reading stdin for any stdin-JSON command, while interactive TTY stdin without piped input fails fast with `INTERACTIVE_STDIN_REQUIRED` instead of blocking indefinitely (`#220`). `<subcommand> --help` / `-h` and `help <subcommand>` return concise JSON usage and minimal examples with zero Git side effects (`#220`). `memoria get REV ID` (`crates/memoria-core/src/glacier_cli.rs::get_node_by_id`) auto-detects revision storage format (`v2_flat` vs `memoria.scale.v1`), preserves redacted tombstones, and fails closed on corrupt or unsupported formats (`#219`, `#92`). `--version` / `version` returns `{name: "memoria", crate_name: "memoria-ai", version, schema_version: 2, decapod_required_for_core: false}`; `--help` / `help` consistently returns `{name: "memoria", crate_name: "memoria-ai", ...}` with quickstart usage (regression-tested in `tests/ops_and_docs_142_144.rs` and `tests/cli_get_and_stdin_219_220.rs`).
- **Agent-run lifecycle commands:** `init [PATH] [--local-only]`, `setup [--provision-private [--name REPO] [--owner OWNER]]`, `remember`, `recall [QUERY]`, `revise`, `provenance <ID_OR_QUERY> [REV]`, `recover-store [REV]`, and `verify-append <BASE> <CANDIDATE>`. Every command emits deterministic JSON with explicit `durability_state` (`local`/`pending`/`durable`), `retry_safe`, `missing_capability`, `human_decision_required`, and `next_action`. In `remember` and `revise` (`#163`), per-request `sync` is authoritative across both capture and sync: nested capture automation is always suppressed (`auto_fetch/auto_merge/auto_push = Some(false)`), so `sync: false` performs zero fetch, integration, or push (leaving a readable pending capture and truthful `durability_state: "pending"` / unchanged `head`), while `sync: true` executes exactly one outer `sync_repo` pass.
- **README support & funding links (`#217`):** `README.md` preserves the verified `Support Memoria` Stripe link (`https://buy.stripe.com/9B65kD9ws16ogDxb7483C00`) prominently alongside `Install Memoria`, appends the centered GitHub Sponsors (`https://github.com/sponsors/DecapodLabs`) and Ko-fi (`https://ko-fi.com/decapodlabs`) callout after `Documentation · Roadmap`, and pairs with `.github/FUNDING.yml` (`github: [DecapodLabs]`, `ko_fi: decapodlabs`, `custom: ["https://buy.stripe.com/9B65kD9ws16ogDxb7483C00"]`), regression-tested by `tests/ops_and_docs_142_144.rs`.
- **Interactive `memoria sync` TTY handling (`src/main.rs::parse_sync_overrides`):** When `std::io::stdin().is_terminal()` is true, `memoria sync` uses `ConfigOverrides::default()` without blocking on interactive stdin, while piped stdin continues to accept empty input or JSON `ConfigOverrides` payloads.
- **External knowledge acquisition boundary (`docs/architecture-and-security.md`):** Documents `CitedTransport` + `RetrievalPolicy` (`crates/memoria-core/src/cited_retrieval.rs`) and `ShareEnvelope` (`crates/memoria-core/src/share_intake.rs`) as the provider-independent boundary for external retrieval adapters (e.g., Exa) without adding network dependencies to `memoria-core`.

## Public README navigation

The Orbit wordmark in README.md links to https://decapodlabs.ai/#memoria. GitHub renders the repository asset `assets/memoria-orbit.gif` as a single linked image. The README uses a commit-specific raw image URL so cached copies of earlier ribbons cannot mask a release. Update the URL when publishing a replacement. The primary 880 × 656 animated WebP preserves smooth gradients and partial transparency at twice the 440px display width. The transparent 780 × 582 GIF fallback fits the white Memoria lettering to the moving orange opening over 72 frames. The copyable prompt below the installer is optional and asks agents to retain important knowledge selectively. The website handles the moving target inside the ribbon and links back to the public Memoria repository.

The link has a fixed destination. It carries no private repository name, note identifiers or query content. Installation remains a separate action through the Install Memoria link. Reading the README and using Memoria locally require no request to decapodlabs.ai.

## Product Documentation Publication Interface (`docs/docs.json`)

Repository-owned user documentation lives under `docs/` (`docs/index.md`, `docs/xkcd-quickstart.md`, `docs/getting-started.md`, `docs/installation.md`, `docs/interchangeable-librarian.md`, `docs/capturing-and-recalling.md`, `docs/time-provenance-and-truth.md`, `docs/isolation-and-privacy.md`, `docs/examples.md`, `docs/sync-backup-and-migration.md`, `docs/decapod-integration.md`, `docs/cli-reference.md`, `docs/architecture-and-security.md`, `docs/limitations-and-troubleshooting.md`) and is indexed by `docs/docs.json` (`schema_version: "1.0.0"`, `route_base: "/docs/memoria/"`).

`docs/index.md` answers "Does it live in my agent?", leads with the `#130` two-agent xkcd quickstart (`slug: "xkcd-quickstart"`) linked from `README.md` beside **Install Memoria**, and honestly separates implemented behavior from planned gaps for `#132` and `#133`. The end-to-end two-agent handoff and its five failure modes (unreadable bookmark, denied write, pending PR on protected `main`, wrong repository, and revoked read access) are verified offline by `tests/xkcd_quickstart_131.rs` (`#131`).

`DecapodLabs/decapodlabs.github.io` consumes `docs/docs.json` and the referenced Markdown files via its deterministic `scripts/build-docs.ts` publisher to render `https://decapodlabs.ai/docs/memoria/` without duplicating Markdown content across repositories. User-facing documentation under `docs/` is strictly separated from `.decapod/managed/specs/` (which are engineering/governance specifications) and never links to `.decapod/managed/specs/`. Every documented CLI command, flag, configuration key, and availability status (`Available` vs `Planned`) is verified directly against `src/main.rs`, `src/config.rs`, `Cargo.toml`, and `.github/workflows/`.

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
| Shared second-brain boundaries & forwarded-reference isolation (#194) | `memoria store-boundaries` / `memoria store-boundaries --check` / `memoria verify-forwarded-reference` (plus `store_boundaries` in `discover`, `setup`, `verify-provenance`, destination/audience fields on `remember`/`revise`, `repo_path`+`filter` on `recover-research`, and `--redact-counts` on `export`) | Local Git config (`memoria.storeId`, `memoria.storeKind`, `memoria.audience`, `memoria.participantRole`, `memoria.writerAllowedSigners`), stdin JSON (`EnforcementRequest`, `ForwardedReferenceRequest`, `RememberRequest`, `ReviseRequest`) | None for boundary/reference checks; guarded Git writes on `remember`/`revise` only after destination & role validation | JSON (`memoria.store_boundaries.v1`, `memoria.principal_roles.v1`, `memoria.forwarded_reference.v1`) with typed zero-PII errors (`UNSUPPORTED_ENFORCEMENT`, `AMBIGUOUS_DESTINATION`, `WRONG_STORE_ID`, `WRONG_STORE_KIND`, `AUDIENCE_MISMATCH`, `READ_ONLY_ROLE_DENIED`, `AMBIGUOUS_TARGET`, `FORWARDED_REFERENCE_DENIED`) | `tests/shared_second_brain_194.rs`, `docs/shared-second-brains.md` |
| Selective publication (#196) | `memoria publish-preview` / `memoria publish-apply` / `memoria publish-withdraw` (exposed in `discover` & `help`) | Private source `HEAD`, read-only destination config, optional `MEMORIA_HOST_AUTHORITY_FILE` / `host_authority_path`, strict stdin JSON (`SelectivePublishRequest` / `PublishWithdrawRequest`) | None on `publish-preview` or rejected drafts; independent destination `note-data/` commits + local private `.git/memoria-publications.json` only on approved `publish-apply` or `publish-withdraw` | JSON (`memoria.selective_publish.v1`) with `approval_digest`, `selection_content_digest`, zero-canary `omitted_summary`, `remote_verified`, `source_history_withheld: true`, `forge_visibility_unobservable_locally: true`, `prior_copies_non_recallable: true`, `history_irrevocable_in_git: true`, and `no_automatic_republication: true` | `tests/selective_publish_and_follow_196_195.rs`, `docs/selective-publication-and-following.md` |
| Independent cross-owner following (#195) | `memoria follow-add` / `follow-list` / `follow-remove` / `follow-refresh` / `follow-recall` / `follow-import` (exposed in `discover` & `help`) | Local `.git/memoria-follows.json`, isolated bare mirrors under `.git/memoria-follows/mirrors/<follow_id>/`, optional out-of-tree `allowed_signers_path`, strict stdin JSON | Local `.git/memoria-follows.json` & bare mirrors outside tracked `note-data/` (only deliberate `follow-import` with `authorized_local_import: true` commits brand-new local nodes + `note-data/aux/<id>.json`) | JSON (`memoria.follow.v1`) with explicit invariants (`bidirectional_access: false`, `transitive_follow: false`, `grants_authority: false`, `shares_credentials: false`), `verified_signing_principal`, `currency: "unknown"`, `permission_currency: "unknown"`, `quarantined`, `divergent_ref`, `replay_detected`, `truncated_or_incomplete_history`, `spoofed_publisher_detected`, and `dependent_review_candidates` | `tests/selective_publish_and_follow_196_195.rs`, `docs/selective-publication-and-following.md` |
| Mandatory 14-dimension schema & admission (#186, #127) | `memoria schema` / `memoria verify-classification [--file PATH]` / `memoria verify-staged` / `memoria verify-admission BASE CANDIDATE RECEIPT_PATH` (and embedded `classification_schema` in `memoria discover`) | Canonical `Field::ALL` schema, stdin/file classification JSON, staged index + `.git/memoria-admission.json`, or pinned `BASE..CANDIDATE` + `AdmissionReceipt` | None (read-only verification; `capture`/`remember`/`revise` require complete 14-field `classification` and emit `admission_receipt` without PII) | JSON with typed, redacted error codes (`CLASSIFICATION_OMITTED_FIELDS`, `CLASSIFICATION_DUPLICATE_FIELD`, `CLASSIFICATION_UNKNOWN_FIELD`, `CLASSIFICATION_RESERVED_CODE`, `CLASSIFICATION_LEGACY_METADATA_REJECTED`, `CLASSIFICATION_ADMISSION_MISSING`, `CLASSIFICATION_ADMISSION_INVALID`) | `tests/mandatory_classification_186_127.rs`, `tests/sync.rs`, `tests/protected_pr.rs` |
| JSON/automation | `memoria capture` | JSON on stdin and expected base (optional `archive_now`, `archive_age_secs`) | Pending branch (plus optional derived archive under `<git-common-dir>/memoria/`) | JSON with commit and branch | `tests/journey.rs`, `tests/archival.rs` |
| Archival | `memoria archive REV NOW CUTOFF` / `memoria archive-status REV NOW CUTOFF` | Pinned revision and incremental Git commit timestamps (never `mtime`) | Atomic `.tar.gz` + `state.json` under `<git-common-dir>/memoria/` (never `note-data/`) | JSON with status, `eligible_count`, `next_due_ts`, `archive_path` | `tests/archival.rs` |
| Selective index | `memoria index REV` | Pinned `note-data` tree | Disposable revision-bound `.json.gz` time partitions under `<git-common-dir>/memoria/index/<tree>/` | JSON with `partitions`, `nodes`, `index_bytes` | `tests/archival.rs` |
| Configuration | `memoria config` / `config --redacted` / `migrate-config` / `retention-preview` | `memoria.json`, root `config.toml` (via Decapod `config external`), `.decapod/config.toml` (`[repo].backend`), `git config memoria.*`, `MEMORIA_*` env | None (`migrate-config` writes `config.toml` reversibly while preserving `memoria.json`) | JSON with effective sync, retention, `[updates]`, and `backend_routing` settings, per-field `sources`, `conflicts`, and 6-level `precedence`; absent `config.toml` degrades gracefully if `decapod` is unavailable while present `config.toml` fails closed | `tests/sync.rs`, `tests/external_config_and_two_device_releases.rs`, `tests/cloud_routing_and_object_cli.rs` |
| S3-style object, ledger, archive, `data_handler` & live Dactyl cloud routing (#240) | `memoria object <put\|get\|head\|list>`, `memoria ledger <append\|stream>`, `memoria archive <seal\|list\|get>`, plus `memoria-core::{storage_backend, decapod_state, config_routing, data_handler, dactyl_transport}` (`DactylCloudTransport`, `DeviceKeySessionProvider`, additive Cargo features `cloud-dactyl`/`data-handler-{sqlite,neon,supabase}`) | `.decapod/config.toml` `[repo].backend`, local `GitFsBackend` (`note-data/{scale,objects_meta,refs_meta,ledgers,archives_meta}`), shared machine-local Cloud custody (`<XDG_DATA_HOME\|~/.local/share>/decapod/cloud-sessions/`), or live `CloudObjectStoreBackend<DactylCloudTransport>` (`dactyl-db =0.30.0` `CloudConnector` with DPoP + `decapod_req` v1) | Atomic objects, multi-ref CAS, hash-chained append-only ledgers, and immutable chunked archives (`memoria.object-store.v1`) | JSON with fail-closed SHA-256/hash-chain verification, typed commit/read/reconcile APIs (`commit_typed`, `read_typed`, `reconcile_commit`), and typed errors (`MEMORIA_OBJECT_EXISTS`, `MEMORIA_OBJECT_CORRUPT`, `MEMORIA_CAS_CONFLICT`, `MEMORIA_LEDGER_IDEMPOTENCY_CONFLICT`, `MEMORIA_LEDGER_CORRUPT`, `MEMORIA_ARCHIVE_IMMUTABLE_CONFLICT`, `CLOUD_AUTH_REQUIRED`, `CLOUD_TRANSPORT_UNAVAILABLE`); cloud/darkmatter mode never silently falls back to local Git/FS across CLI or MCP | `crates/memoria-core/tests/object_store_and_state_machine.rs`, `tests/cloud_routing_and_object_cli.rs`, `tests/dactyl_cloud_end_to_end.rs` |
| Data-only gate & sync | `memoria verify-data BASE CANDIDATE` / `memoria check-ci-diff BASE CANDIDATE` / `memoria sync` | Pending `refs/heads/memoria/*` branches and verified private remote | Fast-forward/reconciled `main`, verified private-remote push (never public `DecapodLabs/memoria`), and optional post-sync `[updates] auto_apply` flywheel (`ff_only` with truthful `push_status`/`sync_state` or `branch_only` pushing `refs/heads/memoria-upgrade/auto-*` to private remote) | JSON with `commit`, `nodes`, `labels`, `sync_state`, `drained`, `conflicts`, `remote_verified`, `app_update` (or zero-PII CI classification & integrity result for `check-ci-diff`) | `tests/sync.rs`, `tests/external_config_and_two_device_releases.rs` |
| Template upgrade & auto-update | `memoria auto-update` / `update-check` / `update [--approve COMMIT] [--allow-rollback] [--branch SLUG]` / `upgrade` / `upgrade-dry-run` / `verify-upgrade` | `HEAD` (`BASE`), lightweight `git ls-remote` pre-check (`main` or verified `vX.Y.Z` `latest` release tags), and single-fetch `UPSTREAM` commit | Pending `refs/heads/memoria-upgrade/<BRANCH>` or fast-forwarded `main` via Decapod `config upgrade-apply` (preserving `note-data/`, `config.toml`, `memoria.json` byte-for-byte) | JSON with status, `channel`, `upstream_ref`, `fast_path`, `authorization`, `note_data_tree`, `preserved_paths`, `nodes` | `tests/upgrade.rs`, `tests/external_config_and_two_device_releases.rs` |
| Lifecycle ops | `memoria export REV FMT [OUT] [MAX_SENS]` / `privacy-audit REV` / `redact BASE ID BRANCH` / `dedupe REV` / `contradictions REV` | Pinned Git revision | None (or pending branch for `redact` / file for `export`) | JSON (or `.tar.gz` / Markdown exit bundle; filtered exports render from one `PermittedExportView`, failing closed on unset/invalid sensitivity and pruning excluded dictionaries/edges/aliases) | `tests/lifecycle.rs` |
| Ingest & blobs | `memoria inbox-list` / `import-bookmarks PATH` / `import-messages PATH` / `check-url URL` / `blob-put PATH` / `blob-verify SHA256` | Local files / URLs (zero network) | Staged inbox & SHA-256 blobs under `<git-common-dir>/memoria/` (outside `note-data/`) | JSON | `tests/ingest.rs` |
| Retrieval & security | `memoria rank` / `recover-research` / `resurface-context` / `evidence REV QUERY NOW [LIMIT]` / `scan-injection REV [NODE_ID]` | Pinned Git revision (stdin JSON for `rank`, `recover-research`, `resurface-context`; `rank` supports optional `time_from`, `time_to`, `labels`, `include_graph_hops`, `min_score`, `fuzzy_vocab_budget`, `fuzzy_candidate_budget`, `denied_sources`) | None (read-only, offline) | JSON (typed evidence resolving explicit supersession/contradictions before selection (#82), serialized JSON byte-based context budgets with deterministic oversized skipping and `empty_reason` (#86), offline stemming/synonym/temporal/graph hybrid ranking (#71), bounded fuzzy candidate selection past 2,000 records with explicit `coverage` (`complete`/`bounded`), per-hit `match_kind` (`textual_resemblance`/`recorded_link`/`inferred_association`), `reason`, `functional_equivalence_inferred: false`, `no_credible_match`, and denied-store-isolated `recover-research` (#133), read-only evidence freshness evaluator (#85), non-executable data envelopes) | `tests/retrieval.rs`, `tests/fuzzy_retrieval_133.rs` |
| Evolving relevance (#132) | `memoria save-link` / `why-then LINK_ID` / `why-now [LINK_ID REV UNIX_SECONDS]` / `link-comment` / `revise-interpretation` / `inspect-link LINK_ID` | Pinned Git revision + store-scoped `<git-common-dir>/memoria/relevance/<link_id>.json` (stdin JSON for `save-link`, `why-now`, `link-comment`, `revise-interpretation`; optional positional form for `why-now`) | Atomic `<git-common-dir>/memoria/relevance/<link_id>.json` (outside `note-data/`; never mutates `source_material` after T0) | JSON with `schema_version`, `source_sha256`, `source_unmodified`, `reason_state` (`attributed` or `unknown`), strictly separated `user_commentary` (`author: "user"`) and `agent_interpretations` (`author: "agent"`, `status: active\|superseded\|contradicted\|withdrawn`), `highlighted_passages`, `supporting_evidence`, `excluded_evidence_count`, `cache_hit`, and `llm_invoked: false` | `tests/evolving_relevance_132.rs` |
| Standalone embedded core (#109) | `memoria_core::engine::MemoriaEngine::open(repo_root)` / `memoria core-info` | Repository-bound Git objects (`note-data/graph`, `note-data/<id>`, optional `note-data/aux/<id>.json`) | Pending branches and atomic `git update-ref --stdin` CAS conditional writes; zero Decapod dependency or executable invocation | Typed Rust API (`CORE_API_VERSION = "1.0.0"`, v2 256-byte wire contract, backward compatible with older minimal repos) | `crates/memoria-core/tests/core_engine.rs`, `tests/embedded_cli_parity.rs` |
| Embeddable `memoria-core` v0.2.0, Glacier v2 & pure-Git transport (#179, #180, #181) | `memoria_core::{DatagramPlane, Metadata, NodeKind, RecordId, Sensitivity}`, `memoria_core::codec::sha256_hex`, `memoria_core::git_transport::{GitBatchReader, PartialCloneOptions, RefCasOp, atomic_push_refs_cas, atomic_update_refs_local, commit_files_to_writer_ref, fetch_targeted_refs, git_in_dir, is_bare_git_repository, is_git_repository, partial_clone_blobless, push_writer_ref_with_retry, resolve_ref_opt, writer_ref_name}`, `memoria_core::scale_store::{GlacierBitemporal, GlacierBitemporalStatus, GlacierV2Record, GlacierV2Query, MAX_DATAGRAM_PAYLOAD_BYTES, ScaleStore, decode_v2_records, encode_v2_records, normalize_words}`, `memoria_core::librarian::{LibrarianQueryCache, librarian_query_glacier_v2}`, `MemoriaEngine::{is_bare, batch_reader, fetch_targeted_refs, atomic_update_refs_local, atomic_push_refs_cas, commit_files_to_writer_ref, push_writer_ref_with_retry, rollup_writer_refs_two_parent, capture_glacier_v2_cas, query_glacier_v2, read_glacier_overflow, migrate_to_glacier_v2}` (re-exported via root `memoria`) | Worktree or bare Git repositories (`note-data/active/writers/**`, `note-data/archives_v2/**`, `note-data/routing/v2_directory.bin`, `note-data/routing/deltas/**`, `note-data/aux/<xx>/<sha>.blob`, `note-data/edges/**`) | Sharded writer segments, tiered `.rdlt`/`.adlt` deltas, immutable `MMBA0002`/`MLED0002` archives, and atomic local/remote multi-ref CAS commits; zero Decapod dependency or subprocesses | Semver `0.2.0` workspace crates (`memoria-core` + `memoria-ai` pinning `=0.2.0`), `core_info()` reporting `glacier_v2`, `bare_repo_supported`, `partial_clone_supported`, `multi_ref_cas_supported`, `datagram_planes`, and zero `decapod.upgrade` contract leakage in `store::discover()` | `tests/phase0_memoria_core_v02_179_180_181.rs`, `crates/memoria-core/tests/core_engine.rs`, `packaging/test_release.py` |
| Bitemporal recall & lineage (#100-#102, #110) | `memoria bitemporal-recall` / `lineage` / `edges` / `review-dependencies` / `evidence-v2` | Pinned Git revisions, `Graph::bitemporal`, explicit edges, hot + archive tiers | None (strictly read-only, offline) | JSON with valid-time/known-time separation, scoped exceptions (`Path > Repository > Domain > Global`), negative applicability, expired conditions, tight-budget contradiction visibility, `frequency_weight = 0.0`, withdrawn guidance suppression across recall/index/summary/export, authorized historical queries subject to retention/redaction, and measured I/O | `tests/bitemporal_known_answer.rs`, `tests/lineage_and_edges.rs`, `tests/dependency_review.rs` |
| Identity generator | `memoria mascot <svg\|gif\|html\|geometry\|all> [OUT]` | Canonical `MascotSpec` & spectral stops | Generated on demand, untracked by default: `assets/memoria.svg`, `assets/memoria.gif`, `assets/memoria-interactive.html` (or JSON stdout) | Deterministic SVG/GIF89a/HTML/JSON previews. The README uses separate Orbit assets. | `tests/mascot.rs` |
| Glacier scalable CLI (`memoria.scale.v1`) | `memoria migrate-glacier BASE BRANCH` / `get REV ID` / `scale-deps REV ID [HOPS] [MAX]` / `scale-history ID REV1 [REV2...]` (plus transparent Glacier dispatch in `status`, `lookup`, `rank`, `capture`, `sync`, `verify-data`, `check-ci-diff`) | Pinned Git revision (O(1) paged `.rtg`/`.led`/`.mba`/`.adj` blobs via batched `git cat-file --batch`, zero full-corpus scans, 256-byte datagram enforcement) | Pending `refs/heads/memoria/<branch>` via O(1) `git fast-import` with automatic 4,096-record archive rollover | JSON with `storage_format: "memoria.scale.v1"`, `io_stats`, advisory `report` (`auto_invalidated: false`, `blocks_inflated: 0`), and cross-tier `occurrences` (`v2_flat` + `active` + `sealed_archive`) | `tests/glacier_cli_qualification.rs`, `tests/scale_qualification_50m.rs`, `docs/benchmarks/glacier-cli-and-50m-qualification.md` |
| Embedded Rust core (#109) | `memoria_core::engine::MemoriaEngine::open(repo_root)` / `memoria core-info` | Repository-bound Git objects (`note-data/graph`, `note-data/<id>`, optional `note-data/aux/<id>.json`) | Pending branches and atomic CAS ref updates (`capture_conditional` via `git update-ref --stdin`); zero Decapod dependency or executable invocation | Typed Rust API (`CORE_API_VERSION = "1.0.0"`, v2 256-byte wire contract, backward compatible with older minimal repos) | `crates/memoria-core/tests/core_engine.rs`, `tests/embedded_cli_parity.rs` |
| Conversation provenance & symptom recall (#112-#114) | `memoria capture-provenance` / `conversation-recall` / `client-capabilities` (and `MemoriaEngine::capture_conversation_notes`, `read_provenance`, `list_provenance`, `conversation_recall`) | Stdin JSON (`ConversationCaptureRequest` / `ConversationRecallRequest`), `note-data/aux/<id>.json`, `<git-common-dir>/memoria/state.json` | Pending branch with 256-byte wire datagrams + `note-data/aux/<id>.json` provenance (read-only for recall/capabilities) | JSON (`memoria.provenance.v1`, `memoria.conversation_recall.v1`) with replay dedup, credential-stripped URLs, `locator_status` (`verified_available` vs `permitted_unavailable` vs `reference_only_no_locator`), zero-leak pre-ranking revocation filter, `later_corrections`, abstention, and `untrusted_data: true` envelopes | `tests/provenance_and_recall.rs`, `tests/cross_client_qualification.rs` |
| Local conversation indexing & revocation (#115, #116) | `memoria index-conversations` / `adapter-capabilities` / `revoke-conversation` (and `MemoriaEngine::index_conversations`, `adapter_capabilities`, `revoke_conversation`) | Stdin JSON (`IndexConversationsRequest` / `RevokeConversationRequest`) + read-only authorized local Codex/Claude JSONL, Cursor SQLite+WAL, and chat export roots | Rebuildable local `<index_dir>/index.json` + `checkpoint.json` outside Git (zero Git mutations; preview writes nothing) | JSON (`memoria.local_conversations.v1`) with per-source counts, bytes read, skipped unchanged files, peak RSS, sanitized quarantine/gaps, and replay-proof `#110` withdrawal tombstones | `tests/local_conversations_115_116.rs`, `tests/extended_qualification_126.rs` |
| Unified turn+note recall, handoff & ablation (#117, #118) | `memoria search-history` / `handoff` / `ablation-bench` (and `MemoriaEngine::search_history`, `portable_handoff`, `retrieval_ablation`) | Stdin JSON (`UnifiedSearchRequest` / `PortableHandoffRequest`), local conversation index, optional Git note revision | None (strictly read-only, offline) | JSON (`memoria.unified_recall.v1`, `memoria.portable_handoff.v1`, `memoria.retrieval_ablation.v1`) with thread grouping, bounded surrounding turns, source jumps, inert historical instructions, verified-only results, and frozen-budget ablation decision | `tests/recall_ablation_views_librarian_117_123.rs`, `tests/extended_qualification_126.rs` |
| Offline derived views, recurring refresh & personal librarian (#119, #123, #158, #139) | `memoria derived-view` / `librarian` / `librarian-boundaries` + `memoria_core::derived_views::{pin_recurring_question, record_corpus_change, refresh_pinned_question_cas, evaluate_question_authorized, export_authorized_views, resolve_independent_origins}` | Stdin JSON / Rust structs with host-bound `LibrarianGrant` outside the prompt | Local derived view JSON store with CAS `evidence_epoch` fencing (read-only for `librarian`, `librarian-boundaries`, and authorized exports) | JSON (`memoria.derived_view.v1`, `memoria.personal_librarian.v1`) with canonical origin/lineage accounting (copies/cycles/unknown lineage/transitive withdrawal), `Current` vs `AsOf` pinned subscriptions, conservative invalidation, `AnswerChangeDelta`, `authority_to_act: false`, full-scope-digest cache isolation, multi-source permission intersection, and zero-leakage canary non-interference | `tests/recall_ablation_views_librarian_117_123.rs`, `tests/p0_refresh_and_verified_fix_158_159.rs`, `tests/prism_and_audience_isolation_135_139.rs` |
| Day-zero verified-fix recall, bounded RRF & PRISM relevance (#159, #160, #135) | `memoria_core::unified_recall::{search_verified_fixes, fuse_bounded_rrf}` + `memoria_core::prism::{derive_prism_relevance, build_disposable_prism_index}` | Local conversation index, optional authorized Git checkout (read-only), active/Glacier/local history items under `#139` `LibrarianGrant` | None (strictly read-only, offline; disposable PRISM index rebuilt in memory from permitted data) | JSON (`memoria.verified_fix_recall.v1`, `memoria.prism_relevance.v1`, `memoria.benchmark_160.v1`) with correlated `ExecutionOutcome`, checkout `unchanged`/`changed`/`unavailable` applicability, per-channel RRF contributions, typed PRISM reasons without permanent persona (`persona_persisted: false`), and graceful fallback to ordinary scoped retrieval | `tests/p0_refresh_and_verified_fix_158_159.rs`, `tests/prism_and_audience_isolation_135_139.rs`, `tests/benchmark_160_rrf.rs`, `docs/benchmarks/issue-160-first-useful-recall-and-rrf.md` |
| Native share intake, reading list & cited retrieval (#120-#122) | `memoria share-enqueue` / `share-queue` / `share-drain` / `reading-save` / `reading-state` / `reading-search` / `cited-recall` (plus `MemoriaEngine` methods and `platforms/macos/ShareToMemoria/memoria-share-macos.swift`) | Stdin JSON envelopes, `<git-common-dir>/memoria/share-queue/`, `note-data/aux/<id>.json`, pluggable `CitedTransport` | Atomic local share queue (`pending`/`saved`/`retryable_failure`) and pending Git branches preserving 256-byte datagrams (`reading-search` and `cited-recall` are strictly read-only) | Sanitized diagnostics (zero credentials/private URLs/content), `memoria.share.envelope.v1`, `memoria.reading_list.v1`, `memoria.cited_passage.v1` with `AuthorStatement` vs `DerivedSummary`, distinct `fetch_status`/`extraction_status`/`searchable_coverage`, and #110 withdrawal suppression | `tests/share_reading_cited.rs`, `platforms/README.md` |
| RPC/plugin | | | | | |
| Event/file boundary | | | | | |

### Local pilot
Run `cargo test --locked --test journey` with Rust and Git. The test captures linked notes in a temporary repository, clones the pending branch and checks historical lookup offline. For private data, validate the pending branch with `memoria verify BASE CANDIDATE` before review. Capture leaves HEAD and the working tree unchanged.

### Lineage, Edges & Dependency Review (`#100–#103`)
`memoria lineage`, `memoria edges`, `memoria review-dependencies`, and `memoria evidence-v2` expose deterministic revision-pinned lineage, typed edge classification, and advisory reverse-dependency reconsideration without mutating canonical `note-data/`.

### Provenance Capture & Symptom Recall (`#112`, `#113`, `#114`)
`memoria capture-conversation`, `memoria client-capabilities`, and `memoria symptom-recall` expose cross-client conversation provenance and symptom recall over `memoria-core`.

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

- CLI/RPC/protocol surfaces (5): `crates/memoria-core/src/lib.rs`, `src/lib.rs`, `src/main.rs`, `src/mcp.rs`, `tests/mcp_qualification_182.rs`
- Manifest authority path: `.decapod/managed/.manifest.json`
<!-- decapod:codebase-contract:end -->

<!-- decapod:codebase-attestation:start -->

## Codebase Attestation

- Repository signal fingerprint: `ee8863eb654529197cada6ed8bbd4c844df1c97af51264416c6d6caffcf15b0e`
- Significant implementation surfaces: `.github/` (5 files), `Cargo.lock/` (1 files), `Cargo.toml/` (1 files), `README.md/` (1 files), `crates/` (45 files), `docs/` (1 files), `packaging/` (6 files), `platforms/` (3 files), `src/` (13 files), `tests/` (62 files)
- Refreshed from the current codebase by `decapod rpc --op specs.refresh`
<!-- decapod:codebase-attestation:end -->

`memoria update-check` performs a read-only upstream check (`update_available`, `up_to_date`, or `offline` without blocking local reads). `memoria update [--approve COMMIT] [--allow-rollback]` enforces the `#77` release gate (exact owner approval or locally configured SSH `memoria.updateAllowedSigners` verification plus anti-replay rollback protection), preserves `note-data/`, `memoria.json`, and `config.toml`, and returns `updated` or `up_to_date` without publishing notes.

## External Root Configuration & Kernel-Governed Upgrades (#77, #78, #79)
- Root `config.toml` is declared under `[[external_configs]]` (`namespace = "memoria"`, `presence = "optional"`, `protect_on_upgrade = true`) in `.decapod/config.toml` alongside `[upgrade].preserve_paths = ["memoria.json", "note-data"]`.
- `src/decapod_kernel.rs` delegates preservation lookup, upgrade planning, verification, fast-forward application, and external TOML resolution to `decapod v0.196.4` (`decapod config preservation`, `upgrade-plan`, `upgrade-verify`, `upgrade-apply`, `config external`) with zero duplicate TOML parser or independent policy engine, failing closed on unsupported kernel versions (`KERNEL_UNSUPPORTED`) or upstream policy removal (`UPGRADE_POLICY_DOWNGRADE`).
- `memoria config --redacted`, `memoria migrate-config`, `memoria retention-preview REV [UNIX_SECONDS]`, and `memoria update --branch SLUG [--approve COMMIT]` extend PR #94's trusted release gate with deterministic 6-level config precedence, conflict reporting, reversible migration, safe read-only retention previews (`auto_purge_executed: false`, `history_retained_in_git: true`), and protected-branch upgrade delivery.

## Config-Driven Auto-Update Flywheel (`memoria auto-update`)
- Root `config.toml` `[updates]` (`check_on_session_start`, `auto_apply`, `channel`, `mode`, `check_interval_hours`) is declared under `[[external_configs]]` in `.decapod/config.toml` and resolved via Decapod v0.196.4.
- `memoria auto-update` obeys `[updates]` (instant interval cache in `.git/memoria-last-update-check`, offline tolerance, `ff_only` or `branch_only` application).
- When `updates.auto_apply = true`, `memoria sync` / `memoria capture` (`auto_merge: true`) runs the post-sync auto-update flywheel automatically after note durability is guaranteed, refreshing mainline template files (including `README.md`) while preserving `note-data/`, `config.toml`, and `memoria.json`.

## PRISM qualification
The local `prism-relevance` command accepts a JSON request, history, lineage map and withdrawn keys via stdin as defined by `PrismInput` in src/main.rs. It returns relevance reasons only for the supplied data. The caller must supply authorized data and authentic grants. This pure transformation never fetches private history. Ordinary `rank` remains the default retrieval path.

## Native Rust Stdio MCP Interface (`src/mcp.rs`, `#182`, `#212`)

- **Entrypoints:** `memoria [--store <PATH>] mcp schema [--allow-writes]` and `memoria [--store <PATH>] mcp serve [--framing jsonl|content-length] [--allow-writes]`.
- **Store scoping & fail-closed boundaries:** Tool arguments cannot override the configured `--store` / `MEMORIA_STORE` (`store_override_denied`). Default mode is read-only (`memoria_recall`, `memoria_provenance`, `memoria_status`, `memoria_scan_injection`); write tools (`memoria_remember`, `memoria_revise`) require explicit `--allow-writes` (`read_only_session_denied` otherwise) and preserve mandatory 14-field classification and append-only revision lineage. Destructive host memory verbs (`memory_write`, `memory_delete`) are refused by design (`destructive_mutation_unsupported`).
- **Verification:** Covered by `tests/mcp_qualification_182.rs` and the sanitized Omnigent `0.27.0` qualification report in `docs/benchmarks/issue-212-omnigent-qualification.md`.

- **Release-profile MCP verification:** `target/release/memoria` (`SHA-256: ad86b7c4d90ab2c44f1fd37129d8798fb9a99689f0b543ec9a58c56487fd02c3`) independently qualified separately from dev build across Content-Length & JSONL framing and `CLI <-> MCP` parity.

- **Spec review:** current-content-bound reviews recorded for INTERFACES, ARCHITECTURE, SECURITY, and OPERATIONS.

## Pure-Rust Codec Digest & Checksum Contract (`memoria_core::codec`)
- `memoria_core::codec::sha256_hex(&[u8]) -> String` emits deterministic lowercase 64-character hexadecimal FIPS 180-4 SHA-256 digests, verified by `crates/memoria-core/tests/crypto_reference_vectors.rs` across canonical NIST vectors, block-padding boundaries, 1M-byte repetition, and single-bit flip avalanche controls.
- `memoria_core::codec::crc32(&[u8]) -> u32` emits IEEE 802.3 / RFC 1952 CRC-32 checksums (`0x0000_0000` for empty input, `0xCBF4_3926` for `b"123456789"`), verified with single-bit flip negative controls.

## Long-Note Overflow & Single-Version Packaging Contracts (`#182`, `#183`, `#212`)
- **`remember` / `recall` / `provenance` overflow fields (`src/ops.rs`, `src/mcp.rs`):** `remember` returns additive `overflow_sha256` and `overflow_len` when storing >240B or multi-chunk logical notes in `note-data/aux/<root_id>.json`. `recall` and `provenance` return the canonical root `node_id`, verbatim reconstructed `text`, optional `matched_chunk_id`, `overflow_verified: true|false`, and `overflow_sha256`, failing explicitly with `MISSING_OVERFLOW_DATA` or `CORRUPT_OVERFLOW_DATA` (both CLI exit non-zero and MCP `isError: true`) when a declared `long_body` overflow blob is missing or tampered.
- **Released vs. `v0.3.0` candidate MCP & workspace package boundary:** Previously published `v0.2.0` (`memoria-ai 0.2.0` on `crates.io`) does not ship `memoria mcp`. The `v0.3.0` release candidate bumps `[workspace.package].version` to `"0.3.0"` and pins `memoria-core = { path = "crates/memoria-core", version = "=0.3.0" }` (`Cargo.toml`, `Cargo.lock`), so `memoria --version` reports `{"name": "memoria", "crate_name": "memoria-ai", "version": "0.3.0", ...}` and packages native Rust stdio MCP (`src/mcp.rs`), verified across `Content-Length` and `JSONL` framing, `CLI <-> MCP` parity, concurrent interrupted sync, and OS-ACL / `FileBackedHostAuthority` cross-principal boundaries (`tests/mcp_qualification_182.rs`).
- **Release preparation CLI (`packaging/release.py`):** `python3 packaging/release.py prepare [X.Y.Z] [--repo-root PATH] [--json]` emits `memoria.release-prepare.v1` JSON (`version`, `tag`, `core_pin`, `changed`, `changed_files`), deriving both workspace version and exact `=X.Y.Z` sibling pin + `Cargo.lock` refresh from a single reviewed version and returning `changed: false` on idempotent replay. Applied for `0.3.0` (`"version": "0.3.0"`, `"tag": "v0.3.0"`, `"core_pin": "=0.3.0"`).
