## Read-only index checks

Check the disposable partition manifest, hashes and visible rank document bindings separately from the canonical snapshot. Reuse the archive module and codec.

## Omission and identity replay

Resolve outstanding obligations and aliases from the same scoped event history. Check disputes on supporting records before admitting evidence and apply the open-request filter before pagination.

## Monotonic Scope Algebra & Host-Mediated Recall (`#199`, `#200`)

`crates/memoria-core/src/librarian.rs` models explicit `ScopeConstraint` (`Any | Set | None`) intersections, conjunctive order-invariant `SourceAccessBoundary.constituent_boundaries`, and `HostAuthorityProvider` (`FileBackedHostAuthority`) for `librarian_query_mediated` (exposed in `src/main.rs` as `memoria librarian-mediated` bound via `MEMORIA_HOST_AUTHORITY_FILE`). `crates/memoria-core/src/derived_views.rs` gates derived claims on complete evidence closure and fail-closed `index_dir` loading.

## Scoped continuity and linked evidence

Derive handoffs, outstanding promises, addressed responses and disagreements on demand from the accepted graph. Reuse typed edges and immutable records without maintaining a parallel mailbox.

## Independent publication evidence (#167)

Snapshot decoding and record_digest bind the datagram, its dictionaries and graph context. Provenance supplies Git object IDs. The reader resolves a separate trusted revision, recomputes the binding and checks first-parent history for introduction.

# Architecture

## Release delivery (#175, #185)

The release workflow uses the tagged commit for both native binaries and registry packages. The two publication jobs depend on successful builds for all four targets. Core indexing precedes the CLI upload. The Nix build and cold cache checks run independently, so a successful archive upload alone cannot establish cache availability.

## Project Purpose
Git-native, agent-curated private second brain: capture, catalogue, retrieve, correct, resurface, snapshot and recover personal knowledge in a repository you own, governed by Decapod

## Authoring Scope and Evidence
Project: Memoria. This is an initial authoring scaffold, not an implementation attestation.

Describe the configured project from purpose to architecture to implementation depth. Start with the whole product: its users, problem, outcomes, and boundaries; then explain the system and its components, interfaces, state, operations, security, and proof. Ground factual prose in the repository's config, README/product documentation, source paths and symbols, contracts, and tests. Distinguish implemented behavior, intended behavior, assumptions, and unresolved gaps. A narrow task changes the relevant part of this whole-project account; it must not replace project-wide identity with the latest task, release workflow, or tooling. Record task-specific scope and evidence in the current change's governance record. Templates and declared capabilities are authoring/proof obligations, not evidence that a runtime guarantee exists. Preserve authored prose during generated refreshes. If configured metadata and explicit project-level sections are absent, leave project identity unknown and ask for or author grounded context rather than promoting an arbitrary legacy/task line.

Use the seeded context below as a starting point to verify against repository sources. Replace example diagrams, suggested controls, targets, tables, and blank fields with source-grounded prose; mark non-applicable topics with a reason. Do not adopt a store, queue, server, CI provider, replay guarantee, or service level merely because it appears in a template.

## Direction
Repository-native files plus natural-language agent operation on existing Decapod primitives; no daemon, cloud, embeddings, or connectors in the MVP. Memoria is structured as a Cargo workspace separating the standalone offline engine crate `crates/memoria-core` (`memoria-core`, zero Decapod dependency and zero `decapod` binary invocation, `#109`) from the CLI/governance/sync/upgrade crate `memoria-ai` (`src/main.rs`, `src/ops.rs`, `src/relevance.rs`, `src/store.rs`, `src/decapod_kernel.rs`, `src/config.rs`, `src/sync.rs`, `src/upgrade.rs`, `src/pr_publish.rs`, `src/ingest.rs`, `src/mascot.rs`). `src/ops.rs` encapsulates the standalone CLI contract (`--version`, `--help`, `--store`/`--repo`, `MEMORIA_STORE`, `init`, `setup`, `remember`, `recall`, `revise`, `provenance`, `recover-store`) with deterministic 240-byte chunking, idempotent retry deduplication, label-assisted offline recall, and explicit `local`/`pending`/`durable` state reporting. `src/sync.rs::verify_single_append` (`verify-append`) verifies single-note v2 appends with bounded reads (`records_decoded: 1`, preexisting records unchanged, `pii_free: true`). Packaging ships `memoria-ai` (preserving binary `memoria` and library crate `memoria`), `flake.nix`, and `packaging/homebrew/memoria.rb`, with package-name and CLI identity invariants gated by `tests/ops_and_docs_142_144.rs`.

### Mandatory 14-Dimension Datagram Classification & Pre-Commit Admission (#186, #127, #162, #166)
- `crates/memoria-core/src/schema.rs`: Single canonical `#![forbid(unsafe_code)]` Rust schema validator, discovery contract (`schema_contract_json`), duplicate-key RFC 8259 raw JSON scanner (`reject_duplicate_json_keys`), exact-candidate admission receipt (`AdmissionReceipt`, `AdmittedRecordBinding`), predicate parser (`parse_predicate_json`), and contextual ordinal rank boost (`contextual_ordinal_rank_boost`, strictly ordinal-only with zero categorical magnitude). Derived directly from `Field::ALL`, `VERSION=2`, and `PRESENCE_MASK=0x3fff` in `crates/memoria-core/src/lib.rs`.

### Shared Second-Brain Domain Contracts & Multi-Store Isolation (#194)
- `crates/memoria-core/src/shared_domain.rs` (re-exported via `src/lib.rs` and wired into `src/main.rs` and `src/ops.rs`): Pure-Rust `#![forbid(unsafe_code)]` contract module implementing the explicit 5-role principal model (`store_owner`, `repository_principal`, `delegated_agent`, `recipient_identity`, `verified_signing_principal`/`verified_writer`), machine-readable Git clone & enforcement boundary contract (`store_boundaries_json`, `validate_enforcement_request` rejecting unsupported full-clone per-record ACLs, unenforceable write-limited shared branches, and impossible copy-recall claims with `UNSUPPORTED_ENFORCEMENT`), fail-closed zero-PII destination/audience/role binding (`DestinationSpec`, `StoreBindingContext`, `validate_destination_binding`), and uniform zero-oracle forwarded-reference isolation (`verify_forwarded_reference_isolation`).
- `crates/memoria-core/src/store.rs::commit_prepared`: Honors `commit.gpgsign = true` (passing `-S` to `git commit-tree`, matching `src/sync.rs::commit_tree_on`) so SSH-signed human captures and revisions via `capture`, `remember`, `revise`, and Glacier `glacier_capture` carry real cryptographic signatures when configured.
- `src/ops.rs::{remember, recall, revise, setup_store, verify_provenance, verify_forwarded_reference_cli}`: Enforces destination/audience/store-ID/read-only-role binding before any Git mutation; blocks ambiguous `revise` queries fail-closed (`AMBIGUOUS_TARGET`) with candidate node IDs only; populates structured `Edge.{reason, asserted_by, source_revision}` on `revise` supersession edges; permits safe ID re-allocation collision retry on concurrent `supersedes` additions only when `target_id` remains unchanged at the remote tip; applies `req.filter` and `[REDACTED]` exclusion across `recall` label-posting fallback and `evidence_query_filtered`; exposes explicit offline `currency: "unknown"`, `permission_currency: "unknown"`, `revocation_status_unverifiable_offline`, `prior_copies_non_recallable: true`, `non_transferable_authority: true`, and 5-role principal breakdowns across `setup_store`, `recall`, and `verify_provenance`.
- `crates/memoria-core/src/retrieval.rs::{recover_related_research, evidence_query_filtered}`, `crates/memoria-core/src/glacier_cli.rs::glacier_rank`, `crates/memoria-core/src/lineage.rs::note_lineage`, `crates/memoria-core/src/lifecycle.rs::export_rev_with_options`: Supports per-store `repo_path` via thread-local `with_repo_root` and passes `store.filter` through `recover_related_research` while skipping denied stores before any Git/DF-IDF read; filters `req.denied_sources` and `req.labels` before scoring and DF/IDF computation in `glacier_rank`; and redacts omitted sensitivity counts (`restricted_versions_omitted`, `excluded_by_sensitivity`) to `null` on shared/read-only stores or when `--redact-counts` / `redact_omitted_counts: true` is requested.

### Selective Publication & Independent Following (`#196`, `#195`, completing `#194`)
- `crates/memoria-core/src/selective_publish.rs` (`publish_preview`, `publish_apply`, `publish_withdraw`): Pure-Rust `#![forbid(unsafe_code)]` selective publication engine constructing completely independent destination Git transactions (`note-data/` v2 datagrams + remapped dictionaries, never ancestry transfers from private source commits). Consumes `#199` monotonic `ScopeConstraint` / `LibrarianGrant` / `intersect_source_permissions` and `#200` `FileBackedHostAuthority` (`MEMORIA_HOST_AUTHORITY_FILE` / `host_authority_path`) requiring explicit `Promote` authority on both source and destination while keeping standalone `owner_local_authorized` publication usable. Computes deterministic SHA-256 `approval_digest` over canonical relative-ID (`1..N`) outgoing projections, source revision, destination binding, visibility (`public` | `restricted_group`), audience, and `authority_epoch`; screens payloads/labels/sources/edges/attachments with `inspect_untrusted_text`, `redact_sensitive_text`, local-path guards, and canary checks; validates 14D classification and wire framing in memory before touching Git; verifies `remote_verified` `main` readback, idempotent replay, 3-way destination reconciliation (`reconcile_v2_destination_commits`), local-only `.git/memoria-publications.json` mapping, and append-only destination withdrawal (`GuidanceStatus::Withdrawn` + `withdraws` notice).
- `crates/memoria-core/src/follow.rs` (`follow_add`, `follow_list`, `follow_remove`, `follow_refresh`, `follow_recall`, `follow_import`): Pure-Rust `#![forbid(unsafe_code)]` Git-native follow registry persisted strictly outside tracked `note-data/` in `<git-dir>/memoria-follows.json` with isolated bare read-only mirrors under `<git-dir>/memoria-follows/mirrors/<follow_id>/`. Fetches explicitly on demand into a staging ref before atomic checkpoint commit (surviving duplicate and interrupted fetches); deduplicates by immutable `(store_id, revision)`; detects divergent refs / force-push rewrites, forks/replays, truncated/shallow history, renamed publishers (keyed by immutable `store_id` + SSH signing key), spoofed signers against out-of-tree `allowed_signers_path`, and revoked access; quarantines untrusted injections on refresh and recall; surfaces `#168`/`#169` dependent review candidates across followed and locally imported records; and restricts local retention (`follow_import`) to explicit non-recursive `authorized_local_import: true` selections with mandatory 14D classification and external attribution in `AuxiliaryRecord.metadata["follow_import"]` without modifying existing personal facts or owner preferences.
- `crates/memoria-core/src/admission.rs` & `packaging/hooks/pre-commit`: Shared pre-commit and exact-candidate admission verifier (`verify_data_only`, `verify_tree`, `verify_tree_with_admission`, `verify_staged`, `verify_admission_with_receipt`) binding every changed/added datagram's `(id, metadata.bits(), metadata.presence(), payload_sha256)` to the exact candidate `(base, tree)` and `assessed_mask == 0x3fff` before commit or ref mutation, while preserving read compatibility for legacy v2 records without retroactive reclassification.
- `crates/memoria-core/src/store.rs`, `src/ops.rs`, `src/main.rs`, `crates/memoria-core/src/{reading_list,cited_retrieval,lifecycle,provenance,share_intake}.rs`: Runtime enforcement across all write paths (`remember` + every chunk, `revise`, `capture`, internal writers, and Glacier `glacier_capture`) with zero silent defaults, zero clamping, and zero default `Verified` upgrades. Explicit `unknown` (presence bit clear + zero wire slot) remains distinct from known zero (`priority = 0` / `P0`: presence bit set + zero wire slot) and omitted input (hard rejection).
- `crates/memoria-core/src/scale_store.rs` & `glacier_cli.rs`: Backward-compatible 6-byte `Metadata` trailer (bit 7 `0x80` on `lc` in `encode_record`/`decode_records`) preserving all 14 dimensions across active and sealed Glacier `.mba` archives and validating via `Metadata::decode` during `verify_glacier_blobs`.
- `crates/memoria-core/src/retrieval.rs`, `archive.rs`, `unified_recall.rs`, `bitemporal.rs`: Multidimensional `Predicate` filtering (`equal`/`eq`, `between`, `unknown`, `all`, `any`) and contextual ordinal rank boost parity across v2 unindexed, v2 indexed (`try_indexed_rank`), Glacier (`glacier_rank`), unified recall, and bitemporal recall, with conservative unknown-sensitivity enforcement.

### Embedded Core, Bitemporal Recall & Local Conversation Indexing (#100-#103, #109, #110, #112-#119, #123, #126)
- `crates/memoria-core/src/engine.rs`: Repository-bound, thread-safe `MemoriaEngine` embedded API (`CORE_API_VERSION = "1.0.0"`, `CoreError`, `WriteCondition`, `AuxiliaryRecord`, `core_info`) with atomic `git update-ref --stdin` CAS conditional writes and SHA-256-verified auxiliary records (`note-data/aux/<node_id>.json`) for long bodies (>240B), external IDs, and extra relations without altering the fixed 256-byte v2 wire datagram contract.
- `crates/memoria-core/src/bitemporal.rs`: Bitemporal recall (`bitemporal_recall`) separating valid time from known time, preserving source/observation/decision timestamps, precision, and unknown values, resolving scoped exceptions (`Path > Repository > Domain > Global`), negative applicability, expired conditions, tight-budget contradiction visibility, independent evidence dimensions (`frequency_weight = 0.0`), and withdrawn-guidance suppression across recall, derived indexes, summaries, and exports while preserving authorized historical queries subject to retention and redaction.
- `crates/memoria-core/src/edges.rs`, `lineage.rs`, `review.rs`: Canonical edge semantics (`#101`), offline Git-native note lineage (`#100`), and read-only reverse-dependency review (`#102`).
- `crates/memoria-core/src/provenance.rs`: Conversation & turn provenance capture (`#112`) storing structured `ConversationProvenance` (`memoria.provenance.v1`) in `AuxiliaryRecord.metadata["conversation_provenance"]` at `note-data/aux/<node_id>.json` while preserving the fixed 256-byte v2 wire datagram contract. Distinguishes `original_statement`, `hypothesis`, `correction`, and `verified_resolution`, marks absent/partial context (`ContextCompleteness`, `missing_fields`), deduplicates exact replays via deterministic `occurrence_key` while preserving overlapping spans, edited turns (`edit_revision`), branches (`branch_id`), and identical titles across clients, keeps transcripts optional (`reference_only` vs `offline_excerpt`), sanitizes/rejects URL credentials, and quarantines untrusted instructions.
- `crates/memoria-core/src/conversation_recall.rs`: Offline symptom-to-conversation recall (`#113`) over both Git-native active/archived snapshots (`conversation_recall`) and 50K+ `ScaleStore` immutable `.mba` block archives (`conversation_recall_scale`). Filters revoked, redacted, dismissed, expired-retention, and over-sensitivity records BEFORE IDF/ranking/counting (zero leaks), groups overlapping hits by canonical thread key (`client::conv[::branch]`) to prevent repeated-summary crowding, prefers diagnostic exchanges over incidental mentions or discarded theories, distinguishes `find_discussion` (preserving historical context + labeling `later_corrections`) from `current_fix`, abstains on insufficient evidence, surfaces clarifying questions when ambiguous, and never fabricates links.
- `crates/memoria-core/src/local_conversations.rs`: Read-only local conversation adapters (`#115`) and incremental, crash-safe, auditable indexing (`#116`, `#159`) stored strictly outside Git (`<index_dir>/index.json` + `<index_dir>/checkpoint.json`). Implements pure-Rust `#![forbid(unsafe_code)]` readers for Codex JSONL, Claude Code JSONL, Cursor SQLite 3 + committed WAL frame overlay (ignoring uncommitted WAL frames and detecting busy DBs), and ChatGPT/Markdown/JSON chat exports; enforces authorized roots, exclusions, and canonical symlink boundaries; applies `#84` secret redaction (`redact_secrets`) before persistence or diagnostics across text, tool inputs/outputs, and error fragments; parses and correlates tool calls and tool results by stable `tool_call_id` (`ExecutionOutcome::{Suggestion, Execution, Failure, Success, Unknown}`, `ToolExecutionRecord`) without letting prose mentions or unrelated later green runs fabricate verification; extracts file-path, symbol, error-fragment, and Git-revision facets; verifies 512-byte tail hashes on appends and full content SHA-256 on same-size files so same-size in-place rewrites match clean rebuilds while 1-turn appends reread only the appended bytes; records sanitized quarantine entries and visible gaps for malformed/partial records; distinguishes `deleted_at_source`, `transiently_unavailable`, and `withdrawn`; and blocks replay resurrection after `#110` revocation.
- `crates/memoria-core/src/unified_recall.rs`: Unified offline search over original local turns alongside canonical Git notes (`search_turns_and_notes`, `#117`), day-zero verified-fix recall (`search_verified_fixes`, `#159`) with structured path/symbol/tool/error/outcome/project/time filters, read-only Git checkout applicability comparison (`unchanged`/`changed`/`unavailable`), and multiplicative outcome boosting gated by `min_score` so unanswerable queries abstain cleanly; portable cross-client handoffs (`build_portable_handoff`, `#117`); bounded origin-deduplicated Reciprocal Rank Fusion (`fuse_bounded_rrf`, `#160`) with per-channel contributions and deterministic tie-breaking; and reproducible ablation/benchmark suites (`tests/benchmark_160_rrf.rs`, `docs/benchmarks/issue-160-first-useful-recall-and-rrf.md`).
- `crates/memoria-core/src/derived_views.rs`: Optional offline derived views for recurring questions (`handle_derived_view`, `evaluate_question`, `evaluate_question_authorized`, `pin_recurring_question`, `record_corpus_change`, `refresh_pinned_question_cas`, `export_authorized_views`, `resolve_independent_origins`, `#119`, `#158`, `#139`) with canonical origin/lineage accounting collapsing copies, reimports, and cyclic summaries while flagging unknown lineage as uncertain independence and transitively invalidating copies when a primary origin is withdrawn; pinned recurring questions distinguishing `Current` vs `AsOf` time semantics, conservative invalidation on out-of-citation changes, CAS epoch fencing rejecting stale refresh writes, structured `AnswerChangeDelta`, explicit `agent_interpretation_gaps` without fabricated prose, `#139` grant enforcement before derivation/delivery/export, and `authority_to_act: false, authority_to_publish: false`.
- `crates/memoria-core/src/librarian.rs`: Optional read-only personal librarian capability (`librarian_query_with_cache`, `os_isolation_boundaries`, `LibrarianGrant::scope_digest`, `LibrarianGrant::permits_source`, `intersect_source_permissions`, `#123`, `#139`) binding caller, audience, purpose, permitted stores/roots/projects, and separated `search`/`disclose`/`cite`/`export`/`promote` actions strictly outside the prompt, ignoring self-asserted prompt roles, enforcing anti-proxy and multi-source permission intersection, full-scope-digest cache isolation so broader cached answers never transfer into narrower contexts, pre-ranking restriction + delivery-time expiry/revocation recheck, and byte-for-byte identical zero-leakage canary non-interference.
- `crates/memoria-core/src/prism.rs`: Offline PRISM relevance engine (`derive_prism_relevance`, `build_disposable_prism_index`, `#135`, `#139`) deriving bounded, attributable relevance reasons (`ExplicitInterest`, `CurrentTask`, `CorroboratingObservation`, `Counterevidence`, `Guess`) from authorized active, Glacier, and local history without building or persisting a permanent persona (`persona_persisted: false`, `sensitive_traits_inferred: false`). Reuses `#158` `resolve_independent_origins` and `#139` `LibrarianGrant` pre-selection filtering + multi-source permission intersection, excludes just-saved self items and exposure-only links, prioritizes explicit current questions over inferred preferences, bounds graph hops/archive reads/output tokens, abstains on sparse history or ambiguous provenance, and degrades cleanly to ordinary scoped retrieval when personalization is disabled.
- `crates/memoria-core/src/store.rs`: Thread-local `with_repo_root` isolation (no process-global CWD mutation), incremental `git cat-file --batch` + `git fast-import` capture, and O(delta) `verify` covering `note-data/graph`, `note-data/<id>`, and `note-data/aux/<id>.json`.
- `crates/memoria-core/src/share_intake.rs` (#120): Portable capture envelope (`ShareEnvelope`, `memoria.share.envelope.v1`), #84 pre-persistence secret redaction (`redact_sensitive_text`), durable atomic queue (`<git-common-dir>/memoria/share-queue/` via temp+`sync_all`+rename), duplicate-tap collapsing, explicit destination preference (defaulting to private storage, never silently switching), authorization recheck before sync, and batched Git 256-byte datagram + `AuxiliaryRecord` drain. OS-specific macOS Swift Quick Action / Share Extension glue lives strictly outside `crates/memoria-core` under `platforms/macos/ShareToMemoria/`.
- `crates/memoria-core/src/reading_list.rs` (#121): Portable reading list unifying #120 share-sheet intake and conversational saves (`ReadingListEntry`, `memoria.reading_list.v1`), canonical URL collapsing (`canonicalize_reading_url` stripping tracking params while keeping forks, branches, pinned revisions, and scopes distinct), strictly read-only reason-intent recall (`search_reading_list`, zero ML model, never marking items read on open/retrieve), `unread`/`read`/`archived`/`reopen` lifecycle, and honest `BookmarkOnly` vs retained content and `inaccessible`/`changed`/`deleted` source health.
- `crates/memoria-core/src/cited_retrieval.rs` (#122): Explicit-retention-only (`explicit_retention_requested: true`) bounded retrieval over a pluggable `CitedTransport` (zero ambient credential forwarding, bounded bytes/time/redirects/depth, SSRF/redirect validation on every hop), built-in HTML/PDF/README parsers, `CitedPassage` binding (`canonical_source`, `resolved_revision`/`content_sha256`, `retrieved_at`, `page`/`section`), `AuthorStatement` vs `DerivedSummary` separation, recoverable partial intake preserving bookmarks and prior evidence, and immediate #110 withdrawal suppression.

## System Overview
Explain how Memoria's main components fulfill the project purpose above.
Start at the whole-system boundary, then trace the primary workflows down to
implementation paths and symbols. Explain why the boundaries exist and which
tradeoffs or limitations they create. Link to evidence for each factual claim.

## Current Facts
- Runtime/languages: Rust
- Detected surfaces/framework hints: `src/main.rs` dispatches CLI requests. `src/lib.rs` encodes datagrams in `note-data/<id>`. `src/store.rs` commits them incrementally via batched `git cat-file --batch` + `git -c pack.compression=1 fast-import` (2 Git subprocesses on the normal capture path, key-order-independent canonical JSON append splice `try_fast_append_graph` avoiding 52k-node DOM parse/serialize on pure appends with automatic full-parse fallback, O(delta) postings/edge validation, and O(delta) `verify`) with `note-data/graph`, which holds evidence, time references, label mappings and edges, and honors explicit `config.toml` `[sync] auto_merge` overrides in `capture()` while preserving per-request overrides. `src/archive.rs` and `src/codec.rs` provide strictly additive, disposable age-based `.tar.gz` archival, cross-worktree lock coordination (`archive.lock`), revision-bound partitioned `.json.gz` search acceleration, and a SHA-256-verified compact binary inverted index (`rank.bin` with 14-byte sorted term directories and 37-byte fixed doc rows, #99) under `<git-common-dir>/memoria/`, keeping all derived artifacts outside canonical `note-data/`. `src/scale_store.rs` implements the unified 50M-capable `memoria.scale.v1` engine (#92/#93/#99): bounded 4,096-record active segment (enforcing the 256-byte datagram payload contract and OS `flock` concurrency via `ArchiveLock::acquire`), sharded immutable block archives (16×256-record gzip-1 blocks), per-archive local ledgers (exact ID membership + separate word/label slot postings + SHA-256 binding), 256-shard paged routing, 4,096-shard independently evolving adjacency indexes distinguishing explicit dependencies (`depends_on`, `derived_from`, `supported_by`, `verified_by`) from informational citations (`informed_by`, `cites`) and truth relations (`supersedes`, `contradicts`) with provenance (`source_revision`, `asserted_by`, `evidence_ref`), zero-payload-read reverse-dependency reconsideration (`reverse_dependencies`), cross-tier historical revision tracing (`trace_revisions`), and zero-PII O(delta) Glacier CI verification (`verify_glacier_blobs`, including `note-data/meta/dictionaries.json`), qualified progressively from 50K to 50,000,000 records (`tests/scale_qualification_50m.rs`, `docs/benchmarks/scale-50m-architecture-and-curves.md`). `src/glacier_cli.rs` integrates `memoria.scale.v1` transparently into the ordinary Memoria CLI (`status`, `get`, `lookup`, `rank`, `capture`, `sync`, `verify-data`, `check-ci-diff`, `migrate-glacier`, `scale-deps`, `scale-history`), using O(1) `git fast-import` with automatic 4,096-record archive rollover, batched `git cat-file --batch` per-hop `.adj` shard reads (`read_git_blobs_batch_opt`, cutting 1M-record `scale-deps` latency 24.5× from 1,876 ms to 76.4 ms), and cross-tier revision tracing spanning pre-migration `v2_flat` and post-migration Glacier commits, qualified across 50K–5M real Git repositories and disconnected local `qwen3-coder:30b` (`tests/glacier_cli_qualification.rs`, `docs/benchmarks/glacier-cli-and-50m-qualification.md`, `docs/benchmarks/glacier-cli-qualification.json`). `src/store.rs::git()` uses scoped-thread concurrent `stdin` writing for payloads >32 KB to eliminate OS pipe deadlocks on 50k+ `cat-file --batch` / `fast-import` invocations. `src/decapod_kernel.rs` resolves the Decapod kernel CLI (`>= 0.196.4`) from `PATH` without redundant subprocess probing and delegates external config (`config external`), preservation (`config preservation`), and governed template upgrades (`config upgrade-plan|verify|apply`). `src/config.rs`, `src/sync.rs`, and `src/pr_publish.rs` provide 6-level tunable configuration (`default < memoria.json < config.toml < git config memoria.* < MEMORIA_* env < request`), graceful absent-`config.toml` fallback when `decapod` is unavailable (failing closed whenever `config.toml` is present), the `note-data/`-only fast-path diff gate (`verify-data`), semantic 3-way graph reconciliation, verified private-remote fast-forward push (`sync`), protected-branch private PR publication, and the truthful post-sync `[updates] auto_apply` flywheel (`ff_only` with verified push status or `branch_only` pushing `refs/heads/memoria-upgrade/auto-*` to the private remote) while refusing pushes to public `DecapodLabs/memoria`. `src/upgrade.rs` provides submodule-free template-fork upgrades on `refs/heads/memoria-upgrade/*` with lightweight `git ls-remote` pre-checks (`main` and verified semver `vX.Y.Z` `latest` channels), single-fetch `auto-update`, unified `enforce_release_trust_gate` security parity across `update`, `update --branch`, and `auto-update` (exact commit approval, anti-rollback, and offline SSH `verify-commit`), and post-success check-interval stamping, preserving `note-data/`, `config.toml`, and `memoria.json` byte-for-byte. `src/lifecycle.rs` provides portable exit exports (`json`, `markdown`, `.tar.gz` with sensitivity filtering), privacy audits and redaction, duplicate detection, and active contradiction/supersession anomaly detection. `src/ingest.rs` provides offline universal inbox staging, Netscape/Chrome bookmark and mbox/JSON message importers, SSRF-safe URL validation, content-addressed large-artifact blob custody under `<git-common-dir>/memoria/`, and source-grounded cataloguing hints. `src/retrieval.rs` provides offline BM25 and local trigram-hybrid ranked retrieval (`rank`, with consent-gated BYOK offline fallback and zero vector-DB requirement), bounded fuzzy vocabulary candidate selection (`fuzzy_token_similarity`, `SearchCoverage`, `DEFAULT_FUZZY_VOCAB_BUDGET`, `DEFAULT_FUZZY_CANDIDATE_BUDGET`) paired with `src/archive.rs::try_indexed_rank` to eliminate the legacy `n_docs <= 2000` cliff on zero-token-overlap queries while bounding blob fetches and surfacing `Complete` vs `Bounded` coverage metadata (#133), explicit match-kind attribution (`MatchKind::{TextualResemblance, RecordedLink, InferredAssociation}` with `functional_equivalence_inferred: false` and explicit `no_credible_match`), multi-store and intra-store denied-store-isolated cited research recovery (`recover_related_research`, `denied_sources`), contextual resurfacing (`resurface-context`) with interruption/token budgets, dismissal, and freshness/staleness classification, a typed evidence contract (`evidence`) separating remembered facts, inferences, suggestions, uncertainty, and abstention without invoking an LLM, and prompt-injection/confinement scanning (`scan-injection`) with explicit separation of enforced vs cooperative boundaries. `src/relevance.rs` implements offline-first, daemonless evolving relevance (#132) persisted under `<git-common-dir>/memoria/relevance/` (outside canonical `note-data/` so ordinary `capture` and v2 datagram limits remain unaffected): each `SavedLinkRecord` strictly separates immutable, SHA-256-verified, injection-scanned untrusted `SourceMaterial` (indexed `SourcePassage` spans), human-only `UserCommentary` (`UserAuthor::User`), and revisable `AgentInterpretation` (`AgentAuthor::Agent` with `Active`, `Superseded`, `Contradicted`, `Withdrawn` states and `ReasonState::Attributed | Unknown`). `why_then_in` preserves original capture-time commentary and interpretation intact across later research evolution and human corrections, while `why_now_in` re-evaluates current relevance against permitted prior notes using a store-scoped `RelevanceCache` keyed by `(canonical_git_common_dir, commit_oid, max_sensitivity)` that excludes unrelated, redacted, restricted, superseded, contradicted, withdrawn, and injection-quarantined notes and prevents cross-store or stale-cache leakage (`tests/evolving_relevance_132.rs`). `src/mascot.rs` is the canonical pure-Rust Möbius ribbon identity generator (96×9 tessellation, 880×440 transparent output, preserved spectral palette, Orbit `Memoria` wordmark), producing `assets/memoria.svg`, `assets/memoria.gif` (pure-Rust LZW GIF89a), `assets/memoria-interactive.html`, and `memoria mascot geometry`, alongside the preserved original SVG (`assets/memoria-original.svg` from `fbc2f86`).
- Product type: application

- Provenance capture, symptom recall & 50K cross-client qualification (`#112`, `#113`, `#114`): `crates/memoria-core/src/provenance.rs` and `symptom_recall` provide cross-client conversation provenance capture (`capture-conversation`, `client-capabilities`) and symptom-oriented recall, qualified at 50K scale.

## Architecture Map
Document the actual component boundaries and source paths in this repository:
- **Standalone Embedded Engine (`crates/memoria-core`)**: Pure-Rust, `#![forbid(unsafe_code)]`, zero-Decapod library crate (`serde` + `serde_json` only, `#109`) exposing `MemoriaEngine` (`crates/memoria-core/src/engine.rs`, `CORE_API_VERSION = "1.0.0"`, thread-local `with_repo_root` isolation, atomic `git update-ref --stdin` CAS `WriteCondition`, SHA-256-verified `note-data/aux/<node_id>.json` auxiliary records preserving the fixed 256-byte v2 datagram wire contract), bitemporal recall (`crates/memoria-core/src/bitemporal.rs`, `#110`: valid-time vs known-time, scoped exceptions, negative/expired rules, tight-budget contradictions, `frequency_weight = 0.0`, withdrawn guidance suppression across recall/index/summary/export with authorized historical queries), canonical edge semantics (`edges.rs`, `#101`), offline Git-native lineage (`lineage.rs`, `#100`), read-only reverse-dependency review (`review.rs`, `#102`), Glacier 50M-record sharded archives (`scale_store.rs`, `glacier_cli.rs`), offline BM25/fuzzy/hybrid retrieval (`retrieval.rs`), archival/indexing (`archive.rs`), and lifecycle/redaction (`lifecycle.rs`).
- **Standalone CLI & Governance-Integrated Crate (`memoria-ai`, `src/`)**: Pure-Rust CLI binary `memoria` and library `memoria` (`src/main.rs`, `src/lib.rs`, `src/store.rs`, `src/ops.rs`) re-exporting `memoria-core` and adding standalone user commands, evolving relevance (`src/relevance.rs`), Decapod kernel delegation (`src/decapod_kernel.rs`), 6-level config (`src/config.rs`), private-remote/protected-branch sync (`src/sync.rs`, `src/pr_publish.rs`), template-fork upgrades (`src/upgrade.rs`), ingestion (`src/ingest.rs`), and mascot identity (`src/mascot.rs`).
- **Product Documentation Portal (`docs/` + `docs/docs.json`)**: Repository-owned user documentation published to `decapodlabs.ai/docs/memoria/`, leading with the `#129` opening screen (`docs/index.md`) and the `#130` canonical xkcd two-agent quickstart (`docs/xkcd-quickstart.md`) above local installation details, strictly separated from `.decapod/managed/specs/`.
- **Verification & Qualification Suites (`tests/` + `crates/memoria-core/tests/`)**: Offline deterministic Rust integration tests including `tests/journey.rs`, `tests/protected_pr.rs`, `tests/retrieval.rs`, `tests/glacier_cli_qualification.rs`, `tests/xkcd_quickstart_131.rs`, `tests/evolving_relevance_132.rs`, `tests/fuzzy_retrieval_133.rs`, `tests/ops_and_docs_142_144.rs`, `tests/lineage_and_edges.rs`, `tests/dependency_review.rs`, `tests/lineage_qualification.rs`, `crates/memoria-core/tests/core_engine.rs`, `tests/embedded_cli_parity.rs`, and `tests/bitemporal_known_answer.rs`.

## Data Flows
Trace real inputs through the owning components to observable outcomes.
Name each source path or symbol, state owner if any, and failure boundary;
distinguish verified behavior from proposed changes and unresolved questions.

## Strongest Existing Primitives
- Define the strongest existing primitives in the codebase (e.g., helper utilities, base controllers, data access layers).

## Topology
Illustrative shape only; replace with the observed whole-project topology.
```text
Actor / Input -> Project Entrypoint -> Component Boundary -> Observable Outcome
```

## Store Boundaries
Describe state ownership and consistency only where supported by source evidence;
if the project has no persistent store, say so and identify the relevant sources.

## Happy Path Sequence
Illustrative shape only; replace with a source-grounded end-to-end workflow.
```text
Actor -> Project: Input (confirm contract)
Project -> Actor: Outcome (confirm behavior)
```

## Error Path
Trace an actual failure from its origin to the caller-visible result and recovery.
Do not assume database transactions, automatic retries, or side-effect rollback.

## Execution Path
- Ingress parse + validation:
- Policy/interlock checks:
- Core execution + persistence:
- Verification and artifact emission:

## Concurrency and Runtime Model
- Execution model:
- Isolation boundaries:
- Backpressure strategy:
- Shared state synchronization:

## Deployment Topology
- Runtime units:
- Region/zone model:
- Rollout strategy (blue/green/canary):
- Rollback trigger and blast-radius scope:

## Data and Contracts
- Inbound contracts (CLI/API/events):
- Outbound dependencies (datastores/queues/external APIs):
- Data ownership boundaries:
- Schema evolution + migration policy:

## Component Responsibility Matrix
| Component/Path | Responsibility | Owns State | Calls | Must Not Do | Failure Boundary |
|---|---|---|---|---|---|
| Entrypoint | Parse, authenticate, and normalize input | Request context | Core boundary | Apply domain mutations directly | Typed input error |
| Core/domain | Enforce invariants and execute the workflow | Domain state | Interfaces and stores | Bypass policy or validation | Transaction/error result |
| Persistence adapter | Commit and retrieve canonical state | Store representation | Database/queue | Become a second source of truth | Retryable storage error |
| Verification | Produce evidence for promotion | Proof artifacts | Test/runtime surfaces | Declare success without checks | Failed/unsupported proof |

## State and Data Lifecycle
| Data/Artifact | Created By | Source of Truth | Retention | Consistency | Recovery |
|---|---|---|---|---|---|
| User/domain state | | | | | |
| Derived/read state | | | | | |
| Audit/provenance evidence | | | | | |
| Temporary execution state | | | | | |

## Failure Containment
- For each boundary, describe what can fail and which side effects remain.
- Cite the code and tests for rejection, retry, rollback, or compensation claims.
- Record unsupported guarantees and unresolved recovery gaps explicitly.
- Distinguish product runtime failures from delivery/proof failures in
  [VALIDATION.md](./VALIDATION.md).

## Change Propagation Checklist
- [ ] Component ownership remains singular and explicit.
- [ ] Inbound/outbound calls and data flow are still represented.
- [ ] New state has an owner, lifecycle, and migration path.
- [ ] Failure containment and rollback behavior were re-evaluated.
- [ ] Architecture and interface diagrams still describe the implementation.

## ADR Register
| ADR | Title | Status | Rationale | Date |
|---|---|---|---|---|
| ADR-001 | Initial topology choice | Proposed | Define first stable architecture | YYYY-MM-DD |

## Delivery Plan (first 3 slices)
- Slice 1 (ship first):
- Slice 2:
- Slice 3:

## Risks and Mitigations
| Risk | Likelihood | Impact | Mitigation |
|---|---|---|---|
| Contract drift across components | Medium | High | Spec + schema checks in CI |
| Runtime saturation under peak load | Medium | High | Capacity model + load tests |

<!-- decapod:codebase-contract:start -->

## Codebase Contract Snapshot

- Core modules (12): `config`, `decapod_kernel`, `ingest`, `lib`, `main`, `mascot`, `ops`, `pr_publish`, `relevance`, `store`, `sync`, `upgrade`
- Plugin/extension modules (0): none detected
- Build manifests (3): `Cargo.toml`, `crates/memoria-core/Cargo.toml`, `flake.nix`
<!-- decapod:codebase-contract:end -->

<!-- decapod:codebase-attestation:start -->

## Codebase Attestation

- Repository signal fingerprint: `24839bd5631c315005fbbaef3cc2d2575c5d268054144a594a3a84e1a45b7347`
- Significant implementation surfaces: `.github/` (4 files), `Cargo.lock/` (1 files), `Cargo.toml/` (1 files), `README.md/` (1 files), `crates/` (30 files), `docs/` (1 files), `packaging/` (4 files), `platforms/` (3 files), `src/` (12 files), `tests/` (46 files)
- Refreshed from the current codebase by `decapod rpc --op specs.refresh`
<!-- decapod:codebase-attestation:end -->

## Decapod v0.196.4 Kernel Contract Integration (#77, #78, #79)
Memoria consumes Decapod's `#2601` upgrade preservation and `#2602` external TOML configuration contracts via `src/decapod_kernel.rs`. Accepted local policy in `.decapod/config.toml` is resolved before integrating upstream; `note-data/`, root `config.toml`, and legacy `memoria.json` retain exact Git OIDs, modes, and absence across consecutive releases while application files, README, workflows, artwork, and managed specs advance cleanly. External `config.toml` settings carry `authority_boundary = "application_only_no_governance_authority"` and never grant kernel privileges or silently purge notes.

## Offline Lineage, Explicit Edge Semantics, and Reverse-Dependency Review (#100, #101, #102, #103)
- `src/edges.rs` defines the canonical edge classification (`EdgeKind`: `supersedes`/`corrects`, `contradicts`/`disputes`, `depends_on`/`requires`, `derived_from`, `supported_by`, `informed_by`/`cites`, `verified_by`, and preserved `Unknown(String)`) and machine-readable inventory (`edge_inventory`). Only `depends_on`/`requires` and `derived_from` propagate in reverse-dependency review; citations (`informed_by`), supporting/witness claims, and unknown kinds never propagate.
- `src/store.rs` extends `Edge` with strictly optional (`skip_serializing_if = "Option::is_none"`) provenance metadata (`reason`, `asserted_by`, `evidence_ref`, `source_revision`) and adds optional `attachments` on `Graph`/`Capture` (`skip_serializing_if = "Map::is_empty"`), keeping 256-byte `Datagram` records unchanged, legacy `note-data/graph` byte-compatible, and `try_fast_append_graph` untouched on ordinary captures.
- `src/lineage.rs` (`note_lineage`) reconstructs offline note occurrence history `(repo, commit, logical_id, content_ref)` strictly from Git parent commits and `note-data/` objects without a second ledger, daemon, network, or compulsory signing. It handles A → B → A recurrence, concurrent writers, unresolved forks vs reconciled merges (no timestamp winner), deletions, ID collisions, storage rollovers, shallow clones, divergent heads vs supplied `trusted_checkpoint`, and `#83/#84` disclosure bounds (`max_sensitivity`) while separating `claimed_attribution`, `commit_authorship`, and `verified_evidence`.
- `src/retrieval.rs` (`evidence_query_v2`) extends obsolete-statement queries to return permitted current disposition, revision paths (with reasons, asserting parties, evidence references, and source revisions), forks, contrary evidence, and missing context under `#86` serialized budgets and `#83/#84` privacy across all fields.
- `src/review.rs` (`review_dependencies`) compares two explicit Git revisions read-only ("what changed, which decisions depend on it, and why should I review them?"), distinguishing `explicit_correction`, `unresolved_dispute`, `changed_evidence`, `missing_evidence`, and non-invalidating `age_signals`, following declared dependencies in reverse with reproducible witness paths, cycle/diamond/fork/divergence/restricted-intermediate handling, pagination, and explicit partial-coverage reporting.

## Historical support
In crates/memoria-core/src/prism.rs, build_disposable_prism_index drops observations later than the requested time before archive budgeting. derive_prism_relevance keeps guesses out of supporting origin counts. This is independent of validity windows, since a later correction can refer to an earlier event.
