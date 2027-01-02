## Loopback confinement, pre-filter privacy, conflict preservation & non-authority for optional local model assist (`local_assist.rs`, #356)

- **Zero remote egress & fail-closed loopback validation:** `validate_loopback_endpoint` and `LoopbackHttpRuntime` reject all remote hosts, `https://` cloud URLs, non-HTTP schemes, embedded userinfo/credentials, query/fragment/extra path segments, `0.0.0.0`, non-`127.0.0.1` IPv4 loopback variants, link-local/metadata IPs, and non-`[::1]` IPv6 hosts fail-closed (`LocalModelError::NonLoopbackRefused`). Connections dial literal `127.0.0.1` or `::1` socket addresses with zero ambient credentials (`Authorization`/`Cookie`) and bounded byte/deadline enforcement.
- **Pre-filter confidentiality & cross-repo isolation:** `expected_store_id` is verified against `store_binding_from_git` BEFORE reading any records or dialing any loopback socket (`LocalModelError::CrossRepoMismatch`). Redacted (`[REDACTED]`), withdrawn, revoked (`SourceAccessState::Revoked` or `denied_sources`), sensitivity-restricted, out-of-project, future (`as_of_unix`), and superseded records are excluded BEFORE constructing the candidate pool or outbound model prompt, preventing any excluded canary bytes from reaching the local model endpoint and rejecting any server-injected out-of-pool or cross-repo IDs into `rejected_suggestions`.
- **Epistemic integrity, prompt-injection confinement & non-authority:** Local model outputs are strictly read-only advisory signals (`canonical_write_performed: false`, `auto_promoted: false`, `authority_to_act: false`, `untrusted_data: true`). Unresolved `TruthIndex` contradictions are always retained (`retained_conflicts`, `EvidenceStatus::ContradictoryContext`) even when a model recommends only one side; material handoff corrections cannot be demoted below session summaries; extraction quotes and byte spans are verified against non-quarantined authorized segments; and prompt-injection/write/auto-promote directives are rejected with clean deterministic baseline fallback. Capability mismatches (`TextGeneration` vs `Embedding`) and embedding dimension mismatches fail closed (`CapabilityMismatch`, `EmbeddingDimensionMismatch`) without affecting canonical deterministic `rank.bin`.

## Local capture before private synchronization (#60)

A local receipt from capture --stream establishes local publication only. Consumers must check remote_verified on the sync result. The callback does not select a remote or bypass visibility checks. Failed acknowledgement writes prevent starting sync and leave the local capture recoverable.

## Source pins after consolidation (#308)

Preserve the sensitivity floor and reject quarantined or superseded observations before creating a derivation manifest. A withdrawn record and its unsupported dependents cannot alter the eligible retrieval corpus.

## Capture and historical decision reporting (#60, #251)

A historical decision response must omit later payloads, rationale and successor IDs. Neither an unresolved fork nor a hidden predecessor supplies permission. Admission rejects graph and tree disagreement even when an extra datagram has no receipt binding.

## Portable withdrawal readback (#302)

Withdrawals omit the logical record together with incoming edge references and dictionary entries used only by omitted records. References among permitted records remain intact. An explicit request to hide omission counts applies when withdrawals are the only omissions.

## Current support after consolidation and withdrawal (#244, #251, #252, #288, #298)

Keep proposal and application within a single visible scope. A replay, a disputed observation or a derived copy cannot count as a new independent source. Do not lower sensitivity or disclose a withdrawn successor through a visible predecessor, fork or path. Loss of the required evidence yields `unsupported_for_current_use` and preserves the historical record. These Git read rules do not expand cloud authority or share personal stores.

## `#308` Non-Interference, Fail-Closed Integrity, Revocation & Sharing Confidentiality Controls (`#308`, `#302`, `#305`, `#196`, `#169`)

- **Zero cross-boundary scoring/review leakage (`retrieval.rs`, `bitemporal.rs`):** `evidence_query_v2` filters unauthorized records before BM25 DF/avgdl scoring (`score_corpus`), eliminating statistical canary interference on permitted scores; `bitemporal_recall` enforces `req.max_sensitivity` on both `review_candidates` and `non_propagating_citations` (checking both dependent and premise sensitivity).
- **Fail-closed withdrawal pruning & export referential integrity (`lifecycle.rs`, `exchange.rs`, `derived_views.rs`):** Withdrawn records never leak orphaned source/time/label/alias metadata or dangling edge targets in `export_rev_with_options`, `export_exchange`, or lossy projections; `redact_omitted_counts` redacts withdrawal-only omission counts to `null`; `verify_exchange_bundle_json` rejects dangling references; and `DerivedViewStore::RevokeSource` transitively purges `root_id`/`origin_lineage` descendants and invalidates `TimeSemantics::Current` pinned questions while keeping `Query` read-only on disk.
- **Fail-closed tampering & schema incompatibility rejection (`graph_analysis.rs`, `local_conversations.rs`):** `audit_graph_integrity` rejects tampered (`"inconsistent"`) or limit-violating derived indexes (`DERIVED_INDEX_CORRUPT_OR_STALE`), and `load_local_index` refuses unknown/incompatible local index or checkpoint schema versions (`INCOMPATIBLE_LOCAL_INDEX_SCHEMA`, `INCOMPATIBLE_LOCAL_CHECKPOINT_SCHEMA`).
- **Explicit sharing boundary & non-authority receipts (`selective_publish.rs`, `ibc.rs`):** `publish_preview`/`publish_apply` block internal `note-data/aux/*` `evidence_ref` leakage (`PRIVATE_AUX_EVIDENCE_REF_FORBIDDEN`), never auto-join later private edits/attachments/withdrawals, and honestly report `prior_copies_non_recallable: true` / `history_irrevocable_in_git: true`. Every orthogonal IBC `receipt_lifecycle` state carries `grants_authority: false`, and cursor mismatches/discontinuities fail safe without dropping unacknowledged changes.

## Preventing silent omission (#294)

A staged object can be present even after a failed publication. Check the layout again on reconstruction so direct access by object ID cannot turn an incomplete migration into a trusted graph.

## Test isolation (#268)

The lighter debug format leaves test assertions and overflow checks enabled. Timeouts, test selection and toolchain policy are independent of symbol generation.

Keep process-global mutations isolated from concurrent test modules. Fixtures within each suite use independent temporary paths. Keep the required command contract and toolchain restrictions intact when refreshing the reviewed inventory after a release.

## Publication and custody boundaries (#269, #272, #274, #277)

Read the entire identifier from the operating system random device. Fail closed if the platform has no supported source, the device cannot be opened or the read is incomplete. A retry reuses the original operation key.

A graph manifest authenticates no writer. Verify the Git object identity, object kind, media type and bytes independently. Retain a monotonically increasing ref fence through deletion and recreation. Reject stale lease generations at atomic publication and treat expiry as an exclusive boundary. Refuse missing, duplicate and inconsistent publication receipts. Equal tree contents alone cannot establish ancestry. Neither a cached revision nor a successful historical read grants current access.

## Read-only index checks

Exclude withdrawn and expired assertions from scoped review. Reject cache symlinks and unexpected partition names. Return no private filenames or out-of-scope identifiers.

## Git-over-Object-Store Integrity, Isolation & Fail-Closed Boundaries (`memoria.git-object-store.v1`)

- **End-to-end cryptographic OID self-verification (`crates/memoria-core/src/git_object_store.rs`, `codec.rs`):** Every fetched and remotely verified Git object is checked against BOTH its transport `content_sha256` (and per-chunk + full `framed_sha256` for chunked objects) AND its recomputed canonical Git OID (pure-Rust FIPS 180-4 SHA-1 or SHA-256 over `<type> <size>\0<body>`), and again against `git hash-object -w` when writing locally. Even a malicious remote that re-signs transport SHA-256 on tampered bytes fails closed with `GIT_OBJECT_OID_MISMATCH`.
- **Bottom-up persistence, CAS fencing & ref namespace isolation:** Objects (and chunks before manifests) are always committed before atomic CAS ref advancement (`StorageRefCasOp`), preventing dangling refs. Non-fast-forward remote updates fail closed (`GIT_CLOUD_NON_FAST_FORWARD`) unless `--force-with-lease` is explicitly requested, and Git ref operations are strictly restricted to `refs/heads/*` and `refs/tags/*` so operational `refs/decapod/*` pointers are never touched or exposed.
- **Zero silent local fallback:** When `.decapod/config.toml` sets `[repo].backend = "cloud" | "darkmatter"`, all `cloud-git` and `git-remote-helper` invocations fail closed (`CLOUD_AUTH_REQUIRED` / `CLOUD_TRANSPORT_UNAVAILABLE` / `CLOUD_BACKEND_FEATURE_REQUIRED`) without falling back to local filesystem storage.

## Omission and identity replay

Never accept a cross-recipient event as completion or treat a disputed directory record as sufficient identity evidence. Partial verification requires abstention from single-entity resolution.

## Fail-Closed Monotonic Scope Composition & Independent Host-Mediated Authority (`#199`, `#200`)

- **Monotonic scope algebra (`crates/memoria-core/src/librarian.rs`, `crates/memoria-core/src/unified_recall.rs`):** `ScopeConstraint` (`Any | Set | None`) enforces monotonic intersection over stores, roots, projects, audiences, sensitivity, permitted actions, and expiry. Disjoint intersections set `LibrarianGrant.denied_by_empty_intersection` / `RecallScope.deny_all` / `SourceAccessBoundary.audience_intersection_empty` and fail closed rather than widening empty lists to unconstrained. `intersect_source_permissions` preserves an order-invariant conjunction across all supporting `constituent_boundaries`, and blank identifiers fail closed.
- **Mixed-dependency derived-claim protection & fail-closed withdrawal loading (`crates/memoria-core/src/derived_views.rs`):** `evaluate_question_authorized` admits a derived claim only when its evidence set is non-empty and every supporting span (and their conjunctive boundary) is permitted by the grant at `now`. `handle_derived_view` fails closed when a specified `index_dir` cannot be loaded instead of defaulting to an empty withdrawal set, and exposes `AuthorizedQuery`/`AuthorizedExport` alongside explicitly labeled `owner_local_unmediated` owner operations.
- **Independent host-mediated authority & action separation (`librarian_query_mediated`, `FileBackedHostAuthority`, `memoria librarian-mediated`):** Resolves grants, revocations, `authority_epoch`, and wall-clock time outside caller-supplied JSON at both query start and delivery time (invalidating warmed cache hits when `authority_epoch` or revocation state changes even without index mutation). `Export` and `Promote` never implicitly confer `Disclose` or `Cite`. Boundary claims in `docs/isolation-and-privacy.md` distinguish Git repository ACLs, in-process grants, host-mediated access, and OS/container isolation. Qualified by `tests/scope_composition_and_host_authority_199_200.rs`.

## Glacier v2 Authority Wall, Overflow Integrity & Standalone Crate Isolation (`#179`, `#180`, `#181`)

- **Strict `DatagramPlane` isolation & fail-closed sensitivity (`crates/memoria-core/src/lib.rs`, `crates/memoria-core/src/scale_store.rs`, `crates/memoria-core/src/glacier_cli.rs`):** Every `GlacierV2Record` carries an explicit `DatagramPlane` (`AdvisoryMemory` vs `ControlPlane`). Queries scoped to `AdvisoryMemory` (including `librarian_query_glacier_v2`) never admit `ControlPlane` records, and `max_sensitivity` fails closed on missing or invalid sensitivity metadata. `librarian_query_glacier_v2` additionally enforces `#199` monotonic scope composition (`effective.denied_by_empty_intersection` and `effective.effective_store_scope().permits(...)`) alongside anti-proxy intersection and expiry checks.
- **Tamper-evident Glacier provenance, lossless preservation & derived cache rejection (`scale_store.rs`, `glacier_cli.rs`, `#167`, `#179`):** `verify_glacier_provenance` and `verify_glacier_provenance_v2` validate `MMBA0001`/`MMBA0002` archive SHA-256 digests (`verify_v1_archive_integrity`, `verify_v2_archive_integrity`), ledger bindings, `note-data/meta/v2_preservation.json` (`GlacierV2MetadataPreservation::verify_integrity` binding `dictionaries_sha256` and `preservation_sha256`), overflow blobs, and local derived index caches (`check_local_derived_cache_for_provenance`), failing closed on tampering or corruption (`CORRUPT_DERIVED_CACHE`, `TAMPERED_ARCHIVE_BYTES`, `MISSING_ARCHIVE_OBJECT`, `TAMPERED_PRESERVATION_META`, `TAMPERED_DICTIONARIES`, `RECORD_DIGEST_MISMATCH`).
- **PRISM tailoring withholding & opt-in IBC cursor boundaries (`prism.rs`, `exchange.rs`, `#134`, `#169`):** `evaluate_tailoring_anti_weakening` enforces `#139` `LibrarianGrant` withholding prior to output evaluation, rejecting unauthorized origins (`PRIVATE_SOURCE_WITHHELD`), private-only token leakage (`PRIVATE_TOKEN_LEAKED`), dropped verified claims (`VERIFIED_CLAIM_DROPPED`), ownership hedging (`OWNERSHIP_WEAKENED`), and fabricated metrics (`UNSUPPORTED_METRIC_FABRICATED`) with `authority_to_publish: false`. `ReaderCursorStore` rejects shared `note-data/` cursor paths (`CURSOR_PATH_INSIDE_SHARED_NOTE_DATA`), prevents read-only readers from mutating shared Git state (`shared_store_mutated: false`), requires explicit `opt_in == true` for cursor writes (`CURSOR_ADVANCE_OPT_IN_REQUIRED`), revokes access fail-closed prior to snapshot dereference (`PRINCIPAL_ACCESS_REVOKED`, leaving the revoked reader's ack pinned and peer cursors untouched), isolates directed `recipient_principal:` messages across alias reassignments (`reassign_display_name`), authenticates principal keys and display-name ownership (`FORGED_DISPLAY_NAME_IMPERSONATION`, `FORGED_PRINCIPAL_KEY_MISMATCH`), rejects unmerged decoy branches (`DECOY_OR_UNACCEPTED_BRANCH`), handles duplicate and out-of-order deliveries idempotently (`duplicate_or_stale_delivery`), and enforces monotonic CAS generations and ack progression (`STALE_CURSOR_GENERATION`, `STALE_ACK_COMMIT_REGRESSION`, `STALE_ACK_NODE_REGRESSION`). Qualified by `tests/qualification_workstream_c_glacier_prism_ibc.rs`.
- **Content-addressed overflow verification & anti-resurrection (`glacier_read_overflow_git`, `ScaleStore::put_overflow_blob`):** Overflow blobs stored under `note-data/aux/<xx>/<sha>.blob` are validated against their 64-hex SHA-256 digest on every read; tampering fails closed. Redaction tombstones persist across active writer segments and sealed `MMBA0002` archives so older unredacted segments never resurrect redacted records.
- **Writer-ID sanitization, zero Decapod coupling & signed migrations (`git_transport.rs`, `glacier_cli.rs`):** `writer_id` rejects path traversal (`..`) and non-allowlisted characters before constructing ref or segment paths. `crates/memoria-core` has zero Decapod dependencies, zero `decapod` subprocess calls, and zero `decapod.upgrade` leakage in `store::discover()` (gated by `core_engine.rs` and `tests/phase0_memoria_core_v02_179_180_181.rs`). `migrate_v2_to_glacier_v2` verifies non-data root tree immutability, honors `commit.gpgsign = true` (`commit-tree -S`), and commits the target ref via atomic local CAS.

## Selective Publication & Independent Following Security Boundaries (`#196`, `#195`)

- **Independent destination ancestry & zero private leakage (`crates/memoria-core/src/selective_publish.rs`):** Selective publication never pushes, merges, or cherry-picks private source commits into public or restricted-group destinations; it verifies `git merge-base <source_revision> <published_revision>` fails and keeps private-source-to-published-revision mappings solely in private `.git/memoria-publications.json`. Deterministically remaps node/source/time/label IDs, omits unselected nodes, out-of-closure edges, private labels/aliases, excluded attachments, unapproved timestamps, and private counts, screens outgoing projections with `inspect_untrusted_text`, `redact_sensitive_text`, local-path checks, and canary checks, and leaves both source and destination byte-identical on any unauthorized, stale, wrong-remote, wrong-store-ID, changed-visibility, missing-`affirmative_public_intent`, mismatched-`approval_digest`, or failed-admission attempt. `crates/memoria-core/src/retrieval.rs` also excludes `is_withdrawn_current` targets during graph-hop neighbor propagation so `withdraws` notices never leak withdrawn records back into current `recall`.
- **Non-inferred publication authority (`#199` + `#200`):** Publication requires explicit `Promote` authority on BOTH source and destination (or explicit `owner_local_authorized: true` when no `MEMORIA_HOST_AUTHORITY_FILE` / `host_authority_path` policy is active) and binds `authority_epoch` into `approval_digest`. Recall, disclosure, export permissions, `PublicSafe` sensitivity labels, conversation text, URLs, membership, or public-looking remote names never confer publication authority.
- **Untrusted external follow confinement (`crates/memoria-core/src/follow.rs`):** Followed repositories are isolated in read-only bare mirrors under `.git/memoria-follows/mirrors/<follow_id>/` with out-of-tree `allowed_signers_path` validation (`TRUST_ANCHOR_INSIDE_REPO_REJECTED` for in-tree paths). All external records are treated as untrusted data: prompt-injection directives are quarantined (`quarantined: true`, `policy_modified: false`, `grants_modified: false`, `replays_instructions: false`) and blocked from `follow-import` (`QUARANTINED_CONTENT_IMPORT_BLOCKED`). Spoofed signers (`rejected_spoofed_publisher`), divergent force-push rewrites, and rollbacks/replays (`divergent_ref_detected`) never silently overwrite pinned checkpoints, external claims remain unverified (`external_claim_unverified: true`), and deliberate `follow-import` refuses recursive full-graph ingestion and never mutates existing personal facts or owner preferences. Qualified by `tests/selective_publish_and_follow_196_195.rs`.

## Scoped continuity and linked evidence

Filter records by scope before deriving relationships. Scope labels are reader filters, never access control. Require independent store authorization and treat claims, preferences and directed messages as untrusted data.

## Fail-Closed Security Controls Across `#222`–`#227` Surfaces

- **Inert profiles & zero fabricated verification (`intake_profiles.rs`):** Rejects executable/script/network/authority directives (`PROFILE_FORBIDDEN_DIRECTIVE`), non-inert profiles (`PROFILE_NOT_INERT`), unknown canonical properties, and profile defaults asserting `Confidence::Verified | Strong` (`PROFILE_FABRICATED_VERIFICATION`) or `Sensitivity::PublicSafe` (`PROFILE_UNSAFE_SENSITIVITY_DEFAULT`). Source metadata (`untrusted_data: true`) stays strictly separated from human `user_statement`, scrubbed via `#84` `redact_sensitive_text`, and scanned via `inspect_untrusted_text`.
- **Exchange integrity, trust downgrade & zero-leakage filtering (`exchange.rs`):** Rejects lossy read-only projections (`LOSSY_PROJECTION_NOT_LOSSLESS_IMPORT`), tampered manifests (`MANIFEST_SHA256_MISMATCH`), tampered wire hex (`WIRE_DATAGRAM_MISMATCH`), duplicate JSON keys, and CAS base mismatches before any Git ref mutation. Default `ExternalUntrusted` import strips unverified verification flags (`Confidence::Verified` -> `Plausible`, `attachment.verified = false`), separates `source_captured_at` from `imported_at`, and scrubs secrets. Filtered exports treat unset sensitivity fail-closed as `Restricted` (`3`) under `LibrarianGrant` / `max_sensitivity` and redact withheld counts when `redact_omitted_counts: true`.
- **Pre-filtered views, graph analysis & draft grounding (`views.rs`, `graph_analysis.rs`, `assertions.rs`):** Sensitivity caps and `LibrarianGrant` boundaries filter ineligible records BEFORE counting, grouping, sorting, computed fields, graph paths, or grounding checks. Pinned view cursors reject revision or query-digest mismatches (`STALE_OR_MISMATCHED_CURSOR`), computed expressions reject division by zero and overflow, raw integrity scans stay strictly separate from report-only maintenance candidates, and draft grounding never rewrites drafts or certifies unsupported claims.

## Epistemic Authority Boundaries, Anti-Self-Adjudication & Dissent Preservation (`#138`, `#168`)

- **No unilateral truth or self-adjudication (`src/decapod_kernel.rs`, `crates/memoria-core/src/epistemic.rs`, `retrieval.rs`):** Claimants cannot unilaterally settle their own disputes, and contradictory authoritative sources cannot settle by signer identity, recency, or repetition count. Resolution admission (`epistemic_admit_resolution`) fails closed unless `decapod govern policy grant` returns `decision == "allowed"` (enforcing independently authenticated Ed25519 maintainer receipts consumed via `decapod govern policy consume`), non-empty evidence digests are supplied, and `decapod govern health inspect` verifies `state == "VERIFIED"`. Raw `resolves` edges without a structurally verified `KernelResolutionReceipt` are recorded as `unauthorized_resolution_attempts` and ignored by both `epistemic::list_disputes` and `retrieval::TruthIndex`. Live third-agent verification (`epistemic_verify_resolution_receipt`) rejects forged receipts absent from `.decapod/` (`RECEIPT_NOT_FOUND_IN_DECAPOD_KERNEL`) and detects subsequently reopened claims (`reopened_in_decapod_kernel`).
- **Prompt-injection quarantine, zero-leakage restricted evidence & pending-branch exclusion:** Malicious instruction/forged-provenance payloads (`inspect_untrusted_text`) are quarantined out of semantic contradiction discovery, dispute truth, `TruthIndex`, and PRISM (`derive_prism_relevance` and `derive_prism_relevance_from_graph`). Sensitivity/grant checks run before assembling dispute evidence, correction advisories, and PRISM items (zero canary leakage, explicit `restricted_evidence_omitted` flags); revoked recipients fail closed (`denied_recipient_revoked`, `host authority revoked (fail-closed)`); and unaccepted pending commits fail closed (`revision outside accepted history`) whenever `accepted_tip` is bound.
- **Anti-distortion PRISM & Glacier redaction guarantees (`crates/memoria-core/src/prism.rs`, `glacier_cli.rs`, `store.rs`):** Caller-supplied validity/kind overrides are ignored by `derive_prism_relevance_from_graph` (`caller_label_overrides_ignored: true`); personalization (`ExplicitInterest`, `CurrentTask`) cannot inflate `independent_support_count`; unlinked identical-payload copies collapse to a single canonical `primary_key` across reason kinds; and a reserved slot guarantees material `Counterevidence` is preserved even at `max_reasons = 1`. On Glacier `memoria.scale.v1` commits, `redact_node` routes through `glacier_capture` to record durable redaction tombstones (`redacted_ids`) enforced against resurrection in `glacier_capture`, `glacier_get_by_id`, `glacier_rank`, `disputes`, `prism-graph`, and filtered/unfiltered `export` while preserving Decapod resolution receipts (`Edge.evidence_ref`) across archive rollovers. Qualified by `tests/epistemic_reconciliation_138_168.rs`, `tests/qualification_138_168_172.rs`, and `docs/benchmarks/issue-138-168-172-qualification.md`.

## Independent publication evidence (#167)

Use only the reader's local out-of-tree `memoria.writerAllowedSigners` and optional `memoria.agentIdentityBindings` files (both validated by `src/upgrade.rs::local_signers_file` to reject paths inside the replaceable working tree via `trust_anchor_inside_repo_rejected`). An explicit agent identity binding requires `dedicated_agent_key: true` on a cryptographically verified introducing commit (`signature_status == "verified"`, `unchanged_since_introduction == true`); shared connector/host signers (`dedicated_agent_key: false` or absent) never identify a bot (`agent_identity: null`, `writer_verified: false`), asserted `source` text never proves a writer (`asserted_source_proves_writer: false`), unsigned legacy records remain readable and explicitly marked `signature_status: "unsigned"`, revoking a key from `writerAllowedSigners` immediately revokes both `verified_signing_principal` and `agent_identity`, and returned evidence/trust-policy metadata emits SHA-256 digests only (never local paths, credentials, or key material). A valid signature never settles truth (`signature_establishes_truth: false`), and read-time `current_applicability` / `epistemic_status` separates verified historical inclusion from `superseded`, `withdrawn`, `disputed`, or `redacted` state. A matching form digest cannot establish how an agent made its choices.

## Cloud Object Store, DPoP Transport & Machine-Local Custody Controls (#240)

- **Fail-closed cloud routing & zero silent fallback (`src/config.rs`, `crates/memoria-core/src/config_routing.rs`, `crates/memoria-core/src/dactyl_transport.rs`):** When `.decapod/config.toml` declares `[repo].backend = "cloud" | "darkmatter"`, CLI and MCP operations fail closed with `CLOUD_AUTH_REQUIRED` or `CLOUD_TRANSPORT_UNAVAILABLE` whenever authenticated cloud credentials, strict DPoP proof signing, or the `cloud-dactyl` transport feature are absent—never silently falling back to local Git or SQLite. Unknown explicit `[repo].backend` values fail closed with `UNSUPPORTED_REPO_BACKEND`.
- **End-to-end cryptographic & request integrity (`crates/memoria-core/src/storage_backend.rs`, `crates/memoria-core/src/dactyl_transport.rs`):** `DactylCloudTransport` targets `dactyl_db::CloudConnector` with strict RFC 9449 DPoP + `decapod_req` v1 request integrity (`target_sha256` and `body_sha256`), redacted `Debug` on bearer tokens and raw payloads, `#![forbid(unsafe_code)]`, and dual-layer fail-closed SHA-256 object verification, contiguous hash-chained ledger verification (`compute_ledger_entry_sha256`), and immutable chunked archive verification.
- **Out-of-tree custody isolation & pure-Rust default boundary (`config_routing.rs`, `crates/memoria-core/Cargo.toml`):** `CloudCustodyPaths::discover` rejects canonicalized custody directories inside repository checkouts (`CLOUD_CUSTODY_FORBIDDEN`, including symlinked macOS `/var` -> `/private/var` tails). `crates/memoria-core` default features remain zero-network and 2-dep; `dactyl-db = "=0.30.0"` is strictly optional behind additive Cargo features. Qualified by `crates/memoria-core/tests/object_store_and_state_machine.rs`, `tests/cloud_routing_and_object_cli.rs`, and `tests/dactyl_cloud_end_to_end.rs`.

## Versioned Scoped Edit, Owner Preference & Pre-Publication Safety Boundaries (`#171`)

- **Anti-stale-overwrite & cross-store isolation (`crates/memoria-core/src/scoped_edits.rs`, `src/ops.rs`, `src/sync.rs`):** `evaluate_expected_target` verifies store binding, commit ancestry, target identity, lifecycle status, and canonical `record_digest` before any mutation; `sync_with_policy_pinned` enforces `target_changed_between` during concurrent remote sync so competing pinned writers can never silently overwrite or fork a newer value. Cross-store `expected.store` values, cross-store commit revisions, and foreign `links[*].source_revision` commits fail closed without leaking actual store IDs, URLs, or payloads.
- **Explicit owner authorization for preference/profile promotion (`scoped_edits::evaluate_preference_promotion`, `evaluate_preference_withdrawal`, `follow.rs`):** Agent suggestions, assistant proposals, imported messages, non-Personal/non-Original derivations, MCP tool calls, and `revise` promotions targeting `"preference"`, `NodeKind::Preference`, `"owner-approved"`, or `"profile:*"` are rejected fail-closed with `PREFERENCE_PROMOTION_UNAUTHORIZED` unless accompanied by explicit owner authorization. Imported messages and MCP tool calls cannot self-authorize via a bare boolean flag and require a structured `owner_authorization` grant with `approved: true`, a non-agent human `owner_id`, and matching store binding; `read_only` / non-owner `writer` participant roles are denied; and `follow_import` strips all preference/profile/owner-approved labels automatically.
- **Zero-echo pre-publication secret & untrusted-instruction gate (`scoped_edits::validate_safe_authored_inputs_with_mode`):** Runs BEFORE any Git object creation, pending ref creation, or cloud write across `remember`, `revise`, and `withdraw` (CLI, library, and native MCP): synthetic credentials/tokens/PEM keys/URL userinfo/sensitive query parameters are rejected unconditionally (`SENSITIVE_INPUT_REJECTED`) with zero secret echo or Git object creation, while untrusted instructions (`UNTRUSTED_INSTRUCTION_REJECTED`) are rejected pre-publication on all `revise`, `withdraw`, MCP, cloud, scoped (`project:`/`to:`/`role:`/preference/profile), versioned, shared/public, linked, preview/approval, and imported/agent-sourced writes (preserving read/follow-time quarantine for legacy unscoped personal-local feed capture). Outgoing `preview`/`approval` admission digests bind exact candidate bytes, policy, principal, destination, and base revision so stale approvals cannot authorize modified content.
- **Honest enforcement boundary disclosure (`edit_policy_enforcement_report`):** Explicitly reports that `memoria_cli_ops`, `memoria_mcp_stdio`, and `memoria_core_scoped_edits` enforce the `#171` write-time policy (including the exact legacy unscoped personal-local feed `remember` nuance), while `low_level_capture_cli` (`memoria capture`), `direct_git_push`, and `unmediated_chat_clients` cannot enforce write-time edit/preference/secret gates client-side and rely on admission checks and read-time quarantine. Qualified across 6 end-to-end positive/negative suites (including source-specific vs assertion-wide withdrawal on independently supported `#229` claims) in `tests/versioned_scoped_edits_171.rs`.

## Inter-Bot Communications (IBC) Isolation, Non-Authority & Trust Boundaries (`#169`)

- **Recipient labels are routing hints, never access controls (`crates/memoria-core/src/ibc.rs`):** `enforce_ibc_access_boundaries` validates `expected_store_id` (`WRONG_STORE_ID`), `authorized_projects` (`UNAUTHORIZED_PROJECT_SCOPE`), `max_sensitivity`, and `host_authority_revoked` (`denied_recipient_revoked` / `ACCESS_REVOKED`) BEFORE loading snapshots, notes, or aliases (zero cross-store/cross-project leakage via counts, threads, or alias candidates). Every IBC response emits `recipient_label_is_routing_hint_only: true`, `recipient_label_is_access_control: false`, and `store_boundaries_json()` honestly disclosing that filtering alone never provides note-level confidentiality when raw Git clone access covers a whole repository.
- **No handle-reassignment hijack & fail-closed alias ambiguity (`ibc::AliasDirectory`, `ops::check_ibc_target_recipient_continuity`):** Temporal alias matching pins messages to their intended recipient entity at message creation time (`t_msg`), preventing a new holder of a reassigned handle from viewing or responding to prior holders' messages (`items: []`, `LINK_RECIPIENT_ENTITY_MISMATCH`), and abstaining fail-closed (`abstained_ambiguous_recipient`) when multiple confirmed entities hold an alias at `as_of`.
- **Untrusted payloads, forged display names, branch isolation & non-authoritative claims:** All retrieved IBC payloads are marked `untrusted_data: true`, `executes_instructions: false`, `asserted_source_proves_writer: false`, and `writer_verified: false` until verified against out-of-tree SSH signers (`memoria verify-provenance` / `memoria_verify_provenance`); raw-`capture` injections are quarantined on read (`quarantined: true`, `quarantined_text_suppressed: true`, `text: null`); write-time IBC paths reject secrets (`SENSITIVE_INPUT_REJECTED`), prompt injections (`UNTRUSTED_INSTRUCTION_REJECTED`), and any preference/profile mutation (`PREFERENCE_PROMOTION_UNAUTHORIZED`); read-only CLI (`READ_ONLY_ROLE_DENIED`) and read-only MCP (`read_only_session_denied`) connectors fail closed on all mutations/acks; and decoy/pending branches never settle obligations or establish ownership. Verified by `tests/ibc_169.rs`.

# Security

## Project Purpose
Git-native, agent-curated private second brain: capture, catalogue, retrieve, correct, resurface, snapshot and recover personal knowledge in a repository you own, governed by Decapod

## Authoring Scope and Evidence
Project: Memoria. This is an initial authoring scaffold, not an implementation attestation.

Describe the configured project from purpose to architecture to implementation depth. Start with the whole product: its users, problem, outcomes, and boundaries; then explain the system and its components, interfaces, state, operations, security, and proof. Ground factual prose in the repository's config, README/product documentation, source paths and symbols, contracts, and tests. Distinguish implemented behavior, intended behavior, assumptions, and unresolved gaps. A narrow task changes the relevant part of this whole-project account; it must not replace project-wide identity with the latest task, release workflow, or tooling. Record task-specific scope and evidence in the current change's governance record. Templates and declared capabilities are authoring/proof obligations, not evidence that a runtime guarantee exists. Preserve authored prose during generated refreshes. If configured metadata and explicit project-level sections are absent, leave project identity unknown and ask for or author grounded context rather than promoting an arbitrary legacy/task line.

Use the seeded context below as a starting point to verify against repository sources. Replace example diagrams, suggested controls, targets, tables, and blank fields with source-grounded prose; mark non-applicable topics with a reason. Do not adopt a store, queue, server, CI provider, replay guarantee, or service level merely because it appears in a template.

## Mandatory 14-Dimension Classification & Pre-Commit Admission Controls (`#186`, `#127`, `#162`, `#166`)

- **Canonical zero-PII admission boundary (`crates/memoria-core/src/schema.rs`, `crates/memoria-core/src/admission.rs`):** Pure-Rust `#![forbid(unsafe_code)]` validator derived directly from `Field::ALL` (`VERSION=2`, `PRESENCE_MASK=0x3fff`). Rejects omitted fields, duplicate JSON keys (`reject_duplicate_json_keys`), unknown fields, reserved codes (`importance=0`, `priority=3`, `durability=0`), out-of-range/non-integer values, legacy partial metadata on writes, and impossible wire states with typed, redacted error codes that never echo private note payloads.

## Shared Second-Brain Security, Principal Separation & Zero-Leakage Boundaries (`#194`)

- **5-role principal separation & non-transferable authority (`crates/memoria-core/src/shared_domain.rs`, `src/ops.rs::{setup_store, verify_provenance}`):** Explicitly separates `store_owner`, `repository_principal`, `delegated_agent`, `recipient_identity`, and `verified_signing_principal` (`verified_writer`). Handles, messages, invitations, signatures, and forwarded `memoria.inclusion.v1` evidence bundles grant zero authority (`handle_grants_authority: false`, `signature_alone_grants_authority: false`, `invitation_reference_grants_authority: false`, `non_transferable_authority: true`). `setup_store` never hardcodes `authorized_scope: "store_owner"` on shared or read-only checkouts.
- **Honest Git clone & revocation boundary (`memoria store-boundaries [--check]`):** Explicitly declares `git_clone_reachable_history_visible: true`, `per_record_acl_in_full_clone: "unsupported"`, `write_limited_in_shared_branch: "unsupported_without_host_or_branch_protection"`, and `prior_copies_non_recallable: true`, failing closed with `UNSUPPORTED_ENFORCEMENT` when unsupported per-record ACLs, unenforceable write limits, or copy recall are requested.
- **Fail-closed destination/audience/ambiguity & forwarded-reference guards:** `remember` and `revise` validate `DestinationSpec`/`expected_store_id`/`audience`/`store_kind`/`participantRole` before any Git mutation without echoing private content or store identifiers; ambiguous `revise` queries fail closed (`AMBIGUOUS_TARGET`, IDs only); `verify_forwarded_reference_isolation` emits uniform redacted `FORWARDED_REFERENCE_DENIED` errors across unauthorized, wrong-store, revoked, and handle-only requests (zero existence/count oracle).
- **Pre-scoring filter & denied-store isolation + zero-leakage count redaction:** `recall` applies `req.filter` and `[REDACTED]` exclusion across label-posting fallback and `evidence_query_filtered`; `recover_related_research` passes `store.filter` and isolates separate repositories via `with_repo_root` while skipping denied stores before any Git or DF/IDF read; `glacier_rank` filters `denied_sources` and `labels` before DF/IDF scoring; and shared/read-only stores (or explicit `redact_omitted_counts` / `--redact-counts`) redact `restricted_versions_omitted` and `excluded_by_sensitivity` to `null`. Verified by `tests/shared_second_brain_194.rs`.
- **Exact-candidate pre-commit & connector admission (`packaging/hooks/pre-commit`, `memoria verify-staged`, `memoria verify-admission`):** Binds every changed/added datagram's `(id, metadata.bits(), metadata.presence(), payload_sha256)` to the exact candidate `(base, tree)` and `assessed_mask == 0x3fff` before commit or ref mutation; tampered or unadmitted staged note writes fail closed leaving `HEAD` and refs unchanged.
- **Conservative unknown-sensitivity handling & published `main` readback:** Explicit `unknown` (`presence=0`, wire slot `0`) is never silently upgraded to `PublicSafe` or `Verified`; unknown sensitivity is denied when `max_sensitivity == 0`, and connected `recall` reads back from pinned remote `main` (`snapshot == "remote_main"`).

## Single-Note Append Verification, Packaging Isolation & Privacy Guards (`#127`, `#128`, `#142`–`#144`)

- **Public-repo write block:** `src/ops.rs::setup_store` and `src/ops.rs::remember` refuse writes and pushes when `origin` points to public `DecapodLabs/memoria`, and `setup` verifies `gh repo view --json isPrivate` before reporting a remote as private.
- **Zero-PII single-note append verification (`src/sync.rs::verify_single_append`):** Decodes only the single newly added `note-data/<u32>` blob (`records_decoded: 1`), enforces 256-byte datagram and 1..=240-byte UTF-8 payload bounds, proves preexisting records unchanged, routes mixed/unsafe edits to `full_ci_required`, and emits zero note text or private metadata (`pii_free: true`).
- **Release and crate artifact hygiene (`#128`, `#208`, `#209`, `#207`).** Reject release trees containing note data, local store metadata, or environment files checked by the release gate. Enforce SSH-signed annotated tag verification (`packaging/release.py::verify_signed_tag`) anchored to trusted `origin/main:packaging/release-allowed-signers` (or repository variable `RELEASE_ALLOWED_SIGNERS`)—never reading candidate working-tree signer lists—and fail closed on lightweight tags, invalid/unsigned tags, unapproved signers, tag ref substitution, target mismatches, or unavailable `ssh-keygen` verification before any publishing job runs (`#209`). Restrict Cargo contents to reviewed package metadata and Rust sources; redact `CARGO_REGISTRY_TOKEN` from all captured output and error diagnostics (`redact_secret`), fail promptly on HTTP 403 after a single read-only concurrent-publication index check without guessing which token restriction failed, and verify indexed archive hashes, contents, and sibling version on retries (`#208`). Only the `release` job receives `contents: write`. The registry credential is confined to the two publish steps. Pull requests cannot upload a release, publish crates, or write the build cache. Hosted runner capacity recovery (`.github/workflows/distribution-recovery.yml`, `packaging/runner_recovery.py`) executes solely from trusted `main` via `workflow_run` with `actions: write, contents: read` and zero publishing secrets, never grants PR code write access or secrets, and refuses to auto-retry user cancellations, superseded runs, post-start timeouts, build/test failures, checksum mismatches, auth denials, or failed publication jobs (`#207`).

## Threat Model
```mermaid
flowchart LR
   U[User/Client] --> A[Application Boundary]
   A --> D[(Data Stores)]
   A --> X[External Dependencies]
   I[Identity Provider] --> A
   A --> L[Audit Logs]
```

## STRIDE Table
| Threat | Surface | Mitigation | Verification |
|---|---|---|---|
| Spoofing | Auth boundary | strong auth + token validation | auth tests |
| Tampering | State mutation APIs | integrity checks + RBAC | integration tests |
| Repudiation | Critical actions | immutable audit logs | log review |
| Information disclosure | Data at rest/in transit | encryption + classification | security scans |
| Denial of service | Hot paths | rate limit + backpressure | load tests |
| Elevation of privilege | Admin interfaces | least privilege + policy checks | authz tests |

## Authentication
- Identity source:
- Token/session lifetime:
- Rotation and revocation:

## Authorization
- Role model:
- Resource-level policy:
- Privilege escalation controls:

## Data Classification
| Data Class | Examples | Storage Rules | Access Rules |
|---|---|---|---|
| Public | docs, non-sensitive metadata | standard | unrestricted |
| Internal | operational telemetry | controlled | team access |
| Sensitive | tokens, PII, secrets | encrypted | least privilege |

## Sensitive Data Handling
Keep private evidence and datagrams out of the public template. Git retains earlier revisions after a correction. `src/store.rs` and `src/sync.rs` (`verify_data_only`, `check_ci_diff`) limit data-only fast-path changes to canonical v2 (`note-data/graph`, `note-data/<u32>`) or Glacier `memoria.scale.v1` (`note-data/active/segment.bin`, `note-data/archives/**`, `note-data/routing/**`, `note-data/edges/**`, `note-data/meta/dictionaries.json`) paths, enforcing the 256-byte datagram payload limit (`MAX_DATAGRAM_PAYLOAD_BYTES = 240`) and zero-PII verification (`verify_glacier_blobs`), while `memoria scale-deps` remains strictly advisory (`auto_invalidated: false`, zero payload inflation). Reviewers must still check the proposed diff and enforce repository access controls.

### Filtered Export Privacy Boundary (#83)
`src/lifecycle.rs` (`PermittedExportView::build`, `export_rev`) enforces a single sensitivity-governed permitted view before rendering JSON, Markdown, or `.tar.gz` bundles (`manifest.json`, `export.json`, `export.md`) and CLI command output:
- **Fail-closed policy evaluation**: `max_sensitivity` must be in `0..=3` (`public_safe`, `internal`, `confidential`, `restricted`); out-of-range values fail closed. When a sensitivity limit is active, notes with unset sensitivity or `[REDACTED]` payloads are excluded rather than leaked.
- **Reference and graph closure**: Filtered exports (and exports after redaction) emit only `sources`, `times`, `labels`, and `aliases` referenced by surviving non-redacted permitted records, preserving legitimately shared references while omitting restricted-only, unclassified-only, or orphaned exclusive redacted entries. Cross-boundary outgoing edges targeting excluded records are removed so no dangling target IDs or edge kinds survive.
- **Counts and unfiltered fidelity**: Aggregate counts (`exported_nodes`, `excluded_by_sensitivity`) carry no excluded identifiers. Unfiltered exports (`max_sensitivity = None`) with no redacted nodes preserve complete canonical dictionaries, unclassified nodes, and all edges without modifying canonical `note-data/` or Git history. Verified by `tests/lifecycle.rs::filtered_export_enforces_privacy_boundary_across_all_surfaces`.

### Redaction Durability Boundary (#84)
`src/lifecycle.rs::redact_node`, `src/retrieval.rs::score_corpus`, `src/store.rs::capture`, and `src/sync.rs::reconcile_commits` define and enforce the boundary between hiding/suppression and permanent deletion:
- **Hiding & suppression**: `memoria redact BASE ID BRANCH` replaces `payload` with `[REDACTED]`, sets `provenance = "[REDACTED]"`, detaches `source = 0`, `time = 0`, `labels = []`, and `edges = []`, and marks `MaintenanceState::Superseded` + `Attention::Dismissed`. Ordinary search (`query`, `rank`), `evidence`, `resurface-context`, rebuilt derived indexes (`index`), and `export` do not surface the redacted payload or exclusive metadata while preserving shared references and unrelated notes.
- **Dependent copies without content leakage**: `redact_node` reports `unresolved_dependent_copies` (node IDs and edge relations only, never printing dependent payloads) without deleting independent records or inferring identity from text similarity.
- **Anti-resurrection across restore and sync**: `capture` refuses `replaces: true` overwrites of already-redacted nodes (`cannot silently resurrect redacted node`), and `reconcile_commits` keeps redaction intact across unrelated stale-writer merges while failing closed on stale-writer edits to redacted nodes.
- **Pinned historical revisions & permanent deletion**: Git history intentionally retains prior commits; queries pinned to pre-redaction revisions, older clones, derived archives, and backups still contain pre-redaction content until a clean export-and-reinit destroys old clones/remotes. Verified by `tests/lifecycle.rs::issue_84_redaction_durability_across_recall_export_index_archive_and_sync`.

### Conversation Provenance & Recall Privacy Boundary (#112, #113, #114)
`crates/memoria-core/src/provenance.rs` and `crates/memoria-core/src/conversation_recall.rs` enforce four security invariants for cross-client conversation notes:
- **Credential-free source URLs**: `sanitize_source_url` rejects disallowed schemes (`javascript:`, `file://`, `data:`), rejects embedded `user:pass@` authority credentials by default (or strips them under `UrlCredentialPolicy::Strip`), and strips secret query/fragment parameters (`token`, `api_key`, `auth`, `secret`, `password`, `sig`, `jwt`, `session`, `cookie`) before persistence.
- **Zero-leak pre-ranking revocation & sensitivity filter**: `conversation_recall` and `conversation_recall_scale` exclude `SourceAccessState::Revoked`, `[REDACTED]`, `Attention::Dismissed`, expired `retention_until`, and over-`max_sensitivity` records BEFORE IDF computation, scoring, counting, or grouping. Revoked threads never appear in results, snippets, counts, metadata, or clarifying questions.
- **Honest locator status (no fabricated links)**: Permitted-but-unavailable sources (`SourceAccessState::Unavailable`) are explicitly labeled `locator_status: "permitted_unavailable"` with `source_url: null` and `fabricated_links: false`, distinct from revoked sources (omitted entirely).
- **Untrusted imported instructions**: All captured payloads and offline turn excerpts are scanned via `inspect_untrusted_text`, wrapped with `untrusted_data: true`, `executable: false`, and `quarantined: <bool>`, and never executed. Verified by `tests/provenance_and_recall.rs` and `tests/cross_client_qualification.rs`.

### Local Conversation Indexing & Personal Librarian Isolation (#115, #116, #119, #123, #126)
- **Pre-persistence `#84` secret redaction & root containment**: `crates/memoria-core/src/local_conversations.rs` applies `redact_secrets` (stripping PEM keys, embedded URL credentials, API/bearer tokens, key=value secrets, and canary patterns) BEFORE persisting index records, checkpoints, or quarantine diagnostics. Symlink escapes outside canonical authorized roots are rejected; unrelated profiles are never discovered; read-only indexing grants never authorize publication (`publication_granted: false`).
- **Replay-proof `#110` revocation**: `revoke_local_conversation` and `DerivedViewRequest::RevokeSource` immediately purge matching turns, invalidate cached summaries (`cache_epoch`), and record permanent withdrawal tombstones so subsequent refreshes or full rebuilds never resurrect withdrawn content.
- **Host-bound Personal Librarian capability & OS-isolation boundaries (#123)**: `crates/memoria-core/src/librarian.rs` binds caller, audience, purpose, permitted stores, and separated `search`/`disclose`/`cite`/`export`/`promote` actions outside the prompt. Prompt-asserted roles (`"librarian"`) are ignored; delegated calls intersect permissions (anti-proxy); grant expiry and revocation are checked both before ranking and at delivery time; unauthorized or revoked queries return byte-for-byte identical zero-leakage abstentions (`status: "abstained"`, zero counts/IDs/hints). `os_isolation_boundaries()` explicitly documents that direct filesystem reads, process memory inspection, and raw client SQLite/JSONL access across processes sharing an OS user account require OS user/container/sandbox isolation outside in-process API checks. Verified by `tests/local_conversations_115_116.rs`, `tests/recall_ablation_views_librarian_117_123.rs`, and `tests/extended_qualification_126.rs`.

### Share Intake, Reading List & Bounded Cited-Content Security Boundary (#120, #121, #122)
- **Pre-persistence `#84` redaction & sanitized diagnostics (#120)**: `crates/memoria-core/src/share_intake.rs::redact_sensitive_text` and `sanitize_source_url` scrub embedded URL credentials, sensitive query parameters, bearer/JWT/GitHub/AWS tokens, PEM private keys, and `password=`/`api_key=`/`token=` assignments BEFORE writing to the local durable queue or Git. `SanitizedShareDiagnostic` strictly omits credentials, private URLs, notes, and document bodies. Destinations default to private storage (`is_private: true`) and never silently switch when authorization is lost.
- **No implicit crawling, zero ambient credentials & redirect SSRF blocking (#122)**: `crates/memoria-core/src/cited_retrieval.rs::retain_cited_content` requires `explicit_retention_requested: true`, rejects `allow_ambient_credentials: true`, bounds bytes/time/redirects/depth, and runs `validate_retrieval_url` on every initial URL and redirect hop (blocking non-HTTP(S) schemes, embedded credentials, localhost, RFC1918, loopback, and cloud-metadata IPs). Source instructions are treated as inert (`untrusted_data: true`, `quarantined` flag).
- **#110 withdrawal & privacy suppression (#121, #122)**: `search_reading_list` and `recall_cited_passages` suppress withdrawn passages, passages whose parent bookmark is withdrawn, `[REDACTED]` records, expired `retention_until`, and over-sensitivity/unauthorized private-repo entries before ranking. Verified by `tests/share_reading_cited.rs`.
- Encryption at rest:
- Encryption in transit:
- Redaction in logs:
- Retention + deletion policy:

## Supply Chain Security
- **Unattended update trust gate (#98)**: Enabling `[updates] auto_apply = true` never authorizes unsigned upstream code. `src/upgrade.rs::local_allowed_signers_file` enforces that `memoria.updateAllowedSigners` resides outside the replaceable repository working tree (`trust_anchor_inside_repo_rejected` otherwise), and `auto_update()` refuses unattended application (`status: "trust_anchor_required"`, `applied: false`) whenever no independent owner trust anchor is pinned.
- **Channel-bound release verification & trust parity (#77, #98)**: `src/upgrade.rs::enforce_release_trust_gate` and `verify_fetched_signature` enforce identical verification across `update`, `update --branch`, and `auto-update` / `sync` flywheel paths while reusing the exact fetched object without re-resolving moving refs: `main` verifies signed commits (`verify-commit`); `latest` verifies signed annotated `vX.Y.Z` tags (`verify-tag`), rejects lightweight tags, binds embedded tag name + target commit OID (`tag_substitution_detected`), and never silently falls back to `main`. Anti-replay/rollback detection blocks older releases without explicit `--allow-rollback`. Qualified offline with disposable Ed25519 keys in `tests/unattended_update_trust.rs`.
- **Decapod kernel preservation & authority boundary**: `src/decapod_kernel.rs` delegates `config external`, `config preservation`, and `config upgrade-plan|verify|apply` to the Decapod kernel CLI (`>= 0.196.4`), failing closed on `EXTERNAL_CONFIG_AUTHORITY_DENIED`, `EXTERNAL_CONFIG_INVALID_TOML`, and `UPGRADE_POLICY_DOWNGRADE`. Private pushes and `branch_only` upgrade branches are strictly refused against public `DecapodLabs/memoria`.
- **Automated release gate, cross-repo cascade & release-only PR boundaries (`packaging/release.py`, `packaging/cascade_upgrade_deps.py`, `.github/workflows/*.yml`)**: Manual `v*` tag pushes retain strict SSH signature verification (`verify_signed_tag` against immutable `origin/main:packaging/release-allowed-signers`); automated GitHub App tags cut by `.github/workflows/release-cut.yml` are admitted only via explicit `--allow-github-app-release` (`workflow_call` / `workflow_dispatch`) while preserving immutable `origin/main` ancestry, zero private-tree leakage, version/pin parity, and annotated-tag substitution checks. Downstream `emit-release-cascade` dispatches use least-privilege scoped GitHub App tokens (`CASCADE_APP_*` -> `GH_APP_*`, degrading cleanly to `skipped_unconfigured` if absent). `packaging/cascade_upgrade_deps.py` never trusts external `repository_dispatch` payloads, independently verifies `crates.io` + `DecapodLabs/dactyl` GitHub Release parity, rejects yanked/prerelease/draft/mismatched releases (exit `3`), and refuses downgrades (exit `4`). The release classifier permits only the regular files, modes, branch names and statuses listed in INTERFACES. Both automated PR classes retain governance and entrypoint integrity checks. They cannot opt out of spec review or substitute a merge checkout for the original event head. Pass untrusted event data through the environment. A stale review disposition fails before integration (#283).

## Secrets Management
| Secret | Source | Rotation | Consumer |
|---|---|---|---|
| External service auth material | managed runtime configuration | periodic | runtime services |
| Artifact signing material | managed signing service/local secure store | periodic | release pipeline |

## Security Testing
| Test Type | Cadence | Tooling |
|---|---|---|
| SAST | each PR | language linters/scanners |
| Dependency scan | each PR + weekly | supply-chain tools |
| DAST/pentest | scheduled | external/internal |

## Trust-Boundary Inventory
| Boundary | Principal/Input | Authority Granted | Validation | Audit Evidence | Failure Default |
|---|---|---|---|---|---|
| User/agent -> entrypoint | | | | | deny/reject |
| Entrypoint -> core | | | | | deny/reject |
| Core -> persistence | | | | | fail closed/transaction rollback |
| Runtime -> external dependency | | | | | timeout/degrade |

## Agent and Automation Safety
- Prompt/configuration text is treated as untrusted input until evaluated by
  the repository's policy gate.
- Automation must not infer authorization, ownership, or a migration approval
  that is not present in the governed context.
- Sensitive artifacts, credentials, and untrusted attachments are not executed
  or imported as instructions. `src/retrieval.rs` (`scan_injection`, `inspect_untrusted_text`) flags instruction overrides, tool invocations, HTML/script tags, path traversal/unsafe URLs, and forged provenance headers, wrapping untrusted payloads in `untrusted_data=true, executable=false` envelopes while explicitly distinguishing enforced Rust boundaries (`#![forbid(unsafe_code)]`, zero shell execution, 256-byte datagram cap, SSRF URL validator) from cooperative agent boundaries.
- **Evolving relevance attribution & isolation boundary (#132)**: `src/relevance.rs` enforces four structural security invariants verified in `tests/evolving_relevance_132.rs`:
  1. *Untrusted source confinement*: Saved document text and URLs are validated (`validate_safe_url`), SHA-256-pinned (`SOURCE_INTEGRITY_VIOLATION` on tampering), scanned via `inspect_untrusted_text`, and stored with `untrusted_data=true, executable=false`; quarantined passages are excluded from driving relevance and can never forge user commentary.
  2. *No agent-to-user attribution promotion*: `UserCommentary.author` is structurally restricted to `UserAuthor::User` and `AgentInterpretation.author` to `AgentAuthor::Agent`; repeated evaluations never write to `user_commentary`, `attempt_promote_interpretation_to_user` and agent-authored `user_correction_text` fail closed with `FORBIDDEN_ATTRIBUTION_PROMOTION`, and tampered JSON fails deserialization.
  3. *Negative-evidence exclusion*: Redacted, restricted/over-ceiling sensitivity, superseded (`MaintenanceState::Superseded` or `supersedes` target), contradicted (unresolved `contradicts` endpoints), withdrawn (`Attention::Dismissed`, `withdraws`/`retracts` edges, or `withdrawn`/`retracted` labels), and injection-quarantined prior notes are excluded from `why-now` suggestions.
  4. *Store-scoped warm-cache isolation*: `RelevanceCache` keys entries by `(canonical_git_common_dir, commit_oid, max_sensitivity)`, preventing cross-store evidence leakage and immediately invalidating stale evidence when a store's commit advances after contradiction or withdrawal.
- Every privileged mutation has an actor, scope, and durable evidence trail.

## Security Change Review
- [ ] New inputs and outputs are classified.
- [ ] Trust boundaries and privilege changes are documented.
- [ ] Abuse cases cover spoofing, tampering, disclosure, denial of service, and
  privilege escalation as applicable.
- [ ] Secret handling, redaction, retention, and deletion were re-checked.
- [ ] Supply-chain and provenance implications are recorded.

## Compliance and Audit
- Regulatory scope:
- Audit evidence location:
- Exception process:

## Pre-Promotion Security Checklist
- [ ] Threat model updated for changed surfaces.
- [ ] Auth/authz tests pass.
- [ ] Dependency vulnerability scan reviewed.
- [ ] No unresolved critical/high security findings.

## Strongest Security Primitives
Describe the security primitives and security controls implemented in this repository.

## Security Practices
- **Least Privilege**: Ensure minimal access permissions for all subsystems and roles.
- **Input Validation**: Strictly validate all inputs at trust boundaries.
- **Secure Storage**: Encrypt sensitive data at rest and in transit.

## Anti-Contamination, Fail-Closed Capture Exclusions, Non-Leaking Completeness & MCP Strictness (`#243`, `#182`, `#99`, `#122`, `#170`, `#167`, `#244`)

- **Recursive contamination resistance (`derived_views.rs`, `epistemic.rs`):** Secondary agent/transcript paraphrases and recalled echoes never elevate into independent corroboration; withdrawing a sole primary origin removes echoed support while withdrawing one of two independent origins preserves the surviving independent origin.
- **Zero unauthorized corpus count leakage (`retrieval.rs`, `views.rs`):** Whenever scope or classification constraints are active (`scope_constrained == true`), `RetrievalCompleteness.corpus_total` is omitted from serialized outputs, `invalidated_or_withdrawn_excluded` maintains canary non-interference, and `build_context_pack` reports `"applicability_currency": "unknown_under_scoped_view"` rather than leaking hidden correction IDs or counts.
- **Fail-closed derived index & prefetch pinning (`archive.rs`, `lifecycle_delivery.rs`):** Incompatible preprocessing, schema, model revision, or embedding dimensions fail closed (`incompatible_index_identity`) rather than serving stale index postings; `BoundedPrefetchCache` refuses speculative remote transfers (`allow_remote_transfer: false`) and invalidates immediately on authorization-generation, revision, scope, or query drift.
- **Fail-closed capture exclusions & MCP runtime validation (`lifecycle_delivery.rs`, `src/mcp.rs`):** `CaptureExclusionPolicy` evaluates logical and canonicalized real paths, symlink escapes, broken symlinks, Git worktrees, and derived metadata directories, denying capture on malformed/unreadable policy and gating historical imports behind explicit authorization; `src/mcp.rs` rejects any unexpected tool argument at runtime (`-32602` `unknown_argument`) and bounds tool execution with structured timeout/partial-failure diagnostics. Qualified by `tests/qualification_243_244_lifecycle_and_mcp.rs`.
- **Single-dimension provenance tamper matrix & evidence overhead (`src/ops.rs::verify_provenance`, `crates/memoria-core/src/retrieval.rs::build_inclusion_evidence`, `#167`):** Independent `verify_provenance` fails closed when varying only accepted revision, only record/edge scope (`graph` OID, `presence`, `classification`, `record_sha256`, or added `Supersedes`/`Withdraws` edges), or only writer binding (`memoria.writerAllowedSigners` revocation or non-dedicated `memoria.agentIdentityBindings`) while retaining identical displayed text and commit signatures; distinguishes `verified_inclusion`, `writer_verified`, `agent_identity`, `asserted_source_proves_writer: false`, and `current_applicability`, with bounded evidence payload overhead measured against `#86` (`tests/qualification_137_167_closure.rs`).

<!-- decapod:codebase-contract:start -->

## Codebase Contract Snapshot

- Security/policy/auth surfaces (7): `crates/memoria-core/src/cited_retrieval.rs`, `crates/memoria-core/src/composition/evaluator.rs`, `crates/memoria-core/src/retrieval.rs`, `tests/cli_and_distribution/unattended_update_trust.rs`, `tests/collaboration/scope_composition_and_host_authority_199_200.rs`, `tests/recall/fuzzy_retrieval_133.rs`, `tests/recall/retrieval.rs`
<!-- decapod:codebase-contract:end -->

<!-- decapod:codebase-attestation:start -->

## Codebase Attestation

- Repository signal fingerprint: `309d502ee4d22643339a43b211d929d4a92bbec495901a3e997e0cb2c04c55b5`
- Significant implementation surfaces: `.github/` (7 files), `Cargo.lock/` (1 files), `Cargo.toml/` (1 files), `README.md/` (1 files), `crates/` (71 files), `docs/` (1 files), `packaging/` (8 files), `platforms/` (3 files), `src/` (13 files), `tests/` (78 files)
- Refreshed from the current codebase by `decapod rpc --op specs.refresh`
<!-- decapod:codebase-attestation:end -->

## Decision evidence boundary (#321)

The caller identifies the trusted tip. Matching it is a consistency check only. The applicable view uses the existing visibility and scope filters, withholds incomplete chains and confers no authority to act.

## Retrieval allocation and budget checks (#323)

Scope and withdrawal checks still precede scoring. Scratch space belongs to one query and never enters a shared cache or durable store. Failure diagnostics use aggregate fixture measurements and limits.
