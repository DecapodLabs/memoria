## Clean-room bundle recovery & ordinary Git sync recovery (#303, #319)

- **Clean-room recovery (`docs/sync-backup-and-migration.md`):** Documents transferring a named snapshot tag via `git bundle create` to a private second machine with an independently installed `memoria` binary, verifying `EXPECTED_COMMIT` and `EXPECTED_TREE` before `git checkout --detach` and `memoria --store restored-notes recover`, and confirming post-recovery recall/citations and withdrawal suppression before resuming writes. Verified in both SHA-1 and SHA-256 disposable stores.
- **Ordinary Git sync recovery (`src/sync.rs`, `tests/regression_316_317_319.rs`):** When `.git/index.lock` or a conflicting edit under `note-data/` blocks checkout, `memoria sync` refuses before ref advancement or surfaces `sync_state: "partial_checkout_pending"` with `remaining_action` without deleting locks or overwriting local edits. Once the blocker is cleared, re-running `memoria sync` repairs the incomplete checkout idempotently and retries any pending-ref cleanup failures.

## Local capture before private synchronization (#60)

Run the repository test suite including streaming_capture_acknowledges_local_git_before_private_receive in tests/sync.rs. The private bare receiver waits for the test to read the local acknowledgement. If a client disconnects, inspect the receipt and use sync to reconcile pending work before submitting another capture.

## Source pins after consolidation (#308)

Run the repository validation against the current main including qualification_308_convergence and lifecycle_preview_298_251_252_qual. The latter reloads the committed auxiliary record and recomputes both pinned source digests from the original snapshot.

## Capture and historical decision reporting (#60, #251)

For capture measurements, separate cold startup from 1,000 warm invocations and report verification overhead separately. When a pending ref is locked, leave the competing lock and ref untouched. Retry the same request after contention clears and verify that the returned commit and payload are recoverable.

## Portable withdrawal readback (#302)

Check the filtered and backup indicators before restoring from an export. For a permitted earlier revision, export the exact historical pin. Withdrawal does not retroactively alter previously exported archives.

## `#308` Incremental Recovery, Cursor Rebinding & Publication Currency Operations (`#308`, `#116`, `#169`, `#196`)

- **Crash-safe incremental indexing & share drain (`local_conversations.rs`, `share_intake.rs`):** Unchanged conversation files (including files with unresolved partial-line gaps) do not churn `generation`, `cache_epoch`, or disk I/O; post-crash retries after `AfterIndexWriteBeforeCheckpoint` avoid duplicate turn revisions; incompatible local index/checkpoint schemas fail closed for clean rebuild; and `drain_share_queue` reconciles already-committed envelopes (`reconciled_after_crash`) with zero duplicate Git nodes.
- **Scoped cursor recovery & discontinuity inspection (`ibc.rs`, `follow.rs`):** When a reader's scope, filter, or query semantics widen or diverge from its saved local cursor, `ibc_inbox` rebinds cleanly (`cursor_rebound: true`) without skipping eligible records; interrupted multi-page reads persist `in_progress_page` without advancing `completed_revision`; history discontinuities report explicit `merge_base`/`relation` diagnostics and require `allow_reset: true` on `ibc_cursor_set_scoped`; and `follow_refresh` reports `removed_on_rewrite` on divergent resets.
- **Read-only publication currency inspection (`selective_publish.rs`):** Operators inspect drift between immutable published snapshots and subsequent private edits/withdrawals read-only via `publish_status`, preserving explicit manual republication/withdrawal control (`automatic_republication: false`).

## Recovering an incomplete migration (#294)

Keep the last accepted ref. Inspect the proposed tree for classic records left beside Glacier files and repeat the migration from the verified parent. Rebuilding the index cannot decide which representation to keep.

## Measuring a cold run (#268)

For local variable inspection during interactive debugging, request full test debug information outside qualification. The checked profile keeps test assertions and overflow checks enabled.

Measure the first locked test command on a fresh Linux ARM64 checkout. Record the CPU and memory allocation, elapsed time, peak sampled resident memory and completion status. A timeout is only a lower bound. Compare like workloads and preserve the verifier deadline.

## Recovering a publication or checkout (#260, #279)

Resolve the intended commit first. If projection verification fails, rebuild that exact revision from canonical objects and verify again. Never repair by moving the branch. For an interrupted checkout, preserve the pending intent and inspect the branch, index lock and local changes. Allow the lock holder to finish and preserve intervening edits before retrying. A lost acknowledgement requires readback of the intended branch, index and working tree. Never discard work or force a ref to declare success.

## Read-only index checks

Read canonical Git data even with a broken cache. Offer a revision-pinned index rebuild as an explicit action. Preserve independent disagreement findings.

## Omission and identity replay

Use explicit replay times and a full accepted pin for comparisons. Read truncation flags before relying on evidence lists. No follow-up actions are dispatched.

## Scoped continuity and linked evidence

Read cached main offline by default and report its freshness limitations. Keep rejected drafts out of Git and inspect integrity failures before any explicit repair. No background scan or execution is scheduled.

## Independent publication evidence (#167)

Retain the receipt outside the note history if admission rechecking is required. Verify against remote main first. For disconnected replay, use the independently pinned full commit and the same store binding.

## Cloud Storage Backend Proof Lane & Container Toolchain Closure (#240)

- **Additive 4th required proof lane (`memoria-cloud-dactyl-e2e`):** `.decapod/config.toml` and `.github/workflows/memoria.yml` preserve all three accepted pure-Rust proof commands (`memoria-journey-fixture`, `memoria-retrieval-fixture`, `memoria-schema-fixtures`) and their `/opt/memoria-tools/bin` closure byte-for-byte while adding `memoria-cloud-dactyl-e2e` (`cargo test --locked --features cloud-dactyl --test dactyl_cloud_end_to_end --test cloud_routing_and_object_cli`).
- **Isolated cloud build closure (`.decapod/managed/Dockerfile.decapod`):** `/opt/memoria-cloud-tools/bin` provides the measured Linux closure for `memoria-cloud-dactyl-e2e`, adding `ar` and `as` required by `ring` (via `dactyl-db =0.30.0` `supabase`) without altering `/opt/memoria-tools/bin` or `tests/container_tools.rs`.
- **Fail-closed operational routing:** `.decapod/config.toml` `[repo].backend = "cloud" | "darkmatter"` activates `CloudObjectStoreBackend` with explicit credentials or machine-local custody (`DeviceKeySessionProvider`); default local/sidecar repositories remain completely offline and unaffected.

## Scoped Edit Conflict Recovery & Single-Assertion Withdrawal Operations (`#171`)

- **Conflict recovery workflow:** When `memoria revise` or `memoria withdraw` returns `status: "conflict"` with `conflict_code` (`target_superseded`, `target_withdrawn`, `target_modified`, `store_mismatch`, `unrelated_revision`, `edit_scope_changed`), operators and agents re-read the target at `current_revision` via `memoria recall` / `memoria provenance`, inspect `superseded_by` and `current_applicability`, and only resubmit with a freshly reviewed `expected` pin. Unrelated concurrent additions on `origin/main` rebase automatically without operator intervention.
- **Derived index & cache hygiene on withdrawal:** `memoria withdraw` automatically rebuilds an existing disposable derived index (`archive::build_index`) at the new commit and revokes every withdrawn chunk key (`node:<id>`) in an explicit `derived_view_path` (`DerivedViewStore`), preventing stale index or cached summary resurrection without touching unrelated assertions or rewriting Git history.
- **Qualification lane coverage:** `tests/versioned_scoped_edits_171.rs` runs offline and against disposable local bare Git remotes as part of the required `memoria-journey-fixture` (`cargo test --locked`) proof lane with zero external network or credential dependencies.

## Inter-Bot Communications (IBC) Operations & Per-Reader Cursor Hygiene (`#169`)

- **Offline-pull-sufficient operation:** Clients synchronize with a private bare Git remote (`git pull --ff-only origin main` or `online: true` pinned readback) and run `memoria ibc inbox` / `memoria ibc thread` (or native stdio MCP `memoria_ibc_inbox` / `memoria_ibc_thread`) with zero external messaging daemon, broker, or gateway.
- **Per-reader local cursors & interruption recovery:** Readers manage independent local read checkpoints via `memoria ibc cursor-set` (stored atomically via temp-file + `sync_all` + rename strictly under `<git-dir>/memoria-ibc/cursors/<sha256(reader_id)>.json`, never tracked in `note-data/` and never touching other readers' cursors). Interrupted cursor commits preserve the prior cursor and replay safely via `memoria ibc inbox`.
- **Concurrent responder reconciliation & qualification:** Simultaneous responders racing on a shared bare remote automatically retry linked replies onto the remote `main` tip with distinct node IDs when target invariants remain intact. `tests/ibc_169.rs` executes end-to-end inside `memoria-journey-fixture` (`cargo test --locked`) and is documented in `docs/benchmarks/issue-169-ibc-qualification.md`.

# Operations

## Project Purpose
Git-native, agent-curated private second brain: capture, catalogue, retrieve, correct, resurface, snapshot and recover personal knowledge in a repository you own, governed by Decapod

## Authoring Scope and Evidence
Project: Memoria. This is an initial authoring scaffold, not an implementation attestation.

Describe the configured project from purpose to architecture to implementation depth. Start with the whole product: its users, problem, outcomes, and boundaries; then explain the system and its components, interfaces, state, operations, security, and proof. Ground factual prose in the repository's config, README/product documentation, source paths and symbols, contracts, and tests. Distinguish implemented behavior, intended behavior, assumptions, and unresolved gaps. A narrow task changes the relevant part of this whole-project account; it must not replace project-wide identity with the latest task, release workflow, or tooling. Record task-specific scope and evidence in the current change's governance record. Templates and declared capabilities are authoring/proof obligations, not evidence that a runtime guarantee exists. Preserve authored prose during generated refreshes. If configured metadata and explicit project-level sections are absent, leave project identity unknown and ask for or author grounded context rather than promoting an arbitrary legacy/task line.

Use the seeded context below as a starting point to verify against repository sources. Replace example diagrams, suggested controls, targets, tables, and blank fields with source-grounded prose; mark non-applicable topics with a reason. Do not adopt a store, queue, server, CI provider, replay guarantee, or service level merely because it appears in a template.

## Standalone release and distribution (#175, #183, #185, #202, #207, #208, #209)

Prepare each stable release in a reviewed PR using `packaging/release.py prepare X.Y.Z --json` (idempotent on replay) so `Cargo.toml` (`[workspace.package].version` and `memoria-core = "=X.Y.Z"`) and `Cargo.lock` derive from one semantic version while `flake.nix` reads `[workspace.package].version` directly and `packaging/homebrew/memoria.rb` stays pinned to the previously published release until post-tag archive digests exist. For `v0.3.0`, the workspace manifests are bumped from `0.2.0` to `0.3.0` (`memoria-core = "=0.3.0"`), and `packaging/release-allowed-signers` already authorizes release signing principal `29316054+alexhraber@users.noreply.github.com` (`ssh-ed25519`, fingerprint `SHA256:Sy4mv/n2LIhdsjBROgU/7db2obreJ8hpEf6uQZwxPhg`) for the post-merge signed annotated tag `v0.3.0`.

Use a signed annotated stable tag (`git tag -s vX.Y.Z`) on a package-changing commit already in `main`. The tag must match the shared workspace version and pass `packaging/release.py::verify_signed_tag` / `gate` against trusted release authority policy (`origin/main:packaging/release-allowed-signers` or the repository variable `RELEASE_ALLOWED_SIGNERS`) before any publishing job runs (`#209`). In `.github/workflows/release.yml`, both the `plan` and `release` jobs follow `actions/checkout@v4` (`fetch-depth: 0`, which already fetches tags) with `git fetch --no-tags --force origin "refs/tags/$TAG:refs/tags/$TAG"` (and `--force` for `refs/heads/main:refs/remotes/origin/main` in `plan`) so Git 2.20+ does not reject refreshing an already-fetched tag ref (`would clobber existing tag`) while `packaging/release.py gate` and `github --tag-object` still cryptographically bind the verified tag object OID, signer fingerprint, embedded tag name, and target commit OID. Planning binds the annotated tag object OID, embedded tag name, expected version, and exact target commit OID, records the verified tag object, target commit, and signer fingerprint in release evidence (`release-plan-evidence` and `release-evidence` artifacts + job summary), and rejects lightweight tags, unsigned/tampered tags, unapproved signers, tag substitution, target mismatches, or unavailable verification tooling without altering existing releases. Existing immutable tags `v0.1.1` (`6c168e8f4338d635d3fadf3915003adc44093821` -> `bcaeaa747cb2665ce47af7cc3358edf155f4f270`) and `v0.2.0` (`b716b638e050651e272c4b6ee4aa0089a2ee3847` -> `900ad4be9f8a7903e23c58a6c8de5ae0ad7f2a48`) remain unchanged. The distribution workflow never creates a tag. For a partial release, dispatch from `main` with the existing signed tag or rerun only the failed job. Preserve every existing archive, verify GitHub digests against the checksum files, and resume any incomplete draft before publishing it.

Build the executable natively on ARM64 and x86-64 for both Linux and macOS. GNU/Linux release archives build inside Debian 12 (bookworm, glibc 2.36) via `packaging/build_linux_archive.sh`, verify the extracted release binary via `packaging/release.py check-glibc --max-glibc 2.36` (`readelf -V`), and execute the extracted binary offline (`--network=none`) inside `debian:12-slim` on both `x86_64-unknown-linux-gnu` and `aarch64-unknown-linux-gnu` (`#202`). `docs/installation.md` keeps direct archive compatibility (immutable `v0.1.1`/`v0.2.0` requiring glibc 2.39 vs future releases targeting glibc 2.36) strictly separate from Homebrew and the verified no-compilation signed Nix Cachix closure (`nix run --accept-flake-config github:DecapodLabs/memoria/v0.1.1 -- --version`).

The registry job dry-runs and publishes `memoria-core` before `memoria-ai`, verifies the indexed `.crate` archive checksum, manifest, exact sibling pin, and exact `src/**/*.rs` contents, skips already-published versions on replay, and installs the indexed CLI into an empty prefix to check its JSON version. On a definitive crates.io HTTP 403 authorization rejection, `packaging/release.py::upload` performs one final read-only sparse index check for a concurrent verified publication and then fails promptly (`CratesAuthorizationError`, naming package, version, `cargo publish`, and `CARGO_REGISTRY_TOKEN` with redacted output and without speculating on which restriction rejected the request), while preserving bounded 36×5s index polling for successful or ambiguous (lost-response) uploads (`#208`). `packaging/README.md` distinguishes initial bootstrap registration from routine version updates (`publish-update` for existing `memoria-core` and `memoria-ai`) and documents retrying only the failed job on the existing signed tag. The packaged formula follows the latest GitHub release; the public tap polls independently.

Only trusted `main` and release jobs may populate Cachix. Verify substitution separately on clean runners with local compilation disabled (`--max-jobs 0`), using `fail-fast: false` on native matrices so healthy targets are preserved. `.github/workflows/distribution-recovery.yml` and `packaging/runner_recovery.py` recover provider-confirmed unassigned hosted runner failures (`runner_id` 0/null, zero steps, explicit hosted runner acquisition failure annotation) with bounded backoff retries via `rerun-failed-jobs` on the exact run and revision—preserving successful jobs, requiring all four native outcomes, surfacing exact job URL/target/runner/attempts when exhausted, and refusing to auto-retry user cancellations, superseded runs, post-start timeouts, real build/test failures, checksum mismatches, auth denials, or failed publication jobs (`#207`). A local Nix evaluation or source build does not prove a cache hit.

### Automated Release Cuts, Release Cascade Emission & `dactyl-db` Dependency Upgrades
- **Automated `release-plz` lifecycle (`.github/release.toml`, `.github/workflows/release-cut.yml`, `.github/workflows/release.yml`):** Pushes to `main` (or manual `workflow_dispatch` with optional `release_pr_only: true`) mint a GitHub App token (`CASCADE_APP_*` -> `GH_APP_*` -> `github.token`) and run `release-plz/action@v0.5`. Ordinary conventional commits matching `release_commits = '^(feat|fix)(\([^)]*\))?!?:'` open or update `chore: release vX.Y.Z` PRs labeled `release`; merging that PR cuts `vX.Y.Z`, publishes `memoria-core` before `memoria-ai` to `crates.io`, creates a draft GitHub Release (`git_release_draft = true`), and calls `.github/workflows/release.yml` via `workflow_call` with `allow_github_app_release: true` (bot-pushed `v*` tag events skip duplicate triggers in `release.yml` while human SSH-signed tag pushes still enforce strict `verify_signed_tag`). In `.github/workflows/release.yml`'s `plan` job, `--expected-target "$GITHUB_SHA"` is bound strictly when `EVENT_NAME == "push" && "${GITHUB_REF_TYPE:-}" == "tag"`, so `workflow_call` from `release-cut.yml` (which inherits `EVENT_NAME=push` on branch `main` with `GITHUB_SHA` pointing to the PR merge commit) resolves and verifies the tagged commit on `origin/main` cleanly and automatically builds/publishes all 4 platform archives + `SHA256SUMS.txt` + promotes the release.
- **Per-target release cascade emission (`emit-release-cascade` in `.github/workflows/release.yml`):** Runs only after both `release` (all 4 native archives, `SHA256SUMS.txt`, draft-to-public promotion, `packaging/homebrew/memoria.rb` sync) and `crates` (`memoria-core` + `memoria-ai` sparse-index + `cargo install --locked` verification) succeed. When App credentials (`CASCADE_APP_*` -> `GH_APP_*`) are configured, mints three independent single-repo tokens (`token_decapod` for `decapod`, `token_darkmatter` for `darkmatter`, `token_homebrew_tap` for `homebrew-tap`, each with `continue-on-error: true`) rather than a single multi-repo batch call so an unavailable App installation (HTTP 422) on `darkmatter` or `homebrew-tap` never aborts `DecapodLabs/decapod` dispatch. Posts `repository_dispatch` (`upstream-release-published`) to every target whose token minted cleanly, fails the job ONLY if required `DecapodLabs/decapod` token minting or dispatch fails when App credentials are configured, records unavailable optional App installations as clear per-target notices under `Optional Target Notices` in `$GITHUB_STEP_SUMMARY`, and records `skipped_unconfigured` cleanly when neither App credential pair is configured.
- **Automated `dactyl-db` upgrade cadence (`.github/workflows/cascade-upgrade.yml`, `packaging/cascade_upgrade_deps.py`):** Runs on `upstream-release-published` dispatch, bi-hourly schedule (`13 */2 * * *`), or manual `workflow_dispatch` (`dry_run`). Independently verifies `crates.io` and `DecapodLabs/dactyl` GitHub Releases parity before updating `crates/memoria-core/Cargo.toml` and `Cargo.lock`, treats incomplete upstream (exit `3`) as a clean non-failing notice, fails loudly on downgrades (exit `4`), restores or installs `~/.cargo/bin/cargo-binstall` and `~/.cargo/bin/decapod` (sharing cache key `${{ runner.os }}-decapod-tools-v1-${{ hashFiles('AGENTS.md') }}` with `decapod-validate.yml`) BEFORE running `cargo test --locked --all-features` (so `tests/epistemic_reconciliation_138_168.rs` finds `decapod` in `PATH`) and `python3 -m unittest discover -s packaging -v`, and opens/updates a single idempotent PR on `cascade/deps-upgrade` using commit message and PR title `fix(deps): upgrade dactyl-db to v${NEXT_VERSION}` (matching `.github/release.toml`'s `release_commits` so merging guarantees a new `memoria` release cut) while attempting `gh pr merge --auto --squash`.
- **Release and dependency PRs (#283, #262)**. Inspect the manifest, lockfile and changelog diff and compare the source inventory with the most recent reviewed configuration. Run `decapod rpc --op agent.init` to inspect the new inventory and command coverage. If any governed file changes, reconcile it in a governed worktree with current review dispositions and a checkpoint. Revalidate the resulting candidate against the current target. A passing packaging test alone cannot establish readiness.

## Operational Readiness Checklist
- [ ] On-call ownership defined.
- [ ] SLOs and alert thresholds defined.
- [ ] Dashboards for latency/errors/throughput are live.
- [ ] Runbooks linked for all Sev1/Sev2 alerts.
- [ ] Rollback plan validated.
- [ ] Capacity guardrails documented.

## Deployment Model
Install the standalone `memoria` binary (`brew install decapodlabs/tap/memoria` or bundled via `decapod`) and provision either a clean blank private GitHub repository (`memoria setup --provision-private [--name REPO] [--owner OWNER]`, initialized as a bare ref-native store with `<store>/.local/` and zero `.decapod/` directory or template fork) or an offline local store (`memoria init --bare ./memoria` for bare ref-native stores, or `memoria init ./memoria` for worktree checkouts). Upgrades to the engine happen via the CLI binary rather than template merges into user data repositories; existing template-fork instances remain supported via `memoria auto-update` / `update`. Verify remote ownership, private visibility and merge protections before capture, and never publish personal data to public `DecapodLabs/memoria`. On solo private instances, `memoria sync` (or `memoria capture` with `"auto_merge": true`) enforces the `note-data/`-only diff gate (`memoria verify-data`), reconciles pending `refs/heads/memoria/*` branches and remote advances, fast-forward pushes to the verified private remote (`git ls-remote` verified), falls back to zero-PII private PR publication (`src/pr_publish.rs`) when branch protection rejects direct push to `main` (verifying incorporation by `note-data` tree OID and keeping unknown visibility local), and refuses pushes to public `DecapodLabs/memoria`. Tunable via `memoria.json` < `git config memoria.*` < `MEMORIA_*` env < per-request JSON (`memoria config`).

### Multi-Machine Bare-Sidecar Control Sync & `<store>/.local/` Hygiene (`#273`)
- **Staged remote control sync (`memoria_core::git_transport::sync_control_refs_staged`):** Multi-machine bare sidecars (`<project>.decapod`) and personal bare stores synchronize `refs/<namespace>/*` via one staged `git fetch --no-tags --prune <remote> +refs/<namespace>/*:refs/remotes/<remote>/<namespace>/*` call followed by atomic CAS promotion/pruning (`git update-ref --stdin`). Empty remotes and manifest-only partial remotes missing `frontier/active` (`required_seeded_refs`) never prune local durable refs or ephemeral locks; stale/parent remote commits never rewind strictly-ahead local monotonic refs (`is_commit_ancestor`).
- **Rate-limit hygiene & SSH connection reuse:** Read-path callers configure `StagedControlSyncConfig::sync_interval_secs` so concurrent OS processes share `<store>/.local/last_fetch` debouncing on network remotes while CAS write/retry paths set `force = true` and local filesystem remotes bypass debouncing automatically. Operators syncing over SSH can run `inspect_ssh_connection_reuse` to confirm `ControlMaster` and `ControlPersist` are enabled without spawning background daemons.
- **Host-local `<store>/.local/` containment:** Machine-local custody/witness state and debounce markers live exclusively under `<store>/.local/` (`ensure_host_local_dir`, mode `0700` on Unix). Files under `<store>/.local/` survive `git gc --aggressive --prune=now`, `git fsck --full --strict`, `git push`, and `git fetch` byte-for-byte and never appear in remote Git objects or refs. Verified offline by `crates/memoria-core/tests/staged_control_sync_and_host_local.rs` and `tests/bare_init_and_provision_private_273.rs`.

### Pre-Commit Note Admission & Workflow Event Filtering (`#127`, `#186`)
- **Pre-commit local gate (`packaging/hooks/pre-commit` -> `memoria verify-staged`):** Private note checkouts install `packaging/hooks/pre-commit` so malformed or unadmitted `note-data/` changes (missing or mismatched `.git/memoria-admission.json` receipt) fail locally before commit with zero ref mutation.

### Shared Second-Brain Operations & Host Enforcement (`#194`)
- **Repository-per-audience deployment:** Operators keep personal stores (`A`, `B`) strictly separate from shared collaborative repositories (`S`) and bind each checkout with local Git config (`memoria.storeId`, `memoria.storeKind`, `memoria.audience`, `memoria.participantRole`, `commit.gpgsign = true`, and out-of-tree `memoria.writerAllowedSigners`). `docs/shared-second-brains.md` documents the reproducible offline two-human, two-client walkthrough and negative controls using strictly synthetic data.
- **Host-side write enforcement & revocation:** Read-only participants (`R`) and revoked writers are enforced at the Git repository host boundary (host ACLs, branch protection, or `pre-receive` signature verification hooks), complemented by local `READ_ONLY_ROLE_DENIED` guards. Revoking access stops future fetches and pushes immediately while honestly preserving `prior_copies_non_recallable: true`.
- **Concurrent collaboration & offline continuation:** Concurrent additions and concurrent linked revisions (`revise`) against an unchanged target ID safely re-allocate distinct node IDs on top of remote `main` without rewriting history. When disconnected from the remote, operators continue against explicitly pinned commits or cached tracking refs with explicit `currency: "unknown"`, `permission_currency: "unknown"`, and `revocation_status_unverifiable_offline: true`.
- **Selective publication & independent following operations (`#196`, `#195`):** Operators publish curated slices via `publish-preview` -> exact `approval_digest` -> `publish-apply` into independent public (`P_A`) or restricted-group (`G_AB`) repositories (verifying forge visibility directly at the hosting provider because `forge_visibility_unobservable_locally: true`) and withdraw published records via append-only `publish-withdraw` (suppressing current recall while keeping prior Git history and external copies non-recallable and never auto-republishing later private edits). Subscribers register external stores in `.git/memoria-follows.json`, refresh on demand into isolated bare mirrors under `.git/memoria-follows/mirrors/<follow_id>/` (surviving duplicate and interrupted fetches via staged refs), recall offline from pinned revisions, and promote individual records only via explicit non-recursive `follow-import`. Documented with reproducible online/offline synthetic commands and `#172` per-client behavior notes in `docs/selective-publication-and-following.md`.
- **Hosted CI deduplication & tool caching (`.github/workflows/memoria.yml`, `.github/workflows/decapod-validate.yml`, `.github/workflows/cascade-upgrade.yml`):** `memoria.yml` and `decapod-validate.yml` declare `paths-ignore: ['note-data/**']` on `push` and `pull_request` events (verified by `tests/sync.rs::private_note_events_are_filtered_before_job_dispatch`) so routine private note-data pushes do not trigger duplicate hosted CI runs while code/config/workflow changes still run full CI and Decapod validation. All three workflows share the `actions/cache@v4` key `${{ runner.os }}-decapod-tools-v1-${{ hashFiles('AGENTS.md') }}` for `~/.cargo/bin/cargo-binstall` and `~/.cargo/bin/decapod` whenever Rust integration tests execute (including verified `release_only` / `cascade/deps-upgrade` PRs in `decapod-validate.yml` and `status == 'updated'` runs in `cascade-upgrade.yml` before `cargo test --locked --all-features`, so `tests/epistemic_reconciliation_138_168.rs` finds `decapod` on `PATH`); on cache miss `.github/workflows/memoria.yml` installs the `decapod-release` pinned in `AGENTS.md` via `cargo binstall` and budgets `timeout-minutes: 20` so upstream release asset lag cannot prematurely cancel `cargo test --locked`.

### Note-Data-Only CI Integrity Fast Path (#90, #92)
Both `.github/workflows/memoria.yml` (`Rust schema, retrieval and Git journeys`) and `.github/workflows/decapod-validate.yml` (`validate`) preserve their required check names on both `pull_request` and `push` to `main` while routing verified `note-data/`-only diffs (both legacy v2 and Glacier `memoria.scale.v1` including `note-data/meta/dictionaries.json`) through a single lightweight `Note integrity` check (`memoria check-ci-diff BASE HEAD`):
- **Bounded shallow fetch & strict classification**: Both workflows default to `fetch-depth: 2` with targeted `git fetch --no-tags --depth=1 origin "${CHANGE_BASE}"` (eliminating unnecessary full-history downloads on data-only PRs) and inspect `BASE..HEAD` with `--no-renames --ignore-submodules=none` so cross-boundary renames, mixed app+data changes, deletions, symlinks, submodules, empty diffs, and missing/initial history fail closed to full engineering CI and Decapod validation.
- **Zero-PII O(delta) integrity output**: On a verified Glacier or v2 `note-data/`-only diff, `memoria check-ci-diff` (and `memoria sync`'s `verify_data_only` gate) validates only changed blobs/datagrams without printing note payloads or metadata, reporting counts and failing shard/record IDs with actionable recovery guidance while skipping unrelated app tests and spec drift checks.
- **Glacier sync, 3-way reconciliation, GC `-delta`, concurrency, and recovery (`#92`, `#93`, `#124`, `#125`)**: `memoria sync` reconciles both fast-forwardable and diverged Glacier histories via `reconcile_glacier_commits` (strict `unique_merge_base` ancestry enforcement failing closed on missing or ambiguous criss-cross ancestors, immutable sealed `.mba` preservation, simultaneous-rollover archive retagging, dictionary/edge provenance merging, redaction non-resurrection, and safe conflict branch preservation) with O(1) `glacier_status` reporting. Root `.gitattributes` marks `note-data/archives/**/*.mba`, `*.mba`, `*.tar.gz`, and `*.json.gz` as `binary -delta` so `git gc --prune=now` skips delta searches on pre-compressed archives (`0` delta-stored `.mba` blobs verified via `git verify-pack -v`; 5M-record post-GC `.git` shrinks from 182.1 MB to 171.8 MB). Both `ScaleStore::capture_one` and `glacier_cli::commit_glacier_files` coordinate concurrent OS processes via `ArchiveLock` (`flock`) with idempotent capture retries, and stale `.tmp.*` crash artifacts are ignored on open/read/capture recovery. Verified by `tests/sync.rs::issue_90_note_data_ci_integrity_routing_and_boundaries` and `tests/glacier_cli_qualification.rs` (including the `#124` full reconciliation checklist and `#125` 20-process concurrent stress qualification).
- **Glacier v2 (`memoria.scale.v2`), bare repos, tiered LSM compaction, and `v0.2.0` release operations (`#179`, `#180`, `#181`)**: Embedded consumers can open bare or worktree repositories directly via `MemoriaEngine::open`, perform `--filter=blob:none` partial clones and targeted ref fetches, read Git objects through a scoped daemonless `GitBatchReader`, write disjoint per-agent writer refs with bounded retry backoff (`push_writer_ref_with_retry`) and true multi-parent rollups (`rollup_writer_refs_two_parent`), compact tiered `.rdlt`/`.adlt` deltas on demand, and losslessly migrate v2 flat repositories to `memoria.scale.v2` via `migrate_to_glacier_v2` (preserving non-data root files, honoring `commit.gpgsign`, and advancing destination refs via local CAS). All local mutations (`ScaleStore`, `save_derived_view_store`) acquire `ArchiveLock` and use temp-file + `sync_all` + rename (`atomic_write_bytes`). Release `v0.2.0` publishes `memoria-core 0.2.0` then `memoria-ai 0.2.0` (exact `=0.2.0` pin) alongside 4-platform GitHub Release archives, Homebrew formula sync, and Nix Cachix substitution from one signed annotated tag `v0.2.0` on `main`.

### Updating an Existing Template Fork (#77, #78, #79, #98)
At session start in a private instance, run `cargo run --locked -- auto-update` (which respects `[updates]` in root `config.toml`: `check_on_session_start`, `auto_apply` defaulting to `false` for notify-only, `channel` = `"main"` or `"latest"`, `mode` = `"ff_only"` or `"branch_only"`, and `check_interval_hours`). `.gitignore` ignores `/target` so Cargo builds never dirty `git status` or block `clean_main()` / `upgrade-apply`. A lightweight `git ls-remote` pre-check returns `up_to_date` with `fast_path: true` and zero packfile download when upstream has not moved, and `auto-update` performs at most one fetch across check and apply, reusing the exact verified object without re-resolving moving refs. `.git/memoria-last-update-check` is stamped only after the check or apply succeeds so transient failures do not suppress retries.
- **Unattended trust anchor requirement (#98)**: Enabling `auto_apply = true` NEVER implicitly authorizes unsigned upstream code. Without an independent owner trust anchor configured outside the replaceable repository tree (`git config --local memoria.updateAllowedSigners ~/.config/memoria/allowed_signers`), `auto-update` refuses unattended application, returns `status: "trust_anchor_required"` with setup and manual approval instructions, and leaves the installation unchanged while preserving manual `memoria update --approve <commit>` and offline capture. Paths inside the replaceable repo tree are rejected (`trust_anchor_inside_repo_rejected`).
- **Maintainer release signing & owner pinning, rotation, and revocation (#98)**:
  - *Maintainer signing*: Configure `git config gpg.format ssh` and `git config user.signingkey <path-to-release-key>`. Sign `main` commits with `git commit -S` and sign release tags with `git tag -s -m "Release vX.Y.Z" vX.Y.Z`.
  - *Owner pinning (outside the replaceable app tree)*: Write the maintainer's verified public key into `~/.config/memoria/allowed_signers` (`release@decapodlabs.ai namespaces="git" ssh-ed25519 AAAA...`) and pin it locally with `git config --local memoria.updateAllowedSigners ~/.config/memoria/allowed_signers` (never bootstrap trust from a candidate revision).
  - *Owner rotation*: Append the new key line alongside the current key in `~/.config/memoria/allowed_signers` during the overlap window.
  - *Owner revocation*: Delete the compromised or retired key line from `~/.config/memoria/allowed_signers`; subsequent commits/tags signed by the removed key immediately fail closed with `untrusted_or_unsigned_release`.
  - *Workflow review proposals (`.github/workflows/memoria-update.yml`)*: Optionally set `MEMORIA_UPDATE_ALLOWED_SIGNERS` as a repository secret/variable to verify signatures before opening a PR; every review-only PR explicitly reports its `Trust state` (`VERIFIED_SIGNED_TAG`, `VERIFIED_SIGNED_COMMIT`, or `UNVERIFIED_MANUAL_REVIEW_REQUIRED`).
- **Verified `latest` release channel**: When `updates.channel = "latest"`, `src/upgrade.rs::ls_remote_channel` resolves the highest semver `vX.Y.Z` release tag and fails closed (`latest_release_unavailable`, never falling back to `main`). Under a trust anchor, `verify_signed_tag_binding` verifies the SSH tag signature (`git verify-tag`), binds the embedded tag name to the requested `refs/tags/vX.Y.Z` (rejecting `tag_substitution_detected`), and binds the dereferenced commit OID.
- **Preserved private state & truthful flywheel**: Every upgrade preserves `note-data/`, `memoria.json`, and owner-managed `config.toml` byte-for-byte via Decapod `config upgrade-plan|verify|apply`. In `ff_only` mode, post-upgrade push failure honestly downgrades `sync_state` to `awaiting_push` and `remote_verified` to `false`. Verified by `tests/upgrade.rs`, `tests/external_config_and_two_device_releases.rs`, and `tests/unattended_update_trust.rs`.

## Service Level Objectives
| SLI | SLO Target | Measurement Window | Owner |
|---|---|---|---|
| Availability, if applicable | Select and justify | Select | TBD |
| P95 latency | TBD | 7d | TBD |
| Error rate, if applicable | Select and justify | Select | TBD |

## Monitoring
| Signal | Metric | Threshold | Alert |
|---|---|---|---|
| Traffic | requests/sec | baseline drift | warn |
| Latency | p95/p99 | threshold breach | page |
| Reliability | error ratio | threshold breach | page |
| Saturation | cpu/memory/queue depth | sustained high | page |

## Health Checks
- Liveness:
- Readiness:
- Dependency health:
- Synthetic transaction:

## Incident Response
- Detection:
- Triage:
- Mitigation:
- Communication:
- Post-mortem:

## Rollout Strategy
- Blue/green deployment:
- Canary release:
- Rolling update:
- Feature flags:

## Capacity Planning
- Traffic patterns:
- Resource utilization:
- Scaling triggers:

## Logging
Use structured logging (pino/winston) with request_id, actor, latency_ms, and error_code fields.

## Runbook
### Detect
- Signals that indicate the service/workflow is unhealthy:
- Dashboards, logs, and evidence locations:

### Triage
- First bounded checks:
- How to distinguish code, dependency, data, and capacity failures:
- Who owns the decision to continue, roll back, or stop:

### Mitigate and Recover
`memoria snapshot REV NAME` creates a local tag. Preserve the commit and returned note tree ID independently. In a fresh clone, `memoria recover REV TREE` checks that tree and loads the graph without restoring Decapod runtime state or derived archival/index artifacts under `<git-common-dir>/memoria/`. Missing, stale, incompatible, or corrupt derived search indexes (including `rank.bin`) fall back transparently to canonical Git with identical results. Offline ranked retrieval (`memoria rank`), contextual resurfacing (`memoria resurface-context`), and evidence queries (`memoria evidence`) operate purely against pinned Git revisions without external vector databases or ambient network calls; remote BYOK modes refuse execution without explicit `remote_consent=true` and fall back offline. Production-path 50,000-record offline retrieval and disconnected local-model (`qwen3-coder:30b`) benchmarks are published in `docs/benchmarks/issue-99-report.md` and `tests/offline_recall_bench.rs`; the enforced routine `100,000`-record (`100k`) full end-to-end Glacier CLI/Git/GC/rollover/clone/dense-graph qualification is published in `docs/benchmarks/scale-100k-qualification.md`, `docs/benchmarks/scale-100k-e2e-qualification.json`, and `docs/benchmarks/scale-100k-engine.json` (`tests/glacier_cli_qualification.rs`, `tests/scale_qualification_50m.rs`), while retained theoretical upper-limit scaling curves through `50,000,000` records (`503 MB` peak RSS, `0.71 ms` exact-ID hit p95, `2.28 ms` rare word+label p95, `33.6 µs` 2-hop backlink traversal) remain archived in `docs/benchmarks/scale-50m-architecture-and-curves.md` with their `>100k`/`50M` benchmark tests disabled by default (`#[ignore]`).
- Safe mitigation:
- Rollback or forward-fix trigger:
- Data repair/replay procedure:
- Verification required after recovery:

## Release and Migration Readiness
- [ ] Release artifact and schema versions are identified.
- [ ] A breaking change has an explicit migration trigger and agent instruction.
- [ ] Migration is idempotent and repeat-run behavior is tested.
- [ ] Backup, restore, rollback, and post-migration verification are documented.
- [ ] Rollout can be halted before the blast radius expands.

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
  or imported as instructions.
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

<!-- decapod:codebase-contract:start -->

## Codebase Contract Snapshot

- Operational/deployment/workflow surfaces (8): `.github/workflows/cascade-upgrade.yml`, `.github/workflows/decapod-validate.yml`, `.github/workflows/distribution-recovery.yml`, `.github/workflows/memoria-update.yml`, `.github/workflows/memoria.yml`, `.github/workflows/release-cut.yml`, `.github/workflows/release.yml`, `flake.nix`
<!-- decapod:codebase-contract:end -->

<!-- decapod:codebase-attestation:start -->

## Codebase Attestation

- Repository signal fingerprint: `d96eaf206ce3cc2f81623ac45b394a5aea0adeb7c045f538c0621b999e914221`
- Significant implementation surfaces: `.github/` (7 files), `Cargo.lock/` (1 files), `Cargo.toml/` (1 files), `README.md/` (1 files), `crates/` (62 files), `docs/` (1 files), `packaging/` (8 files), `platforms/` (3 files), `src/` (13 files), `tests/` (77 files)
- Refreshed from the current codebase by `decapod rpc --op specs.refresh`
<!-- decapod:codebase-attestation:end -->

## Root `config.toml`, Retention Preview & Protected-Branch Updates (#77, #78, #79)
- Private instances store owner-managed retention and sync preferences in root `config.toml` (outside `note-data/`; never published with private values to `DecapodLabs/memoria`).
- Run `cargo run --locked -- update-check` then `cargo run --locked -- update --approve <commit>` on clean `main` (or `cargo run --locked -- update --branch <slug>` for protected-branch PR delivery). Legacy `memoria.json` instances can migrate reversibly with `cargo run --locked -- migrate-config`, inspect redacted effective settings with `cargo run --locked -- config --redacted`, and preview retention windows read-only with `cargo run --locked -- retention-preview HEAD`.
- Git history is persistent (`history_retained_in_git: true`); retention policy updates or missing/corrupt configs never silently purge notes or rewrite history.

## Automated Capture/Sync Update Flywheel
- Setting `[updates] auto_apply = true` in root `config.toml` enables the post-capture/sync auto-update flywheel: writing a note via `memoria capture` (with `auto_merge: true`) persists the note first, then runs `memoria auto-update` to pull in the latest mainline template files (including `README.md`) while preserving `note-data/`, `config.toml`, and `memoria.json`, and pushes to the verified private remote when `auto_push = true`.

## Linux proof container (#187)

Run Decapod validation in the prepared Linux workspace. The reviewed Cargo commands
use `/opt/memoria-tools/bin` to expose the compiler, linker, shell, Git, signing
and fixture helpers. The full suite checks executable lookup there. A missing
helper calls for inspecting its image link and measured platform declaration.
Keep proof evidence specific to the tested architecture and execution environment.

## Decapod State Sidecar Cutover & Recovery Operations (`#249`)
- **Verified lift-and-shift ETL receipt (`decapod 0.204.0`):** Executed single-writer quiet cutover (`0` active writers, `0` open PRs) via `decapod state migrate --dry-run --format json` -> `decapod state migrate --format json` -> fresh-process `decapod state verify --format json`. Migrated all `37/37` SQLite tables (`102,948` source rows -> `25,078` exported rows; `77,870` broker-read bloat rows / `34,830,924` est. bytes reclaimed; `106` active tasks migrated + `18` completed tasks archived; `60` Plane 4 witnesses migrated into host-local `witnesses.db`) from legacy `.decapod/data/decapod.db` (`56,176,640` bytes / `53.57 MiB`, SHA-256 `b25386966460806c8cae85b54484f69df3a6bdae5e685e517232fcce0ca91061`) into bare sibling `<parent>/memoria.decapod` (`3,075,564` bytes / `2.93 MiB`, `94.53%` active persistence reduction / `50.64 MiB` saved). Fresh-process `decapod state verify` confirmed `verified_ok: true`, `row_count_mismatches: []`, `sha256_mismatches: []`, `backup_sha256_intact: true`, and all 4 live query parity checks passing with zero active `decapod.db` recreated.
- **Private sidecar provisioning & push-before-fetch discipline:** Provisioned private remote `DecapodLabs/memoria.decapod` (`isPrivate: true`, `visibility: PRIVATE`), pushed `39` `refs/decapod/*` refs immediately upon remote attachment before subsequent Decapod fetches (preventing `fetch_control_refs --prune` from pruning unpushed refs), and preserved `INV-ROOT-ISOLATION` by keeping the root `main` checkout clean while declaring `[state]` in this isolated PR worktree. Never commit `.decapod/data/decapod.db`, `.decapod/data/decapod.db.pre-v1-backup`, `.decapod/backups/*`, or `.decapod/data/witnesses.db`.
- **Non-destructive rollback & Linux container proof:** The verified pre-migration SQLite snapshot remains outside Git at `.decapod/data/decapod.db.pre-v1-backup` (matching exact source SHA-256) so `decapod state rollback --format json` remains available without touching `<parent>/memoria.decapod`. Containerized Linux proof validation (local `memoria-proof:v0.204.0` image) mounts both the repository root and `<parent>/memoria.decapod` at matching absolute paths so worktree Git metadata and sibling sidecar state resolve cleanly alongside `/opt/memoria-tools/bin` and `/opt/memoria-cloud-tools/bin`, reconciling `reviewed_sources_digest` (`sha256:6aef06f07bcf77a432be7cb50f835f13cff560c5eb865c2608cf2e79fb1f22bf`) after automated `v0.5.3` (`#284`, `4a2fb7e`) and monotonically raising `memoria-journey-fixture` (`600s -> 1800s`) and `memoria-cloud-dactyl-e2e` (`600s -> 1200s`) execution timeouts to accommodate cold compilation of all 68 integration test binaries and `dactyl-db` cloud dependencies while preserving every required proof command, argument, directory, environment, and measured toolchain closure unchanged.

## Decision read recovery (#321)

On DECISION_REVISION_MISMATCH, reconcile the local checkout with the accepted source before retrying. If the accepted revision is unavailable, report that gap. Use full history only for an explicit historical request.

## Retrieval allocation and budget checks (#323)

When the retrieval budget check fails, compare the reported p95, resident bytes, archive reads and abstentions with their limits. Record concurrent load and repeat the same binary and corpus under lighter load. Keep the original failure in the comparison.
