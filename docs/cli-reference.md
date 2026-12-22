# CLI Reference

Every command below is verified directly against `src/main.rs` in `DecapodLabs/memoria` (`v0.1.0`).

## Invocation & Conventions

- **Global store selection:** `memoria --store <PATH> <command>` (alias `--repo <PATH>`, or set `MEMORIA_STORE=<PATH>`) runs any command against that store from any working directory.
- **Version & help:** `memoria --version` (or `version`) prints JSON version and schema info; `memoria --help` (or `help`) prints quickstart usage.
- **Run via compiled binary:** `memoria <command> [args...]` (after `cargo build --release --locked`)
- **Run via Cargo:** `cargo run --locked -- <command> [args...]`
- **Stdout:** Deterministic JSON on success (exit code `0`)
- **Stderr:** `{"error": "..."}` JSON on failure (exit code `1`)
- **Discovery:** Run `memoria discover` for the complete machine-readable capability manifest.
- **Stdin limits:** `1 MiB` max JSON payload for `capture`, `remember`, `recall`, `revise`, `query`, `rank`, `recover-research`, `resurface-context`, `save-link`, `why-now`, `link-comment`, `revise-interpretation`; `64 KiB` max for `sync`.

---

## Standalone Setup & Everyday Agent Operations

| Command & Exact Arguments | Stdin | Description |
|---|---|---|
| `memoria --version` / `version` | None | Prints package version, schema version (`2`), supported storage formats, global flags, and `decapod_required_for_core: false`. |
| `memoria --help` / `help` | None | Prints concise JSON quickstart usage summary. |
| `memoria init [PATH] [--local-only]` | None | Initializes or validates a local-only Git Memoria store without clobbering existing files. Creates an initial commit if `HEAD` is absent. |
| `memoria setup [--provision-private [--name REPO] [--owner OWNER]]` | None | Discovers store, verifies privacy (blocks public `DecapodLabs/memoria`), inspects capabilities (`git`, `gh`, `decapod`), and optionally provisions a private GitHub template repo when authorized. Aliases: `doctor`, `inspect-store`. |
| `memoria remember` | JSON (`≤1 MiB`) | High-level idempotent capture. Resolves `HEAD`, validates optional URLs offline, enforces mandatory 14-dimension `classification` and optional `destination` / `expected_store_id` / `audience` / `store_kind` binding before any Git mutation, honors `commit.gpgsign = true` for SSH-signed commits, splits text >240 UTF-8 bytes into linked atomic records, deduplicates retries, optionally syncs, and returns exact `durability_state` (`local`, `pending`, or `durable`). |
| `memoria recall <QUERY>` / `memoria recall` | Optional JSON (`≤1 MiB`) | Grounded recall at the configured remote’s main tip when auto-fetch is enabled. Enforces optional `filter` across ranking, label fallback, and `evidence`, returns citations or abstains (`status: "abstained"`), and emits explicit `currency`, `permission_currency`, `revocation_status_unverifiable_offline`, and `non_transferable_authority: true` on offline snapshots. |
| `memoria revise` | JSON (`≤1 MiB`) | Resolves a target note by `target_id` or unambiguous `query` (failing closed with `AMBIGUOUS_TARGET` on multiple matches), enforces destination/audience binding, records a superseding note with structured `supersedes` edge (`reason`, `asserted_by`, `source_revision`), and supports safe concurrent ID re-allocation retry when the target is unchanged at remote `main`. |
| `memoria store-boundaries` / `memoria store-boundaries --check` | Optional JSON (`≤1 MiB`) | Prints the machine-readable Git clone, reachable-history, revocation, and 5-role principal boundary contract (`memoria.store_boundaries.v1`). With `--check`, validates an enforcement request on stdin and rejects unsupported per-record ACLs, unenforceable write-limited shared branches, or copy-recall claims with `UNSUPPORTED_ENFORCEMENT`. |
| `memoria verify-forwarded-reference` | JSON (`≤1 MiB`) | Fail-closed isolation check for forwarded `memoria.inclusion.v1` bundles, receipts, store IDs, handles, invitations, or signatures; uniformly rejects unauthorized, wrong-store, revoked, or handle-only references with `FORWARDED_REFERENCE_DENIED` without leaking existence or counts. |
| `memoria provenance <ID_OR_QUERY> [REV]` | None | Returns recorded source, provenance, timestamp, labels, and edges with `inferred: false` and `recorded_reason_present`. |
| `memoria recover-store [REV]` | None | Verifies canonical `note-data/` integrity in isolation and rebuilds disposable search indexes without mutating Git history. |
| `memoria verify-append <BASE> <CANDIDATE>` | None | Single-note append verifier proving schema v2 framing, 256-byte / 240-byte payload contract, preexisting records unchanged (`records_decoded: 1`, `pii_free: true`), and routing batches/mixed edits to broader or full CI. |

---

## Core Graph & Storage

| Command & Exact Arguments | Stdin | Description |
|---|---|---|
| `memoria discover` | None | Prints JSON capability manifest, command list, config precedence, upgrade contract, and limits (`max_hops: 3`, `max_datagram_bytes: 256`, `max_limit: 256`). |
| `memoria status <REV>` | None | Returns committed node and label counts without exposing note text. Auto-dispatches v2 or Glacier (`O(archives)`). |
| `memoria get <REV> <ID>` | None | Exact-ID Glacier lookup (`storage_tier`: `active` or `sealed_archive`; inflates at most 1 block). |
| `memoria capture` | JSON (`≤1 MiB`) | Writes a pending commit onto `refs/heads/memoria/<branch>` via `git fast-import` without touching your working tree (unless `auto_merge: true` or sync config triggers `sync`). Required fields: `version` (`2`), `base` (HEAD SHA), `branch` (alphanumeric + `-`, `≤64` chars). Optional: `sources`, `times`, `labels`, `rename_labels`, `attention`, `nodes`, `archive_now`, `archive_age_secs`, `auto_fetch`, `auto_merge`, `auto_push`, `remote`. |
| `memoria query` | JSON (`≤1 MiB`) | Structured metadata filter and graph traversal. Fields: `version` (default `2`), `revision`, one of `label` (string name/alias or `u32` ID) or `text` (all lowercase alphanumeric words), `hops` (`0..=3`), `filter` (`equal`, `between`, `unknown`, `all`, `any` over the 14 metadata dimensions), optional `time` (`u32` ID), `limit` (`1..=256`), `after` (`u32` cursor), `backlinks` (bool, default `false`). |
| `memoria lookup <REV> <LABEL> <HOPS>` | None | Shorthand label lookup + `0..=3` graph hops. Auto-dispatches v2 or Glacier. |
| `memoria resurface <REV> <LABEL> <UNIX_SECONDS>` | None | Label-scoped resurfacing of active and due deferred notes at `UNIX_SECONDS`. |
| `memoria snapshot <REV> <NAME>` | None | Creates a local Git tag `<NAME>` at `<REV>`, returning commit SHA and `note-data` tree OID. |
| `memoria recover <REV> <TREE>` | None | Verifies `<REV>:note-data` matches `<TREE>` and validates graph invariants in a clean clone without derived caches or Decapod state. |
| `memoria verify <BASE> <CANDIDATE>` | None | Validates canonical graph and datagram invariants on `<CANDIDATE>` relative to `<BASE>`. |

---

## Ranked Retrieval, Evidence & Safety

| Command & Exact Arguments | Stdin | Description |
|---|---|---|
| `memoria rank` | JSON (`≤1 MiB`) | Ranked offline search with bounded fuzzy candidate selection past 2,000 records. Fields: `revision`, `query`, optional `limit` (default `10`), `mode` (`lexical`, `local_hybrid` [default], `remote_byok`), `remote_consent` (bool), `provider`, `model_version`, `time_from`/`time_to` (Unix `u64`), `labels` (array), `include_graph_hops` (`u8`), `min_score` (`f64`), `fuzzy_vocab_budget` (default `50000`), `fuzzy_candidate_budget` (default `256`), `denied_sources` (array). Returns `coverage` (`complete`/`bounded`), `candidates_fetched`, `no_credible_match`, and cited hits with `revision`, `match_kind` (`textual_resemblance`, `recorded_link`, `inferred_association`), `reason`, and `functional_equivalence_inferred: false`. Auto-dispatches v2 or Glacier. |
| `memoria recover-research` | JSON (`≤1 MiB`) | Cited research recovery across one or more store scopes with strict denied-store isolation. Fields: `stores` (`[{ store_id, repo_path?, revision, permitted, denied_sources?, filter? }]`), `query`, optional `limit` (default `10`), `min_score` (default `0.15`), `include_graph_hops` (`u8`), `fuzzy_vocab_budget`, `fuzzy_candidate_budget`. Denied stores (`permitted: false`) are excluded before any Git, index, DF/IDF, or ranking read; returns `status` (`matched`/`no_credible_match`), `excluded_denied_stores`, `store_coverages`, and cited `matches`. |
| `memoria resurface-context` | JSON (`≤1 MiB`) | Budgeted contextual resurfacing. Fields: `revision`, `now` (`u64`), optional `query`, `labels`, `max_items` (default `5`), `max_tokens` (default `512`, `ceil(utf8_bytes/4)` over compact JSON), `dismissed_ids`, `stale_after_secs` (default 90 days). |
| `memoria evidence <REV> <QUERY> <UNIX_SECONDS> [LIMIT]` | None | Deterministic typed evidence resolution (default `LIMIT=5`, 90-day staleness). Resolves `supersedes`/`corrects`/`contradicts`/`disputes` chains and partitions results into `current`, `disputed`, and `uncertain` without invoking an LLM. |
| `memoria scan-injection <REV> [NODE_ID]` | None | Scans note(s) for prompt-injection/unsafe patterns and wraps untrusted text in `untrusted_data=true, executable=false` envelopes. |

---

## Evolving Relevance & Attributable Evidence

| Command & Exact Arguments | Stdin | Description |
|---|---|---|
| `memoria save-link` | JSON (`≤1 MiB`) | Saves an immutable, SHA-256-verified, SSRF-checked, injection-scanned link record under `<git-common-dir>/memoria/relevance/<link_id>.json`. Fields: `revision`, `raw_text`, `now`, optional `link_id`, `url`, `title`, `user_commentary`, `max_sensitivity`, `skip_enrichment` (bool). Highlights passages connected to permitted prior notes or records `reason_state: "unknown"` when evidence is insufficient. |
| `memoria why-then <LINK_ID>` | None | Returns the preserved T0 capture-time human commentary (`user`) and capture-time agent interpretation (`agent`), verifying `source_unmodified: true`, even after later `why-now` updates or human corrections. |
| `memoria why-now` / `memoria why-now <LINK_ID> <REV> <UNIX_SECONDS>` | Optional JSON (`≤1 MiB`) | Re-evaluates current relevance against permitted prior notes at `<REV>` (excluding redacted, restricted/over-ceiling sensitivity, superseded, contradicted, withdrawn, and injection-quarantined notes), superseding prior active interpretations without mutating source material or erasing T0. JSON fields: `link_id`, `revision`, `now`, optional `max_sensitivity`, `record` (default `true`). |
| `memoria link-comment` | JSON (`≤1 MiB`) | Appends explicit human-only commentary (`author: "user"`). Fields: `link_id`, `revision`, `now`, `text`, optional `kind` (`capture_rationale`, `note`, `correction`, `withdrawal_reason`), `target_interpretation_id`. |
| `memoria revise-interpretation` | JSON (`≤1 MiB`) | Updates an agent interpretation's status (`active`, `superseded`, `contradicted`, `withdrawn`) with audit history and optional human `user_correction_text` (rejected with `FORBIDDEN_ATTRIBUTION_PROMOTION` if `by != "user"`). Fields: `link_id`, `interpretation_id`, `new_status`, `revision`, `now`, `reason`, optional `by` (default `user`), `user_correction_text`. |
| `memoria inspect-link <LINK_ID>` | None | Returns the full three-layer `SavedLinkRecord` (`source_material`, `user_commentary`, `agent_interpretations`) after verifying SHA-256 source integrity and attribution invariants. |

---

## Glacier Scale Engine (`memoria.scale.v1`)

| Command & Exact Arguments | Stdin | Description |
|---|---|---|
| `memoria migrate-glacier <BASE> <BRANCH>` | None | Reversible migration from v2 flat layout to Glacier on `refs/heads/memoria/<BRANCH>`, preserving all prior v2 Git history. |
| `memoria scale-deps <REV> <ID> [HOPS] [MAX_RESULTS]` | None | Advisory reverse-dependency traversal from `.adj` shards (defaults: `HOPS=3` capped at `6`, `MAX_RESULTS=100`, `blocks_inflated=0`, `auto_invalidated=false`). |
| `memoria scale-history <ID> <REV1> [REV2...]` | None | Traces note `<ID>` across pinned revisions spanning both `v2_flat` and Glacier (`active`/`sealed_archive`), detecting content reversions. |

---

## Sync, Verification & Configuration

| Command & Exact Arguments | Stdin | Description |
|---|---|---|
| `memoria sync` | Optional JSON (`≤64 KiB`) | Golden-path sync: fetch, reconcile remote, drain `refs/heads/memoria/*`, fast-forward push with `git ls-remote` verification (refuses public `DecapodLabs/memoria`; falls back to private PR on protected branches), optional post-sync `[updates] auto_apply`. |
| `memoria verify-data <BASE> <CANDIDATE>` | None | Strict `note-data/`-only diff gate (v2 and Glacier). Rejects symlinks, submodules, deletions, and non-data changes. |
| `memoria check-ci-diff <BASE> <CANDIDATE>` | None | Fail-closed CI diff classifier + zero-PII `note-data/` integrity check. |
| `memoria config [--redacted]` | None | Prints effective sync, retention, and updates settings, per-field `sources`, `conflicts`, and 6-level `precedence`. `--redacted` masks `remote_url`. |
| `memoria migrate-config` | None | Reversibly migrates legacy `memoria.json` to root `config.toml` while preserving `memoria.json`. |
| `memoria retention-preview <REV> [UNIX_SECONDS]` | None | Read-only retention preview (`auto_purge_executed: false`, `history_retained_in_git: true`). |

---

## Template-Fork Upgrades (Requires `decapod >= 0.196.4`)

| Command & Exact Arguments | Stdin | Description |
|---|---|---|
| `memoria update-check` | None | Read-only upstream check (`update_available`, `up_to_date`, `offline`). |
| `memoria update [--approve <COMMIT>] [--allow-rollback] [--branch <SLUG>]` | None | Applies verified upstream update to clean `main` (or `refs/heads/memoria-upgrade/<SLUG>`). Enforces explicit `--approve` or local external SSH `memoria.updateAllowedSigners` plus anti-rollback. Preserves `note-data/`, `config.toml`, `memoria.json`. |
| `memoria auto-update` | None | Config-driven (`[updates]`) check/apply with interval cache (`.git/memoria-last-update-check`) and mandatory external SSH trust anchor when `auto_apply = true`. |
| `memoria upgrade <BASE> <UPSTREAM> <BRANCH>` | None | Low-level kernel-delegated upgrade onto `refs/heads/memoria-upgrade/<BRANCH>`. |
| `memoria upgrade-dry-run <BASE> <UPSTREAM>` | None | Previews changed and preserved paths without creating commits or refs. |
| `memoria verify-upgrade <BASE> <UPSTREAM> <CANDIDATE>` | None | Verifies an upgrade commit via Decapod `config upgrade-verify` + note count invariance. |

---

## Archival, Indexing, Lifecycle, Ingest & Mascot

| Command & Exact Arguments | Stdin | Description |
|---|---|---|
| `memoria archive <REV> <UNIX_SECONDS> <CUTOFF_SECONDS>` | None | Creates an atomic `.tar.gz` age archive under `<git-common-dir>/memoria/`. |
| `memoria archive-status <REV> <UNIX_SECONDS> <CUTOFF_SECONDS>` | None | Reports archive eligibility and `next_due_ts`. |
| `memoria index <REV>` | None | Builds disposable 30-day time-partitioned `.json.gz` indexes + SHA-256-verified `rank.bin` under `<git-common-dir>/memoria/index/<tree>/`. |
| `memoria export <REV> <FORMAT> [OUT_PATH] [MAX_SENSITIVITY] [--redact-counts]` | None | Exports `json`, `markdown`, or `tar.gz` (requires `OUT_PATH`). Optional `MAX_SENSITIVITY` (`0..=3`, fail-closed). Pass `--redact-counts` (enabled automatically on shared/read-only stores) to redact `excluded_by_sensitivity` to `null`. |
| `memoria privacy-audit <REV>` | None | Classifies node IDs by sensitivity and durability without exposing text. |
| `memoria redact <BASE> <NODE_ID> <BRANCH>` | None | Replaces payload/provenance with `[REDACTED]` on `refs/heads/memoria/<BRANCH>`, blocks resurrection, and reports `unresolved_dependent_copies` IDs only. |
| `memoria dedupe <REV>` | None | Detects duplicate canonical notes. |
| `memoria contradictions <REV>` | None | Detects active contradiction and supersession anomalies. |
| `memoria inbox-list` | None | Lists staged items in `<git-common-dir>/memoria/inbox/`. |
| `memoria import-bookmarks <PATH>` | None | Imports Netscape HTML or Chrome JSON bookmarks into inbox (offline SSRF validation). |
| `memoria import-messages <PATH>` | None | Imports RFC 5322 `mbox` or JSON message arrays into inbox. |
| `memoria check-url <URL>` | None | Offline SSRF-safe URL validator (`http`/`https` only; blocks credentials, localhost, RFC 1918, link-local/metadata IPs; never fetches network). |
| `memoria blob-put <PATH>` / `memoria blob-verify <SHA256>` | None | Stores (`≤64 MiB`) or verifies SHA-256 content-addressed blobs under `<git-common-dir>/memoria/blobs/`. |
| `memoria mascot <svg\|gif\|html\|geometry\|all> [OUT_PATH]` | None | Generates Memoria's pure-Rust Möbius ribbon mascot artwork. |

---

## Configuration Precedence & Keys

Memoria resolves configuration deterministically across **6 levels** (lowest to highest):

1. Built-in defaults
2. Legacy `memoria.json`
3. Root `config.toml` (`[retention]`, `[sync]`, `[updates]`)
4. Git config (`memoria.autoFetch`, `memoria.autoMerge`, `memoria.autoPush`, `memoria.remote`, `memoria.updateAllowedSigners`)
5. Environment variables (`MEMORIA_AUTO_FETCH`, `MEMORIA_AUTO_MERGE`, `MEMORIA_AUTO_PUSH`, `MEMORIA_REMOTE`, `MEMORIA_DECAPOD_BIN`, `MEMORIA_GH_BIN`)
6. Per-request JSON overrides (e.g. `capture` or `sync` stdin payload)


### Reading a shared store

Ordinary `recall` and `provenance` pin remote main once. A verified miss says
“not found on main”. If the remote is unavailable, retry or explicitly request
an offline snapshot. For example, pipe `{"query":"sundial","revision":"HEAD"}`
into `memoria recall`. Explicit revisions may contain pending work. Treat
`explicit_unverified` and `cached_unverified` as unverified, even on an exact
match. With `MEMORIA_AUTO_FETCH=false`, connected stores use the existing
remote-tracking main without refreshing it. Stores without remotes read local
main, falling back to HEAD if main is absent. A `remote_main` result confirms
membership at the returned revision. Source and provenance remain assertions.

## Private note commits

Install a trusted binary outside the checkout. In a dedicated private store,
copy `packaging/hooks/pre-commit` to the active Git hooks directory if no hook
exists. Otherwise integrate `memoria verify-staged` into the existing hook.
It verifies the index against HEAD offline and rejects mixed candidates.
Run software changes through full Decapod validation in a separate workspace.
Native and fast-import writers validate before creating the pending branch.
Connectors must invoke an equivalent trusted verifier on the same Git objects
or report that they cannot validate. An assertion by the writer is insufficient.

Upgrade both workflow files together through the governed upgrade path.
Push and PR filters skip ordinary note-only events. GitHub path filters are
routing hints with diff size limits. They cannot enforce content integrity.
Check required status names before adoption. If an owner mandates a skipped
job, the transaction remains pending until their requirements are satisfied.
Never relax branch protections. Resume a pending save with the original request.
For ordinary connected recall omit the revision so the CLI pins main once. A missing main is unavailable. Never search proposals for
an answer. Report the accepted revision and complete node IDs on success.

Set `"no_pr": true` in a remember or revise request to allow a direct write while
forbidding a fallback PR. Use `"sync": false` to keep the request offline.
Existing pending writes remain local until synchronized. Direct publication
checks every outgoing commit against its parent, including reverted changes.
A v2 to Glacier conversion is verified by rebuilding the migration from its
parent. Other mixed histories must be reconciled through software governance.

### Verify publication evidence

Run `memoria provenance 1` from a reader clone. Pass its `evidence` object to
`memoria verify-provenance` on standard input. The reader independently
resolves remote main and compares the commit, tree, record, graph and decoded
classification. A newer main requires fresh evidence. For example, in a
private clone with Git and jq installed, run

```sh
memoria provenance 1 | jq '{evidence}' | memoria verify-provenance
```

For offline replay add `trusted_revision` from a previously trusted main
checkpoint. Never take that pin from the writer. Currency remains unknown.
The default store binding uses the configured remote location. For different
transport URLs set the same independently agreed, non-secret identifier in
each clone with `git config --local memoria.storeId ID`. Treat the evidence
itself as private. It includes decoded metadata.

An optional `receipt` from `remember` (`capture.admission_receipt`) must
match the exact introduction, tree, classification and payload. An unsigned
receipt establishes consistency only. Packed bytes cannot prove that the
writer actually supplied the form. An integration with a different parent
or tree may require a new receipt.

To check SSH signatures set `memoria.writerAllowedSigners` in local Git
configuration to an owner-maintained allowed-signers file outside the working
tree. The result distinguishes the first-parent introduction, current
membership and verified signing principal. A shared signer does not identify
an agent or establish the truth of the note. Unsigned notes stay readable.
Shallow clones may lack introduction history.
