# Reconciled Qualification & Interoperability Report (`#183`, `#182`, `#212`, `#92`, `#93`)

**Repository:** `DecapodLabs/memoria`  
**Base `main` revision:** `fc4eae77a58185e4cd8ecf723350fe6dd5107878`  
**Released tag verified on `crates.io`:** `v0.2.0` (`900ad4be9f8a7903e23c58a6c8de5ae0ad7f2a48`)  
**Host hardware:** Apple M1 Max (arm64, macOS), 926 GiB APFS volume (`31–41 GiB` free / `96%` capacity preflighted before every run)  
**Architecture constraint preserved:** `crates/memoria-core` retains zero `decapod` Cargo dependency (`serde` + `serde_json` + stdlib only), fixed 256-byte v2 wire datagram contract (`VERSION = 2`, `MAX_DATAGRAM_PAYLOAD_BYTES = 240`), and daemonless Git-native storage.

---

For the [Omnigent CLI run and native MCP prototype](issue-212-omnigent-qualification.md#public-evidence), compare the three evaluated binaries with the published crate below. The release status and timings in this report describe the original qualification.

## 1. `#183` — Released `v0.2.0` `crates.io` Proof & Single-Version Release Preparation

### 1.1 Released `crates.io` Artifact Verification (`memoria-core 0.2.0` & `memoria-ai 0.2.0`)

Sparse index metadata (`https://index.crates.io/me/mo/{memoria-core,memoria-ai}`):

| Crate | Version | Published (UTC) | Sparse Index `cksum` (SHA-256) | Yanked | Dependencies |
| --- | --- | --- | --- | --- | --- |
| `memoria-core` | `0.2.0` | `2026-12-23T08:53:34Z` | `76e322b6415aa19541a6b264bccc05a47e2fc41058f6385bb1f860351dd5ee9c` | `false` | `serde ^1`, `serde_json ^1` |
| `memoria-ai` | `0.2.0` | `2026-12-23T08:54:00Z` | `254750ad0092b320d2d81285c6c493e287fa758a339d448f0509506aea6659d7` | `false` | `memoria-core =0.2.0`, `serde ^1`, `serde_json ^1` |

Clean locked install verification:
```bash
install_root="$(mktemp -d)"
cargo install memoria-ai --version '=0.2.0' --locked --root "$install_root"
"$install_root/bin/memoria" --version
"$install_root/bin/memoria" discover
```
- **Installed binary SHA-256:** `0c29e111847f418b15fcc1e376227709893db960ec4e4636afc7984c99f56cc4` (`2m 43s` release compile).
- **Selected fields from `--version`:** `{"crate_name":"memoria-ai","decapod_required_for_core":false,"name":"memoria","schema_version":2,"storage_formats":["v2_flat","memoria.scale.v1"],"version":"0.2.0"}`.
- **`discover` output:** `99` advertised commands, `has_mcp: false`.
- **Released vs. `main` MCP boundary:** Running `"$install_root/bin/memoria" mcp schema` exited with code `1` (`{"error":"unknown command or arguments, use memoria discover"}`), confirming `NO_MCP_IN_v0.2.0` (`v0.2.0` tag `900ad4be` predates PR #213 which landed `src/mcp.rs` on `main`). Native Rust stdio MCP is verified on `main` (`--release` binary) and awaits the next reviewed release cut to become a released binary artifact.

### 1.2 Independent External Rust Consumer (`memoria-core = "=0.2.0"` from `crates.io`)

Built and executed a standalone external Rust binary crate outside this workspace depending strictly on `memoria-core = "=0.2.0"` from `crates.io` (`Cargo.lock` resolved `source = "registry+https://github.com/rust-lang/crates.io-index"`, `checksum = "76e322b6415aa19541a6b264bccc05a47e2fc41058f6385bb1f860351dd5ee9c"`):

- **Classic Git two-clone + bitemporal + aux overflow (`MemoriaEngine`):** Captured 14-dimension classified note + bitemporal envelope + `>240B` SHA-256 `AuxiliaryRecord` in Clone A, pushed to bare remote, cloned into Clone B, verified `rank`, `read_auxiliary` verbatim long-body recovery, active `bitemporal_recall`, and hindsight prevention (`exclusions.excluded_late_evidence: [1]` when `as_of_known < known_at`).
- **Actual Git transport & Glacier v2 interfaces required by embedded sidecar consumers (`DecapodLabs/decapod` `sidecar_state.rs#L37-L50`):** Exercised `DatagramPlane`, `Metadata`, `NodeKind`, `RecordId`, `Sensitivity`, `sha256_hex`, `GitBatchReader`, `PartialCloneOptions`, `RefCasOp`, `atomic_push_refs_cas`, `atomic_update_refs_local`, `commit_files_to_writer_ref`, `fetch_targeted_refs`, `git_in_dir`, `is_bare_git_repository`, `is_git_repository`, `partial_clone_blobless`, `push_writer_ref_with_retry`, `resolve_ref_opt`, `writer_ref_name`, `GlacierBitemporal`, `GlacierBitemporalStatus`, `GlacierV2Record`, `MAX_DATAGRAM_PAYLOAD_BYTES`, `ScaleStore`, `decode_v2_records`, `encode_v2_records`, `normalize_words`, `glacier_capture_v2_cas`, `glacier_read_overflow_git`, and `glacier_query_v2_git` across a bare remote and two blobless partial-cloned bare peers.
- **Observed JSON verdict:**
```json
{
  "authority_plane_isolation": true,
  "bitemporal_hindsight_blocked": true,
  "classic_git_two_clone_bitemporal_aux": true,
  "crate": "memoria-core",
  "decapod_sidecar_git_transport_glacier_v2": true,
  "multi_ref_cas_conflict_rejected": true,
  "overflow_sha256_verified": "2b53a50fa0428cf8b46fd89c78cabfa182c8a9d94860494a082d11ea41b065eb",
  "partial_clone_blobless_targeted_fetch": true,
  "push_attempts": 1,
  "status": "pass",
  "version": "0.2.0"
}
```

### 1.3 Single-Version Release Preparation (`packaging/release.py prepare`)

Resolved `#183` Check #1 (previously `packaging/README.md` required two manual version edits in `Cargo.toml`):
- Added `python3 packaging/release.py prepare [X.Y.Z] [--repo-root PATH] [--json]` in `packaging/release.py` and documented it in `packaging/README.md`.
- Derives both `[workspace.package].version` and the exact sibling pin (`memoria-core = { path = "crates/memoria-core", version = "=X.Y.Z" }`) from one reviewed semantic version, refreshes `Cargo.lock` offline via `cargo metadata --format-version 1 --offline`, retains `test_rejects_loose_or_stale_sibling_pin`, keeps publication checkouts immutable, and is a byte-identical no-op on a second run (`{"changed": false, "changed_files": []}`).
- Verified offline (`python3.14 -m unittest discover -s packaging -v`): **32/32 tests passed**, and `packaging/release.py prepare 0.2.0 --json` confirmed `changed: false` on the current checkout.

---

## 2. `#182` & `#212` — Long (>240B / 239-240-241 UTF-8) CLI ↔ Native MCP, Concurrent Interrupted Sync & Cross-Principal Boundaries

### 2.1 Candidate `--release` Binary Verification

- **Evaluated `--release` binary (`cargo test --release --locked`):** `SHA-256: 649cd38876af5365a571cac0f2afa51a56ed414620e03642e6b018dc3bd459e9`.
- **Source enhancements landed for `#182` overflow parity:**
  - `src/ops.rs::remember` now writes SHA-256-verified `AuxiliaryRecord::with_long_body` (`note-data/aux/<first_id>.json` + `Attachment { kind: "long_body", ... }`) whenever a logical note exceeds 240 bytes or spans multiple 232-byte chunks, while preserving the `#44` 256-byte wire datagram contract.
  - `src/ops.rs::{recall, provenance}` (shared identically by CLI and `src/mcp.rs`) resolve continuation chunk hits back to their canonical logical root ID, verify `note-data/aux/<root_id>.json` against the declared SHA-256 digest, return the exact verbatim full passage (`overflow_verified: true`), and fail closed with `MISSING_OVERFLOW_DATA` / `CORRUPT_OVERFLOW_DATA` if overflow data is missing or tampered.
  - `crates/memoria-core/src/store.rs::Snapshot::tree_with_aux` and `src/sync.rs::{reconcile_commits, verify_single_append}` preserve and 3-way reconcile `note-data/aux/<id>.json` blobs across concurrent writers instead of dropping them on merge.

### 2.2 Reproducible Suite Results (`tests/mcp_qualification_182.rs`, `tests/sync.rs`, `tests/cli_and_distribution/ops_and_docs_142_144.rs`)

| Suite | Result | Verified Behaviors |
| --- | --- | --- |
| `tests/mcp_qualification_182.rs` (`--release`) | **4/4 passed** (`51.72s`) | `native_mcp_security_boundaries_and_cli_roundtrip`; `issue_182_long_utf8_239_240_241_tail_recovery_cli_mcp_parity_and_missing_overflow` (exact 239B/240B/241B multibyte CJK+emoji notes, >1,000B passage whose only relevant sentence is near the end, CLI → fresh-process `Content-Length` MCP and `--allow-writes` `JSONL` MCP → fresh-process CLI on fresh clones, linked `memoria_revise`, pending-only `sync: false` invisibility, and explicit `MISSING_OVERFLOW_DATA` failure in both CLI and MCP); `issue_212_concurrent_writers_interrupted_sync_and_conflict_preservation` (stale-base concurrent >240B `remember` CAS retry, disjoint 3-way v2 merge preserving both writers' `aux` overflow blobs, pending-only invisibility, and same-ID contradictory edit fail-closed conflict preservation); `issue_212_real_cross_principal_os_acl_and_mediated_revocation` (separate `chmod 0700` OS-permissioned directories for Private A, Private B, Shared S, and Host Policy, `chmod 0500/0400` read-only clone write refusal, MCP `store_override_denied`, and `FileBackedHostAuthority` `LibrarianGrant` delivery-time revocation recheck across `authority_epoch` 1 → 2). |
| `tests/cli_and_distribution/ops_and_docs_142_144.rs` (`--release`) | **5/5 passed** (`31.91s`) | Standalone CLI, idempotent retry, cross-clone recall/revise/provenance, authoritative `sync: false`, docs manifest gate. |
| `tests/sync.rs` (`--release`) | **18/18 passed** (`67.50s`) | Pre-commit staged admission (`verify-staged`), concurrent writers, lost-response retry, 200-note offline burst reconciliation. |

### 2.3 Honest Boundary Distinction (`#212` & `#182`)

- **Independently enforced vs. cooperative isolation:** Separate OS-permissioned directories (`chmod 0700`) / separate private vs. shared Git repositories / OS read-only ACLs (`chmod 0500/0400`) and host-mediated `FileBackedHostAuthority` (`MEMORIA_HOST_AUTHORITY_FILE`, `chmod 0600`) provide independently enforced process/repository boundaries with delivery-time revocation rechecks. By contrast, two agents sharing the same local OS UID and read/write filesystem access to one single-owner Git repository have only **owner-local cooperative isolation** (and multi-OS-UID kernel enforcement requires distinct OS user accounts outside a single-UID local runner).
- **Released binary gap for `#182` / `#212`:** Native Rust MCP is verified on `main`'s `--release` binary, whereas released `v0.2.0` on `crates.io` does not ship `memoria mcp`. `#182` and `#212` therefore remain **OPEN** until a reviewed release carrying `src/mcp.rs` is cut and verified via clean released artifact invocation (and, for `#182`, permissioned redacted real-world held-out cases beyond synthetic controls).

---

## 3. `#92` & `#93` — Disk-Safe Glacier Rollover Stages, Dense Graph Oracle & Incremental Reconstruction Controls

### 3.1 Measured Bounded Qualification (`tests/glacier_cli_qualification.rs`, `--release`, `<25 MiB` temp disk)

Executed `cargo test --release --locked --test glacier_cli_qualification glacier_issue_93_ -- --nocapture` (**2/2 passed**, `20.65s`):

1. **Archive Rollovers, Interrupted Stages, Concurrent Writers & Git Lifecycle (`glacier_issue_93_rollover_boundary_stages_interruption_and_concurrent_writers`):**
   - Seeded at 4,094 active records and crossed **3 consecutive 4,096-record rollover boundaries** (`4,096`, `8,192`, `12,288`):
     - Preceding (4,095th) captures: `[27.96, 8.93, 10.35] ms`
     - Triggering (4,096th seal) captures: `[3,135.98, 3,443.54, 3,659.65] ms`, write amplification `[314,536, 378,476, 485,575]` bytes written per archive seal
     - Subsequent (1st post-seal) captures: `[5.76, 12.18, 10.11] ms`
   - Simulated interrupted publication stages (`.tmp.*` files across `active/`, `archives/`, `routing/`, `routing/terms/`, plus tampered `.led` bytes `16..48` SHA-256 binding rejected fail-closed with `ledger_mba_sha256_mismatch`), reopened cleanly, and verified zero lost/duplicated records.
   - Crossed a 4th rollover boundary under **4 concurrent writer threads** (`120` concurrent captures across boundary → `4` sealed archives, `16,448` exact total records, `0` lost/duplicated).
   - Verified bare Git remote, `git gc --prune=now`, `git fsck --full`, `--no-hardlinks` fresh clone + `git fsck --full`, and `--filter=blob:none --no-checkout` partial clone + cold CLI `memoria get HEAD 4096`.
2. **Dense Cross-Archive Graphs (1–3 Hop Independent Oracle) & Incremental Reconstruction Controls (`glacier_issue_93_dense_graph_oracle_and_incremental_reconstruction_controls`):**
   - Corpus: `12,500` records (`3` sealed archives + `212` active tail), `354` active cross-archive edges including an `80`-dependent hub, varied degrees, explicit 4-node cross-archive cycle, diamond duplicate paths, disconnected nodes, edited/removed edges (`active: false`), citations (`cites`), and contradictions (`contradicts`).
   - **Independent BFS oracle parity:** `180/180` forward and reverse 1-, 2-, and 3-hop traversals across `30` distinct roots matched the independent ground-truth BFS oracle with **`0` mismatches**, **`0` payload blocks inflated**, `625` adjacency shards opened, latency `p50 = 50.33 µs`, `p95 = 1,024.92 µs`, `max = 12,609.63 µs`.
   - **Budgeted partial lookup:** 10-result budget over the 80-dependent hub explicitly returned `partial_coverage: true` (`blocks_inflated: 0`).
   - **Incremental vs. full reconstruction (`#93` 2026-12-24 control):** On the pinned generation with duplicate payload content across sealed & active IDs (`100`, `5000`, `12350`) and interrupted `.rtg.tmp.*` files, incremental routed search matched independent full ledger-only reconstruction (`rebuild_routing_from_ledgers`, `rebuild_blocks_inflated: 0`, `payloads_decoded: 0`) bit-for-bit (`inc_search_bytes_read = full_search_bytes_read = 354,368` bytes).

### 3.2 Owner Scope Resolution (`100k` Routine Qualification Target; `50M` Retained Disabled for Theoretical Limits)

- **Owner directive (2026-12-25):** Routine and per-build scale/Glacier qualification is explicitly set to **`100,000` (`100k`) records**, while all `50M` / `>100k` theoretical upper-limit tests are **kept intact in the codebase and disabled by default** (`#[ignore = "theoretical 50M upper-limit benchmark — opt-in only"]`).
- **Completed `100k` full end-to-end qualification:** Executed live in `--release` via `tests/glacier_cli_qualification.rs::glacier_qualification_100k_end_to_end_git_gc_rollover_clone_dense_graph` (`48.51 s`, `361.5 MiB` peak RSS) and `tests/scale_qualification_50m.rs::benchmark_progressive_scaling_50k_to_50m` (default `MEMORIA_SCALE_CHECKPOINTS="100000"`, `17.24 s`, `194.5 MiB` peak RSS), recorded in [`scale-100k-qualification.md`](./scale-100k-qualification.md), [`scale-100k-e2e-qualification.json`](./scale-100k-e2e-qualification.json), and [`scale-100k-engine.json`](./scale-100k-engine.json).
- **Disposition:** With `v0.3.0` published and independently verified on `crates.io` (`memoria-core 0.3.0` + `memoria-ai 0.3.0`), GitHub Releases, Homebrew, and Cachix, and all four Glacier acceptance gates (`CLI`, `Git lifecycle + -delta + --no-hardlinks + --filter=blob:none + 3-way sync`, `rollovers past 100k + interruption + concurrent writers`, `180/180 dense 1–3 hop BFS oracle + ledger-only rebuild`) passing at `100,000` records, `#92`, `#93`, and `#183` are fully satisfied under the owner's `100k` routine qualification target while preserving the disabled `50M` theoretical-limit harness intact.
