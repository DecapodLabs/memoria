# Glacier CLI Integration & Qualification Report (`#92`, `#93`)

**Status:** Routine end-to-end Glacier qualification is **COMPLETE at the owner-directed `100,000`-record (`100k`) target** (see [`scale-100k-qualification.md`](./scale-100k-qualification.md) and [`scale-100k-e2e-qualification.json`](./scale-100k-e2e-qualification.json)). The `500K`/`1M`/`5M`/`50M` tests remain intact in the codebase and disabled by default (`#[ignore = "theoretical 50M upper-limit benchmark — opt-in only"]`) strictly as theoretical upper-limit controls.  
**Host:** Apple M1 Max (10 cores, 64 GB RAM, macOS)  
**Machine-readable results:** [`scale-100k-e2e-qualification.json`](./scale-100k-e2e-qualification.json), [`scale-100k-engine.json`](./scale-100k-engine.json), and retained historical controls [`glacier-cli-qualification.json`](./glacier-cli-qualification.json)  
**Qualification test suite:** [`tests/glacier_cli_qualification.rs`](../../tests/glacier_cli_qualification.rs)

---

## 1. Transparent Glacier Integration in Ordinary Memoria CLI

Existing v2 repositories and newly migrated Glacier (`memoria.scale.v1`) repositories are handled transparently through the standard `memoria` CLI (`src/glacier_cli.rs`, `src/store.rs`, `src/retrieval.rs`, `src/sync.rs`, `src/main.rs`):

- `memoria migrate-glacier BASE BRANCH`: Reversible v2 → Glacier migration preserving all notes, dictionaries (`note-data/meta/dictionaries.json`), typed edges (`.adj` shards), and complete historical v2 Git commits.
- `memoria status REV`, `memoria get REV ID`, `memoria lookup REV LABEL HOPS`, `memoria rank`, `memoria capture`, `memoria sync`, `memoria verify-data`, `memoria check-ci-diff`: Automatically detect `memoria.scale.v1` commits and execute O(1) / O(delta) paged Git operations with zero full-corpus scans.
- `memoria scale-deps REV ID [HOPS] [MAX_RESULTS]`: Advisory reverse-dependency reconsideration directly from pinned Git `.adj` shards (`blocks_inflated == 0`, `auto_invalidated == false`).
- `memoria scale-history ID REV1 [REV2...]`: Historical revision tracing seamlessly spanning pre-migration `v2_flat` commits and post-migration Glacier commits (`active` / `sealed_archive`), detecting content reversions.
- **256-byte datagram contract preserved:** `MAX_DATAGRAM_PAYLOAD_BYTES = 240` is strictly enforced on all Glacier captures and `verify_glacier_blobs` CI checks.

---

## 2. Three-Tier Measured Performance (Engine vs. CLI+Git vs. Local LLM)

Every measurement below was collected from live executions of `target/release/memoria` and `ScaleStore` (zero projections).

### Tier 1 — Storage Engine (`ScaleStore` Direct API)

| Scale (Records) | Sealed Archives | Engine Build | `get_by_id` p50 / p95 | `search_routed` p50 / p95 | `reverse_deps` p50 / p95 | Source |
| ---: | ---: | ---: | ---: | ---: | ---: | :--- |
| **50,000** | 12 | 538 ms | 0.34 / 0.36 ms | 0.92 / 0.97 ms | 2.19 / 2.58 ms | This run |
| **500,000** | 122 | 2.06 s | 0.35 / 0.62 ms | 0.61 / 0.64 ms | 2.33 / 2.57 ms | This run |
| **1,000,000** | 244 | 3.96 s | 0.33 / 0.36 ms | 0.80 / 0.96 ms | 2.16 / 2.48 ms | This run |
| **5,000,000** | 1,220 | 20.94 s | 0.47 / 4.47 ms | 2.54 / 2.71 ms | 2.94 / 3.18 ms | This run |
| **50,000,000** | 12,207 | 322.44 s | 0.71 ms (p95) | 2.28 ms (p95) | 0.034 ms (2-hop) | PR #106 (`tests/scale_qualification_50m.rs`, 503 MB peak RSS) |

### Tier 2 — User-Facing CLI + Git (`target/release/memoria` Process + Real Git Repo, with `.gitattributes -delta`)

| Scale (Records) | `status` p50 | `get` p50 / p95 | Cold Clone `get` | `rank` p50 / p95 (Recall@5) | `scale-deps` p50 | `capture` (1 note) | `check-ci-diff` | `git clone` | `git gc` | `.git` Pre / Post GC (Prior Bloat -> Now) |
| ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | :--- |
| **50,000** | 90.1 ms | 119.0 / 137.1 ms | 107.7 ms | 186.7 / 245.1 ms (1.00) | **79.9 ms** | 159.9 ms | 112.0 ms | 120.5 ms | 505.5 ms | 1.94 / **1.84 MB** (-5.3%) |
| **500,000** | 100.3 ms | 115.9 / 116.5 ms | 121.2 ms | 193.6 / 217.5 ms (1.00) | **79.0 ms** | 156.4 ms | 111.9 ms | 264.4 ms | 2.92 s | 18.63 / **17.53 MB** (-5.9%) |
| **1,000,000** | 169.3 ms | 129.8 / 142.8 ms | 120.1 ms | 202.1 / 269.3 ms (1.00) | **81.3 ms** | 166.6 ms | 116.3 ms | 400.5 ms | 5.63 s | 36.43 / **34.31 MB** (-5.8%; was 68.52 MB) |
| **5,000,000** | 129.1 ms | 158.3 / 189.7 ms | 190.7 ms | 591.6 / 1,496.6 ms (1.00) | **79.7 ms** | 160.4 ms | 105.4 ms | **1.89 s** | 28.97 s | 182.11 / **171.81 MB** (-5.7%; was 343.66 MB) |

Key observations across a **100× corpus growth (50K → 5M)**:
- Single-note `memoria capture` stays completely **O(1)** (`159.9 ms → 160.4 ms`) under OS `flock` (`ArchiveLock`) + idempotent retry verification.
- O(delta) `memoria check-ci-diff` stays completely **O(1)** (`112.0 ms → 105.4 ms`) with zero PII emitted.
- Root `.gitattributes` (`note-data/archives/**/*.mba binary -delta`) eliminates delta-compression searches over pre-compressed `.mba` blobs (verified via `git verify-pack -v`: 0 delta-stored `.mba` objects), and disabling racing detached background `maintenance.auto` during the benchmark eliminated the duplicate-packfile race so `git gc --prune=now` now **shrinks** `.git` by 5.3%–5.9% at every tier (`343.66 MB → 171.81 MB` at 5M, -50% vs prior run).
- Fresh `git clone` of **5,000,000 records** completes in **1.89 seconds**, and cold `memoria get HEAD 1` on that fresh clone (zero local caches) succeeds in **190.7 ms**.

### Tier 3 — Agent-Mediated Offline Local Model (`qwen3-coder:30b` on `127.0.0.1:11439`)

Evaluated against the **50,000-record Glacier-backed Git repository** using actual `memoria rank` CLI invocations piped into disconnected loopback Ollama (`qwen3-coder:30b`, `temperature = 0.0`):

- **Answerable queries (10):** Recall@5 = **1.000 (10/10)**, Grounded Accuracy = **1.000 (10/10)**
- **Unanswerable queries (4):** Abstention Accuracy = **1.000 (4/4)**
- **Local LLM latency:** p50 = **264.3 ms**, p95 = **1,113.1 ms**

---

## 3. Full Known-Answer Dependency, Concurrency & Recovery Qualification

Verified in `cargo test --locked --test glacier_cli_qualification`:

- **All 100 assumptions × 1,200+ decisions** spanning sealed archives and active segment (`full_known_answer_dependency_qualification_all_100_assumptions`):
  - **Precision:** `1.000` | **Recall:** `1.000` | **False Positives:** `0` | **Provenance Fidelity:** `1.000`
  - **Payload I/O:** `blocks_inflated == 0` (zero archive payload inflation during dependency traversal)
  - **Dense hub:** Assumption #1 with **72 direct dependents** across sealed & active tiers.
  - **3-hop transitive chain:** Assumption #2 → 3001 → 3002 → 8601 (active leaf) verified with exact paths.
  - **Contradictions & Citations:** `contradicts` (`TruthRelation`) and `cites` (`InformationalCitation`) produce **0 false positives** in `reverse_dependencies`; `contradicts` remains discoverable via `traverse_ids`.
  - **Git Branch Divergence & Reversion:** Diverged branches (`div-a` vs `div-b`) report isolated dependency graphs at their pinned SHAs; `git revert` restores prior dependency state cleanly.
- **Concurrency & Interrupted Writes** (`glacier_concurrent_writers_and_interrupted_write_recovery`):
  - 8 concurrent OS threads × 25 captures under OS `flock` (`ArchiveLock`): **200/200 durable, 0 lost, 0 corrupted**.
  - Stale `.tmp.99999` files across `active/`, `archives/`, `routing/`, `edges/`: clean open, read, and subsequent capture recovery.
- **End-to-End CLI Rollover, Sync, GC & Fresh Clone** (`glacier_cli_transparent_migration_capture_rollover_rank_lookup_sync_clone_gc`):
  - v2 → `migrate-glacier` → 4,100-record batch triggering automatic 4,096-record archive rollover → `memoria sync` (auto-merge + `remote_verified` push to private bare origin) → `git gc --prune=now` → fresh `git clone` (Device B) → `status`/`get`/`rank`/`scale-history` across v2→Glacier boundary.
- **Git GC `-delta` Packfile Verification (`#92`, `#93`)** (`glacier_gitattributes_prevents_gc_delta_bloat_on_mba_archives`):
  - Verifies `.gitattributes` marks `note-data/archives/**/*.mba` with `binary -delta` (`git check-attr delta` returns `unset`), `git gc --prune=now` does not inflate `.git`, and `git verify-pack -v` confirms **0 delta-encoded `.mba` blobs** across all 12 sealed archives (50K records).
- **Diverged 3-Way Glacier Reconciliation (`#92`, `#93`, `#124`)** (`glacier_diverged_three_way_reconciliation_two_clones_and_conflicts`, `glacier_issue_124_reconciliation_full_checklist`):
  - Two independently advanced clones syncing disjoint active notes/labels/edges, simultaneous archive-0 rollovers (preserving `left`'s `.mba` byte-for-byte immutable by Git blob OID while retagging `right`'s archive to archive 1 with compressed blocks intact), overlapping `[min_id, max_id]` lookup support, genuine ID/version/dictionary/edge conflict fail-closed preservation, missing & ambiguous (criss-cross) common ancestor fail-safe, corrections & withdrawals/redactions never resurrected, reversed branch order `(left, right)` vs `(right, left)` symmetry, atomic publication, and fresh clone oracle verification.
- **20-Process Concurrent Capture/Recall Stress (`#125`)** (`glacier_issue_125_twenty_process_concurrent_capture_recall_stress`):
  - 20 independent OS processes capturing/reading on one authorized Glacier repository (serialized via `ArchiveLock` + idempotent retry) AND 20 independent OS processes in 20 isolated clones reconciling via `#124` 3-way Glacier merge against a shared bare origin: **60/60 acknowledged writes preserved, 0 lost writes, 0 torn reads, 0 duplicate retries, 0 unauthorized disclosures, 17 contention retries resolved cleanly, Recall@5 = 1.000** (`phase1_capture_p50 = 1,840.8 ms`, `phase2_capture_p50 = 664.3 ms`, `phase2_sync_p50 = 18.95 s` in debug build).

---

## 4. Deficiencies Discovered & Resolved During Qualification

1. **`memoria sync` failed on Glacier repos (`"missing graph"`):** `sync_repo()` in `src/sync.rs` previously called v2 `Snapshot::load(&final_head)` (O(N) and v2-only) and `verify_data_only()` only recognized v2 paths. **Fix:** Added Glacier-native `verify_glacier_blobs` fast-path to `verify_data_only()` and O(1) `glacier_status()` summary in `sync_repo()`.
2. **`memoria scale-deps` 1.88s CLI latency at 1M records:** `glacier_reverse_deps()` spawned one `git cat-file blob` subprocess per `.adj` shard during multi-hop BFS (100+ subprocesses for a 100-dependent hub). **Fix:** Added `read_git_blobs_batch_opt()` using a single `git cat-file --batch` per hop, cutting `scale-deps` p50 by **24.5×–34.6×** (`1,876 ms → 76.4 ms` at 1M; `2,049 ms → 59.1 ms` at 500K; `79.7 ms` at 5M).
3. **CI fast-path allowlist gap:** `.github/workflows/memoria.yml` and `.github/workflows/decapod-validate.yml` omitted `note-data/meta/dictionaries.json`. **Fix:** Added to both workflows, `is_glacier_note_data_path()`, and `verify_glacier_blobs()`.
4. **Git GC packfile bloat (`182 MB → 344 MB` at 5M):** Root-caused to (a) missing `.gitattributes` `-delta` on pre-compressed `.mba` archives and (b) detached background `git maintenance` / `gc --auto` racing foreground `git gc --prune=now` at ≥1M records and leaving duplicate packfiles. **Fix:** Shipped root `.gitattributes` (`note-data/archives/**/*.mba binary -delta`), verified 0 delta-stored `.mba` objects via `git verify-pack -v`, and disabled background `maintenance.auto` in the benchmark; post-GC `.git` now shrinks 5.3%–5.9% (`182.11 MB → 171.81 MB` at 5M).
5. **20-process concurrent `glacier_capture` race & retry failure (`#125`):** Concurrent OS processes running `git fast-import` on the same repository raced on ref creation, and retrying an identical capture branch failed non-fast-forward. **Fix:** Added `glacier_repo_lock()` (`ArchiveLock` under `<git-common-dir>/memoria/`) and exact tree/parent idempotent retry handling in `commit_glacier_files()`.

---

## 5. Routine `100k` Target vs. Retained Theoretical Upper-Limit Controls

- **Enforced routine / per-build qualification target (`100,000` records):** Complete end-to-end release CLI, real Git commit, `git gc --prune=now` (with `.gitattributes -delta`, `24/24` `.mba` blobs verified non-delta via `git verify-pack -v`), bare remote push, `--no-hardlinks` fresh clone + `git fsck --full`, `--filter=blob:none --no-checkout` partial clone + cold CLI `get` (`174.5 KiB` vs `3.45 MiB` full clone), two-clone divergent offline 3-way reconciliation, consecutive rollovers past `100k` + interrupted-stage recovery + 4-writer concurrent rollover, 180/180 dense cross-archive 1–3 hop BFS oracle parity (`blocks_inflated == 0`), and incremental vs. full ledger-only reconstruction are qualified and recorded in [`scale-100k-qualification.md`](./scale-100k-qualification.md) and [`scale-100k-e2e-qualification.json`](./scale-100k-e2e-qualification.json).
- **Retained theoretical upper-limit controls (`500K`–`50M`, disabled by default):** The `ScaleStore` storage engine remains qualified through `50,000,000` records (`12,207` archives, `503 MB` peak RSS, `scale-50m.json`), and CLI+Git through `5,000,000` records (`1,220` archives, `171.8 MB` `.git`, `1.89 s` clone, `glacier-cli-qualification.json`). All `>100k` / `50M` benchmark tests are kept intact and explicitly disabled by default via `#[ignore = "theoretical 50M upper-limit benchmark — opt-in only"]`; `MEMORIA_CLI_BENCH_SCALES` defaults to `"100000"`.

---

## 6. Reproducible Commands

```bash
# 1. Fast routine CI qualification (all <= 16.5k records per fixture)
cargo test --locked --test glacier_cli_qualification

# 2. Routine 100k full end-to-end Git/GC/rollover/clone/dense-graph qualification
MEMORIA_QUAL_100K_OUT=docs/benchmarks/scale-100k-e2e-qualification.json \
cargo test --release --locked --test glacier_cli_qualification \
  glacier_qualification_100k_end_to_end_git_gc_rollover_clone_dense_graph -- --ignored --exact --nocapture

# 3. Opt-in 3-tier release benchmark (defaults to 100000; pass larger values only for theoretical limits)
MEMORIA_CLI_BENCH_SCALES=100000 \
cargo test --release --locked --test glacier_cli_qualification \
  benchmark_glacier_cli_git_and_local_model -- --ignored --exact --nocapture
```
