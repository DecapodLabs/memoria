# Glacier CLI Integration & Three-Tier Qualification Report (`#92`, `#93`)

**Status:** `#92` and `#93` remain **OPEN** until all acceptance criteria (including full 50M-record end-to-end Git/GC/divergent-merge qualification and peer `#100–#103` convergence) are demonstrably satisfied.  
**Host:** Apple M1 Max (10 cores, 64 GB RAM, macOS)  
**Machine-readable results:** [`glacier-cli-qualification.json`](./glacier-cli-qualification.json)  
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

### Tier 2 — User-Facing CLI + Git (`target/release/memoria` Process + Real Git Repo)

| Scale (Records) | `status` p50 | `get` p50 / p95 | Cold Clone `get` | `rank` p50 / p95 (Recall@5) | `scale-deps` p50 | `capture` (1 note) | `check-ci-diff` | `git clone` | `git gc` | `.git` Pre / Post GC |
| ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| **50,000** | 93.1 ms | 107.9 / 115.2 ms | 115.6 ms | 189.9 / 229.3 ms (1.00) | **78.2 ms** | 125.3 ms | 106.8 ms | 114.6 ms | 482.3 ms | 1.94 / 1.84 MB |
| **500,000** | 130.7 ms | 113.7 / 114.7 ms | 117.5 ms | 185.1 / 216.6 ms (1.00) | **59.1 ms** | 124.3 ms | 109.5 ms | 222.4 ms | 145.7 ms | 18.63 / 17.53 MB |
| **1,000,000** | 170.9 ms | 116.0 / 182.4 ms | 117.8 ms | 183.9 / 222.5 ms (1.00) | **76.4 ms** | 122.2 ms | 115.1 ms | 357.3 ms | 5.40 s | 36.43 / 68.52 MB |
| **5,000,000** | 165.5 ms | 177.8 / 194.9 ms | 127.7 ms | 335.4 / 439.0 ms (1.00) | **103.4 ms** | 128.0 ms | 109.9 ms | **1.36 s** | 30.74 s | 182.11 / 343.66 MB |

Key observations across a **100× corpus growth (50K → 5M)**:
- Single-note `memoria capture` stays completely **O(1)** (`125.3 ms → 128.0 ms`).
- O(delta) `memoria check-ci-diff` stays completely **O(1)** (`106.8 ms → 109.9 ms`) with zero PII emitted.
- Fresh `git clone` of **5,000,000 records** completes in **1.36 seconds**, and cold `memoria get HEAD 1` on that fresh clone (zero local caches) succeeds in **127.7 ms**.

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

---

## 4. Deficiencies Discovered & Resolved During Qualification

1. **`memoria sync` failed on Glacier repos (`"missing graph"`):** `sync_repo()` in `src/sync.rs` previously called v2 `Snapshot::load(&final_head)` (O(N) and v2-only) and `verify_data_only()` only recognized v2 paths. **Fix:** Added Glacier-native `verify_glacier_blobs` fast-path to `verify_data_only()` and O(1) `glacier_status()` summary in `sync_repo()`.
2. **`memoria scale-deps` 1.88s CLI latency at 1M records:** `glacier_reverse_deps()` spawned one `git cat-file blob` subprocess per `.adj` shard during multi-hop BFS (100+ subprocesses for a 100-dependent hub). **Fix:** Added `read_git_blobs_batch_opt()` using a single `git cat-file --batch` per hop, cutting `scale-deps` p50 by **24.5×–34.6×** (`1,876 ms → 76.4 ms` at 1M; `2,049 ms → 59.1 ms` at 500K; `103.4 ms` at 5M).
3. **CI fast-path allowlist gap:** `.github/workflows/memoria.yml` and `.github/workflows/decapod-validate.yml` omitted `note-data/meta/dictionaries.json`. **Fix:** Added to both workflows, `is_glacier_note_data_path()`, and `verify_glacier_blobs()`.

---

## 5. Remaining Limitations (Why `#92` and `#93` Remain Open)

- **Git GC delta-compression overhead on `.mba` archives:** At 5M records, `git gc --prune=now` took 30.7s and temporarily inflated `.git` from 182 MB to 344 MB while attempting delta compression across pre-compressed `.mba` blobs. Future work: ship `.gitattributes` (`note-data/archives/**/*.mba -delta`) and qualify full 50M-record Git repo + `git gc` + partial clone (`--filter=blob:none`).
- **Diverged Glacier 3-way branch reconciliation:** `memoria sync` fast-forward merges Glacier `refs/heads/memoria/*` branches cleanly, but diverged 3-way Glacier merges in `reconcile_commits()` remain follow-up work.
- **Peer coordination (`#100–#103`):** Peer agent `antigravity-memoria-959` owns the v2 CLI surface for `#100–#103`; Glacier's `scale-deps` and `scale-history` avoid subcommand collision while qualifying the underlying semantics at scale.

---

## 6. Reproducible Commands

```bash
# 1. Fast CI qualification (migration, rollover, sync, GC, clone, concurrency, crash recovery, 100-assumption deps)
cargo test --locked --test glacier_cli_qualification

# 2. 3-tier release benchmark (Engine vs CLI+Git vs Offline Local LLM)
MEMORIA_CLI_BENCH_SCALES=50000,500000,1000000,5000000 \
MEMORIA_BENCH_OLLAMA_URL=127.0.0.1:11439 \
MEMORIA_BENCH_MODEL=qwen3-coder:30b \
MEMORIA_BENCH_JSON_OUT=docs/benchmarks/glacier-cli-qualification.json \
cargo test --release --locked --test glacier_cli_qualification benchmark_glacier_cli_git_and_local_model -- --ignored --nocapture
```
