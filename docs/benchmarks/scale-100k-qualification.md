# 100,000-Record (`100k`) Routine End-to-End Glacier Qualification Report (`#92`, `#93`, `#183`)

**Policy & Scope (Owner Directive):** Routine and CI-adjacent scale qualification targets **`100,000` (`100k`) records** so builds stay fast and disk-safe while exercising the complete production Glacier (`memoria.scale.v1`) CLI, Git packing, archive rollover, concurrent writer, partial/fresh clone, 3-way reconciliation, dense cross-archive graph, and ledger-only reconstruction paths. All `50M` (`50,000,000`) and `>100k` tests are **retained intact in the repository and disabled by default** (`#[ignore = "theoretical 50M upper-limit benchmark — opt-in only"]`) strictly for theoretical upper-limit testing; default `MEMORIA_SCALE_CHECKPOINTS` and `MEMORIA_CLI_BENCH_SCALES` are set to `"100000"`.

**Host Hardware:** Apple M1 Max (10 cores, arm64, 64 GB RAM, macOS), Rust release build (`cargo test --release --locked`)  
**Machine-Readable Artifacts:**
- Full `100k` End-to-End CLI + Git + GC + Rollover + Clone + Dense Graph: [`scale-100k-e2e-qualification.json`](./scale-100k-e2e-qualification.json)
- Default `100k` `ScaleStore` Engine + Git Checkpoint: [`scale-100k-engine.json`](./scale-100k-engine.json)
- Retained Historical Theoretical Upper-Limit Controls (`50K`–`5M` CLI+Git, `50M` Engine): [`scale-50m.json`](./scale-50m.json), [`scale-50k-to-5m.json`](./scale-50k-to-5m.json), [`glacier-cli-qualification.json`](./glacier-cli-qualification.json)

---

## 1. Full `100,000`-Record End-to-End Qualification (`tests/glacier_cli_qualification.rs`)

**Command:**
```bash
MEMORIA_QUAL_100K_OUT=docs/benchmarks/scale-100k-e2e-qualification.json \
  cargo test --release --locked --test glacier_cli_qualification \
  glacier_qualification_100k_end_to_end_git_gc_rollover_clone_dense_graph -- --ignored --exact --nocapture
```
- **Outcome:** `PASS` (`1/1`, `48.51s` test wall time, `361.5 MiB` / `379,060,224 B` peak RSS across full process tree, disposable temp directories removed automatically via `Drop` guard).
- **Corpus Layout at `100,000` Records:** `24` sealed immutable `.mba`/`.led` archives (`98,304` records, `4,096` records/archive, `16 × 256`-record gzip-1 blocks) + `1,696` active tail records:
  - `archives_and_ledgers`: `5,807,400 B` (`5.54 MiB`)
  - `routing_total`: `2,694,964 B` (`2.57 MiB`), including `id_directory.bin`: `1,152 B`
  - `active_segment`: `104,869 B` (`102.4 KiB`)
  - `edges_shards`: `60,036 B` (`58.6 KiB`)

### Gate 1 — Canonical Release CLI (Offline, Fresh Processes)

| Operation | Process Boundary | Samples | p50 | p95 | p99 / Max | Integrity / Accuracy |
| --- | --- | ---: | ---: | ---: | ---: | --- |
| `memoria status HEAD` | Fresh CLI process | 5 | `107.49 ms` | — | `346.19 ms` max | `storage_format: memoria.scale.v1`, `nodes: 100000`, `sealed_archives: 24` |
| `memoria get HEAD <id>` | Fresh CLI process | 15 | `160.62 ms` | `184.86 ms` | `188.82 ms` p99/max | Exact IDs across archives `#0`, `#6`, `#12`, `#18`, `#23` + active; absent ID `found: false` (`0` blocks inflated) |
| `memoria rank` | Fresh CLI process | 10 | `397.15 ms` | `4,112.20 ms` | `4,112.20 ms` max | **Recall@5 = `1.000`** (`10/10` needles across all tiers); absent literal `0` hits |
| `memoria scale-deps HEAD 1 2 200` | Fresh CLI process | 5 | `65.23 ms` | — | `80.41 ms` max | Exact `120` explicit dependents (`0` FP from `cites`/`informed_by`/`contradicts`), **`blocks_inflated: 0`**, `auto_invalidated: false` |
| `memoria capture` (1 note) | Fresh CLI process | 10 | `442.68 ms` | `461.49 ms` | `461.49 ms` max | `storage_format: memoria.scale.v1`, durable ref on exit |
| `memoria check-ci-diff` | Fresh CLI process | 1 | `118.64 ms` | — | `118.64 ms` | `classification: note_data_only`, `integrity: ok`, zero PII leaked |

### Gate 2 — Full Git Lifecycle at `100,000` Records (`.gitattributes -delta`, Bare Push, `--no-hardlinks` & `--filter=blob:none` Clones, 3-Way Divergent Sync)

| Metric | Measured Value | Verification |
| --- | --- | --- |
| `git add` + `commit` (with `.gitattributes -delta` vs without) | `809.90 ms` vs `820.19 ms` | Identical 100k working tree |
| `git gc --prune=now` + `git fsck --full` (with `-delta`) | `1,021.09 ms`, `.git` `3,815,921 B` → **`3,616,881 B`** (`-5.2%`) | `git check-attr delta` = `unset`; `git verify-pack -v` verified **`24/24` `.mba` blobs, `0` delta-encoded `.mba` blobs** |
| `git gc --prune=now` + `git fsck --full` (without `-delta`) | `992.76 ms`, `.git` `3,815,547 B` → `3,618,263 B` | Control comparison on identical corpus |
| `git push` to local bare remote | `184.24 ms`, bare origin `3,556,162 B` (`3.39 MiB`) | `uploadpack.allowFilter = true` |
| Fresh `git clone --no-hardlinks` + `git fsck --full` | `162.69 ms`, `.git` `3,615,916 B` | Cold CLI `memoria get HEAD 1`: **`148.71 ms`**; cold `rank` hit archive `#0` needle |
| Partial `git clone --filter=blob:none --no-checkout` | `66.77 ms`, `.git` **`46,470 B`** pre-get → **`178,708 B`** post-get (`-95.1%` vs full clone) | Cold CLI `memoria get HEAD 1` on oldest archive `#0`: **`456.35 ms`** |
| Two independent `--no-hardlinks` clones divergent offline captures + `memoria sync` | `1,570.79 ms` 3-way Glacier reconciliation | `0` conflicts; fresh 3rd `--no-hardlinks` clone + `git fsck --full` verified **`100,002` nodes** + exact `get` & `rank` for both offline captures |

### Gate 3 — Archive Rollovers Past `100k`, Interrupted Publication Stages & Concurrent Writers

- **Consecutive Rollovers Crossing Past `100k` (sealing archives `#24` and `#25`):**
  - Preceding captures (`4,095th` active): `[6.62, 6.53] ms`
  - Triggering seal captures (`4,096th` active): `[1,462.40, 1,498.89] ms`, write amplification `[3,029,894, 3,105,718]` bytes written
  - Subsequent captures (`1st` post-seal): `[5.66, 5.28] ms`
- **Interrupted Publication Stages & Tamper Rejection:** Stale `.tmp.*` files across `active/`, `archives/`, `routing/`, and `routing/terms/` recovered cleanly on reopen with `0` lost/duplicated records; tampered archive `#0` `.led` SHA-256 binding failed closed with `ledger_mba_sha256_mismatch`.
- **Concurrent Writers Crossing 27th Seal:** `4` concurrent OS threads × `30` captures (`120` writes) under real OS `flock` crossed the 27th seal cleanly → `27` sealed archives, **`110,656` exact total records**, `0` lost/duplicated.

### Gate 4 — Dense Cross-Archive Graph (1–3 Hop BFS Oracle) & Incremental vs. Full Reconstruction at `100k`

- **Corpus Graph:** `395` active edges across all `24` sealed archives + active tail (`120`-dependent hub on node `1`, varied-degree 1–3 hop chains, 4-node cross-archive cycle, diamond paths, disconnected nodes, edited/removed edges, `cites`, `informed_by`, `contradicts`).
- **Independent Ground-Truth BFS Oracle:** **`180/180`** 1–3 hop forward and reverse traversals across `30` distinct roots matched bit-for-bit (`0` mismatches, **`0` payload blocks inflated**, `487` adjacency shards opened): `p50 = 43.63 µs`, `p95 = 392.13 µs`, `p99 = 583.08 µs`, `max = 809.00 µs`.
- **Bounded Partial Coverage:** `reverse_dependencies(1, 2, 10)` over the 120-dependent hub explicitly returned `partial_coverage: true` (`blocks_inflated: 0`).
- **Incremental vs. Full Ledger-Only Reconstruction:** With interrupted `.rtg.tmp.*` files and duplicate content across sealed & active tiers (`[100, 50000, 99100]`), `rebuild_routing_from_ledgers` (`1,437.36 ms`, `24` ledgers opened, **`0` blocks inflated**, `0` payloads decoded) matched incremental routed search bit-for-bit (`inc_search_bytes_read = full_search_bytes_read = 486,383 B`).

---

## 2. Default `100k` Storage Engine + Git Scaling Checkpoint (`tests/scale_qualification_50m.rs`)

**Command (no `MEMORIA_SCALE_CHECKPOINTS` override — verifies default `"100000"`):**
```bash
MEMORIA_SCALE_OUT=docs/benchmarks/scale-100k-engine.json \
  cargo test --release --locked --test scale_qualification_50m \
  benchmark_progressive_scaling_50k_to_50m -- --ignored --exact --nocapture
```
- **Outcome:** `PASS` (`1/1`, `17.24s` test wall time, `194.5 MiB` / `203,964,416 B` peak RSS).
- **Measured Metrics (`100,000` records, `24` sealed archives, `4.03 MB` packed `.git/objects`):**
  - Exact-ID hit: `p50 = 837.13 µs`, `p95 = 1,991.38 µs`, `p99 = 3,395.50 µs` (`1` block inflated, `23` archives skipped)
  - Sparse-ID miss: `p50 = 222.25 µs`, `p95 = 807.25 µs` (`0` blocks inflated)
  - Rare word + label AND: `p50 = 767.50 µs`, `p95 = 1,776.17 µs` (`2/256` routing shards, `1` ledger, `1` block, `23` archives skipped)
  - Split-record AND rejection: `1,462.79 µs` (`0` blocks inflated)
  - 2-hop cross-archive backlink traversal: `85.29 µs` (`0` blocks inflated)
  - Git add + commit + `git gc --prune=now` (with `.gitattributes -delta`): `2.79 s`, `4,031,651 B` packed `.git/objects`

---

## 3. Retained Disabled Theoretical Upper-Limit Benchmarks (`>100k` / `50M`)

No large-scale or 50M tests were deleted. Every `>100k` / `50M` benchmark remains intact and disabled by default (`#[ignore]`) so `cargo test --locked` runs fast and disk-safely on every build:

- `tests/scale_qualification_50m.rs::benchmark_progressive_scaling_50k_to_50m` (`#[ignore = "theoretical 50M upper-limit benchmark — opt-in only"]`, default `MEMORIA_SCALE_CHECKPOINTS="100000"`; pass `MEMORIA_SCALE_CHECKPOINTS="50000000"` + `MEMORIA_SCALE_GIT_LARGE=1` for theoretical 50M runs).
- `tests/glacier_cli_qualification.rs::benchmark_glacier_cli_git_and_local_model` (`#[ignore = "theoretical 50M upper-limit benchmark — opt-in only"]`, default `MEMORIA_CLI_BENCH_SCALES="100000"`; pass higher values for opt-in theoretical runs).
- `tests/offline_recall_bench.rs::benchmark_offline_recall_and_local_model` (`#[ignore = "theoretical 50M upper-limit benchmark — opt-in only"]`, default `50000`).
- `tests/glacier_cli_qualification.rs::glacier_qualification_100k_end_to_end_git_gc_rollover_clone_dense_graph` (`#[ignore = "opt-in 100k full end-to-end Git/GC/rollover/clone/dense-graph qualification — run with --release -- --ignored"]`).
- Routine unconditional CI tests in `tests/glacier_cli_qualification.rs` and `tests/scale_qualification_50m.rs` remain strictly bounded (`<= 16,500` records per fixture) and exercise real Git, `.gitattributes -delta` packfile verification, multi-boundary rollovers, concurrent writers, 3-way reconciliation, `--no-hardlinks` / `--filter=blob:none` clones, and dense cross-archive BFS oracles on every `cargo test --locked`.
