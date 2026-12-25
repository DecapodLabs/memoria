# 100K Routine Scale Qualification & Retained 50M Theoretical Scaling Curves (#92, #93, #99)

> **Routine / CI Scale Target (`100k`):** Per owner directive, the enforced routine and per-build qualification target is **`100,000` (`100k`) records** (see [`scale-100k-qualification.md`](./scale-100k-qualification.md), [`scale-100k-e2e-qualification.json`](./scale-100k-e2e-qualification.json), and [`scale-100k-engine.json`](./scale-100k-engine.json)). The `50M` (`50,000,000`) tests and measurements below are **retained intact** strictly as disabled (`#[ignore]`) opt-in theoretical upper-limit controls.

## 1. Unified Format (`memoria.scale.v1`) — One Implementation, Zero Scale-Specific Shortcuts
Implemented in [`crates/memoria-core/src/scale_store.rs`](../../crates/memoria-core/src/scale_store.rs) and qualified in [`tests/scale_qualification_50m.rs`](../../tests/scale_qualification_50m.rs):
- **Bounded active window** (`active/segment.bin`, capacity 4,096 records): O(1) ordinary capture; seals an immutable archive on rollover without rewriting any sealed archive.
- **Sharded immutable block archives** (`archives/<00..ff>/<id:08>.mba`): 4,096 records = 16 independently compressed 256-record gzip-1 blocks (`BLOCK_SIZE = 256`) with a 28-byte block offset directory. At 50M: 12,207 archives (~48 files/shard directory).
- **Per-archive local ledgers** (`archives/<00..ff>/<id:08>.led`): Outside compressed payload blocks; stores exact sorted ID list (sparse misses inflate 0 blocks), separate normalized word and label slot postings (same-record AND rejects split matches with 0 block reads), and SHA-256 binding to `.mba`. Rebuilding shared routing from ledgers reads 0 compressed payloads.
- **Paged global routing** (`routing/id_directory.bin` + 256 hash-sharded `routing/terms/<00..ff>.rtg`): 48 bytes/archive ID directory (572.2 KB at 50M) + separate-namespace (`NS_WORD = 0`, `NS_LABEL = 1`) binary-searchable routing shards.
- **Independently evolving adjacency shards** (`edges/<00..0f>/<000..fff>.adj`, 4,096 shards): Atomic forward + reverse backlinks; updating edges between active and sealed notes rewrites 0 archive bytes and leaves payload hashes + `id_directory.bin` unchanged. Bounded $h$-hop ID-only traversal reads 0 payloads.

## 2. Measured Progressive Scaling Curve (50K → 500K → 1M → 5M → 50M)
Hardware: Apple M1 Max (10 cores, 64 GB RAM, macOS, Rust 1.96.1 release build).
Machine-readable artifacts: [`scale-50k-to-5m.json`](./scale-50k-to-5m.json) and [`scale-50m.json`](./scale-50m.json).

| Records | Sealed Archives | Build (s) | Git Pack (MB) | Arch+Led (MB) | Routing (MB) | ID Dir (KB) | Exact-ID Hit p95 | Sparse Miss p95 (0 blk) | Rare Word+Label p95 | Split-AND Blks | 2-Hop Backlink (0 blk) | Single Capture p95 |
|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| **50,000** | 12 | 0.49 | 2.08 | 3.53 | 1.35 | 0.6 | 527.6 µs | 134.8 µs | 456.8 µs | 0 | 32.8 µs | 396.2 µs |
| **500,000** | 122 | 2.42 | 20.06 | 36.37 | 14.06 | 5.7 | 575.5 µs | 90.5 µs | 514.2 µs | 0 | 66.9 µs | 514.4 µs |
| **1,000,000** | 244 | 7.24 | 38.94 | 73.11 | 28.47 | 11.4 | 1,106.6 µs | 135.4 µs | 1,019.2 µs | 0 | 33.1 µs | 1,246.4 µs |
| **5,000,000** | 1,220 | 36.89 | *(unrun)* | 368.71 | 145.40 | 57.2 | 1,230.0 µs | 241.0 µs | 2,227.5 µs | 0 | 31.6 µs | 651.4 µs |
| **50,000,000** | 12,207 | 322.44 | *(unrun)* | 3,737.25 | 1,504.65 | 572.2 | **709.5 µs** | **295.3 µs** | **2,278.4 µs** | **0** | **33.6 µs** | **453.2 µs** |

- **Peak RSS at 50,000,000 records (entire build + queries):** **503.0 MB** (`527,417,344` bytes).
- **Read amplification at 50,000,000 records:** Exact-ID hit inflates **1 block** (skipping **12,206/12,207** archives); sparse miss inflates **0 blocks**; rare word+label AND opens **2/256** routing shards + **1** ledger + **1** block (skipping **12,206** archives); split-record AND inflates **0 blocks**; 2-hop cross-archive backlink traversal inflates **0 blocks**.

## 3. Reproducible Commands
```bash
# Fast CI invariants test (12,300 records, <1s)
cargo test --locked --test scale_qualification_50m scale_engine_invariants_ci -- --exact

# Routine 100,000-record default checkpoint (MEMORIA_SCALE_CHECKPOINTS defaults to "100000")
MEMORIA_SCALE_OUT=./docs/benchmarks/scale-100k-engine.json \
  cargo test --locked --release --test scale_qualification_50m benchmark_progressive_scaling_50k_to_50m -- --ignored --exact

# Retained opt-in theoretical upper-limit checkpoints (disabled by default via #[ignore])
MEMORIA_SCALE_CHECKPOINTS="50000,500000,1000000,5000000" \
MEMORIA_SCALE_OUT=./docs/benchmarks/scale-50k-to-5m.json \
  cargo test --locked --release --test scale_qualification_50m benchmark_progressive_scaling_50k_to_50m -- --ignored --exact

# Theoretical 50,000,000-record upper-limit run (~5.5 min, ~5.3 GB temp disk, ~503 MB peak RSS)
MEMORIA_SCALE_CHECKPOINTS="50000000" \
MEMORIA_SCALE_OUT=./docs/benchmarks/scale-50m.json \
  cargo test --locked --release --test scale_qualification_50m benchmark_progressive_scaling_50k_to_50m -- --ignored --exact
```

## 4. Explicit Limitations & Scope Boundary
- **Routine target (`100,000` records):** Full end-to-end CLI, Git commit, `git gc --prune=now` (with `.gitattributes -delta`, `0` delta `.mba` blobs), bare push, `--no-hardlinks` fresh clone, `--filter=blob:none` partial clone, two-clone divergent 3-way reconciliation, multi-boundary rollovers past `100k`, concurrent writers, 1–3 hop dense-graph BFS oracle, and ledger-only reconstruction are fully executed and recorded in [`scale-100k-qualification.md`](./scale-100k-qualification.md) and [`scale-100k-e2e-qualification.json`](./scale-100k-e2e-qualification.json).
- **Theoretical `>100k` / `50M` runs (`MEMORIA_SCALE_GIT_LARGE=1`):** Engine-level scaling is measured through `50,000,000` records (`scale-50m.json`) and CLI+Git through `5,000,000` records (`glacier-cli-qualification.json`). `git gc` at `50M` is intentionally not run on routine builds and remains opt-in only via `MEMORIA_SCALE_CHECKPOINTS="50000000" MEMORIA_SCALE_GIT_LARGE=1`.
