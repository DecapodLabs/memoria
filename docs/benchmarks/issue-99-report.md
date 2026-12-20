# Issue #99 — Offline Recall, Source Accuracy, Latency & Local-Model Benchmark Report

## 1. Environment, Hardware & Pinned Model Configuration
- **Hardware:** Apple M1 Max, 10 CPU cores, 64 GB unified RAM (`hw.memsize = 68,719,476,736`)
- **OS:** macOS (Apple Silicon `aarch64-apple-darwin`)
- **Build:** `cargo build --locked --release` (Rust 1.96.1, release binary `target/release/memoria`)
- **Network isolation:** 100% offline. Local model served exclusively over loopback `127.0.0.1:11439` (client strictly refuses non-loopback hosts).
- **Local model:** `qwen3-coder:30b` (`qwen3moe`, 30.5B total MoE, `Q4_K_M` GGUF, `ggml` runner, 18.56 GB, SHA-256 digest `06c1097efce0431c2045fe7b2e5108366e43bee1b4603a7aded8f21689e90bca`)
- **Decoding settings:** `temperature = 0.0`, `seed = 42`, `num_ctx = 4096`, `num_predict = 32` (query formation) / `96` (answer generation)
- **Corpus:** 50,000 deterministic synthetic v2 notes (SplitMix64 seed `0x4D454D4F52494139`) spanning 20 years (2006–2026) across 15 labels and 14 sources, plus 18 frozen ground-truth needles and 16 held-out prompts across 8 query classes. Zero personal data.

## 2. Reproducible Commands
```bash
# 1. Fast CI regression suite (400 records + all 8 query classes)
cargo test --locked --test offline_recall_bench offline_recall_regression_ci -- --exact

# 2. Release 50,000-record direct retrieval & storage benchmark
cargo build --locked --release
MEMORIA_BENCH_SCALE=50000 \
MEMORIA_BENCH_BIN=./target/release/memoria \
MEMORIA_BENCH_OUT=./docs/benchmarks/issue-99-50k-optimized.json \
  cargo test --locked --release --test offline_recall_bench benchmark_offline_recall_and_local_model -- --ignored --exact

# 3. Disconnected local-model end-to-end evaluation (loopback Ollama)
MEMORIA_BENCH_SCALE=50000 \
MEMORIA_BENCH_BIN=./target/release/memoria \
MEMORIA_BENCH_OLLAMA_URL=127.0.0.1:11439 \
MEMORIA_BENCH_MODEL=qwen3-coder:30b \
MEMORIA_BENCH_OUT=./docs/benchmarks/issue-99-50k-local-model.json \
  cargo test --locked --release --test offline_recall_bench benchmark_offline_recall_and_local_model -- --ignored --exact
```

## 3. Bottlenecks Investigated & Optimizations Applied
1. **OS Pipe Deadlock at >= ~1,600 records (`src/store.rs::git()`):** Writing >64 KB to `git cat-file --batch` `stdin` synchronously before draining `stdout` deadlocked every `lookup`/`rank`/`index` at 50k records. Fixed with scoped-thread concurrent `stdin` writing (`std::thread::scope`) for inputs >32 KB.
2. **Per-query trigram & term allocations (`src/retrieval.rs::score_corpus_filtered()`):** Replaced per-doc `BTreeMap<u32, Vec<String>>` and `BTreeMap<String, f64>` (~10M `String` allocations per 50k query) with packed-`u32` ASCII trigrams, reusable scratch maps, and single-pass query-term BM25.
3. **Full-corpus Git blob scan on indexed revisions (`src/archive.rs` + `src/retrieval.rs`):** Extended `memoria index REV` to emit a compact, SHA-256-verified binary inverted index (`<git-common-dir>/memoria/index/<tree>/rank.bin`) with 14-byte sorted term directories and 37-byte fixed doc rows. `rank_search()` binary-searches only query terms, scores BM25 over matching postings, and fetches only the top candidate blobs via `cat_file_batch` (~5–64 blobs instead of 50,000), falling back transparently to canonical Git if missing, stale, or corrupt.

## 4. Measured Results — 50,000 Records (Before vs After Optimization)
Machine-readable artifacts:
- Baseline: [`issue-99-50k-baseline.json`](./issue-99-50k-baseline.json)
- Optimized: [`issue-99-50k-optimized.json`](./issue-99-50k-optimized.json)
- Local model: [`issue-99-50k-local-model.json`](./issue-99-50k-local-model.json)

| Metric (50,000 records, release binary) | Unoptimized Baseline | Optimized | Improvement |
|---|---:|---:|---:|
| Cold (unindexed) `rank` lexical | 979.70 ms | 705.31 ms | 1.39× |
| Cold (unindexed) `rank` local_hybrid | 1,963.02 ms | 999.36 ms | 1.96× |
| Warm (indexed) `rank` lexical p50 / p95 | 877.20 / 1,055.51 ms | 234.45 / 251.44 ms | 3.74× / 4.20× |
| Warm (indexed) `rank` local_hybrid p50 / p95 | 1,949.91 / 2,607.10 ms | 234.76 / 254.64 ms | **8.31× / 10.24×** |
| `evidence` (answerable / absent) | 2,078.40 / 1,919.42 ms | 871.33 / 910.05 ms | 2.39× / 2.11× |
| Direct retrieval Recall@1 / Recall@5 / MRR | 1.000 / 1.000 / 1.000 | 1.000 / 1.000 / 1.000 | Parity preserved |
| Source & version accuracy / Abstention | 1.000 / 1.000 | 1.000 / 1.000 | Parity preserved |
| Peak RSS (test runner + CLI) | 236.7 MB | 218.8 MB | -7.6% |
| Canonical `note-data/` raw bytes | 9.38 MB | 9.38 MB | — |
| `.git/objects` packed bytes | 8.80 MB | 8.80 MB | — |
| Derived index (`memoria index`) bytes | 5.22 MB | 20.10 MB (incl. `rank.bin`) | Disposable cache |

## 5. Disconnected Local-Model End-to-End Results (50,000 Records, `qwen3-coder:30b`)
- **Recall@5 (from vague human prompts):** **92.9% (13/14)**
- **Grounded answer accuracy:** **85.7% (12/14)**
- **Abstention accuracy (absent answers):** **100.0% (2/2)** — zero hallucinations
- **Stage latencies (p50 / p95):**
  - Query formation: **401.06 ms** / 20,290.41 ms (cold 18.5 GB model weight load on case 1)
  - Memoria retrieval (`rank` local_hybrid): **250.55 ms** / 585.41 ms
  - Time to first token (TTFT): **515.80 ms** / 682.42 ms
  - Answer generation: **688.48 ms** / 2,657.91 ms
  - Total end-to-end wall time: **1,443.72 ms** / 21,205.12 ms
- **Failure inspection (2/14 answerable cases):**
  - `para-1` (*"How did we fix customers getting billed twice during the spring payment rollout?"*): Model generated `"billing error correction spring rollout duplicate"`; common background term `"spring"` boosted unrelated notes and pushed note `#1` outside top 5 (`ABSTAIN`).
  - `para-3` (*"When should I swallow my winter sunshine supplement for better uptake?"*): Memoria retrieved note `#3` (`vitamin D3` with largest meal) at **rank #1**, but `qwen3-coder:30b` conservatively replied `ABSTAIN` because the note did not literally say `"winter sunshine supplement"`.

## 6. Scoring Rubric
- **Recall@k / MRR:** Primary ground-truth note ID present in top-k returned hits (excluding forbidden decoys at rank 1 for `ambiguous_name` / `historical_question`).
- **Source & version accuracy:** Returned hit carries the exact expected `source` and `time` string from `note-data/graph`.
- **Grounded answer accuracy (local model):** Answer contains at least one required factual term from the ground-truth note AND either cites the primary note ID or had it in retrieved evidence.
- **Abstention accuracy:** Direct retrieval returns empty or top score `< 0.25`; local model explicitly abstains (`ABSTAIN` / `"not contain"` / `"no note"`).

## 7. Scale Status & Limitations (1,000,000 & 5,000,000 Records — UNRUN / BLOCKED BY #92)
- **1,000,000 records (MEASURED BLOCKER, UNRUN):** Running `MEMORIA_BENCH_SCALE=1000000` against current flat v2 `note-data/` stalled inside `git fast-import` for **> 307 CPU seconds (5+ minutes)** solely building the single flat 1,000,000-entry directory tree before any query executed. Additionally, checking out 1M flat files in one directory and parsing a monolithic ~75 MB `note-data/graph` JSON on every CLI invocation exceeds practical latency/filesystem bounds.
- **5,000,000 records (UNRUN):** Blocked by the same #92 flat-tree and monolithic-graph ceiling.
- **Next step:** Once #92 lands sharded/sealed archive storage and bounded active graphs, re-run the exact same `MEMORIA_BENCH_SCALE=1000000` and `5000000` commands against the production binary.
