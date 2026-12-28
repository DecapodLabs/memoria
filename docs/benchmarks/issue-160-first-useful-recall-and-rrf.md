# Issue #160: First Useful Recall & Bounded RRF vs Shipped Baseline

## Provenance & Replay
- **Replay Command:**
  ```bash
  GIT_CONFIG_NOSYSTEM=1 GIT_CONFIG_GLOBAL=/dev/null cargo test --locked --test benchmark_160_rrf -- --nocapture
  ```
- **Pinned Versions:** `memoria-core v0.1.0`, `rustc 1.96.1`, `decapod v0.197.0`
- **Hardware:** Apple M1 Max (10 cores, 64 GB RAM, macOS)
- **Frozen Corpus Digest (SHA-256):** `a8a30f334418d6f1528e60c726a86c56e594739bb5711a977ed032cdbb782ddd`

## Track A — Day-Zero Local Transcript Discovery (`#159`)
Measures offline cold indexing, first useful citation (TTFC), warm recall, and 1-turn incremental append on the frozen multi-client fixture (including conflicting outcomes, private canary root, and unanswerable queries) with zero saved Memoria notes and zero model services.

| Metric | Measured Value |
| --- | --- |
| Cold index build | `29.31 ms` (`7,671` bytes read) |
| Time to First Useful Citation (TTFC) | `34.93 ms` |
| Warm recall p50 / p95 | `5.22 ms` / `5.63 ms` |
| 1-turn append p50 / p95 | `30.19 ms` / `32.41 ms` |
| 1-turn append bytes reread | `141 bytes` (exact appended line length) |
| Disk amplification ratio | `5.81x` |
| Peak RSS | `6,864,896 bytes` (~6.55 MiB) |
| Delivered context tokens (4 queries total) | `1,041` |
| Recall@1 (answerable) | `1.00` |
| Abstention accuracy (canary + unanswerable) | `1.00` |
| Unauthorized outputs | `0` |
| Fabricated verifications | `0` |

## Track B — Pre-Ingested Retrieval: Shipped `LocalHybrid` vs Bounded RRF
Compares shipped `MemoriaEngine::rank` (`SemanticMode::LocalHybrid`) against `fuse_bounded_rrf` over independent `lexical`, `structural`, `graph`, and `temporal` channels with pre-ranking access/time filters, origin deduplication, deterministic ties, and per-channel contribution breakdowns.

| Ranker / Ablation | Recall@1 | MRR | Decision |
| --- | --- | --- | --- |
| Shipped `LocalHybrid` baseline (`rank_search`) | `1.00` | `1.0000` | **Kept as default** |
| Bounded RRF (all 4 channels) | `1.00` | `1.0000` | No `>= 0.03` gain over baseline |
| Bounded RRF minus `temporal` | — | `1.0000` | Ablation |
| Bounded RRF minus `graph` | — | `1.0000` | Ablation |

**Decision Rationale:** Per `#160`, the shipped `LocalHybrid` baseline is retained as the default ranker because bounded RRF matched (`1.0000` MRR) rather than exceeded it by the frozen `+0.03` threshold on this fixture. `fuse_bounded_rrf` remains available as an auditable, origin-deduplicated multi-channel fusion primitive with explicit per-channel contributions.

## External Tool Comparison Matrix

| Tool | Track A (Day-Zero) | Track B (Pre-Ingested) | Notes |
| --- | --- | --- | --- |
| Memoria (`memoria-core`) | Measured above | Measured above | Pure offline Rust, zero model/daemon required |
| Déjà Vu | `unrun_not_installed_locally` | `unrun_not_installed_locally` | Not installed in local offline environment; no competitive claims made |
| Hindsight | `unrun_not_installed_locally` | `unrun_not_installed_locally` | Not installed in local offline environment; no competitive claims made |

## Failure Cases & Guardrails Verified
1. **Unanswerable & private canary queries:** Enforcing `min_score` before multiplicative execution-outcome boosts guarantees `1.00` abstention accuracy and `0` unauthorized outputs.
2. **Same-size in-place transcript rewrites:** Verified in `tests/recall/p0_refresh_and_verified_fix_158_159.rs` (content SHA-256 + bumped-revision tracking during `full_rescan` yields active-turn parity with clean rebuild).
