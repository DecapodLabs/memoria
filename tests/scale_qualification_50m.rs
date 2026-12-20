//! Unified #92 / #93 / #99 progressive qualification & scaling-curve suite
//! (50K -> 500K -> 1M -> 5M -> 50M where host resources permit).
//!
//! One implementation (`memoria::scale_store::ScaleStore`), one format (`memoria.scale.v1`),
//! zero scale-specific shortcuts.
//!
//! - `scale_engine_invariants_ci`: fast deterministic CI test verifying all #92/#93
//!   invariants (exact-ID 1-block read, sparse-miss 0-block read, same-record word+label
//!   AND rejecting split matches with 0 block reads, ledger-only routing rebuild with 0
//!   payload reads, live cross-archive relationships + backlinks + cycles + removals
//!   with 0 payload reads and unchanged archive SHA-256).
//! - `benchmark_progressive_scaling_50k_to_50m`: `#[ignore]` opt-in release benchmark
//!   measuring real scaling curves, read/write amplification, Git object growth, and
//!   retrieval quality across checkpoints specified in `MEMORIA_SCALE_CHECKPOINTS`.

use memoria::scale_store::{EdgeRecord, IoStats, ScaleRecord, ScaleStore, ARCHIVE_CAPACITY};
use serde_json::{json, Value};
use std::{
    collections::BTreeMap,
    fs,
    path::{Path, PathBuf},
    process::Command,
    sync::atomic::{AtomicU64, Ordering},
    time::{Instant, SystemTime},
};

static COUNTER: AtomicU64 = AtomicU64::new(0);

struct Fixture(PathBuf);
impl Drop for Fixture {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn temp_dir(label: &str) -> Fixture {
    let nonce = SystemTime::now()
        .duration_since(SystemTime::UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let seq = COUNTER.fetch_add(1, Ordering::Relaxed);
    let p = std::env::temp_dir().join(format!(
        "memoria-50m-{label}-{}-{nonce}-{seq}",
        std::process::id()
    ));
    fs::create_dir(&p).unwrap();
    Fixture(p)
}

fn dir_size_bytes(path: &Path) -> u64 {
    if !path.exists() {
        return 0;
    }
    let mut total = 0u64;
    let mut stack = vec![path.to_path_buf()];
    while let Some(dir) = stack.pop() {
        if let Ok(entries) = fs::read_dir(&dir) {
            for entry in entries.flatten() {
                let p = entry.path();
                if let Ok(meta) = entry.metadata() {
                    if meta.is_dir() {
                        stack.push(p);
                    } else {
                        total += meta.len();
                    }
                }
            }
        }
    }
    total
}

fn percentile_us(sorted: &[f64], p: f64) -> f64 {
    if sorted.is_empty() {
        return 0.0;
    }
    let idx = ((sorted.len() as f64 * p).ceil() as usize)
        .saturating_sub(1)
        .min(sorted.len() - 1);
    (sorted[idx] * 100.0).round() / 100.0
}

const VOCAB: &[&str] = &[
    "alpha", "bravo", "charlie", "delta", "echo", "foxtrot", "golf", "hotel", "india", "juliet",
    "kilo", "lima", "mike", "november", "oscar", "papa", "quebec", "romeo", "sierra", "tango",
    "uniform", "victor", "whiskey", "xray", "yankee", "zulu", "cedar", "maple", "birch", "spruce",
    "granite", "basalt", "quartz", "obsidian", "harbor", "beacon", "compass", "rudder", "anchor",
    "lantern",
];

/// Populate `total_records` using sparse IDs (`id = 3 * ordinal + 3`) with sealed 4,096-record
/// archives + a bounded active tail, injecting deterministic rare-word, word+label AND, and
/// split-record needles into archive #0 (oldest) and the newest archive.
fn populate_store(store: &ScaleStore, total_records: u32) -> (u32, u32, u32, u32, u64) {
    let full_archives = (total_records as usize) / ARCHIVE_CAPACITY;
    let remainder = (total_records as usize) % ARCHIVE_CAPACITY;
    let mut stats = IoStats::default();
    let mut all_deltas: BTreeMap<usize, Vec<(u8, Vec<u8>, u32, u16)>> = BTreeMap::new();
    let mut raw_payload_bytes: u64 = 0;

    // Needle IDs (sparse: 3 * ordinal + 3):
    // - oldest_hit_id: ordinal 7 in archive 0 (has rare word "zephyroldest" + label 99)
    // - split_word_id: ordinal 10 in archive 0 (has word "splitneedle" + label 1)
    // - split_lbl_id:  ordinal 11 in archive 0 (has NO "splitneedle", HAS label 77)
    // - cross_c_id:    ordinal 5 in archive 0 (sealed C)
    // - cross_b_id:    ordinal 5 in archive 1 (sealed B)
    let oldest_hit_id: u32 = 3 * 7 + 3;
    let split_word_ord: usize = 10;
    let split_lbl_ord: usize = 11;
    let cross_c_id: u32 = 3 * 5 + 3;
    let cross_b_id: u32 = if full_archives > 1 {
        3 * (ARCHIVE_CAPACITY as u32 + 5) + 3
    } else {
        3 * 20 + 3
    };
    let newest_sealed_id: u32 = if full_archives > 0 {
        3 * ((full_archives * ARCHIVE_CAPACITY - 1) as u32) + 3
    } else {
        oldest_hit_id
    };

    for aid in 0..full_archives {
        let mut batch = Vec::with_capacity(ARCHIVE_CAPACITY);
        let base_ord = aid * ARCHIVE_CAPACITY;
        for j in 0..ARCHIVE_CAPACITY {
            let ord = base_ord + j;
            let id = (ord as u32) * 3 + 3;
            let (payload, labels) = if aid == 0 && j == 7 {
                (
                    "Oldest buried archive needle zephyroldest recorded in 2006 field ledger."
                        .to_string(),
                    vec![99],
                )
            } else if aid == 0 && j == split_word_ord {
                (
                    "Split-record test note containing splitneedle without target label."
                        .to_string(),
                    vec![1],
                )
            } else if aid == 0 && j == split_lbl_ord {
                (
                    "Split-record neighbor note carrying label seventyseven without keyword."
                        .to_string(),
                    vec![77],
                )
            } else if aid == full_archives - 1 && j == ARCHIVE_CAPACITY - 1 {
                (
                    "Newest sealed archive needle zephyrnewest recorded in 2026 ledger."
                        .to_string(),
                    vec![98],
                )
            } else {
                let w1 = VOCAB[ord % VOCAB.len()];
                let w2 = VOCAB[(ord / 7 + 3) % VOCAB.len()];
                let w3 = VOCAB[(ord / 31 + 11) % VOCAB.len()];
                let bucket_tag = ord % 500;
                (
                    format!("Synthetic record {id} {w1} {w2} {w3} cohort{bucket_tag:03} steady log entry."),
                    vec![(ord % 16 + 1) as u32],
                )
            };
            raw_payload_bytes += payload.len() as u64;
            batch.push(ScaleRecord {
                id,
                time_unix: 1_136_073_600 + (ord as u64) * 600,
                source_id: (ord % 12 + 1) as u32,
                labels,
                payload,
            });
        }
        let (_, deltas) = store
            .seal_archive_collect_deltas(aid as u32, &mut batch, &mut stats)
            .unwrap();
        for (b, items) in deltas {
            all_deltas.entry(b).or_default().extend(items);
        }
        // Flush routing deltas every 1,024 archives (~4.19M records) to keep working memory strictly bounded!
        if (aid + 1) % 1024 == 0 {
            let batch_deltas = std::mem::take(&mut all_deltas);
            store
                .apply_routing_deltas(batch_deltas, &mut stats)
                .unwrap();
        }
    }

    if !all_deltas.is_empty() {
        store.apply_routing_deltas(all_deltas, &mut stats).unwrap();
    }

    // Seed bounded active remainder
    let base_ord = full_archives * ARCHIVE_CAPACITY;
    for j in 0..remainder.max(1) {
        let ord = base_ord + j;
        let id = (ord as u32) * 3 + 3;
        let payload = if j == 0 {
            "Active unsealed note A citing archived B across decades.".to_string()
        } else {
            format!("Active tail record {id} recent note.")
        };
        raw_payload_bytes += payload.len() as u64;
        store
            .capture_one(ScaleRecord {
                id,
                time_unix: 1_797_800_000 + j as u64,
                source_id: 1,
                labels: vec![1],
                payload,
            })
            .unwrap();
    }

    (
        oldest_hit_id,
        newest_sealed_id,
        cross_b_id,
        cross_c_id,
        raw_payload_bytes,
    )
}

/// Fast deterministic CI test proving every #92/#93 architectural invariant.
#[test]
fn scale_engine_invariants_ci() {
    let fix = temp_dir("ci-invariants");
    let store = ScaleStore::open(&fix.0).unwrap();
    // 3 sealed archives (12,288 records) + 12 active records = 12,300 records
    let (oldest_id, newest_id, cross_b, cross_c, _) = populate_store(&store, 12_300);

    // 1. Exact-ID hit in oldest archive inflates EXACTLY 1 block and skips all other archives.
    let (hit, st_hit) = store.get_by_id(oldest_id).unwrap();
    assert!(hit.unwrap().payload.contains("zephyroldest"));
    assert_eq!(st_hit.blocks_inflated, 1);
    assert_eq!(st_hit.ledgers_opened, 1);
    assert_eq!(st_hit.archives_skipped, 2);

    // 2. Sparse miss inside archive 0's [min_id, max_id] range inflates ZERO blocks!
    let sparse_miss_id = oldest_id + 1; // IDs are multiples of 3, so +1 is guaranteed absent
    let (miss, st_miss) = store.get_by_id(sparse_miss_id).unwrap();
    assert!(miss.is_none());
    assert_eq!(st_miss.ledgers_opened, 1);
    assert_eq!(st_miss.blocks_inflated, 0);

    // 3. Rare word lookup opens 1/256 routing shard, 1 ledger, 1 block, skips 2 archives!
    let (rare_hits, st_rare) = store
        .search_routed(&["zephyroldest"], Some(99), 10)
        .unwrap();
    assert_eq!(rare_hits.len(), 1);
    assert_eq!(rare_hits[0].id, oldest_id);
    assert_eq!(st_rare.routing_shards_opened, 2); // 1 word shard + 1 label shard
    assert_eq!(st_rare.ledgers_opened, 1);
    assert_eq!(st_rare.blocks_inflated, 1);
    assert_eq!(st_rare.archives_skipped, 2);

    // 4. Same-record word+label AND rejects split-record match inside archive 0 with ZERO blocks inflated!
    let (split_hits, st_split) = store.search_routed(&["splitneedle"], Some(77), 10).unwrap();
    assert!(split_hits.is_empty());
    assert_eq!(st_split.ledgers_opened, 1);
    assert_eq!(st_split.blocks_inflated, 0);

    // 5. Rebuild shared term routing purely from local ledgers with ZERO compressed payload reads!
    let st_rebuild = store.rebuild_routing_from_ledgers().unwrap();
    assert_eq!(st_rebuild.ledgers_opened, 3);
    assert_eq!(st_rebuild.blocks_inflated, 0);
    assert_eq!(st_rebuild.payloads_decoded, 0);
    let (after_rebuild, _) = store
        .search_routed(&["zephyrnewest"], Some(98), 10)
        .unwrap();
    assert_eq!(after_rebuild.len(), 1);
    assert_eq!(after_rebuild[0].id, newest_id);

    // 6. Live relationships after sealing: active A -> sealed B -> sealed C + cycle C -> A + removal!
    let dir_before = store.load_id_directory(&mut IoStats::default()).unwrap();
    let active_a = 3 * (3 * ARCHIVE_CAPACITY as u32) + 3;
    let st_e1 = store
        .upsert_edge(EdgeRecord {
            src: active_a,
            dst: cross_b,
            kind: "cites".into(),
            version: 1,
            active: true,
        })
        .unwrap();
    let _ = store
        .upsert_edge(EdgeRecord {
            src: cross_b,
            dst: cross_c,
            kind: "depends_on".into(),
            version: 1,
            active: true,
        })
        .unwrap();
    // Archive directory & payload hashes MUST remain byte-for-byte unchanged!
    let dir_after = store.load_id_directory(&mut IoStats::default()).unwrap();
    assert_eq!(dir_before, dir_after);
    assert_eq!(st_e1.blocks_inflated, 0);

    // Forward 2-hop traversal from active A reaches B and C with ZERO payload reads!
    let (fwd, st_fwd) = store.traverse_ids(active_a, 2, false).unwrap();
    assert_eq!(fwd, vec![cross_c, cross_b, active_a]);
    assert_eq!(st_fwd.blocks_inflated, 0);
    assert_eq!(st_fwd.payloads_decoded, 0);

    // Reverse backlink traversal from sealed C reaches B and active A with ZERO payload reads!
    let (rev, st_rev) = store.traverse_ids(cross_c, 2, true).unwrap();
    assert_eq!(rev, vec![cross_c, cross_b, active_a]);
    assert_eq!(st_rev.blocks_inflated, 0);

    // Add cycle C -> A and verify cycle-safe traversal terminates cleanly
    store
        .upsert_edge(EdgeRecord {
            src: cross_c,
            dst: active_a,
            kind: "closes_loop".into(),
            version: 1,
            active: true,
        })
        .unwrap();
    let (cyc, _) = store.traverse_ids(active_a, 3, true).unwrap();
    assert_eq!(cyc, vec![cross_c, cross_b, active_a]);

    // Remove edge B -> C (`active: false`) and verify C is no longer reachable from B forward
    store
        .upsert_edge(EdgeRecord {
            src: cross_b,
            dst: cross_c,
            kind: "depends_on".into(),
            version: 2,
            active: false,
        })
        .unwrap();
    let (after_rm, _) = store.traverse_ids(cross_b, 1, false).unwrap();
    assert_eq!(after_rm, vec![cross_b]);
}

/// Opt-in progressive scaling-curve qualification across checkpoints (50K -> 500K -> 1M -> 5M -> 50M).
#[test]
#[ignore]
fn benchmark_progressive_scaling_50k_to_50m() {
    let raw_scales = std::env::var("MEMORIA_SCALE_CHECKPOINTS")
        .unwrap_or_else(|_| "50000,500000,1000000".to_string());
    let scales: Vec<u32> = raw_scales
        .split(',')
        .filter_map(|s| s.trim().parse::<u32>().ok())
        .collect();

    let mut checkpoints = Vec::new();
    for &n in &scales {
        let fix = temp_dir(&format!("scale-{n}"));
        let store_root = fix.0.join("note-data");
        let store = ScaleStore::open(&store_root).unwrap();

        let t_build = Instant::now();
        let (oldest_id, newest_id, cross_b, cross_c, raw_payload_bytes) = populate_store(&store, n);
        let build_secs = t_build.elapsed().as_secs_f64();

        // Commit into a real Git repo (only for <= 1M in CI/fast pass unless requested) to measure real .git/objects growth
        let measure_git =
            n <= 1_000_000 || std::env::var("MEMORIA_SCALE_GIT_LARGE").ok().as_deref() == Some("1");
        let (git_commit_secs, git_objects_bytes) = if measure_git {
            let tg = Instant::now();
            let run_git = |args: &[&str]| {
                let s = Command::new("git")
                    .current_dir(&fix.0)
                    .args(args)
                    .env("GIT_CONFIG_NOSYSTEM", "1")
                    .env("GIT_CONFIG_GLOBAL", "/dev/null")
                    .env("GIT_AUTHOR_NAME", "ScaleBench")
                    .env("GIT_AUTHOR_EMAIL", "scale@example.invalid")
                    .env("GIT_COMMITTER_NAME", "ScaleBench")
                    .env("GIT_COMMITTER_EMAIL", "scale@example.invalid")
                    .output()
                    .unwrap();
                assert!(s.status.success(), "git {args:?} failed");
            };
            run_git(&["init", "-q", "-b", "main"]);
            run_git(&["add", "note-data"]);
            run_git(&["commit", "-qm", "scale checkpoint"]);
            run_git(&["gc", "-q"]);
            (
                tg.elapsed().as_secs_f64(),
                dir_size_bytes(&fix.0.join(".git/objects")),
            )
        } else {
            (0.0, 0)
        };

        // 1. Exact-ID hit latency (100 samples spanning oldest, middle, newest archives)
        let mut hit_us = Vec::with_capacity(100);
        let mut hit_blocks = 0usize;
        let mut hit_skipped = 0usize;
        for i in 0..100u32 {
            let target = if i == 0 {
                oldest_id
            } else if i == 1 {
                newest_id
            } else {
                let ord = ((i as u64) * (n as u64 / 101)) as u32;
                ord * 3 + 3
            };
            let t0 = Instant::now();
            let (rec, st) = store.get_by_id(target).unwrap();
            hit_us.push(t0.elapsed().as_secs_f64() * 1_000_000.0);
            assert!(rec.is_some());
            if i == 0 {
                hit_blocks = st.blocks_inflated;
                hit_skipped = st.archives_skipped;
            }
        }
        hit_us.sort_by(|a, b| a.total_cmp(b));

        // 2. Sparse-ID miss latency (100 samples, MUST inflate 0 blocks!)
        let mut miss_us = Vec::with_capacity(100);
        let mut miss_blocks_total = 0usize;
        for i in 0..100u32 {
            let target = ((i as u64) * (n as u64 / 101)) as u32 * 3 + 4;
            let t0 = Instant::now();
            let (rec, st) = store.get_by_id(target).unwrap();
            miss_us.push(t0.elapsed().as_secs_f64() * 1_000_000.0);
            assert!(rec.is_none());
            miss_blocks_total += st.blocks_inflated;
        }
        assert_eq!(miss_blocks_total, 0);
        miss_us.sort_by(|a, b| a.total_cmp(b));

        // 3. Rare-word + label routed lookup (20 warm iterations)
        let mut rare_us = Vec::with_capacity(20);
        let mut rare_st = IoStats::default();
        for i in 0..20 {
            let t0 = Instant::now();
            let (hits, st) = store
                .search_routed(&["zephyroldest"], Some(99), 10)
                .unwrap();
            rare_us.push(t0.elapsed().as_secs_f64() * 1_000_000.0);
            assert_eq!(hits.len(), 1);
            assert_eq!(hits[0].id, oldest_id);
            if i == 0 {
                rare_st = st;
            }
        }
        rare_us.sort_by(|a, b| a.total_cmp(b));

        // 4. Split-record AND rejection (0 blocks inflated)
        let t_split = Instant::now();
        let (split_hits, split_st) = store.search_routed(&["splitneedle"], Some(77), 10).unwrap();
        let split_us = t_split.elapsed().as_secs_f64() * 1_000_000.0;
        assert!(split_hits.is_empty());
        assert_eq!(split_st.blocks_inflated, 0);

        // 5. Independent relationship upsert + 2-hop traversal (0 payload reads)
        let active_a = (((n as usize) / ARCHIVE_CAPACITY) * ARCHIVE_CAPACITY) as u32 * 3 + 3;
        let t_edge = Instant::now();
        let st_edge = store
            .upsert_edge(EdgeRecord {
                src: active_a,
                dst: cross_b,
                kind: "cites".into(),
                version: 1,
                active: true,
            })
            .unwrap();
        let edge_us = t_edge.elapsed().as_secs_f64() * 1_000_000.0;
        store
            .upsert_edge(EdgeRecord {
                src: cross_b,
                dst: cross_c,
                kind: "cites".into(),
                version: 1,
                active: true,
            })
            .unwrap();
        let t_trav = Instant::now();
        let (trav_ids, st_trav) = store.traverse_ids(cross_c, 2, true).unwrap();
        let trav_us = t_trav.elapsed().as_secs_f64() * 1_000_000.0;
        assert_eq!(trav_ids.len(), 3);
        assert_eq!(st_trav.blocks_inflated, 0);

        // 6. Single-note durable capture into bounded active window (25 captures)
        let mut cap_us = Vec::with_capacity(25);
        let mut cap_bytes_written = 0u64;
        for k in 0..25u32 {
            let t0 = Instant::now();
            let (_, st_c) = store
                .capture_one(ScaleRecord {
                    id: n * 3 + 1000 + k * 3,
                    time_unix: 1_797_810_000 + k as u64,
                    source_id: 1,
                    labels: vec![1],
                    payload: format!("Incremental capture {k} at scale {n}."),
                })
                .unwrap();
            cap_us.push(t0.elapsed().as_secs_f64() * 1_000_000.0);
            cap_bytes_written = st_c.bytes_written;
        }
        cap_us.sort_by(|a, b| a.total_cmp(b));

        let archives_bytes = dir_size_bytes(&store_root.join("archives"));
        let routing_bytes = dir_size_bytes(&store_root.join("routing"));
        let active_bytes = dir_size_bytes(&store_root.join("active"));
        let edges_bytes = dir_size_bytes(&store_root.join("edges"));
        let id_dir_bytes = fs::metadata(store_root.join("routing/id_directory.bin"))
            .map(|m| m.len())
            .unwrap_or(0);

        checkpoints.push(json!({
            "records": n,
            "sealed_archives": (n as usize) / ARCHIVE_CAPACITY,
            "build_secs": (build_secs * 100.0).round() / 100.0,
            "git_commit_gc_secs": (git_commit_secs * 100.0).round() / 100.0,
            "storage_bytes": {
                "raw_payload": raw_payload_bytes,
                "archives_and_ledgers": archives_bytes,
                "routing_total": routing_bytes,
                "id_directory": id_dir_bytes,
                "active_segment": active_bytes,
                "edges_shards": edges_bytes,
                "git_objects_packed": git_objects_bytes
            },
            "exact_id_hit_us": {
                "p50": percentile_us(&hit_us, 0.50),
                "p95": percentile_us(&hit_us, 0.95),
                "p99": percentile_us(&hit_us, 0.99),
                "blocks_inflated": hit_blocks,
                "archives_skipped": hit_skipped
            },
            "sparse_id_miss_us": {
                "p50": percentile_us(&miss_us, 0.50),
                "p95": percentile_us(&miss_us, 0.95),
                "blocks_inflated": 0
            },
            "rare_word_and_label_us": {
                "p50": percentile_us(&rare_us, 0.50),
                "p95": percentile_us(&rare_us, 0.95),
                "routing_shards_opened": rare_st.routing_shards_opened,
                "ledgers_opened": rare_st.ledgers_opened,
                "blocks_inflated": rare_st.blocks_inflated,
                "archives_skipped": rare_st.archives_skipped
            },
            "split_record_and_reject": {
                "latency_us": (split_us * 100.0).round() / 100.0,
                "blocks_inflated": split_st.blocks_inflated
            },
            "relationship_index": {
                "edge_upsert_us": (edge_us * 100.0).round() / 100.0,
                "edge_bytes_written": st_edge.bytes_written,
                "traverse_2hop_backlinks_us": (trav_us * 100.0).round() / 100.0,
                "traverse_adj_shards_opened": st_trav.adjacency_shards_opened,
                "traverse_blocks_inflated": st_trav.blocks_inflated
            },
            "single_note_capture_us": {
                "p50": percentile_us(&cap_us, 0.50),
                "p95": percentile_us(&cap_us, 0.95),
                "bytes_written_last": cap_bytes_written
            }
        }));
    }

    let report: Value = json!({
        "schema_version": "memoria.scale.50m.v1",
        "format": "memoria.scale.v1",
        "block_size": 256,
        "archive_capacity": ARCHIVE_CAPACITY,
        "routing_shards": 256,
        "adjacency_shards": 4096,
        "checkpoints": checkpoints
    });
    let serialized = serde_json::to_string_pretty(&report).unwrap();
    if let Ok(out) = std::env::var("MEMORIA_SCALE_OUT") {
        if !out.trim().is_empty() {
            fs::write(&out, &serialized).unwrap();
        }
    }
    println!("{serialized}");
}
