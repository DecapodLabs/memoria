//! Unified #92 / #93 / #99 progressive qualification & scaling-curve suite.
//!
//! Routine / CI qualification target: **100,000 (`100k`) records** (`MEMORIA_SCALE_CHECKPOINTS`
//! default `"100000"`). Theoretical upper-limit scale checkpoints (`500K -> 1M -> 5M -> 50M`)
//! are retained intact in this suite and disabled by default via `#[ignore]` so routine builds
//! and CI stay fast and disk-safe.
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
//!   (default checkpoint `100000`; pass `MEMORIA_SCALE_CHECKPOINTS="50000000"` for the
//!   theoretical 50M upper-limit run) measuring real scaling curves, read/write amplification,
//!   Git object growth, and retrieval quality.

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
                metadata_bits: 0,
        metadata_present: 0,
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
                metadata_bits: 0,
        metadata_present: 0,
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
            source_revision: "rev-ci-1".into(),
            asserted_by: "owner".into(),
            evidence_ref: "note:active_a".into(),
        })
        .unwrap();
    let _ = store
        .upsert_edge(EdgeRecord {
            src: cross_b,
            dst: cross_c,
            kind: "depends_on".into(),
            version: 1,
            active: true,
            source_revision: "rev-ci-1".into(),
            asserted_by: "owner".into(),
            evidence_ref: "note:cross_b".into(),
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
            source_revision: "rev-ci-2".into(),
            asserted_by: "owner".into(),
            evidence_ref: "note:cross_c".into(),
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
            source_revision: "rev-ci-3".into(),
            asserted_by: "owner".into(),
            evidence_ref: "note:cross_b".into(),
        })
        .unwrap();
    let (after_rm, _) = store.traverse_ids(cross_b, 1, false).unwrap();
    assert_eq!(after_rm, vec![cross_b]);
}

/// #100–#103 at-scale qualification on `ScaleStore` (#92/#93):
/// Seeds 10,000+ notes (including 1,000 decisions and 100 assumptions across active & sealed
/// archives), verifying:
/// - Exact 1.000 precision & 1.000 recall on explicit dependency paths (`depends_on`,
///   `derived_from`, `supported_by`, `verified_by`) with 0 false positives from informational
///   citations (`informed_by`, `cites`) or `contradicts`/`supersedes`
/// - `partial_coverage` flag under bounded hop/result limits and `auto_invalidated == false`
/// - ZERO compressed archive payload reads (`blocks_inflated == 0`) during reverse-dependency lookup
/// - 256-byte datagram contract enforcement (>240 payload bytes rejected)
/// - Historical revision tracing (#100) across active -> sealed -> edit -> revert back to identical bytes.
#[test]
fn scale_history_dependencies_and_provenance_qualification_10k() {
    let fix = temp_dir("dep-10k");
    let store = ScaleStore::open(&fix.0).unwrap();
    // Seed 10,000 notes (2 sealed archives = 8,192 + 1,808 active notes)
    populate_store(&store, 10_000);

    // 1. 256-byte datagram contract enforced strictly on capture (>240 payload bytes fails closed)
    let oversize = store.capture_one(ScaleRecord {
        id: 999_999,
        time_unix: 1_797_800_000,
        source_id: 1,
        labels: vec![1],
        payload: "x".repeat(241),
        metadata_bits: 0,
        metadata_present: 0,
    });
    assert!(oversize.is_err());

    // 2. Wire 100 assumptions (sealed archive 0: IDs 3*i+3 for i in 0..100) to 1,000 decisions
    //    (spanning sealed archive 1 + active window):
    //    - Each assumption i has 5 explicit direct dependents (`depends_on`, `derived_from`,
    //      `supported_by`, `verified_by`, plus a 2-hop transitive dependent) -> 500 explicit paths
    //    - Plus 5 informational citations (`informed_by`, `cites`) and 1 `contradicts` edge
    //      that MUST NEVER trigger reverse-dependency reconsideration!
    let mut expected_for_a0 = std::collections::BTreeSet::new();
    for i in 0..100u32 {
        let assumption_id = 3 * i + 3; // in sealed archive 0
        for d in 0..4u32 {
            let dec_id = 3 * (5000 + i * 10 + d) + 3; // sealed archive 1 & active window
            let kind = match d {
                0 => "depends_on",
                1 => "derived_from",
                2 => "supported_by",
                _ => "verified_by",
            };
            store
                .upsert_edge(EdgeRecord {
                    src: dec_id,
                    dst: assumption_id,
                    kind: kind.into(),
                    version: 1,
                    active: true,
                    source_revision: format!("commit-a{i}"),
                    asserted_by: "architect".into(),
                    evidence_ref: format!("adr-{i}-{d}"),
                })
                .unwrap();
            if i == 0 {
                expected_for_a0.insert(dec_id);
            }
        }
        // 2-hop transitive decision depending on direct decision d=0
        let hop1_dec = 3 * (5000 + i * 10) + 3;
        let hop2_dec = 3 * (5000 + i * 10 + 4) + 3;
        store
            .upsert_edge(EdgeRecord {
                src: hop2_dec,
                dst: hop1_dec,
                kind: "depends_on".into(),
                version: 1,
                active: true,
                source_revision: format!("commit-a{i}-hop2"),
                asserted_by: "architect".into(),
                evidence_ref: format!("adr-{i}-hop2"),
            })
            .unwrap();
        if i == 0 {
            expected_for_a0.insert(hop2_dec);
        }

        // Negative controls: 5 informational citations + 1 truth relation (MUST NOT appear!)
        for c in 5..10u32 {
            let cite_id = 3 * (5000 + i * 10 + c) + 3;
            let kind = if c % 2 == 0 { "informed_by" } else { "cites" };
            store
                .upsert_edge(EdgeRecord {
                    src: cite_id,
                    dst: assumption_id,
                    kind: kind.into(),
                    version: 1,
                    active: true,
                    source_revision: "commit-cite".into(),
                    asserted_by: "reader".into(),
                    evidence_ref: "reading-note".into(),
                })
                .unwrap();
        }
        store
            .upsert_edge(EdgeRecord {
                src: 3 * (6500 + i) + 3,
                dst: assumption_id,
                kind: "contradicts".into(),
                version: 1,
                active: true,
                source_revision: "commit-dispute".into(),
                asserted_by: "reviewer".into(),
                evidence_ref: "dispute-note".into(),
            })
            .unwrap();
    }

    // 3. Query reverse dependencies of sealed assumption 0 (ID = 3) with max_hops = 2:
    let (rep, st) = store.reverse_dependencies(3, 2, 100).unwrap();
    let got: std::collections::BTreeSet<u32> =
        rep.candidates.iter().map(|c| c.decision_id).collect();
    assert_eq!(
        got, expected_for_a0,
        "exact 1.000 precision & recall required"
    );
    assert!(!rep.partial_coverage);
    assert!(!rep.auto_invalidated);
    assert_eq!(
        st.blocks_inflated, 0,
        "reverse dependency lookup must read 0 archive payloads"
    );
    assert_eq!(st.payloads_decoded, 0);
    assert!(rep
        .candidates
        .iter()
        .all(|c| c.asserted_by == "architect" && !c.evidence_ref.is_empty()));

    // 4. Verify `partial_coverage` triggers cleanly when max_hops=1 cuts off the 2-hop dependent!
    let (bounded_rep, _) = store.reverse_dependencies(3, 1, 100).unwrap();
    assert_eq!(bounded_rep.candidates.len(), 4);
    assert!(bounded_rep.partial_coverage);

    // 5. Historical revision tracing (#100): active -> sealed -> modified -> reverted to identical bytes!
    let r1 = temp_dir("hist-r1");
    let r2 = temp_dir("hist-r2");
    let r3 = temp_dir("hist-r3");
    let s1 = ScaleStore::open(&r1.0).unwrap();
    let s2 = ScaleStore::open(&r2.0).unwrap();
    let s3 = ScaleStore::open(&r3.0).unwrap();

    s1.capture_one(ScaleRecord {
        id: 42,
        time_unix: 1000,
        source_id: 1,
        labels: vec![1],
        payload: "Original assumption v1.".into(),
        metadata_bits: 0,
        metadata_present: 0,
    })
    .unwrap();
    // Revision 2: sealed in archive 0 with updated payload
    let mut batch2 = vec![ScaleRecord {
        id: 42,
        time_unix: 2000,
        source_id: 1,
        labels: vec![1],
        payload: "Revised assumption v2.".into(),
        metadata_bits: 0,
        metadata_present: 0,
    }];
    s2.seal_archive(0, &mut batch2, &mut IoStats::default())
        .unwrap();
    // Revision 3: reverted back to exact original bytes in active tier!
    s3.capture_one(ScaleRecord {
        id: 42,
        time_unix: 3000,
        source_id: 1,
        labels: vec![1],
        payload: "Original assumption v1.".into(),
        metadata_bits: 0,
        metadata_present: 0,
    })
    .unwrap();

    let trace =
        ScaleStore::trace_revisions(&[("rev1", &s1), ("rev2", &s2), ("rev3", &s3)], 42).unwrap();
    assert_eq!(trace.len(), 3);
    assert_eq!(trace[0].storage_tier, "active");
    assert!(!trace[0].reverted_to_prior_bytes);
    assert_eq!(trace[1].storage_tier, "sealed_archive");
    assert_ne!(trace[1].content_sha256, trace[0].content_sha256);
    assert_eq!(trace[2].storage_tier, "active");
    assert_eq!(trace[2].content_sha256, trace[0].content_sha256);
    assert!(trace[2].reverted_to_prior_bytes);
}

/// Opt-in progressive scaling-curve qualification (routine target: `100000`; theoretical
/// upper-limit checkpoints up to `50000000` opt-in via `MEMORIA_SCALE_CHECKPOINTS`).
#[test]
#[ignore = "theoretical 50M upper-limit benchmark — opt-in only"]
fn benchmark_progressive_scaling_50k_to_50m() {
    let raw_scales = std::env::var("MEMORIA_SCALE_CHECKPOINTS")
        .unwrap_or_else(|_| "100000".to_string());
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

        // Commit into a real Git repo for routine <=100k checkpoints (and larger scales only when
        // explicitly opted in via `MEMORIA_SCALE_GIT_LARGE=1`) to measure real .git/objects growth.
        let measure_git =
            n <= 100_000 || std::env::var("MEMORIA_SCALE_GIT_LARGE").ok().as_deref() == Some("1");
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
            let repo_root = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
            if repo_root.join(".gitattributes").exists() {
                fs::copy(
                    repo_root.join(".gitattributes"),
                    fix.0.join(".gitattributes"),
                )
                .unwrap();
            }
            run_git(&["init", "-q", "-b", "main"]);
            run_git(&["config", "gc.auto", "0"]);
            run_git(&["config", "maintenance.auto", "false"]);
            run_git(&["add", "."]);
            run_git(&["commit", "-qm", "scale checkpoint"]);
            run_git(&["gc", "--prune=now", "-q"]);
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
                source_revision: "scale-rev-1".into(),
                asserted_by: "bench".into(),
                evidence_ref: "ref:a".into(),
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
                source_revision: "scale-rev-1".into(),
                asserted_by: "bench".into(),
                evidence_ref: "ref:b".into(),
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
                    metadata_bits: 0,
                    metadata_present: 0,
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
