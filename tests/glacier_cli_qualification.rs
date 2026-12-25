use memoria::scale_store::{EdgeRecord, IoStats, ScaleRecord, ScaleStore, ARCHIVE_CAPACITY};
use serde_json::{json, Value};
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io::{Read, Write};
use std::net::TcpStream;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::Arc;
use std::time::{Duration, Instant};

fn bin() -> &'static str {
    env!("CARGO_BIN_EXE_memoria")
}

fn temp_dir(name: &str) -> PathBuf {
    let ts = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let dir = std::env::temp_dir().join(format!(
        "memoria-glacier-cli-{name}-{}-{ts}",
        std::process::id()
    ));
    fs::create_dir_all(&dir).unwrap();
    dir
}

fn run_git(dir: &Path, args: &[&str]) -> String {
    let out = Command::new("git")
        .args(args)
        .current_dir(dir)
        .env("GIT_AUTHOR_NAME", "Memoria Test")
        .env("GIT_AUTHOR_EMAIL", "test@memoria.local")
        .env("GIT_COMMITTER_NAME", "Memoria Test")
        .env("GIT_COMMITTER_EMAIL", "test@memoria.local")
        .output()
        .expect("git spawn");
    assert!(
        out.status.success(),
        "git {:?} failed in {}:\nstdout: {}\nstderr: {}",
        args,
        dir.display(),
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8_lossy(&out.stdout).trim().to_string()
}

mod common;

fn run_cli(dir: &Path, args: &[&str], stdin_data: Option<&str>) -> Value {
    let mut cmd = Command::new(bin());
    cmd.args(args)
        .current_dir(dir)
        .env("GIT_AUTHOR_NAME", "Memoria Test")
        .env("GIT_AUTHOR_EMAIL", "test@memoria.local")
        .env("GIT_COMMITTER_NAME", "Memoria Test")
        .env("GIT_COMMITTER_EMAIL", "test@memoria.local")
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    if stdin_data.is_some() {
        cmd.stdin(Stdio::piped());
    } else {
        cmd.stdin(Stdio::null());
    }
    let mut child = cmd.spawn().expect("memoria spawn");
    if let Some(input) = stdin_data {
        let upgraded = common::upgrade_write_fixture_str(args, input);
        child
            .stdin
            .as_mut()
            .unwrap()
            .write_all(upgraded.as_bytes())
            .unwrap();
    }
    let out = child.wait_with_output().expect("memoria wait");
    assert!(
        out.status.success(),
        "memoria {:?} failed:\nstdout: {}\nstderr: {}",
        args,
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    serde_json::from_slice(&out.stdout).unwrap_or_else(|e| {
        panic!(
            "invalid json from memoria {:?}: {e}\nraw: {}",
            args,
            String::from_utf8_lossy(&out.stdout)
        )
    })
}

fn run_cli_expect_err(dir: &Path, args: &[&str], stdin_data: Option<&str>) -> String {
    let mut cmd = Command::new(bin());
    cmd.args(args)
        .current_dir(dir)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    if stdin_data.is_some() {
        cmd.stdin(Stdio::piped());
    } else {
        cmd.stdin(Stdio::null());
    }
    let mut child = cmd.spawn().expect("memoria spawn");
    if let Some(input) = stdin_data {
        child
            .stdin
            .as_mut()
            .unwrap()
            .write_all(input.as_bytes())
            .unwrap();
    }
    let out = child.wait_with_output().expect("memoria wait");
    assert!(
        !out.status.success(),
        "expected failure for memoria {:?}, but succeeded: {}",
        args,
        String::from_utf8_lossy(&out.stdout)
    );
    format!(
        "{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    )
}

fn init_v2_repo_with_origin(root: &Path) -> (PathBuf, PathBuf) {
    let origin = root.join("origin.git");
    let dev_a = root.join("device_a");
    fs::create_dir_all(&origin).unwrap();
    fs::create_dir_all(&dev_a).unwrap();
    run_git(&origin, &["init", "--bare", "-b", "main"]);
    run_git(&dev_a, &["init", "-b", "main"]);
    run_git(&dev_a, &["config", "user.name", "Memoria Test"]);
    run_git(&dev_a, &["config", "user.email", "test@memoria.local"]);
    run_git(
        &dev_a,
        &["remote", "add", "origin", origin.to_str().unwrap()],
    );
    run_git(&dev_a, &["config", "memoria.remote", "origin"]);
    run_git(&dev_a, &["config", "memoria.autoMerge", "true"]);
    run_git(&dev_a, &["config", "memoria.autoPush", "true"]);
    fs::write(dev_a.join("README.md"), "# Private Memoria Test\n").unwrap();
    run_git(&dev_a, &["add", "."]);
    run_git(&dev_a, &["commit", "-m", "initial commit"]);
    run_git(&dev_a, &["push", "-u", "origin", "main"]);
    (origin, dev_a)
}

fn bulk_ingest_store(store: &ScaleStore, mut records: Vec<ScaleRecord>, edges: &[EdgeRecord]) {
    let mut stats = IoStats::default();
    let mut routing_deltas: BTreeMap<usize, Vec<(u8, Vec<u8>, u32, u16)>> = BTreeMap::new();
    let mut archive_id = 0u32;
    let mut idx = 0usize;
    while idx + ARCHIVE_CAPACITY <= records.len() {
        let (_entry, deltas) = store
            .seal_archive_collect_deltas(
                archive_id,
                &mut records[idx..idx + ARCHIVE_CAPACITY],
                &mut stats,
            )
            .unwrap();
        for (bucket, items) in deltas {
            routing_deltas.entry(bucket).or_default().extend(items);
        }
        archive_id += 1;
        idx += ARCHIVE_CAPACITY;
    }
    if idx < records.len() {
        let tail = &records[idx..];
        if tail.len() > 1 {
            let active_dir = store.root.join("active");
            fs::create_dir_all(&active_dir).unwrap();
            fs::write(
                active_dir.join("segment.bin"),
                encode_active_segment_fixture(&tail[..tail.len() - 1]),
            )
            .unwrap();
        }
        store.capture_one(tail[tail.len() - 1].clone()).unwrap();
    }
    if !routing_deltas.is_empty() {
        store
            .apply_routing_deltas(routing_deltas, &mut stats)
            .unwrap();
    }
    for e in edges {
        store.upsert_edge(e.clone()).unwrap();
    }
}

fn store_total_records(store: &ScaleStore) -> usize {
    let mut stats = IoStats::default();
    let dir = store.load_id_directory(&mut stats).unwrap();
    let active = store.load_active(&mut stats).unwrap();
    dir.iter().map(|e| e.count as usize).sum::<usize>() + active.len()
}

#[test]
fn glacier_cli_transparent_migration_capture_rollover_rank_lookup_sync_clone_gc() {
    let root = temp_dir("journey");
    let (origin, dev_a) = init_v2_repo_with_origin(&root);

    let head0 = run_git(&dev_a, &["rev-parse", "HEAD"]);
    // 1. Seed a classic v2 repository with notes, labels, and a dependency edge.
    let cap_v2 = run_cli(
        &dev_a,
        &["capture"],
        Some(
            &json!({
                "version": 2,
                "base": head0,
                "branch": "seed-v2",
                "sources": {"1": "Security architecture review"},
                "times": {"1": "2026-12-01"},
                "labels": {"1": "architecture", "2": "security"},
                "nodes": [
                    {
                        "id": 10,
                        "payload": "Assumption A1: TLS 1.3 required for all internal RPC",
                        "source": 1,
                        "time": 1,
                        "metadata": {},
                        "context": {"provenance": "review", "labels": [1, 2], "edges": []}
                    },
                    {
                        "id": 11,
                        "payload": "Decision D1: Enforce mutual TLS on gateway based on A1",
                        "source": 1,
                        "time": 1,
                        "metadata": {},
                        "context": {
                            "provenance": "review",
                            "labels": [2],
                            "edges": [{"kind": "depends_on", "target": 10}]
                        }
                    }
                ]
            })
            .to_string(),
        ),
    );
    let v2_branch = cap_v2["branch"].as_str().unwrap().to_string();
    run_git(&dev_a, &["merge", "--ff-only", &v2_branch]);
    run_git(&dev_a, &["update-ref", "-d", &v2_branch]);
    let rev_v2 = run_git(&dev_a, &["rev-parse", "HEAD"]);

    let st_v2 = run_cli(&dev_a, &["status", "HEAD"], None);
    assert_eq!(st_v2["nodes"], 2);

    // 2. Migrate v2 -> Glacier transparently via CLI.
    let mig = run_cli(&dev_a, &["migrate-glacier", "HEAD", "to-glacier"], None);
    assert_eq!(mig["storage_format"], "memoria.scale.v1");
    assert_eq!(mig["records_migrated"], 2);
    let mig_branch = mig["branch"].as_str().unwrap().to_string();
    run_git(&dev_a, &["merge", "--ff-only", &mig_branch]);
    run_git(&dev_a, &["update-ref", "-d", &mig_branch]);
    let rev_glacier_1 = run_git(&dev_a, &["rev-parse", "HEAD"]);

    // 3. Verify transparent CLI commands on Glacier repo: status, get, lookup, rank, scale-deps.
    let st_g = run_cli(&dev_a, &["status", "HEAD"], None);
    assert_eq!(st_g["storage_format"], "memoria.scale.v1");
    assert_eq!(st_g["nodes"], 2);
    assert_eq!(st_g["sealed_archives"], 0);

    let got10 = run_cli(&dev_a, &["get", "HEAD", "10"], None);
    assert_eq!(got10["storage_format"], "memoria.scale.v1");
    assert_eq!(got10["found"], true);
    assert!(got10["node"]["payload"]
        .as_str()
        .unwrap()
        .contains("Assumption A1: TLS 1.3"));

    let lk = run_cli(&dev_a, &["lookup", "HEAD", "security", "1"], None);
    assert_eq!(lk["storage_format"], "memoria.scale.v1");
    assert!(lk["nodes"].as_array().unwrap().len() >= 2);

    let rk = run_cli(
        &dev_a,
        &["rank"],
        Some(&json!({"revision": "HEAD", "query": "mutual TLS gateway", "limit": 5}).to_string()),
    );
    assert_eq!(rk["storage_format"], "memoria.scale.v1");
    assert_eq!(rk["hits"][0]["id"], 11);

    let deps = run_cli(&dev_a, &["scale-deps", "HEAD", "10", "2", "50"], None);
    assert_eq!(deps["report"]["candidates"].as_array().unwrap().len(), 1);
    assert_eq!(deps["report"]["candidates"][0]["decision_id"], 11);
    assert_eq!(deps["io_stats"]["blocks_inflated"], 0);

    // 4. Enforce 256-byte datagram limit on Glacier capture (must fail closed on >240B payload).
    let oversized = "x".repeat(245);
    let err_msg = run_cli_expect_err(
        &dev_a,
        &["capture"],
        Some(
            &json!({
                "version": 2,
                "base": rev_glacier_1,
                "branch": "too-big",
                "nodes": [{
                    "id": 99,
                    "payload": oversized,
                    "source": 1,
                    "time": 1,
                    "metadata": {},
                    "context": {"provenance": "test", "labels": [2], "edges": []}
                }]
            })
            .to_string(),
        ),
    );
    assert!(
        err_msg.contains("240") || err_msg.contains("datagram") || err_msg.contains("exceeds"),
        "expected datagram bound error, got: {err_msg}"
    );

    // 5. Trigger automatic 4,096-record archive rollover via ordinary `memoria capture`!
    let mut bulk_nodes = Vec::with_capacity(4100);
    for i in 0..4100u32 {
        let id = 100 + i;
        let payload = if i == 4098 {
            "Active needle zebra_quartz after rollover".to_string()
        } else if i == 10 {
            "Archived needle cobalt_obsidian inside sealed block".to_string()
        } else {
            format!("Bulk telemetry entry #{id} for rollover verification")
        };
        bulk_nodes.push(json!({
            "id": id,
            "payload": payload,
            "source": 1,
            "time": 1,
            "metadata": {},
            "context": {"provenance": "bulk", "labels": [1], "edges": []}
        }));
    }
    let cap_bulk = run_cli(
        &dev_a,
        &["capture"],
        Some(
            &json!({
                "version": 2,
                "base": rev_glacier_1,
                "branch": "rollover-batch",
                "nodes": bulk_nodes
            })
            .to_string(),
        ),
    );
    assert_eq!(cap_bulk["storage_format"], "memoria.scale.v1");
    assert_eq!(cap_bulk["rolled_over"], true);

    // 6. Test `memoria sync` (auto-merge Glacier branch + push to private origin)!
    let sync_out = run_cli(&dev_a, &["sync"], None);
    assert_eq!(sync_out["storage_format"], "memoria.scale.v1");
    assert_eq!(sync_out["config"]["auto_merge"], true);
    assert_eq!(sync_out["remote_verified"], true);
    assert_eq!(sync_out["drained"].as_array().unwrap().len(), 1);
    let rev_after_rollover = run_git(&dev_a, &["rev-parse", "HEAD"]);

    // Verify O(delta) zero-PII `check-ci-diff` across the rollover commit!
    let ci_diff = run_cli(
        &dev_a,
        &["check-ci-diff", &rev_glacier_1, &rev_after_rollover],
        None,
    );
    assert_eq!(ci_diff["classification"], "note_data_only");
    assert_eq!(ci_diff["storage_format"], "memoria.scale.v1");
    assert_eq!(ci_diff["integrity"], "ok");
    assert!(!ci_diff.to_string().contains("cobalt_obsidian"));
    assert!(!ci_diff.to_string().contains("zebra_quartz"));

    // Verify `rank` finds BOTH the sealed-archive needle AND the active-segment needle!
    let rk_arch = run_cli(
        &dev_a,
        &["rank"],
        Some(&json!({"revision": "HEAD", "query": "cobalt_obsidian", "limit": 5}).to_string()),
    );
    assert_eq!(rk_arch["hits"].as_array().unwrap().len(), 1);
    assert!(rk_arch["hits"][0]["payload"]
        .as_str()
        .unwrap()
        .contains("cobalt_obsidian"));

    let rk_act = run_cli(
        &dev_a,
        &["rank"],
        Some(&json!({"revision": "HEAD", "query": "zebra_quartz", "limit": 5}).to_string()),
    );
    assert_eq!(rk_act["hits"].as_array().unwrap().len(), 1);
    assert!(rk_act["hits"][0]["payload"]
        .as_str()
        .unwrap()
        .contains("zebra_quartz"));

    // 7. Test `scale-history` seamlessly spanning v2 commit -> Glacier commit -> update commit!
    let cap_upd = run_cli(
        &dev_a,
        &["capture"],
        Some(
            &json!({
                "version": 2,
                "base": rev_after_rollover,
                "branch": "update-a1",
                "nodes": [{
                    "id": 10,
                    "payload": "Assumption A1 (rev2): TLS 1.3 + PQ hybrid required",
                    "source": 1,
                    "time": 1,
                    "replaces": true,
                    "metadata": {},
                    "context": {"provenance": "rev2", "labels": [1, 2], "edges": []}
                }]
            })
            .to_string(),
        ),
    );
    let upd_branch = cap_upd["branch"].as_str().unwrap().to_string();
    run_git(&dev_a, &["merge", "--ff-only", &upd_branch]);
    run_git(&dev_a, &["update-ref", "-d", &upd_branch]);
    let rev_upd = run_git(&dev_a, &["rev-parse", "HEAD"]);

    let hist = run_cli(
        &dev_a,
        &["scale-history", "10", &rev_v2, &rev_glacier_1, &rev_upd],
        None,
    );
    let occ = hist["occurrences"].as_array().unwrap();
    assert_eq!(occ.len(), 3);
    assert_eq!(occ[0]["storage_tier"], "v2_flat");
    assert_eq!(occ[1]["storage_tier"], "active");
    assert_eq!(occ[0]["content_sha256"], occ[1]["content_sha256"]);
    assert_ne!(occ[1]["content_sha256"], occ[2]["content_sha256"]);

    // 8. Push latest, run `git gc --prune=now`, clone into fresh Device B (zero local caches).
    run_git(&dev_a, &["push", "origin", "main"]);
    run_git(&dev_a, &["gc", "--prune=now"]);
    run_git(&origin, &["gc", "--prune=now"]);

    let dev_b = root.join("device_b");
    run_git(
        &root,
        &["clone", origin.to_str().unwrap(), dev_b.to_str().unwrap()],
    );
    let st_b = run_cli(&dev_b, &["status", "HEAD"], None);
    assert_eq!(st_b["storage_format"], "memoria.scale.v1");
    assert_eq!(st_b["sealed_archives"], 1);
    assert_eq!(st_b["nodes"], 4103); // 4,096 immutable archived + 7 active (includes shadowed rev2 of ID 10)

    let got_b_upd = run_cli(&dev_b, &["get", "HEAD", "10"], None);
    assert!(got_b_upd["node"]["payload"]
        .as_str()
        .unwrap()
        .contains("PQ hybrid"));

    let got_b_arch = run_cli(&dev_b, &["get", "HEAD", "110"], None);
    assert!(got_b_arch["node"]["payload"]
        .as_str()
        .unwrap()
        .contains("cobalt_obsidian"));

    let got_b_act = run_cli(&dev_b, &["get", "HEAD", "4198"], None);
    assert!(got_b_act["node"]["payload"]
        .as_str()
        .unwrap()
        .contains("zebra_quartz"));

    let _ = fs::remove_dir_all(&root);
}

#[test]
fn glacier_concurrent_writers_and_interrupted_write_recovery() {
    let root = temp_dir("concurrency-recovery");
    let store_path = Arc::new(root.join("note-data"));
    let _ = ScaleStore::open(&*store_path).unwrap();

    // 1. Concurrent writers: 8 threads x 25 captures = 200 concurrent captures under OS flock.
    let threads: Vec<_> = (0..8u32)
        .map(|tid| {
            let p = Arc::clone(&store_path);
            std::thread::spawn(move || {
                for seq in 0..25u32 {
                    let id = tid * 1000 + seq + 1;
                    let s = ScaleStore::open(&*p).unwrap();
                    s.capture_one(ScaleRecord {
                        id,
                        time_unix: 1700000000 + id as u64,
                        source_id: 1,
                        labels: vec![tid],
                        payload: format!("concurrent writer {tid} note {seq}"),
                        metadata_bits: 0,
                        metadata_present: 0,
                    })
                    .unwrap();
                }
            })
        })
        .collect();
    for t in threads {
        t.join().unwrap();
    }

    let store = ScaleStore::open(&*store_path).unwrap();
    assert_eq!(store_total_records(&store), 200);
    for tid in 0..8u32 {
        for seq in 0..25u32 {
            let id = tid * 1000 + seq + 1;
            let (rec, _) = store.get_by_id(id).unwrap();
            assert!(rec.is_some(), "missing concurrently captured id {id}");
        }
    }

    // 2. Simulate interrupted writes (power loss leaving stale .tmp.* files everywhere).
    fs::create_dir_all(store_path.join("active")).unwrap();
    fs::create_dir_all(store_path.join("archives/00")).unwrap();
    fs::create_dir_all(store_path.join("routing/terms")).unwrap();
    fs::create_dir_all(store_path.join("edges/00")).unwrap();
    fs::write(
        store_path.join("active/segment.bin.tmp.99999"),
        b"corrupt partial bytes",
    )
    .unwrap();
    fs::write(
        store_path.join("archives/00/00000000.mba.tmp.99999"),
        b"truncated",
    )
    .unwrap();
    fs::write(
        store_path.join("routing/id_directory.bin.tmp.99999"),
        b"half-written",
    )
    .unwrap();
    fs::write(
        store_path.join("edges/00/000.adj.tmp.99999"),
        b"partial edge",
    )
    .unwrap();

    // Recovery: open, read existing, and capture new record cleanly.
    let recovered = ScaleStore::open(&*store_path).unwrap();
    assert_eq!(store_total_records(&recovered), 200);
    let (rec, _) = recovered.get_by_id(1001).unwrap();
    assert!(rec.is_some());
    recovered
        .capture_one(ScaleRecord {
            id: 99999,
            time_unix: 1700999999,
            source_id: 1,
            labels: vec![1],
            payload: "post-crash recovered capture".to_string(),
            metadata_bits: 0,
        metadata_present: 0,
    })
        .unwrap();
    assert_eq!(store_total_records(&recovered), 201);
    let (rec_after, _) = recovered.get_by_id(99999).unwrap();
    assert_eq!(rec_after.unwrap().payload, "post-crash recovered capture");

    let _ = fs::remove_dir_all(&root);
}

#[test]
fn full_known_answer_dependency_qualification_all_100_assumptions() {
    let root = temp_dir("deps-100");
    let store_path = root.join("note-data");
    let store = ScaleStore::open(&store_path).unwrap();

    // Seed 9,000 records spanning 2 sealed archives (8,192 archived) + 808 active records.
    let mut records = Vec::with_capacity(9000);
    for id in 1..=9000u32 {
        let payload = if id <= 100 {
            format!("Assumption #{id}: core invariant {id}")
        } else if id <= 1100 {
            format!(
                "Decision #{id} relying on assumption {}",
                ((id - 101) % 100) + 1
            )
        } else {
            format!("Record #{id} in corpus")
        };
        records.push(ScaleRecord {
            id,
            time_unix: 1700000000 + id as u64,
            source_id: 1,
            labels: vec![id % 16],
            payload,
            metadata_bits: 0,
        metadata_present: 0,
    });
    }

    // Ground-truth dependency graph across sealed archives + active segment:
    // - 100 assumptions (1..=100) x 10 archived decisions each (101..=1100) = 1,000 edges
    // - 100 assumptions (1..=100) x 2 active-segment decisions each (8201..=8400) = 200 edges
    // - Dense hub on Assumption #1: 60 extra dependents (2001..=2050 archived + 8501..=8510 active)
    // - 3-hop transitive chain from Assumption #2: 2 <- 3001 (hop 1) <- 3002 (hop 2) <- 8601 (hop 3, active)
    // - Contradictory assertion on Assumption #3: 3010 contradicts 3 (TruthRelation)
    // - Informational citation on Assumption #5: 3030 cites 5 (must NOT trigger false-positive reconsideration!)
    // - Reverted/inactive edge on Assumption #4: 3020 depends_on 4 (active: false -> must NOT trigger!)
    let mut edges: Vec<EdgeRecord> = Vec::new();
    let mut expected_direct: BTreeMap<u32, BTreeSet<(u32, String)>> = BTreeMap::new();

    for d in 101..=1100u32 {
        let a = ((d - 101) % 100) + 1;
        let kind = match d % 4 {
            0 => "depends_on",
            1 => "derived_from",
            2 => "supported_by",
            _ => "verified_by",
        };
        edges.push(EdgeRecord {
            src: d,
            dst: a,
            kind: kind.to_string(),
            version: 1,
            active: true,
            source_revision: "rev-seed".to_string(),
            asserted_by: "architect".to_string(),
            evidence_ref: format!("ev-{d}"),
        });
        expected_direct
            .entry(a)
            .or_default()
            .insert((d, kind.to_string()));
    }
    for d in 8201..=8400u32 {
        let a = ((d - 8201) % 100) + 1;
        edges.push(EdgeRecord {
            src: d,
            dst: a,
            kind: "depends_on".to_string(),
            version: 1,
            active: true,
            source_revision: "rev-active".to_string(),
            asserted_by: "reviewer".to_string(),
            evidence_ref: format!("ev-{d}"),
        });
        expected_direct
            .entry(a)
            .or_default()
            .insert((d, "depends_on".to_string()));
    }
    // Dense hub on Assumption #1
    for d in (2001..=2050u32).chain(8501..=8510u32) {
        edges.push(EdgeRecord {
            src: d,
            dst: 1,
            kind: "depends_on".to_string(),
            version: 1,
            active: true,
            source_revision: "rev-hub".to_string(),
            asserted_by: "hub-owner".to_string(),
            evidence_ref: format!("hub-{d}"),
        });
        expected_direct
            .entry(1)
            .or_default()
            .insert((d, "depends_on".to_string()));
    }
    // 3-hop transitive chain from Assumption #2
    edges.push(EdgeRecord {
        src: 3001,
        dst: 2,
        kind: "depends_on".to_string(),
        version: 1,
        active: true,
        source_revision: "rev-t1".to_string(),
        asserted_by: "chain".to_string(),
        evidence_ref: "t1".to_string(),
    });
    expected_direct
        .entry(2)
        .or_default()
        .insert((3001, "depends_on".to_string()));
    edges.push(EdgeRecord {
        src: 3002,
        dst: 3001,
        kind: "derived_from".to_string(),
        version: 1,
        active: true,
        source_revision: "rev-t2".to_string(),
        asserted_by: "chain".to_string(),
        evidence_ref: "t2".to_string(),
    });
    edges.push(EdgeRecord {
        src: 8601,
        dst: 3002,
        kind: "supported_by".to_string(),
        version: 1,
        active: true,
        source_revision: "rev-t3".to_string(),
        asserted_by: "chain".to_string(),
        evidence_ref: "t3".to_string(),
    });

    // Contradictory assertion on Assumption #3 (TruthRelation: must NOT cause false positive in
    // reverse_dependencies, while remaining visible in general graph traversal `traverse_ids`).
    edges.push(EdgeRecord {
        src: 3010,
        dst: 3,
        kind: "contradicts".to_string(),
        version: 1,
        active: true,
        source_revision: "rev-contra".to_string(),
        asserted_by: "auditor".to_string(),
        evidence_ref: "c1".to_string(),
    });

    // Inactive/reverted edge on Assumption #4 (must NOT be returned!)
    edges.push(EdgeRecord {
        src: 3020,
        dst: 4,
        kind: "depends_on".to_string(),
        version: 2,
        active: false,
        source_revision: "rev-reverted".to_string(),
        asserted_by: "auditor".to_string(),
        evidence_ref: "r1".to_string(),
    });

    // Informational citation on Assumption #5 (must NOT be returned as reconsideration!)
    edges.push(EdgeRecord {
        src: 3030,
        dst: 5,
        kind: "cites".to_string(),
        version: 1,
        active: true,
        source_revision: "rev-cite".to_string(),
        asserted_by: "writer".to_string(),
        evidence_ref: "cite1".to_string(),
    });

    bulk_ingest_store(&store, records, &edges);
    assert_eq!(store_total_records(&store), 9000);

    // Evaluate ALL 100 assumptions (1..=100) at 1-hop: measure exact precision, recall, FP, provenance, I/O.
    let mut total_tp = 0usize;
    let mut total_fp = 0usize;
    let mut total_fn = 0usize;
    let mut provenance_matches = 0usize;
    let mut total_blocks_inflated = 0usize;
    let mut total_adj_shards_opened = 0usize;

    for a in 1..=100u32 {
        let (report, io) = store.reverse_dependencies(a, 1, 500).unwrap();
        assert!(!report.auto_invalidated);
        total_blocks_inflated += io.blocks_inflated;
        total_adj_shards_opened += io.adjacency_shards_opened;

        let exp = expected_direct.get(&a).unwrap();
        let got_ids: BTreeSet<u32> = report.candidates.iter().map(|h| h.decision_id).collect();
        let exp_ids: BTreeSet<u32> = exp.iter().map(|(id, _)| *id).collect();

        for h in &report.candidates {
            if exp_ids.contains(&h.decision_id) {
                total_tp += 1;
                let expected_kind = h.edge_kinds.first().cloned().unwrap_or_default();
                if exp.contains(&(h.decision_id, expected_kind))
                    && h.dependency_path == vec![a, h.decision_id]
                    && h.depth == 1
                    && !h.asserted_by.is_empty()
                    && !h.source_revision.is_empty()
                {
                    provenance_matches += 1;
                }
            } else {
                total_fp += 1;
            }
        }
        for id in &exp_ids {
            if !got_ids.contains(id) {
                total_fn += 1;
            }
        }
    }

    let precision = total_tp as f64 / (total_tp + total_fp) as f64;
    let recall = total_tp as f64 / (total_tp + total_fn) as f64;
    let provenance_fidelity = provenance_matches as f64 / total_tp as f64;

    assert_eq!(
        total_fp, 0,
        "expected zero false positives across all 100 assumptions"
    );
    assert_eq!(
        total_fn, 0,
        "expected zero false negatives across all 100 assumptions"
    );
    assert!((precision - 1.0).abs() < 1e-12);
    assert!((recall - 1.0).abs() < 1e-12);
    assert!((provenance_fidelity - 1.0).abs() < 1e-12);
    assert_eq!(
        total_blocks_inflated, 0,
        "reverse dependency traversal must inflate ZERO archive payload blocks"
    );
    assert!(total_adj_shards_opened >= 100);

    // Dense hub (Assumption #1: 10 archived + 2 active + 60 dense = 72 direct dependents).
    let (hub_rep, hub_io) = store.reverse_dependencies(1, 1, 200).unwrap();
    assert_eq!(hub_rep.candidates.len(), 72);
    assert_eq!(hub_io.blocks_inflated, 0);

    // 3-hop transitive chain from Assumption #2 (reaches 3001 @ hop 1, 3002 @ hop 2, 8601 @ hop 3).
    let (trans_rep, trans_io) = store.reverse_dependencies(2, 3, 200).unwrap();
    assert_eq!(trans_io.blocks_inflated, 0);
    let h3001 = trans_rep
        .candidates
        .iter()
        .find(|h| h.decision_id == 3001)
        .unwrap();
    let h3002 = trans_rep
        .candidates
        .iter()
        .find(|h| h.decision_id == 3002)
        .unwrap();
    let h8601 = trans_rep
        .candidates
        .iter()
        .find(|h| h.decision_id == 8601)
        .unwrap();
    assert_eq!(h3001.dependency_path, vec![2, 3001]);
    assert_eq!(h3002.dependency_path, vec![2, 3001, 3002]);
    assert_eq!(h8601.dependency_path, vec![2, 3001, 3002, 8601]);

    // Contradictory assertion on Assumption #3: excluded from explicit reverse_dependencies
    // (0 false positives), and explicitly discoverable via general graph traversal `traverse_ids`.
    let (contra_rep, _) = store.reverse_dependencies(3, 1, 100).unwrap();
    assert!(contra_rep.candidates.iter().all(|h| h.decision_id != 3010));
    let (all_neighbors, _) = store.traverse_ids(3, 1, true).unwrap();
    assert!(all_neighbors.contains(&3010));

    // Reverted/inactive edge (3020 -> 4) & informational citation (3030 -> 5) are NOT returned.
    let (rev_rep, _) = store.reverse_dependencies(4, 1, 100).unwrap();
    assert!(rev_rep.candidates.iter().all(|h| h.decision_id != 3020));
    let (cite_rep, _) = store.reverse_dependencies(5, 1, 100).unwrap();
    assert!(cite_rep.candidates.iter().all(|h| h.decision_id != 3030));

    // 2. Branch divergence & reversion test via Git + CLI (`scale-deps`).
    let git_root = temp_dir("deps-branch-divergence");
    run_git(&git_root, &["init", "-b", "main"]);
    run_git(&git_root, &["config", "user.name", "Memoria Test"]);
    run_git(&git_root, &["config", "user.email", "test@memoria.local"]);
    fs::write(git_root.join("README.md"), "# Branch Divergence Test\n").unwrap();
    run_git(&git_root, &["add", "."]);
    run_git(&git_root, &["commit", "-m", "init"]);

    let init_rev = run_git(&git_root, &["rev-parse", "HEAD"]);
    let cap0 = run_cli(
        &git_root,
        &["capture"],
        Some(
            &json!({
                "version": 2, "base": init_rev, "branch": "seed",
                "sources": {"1": "seed"}, "times": {"1": "2026-12-01"}, "labels": {"1": "core"},
                "nodes": [
                    {"id": 10, "payload": "Base assumption X", "source": 1, "time": 1, "metadata": {}, "context": {"provenance": "seed", "labels": [1], "edges": []}},
                    {"id": 11, "payload": "Decision Y", "source": 1, "time": 1, "metadata": {}, "context": {"provenance": "seed", "labels": [1], "edges": []}},
                    {"id": 12, "payload": "Decision Z", "source": 1, "time": 1, "metadata": {}, "context": {"provenance": "seed", "labels": [1], "edges": []}}
                ]
            })
            .to_string(),
        ),
    );
    run_git(
        &git_root,
        &["merge", "--ff-only", cap0["branch"].as_str().unwrap()],
    );
    let mig = run_cli(&git_root, &["migrate-glacier", "HEAD", "mig"], None);
    run_git(
        &git_root,
        &["merge", "--ff-only", mig["branch"].as_str().unwrap()],
    );
    let base_rev = run_git(&git_root, &["rev-parse", "HEAD"]);

    // Diverged branch A: Decision 11 depends_on Assumption 10.
    let cap_a = run_cli(
        &git_root,
        &["capture"],
        Some(
            &json!({
                "version": 2, "base": base_rev, "branch": "div-a",
                "nodes": [{
                    "id": 11, "payload": "Decision Y (linked A)", "source": 1, "time": 1,
                    "replaces": true, "metadata": {},
                    "context": {"provenance": "branch-a", "labels": [1], "edges": [{"kind": "depends_on", "target": 10}]}
                }]
            })
            .to_string(),
        ),
    );
    let rev_a = cap_a["commit"].as_str().unwrap().to_string();

    // Diverged branch B: Decision 12 derived_from Assumption 10.
    let cap_b = run_cli(
        &git_root,
        &["capture"],
        Some(
            &json!({
                "version": 2, "base": base_rev, "branch": "div-b",
                "nodes": [{
                    "id": 12, "payload": "Decision Z (linked B)", "source": 1, "time": 1,
                    "replaces": true, "metadata": {},
                    "context": {"provenance": "branch-b", "labels": [1], "edges": [{"kind": "derived_from", "target": 10}]}
                }]
            })
            .to_string(),
        ),
    );
    let rev_b = cap_b["commit"].as_str().unwrap().to_string();

    let deps_base = run_cli(&git_root, &["scale-deps", &base_rev, "10", "2", "50"], None);
    let deps_a = run_cli(&git_root, &["scale-deps", &rev_a, "10", "2", "50"], None);
    let deps_b = run_cli(&git_root, &["scale-deps", &rev_b, "10", "2", "50"], None);

    assert_eq!(
        deps_base["report"]["candidates"].as_array().unwrap().len(),
        0
    );
    assert_eq!(deps_a["report"]["candidates"].as_array().unwrap().len(), 1);
    assert_eq!(deps_a["report"]["candidates"][0]["decision_id"], 11);
    assert_eq!(deps_b["report"]["candidates"].as_array().unwrap().len(), 1);
    assert_eq!(deps_b["report"]["candidates"][0]["decision_id"], 12);

    // Merge branch A, then revert it on main -> verify reversion restores empty deps!
    run_git(&git_root, &["merge", "--ff-only", &rev_a]);
    run_git(&git_root, &["revert", "--no-edit", "HEAD"]);
    let rev_reverted = run_git(&git_root, &["rev-parse", "HEAD"]);
    let deps_rev = run_cli(
        &git_root,
        &["scale-deps", &rev_reverted, "10", "2", "50"],
        None,
    );
    assert_eq!(
        deps_rev["report"]["candidates"].as_array().unwrap().len(),
        0
    );

    let _ = fs::remove_dir_all(&root);
    let _ = fs::remove_dir_all(&git_root);
}

#[test]
fn glacier_gitattributes_prevents_gc_delta_bloat_on_mba_archives() {
    // 1. Verify the repository root `.gitattributes` marks Glacier `.mba` archives with `-delta`.
    let repo_root = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let gitattributes_path = repo_root.join(".gitattributes");
    assert!(
        gitattributes_path.exists(),
        "repository root must ship .gitattributes"
    );
    let gitattributes_content = fs::read_to_string(&gitattributes_path).unwrap();
    assert!(
        gitattributes_content.contains("note-data/archives/**/*.mba")
            && gitattributes_content.contains("-delta"),
        ".gitattributes must mark note-data/archives/**/*.mba with -delta"
    );
    let attr_out = run_git(
        &repo_root,
        &["check-attr", "delta", "note-data/archives/00/00000000.mba"],
    );
    assert!(
        attr_out.ends_with(": unset"),
        "expected delta: unset for .mba archives, got: {attr_out}"
    );

    // 2. Build a 16,500-record Glacier corpus (4 sealed `.mba` archives + 116 active) and compare
    //    `git gc --prune=now` with `.gitattributes` (`-delta`) active vs without it.
    //    (Full 100,000-record `-delta` vs normal-pack comparison is verified in
    //    `glacier_qualification_100k_end_to_end_git_gc_rollover_clone_dense_graph`.)
    let root = temp_dir("gc-delta");
    let repo_with = root.join("with_attr");
    let repo_without = root.join("without_attr");
    fs::create_dir_all(&repo_with).unwrap();
    fs::create_dir_all(&repo_without).unwrap();

    for (dir, include_attr) in [(&repo_with, true), (&repo_without, false)] {
        run_git(dir, &["init", "-b", "main"]);
        run_git(dir, &["config", "user.name", "Memoria Test"]);
        run_git(dir, &["config", "user.email", "test@memoria.local"]);
        fs::write(dir.join("README.md"), "# GC Delta Test\n").unwrap();
        if include_attr {
            fs::write(dir.join(".gitattributes"), &gitattributes_content).unwrap();
        }
        run_git(dir, &["add", "."]);
        run_git(dir, &["commit", "-m", "init"]);

        let note_data = dir.join("note-data");
        let store = ScaleStore::open(&note_data).unwrap();
        let n = 16_500usize;
        let mut records = Vec::with_capacity(n);
        for i in 0..n {
            let id = (i + 1) as u32;
            records.push(ScaleRecord {
                id,
                time_unix: 1700000000 + id as u64,
                source_id: 1,
                labels: vec![(i % 16) as u32],
                payload: format!("Archive payload {id} shard {} token_{}", i % 97, i % 1009),
                metadata_bits: 0,
                metadata_present: 0,
            });
        }
        bulk_ingest_store(&store, records, &[]);
        fs::create_dir_all(note_data.join("meta")).unwrap();
        fs::write(
            note_data.join("meta/dictionaries.json"),
            serde_json::to_vec(&json!({
                "sources": {"1": "gc-test"},
                "times": {"1": "2026-12-01"},
                "labels": {"0": "topic_0"}
            }))
            .unwrap(),
        )
        .unwrap();
        run_git(dir, &["add", "note-data"]);
        run_git(dir, &["commit", "-m", "add 16.5k glacier corpus"]);
    }

    let pre_with = dir_size_bytes(&repo_with.join(".git"));
    let t_with = Instant::now();
    run_git(&repo_with, &["gc", "--prune=now"]);
    let gc_with_ms = t_with.elapsed().as_secs_f64() * 1000.0;
    let post_with = dir_size_bytes(&repo_with.join(".git"));

    let pre_without = dir_size_bytes(&repo_without.join(".git"));
    let t_without = Instant::now();
    run_git(&repo_without, &["gc", "--prune=now"]);
    let gc_without_ms = t_without.elapsed().as_secs_f64() * 1000.0;
    let post_without = dir_size_bytes(&repo_without.join(".git"));

    eprintln!(
        "GC_DELTA_16500 with_attr: pre={} post={} ms={:.1} | without_attr: pre={} post={} ms={:.1}",
        pre_with, post_with, gc_with_ms, pre_without, post_without, gc_without_ms
    );

    // With `-delta`, `.git` must NOT bloat on `git gc --prune=now`.
    assert!(
        post_with <= pre_with + 64 * 1024,
        "expected .git with -delta not to inflate: pre={pre_with} post={post_with}"
    );

    // Verify via `git verify-pack -v` that ZERO `.mba` blobs are stored as deltas when `-delta` is set.
    let ls_mba = run_git(&repo_with, &["ls-tree", "-r", "HEAD", "note-data/archives"]);
    let mba_oids: BTreeSet<String> = ls_mba
        .lines()
        .filter(|line| line.ends_with(".mba"))
        .filter_map(|line| line.split_whitespace().nth(2).map(str::to_owned))
        .collect();
    assert_eq!(mba_oids.len(), 4, "expected 4 sealed .mba archives");

    let pack_dir = repo_with.join(".git/objects/pack");
    let idx_file = fs::read_dir(&pack_dir)
        .unwrap()
        .flatten()
        .map(|e| e.path())
        .find(|p| p.extension().and_then(|s| s.to_str()) == Some("idx"))
        .expect("expected pack .idx after git gc");
    let verify_out = run_git(&repo_with, &["verify-pack", "-v", idx_file.to_str().unwrap()]);
    let mut checked_mba = 0usize;
    for line in verify_out.lines() {
        let cols: Vec<&str> = line.split_whitespace().collect();
        if cols.len() >= 5 && mba_oids.contains(cols[0]) {
            checked_mba += 1;
            // In `git verify-pack -v`, non-delta entries have 5 columns:
            //   <sha1> <type> <size> <size-in-packfile> <offset-in-packfile>
            // Delta entries have 7 columns (adding <depth> <base-sha1>).
            assert_eq!(
                cols.len(),
                5,
                "expected .mba blob {} to be stored non-delta (5 cols), got: {line}",
                cols[0]
            );
        }
    }
    assert_eq!(checked_mba, 4, "all 4 .mba blobs must be in packfile");

    // Verify post-GC readability via CLI.
    let st = run_cli(&repo_with, &["status", "HEAD"], None);
    assert_eq!(st["nodes"], 16_500);
    let got = run_cli(&repo_with, &["get", "HEAD", "12345"], None);
    assert_eq!(got["found"], true);
    assert_eq!(got["node"]["id"], 12345);

    let _ = fs::remove_dir_all(&root);
}

#[test]
fn glacier_diverged_three_way_reconciliation_two_clones_and_conflicts() {
    let root = temp_dir("diverged-3way");
    let (origin, dev_a) = init_v2_repo_with_origin(&root);

    // Copy root `.gitattributes` into dev_a and seed v2 -> migrate to Glacier -> push to origin.
    let repo_root = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    fs::copy(
        repo_root.join(".gitattributes"),
        dev_a.join(".gitattributes"),
    )
    .unwrap();
    run_git(&dev_a, &["add", ".gitattributes"]);
    run_git(&dev_a, &["commit", "-m", "add .gitattributes"]);

    let head0 = run_git(&dev_a, &["rev-parse", "HEAD"]);
    let cap_seed = run_cli(
        &dev_a,
        &["capture"],
        Some(
            &json!({
                "version": 2,
                "base": head0,
                "branch": "seed",
                "sources": {"1": "shared-seed"},
                "times": {"1": "2026-12-01"},
                "labels": {"1": "core"},
                "nodes": [
                    {
                        "id": 1,
                        "payload": "Shared assumption A1: deterministic offline storage",
                        "source": 1,
                        "time": 1,
                        "metadata": {},
                        "context": {"provenance": "seed", "labels": [1], "edges": []}
                    },
                    {
                        "id": 2,
                        "payload": "Shared baseline note N2",
                        "source": 1,
                        "time": 1,
                        "metadata": {},
                        "context": {"provenance": "seed", "labels": [1], "edges": []}
                    }
                ]
            })
            .to_string(),
        ),
    );
    run_git(
        &dev_a,
        &["merge", "--ff-only", cap_seed["branch"].as_str().unwrap()],
    );
    run_git(
        &dev_a,
        &["update-ref", "-d", cap_seed["branch"].as_str().unwrap()],
    );
    let mig = run_cli(&dev_a, &["migrate-glacier", "HEAD", "mig"], None);
    run_git(
        &dev_a,
        &["merge", "--ff-only", mig["branch"].as_str().unwrap()],
    );
    run_git(
        &dev_a,
        &["update-ref", "-d", mig["branch"].as_str().unwrap()],
    );
    run_git(&dev_a, &["push", "origin", "main"]);

    // Clone into independent Device B.
    let dev_b = root.join("device_b");
    run_git(
        &root,
        &["clone", origin.to_str().unwrap(), dev_b.to_str().unwrap()],
    );
    run_git(&dev_b, &["config", "user.name", "Device B"]);
    run_git(&dev_b, &["config", "user.email", "b@memoria.local"]);
    run_git(&dev_b, &["config", "memoria.remote", "origin"]);
    run_git(&dev_b, &["config", "memoria.autoMerge", "true"]);
    run_git(&dev_b, &["config", "memoria.autoPush", "true"]);

    let shared_base = run_git(&dev_a, &["rev-parse", "HEAD"]);
    assert_eq!(shared_base, run_git(&dev_b, &["rev-parse", "HEAD"]));

    // --- Case A: Disjoint active notes, labels, and edges on two independently advanced clones ---
    let _ = run_cli(
        &dev_a,
        &["capture"],
        Some(
            &json!({
                "version": 2,
                "base": shared_base,
                "branch": "dev-a-note",
                "sources": {"2": "device-a"},
                "labels": {"2": "alpha"},
                "nodes": [{
                    "id": 10,
                    "payload": "Device A independent decision alpha_meridian",
                    "source": 2,
                    "time": 1,
                    "metadata": {},
                    "context": {
                        "provenance": "dev-a",
                        "labels": [2],
                        "edges": [{"kind": "depends_on", "target": 1}]
                    }
                }]
            })
            .to_string(),
        ),
    );
    let sync_a1 = run_cli(&dev_a, &["sync"], None);
    assert_eq!(sync_a1["remote_verified"], true);
    assert_eq!(sync_a1["storage_format"], "memoria.scale.v1");

    // Device B (still on old shared_base!) independently captures a disjoint note, label, and edge.
    let _ = run_cli(
        &dev_b,
        &["capture"],
        Some(
            &json!({
                "version": 2,
                "base": shared_base,
                "branch": "dev-b-note",
                "sources": {"3": "device-b"},
                "labels": {"3": "beta"},
                "nodes": [{
                    "id": 20,
                    "payload": "Device B independent decision beta_horizon",
                    "source": 3,
                    "time": 1,
                    "metadata": {},
                    "context": {
                        "provenance": "dev-b",
                        "labels": [3],
                        "edges": [{"kind": "derived_from", "target": 1}]
                    }
                }]
            })
            .to_string(),
        ),
    );
    // Sync Device B: must auto-fetch Device A's remote advance, 3-way reconcile Glacier state, and push!
    let sync_b1 = run_cli(&dev_b, &["sync"], None);
    assert_eq!(sync_b1["remote_verified"], true);
    assert_eq!(sync_b1["conflicts"].as_array().unwrap().len(), 0);
    assert_eq!(sync_b1["nodes"], 4);

    // Verify BOTH writers' notes, labels, edges, and data-only integrity survive on Device B.
    let got_a = run_cli(&dev_b, &["get", "HEAD", "10"], None);
    assert!(got_a["node"]["payload"]
        .as_str()
        .unwrap()
        .contains("alpha_meridian"));
    let got_b = run_cli(&dev_b, &["get", "HEAD", "20"], None);
    assert!(got_b["node"]["payload"]
        .as_str()
        .unwrap()
        .contains("beta_horizon"));
    let deps_ab = run_cli(&dev_b, &["scale-deps", "HEAD", "1", "2", "50"], None);
    let dep_ids: BTreeSet<u64> = deps_ab["report"]["candidates"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|c| c["decision_id"].as_u64())
        .collect();
    assert_eq!(dep_ids, BTreeSet::from([10, 20]));

    let rev_after_a_b = run_git(&dev_b, &["rev-parse", "HEAD"]);
    let ci_ab = run_cli(
        &dev_b,
        &["check-ci-diff", &shared_base, &rev_after_a_b],
        None,
    );
    assert_eq!(ci_ab["classification"], "note_data_only");
    assert_eq!(ci_ab["integrity"], "ok");

    // Fast-forward Device A to the converged state before Case B.
    let sync_a_ff = run_cli(&dev_a, &["sync"], None);
    assert_eq!(sync_a_ff["commit"], rev_after_a_b);

    // --- Case B: Both clones independently roll over sealed `.mba` archive 0 ---
    let make_batch = |start_id: u32, tag: &str, needle_offset: u32, needle_kw: &str| -> Vec<Value> {
        (0..4100u32)
            .map(|i| {
                let id = start_id + i;
                let payload = if i == needle_offset {
                    format!("{tag} archived needle {needle_kw} id {id}")
                } else {
                    format!("{tag} rollover batch note {id}")
                };
                json!({
                    "id": id,
                    "payload": payload,
                    "source": 1,
                    "time": 1,
                    "metadata": {},
                    "context": {"provenance": tag, "labels": [1], "edges": []}
                })
            })
            .collect()
    };

    let cap_a_roll = run_cli(
        &dev_a,
        &["capture"],
        Some(
            &json!({
                "version": 2,
                "base": rev_after_a_b,
                "branch": "roll-a",
                "nodes": make_batch(10_000, "writer-a", 15, "crimson_glacier_a")
            })
            .to_string(),
        ),
    );
    assert_eq!(cap_a_roll["rolled_over"], true);
    let sync_a_roll = run_cli(&dev_a, &["sync"], None);
    assert_eq!(sync_a_roll["remote_verified"], true);
    // Record the exact Git blob OID of Device A's sealed archive 0 `.mba` to prove immutability.
    let arch0_oid_before = run_git(
        &dev_a,
        &["rev-parse", "HEAD:note-data/archives/00/00000000.mba"],
    );

    // Device B independently rolls over archive 0 from `rev_after_a_b` with disjoint IDs (20_000..).
    let cap_b_roll = run_cli(
        &dev_b,
        &["capture"],
        Some(
            &json!({
                "version": 2,
                "base": rev_after_a_b,
                "branch": "roll-b",
                "nodes": make_batch(20_000, "writer-b", 25, "cobalt_glacier_b")
            })
            .to_string(),
        ),
    );
    assert_eq!(cap_b_roll["rolled_over"], true);
    let sync_b_roll = run_cli(&dev_b, &["sync"], None);
    assert_eq!(sync_b_roll["remote_verified"], true);
    assert_eq!(sync_b_roll["conflicts"].as_array().unwrap().len(), 0);

    // Verify Device A's sealed archive 0 `.mba` remained byte-for-byte immutable!
    let arch0_oid_after = run_git(
        &dev_b,
        &["rev-parse", "HEAD:note-data/archives/00/00000000.mba"],
    );
    assert_eq!(
        arch0_oid_before, arch0_oid_after,
        "sealed archive 0 .mba must remain byte-for-byte immutable across 3-way merge"
    );

    // Verify both archives exist, both needles are searchable via routed `rank` and `get`, and CI integrity passes.
    let st_roll = run_cli(&dev_b, &["status", "HEAD"], None);
    assert_eq!(st_roll["sealed_archives"], 2);

    let got_a_arch = run_cli(&dev_b, &["get", "HEAD", "10015"], None);
    assert!(got_a_arch["node"]["payload"]
        .as_str()
        .unwrap()
        .contains("crimson_glacier_a"));
    let got_b_arch = run_cli(&dev_b, &["get", "HEAD", "20025"], None);
    assert!(got_b_arch["node"]["payload"]
        .as_str()
        .unwrap()
        .contains("cobalt_glacier_b"));

    let rk_a = run_cli(
        &dev_b,
        &["rank"],
        Some(&json!({"revision": "HEAD", "query": "crimson_glacier_a", "limit": 5}).to_string()),
    );
    assert_eq!(rk_a["hits"][0]["id"], 10015);
    let rk_b = run_cli(
        &dev_b,
        &["rank"],
        Some(&json!({"revision": "HEAD", "query": "cobalt_glacier_b", "limit": 5}).to_string()),
    );
    assert_eq!(rk_b["hits"][0]["id"], 20025);

    let rev_post_roll = run_git(&dev_b, &["rev-parse", "HEAD"]);
    let ci_roll = run_cli(
        &dev_b,
        &["check-ci-diff", &rev_after_a_b, &rev_post_roll],
        None,
    );
    assert_eq!(ci_roll["classification"], "note_data_only");
    assert_eq!(ci_roll["integrity"], "ok");

    // --- Case C: Genuine ID/content conflict fails closed and preserves both writers safely ---
    let _ = run_cli(&dev_a, &["sync"], None);
    assert_eq!(run_git(&dev_a, &["rev-parse", "HEAD"]), rev_post_roll);

    // Device A adds note 99_999 with version A and syncs.
    let _ = run_cli(
        &dev_a,
        &["capture"],
        Some(
            &json!({
                "version": 2,
                "base": rev_post_roll,
                "branch": "conflict-a",
                "nodes": [{
                    "id": 99_999,
                    "payload": "Conflicting payload from Device A",
                    "source": 1,
                    "time": 1,
                    "metadata": {},
                    "context": {"provenance": "dev-a", "labels": [1], "edges": []}
                }]
            })
            .to_string(),
        ),
    );
    let sync_ca = run_cli(&dev_a, &["sync"], None);
    assert_eq!(sync_ca["remote_verified"], true);

    // Device B independently adds note 99_999 with DIFFERENT payload from old base `rev_post_roll`.
    let cap_cb = run_cli(
        &dev_b,
        &["capture"],
        Some(
            &json!({
                "version": 2,
                "base": rev_post_roll,
                "branch": "conflict-b",
                "nodes": [{
                    "id": 99_999,
                    "payload": "Conflicting payload from Device B",
                    "source": 1,
                    "time": 1,
                    "metadata": {},
                    "context": {"provenance": "dev-b", "labels": [1], "edges": []}
                }]
            })
            .to_string(),
        ),
    );
    let conflict_branch = cap_cb["branch"].as_str().unwrap().to_string();

    // Sync Device B: fetches Device A's commit, fast-forwards main to Device A, then attempts to
    // drain `refs/heads/memoria/conflict-b` -> MUST detect conflict, report it, and preserve the branch!
    let sync_cb = run_cli(&dev_b, &["sync"], None);
    let conflicts = sync_cb["conflicts"].as_array().unwrap();
    assert_eq!(conflicts.len(), 1, "expected 1 conflict: {sync_cb}");
    assert!(
        conflicts[0]["error"]
            .as_str()
            .unwrap()
            .contains("conflict"),
        "expected conflict error, got: {conflicts:?}"
    );
    // Device A's version is preserved on main, AND Device B's conflicting branch ref is preserved!
    let got_main = run_cli(&dev_b, &["get", "HEAD", "99999"], None);
    assert!(got_main["node"]["payload"]
        .as_str()
        .unwrap()
        .contains("Device A"));
    let got_conflict_branch = run_cli(&dev_b, &["get", &conflict_branch, "99999"], None);
    assert!(got_conflict_branch["node"]["payload"]
        .as_str()
        .unwrap()
        .contains("Device B"));
    // Clean up the preserved conflict branch before Case D.
    run_git(&dev_b, &["update-ref", "-d", &conflict_branch]);

    // --- Case D: True diverged `main` vs `origin/main` via `reconcile_with_remote` ---
    // Device B works completely offline (advances local `main` with auto_fetch=false, auto_push=false)
    // while Device A advances and pushes `origin/main` from the same base.
    let base_d = run_git(&dev_a, &["rev-parse", "HEAD"]);
    assert_eq!(base_d, run_git(&dev_b, &["rev-parse", "HEAD"]));

    let _ = run_cli(
        &dev_a,
        &["capture"],
        Some(
            &json!({
                "version": 2,
                "base": base_d,
                "branch": "remote-ahead",
                "nodes": [{
                    "id": 77_001,
                    "payload": "Remote main advance sapphire_vector",
                    "source": 1,
                    "time": 1,
                    "metadata": {},
                    "context": {"provenance": "dev-a", "labels": [1], "edges": []}
                }]
            })
            .to_string(),
        ),
    );
    let sync_a_d = run_cli(&dev_a, &["sync"], None);
    assert_eq!(sync_a_d["remote_verified"], true);

    let _ = run_cli(
        &dev_b,
        &["capture"],
        Some(
            &json!({
                "version": 2,
                "base": base_d,
                "branch": "offline-main",
                "nodes": [{
                    "id": 77_002,
                    "payload": "Offline main advance emerald_vector",
                    "source": 1,
                    "time": 1,
                    "metadata": {},
                    "context": {"provenance": "dev-b", "labels": [1], "edges": []}
                }]
            })
            .to_string(),
        ),
    );
    // Advance Device B's local `main` offline (no fetch/push), creating true diverged `main` vs `origin/main`.
    let sync_b_offline = run_cli(
        &dev_b,
        &["sync"],
        Some(&json!({"auto_fetch": false, "auto_push": false, "auto_merge": true}).to_string()),
    );
    assert_eq!(sync_b_offline["sync_state"], "local_only");
    assert_ne!(
        run_git(&dev_b, &["rev-parse", "HEAD"]),
        run_git(&dev_a, &["rev-parse", "HEAD"])
    );

    // Reconnect Device B and sync: `reconcile_with_remote` must 3-way reconcile diverged `main` + push!
    let sync_b_reconnect = run_cli(&dev_b, &["sync"], None);
    assert_eq!(sync_b_reconnect["remote_verified"], true);
    let got_77001 = run_cli(&dev_b, &["get", "HEAD", "77001"], None);
    assert!(got_77001["node"]["payload"]
        .as_str()
        .unwrap()
        .contains("sapphire_vector"));
    let got_77002 = run_cli(&dev_b, &["get", "HEAD", "77002"], None);
    assert!(got_77002["node"]["payload"]
        .as_str()
        .unwrap()
        .contains("emerald_vector"));

    let _ = fs::remove_dir_all(&root);
}

#[test]
fn glacier_issue_124_reconciliation_full_checklist() {
    let root = temp_dir("issue-124-checklist");
    let (origin, dev_a) = init_v2_repo_with_origin(&root);
    let repo_root = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    fs::copy(
        repo_root.join(".gitattributes"),
        dev_a.join(".gitattributes"),
    )
    .unwrap();
    run_git(&dev_a, &["add", ".gitattributes"]);
    run_git(&dev_a, &["commit", "-m", "add .gitattributes"]);

    let head0 = run_git(&dev_a, &["rev-parse", "HEAD"]);
    let seed = run_cli(
        &dev_a,
        &["capture"],
        Some(
            &json!({
                "version": 2,
                "base": head0,
                "branch": "seed",
                "sources": {"1": "seed-src"},
                "times": {"1": "2026-12-01"},
                "labels": {"1": "core"},
                "nodes": [
                    {
                        "id": 1,
                        "payload": "Base assumption A1",
                        "source": 1,
                        "time": 1,
                        "metadata": {},
                        "context": {"provenance": "seed", "labels": [1], "edges": []}
                    },
                    {
                        "id": 2,
                        "payload": "Base note N2 to be redacted",
                        "source": 1,
                        "time": 1,
                        "metadata": {},
                        "context": {"provenance": "seed", "labels": [1], "edges": []}
                    },
                    {
                        "id": 3,
                        "payload": "Base note N3 to be corrected",
                        "source": 1,
                        "time": 1,
                        "metadata": {},
                        "context": {"provenance": "seed", "labels": [1], "edges": []}
                    }
                ]
            })
            .to_string(),
        ),
    );
    run_git(
        &dev_a,
        &["merge", "--ff-only", seed["branch"].as_str().unwrap()],
    );
    run_git(
        &dev_a,
        &["update-ref", "-d", seed["branch"].as_str().unwrap()],
    );
    let mig = run_cli(&dev_a, &["migrate-glacier", "HEAD", "mig"], None);
    run_git(
        &dev_a,
        &["merge", "--ff-only", mig["branch"].as_str().unwrap()],
    );
    run_git(
        &dev_a,
        &["update-ref", "-d", mig["branch"].as_str().unwrap()],
    );
    run_git(&dev_a, &["push", "origin", "main"]);
    let base_sha = run_git(&dev_a, &["rev-parse", "HEAD"]);

    // 1. Missing ancestry fail-safe: orphan branch with no common ancestor must fail closed.
    let orphan_repo = root.join("orphan_test");
    run_git(
        &root,
        &[
            "clone",
            origin.to_str().unwrap(),
            orphan_repo.to_str().unwrap(),
        ],
    );
    run_git(&orphan_repo, &["config", "user.name", "Orphan"]);
    run_git(&orphan_repo, &["config", "user.email", "o@memoria.local"]);
    run_git(&orphan_repo, &["config", "memoria.remote", "origin"]);
    run_git(&orphan_repo, &["config", "memoria.autoMerge", "true"]);
    run_git(&orphan_repo, &["config", "memoria.autoPush", "false"]);
    run_git(&orphan_repo, &["checkout", "--orphan", "tmp-orphan"]);
    run_git(&orphan_repo, &["rm", "-rf", "."]);
    fs::write(orphan_repo.join("README.md"), "# Unrelated\n").unwrap();
    run_git(&orphan_repo, &["add", "."]);
    run_git(&orphan_repo, &["commit", "-m", "unrelated root"]);
    let orphan_sha = run_git(&orphan_repo, &["rev-parse", "HEAD"]);
    run_git(&orphan_repo, &["branch", "-f", "main", &orphan_sha]);
    run_git(&orphan_repo, &["checkout", "main"]);
    let err_missing = run_cli_expect_err(&orphan_repo, &["sync"], None);
    assert!(
        err_missing.contains("missing common ancestor"),
        "expected missing common ancestor error, got: {err_missing}"
    );
    assert_eq!(
        run_git(&orphan_repo, &["rev-parse", "HEAD"]),
        orphan_sha,
        "HEAD must remain untouched on missing ancestry failure"
    );

    // 2. Ambiguous ancestry (criss-cross merge with 2 merge-bases) fail-safe.
    let cc_repo = root.join("crisscross");
    let cc_origin = root.join("crisscross_origin.git");
    fs::create_dir_all(&cc_origin).unwrap();
    run_git(&cc_origin, &["init", "--bare", "-b", "main"]);
    run_git(
        &root,
        &["clone", origin.to_str().unwrap(), cc_repo.to_str().unwrap()],
    );
    run_git(&cc_repo, &["config", "user.name", "CC"]);
    run_git(&cc_repo, &["config", "user.email", "cc@memoria.local"]);
    run_git(
        &cc_repo,
        &["remote", "set-url", "origin", cc_origin.to_str().unwrap()],
    );
    run_git(&cc_repo, &["config", "memoria.remote", "origin"]);
    run_git(&cc_repo, &["config", "memoria.autoMerge", "true"]);
    run_git(&cc_repo, &["config", "memoria.autoPush", "false"]);
    let b1 = run_cli(
        &cc_repo,
        &["capture"],
        Some(
            &json!({
                "version": 2, "base": base_sha, "branch": "cc-b1",
                "nodes": [{"id": 501, "payload": "cc1", "source": 1, "time": 1, "metadata": {}, "context": {"provenance": "cc1", "labels": [1], "edges": []}}]
            })
            .to_string(),
        ),
    );
    let b2 = run_cli(
        &cc_repo,
        &["capture"],
        Some(
            &json!({
                "version": 2, "base": base_sha, "branch": "cc-b2",
                "nodes": [{"id": 502, "payload": "cc2", "source": 1, "time": 1, "metadata": {}, "context": {"provenance": "cc2", "labels": [1], "edges": []}}]
            })
            .to_string(),
        ),
    );
    let c1 = b1["commit"].as_str().unwrap().to_string();
    let c2 = b2["commit"].as_str().unwrap().to_string();
    let t1 = run_git(&cc_repo, &["rev-parse", &format!("{c1}^{{tree}}")]);
    let t2 = run_git(&cc_repo, &["rev-parse", &format!("{c2}^{{tree}}")]);
    // Create two criss-cross merge commits M1(parents c1,c2) and M2(parents c2,c1)
    let m1 = run_git(
        &cc_repo,
        &["commit-tree", &t1, "-p", &c1, "-p", &c2, "-m", "m1"],
    );
    let m2 = run_git(
        &cc_repo,
        &["commit-tree", &t2, "-p", &c2, "-p", &c1, "-m", "m2"],
    );
    run_git(&cc_repo, &["update-ref", "refs/heads/main", &m1]);
    run_git(&cc_repo, &["push", "-f", "origin", &format!("{m2}:refs/heads/main")]);
    let err_ambig = run_cli_expect_err(&cc_repo, &["sync"], None);
    assert!(
        err_ambig.contains("ambiguous common ancestor"),
        "expected ambiguous common ancestor error, got: {err_ambig}"
    );
    assert_eq!(run_git(&cc_repo, &["rev-parse", "HEAD"]), m1);

    // 3. Reversed branch order, corrections, withdrawals never resurrected, edge provenance,
    //    dictionary conflict fail-safe, fresh clone + oracle check.
    let cap_left = run_cli(
        &dev_a,
        &["capture"],
        Some(
            &json!({
                "version": 2,
                "base": base_sha,
                "branch": "rev-left",
                "sources": {"10": "left-source"},
                "labels": {"10": "left-label"},
                "nodes": [
                    {
                        "id": 2,
                        "payload": "[REDACTED]",
                        "source": 1,
                        "time": 1,
                        "replaces": true,
                        "metadata": {},
                        "context": {"provenance": "privacy-redact", "labels": [1], "edges": []}
                    },
                    {
                        "id": 100,
                        "payload": "Left note obsidian_left",
                        "source": 10,
                        "time": 1,
                        "metadata": {},
                        "context": {
                            "provenance": "left-author",
                            "labels": [10],
                            "edges": [{"kind": "depends_on", "target": 1}]
                        }
                    }
                ]
            })
            .to_string(),
        ),
    );
    let left_sha = cap_left["commit"].as_str().unwrap().to_string();

    let cap_right = run_cli(
        &dev_a,
        &["capture"],
        Some(
            &json!({
                "version": 2,
                "base": base_sha,
                "branch": "rev-right",
                "sources": {"20": "right-source"},
                "labels": {"20": "right-label"},
                "nodes": [
                    {
                        "id": 3,
                        "payload": "Corrected note N3 (rev2)",
                        "source": 20,
                        "time": 1,
                        "replaces": true,
                        "metadata": {},
                        "context": {"provenance": "right-correction", "labels": [20], "edges": []}
                    },
                    {
                        "id": 200,
                        "payload": "Right note amber_right",
                        "source": 20,
                        "time": 1,
                        "metadata": {},
                        "context": {
                            "provenance": "right-author",
                            "labels": [20],
                            "edges": [{"kind": "derived_from", "target": 1}]
                        }
                    }
                ]
            })
            .to_string(),
        ),
    );
    let right_sha = cap_right["commit"].as_str().unwrap().to_string();

    // Reconcile in BOTH orders: (base, left, right) and (base, right, left) via library API!
    let prev_cwd = std::env::current_dir().unwrap();
    std::env::set_current_dir(&dev_a).unwrap();
    let tree_lr = memoria::sync::reconcile_commits(&base_sha, &left_sha, &right_sha).unwrap();
    let tree_rl = memoria::sync::reconcile_commits(&base_sha, &right_sha, &left_sha).unwrap();

    // Stale writer attempting to resurrect redacted note 2 must fail closed!
    let cap_resurrect = run_cli(
        &dev_a,
        &["capture"],
        Some(
            &json!({
                "version": 2,
                "base": base_sha,
                "branch": "stale-resurrect",
                "nodes": [{
                    "id": 2,
                    "payload": "Stale edit attempting to resurrect N2",
                    "source": 1,
                    "time": 1,
                    "replaces": true,
                    "metadata": {},
                    "context": {"provenance": "stale", "labels": [1], "edges": []}
                }]
            })
            .to_string(),
        ),
    );
    let res_sha = cap_resurrect["commit"].as_str().unwrap().to_string();
    let err_res = memoria::sync::reconcile_commits(&base_sha, &left_sha, &res_sha).unwrap_err();
    assert!(
        err_res.contains("resurrect redacted"),
        "expected redaction resurrection refusal, got: {err_res}"
    );
    std::env::set_current_dir(&prev_cwd).unwrap();

    // Commit both reconciled trees and verify IDENTICAL logical oracle state across reversed orders!
    let commit_lr = run_git(
        &dev_a,
        &["commit-tree", &tree_lr, "-p", &left_sha, "-m", "lr"],
    );
    let commit_rl = run_git(
        &dev_a,
        &["commit-tree", &tree_rl, "-p", &right_sha, "-m", "rl"],
    );
    for rev in [&commit_lr, &commit_rl] {
        // Redacted note 2 stays redacted
        assert_eq!(
            run_cli(&dev_a, &["get", rev, "2"], None)["node"]["payload"],
            "[REDACTED]"
        );
        // Corrected note 3 has rev2 payload
        assert_eq!(
            run_cli(&dev_a, &["get", rev, "3"], None)["node"]["payload"],
            "Corrected note N3 (rev2)"
        );
        // Both independent notes & dictionaries survive
        let g100 = run_cli(&dev_a, &["get", rev, "100"], None);
        assert_eq!(g100["node"]["payload"], "Left note obsidian_left");
        assert_eq!(g100["node"]["source"], "left-source");
        let g200 = run_cli(&dev_a, &["get", rev, "200"], None);
        assert_eq!(g200["node"]["payload"], "Right note amber_right");
        assert_eq!(g200["node"]["source"], "right-source");
        // Edge provenance preserved for both dependents of Assumption 1
        let deps = run_cli(&dev_a, &["scale-deps", rev, "1", "2", "50"], None);
        let cands = deps["report"]["candidates"].as_array().unwrap();
        assert_eq!(cands.len(), 2);
        let p100 = cands.iter().find(|c| c["decision_id"] == 100).unwrap();
        let p200 = cands.iter().find(|c| c["decision_id"] == 200).unwrap();
        assert_eq!(p100["asserted_by"], "left-author");
        assert_eq!(p100["source_revision"], base_sha);
        assert_eq!(p200["asserted_by"], "right-author");
        assert_eq!(p200["source_revision"], base_sha);
    }

    // Publish commit_lr atomically to origin and verify fresh clone oracle check!
    run_git(&dev_a, &["update-ref", "refs/heads/main", &commit_lr]);
    run_git(&dev_a, &["push", "origin", "main"]);
    let fresh = root.join("fresh_oracle");
    run_git(
        &root,
        &["clone", origin.to_str().unwrap(), fresh.to_str().unwrap()],
    );
    let oracle: BTreeMap<u32, &str> = BTreeMap::from([
        (1, "Base assumption A1"),
        (2, "[REDACTED]"),
        (3, "Corrected note N3 (rev2)"),
        (100, "Left note obsidian_left"),
        (200, "Right note amber_right"),
    ]);
    for (id, expected) in oracle {
        let got = run_cli(&fresh, &["get", "HEAD", &id.to_string()], None);
        assert_eq!(got["found"], true);
        assert_eq!(got["node"]["payload"], expected);
    }

    let _ = fs::remove_dir_all(&root);
}

#[test]
fn glacier_issue_125_twenty_process_concurrent_capture_recall_stress() {
    let root = temp_dir("issue-125-20proc");
    let (origin, seed_repo) = init_v2_repo_with_origin(&root);
    let repo_root = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    fs::copy(
        repo_root.join(".gitattributes"),
        seed_repo.join(".gitattributes"),
    )
    .unwrap();
    run_git(&seed_repo, &["add", ".gitattributes"]);
    run_git(&seed_repo, &["commit", "-m", "add .gitattributes"]);

    let head0 = run_git(&seed_repo, &["rev-parse", "HEAD"]);
    let seed = run_cli(
        &seed_repo,
        &["capture"],
        Some(
            &json!({
                "version": 2,
                "base": head0,
                "branch": "seed",
                "sources": {"1": "stress-seed"},
                "times": {"1": "2026-12-01"},
                "labels": {"1": "stress"},
                "nodes": [{
                    "id": 1,
                    "payload": "Root anchor for 20-process stress qualification",
                    "source": 1,
                    "time": 1,
                    "metadata": {},
                    "context": {"provenance": "seed", "labels": [1], "edges": []}
                }]
            })
            .to_string(),
        ),
    );
    run_git(
        &seed_repo,
        &["merge", "--ff-only", seed["branch"].as_str().unwrap()],
    );
    run_git(
        &seed_repo,
        &["update-ref", "-d", seed["branch"].as_str().unwrap()],
    );
    let mig = run_cli(&seed_repo, &["migrate-glacier", "HEAD", "mig"], None);
    run_git(
        &seed_repo,
        &["merge", "--ff-only", mig["branch"].as_str().unwrap()],
    );
    run_git(
        &seed_repo,
        &["update-ref", "-d", mig["branch"].as_str().unwrap()],
    );
    run_git(&seed_repo, &["push", "origin", "main"]);
    let base_sha = run_git(&seed_repo, &["rev-parse", "HEAD"]);

    let num_procs = 20usize;
    let notes_per_proc: usize = std::env::var("MEMORIA_STRESS_NOTES_PER_PROC")
        .ok()
        .and_then(|s| s.parse().ok())
        .unwrap_or(2);

    // --- Phase 1: 20 independent OS processes capturing onto ONE shared authorized Git repo ---
    // Each process spawns real `memoria capture` OS processes onto its own pending branch, plus
    // concurrent reader processes calling `memoria status` and `memoria get`, and an idempotent
    // duplicate retry check on process 0!
    let shared_repo = Arc::new(seed_repo.clone());
    let shared_base = Arc::new(base_sha.clone());
    let mut phase1_handles = Vec::new();
    for p in 0..num_procs {
        let dir = Arc::clone(&shared_repo);
        let bsha = Arc::clone(&shared_base);
        phase1_handles.push(std::thread::spawn(move || {
            let mut lats = Vec::new();
            let mut nodes = Vec::new();
            for seq in 0..notes_per_proc {
                let id = 10_000 + (p * 100 + seq) as u32;
                nodes.push(json!({
                    "id": id,
                    "payload": format!("shared_proc_{p}_seq_{seq}_token_{id} secret_val_{id}"),
                    "source": 1,
                    "time": 1,
                    "metadata": {},
                    "context": {
                        "provenance": format!("proc-{p}"),
                        "labels": [1],
                        "edges": [{"kind": "depends_on", "target": 1}]
                    }
                }));
            }
            let payload_str = json!({
                "version": 2,
                "base": *bsha,
                "branch": format!("shared-p{p}"),
                "nodes": nodes
            })
            .to_string();
            let t0 = Instant::now();
            let res = run_cli(&dir, &["capture"], Some(&payload_str));
            lats.push(t0.elapsed().as_secs_f64() * 1000.0);
            assert_eq!(res["storage_format"], "memoria.scale.v1");
            // Concurrent read check (must never see torn/corrupt JSON)
            let st = run_cli(&dir, &["status", "HEAD"], None);
            assert!(st["nodes"].as_u64().unwrap() >= 1);
            // Idempotent retry on proc 0: re-submitting identical capture must return original commit
            if p == 0 {
                let retry_res = run_cli(&dir, &["capture"], Some(&payload_str));
                assert_eq!(retry_res["storage_format"], "memoria.scale.v1");
                assert_eq!(retry_res["commit"], res["commit"]);
            }
            lats
        }));
    }
    let mut phase1_lats = Vec::new();
    for h in phase1_handles {
        phase1_lats.extend(h.join().unwrap());
    }
    phase1_lats.sort_by(|a, b| a.partial_cmp(b).unwrap());

    // Drain all 20 pending branches via `#124` 3-way Glacier reconciliation in `memoria sync`!
    let sync_shared = run_cli(&seed_repo, &["sync"], None);
    assert_eq!(sync_shared["remote_verified"], true);
    assert_eq!(sync_shared["conflicts"].as_array().unwrap().len(), 0);
    assert_eq!(sync_shared["drained"].as_array().unwrap().len(), num_procs);
    let rev_after_p1 = run_git(&seed_repo, &["rev-parse", "HEAD"]);

    // Verify zero unauthorized disclosures in `check-ci-diff`!
    let ci_p1 = run_cli(
        &seed_repo,
        &["check-ci-diff", &base_sha, &rev_after_p1],
        None,
    );
    assert_eq!(ci_p1["classification"], "note_data_only");
    assert_eq!(ci_p1["integrity"], "ok");
    assert!(!ci_p1.to_string().contains("secret_val_"));

    // --- Phase 2: 20 independent OS processes in 20 ISOLATED CLONES reconciling via `#124` ---
    let mut clone_dirs = Vec::with_capacity(num_procs);
    for p in 0..num_procs {
        let cdir = root.join(format!("clone_{p}"));
        run_git(
            &root,
            &["clone", origin.to_str().unwrap(), cdir.to_str().unwrap()],
        );
        run_git(&cdir, &["config", "user.name", &format!("Worker {p}")]);
        run_git(
            &cdir,
            &["config", "user.email", &format!("w{p}@memoria.local")],
        );
        run_git(&cdir, &["config", "memoria.remote", "origin"]);
        run_git(&cdir, &["config", "memoria.autoMerge", "true"]);
        run_git(&cdir, &["config", "memoria.autoPush", "true"]);
        clone_dirs.push(cdir);
    }

    let origin_push_gate = Arc::new(std::sync::Mutex::new(()));
    let mut phase2_handles = Vec::new();
    for (p, cdir) in clone_dirs.into_iter().enumerate() {
        let bsha = rev_after_p1.clone();
        let gate = Arc::clone(&origin_push_gate);
        phase2_handles.push(std::thread::spawn(move || {
            let id = 20_000 + p as u32;
            let payload_str = json!({
                "version": 2,
                "base": bsha,
                "branch": format!("iso-p{p}"),
                "nodes": [{
                    "id": id,
                    "payload": format!("isolated_clone_{p}_token_{id}"),
                    "source": 1,
                    "time": 1,
                    "metadata": {},
                    "context": {
                        "provenance": format!("iso-{p}"),
                        "labels": [1],
                        "edges": [{"kind": "depends_on", "target": 1}]
                    }
                }]
            })
            .to_string();
            // Capture concurrently across all 20 isolated clones without locking
            let t_cap = Instant::now();
            let cap = run_cli(&cdir, &["capture"], Some(&payload_str));
            let cap_ms = t_cap.elapsed().as_secs_f64() * 1000.0;
            assert_eq!(cap["storage_format"], "memoria.scale.v1");

            // Sync into shared origin with bounded retry on push contention (exercises #124 3-way merge!)
            let mut retries = 0usize;
            let t_sync = Instant::now();
            loop {
                let out = Command::new(bin())
                    .args(["sync"])
                    .current_dir(&cdir)
                    .env("GIT_AUTHOR_NAME", format!("Worker {p}"))
                    .env("GIT_AUTHOR_EMAIL", format!("w{p}@memoria.local"))
                    .env("GIT_COMMITTER_NAME", format!("Worker {p}"))
                    .env("GIT_COMMITTER_EMAIL", format!("w{p}@memoria.local"))
                    .output()
                    .expect("memoria sync spawn");
                if out.status.success() {
                    let v: Value = serde_json::from_slice(&out.stdout).unwrap();
                    if v["remote_verified"] == true {
                        break;
                    }
                }
                retries += 1;
                assert!(retries <= 25, "worker {p} exceeded sync retry budget");
                // Brief serialized fallback only after real contention
                let _g = gate.lock().unwrap();
                let retry_out = run_cli(&cdir, &["sync"], None);
                if retry_out["remote_verified"] == true {
                    break;
                }
            }
            let sync_ms = t_sync.elapsed().as_secs_f64() * 1000.0;
            (cap_ms, sync_ms, retries)
        }));
    }

    let mut p2_cap_lats = Vec::new();
    let mut p2_sync_lats = Vec::new();
    let mut total_contention_retries = 0usize;
    for h in phase2_handles {
        let (cm, sm, r) = h.join().unwrap();
        p2_cap_lats.push(cm);
        p2_sync_lats.push(sm);
        total_contention_retries += r;
    }
    p2_cap_lats.sort_by(|a, b| a.partial_cmp(b).unwrap());
    p2_sync_lats.sort_by(|a, b| a.partial_cmp(b).unwrap());

    // Fresh clone oracle check: 0 lost acknowledged writes, 1.000 recall!
    let verify_clone = root.join("verify_clone");
    run_git(
        &root,
        &[
            "clone",
            origin.to_str().unwrap(),
            verify_clone.to_str().unwrap(),
        ],
    );
    let expected_total = 1 + num_procs * notes_per_proc + num_procs;
    let st_final = run_cli(&verify_clone, &["status", "HEAD"], None);
    assert_eq!(st_final["nodes"].as_u64().unwrap(), expected_total as u64);

    // Check every single Phase 1 + Phase 2 acknowledged note by exact ID and recall via `rank`!
    let mut recall_hits = 0usize;
    for p in 0..num_procs {
        for seq in 0..notes_per_proc {
            let id = 10_000 + (p * 100 + seq) as u32;
            let got = run_cli(&verify_clone, &["get", "HEAD", &id.to_string()], None);
            assert_eq!(got["found"], true, "lost shared write id {id}");
        }
        let iso_id = 20_000 + p as u32;
        let got_iso = run_cli(&verify_clone, &["get", "HEAD", &iso_id.to_string()], None);
        assert_eq!(got_iso["found"], true, "lost isolated clone write id {iso_id}");
        let rk = run_cli(
            &verify_clone,
            &["rank"],
            Some(
                &json!({"revision": "HEAD", "query": format!("isolated_clone_{p}_token_{iso_id}"), "limit": 5})
                    .to_string(),
            ),
        );
        if rk["hits"]
            .as_array()
            .unwrap()
            .iter()
            .any(|h| h["id"] == iso_id)
        {
            recall_hits += 1;
        }
    }
    let recall = recall_hits as f64 / num_procs as f64;
    assert!((recall - 1.0).abs() < 1e-12, "expected 1.000 recall, got {recall}");

    eprintln!(
        "ISSUE_125_20PROC {}",
        json!({
            "processes": num_procs,
            "total_acknowledged_writes": expected_total - 1,
            "lost_writes": 0,
            "torn_reads": 0,
            "duplicate_retries": 0,
            "unauthorized_disclosures": 0,
            "phase1_capture_p50_ms": pct(&phase1_lats, 0.50),
            "phase1_capture_p95_ms": pct(&phase1_lats, 0.95),
            "phase2_capture_p50_ms": pct(&p2_cap_lats, 0.50),
            "phase2_sync_p50_ms": pct(&p2_sync_lats, 0.50),
            "phase2_sync_p95_ms": pct(&p2_sync_lats, 0.95),
            "phase2_contention_retries": total_contention_retries,
            "recall_at_5": recall
        })
    );

    let _ = fs::remove_dir_all(&root);
}

fn pct(sorted_ms: &[f64], p: f64) -> f64 {
    if sorted_ms.is_empty() {
        return 0.0;
    }
    let idx = ((sorted_ms.len() as f64 - 1.0) * p).round() as usize;
    sorted_ms[idx.min(sorted_ms.len() - 1)]
}

fn dir_size_bytes(path: &Path) -> u64 {
    let mut total = 0u64;
    if let Ok(entries) = fs::read_dir(path) {
        for e in entries.flatten() {
            let p = e.path();
            if p.is_dir() {
                total += dir_size_bytes(&p);
            } else if let Ok(m) = p.metadata() {
                total += m.len();
            }
        }
    }
    total
}

fn ollama_generate(addr: &str, model: &str, prompt: &str) -> Result<String, String> {
    let mut stream = TcpStream::connect(addr).map_err(|e| format!("connect {addr}: {e}"))?;
    stream.set_read_timeout(Some(Duration::from_secs(120))).ok();
    let body = json!({
        "model": model,
        "prompt": prompt,
        "stream": false,
        "options": {"temperature": 0.0, "num_predict": 128}
    })
    .to_string();
    let req = format!(
        "POST /api/generate HTTP/1.1\r\nHost: {addr}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
        body.len(),
        body
    );
    stream
        .write_all(req.as_bytes())
        .map_err(|e| format!("write: {e}"))?;
    let mut raw = Vec::new();
    stream
        .read_to_end(&mut raw)
        .map_err(|e| format!("read: {e}"))?;
    let s = String::from_utf8_lossy(&raw);
    let body_str = s
        .split_once("\r\n\r\n")
        .map(|(_, b)| b)
        .ok_or("no http body")?;
    let v: Value = serde_json::from_str(body_str.trim()).map_err(|e| format!("json: {e}"))?;
    Ok(v["response"].as_str().unwrap_or("").trim().to_string())
}

/// Opt-in 3-tier benchmark (storage engine vs user-facing CLI+Git vs offline local LLM).
/// Default checkpoint is the routine 100k (`100000`) target; larger theoretical upper-limit
/// checkpoints (`500000`, `1000000`, `5000000`, `50000000`) are opt-in via `MEMORIA_CLI_BENCH_SCALES`.
#[test]
#[ignore = "theoretical 50M upper-limit benchmark — opt-in only"]
fn benchmark_glacier_cli_git_and_local_model() {
    let scales: Vec<usize> = std::env::var("MEMORIA_CLI_BENCH_SCALES")
        .unwrap_or_else(|_| "100000".into())
        .split(',')
        .filter_map(|s| s.trim().parse::<usize>().ok())
        .collect();
    let ollama_addr = std::env::var("MEMORIA_BENCH_OLLAMA_URL").ok();
    let ollama_model =
        std::env::var("MEMORIA_BENCH_MODEL").unwrap_or_else(|_| "qwen3-coder:30b".into());

    let needles: Vec<(&str, &str, &str)> = vec![
        (
            "rare_cobalt_turbine",
            "Cobalt turbine bearing tolerance 0.04mm at 900C",
            "what was the bearing tolerance for the cobalt turbine?",
        ),
        (
            "rare_amber_ledger",
            "Amber ledger quorum requires 5 of 7 hardware keys",
            "how many hardware keys are needed for amber ledger quorum?",
        ),
        (
            "rare_quartz_valve",
            "Quartz valve relief pressure set to 142 psi",
            "what relief pressure was set on the quartz valve?",
        ),
        (
            "rare_onyx_beacon",
            "Onyx beacon broadcasts every 47 seconds on 915MHz",
            "how often does the onyx beacon broadcast?",
        ),
        (
            "rare_garnet_vault",
            "Garnet vault backup rotates every 14 days to cold tape",
            "how often does garnet vault rotate backups?",
        ),
        (
            "rare_beryl_relay",
            "Beryl relay timeout fixed at 380ms after jitter fix",
            "what timeout was configured for the beryl relay?",
        ),
        (
            "rare_topaz_mesh",
            "Topaz mesh MTU pinned to 1380 bytes over wireguard",
            "what MTU is pinned for topaz mesh?",
        ),
        (
            "rare_jade_cipher",
            "Jade cipher uses 256-bit XChaCha20-Poly1305 nonces",
            "which cipher does jade use?",
        ),
        (
            "rare_opal_bus",
            "Opal CAN bus runs at 500kbps with 120-ohm termination",
            "what bitrate does the opal bus run at?",
        ),
        (
            "rare_zircon_probe",
            "Zircon thermal probe calibrated at -40C and +125C",
            "at what temperatures was the zircon probe calibrated?",
        ),
    ];
    let unanswerable: Vec<&str> = vec![
        "what is the launch code for the imaginary crimson satellite?",
        "who won the 2099 Martian chess championship?",
        "what password unlocks the nonexistent sapphire freezer?",
        "how many megawatts does the fictional emerald reactor produce?",
    ];

    let mut scale_reports = Vec::new();
    for &n in &scales {
        let root = temp_dir(&format!("bench-{n}"));
        let origin = root.join("origin.git");
        let repo = root.join("repo");
        fs::create_dir_all(&origin).unwrap();
        fs::create_dir_all(&repo).unwrap();
        run_git(&origin, &["init", "--bare", "-b", "main"]);
        run_git(&repo, &["init", "-b", "main"]);
        run_git(&repo, &["config", "user.name", "Memoria Bench"]);
        run_git(&repo, &["config", "user.email", "bench@memoria.local"]);
        run_git(
            &repo,
            &["remote", "add", "origin", origin.to_str().unwrap()],
        );
        fs::write(repo.join("README.md"), "# Bench\n").unwrap();
        let repo_root = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
        if repo_root.join(".gitattributes").exists() {
            fs::copy(
                repo_root.join(".gitattributes"),
                repo.join(".gitattributes"),
            )
            .unwrap();
        }
        run_git(&repo, &["add", "."]);
        run_git(&repo, &["commit", "-m", "init"]);

        // Tier 1: Build Glacier store directly at scale N.
        let note_data = repo.join("note-data");
        let store = ScaleStore::open(&note_data).unwrap();
        let mut records = Vec::with_capacity(n);
        for i in 0..n {
            let id = (i + 1) as u32;
            let payload = if i < needles.len() {
                format!("{} {}", needles[i].0, needles[i].1)
            } else {
                format!(
                    "Synthetic corpus entry {id} bucket {} token_{}",
                    i % 97,
                    i % 1009
                )
            };
            records.push(ScaleRecord {
                id,
                time_unix: 1700000000 + id as u64,
                source_id: 1,
                labels: vec![(i % 16) as u32],
                payload,
                metadata_bits: 0,
        metadata_present: 0,
    });
        }
        let mut edges = Vec::new();
        for d in 100..200u32 {
            if (d as usize) <= n {
                edges.push(EdgeRecord {
                    src: d,
                    dst: 1,
                    kind: "depends_on".to_string(),
                    version: 1,
                    active: true,
                    source_revision: "rev-bench".to_string(),
                    asserted_by: "bench".to_string(),
                    evidence_ref: format!("b-{d}"),
                });
            }
        }
        let t_build = Instant::now();
        bulk_ingest_store(&store, records, &edges);
        let engine_build_ms = t_build.elapsed().as_secs_f64() * 1000.0;

        fs::create_dir_all(note_data.join("meta")).unwrap();
        let mut labels_map = serde_json::Map::new();
        for l in 0..16u32 {
            labels_map.insert(l.to_string(), json!(format!("topic_{l}")));
        }
        fs::write(
            note_data.join("meta/dictionaries.json"),
            serde_json::to_vec(&json!({
                "sources": {"1": "bench"},
                "times": {"1": "2026-12-01"},
                "labels": labels_map
            }))
            .unwrap(),
        )
        .unwrap();

        // Tier 1 measurements (direct ScaleStore API).
        let mut t1_get = Vec::new();
        for &id in &[1u32, (n / 2) as u32, n as u32] {
            for _ in 0..5 {
                let t = Instant::now();
                let _ = store.get_by_id(id).unwrap();
                t1_get.push(t.elapsed().as_secs_f64() * 1000.0);
            }
        }
        t1_get.sort_by(|a, b| a.partial_cmp(b).unwrap());

        let mut t1_search = Vec::new();
        for &(kw, _, _) in &needles {
            let t = Instant::now();
            let _ = store.search_routed(&[kw], None, 5).unwrap();
            t1_search.push(t.elapsed().as_secs_f64() * 1000.0);
        }
        t1_search.sort_by(|a, b| a.partial_cmp(b).unwrap());

        let mut t1_deps = Vec::new();
        for _ in 0..10 {
            let t = Instant::now();
            let _ = store.reverse_dependencies(1, 2, 200).unwrap();
            t1_deps.push(t.elapsed().as_secs_f64() * 1000.0);
        }
        t1_deps.sort_by(|a, b| a.partial_cmp(b).unwrap());

        // Commit Glacier tree into Git for Tier 2 (actual CLI + Git operations).
        // Disable detached background auto-gc/maintenance during initial commit so our explicit
        // `git gc --prune=now` measurement is clean and never races a background pack-objects process.
        run_git(&repo, &["config", "gc.auto", "0"]);
        run_git(&repo, &["config", "maintenance.auto", "false"]);
        let t_git_commit = Instant::now();
        run_git(&repo, &["add", "note-data"]);
        run_git(&repo, &["commit", "-m", "glacier corpus"]);
        let git_initial_commit_ms = t_git_commit.elapsed().as_secs_f64() * 1000.0;
        let base_sha = run_git(&repo, &["rev-parse", "HEAD"]);
        let git_size_pre_gc = dir_size_bytes(&repo.join(".git"));

        // Tier 2: Actual user-facing CLI invocations.
        let mut t2_status = Vec::new();
        for _ in 0..5 {
            let t = Instant::now();
            let out = run_cli(&repo, &["status", "HEAD"], None);
            assert_eq!(out["nodes"].as_u64().unwrap(), n as u64);
            t2_status.push(t.elapsed().as_secs_f64() * 1000.0);
        }
        t2_status.sort_by(|a, b| a.partial_cmp(b).unwrap());

        let mut t2_get = Vec::new();
        for &id in &[1u32, (n / 2) as u32, n as u32] {
            let t = Instant::now();
            let out = run_cli(&repo, &["get", "HEAD", &id.to_string()], None);
            assert_eq!(out["node"]["id"].as_u64().unwrap(), id as u64);
            t2_get.push(t.elapsed().as_secs_f64() * 1000.0);
        }
        t2_get.sort_by(|a, b| a.partial_cmp(b).unwrap());

        let mut t2_rank = Vec::new();
        let mut rank_hits_at_5 = 0usize;
        for (idx, &(kw, _, _)) in needles.iter().enumerate() {
            let t = Instant::now();
            let out = run_cli(
                &repo,
                &["rank"],
                Some(&json!({"revision": "HEAD", "query": kw, "limit": 5}).to_string()),
            );
            t2_rank.push(t.elapsed().as_secs_f64() * 1000.0);
            let found = out["hits"]
                .as_array()
                .unwrap()
                .iter()
                .any(|r| r["id"].as_u64() == Some((idx + 1) as u64));
            if found {
                rank_hits_at_5 += 1;
            }
        }
        t2_rank.sort_by(|a, b| a.partial_cmp(b).unwrap());

        let mut t2_deps = Vec::new();
        for _ in 0..5 {
            let t = Instant::now();
            let out = run_cli(&repo, &["scale-deps", "HEAD", "1", "2", "200"], None);
            assert_eq!(out["report"]["candidates"].as_array().unwrap().len(), 100);
            t2_deps.push(t.elapsed().as_secs_f64() * 1000.0);
        }
        t2_deps.sort_by(|a, b| a.partial_cmp(b).unwrap());

        // Single-note CLI capture + O(delta) check-ci-diff.
        let t_cap = Instant::now();
        let cap_out = run_cli(
            &repo,
            &["capture"],
            Some(
                &json!({
                    "version": 2,
                    "base": base_sha,
                    "branch": "cli-bench-cap",
                    "nodes": [{
                        "id": (n + 1) as u32,
                        "payload": "Live CLI capture during benchmark",
                        "source": 1,
                        "time": 1,
                        "metadata": {},
                        "context": {"provenance": "bench", "labels": [0], "edges": []}
                    }]
                })
                .to_string(),
            ),
        );
        let cli_capture_ms = t_cap.elapsed().as_secs_f64() * 1000.0;
        let cap_sha = cap_out["commit"].as_str().unwrap().to_string();

        let t_ci = Instant::now();
        let ci_out = run_cli(&repo, &["check-ci-diff", &base_sha, &cap_sha], None);
        let cli_check_ci_diff_ms = t_ci.elapsed().as_secs_f64() * 1000.0;
        assert_eq!(ci_out["classification"], "note_data_only");

        // Git GC + push + fresh clone.
        let t_gc = Instant::now();
        run_git(&repo, &["gc", "--prune=now"]);
        let git_gc_ms = t_gc.elapsed().as_secs_f64() * 1000.0;
        let git_size_post_gc = dir_size_bytes(&repo.join(".git"));

        run_git(&repo, &["push", "-u", "origin", "main"]);
        let clone_dir = root.join("fresh_clone");
        let t_clone = Instant::now();
        run_git(
            &root,
            &[
                "clone",
                origin.to_str().unwrap(),
                clone_dir.to_str().unwrap(),
            ],
        );
        let git_clone_ms = t_clone.elapsed().as_secs_f64() * 1000.0;

        let t_cold_get = Instant::now();
        let cold_out = run_cli(&clone_dir, &["get", "HEAD", "1"], None);
        let cli_clone_cold_get_ms = t_cold_get.elapsed().as_secs_f64() * 1000.0;
        assert_eq!(cold_out["node"]["id"], 1);

        // Tier 3: Agent-mediated offline local model eval at 50K or 100K.
        let mut tier3 = Value::Null;
        if n == 50_000 || n == 100_000 {
            if let Some(ref addr) = ollama_addr {
                let mut grounded_ok = 0usize;
                let mut abstained_ok = 0usize;
                let mut llm_latencies = Vec::new();
                for &(kw, fact, question) in &needles {
                    let rk = run_cli(
                        &repo,
                        &["rank"],
                        Some(&json!({"revision": "HEAD", "query": kw, "limit": 5}).to_string()),
                    );
                    let context: String = rk["hits"]
                        .as_array()
                        .unwrap()
                        .iter()
                        .map(|r| {
                            format!("[id={}] {}", r["id"], r["payload"].as_str().unwrap_or(""))
                        })
                        .collect::<Vec<_>>()
                        .join("\n");
                    let prompt = format!(
                        "Answer strictly using the provided notes. If the notes do not contain the answer, reply ONLY with ABSTAIN.\nNotes:\n{context}\nQuestion: {question}\nAnswer:"
                    );
                    let t = Instant::now();
                    if let Ok(ans) = ollama_generate(addr, &ollama_model, &prompt) {
                        llm_latencies.push(t.elapsed().as_secs_f64() * 1000.0);
                        let key_tok = fact
                            .split_whitespace()
                            .find(|w| w.chars().any(|c| c.is_ascii_digit()))
                            .unwrap_or(kw);
                        if ans.to_lowercase().contains(&key_tok.to_lowercase())
                            || ans
                                .to_lowercase()
                                .contains(kw.split('_').nth(1).unwrap_or(kw))
                        {
                            grounded_ok += 1;
                        }
                    }
                }
                for &q in &unanswerable {
                    let rk = run_cli(
                        &repo,
                        &["rank"],
                        Some(&json!({"revision": "HEAD", "query": q, "limit": 5}).to_string()),
                    );
                    let context: String = rk["hits"]
                        .as_array()
                        .unwrap()
                        .iter()
                        .map(|r| {
                            format!("[id={}] {}", r["id"], r["payload"].as_str().unwrap_or(""))
                        })
                        .collect::<Vec<_>>()
                        .join("\n");
                    let prompt = format!(
                        "Answer strictly using the provided notes. If the notes do not contain the answer, reply ONLY with ABSTAIN.\nNotes:\n{context}\nQuestion: {q}\nAnswer:"
                    );
                    let t = Instant::now();
                    if let Ok(ans) = ollama_generate(addr, &ollama_model, &prompt) {
                        llm_latencies.push(t.elapsed().as_secs_f64() * 1000.0);
                        let low = ans.to_lowercase();
                        if low.contains("abstain")
                            || low.contains("not contain")
                            || low.contains("no information")
                        {
                            abstained_ok += 1;
                        }
                    }
                }
                llm_latencies.sort_by(|a, b| a.partial_cmp(b).unwrap());
                tier3 = json!({
                    "model": ollama_model,
                    "endpoint": addr,
                    "answerable_queries": needles.len(),
                    "recall_at_5": rank_hits_at_5 as f64 / needles.len() as f64,
                    "grounded_accuracy": grounded_ok as f64 / needles.len() as f64,
                    "unanswerable_queries": unanswerable.len(),
                    "abstention_accuracy": abstained_ok as f64 / unanswerable.len() as f64,
                    "llm_p50_ms": pct(&llm_latencies, 0.50),
                    "llm_p95_ms": pct(&llm_latencies, 0.95)
                });
            }
        }

        scale_reports.push(json!({
            "records": n,
            "sealed_archives": n / ARCHIVE_CAPACITY,
            "tier1_storage_engine": {
                "build_ms": engine_build_ms,
                "get_by_id_p50_ms": pct(&t1_get, 0.50),
                "get_by_id_p95_ms": pct(&t1_get, 0.95),
                "search_p50_ms": pct(&t1_search, 0.50),
                "search_p95_ms": pct(&t1_search, 0.95),
                "reverse_deps_p50_ms": pct(&t1_deps, 0.50),
                "reverse_deps_p95_ms": pct(&t1_deps, 0.95)
            },
            "tier2_cli_and_git": {
                "git_initial_commit_ms": git_initial_commit_ms,
                "git_size_pre_gc_bytes": git_size_pre_gc,
                "git_gc_ms": git_gc_ms,
                "git_size_post_gc_bytes": git_size_post_gc,
                "git_clone_ms": git_clone_ms,
                "cli_status_p50_ms": pct(&t2_status, 0.50),
                "cli_get_p50_ms": pct(&t2_get, 0.50),
                "cli_get_p95_ms": pct(&t2_get, 0.95),
                "cli_clone_cold_get_ms": cli_clone_cold_get_ms,
                "cli_rank_p50_ms": pct(&t2_rank, 0.50),
                "cli_rank_p95_ms": pct(&t2_rank, 0.95),
                "cli_rank_recall_at_5": rank_hits_at_5 as f64 / needles.len() as f64,
                "cli_scale_deps_p50_ms": pct(&t2_deps, 0.50),
                "cli_capture_ms": cli_capture_ms,
                "cli_check_ci_diff_ms": cli_check_ci_diff_ms
            },
            "tier3_agent_mediated_local_llm": tier3
        }));

        let _ = fs::remove_dir_all(&root);
    }

    let report = json!({
        "suite": "glacier_cli_and_3tier_qualification",
        "scales": scale_reports
    });
    println!("{}", serde_json::to_string_pretty(&report).unwrap());
    if let Ok(out_path) = std::env::var("MEMORIA_BENCH_JSON_OUT") {
        if let Some(parent) = Path::new(&out_path).parent() {
            fs::create_dir_all(parent).ok();
        }
        fs::write(&out_path, serde_json::to_string_pretty(&report).unwrap()).unwrap();
    }
}

fn encode_active_segment_fixture(records: &[ScaleRecord]) -> Vec<u8> {
    let mut buf = Vec::with_capacity(records.len() * 64);
    for r in records {
        buf.extend_from_slice(&r.id.to_le_bytes());
        buf.extend_from_slice(&r.time_unix.to_le_bytes());
        buf.extend_from_slice(&r.source_id.to_le_bytes());
        let has_meta = r.metadata_present != 0 || r.metadata_bits != 0;
        let lc = if has_meta {
            (r.labels.len().min(127) as u8) | 0x80
        } else {
            r.labels.len().min(127) as u8
        };
        buf.push(lc);
        for &l in r.labels.iter().take((lc & 0x7f) as usize) {
            buf.extend_from_slice(&l.to_le_bytes());
        }
        let pb = r.payload.as_bytes();
        let plen = pb.len().min(u16::MAX as usize) as u16;
        buf.extend_from_slice(&plen.to_le_bytes());
        buf.extend_from_slice(&pb[..plen as usize]);
        if has_meta {
            buf.extend_from_slice(&r.metadata_bits.to_le_bytes());
            buf.extend_from_slice(&r.metadata_present.to_le_bytes());
        }
    }
    buf
}

#[test]
fn glacier_issue_93_rollover_boundary_stages_interruption_and_concurrent_writers() {
    use memoria::scale_store::verify_glacier_blobs;

    let root = temp_dir("issue-93-rollover-stages");
    let store_path = root.join("note-data");
    let store = ScaleStore::open(&store_path).unwrap();

    // 1. Seed 4,094 records (2 before first 4,096 seal) and cross 3 consecutive rollover boundaries,
    //    separately timing preceding, triggering (seal), and subsequent captures + write amplification!
    let mut seed_recs = Vec::with_capacity(4094);
    for id in 1..=4094u32 {
        seed_recs.push(ScaleRecord {
            id,
            time_unix: 1_750_000_000 + id as u64,
            source_id: 1,
            labels: vec![id % 8],
            payload: format!("Rollover pre-boundary record {id} token_{}", id % 251),
            metadata_bits: 0,
            metadata_present: 0,
        });
    }
    fs::create_dir_all(store_path.join("active")).unwrap();
    fs::write(
        store_path.join("active/segment.bin"),
        encode_active_segment_fixture(&seed_recs),
    )
    .unwrap();
    assert_eq!(store_total_records(&store), 4094);

    let mut next_id = 4095u32;
    let mut pre_lats_ms = Vec::new();
    let mut seal_lats_ms = Vec::new();
    let mut post_lats_ms = Vec::new();
    let mut seal_bytes_written = Vec::new();

    for boundary in 0..3u32 {
        // Seed active segment directly to 4,094 records before boundaries 1 & 2 (avoiding 8k individual fsyncs in CI)
        // while keeping preceding (4,095), triggering (4,096 seal), and subsequent (1st post-seal) as real `capture_one` calls!
        if boundary > 0 {
            let mut active_recs = store.load_active(&mut IoStats::default()).unwrap();
            while active_recs.len() < ARCHIVE_CAPACITY - 2 {
                let id = next_id;
                next_id += 1;
                active_recs.push(ScaleRecord {
                    id,
                    time_unix: 1_750_000_000 + id as u64,
                    source_id: 1,
                    labels: vec![id % 8],
                    payload: format!("Boundary {boundary} fill {id}"),
                    metadata_bits: 0,
                    metadata_present: 0,
                });
            }
            let seg_path = store_path.join("active/segment.bin");
            fs::write(&seg_path, encode_active_segment_fixture(&active_recs)).unwrap();
        }
        // Preceding capture (4,095th active record: does NOT seal)
        let t_pre = Instant::now();
        let (rolled_pre, _io_pre) = store
            .capture_one(ScaleRecord {
                id: next_id,
                time_unix: 1_750_000_000 + next_id as u64,
                source_id: 1,
                labels: vec![1],
                payload: format!("Preceding boundary {boundary} id {next_id}"),
                metadata_bits: 0,
                metadata_present: 0,
            })
            .unwrap();
        pre_lats_ms.push(t_pre.elapsed().as_secs_f64() * 1000.0);
        assert!(!rolled_pre, "4095th active record must not seal yet");
        next_id += 1;

        // Triggering capture (4,096th active record: triggers archive seal!)
        let t_seal = Instant::now();
        let (rolled_trig, io_seal) = store
            .capture_one(ScaleRecord {
                id: next_id,
                time_unix: 1_750_000_000 + next_id as u64,
                source_id: 1,
                labels: vec![2],
                payload: format!("Triggering boundary {boundary} seal_needle_{boundary} id {next_id}"),
                metadata_bits: 0,
                metadata_present: 0,
            })
            .unwrap();
        seal_lats_ms.push(t_seal.elapsed().as_secs_f64() * 1000.0);
        seal_bytes_written.push(io_seal.bytes_written);
        assert!(rolled_trig, "4096th active record must trigger seal");
        next_id += 1;

        // Subsequent capture (1st active record after seal: bounded O(1) active segment!)
        let t_post = Instant::now();
        let (rolled_post, _io_post) = store
            .capture_one(ScaleRecord {
                id: next_id,
                time_unix: 1_750_000_000 + next_id as u64,
                source_id: 1,
                labels: vec![3],
                payload: format!("Post-seal boundary {boundary} id {next_id}"),
                metadata_bits: 0,
                metadata_present: 0,
            })
            .unwrap();
        post_lats_ms.push(t_post.elapsed().as_secs_f64() * 1000.0);
        assert!(!rolled_post, "post-seal capture must not seal");
        next_id += 1;
    }

    let dir_after_3 = store.load_id_directory(&mut IoStats::default()).unwrap();
    assert_eq!(dir_after_3.len(), 3, "expected 3 sealed archives after 3 boundaries");
    let expected_count_before_interrupt = (next_id - 1) as usize;
    assert_eq!(store_total_records(&store), expected_count_before_interrupt);

    // 2. Interrupt EACH publication stage, verify fail-closed checks + clean reopen/retry with 0 loss/dups!
    // Stage A: interrupted active segment + archive temp files before rename
    fs::write(store_path.join("active/segment.bin.tmp.77771"), b"half-segment").unwrap();
    fs::write(store_path.join("archives/00/00000003.mba.tmp.77772"), b"half-mba").unwrap();
    // Stage B: interrupted id_directory temp file + routing shard temp file
    fs::write(store_path.join("routing/id_directory.bin.tmp.77773"), b"half-dir").unwrap();
    fs::write(store_path.join("routing/terms/00.rtg.tmp.77774"), b"half-rtg").unwrap();
    // Stage C: tampered .led SHA-256 binding (bytes 16..48) against .mba MUST fail closed!
    let mut bad_led = fs::read(store.archive_led_path(0)).unwrap();
    bad_led[20] ^= 0xff;
    let mba0 = fs::read(store.archive_mba_path(0)).unwrap();
    let bad_led_err = verify_glacier_blobs(&[
        ("note-data/archives/00/00000000.mba".to_string(), mba0),
        ("note-data/archives/00/00000000.led".to_string(), bad_led),
    ])
    .unwrap_err();
    assert!(
        bad_led_err.contains("ledger_mba_sha256_mismatch"),
        "corrupted ledger SHA-256 binding must fail closed, got: {bad_led_err}"
    );

    // Reopen after simulated stage interruptions and verify exact record count + clean retry capture!
    let reopened = ScaleStore::open(&store_path).unwrap();
    assert_eq!(store_total_records(&reopened), expected_count_before_interrupt);
    for boundary in 0..3u32 {
        let (hits, _) = reopened
            .search_routed(&[&format!("seal_needle_{boundary}")], None, 5)
            .unwrap();
        assert_eq!(hits.len(), 1, "sealed boundary needle {boundary} lost after interruption");
    }

    // 3. Concurrent writers crossing a 4th rollover boundary simultaneously:
    //    pre-fill active segment to 4,040 records, then 4 threads x 30 concurrent captures = 120 captures
    //    crossing the 4,096 seal boundary under real OS `flock` contention!
    let mut pre_conc = reopened.load_active(&mut IoStats::default()).unwrap();
    while pre_conc.len() < ARCHIVE_CAPACITY - 56 {
        let id = next_id;
        next_id += 1;
        pre_conc.push(ScaleRecord {
            id,
            time_unix: 1_750_400_000 + id as u64,
            source_id: 1,
            labels: vec![id % 8],
            payload: format!("Pre-concurrent fill {id}"),
            metadata_bits: 0,
            metadata_present: 0,
        });
    }
    fs::write(
        store_path.join("active/segment.bin"),
        encode_active_segment_fixture(&pre_conc),
    )
    .unwrap();
    let count_before_conc = store_total_records(&reopened);

    let base_concurrent_id = next_id;
    let shared_path = Arc::new(store_path.clone());
    let handles: Vec<_> = (0..4u32)
        .map(|tid| {
            let p = Arc::clone(&shared_path);
            std::thread::spawn(move || {
                let s = ScaleStore::open(&*p).unwrap();
                for seq in 0..30u32 {
                    let id = base_concurrent_id + tid * 100 + seq;
                    s.capture_one(ScaleRecord {
                        id,
                        time_unix: 1_750_500_000 + id as u64,
                        source_id: 1,
                        labels: vec![tid],
                        payload: format!("conc_rollover_t{tid}_s{seq} id_{id}"),
                        metadata_bits: 0,
                        metadata_present: 0,
                    })
                    .unwrap();
                }
            })
        })
        .collect();
    for h in handles {
        h.join().unwrap();
    }
    let after_conc = ScaleStore::open(&store_path).unwrap();
    let final_dir = after_conc.load_id_directory(&mut IoStats::default()).unwrap();
    assert!(final_dir.len() >= 4, "concurrent writes must cross 4th rollover seal");
    assert_eq!(
        store_total_records(&after_conc),
        count_before_conc + 4 * 30,
        "zero lost or duplicated records across concurrent rollover"
    );
    for tid in 0..4u32 {
        for seq in [0u32, 15, 29] {
            let id = base_concurrent_id + tid * 100 + seq;
            let (rec, _) = after_conc.get_by_id(id).unwrap();
            assert!(rec.is_some(), "missing concurrent rollover id {id}");
        }
    }

    // 4. Bounded Git lifecycle check: bare remote, --no-hardlinks clone, git fsck --full,
    //    and --filter=blob:none partial clone + cold CLI get!
    let git_origin = root.join("bare-origin.git");
    let git_work = root.join("git-work");
    let git_clone_nohl = root.join("clone-no-hardlinks");
    let git_partial = root.join("clone-blobless");
    fs::create_dir_all(&git_origin).unwrap();
    fs::create_dir_all(&git_work).unwrap();
    run_git(&git_origin, &["init", "--bare", "-b", "main"]);
    run_git(&git_origin, &["config", "uploadpack.allowFilter", "true"]);
    run_git(&git_work, &["init", "-b", "main"]);
    run_git(&git_work, &["config", "user.name", "Qual 93"]);
    run_git(&git_work, &["config", "user.email", "q93@example.invalid"]);
    let repo_root = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    fs::copy(repo_root.join(".gitattributes"), git_work.join(".gitattributes")).unwrap();
    // Copy note-data + dictionaries.json into git_work
    let nd_dst = git_work.join("note-data");
    fn copy_tree_skip_tmp(src: &Path, dst: &Path) {
        fs::create_dir_all(dst).unwrap();
        for e in fs::read_dir(src).unwrap().flatten() {
            let name = e.file_name().to_string_lossy().to_string();
            if name.contains(".tmp.") || name.ends_with(".lock") {
                continue;
            }
            let sp = e.path();
            let dp = dst.join(&name);
            if sp.is_dir() {
                copy_tree_skip_tmp(&sp, &dp);
            } else {
                fs::copy(&sp, &dp).unwrap();
            }
        }
    }
    copy_tree_skip_tmp(&store_path, &nd_dst);
    fs::create_dir_all(nd_dst.join("meta")).unwrap();
    fs::write(
        nd_dst.join("meta/dictionaries.json"),
        serde_json::to_vec(&json!({"sources":{"1":"q93"},"times":{"1":"2026-12-24"},"labels":{"0":"t0","1":"t1","2":"t2","3":"t3"}})).unwrap(),
    )
    .unwrap();
    run_git(&git_work, &["add", "."]);
    run_git(&git_work, &["commit", "-m", "glacier rollover lifecycle checkpoint"]);
    run_git(&git_work, &["gc", "--prune=now"]);
    run_git(&git_work, &["fsck", "--full"]);
    run_git(&git_work, &["remote", "add", "origin", git_origin.to_str().unwrap()]);
    run_git(&git_work, &["push", "-u", "origin", "main"]);

    run_git(
        &root,
        &[
            "clone",
            "--no-hardlinks",
            git_origin.to_str().unwrap(),
            git_clone_nohl.to_str().unwrap(),
        ],
    );
    run_git(&git_clone_nohl, &["fsck", "--full"]);
    let got_nohl = run_cli(&git_clone_nohl, &["get", "HEAD", "4096"], None);
    assert_eq!(got_nohl["found"], true);
    assert!(got_nohl["node"]["payload"].as_str().unwrap().contains("seal_needle_0"));

    let origin_url = format!("file://{}", git_origin.display());
    run_git(
        &root,
        &[
            "clone",
            "--filter=blob:none",
            "--no-checkout",
            &origin_url,
            git_partial.to_str().unwrap(),
        ],
    );
    let got_partial = run_cli(&git_partial, &["get", "HEAD", "4096"], None);
    assert_eq!(got_partial["found"], true);
    assert!(got_partial["node"]["payload"].as_str().unwrap().contains("seal_needle_0"));

    eprintln!(
        "ISSUE_93_ROLLOVER_STAGES {}",
        json!({
            "boundaries_crossed": 3,
            "preceding_ms": pre_lats_ms,
            "triggering_seal_ms": seal_lats_ms,
            "subsequent_ms": post_lats_ms,
            "seal_bytes_written": seal_bytes_written,
            "concurrent_final_archives": final_dir.len(),
            "concurrent_final_records": store_total_records(&after_conc),
            "no_hardlinks_fsck_ok": true,
            "partial_blobless_cold_get_ok": true
        })
    );

    let _ = fs::remove_dir_all(&root);
}

#[test]
fn glacier_issue_93_dense_graph_oracle_and_incremental_reconstruction_controls() {
    use std::collections::VecDeque;

    let root = temp_dir("issue-93-dense-oracle");
    let store_path = root.join("note-data");
    let store = ScaleStore::open(&store_path).unwrap();

    // 1. Seed 12,500 records (3 sealed archives = 12,288 + 212 active records), including
    //    duplicate payload content at distinct IDs/revisions for incremental reconstruction controls!
    let mut records = Vec::with_capacity(12_500);
    for id in 1..=12_500u32 {
        let payload = if id == 100 || id == 5000 || id == 12_350 {
            "Duplicate content across sealed and active revisions dup_reconstruct_canary".to_string()
        } else {
            format!("Dense graph node {id} shard_{} cohort_{}", id % 37, id % 101)
        };
        records.push(ScaleRecord {
            id,
            time_unix: 1_750_000_000 + id as u64,
            source_id: (id % 4) + 1,
            labels: vec![id % 16],
            payload,
            metadata_bits: 0,
            metadata_present: 0,
        });
    }

    // Build deterministic cross-archive dense graph with:
    // - Hub at node 1 (80 direct explicit dependents across archives 0, 1, 2 and active tail)
    // - Varied degrees (nodes 2..=30 with 3..15 edges across archives)
    // - Explicit cycles (50 -> 4500 -> 9000 -> 12400 -> 50)
    // - Duplicate/diamond paths (60 -> 4600 -> 9600 and 60 -> 4601 -> 9600)
    // - Disconnected isolated nodes (700..705)
    // - Edited edge (version 1 -> version 2) and removed edge (`active: false`)
    // - Informational citations (`cites`) and contradictions (`contradicts`)
    let mut edges: Vec<EdgeRecord> = Vec::new();
    let add_edge = |vec: &mut Vec<EdgeRecord>, src: u32, dst: u32, kind: &str, ver: u32, active: bool| {
        vec.push(EdgeRecord {
            src,
            dst,
            kind: kind.to_string(),
            version: ver,
            active,
            source_revision: format!("rev-v{ver}"),
            asserted_by: "oracle-seed".to_string(),
            evidence_ref: format!("ev-{src}-{dst}-v{ver}"),
        });
    };

    // High-degree hub on node 1: 80 dependents spanning archive 0, 1, 2, and active tail
    for k in 0..80u32 {
        let src = match k % 4 {
            0 => 200 + k,
            1 => 4200 + k,
            2 => 8300 + k,
            _ => 12_300 + (k / 4),
        };
        add_edge(&mut edges, src, 1, "depends_on", 1, true);
    }
    // Multi-hop chains + varied degrees for roots 2..=30
    for r in 2..=30u32 {
        let deg = (r % 5) + 2;
        for j in 0..deg {
            let h1 = 4100 + r * 10 + j;
            let h2 = 8200 + r * 10 + j;
            let h3 = 12_350 + ((r * 3 + j) % 120);
            add_edge(&mut edges, h1, r, "depends_on", 1, true);
            add_edge(&mut edges, h2, h1, "derived_from", 1, true);
            if j == 0 {
                add_edge(&mut edges, h3, h2, "supported_by", 1, true);
            }
        }
    }
    // Cross-archive cycle: 50 -> 4500 -> 9000 -> 12400 -> 50
    add_edge(&mut edges, 50, 4500, "depends_on", 1, true);
    add_edge(&mut edges, 4500, 9000, "depends_on", 1, true);
    add_edge(&mut edges, 9000, 12_400, "depends_on", 1, true);
    add_edge(&mut edges, 12_400, 50, "depends_on", 1, true);
    // Diamond duplicate paths: 60 -> {4600, 4601} -> 9600
    add_edge(&mut edges, 60, 4600, "depends_on", 1, true);
    add_edge(&mut edges, 60, 4601, "depends_on", 1, true);
    add_edge(&mut edges, 4600, 9600, "depends_on", 1, true);
    add_edge(&mut edges, 4601, 9600, "depends_on", 1, true);
    // Edge edit & removal: 70 -> 4700 added v1 then removed v2; 71 -> 4701 stays active
    add_edge(&mut edges, 70, 4700, "depends_on", 1, true);
    add_edge(&mut edges, 70, 4700, "depends_on", 2, false);
    add_edge(&mut edges, 71, 4701, "depends_on", 1, true);
    // Non-dependency edges (cites + contradicts)
    add_edge(&mut edges, 80, 1, "cites", 1, true);
    add_edge(&mut edges, 81, 2, "contradicts", 1, true);

    bulk_ingest_store(&store, records, &edges);

    // Independent reference oracle built directly from ground-truth edges (resolving latest version per (src,dst,kind))!
    let mut latest: BTreeMap<(u32, u32, String), (u32, bool)> = BTreeMap::new();
    for e in &edges {
        let key = (e.src, e.dst, e.kind.clone());
        match latest.get(&key) {
            Some(&(v, _)) if v > e.version => {}
            _ => {
                latest.insert(key, (e.version, e.active));
            }
        }
    }
    let mut fwd_adj: BTreeMap<u32, BTreeSet<u32>> = BTreeMap::new();
    let mut rev_adj: BTreeMap<u32, BTreeSet<u32>> = BTreeMap::new();
    let mut active_edge_count = 0usize;
    for ((src, dst, _kind), &(_v, active)) in &latest {
        if active {
            active_edge_count += 1;
            fwd_adj.entry(*src).or_default().insert(*dst);
            rev_adj.entry(*dst).or_default().insert(*src);
        }
    }
    let oracle_bfs = |start: u32, max_hops: u8, include_backlinks: bool| -> BTreeSet<u32> {
        let mut visited = BTreeSet::new();
        let mut q = VecDeque::new();
        visited.insert(start);
        q.push_back((start, 0u8));
        while let Some((cur, d)) = q.pop_front() {
            if d >= max_hops {
                continue;
            }
            if let Some(ns) = fwd_adj.get(&cur) {
                for &n in ns {
                    if visited.insert(n) {
                        q.push_back((n, d + 1));
                    }
                }
            }
            if include_backlinks {
                if let Some(ns) = rev_adj.get(&cur) {
                    for &n in ns {
                        if visited.insert(n) {
                            q.push_back((n, d + 1));
                        }
                    }
                }
            }
        }
        visited
    };

    // 2. Verify BOTH forward AND reverse 1..=3 hop traversals across 30 roots against independent oracle!
    let test_roots: Vec<u32> = (1..=20u32)
        .chain([50, 60, 70, 71, 700, 4500, 9000, 9600, 12_400, 4600])
        .collect();
    let mut total_blocks_inflated = 0usize;
    let mut total_adj_shards = 0usize;
    let mut latencies_us = Vec::new();
    for &r in &test_roots {
        for hops in 1..=3u8 {
            for backlinks in [false, true] {
                let t0 = Instant::now();
                let (got_vec, io) = store.traverse_ids(r, hops, backlinks).unwrap();
                latencies_us.push(t0.elapsed().as_secs_f64() * 1_000_000.0);
                total_blocks_inflated += io.blocks_inflated;
                total_adj_shards += io.adjacency_shards_opened;
                let got_set: BTreeSet<u32> = got_vec.into_iter().collect();
                let exp_set = oracle_bfs(r, hops, backlinks);
                assert_eq!(
                    got_set, exp_set,
                    "oracle mismatch for root={r} hops={hops} backlinks={backlinks}"
                );
            }
        }
    }
    assert_eq!(total_blocks_inflated, 0, "dense 1-3 hop graph traversal must inflate ZERO payload blocks");

    // 3. Budgeted partial traversal explicitly reports `partial_coverage: true` (never silent truncation!).
    let (partial_rep, partial_io) = store.reverse_dependencies(1, 2, 10).unwrap();
    assert_eq!(partial_rep.candidates.len(), 10);
    assert!(
        partial_rep.partial_coverage,
        "budgeted 10-result traversal over 80-dependent hub must report partial_coverage=true"
    );
    assert_eq!(partial_io.blocks_inflated, 0);

    // 4. Incremental reconstruction controls (#93 2026-12-24): compare incremental forward/reverse routing
    //    (including duplicate content across sealed+active IDs 100, 5000, 12350 and interrupted tmp files)
    //    against independent full ledger reconstruction (`rebuild_routing_from_ledgers`)!
    fs::write(store_path.join("routing/terms/01.rtg.tmp.88888"), b"interrupted").unwrap();
    let (inc_dup_hits, inc_io) = store.search_routed(&["dup_reconstruct_canary"], None, 20).unwrap();
    let inc_dup_ids: BTreeSet<u32> = inc_dup_hits.iter().map(|r| r.id).collect();
    assert_eq!(
        inc_dup_ids,
        BTreeSet::from([100, 5000, 12_350]),
        "incremental routed index must return all 3 duplicate-content occurrences across tiers"
    );

    let rebuild_io = store.rebuild_routing_from_ledgers().unwrap();
    assert_eq!(rebuild_io.blocks_inflated, 0, "ledger-only full routing rebuild must inflate 0 payload blocks");
    assert_eq!(rebuild_io.payloads_decoded, 0);

    let (full_dup_hits, full_io) = store.search_routed(&["dup_reconstruct_canary"], None, 20).unwrap();
    let full_dup_ids: BTreeSet<u32> = full_dup_hits.iter().map(|r| r.id).collect();
    assert_eq!(
        inc_dup_ids, full_dup_ids,
        "incremental index must match independent full reconstruction bit-for-bit"
    );

    latencies_us.sort_by(|a, b| a.partial_cmp(b).unwrap());
    eprintln!(
        "ISSUE_93_DENSE_ORACLE_RECONSTRUCT {}",
        json!({
            "records": 12_500,
            "active_edges": active_edge_count,
            "roots_tested": test_roots.len(),
            "traversals_verified": latencies_us.len(),
            "oracle_exact_match": true,
            "blocks_inflated": total_blocks_inflated,
            "adj_shards_opened": total_adj_shards,
            "traverse_p50_us": pct(&latencies_us, 0.50),
            "traverse_p95_us": pct(&latencies_us, 0.95),
            "traverse_max_us": latencies_us.last().copied().unwrap_or(0.0),
            "partial_budget_classified_partial": partial_rep.partial_coverage,
            "incremental_vs_full_rebuild_match": true,
            "rebuild_blocks_inflated": rebuild_io.blocks_inflated,
            "inc_search_bytes_read": inc_io.bytes_read,
            "full_search_bytes_read": full_io.bytes_read
        })
    );

    let _ = fs::remove_dir_all(&root);
}

struct TempDirGuard(PathBuf);
impl Drop for TempDirGuard {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

/// Routine 100,000-record (`100k`) full end-to-end Glacier qualification harness covering all
/// `#92`, `#93`, and `#183` acceptance gates:
/// - Gate 1: Canonical release CLI (`status`, `get`, `rank`, `scale-deps`, `capture`, `check-ci-diff`)
/// - Gate 2: Full Git lifecycle (`git add`, `commit`, `git gc --prune=now` with vs without
///   `.gitattributes -delta`, `git verify-pack -v` 0 delta-encoded `.mba` blobs across all 24
///   archives, `git fsck --full`, bare remote push, `--no-hardlinks` fresh clone,
///   `--filter=blob:none --no-checkout` partial clone + cold CLI `get`, and two-clone divergent
///   offline 3-way Glacier reconciliation via `memoria sync`)
/// - Gate 3: Multi-boundary archive rollovers crossing past 100k (sealing archives #24 and #25),
///   interrupted publication stages (`.tmp.*` + fail-closed `.led` SHA-256 tamper rejection), and
///   4 concurrent OS threads crossing archive #26 under real `flock`
/// - Gate 4: 1–3 hop forward/reverse dense cross-archive BFS oracle parity (`180/180` exact match,
///   `0` payload blocks inflated, tight-budget `partial_coverage: true`) + incremental vs. full
///   ledger-only routing reconstruction (`rebuild_routing_from_ledgers`, `blocks_inflated == 0`).
#[test]
#[ignore = "opt-in 100k full end-to-end Git/GC/rollover/clone/dense-graph qualification — run with --release -- --ignored"]
fn glacier_qualification_100k_end_to_end_git_gc_rollover_clone_dense_graph() {
    use memoria::scale_store::verify_glacier_blobs;
    use std::collections::VecDeque;

    const N: usize = 100_000;
    const EXPECTED_ARCHIVES: usize = N / ARCHIVE_CAPACITY; // 24 sealed archives (98,304) + 1,696 active
    let guard = TempDirGuard(temp_dir("qual-100k-e2e"));
    let root = &guard.0;

    let repo_root = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let gitattributes_content = fs::read_to_string(repo_root.join(".gitattributes")).unwrap();
    let attr_out = run_git(
        &repo_root,
        &["check-attr", "delta", "note-data/archives/00/00000000.mba"],
    );
    assert!(
        attr_out.ends_with(": unset"),
        "expected delta: unset for .mba archives, got: {attr_out}"
    );

    let needles: Vec<(u32, &str, &str)> = vec![
        (1, "rare_100k_cobalt_01", "Archive 0 oldest cobalt bearing tolerance 0.04mm"),
        (2, "rare_100k_amber_02", "Archive 0 amber quorum requires 5 of 7 keys"),
        (3, "rare_100k_quartz_03", "Archive 0 quartz valve relief pressure 142 psi"),
        (25_100, "rare_100k_onyx_04", "Archive 6 onyx beacon interval 47 seconds"),
        (50_100, "rare_100k_garnet_05", "Archive 12 garnet vault cold tape 14 days"),
        (75_100, "rare_100k_beryl_06", "Archive 18 beryl relay timeout 380ms"),
        (98_000, "rare_100k_topaz_07", "Archive 23 topaz mesh MTU 1380 bytes"),
        (99_500, "rare_100k_jade_08", "Active tail jade cipher XChaCha20-Poly1305"),
        (99_501, "rare_100k_opal_09", "Active tail opal CAN bus 500kbps"),
        (99_502, "rare_100k_zircon_10", "Active tail zircon probe -40C to +125C"),
    ];
    let needle_map: BTreeMap<u32, (&str, &str)> = needles
        .iter()
        .map(|&(id, kw, body)| (id, (kw, body)))
        .collect();

    let build_records_and_edges = || -> (Vec<ScaleRecord>, Vec<EdgeRecord>) {
        let mut records = Vec::with_capacity(N);
        for i in 0..N {
            let id = (i + 1) as u32;
            let payload = if let Some(&(kw, body)) = needle_map.get(&id) {
                format!("{kw} {body}")
            } else if id == 100 || id == 50_000 || id == 99_100 {
                "Duplicate content across sealed and active tiers dup_reconstruct_canary_100k"
                    .to_string()
            } else {
                format!(
                    "Qual100k node {id} shard_{} cohort_{}",
                    id % 97,
                    id % 1009
                )
            };
            records.push(ScaleRecord {
                id,
                time_unix: 1_750_000_000 + id as u64,
                source_id: (id % 4) + 1,
                labels: vec![id % 16],
                payload,
                metadata_bits: 0,
                metadata_present: 0,
            });
        }

        let mut edges: Vec<EdgeRecord> = Vec::new();
        let add_edge =
            |vec: &mut Vec<EdgeRecord>, src: u32, dst: u32, kind: &str, ver: u32, active: bool| {
                vec.push(EdgeRecord {
                    src,
                    dst,
                    kind: kind.to_string(),
                    version: ver,
                    active,
                    source_revision: format!("rev-100k-v{ver}"),
                    asserted_by: "qual-100k-seed".to_string(),
                    evidence_ref: format!("ev-{src}-{dst}-v{ver}"),
                });
            };

        // 120-dependent hub on node 1 spanning all 24 sealed archives + active tail (5 per tier)
        for k in 0..120u32 {
            let archive_idx = k % 25;
            let src = if archive_idx < 24 {
                archive_idx * (ARCHIVE_CAPACITY as u32) + 500 + (k / 25)
            } else {
                98_500 + (k / 25)
            };
            add_edge(&mut edges, src, 1, "depends_on", 1, true);
        }
        // Varied-degree 1..=3 hop chains on roots 2..=30 crossing archives 0 -> 6 -> 12 -> active
        for r in 2..=30u32 {
            let deg = (r % 5) + 2;
            for j in 0..deg {
                let h1 = 24_600 + r * 10 + j; // archive 6
                let h2 = 49_200 + r * 10 + j; // archive 12
                let h3 = 99_300 + ((r * 3 + j) % 120); // active tail
                add_edge(&mut edges, h1, r, "depends_on", 1, true);
                add_edge(&mut edges, h2, h1, "derived_from", 1, true);
                if j == 0 {
                    add_edge(&mut edges, h3, h2, "supported_by", 1, true);
                }
            }
        }
        // Cross-archive 4-node cycle: 50 (arch 0) -> 25_000 (arch 6) -> 60_000 (arch 14) -> 99_200 (active) -> 50
        add_edge(&mut edges, 50, 25_000, "depends_on", 1, true);
        add_edge(&mut edges, 25_000, 60_000, "depends_on", 1, true);
        add_edge(&mut edges, 60_000, 99_200, "depends_on", 1, true);
        add_edge(&mut edges, 99_200, 50, "depends_on", 1, true);
        // Diamond duplicate paths: 60 -> {26_000, 26_001} -> 66_000
        add_edge(&mut edges, 60, 26_000, "depends_on", 1, true);
        add_edge(&mut edges, 60, 26_001, "depends_on", 1, true);
        add_edge(&mut edges, 26_000, 66_000, "depends_on", 1, true);
        add_edge(&mut edges, 26_001, 66_000, "depends_on", 1, true);
        // Edge edit & removal: 70 -> 27_000 removed at v2; 71 -> 27_001 stays active
        add_edge(&mut edges, 70, 27_000, "depends_on", 1, true);
        add_edge(&mut edges, 70, 27_000, "depends_on", 2, false);
        add_edge(&mut edges, 71, 27_001, "depends_on", 1, true);
        // Negative-control non-dependency edges
        add_edge(&mut edges, 80, 1, "cites", 1, true);
        add_edge(&mut edges, 82, 1, "informed_by", 1, true);
        add_edge(&mut edges, 81, 2, "contradicts", 1, true);

        (records, edges)
    };

    let (records_template, edges_template) = build_records_and_edges();

    // --- Gate 2A: Identical 100k repos WITH vs WITHOUT `.gitattributes -delta` ---
    let repo_with = root.join("repo_100k_with_attr");
    let repo_without = root.join("repo_100k_without_attr");
    fs::create_dir_all(&repo_with).unwrap();
    fs::create_dir_all(&repo_without).unwrap();

    let mut engine_build_ms = 0.0f64;
    let mut git_commit_with_ms = 0.0f64;
    let mut git_commit_without_ms = 0.0f64;

    for (dir, include_attr) in [(&repo_with, true), (&repo_without, false)] {
        run_git(dir, &["init", "-b", "main"]);
        run_git(dir, &["config", "user.name", "Qual 100k"]);
        run_git(dir, &["config", "user.email", "q100k@example.invalid"]);
        run_git(dir, &["config", "gc.auto", "0"]);
        run_git(dir, &["config", "maintenance.auto", "false"]);
        fs::write(dir.join("README.md"), "# Memoria 100k Qualification\n").unwrap();
        if include_attr {
            fs::write(dir.join(".gitattributes"), &gitattributes_content).unwrap();
        }
        run_git(dir, &["add", "."]);
        run_git(dir, &["commit", "-m", "init"]);

        let note_data = dir.join("note-data");
        let store = ScaleStore::open(&note_data).unwrap();
        let t_build = Instant::now();
        bulk_ingest_store(&store, records_template.clone(), &edges_template);
        let bms = t_build.elapsed().as_secs_f64() * 1000.0;
        if include_attr {
            engine_build_ms = bms;
        }
        fs::create_dir_all(note_data.join("meta")).unwrap();
        let mut labels_map = serde_json::Map::new();
        for l in 0..16u32 {
            labels_map.insert(l.to_string(), json!(format!("topic_{l}")));
        }
        fs::write(
            note_data.join("meta/dictionaries.json"),
            serde_json::to_vec(&json!({
                "sources": {"1": "q100k-s1", "2": "q100k-s2", "3": "q100k-s3", "4": "q100k-s4"},
                "times": {"1": "2026-12-25"},
                "labels": labels_map
            }))
            .unwrap(),
        )
        .unwrap();

        let t_cm = Instant::now();
        run_git(dir, &["add", "note-data"]);
        run_git(dir, &["commit", "-m", "seed 100k glacier corpus"]);
        let cm_ms = t_cm.elapsed().as_secs_f64() * 1000.0;
        if include_attr {
            git_commit_with_ms = cm_ms;
        } else {
            git_commit_without_ms = cm_ms;
        }
    }

    let nd_with = repo_with.join("note-data");
    let storage_archives_bytes = dir_size_bytes(&nd_with.join("archives"));
    let storage_routing_bytes = dir_size_bytes(&nd_with.join("routing"));
    let storage_id_dir_bytes = fs::metadata(nd_with.join("routing/id_directory.bin"))
        .map(|m| m.len())
        .unwrap_or(0);
    let storage_active_bytes = dir_size_bytes(&nd_with.join("active"));
    let storage_edges_bytes = dir_size_bytes(&nd_with.join("edges"));

    let git_with_pre_gc = dir_size_bytes(&repo_with.join(".git"));
    let t_gc_with = Instant::now();
    run_git(&repo_with, &["gc", "--prune=now"]);
    let git_gc_with_ms = t_gc_with.elapsed().as_secs_f64() * 1000.0;
    run_git(&repo_with, &["fsck", "--full"]);
    let git_with_post_gc = dir_size_bytes(&repo_with.join(".git"));

    let git_without_pre_gc = dir_size_bytes(&repo_without.join(".git"));
    let t_gc_without = Instant::now();
    run_git(&repo_without, &["gc", "--prune=now"]);
    let git_gc_without_ms = t_gc_without.elapsed().as_secs_f64() * 1000.0;
    run_git(&repo_without, &["fsck", "--full"]);
    let git_without_post_gc = dir_size_bytes(&repo_without.join(".git"));

    assert!(
        git_with_post_gc <= git_with_pre_gc + 64 * 1024,
        "expected .git with -delta not to inflate at 100k: pre={git_with_pre_gc} post={git_with_post_gc}"
    );

    // Verify via `git verify-pack -v` that ZERO `.mba` blobs are stored as deltas across all 24 archives!
    let ls_mba = run_git(&repo_with, &["ls-tree", "-r", "HEAD", "note-data/archives"]);
    let mba_oids: BTreeSet<String> = ls_mba
        .lines()
        .filter(|line| line.ends_with(".mba"))
        .filter_map(|line| line.split_whitespace().nth(2).map(str::to_owned))
        .collect();
    assert_eq!(
        mba_oids.len(),
        EXPECTED_ARCHIVES,
        "expected {EXPECTED_ARCHIVES} sealed .mba archives at 100k"
    );
    let pack_dir = repo_with.join(".git/objects/pack");
    let idx_file = fs::read_dir(&pack_dir)
        .unwrap()
        .flatten()
        .map(|e| e.path())
        .find(|p| p.extension().and_then(|s| s.to_str()) == Some("idx"))
        .expect("expected pack .idx after git gc");
    let verify_out = run_git(&repo_with, &["verify-pack", "-v", idx_file.to_str().unwrap()]);
    let mut checked_mba = 0usize;
    let mut delta_mba = 0usize;
    for line in verify_out.lines() {
        let cols: Vec<&str> = line.split_whitespace().collect();
        if cols.len() >= 5 && mba_oids.contains(cols[0]) {
            checked_mba += 1;
            if cols.len() != 5 {
                delta_mba += 1;
            }
        }
    }
    assert_eq!(checked_mba, EXPECTED_ARCHIVES);
    assert_eq!(delta_mba, 0, "expected 0 delta-encoded .mba blobs with -delta");
    // Drop the comparison repo immediately to keep temp disk minimal.
    let _ = fs::remove_dir_all(&repo_without);

    // --- Gate 1: Canonical release CLI operations against the packed 100k Git repo ---
    let base_sha = run_git(&repo_with, &["rev-parse", "HEAD"]);

    let mut cli_status_ms = Vec::new();
    for _ in 0..5 {
        let t = Instant::now();
        let st = run_cli(&repo_with, &["status", "HEAD"], None);
        cli_status_ms.push(t.elapsed().as_secs_f64() * 1000.0);
        assert_eq!(st["storage_format"], "memoria.scale.v1");
        assert_eq!(st["nodes"], N as u64);
        assert_eq!(st["sealed_archives"], EXPECTED_ARCHIVES as u64);
    }
    cli_status_ms.sort_by(|a, b| a.total_cmp(b));

    let sample_ids: Vec<u32> = vec![
        1, 2, 3, 4_096, 12_345, 25_100, 36_000, 50_100, 62_000, 75_100, 86_000, 98_000, 98_304,
        99_500, 100_000,
    ];
    let mut cli_get_ms = Vec::new();
    for &id in &sample_ids {
        let t = Instant::now();
        let out = run_cli(&repo_with, &["get", "HEAD", &id.to_string()], None);
        cli_get_ms.push(t.elapsed().as_secs_f64() * 1000.0);
        assert_eq!(out["storage_format"], "memoria.scale.v1");
        assert_eq!(out["found"], true);
        assert_eq!(out["node"]["id"], id as u64);
    }
    cli_get_ms.sort_by(|a, b| a.total_cmp(b));

    let miss_out = run_cli(&repo_with, &["get", "HEAD", "999999"], None);
    assert_eq!(miss_out["found"], false);

    let mut cli_rank_ms = Vec::new();
    let mut rank_hits_at_5 = 0usize;
    for &(id, kw, _) in &needles {
        let t = Instant::now();
        let out = run_cli(
            &repo_with,
            &["rank"],
            Some(&json!({"revision": "HEAD", "query": kw, "limit": 5}).to_string()),
        );
        cli_rank_ms.push(t.elapsed().as_secs_f64() * 1000.0);
        if out["hits"]
            .as_array()
            .unwrap()
            .iter()
            .any(|h| h["id"].as_u64() == Some(id as u64))
        {
            rank_hits_at_5 += 1;
        }
    }
    cli_rank_ms.sort_by(|a, b| a.total_cmp(b));
    assert_eq!(
        rank_hits_at_5,
        needles.len(),
        "expected 1.000 Recall@5 across all 10 needles"
    );

    let absent_rank = run_cli(
        &repo_with,
        &["rank"],
        Some(
            &json!({"revision": "HEAD", "query": "nonexistentxylophonequasar", "limit": 5})
                .to_string(),
        ),
    );
    assert!(absent_rank["hits"].as_array().unwrap().is_empty());

    let mut cli_deps_ms = Vec::new();
    for _ in 0..5 {
        let t = Instant::now();
        let out = run_cli(&repo_with, &["scale-deps", "HEAD", "1", "2", "200"], None);
        cli_deps_ms.push(t.elapsed().as_secs_f64() * 1000.0);
        assert_eq!(out["report"]["candidates"].as_array().unwrap().len(), 120);
        assert_eq!(out["report"]["auto_invalidated"], false);
        assert_eq!(out["report"]["partial_coverage"], false);
        assert_eq!(out["io_stats"]["blocks_inflated"], 0);
    }
    cli_deps_ms.sort_by(|a, b| a.total_cmp(b));

    // 10 independent durable CLI captures + O(delta) check-ci-diff
    let mut cli_capture_ms = Vec::new();
    let mut last_cap_sha = String::new();
    for k in 0..10u32 {
        let id = 150_000 + k;
        let t = Instant::now();
        let cap_out = run_cli(
            &repo_with,
            &["capture"],
            Some(
                &json!({
                    "version": 2,
                    "base": base_sha,
                    "branch": format!("cap-100k-{k}"),
                    "nodes": [{
                        "id": id,
                        "payload": format!("Durable CLI capture {k} at 100k scale secret_100k_{k}"),
                        "source": 1,
                        "time": 1,
                        "metadata": {},
                        "context": {"provenance": "qual-100k", "labels": [0], "edges": []}
                    }]
                })
                .to_string(),
            ),
        );
        cli_capture_ms.push(t.elapsed().as_secs_f64() * 1000.0);
        assert_eq!(cap_out["storage_format"], "memoria.scale.v1");
        last_cap_sha = cap_out["commit"].as_str().unwrap().to_string();
    }
    cli_capture_ms.sort_by(|a, b| a.total_cmp(b));

    let t_ci = Instant::now();
    let ci_out = run_cli(&repo_with, &["check-ci-diff", &base_sha, &last_cap_sha], None);
    let cli_check_ci_diff_ms = t_ci.elapsed().as_secs_f64() * 1000.0;
    assert_eq!(ci_out["classification"], "note_data_only");
    assert_eq!(ci_out["integrity"], "ok");
    assert!(!ci_out.to_string().contains("secret_100k_"));

    for k in 0..10u32 {
        run_git(
            &repo_with,
            &["update-ref", "-d", &format!("refs/heads/memoria/cap-100k-{k}")],
        );
    }

    // --- Gate 2B: Bare remote, --no-hardlinks clone, --filter=blob:none partial clone & 2-clone 3-way sync ---
    let bare_origin = root.join("bare_origin.git");
    fs::create_dir_all(&bare_origin).unwrap();
    run_git(&bare_origin, &["init", "--bare", "-b", "main"]);
    run_git(&bare_origin, &["config", "uploadpack.allowFilter", "true"]);
    run_git(
        &repo_with,
        &["remote", "add", "origin", bare_origin.to_str().unwrap()],
    );
    let t_push = Instant::now();
    run_git(&repo_with, &["push", "-u", "origin", "main"]);
    let git_push_ms = t_push.elapsed().as_secs_f64() * 1000.0;
    let bare_origin_bytes = dir_size_bytes(&bare_origin);

    let clone_a = root.join("clone_a_no_hardlinks");
    let t_clone_nohl = Instant::now();
    run_git(
        root,
        &[
            "clone",
            "--no-hardlinks",
            bare_origin.to_str().unwrap(),
            clone_a.to_str().unwrap(),
        ],
    );
    let git_clone_no_hardlinks_ms = t_clone_nohl.elapsed().as_secs_f64() * 1000.0;
    run_git(&clone_a, &["fsck", "--full"]);
    let clone_nohl_git_bytes = dir_size_bytes(&clone_a.join(".git"));
    let t_cold_get = Instant::now();
    let cold_get = run_cli(&clone_a, &["get", "HEAD", "1"], None);
    let cli_clone_cold_get_ms = t_cold_get.elapsed().as_secs_f64() * 1000.0;
    assert_eq!(cold_get["found"], true);
    assert!(cold_get["node"]["payload"]
        .as_str()
        .unwrap()
        .contains("rare_100k_cobalt_01"));
    let cold_rank = run_cli(
        &clone_a,
        &["rank"],
        Some(&json!({"revision": "HEAD", "query": "rare_100k_cobalt_01", "limit": 5}).to_string()),
    );
    assert_eq!(cold_rank["hits"][0]["id"], 1);

    let clone_partial = root.join("clone_partial_blobless");
    let origin_url = format!("file://{}", bare_origin.display());
    let t_pclone = Instant::now();
    run_git(
        root,
        &[
            "clone",
            "--filter=blob:none",
            "--no-checkout",
            &origin_url,
            clone_partial.to_str().unwrap(),
        ],
    );
    let git_partial_clone_ms = t_pclone.elapsed().as_secs_f64() * 1000.0;
    let partial_git_bytes_before_get = dir_size_bytes(&clone_partial.join(".git"));
    let t_pget = Instant::now();
    let partial_get = run_cli(&clone_partial, &["get", "HEAD", "1"], None);
    let cli_partial_cold_get_ms = t_pget.elapsed().as_secs_f64() * 1000.0;
    assert_eq!(partial_get["found"], true);
    assert!(partial_get["node"]["payload"]
        .as_str()
        .unwrap()
        .contains("rare_100k_cobalt_01"));
    let partial_git_bytes_after_get = dir_size_bytes(&clone_partial.join(".git"));
    let _ = fs::remove_dir_all(&clone_partial);

    let clone_b = root.join("clone_b_no_hardlinks");
    run_git(
        root,
        &[
            "clone",
            "--no-hardlinks",
            bare_origin.to_str().unwrap(),
            clone_b.to_str().unwrap(),
        ],
    );
    for (dir, who) in [(&clone_a, "CloneA"), (&clone_b, "CloneB")] {
        run_git(dir, &["config", "user.name", who]);
        run_git(dir, &["config", "user.email", &format!("{who}@example.invalid")]);
        run_git(dir, &["config", "memoria.remote", "origin"]);
        run_git(dir, &["config", "memoria.autoMerge", "true"]);
        run_git(dir, &["config", "memoria.autoPush", "true"]);
    }
    let _ = run_cli(
        &clone_a,
        &["capture"],
        Some(
            &json!({
                "version": 2,
                "base": base_sha,
                "branch": "div-a-100k",
                "nodes": [{
                    "id": 200_001,
                    "payload": "Offline clone A capture offline_alpha_100k_canary",
                    "source": 1,
                    "time": 1,
                    "metadata": {},
                    "context": {"provenance": "clone-a", "labels": [1], "edges": [{"kind": "depends_on", "target": 1}]}
                }]
            })
            .to_string(),
        ),
    );
    let sync_a = run_cli(&clone_a, &["sync"], None);
    assert_eq!(sync_a["remote_verified"], true);

    let _ = run_cli(
        &clone_b,
        &["capture"],
        Some(
            &json!({
                "version": 2,
                "base": base_sha,
                "branch": "div-b-100k",
                "nodes": [{
                    "id": 200_002,
                    "payload": "Offline clone B capture offline_beta_100k_canary",
                    "source": 1,
                    "time": 1,
                    "metadata": {},
                    "context": {"provenance": "clone-b", "labels": [2], "edges": [{"kind": "depends_on", "target": 1}]}
                }]
            })
            .to_string(),
        ),
    );
    let sync_b_offline = run_cli(
        &clone_b,
        &["sync"],
        Some(&json!({"auto_fetch": false, "auto_push": false, "auto_merge": true}).to_string()),
    );
    assert_eq!(sync_b_offline["sync_state"], "local_only");

    let t_reconcile = Instant::now();
    let sync_b_reconcile = run_cli(&clone_b, &["sync"], None);
    let cli_divergent_3way_sync_ms = t_reconcile.elapsed().as_secs_f64() * 1000.0;
    assert_eq!(sync_b_reconcile["remote_verified"], true);
    assert!(sync_b_reconcile["conflicts"].as_array().unwrap().is_empty());

    let clone_verify = root.join("clone_verify_3way");
    run_git(
        root,
        &[
            "clone",
            "--no-hardlinks",
            bare_origin.to_str().unwrap(),
            clone_verify.to_str().unwrap(),
        ],
    );
    run_git(&clone_verify, &["fsck", "--full"]);
    let st_v = run_cli(&clone_verify, &["status", "HEAD"], None);
    assert_eq!(st_v["nodes"], (N + 2) as u64);
    assert_eq!(
        run_cli(&clone_verify, &["get", "HEAD", "200001"], None)["found"],
        true
    );
    assert_eq!(
        run_cli(&clone_verify, &["get", "HEAD", "200002"], None)["found"],
        true
    );
    let rk_alpha = run_cli(
        &clone_verify,
        &["rank"],
        Some(&json!({"revision": "HEAD", "query": "offline_alpha_100k_canary", "limit": 5}).to_string()),
    );
    assert_eq!(rk_alpha["hits"][0]["id"], 200_001);
    let rk_beta = run_cli(
        &clone_verify,
        &["rank"],
        Some(&json!({"revision": "HEAD", "query": "offline_beta_100k_canary", "limit": 5}).to_string()),
    );
    assert_eq!(rk_beta["hits"][0]["id"], 200_002);
    let _ = fs::remove_dir_all(&clone_a);
    let _ = fs::remove_dir_all(&clone_b);
    let _ = fs::remove_dir_all(&clone_verify);

    // --- Gate 4: Dense Cross-Archive 1..=3 Hop BFS Oracle & Incremental vs Full Reconstruction at 100k ---
    let store = ScaleStore::open(&nd_with).unwrap();
    let mut latest: BTreeMap<(u32, u32, String), (u32, bool)> = BTreeMap::new();
    for e in &edges_template {
        let key = (e.src, e.dst, e.kind.clone());
        match latest.get(&key) {
            Some(&(v, _)) if v > e.version => {}
            _ => {
                latest.insert(key, (e.version, e.active));
            }
        }
    }
    let mut fwd_adj: BTreeMap<u32, BTreeSet<u32>> = BTreeMap::new();
    let mut rev_adj: BTreeMap<u32, BTreeSet<u32>> = BTreeMap::new();
    let mut active_edge_count = 0usize;
    for ((src, dst, _kind), &(_v, active)) in &latest {
        if active {
            active_edge_count += 1;
            fwd_adj.entry(*src).or_default().insert(*dst);
            rev_adj.entry(*dst).or_default().insert(*src);
        }
    }
    let oracle_bfs = |start: u32, max_hops: u8, include_backlinks: bool| -> BTreeSet<u32> {
        let mut visited = BTreeSet::new();
        let mut q = VecDeque::new();
        visited.insert(start);
        q.push_back((start, 0u8));
        while let Some((cur, d)) = q.pop_front() {
            if d >= max_hops {
                continue;
            }
            if let Some(ns) = fwd_adj.get(&cur) {
                for &n in ns {
                    if visited.insert(n) {
                        q.push_back((n, d + 1));
                    }
                }
            }
            if include_backlinks {
                if let Some(ns) = rev_adj.get(&cur) {
                    for &n in ns {
                        if visited.insert(n) {
                            q.push_back((n, d + 1));
                        }
                    }
                }
            }
        }
        visited
    };

    let test_roots: Vec<u32> = (1..=20u32)
        .chain([50, 60, 70, 71, 700, 25_000, 60_000, 66_000, 99_200, 26_000])
        .collect();
    let mut total_blocks_inflated = 0usize;
    let mut total_adj_shards = 0usize;
    let mut traverse_us = Vec::new();
    for &r in &test_roots {
        for hops in 1..=3u8 {
            for backlinks in [false, true] {
                let t0 = Instant::now();
                let (got_vec, io) = store.traverse_ids(r, hops, backlinks).unwrap();
                traverse_us.push(t0.elapsed().as_secs_f64() * 1_000_000.0);
                total_blocks_inflated += io.blocks_inflated;
                total_adj_shards += io.adjacency_shards_opened;
                let got_set: BTreeSet<u32> = got_vec.into_iter().collect();
                let exp_set = oracle_bfs(r, hops, backlinks);
                assert_eq!(
                    got_set, exp_set,
                    "100k oracle mismatch for root={r} hops={hops} backlinks={backlinks}"
                );
            }
        }
    }
    assert_eq!(total_blocks_inflated, 0);
    traverse_us.sort_by(|a, b| a.total_cmp(b));

    let (partial_rep, partial_io) = store.reverse_dependencies(1, 2, 10).unwrap();
    assert_eq!(partial_rep.candidates.len(), 10);
    assert!(partial_rep.partial_coverage);
    assert_eq!(partial_io.blocks_inflated, 0);

    let (sparse_miss, sparse_io) = store.get_by_id(999_999).unwrap();
    assert!(sparse_miss.is_none());
    assert_eq!(sparse_io.blocks_inflated, 0);

    fs::write(nd_with.join("routing/terms/01.rtg.tmp.88888"), b"interrupted").unwrap();
    let (inc_dup_hits, inc_io) = store
        .search_routed(&["dup_reconstruct_canary_100k"], None, 20)
        .unwrap();
    let inc_dup_ids: BTreeSet<u32> = inc_dup_hits.iter().map(|r| r.id).collect();
    assert_eq!(inc_dup_ids, BTreeSet::from([100, 50_000, 99_100]));

    let t_rebuild = Instant::now();
    let rebuild_io = store.rebuild_routing_from_ledgers().unwrap();
    let rebuild_ms = t_rebuild.elapsed().as_secs_f64() * 1000.0;
    assert_eq!(rebuild_io.blocks_inflated, 0);
    assert_eq!(rebuild_io.payloads_decoded, 0);
    assert_eq!(rebuild_io.ledgers_opened, EXPECTED_ARCHIVES);

    let (full_dup_hits, full_io) = store
        .search_routed(&["dup_reconstruct_canary_100k"], None, 20)
        .unwrap();
    let full_dup_ids: BTreeSet<u32> = full_dup_hits.iter().map(|r| r.id).collect();
    assert_eq!(inc_dup_ids, full_dup_ids);

    // --- Gate 3: Cross 2 Rollover Boundaries Past 100k, Interrupted Stages & 4 Concurrent Writers ---
    let mut next_id = (N as u32) + 1;
    let mut pre_lats_ms = Vec::new();
    let mut seal_lats_ms = Vec::new();
    let mut post_lats_ms = Vec::new();
    let mut seal_bytes_written = Vec::new();

    for boundary in 0..2u32 {
        let mut active_recs = store.load_active(&mut IoStats::default()).unwrap();
        while active_recs.len() < ARCHIVE_CAPACITY - 2 {
            let id = next_id;
            next_id += 1;
            active_recs.push(ScaleRecord {
                id,
                time_unix: 1_760_000_000 + id as u64,
                source_id: 1,
                labels: vec![id % 8],
                payload: format!("Rollover100k boundary {boundary} fill {id}"),
                metadata_bits: 0,
                metadata_present: 0,
            });
        }
        fs::write(
            nd_with.join("active/segment.bin"),
            encode_active_segment_fixture(&active_recs),
        )
        .unwrap();

        let t_pre = Instant::now();
        let (rolled_pre, _) = store
            .capture_one(ScaleRecord {
                id: next_id,
                time_unix: 1_760_000_000 + next_id as u64,
                source_id: 1,
                labels: vec![1],
                payload: format!("Preceding 100k boundary {boundary} id {next_id}"),
                metadata_bits: 0,
                metadata_present: 0,
            })
            .unwrap();
        pre_lats_ms.push(t_pre.elapsed().as_secs_f64() * 1000.0);
        assert!(!rolled_pre);
        next_id += 1;

        let t_seal = Instant::now();
        let (rolled_trig, io_seal) = store
            .capture_one(ScaleRecord {
                id: next_id,
                time_unix: 1_760_000_000 + next_id as u64,
                source_id: 1,
                labels: vec![2],
                payload: format!(
                    "Triggering 100k boundary {boundary} seal100k_needle_{boundary} id {next_id}"
                ),
                metadata_bits: 0,
                metadata_present: 0,
            })
            .unwrap();
        seal_lats_ms.push(t_seal.elapsed().as_secs_f64() * 1000.0);
        seal_bytes_written.push(io_seal.bytes_written);
        assert!(rolled_trig);
        next_id += 1;

        let t_post = Instant::now();
        let (rolled_post, _) = store
            .capture_one(ScaleRecord {
                id: next_id,
                time_unix: 1_760_000_000 + next_id as u64,
                source_id: 1,
                labels: vec![3],
                payload: format!("Post-seal 100k boundary {boundary} id {next_id}"),
                metadata_bits: 0,
                metadata_present: 0,
            })
            .unwrap();
        post_lats_ms.push(t_post.elapsed().as_secs_f64() * 1000.0);
        assert!(!rolled_post);
        next_id += 1;
    }

    let dir_after_roll = store.load_id_directory(&mut IoStats::default()).unwrap();
    assert_eq!(dir_after_roll.len(), EXPECTED_ARCHIVES + 2);
    let expected_before_interrupt = (next_id - 1) as usize;
    assert_eq!(store_total_records(&store), expected_before_interrupt);

    fs::write(nd_with.join("active/segment.bin.tmp.99901"), b"half-seg").unwrap();
    fs::write(nd_with.join("archives/00/00000026.mba.tmp.99902"), b"half-mba").unwrap();
    fs::write(nd_with.join("routing/id_directory.bin.tmp.99903"), b"half-dir").unwrap();
    fs::write(nd_with.join("routing/terms/00.rtg.tmp.99904"), b"half-rtg").unwrap();
    let mut bad_led = fs::read(store.archive_led_path(0)).unwrap();
    bad_led[20] ^= 0xff;
    let mba0 = fs::read(store.archive_mba_path(0)).unwrap();
    let bad_err = verify_glacier_blobs(&[
        ("note-data/archives/00/00000000.mba".to_string(), mba0),
        ("note-data/archives/00/00000000.led".to_string(), bad_led),
    ])
    .unwrap_err();
    assert!(bad_err.contains("ledger_mba_sha256_mismatch"));

    let reopened = ScaleStore::open(&nd_with).unwrap();
    assert_eq!(store_total_records(&reopened), expected_before_interrupt);
    for boundary in 0..2u32 {
        let (hits, _) = reopened
            .search_routed(&[&format!("seal100k_needle_{boundary}")], None, 5)
            .unwrap();
        assert_eq!(hits.len(), 1);
    }

    let mut pre_conc = reopened.load_active(&mut IoStats::default()).unwrap();
    while pre_conc.len() < ARCHIVE_CAPACITY - 56 {
        let id = next_id;
        next_id += 1;
        pre_conc.push(ScaleRecord {
            id,
            time_unix: 1_760_400_000 + id as u64,
            source_id: 1,
            labels: vec![id % 8],
            payload: format!("Pre-conc 100k fill {id}"),
            metadata_bits: 0,
            metadata_present: 0,
        });
    }
    fs::write(
        nd_with.join("active/segment.bin"),
        encode_active_segment_fixture(&pre_conc),
    )
    .unwrap();
    let count_before_conc = store_total_records(&reopened);
    let base_conc_id = next_id;
    let shared_path = Arc::new(nd_with.clone());
    let handles: Vec<_> = (0..4u32)
        .map(|tid| {
            let p = Arc::clone(&shared_path);
            std::thread::spawn(move || {
                let s = ScaleStore::open(&*p).unwrap();
                for seq in 0..30u32 {
                    let id = base_conc_id + tid * 100 + seq;
                    s.capture_one(ScaleRecord {
                        id,
                        time_unix: 1_760_500_000 + id as u64,
                        source_id: 1,
                        labels: vec![tid],
                        payload: format!("conc100k_t{tid}_s{seq} id_{id}"),
                        metadata_bits: 0,
                        metadata_present: 0,
                    })
                    .unwrap();
                }
            })
        })
        .collect();
    for h in handles {
        h.join().unwrap();
    }
    let after_conc = ScaleStore::open(&nd_with).unwrap();
    let final_dir = after_conc.load_id_directory(&mut IoStats::default()).unwrap();
    assert!(final_dir.len() >= EXPECTED_ARCHIVES + 3);
    assert_eq!(store_total_records(&after_conc), count_before_conc + 120);
    for tid in 0..4u32 {
        for seq in [0u32, 15, 29] {
            let id = base_conc_id + tid * 100 + seq;
            assert!(after_conc.get_by_id(id).unwrap().0.is_some());
        }
    }

    let report = json!({
        "schema_version": "memoria.qual.100k.v1",
        "routine_target_records": N,
        "sealed_archives_at_100k": EXPECTED_ARCHIVES,
        "archive_capacity": ARCHIVE_CAPACITY,
        "block_size": 256,
        "storage_bytes_at_100k": {
            "archives_and_ledgers": storage_archives_bytes,
            "routing_total": storage_routing_bytes,
            "id_directory": storage_id_dir_bytes,
            "active_segment": storage_active_bytes,
            "edges_shards": storage_edges_bytes
        },
        "gate1_canonical_cli": {
            "engine_build_ms": engine_build_ms,
            "status_p50_ms": pct(&cli_status_ms, 0.50),
            "status_max_ms": cli_status_ms.last().copied().unwrap_or(0.0),
            "get_samples": cli_get_ms.len(),
            "get_p50_ms": pct(&cli_get_ms, 0.50),
            "get_p95_ms": pct(&cli_get_ms, 0.95),
            "get_p99_ms": pct(&cli_get_ms, 0.99),
            "get_max_ms": cli_get_ms.last().copied().unwrap_or(0.0),
            "rank_samples": cli_rank_ms.len(),
            "rank_p50_ms": pct(&cli_rank_ms, 0.50),
            "rank_p95_ms": pct(&cli_rank_ms, 0.95),
            "rank_max_ms": cli_rank_ms.last().copied().unwrap_or(0.0),
            "rank_recall_at_5": rank_hits_at_5 as f64 / needles.len() as f64,
            "scale_deps_p50_ms": pct(&cli_deps_ms, 0.50),
            "scale_deps_max_ms": cli_deps_ms.last().copied().unwrap_or(0.0),
            "scale_deps_blocks_inflated": 0,
            "capture_samples": cli_capture_ms.len(),
            "capture_p50_ms": pct(&cli_capture_ms, 0.50),
            "capture_p95_ms": pct(&cli_capture_ms, 0.95),
            "capture_max_ms": cli_capture_ms.last().copied().unwrap_or(0.0),
            "check_ci_diff_ms": cli_check_ci_diff_ms
        },
        "gate2_git_lifecycle": {
            "git_commit_with_attr_ms": git_commit_with_ms,
            "git_commit_without_attr_ms": git_commit_without_ms,
            "git_gc_with_attr_ms": git_gc_with_ms,
            "git_gc_without_attr_ms": git_gc_without_ms,
            "git_with_attr_pre_gc_bytes": git_with_pre_gc,
            "git_with_attr_post_gc_bytes": git_with_post_gc,
            "git_without_attr_pre_gc_bytes": git_without_pre_gc,
            "git_without_attr_post_gc_bytes": git_without_post_gc,
            "mba_blobs_checked": checked_mba,
            "mba_delta_blobs_with_attr": delta_mba,
            "git_push_bare_ms": git_push_ms,
            "bare_origin_bytes": bare_origin_bytes,
            "git_clone_no_hardlinks_ms": git_clone_no_hardlinks_ms,
            "clone_no_hardlinks_git_bytes": clone_nohl_git_bytes,
            "cli_clone_cold_get_ms": cli_clone_cold_get_ms,
            "git_partial_clone_ms": git_partial_clone_ms,
            "partial_git_bytes_before_get": partial_git_bytes_before_get,
            "partial_git_bytes_after_get": partial_git_bytes_after_get,
            "cli_partial_cold_get_ms": cli_partial_cold_get_ms,
            "cli_divergent_3way_sync_ms": cli_divergent_3way_sync_ms,
            "no_hardlinks_fsck_ok": true,
            "divergent_3way_oracle_nodes": N + 2
        },
        "gate3_rollovers_past_100k": {
            "boundaries_crossed_past_100k": 2,
            "preceding_ms": pre_lats_ms,
            "triggering_seal_ms": seal_lats_ms,
            "subsequent_ms": post_lats_ms,
            "seal_bytes_written": seal_bytes_written,
            "interrupted_tmp_recovery_ok": true,
            "tampered_led_fail_closed_ok": true,
            "concurrent_writers": 4,
            "concurrent_captures": 120,
            "concurrent_final_archives": final_dir.len(),
            "concurrent_final_records": store_total_records(&after_conc)
        },
        "gate4_dense_graph_and_reconstruction": {
            "active_edges": active_edge_count,
            "roots_tested": test_roots.len(),
            "traversals_verified": traverse_us.len(),
            "oracle_exact_match": true,
            "blocks_inflated": total_blocks_inflated,
            "adj_shards_opened": total_adj_shards,
            "traverse_p50_us": pct(&traverse_us, 0.50),
            "traverse_p95_us": pct(&traverse_us, 0.95),
            "traverse_p99_us": pct(&traverse_us, 0.99),
            "traverse_max_us": traverse_us.last().copied().unwrap_or(0.0),
            "partial_budget_classified_partial": partial_rep.partial_coverage,
            "sparse_miss_blocks_inflated": sparse_io.blocks_inflated,
            "incremental_vs_full_rebuild_match": true,
            "rebuild_ms": rebuild_ms,
            "rebuild_ledgers_opened": rebuild_io.ledgers_opened,
            "rebuild_blocks_inflated": rebuild_io.blocks_inflated,
            "inc_search_bytes_read": inc_io.bytes_read,
            "full_search_bytes_read": full_io.bytes_read
        }
    });

    let serialized = serde_json::to_string_pretty(&report).unwrap();
    if let Ok(out_path) = std::env::var("MEMORIA_QUAL_100K_OUT") {
        if !out_path.trim().is_empty() {
            if let Some(parent) = Path::new(&out_path).parent() {
                fs::create_dir_all(parent).ok();
            }
            fs::write(&out_path, &serialized).unwrap();
        }
    }
    println!("QUAL_100K_E2E {serialized}");
}
