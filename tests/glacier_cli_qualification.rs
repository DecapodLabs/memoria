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
        child
            .stdin
            .as_mut()
            .unwrap()
            .write_all(input.as_bytes())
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
    for r in &records[idx..] {
        store.capture_one(r.clone()).unwrap();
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

#[test]
#[ignore = "opt-in 3-tier benchmark: storage engine vs user-facing CLI+Git vs offline local LLM"]
fn benchmark_glacier_cli_git_and_local_model() {
    let scales: Vec<usize> = std::env::var("MEMORIA_CLI_BENCH_SCALES")
        .unwrap_or_else(|_| "50000,500000".into())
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

        // Tier 3: Agent-mediated offline local model eval at 50K.
        let mut tier3 = Value::Null;
        if n == 50_000 {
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
