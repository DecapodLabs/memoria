//! Durable single-note capture latency benchmark and regression suite (#60).
//!
//! - `capture_durability_and_latency_regression`: runs in `cargo test --locked` (fast CI-safe).
//! - `benchmark_52k_nodes_1000_single_note_captures`: `#[ignore]` release benchmark measuring
//!   cold + 1,000 individual warm single-note captures (including process startup) on a
//!   52,000-node synthetic repository with no discarded outliers.
use super::common;
use serde_json::{json, Value};
use std::{
    fs,
    io::Write,
    path::{Path, PathBuf},
    process::{Command, Stdio},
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

fn run(path: &Path, program: &str, args: &[&str], input: &[u8], ok: bool) -> Vec<u8> {
    let mut cmd = Command::new(program);
    for (k, _) in std::env::vars_os() {
        let s = k.to_string_lossy();
        if s.starts_with("GIT_") || s.starts_with("MEMORIA_") {
            cmd.env_remove(k);
        }
    }
    let mut child = cmd
        .current_dir(path)
        .args(args)
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env("GIT_CONFIG_GLOBAL", "/dev/null")
        .env("GIT_AUTHOR_NAME", "Fixture")
        .env("GIT_AUTHOR_EMAIL", "test@example.invalid")
        .env("GIT_COMMITTER_NAME", "Fixture")
        .env("GIT_COMMITTER_EMAIL", "test@example.invalid")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    child.stdin.take().unwrap().write_all(input).unwrap();
    let r = child.wait_with_output().unwrap();
    assert_eq!(
        r.status.success(),
        ok,
        "{args:?} stdout={} stderr={}",
        String::from_utf8_lossy(&r.stdout),
        String::from_utf8_lossy(&r.stderr)
    );
    if ok {
        r.stdout
    } else {
        r.stderr
    }
}

fn git(p: &Path, args: &[&str]) -> String {
    String::from_utf8(run(p, "git", args, &[], true))
        .unwrap()
        .trim()
        .into()
}

fn cli(p: &Path, args: &[&str], input: &Value, ok: bool) -> Value {
    let bytes = if input.is_null() {
        Vec::new()
    } else {
        serde_json::to_vec(&common::upgrade_write_fixture(args, input)).unwrap()
    };
    serde_json::from_slice(&run(p, env!("CARGO_BIN_EXE_memoria"), args, &bytes, ok)).unwrap()
}

fn temp_repo(label: &str) -> Fixture {
    let nonce = SystemTime::now()
        .duration_since(SystemTime::UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let seq = COUNTER.fetch_add(1, Ordering::Relaxed);
    let p = std::env::temp_dir().join(format!(
        "memoria-lat-{label}-{}-{nonce}-{seq}",
        std::process::id()
    ));
    fs::create_dir(&p).unwrap();
    let fixture = Fixture(p.clone());
    git(&p, &["init", "-q", "-b", "main"]);
    fs::write(p.join("README.md"), "bench").unwrap();
    git(&p, &["add", "."]);
    git(&p, &["commit", "-qm", "initial"]);
    fixture
}

/// Fast-seed `count` valid v2 datagrams into `note-data/` in one commit using git fast-import / mktree.
fn seed_nodes(p: &Path, count: u32) {
    let mut graph_nodes = serde_json::Map::new();
    let mut posting_ids = Vec::with_capacity(count as usize);
    let mut datagram_blob = Vec::with_capacity(64);
    // All seeded nodes share one valid v2 datagram blob (Git deduplicates content-addressed blobs,
    // while the tree and graph still hold `count` distinct node entries 1..=count!).
    let meta = memoria::Metadata::default().encode();
    datagram_blob.extend_from_slice(&meta);
    datagram_blob.extend_from_slice(&1u32.to_le_bytes()); // source = 1
    datagram_blob.extend_from_slice(&1u32.to_le_bytes()); // time = 1
    let payload = b"Seeded synthetic benchmark datagram for 52k-node latency test.";
    datagram_blob.push(memoria::VERSION);
    datagram_blob.push(payload.len() as u8);
    datagram_blob.extend_from_slice(payload);

    let blob_oid = String::from_utf8(run(
        p,
        "git",
        &["hash-object", "-w", "--stdin"],
        &datagram_blob,
        true,
    ))
    .unwrap()
    .trim()
    .to_owned();

    let mut tree_entries = Vec::with_capacity((count as usize + 1) * 64);
    for id in 1..=count {
        posting_ids.push(id);
        graph_nodes.insert(
            id.to_string(),
            json!({"provenance": "seed", "labels": [1], "edges": []}),
        );
        tree_entries.extend(format!("100644 blob {blob_oid}\t{id}\0").bytes());
    }
    let graph = json!({
        "sources": {"1": "seed-source"},
        "times": {"1": "2026-12-19"},
        "labels": {"1": "Bench"},
        "postings": {"1": posting_ids},
        "nodes": graph_nodes
    });
    let graph_bytes = serde_json::to_vec(&graph).unwrap();
    let graph_oid = String::from_utf8(run(
        p,
        "git",
        &["hash-object", "-w", "--stdin"],
        &graph_bytes,
        true,
    ))
    .unwrap()
    .trim()
    .to_owned();
    tree_entries.extend(format!("100644 blob {graph_oid}\tgraph\0").bytes());
    let data_tree = String::from_utf8(run(p, "git", &["mktree", "-z"], &tree_entries, true))
        .unwrap()
        .trim()
        .to_owned();

    let head = git(p, &["rev-parse", "HEAD"]);
    let mut root = run(
        p,
        "git",
        &["ls-tree", "--full-tree", "-z", &head],
        &[],
        true,
    );
    root.extend(format!("040000 tree {data_tree}\tnote-data\0").bytes());
    let root_tree = String::from_utf8(run(p, "git", &["mktree", "-z"], &root, true))
        .unwrap()
        .trim()
        .to_owned();
    let commit = git(
        p,
        &["commit-tree", &root_tree, "-p", &head, "-m", "seed nodes"],
    );
    git(p, &["update-ref", "refs/heads/main", &commit, &head]);
}

fn percentile(sorted: &[u128], p: f64) -> u128 {
    let idx = ((sorted.len() as f64 * p).ceil() as usize)
        .saturating_sub(1)
        .min(sorted.len() - 1);
    sorted[idx]
}

fn verify_pending(p: &Path, request: &Value, response: &Value) {
    assert_eq!(response["status"], "pending");
    let branch = format!("refs/heads/memoria/{}", request["branch"].as_str().unwrap());
    assert_eq!(response["branch"], branch);
    assert_eq!(
        git(
            p,
            &["rev-parse", "--verify", &format!("{branch}^{{commit}}")]
        ),
        response["commit"].as_str().unwrap()
    );
}

#[test]
fn capture_durability_and_latency_regression() {
    let fix = temp_repo("reg");
    let p = &fix.0;
    seed_nodes(p, 500);
    let base = git(p, &["rev-parse", "HEAD"]);

    // 25 individual durable single-note captures, each immediately verifiable via `git rev-parse`.
    let mut samples_us = Vec::with_capacity(25);
    for i in 0..25u32 {
        let id = 10_000 + i;
        let req = json!({
            "version": 2,
            "base": base,
            "branch": format!("cap-{i}"),
            "nodes": [{
                "id": id,
                "payload": format!("Individual durable note {id}."),
                "source": 1,
                "time": 1,
                "metadata": {"importance": 2},
                "context": {"provenance": "reg", "labels": [1], "edges": []}
            }]
        });
        let t0 = Instant::now();
        let res = cli(p, &["capture"], &req, true);
        samples_us.push(t0.elapsed().as_micros());
        verify_pending(p, &req, &res);
    }
    samples_us.sort_unstable();
    let p50 = percentile(&samples_us, 0.50);
    let p95 = percentile(&samples_us, 0.95);
    eprintln!("LATENCY_REGRESSION nodes=500 samples=25 p50_us={p50} p95_us={p95}");
}

#[test]
#[ignore = "opt-in 52k single-note capture latency benchmark"]
fn benchmark_52k_nodes_1000_single_note_captures() {
    let fix = temp_repo("52k");
    let p = &fix.0;
    seed_nodes(p, 52_000);
    let base = git(p, &["rev-parse", "HEAD"]);

    // Cold run (1st capture) recorded separately.
    let cold_req = json!({
        "version": 2,
        "base": base,
        "branch": "cold-0",
        "nodes": [{
            "id": 100_000,
            "payload": "Cold single-note capture on 52k-node repo.",
            "source": 1,
            "time": 1,
            "metadata": {"importance": 2},
            "context": {"provenance": "bench-52k", "labels": [1], "edges": []}
        }]
    });
    let t_cold = Instant::now();
    let cold_res = cli(p, &["capture"], &cold_req, true);
    let cold_ms = t_cold.elapsed().as_secs_f64() * 1000.0;
    verify_pending(p, &cold_req, &cold_res);

    // 1,000 individual warm captures (no discarded outliers).
    let mut samples_us = Vec::with_capacity(1000);
    let t_all = Instant::now();
    let mut verification = std::time::Duration::ZERO;
    for i in 0..1000u32 {
        let id = 200_000 + i;
        let req = json!({
            "version": 2,
            "base": base,
            "branch": format!("warm-{i}"),
            "nodes": [{
                "id": id,
                "payload": format!("Warm single-note capture {i} on 52k-node repo."),
                "source": 1,
                "time": 1,
                "metadata": {"importance": 2},
                "context": {"provenance": "bench-52k", "labels": [1], "edges": []}
            }]
        });
        let t0 = Instant::now();
        let res = cli(p, &["capture"], &req, true);
        samples_us.push(t0.elapsed().as_micros());
        let check = Instant::now();
        verify_pending(p, &req, &res);
        verification += check.elapsed();
    }
    let total_secs = t_all.elapsed().as_secs_f64();
    samples_us.sort_unstable();
    let p50_ms = percentile(&samples_us, 0.50) as f64 / 1000.0;
    let p95_ms = percentile(&samples_us, 0.95) as f64 / 1000.0;
    let p99_ms = percentile(&samples_us, 0.99) as f64 / 1000.0;
    let max_ms = *samples_us.last().unwrap() as f64 / 1000.0;
    let verification_secs = verification.as_secs_f64();
    let throughput = 1000.0 / (total_secs - verification_secs);
    eprintln!("REF_READBACK verified=1001 warm_seconds={verification_secs:.3}");
    eprintln!(
        "BENCH_52K nodes=52000 samples=1000 cold_ms={cold_ms:.2} p50_ms={p50_ms:.2} p95_ms={p95_ms:.2} p99_ms={p99_ms:.2} max_ms={max_ms:.2} throughput_ops_s={throughput:.2}"
    );
}

#[test]
fn admission_checks_both_changed_and_byte_identical_records() {
    let fixture = temp_repo("bindings");
    let p = &fixture.0;
    seed_nodes(p, 1);
    let capture = |id: u32| {
        let req = json!({
            "version": 2, "base": git(p, &["rev-parse", "HEAD"]),
            "branch": format!("binding-{id}"),
            "nodes": [{
                "id": id, "payload": format!("Independent note {id}"),
                "source": 1, "time": 1, "metadata": {"importance": 2},
                "context": {"provenance": "binding", "labels": [1], "edges": []}
            }]
        });
        let result = cli(p, &["capture"], &req, true);
        verify_pending(p, &req, &result);
        result
    };
    let first = capture(2);
    let base = first["commit"].as_str().unwrap();
    git(p, &["update-ref", "refs/heads/main", base]);
    let second = capture(3);
    let candidate = second["commit"].as_str().unwrap();
    let check = |receipt: &Value, expected: bool| {
        let path = ".git/readback-receipt.json";
        fs::write(p.join(path), serde_json::to_vec(receipt).unwrap()).unwrap();
        run(
            p,
            env!("CARGO_BIN_EXE_memoria"),
            &["verify-admission", base, candidate, path],
            &[],
            expected,
        );
    };
    // An unchanged datagram has no diff entry but still needs its own binding.
    let mut receipt = second["admission_receipt"].clone();
    receipt["records"]
        .as_array_mut()
        .unwrap()
        .push(first["admission_receipt"]["records"][0].clone());
    check(&receipt, true);
    let mut missing = receipt.clone();
    missing["records"].as_array_mut().unwrap().remove(0);
    check(&missing, false);
    receipt["records"][1]["payload_sha256"] = json!("0".repeat(64));
    check(&receipt, false);
}

#[test]
fn git_batch_drains_output_while_sending_small_requests() {
    let fixture = temp_repo("batch");
    let p = &fixture.0;
    let oid = git(p, &["rev-parse", "HEAD:README.md"]);
    let count = 30_000 / (oid.len() + 1);
    let request = format!("{oid}\n").repeat(count);
    let expected = format!("{oid} blob 5\nbench\n").repeat(count);
    let (tx, rx) = std::sync::mpsc::channel();
    let worker = std::thread::spawn(move || {
        let p = &fixture.0;
        let args = &["cat-file", "--batch"];
        let bytes = request.as_bytes();
        let store =
            memoria_core::store::with_repo_root(p, || memoria_core::store::git(args, bytes));
        let scoped = memoria_core::git_transport::git_in_dir(p, args, bytes);
        tx.send((store, scoped)).unwrap();
    });
    let (store, scoped) = rx
        .recv_timeout(std::time::Duration::from_secs(60))
        .expect("Git batch I/O stalled");
    worker.join().unwrap();
    assert_eq!(store.unwrap(), expected.as_bytes());
    assert_eq!(scoped.unwrap(), expected.as_bytes());
}

#[test]
fn changed_paths_and_base_modes_are_checked_during_verification() {
    let fixture = temp_repo("delta");
    let p = &fixture.0;
    seed_nodes(p, 2);
    let base = git(p, &["rev-parse", "HEAD"]);
    let refs = git(p, &["show-ref"]);
    let commit = |parent: &str| {
        let tree = git(p, &["write-tree"]);
        git(p, &["commit-tree", &tree, "-p", parent, "-m", "fixture"])
    };

    // An auxiliary-only change still requires decoding and integrity checks.
    git(p, &["read-tree", &base]);
    fs::create_dir_all(p.join("note-data/aux")).unwrap();
    fs::write(p.join("note-data/aux/1.json"), b"{").unwrap();
    git(p, &["add", "note-data/aux/1.json"]);
    let bad_aux = commit(&base);
    for command in ["verify", "verify-data"] {
        let error = cli(p, &[command, &base, &bad_aux], &Value::Null, false);
        assert!(error.to_string().contains("auxiliary record 1"), "{error}");
    }

    // A valid candidate cannot hide an invalid mode in its parent.
    git(p, &["read-tree", &base]);
    let blob = git(p, &["rev-parse", "HEAD:note-data/2"]);
    let entry = format!("100755,{blob},note-data/2");
    git(p, &["update-index", "--add", "--cacheinfo", &entry]);
    let bad_base = commit(&base);
    git(p, &["read-tree", &base]);
    let restored = commit(&bad_base);
    let error = cli(p, &["verify", &bad_base, &restored], &Value::Null, false);
    assert!(error.to_string().contains("unexpected mode"), "{error}");
    assert_eq!(git(p, &["show-ref"]), refs);
}

#[test]
fn capture_checks_unread_node_ids_and_recovers_after_ref_contention() {
    let fixture = temp_repo("sparse-bindings");
    let p = &fixture.0;
    // Include both single- and double-digit names to exercise Git's lexical order.
    seed_nodes(p, 12);
    let base = git(p, &["rev-parse", "HEAD"]);
    let req = json!({
        "version": 2, "base": base, "branch": "pending-13",
        "nodes": [{
            "id": 13, "payload": "Read me after restart",
            "source": 1, "time": 1, "metadata": {"importance": 2},
            "context": {"provenance": "fixture", "labels": [1], "edges": []}
        }]
    });
    let branch = "refs/heads/memoria/pending-13";
    let lock = p.join(format!(".git/{branch}.lock"));
    fs::create_dir_all(lock.parent().unwrap()).unwrap();
    fs::write(&lock, b"reserved").unwrap();
    let body = serde_json::to_vec(&common::upgrade_write_fixture(&["capture"], &req)).unwrap();
    run(p, env!("CARGO_BIN_EXE_memoria"), &["capture"], &body, false);
    assert!(git(p, &["for-each-ref", branch]).is_empty());
    assert_eq!(fs::read(&lock).unwrap(), b"reserved");
    fs::remove_file(lock).unwrap();

    let captured = cli(p, &["capture"], &req, true);
    verify_pending(p, &req, &captured);
    assert_eq!(cli(p, &["capture"], &req, true), captured);
    let commit = captured["commit"].as_str().unwrap();
    assert_eq!(git(p, &["rev-parse", "HEAD"]), base);
    assert!(run(
        p,
        "git",
        &["show", &format!("{commit}:note-data/13")],
        &[],
        true
    )
    .ends_with(b"Read me after restart"));

    // The new note has no diff against this parent. An extra blob absent from
    // the graph must still fail verification, even with no receipt binding.
    git(p, &["read-tree", commit]);
    let blob = git(p, &["rev-parse", &format!("{commit}:note-data/1")]);
    git(
        p,
        &[
            "update-index",
            "--add",
            "--cacheinfo",
            "100644",
            &blob,
            "note-data/14",
        ],
    );
    let tree = git(p, &["write-tree"]);
    let bad = git(p, &["commit-tree", &tree, "-p", commit, "-m", "extra node"]);
    let err = run(
        p,
        env!("CARGO_BIN_EXE_memoria"),
        &["verify", commit, &bad],
        &[],
        false,
    );
    assert!(String::from_utf8_lossy(&err).contains("inconsistent graph"));
}
