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
        assert_eq!(res["status"], "pending");
        // Durability proof: ref exists on disk immediately after process exit.
        assert_eq!(
            git(p, &["rev-parse", res["branch"].as_str().unwrap()]),
            res["commit"].as_str().unwrap()
        );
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
    assert_eq!(cold_res["status"], "pending");

    // 1,000 individual warm captures (no discarded outliers).
    let mut samples_us = Vec::with_capacity(1000);
    let t_all = Instant::now();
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
        assert_eq!(res["status"], "pending");
    }
    let total_secs = t_all.elapsed().as_secs_f64();
    samples_us.sort_unstable();
    let p50_ms = percentile(&samples_us, 0.50) as f64 / 1000.0;
    let p95_ms = percentile(&samples_us, 0.95) as f64 / 1000.0;
    let p99_ms = percentile(&samples_us, 0.99) as f64 / 1000.0;
    let max_ms = *samples_us.last().unwrap() as f64 / 1000.0;
    let throughput = 1000.0 / total_secs;
    eprintln!(
        "BENCH_52K nodes=52000 samples=1000 cold_ms={cold_ms:.2} p50_ms={p50_ms:.2} p95_ms={p95_ms:.2} p99_ms={p99_ms:.2} max_ms={max_ms:.2} throughput_ops_s={throughput:.2}"
    );
}
