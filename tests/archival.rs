//! Benchmark comparison (#33/#55), age-based archival & cross-worktree coordination (#56),
//! selective partitioned retrieval & parity (#57), and snapshot/clone recovery (#40).
mod common;
use memoria::{
    archive::{
        archive_at, archive_status, build_index, memoria_derived_dir, search_with_stats,
        ArchiveManifest, DEFAULT_PARTITION_WINDOW_SECS,
    },
    codec::{gzip_decompress, sha256_hex, tar_extract},
    store::{QueryOptions, Selector},
    Field, MaintenanceState, Predicate,
};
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

fn run_env(
    path: &Path,
    program: &str,
    args: &[&str],
    input: &[u8],
    extra_env: &[(&str, &str)],
    ok: bool,
) -> Vec<u8> {
    let mut cmd = Command::new(program);
    for (k, _) in std::env::vars_os() {
        if k.to_string_lossy().starts_with("GIT_") {
            cmd.env_remove(k);
        }
    }
    cmd.current_dir(path)
        .args(args)
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env("GIT_CONFIG_GLOBAL", "/dev/null")
        .env("GIT_AUTHOR_NAME", "Fixture")
        .env("GIT_AUTHOR_EMAIL", "test@example.invalid")
        .env("GIT_COMMITTER_NAME", "Fixture")
        .env("GIT_COMMITTER_EMAIL", "test@example.invalid")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    for &(k, v) in extra_env {
        cmd.env(k, v);
    }
    let mut child = cmd.spawn().unwrap();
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
    String::from_utf8(run_env(p, "git", args, &[], &[], true))
        .unwrap()
        .trim()
        .into()
}

fn cli_env(p: &Path, args: &[&str], input: &Value, extra_env: &[(&str, &str)], ok: bool) -> Value {
    let bytes = if input.is_null() {
        Vec::new()
    } else {
        serde_json::to_vec(&common::upgrade_write_fixture(args, input)).unwrap()
    };
    serde_json::from_slice(&run_env(
        p,
        env!("CARGO_BIN_EXE_memoria"),
        args,
        &bytes,
        extra_env,
        ok,
    ))
    .unwrap()
}

fn cli(p: &Path, args: &[&str], input: &Value, ok: bool) -> Value {
    cli_env(p, args, input, &[], ok)
}

fn temp_repo(label: &str) -> Fixture {
    let nonce = SystemTime::now()
        .duration_since(SystemTime::UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let seq = COUNTER.fetch_add(1, Ordering::Relaxed);
    let p = std::env::temp_dir().join(format!(
        "memoria-archival-{label}-{}-{nonce}-{seq}",
        std::process::id()
    ));
    fs::create_dir(&p).unwrap();
    let fixture = Fixture(p.clone());
    git(&p, &["init", "-q", "-b", "main"]);
    fs::create_dir_all(p.join(".decapod/managed/specs")).unwrap();
    fs::write(p.join(".decapod/managed/specs/INTENT.md"), "synthetic-spec").unwrap();
    git(&p, &["add", "."]);
    git(&p, &["commit", "-qm", "initial"]);
    fixture
}

fn capture_at_commit_time(p: &Path, mut req: Value, commit_unix: u64) -> String {
    let base = git(p, &["rev-parse", "HEAD"]);
    req["version"] = json!(2);
    req["base"] = json!(base);
    let ts_env = format!("{commit_unix} +0000");
    let res = cli_env(
        p,
        &["capture"],
        &req,
        &[
            ("GIT_AUTHOR_DATE", &ts_env),
            ("GIT_COMMITTER_DATE", &ts_env),
        ],
        true,
    );
    let branch = res["branch"].as_str().unwrap();
    git(p, &["merge", "--ff-only", branch]);
    git(p, &["rev-parse", "HEAD"])
}

fn dir_size(path: &Path) -> u64 {
    let mut total = 0u64;
    if let Ok(entries) = fs::read_dir(path) {
        for e in entries.flatten() {
            let p = e.path();
            if p.is_dir() {
                total += dir_size(&p);
            } else if let Ok(m) = p.metadata() {
                total += m.len();
            }
        }
    }
    total
}

#[test]
fn benchmark_and_selective_parity_frozen_corpus() {
    let fixture = temp_repo("bench");
    let p = &fixture.0;

    // Build a 180-node frozen synthetic corpus across 6 monthly windows with:
    // - out-of-order semantic event dates vs capture timestamps
    // - common terms ("atlas", "review") and sparse unique terms ("quasar", "zephyr")
    // - cross-window edges and backlinks
    let t0: u64 = 1_700_000_000;
    let month: u64 = 86_400 * 30;
    let mut rev_after_month3 = String::new();
    let mut id_counter = 1000u32;

    for m in 0..6u64 {
        let mut nodes = Vec::new();
        let mut times = serde_json::Map::new();
        let mut sources = serde_json::Map::new();
        let mut labels = serde_json::Map::new();
        let time_id = (m as u32) + 1;
        let src_id = (m as u32) + 1;
        // Deliberately invert semantic event date on month 4 to test semantic date vs capture age.
        let semantic_date = if m == 4 {
            "2023-01-15".to_string()
        } else {
            format!("2024-{:02}-10", m + 1)
        };
        times.insert(time_id.to_string(), json!(semantic_date));
        sources.insert(src_id.to_string(), json!(format!("Synthetic batch {m}")));
        if m == 0 {
            labels.insert("1".into(), json!("Atlas"));
            labels.insert("2".into(), json!("Architecture"));
            labels.insert("3".into(), json!("Operations"));
        }
        for i in 0..30u32 {
            let id = id_counter;
            id_counter += 1;
            let payload = if m == 0 && i == 5 {
                "Sparse distant quasar milestone recorded in early Atlas architecture review."
                    .into()
            } else if m == 4 && i == 12 {
                "Out of order historical zephyr incident linked back to early Atlas design.".into()
            } else {
                format!("Atlas review entry {id} in batch {m} discussing routine planning notes.")
            };
            let edges = if m == 4 && i == 12 {
                json!([{"kind": "references", "target": 1005}])
            } else if i > 0 && i % 10 == 0 {
                json!([{"kind": "follows", "target": id - 1}])
            } else {
                json!([])
            };
            let lbls = match i % 3 {
                0 => json!([1]),
                1 => json!([1, 2]),
                _ => json!([3]),
            };
            nodes.push(json!({
                "id": id,
                "payload": payload,
                "source": src_id,
                "time": time_id,
                "metadata": {
                    "importance": if i % 5 == 0 { 3 } else { 2 },
                    "node_kind": 1,
                    "maintenance_state": 0
                },
                "context": {
                    "provenance": format!("synthetic-batch-{m}"),
                    "labels": lbls,
                    "edges": edges
                }
            }));
        }
        let commit = capture_at_commit_time(
            p,
            json!({
                "branch": format!("batch-{m}"),
                "sources": sources,
                "times": times,
                "labels": labels,
                "nodes": nodes
            }),
            t0 + m * month,
        );
        if m == 2 {
            rev_after_month3 = commit;
        }
    }

    // Seal a portable timestamped archive for records older than 90 days.
    let now = t0 + 6 * month;
    let cutoff = 3 * month;
    let arch = cli(
        p,
        &["archive", "HEAD", &now.to_string(), &cutoff.to_string()],
        &Value::Null,
        true,
    );
    assert_eq!(arch["status"], "archived");
    assert_eq!(arch["eligible_count"], 120); // months 0, 1, 2, 3 (age >= 3*month)
    let archive_path = PathBuf::from(arch["archive_path"].as_str().unwrap());
    let archive_bytes = fs::metadata(&archive_path).unwrap().len();

    // Post-seal correction: replace node 1005 (in month 0) removing "quasar" and adding "nova".
    let rev_before_correction = git(p, &["rev-parse", "HEAD"]);
    let rev_after_correction = capture_at_commit_time(
        p,
        json!({
            "branch": "correct-1005",
            "nodes": [{
                "id": 1005,
                "replaces": true,
                "payload": "Corrected nova milestone replacing the earlier Atlas architecture note.",
                "source": 1,
                "time": 1,
                "metadata": {"importance": 3, "node_kind": 1, "maintenance_state": 0},
                "context": {"provenance": "corrected-post-seal", "labels": [1, 2], "edges": []}
            }]
        }),
        now + 100,
    );

    // Measure Git object store size before and after index + archive (derived stays outside note-data).
    let git_objects_bytes = dir_size(&p.join(".git/objects"));

    // Run queries BEFORE building index (canonical baseline) and AFTER building index (selective).
    let queries: Vec<(&str, &str, Selector<'_>, u8, bool, Predicate)> = vec![
        (
            "zero_hits",
            &rev_after_correction,
            Selector::Text("nonexistenttoken"),
            0,
            false,
            Predicate::All(vec![]),
        ),
        (
            "sparse_post_correction_nova",
            &rev_after_correction,
            Selector::Text("nova"),
            0,
            false,
            Predicate::All(vec![]),
        ),
        (
            "stale_term_removed_quasar",
            &rev_after_correction,
            Selector::Text("quasar"),
            0,
            false,
            Predicate::All(vec![]),
        ),
        (
            "historical_quasar_still_found",
            &rev_before_correction,
            Selector::Text("quasar"),
            0,
            false,
            Predicate::All(vec![]),
        ),
        (
            "historical_month3_lookup",
            &rev_after_month3,
            Selector::Name("Atlas"),
            0,
            false,
            Predicate::Equal(Field::Importance.logical(3).unwrap()),
        ),
        (
            "out_of_order_zephyr_1hop",
            &rev_after_correction,
            Selector::Text("zephyr"),
            1,
            false,
            Predicate::All(vec![]),
        ),
        (
            "backlinks_to_1005",
            &rev_after_correction,
            Selector::Text("nova"),
            1,
            true,
            Predicate::All(vec![]),
        ),
        (
            "common_term_atlas_filtered",
            &rev_after_correction,
            Selector::Text("atlas"),
            0,
            false,
            Predicate::Equal(Field::Importance.logical(3).unwrap()),
        ),
    ];

    // Switch cwd temporarily via CLI for canonical baseline & indexed parity comparison.
    let mut baseline_results = Vec::new();
    for (name, rev, sel, hops, backlinks, pred) in &queries {
        let t_start = Instant::now();
        let req = match sel {
            Selector::Name(s) => {
                json!({"version":2,"revision":rev,"label":s,"hops":hops,"backlinks":backlinks,"filter":pred_json(pred),"limit":50})
            }
            Selector::Id(i) => {
                json!({"version":2,"revision":rev,"label":i,"hops":hops,"backlinks":backlinks,"filter":pred_json(pred),"limit":50})
            }
            Selector::Text(s) => {
                json!({"version":2,"revision":rev,"text":s,"hops":hops,"backlinks":backlinks,"filter":pred_json(pred),"limit":50})
            }
        };
        let out = cli(p, &["query"], &req, true);
        let elapsed_us = t_start.elapsed().as_micros();
        baseline_results.push((*name, req, out, elapsed_us));
    }

    // Build revision-bound partitioned indexes for all 3 queried revisions.
    let idx_cur = cli(p, &["index", &rev_after_correction], &Value::Null, true);
    let idx_prev = cli(p, &["index", &rev_before_correction], &Value::Null, true);
    let idx_m3 = cli(p, &["index", &rev_after_month3], &Value::Null, true);
    assert_eq!(idx_cur["status"], "indexed");
    assert_eq!(idx_prev["status"], "indexed");
    assert_eq!(idx_m3["status"], "indexed");

    // Verify 100% byte-identical JSON parity between unindexed canonical and indexed selective queries.
    for (name, req, expected, base_us) in &baseline_results {
        let t_cold = Instant::now();
        let actual_cold = cli(p, &["query"], req, true);
        let cold_us = t_cold.elapsed().as_micros();

        let t_warm = Instant::now();
        let actual_warm = cli(p, &["query"], req, true);
        let warm_us = t_warm.elapsed().as_micros();

        assert_eq!(actual_cold, *expected, "parity mismatch (cold) on {name}");
        assert_eq!(actual_warm, *expected, "parity mismatch (warm) on {name}");
        eprintln!(
            "BENCH query={name:30} hits={:3} baseline_us={base_us:6} indexed_cold_us={cold_us:6} indexed_warm_us={warm_us:6}",
            expected["nodes"].as_array().unwrap().len()
        );
    }

    // Verify specific semantic expectations on the frozen corpus:
    // - Stale term "quasar" must NOT leak after correction of node 1005.
    assert_eq!(baseline_results[2].2["nodes"].as_array().unwrap().len(), 0);
    // - Historical revision before correction still finds "quasar".
    assert_eq!(baseline_results[3].2["nodes"].as_array().unwrap().len(), 1);
    // - Out-of-order "zephyr" 1-hop reaches corrected node 1005.
    assert_eq!(baseline_results[5].2["nodes"].as_array().unwrap().len(), 2);
    // - Backlinks to corrected node 1005 finds "zephyr".
    assert_eq!(baseline_results[6].2["nodes"].as_array().unwrap().len(), 2);

    // Measure Approach B (tarball extraction cost) vs Approach A (selective Git blob read).
    let t_tar = Instant::now();
    let gz = fs::read(&archive_path).unwrap();
    let tar_raw = gzip_decompress(&gz).unwrap();
    let extracted = tar_extract(&tar_raw).unwrap();
    let tar_us = t_tar.elapsed().as_micros();
    let manifest: ArchiveManifest = serde_json::from_slice(&extracted["manifest.json"]).unwrap();
    assert_eq!(manifest.eligible_count, 120);
    for entry in &manifest.entries {
        let blob = &extracted[&format!("nodes/{}", entry.id)];
        assert_eq!(sha256_hex(blob), entry.sha256);
    }

    // Clone into a fresh repository: verify ZERO clone bloat and full recoverability without archives.
    let clone_fixture = temp_repo("clone-check");
    let clone_dir = clone_fixture.0.join("fresh");
    git(
        p,
        &[
            "clone",
            "-q",
            p.to_str().unwrap(),
            clone_dir.to_str().unwrap(),
        ],
    );
    let clone_git_bytes = dir_size(&clone_dir.join(".git"));
    assert!(!clone_dir.join(".git/memoria").exists());
    // Snapshot + recover parity on fresh clone without any archive artifacts.
    let snap = cli(p, &["snapshot", "HEAD", "v1-snap"], &Value::Null, true);
    let rec = cli(
        &clone_dir,
        &["recover", "HEAD", snap["tree"].as_str().unwrap()],
        &Value::Null,
        true,
    );
    assert_eq!(rec["nodes"], 180);
    let clone_lookup = cli(&clone_dir, &["query"], &baseline_results[1].1, true);
    assert_eq!(clone_lookup, baseline_results[1].2);

    eprintln!(
        "SUMMARY nodes=180 git_objects_bytes={git_objects_bytes} clone_git_bytes={clone_git_bytes} index_bytes={} archive_tar_gz_bytes={archive_bytes} tar_extract_bytes={} tar_extract_us={tar_us}",
        idx_cur["index_bytes"],
        tar_raw.len()
    );
}

fn pred_json(p: &Predicate) -> Value {
    match p {
        Predicate::All(v) => json!({"all": v.iter().map(pred_json).collect::<Vec<_>>()}),
        Predicate::Any(v) => json!({"any": v.iter().map(pred_json).collect::<Vec<_>>()}),
        Predicate::Equal(v) => json!({"equal": [v.field().name(), v.logical()]}),
        Predicate::Unknown(f) => json!({"unknown": f.name()}),
        Predicate::Between(a, b) => {
            json!({"between": [a.field().name(), a.logical(), b.logical()]})
        }
    }
}

#[test]
fn archival_cutoff_clock_skew_correction_interruption_and_worktree_coordination() {
    let fixture = temp_repo("coord");
    let p = &fixture.0;
    let t0: u64 = 1_750_000_000;
    let cutoff: u64 = 86_400 * 7; // 7 days

    let c1 = capture_at_commit_time(
        p,
        json!({
            "branch": "n1",
            "sources": {"1": "journal"},
            "times": {"1": "2025-06-15"},
            "labels": {"1": "Work"},
            "nodes": [{
                "id": 10,
                "payload": "Initial note for cutoff and coordination testing.",
                "source": 1,
                "time": 1,
                "metadata": {"importance": 2, "node_kind": 0},
                "context": {"provenance": "test", "labels": [1], "edges": []}
            }]
        }),
        t0,
    );
    let tree_before = git(p, &["rev-parse", "HEAD:note-data"]);
    let spec_before = fs::read(p.join(".decapod/managed/specs/INTENT.md")).unwrap();

    // 1. Clock skew (now < commit_ts): never underflows, never archives prematurely.
    let skew = cli(
        p,
        &[
            "archive",
            "HEAD",
            &(t0 - 500).to_string(),
            &cutoff.to_string(),
        ],
        &Value::Null,
        true,
    );
    assert_eq!(skew["status"], "up_to_date");
    assert_eq!(skew["eligible_count"], 0);

    // 2. Exact cutoff - 1: still not due, sets next_due_ts = t0 + cutoff.
    let just_before = cli(
        p,
        &[
            "archive",
            "HEAD",
            &(t0 + cutoff - 1).to_string(),
            &cutoff.to_string(),
        ],
        &Value::Null,
        true,
    );
    assert_eq!(just_before["status"], "up_to_date");
    assert_eq!(just_before["next_due_ts"], t0 + cutoff);

    // 3. Cheap O(1) fast-path no-op check before next_due_ts.
    let fast = cli(
        p,
        &[
            "archive-status",
            "HEAD",
            &(t0 + cutoff - 1).to_string(),
            &cutoff.to_string(),
        ],
        &Value::Null,
        true,
    );
    assert_eq!(fast["due"], false);
    assert_eq!(fast["fast_path"], true);

    // 4. Interruption recovery: seed a stale `.tmp.99999` file and ensure it is cleaned up.
    let archives_dir = p.join(".git/memoria/archives");
    fs::create_dir_all(&archives_dir).unwrap();
    let stale_tmp = archives_dir.join("memoria-archive-stale.tar.gz.tmp.99999");
    fs::write(&stale_tmp, b"partial interrupted write").unwrap();

    // 5. Exact cutoff: archives node 10 atomically and removes stale temp.
    let exact = cli(
        p,
        &[
            "archive",
            "HEAD",
            &(t0 + cutoff).to_string(),
            &cutoff.to_string(),
        ],
        &Value::Null,
        true,
    );
    assert_eq!(exact["status"], "archived");
    assert_eq!(exact["eligible_count"], 1);
    assert!(!stale_tmp.exists());

    // Canonical note-data/ tree and specs MUST be byte-identical across archive-only operations.
    assert_eq!(git(p, &["rev-parse", "HEAD:note-data"]), tree_before);
    assert_eq!(
        fs::read(p.join(".decapod/managed/specs/INTENT.md")).unwrap(),
        spec_before
    );
    assert_eq!(git(p, &["status", "--porcelain"]), "");

    // 6. Repeat invocation at the same cutoff/time is a no-op (fast_path: true).
    let repeat = cli(
        p,
        &[
            "archive",
            "HEAD",
            &(t0 + cutoff).to_string(),
            &cutoff.to_string(),
        ],
        &Value::Null,
        true,
    );
    assert_eq!(repeat["status"], "up_to_date");
    assert_eq!(repeat["fast_path"], true);

    // 7. Regression test (#55): capture immediately after archival succeeds cleanly.
    let t_no_cont = Instant::now();
    let c2 = capture_at_commit_time(
        p,
        json!({
            "branch": "after-archive",
            "archive_now": t0 + cutoff + 10,
            "archive_age_secs": cutoff,
            "nodes": [{
                "id": 11,
                "payload": "Captured immediately after archival.",
                "source": 1,
                "time": 1,
                "metadata": {"importance": 2, "node_kind": 0},
                "context": {"provenance": "test", "labels": [1], "edges": []}
            }]
        }),
        t0 + cutoff + 10,
    );
    let no_contention_ms = t_no_cont.elapsed().as_millis();
    assert_ne!(c1, c2);

    // 8. Late correction of node 10 creates a new blob_oid eligible again after another cutoff.
    capture_at_commit_time(
        p,
        json!({
            "branch": "correct-10",
            "nodes": [{
                "id": 10,
                "replaces": true,
                "payload": "Updated note 10 after earlier archival.",
                "source": 1,
                "time": 1,
                "metadata": {"importance": 3, "node_kind": 0},
                "context": {"provenance": "test-v2", "labels": [1], "edges": []}
            }]
        }),
        t0 + cutoff + 20,
    );
    let later = t0 + 2 * cutoff + 100;
    let re_arch = cli(
        p,
        &["archive", "HEAD", &later.to_string(), &cutoff.to_string()],
        &Value::Null,
        true,
    );
    assert_eq!(re_arch["status"], "archived");
    assert_eq!(re_arch["eligible_count"], 2); // node 11 + corrected node 10

    // 9. Stale base rejection when capture specifies archival.
    let stale_err = cli(
        p,
        &["capture"],
        &json!({
            "version": 2,
            "base": c1,
            "branch": "stale-cap",
            "archive_now": later + cutoff,
            "archive_age_secs": cutoff,
            "nodes": [{
                "id": 12,
                "payload": "Should fail stale base.",
                "source": 1,
                "time": 1,
                "metadata": {},
                "context": {"provenance": "test", "labels": [1], "edges": []}
            }]
        }),
        false,
    );
    assert_eq!(stale_err["error"], "stale base");

    // 10. Simultaneous writers across two local Git worktrees serialize cleanly via archive.lock.
    let wt_dir = p
        .parent()
        .unwrap()
        .join(format!("{}-wt2", p.file_name().unwrap().to_str().unwrap()));
    let _wt_cleanup = Fixture(wt_dir.clone());
    git(
        p,
        &[
            "worktree",
            "add",
            "-q",
            "-b",
            "wt2-branch",
            wt_dir.to_str().unwrap(),
            "HEAD",
        ],
    );

    // Add one unarchived node on HEAD and make it due at `t_due`.
    let head_now = capture_at_commit_time(
        p,
        json!({
            "branch": "n13",
            "nodes": [{
                "id": 13,
                "payload": "Node to trigger simultaneous archival across worktrees.",
                "source": 1,
                "time": 1,
                "metadata": {},
                "context": {"provenance": "test", "labels": [1], "edges": []}
            }]
        }),
        later + 10,
    );
    git(&wt_dir, &["merge", "--ff-only", &head_now]);

    let t_due = later + cutoff + 50;
    let p_a = p.clone();
    let p_b = wt_dir.clone();
    let base_a = head_now.clone();
    let base_b = head_now.clone();
    let t_cont = Instant::now();
    let h1 = std::thread::spawn(move || {
        cli(
            &p_a,
            &["capture"],
            &json!({
                "version": 2,
                "base": base_a,
                "branch": "concurrent-a",
                "archive_now": t_due,
                "archive_age_secs": cutoff,
                "nodes": [{
                    "id": 20,
                    "payload": "Concurrent writer A.",
                    "source": 1,
                    "time": 1,
                    "metadata": {},
                    "context": {"provenance": "a", "labels": [1], "edges": []}
                }]
            }),
            true,
        )
    });
    let h2 = std::thread::spawn(move || {
        cli(
            &p_b,
            &["capture"],
            &json!({
                "version": 2,
                "base": base_b,
                "branch": "concurrent-b",
                "archive_now": t_due,
                "archive_age_secs": cutoff,
                "nodes": [{
                    "id": 21,
                    "payload": "Concurrent writer B.",
                    "source": 1,
                    "time": 1,
                    "metadata": {},
                    "context": {"provenance": "b", "labels": [1], "edges": []}
                }]
            }),
            true,
        )
    });
    let r1 = h1.join().unwrap();
    let r2 = h2.join().unwrap();
    let contention_ms = t_cont.elapsed().as_millis();
    assert_eq!(r1["status"], "pending");
    assert_eq!(r2["status"], "pending");
    eprintln!(
        "COORDINATION no_contention_ms={no_contention_ms} two_worktree_contention_ms={contention_ms}"
    );
    git(
        p,
        &["worktree", "remove", "--force", wt_dir.to_str().unwrap()],
    );
}

#[test]
fn instrumented_selective_reads_and_corrupt_index_fallback() {
    let fixture = temp_repo("selective");
    let p = &fixture.0;
    let t0: u64 = 1_760_000_000;

    let mut nodes = Vec::new();
    for i in 1..=60u32 {
        let payload = if i == 42 {
            "Unique obsidian needle in a sixty-note corpus.".into()
        } else {
            format!("Routine note number {i} without the rare keyword.")
        };
        nodes.push(json!({
            "id": i,
            "payload": payload,
            "source": 1,
            "time": 1,
            "metadata": {"importance": 2, "node_kind": 0},
            "context": {"provenance": "selective", "labels": [1], "edges": []}
        }));
    }
    let commit = capture_at_commit_time(
        p,
        json!({
            "branch": "bulk60",
            "sources": {"1": "bulk"},
            "times": {"1": "2026-01-01"},
            "labels": {"1": "Bulk"},
            "nodes": nodes
        }),
        t0,
    );

    // Run in-process instrumented search from the fixture directory.
    let orig_dir = std::env::current_dir().unwrap();
    std::env::set_current_dir(p).unwrap();

    // 1. Missing index -> canonical fallback reads all 61 blobs (1 graph + 60 nodes).
    let (res_missing, stats_missing) = search_with_stats(
        &commit,
        Selector::Text("obsidian"),
        0,
        &Predicate::All(vec![]),
        None,
        QueryOptions::default(),
    )
    .unwrap();
    assert!(!stats_missing.index_used);
    assert!(stats_missing.fallback_used);
    assert_eq!(stats_missing.blobs_read, 61);
    assert_eq!(res_missing["nodes"].as_array().unwrap().len(), 1);

    // 2. Build index -> selective read reads ONLY 2 blobs (1 graph + 1 matched node)!
    let idx = build_index(&commit, DEFAULT_PARTITION_WINDOW_SECS).unwrap();
    assert_eq!(idx["status"], "indexed");
    let (res_idx, stats_idx) = search_with_stats(
        &commit,
        Selector::Text("obsidian"),
        0,
        &Predicate::All(vec![]),
        None,
        QueryOptions::default(),
    )
    .unwrap();
    assert!(stats_idx.index_used);
    assert!(!stats_idx.fallback_used);
    assert_eq!(stats_idx.blobs_read, 2); // 1 graph + 1 matched datagram!
    assert_eq!(res_idx, res_missing);

    // 3. Zero-hit keyword search reads ONLY 1 blob (graph) and 0 datagrams!
    let (res_zero, stats_zero) = search_with_stats(
        &commit,
        Selector::Text("doesnotexist"),
        0,
        &Predicate::All(vec![]),
        None,
        QueryOptions::default(),
    )
    .unwrap();
    assert!(stats_zero.index_used);
    assert_eq!(stats_zero.blobs_read, 1);
    assert_eq!(res_zero["nodes"].as_array().unwrap().len(), 0);

    // 4. Corrupt the partition file -> transparent fallback to canonical Git with identical results!
    let tree_oid = idx["note_data_tree"].as_str().unwrap();
    let idx_dir = memoria_derived_dir().unwrap().join("index").join(tree_oid);
    for entry in fs::read_dir(&idx_dir).unwrap().flatten() {
        if entry.file_name().to_string_lossy().ends_with(".json.gz") {
            fs::write(entry.path(), b"corrupted bytes").unwrap();
        }
    }
    let (res_corrupt, stats_corrupt) = search_with_stats(
        &commit,
        Selector::Text("obsidian"),
        0,
        &Predicate::All(vec![]),
        None,
        QueryOptions::default(),
    )
    .unwrap();
    assert!(!stats_corrupt.index_used);
    assert!(stats_corrupt.fallback_used);
    assert_eq!(stats_corrupt.blobs_read, 61);
    assert_eq!(res_corrupt, res_missing);

    // 5. Verify archive_status + archive_at work directly via library API too.
    let st = archive_status(&commit, t0 + 10, 100).unwrap();
    assert_eq!(st["due"], false);
    let ar = archive_at(&commit, t0 + 200, 100).unwrap();
    assert_eq!(ar["status"], "archived");
    assert_eq!(ar["eligible_count"], 60);

    // Restore cwd before exiting test.
    let _ = std::env::set_current_dir(orig_dir);
    // Keep unused import check satisfied for MaintenanceState.
    let _ = MaintenanceState::Current;
}
