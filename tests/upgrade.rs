//! Offline integration tests for template-fork application upgrades outside `note-data/`.
use serde_json::{json, Value};
use std::{
    fs,
    io::Write,
    path::{Path, PathBuf},
    process::{Command, Stdio},
    sync::atomic::{AtomicU64, Ordering},
    time::SystemTime,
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
        if k.to_string_lossy().starts_with("GIT_") {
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
        serde_json::to_vec(input).unwrap()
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
        "memoria-upgrade-{label}-{}-{nonce}-{seq}",
        std::process::id()
    ));
    fs::create_dir(&p).unwrap();
    let fixture = Fixture(p.clone());
    git(&p, &["init", "-q", "-b", "main"]);
    fixture
}

fn write_file(root: &Path, rel: &str, content: &str) {
    let full = root.join(rel);
    if let Some(parent) = full.parent() {
        fs::create_dir_all(parent).unwrap();
    }
    fs::write(full, content).unwrap();
}

#[test]
fn upgrade_unrelated_template_fork_preserves_note_data_and_updates_managed_files() {
    let upstream = temp_repo("upstream");
    write_file(&upstream.0, "AGENTS.md", "v1 agents");
    write_file(&upstream.0, ".decapod/managed/specs/INTENT.md", "v1 intent");
    write_file(&upstream.0, ".decapod/managed/.manifest.json", "{\"v\":1}");
    write_file(&upstream.0, "src/obsolete.txt", "remove me in v2");
    git(&upstream.0, &["add", "."]);
    git(&upstream.0, &["commit", "-qm", "upstream v1"]);

    // Simulate a GitHub template fork: independent root commit with no common history.
    let fork = temp_repo("fork");
    write_file(&fork.0, "AGENTS.md", "v1 agents");
    write_file(&fork.0, ".decapod/managed/specs/INTENT.md", "v1 intent");
    write_file(&fork.0, ".decapod/managed/.manifest.json", "{\"v\":1}");
    write_file(&fork.0, "src/obsolete.txt", "remove me in v2");
    git(&fork.0, &["add", "."]);
    git(&fork.0, &["commit", "-qm", "template fork initial"]);

    // Capture private user notes into the fork.
    let base = git(&fork.0, &["rev-parse", "HEAD"]);
    let capture_req = json!({
        "version": 2,
        "base": base,
        "branch": "first-note",
        "sources": {"1": "Private journal"},
        "times": {"1": "2026-12-19"},
        "labels": {"10": "Atlas"},
        "nodes": [{
            "id": 100,
            "payload": "Private user note that must survive upstream upgrades untouched.",
            "source": 1,
            "time": 1,
            "metadata": {"importance": 3, "node_kind": 1},
            "context": {"provenance": "user", "labels": [10], "edges": []}
        }]
    });
    let cap = cli(&fork.0, &["capture"], &capture_req, true);
    git(&fork.0, &["merge", "--ff-only", cap["branch"].as_str().unwrap()]);
    let fork_head = git(&fork.0, &["rev-parse", "HEAD"]);
    let orig_note_tree = git(&fork.0, &["rev-parse", "HEAD:note-data"]);

    // Advance upstream to v2 (updating .decapod/managed/*, adding new file, removing obsolete file,
    // and even including a stray note-data/ file that MUST be ignored).
    write_file(&upstream.0, "AGENTS.md", "v2 agents");
    write_file(&upstream.0, ".decapod/managed/specs/INTENT.md", "v2 intent");
    write_file(&upstream.0, ".decapod/managed/.manifest.json", "{\"v\":2}");
    write_file(&upstream.0, "src/new-feature.txt", "added in v2");
    write_file(&upstream.0, "note-data/stray", "must never overwrite user data");
    fs::remove_file(upstream.0.join("src/obsolete.txt")).unwrap();
    git(&upstream.0, &["add", "-A"]);
    git(&upstream.0, &["commit", "-qm", "upstream v2"]);
    let upstream_v2 = git(&upstream.0, &["rev-parse", "HEAD"]);

    // Fetch upstream shallowly (no submodules, unrelated history).
    git(
        &fork.0,
        &[
            "fetch",
            "--no-tags",
            "--depth=1",
            "--no-recurse-submodules",
            upstream.0.to_str().unwrap(),
            "main",
        ],
    );

    // Upgrade creates a pending branch without mutating HEAD or the working tree.
    let res = cli(
        &fork.0,
        &["upgrade", "HEAD", "FETCH_HEAD", "sync-v2"],
        &Value::Null,
        true,
    );
    assert_eq!(res["status"], "pending");
    assert_eq!(res["base"], fork_head);
    assert_eq!(res["upstream"], upstream_v2);
    assert_eq!(res["branch"], "refs/heads/memoria/sync-v2");
    assert_eq!(res["note_data_tree"], orig_note_tree);
    assert_eq!(res["nodes"], 1);
    assert_eq!(git(&fork.0, &["rev-parse", "HEAD"]), fork_head);
    assert_eq!(git(&fork.0, &["status", "--porcelain"]), "");

    // Idempotent retry returns the same commit.
    let retry = cli(
        &fork.0,
        &["upgrade", "HEAD", "FETCH_HEAD", "sync-v2"],
        &Value::Null,
        true,
    );
    assert_eq!(retry, res);

    // Independent verification passes.
    let verified = cli(
        &fork.0,
        &[
            "verify-upgrade",
            "HEAD",
            "FETCH_HEAD",
            "refs/heads/memoria/sync-v2",
        ],
        &Value::Null,
        true,
    );
    assert_eq!(verified["commit"], res["commit"]);
    assert_eq!(verified["note_data_tree"], orig_note_tree);
    assert_eq!(verified["nodes"], 1);

    // Fast-forward merge advances main cleanly and preserves user notes byte-for-byte.
    git(&fork.0, &["merge", "--ff-only", "refs/heads/memoria/sync-v2"]);
    assert_eq!(git(&fork.0, &["rev-parse", "HEAD:note-data"]), orig_note_tree);
    assert_eq!(fs::read_to_string(fork.0.join("AGENTS.md")).unwrap(), "v2 agents");
    assert_eq!(
        fs::read_to_string(fork.0.join(".decapod/managed/specs/INTENT.md")).unwrap(),
        "v2 intent"
    );
    assert_eq!(
        fs::read_to_string(fork.0.join(".decapod/managed/.manifest.json")).unwrap(),
        "{\"v\":2}"
    );
    assert_eq!(
        fs::read_to_string(fork.0.join("src/new-feature.txt")).unwrap(),
        "added in v2"
    );
    assert!(!fork.0.join("src/obsolete.txt").exists());
    assert!(!fork.0.join("note-data/stray").exists());

    // User notes remain queryable after upgrade.
    let lookup = cli(&fork.0, &["lookup", "HEAD", "Atlas", "0"], &Value::Null, true);
    assert_eq!(lookup["nodes"].as_array().unwrap().len(), 1);
    assert_eq!(
        lookup["nodes"][0]["payload"],
        "Private user note that must survive upstream upgrades untouched."
    );

    // Re-running upgrade against the same upstream reports up_to_date with no new branch.
    let noop = cli(
        &fork.0,
        &["upgrade", "HEAD", "FETCH_HEAD", "sync-v2-noop"],
        &Value::Null,
        true,
    );
    assert_eq!(noop["status"], "up_to_date");
    assert_eq!(noop["note_data_tree"], orig_note_tree);
    assert_eq!(noop["nodes"], 1);
    assert_eq!(
        git(&fork.0, &["branch", "--list", "memoria/sync-v2-noop"]),
        ""
    );
}

#[test]
fn upgrade_empty_fork_keeps_note_data_absent() {
    let upstream = temp_repo("empty-up");
    write_file(&upstream.0, "README.md", "v2");
    write_file(&upstream.0, "note-data/unwanted", "ignored");
    git(&upstream.0, &["add", "."]);
    git(&upstream.0, &["commit", "-qm", "upstream"]);

    let fork = temp_repo("empty-fork");
    write_file(&fork.0, "README.md", "v1");
    git(&fork.0, &["add", "."]);
    git(&fork.0, &["commit", "-qm", "fork"]);

    git(
        &fork.0,
        &["fetch", "--no-tags", "--depth=1", upstream.0.to_str().unwrap(), "main"],
    );
    let res = cli(
        &fork.0,
        &["upgrade", "HEAD", "FETCH_HEAD", "empty-sync"],
        &Value::Null,
        true,
    );
    assert_eq!(res["status"], "pending");
    assert_eq!(res["note_data_tree"], Value::Null);
    assert_eq!(res["nodes"], 0);

    git(&fork.0, &["merge", "--ff-only", "refs/heads/memoria/empty-sync"]);
    assert_eq!(fs::read_to_string(fork.0.join("README.md")).unwrap(), "v2");
    assert!(!fork.0.join("note-data").exists());
}

#[test]
fn upgrade_rejects_submodules_bad_inputs_and_tampered_candidates() {
    let upstream = temp_repo("neg-up");
    write_file(&upstream.0, "README.md", "v2");
    write_file(&upstream.0, ".gitmodules", "[submodule \"x\"]\n");
    git(&upstream.0, &["add", "."]);
    git(&upstream.0, &["commit", "-qm", "upstream with gitmodules"]);

    let fork = temp_repo("neg-fork");
    write_file(&fork.0, "README.md", "v1");
    write_file(&fork.0, "sub/file.txt", "nested");
    git(&fork.0, &["add", "."]);
    git(&fork.0, &["commit", "-qm", "fork"]);
    let first = git(&fork.0, &["rev-parse", "HEAD"]);
    write_file(&fork.0, "README.md", "v1.1");
    git(&fork.0, &["add", "."]);
    git(&fork.0, &["commit", "-qm", "fork 2"]);

    git(
        &fork.0,
        &["fetch", "--no-tags", "--depth=1", upstream.0.to_str().unwrap(), "main"],
    );

    // Rejects submodules (.gitmodules).
    let err = cli(
        &fork.0,
        &["upgrade", "HEAD", "FETCH_HEAD", "bad-sub"],
        &Value::Null,
        false,
    );
    assert!(err["error"].as_str().unwrap().contains("submodules"));

    // Clean upstream commit without .gitmodules.
    fs::remove_file(upstream.0.join(".gitmodules")).unwrap();
    git(&upstream.0, &["add", "-A"]);
    git(&upstream.0, &["commit", "-qm", "clean upstream"]);
    git(
        &fork.0,
        &["fetch", "--no-tags", "--depth=1", upstream.0.to_str().unwrap(), "main"],
    );

    // Rejects stale base.
    let stale = cli(
        &fork.0,
        &["upgrade", &first, "FETCH_HEAD", "stale-sync"],
        &Value::Null,
        false,
    );
    assert_eq!(stale["error"], "stale base");

    // Rejects invalid branch name.
    let bad_branch = cli(
        &fork.0,
        &["upgrade", "HEAD", "FETCH_HEAD", "../main"],
        &Value::Null,
        false,
    );
    assert_eq!(bad_branch["error"], "invalid pending branch");

    // Rejects invocation from a subdirectory.
    let subdir_err = cli(
        &fork.0.join("sub"),
        &["upgrade", "HEAD", "FETCH_HEAD", "sub-sync"],
        &Value::Null,
        false,
    );
    assert_eq!(subdir_err["error"], "upgrade requires repository root");

    // Rejects tampered candidate in verify-upgrade (e.g., extra file not in upstream).
    let valid = cli(
        &fork.0,
        &["upgrade", "HEAD", "FETCH_HEAD", "good-sync"],
        &Value::Null,
        true,
    );
    assert_eq!(valid["status"], "pending");

    git(&fork.0, &["checkout", "-qb", "tampered", "refs/heads/memoria/good-sync"]);
    write_file(&fork.0, "extra.txt", "tampered");
    git(&fork.0, &["add", "extra.txt"]);
    git(&fork.0, &["commit", "--amend", "-qm", "tampered upgrade"]);
    let tampered_sha = git(&fork.0, &["rev-parse", "HEAD"]);
    git(&fork.0, &["checkout", "-q", "main"]);

    let verify_err = cli(
        &fork.0,
        &["verify-upgrade", "HEAD", "FETCH_HEAD", &tampered_sha],
        &Value::Null,
        false,
    );
    assert!(verify_err["error"].as_str().unwrap().contains("upgrade tree"));

    // Discover advertises upgrade, verify-upgrade, and the submodule-free upstream recipe.
    let schema = cli(&fork.0, &["discover"], &Value::Null, true);
    let cmds: Vec<&str> = schema["commands"]
        .as_array()
        .unwrap()
        .iter()
        .map(|v| v.as_str().unwrap())
        .collect();
    assert!(cmds.contains(&"upgrade BASE UPSTREAM BRANCH"));
    assert!(cmds.contains(&"verify-upgrade BASE UPSTREAM CANDIDATE"));
    assert_eq!(
        schema["upgrade"]["upstream"],
        "https://github.com/DecapodLabs/memoria.git"
    );
    assert_eq!(schema["upgrade"]["submodules"], false);
    assert_eq!(schema["upgrade"]["preserves"], "note-data/");
    assert_eq!(schema["upgrade"]["steps"].as_array().unwrap().len(), 4);
}
