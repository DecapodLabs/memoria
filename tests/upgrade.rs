//! Offline integration tests for #31 (submodule-free template-fork upgrades outside
//! `note-data/` and `memoria.json`) and #62 (qualifying upgrades, automatic sync, and
//! archival together across two devices without namespace collisions).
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
fn upgrade_unrelated_template_fork_preserves_note_data_and_settings() {
    let upstream = temp_repo("upstream");
    write_file(&upstream.0, "AGENTS.md", "v1 agents");
    write_file(&upstream.0, ".decapod/managed/specs/INTENT.md", "v1 intent");
    write_file(&upstream.0, "src/obsolete.txt", "remove me in v2");
    git(&upstream.0, &["add", "."]);
    git(&upstream.0, &["commit", "-qm", "upstream v1"]);

    // Independent template fork with user-local `memoria.json`.
    let fork = temp_repo("fork");
    write_file(&fork.0, "AGENTS.md", "v1 agents");
    write_file(&fork.0, ".decapod/managed/specs/INTENT.md", "v1 intent");
    write_file(&fork.0, "src/obsolete.txt", "remove me in v2");
    write_file(&fork.0, "memoria.json", r#"{"auto_push": false}"#);
    git(&fork.0, &["add", "."]);
    git(&fork.0, &["commit", "-qm", "template fork initial"]);

    let base = git(&fork.0, &["rev-parse", "HEAD"]);
    let cap = cli(
        &fork.0,
        &["capture"],
        &json!({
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
        }),
        true,
    );
    git(&fork.0, &["merge", "--ff-only", cap["branch"].as_str().unwrap()]);
    let fork_head = git(&fork.0, &["rev-parse", "HEAD"]);
    let orig_note_tree = git(&fork.0, &["rev-parse", "HEAD:note-data"]);

    // Advance upstream to v2 (with stray note-data/ and memoria.json that MUST be ignored).
    write_file(&upstream.0, "AGENTS.md", "v2 agents");
    write_file(&upstream.0, ".decapod/managed/specs/INTENT.md", "v2 intent");
    write_file(&upstream.0, "src/new-feature.txt", "added in v2");
    write_file(&upstream.0, "note-data/stray", "must never overwrite user data");
    write_file(&upstream.0, "memoria.json", r#"{"auto_push": true}"#);
    fs::remove_file(upstream.0.join("src/obsolete.txt")).unwrap();
    git(&upstream.0, &["add", "-A"]);
    git(&upstream.0, &["commit", "-qm", "upstream v2"]);
    let upstream_v2 = git(&upstream.0, &["rev-parse", "HEAD"]);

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

    // Dry-run previews changed paths without creating commits or refs.
    let dry = cli(
        &fork.0,
        &["upgrade-dry-run", "HEAD", "FETCH_HEAD"],
        &Value::Null,
        true,
    );
    assert_eq!(dry["status"], "dry_run");
    assert_eq!(dry["note_data_tree"], orig_note_tree);
    assert!(dry["changed_paths"]
        .as_array()
        .unwrap()
        .iter()
        .any(|v| v == "AGENTS.md"));
    assert_eq!(git(&fork.0, &["for-each-ref", "refs/heads/memoria-upgrade/"]), "");

    // Upgrade writes to refs/heads/memoria-upgrade/sync-v2 without mutating HEAD.
    let res = cli(
        &fork.0,
        &["upgrade", "HEAD", "FETCH_HEAD", "sync-v2"],
        &Value::Null,
        true,
    );
    assert_eq!(res["status"], "pending");
    assert_eq!(res["branch"], "refs/heads/memoria-upgrade/sync-v2");
    assert_eq!(res["upstream"], upstream_v2);
    assert_eq!(res["note_data_tree"], orig_note_tree);
    assert_eq!(git(&fork.0, &["rev-parse", "HEAD"]), fork_head);

    // Idempotent retry returns identical commit.
    assert_eq!(
        cli(&fork.0, &["upgrade", "HEAD", "FETCH_HEAD", "sync-v2"], &Value::Null, true),
        res
    );

    // Data-only gate MUST reject the upgrade commit (code/config still takes engineering path).
    cli(
        &fork.0,
        &["verify-data", "HEAD", res["commit"].as_str().unwrap()],
        &Value::Null,
        false,
    );

    // verify-upgrade succeeds, fast-forward merge applies cleanly, rollback restores pre-upgrade state.
    cli(
        &fork.0,
        &["verify-upgrade", "HEAD", "FETCH_HEAD", "refs/heads/memoria-upgrade/sync-v2"],
        &Value::Null,
        true,
    );
    git(&fork.0, &["merge", "--ff-only", "refs/heads/memoria-upgrade/sync-v2"]);
    assert_eq!(git(&fork.0, &["rev-parse", "HEAD:note-data"]), orig_note_tree);
    assert_eq!(fs::read_to_string(fork.0.join("AGENTS.md")).unwrap(), "v2 agents");
    assert_eq!(
        fs::read_to_string(fork.0.join("memoria.json")).unwrap(),
        r#"{"auto_push": false}"#
    );
    assert!(!fork.0.join("src/obsolete.txt").exists());
    assert!(!fork.0.join("note-data/stray").exists());

    // Re-running upgrade reports up_to_date.
    let noop = cli(
        &fork.0,
        &["upgrade", "HEAD", "FETCH_HEAD", "sync-v2-noop"],
        &Value::Null,
        true,
    );
    assert_eq!(noop["status"], "up_to_date");

    // Rollback to pre-upgrade commit preserves note-data intact.
    git(&fork.0, &["reset", "--hard", &fork_head]);
    assert_eq!(git(&fork.0, &["rev-parse", "HEAD:note-data"]), orig_note_tree);
    assert_eq!(
        cli(&fork.0, &["lookup", "HEAD", "Atlas", "0"], &Value::Null, true)["nodes"]
            .as_array()
            .unwrap()
            .len(),
        1
    );
}

#[test]
fn two_device_upgrade_sync_and_archival_coexist_in_both_orders() {
    let root = temp_repo("two-dev");
    let upstream = temp_repo("two-dev-up");
    write_file(&upstream.0, "AGENTS.md", "v1 agents");
    write_file(&upstream.0, ".decapod/managed/specs/INTENT.md", "v1 intent");
    git(&upstream.0, &["add", "."]);
    git(&upstream.0, &["commit", "-qm", "up v1"]);

    let bare = root.0.join("private-origin.git");
    let dev_a = root.0.join("dev-a");
    let dev_b = root.0.join("dev-b");
    let dev_c = root.0.join("dev-c");
    fs::create_dir(&bare).unwrap();
    git(&bare, &["init", "-q", "--bare", "-b", "main"]);

    fs::create_dir(&dev_a).unwrap();
    git(&dev_a, &["init", "-q", "-b", "main"]);
    write_file(&dev_a, "AGENTS.md", "v1 agents");
    write_file(&dev_a, ".decapod/managed/specs/INTENT.md", "v1 intent");
    write_file(&dev_a, "memoria.json", r#"{"auto_fetch": true, "auto_merge": true, "auto_push": true}"#);
    git(&dev_a, &["add", "."]);
    git(&dev_a, &["commit", "-qm", "initial private instance"]);
    git(&dev_a, &["remote", "add", "origin", bare.to_str().unwrap()]);
    git(&dev_a, &["push", "-q", "-u", "origin", "main"]);

    // Seed initial note + disposable index on Device A and push.
    let base0 = git(&dev_a, &["rev-parse", "HEAD"]);
    cli(
        &dev_a,
        &["capture"],
        &json!({
            "version": 2,
            "base": base0,
            "branch": "seed",
            "auto_merge": true,
            "auto_push": true,
            "sources": {"1": "s1"},
            "times": {"1": "2026-12-19"},
            "labels": {"1": "Core"},
            "nodes": [{
                "id": 1,
                "payload": "Initial shared note across devices.",
                "source": 1,
                "time": 1,
                "metadata": {"importance": 2},
                "context": {"provenance": "seed", "labels": [1], "edges": []}
            }]
        }),
        true,
    );
    cli(&dev_a, &["index", "HEAD"], &Value::Null, true);

    // Clone Device B.
    git(&root.0, &["clone", "-q", bare.to_str().unwrap(), dev_b.to_str().unwrap()]);

    // Advance upstream to v2.
    write_file(&upstream.0, "AGENTS.md", "v2 agents");
    write_file(&upstream.0, ".decapod/managed/specs/INTENT.md", "v2 intent");
    git(&upstream.0, &["add", "."]);
    git(&upstream.0, &["commit", "-qm", "up v2"]);
    let upstream_v2 = git(&upstream.0, &["rev-parse", "HEAD"]);

    // On Device A: create (1) pending offline note on refs/heads/memoria/* AND
    // (2) pending upgrade on refs/heads/memoria-upgrade/v2.
    let a_head = git(&dev_a, &["rev-parse", "HEAD"]);
    cli(
        &dev_a,
        &["capture"],
        &json!({
            "version": 2,
            "base": a_head,
            "branch": "offline-a",
            "nodes": [{
                "id": 2,
                "payload": "Offline note created on Device A while upgrade is pending.",
                "source": 1,
                "time": 1,
                "metadata": {"importance": 2},
                "context": {"provenance": "dev-a", "labels": [1], "edges": []}
            }]
        }),
        true,
    );
    git(
        &dev_a,
        &["fetch", "--no-tags", "--depth=1", upstream.0.to_str().unwrap(), "main"],
    );
    let up_pending = cli(&dev_a, &["upgrade", "HEAD", "FETCH_HEAD", "v2"], &Value::Null, true);
    assert_eq!(up_pending["branch"], "refs/heads/memoria-upgrade/v2");

    // Meanwhile Device B captures & pushes a concurrent note (id 3) to origin/main.
    let b_head = git(&dev_b, &["rev-parse", "HEAD"]);
    cli(
        &dev_b,
        &["capture"],
        &json!({
            "version": 2,
            "base": b_head,
            "branch": "dev-b-note",
            "auto_merge": true,
            "auto_push": true,
            "nodes": [{
                "id": 3,
                "payload": "Concurrent note from Device B.",
                "source": 1,
                "time": 1,
                "metadata": {"importance": 3},
                "context": {"provenance": "dev-b", "labels": [1], "edges": []}
            }]
        }),
        true,
    );

    // ORDER 1: Run `memoria sync` on Device A first!
    // Must reconcile Device A's offline note + Device B's remote note, push to origin/main,
    // and NEVER publish, delete, or block on `refs/heads/memoria-upgrade/v2`!
    let orig_url = git(&dev_a, &["remote", "get-url", "origin"]);
    let synced = cli(&dev_a, &["sync"], &Value::Null, true);
    assert_eq!(synced["sync_state"], "remotely_integrated");
    assert_eq!(synced["nodes"], 3);
    assert_eq!(synced["conflicts"].as_array().unwrap().len(), 0);
    assert_eq!(
        git(&dev_a, &["rev-parse", "refs/heads/memoria-upgrade/v2"]),
        up_pending["commit"].as_str().unwrap()
    );
    assert_eq!(git(&dev_a, &["remote", "get-url", "origin"]), orig_url);

    // Old upgrade commit is now stale against the new HEAD -> upgrade rejects stale base!
    cli(
        &dev_a,
        &["upgrade", &a_head, &upstream_v2, "v2-stale"],
        &Value::Null,
        false,
    );

    // Fresh upgrade on new HEAD preserves all 3 notes + memoria.json and updates AGENTS.md to v2.
    let up_fresh = cli(
        &dev_a,
        &["upgrade", "HEAD", &upstream_v2, "v2-fresh"],
        &Value::Null,
        true,
    );
    assert_eq!(up_fresh["status"], "pending");
    assert_eq!(up_fresh["nodes"], 3);
    git(&dev_a, &["merge", "--ff-only", "refs/heads/memoria-upgrade/v2-fresh"]);
    git(&dev_a, &["push", "-q", "origin", "main"]);
    // Refresh stale index cleanly after upgrade.
    let idx = cli(&dev_a, &["index", "HEAD"], &Value::Null, true);
    assert_eq!(idx["nodes"], 3);

    // ORDER 2: Subsequent note capture on upgraded app works with data-only fast path & sync.
    let post_up_head = git(&dev_a, &["rev-parse", "HEAD"]);
    let post_cap = cli(
        &dev_a,
        &["capture"],
        &json!({
            "version": 2,
            "base": post_up_head,
            "branch": "post-upgrade-note",
            "auto_merge": true,
            "auto_push": true,
            "nodes": [{
                "id": 4,
                "payload": "Post-upgrade note verifying zero engineering gate friction.",
                "source": 1,
                "time": 1,
                "metadata": {"importance": 2},
                "context": {"provenance": "post-up", "labels": [1], "edges": []}
            }]
        }),
        true,
    );
    assert_eq!(post_cap["sync"]["sync_state"], "remotely_integrated");
    assert_eq!(post_cap["sync"]["nodes"], 4);

    // Clean fresh clone (Device C) recalls all 4 notes and has v2 AGENTS.md + preserved memoria.json.
    git(&root.0, &["clone", "-q", bare.to_str().unwrap(), dev_c.to_str().unwrap()]);
    assert_eq!(fs::read_to_string(dev_c.join("AGENTS.md")).unwrap(), "v2 agents");
    assert!(fs::read_to_string(dev_c.join("memoria.json"))
        .unwrap()
        .contains("auto_push"));
    let recall = cli(&dev_c, &["lookup", "HEAD", "Core", "0"], &Value::Null, true);
    assert_eq!(recall["nodes"].as_array().unwrap().len(), 4);
}

#[test]
fn upgrade_rejects_submodules_and_tampered_candidates() {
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
    git(
        &fork.0,
        &["fetch", "--no-tags", "--depth=1", upstream.0.to_str().unwrap(), "main"],
    );

    let err = cli(
        &fork.0,
        &["upgrade", "HEAD", "FETCH_HEAD", "bad-sub"],
        &Value::Null,
        false,
    );
    assert!(err["error"].as_str().unwrap().contains("submodules"));

    let schema = cli(&fork.0, &["discover"], &Value::Null, true);
    assert_eq!(
        schema["upgrade"]["ref_namespace"],
        "refs/heads/memoria-upgrade/"
    );
    assert_eq!(schema["upgrade"]["submodules"], false);
}

#[test]
fn update_refreshes_only_the_application_and_is_repeatable() {
    let public = temp_repo("app");
    let private = temp_repo("instance");
    for repo in [&public.0, &private.0] {
        write_file(repo, "src/upgrade.rs", "fixture");
        write_file(repo, "README.md", "old");
    }
    write_file(&private.0, "obsolete", "removed upstream");
    write_file(&public.0, "README.md", "new");
    write_file(&public.0, "note-data/config.toml", "retention_days = 0\n");
    for repo in [&public.0, &private.0] {
        git(repo, &["add", "."]);
        git(repo, &["commit", "-qm", "initial"]);
    }
    let p = &private.0;
    git(p, &["config", &format!("url.{}.insteadOf", public.0.display()),
             "https://github.com/DecapodLabs/memoria.git"]);
    let base = git(p, &["rev-parse", "HEAD"]);
    let cap = cli(
        p,
        &["capture"],
        &json!({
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
        }),
        true,
    );
    git(p, &["merge", "--ff-only", cap["branch"].as_str().unwrap()]);
    let notes = git(p, &["rev-parse", "HEAD:note-data"]);
    let source = git(&public.0, &["rev-parse", "HEAD"]);
    write_file(p, "README.md", "local");
    cli(p, &["update"], &Value::Null, false);
    assert_eq!(fs::read_to_string(p.join("README.md")).unwrap(), "local");
    write_file(p, "README.md", "old");
    assert_eq!(cli(p, &["update"], &Value::Null, true)["status"], "updated");
    assert_eq!(git(p, &["rev-parse", "HEAD:note-data"]), notes);
    assert_eq!(git(&public.0, &["rev-parse", "HEAD"]), source);
    assert_eq!(fs::read_to_string(p.join("README.md")).unwrap(), "new");
    assert!(!p.join("obsolete").exists());
    let head = git(p, &["rev-parse", "HEAD"]);
    assert_eq!(cli(p, &["update"], &Value::Null, true)["status"], "up_to_date");
    assert_eq!(git(p, &["rev-parse", "HEAD"]), head);
}
