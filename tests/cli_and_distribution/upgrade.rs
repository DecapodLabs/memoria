//! Offline integration tests for #31 (submodule-free template-fork upgrades outside
//! `note-data/` and `memoria.json`) and #62 (qualifying upgrades, automatic sync, and
//! archival together across two devices without namespace collisions).
use super::common;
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
        if s.starts_with("GIT_") || (s.starts_with("MEMORIA_") && s != "MEMORIA_DECAPOD_BIN") {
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

const DECAPOD_POLICY_TOML: &str = r#"schema_version = "1.0.0"

[repo]
product_name = "Memoria"
product_summary = "Fixture"
architecture_direction = "cli"
product_type = "application"
done_criteria = "tests pass"
base_branch = "main"
primary_languages = ["Rust"]
detected_surfaces = ["cargo"]
external_tracker = false
container_workspaces = false
backend = "local"

[governance]
protected_paths = []
approval_categories = ["destructive_operations"]

[upgrade]
preserve_paths = ["memoria.json", "note-data"]
include_protected_paths = false

[[external_configs]]
namespace = "memoria"
path = "config.toml"
presence = "optional"
precedence = 10
protect_on_upgrade = true
"#;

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
    write_file(&p, ".decapod/config.toml", DECAPOD_POLICY_TOML);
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
    git(
        &fork.0,
        &["merge", "--ff-only", cap["branch"].as_str().unwrap()],
    );
    let fork_head = git(&fork.0, &["rev-parse", "HEAD"]);
    let orig_note_tree = git(&fork.0, &["rev-parse", "HEAD:note-data"]);

    // Advance upstream to v2 (with stray note-data/ and memoria.json that MUST be ignored).
    write_file(&upstream.0, "AGENTS.md", "v2 agents");
    write_file(&upstream.0, ".decapod/managed/specs/INTENT.md", "v2 intent");
    write_file(&upstream.0, "src/new-feature.txt", "added in v2");
    write_file(
        &upstream.0,
        "note-data/stray",
        "must never overwrite user data",
    );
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
    assert_eq!(
        git(&fork.0, &["for-each-ref", "refs/heads/memoria-upgrade/"]),
        ""
    );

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
        cli(
            &fork.0,
            &["upgrade", "HEAD", "FETCH_HEAD", "sync-v2"],
            &Value::Null,
            true
        ),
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
        &[
            "verify-upgrade",
            "HEAD",
            "FETCH_HEAD",
            "refs/heads/memoria-upgrade/sync-v2",
        ],
        &Value::Null,
        true,
    );
    git(
        &fork.0,
        &["merge", "--ff-only", "refs/heads/memoria-upgrade/sync-v2"],
    );
    assert_eq!(
        git(&fork.0, &["rev-parse", "HEAD:note-data"]),
        orig_note_tree
    );
    assert_eq!(
        fs::read_to_string(fork.0.join("AGENTS.md")).unwrap(),
        "v2 agents"
    );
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
    assert_eq!(
        git(&fork.0, &["rev-parse", "HEAD:note-data"]),
        orig_note_tree
    );
    assert_eq!(
        cli(
            &fork.0,
            &["lookup", "HEAD", "Atlas", "0"],
            &Value::Null,
            true
        )["nodes"]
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
    write_file(&dev_a, ".decapod/config.toml", DECAPOD_POLICY_TOML);
    write_file(&dev_a, "AGENTS.md", "v1 agents");
    write_file(&dev_a, ".decapod/managed/specs/INTENT.md", "v1 intent");
    write_file(
        &dev_a,
        "memoria.json",
        r#"{"auto_fetch": true, "auto_merge": true, "auto_push": true}"#,
    );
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
    git(
        &root.0,
        &[
            "clone",
            "-q",
            bare.to_str().unwrap(),
            dev_b.to_str().unwrap(),
        ],
    );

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
        &[
            "fetch",
            "--no-tags",
            "--depth=1",
            upstream.0.to_str().unwrap(),
            "main",
        ],
    );
    let up_pending = cli(
        &dev_a,
        &["upgrade", "HEAD", "FETCH_HEAD", "v2"],
        &Value::Null,
        true,
    );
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
    git(
        &dev_a,
        &["merge", "--ff-only", "refs/heads/memoria-upgrade/v2-fresh"],
    );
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
    git(
        &root.0,
        &[
            "clone",
            "-q",
            bare.to_str().unwrap(),
            dev_c.to_str().unwrap(),
        ],
    );
    assert_eq!(
        fs::read_to_string(dev_c.join("AGENTS.md")).unwrap(),
        "v2 agents"
    );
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
        &[
            "fetch",
            "--no-tags",
            "--depth=1",
            upstream.0.to_str().unwrap(),
            "main",
        ],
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
    git(
        p,
        &[
            "config",
            &format!("url.{}.insteadOf", public.0.display()),
            "https://github.com/DecapodLabs/memoria.git",
        ],
    );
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
    cli(p, &["update", "--approve", &source], &Value::Null, false);
    assert_eq!(fs::read_to_string(p.join("README.md")).unwrap(), "local");
    write_file(p, "README.md", "old");
    // Unapproved update fails closed without mutating checkout.
    let unapproved = cli(p, &["update"], &Value::Null, false);
    assert!(unapproved["error"]
        .as_str()
        .unwrap()
        .contains("approval_required"));
    assert_eq!(fs::read_to_string(p.join("README.md")).unwrap(), "old");
    // Read-only update-check reports available commit without mutating checkout.
    let chk = cli(p, &["update-check"], &Value::Null, true);
    assert_eq!(chk["status"], "update_available");
    assert_eq!(chk["upstream"], source);
    assert_eq!(chk["approval_required"], true);
    assert_eq!(fs::read_to_string(p.join("README.md")).unwrap(), "old");
    // Explicit owner approval applies the exact commit.
    let applied = cli(p, &["update", "--approve", &source], &Value::Null, true);
    assert_eq!(applied["status"], "updated");
    assert_eq!(applied["authorization"], "owner_approved_commit");
    assert_eq!(git(p, &["rev-parse", "HEAD:note-data"]), notes);
    assert_eq!(git(&public.0, &["rev-parse", "HEAD"]), source);
    assert_eq!(fs::read_to_string(p.join("README.md")).unwrap(), "new");
    assert!(!p.join("obsolete").exists());
    let head = git(p, &["rev-parse", "HEAD"]);
    assert_eq!(
        cli(p, &["update-check"], &Value::Null, true)["status"],
        "up_to_date"
    );
    assert_eq!(
        cli(p, &["update", "--approve", &source], &Value::Null, true)["status"],
        "up_to_date"
    );
    assert_eq!(git(p, &["rev-parse", "HEAD"]), head);
}

#[test]
fn issue_77_trusted_release_gate_signed_updates_rollback_and_two_device_qualification() {
    let root = temp_repo("gate-77-root");
    let upstream = temp_repo("gate-77-up");
    let bare = root.0.join("private-origin.git");
    let dev_a = root.0.join("dev-a");
    let dev_b = root.0.join("dev-b");
    fs::create_dir(&bare).unwrap();
    git(&bare, &["init", "-q", "--bare", "-b", "main"]);

    // Generate two ephemeral Ed25519 SSH signing keys (trusted signer + unknown signer).
    let trusted_key = root.0.join("trusted_ed25519");
    let unknown_key = root.0.join("unknown_ed25519");
    run(
        &root.0,
        "ssh-keygen",
        &[
            "-q",
            "-t",
            "ed25519",
            "-N",
            "",
            "-f",
            trusted_key.to_str().unwrap(),
        ],
        &[],
        true,
    );
    run(
        &root.0,
        "ssh-keygen",
        &[
            "-q",
            "-t",
            "ed25519",
            "-N",
            "",
            "-f",
            unknown_key.to_str().unwrap(),
        ],
        &[],
        true,
    );
    let trusted_pub = fs::read_to_string(root.0.join("trusted_ed25519.pub")).unwrap();
    let allowed_signers = root.0.join("allowed_signers");
    fs::write(
        &allowed_signers,
        format!("release@decapodlabs.invalid namespaces=\"git\" {trusted_pub}"),
    )
    .unwrap();

    // Seed upstream v1 (unsigned).
    write_file(&upstream.0, "src/upgrade.rs", "app v1");
    write_file(&upstream.0, "README.md", "app readme v1");
    write_file(&upstream.0, "AGENTS.md", "agents v1");
    git(&upstream.0, &["add", "."]);
    git(&upstream.0, &["commit", "-qm", "upstream v1"]);

    // Seed private Device A with note-data/, memoria.json, and owner config.toml.
    fs::create_dir(&dev_a).unwrap();
    git(&dev_a, &["init", "-q", "-b", "main"]);
    write_file(&dev_a, ".decapod/config.toml", DECAPOD_POLICY_TOML);
    write_file(&dev_a, "src/upgrade.rs", "app v1");
    write_file(&dev_a, "README.md", "app readme v1");
    write_file(&dev_a, "AGENTS.md", "agents v1");
    write_file(
        &dev_a,
        "memoria.json",
        r#"{"auto_fetch": false, "auto_merge": true, "auto_push": false}"#,
    );
    write_file(
        &dev_a,
        "config.toml",
        "retention_days = 365\nowner_mode = \"private\"\n",
    );
    git(&dev_a, &["add", "."]);
    git(&dev_a, &["commit", "-qm", "private instance init"]);
    git(&dev_a, &["remote", "add", "origin", bare.to_str().unwrap()]);
    let base0 = git(&dev_a, &["rev-parse", "HEAD"]);
    let cap = cli(
        &dev_a,
        &["capture"],
        &json!({
            "version": 2,
            "base": base0,
            "branch": "private-seed",
            "sources": {"1": "owner-journal"},
            "times": {"1": "2026-12-20"},
            "labels": {"1": "Personal"},
            "nodes": [{
                "id": 1,
                "payload": "Private instance note that must survive all trusted updates.",
                "source": 1, "time": 1,
                "metadata": {"sensitivity": 1, "durability": 4, "maintenance_state": 0},
                "context": {"provenance": "owner", "labels": [1], "edges": []}
            }]
        }),
        true,
    );
    git(
        &dev_a,
        &["merge", "--ff-only", cap["branch"].as_str().unwrap()],
    );
    git(&dev_a, &["push", "-q", "-u", "origin", "main"]);

    // Clone Device B.
    git(
        &root.0,
        &[
            "clone",
            "-q",
            bare.to_str().unwrap(),
            dev_b.to_str().unwrap(),
        ],
    );

    // 1. Offline update-check returns status=offline and never blocks local reads!
    git(
        &dev_a,
        &[
            "config",
            "url.file:///nonexistent-memoria-offline-path.insteadOf",
            "https://github.com/DecapodLabs/memoria.git",
        ],
    );
    let offline = cli(&dev_a, &["update-check"], &Value::Null, true);
    assert_eq!(offline["status"], "offline");
    assert_eq!(offline["local_reads_blocked"], false);
    let local_read = cli(
        &dev_a,
        &["lookup", "HEAD", "Personal", "0"],
        &Value::Null,
        true,
    );
    assert_eq!(local_read["nodes"].as_array().unwrap().len(), 1);

    // Point Device A and Device B at our local upstream fixture.
    git(
        &dev_a,
        &[
            "config",
            "--unset-all",
            "url.file:///nonexistent-memoria-offline-path.insteadOf",
        ],
    );
    for dev in [&dev_a, &dev_b] {
        git(
            dev,
            &[
                "config",
                "--replace-all",
                &format!("url.{}.insteadOf", upstream.0.display()),
                "https://github.com/DecapodLabs/memoria.git",
            ],
        );
    }

    // 2. Upstream v2 signed by TRUSTED key; also tries to overwrite config.toml (must be ignored/preserved!).
    write_file(&upstream.0, "README.md", "app readme v2");
    write_file(&upstream.0, "AGENTS.md", "agents v2");
    write_file(
        &upstream.0,
        "config.toml",
        "upstream_attempted_overwrite = true\n",
    );
    git(&upstream.0, &["add", "."]);
    git(
        &upstream.0,
        &[
            "-c",
            "gpg.format=ssh",
            "-c",
            &format!("user.signingkey={}", trusted_key.display()),
            "commit",
            "-S",
            "-qm",
            "upstream signed v2",
        ],
    );
    let v2 = git(&upstream.0, &["rev-parse", "HEAD"]);

    // Configure locally accepted trust policy on Device A.
    git(
        &dev_a,
        &[
            "config",
            "--local",
            "memoria.updateAllowedSigners",
            allowed_signers.to_str().unwrap(),
        ],
    );
    let chk_v2 = cli(&dev_a, &["update-check"], &Value::Null, true);
    assert_eq!(chk_v2["status"], "update_available");
    assert_eq!(chk_v2["upstream"], v2);
    assert_eq!(chk_v2["signature_verified"], true);
    assert_eq!(chk_v2["approval_required"], false);

    // Unattended signed update SUCCEEDS on Device A!
    let up_v2 = cli(&dev_a, &["update"], &Value::Null, true);
    assert_eq!(up_v2["status"], "updated");
    assert_eq!(up_v2["authorization"], "signed_release_policy");
    assert_eq!(
        fs::read_to_string(dev_a.join("README.md")).unwrap(),
        "app readme v2"
    );
    assert_eq!(
        fs::read_to_string(dev_a.join("AGENTS.md")).unwrap(),
        "agents v2"
    );
    // Owner config.toml, memoria.json, and note-data/ preserved byte-for-byte!
    assert_eq!(
        fs::read_to_string(dev_a.join("config.toml")).unwrap(),
        "retention_days = 365\nowner_mode = \"private\"\n"
    );
    assert!(fs::read_to_string(dev_a.join("memoria.json"))
        .unwrap()
        .contains("auto_merge"));

    // 3. Upstream v3 signed by UNKNOWN key -> MUST BE REJECTED; checkout & notes unchanged!
    write_file(&upstream.0, "README.md", "app readme v3 untrusted");
    git(&upstream.0, &["add", "."]);
    git(
        &upstream.0,
        &[
            "-c",
            "gpg.format=ssh",
            "-c",
            &format!("user.signingkey={}", unknown_key.display()),
            "commit",
            "-S",
            "-qm",
            "upstream unknown signer v3",
        ],
    );
    let v3_bad = git(&upstream.0, &["rev-parse", "HEAD"]);
    let head_before_bad = git(&dev_a, &["rev-parse", "HEAD"]);
    let bad_res = cli(&dev_a, &["update"], &Value::Null, false);
    assert!(
        bad_res["error"]
            .as_str()
            .unwrap()
            .contains("untrusted_or_unsigned_release"),
        "unknown signer must be rejected: {bad_res}"
    );
    assert_eq!(git(&dev_a, &["rev-parse", "HEAD"]), head_before_bad);
    assert_eq!(
        fs::read_to_string(dev_a.join("README.md")).unwrap(),
        "app readme v2"
    );

    // 4. Upstream v4 signed by TRUSTED key -> consecutive upgrade v2 -> v4 SUCCEEDS!
    //    Also test moved-ref rejection when --approve points to stale v3_bad.
    write_file(&upstream.0, "README.md", "app readme v4 trusted");
    write_file(&upstream.0, "AGENTS.md", "agents v4");
    git(&upstream.0, &["add", "."]);
    git(
        &upstream.0,
        &[
            "-c",
            "gpg.format=ssh",
            "-c",
            &format!("user.signingkey={}", trusted_key.display()),
            "commit",
            "-S",
            "-qm",
            "upstream signed v4",
        ],
    );
    let _v4 = git(&upstream.0, &["rev-parse", "HEAD"]);
    let moved_err = cli(
        &dev_a,
        &["update", "--approve", &v3_bad],
        &Value::Null,
        false,
    );
    assert!(
        moved_err["error"]
            .as_str()
            .unwrap()
            .contains("approved_commit_mismatch"),
        "moved ref after approval must be rejected: {moved_err}"
    );
    let up_v4 = cli(&dev_a, &["update"], &Value::Null, true);
    assert_eq!(up_v4["status"], "updated");
    assert_eq!(
        fs::read_to_string(dev_a.join("README.md")).unwrap(),
        "app readme v4 trusted"
    );

    // 5. Replay / Rollback of older trusted release v2 -> REJECTED without --allow-rollback!
    git(&upstream.0, &["reset", "--hard", &v2]);
    let replay_err = cli(&dev_a, &["update"], &Value::Null, false);
    assert!(
        replay_err["error"]
            .as_str()
            .unwrap()
            .contains("rollback_requires_explicit_intent"),
        "replay of older release must be rejected without explicit rollback intent: {replay_err}"
    );
    assert_eq!(
        fs::read_to_string(dev_a.join("README.md")).unwrap(),
        "app readme v4 trusted"
    );

    // Explicit owner rollback (--approve v2 --allow-rollback) SUCCEEDS!
    let rb = cli(
        &dev_a,
        &["update", "--approve", &v2, "--allow-rollback"],
        &Value::Null,
        true,
    );
    assert_eq!(rb["status"], "updated");
    assert_eq!(rb["rollback_applied"], true);
    assert_eq!(
        fs::read_to_string(dev_a.join("README.md")).unwrap(),
        "app readme v2"
    );

    // 6. Second device (Device B) approves v2 explicitly -> matching app trees & intact private notes + config.toml!
    let dev_b_up = cli(&dev_b, &["update", "--approve", &v2], &Value::Null, true);
    assert_eq!(dev_b_up["status"], "updated");
    assert_eq!(
        fs::read_to_string(dev_a.join("README.md")).unwrap(),
        fs::read_to_string(dev_b.join("README.md")).unwrap()
    );
    assert_eq!(
        fs::read_to_string(dev_a.join("AGENTS.md")).unwrap(),
        fs::read_to_string(dev_b.join("AGENTS.md")).unwrap()
    );
    assert_eq!(
        fs::read_to_string(dev_a.join("config.toml")).unwrap(),
        fs::read_to_string(dev_b.join("config.toml")).unwrap()
    );
    assert_eq!(
        git(&dev_a, &["rev-parse", "HEAD:note-data"]),
        git(&dev_b, &["rev-parse", "HEAD:note-data"])
    );
}
