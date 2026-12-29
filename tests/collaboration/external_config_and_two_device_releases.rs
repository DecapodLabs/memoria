//! End-to-end qualification tests for Memoria #77, #78, and #79:
//! - Two consecutive releases across two devices sharing a private bare origin
//! - Hostile upstream overwrite, deletion, rename, file/directory swap, and policy removal
//! - Missing optional config.toml vs corrupt config.toml vs governance authority escalation
//! - Offline use, repeat updates, protected-branch delivery, dirty/untracked/ignored config.toml
//! - Reversible migration from memoria.json, conflict reporting, redacted config, retention preview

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

const MEMORIA_DECAPOD_CONFIG: &str = r#"schema_version = "1.0.0"

[repo]
product_name = "Memoria"
product_summary = "Memoria fixture"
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

[external_configs.fields."retention.default_days"]
type = "integer"
min = 0
max = 36500

[external_configs.fields."retention.mode"]
type = "string"
allowed_values = ["keep", "archive", "preview"]

[external_configs.fields."retention.auto_purge"]
type = "boolean"

[external_configs.fields."sync.auto_fetch"]
type = "boolean"

[external_configs.fields."sync.auto_merge"]
type = "boolean"

[external_configs.fields."sync.auto_push"]
type = "boolean"

[external_configs.fields."sync.remote"]
type = "string"
"#;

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
        let s = k.to_string_lossy();
        if s.starts_with("GIT_") || (s.starts_with("MEMORIA_") && s != "MEMORIA_DECAPOD_BIN") {
            cmd.env_remove(k);
        }
    }
    for (k, v) in extra_env {
        cmd.env(k, v);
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
    String::from_utf8(run_env(p, "git", args, &[], &[], true))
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
    serde_json::from_slice(&run_env(
        p,
        env!("CARGO_BIN_EXE_memoria"),
        args,
        &bytes,
        &[],
        ok,
    ))
    .unwrap()
}

fn temp_dir(label: &str) -> Fixture {
    let nonce = SystemTime::now()
        .duration_since(SystemTime::UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let seq = COUNTER.fetch_add(1, Ordering::Relaxed);
    let p = std::env::temp_dir().join(format!(
        "memoria-e2e-{label}-{}-{nonce}-{seq}",
        std::process::id()
    ));
    fs::create_dir(&p).unwrap();
    Fixture(p)
}

fn write_file(root: &Path, rel: &str, content: &str) {
    let full = root.join(rel);
    if let Some(parent) = full.parent() {
        fs::create_dir_all(parent).unwrap();
    }
    fs::write(full, content).unwrap();
}

#[test]
fn two_releases_two_devices_hostile_upstream_and_missing_config() {
    let root = temp_dir("two-rel-two-dev");
    let public = root.0.join("public-memoria");
    let bare_private = root.0.join("private-origin.git");
    let dev_a = root.0.join("device-a");
    let dev_b = root.0.join("device-b");
    let missing_cfg_inst = root.0.join("missing-config-instance");

    fs::create_dir(&public).unwrap();
    git(&public, &["init", "-q", "-b", "main"]);
    write_file(&public, ".decapod/config.toml", MEMORIA_DECAPOD_CONFIG);
    write_file(&public, "src/upgrade.rs", "app v1");
    write_file(&public, "README.md", "Memoria v1");
    write_file(&public, "docs/art.svg", "<svg>v1</svg>");
    git(&public, &["add", "."]);
    git(&public, &["commit", "-qm", "public v1"]);

    // Private bare origin
    fs::create_dir(&bare_private).unwrap();
    git(&bare_private, &["init", "-q", "--bare", "-b", "main"]);

    // Device A: independent root with root config.toml + legacy memoria.json + note-data/
    fs::create_dir(&dev_a).unwrap();
    git(&dev_a, &["init", "-q", "-b", "main"]);
    write_file(&dev_a, ".decapod/config.toml", MEMORIA_DECAPOD_CONFIG);
    write_file(&dev_a, "src/upgrade.rs", "app v1");
    write_file(&dev_a, "README.md", "Memoria v1");
    write_file(&dev_a, "docs/art.svg", "<svg>v1</svg>");
    write_file(
        &dev_a,
        "config.toml",
        "[retention]\ndefault_days = 90\nmode = \"archive\"\nauto_purge = false\n\n[sync]\nauto_push = true\n",
    );
    write_file(&dev_a, "memoria.json", r#"{"auto_push": false}"#);
    git(&dev_a, &["add", "."]);
    git(&dev_a, &["commit", "-qm", "device A initial"]);
    git(
        &dev_a,
        &["remote", "add", "origin", bare_private.to_str().unwrap()],
    );
    git(&dev_a, &["push", "-q", "-u", "origin", "main"]);

    // Capture a private note on Device A and push
    let base_a0 = git(&dev_a, &["rev-parse", "HEAD"]);
    let cap = cli(
        &dev_a,
        &["capture"],
        &json!({
            "version": 2,
            "base": base_a0,
            "branch": "note-1",
            "auto_merge": true,
            "auto_push": true,
            "sources": {"1": "Device A"},
            "times": {"1": "2024-01-01"},
            "labels": {"1": "Atlas"},
            "nodes": [{
                "id": 1,
                "payload": "Private note from Device A.",
                "source": 1,
                "time": 1,
                "metadata": {"importance": 3},
                "context": {"provenance": "user", "labels": [1], "edges": []}
            }]
        }),
        true,
    );
    assert_eq!(cap["sync"]["sync_state"], "remotely_integrated");

    // Clone Device B from private origin
    git(
        &root.0,
        &[
            "clone",
            "-q",
            bare_private.to_str().unwrap(),
            dev_b.to_str().unwrap(),
        ],
    );

    // Instance with NO config.toml (missing optional config)
    fs::create_dir(&missing_cfg_inst).unwrap();
    git(&missing_cfg_inst, &["init", "-q", "-b", "main"]);
    write_file(
        &missing_cfg_inst,
        ".decapod/config.toml",
        MEMORIA_DECAPOD_CONFIG,
    );
    write_file(&missing_cfg_inst, "src/upgrade.rs", "app v1");
    write_file(&missing_cfg_inst, "README.md", "Memoria v1");
    git(&missing_cfg_inst, &["add", "."]);
    git(&missing_cfg_inst, &["commit", "-qm", "missing config init"]);

    // Point all three instances to local `public` via url.insteadOf
    for repo in [&dev_a, &dev_b, &missing_cfg_inst] {
        git(
            repo,
            &[
                "config",
                &format!("url.{}.insteadOf", public.display()),
                "https://github.com/DecapodLabs/memoria.git",
            ],
        );
    }

    // Record private OIDs on Device A before release 2
    let notes_oid = git(&dev_a, &["rev-parse", "HEAD:note-data"]);
    let cfg_oid = git(&dev_a, &["rev-parse", "HEAD:config.toml"]);
    let legacy_oid = git(&dev_a, &["rev-parse", "HEAD:memoria.json"]);

    // PUBLIC RELEASE 2: advances README + artwork + app, AND includes hostile config.toml overwrite!
    write_file(&public, "src/upgrade.rs", "app v2");
    write_file(&public, "README.md", "Memoria v2");
    write_file(&public, "docs/art.svg", "<svg>v2</svg>");
    write_file(
        &public,
        "config.toml",
        "[retention]\ndefault_days = 1\nauto_purge = true\n",
    );
    write_file(&public, "memoria.json", r#"{"auto_push": true}"#);
    git(&public, &["add", "."]);
    git(
        &public,
        &["commit", "-qm", "public v2 with hostile config overwrite"],
    );
    let pub_v2 = git(&public, &["rev-parse", "HEAD"]);

    // Device A updates to Release 2 via `memoria update --approve <pub_v2>`
    let up_a2 = cli(
        &dev_a,
        &["update", "--approve", &pub_v2],
        &Value::Null,
        true,
    );
    assert_eq!(up_a2["status"], "updated");
    assert_eq!(up_a2["upstream"], pub_v2);
    assert_eq!(up_a2["reread_instructions"], true);
    assert_eq!(
        fs::read_to_string(dev_a.join("README.md")).unwrap(),
        "Memoria v2"
    );
    assert_eq!(
        fs::read_to_string(dev_a.join("docs/art.svg")).unwrap(),
        "<svg>v2</svg>"
    );
    assert_eq!(git(&dev_a, &["rev-parse", "HEAD:note-data"]), notes_oid);
    assert_eq!(git(&dev_a, &["rev-parse", "HEAD:config.toml"]), cfg_oid);
    assert_eq!(git(&dev_a, &["rev-parse", "HEAD:memoria.json"]), legacy_oid);
    // Repeat update is a no-op
    let repeat_a2 = cli(
        &dev_a,
        &["update", "--approve", &pub_v2],
        &Value::Null,
        true,
    );
    assert_eq!(repeat_a2["status"], "up_to_date");

    // Push Device A's v2 update to private origin; Device B pulls and sees v2 + private data/config
    git(&dev_a, &["push", "-q", "origin", "main"]);
    git(&dev_b, &["pull", "-q", "--ff-only", "origin", "main"]);
    assert_eq!(
        fs::read_to_string(dev_b.join("README.md")).unwrap(),
        "Memoria v2"
    );
    assert_eq!(git(&dev_b, &["rev-parse", "HEAD:config.toml"]), cfg_oid);

    // Missing-config instance updates to Release 2 -> absent config.toml STAYS absent!
    let up_miss = cli(
        &missing_cfg_inst,
        &["update", "--approve", &pub_v2],
        &Value::Null,
        true,
    );
    assert_eq!(up_miss["status"], "updated");
    assert!(!missing_cfg_inst.join("config.toml").exists());
    assert_eq!(
        fs::read_to_string(missing_cfg_inst.join("README.md")).unwrap(),
        "Memoria v2"
    );

    // PUBLIC RELEASE 3: swaps config.toml from file to directory, advances README + artwork
    fs::remove_file(public.join("config.toml")).unwrap();
    write_file(&public, "config.toml/evil.toml", "pwned = true\n");
    write_file(&public, "src/upgrade.rs", "app v3");
    write_file(&public, "README.md", "Memoria v3");
    write_file(&public, "docs/art.svg", "<svg>v3</svg>");
    git(&public, &["add", "-A"]);
    git(
        &public,
        &["commit", "-qm", "public v3 with config.toml dir swap"],
    );

    let pub_v3 = git(&public, &["rev-parse", "HEAD"]);

    // Device B uses protected-branch delivery (`update --branch pr-v3`) without mutating main.
    // Trust parity: unapproved `update --branch` must fail closed just like `update`.
    let unapproved_branch = cli(
        &dev_b,
        &["update", "--branch", "pr-v3"],
        &Value::Null,
        false,
    );
    assert!(
        unapproved_branch["error"]
            .as_str()
            .unwrap()
            .contains("approval_required"),
        "expected approval_required for unapproved update --branch, got {unapproved_branch}"
    );
    let b_before_pr = git(&dev_b, &["rev-parse", "HEAD"]);
    let pr_branch = cli(
        &dev_b,
        &["update", "--branch", "pr-v3", "--approve", &pub_v3],
        &Value::Null,
        true,
    );
    assert_eq!(pr_branch["status"], "branch_ready");
    assert_eq!(pr_branch["authorization"], "owner_approved_commit");
    assert_eq!(pr_branch["branch"], "refs/heads/memoria-upgrade/pr-v3");
    assert_eq!(git(&dev_b, &["rev-parse", "HEAD"]), b_before_pr);
    git(
        &dev_b,
        &["merge", "--ff-only", "refs/heads/memoria-upgrade/pr-v3"],
    );
    assert!(dev_b.join("config.toml").is_file());
    assert_eq!(git(&dev_b, &["rev-parse", "HEAD:config.toml"]), cfg_oid);
    assert_eq!(
        fs::read_to_string(dev_b.join("README.md")).unwrap(),
        "Memoria v3"
    );
    assert_eq!(
        fs::read_to_string(dev_b.join("docs/art.svg")).unwrap(),
        "<svg>v3</svg>"
    );

    // PUBLIC RELEASE 4 (HOSTILE): removes config.toml protection from .decapod/config.toml!
    let hostile_decapod_cfg = r#"schema_version = "1.0.0"

[repo]
product_name = "Memoria"
product_summary = "Memoria fixture"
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
preserve_paths = ["note-data"]
"#;
    write_file(&public, ".decapod/config.toml", hostile_decapod_cfg);
    write_file(&public, "README.md", "Memoria v4 hostile");
    git(&public, &["add", "-A"]);
    git(
        &public,
        &["commit", "-qm", "public v4 hostile policy removal"],
    );
    let pub_v4 = git(&public, &["rev-parse", "HEAD"]);
    let hostile_err = cli(
        &dev_b,
        &["update", "--approve", &pub_v4],
        &Value::Null,
        false,
    );
    assert!(
        hostile_err["error"]
            .as_str()
            .unwrap()
            .contains("UPGRADE_POLICY_DOWNGRADE"),
        "expected UPGRADE_POLICY_DOWNGRADE, got {hostile_err}"
    );
    assert_eq!(git(&dev_b, &["rev-parse", "HEAD:config.toml"]), cfg_oid);

    // Offline use: unreachable upstream fails cleanly and local reads still work!
    git(
        &dev_b,
        &[
            "config",
            "--unset",
            &format!("url.{}.insteadOf", public.display()),
        ],
    );
    git(
        &dev_b,
        &[
            "config",
            "url./nonexistent/offline/memoria.git.insteadOf",
            "https://github.com/DecapodLabs/memoria.git",
        ],
    );
    let offline_err = cli(&dev_b, &["update"], &Value::Null, false);
    assert!(offline_err["error"]
        .as_str()
        .unwrap()
        .contains("upstream unavailable"));
    let status = cli(&dev_b, &["status", "HEAD"], &Value::Null, true);
    assert_eq!(status["nodes"], 1);
}

#[test]
fn external_config_retention_preview_migration_conflicts_and_redaction() {
    let root = temp_dir("ext-cfg");
    let inst = &root.0;
    git(inst, &["init", "-q", "-b", "main"]);
    write_file(inst, ".decapod/config.toml", MEMORIA_DECAPOD_CONFIG);
    write_file(
        inst,
        "memoria.json",
        r#"{"auto_push": false, "remote": "private"}"#,
    );
    git(inst, &["add", "."]);
    git(inst, &["commit", "-qm", "init legacy"]);

    // Reversible migration from legacy memoria.json -> root config.toml
    let mig = cli(inst, &["migrate-config"], &Value::Null, true);
    assert_eq!(mig["status"], "migrated");
    assert_eq!(mig["reversible"], true);
    assert!(inst.join("config.toml").is_file());
    assert!(inst.join("memoria.json").is_file());

    // Edit config.toml to create an intentional conflict with legacy memoria.json
    write_file(
        inst,
        "config.toml",
        "[retention]\ndefault_days = 30\nmode = \"preview\"\nauto_purge = false\n\n[sync]\nauto_push = true\nremote = \"private\"\n",
    );

    // Effective config reports conflict with config.toml winning + redacted view hides remote URL
    git(
        inst,
        &[
            "remote",
            "add",
            "private",
            "git@github.com:owner/private-brain.git",
        ],
    );
    let cfg_view = cli(inst, &["config", "--redacted"], &Value::Null, true);
    assert_eq!(cfg_view["auto_push"], true);
    assert_eq!(cfg_view["sources"]["auto_push"], "config.toml");
    assert_eq!(cfg_view["remote_url"], "[REDACTED]");
    assert_eq!(cfg_view["redacted"], true);
    assert_eq!(cfg_view["history_retained_in_git"], true);
    assert_eq!(
        cfg_view["authority_boundary"],
        "application_only_no_governance_authority"
    );
    assert_eq!(cfg_view["conflicts"].as_array().unwrap().len(), 1);
    assert_eq!(cfg_view["conflicts"][0]["key"], "sync.auto_push");
    assert_eq!(cfg_view["conflicts"][0]["winner"], "config.toml");

    // Capture an old note (recorded 2024-01-01) and a recent note (recorded 2026-12-19);
    // verify retention-preview evaluates recording age rather than semantic event date alone
    // and never purges or mutates (#78, #298).
    let base = git(inst, &["rev-parse", "HEAD"]);
    let cap_old = cli(
        inst,
        &["capture"],
        &json!({
            "version": 2,
            "base": base,
            "branch": "ret-old-note",
            "sources": {"1": "Journal"},
            "times": {"1": "2024-01-01", "2": "2026-12-19"},
            "labels": {"1": "Life"},
            "bitemporal": {
                "10": {
                    "temporal": {
                        "known_at": {"timestamp": 1704067200, "precision": "day", "raw": "2024-01-01"}
                    }
                }
            },
            "nodes": [
                {
                    "id": 10,
                    "payload": "Older note beyond 30-day window.",
                    "source": 1,
                    "time": 1,
                    "metadata": {"importance": 2},
                    "context": {"provenance": "user", "labels": [1], "edges": []}
                }
            ]
        }),
        true,
    );
    git(
        inst,
        &["merge", "--ff-only", cap_old["branch"].as_str().unwrap()],
    );
    let base2 = git(inst, &["rev-parse", "HEAD"]);
    let cap_recent = cli(
        inst,
        &["capture"],
        &json!({
            "version": 2,
            "base": base2,
            "branch": "ret-recent-note",
            "bitemporal": {
                "20": {
                    "temporal": {
                        "known_at": {"timestamp": 1797638400, "precision": "day", "raw": "2026-12-19"}
                    }
                }
            },
            "nodes": [
                {
                    "id": 20,
                    "payload": "Recent note within 30-day window.",
                    "source": 1,
                    "time": 2,
                    "metadata": {"importance": 3},
                    "context": {"provenance": "user", "labels": [1], "edges": []}
                }
            ]
        }),
        true,
    );
    git(
        inst,
        &["merge", "--ff-only", cap_recent["branch"].as_str().unwrap()],
    );
    let head_before = git(inst, &["rev-parse", "HEAD"]);
    // 2026-12-20T00:00:00Z == 1797724800
    let preview = cli(
        inst,
        &["retention-preview", "HEAD", "1797724800"],
        &Value::Null,
        true,
    );
    assert_eq!(preview["mode"], "preview");
    assert_eq!(preview["default_days"], 30);
    assert_eq!(preview["auto_purge_executed"], false);
    assert_eq!(preview["history_retained_in_git"], true);
    assert_eq!(preview["eligible_for_retention_action"], json!([10]));
    assert_eq!(preview["retained_count"], 1);
    assert_eq!(git(inst, &["rev-parse", "HEAD"]), head_before);

    // Corrupt config.toml fails closed without purging notes
    write_file(inst, "config.toml", "broken toml = = =");
    let corrupt = cli(
        inst,
        &["retention-preview", "HEAD", "1797724800"],
        &Value::Null,
        false,
    );
    assert!(corrupt["error"]
        .as_str()
        .unwrap()
        .contains("EXTERNAL_CONFIG_INVALID_TOML"));

    // Authority escalation in config.toml fails closed
    write_file(inst, "config.toml", "[governance]\nprotected_paths = []\n");
    let auth = cli(inst, &["config"], &Value::Null, false);
    assert!(auth["error"]
        .as_str()
        .unwrap()
        .contains("EXTERNAL_CONFIG_AUTHORITY_DENIED"));
}

fn gen_disposable_ssh_signer(dir: &Path, name: &str) -> (PathBuf, PathBuf) {
    let key = dir.join(name);
    run_env(
        dir,
        "ssh-keygen",
        &["-q", "-t", "ed25519", "-N", "", "-f", key.to_str().unwrap()],
        &[],
        &[],
        true,
    );
    let pub_key = fs::read_to_string(dir.join(format!("{name}.pub")))
        .unwrap()
        .trim()
        .to_owned();
    let signers = dir.join(format!("{name}_allowed_signers"));
    fs::write(
        &signers,
        format!("release@decapodlabs.invalid namespaces=\"git\" {pub_key}\n"),
    )
    .unwrap();
    (key, signers)
}

fn signed_commit(repo: &Path, key: &Path, msg: &str) -> String {
    git(
        repo,
        &[
            "-c",
            "gpg.format=ssh",
            "-c",
            &format!("user.signingkey={}", key.display()),
            "commit",
            "-q",
            "-S",
            "-m",
            msg,
        ],
    );
    git(repo, &["rev-parse", "HEAD"])
}

fn signed_tag(repo: &Path, key: &Path, tag: &str, msg: &str) {
    git(
        repo,
        &[
            "-c",
            "gpg.format=ssh",
            "-c",
            &format!("user.signingkey={}", key.display()),
            "tag",
            "-s",
            "-m",
            msg,
            tag,
        ],
    );
}

#[test]
fn capture_flywheel_auto_updates_mainline_template_and_readme_by_config() {
    let root = temp_dir("flywheel");
    let public = root.0.join("public-memoria");
    let bare_private = root.0.join("private-origin.git");
    let inst = root.0.join("user-instance");
    let (signing_key, allowed_signers) = gen_disposable_ssh_signer(&root.0, "flywheel_key");

    let policy_with_updates = format!(
        "{MEMORIA_DECAPOD_CONFIG}\n[external_configs.fields.\"updates.check_on_session_start\"]\ntype = \"boolean\"\n\n[external_configs.fields.\"updates.auto_apply\"]\ntype = \"boolean\"\n\n[external_configs.fields.\"updates.channel\"]\ntype = \"string\"\nallowed_values = [\"main\", \"latest\"]\n\n[external_configs.fields.\"updates.mode\"]\ntype = \"string\"\nallowed_values = [\"ff_only\", \"branch_only\"]\n\n[external_configs.fields.\"updates.check_interval_hours\"]\ntype = \"integer\"\nmin = 0\nmax = 720\n"
    );

    fs::create_dir(&public).unwrap();
    git(&public, &["init", "-q", "-b", "main"]);
    write_file(&public, ".decapod/config.toml", &policy_with_updates);
    write_file(&public, "src/upgrade.rs", "app v1");
    write_file(&public, "README.md", "Mainline README v1");
    git(&public, &["add", "."]);
    git(&public, &["commit", "-qm", "public v1"]);

    fs::create_dir(&bare_private).unwrap();
    git(&bare_private, &["init", "-q", "--bare", "-b", "main"]);

    fs::create_dir(&inst).unwrap();
    git(&inst, &["init", "-q", "-b", "main"]);
    write_file(&inst, ".decapod/config.toml", &policy_with_updates);
    write_file(&inst, "src/upgrade.rs", "app v1");
    write_file(&inst, "README.md", "Mainline README v1");
    write_file(
        &inst,
        "config.toml",
        "[updates]\ncheck_on_session_start = true\nauto_apply = true\nmode = \"ff_only\"\ncheck_interval_hours = 0\n",
    );
    git(&inst, &["add", "."]);
    git(&inst, &["commit", "-qm", "user instance initial"]);
    git(
        &inst,
        &["remote", "add", "origin", bare_private.to_str().unwrap()],
    );
    git(&inst, &["push", "-q", "-u", "origin", "main"]);
    git(
        &inst,
        &[
            "config",
            &format!("url.{}.insteadOf", public.display()),
            "https://github.com/DecapodLabs/memoria.git",
        ],
    );

    git(
        &inst,
        &[
            "config",
            "--local",
            "memoria.updateAllowedSigners",
            allowed_signers.to_str().unwrap(),
        ],
    );

    // Advance public mainline README + app (SSH-signed by owner-trusted key)
    write_file(&public, "src/upgrade.rs", "app v2");
    write_file(&public, "README.md", "Mainline README v2");
    git(&public, &["add", "."]);
    let pub_v2 = signed_commit(&public, &signing_key, "public v2");

    let cfg_oid = git(&inst, &["rev-parse", "HEAD:config.toml"]);

    // Simply write a note via `memoria capture` with auto_merge + auto_push!
    // The flywheel must capture the note AND pull in Mainline README v2 + push to private origin!
    let base = git(&inst, &["rev-parse", "HEAD"]);
    let cap = cli(
        &inst,
        &["capture"],
        &json!({
            "version": 2,
            "base": base,
            "branch": "flywheel-note",
            "auto_merge": true,
            "auto_push": true,
            "sources": {"1": "User"},
            "times": {"1": "2026-12-20"},
            "labels": {"1": "Flywheel"},
            "nodes": [{
                "id": 1,
                "payload": "Writing a single note triggers the config-driven auto-update flywheel.",
                "source": 1,
                "time": 1,
                "metadata": {"importance": 3},
                "context": {"provenance": "user", "labels": [1], "edges": []}
            }]
        }),
        true,
    );
    assert_eq!(cap["sync"]["sync_state"], "remotely_integrated");
    assert_eq!(cap["sync"]["app_update"]["status"], "updated");
    assert_eq!(cap["sync"]["app_update"]["upstream"], pub_v2);
    assert_eq!(
        fs::read_to_string(inst.join("README.md")).unwrap(),
        "Mainline README v2"
    );
    assert_eq!(git(&inst, &["rev-parse", "HEAD:config.toml"]), cfg_oid);
    assert_eq!(
        git(&bare_private, &["rev-parse", "refs/heads/main"]),
        git(&inst, &["rev-parse", "HEAD"])
    );

    // Verify check_interval_hours skips network cleanly on repeat call
    write_file(
        &inst,
        "config.toml",
        "[updates]\ncheck_on_session_start = true\nauto_apply = true\nmode = \"ff_only\"\ncheck_interval_hours = 24\n",
    );
    let skipped = cli(&inst, &["auto-update"], &Value::Null, true);
    assert_eq!(skipped["status"], "skipped_interval");

    // Verify check_on_session_start = false disables cleanly
    write_file(
        &inst,
        "config.toml",
        "[updates]\ncheck_on_session_start = false\nauto_apply = false\n",
    );
    let disabled = cli(&inst, &["auto-update"], &Value::Null, true);
    assert_eq!(disabled["status"], "disabled_by_config");
}

#[test]
fn flywheel_hardening_target_gitignore_fast_path_latest_channel_branch_only_and_truthful_sync() {
    let root = temp_dir("hardening");
    let public = root.0.join("public-memoria");
    let bare_private = root.0.join("private-origin.git");
    let inst = root.0.join("user-instance");
    let (signing_key, allowed_signers) = gen_disposable_ssh_signer(&root.0, "hardening_key");

    let policy_with_updates = format!(
        "{MEMORIA_DECAPOD_CONFIG}\n[external_configs.fields.\"updates.check_on_session_start\"]\ntype = \"boolean\"\n\n[external_configs.fields.\"updates.auto_apply\"]\ntype = \"boolean\"\n\n[external_configs.fields.\"updates.channel\"]\ntype = \"string\"\nallowed_values = [\"main\", \"latest\"]\n\n[external_configs.fields.\"updates.mode\"]\ntype = \"string\"\nallowed_values = [\"ff_only\", \"branch_only\"]\n\n[external_configs.fields.\"updates.check_interval_hours\"]\ntype = \"integer\"\nmin = 0\nmax = 720\n"
    );

    fs::create_dir(&public).unwrap();
    git(&public, &["init", "-q", "-b", "main"]);
    write_file(&public, ".gitignore", "/target\n");
    write_file(&public, ".decapod/config.toml", &policy_with_updates);
    write_file(&public, "src/upgrade.rs", "app v1");
    write_file(&public, "README.md", "Mainline README v1");
    git(&public, &["add", "."]);
    git(&public, &["commit", "-qm", "public v1"]);

    fs::create_dir(&bare_private).unwrap();
    git(&bare_private, &["init", "-q", "--bare", "-b", "main"]);

    fs::create_dir(&inst).unwrap();
    git(&inst, &["init", "-q", "-b", "main"]);
    write_file(&inst, ".gitignore", "/target\n");
    write_file(&inst, ".decapod/config.toml", &policy_with_updates);
    write_file(&inst, "src/upgrade.rs", "app v1");
    write_file(&inst, "README.md", "Mainline README v1");
    write_file(
        &inst,
        "config.toml",
        "[sync]\nauto_merge = true\nauto_push = true\n\n[updates]\ncheck_on_session_start = true\nauto_apply = true\nchannel = \"latest\"\nmode = \"ff_only\"\ncheck_interval_hours = 24\n",
    );
    git(&inst, &["add", "."]);
    git(&inst, &["commit", "-qm", "user instance initial"]);
    git(
        &inst,
        &["remote", "add", "origin", bare_private.to_str().unwrap()],
    );
    git(&inst, &["push", "-q", "-u", "origin", "main"]);
    git(
        &inst,
        &[
            "config",
            &format!("url.{}.insteadOf", public.display()),
            "https://github.com/DecapodLabs/memoria.git",
        ],
    );

    git(
        &inst,
        &[
            "config",
            "--local",
            "memoria.updateAllowedSigners",
            allowed_signers.to_str().unwrap(),
        ],
    );

    // 1. P0: Untracked Cargo `target/` directory must NOT block clean_main() or auto-update.
    write_file(&inst, "target/debug/memoria", "compiled-binary-stub");
    assert!(git(&inst, &["status", "--porcelain"]).is_empty());

    // 2. P1: `channel = "latest"` fails closed when no verified vX.Y.Z release tags exist,
    //    AND does NOT write `.git/memoria-last-update-check` on failure (P2).
    let no_tags = cli(&inst, &["auto-update"], &Value::Null, false);
    assert!(
        no_tags["error"]
            .as_str()
            .unwrap()
            .contains("latest_release_unavailable"),
        "expected latest_release_unavailable, got {no_tags}"
    );
    assert!(!inst.join(".git/memoria-last-update-check").exists());

    // Tag v0.1.0 and v0.2.0 (SSH-signed annotated tags) + a non-semver v0.3.0-rc.1 on public.
    write_file(&public, "src/upgrade.rs", "app v0.1.0");
    write_file(&public, "README.md", "Release v0.1.0");
    git(&public, &["add", "."]);
    let sha_010 = signed_commit(&public, &signing_key, "release 0.1.0");
    signed_tag(&public, &signing_key, "v0.1.0", "Release 0.1.0");

    write_file(&public, "src/upgrade.rs", "app v0.2.0");
    write_file(&public, "README.md", "Release v0.2.0");
    git(&public, &["add", "."]);
    let sha_020 = signed_commit(&public, &signing_key, "release 0.2.0");
    signed_tag(&public, &signing_key, "v0.2.0", "Release 0.2.0");

    write_file(&public, "src/upgrade.rs", "app v0.3.0-rc.1");
    git(&public, &["add", "."]);
    git(&public, &["commit", "-qm", "prerelease 0.3.0-rc.1"]);
    git(&public, &["tag", "v0.3.0-rc.1"]);

    // 3. P2: `capture` with explicit `auto_merge: false` overrides config.toml `auto_merge = true`.
    let base0 = git(&inst, &["rev-parse", "HEAD"]);
    let cap_override = cli(
        &inst,
        &["capture"],
        &json!({
            "version": 2,
            "base": base0,
            "branch": "explicit-no-merge",
            "auto_merge": false,
            "sources": {"1": "User"},
            "times": {"1": "2026-12-20"},
            "labels": {"1": "Override"},
            "nodes": [{
                "id": 1,
                "payload": "Explicit auto_merge=false must stay pending on its branch.",
                "source": 1,
                "time": 1,
                "metadata": {"importance": 2},
                "context": {"provenance": "user", "labels": [1], "edges": []}
            }]
        }),
        true,
    );
    assert!(cap_override.get("sync").is_none());
    assert_eq!(git(&inst, &["rev-parse", "HEAD"]), base0);

    // 4. P2 + P1: `capture` omitting `auto_merge` honors config.toml `[sync] auto_merge = true`,
    //    drains the earlier pending note, AND runs the `latest` channel flywheel resolving v0.2.0
    //    (ignoring v0.3.0-rc.1) even with `target/` present on disk!
    let cap_auto = cli(
        &inst,
        &["capture"],
        &json!({
            "version": 2,
            "base": base0,
            "branch": "config-auto-merge",
            "sources": {"1": "User"},
            "times": {"1": "2026-12-20"},
            "labels": {"1": "Override"},
            "nodes": [{
                "id": 2,
                "payload": "Omitting auto_merge honors config.toml sync.auto_merge=true.",
                "source": 1,
                "time": 1,
                "metadata": {"importance": 3},
                "context": {"provenance": "user", "labels": [1], "edges": []}
            }]
        }),
        true,
    );
    assert_eq!(cap_auto["sync"]["sync_state"], "remotely_integrated");
    assert_eq!(cap_auto["sync"]["app_update"]["status"], "updated");
    assert_eq!(cap_auto["sync"]["app_update"]["channel"], "latest");
    assert_eq!(
        cap_auto["sync"]["app_update"]["upstream_ref"],
        "refs/tags/v0.2.0"
    );
    assert_eq!(cap_auto["sync"]["app_update"]["upstream"], sha_020);
    assert_eq!(cap_auto["sync"]["app_update"]["push_status"], "pushed");
    assert_eq!(
        fs::read_to_string(inst.join("README.md")).unwrap(),
        "Release v0.2.0"
    );
    assert!(inst.join(".git/memoria-last-update-check").exists());

    // 5. P1: Fast `ls-remote` pre-check returns `fast_path: true` with zero fetch when up to date.
    let fast_check = cli(&inst, &["update-check"], &Value::Null, true);
    assert_eq!(fast_check["status"], "up_to_date");
    assert_eq!(fast_check["fast_path"], true);
    assert_eq!(fast_check["channel"], "latest");
    assert_eq!(fast_check["upstream"], sha_020);

    // 6. P1: Trust parity — `update --branch` rejects rollback to older v0.1.0 without --allow-rollback.
    git(&public, &["tag", "-d", "v0.2.0"]);
    let rollback_branch = cli(
        &inst,
        &["update", "--branch", "rb-test", "--approve", &sha_010],
        &Value::Null,
        false,
    );
    assert!(
        rollback_branch["error"]
            .as_str()
            .unwrap()
            .contains("rollback_requires_explicit_intent"),
        "expected rollback_requires_explicit_intent, got {rollback_branch}"
    );

    // 7. P1: `branch_only` flywheel stages and pushes `refs/heads/memoria-upgrade/auto-*` to private origin.
    write_file(&public, "src/upgrade.rs", "app v0.3.0");
    write_file(&public, "README.md", "Release v0.3.0");
    git(&public, &["add", "."]);
    let sha_030 = signed_commit(&public, &signing_key, "release 0.3.0");
    signed_tag(&public, &signing_key, "v0.3.0", "Release 0.3.0");

    write_file(
        &inst,
        "config.toml",
        "[sync]\nauto_merge = true\nauto_push = true\n\n[updates]\ncheck_on_session_start = true\nauto_apply = true\nchannel = \"latest\"\nmode = \"branch_only\"\ncheck_interval_hours = 0\n",
    );
    git(&inst, &["add", "config.toml"]);
    git(&inst, &["commit", "-qm", "switch to branch_only"]);
    git(&inst, &["push", "-q", "origin", "main"]);
    let head_before_branch_only = git(&inst, &["rev-parse", "HEAD"]);
    let sync_branch_only = cli(&inst, &["sync"], &Value::Null, true);
    assert_eq!(sync_branch_only["app_update"]["status"], "branch_ready");
    assert_eq!(
        sync_branch_only["app_update"]["push_status"],
        "branch_pushed"
    );
    assert_eq!(sync_branch_only["app_update"]["upstream"], sha_030);
    // main must NOT have moved in branch_only mode!
    assert_eq!(git(&inst, &["rev-parse", "HEAD"]), head_before_branch_only);
    let expected_branch = format!("refs/heads/memoria-upgrade/auto-{}", &sha_030[..12]);
    assert_eq!(sync_branch_only["app_update"]["branch"], expected_branch);
    let remote_upgrade_sha = git(&bare_private, &["rev-parse", &expected_branch]);
    assert_eq!(remote_upgrade_sha, sync_branch_only["app_update"]["commit"]);

    // 8. P1: Truthful sync status when post-upgrade push fails (ff_only mode):
    //    Install a pre-receive hook on bare_private that rejects commits whose message starts with
    //    "Upgrade Memoria application to ". Note push succeeds, upgrade succeeds locally, post-upgrade
    //    push fails -> sync_state MUST downgrade to "awaiting_push" and remote_verified to false!
    write_file(&public, "src/upgrade.rs", "app v0.4.0");
    write_file(&public, "README.md", "Release v0.4.0");
    git(&public, &["add", "."]);
    let _sha_040 = signed_commit(&public, &signing_key, "release 0.4.0");
    signed_tag(&public, &signing_key, "v0.4.0", "Release 0.4.0");

    write_file(
        &inst,
        "config.toml",
        "[sync]\nauto_merge = true\nauto_push = true\n\n[updates]\ncheck_on_session_start = true\nauto_apply = true\nchannel = \"latest\"\nmode = \"ff_only\"\ncheck_interval_hours = 0\n",
    );
    git(&inst, &["add", "config.toml"]);
    git(&inst, &["commit", "-qm", "switch back to ff_only"]);
    git(&inst, &["push", "-q", "origin", "main"]);

    let hook_path = bare_private.join("hooks/pre-receive");
    write_file(
        &bare_private,
        "hooks/pre-receive",
        "#!/bin/sh\nwhile read old new ref; do\n  msg=$(git log -1 --format=%s \"$new\")\n  case \"$msg\" in\n    'Upgrade Memoria application to '*) echo 'blocked upgrade push' >&2; exit 1 ;;\n  esac\ndone\nexit 0\n",
    );
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&hook_path, fs::Permissions::from_mode(0o755)).unwrap();
    }

    let sync_push_fail = cli(&inst, &["sync"], &Value::Null, true);
    assert_eq!(sync_push_fail["app_update"]["status"], "updated");
    assert_eq!(sync_push_fail["app_update"]["push_status"], "push_failed");
    assert_eq!(sync_push_fail["sync_state"], "awaiting_push");
    assert_eq!(sync_push_fail["remote_verified"], false);
    assert_eq!(
        fs::read_to_string(inst.join("README.md")).unwrap(),
        "Release v0.4.0"
    );

    // 9. P2: Graceful fallback when `config.toml` is absent and `decapod` is unavailable;
    //    fail closed when `config.toml` IS present and `decapod` is unavailable.
    let no_cfg = root.0.join("no-cfg-no-decapod");
    fs::create_dir(&no_cfg).unwrap();
    git(&no_cfg, &["init", "-q", "-b", "main"]);
    write_file(&no_cfg, ".decapod/config.toml", MEMORIA_DECAPOD_CONFIG);
    git(&no_cfg, &["add", "."]);
    git(&no_cfg, &["commit", "-qm", "init"]);

    let ok_without_decapod: Value = serde_json::from_slice(&run_env(
        &no_cfg,
        env!("CARGO_BIN_EXE_memoria"),
        &["config"],
        &[],
        &[("MEMORIA_DECAPOD_BIN", "/nonexistent/decapod")],
        true,
    ))
    .unwrap();
    assert_eq!(ok_without_decapod["auto_push"], true);

    write_file(&no_cfg, "config.toml", "[sync]\nauto_push = false\n");
    let fail_with_cfg_no_decapod: Value = serde_json::from_slice(&run_env(
        &no_cfg,
        env!("CARGO_BIN_EXE_memoria"),
        &["config"],
        &[],
        &[("MEMORIA_DECAPOD_BIN", "/nonexistent/decapod")],
        false,
    ))
    .unwrap();
    assert!(fail_with_cfg_no_decapod["error"]
        .as_str()
        .unwrap()
        .contains("KERNEL_UNSUPPORTED"));
}
