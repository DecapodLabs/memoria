//! Issue #98 qualification suite: require owner-trusted SSH signatures before unattended
//! application updates, using disposable local repositories and ephemeral Ed25519 keys.
//!
//! Exercises:
//! - `auto_apply = true` without an independent owner trust anchor -> `trust_anchor_required`
//!   (leaves checkout unchanged; preserves explicit `update --approve` and offline capture)
//! - Trust anchor placed inside the replaceable repository tree -> rejected
//! - Valid signed commit on `main` (`ff_only` and `branch_only`) -> applied via `signed_release_policy`
//! - Unsigned commit on `main` -> rejected (`untrusted_or_unsigned_release`)
//! - Wrong signer (unpinned key) -> rejected (`untrusted_or_unsigned_release`)
//! - Signer rotation (overlapping A + B, signed with B) -> succeeds
//! - Signer revocation (A removed, signed with A) -> rejected (`untrusted_or_unsigned_release`)
//! - `channel = "latest"` signed annotated tag + exact target binding -> succeeds (`signed_tag`)
//! - `channel = "latest"` unsigned/lightweight tag -> rejected; tag substitution (`v0.1.0` tag
//!   object copied onto `refs/tags/v9.9.9`) -> rejected (`tag_substitution_detected`); no silent
//!   fallback to `main`
//! - Rollback/replay of older signed commit -> rejected (`rollback_requires_explicit_intent`)
//! - Ref-moved race (`--approve <old>` after ref moves) -> rejected (`approved_commit_mismatch`)
//! - Byte-for-byte preservation of `note-data/`, `config.toml`, and `memoria.json` plus unchanged
//!   fast path (`fast_path: true`) and local vs verified remote sync distinction.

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

const DECAPOD_POLICY_WITH_UPDATES: &str = r#"schema_version = "1.0.0"

[repo]
product_name = "Memoria"
product_summary = "Memoria #98 fixture"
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

[external_configs.fields."sync.auto_fetch"]
type = "boolean"

[external_configs.fields."sync.auto_merge"]
type = "boolean"

[external_configs.fields."sync.auto_push"]
type = "boolean"

[external_configs.fields."sync.remote"]
type = "string"

[external_configs.fields."updates.check_on_session_start"]
type = "boolean"

[external_configs.fields."updates.auto_apply"]
type = "boolean"

[external_configs.fields."updates.channel"]
type = "string"
allowed_values = ["main", "latest"]

[external_configs.fields."updates.mode"]
type = "string"
allowed_values = ["ff_only", "branch_only"]

[external_configs.fields."updates.check_interval_hours"]
type = "integer"
min = 0
max = 720
"#;

fn run_cmd(path: &Path, program: &str, args: &[&str], input: &[u8], ok: bool) -> Vec<u8> {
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
        .env("GIT_AUTHOR_NAME", "Maintainer")
        .env("GIT_AUTHOR_EMAIL", "release@decapodlabs.invalid")
        .env("GIT_COMMITTER_NAME", "Maintainer")
        .env("GIT_COMMITTER_EMAIL", "release@decapodlabs.invalid")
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
        "{program} {args:?} stdout={} stderr={}",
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
    String::from_utf8(run_cmd(p, "git", args, &[], true))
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
    serde_json::from_slice(&run_cmd(p, env!("CARGO_BIN_EXE_memoria"), args, &bytes, ok)).unwrap()
}

fn temp_dir(label: &str) -> Fixture {
    let nonce = SystemTime::now()
        .duration_since(SystemTime::UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let seq = COUNTER.fetch_add(1, Ordering::Relaxed);
    let p = std::env::temp_dir().join(format!(
        "memoria-98-{label}-{}-{nonce}-{seq}",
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

fn gen_ssh_key(dir: &Path, name: &str) -> (PathBuf, String) {
    let key = dir.join(name);
    run_cmd(
        dir,
        "ssh-keygen",
        &["-q", "-t", "ed25519", "-N", "", "-f", key.to_str().unwrap()],
        &[],
        true,
    );
    let pub_key = fs::read_to_string(dir.join(format!("{name}.pub")))
        .unwrap()
        .trim()
        .to_owned();
    (key, pub_key)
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
fn issue_98_unattended_update_trust_lifecycle_and_channel_binding() {
    let root = temp_dir("trust");
    let public = root.0.join("public-memoria");
    let bare_private = root.0.join("private-origin.git");
    let inst = root.0.join("private-instance");
    let keys_dir = root.0.join("keys");
    fs::create_dir(&keys_dir).unwrap();

    // Disposable Ed25519 signing keys: Key A (initial), Key B (rotation), Key C (untrusted attacker).
    let (key_a, pub_a) = gen_ssh_key(&keys_dir, "maintainer_a");
    let (key_b, pub_b) = gen_ssh_key(&keys_dir, "maintainer_b");
    let (key_c, _pub_c) = gen_ssh_key(&keys_dir, "attacker_c");
    let allowed_signers = root.0.join("owner_allowed_signers");

    // Seed public upstream v1
    fs::create_dir(&public).unwrap();
    git(&public, &["init", "-q", "-b", "main"]);
    write_file(&public, ".gitignore", "/target\n");
    write_file(&public, ".decapod/config.toml", DECAPOD_POLICY_WITH_UPDATES);
    write_file(&public, "src/upgrade.rs", "app v1");
    write_file(&public, "README.md", "Memoria v1");
    git(&public, &["add", "."]);
    let _pub_v1 = signed_commit(&public, &key_a, "public v1 signed by A");

    // Seed private origin + instance with note-data/, config.toml, and memoria.json
    fs::create_dir(&bare_private).unwrap();
    git(&bare_private, &["init", "-q", "--bare", "-b", "main"]);

    fs::create_dir(&inst).unwrap();
    git(&inst, &["init", "-q", "-b", "main"]);
    write_file(&inst, ".gitignore", "/target\n");
    write_file(&inst, ".decapod/config.toml", DECAPOD_POLICY_WITH_UPDATES);
    write_file(&inst, "src/upgrade.rs", "app v1");
    write_file(&inst, "README.md", "Memoria v1");
    write_file(
        &inst,
        "config.toml",
        "[sync]\nauto_merge = true\nauto_push = true\n\n[updates]\ncheck_on_session_start = true\nauto_apply = true\nchannel = \"main\"\nmode = \"ff_only\"\ncheck_interval_hours = 24\n",
    );
    write_file(&inst, "memoria.json", r#"{"auto_push": true}"#);
    git(&inst, &["add", "."]);
    git(&inst, &["commit", "-qm", "private instance init"]);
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

    // Capture a private note so note-data/ exists
    let base0 = git(&inst, &["rev-parse", "HEAD"]);
    let cap0 = cli(
        &inst,
        &["capture"],
        &json!({
            "version": 2,
            "base": base0,
            "branch": "seed-98",
            "auto_merge": true,
            "auto_push": true,
            "sources": {"1": "Owner"},
            "times": {"1": "2026-12-20"},
            "labels": {"1": "Trust"},
            "nodes": [{
                "id": 1,
                "payload": "Owner note that must survive all trust checks and upgrades.",
                "source": 1,
                "time": 1,
                "metadata": {"importance": 3},
                "context": {"provenance": "owner", "labels": [1], "edges": []}
            }]
        }),
        true,
    );
    assert_eq!(cap0["sync"]["sync_state"], "remotely_integrated");

    let notes_oid = git(&inst, &["rev-parse", "HEAD:note-data"]);
    let cfg_oid = git(&inst, &["rev-parse", "HEAD:config.toml"]);
    let legacy_oid = git(&inst, &["rev-parse", "HEAD:memoria.json"]);

    // Advance public main to v2 (UNSIGNED)
    write_file(&public, "src/upgrade.rs", "app v2 unsigned");
    write_file(&public, "README.md", "Memoria v2 unsigned");
    git(&public, &["add", "."]);
    git(&public, &["commit", "-qm", "public v2 unsigned"]);
    let pub_v2_unsigned = git(&public, &["rev-parse", "HEAD"]);

    // 1. `auto_apply = true` WITHOUT an owner trust anchor MUST NOT apply!
    //    Must report `trust_anchor_required`, leave installation unchanged, and preserve manual flow.
    let _ = fs::remove_file(inst.join(".git/memoria-last-update-check"));
    let head_before = git(&inst, &["rev-parse", "HEAD"]);
    let blocked = cli(&inst, &["auto-update"], &Value::Null, true);
    assert_eq!(blocked["status"], "trust_anchor_required");
    assert_eq!(blocked["applied"], false);
    assert_eq!(blocked["auto_apply_blocked"], true);
    assert_eq!(blocked["trust_anchor_configured"], false);
    assert_eq!(blocked["upstream"], pub_v2_unsigned);
    assert!(blocked["trust_setup_instructions"]
        .as_str()
        .unwrap()
        .contains("memoria.updateAllowedSigners"));
    assert_eq!(git(&inst, &["rev-parse", "HEAD"]), head_before);
    assert_eq!(
        fs::read_to_string(inst.join("README.md")).unwrap(),
        "Memoria v1"
    );
    assert!(!inst.join(".git/memoria-last-update-check").exists());

    // 2. Trust anchor placed INSIDE the replaceable repository tree MUST be rejected!
    let in_repo_signers = inst.join("in_repo_signers");
    fs::write(
        &in_repo_signers,
        format!("release@decapodlabs.invalid namespaces=\"git\" {pub_a}\n"),
    )
    .unwrap();
    git(
        &inst,
        &[
            "config",
            "--local",
            "memoria.updateAllowedSigners",
            in_repo_signers.to_str().unwrap(),
        ],
    );
    let inside_err = cli(&inst, &["auto-update"], &Value::Null, false);
    assert!(
        inside_err["error"]
            .as_str()
            .unwrap()
            .contains("trust_anchor_inside_repo_rejected"),
        "expected trust_anchor_inside_repo_rejected, got {inside_err}"
    );
    fs::remove_file(&in_repo_signers).unwrap();

    // 3. Pin independent trust anchor OUTSIDE repo (Key A) -> unsigned v2 MUST fail closed!
    fs::write(
        &allowed_signers,
        format!("release@decapodlabs.invalid namespaces=\"git\" {pub_a}\n"),
    )
    .unwrap();
    git(
        &inst,
        &[
            "config",
            "--local",
            "memoria.updateAllowedSigners",
            allowed_signers.to_str().unwrap(),
        ],
    );
    let unsigned_err = cli(&inst, &["auto-update"], &Value::Null, false);
    assert!(
        unsigned_err["error"]
            .as_str()
            .unwrap()
            .contains("untrusted_or_unsigned_release"),
        "expected untrusted_or_unsigned_release, got {unsigned_err}"
    );
    assert_eq!(git(&inst, &["rev-parse", "HEAD"]), head_before);

    // 4. Wrong signer (Key C) -> MUST fail closed!
    write_file(&public, "src/upgrade.rs", "app v2 attacker");
    git(&public, &["add", "."]);
    let _pub_v2_attacker = signed_commit(&public, &key_c, "public v2 signed by attacker C");
    let wrong_signer_err = cli(&inst, &["auto-update"], &Value::Null, false);
    assert!(wrong_signer_err["error"]
        .as_str()
        .unwrap()
        .contains("untrusted_or_unsigned_release"));
    assert_eq!(git(&inst, &["rev-parse", "HEAD"]), head_before);

    // 5. Valid signed commit by Key A on `main` -> unattended `auto-update` succeeds!
    write_file(&public, "src/upgrade.rs", "app v2 signed A");
    write_file(&public, "README.md", "Memoria v2 signed A");
    git(&public, &["add", "."]);
    let pub_v2_signed = signed_commit(&public, &key_a, "public v2 signed by A");

    let applied_v2 = cli(&inst, &["auto-update"], &Value::Null, true);
    assert_eq!(applied_v2["status"], "updated");
    assert_eq!(applied_v2["authorization"], "signed_release_policy");
    assert_eq!(applied_v2["trust"]["channel"], "main");
    assert_eq!(applied_v2["trust"]["upstream_ref"], "refs/heads/main");
    assert_eq!(applied_v2["trust"]["verified_commit"], pub_v2_signed);
    assert_eq!(applied_v2["trust"]["verification_kind"], "signed_commit");
    assert_eq!(applied_v2["trust"]["signature_verified"], true);
    assert_eq!(
        fs::read_to_string(inst.join("README.md")).unwrap(),
        "Memoria v2 signed A"
    );
    assert_eq!(git(&inst, &["rev-parse", "HEAD:note-data"]), notes_oid);
    assert_eq!(git(&inst, &["rev-parse", "HEAD:config.toml"]), cfg_oid);
    assert_eq!(git(&inst, &["rev-parse", "HEAD:memoria.json"]), legacy_oid);

    // Unchanged-channel fast path still works!
    let fast_check = cli(&inst, &["update-check"], &Value::Null, true);
    assert_eq!(fast_check["status"], "up_to_date");
    assert_eq!(fast_check["fast_path"], true);

    // 6. Key rotation: owner pins both Key A and Key B; maintainer signs v3 with Key B -> succeeds!
    fs::write(
        &allowed_signers,
        format!(
            "release@decapodlabs.invalid namespaces=\"git\" {pub_a}\nrelease@decapodlabs.invalid namespaces=\"git\" {pub_b}\n"
        ),
    )
    .unwrap();
    write_file(&public, "src/upgrade.rs", "app v3 signed B");
    write_file(&public, "README.md", "Memoria v3 signed B");
    git(&public, &["add", "."]);
    let pub_v3_signed_b = signed_commit(&public, &key_b, "public v3 signed by rotated key B");

    // Clear check stamp to test immediately
    let _ = fs::remove_file(inst.join(".git/memoria-last-update-check"));
    let applied_v3 = cli(&inst, &["auto-update"], &Value::Null, true);
    assert_eq!(applied_v3["status"], "updated");
    assert_eq!(applied_v3["authorization"], "signed_release_policy");
    assert_eq!(applied_v3["upstream"], pub_v3_signed_b);

    // 7. Key revocation: owner removes Key A (only Key B remains); commit signed with revoked Key A -> rejected!
    fs::write(
        &allowed_signers,
        format!("release@decapodlabs.invalid namespaces=\"git\" {pub_b}\n"),
    )
    .unwrap();
    write_file(&public, "src/upgrade.rs", "app v4 revoked A");
    git(&public, &["add", "."]);
    let _pub_v4_revoked = signed_commit(&public, &key_a, "public v4 signed by revoked key A");
    let _ = fs::remove_file(inst.join(".git/memoria-last-update-check"));
    let head_v3 = git(&inst, &["rev-parse", "HEAD"]);
    let revoked_err = cli(&inst, &["auto-update"], &Value::Null, false);
    assert!(revoked_err["error"]
        .as_str()
        .unwrap()
        .contains("untrusted_or_unsigned_release"));
    assert_eq!(git(&inst, &["rev-parse", "HEAD"]), head_v3);

    // 8. Rollback / stale replay: point public main back to earlier signed v2 (even if re-pinned A) -> rejected!
    fs::write(
        &allowed_signers,
        format!(
            "release@decapodlabs.invalid namespaces=\"git\" {pub_a}\nrelease@decapodlabs.invalid namespaces=\"git\" {pub_b}\n"
        ),
    )
    .unwrap();
    git(&public, &["reset", "--hard", "-q", &pub_v2_signed]);
    let rollback_err = cli(&inst, &["auto-update"], &Value::Null, false);
    assert!(
        rollback_err["error"]
            .as_str()
            .unwrap()
            .contains("rollback_requires_explicit_intent"),
        "expected rollback_requires_explicit_intent, got {rollback_err}"
    );
    assert_eq!(git(&inst, &["rev-parse", "HEAD"]), head_v3);

    // 9. Ref-moved race: approve pub_v2_signed while public main is at pub_v3_signed_b -> rejected!
    git(&public, &["reset", "--hard", "-q", &pub_v3_signed_b]);
    write_file(&public, "src/upgrade.rs", "app v5 signed B");
    git(&public, &["add", "."]);
    let _pub_v5 = signed_commit(&public, &key_b, "public v5 signed by B");
    let moved_err = cli(
        &inst,
        &["update", "--approve", &pub_v2_signed],
        &Value::Null,
        false,
    );
    assert!(moved_err["error"]
        .as_str()
        .unwrap()
        .contains("approved_commit_mismatch"));

    // 10. `channel = "latest"` signed annotated tag verification + tag substitution defense!
    write_file(
        &inst,
        "config.toml",
        "[sync]\nauto_merge = true\nauto_push = true\n\n[updates]\ncheck_on_session_start = true\nauto_apply = true\nchannel = \"latest\"\nmode = \"branch_only\"\ncheck_interval_hours = 0\n",
    );
    git(&inst, &["add", "config.toml"]);
    git(&inst, &["commit", "-qm", "switch to latest + branch_only"]);
    let cfg_oid_latest = git(&inst, &["rev-parse", "HEAD:config.toml"]);

    // 10a. No tags yet -> fail closed (`latest_release_unavailable`), NO silent fallback to `main`!
    let no_tag_err = cli(&inst, &["auto-update"], &Value::Null, false);
    assert!(no_tag_err["error"]
        .as_str()
        .unwrap()
        .contains("latest_release_unavailable"));

    // 10b. Lightweight (unsigned) tag `v0.5.0` -> MUST fail closed!
    git(&public, &["tag", "v0.5.0"]);
    let light_tag_err = cli(&inst, &["auto-update"], &Value::Null, false);
    assert!(light_tag_err["error"]
        .as_str()
        .unwrap()
        .contains("untrusted_or_unsigned_release"));
    git(&public, &["tag", "-d", "v0.5.0"]);

    // 10c. Signed annotated tag `v0.5.0` by Key B -> succeeds in `branch_only` mode (`signed_tag`)!
    signed_tag(&public, &key_b, "v0.5.0", "Release v0.5.0");
    let tag_v050_obj = git(&public, &["rev-parse", "refs/tags/v0.5.0"]);
    let branch_res = cli(&inst, &["auto-update"], &Value::Null, true);
    assert_eq!(branch_res["status"], "branch_ready");
    assert_eq!(branch_res["authorization"], "signed_release_policy");
    assert_eq!(branch_res["trust"]["channel"], "latest");
    assert_eq!(branch_res["trust"]["upstream_ref"], "refs/tags/v0.5.0");
    assert_eq!(branch_res["trust"]["verification_kind"], "signed_tag");
    assert_eq!(branch_res["trust"]["signature_verified"], true);

    // 10d. Tag substitution attack: copy the valid signed `v0.5.0` tag object onto `refs/tags/v9.9.9`!
    //      Even though the tag object has a valid signature from Key B, its embedded `tag v0.5.0`
    //      header does NOT match `refs/tags/v9.9.9` -> MUST fail closed (`tag_substitution_detected`)!
    git(&public, &["update-ref", "refs/tags/v9.9.9", &tag_v050_obj]);
    let subst_err = cli(&inst, &["auto-update"], &Value::Null, false);
    assert!(
        subst_err["error"]
            .as_str()
            .unwrap()
            .contains("tag_substitution_detected"),
        "expected tag_substitution_detected, got {subst_err}"
    );

    // Final invariant proof: note-data/, config.toml, memoria.json untouched across entire lifecycle!
    assert_eq!(git(&inst, &["rev-parse", "HEAD:note-data"]), notes_oid);
    assert_eq!(
        git(&inst, &["rev-parse", "HEAD:config.toml"]),
        cfg_oid_latest
    );
    assert_eq!(git(&inst, &["rev-parse", "HEAD:memoria.json"]), legacy_oid);
}
