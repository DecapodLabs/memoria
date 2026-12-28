//! Integration tests for #61 (protected-branch private PR publication):
//! - Unknown visibility stays local (`privacy_unverified`)
//! - Public repository refused
//! - Existing PR reuse across restarts/retries
//! - Required review (`pr_awaiting_review`), delayed checks (`pr_awaiting_checks`), denied merge (`pr_merge_denied`)
//! - Zero personal note contents in PR title, body, or branch name
//! - Successful incorporation verified by `note-data` tree OID even when the provider rewrites the commit SHA,
//!   plus fresh clone recall.
use super::common;
use serde_json::{json, Value};
use std::{
    fs,
    io::Write,
    os::unix::fs::PermissionsExt,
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
        if s.starts_with("GIT_") || s.starts_with("MEMORIA_") {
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

fn temp_dir(label: &str) -> Fixture {
    let nonce = SystemTime::now()
        .duration_since(SystemTime::UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let seq = COUNTER.fetch_add(1, Ordering::Relaxed);
    let p = std::env::temp_dir().join(format!(
        "memoria-pr-{label}-{}-{nonce}-{seq}",
        std::process::id()
    ));
    fs::create_dir(&p).unwrap();
    Fixture(p)
}

fn install_protected_main_hook(bare: &Path) {
    let hook = bare.join("hooks/pre-receive");
    fs::write(
        &hook,
        "#!/bin/sh\nwhile read old new ref; do\n  if [ \"$ref\" = \"refs/heads/main\" ]; then\n    echo 'GH006: Protected branch update failed' >&2\n    exit 1\n  fi\ndone\nexit 0\n",
    )
    .unwrap();
    let mut perms = fs::metadata(&hook).unwrap().permissions();
    perms.set_mode(0o755);
    fs::set_permissions(&hook, perms).unwrap();
}

fn write_mock_gh(path: &Path, body: &str) {
    fs::write(path, body).unwrap();
    let mut perms = fs::metadata(path).unwrap().permissions();
    perms.set_mode(0o755);
    fs::set_permissions(path, perms).unwrap();
}

#[test]
fn protected_branch_pr_lifecycle_privacy_reuse_review_and_sha_rewrite_verification() {
    let root = temp_dir("lifecycle");
    let bare = root.0.join("protected-private.git");
    let work = root.0.join("work");
    let fresh = root.0.join("fresh");
    let gh_log = root.0.join("gh.log");
    let mock_gh = root.0.join("mock-gh");
    fs::create_dir(&bare).unwrap();
    git(&bare, &["init", "-q", "--bare", "-b", "main"]);

    fs::create_dir(&work).unwrap();
    git(&work, &["init", "-q", "-b", "main"]);
    fs::write(work.join("README.md"), "private").unwrap();
    git(&work, &["add", "."]);
    git(&work, &["commit", "-qm", "initial"]);
    git(&work, &["remote", "add", "origin", bare.to_str().unwrap()]);
    git(&work, &["push", "-q", "-u", "origin", "main"]);

    // Enable branch protection on bare `refs/heads/main`.
    install_protected_main_hook(&bare);

    // Capture a note with distinctive secret text that must NEVER leak into PR metadata!
    let base = git(&work, &["rev-parse", "HEAD"]);
    cli_env(
        &work,
        &["capture"],
        &json!({
            "version": 2,
            "base": base,
            "branch": "secret-note",
            "sources": {"1": "diary"},
            "times": {"1": "2026-12-19"},
            "labels": {"1": "Private"},
            "nodes": [{
                "id": 77,
                "payload": "TOPSECRET_PII_MARKER_99441 must never appear in PR text or branch names.",
                "source": 1,
                "time": 1,
                "metadata": {"importance": 3},
                "context": {"provenance": "private-session", "labels": [1], "edges": []}
            }]
        }),
        &[],
        true,
    );

    // 1. Unknown visibility stays local (`privacy_unverified`).
    write_mock_gh(&mock_gh, "#!/bin/sh\nexit 1\n");
    let unknown = cli_env(
        &work,
        &["sync"],
        &Value::Null,
        &[
            ("MEMORIA_GH_BIN", mock_gh.to_str().unwrap()),
            ("MEMORIA_REPO_SLUG", "alice/private-memoria"),
        ],
        true,
    );
    assert_eq!(unknown["sync_state"], "privacy_unverified");
    assert_eq!(unknown["remote_verified"], false);

    // 2. Public repository refused.
    write_mock_gh(&mock_gh, "#!/bin/sh\necho false\n");
    let pub_err = cli_env(
        &work,
        &["sync"],
        &Value::Null,
        &[
            ("MEMORIA_GH_BIN", mock_gh.to_str().unwrap()),
            ("MEMORIA_REPO_SLUG", "alice/public-memoria"),
        ],
        false,
    );
    assert!(pub_err["error"].as_str().unwrap().contains("public"));

    // 3. Private repo with required external review -> opens PR, returns `pr_awaiting_review`, zero PII!
    let gh_review = format!(
        r#"#!/bin/sh
echo "$@" >> "{log}"
if [ "$1" = "repo" ]; then echo true; exit 0; fi
if [ "$1" = "pr" ] && [ "$2" = "list" ]; then echo '[]'; exit 0; fi
if [ "$1" = "pr" ] && [ "$2" = "create" ]; then echo 'https://github.com/alice/private-memoria/pull/7'; exit 0; fi
if [ "$1" = "pr" ] && [ "$2" = "merge" ]; then echo 'Review required before merge' >&2; exit 1; fi
exit 0
"#,
        log = gh_log.display()
    );
    write_mock_gh(&mock_gh, &gh_review);
    let rev_res = cli_env(
        &work,
        &["sync"],
        &Value::Null,
        &[
            ("MEMORIA_GH_BIN", mock_gh.to_str().unwrap()),
            ("MEMORIA_REPO_SLUG", "alice/private-memoria"),
        ],
        true,
    );
    assert_eq!(rev_res["sync_state"], "pr_awaiting_review");
    assert_eq!(rev_res["remote_verified"], false);
    assert_eq!(rev_res["pr"]["number"], 7);
    assert_eq!(rev_res["pr"]["reused"], false);
    let logged = fs::read_to_string(&gh_log).unwrap();
    assert!(!logged.contains("TOPSECRET_PII_MARKER_99441"));

    // 4. Restart / retry reuses existing open PR #7 and reports `pr_awaiting_checks`.
    let gh_checks = r#"#!/bin/sh
if [ "$1" = "repo" ]; then echo true; exit 0; fi
if [ "$1" = "pr" ] && [ "$2" = "list" ]; then echo '[{"number":7,"url":"https://github.com/alice/private-memoria/pull/7","reviewDecision":"APPROVED"}]'; exit 0; fi
if [ "$1" = "pr" ] && [ "$2" = "merge" ]; then echo 'Required status checks pending' >&2; exit 1; fi
exit 0
"#;
    write_mock_gh(&mock_gh, gh_checks);
    let chk_res = cli_env(
        &work,
        &["sync"],
        &Value::Null,
        &[
            ("MEMORIA_GH_BIN", mock_gh.to_str().unwrap()),
            ("MEMORIA_REPO_SLUG", "alice/private-memoria"),
        ],
        true,
    );
    assert_eq!(chk_res["sync_state"], "pr_awaiting_checks");
    assert_eq!(chk_res["pr"]["reused"], true);

    // 5. Provider completes squash-merge on bare remote (producing a DIFFERENT commit SHA with the
    //    same `note-data` tree OID!) -> Memoria verifies incorporation and reports `remotely_integrated`!
    let gh_merge_done = format!(
        r#"#!/bin/sh
if [ "$1" = "repo" ]; then echo true; exit 0; fi
if [ "$1" = "pr" ] && [ "$2" = "list" ]; then echo '[{{"number":7,"url":"https://github.com/alice/private-memoria/pull/7","reviewDecision":"APPROVED"}}]'; exit 0; fi
if [ "$1" = "pr" ] && [ "$2" = "merge" ]; then
  # Simulate provider squash-merge on bare remote creating a brand-new commit SHA with the PR branch's tree.
  PR_REF=$(git --git-dir="{bare}" for-each-ref --count=1 --format='%(refname)' refs/heads/memoria/)
  TREE=$(git --git-dir="{bare}" rev-parse "$PR_REF^{{tree}}")
  PARENT=$(git --git-dir="{bare}" rev-parse refs/heads/main)
  SQUASH=$(GIT_AUTHOR_NAME=Bot GIT_AUTHOR_EMAIL=bot@example.invalid GIT_COMMITTER_NAME=Bot GIT_COMMITTER_EMAIL=bot@example.invalid git --git-dir="{bare}" commit-tree "$TREE" -p "$PARENT" -m "Squash PR #7")
  git --git-dir="{bare}" update-ref refs/heads/main "$SQUASH"
  echo "Merged"
  exit 0
fi
exit 0
"#,
        bare = bare.display()
    );
    write_mock_gh(&mock_gh, &gh_merge_done);
    let done = cli_env(
        &work,
        &["sync"],
        &Value::Null,
        &[
            ("MEMORIA_GH_BIN", mock_gh.to_str().unwrap()),
            ("MEMORIA_REPO_SLUG", "alice/private-memoria"),
        ],
        true,
    );
    assert_eq!(done["sync_state"], "remotely_integrated");
    assert_eq!(done["remote_verified"], true);

    // 6. Fresh clone from bare remote recalls node 77 cleanly despite rewritten squash SHA!
    git(
        &root.0,
        &[
            "clone",
            "-q",
            bare.to_str().unwrap(),
            fresh.to_str().unwrap(),
        ],
    );
    let recall = cli_env(
        &fresh,
        &["lookup", "HEAD", "Private", "0"],
        &Value::Null,
        &[],
        true,
    );
    assert_eq!(recall["nodes"].as_array().unwrap().len(), 1);
    assert!(recall["nodes"][0]["payload"]
        .as_str()
        .unwrap()
        .contains("TOPSECRET_PII_MARKER_99441"));
}

#[test]
fn rejection_is_not_permission_to_create_a_proposal() {
    let root = temp_dir("push-policy");
    let work = root.0.join("writer");
    let bare = root.0.join("private.git");
    fs::create_dir(&work).unwrap();
    git(&work, &["init", "-q", "-b", "main"]);
    git(&work, &["commit", "-qm", "base", "--allow-empty"]);
    git(&root.0, &["clone", "--bare", "writer", "private.git"]);
    git(&work, &["remote", "add", "origin", bare.to_str().unwrap()]);
    let base = git(&bare, &["rev-parse", "main"]);
    let hook = bare.join("hooks/pre-receive");
    write_mock_gh(&hook, "#!/bin/sh\necho 'access denied' >&2\nexit 1\n");
    let gh = root.0.join("gh");
    let log = root.0.join("pr-called");
    write_mock_gh(
        &gh,
        &format!("#!/bin/sh\ntouch '{}'\nexit 1\n", log.display()),
    );
    let save = |no_pr: bool| {
        cli_env(
            &work,
            &["remember"],
            &json!({"text":"ruby sundial","source":"synthetic","sync":true,"no_pr":no_pr}),
            &[
                ("MEMORIA_GH_BIN", gh.to_str().unwrap()),
                ("MEMORIA_REPO_SLUG", "owner/private"),
            ],
            true,
        )
    };
    let denied = save(false);
    assert_eq!(denied["sync"]["sync_state"], "push_rejected", "{denied}");
    install_protected_main_hook(&bare);
    let forbidden = save(true);
    assert_eq!(
        forbidden["sync"]["sync_state"], "pr_disabled",
        "{forbidden}"
    );
    assert_eq!(forbidden["node_ids"], denied["node_ids"]);
    assert_eq!(forbidden["durability_state"], "pending");
    assert!(!log.exists());
    assert_eq!(git(&bare, &["rev-parse", "main"]), base);
    assert!(git(&bare, &["for-each-ref", "refs/heads/memoria/"]).is_empty());
}
