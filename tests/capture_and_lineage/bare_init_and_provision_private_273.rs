//! Black-box CLI integration tests for DecapodLabs/memoria#273:
//! - `memoria init [PATH] --bare` initializes a bare ref-native store with `<store>/.local/`
//!   (0700 on Unix), initial bare commit on `refs/heads/main`, and zero `.decapod/` directory.
//! - `memoria setup` inspects bare stores cleanly (`bare: true`, `decapod_dir_required: false`).
//! - `memoria setup --provision-private` creates a clean blank private repository (NO
//!   `--template DecapodLabs/memoria` fork!), initializes a bare ref-native local store,
//!   pushes initial `refs/heads/main`, and requires zero `.decapod/` directory.

use memoria::git_transport::{git_in_dir, is_bare_git_repository};
use serde_json::Value;
use std::{
    fs,
    path::{Path, PathBuf},
    process::Command,
    sync::atomic::{AtomicU64, Ordering},
};

static CLI_273_SEQ: AtomicU64 = AtomicU64::new(1);

struct TempDir(PathBuf);

impl TempDir {
    fn new(tag: &str) -> Self {
        let seq = CLI_273_SEQ.fetch_add(1, Ordering::Relaxed);
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let p = std::env::temp_dir().join(format!(
            "memoria-cli-273-{tag}-{}-{seq}-{nanos}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&p);
        fs::create_dir_all(&p).unwrap();
        Self(p)
    }

    fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn run_memoria_in(cwd: &Path, args: &[&str], envs: &[(&str, &str)]) -> (bool, String, String) {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_memoria"));
    cmd.current_dir(cwd).args(args);
    for &(k, v) in envs {
        cmd.env(k, v);
    }
    let out = cmd.output().expect("failed to execute memoria binary");
    (
        out.status.success(),
        String::from_utf8_lossy(&out.stdout).to_string(),
        String::from_utf8_lossy(&out.stderr).to_string(),
    )
}

#[test]
fn memoria_init_bare_creates_bare_store_with_host_local_and_zero_decapod_dir() {
    let tmp = TempDir::new("init-bare");
    let store = tmp.path().join("personal-memoria.git");

    let (ok, stdout, stderr) = run_memoria_in(
        tmp.path(),
        &["init", store.to_str().unwrap(), "--bare"],
        &[],
    );
    assert!(ok, "memoria init --bare failed: {stderr}");
    let v: Value = serde_json::from_str(&stdout).unwrap();
    assert_eq!(v["status"], "ok");
    assert_eq!(v["bare"], true);
    assert_eq!(v["store_kind"], "bare_local");
    assert_eq!(v["decapod_dir_required"], false);
    assert_eq!(v["privacy"], "local_only");
    assert_eq!(v["created_git_repo"], true);
    assert_eq!(v["created_initial_commit"], true);
    assert!(v["head"].as_str().is_some_and(|h| h.len() >= 40));

    assert!(is_bare_git_repository(&store));
    assert!(store.join(".local").is_dir());
    assert!(
        !store.join(".decapod").exists(),
        "bare personal store must NOT create a .decapod directory"
    );
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = fs::metadata(store.join(".local"))
            .unwrap()
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(mode, 0o700);
    }
    git_in_dir(&store, &["fsck", "--full", "--strict"], &[]).unwrap();

    // Idempotent re-init preserves .local/ state and HEAD.
    fs::write(store.join(".local").join("host.marker"), b"keep-me").unwrap();
    let (ok2, stdout2, stderr2) = run_memoria_in(
        tmp.path(),
        &["init", "--bare", store.to_str().unwrap()],
        &[],
    );
    assert!(ok2, "idempotent init --bare failed: {stderr2}");
    let v2: Value = serde_json::from_str(&stdout2).unwrap();
    assert_eq!(v2["status"], "ok");
    assert_eq!(v2["bare"], true);
    assert_eq!(v2["created_git_repo"], false);
    assert_eq!(v2["created_initial_commit"], false);
    assert_eq!(v2["head"], v["head"]);
    assert_eq!(
        fs::read(store.join(".local").join("host.marker")).unwrap(),
        b"keep-me"
    );

    // `memoria --store <bare> setup` inspects bare store cleanly.
    let (ok_setup, setup_out, setup_err) = run_memoria_in(
        tmp.path(),
        &["--store", store.to_str().unwrap(), "setup"],
        &[],
    );
    assert!(ok_setup, "setup on bare store failed: {setup_err}");
    let setup_v: Value = serde_json::from_str(&setup_out).unwrap();
    assert_eq!(setup_v["status"], "ok");
    assert_eq!(setup_v["bare"], true);
    assert_eq!(setup_v["store_kind"], "bare_local");
    assert_eq!(setup_v["privacy"], "local_only");
    assert_eq!(setup_v["decapod_dir_required"], false);
    assert!(setup_v["host_local_dir"].as_str().is_some());

    // Refuses `--bare` inside an existing non-bare worktree rather than corrupting it.
    let wt = tmp.path().join("non-bare");
    let (ok_wt, _, err_wt) = run_memoria_in(tmp.path(), &["init", wt.to_str().unwrap()], &[]);
    assert!(ok_wt, "standard init failed: {err_wt}");
    let (ok_conflict, _, err_conflict) =
        run_memoria_in(tmp.path(), &["init", wt.to_str().unwrap(), "--bare"], &[]);
    assert!(
        !ok_conflict,
        "init --bare on existing non-bare repo must fail"
    );
    assert!(err_conflict.contains("non-bare"));
}

#[cfg(unix)]
#[test]
fn memoria_setup_provision_private_creates_clean_blank_private_bare_repo_without_template_fork() {
    use std::os::unix::fs::PermissionsExt;

    let tmp = TempDir::new("provision-private");
    let bin_dir = tmp.path().join("fake-bin");
    let work_cwd = tmp.path().join("workspace");
    let remote_bare = tmp.path().join("remote-alice-memoria.git");
    let gh_log = tmp.path().join("gh-invocations.log");
    fs::create_dir_all(&bin_dir).unwrap();
    fs::create_dir_all(&work_cwd).unwrap();

    let git_bin = memoria::git_transport::git_binary();
    let fake_gh = bin_dir.join("gh");
    let script = format!(
        r#"#!/bin/sh
echo "$@" >> "{log}"
case "$1" in
  --version)
    echo "gh version 2.99.0-test"
    exit 0
    ;;
  auth)
    echo "Logged in to github.com as alice"
    exit 0
    ;;
  repo)
    if [ "$2" = "create" ]; then
      "{git}" init --bare -b main "{remote}" >/dev/null 2>&1 || "{git}" init --bare "{remote}" >/dev/null 2>&1
      echo "{remote}"
      exit 0
    fi
    if [ "$2" = "view" ]; then
      echo "true"
      exit 0
    fi
    ;;
esac
exit 1
"#,
        log = gh_log.display(),
        git = git_bin,
        remote = remote_bare.display()
    );
    fs::write(&fake_gh, script).unwrap();
    fs::set_permissions(&fake_gh, fs::Permissions::from_mode(0o755)).unwrap();

    let orig_path = std::env::var("PATH").unwrap_or_default();
    let test_path = format!("{}:{orig_path}", bin_dir.display());

    let (ok, stdout, stderr) = run_memoria_in(
        &work_cwd,
        &[
            "setup",
            "--provision-private",
            "--name",
            "memoria",
            "--owner",
            "alice",
        ],
        &[("PATH", &test_path)],
    );
    assert!(
        ok,
        "setup --provision-private failed: {stderr}\nstdout: {stdout}"
    );

    let v: Value = serde_json::from_str(&stdout).unwrap();
    assert_eq!(v["status"], "ok");
    assert_eq!(v["provisioned"], true);
    assert_eq!(v["bare"], true);
    assert_eq!(v["template_fork"], false);
    assert_eq!(v["decapod_dir_required"], false);
    assert_eq!(v["store_kind"], "private_bare_git_remote");
    assert_eq!(v["privacy"], "private");
    assert_eq!(v["initial_push"], "pushed");
    assert_eq!(v["durability_state"], "durable");

    // Verify `gh` was invoked WITHOUT `--template` and WITHOUT `DecapodLabs/memoria`.
    let log_text = fs::read_to_string(&gh_log).unwrap();
    assert!(
        log_text.contains("repo create alice/memoria --private"),
        "expected blank private repo creation in gh log, got:\n{log_text}"
    );
    assert!(
        !log_text.contains("--template"),
        "must NEVER pass --template when provisioning private Memoria store:\n{log_text}"
    );
    assert!(
        !log_text.contains("DecapodLabs/memoria"),
        "must NEVER fork public DecapodLabs/memoria template:\n{log_text}"
    );

    // Verify local provisioned store is bare, has .local/ (0700), has zero .decapod/,
    // and pushed initial commit to the blank remote cleanly.
    let provisioned = work_cwd.join("memoria");
    assert!(is_bare_git_repository(&provisioned));
    assert!(provisioned.join(".local").is_dir());
    assert!(!provisioned.join(".decapod").exists());
    let mode = fs::metadata(provisioned.join(".local"))
        .unwrap()
        .permissions()
        .mode()
        & 0o777;
    assert_eq!(mode, 0o700);

    git_in_dir(&provisioned, &["fsck", "--full", "--strict"], &[]).unwrap();
    git_in_dir(&remote_bare, &["fsck", "--full", "--strict"], &[]).unwrap();
    let local_head = String::from_utf8(
        git_in_dir(&provisioned, &["rev-parse", "refs/heads/main"], &[]).unwrap(),
    )
    .unwrap();
    let remote_head = String::from_utf8(
        git_in_dir(&remote_bare, &["rev-parse", "refs/heads/main"], &[]).unwrap(),
    )
    .unwrap();
    assert_eq!(local_head.trim(), remote_head.trim());

    // Subsequent `memoria --store <provisioned> setup` recognizes private bare store cleanly.
    let (ok_inspect, inspect_out, inspect_err) = run_memoria_in(
        &work_cwd,
        &["--store", provisioned.to_str().unwrap(), "setup"],
        &[("PATH", &test_path)],
    );
    assert!(ok_inspect, "setup inspect failed: {inspect_err}");
    let inspect_v: Value = serde_json::from_str(&inspect_out).unwrap();
    assert_eq!(inspect_v["status"], "ok");
    assert_eq!(inspect_v["bare"], true);
    assert_eq!(inspect_v["store_kind"], "private_bare_git_remote");
    assert_eq!(inspect_v["privacy"], "private");
    assert_eq!(inspect_v["decapod_dir_required"], false);
}
