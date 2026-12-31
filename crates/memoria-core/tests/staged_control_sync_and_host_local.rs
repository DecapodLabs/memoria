//! Regression and adversarial tests for DecapodLabs/memoria#273:
//! - Safe staged bare control-ref synchronization (`sync_control_refs_staged`)
//! - Strict monotonic non-rewind ancestry checks (`is_commit_ancestor`)
//! - Seeded-remote verification before ephemeral lock pruning (`leases/*`, `resources/*`)
//! - Cross-process `<store>/.local/last_fetch` read-fetch debouncing
//! - `<store>/.local/` host-local state invariant across `git gc`, `git fsck --full`,
//!   `git push`, and `git fetch`
//! - Read-only SSH connection reuse diagnostics (`inspect_ssh_connection_reuse`)

use memoria_core::git_transport::{
    commit_files_to_writer_ref, ensure_host_local_dir, fetch_targeted_refs, git_in_dir,
    git_in_dir_with_env, host_local_dir, inspect_ssh_connection_reuse, is_bare_git_repository,
    is_commit_ancestor, is_network_remote_url, last_fetch_marker_path, partial_clone_blobless,
    read_last_fetch_unix, resolve_ref_opt, should_skip_debounced_fetch_at,
    sync_control_refs_staged, write_last_fetch_unix, GitBatchReader, PartialCloneOptions,
    StagedControlSyncConfig,
};
use std::{
    fs,
    io::{Read, Write},
    net::{TcpListener, TcpStream},
    path::{Path, PathBuf},
    sync::{
        atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering},
        Arc,
    },
    thread,
    time::{Duration, Instant},
};

static TEST_SEQ: AtomicU64 = AtomicU64::new(1);

struct TempDir(PathBuf);

impl TempDir {
    fn new(tag: &str) -> Self {
        let seq = TEST_SEQ.fetch_add(1, Ordering::Relaxed);
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let path = std::env::temp_dir().join(format!(
            "memoria-273-{tag}-{}-{seq}-{nanos}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&path);
        fs::create_dir_all(&path).unwrap();
        Self(path)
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

fn init_bare_repo(path: &Path) {
    fs::create_dir_all(path).unwrap();
    git_in_dir(path, &["init", "--bare", "--initial-branch=main"], &[]).unwrap();
    git_in_dir(path, &["config", "user.name", "Memoria Test"], &[]).unwrap();
    git_in_dir(path, &["config", "user.email", "test@memoria.local"], &[]).unwrap();
    assert!(is_bare_git_repository(path));
}

fn attach_origin(local: &Path, remote: &Path) {
    git_in_dir(
        local,
        &["remote", "add", "origin", remote.to_str().unwrap()],
        &[],
    )
    .unwrap();
}

fn commit_control_ref(repo: &Path, ref_name: &str, file: &str, body: &str, msg: &str) -> String {
    commit_files_to_writer_ref(
        repo,
        ref_name,
        &[(file.to_owned(), body.as_bytes().to_vec())],
        msg,
    )
    .unwrap()
}

#[test]
fn empty_remote_never_wipes_local_durable_refs_or_leases() {
    let tmp = TempDir::new("empty-remote");
    let remote = tmp.path().join("origin.git");
    let local = tmp.path().join("local.decapod");
    init_bare_repo(&remote);
    init_bare_repo(&local);
    attach_origin(&local, &remote);

    let meta_oid = commit_control_ref(
        &local,
        "refs/decapod/meta/manifest",
        "manifest.json",
        r#"{"version":1}"#,
        "seed manifest",
    );
    let frontier_oid = commit_control_ref(
        &local,
        "refs/decapod/frontier/active",
        "frontier.json",
        r#"{"rev":1}"#,
        "seed frontier",
    );
    let policy_oid = commit_control_ref(
        &local,
        "refs/decapod/policy/grants",
        "grants.json",
        r#"{"grants":[]}"#,
        "seed policy",
    );
    let gov_oid = commit_control_ref(
        &local,
        "refs/decapod/governance/audit",
        "audit.json",
        r#"{"seq":1}"#,
        "seed audit",
    );
    let presence_oid = commit_control_ref(
        &local,
        "refs/decapod/presence/agent-alpha",
        "presence.json",
        r#"{"alive":true}"#,
        "seed presence",
    );
    let lease_oid = commit_control_ref(
        &local,
        "refs/decapod/leases/task-42",
        "lease.json",
        r#"{"owner":"agent-alpha"}"#,
        "seed lease",
    );
    let resource_oid = commit_control_ref(
        &local,
        "refs/decapod/resources/sha256-deadbeef",
        "lock.json",
        r#"{"fence":1}"#,
        "seed resource",
    );

    let report = sync_control_refs_staged(&local, &StagedControlSyncConfig::default()).unwrap();
    assert!(report.fetched);
    assert!(!report.debounced);
    assert!(!report.remote_seeded);
    assert_eq!(report.staging_refs_seen, 0);
    assert!(report.promoted_refs.is_empty());
    assert!(report.pruned_refs.is_empty());
    assert!(report.rewinds_refused.is_empty());

    assert_eq!(
        resolve_ref_opt(&local, "refs/decapod/meta/manifest").unwrap(),
        Some(meta_oid)
    );
    assert_eq!(
        resolve_ref_opt(&local, "refs/decapod/frontier/active").unwrap(),
        Some(frontier_oid)
    );
    assert_eq!(
        resolve_ref_opt(&local, "refs/decapod/policy/grants").unwrap(),
        Some(policy_oid)
    );
    assert_eq!(
        resolve_ref_opt(&local, "refs/decapod/governance/audit").unwrap(),
        Some(gov_oid)
    );
    assert_eq!(
        resolve_ref_opt(&local, "refs/decapod/presence/agent-alpha").unwrap(),
        Some(presence_oid)
    );
    assert_eq!(
        resolve_ref_opt(&local, "refs/decapod/leases/task-42").unwrap(),
        Some(lease_oid)
    );
    assert_eq!(
        resolve_ref_opt(&local, "refs/decapod/resources/sha256-deadbeef").unwrap(),
        Some(resource_oid)
    );
}

#[test]
fn manifest_only_partial_remote_never_prunes_local_durable_refs_or_leases() {
    let tmp = TempDir::new("partial-remote");
    let remote = tmp.path().join("origin.git");
    let local = tmp.path().join("local.decapod");
    init_bare_repo(&remote);
    init_bare_repo(&local);
    attach_origin(&local, &remote);

    // Seed local store with durable refs + ephemeral locks.
    let meta_v1 = commit_control_ref(
        &local,
        "refs/decapod/meta/manifest",
        "manifest.json",
        r#"{"version":1}"#,
        "manifest v1",
    );
    let frontier_oid = commit_control_ref(
        &local,
        "refs/decapod/frontier/active",
        "frontier.json",
        r#"{"rev":1}"#,
        "frontier v1",
    );
    let lease_oid = commit_control_ref(
        &local,
        "refs/decapod/leases/task-7",
        "lease.json",
        r#"{"owner":"agent-a"}"#,
        "lease task-7",
    );
    let resource_oid = commit_control_ref(
        &local,
        "refs/decapod/resources/lock-9",
        "lock.json",
        r#"{"fence":1}"#,
        "lock-9",
    );

    // Push ONLY meta/manifest to remote and advance it there (manifest-only partial remote:
    // frontier/active is NOT advertised on remote).
    git_in_dir(
        &local,
        &[
            "push",
            "origin",
            "refs/decapod/meta/manifest:refs/decapod/meta/manifest",
        ],
        &[],
    )
    .unwrap();
    let meta_v2 = commit_control_ref(
        &remote,
        "refs/decapod/meta/manifest",
        "manifest.json",
        r#"{"version":2}"#,
        "manifest v2",
    );
    assert_ne!(meta_v1, meta_v2);

    let report = sync_control_refs_staged(&local, &StagedControlSyncConfig::default()).unwrap();
    assert!(report.fetched);
    assert!(
        !report.remote_seeded,
        "manifest-only remote without frontier/active must NOT be considered seeded"
    );
    assert_eq!(report.staging_refs_seen, 1);
    assert_eq!(
        report.promoted_refs,
        vec!["refs/decapod/meta/manifest".to_owned()]
    );
    assert!(
        report.pruned_refs.is_empty(),
        "manifest-only partial remote must NEVER prune leases or durable refs"
    );

    // Manifest advanced cleanly while frontier and ephemeral locks remain untouched.
    assert_eq!(
        resolve_ref_opt(&local, "refs/decapod/meta/manifest").unwrap(),
        Some(meta_v2)
    );
    assert_eq!(
        resolve_ref_opt(&local, "refs/decapod/frontier/active").unwrap(),
        Some(frontier_oid)
    );
    assert_eq!(
        resolve_ref_opt(&local, "refs/decapod/leases/task-7").unwrap(),
        Some(lease_oid)
    );
    assert_eq!(
        resolve_ref_opt(&local, "refs/decapod/resources/lock-9").unwrap(),
        Some(resource_oid)
    );
}

#[test]
fn stale_parent_remote_never_rewinds_strictly_ahead_frontier_and_diverged_monotonic_preserved() {
    let tmp = TempDir::new("non-rewind");
    let remote = tmp.path().join("origin.git");
    let local = tmp.path().join("local.decapod");
    init_bare_repo(&remote);
    init_bare_repo(&local);
    attach_origin(&local, &remote);

    // Seed shared base C1 on both local and remote.
    let f1 = commit_control_ref(
        &local,
        "refs/decapod/frontier/active",
        "frontier.json",
        r#"{"rev":1}"#,
        "frontier c1",
    );
    let m1 = commit_control_ref(
        &local,
        "refs/decapod/meta/manifest",
        "manifest.json",
        r#"{"rev":1}"#,
        "manifest c1",
    );
    let p1 = commit_control_ref(
        &local,
        "refs/decapod/policy/grants",
        "policy.json",
        r#"{"rev":1}"#,
        "policy c1",
    );
    git_in_dir(
        &local,
        &["push", "origin", "refs/decapod/*:refs/decapod/*"],
        &[],
    )
    .unwrap();

    // Local advances frontier/active to child C2 (strictly ahead of remote C1).
    let f2_local = commit_control_ref(
        &local,
        "refs/decapod/frontier/active",
        "frontier.json",
        r#"{"rev":2}"#,
        "frontier c2 local",
    );
    assert!(is_commit_ancestor(&local, &f1, &f2_local).unwrap());
    assert!(!is_commit_ancestor(&local, &f2_local, &f1).unwrap());

    // Local and remote diverge on monotonic meta/manifest (unrelated children of m1).
    let m2_local = commit_control_ref(
        &local,
        "refs/decapod/meta/manifest",
        "manifest.json",
        r#"{"rev":"2-local"}"#,
        "manifest local diverge",
    );
    let m2_remote = commit_control_ref(
        &remote,
        "refs/decapod/meta/manifest",
        "manifest.json",
        r#"{"rev":"2-remote"}"#,
        "manifest remote diverge",
    );
    assert_ne!(m1, m2_local);
    assert_ne!(m2_local, m2_remote);

    // Meanwhile remote legitimately fast-forwards policy/grants from p1 -> p2.
    let p2_remote = commit_control_ref(
        &remote,
        "refs/decapod/policy/grants",
        "policy.json",
        r#"{"rev":2}"#,
        "policy c2 remote",
    );
    assert_ne!(p1, p2_remote);

    let report = sync_control_refs_staged(&local, &StagedControlSyncConfig::default()).unwrap();
    assert!(report.fetched);
    assert!(report.remote_seeded);
    assert_eq!(
        report.rewinds_refused,
        vec!["refs/decapod/frontier/active".to_owned()],
        "strictly-ahead local frontier MUST refuse rewind to stale parent remote"
    );
    assert_eq!(
        report.diverged_refs,
        vec!["refs/decapod/meta/manifest".to_owned()],
        "diverged monotonic ref must NOT be silently overwritten"
    );
    assert_eq!(
        report.promoted_refs,
        vec!["refs/decapod/policy/grants".to_owned()],
        "legitimate fast-forward policy ref should still promote atomically"
    );

    assert_eq!(
        resolve_ref_opt(&local, "refs/decapod/frontier/active").unwrap(),
        Some(f2_local)
    );
    assert_eq!(
        resolve_ref_opt(&local, "refs/decapod/meta/manifest").unwrap(),
        Some(m2_local)
    );
    assert_eq!(
        resolve_ref_opt(&local, "refs/decapod/policy/grants").unwrap(),
        Some(p2_remote)
    );
}

#[test]
fn seeded_remote_with_deleted_lease_prunes_ephemeral_locks_and_keeps_durable_refs() {
    let tmp = TempDir::new("seeded-prune");
    let remote = tmp.path().join("origin.git");
    let local = tmp.path().join("local.decapod");
    init_bare_repo(&remote);
    init_bare_repo(&local);
    attach_origin(&local, &remote);

    // Seed both local and remote with frontier, durable refs, and ephemeral locks.
    let _f1 = commit_control_ref(
        &local,
        "refs/decapod/frontier/active",
        "frontier.json",
        r#"{"rev":1}"#,
        "frontier v1",
    );
    let manifest_oid = commit_control_ref(
        &local,
        "refs/decapod/meta/manifest",
        "manifest.json",
        r#"{"v":1}"#,
        "manifest v1",
    );
    let presence_oid = commit_control_ref(
        &local,
        "refs/decapod/presence/agent-1",
        "presence.json",
        r#"{"agent":"1"}"#,
        "presence v1",
    );
    let _lease_released = commit_control_ref(
        &local,
        "refs/decapod/leases/task-released",
        "lease.json",
        r#"{"owner":"agent-1"}"#,
        "lease released",
    );
    let lease_active = commit_control_ref(
        &local,
        "refs/decapod/leases/task-active",
        "lease.json",
        r#"{"owner":"agent-2"}"#,
        "lease active",
    );
    let _res_released = commit_control_ref(
        &local,
        "refs/decapod/resources/lock-released",
        "lock.json",
        r#"{"fence":1}"#,
        "resource released",
    );

    git_in_dir(
        &local,
        &["push", "origin", "refs/decapod/*:refs/decapod/*"],
        &[],
    )
    .unwrap();

    // On seeded remote: advance frontier/active, delete released ephemeral locks,
    // AND omit durable meta/manifest & presence/agent-1 to prove durable refs are NEVER pruned.
    let f2 = commit_control_ref(
        &remote,
        "refs/decapod/frontier/active",
        "frontier.json",
        r#"{"rev":2}"#,
        "frontier v2",
    );
    git_in_dir(
        &remote,
        &["update-ref", "-d", "refs/decapod/leases/task-released"],
        &[],
    )
    .unwrap();
    git_in_dir(
        &remote,
        &["update-ref", "-d", "refs/decapod/resources/lock-released"],
        &[],
    )
    .unwrap();
    git_in_dir(
        &remote,
        &["update-ref", "-d", "refs/decapod/meta/manifest"],
        &[],
    )
    .unwrap();
    git_in_dir(
        &remote,
        &["update-ref", "-d", "refs/decapod/presence/agent-1"],
        &[],
    )
    .unwrap();

    let report = sync_control_refs_staged(&local, &StagedControlSyncConfig::default()).unwrap();
    assert!(report.fetched);
    assert!(report.remote_seeded);
    assert_eq!(
        report.promoted_refs,
        vec!["refs/decapod/frontier/active".to_owned()]
    );
    assert_eq!(
        report.pruned_refs,
        vec![
            "refs/decapod/leases/task-released".to_owned(),
            "refs/decapod/resources/lock-released".to_owned(),
        ]
    );

    // Deleted ephemeral locks pruned locally; surviving lease and all durable refs intact.
    assert_eq!(
        resolve_ref_opt(&local, "refs/decapod/leases/task-released").unwrap(),
        None
    );
    assert_eq!(
        resolve_ref_opt(&local, "refs/decapod/resources/lock-released").unwrap(),
        None
    );
    assert_eq!(
        resolve_ref_opt(&local, "refs/decapod/leases/task-active").unwrap(),
        Some(lease_active)
    );
    assert_eq!(
        resolve_ref_opt(&local, "refs/decapod/frontier/active").unwrap(),
        Some(f2)
    );
    assert_eq!(
        resolve_ref_opt(&local, "refs/decapod/meta/manifest").unwrap(),
        Some(manifest_oid)
    );
    assert_eq!(
        resolve_ref_opt(&local, "refs/decapod/presence/agent-1").unwrap(),
        Some(presence_oid)
    );
}

#[test]
fn cross_process_last_fetch_debounce_skips_within_interval_and_bypasses_on_force() {
    // 1. Unit assertions for network vs local remote URL classification.
    assert!(is_network_remote_url(
        "https://github.com/org/repo.decapod.git"
    ));
    assert!(is_network_remote_url("http://example.com/repo.git"));
    assert!(is_network_remote_url("ssh://git@github.com/org/repo.git"));
    assert!(is_network_remote_url("git://example.com/repo.git"));
    assert!(is_network_remote_url(
        "git@github.com:DecapodLabs/memoria.git"
    ));
    assert!(!is_network_remote_url("file:///tmp/origin.git"));
    assert!(!is_network_remote_url("/tmp/origin.git"));
    assert!(!is_network_remote_url("./origin.git"));
    assert!(!is_network_remote_url("../origin.git"));
    assert!(!is_network_remote_url("C:\\repos\\origin.git"));
    assert!(!is_network_remote_url(""));

    let tmp = TempDir::new("debounce");
    let remote = tmp.path().join("origin.git");
    let local = tmp.path().join("local.decapod");
    init_bare_repo(&remote);
    init_bare_repo(&local);
    attach_origin(&local, &remote);

    // 2. Deterministic clock tests for should_skip_debounced_fetch_at.
    write_last_fetch_unix(&local, 1_700_000_100).unwrap();
    assert_eq!(read_last_fetch_unix(&local), Some(1_700_000_100));
    assert!(should_skip_debounced_fetch_at(
        &local,
        Some("https://github.com/org/repo.decapod.git"),
        60,
        false,
        false,
        1_700_000_130,
    ));
    assert!(!should_skip_debounced_fetch_at(
        &local,
        Some("https://github.com/org/repo.decapod.git"),
        60,
        false,
        false,
        1_700_000_160,
    ));
    assert!(!should_skip_debounced_fetch_at(
        &local,
        Some("https://github.com/org/repo.decapod.git"),
        60,
        true,
        false,
        1_700_000_110,
    ));
    // Local filesystem remote bypasses debounce by default unless opted in.
    assert!(!should_skip_debounced_fetch_at(
        &local,
        Some(remote.to_str().unwrap()),
        60,
        false,
        false,
        1_700_000_110,
    ));
    assert!(should_skip_debounced_fetch_at(
        &local,
        Some(remote.to_str().unwrap()),
        60,
        false,
        true,
        1_700_000_110,
    ));
    // Clock jump backwards fails open for freshness.
    assert!(!should_skip_debounced_fetch_at(
        &local,
        Some("https://github.com/org/repo.decapod.git"),
        60,
        false,
        false,
        1_700_000_050,
    ));

    // Remove manual marker to test full end-to-end sync_control_refs_staged flow.
    fs::remove_file(last_fetch_marker_path(&local)).unwrap();

    // Seed remote with frontier C1.
    let f1 = commit_control_ref(
        &remote,
        "refs/decapod/frontier/active",
        "frontier.json",
        r#"{"rev":1}"#,
        "frontier c1",
    );

    // First read sync fetches and stamps <store>/.local/last_fetch.
    let cfg_debounced = StagedControlSyncConfig {
        sync_interval_secs: 600,
        force: false,
        debounce_local_remotes: true,
        ..Default::default()
    };
    let r1 = sync_control_refs_staged(&local, &cfg_debounced).unwrap();
    assert!(r1.fetched);
    assert!(!r1.debounced);
    assert!(r1.last_fetch_unix.is_some());
    assert!(last_fetch_marker_path(&local).is_file());
    assert_eq!(
        resolve_ref_opt(&local, "refs/decapod/frontier/active").unwrap(),
        Some(f1.clone())
    );

    // Remote advances to C2 while local is still within sync_interval_secs.
    let f2 = commit_control_ref(
        &remote,
        "refs/decapod/frontier/active",
        "frontier.json",
        r#"{"rev":2}"#,
        "frontier c2",
    );

    // Second read sync (simulating another process reading <store>/.local/last_fetch) is debounced.
    let r2 = sync_control_refs_staged(&local, &cfg_debounced).unwrap();
    assert!(!r2.fetched);
    assert!(r2.debounced);
    assert_eq!(
        resolve_ref_opt(&local, "refs/decapod/frontier/active").unwrap(),
        Some(f1),
        "debounced read must skip fetch and avoid mutating local ref"
    );

    // Forced sync (CAS write/retry path) bypasses debounce and pulls C2 immediately.
    let cfg_forced = StagedControlSyncConfig {
        sync_interval_secs: 600,
        force: true,
        debounce_local_remotes: true,
        ..Default::default()
    };
    let r3 = sync_control_refs_staged(&local, &cfg_forced).unwrap();
    assert!(r3.fetched);
    assert!(!r3.debounced);
    assert_eq!(
        resolve_ref_opt(&local, "refs/decapod/frontier/active").unwrap(),
        Some(f2.clone())
    );

    // Local filesystem remote with default debounce_local_remotes = false bypasses debounce automatically.
    let f3 = commit_control_ref(
        &remote,
        "refs/decapod/frontier/active",
        "frontier.json",
        r#"{"rev":3}"#,
        "frontier c3",
    );
    let cfg_local_default = StagedControlSyncConfig {
        sync_interval_secs: 600,
        force: false,
        debounce_local_remotes: false,
        ..Default::default()
    };
    let r4 = sync_control_refs_staged(&local, &cfg_local_default).unwrap();
    assert!(r4.fetched);
    assert!(!r4.debounced);
    assert!(!r4.is_network_remote);
    assert_eq!(
        resolve_ref_opt(&local, "refs/decapod/frontier/active").unwrap(),
        Some(f3)
    );
}

#[test]
fn host_local_dir_survives_gc_fsck_push_fetch_and_never_leaks_to_remote() {
    let tmp = TempDir::new("host-local-invariant");
    let remote = tmp.path().join("origin.git");
    let local = tmp.path().join("project.decapod");
    init_bare_repo(&remote);
    init_bare_repo(&local);
    attach_origin(&local, &remote);

    let local_dir = ensure_host_local_dir(&local).unwrap();
    assert_eq!(local_dir, host_local_dir(&local));
    assert_eq!(local_dir, local.join(".local"));
    assert!(local_dir.is_dir());
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = fs::metadata(&local_dir).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o700, "<store>/.local must enforce 0700 on Unix");
    }

    let witness_canary = b"HOST_LOCAL_WITNESS_CANARY_NEVER_LEAK_273\n";
    let key_canary = b"HOST_LOCAL_KEY_CANARY_NEVER_LEAK_273\n";
    let witness_file = local_dir.join("witnesses.db");
    let nested_file = local_dir.join("custody").join("machine.secret");
    fs::create_dir_all(nested_file.parent().unwrap()).unwrap();
    fs::write(&witness_file, witness_canary).unwrap();
    fs::write(&nested_file, key_canary).unwrap();
    write_last_fetch_unix(&local, 1_750_000_000).unwrap();

    // Commit control refs locally, push to remote, run aggressive GC + full strict fsck, and fetch.
    let f1 = commit_control_ref(
        &local,
        "refs/decapod/frontier/active",
        "frontier.json",
        r#"{"rev":1}"#,
        "frontier v1",
    );
    git_in_dir(
        &local,
        &["push", "origin", "refs/decapod/*:refs/decapod/*"],
        &[],
    )
    .unwrap();

    git_in_dir(&local, &["gc", "--aggressive", "--prune=now"], &[]).unwrap();
    git_in_dir(&local, &["fsck", "--full", "--strict"], &[]).unwrap();

    // Advance remote and fetch back into local.
    let f2 = commit_control_ref(
        &remote,
        "refs/decapod/frontier/active",
        "frontier.json",
        r#"{"rev":2}"#,
        "frontier v2",
    );
    let report = sync_control_refs_staged(&local, &StagedControlSyncConfig::default()).unwrap();
    assert!(report.fetched);
    assert_eq!(
        resolve_ref_opt(&local, "refs/decapod/frontier/active").unwrap(),
        Some(f2)
    );
    assert_ne!(
        f1,
        resolve_ref_opt(&local, "refs/decapod/frontier/active")
            .unwrap()
            .unwrap()
    );

    git_in_dir(&local, &["gc", "--prune=now"], &[]).unwrap();
    git_in_dir(&local, &["fsck", "--full", "--strict"], &[]).unwrap();
    git_in_dir(&remote, &["fsck", "--full", "--strict"], &[]).unwrap();

    // 1. Host-local files survive completely untouched.
    assert_eq!(fs::read(&witness_file).unwrap(), witness_canary);
    assert_eq!(fs::read(&nested_file).unwrap(), key_canary);
    assert!(last_fetch_marker_path(&local).is_file());

    // 2. Remote has ZERO .local directory, ZERO refs referencing .local, and ZERO objects
    //    containing any host-local path or canary payload.
    assert!(!remote.join(".local").exists());
    let remote_refs =
        String::from_utf8(git_in_dir(&remote, &["for-each-ref"], &[]).unwrap()).unwrap();
    assert!(!remote_refs.contains(".local"));

    let remote_objects =
        String::from_utf8(git_in_dir(&remote, &["rev-list", "--all", "--objects"], &[]).unwrap())
            .unwrap();
    assert!(!remote_objects.contains(".local"));
    assert!(!remote_objects.contains("witnesses.db"));
    assert!(!remote_objects.contains("machine.secret"));
    for line in remote_objects.lines() {
        let Some(oid) = line.split_whitespace().next() else {
            continue;
        };
        let raw = git_in_dir(&remote, &["cat-file", "-p", oid], &[]).unwrap();
        let text = String::from_utf8_lossy(&raw);
        assert!(
            !text.contains("HOST_LOCAL_WITNESS_CANARY"),
            "host-local witness canary leaked into remote object {oid}"
        );
        assert!(
            !text.contains("HOST_LOCAL_KEY_CANARY"),
            "host-local key canary leaked into remote object {oid}"
        );
    }
}

#[test]
fn ssh_connection_reuse_diagnostic_reports_multiplexing_state() {
    let tmp = TempDir::new("ssh-diag");
    let local = tmp.path().join("store.decapod");
    init_bare_repo(&local);

    // Local filesystem remote: not SSH, no recommendation.
    git_in_dir(
        &local,
        &["remote", "add", "localrem", "/tmp/other.git"],
        &[],
    )
    .unwrap();
    let d_local = inspect_ssh_connection_reuse(&local, "localrem").unwrap();
    assert!(!d_local.uses_ssh);
    assert!(d_local.recommendation.is_none());

    // HTTPS remote: not SSH, no recommendation.
    git_in_dir(
        &local,
        &[
            "remote",
            "add",
            "httpsrem",
            "https://github.com/DecapodLabs/memoria.git",
        ],
        &[],
    )
    .unwrap();
    let d_https = inspect_ssh_connection_reuse(&local, "httpsrem").unwrap();
    assert!(!d_https.uses_ssh);
    assert!(d_https.recommendation.is_none());

    // SSH remote without core.sshCommand (and assuming GIT_SSH_COMMAND is unset in test env):
    git_in_dir(
        &local,
        &[
            "remote",
            "add",
            "sshrem",
            "git@github.com:DecapodLabs/memoria.git",
        ],
        &[],
    )
    .unwrap();
    let d_ssh_unconfigured = inspect_ssh_connection_reuse(&local, "sshrem").unwrap();
    assert!(d_ssh_unconfigured.uses_ssh);
    if std::env::var("GIT_SSH_COMMAND").is_err() {
        assert!(!d_ssh_unconfigured.control_master_configured);
        assert!(!d_ssh_unconfigured.control_persist_configured);
        assert!(d_ssh_unconfigured.recommendation.is_some());
    }

    // Configure core.sshCommand with ControlMaster + ControlPersist.
    git_in_dir(
        &local,
        &[
            "config",
            "core.sshCommand",
            "ssh -o ControlMaster=auto -o ControlPersist=60",
        ],
        &[],
    )
    .unwrap();
    let d_ssh_configured = inspect_ssh_connection_reuse(&local, "sshrem").unwrap();
    assert!(d_ssh_configured.uses_ssh);
    if std::env::var("GIT_SSH_COMMAND").is_err() {
        assert!(d_ssh_configured.control_master_configured);
        assert!(d_ssh_configured.control_persist_configured);
        assert!(d_ssh_configured.recommendation.is_none());
    }
}

#[test]
fn git_transport_unconditionally_sets_non_interactive_env_and_resists_caller_override() {
    let tmp = TempDir::new("320-env");
    let local = tmp.path().join("store.decapod");
    init_bare_repo(&local);

    let before_prompt = std::env::var("GIT_TERMINAL_PROMPT").ok();
    let before_gcm = std::env::var("GCM_INTERACTIVE").ok();

    // 1. Direct `git_in_dir` must inject GIT_TERMINAL_PROMPT=0 and GCM_INTERACTIVE=never.
    let probe_out = git_in_dir(
        &local,
        &[
            "-c",
            "alias.envprobe=!sh -c 'printf \"%s|%s\" \"${GIT_TERMINAL_PROMPT:-unset}\" \"${GCM_INTERACTIVE:-unset}\"'",
            "envprobe",
        ],
        &[],
    )
    .unwrap();
    assert_eq!(
        String::from_utf8_lossy(&probe_out),
        "0|never",
        "git_in_dir must unconditionally inject GIT_TERMINAL_PROMPT=0 and GCM_INTERACTIVE=never"
    );

    // 2. `git_in_dir_with_env` must NOT allow caller envs to re-enable interactive prompts,
    // while still passing unrelated caller env variables through intact.
    let override_out = git_in_dir_with_env(
        &local,
        &[
            "-c",
            "alias.envprobe=!sh -c 'printf \"%s|%s|%s\" \"${GIT_TERMINAL_PROMPT:-unset}\" \"${GCM_INTERACTIVE:-unset}\" \"${MEMORIA_320_EXTRA:-unset}\"'",
            "envprobe",
        ],
        &[],
        &[
            ("GIT_TERMINAL_PROMPT", "1"),
            ("GCM_INTERACTIVE", "always"),
            ("MEMORIA_320_EXTRA", "preserved"),
        ],
    )
    .unwrap();
    assert_eq!(
        String::from_utf8_lossy(&override_out),
        "0|never|preserved",
        "git_in_dir_with_env must unconditionally enforce non-interactive env over caller overrides"
    );

    // 3. `GitBatchReader::open` and `is_commit_ancestor` continue functioning cleanly.
    let c1 = commit_control_ref(&local, "refs/decapod/meta/m1", "a.txt", "hello", "c1");
    let c2 = commit_control_ref(&local, "refs/decapod/meta/m1", "a.txt", "world", "c2");
    assert!(is_commit_ancestor(&local, &c1, &c2).unwrap());
    let mut batch = GitBatchReader::open(&local).unwrap();
    assert_eq!(
        batch.read_blob(&c2, "a.txt").unwrap(),
        Some(b"world".to_vec())
    );
    drop(batch);

    // 4. Zero process-global environment mutation.
    assert_eq!(std::env::var("GIT_TERMINAL_PROMPT").ok(), before_prompt);
    assert_eq!(std::env::var("GCM_INTERACTIVE").ok(), before_gcm);
}

struct Loopback401Server {
    port: u16,
    hits: Arc<AtomicUsize>,
    stop: Arc<AtomicBool>,
    handle: Option<thread::JoinHandle<()>>,
}

impl Loopback401Server {
    fn start() -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind loopback 401 server");
        let port = listener.local_addr().unwrap().port();
        listener
            .set_nonblocking(true)
            .expect("set nonblocking on loopback listener");
        let hits = Arc::new(AtomicUsize::new(0));
        let stop = Arc::new(AtomicBool::new(false));
        let hits_bg = Arc::clone(&hits);
        let stop_bg = Arc::clone(&stop);
        let handle = thread::spawn(move || {
            let response = concat!(
                "HTTP/1.1 401 Unauthorized\r\n",
                "WWW-Authenticate: Basic realm=\"memoria-test-private-sidecar\"\r\n",
                "Content-Length: 0\r\n",
                "Connection: close\r\n",
                "\r\n",
            );
            while !stop_bg.load(Ordering::Acquire) {
                match listener.accept() {
                    Ok((mut stream, _)) => {
                        let _ = stream.set_read_timeout(Some(Duration::from_millis(200)));
                        let mut buf = [0u8; 1024];
                        let _ = stream.read(&mut buf);
                        if !stop_bg.load(Ordering::Acquire) {
                            hits_bg.fetch_add(1, Ordering::Relaxed);
                            let _ = stream.write_all(response.as_bytes());
                            let _ = stream.flush();
                        }
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                        thread::sleep(Duration::from_millis(10));
                    }
                    Err(_) => break,
                }
            }
        });
        Self {
            port,
            hits,
            stop,
            handle: Some(handle),
        }
    }

    fn url(&self) -> String {
        format!("http://127.0.0.1:{}/private-sidecar.git", self.port)
    }
}

impl Drop for Loopback401Server {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Release);
        let _ = TcpStream::connect(("127.0.0.1", self.port));
        if let Some(h) = self.handle.take() {
            let _ = h.join();
        }
    }
}

#[test]
fn git_transport_fails_fast_against_unauthenticated_http_401_basic_without_blocking() {
    let server = Loopback401Server::start();
    let remote_url = server.url();
    let tmp = TempDir::new("320-http-401");
    let local = tmp.path().join("local.decapod");
    init_bare_repo(&local);
    git_in_dir(&local, &["remote", "add", "origin", &remote_url], &[]).unwrap();
    // Isolate from host credential helpers / askpass so Git exercises terminal-prompt handling directly.
    git_in_dir(&local, &["config", "credential.helper", ""], &[]).unwrap();
    git_in_dir(&local, &["config", "core.askPass", ""], &[]).unwrap();

    // 1. `sync_control_refs_staged` fails fast with terminal prompts disabled.
    let t0 = Instant::now();
    let sync_err = sync_control_refs_staged(&local, &StagedControlSyncConfig::default())
        .expect_err("unauthenticated HTTP 401 Basic remote must fail closed");
    assert!(
        t0.elapsed() < Duration::from_secs(10),
        "sync_control_refs_staged blocked too long ({:?}): {sync_err}",
        t0.elapsed()
    );
    assert!(
        sync_err.to_ascii_lowercase().contains("terminal prompts disabled"),
        "expected Git to report 'terminal prompts disabled' via GIT_TERMINAL_PROMPT=0, got: {sync_err}"
    );

    // 2. `fetch_targeted_refs` fails fast with terminal prompts disabled.
    let t1 = Instant::now();
    let fetch_err = fetch_targeted_refs(
        &local,
        "origin",
        &["refs/heads/main:refs/remotes/origin/main"],
        false,
    )
    .expect_err("unauthenticated HTTP 401 Basic fetch must fail closed");
    assert!(
        t1.elapsed() < Duration::from_secs(10),
        "fetch_targeted_refs blocked too long ({:?}): {fetch_err}",
        t1.elapsed()
    );
    assert!(
        fetch_err.to_ascii_lowercase().contains("terminal prompts disabled"),
        "expected 'terminal prompts disabled' from fetch_targeted_refs, got: {fetch_err}"
    );

    // 3. `partial_clone_blobless` fails fast against the same unauthenticated HTTP 401 Basic server.
    let clone_dest = tmp.path().join("cloned.git");
    let t2 = Instant::now();
    let clone_err = partial_clone_blobless(&remote_url, &clone_dest, &PartialCloneOptions::default())
        .expect_err("unauthenticated HTTP 401 Basic partial clone must fail closed");
    assert!(
        t2.elapsed() < Duration::from_secs(10),
        "partial_clone_blobless blocked too long ({:?}): {clone_err}",
        t2.elapsed()
    );
    assert!(
        clone_err.to_ascii_lowercase().contains("terminal prompts disabled")
            || clone_err.to_ascii_lowercase().contains("authentication failed"),
        "expected non-interactive auth failure from partial_clone_blobless, got: {clone_err}"
    );

    assert!(
        server.hits.load(Ordering::Relaxed) >= 3,
        "expected loopback HTTP 401 Basic server to serve all 3 git_transport calls, got {}",
        server.hits.load(Ordering::Relaxed)
    );
}
