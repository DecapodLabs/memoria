use memoria_core::git_transport::{
    control::{self, ControlPolicy, Mode, Outcome, Refs},
    git_in_dir, git_in_dir_with_env,
};
use std::{
    fs,
    path::{Path, PathBuf},
    process::{Command, Stdio},
    time::Duration,
};

const READ: Mode = Mode::Read(Duration::ZERO);
const ACTIVE: &str = "refs/decapod/frontier/active";
const META: &str = "refs/decapod/meta/manifest";
const LEASE: &str = "refs/decapod/leases/example";
const GRANT: &str = "refs/decapod/policy/grants";

fn git(root: &Path, args: &[&str]) -> String {
    String::from_utf8(git_in_dir(root, args, &[]).unwrap())
        .unwrap()
        .trim()
        .to_owned()
}
fn commit(root: &Path, name: &str, parent: Option<&str>) -> String {
    let tree = git(root, &["mktree"]);
    let mut args = vec!["commit-tree", &tree, "-m", name];
    if let Some(parent) = parent {
        args.extend(["-p", parent]);
    }
    let id = git_in_dir_with_env(
        root,
        &args,
        &[],
        &[
            ("GIT_AUTHOR_NAME", "Test"),
            ("GIT_COMMITTER_NAME", "Test"),
            ("GIT_AUTHOR_EMAIL", "test@example.invalid"),
            ("GIT_COMMITTER_EMAIL", "test@example.invalid"),
        ],
    )
    .unwrap();
    String::from_utf8(id).unwrap().trim().into()
}
fn set(root: &Path, name: &str, oid: &str) {
    git(root, &["update-ref", name, oid]);
}
fn live(root: &Path) -> String {
    git(
        root,
        &[
            "for-each-ref",
            "--format=%(refname) %(objectname)",
            "refs/decapod/",
        ],
    )
}
fn init(root: &Path) {
    fs::create_dir(root).unwrap();
    git(root, &["init", "--bare", "-b", "main"]);
}
struct Store {
    base: PathBuf,
    a: PathBuf,
    b: PathBuf,
    start: String,
}
impl Drop for Store {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.base);
    }
}
impl Store {
    fn new() -> Self {
        use std::sync::atomic::{AtomicU64, Ordering};
        static NEXT: AtomicU64 = AtomicU64::new(0);
        // Only the process that created a directory may populate or remove it.
        // A previous test process may have left a directory after a crash.
        let base = loop {
            let seq = NEXT.fetch_add(1, Ordering::Relaxed);
            let name = format!("memoria-sync-{}-{seq}", std::process::id());
            let path = std::env::temp_dir().join(name);
            match fs::create_dir(&path) {
                Ok(()) => break path,
                Err(err) if err.kind() == std::io::ErrorKind::AlreadyExists => continue,
                Err(err) => panic!("cannot create test directory: {err}"),
            }
        };
        let a = base.join("a.decapod");
        let b = base.join("b.decapod");
        init(&a);
        init(&b);
        git(&a, &["remote", "add", "origin", b.to_str().unwrap()]);
        // A configured mirror must never update live refs as a fetch side effect.
        git(
            &a,
            &[
                "config",
                "remote.origin.fetch",
                "+refs/decapod/*:refs/decapod/*",
            ],
        );
        let start = commit(&a, "initial", None);
        set(&a, META, &commit(&a, "manifest", None));
        set(&a, ACTIVE, &start);
        control::mark_initial(&a).unwrap();
        Self { base, a, b, start }
    }
    fn sync(&self, mode: Mode) -> Result<Outcome, String> {
        control::synchronize(&self.a, "origin", mode, &Policy)
    }
    fn seed(&self) {
        assert_eq!(self.sync(Mode::Write), Ok(Outcome::Refreshed));
        assert_eq!(live(&self.a), live(&self.b));
    }
    fn no_staging(&self) {
        assert_eq!(
            git(&self.a, &["for-each-ref", "refs/remotes/origin/decapod"]),
            ""
        );
    }
}

struct Policy;
impl ControlPolicy for Policy {
    fn is_empty(&self, root: &Path, oid: &str) -> Result<bool, String> {
        Ok(git(root, &["show", "-s", "--format=%s", oid]) == "initial")
    }
    fn verify(&self, _: &Path, prior: &Refs, next: &Refs, _: bool) -> Result<(), String> {
        if prior["meta/manifest"] != next["meta/manifest"] {
            return Err("wrong store".into());
        }
        Ok(())
    }
}

#[test]
fn unseeded_partial_and_unconfirmed_deletion_preserve_ownership() {
    let s = Store::new();
    set(&s.a, LEASE, &s.start);
    let before = live(&s.a);
    assert_eq!(s.sync(READ), Ok(Outcome::Unseeded));
    assert!(s.sync(Mode::Write).is_err());
    git(&s.a, &["push", "origin", META]);
    assert!(s.sync(READ).is_err());
    git(&s.a, &["push", "origin", ACTIVE]);
    assert!(s.sync(READ).is_err());
    assert_eq!(live(&s.a), before);
    git(&s.a, &["push", "origin", LEASE]);
    s.sync(READ).unwrap();
    git(&s.b, &["update-ref", "-d", LEASE]);
    s.sync(READ).unwrap();
    assert_eq!(live(&s.a), live(&s.b));
    s.no_staging();
}

#[test]
fn same_tree_siblings_rewind_and_policy_regression_are_atomic() {
    let s = Store::new();
    s.seed();
    let left = commit(&s.b, "left", Some(&s.start));
    let right = commit(&s.b, "right", Some(&s.start));
    set(&s.b, ACTIVE, &left);
    set(&s.b, GRANT, &right);
    set(&s.b, LEASE, &left);
    s.sync(READ).unwrap();
    git(&s.a, &["pack-refs", "--all", "--prune"]);
    let before = live(&s.a);
    git(&s.b, &["update-ref", "-d", LEASE]);
    for bad in [&s.start, &right] {
        set(&s.b, ACTIVE, bad);
        assert!(s.sync(READ).is_err());
        assert_eq!(live(&s.a), before);
        s.no_staging();
    }
    set(&s.b, ACTIVE, &commit(&s.b, "advance", Some(&left)));
    set(&s.b, GRANT, &s.start);
    assert!(s.sync(Mode::Write).is_err());
    assert_eq!(live(&s.a), before);
    s.no_staging();
}

#[test]
fn local_advance_between_validation_and_commit_fences_entire_snapshot() {
    struct Interleaved;
    impl ControlPolicy for Interleaved {
        fn is_empty(&self, _: &Path, _: &str) -> Result<bool, String> {
            Ok(false)
        }
        fn verify(&self, root: &Path, prior: &Refs, _: &Refs, _: bool) -> Result<(), String> {
            set(
                root,
                ACTIVE,
                &commit(root, "local", Some(&prior["frontier/active"])),
            );
            Ok(())
        }
    }
    let s = Store::new();
    s.seed();
    set(&s.b, ACTIVE, &commit(&s.b, "remote", Some(&s.start)));
    set(&s.b, LEASE, &s.start);
    assert!(control::synchronize(&s.a, "origin", READ, &Interleaved)
        .unwrap_err()
        .contains("local state changed"));
    assert_eq!(git(&s.a, &["show", "-s", "--format=%s", ACTIVE]), "local");
    assert!(!live(&s.a).contains(LEASE));
    s.no_staging();
}

#[test]
fn fresh_client_preserves_host_only_data_and_writes_force_new_reads() {
    let s = Store::new();
    let local = s.a.join(".local");
    fs::create_dir(&local).unwrap();
    let note = local.join("private-note");
    fs::write(&note, "local only").unwrap();
    let oid = git(&s.a, &["hash-object", note.to_str().unwrap()]);
    s.seed();
    let cached = Mode::Read(Duration::from_secs(30));
    assert_eq!(s.sync(cached), Ok(Outcome::Reused));
    let next = commit(&s.b, "second", Some(&s.start));
    set(&s.b, ACTIVE, &next);
    assert_eq!(s.sync(Mode::Write), Ok(Outcome::Refreshed));
    assert_eq!(git(&s.a, &["rev-parse", ACTIVE]), next);
    let joined = s.base.join("joined.decapod");
    init(&joined);
    git(&joined, &["remote", "add", "origin", s.b.to_str().unwrap()]);
    git(&s.a, &["push", joined.to_str().unwrap(), META]);
    set(&joined, ACTIVE, &commit(&joined, "initial", None));
    control::mark_initial(&joined).unwrap();
    control::synchronize(&joined, "origin", READ, &Policy).unwrap();
    assert_eq!(live(&joined), live(&s.b));
    for repo in [&s.a, &s.b, &joined] {
        git(repo, &["gc", "--prune=now"]);
        git(repo, &["fsck", "--strict"]);
        assert!(git_in_dir(repo, &["cat-file", "-e", &oid], &[]).is_err());
    }
    assert_eq!(fs::read_to_string(note).unwrap(), "local only");
    assert!(!s.b.join(".local").exists());
    assert!(!joined.join(".local/private-note").exists());
    s.no_staging();
}

#[test]
fn concurrent_readers_share_one_fetch() {
    let mode = Mode::Read(Duration::from_secs(60));
    if std::env::var_os("MEMORIA_CONTROL_TEST_READER").is_some() {
        let root = std::env::current_dir().unwrap();
        assert!(
            root.ends_with("a.decapod")
                && root.starts_with(std::env::temp_dir().canonicalize().unwrap())
        );
        println!(
            "result={:?}",
            control::synchronize(&root, "origin", mode, &Policy).unwrap()
        );
        return;
    }
    let s = Store::new();
    git(&s.a, &["push", "origin", META, ACTIVE]);
    let mut children = Vec::new();
    for _ in 0..8 {
        children.push(
            Command::new(std::env::current_exe().unwrap())
                .args([
                    "--exact",
                    "concurrent_readers_share_one_fetch",
                    "--nocapture",
                ])
                .current_dir(&s.a)
                .env("MEMORIA_CONTROL_TEST_READER", "1")
                .stdout(Stdio::piped())
                .spawn()
                .unwrap(),
        );
    }
    let mut fresh = 0;
    for child in children {
        let output = child.wait_with_output().unwrap();
        assert!(output.status.success());
        let evidence = String::from_utf8(output.stdout).unwrap();
        assert!(evidence.contains("result=Reused") || evidence.contains("result=Refreshed"));
        fresh += usize::from(evidence.contains("result=Refreshed"));
    }
    assert_eq!(fresh, 1);
    s.no_staging();
}

#[test]
fn remote_switch_does_not_authorize_pruning_or_stale_read_reuse() {
    let s = Store::new();
    s.seed();
    set(&s.b, LEASE, &s.start);
    s.sync(READ).unwrap();
    let before = live(&s.a);
    let other = s.base.join("other.decapod");
    init(&other);
    git(&s.b, &["push", other.to_str().unwrap(), META, ACTIVE]);
    git(
        &s.a,
        &["remote", "set-url", "origin", other.to_str().unwrap()],
    );
    let read = Mode::Read(Duration::from_secs(60));
    assert!(s.sync(read).is_err());
    assert_eq!(live(&s.a), before);
    git(
        &s.a,
        &["remote", "set-url", "origin", s.b.to_str().unwrap()],
    );
    let new = commit(&s.a, "new lease", Some(&s.start));
    set(&s.a, LEASE, &new);
    git(&s.b, &["update-ref", "-d", LEASE]);
    assert!(s.sync(read).is_err());
    assert_eq!(git(&s.a, &["rev-parse", LEASE]), new);
    s.no_staging();
}

#[test]
fn rejected_ancestry_invalidates_a_recent_success() {
    let s = Store::new();
    s.seed();
    let left = commit(&s.b, "left", Some(&s.start));
    set(&s.b, ACTIVE, &left);
    s.sync(READ).unwrap();
    set(&s.b, ACTIVE, &s.start);
    assert!(s.sync(Mode::Write).is_err());
    assert!(s.sync(Mode::Read(Duration::from_secs(60))).is_err());
    assert_eq!(git(&s.a, &["rev-parse", ACTIVE]), left);
    s.no_staging();
}
