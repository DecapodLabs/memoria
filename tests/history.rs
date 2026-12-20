use memoria::*;
use std::{
    fs,
    path::PathBuf,
    process::{Command, Output},
    sync::Barrier,
    thread,
    time::SystemTime,
};

struct Empty;
impl References for Empty {
    fn source(&self, _: u32) -> bool {
        false
    }
    fn time(&self, _: u32) -> bool {
        false
    }
}
const NODE: &str = "note-data/0001";
const REF: &str = "refs/heads/main";

struct Repo(PathBuf);
impl Drop for Repo {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}
impl Repo {
    fn run(&self, args: &[&str]) -> Output {
        let mut cmd = Command::new("git");
        for (k, _) in std::env::vars_os() {
            if k.to_string_lossy().starts_with("GIT_") {
                cmd.env_remove(k);
            }
        }
        cmd.current_dir(&self.0)
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .env("GIT_CONFIG_GLOBAL", "/dev/null")
            .args([
                "-c",
                "user.name=Fixture",
                "-c",
                "user.email=test@example.invalid",
                "-c",
                "core.hooksPath=/dev/null",
            ])
            .args(args)
            .output()
            .unwrap()
    }
    fn git(&self, args: &[&str]) -> Vec<u8> {
        let out = self.run(args);
        assert!(
            out.status.success(),
            "{}",
            String::from_utf8_lossy(&out.stderr)
        );
        out.stdout
    }
    fn text(&self, args: &[&str]) -> String {
        String::from_utf8(self.git(args)).unwrap().trim().to_owned()
    }
    fn revision(&self, metadata: Metadata, parents: &[&str]) -> String {
        fs::write(
            self.0.join(NODE),
            Datagram {
                metadata,
                source: 0,
                time: 0,
                payload: "Synthetic".into(),
            }
            .encode(&Empty)
            .unwrap(),
        )
        .unwrap();
        self.git(&["add", "--", NODE]);
        let tree = self.text(&["write-tree"]);
        let mut args = vec!["commit-tree", &tree, "-m", "synthetic data"];
        for p in parents {
            args.extend(["-p", p]);
        }
        self.text(&args)
    }
    fn read(&self, rev: &str) -> Metadata {
        Datagram::decode(&self.git(&["show", &format!("{rev}:{NODE}")]), &Empty)
            .unwrap()
            .metadata
    }
}
#[test]
fn concurrent_writers_retry_against_the_actual_winner_and_clone_history() {
    let nonce = SystemTime::now()
        .duration_since(SystemTime::UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let path = std::env::temp_dir().join(format!("memoria-{}-{nonce}", std::process::id()));
    fs::create_dir(&path).unwrap();
    let repo = Repo(path);
    repo.git(&["init", "-q", "-b", "main"]);
    fs::create_dir(repo.0.join("note-data")).unwrap();
    // Synthetic sentinel, never a real Decapod workspace.
    fs::create_dir_all(repo.0.join(".decapod/managed/specs")).unwrap();
    fs::write(repo.0.join(".decapod/managed/specs/INTENT.md"), "fixture").unwrap();
    repo.git(&["add", ".decapod/managed/specs/INTENT.md"]);
    let mut base = Metadata::default();
    base.set(Priority::P1);
    let initial = repo.revision(base, &[]);
    repo.git(&["update-ref", REF, &initial]);
    let mut a = base;
    a.set(Priority::P0);
    let mut b = base;
    b.set(NodeKind::Event);
    let left = repo.revision(a, &[&initial]);
    let right = repo.revision(b, &[&initial]);
    repo.git(&["update-ref", "refs/heads/left", &left]);
    repo.git(&["update-ref", "refs/heads/right", &right]);
    let barrier = Barrier::new(2);
    let publish = |id: &str| {
        barrier.wait();
        repo.run(&["update-ref", REF, id, &initial])
            .status
            .success()
    };
    let (x, y) = thread::scope(|s| {
        let one = s.spawn(|| publish(&left));
        let two = s.spawn(|| publish(&right));
        (one.join().unwrap(), two.join().unwrap())
    });
    assert_ne!(x, y);
    let winner = repo.text(&["rev-parse", REF]);
    let other = if x { &right } else { &left };
    let merged =
        Metadata::merge(repo.read(&initial), repo.read(&winner), repo.read(other)).unwrap();
    let final_id = repo.revision(merged, &[&winner, other]);
    repo.git(&["update-ref", REF, &final_id, &winner]);
    repo.git(&["clone", "--no-local", "-q", ".", "replica"]);
    let clone = Repo(repo.0.join("replica"));
    let query = Predicate::All(vec![
        Predicate::Equal(Priority::P0.into()),
        Predicate::Equal(NodeKind::Event.into()),
    ]);
    for id in [&initial, &left, &right, &final_id] {
        assert_eq!(query.matches(clone.read(id)), id == &final_id);
        assert_eq!(
            clone.text(&["rev-parse", &format!("{id}:.decapod/managed/specs")]),
            clone.text(&["rev-parse", &format!("{initial}:.decapod/managed/specs")])
        );
    }
    assert_eq!(clone.read(&initial), base);
    assert_eq!(clone.read(&left), a);
    assert_eq!(clone.read(&right), b);
    assert_eq!(
        clone.text(&["diff", "--name-only", &initial, &final_id]),
        NODE
    );
}
