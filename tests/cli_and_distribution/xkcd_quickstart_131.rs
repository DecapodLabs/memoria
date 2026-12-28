//! Integration tests for DecapodLabs/memoria#131:
//! Verify the #130 xkcd quickstart end to end with a fresh offline reader and a
//! moving synthetic "latest" homepage (zero live network, zero committed images).
//!
//! Covers:
//! 1. Reader A saves synthetic comic N into an isolated template-like store,
//!    recording canonical URL, title, capture time, summary, and committed reference.
//!    Repeating the request for N does not create accidental duplicates.
//! 2. Synthetic homepage advances to comic N+1. Fresh Reader B receives only a clean
//!    offline checkout of the published store (no source network, no shared chat
//!    history) and recalls comic N with matching citations. A second save of N+1
//!    remains cleanly distinguishable from N.
//! 3. Failure and edge modes:
//!    - Bookmark without readable content (never invent a summary)
//!    - Denied write (refused remote push + public upstream safeguard)
//!    - Pending PR (feature branch / open PR invisible on default branch until merged)
//!    - Wrong repository (returns empty / abstention, never leaks comic N)
//!    - Revoked read access (fails cleanly, never discloses inaccessible or redacted notes)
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

struct Fixture {
    root: PathBuf,
    locked_paths: Vec<PathBuf>,
}

impl Fixture {
    fn new(label: &str) -> Self {
        let nonce = SystemTime::now()
            .duration_since(SystemTime::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let seq = COUNTER.fetch_add(1, Ordering::Relaxed);
        let root = std::env::temp_dir().join(format!(
            "memoria-xkcd-131-{label}-{}-{nonce}-{seq}",
            std::process::id()
        ));
        fs::create_dir(&root).unwrap();
        Self {
            root,
            locked_paths: Vec::new(),
        }
    }

    fn lock_dir_for_revoked_read(&mut self, dir: &Path) {
        let mut perms = fs::metadata(dir).unwrap().permissions();
        perms.set_mode(0o000);
        fs::set_permissions(dir, perms).unwrap();
        // Inside root Linux containers, CAP_DAC_OVERRIDE bypasses mode 000; relocate the
        // bare remote so revoked clone attempts fail closed without leaking note content.
        if fs::read_dir(dir).is_ok() {
            let revoked = dir.with_extension("revoked");
            fs::rename(dir, &revoked).unwrap();
            self.locked_paths.push(revoked);
        } else {
            self.locked_paths.push(dir.to_path_buf());
        }
    }
}

impl Drop for Fixture {
    fn drop(&mut self) {
        for p in &self.locked_paths {
            if let Ok(meta) = fs::metadata(p) {
                let mut perms = meta.permissions();
                perms.set_mode(0o755);
                let _ = fs::set_permissions(p, perms);
            }
        }
        let _ = fs::remove_dir_all(&self.root);
    }
}

#[derive(Clone, Debug)]
struct SyntheticComic {
    number: u32,
    canonical_url: &'static str,
    title: &'static str,
    captured_at: &'static str,
    readable_summary: Option<&'static str>,
}

struct SyntheticXkcdFeed {
    latest: SyntheticComic,
}

impl SyntheticXkcdFeed {
    fn new(initial: SyntheticComic) -> Self {
        Self { latest: initial }
    }

    fn fetch_latest(&self) -> SyntheticComic {
        self.latest.clone()
    }

    fn publish_next(&mut self, next: SyntheticComic) {
        self.latest = next;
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
    if !input.is_empty() {
        if let Err(err) = child.stdin.take().unwrap().write_all(input) {
            assert_eq!(err.kind(), std::io::ErrorKind::BrokenPipe);
        }
    }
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

fn cli(p: &Path, args: &[&str], input: &Value, ok: bool) -> Value {
    cli_env(p, args, input, &[], ok)
}

fn seed_template_store(root: &Path, bare_name: &str, work_name: &str) -> (PathBuf, PathBuf) {
    let bare = root.join(bare_name);
    let work = root.join(work_name);
    fs::create_dir(&bare).unwrap();
    git(&bare, &["init", "-q", "--bare", "-b", "main"]);

    fs::create_dir(&work).unwrap();
    git(&work, &["init", "-q", "-b", "main"]);
    fs::write(work.join("README.md"), "# Private Memoria Template Store\n").unwrap();
    git(&work, &["add", "README.md"]);
    git(&work, &["commit", "-qm", "initial template commit"]);
    git(&work, &["remote", "add", "origin", bare.to_str().unwrap()]);
    git(&work, &["push", "-q", "-u", "origin", "main"]);
    (bare, work)
}

fn comic_capture_request(
    base: &str,
    branch: &str,
    comic: &SyntheticComic,
    source_id: u32,
    time_id: u32,
    define_label: bool,
) -> Value {
    let payload = match comic.readable_summary {
        Some(summary) => format!(
            "xkcd #{}: {} — {}",
            comic.number, comic.title, summary
        ),
        None => format!(
            "xkcd #{}: {} — bookmark saved without readable content; summary not generated.",
            comic.number, comic.title
        ),
    };
    assert!(
        payload.len() <= 240,
        "datagram payload must stay within 240 bytes"
    );
    let confidence = if comic.readable_summary.is_some() {
        3
    } else {
        0
    };
    let mut labels = json!({});
    if define_label {
        labels = json!({"1": "xkcd"});
    }
    json!({
        "version": 2,
        "base": base,
        "branch": branch,
        "sources": { source_id.to_string(): comic.canonical_url },
        "times": { time_id.to_string(): comic.captured_at },
        "labels": labels,
        "nodes": [{
            "id": comic.number,
            "payload": payload,
            "source": source_id,
            "time": time_id,
            "metadata": {
                "importance": 2,
                "confidence": confidence,
                "durability": 3,
                "sensitivity": 1
            },
            "context": {
                "provenance": "Captured from synthetic xkcd latest feed by Reader A",
                "labels": [1],
                "edges": []
            }
        }]
    })
}

fn write_exec_script(path: &Path, body: &str) {
    fs::write(path, body).unwrap();
    let mut perms = fs::metadata(path).unwrap().permissions();
    perms.set_mode(0o755);
    fs::set_permissions(path, perms).unwrap();
}

#[test]
fn xkcd_quickstart_two_agent_handoff_moving_homepage_and_dedup() {
    let fx = Fixture::new("handoff");
    let (bare, reader_a) = seed_template_store(&fx.root, "alice-memoria.git", "reader-a");

    let comic_n = SyntheticComic {
        number: 3014,
        canonical_url: "https://xkcd.com/3014/",
        title: "Dependency Inversion",
        captured_at: "2026-12-20T18:00:00Z",
        readable_summary: Some(
            "An engineer wraps a toaster in six abstraction layers until nobody can make breakfast.",
        ),
    };
    let comic_n_plus_1 = SyntheticComic {
        number: 3015,
        canonical_url: "https://xkcd.com/3015/",
        title: "Cache Invalidation",
        captured_at: "2026-12-21T18:00:00Z",
        readable_summary: Some(
            "A team expires every cache entry except the stale banner claiming caching is fixed.",
        ),
    };

    // 1. Reader A fetches synthetic comic N from moving "latest" homepage.
    let mut feed = SyntheticXkcdFeed::new(comic_n.clone());
    let fetched_n = feed.fetch_latest();
    assert_eq!(fetched_n.number, 3014);

    // Offline SSRF check on canonical permalink (never performs network I/O).
    let url_check = cli(&reader_a, &["check-url", fetched_n.canonical_url], &Value::Null, true);
    assert_eq!(url_check["safe"], true);
    assert_eq!(url_check["fetched"], false);

    let base_a = git(&reader_a, &["rev-parse", "HEAD"]);
    let req_n = comic_capture_request(&base_a, "xkcd-3014", &fetched_n, 1, 1, true);
    let cap_n = cli(&reader_a, &["capture"], &req_n, true);
    assert_eq!(cap_n["status"], "pending");
    let pending_commit_n = cap_n["commit"].as_str().unwrap().to_string();

    // Idempotent retry of the exact same capture request returns the exact same commit
    // and does not create duplicates.
    let cap_n_retry = cli(&reader_a, &["capture"], &req_n, true);
    assert_eq!(cap_n_retry, cap_n);

    // Sync publishes comic N to `main` and pushes to the private bare remote.
    let sync_n = cli(&reader_a, &["sync"], &Value::Null, true);
    assert_eq!(sync_n["remote_verified"], true);
    let published_sha_n = git(&reader_a, &["rev-parse", "HEAD"]);
    assert_eq!(git(&bare, &["rev-parse", "refs/heads/main"]), published_sha_n);
    assert_eq!(
        cli(&reader_a, &["status", "HEAD"], &Value::Null, true)["nodes"],
        1
    );
    let dedupe_n = cli(&reader_a, &["dedupe", "HEAD"], &Value::Null, true);
    assert!(dedupe_n["exact_groups"].as_array().unwrap().is_empty());
    assert!(dedupe_n["near_pairs"].as_array().unwrap().is_empty());

    // Re-capturing comic N with the same note ID without `replaces: true` must fail
    // rather than creating an accidental duplicate.
    let dup_attempt = comic_capture_request(&published_sha_n, "xkcd-3014-dup", &fetched_n, 2, 2, false);
    let dup_err = cli(&reader_a, &["capture"], &dup_attempt, false);
    assert!(dup_err["error"].is_string());
    assert_eq!(
        cli(&reader_a, &["status", "HEAD"], &Value::Null, true)["nodes"],
        1
    );

    // 2. Switch synthetic homepage to comic N+1.
    feed.publish_next(comic_n_plus_1.clone());
    assert_eq!(feed.fetch_latest().number, 3015);

    // Give fresh Reader B ONLY a clean checkout of the published store — remove remote
    // so there is zero network and zero shared chat history.
    let reader_b = fx.root.join("reader-b");
    git(
        &fx.root,
        &[
            "clone",
            "-q",
            "--single-branch",
            "-b",
            "main",
            bare.to_str().unwrap(),
            reader_b.to_str().unwrap(),
        ],
    );
    git(&reader_b, &["remote", "remove", "origin"]);
    assert_eq!(git(&reader_b, &["rev-parse", "HEAD"]), published_sha_n);

    // Reader B answers: "Check <github-org>/memoria. What was that xkcd comic I saved about?"
    let now_ts = "1797825600";
    let ev_b = cli(
        &reader_b,
        &["evidence", "HEAD", "xkcd comic", now_ts],
        &Value::Null,
        true,
    );
    assert_eq!(ev_b["status"], "grounded");
    assert_eq!(ev_b["llm_invoked"], false);
    assert_eq!(ev_b["revision"], published_sha_n);
    let facts = ev_b["remembered_facts"].as_array().unwrap();
    assert_eq!(facts.len(), 1);
    assert_eq!(facts[0]["node_id"], 3014);
    assert!(facts[0]["payload"]
        .as_str()
        .unwrap()
        .contains("Dependency Inversion"));
    assert!(facts[0]["payload"].as_str().unwrap().contains("toaster"));
    assert!(!facts[0]["payload"]
        .as_str()
        .unwrap()
        .contains("Cache Invalidation"));

    // Lookup confirms exact citation fields: note ID, canonical URL, title, capture time.
    let lookup_b = cli(&reader_b, &["lookup", "HEAD", "xkcd", "0"], &Value::Null, true);
    assert_eq!(lookup_b["commit"], published_sha_n);
    let nodes_b = lookup_b["nodes"].as_array().unwrap();
    assert_eq!(nodes_b.len(), 1);
    assert_eq!(nodes_b[0]["id"], 3014);
    assert_eq!(nodes_b[0]["source"], "https://xkcd.com/3014/");
    assert_eq!(nodes_b[0]["time"], "2026-12-20T18:00:00Z");
    assert!(nodes_b[0]["payload"]
        .as_str()
        .unwrap()
        .contains("Dependency Inversion"));

    // Ranked offline search also returns comic N.
    let rank_b = cli(
        &reader_b,
        &["rank"],
        &json!({
            "revision": "HEAD",
            "query": "xkcd toaster abstraction",
            "mode": "local_hybrid",
            "limit": 5
        }),
        true,
    );
    assert_eq!(rank_b["hits"][0]["id"], 3014);

    // 3. Second save of comic N+1 must remain cleanly distinguishable from comic N.
    let fetched_n1 = feed.fetch_latest();
    let req_n1 = comic_capture_request(&published_sha_n, "xkcd-3015", &fetched_n1, 2, 2, false);
    let cap_n1 = cli(&reader_a, &["capture"], &req_n1, true);
    assert_ne!(cap_n1["commit"], pending_commit_n);
    let sync_n1 = cli(&reader_a, &["sync"], &Value::Null, true);
    assert_eq!(sync_n1["remote_verified"], true);
    let published_sha_n1 = git(&reader_a, &["rev-parse", "HEAD"]);
    assert_ne!(published_sha_n1, published_sha_n);

    let reader_b2 = fx.root.join("reader-b-after-n1");
    git(
        &fx.root,
        &[
            "clone",
            "-q",
            "--single-branch",
            "-b",
            "main",
            bare.to_str().unwrap(),
            reader_b2.to_str().unwrap(),
        ],
    );
    git(&reader_b2, &["remote", "remove", "origin"]);

    let lookup_both = cli(&reader_b2, &["lookup", "HEAD", "xkcd", "0"], &Value::Null, true);
    let both = lookup_both["nodes"].as_array().unwrap();
    assert_eq!(both.len(), 2);
    assert_eq!(both[0]["id"], 3014);
    assert_eq!(both[0]["source"], "https://xkcd.com/3014/");
    assert_eq!(both[0]["time"], "2026-12-20T18:00:00Z");
    assert!(both[0]["payload"]
        .as_str()
        .unwrap()
        .contains("Dependency Inversion"));
    assert_eq!(both[1]["id"], 3015);
    assert_eq!(both[1]["source"], "https://xkcd.com/3015/");
    assert_eq!(both[1]["time"], "2026-12-21T18:00:00Z");
    assert!(both[1]["payload"]
        .as_str()
        .unwrap()
        .contains("Cache Invalidation"));
    let dedupe_both = cli(&reader_b2, &["dedupe", "HEAD"], &Value::Null, true);
    assert!(dedupe_both["exact_groups"].as_array().unwrap().is_empty());
    assert!(dedupe_both["near_pairs"].as_array().unwrap().is_empty());
}

#[test]
fn xkcd_quickstart_edge_bookmark_without_readable_content_never_invents_summary() {
    let fx = Fixture::new("unreadable");
    let (_bare, work) = seed_template_store(&fx.root, "unreadable.git", "work");

    // 1. Bookmark import stages URL + link title only, without fabricating body text.
    let bm_file = work.join("xkcd-bookmarks.html");
    fs::write(
        &bm_file,
        r#"<DL><DT><A HREF="https://xkcd.com/3020/">xkcd #3020 (unreadable)</A></DL>"#,
    )
    .unwrap();
    let bm_res = cli(
        &work,
        &["import-bookmarks", bm_file.to_str().unwrap()],
        &Value::Null,
        true,
    );
    assert_eq!(bm_res["staged"], 1);
    let inbox = cli(&work, &["inbox-list"], &Value::Null, true);
    assert_eq!(inbox["count"], 1);
    assert_eq!(inbox["items"][0]["source_ref"], "https://xkcd.com/3020/");

    // 2. Capturing an unreadable comic explicitly records absence of readable content
    //    with confidence 0 — never an invented summary.
    let unreadable_comic = SyntheticComic {
        number: 3020,
        canonical_url: "https://xkcd.com/3020/",
        title: "Untitled Comic",
        captured_at: "2026-12-20T19:00:00Z",
        readable_summary: None,
    };
    let base = git(&work, &["rev-parse", "HEAD"]);
    let req = comic_capture_request(&base, "xkcd-3020", &unreadable_comic, 1, 1, true);
    cli(&work, &["capture"], &req, true);
    cli(&work, &["sync"], &Value::Null, true);

    let ev = cli(
        &work,
        &["evidence", "HEAD", "xkcd 3020", "1797825600"],
        &Value::Null,
        true,
    );
    assert_eq!(ev["status"], "grounded");
    let payload = ev["remembered_facts"][0]["payload"].as_str().unwrap();
    assert!(payload.contains("without readable content"));
    assert!(payload.contains("summary not generated"));

    // Asking about an unstored/fabricated punchline must abstain.
    let fabricated = cli(
        &work,
        &["evidence", "HEAD", "quantum bananas rocketship", "1797825600"],
        &Value::Null,
        true,
    );
    assert_eq!(fabricated["status"], "abstain");
    assert_eq!(fabricated["uncertainty"], "insufficient_evidence");
    assert!(fabricated["remembered_facts"]
        .as_array()
        .unwrap()
        .is_empty());
}

#[test]
fn xkcd_quickstart_edge_denied_write_and_public_template_refusal() {
    let fx = Fixture::new("denied-write");
    let (bare, work) = seed_template_store(&fx.root, "denied.git", "work");

    // Deny all pushes on the remote.
    write_exec_script(
        &bare.join("hooks/pre-receive"),
        "#!/bin/sh\necho 'remote: permission denied to write to repository' >&2\nexit 1\n",
    );

    let comic = SyntheticComic {
        number: 3021,
        canonical_url: "https://xkcd.com/3021/",
        title: "Read-Only Token",
        captured_at: "2026-12-20T20:00:00Z",
        readable_summary: Some("A client with a read-only token tries to push a commit."),
    };
    let base = git(&work, &["rev-parse", "HEAD"]);
    let req = comic_capture_request(&base, "xkcd-3021", &comic, 1, 1, true);
    cli(&work, &["capture"], &req, true);

    // Sync must fail or report remote_verified == false when write is denied.
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_memoria"));
    for (k, _) in std::env::vars_os() {
        let s = k.to_string_lossy();
        if s.starts_with("GIT_") || s.starts_with("MEMORIA_") {
            cmd.env_remove(k);
        }
    }
    let out = cmd
        .current_dir(&work)
        .args(["sync"])
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env("GIT_CONFIG_GLOBAL", "/dev/null")
        .output()
        .unwrap();
    if out.status.success() {
        let v: Value = serde_json::from_slice(&out.stdout).unwrap();
        assert_ne!(
            v["remote_verified"], true,
            "denied write must never report remote_verified=true"
        );
    }

    // Fresh reader cloning the remote must NOT see comic 3021.
    let fresh = fx.root.join("fresh-after-denied");
    git(
        &fx.root,
        &[
            "clone",
            "-q",
            bare.to_str().unwrap(),
            fresh.to_str().unwrap(),
        ],
    );
    assert_eq!(
        cli(&fresh, &["status", "HEAD"], &Value::Null, true)["nodes"],
        0
    );

    // Also verify public DecapodLabs/memoria upstream push is always refused.
    git(
        &work,
        &[
            "remote",
            "set-url",
            "origin",
            "https://github.com/DecapodLabs/memoria.git",
        ],
    );
    let pub_err = cli(&work, &["sync"], &Value::Null, false);
    assert!(pub_err["error"].is_string());
}

#[test]
fn xkcd_quickstart_edge_pending_pr_invisible_on_default_branch_until_merged() {
    let fx = Fixture::new("pending-pr");
    let (bare, work) = seed_template_store(&fx.root, "protected.git", "work");
    let mock_gh = fx.root.join("mock-gh");

    // Protect `refs/heads/main` on the bare remote.
    write_exec_script(
        &bare.join("hooks/pre-receive"),
        "#!/bin/sh\nwhile read old new ref; do\n  if [ \"$ref\" = \"refs/heads/main\" ]; then\n    echo 'GH006: Protected branch update failed' >&2\n    exit 1\n  fi\ndone\nexit 0\n",
    );

    let comic = SyntheticComic {
        number: 3022,
        canonical_url: "https://xkcd.com/3022/",
        title: "Pending Review",
        captured_at: "2026-12-20T21:00:00Z",
        readable_summary: Some("A pull request sits open waiting for a reviewer to click merge."),
    };
    let base = git(&work, &["rev-parse", "HEAD"]);
    let req = comic_capture_request(&base, "xkcd-3022", &comic, 1, 1, true);
    cli(&work, &["capture"], &req, true);

    // Mock gh opens PR #42 and blocks merge (`pr_awaiting_review`).
    write_exec_script(
        &mock_gh,
        r#"#!/bin/sh
if [ "$1" = "repo" ]; then echo true; exit 0; fi
if [ "$1" = "pr" ] && [ "$2" = "list" ]; then echo '[]'; exit 0; fi
if [ "$1" = "pr" ] && [ "$2" = "create" ]; then echo 'https://github.com/alice/memoria/pull/42'; exit 0; fi
if [ "$1" = "pr" ] && [ "$2" = "merge" ]; then echo 'Review required before merge' >&2; exit 1; fi
exit 0
"#,
    );
    let pending = cli_env(
        &work,
        &["sync"],
        &Value::Null,
        &[
            ("MEMORIA_GH_BIN", mock_gh.to_str().unwrap()),
            ("MEMORIA_REPO_SLUG", "alice/memoria"),
        ],
        true,
    );
    assert_eq!(pending["sync_state"], "pr_awaiting_review");
    assert_eq!(pending["remote_verified"], false);
    assert_eq!(pending["pr"]["number"], 42);

    // Fresh Reader B checking the default branch (`main`) MUST NOT see comic 3022 yet.
    let reader_before_merge = fx.root.join("reader-before-merge");
    git(
        &fx.root,
        &[
            "clone",
            "-q",
            "--single-branch",
            "-b",
            "main",
            bare.to_str().unwrap(),
            reader_before_merge.to_str().unwrap(),
        ],
    );
    assert_eq!(
        cli(&reader_before_merge, &["status", "HEAD"], &Value::Null, true)["nodes"],
        0
    );
    let ev_before = cli(
        &reader_before_merge,
        &["evidence", "HEAD", "xkcd Pending Review", "1797825600"],
        &Value::Null,
        true,
    );
    assert_eq!(ev_before["status"], "abstain");

    // Once PR #42 merges into `main`, Memoria verifies incorporation and a fresh reader sees 3022.
    let gh_merge = format!(
        r#"#!/bin/sh
if [ "$1" = "repo" ]; then echo true; exit 0; fi
if [ "$1" = "pr" ] && [ "$2" = "list" ]; then echo '[{{"number":42,"url":"https://github.com/alice/memoria/pull/42","reviewDecision":"APPROVED"}}]'; exit 0; fi
if [ "$1" = "pr" ] && [ "$2" = "merge" ]; then
  PR_REF=$(git --git-dir="{bare}" for-each-ref --count=1 --format='%(refname)' refs/heads/memoria/)
  TREE=$(git --git-dir="{bare}" rev-parse "$PR_REF^{{tree}}")
  PARENT=$(git --git-dir="{bare}" rev-parse refs/heads/main)
  SQUASH=$(GIT_AUTHOR_NAME=Bot GIT_AUTHOR_EMAIL=bot@example.invalid GIT_COMMITTER_NAME=Bot GIT_COMMITTER_EMAIL=bot@example.invalid git --git-dir="{bare}" commit-tree "$TREE" -p "$PARENT" -m "Merge PR #42")
  git --git-dir="{bare}" update-ref refs/heads/main "$SQUASH"
  exit 0
fi
exit 0
"#,
        bare = bare.display()
    );
    write_exec_script(&mock_gh, &gh_merge);
    let merged = cli_env(
        &work,
        &["sync"],
        &Value::Null,
        &[
            ("MEMORIA_GH_BIN", mock_gh.to_str().unwrap()),
            ("MEMORIA_REPO_SLUG", "alice/memoria"),
        ],
        true,
    );
    assert_eq!(merged["sync_state"], "remotely_integrated");
    assert_eq!(merged["remote_verified"], true);

    let reader_after_merge = fx.root.join("reader-after-merge");
    git(
        &fx.root,
        &[
            "clone",
            "-q",
            "--single-branch",
            "-b",
            "main",
            bare.to_str().unwrap(),
            reader_after_merge.to_str().unwrap(),
        ],
    );
    let ev_after = cli(
        &reader_after_merge,
        &["evidence", "HEAD", "xkcd Pending Review", "1797825600"],
        &Value::Null,
        true,
    );
    assert_eq!(ev_after["status"], "grounded");
    assert_eq!(ev_after["remembered_facts"][0]["node_id"], 3022);
}

#[test]
fn xkcd_quickstart_edge_wrong_repository_and_revoked_read_access() {
    let mut fx = Fixture::new("wrong-and-revoked");
    let (bare_right, work_right) = seed_template_store(&fx.root, "alice-memoria.git", "work-right");
    let (bare_wrong, _work_wrong) = seed_template_store(&fx.root, "bob-other-repo.git", "work-wrong");

    let comic = SyntheticComic {
        number: 3023,
        canonical_url: "https://xkcd.com/3023/",
        title: "Access Control",
        captured_at: "2026-12-20T22:00:00Z",
        readable_summary: Some("A badge scanner denies entry after permissions are revoked."),
    };
    let base = git(&work_right, &["rev-parse", "HEAD"]);
    let req = comic_capture_request(&base, "xkcd-3023", &comic, 1, 1, true);
    cli(&work_right, &["capture"], &req, true);
    cli(&work_right, &["sync"], &Value::Null, true);

    // 1. Wrong repository: Reader B clones bob-other-repo.git instead of alice-memoria.git.
    let reader_wrong = fx.root.join("reader-wrong");
    git(
        &fx.root,
        &[
            "clone",
            "-q",
            bare_wrong.to_str().unwrap(),
            reader_wrong.to_str().unwrap(),
        ],
    );
    assert_eq!(
        cli(&reader_wrong, &["status", "HEAD"], &Value::Null, true)["nodes"],
        0
    );
    let ev_wrong = cli(
        &reader_wrong,
        &["evidence", "HEAD", "xkcd Access Control", "1797825600"],
        &Value::Null,
        true,
    );
    assert_eq!(ev_wrong["status"], "abstain");
    assert_eq!(ev_wrong["uncertainty"], "insufficient_evidence");
    assert!(ev_wrong["remembered_facts"]
        .as_array()
        .unwrap()
        .is_empty());

    // 2. Revoked read access on remote: fresh reader cannot clone and receives zero content.
    fx.lock_dir_for_revoked_read(&bare_right);
    let reader_revoked = fx.root.join("reader-revoked");
    let clone_err = run_env(
        &fx.root,
        "git",
        &[
            "clone",
            "-q",
            bare_right.to_str().unwrap(),
            reader_revoked.to_str().unwrap(),
        ],
        &[],
        &[],
        false,
    );
    let err_str = String::from_utf8_lossy(&clone_err);
    assert!(!err_str.contains("Access Control"));
    assert!(!err_str.contains("badge scanner"));
    assert!(!reader_revoked.exists());

    // 3. Redacted note in a local store is never disclosed by lookup or evidence.
    let head_right = git(&work_right, &["rev-parse", "HEAD"]);
    let red = cli(
        &work_right,
        &["redact", &head_right, "3023", "redact-3023"],
        &Value::Null,
        true,
    );
    let red_commit = red["commit"].as_str().unwrap();
    let ev_red = cli(
        &work_right,
        &["evidence", red_commit, "xkcd Access Control", "1797825600"],
        &Value::Null,
        true,
    );
    assert_eq!(ev_red["status"], "abstain");
    assert!(ev_red["remembered_facts"]
        .as_array()
        .unwrap()
        .is_empty());
}
