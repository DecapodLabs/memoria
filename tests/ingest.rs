//! Integration tests for #9 (universal inbox), #10 (bookmarks import),
//! #11 (email/chat import), #12 (safe URL validation), #13 (blob custody), and #14 (cataloguing).
use memoria::ingest::catalogue_hint;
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

fn cli(p: &Path, args: &[&str], ok: bool) -> Value {
    serde_json::from_slice(&run(p, env!("CARGO_BIN_EXE_memoria"), args, &[], ok)).unwrap()
}

fn temp_repo(label: &str) -> Fixture {
    let nonce = SystemTime::now()
        .duration_since(SystemTime::UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let seq = COUNTER.fetch_add(1, Ordering::Relaxed);
    let p = std::env::temp_dir().join(format!(
        "memoria-ingest-{label}-{}-{nonce}-{seq}",
        std::process::id()
    ));
    fs::create_dir(&p).unwrap();
    let fixture = Fixture(p.clone());
    git(&p, &["init", "-q", "-b", "main"]);
    fs::write(p.join("README.md"), "ingest").unwrap();
    git(&p, &["add", "."]);
    git(&p, &["commit", "-qm", "initial"]);
    fixture
}

#[test]
fn safe_url_inbox_bookmarks_messages_blobs_and_catalogue_hint() {
    let fix = temp_repo("all");
    let p = &fix.0;

    // 1. #12 Safe URL validation: accepts public https, rejects SSRF/metadata/file/creds.
    let ok_url = cli(p, &["check-url", "https://example.org/docs/guide"], true);
    assert_eq!(ok_url["safe"], true);
    assert_eq!(ok_url["fetched"], false);
    for bad in [
        "file:///etc/passwd",
        "javascript:alert(1)",
        "http://127.0.0.1:8080/admin",
        "http://169.254.169.254/latest/meta-data/",
        "http://10.0.0.5/internal",
        "https://user:pass@example.org/",
        "http://localhost/secret",
    ] {
        cli(p, &["check-url", bad], false);
    }

    // 2. #10 Netscape HTML bookmarks import + unsafe URL filtering + deduplication.
    let bm_html = p.join("bookmarks.html");
    fs::write(
        &bm_html,
        r#"<DL><DT><A HREF="https://rust-lang.org/">Rust Language</A>
           <DT><A HREF="https://rust-lang.org/">Duplicate Rust</A>
           <DT><A HREF="http://169.254.169.254/latest">Cloud Metadata</A></DL>"#,
    )
    .unwrap();
    let bm_res = cli(p, &["import-bookmarks", bm_html.to_str().unwrap()], true);
    assert_eq!(bm_res["staged"], 1);
    assert_eq!(bm_res["rejected"].as_array().unwrap().len(), 1);

    // 3. #10 Chrome JSON bookmarks import.
    let bm_json = p.join("chrome.json");
    fs::write(
        &bm_json,
        json!({"roots":{"bookmark_bar":{"children":[{"name":"Git","url":"https://git-scm.com/"}]}}})
            .to_string(),
    )
    .unwrap();
    let bm_res2 = cli(p, &["import-bookmarks", bm_json.to_str().unwrap()], true);
    assert_eq!(bm_res2["staged"], 1);

    // 4. #11 Email (mbox) and JSON chat import into universal inbox (#9).
    let mbox = p.join("thread.mbox");
    fs::write(
        &mbox,
        "From alice@example.org Mon Dec 19 10:00:00 2026\nFrom: alice@example.org\nSubject: Release Plan\n\nShip v0.1.0 on Monday.\n",
    )
    .unwrap();
    let em_res = cli(p, &["import-messages", mbox.to_str().unwrap()], true);
    assert_eq!(em_res["staged"], 1);

    let chat = p.join("chat.json");
    fs::write(
        &chat,
        json!([{"author":"bob","title":"Architecture","text":"Keep note-data canonical and derived indexes outside."}]).to_string(),
    )
    .unwrap();
    let ch_res = cli(p, &["import-messages", chat.to_str().unwrap()], true);
    assert_eq!(ch_res["staged"], 1);

    let inbox = cli(p, &["inbox-list"], true);
    assert_eq!(inbox["count"], 4);

    // 5. #13 Large artifact content-addressed blob custody outside note-data/.
    let artifact = p.join("paper.bin");
    fs::write(&artifact, vec![42u8; 4096]).unwrap();
    let put1 = cli(p, &["blob-put", artifact.to_str().unwrap()], true);
    assert_eq!(put1["bytes"], 4096);
    assert_eq!(put1["deduplicated"], false);
    let put2 = cli(p, &["blob-put", artifact.to_str().unwrap()], true);
    assert_eq!(put2["deduplicated"], true);
    let sha = put1["sha256"].as_str().unwrap();
    let ver = cli(p, &["blob-verify", sha], true);
    assert_eq!(ver["verified"], true);

    // Ensure canonical git working tree has ZERO staged/untracked changes under note-data/.
    assert!(!p.join("note-data").exists());

    // 6. #14 Deterministic cataloguing hint.
    let hint = catalogue_hint("Keep Memoria datagrams concise and grounded in provenance.");
    assert_eq!(hint["fits_single_datagram"], true);
    assert!(hint["suggested_keywords"]
        .as_array()
        .unwrap()
        .iter()
        .any(|k| k == "memoria"));
}
