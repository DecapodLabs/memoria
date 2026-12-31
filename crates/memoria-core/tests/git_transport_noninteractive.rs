//! Integration regression tests for non-interactive `memoria_core::git_transport`
//! subprocess environment enforcement (#320).
//!
//! Verifies:
//! - Every `git_transport` subprocess unconditionally injects
//!   `GIT_TERMINAL_PROMPT=0` and `GCM_INTERACTIVE=never` via per-`Command::env`
//!   (resisting caller env overrides and preserving zero process-global mutation).
//! - Unauthenticated HTTP 401 Basic remotes fail fast across
//!   `sync_control_refs_staged`, `fetch_targeted_refs`, and `partial_clone_blobless`
//!   without opening `/dev/tty` or blocking for interactive credentials.

use memoria_core::git_transport::{
    commit_files_to_writer_ref, fetch_targeted_refs, git_in_dir, git_in_dir_with_env,
    is_commit_ancestor, partial_clone_blobless, sync_control_refs_staged, GitBatchReader,
    PartialCloneOptions, StagedControlSyncConfig,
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
        let dir = std::env::temp_dir().join(format!(
            "memoria-core-320-{tag}-{}-{seq}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).expect("create temp dir");
        Self(dir)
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
    fs::create_dir_all(path).expect("mkdir bare repo");
    git_in_dir(path, &["init", "--bare"], &[]).expect("git init --bare");
    git_in_dir(path, &["config", "user.name", "Memoria Test"], &[]).unwrap();
    git_in_dir(path, &["config", "user.email", "test@memoria.local"], &[]).unwrap();
    git_in_dir(path, &["config", "commit.gpgsign", "false"], &[]).unwrap();
}

fn commit_control_ref(repo: &Path, ref_name: &str, file: &str, body: &str, msg: &str) -> String {
    commit_files_to_writer_ref(
        repo,
        ref_name,
        &[(file.to_string(), body.as_bytes().to_vec())],
        msg,
    )
    .expect("commit control ref")
}

#[test]
fn git_transport_unconditionally_sets_non_interactive_env_and_resists_caller_override() {
    let tmp = TempDir::new("env");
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
    let tmp = TempDir::new("http-401");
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
        t0.elapsed() < Duration::from_secs(15),
        "sync_control_refs_staged blocked too long ({:?}): {sync_err}",
        t0.elapsed()
    );
    assert!(
        sync_err
            .to_ascii_lowercase()
            .contains("terminal prompts disabled"),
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
        t1.elapsed() < Duration::from_secs(15),
        "fetch_targeted_refs blocked too long ({:?}): {fetch_err}",
        t1.elapsed()
    );
    assert!(
        fetch_err
            .to_ascii_lowercase()
            .contains("terminal prompts disabled"),
        "expected 'terminal prompts disabled' from fetch_targeted_refs, got: {fetch_err}"
    );

    // 3. `partial_clone_blobless` fails fast against the same unauthenticated HTTP 401 Basic server.
    let clone_dest = tmp.path().join("cloned.git");
    let t2 = Instant::now();
    let clone_err =
        partial_clone_blobless(&remote_url, &clone_dest, &PartialCloneOptions::default())
            .expect_err("unauthenticated HTTP 401 Basic partial clone must fail closed");
    assert!(
        t2.elapsed() < Duration::from_secs(15),
        "partial_clone_blobless blocked too long ({:?}): {clone_err}",
        t2.elapsed()
    );
    assert!(
        clone_err
            .to_ascii_lowercase()
            .contains("terminal prompts disabled")
            || clone_err
                .to_ascii_lowercase()
                .contains("authentication failed"),
        "expected non-interactive auth failure from partial_clone_blobless, got: {clone_err}"
    );

    assert!(
        server.hits.load(Ordering::Relaxed) >= 3,
        "expected loopback HTTP 401 Basic server to serve all 3 git_transport calls, got {}",
        server.hits.load(Ordering::Relaxed)
    );
}
