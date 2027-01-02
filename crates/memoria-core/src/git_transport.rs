//! Pure-Git embeddable transport, bare-repo support, persistent `git cat-file --batch`
//! reader, `--filter=blob:none` partial clone, atomic multi-ref CAS, and disjoint
//! per-agent writer-ref synchronization with true multi-parent rollups (#181).
//!
//! Zero Decapod dependencies, zero `gh` CLI invocation, `#![forbid(unsafe_code)]`,
//! and strictly daemonless (every scoped child process is cleanly reaped on `Drop`).

pub mod control;
pub mod embedded_store;

use serde::{Deserialize, Serialize};
use std::{
    collections::BTreeMap,
    fs,
    io::{BufRead, BufReader, Read, Write},
    path::{Path, PathBuf},
    process::{Child, ChildStdin, ChildStdout, Command, Stdio},
    sync::atomic::{AtomicU64, Ordering},
    thread,
    time::{Duration, SystemTime, UNIX_EPOCH},
};

type Result<T> = std::result::Result<T, String>;

static STAGING_SEQ: AtomicU64 = AtomicU64::new(1);

pub const ZERO_OID: &str = "0000000000000000000000000000000000000000";

/// Non-interactive Git environment defaults injected unconditionally onto every
/// `git_transport` subprocess via per-`Command::env` (thread-safe, zero process-global
/// env mutation; prevents `git-remote-https` and Git Credential Manager from opening
/// `/dev/tty` and hanging indefinitely in headless CI or containers, #320).
const NON_INTERACTIVE_GIT_ENVS: [(&str, &str); 2] = [
    ("GIT_TERMINAL_PROMPT", "0"),
    ("GCM_INTERACTIVE", "never"),
];

/// Returns the configured Git executable (`MEMORIA_GIT_BIN` or `"git"`).
pub fn git_binary() -> String {
    std::env::var("MEMORIA_GIT_BIN").unwrap_or_else(|_| "git".to_string())
}

fn non_interactive_git_command() -> Command {
    let mut cmd = Command::new(git_binary());
    cmd.arg("--no-replace-objects");
    for &(k, v) in &NON_INTERACTIVE_GIT_ENVS {
        cmd.env(k, v);
    }
    cmd
}

/// Returns `true` iff `path` is a bare Git repository (`HEAD`, `objects/`, `refs/`).
pub fn is_bare_git_repository(path: &Path) -> bool {
    path.join("HEAD").is_file() && path.join("objects").is_dir() && path.join("refs").is_dir()
}

/// Returns `true` iff `path` is either a standard/linked Git worktree (`.git` dir or file)
/// OR a bare Git repository (`HEAD` + `objects/` + `refs/`).
pub fn is_git_repository(path: &Path) -> bool {
    path.join(".git").exists() || is_bare_git_repository(path)
}

/// Run a Git command explicitly scoped to `repo_root` with optional stdin bytes.
/// Uses `MEMORIA_GIT_BIN`, `--no-replace-objects`, unconditional non-interactive
/// `GIT_TERMINAL_PROMPT=0` / `GCM_INTERACTIVE=never` subprocess envs (#320), and
/// deadlock-safe concurrent threaded stdin streaming (#299).
pub fn git_in_dir(repo_root: &Path, args: &[&str], input: &[u8]) -> Result<Vec<u8>> {
    git_in_dir_with_env(repo_root, args, input, &[])
}

/// Run a Git command explicitly scoped to `repo_root` with extra environment variables.
/// Unconditionally injects `GIT_TERMINAL_PROMPT=0` and `GCM_INTERACTIVE=never` per
/// subprocess via `Command::env` so callers cannot accidentally re-enable interactive prompts (#320).
pub fn git_in_dir_with_env(
    repo_root: &Path,
    args: &[&str],
    input: &[u8],
    envs: &[(&str, &str)],
) -> Result<Vec<u8>> {
    let mut cmd = non_interactive_git_command();
    cmd.current_dir(repo_root)
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    for &(k, v) in envs {
        cmd.env(k, v);
    }
    for &(k, v) in &NON_INTERACTIVE_GIT_ENVS {
        cmd.env(k, v);
    }
    let mut child = cmd.spawn().map_err(|e| format!("spawn git failed: {e}"))?;
    let mut stdin = child.stdin.take().ok_or("missing git stdin pipe")?;
    // Always write non-empty stdin on a concurrent scoped thread while draining stdout/stderr
    // so batched commands like `git cat-file --batch` can never deadlock on OS pipe buffers (#299).
    let (sent, out) = if input.is_empty() {
        drop(stdin);
        let o = child.wait_with_output().map_err(|e| e.to_string());
        (Ok(()), o)
    } else {
        thread::scope(|scope| {
            let writer = scope.spawn(move || {
                let res = stdin.write_all(input);
                drop(stdin);
                res
            });
            let o = child.wait_with_output().map_err(|e| e.to_string());
            let s = writer
                .join()
                .map_err(|_| std::io::Error::other("git stdin writer panicked"))
                .and_then(|r| r);
            (s, o)
        })
    };
    let out = out?;
    if !out.status.success() || sent.is_err() {
        let stderr = String::from_utf8_lossy(&out.stderr).trim().to_owned();
        let stdout = String::from_utf8_lossy(&out.stdout).trim().to_owned();
        let detail = if !stderr.is_empty() { stderr } else { stdout };
        return Err(format!(
            "git {} failed: {}",
            args.first().copied().unwrap_or(""),
            detail
        ));
    }
    Ok(out.stdout)
}

/// Scoped persistent `git cat-file --batch` session eliminating per-read subprocess spawn
/// overhead (~80-160 ms -> sub-millisecond per object read).
///
/// Strictly daemonless: `Drop` closes stdin and waits for the child process to exit cleanly.
pub struct GitBatchReader {
    child: Child,
    stdin: Option<ChildStdin>,
    stdout: BufReader<ChildStdout>,
    reads: u64,
    bytes_read: u64,
}

impl GitBatchReader {
    /// Open a scoped `git cat-file --batch` reader against a bare or worktree repository.
    pub fn open(repo_root: &Path) -> Result<Self> {
        if !is_git_repository(repo_root) {
            return Err(format!(
                "{} is neither a Git worktree nor a bare Git repository",
                repo_root.display()
            ));
        }
        let mut child = non_interactive_git_command()
            .current_dir(repo_root)
            .args(["cat-file", "--batch"])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .map_err(|e| format!("spawn git cat-file --batch failed: {e}"))?;
        let stdin = child.stdin.take().ok_or("missing batch stdin")?;
        let stdout = child.stdout.take().ok_or("missing batch stdout")?;
        Ok(Self {
            child,
            stdin: Some(stdin),
            stdout: BufReader::with_capacity(64 * 1024, stdout),
            reads: 0,
            bytes_read: 0,
        })
    }

    /// Read any Git object by spec (`<oid>`, `<rev>:<path>`, `<ref>`, etc.).
    /// Returns `Ok(None)` if the object is missing.
    pub fn read_object(&mut self, spec: &str) -> Result<Option<(String, String, Vec<u8>)>> {
        if spec.contains('\n') || spec.contains('\r') {
            return Err("invalid newline in git object spec".into());
        }
        let stdin = self.stdin.as_mut().ok_or("GitBatchReader already closed")?;
        writeln!(stdin, "{spec}").map_err(|e| format!("batch write failed: {e}"))?;
        stdin
            .flush()
            .map_err(|e| format!("batch flush failed: {e}"))?;

        let mut header = String::new();
        let n = self
            .stdout
            .read_line(&mut header)
            .map_err(|e| format!("batch read header failed: {e}"))?;
        if n == 0 {
            return Err("unexpected EOF from git cat-file --batch".into());
        }
        let trimmed = header.trim_end_matches(['\r', '\n']);
        if trimmed.ends_with(" missing") || trimmed.ends_with(" ambiguous") {
            self.reads += 1;
            return Ok(None);
        }
        let parts: Vec<&str> = trimmed.split_whitespace().collect();
        if parts.len() != 3 {
            return Err(format!("malformed cat-file --batch header: {trimmed}"));
        }
        let oid = parts[0].to_owned();
        let kind = parts[1].to_owned();
        let size: usize = parts[2]
            .parse()
            .map_err(|_| format!("invalid object size in header: {trimmed}"))?;
        let mut buf = vec![0u8; size];
        self.stdout
            .read_exact(&mut buf)
            .map_err(|e| format!("batch read body failed: {e}"))?;
        let mut lf = [0u8; 1];
        self.stdout
            .read_exact(&mut lf)
            .map_err(|e| format!("batch read trailing newline failed: {e}"))?;
        self.reads += 1;
        self.bytes_read += size as u64;
        Ok(Some((oid, kind, buf)))
    }

    /// Read a blob at `rev:path`, returning `Ok(None)` if absent or non-blob.
    pub fn read_blob(&mut self, rev: &str, path: &str) -> Result<Option<Vec<u8>>> {
        let spec = format!("{rev}:{path}");
        match self.read_object(&spec)? {
            Some((_, kind, bytes)) if kind == "blob" => Ok(Some(bytes)),
            _ => Ok(None),
        }
    }

    pub fn reads(&self) -> u64 {
        self.reads
    }

    pub fn bytes_read(&self) -> u64 {
        self.bytes_read
    }
}

impl Drop for GitBatchReader {
    fn drop(&mut self) {
        self.stdin.take();
        let _ = self.child.wait();
    }
}

/// Options for `--filter=blob:none` partial cloning (#181).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PartialCloneOptions {
    pub bare: bool,
    pub no_checkout: bool,
    pub single_branch: Option<String>,
}

impl Default for PartialCloneOptions {
    fn default() -> Self {
        Self {
            bare: true,
            no_checkout: true,
            single_branch: None,
        }
    }
}

/// Perform a blobless partial clone (`--filter=blob:none`) so large Glacier repos
/// download only commits/trees up front and lazily fetch needed archive/ledger blobs.
pub fn partial_clone_blobless(
    remote_url: &str,
    dest: &Path,
    opts: &PartialCloneOptions,
) -> Result<PathBuf> {
    if let Some(parent) = dest.parent() {
        std::fs::create_dir_all(parent).map_err(|e| format!("mkdir {}: {e}", parent.display()))?;
    }
    let mut args: Vec<&str> = vec!["clone", "--filter=blob:none"];
    if opts.bare {
        args.push("--bare");
    } else if opts.no_checkout {
        args.push("--no-checkout");
    }
    if let Some(ref br) = opts.single_branch {
        args.push("--single-branch");
        args.push("--branch");
        args.push(br.as_str());
    }
    args.push(remote_url);
    let dest_str = dest
        .to_str()
        .ok_or("destination path contains non-UTF-8 characters")?;
    args.push(dest_str);

    let out = non_interactive_git_command()
        .args(&args)
        .stdin(Stdio::null())
        .output()
        .map_err(|e| format!("git clone --filter=blob:none failed: {e}"))?;
    if !out.status.success() {
        return Err(format!(
            "partial clone failed: {}",
            String::from_utf8_lossy(&out.stderr).trim()
        ));
    }
    Ok(dest.to_path_buf())
}

/// Fetch only explicit refspecs (e.g. `refs/decapod/frontier/*:refs/decapod/frontier/*`)
/// optionally with `--filter=blob:none` so agents avoid downloading unrelated refs/history.
pub fn fetch_targeted_refs(
    repo_root: &Path,
    remote: &str,
    refspecs: &[&str],
    filter_blobless: bool,
) -> Result<()> {
    if refspecs.is_empty() {
        return Err("fetch_targeted_refs requires at least one refspec".into());
    }
    let mut args: Vec<&str> = vec![
        "fetch",
        "--refmap=",
        "--no-tags",
        "--no-write-fetch-head",
        "--no-auto-maintenance",
        "--no-recurse-submodules",
    ];
    if filter_blobless {
        args.push("--filter=blob:none");
    }
    args.push(remote);
    args.extend_from_slice(refspecs);
    git_in_dir(repo_root, &args, &[])?;
    Ok(())
}

/// Single operation within an atomic multi-ref CAS transaction (#181).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum RefCasOp {
    /// Atomically update `ref_name` to `new_oid` iff current OID matches `expected_old_oid`
    /// (`None` requires that `ref_name` does NOT exist yet).
    Update {
        ref_name: String,
        new_oid: String,
        expected_old_oid: Option<String>,
    },
    /// Atomically delete `ref_name` iff current OID matches `expected_old_oid`.
    Delete {
        ref_name: String,
        expected_old_oid: String,
    },
}

fn validate_ref_name(ref_name: &str) -> Result<()> {
    if !ref_name.starts_with("refs/")
        || ref_name.contains("..")
        || ref_name.contains("//")
        || ref_name.ends_with('/')
        || ref_name.ends_with(".lock")
        || ref_name.bytes().any(|b| {
            b <= 0x20
                || b == 0x7f
                || b == b'~'
                || b == b'^'
                || b == b':'
                || b == b'?'
                || b == b'*'
                || b == b'['
                || b == b'\\'
        })
    {
        return Err(format!("invalid ref name '{ref_name}'"));
    }
    Ok(())
}

fn validate_oid(oid: &str) -> Result<()> {
    if !matches!(oid.len(), 40 | 64) || !oid.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(format!("invalid git object id '{oid}'"));
    }
    Ok(())
}

/// Resolve a ref to its current OID, or `Ok(None)` if it does not exist.
pub fn resolve_ref_opt(repo_root: &Path, ref_name: &str) -> Result<Option<String>> {
    validate_ref_name(ref_name)?;
    match git_in_dir(
        repo_root,
        &["rev-parse", "--verify", "--quiet", ref_name],
        &[],
    ) {
        Ok(out) => {
            let s = String::from_utf8_lossy(&out).trim().to_owned();
            if s.is_empty() {
                Ok(None)
            } else {
                Ok(Some(s))
            }
        }
        Err(_) => Ok(None),
    }
}

/// Execute an all-or-nothing local multi-ref CAS transaction via `git update-ref --stdin`
/// using explicit `start` / `prepare` / `commit` transaction framing.
pub fn atomic_update_refs_local(repo_root: &Path, ops: &[RefCasOp]) -> Result<()> {
    if ops.is_empty() {
        return Ok(());
    }
    let mut script = String::from("start\n");
    for op in ops {
        match op {
            RefCasOp::Update {
                ref_name,
                new_oid,
                expected_old_oid,
            } => {
                validate_ref_name(ref_name)?;
                validate_oid(new_oid)?;
                if let Some(old) = expected_old_oid {
                    validate_oid(old)?;
                    script.push_str(&format!("update {ref_name} {new_oid} {old}\n"));
                } else {
                    // Let Git enforce absence using the repository's object format.
                    script.push_str(&format!("create {ref_name} {new_oid}\n"));
                }
            }
            RefCasOp::Delete {
                ref_name,
                expected_old_oid,
            } => {
                validate_ref_name(ref_name)?;
                validate_oid(expected_old_oid)?;
                script.push_str(&format!("delete {ref_name} {expected_old_oid}\n"));
            }
        }
    }
    script.push_str("prepare\ncommit\n");
    git_in_dir(
        repo_root,
        &["update-ref", "--no-deref", "--stdin"],
        script.as_bytes(),
    )
    .map_err(|e| format!("cas failed: local multi-ref transaction rejected ({e})"))?;
    Ok(())
}

/// Execute an all-or-nothing remote multi-ref CAS push via `git push --atomic --force-with-lease`.
///
/// Guarantees exact single-winner semantics when concurrent agents race for the same
/// lease ref (`refs/decapod/leases/<task-id>`) and/or shared resource ref
/// (`refs/decapod/resources/<hash>`): either ALL ref transitions succeed atomically
/// on the remote or ZERO transitions take effect.
pub fn atomic_push_refs_cas(repo_root: &Path, remote: &str, ops: &[RefCasOp]) -> Result<()> {
    if ops.is_empty() {
        return Ok(());
    }
    let mut owned_args: Vec<String> = vec!["push".into(), "--atomic".into()];
    let mut refspecs: Vec<String> = Vec::with_capacity(ops.len());
    for op in ops {
        match op {
            RefCasOp::Update {
                ref_name,
                new_oid,
                expected_old_oid,
            } => {
                validate_ref_name(ref_name)?;
                validate_oid(new_oid)?;
                match expected_old_oid {
                    Some(old) => {
                        validate_oid(old)?;
                        owned_args.push(format!("--force-with-lease={ref_name}:{old}"));
                    }
                    None => {
                        // Empty expected value in `--force-with-lease=<ref>:` asserts ref does not exist!
                        owned_args.push(format!("--force-with-lease={ref_name}:"));
                    }
                }
                refspecs.push(format!("{new_oid}:{ref_name}"));
            }
            RefCasOp::Delete {
                ref_name,
                expected_old_oid,
            } => {
                validate_ref_name(ref_name)?;
                validate_oid(expected_old_oid)?;
                owned_args.push(format!("--force-with-lease={ref_name}:{expected_old_oid}"));
                refspecs.push(format!(":{ref_name}"));
            }
        }
    }
    owned_args.push(remote.to_owned());
    owned_args.extend(refspecs);
    let arg_refs: Vec<&str> = owned_args.iter().map(String::as_str).collect();
    git_in_dir(repo_root, &arg_refs, &[])
        .map_err(|e| format!("cas failed: remote atomic push rejected ({e})"))?;
    Ok(())
}

/// Sanitize and construct a disjoint per-agent writer ref (e.g. `refs/decapod/writers/<writer>`).
pub fn writer_ref_name(prefix: &str, writer_id: &str) -> Result<String> {
    let prefix = prefix.trim_end_matches('/');
    if !prefix.starts_with("refs/") {
        return Err(format!(
            "writer ref prefix must start with 'refs/': {prefix}"
        ));
    }
    if writer_id.is_empty()
        || writer_id.len() > 96
        || !writer_id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
        || writer_id.starts_with('.')
        || writer_id.contains("..")
    {
        return Err(format!("invalid writer_id '{writer_id}'"));
    }
    let full = format!("{prefix}/{writer_id}");
    validate_ref_name(&full)?;
    Ok(full)
}

pub(crate) fn committer_ident_in(repo_root: &Path) -> Result<String> {
    if let Ok(raw) = git_in_dir(repo_root, &["var", "GIT_COMMITTER_IDENT"], &[]) {
        let s = String::from_utf8_lossy(&raw).trim().to_owned();
        if !s.is_empty() {
            return Ok(s);
        }
    }
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    Ok(format!("Memoria Writer <memoria@local> {now} +0000"))
}

/// Commit a batch of `(repo_relative_path, bytes)` onto a disjoint per-agent writer ref
/// via `git fast-import` + atomic local CAS (`git update-ref --stdin`).
///
/// Works seamlessly on both bare repositories and normal/linked worktrees, never touching
/// `HEAD`, `refs/heads/main`, or any other agent's writer ref.
pub fn commit_files_to_writer_ref(
    repo_root: &Path,
    writer_ref: &str,
    files: &[(String, Vec<u8>)],
    message: &str,
) -> Result<String> {
    validate_ref_name(writer_ref)?;
    if files.is_empty() {
        return Err("commit_files_to_writer_ref requires at least one file".into());
    }
    let parent_oid = resolve_ref_opt(repo_root, writer_ref)?;
    let ident = committer_ident_in(repo_root)?;
    let seq = STAGING_SEQ.fetch_add(1, Ordering::Relaxed);
    let staging_ref = format!(
        "refs/memoria-staging/w-{}-{seq}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0)
    );

    let mut stream = Vec::with_capacity(
        files
            .iter()
            .map(|(p, b)| p.len() + b.len() + 64)
            .sum::<usize>()
            + 256,
    );
    let _ = write!(
        stream,
        "commit {staging_ref}\nmark :1\ncommitter {ident}\ndata {}\n{message}\n",
        message.len()
    );
    if let Some(ref p) = parent_oid {
        let _ = writeln!(stream, "from {p}");
    }
    for (rel, bytes) in files {
        let clean = rel.trim_start_matches('/');
        if clean.is_empty() || clean.contains("..") {
            return Err(format!("unsafe path in writer commit: '{rel}'"));
        }
        let _ = write!(stream, "M 100644 inline {clean}\ndata {}\n", bytes.len());
        stream.extend_from_slice(bytes);
        stream.push(b'\n');
    }
    stream.extend_from_slice(b"get-mark :1\ndone\n");

    let out = git_in_dir(
        repo_root,
        &[
            "-c",
            "pack.compression=1",
            "-c",
            "core.compression=1",
            "fast-import",
            "--quiet",
            "--done",
        ],
        &stream,
    )?;
    let commit_oid = String::from_utf8_lossy(&out).trim().to_owned();
    validate_oid(&commit_oid)?;

    let cas_res = atomic_update_refs_local(
        repo_root,
        &[RefCasOp::Update {
            ref_name: writer_ref.to_owned(),
            new_oid: commit_oid.clone(),
            expected_old_oid: parent_oid,
        }],
    );
    let _ = git_in_dir(repo_root, &["update-ref", "-d", &staging_ref], &[]);
    cas_res?;
    Ok(commit_oid)
}

/// Push a single disjoint writer ref with bounded deterministic-jitter retry backoff.
/// Because each agent pushes to its own disjoint ref, concurrent writers experience zero
/// cross-agent ref-lock contention.
pub fn push_writer_ref_with_retry(
    repo_root: &Path,
    remote: &str,
    writer_ref: &str,
    max_attempts: usize,
) -> Result<usize> {
    validate_ref_name(writer_ref)?;
    let attempts = max_attempts.max(1);
    let refspec = format!("{writer_ref}:{writer_ref}");
    let mut last_err = String::new();
    for attempt in 1..=attempts {
        match git_in_dir(repo_root, &["push", remote, &refspec], &[]) {
            Ok(_) => return Ok(attempt),
            Err(e) => {
                last_err = e;
                if attempt < attempts {
                    // Deterministic bounded backoff with pid/attempt jitter (10-160 ms).
                    let jitter_ms =
                        ((std::process::id() as u64).wrapping_mul(31) + (attempt as u64) * 17) % 25;
                    let delay_ms = (10u64 << (attempt - 1).min(4)) + jitter_ms;
                    thread::sleep(Duration::from_millis(delay_ms));
                }
            }
        }
    }
    Err(format!(
        "push_writer_ref_with_retry failed after {attempts} attempts: {last_err}"
    ))
}

/// Create a **true multi-parent Git merge commit** rolling up one or more writer tips onto
/// `target_ref` (preserving complete causal commit ancestry instead of flattening history),
/// and advance `target_ref` atomically via local CAS (`expected_old_oid = base_oid`).
pub fn rollup_writer_refs_two_parent(
    repo_root: &Path,
    target_ref: &str,
    base_oid: Option<&str>,
    writer_tips: &[&str],
    merged_tree_oid: &str,
    message: &str,
) -> Result<String> {
    validate_ref_name(target_ref)?;
    validate_oid(merged_tree_oid)?;
    if writer_tips.is_empty() {
        return Err("rollup requires at least one writer tip".into());
    }
    let mut args: Vec<String> = vec!["commit-tree".into(), merged_tree_oid.to_owned()];
    if let Some(base) = base_oid {
        validate_oid(base)?;
        args.push("-p".into());
        args.push(base.to_owned());
    }
    for &tip in writer_tips {
        validate_oid(tip)?;
        if Some(tip) != base_oid {
            args.push("-p".into());
            args.push(tip.to_owned());
        }
    }
    args.push("-m".into());
    args.push(message.to_owned());
    let arg_refs: Vec<&str> = args.iter().map(String::as_str).collect();
    let out = if git_in_dir(repo_root, &["var", "GIT_COMMITTER_IDENT"], &[]).is_ok() {
        git_in_dir(repo_root, &arg_refs, &[])?
    } else {
        git_in_dir_with_env(
            repo_root,
            &arg_refs,
            &[],
            &[
                ("GIT_AUTHOR_NAME", "Memoria Writer"),
                ("GIT_AUTHOR_EMAIL", "memoria@local"),
                ("GIT_COMMITTER_NAME", "Memoria Writer"),
                ("GIT_COMMITTER_EMAIL", "memoria@local"),
            ],
        )?
    };
    let merge_oid = String::from_utf8_lossy(&out).trim().to_owned();
    validate_oid(&merge_oid)?;

    atomic_update_refs_local(
        repo_root,
        &[RefCasOp::Update {
            ref_name: target_ref.to_owned(),
            new_oid: merge_oid.clone(),
            expected_old_oid: base_oid.map(str::to_owned),
        }],
    )?;
    Ok(merge_oid)
}

// ============================================================================
// Host-Local State Convention (`<store>/.local/`) & Safe Staged Control Sync (#273)
// ============================================================================

/// Directory name inside a bare Memoria store reserved strictly for host-local state
/// (`<store>/.local/`).
///
/// Bare-store invariant:
/// - `<store>/.local/` is strictly host-local (debounce markers such as `last_fetch`,
///   machine-local custody/witness databases, ephemeral caches, local locks).
/// - It is NEVER packed, pushed, fetched, or pruned by `memoria-core` Git transport,
///   `git gc`, or `git fsck`.
/// - Enables consumers (e.g. Decapod sidecars `<project>.decapod/.local/` and personal
///   bare stores `<store>/.local/`) to keep machine-local state cleanly co-located
///   with the bare store without leaking host bytes to any remote repository.
pub const HOST_LOCAL_DIR_NAME: &str = ".local";

/// Cross-process fetch-debounce timestamp marker filename under `<store>/.local/`.
pub const LAST_FETCH_MARKER_FILE: &str = "last_fetch";

/// Return the canonical host-local state directory (`<repo_root>/.local`) for a bare
/// Memoria store.
///
/// Bare-store invariant: `<store>/.local/` is strictly host-local and is NEVER packed,
/// pushed, fetched, or pruned by Git transport, `git gc`, or `git fsck`.
pub fn host_local_dir(repo_root: &Path) -> PathBuf {
    repo_root.join(HOST_LOCAL_DIR_NAME)
}

/// Ensure `<repo_root>/.local` exists with owner-only permissions (`0700` on Unix)
/// and return its path.
///
/// Bare-store invariant: `<store>/.local/` is strictly host-local and is NEVER packed,
/// pushed, fetched, or pruned by Git transport, `git gc`, or `git fsck`.
pub fn ensure_host_local_dir(repo_root: &Path) -> Result<PathBuf> {
    let dir = host_local_dir(repo_root);
    fs::create_dir_all(&dir)
        .map_err(|e| format!("failed to create host-local dir {}: {e}", dir.display()))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let perms = fs::Permissions::from_mode(0o700);
        fs::set_permissions(&dir, perms).map_err(|e| {
            format!(
                "failed to set 0700 permissions on host-local dir {}: {e}",
                dir.display()
            )
        })?;
    }
    Ok(dir)
}

/// Return `<repo_root>/.local/last_fetch`, the cross-process read-fetch debounce marker.
pub fn last_fetch_marker_path(repo_root: &Path) -> PathBuf {
    host_local_dir(repo_root).join(LAST_FETCH_MARKER_FILE)
}

/// Read the last successful fetch Unix timestamp (seconds) from `<repo_root>/.local/last_fetch`.
/// Returns `None` if absent or unreadable/unparseable (fail-open for freshness).
pub fn read_last_fetch_unix(repo_root: &Path) -> Option<u64> {
    let raw = fs::read_to_string(last_fetch_marker_path(repo_root)).ok()?;
    raw.trim().parse::<u64>().ok()
}

/// Atomically persist the last successful fetch Unix timestamp (seconds) to
/// `<repo_root>/.local/last_fetch` via temp-file + rename so concurrent processes
/// never observe truncated reads.
pub fn write_last_fetch_unix(repo_root: &Path, unix_secs: u64) -> Result<PathBuf> {
    let local_dir = ensure_host_local_dir(repo_root)?;
    let target = local_dir.join(LAST_FETCH_MARKER_FILE);
    let seq = STAGING_SEQ.fetch_add(1, Ordering::Relaxed);
    let tmp = local_dir.join(format!(".last_fetch.{}.{seq}.tmp", std::process::id()));
    let body = format!("{unix_secs}\n");
    fs::write(&tmp, body.as_bytes()).map_err(|e| {
        format!(
            "failed to write temp last_fetch marker {}: {e}",
            tmp.display()
        )
    })?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(&tmp, fs::Permissions::from_mode(0o600));
    }
    fs::rename(&tmp, &target).map_err(|e| {
        let _ = fs::remove_file(&tmp);
        format!(
            "failed to atomically update last_fetch marker {}: {e}",
            target.display()
        )
    })?;
    Ok(target)
}

fn now_unix_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// Returns `true` iff `url` refers to a network Git remote (`https://`, `http://`,
/// `ssh://`, `git://`, `ftp://`, `ftps://`, or SCP-like `[user@]host:path`), and `false`
/// for local filesystem paths or `file://` URLs.
pub fn is_network_remote_url(url: &str) -> bool {
    let trimmed = url.trim();
    if trimmed.is_empty() {
        return false;
    }
    if let Some(idx) = trimmed.find("://") {
        let scheme = trimmed[..idx].to_ascii_lowercase();
        return matches!(
            scheme.as_str(),
            "http" | "https" | "ssh" | "git" | "ftp" | "ftps"
        );
    }
    if trimmed.starts_with('/')
        || trimmed.starts_with("./")
        || trimmed.starts_with("../")
        || trimmed.starts_with('~')
        || trimmed.starts_with('\\')
    {
        return false;
    }
    if let Some(colon) = trimmed.find(':') {
        let host_part = &trimmed[..colon];
        let path_part = &trimmed[colon + 1..];
        let is_windows_drive =
            host_part.len() == 1 && host_part.as_bytes()[0].is_ascii_alphabetic();
        if !host_part.is_empty()
            && !path_part.is_empty()
            && !is_windows_drive
            && !host_part
                .bytes()
                .any(|b| b == b'/' || b == b'\\' || b.is_ascii_whitespace())
        {
            return true;
        }
    }
    false
}

fn validate_remote_name(remote: &str) -> Result<()> {
    if remote.is_empty()
        || remote.starts_with('-')
        || remote.contains("..")
        || remote.contains('/')
        || remote.contains('\\')
        || remote
            .bytes()
            .any(|b| b <= 0x20 || b == 0x7f || b == b':' || b == b'*' || b == b'?')
    {
        return Err(format!("invalid git remote name '{remote}'"));
    }
    Ok(())
}

fn normalize_control_namespace(namespace: &str) -> Result<String> {
    let trimmed = namespace
        .trim()
        .strip_prefix("refs/")
        .unwrap_or(namespace.trim())
        .trim_matches('/');
    if trimmed.is_empty() {
        return Err("control ref namespace must not be empty".into());
    }
    let probe = format!("refs/{trimmed}/probe");
    validate_ref_name(&probe)?;
    Ok(trimmed.to_owned())
}

/// Resolve the configured URL of `remote`, or `Ok(None)` if the remote is not configured.
pub fn remote_url_opt(repo_root: &Path, remote: &str) -> Result<Option<String>> {
    validate_remote_name(remote)?;
    match git_in_dir(repo_root, &["remote", "get-url", "--", remote], &[]) {
        Ok(out) => {
            let s = String::from_utf8_lossy(&out).trim().to_owned();
            if s.is_empty() {
                Ok(None)
            } else {
                Ok(Some(s))
            }
        }
        Err(_) => Ok(None),
    }
}

/// Return `true` iff `ancestor_oid` is an ancestor of (or identical to) `descendant_oid`
/// using `git merge-base --is-ancestor`.
///
/// Returns `Ok(false)` when both are valid commits and `ancestor_oid` is NOT an ancestor
/// of `descendant_oid`, and `Err(...)` if either OID is missing, malformed, or not a commit.
pub fn is_commit_ancestor(
    repo_root: &Path,
    ancestor_oid: &str,
    descendant_oid: &str,
) -> Result<bool> {
    validate_oid(ancestor_oid)?;
    validate_oid(descendant_oid)?;
    let out = non_interactive_git_command()
        .current_dir(repo_root)
        .args(["merge-base", "--is-ancestor", ancestor_oid, descendant_oid])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .output()
        .map_err(|e| format!("spawn git merge-base failed: {e}"))?;
    match out.status.code() {
        Some(0) => Ok(true),
        Some(1) => Ok(false),
        other => {
            let stderr = String::from_utf8_lossy(&out.stderr).trim().to_owned();
            let stdout = String::from_utf8_lossy(&out.stdout).trim().to_owned();
            let detail = if !stderr.is_empty() { stderr } else { stdout };
            Err(format!(
                "git merge-base --is-ancestor exited with {:?}: {}",
                other, detail
            ))
        }
    }
}

/// Evaluate whether a read-path fetch should be skipped based on `<store>/.local/last_fetch`,
/// `sync_interval_secs`, `force`, and remote locality.
///
/// Debouncing is always bypassed when `force == true`, when `sync_interval_secs == 0`,
/// or for local filesystem remotes unless `debounce_local_remotes == true`.
pub fn should_skip_debounced_fetch(
    repo_root: &Path,
    remote_url: Option<&str>,
    sync_interval_secs: u64,
    force: bool,
    debounce_local_remotes: bool,
) -> bool {
    should_skip_debounced_fetch_at(
        repo_root,
        remote_url,
        sync_interval_secs,
        force,
        debounce_local_remotes,
        now_unix_secs(),
    )
}

/// Deterministic clock-injected variant of [`should_skip_debounced_fetch`].
pub fn should_skip_debounced_fetch_at(
    repo_root: &Path,
    remote_url: Option<&str>,
    sync_interval_secs: u64,
    force: bool,
    debounce_local_remotes: bool,
    now_unix: u64,
) -> bool {
    if force || sync_interval_secs == 0 {
        return false;
    }
    let is_network = remote_url.map(is_network_remote_url).unwrap_or(false);
    if !is_network && !debounce_local_remotes {
        return false;
    }
    let Some(last_ts) = read_last_fetch_unix(repo_root) else {
        return false;
    };
    if now_unix < last_ts {
        return false;
    }
    now_unix.saturating_sub(last_ts) < sync_interval_secs
}

/// Read-only diagnostic summary of SSH connection reuse (`ControlMaster` / `ControlPersist`)
/// for multi-machine GitHub sidecar remotes (#273).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SshMultiplexDiagnostic {
    pub remote: String,
    pub remote_url: Option<String>,
    pub uses_ssh: bool,
    pub control_master_configured: bool,
    pub control_persist_configured: bool,
    pub git_ssh_command: Option<String>,
    pub recommendation: Option<String>,
}

/// Inspect whether an SSH remote has `ControlMaster` and `ControlPersist` configured via
/// `GIT_SSH_COMMAND` or `core.sshCommand`. Strictly read-only and daemonless.
pub fn inspect_ssh_connection_reuse(
    repo_root: &Path,
    remote: &str,
) -> Result<SshMultiplexDiagnostic> {
    let remote_url = remote_url_opt(repo_root, remote)?;
    let uses_ssh = remote_url.as_deref().is_some_and(|url| {
        let trimmed = url.trim();
        let lower = trimmed.to_ascii_lowercase();
        lower.starts_with("ssh://") || (is_network_remote_url(trimmed) && !trimmed.contains("://"))
    });
    let git_ssh_command = std::env::var("GIT_SSH_COMMAND")
        .ok()
        .map(|s| s.trim().to_owned())
        .filter(|s| !s.is_empty())
        .or_else(|| {
            git_in_dir(repo_root, &["config", "--get", "core.sshCommand"], &[])
                .ok()
                .map(|b| String::from_utf8_lossy(&b).trim().to_owned())
                .filter(|s| !s.is_empty())
        });
    let lower_cmd = git_ssh_command
        .as_deref()
        .map(str::to_ascii_lowercase)
        .unwrap_or_default();
    let control_master_configured = lower_cmd.contains("controlmaster")
        && !lower_cmd.contains("controlmaster=no")
        && !lower_cmd.contains("controlmaster no");
    let control_persist_configured = lower_cmd.contains("controlpersist")
        && !lower_cmd.contains("controlpersist=no")
        && !lower_cmd.contains("controlpersist no");
    let recommendation = if uses_ssh && !(control_master_configured && control_persist_configured) {
        Some(
            "Configure SSH multiplexing (e.g. `GIT_SSH_COMMAND='ssh -o ControlMaster=auto -o ControlPersist=60 -o ControlPath=~/.ssh/cm-%r@%h:%p'`) to minimize connection setup overhead and stay well within remote rate limits."
                .to_owned(),
        )
    } else {
        None
    };
    Ok(SshMultiplexDiagnostic {
        remote: remote.to_owned(),
        remote_url,
        uses_ssh,
        control_master_configured,
        control_persist_configured,
        git_ssh_command,
        recommendation,
    })
}

/// Configuration for safe staged bare control-ref synchronization (#273).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct StagedControlSyncConfig {
    /// Git remote name to synchronize with (default: `"origin"`).
    pub remote: String,
    /// Control namespace under `refs/` (default: `"decapod"`, syncing `refs/decapod/*`
    /// via staging namespace `refs/remotes/<remote>/decapod/*`).
    pub namespace: String,
    /// Durable sub-namespaces under `refs/<namespace>/` that are NEVER pruned if omitted
    /// by remote (default: `meta`, `frontier`, `policy`, `governance`, `presence`).
    pub durable_subpaths: Vec<String>,
    /// Monotonic durable sub-namespaces whose refs enforce strict non-rewind AND fast-forward
    /// ancestry checks (default: `meta`, `frontier`, `policy`, `governance`).
    pub monotonic_subpaths: Vec<String>,
    /// Explicit monotonic refs (relative to `refs/<namespace>/` or full `refs/...`) that
    /// must never be rewound when local is strictly ahead (default: `["frontier/active"]`).
    pub monotonic_refs: Vec<String>,
    /// Ephemeral lock sub-namespaces eligible for pruning ONLY when the remote demonstrably
    /// advertises all `required_seeded_refs` (default: `leases`, `resources`).
    pub ephemeral_subpaths: Vec<String>,
    /// Required root ref(s) that MUST exist in the fetched staging namespace before any
    /// ephemeral lock ref may be pruned (default: `["frontier/active"]`).
    pub required_seeded_refs: Vec<String>,
    /// Read-path fetch debounce interval in seconds using `<store>/.local/last_fetch`
    /// (`0` disables debouncing).
    pub sync_interval_secs: u64,
    /// Bypass read-path debouncing (required for CAS writes and contention retries).
    pub force: bool,
    /// By default local filesystem remotes bypass debouncing; set `true` to enforce
    /// `sync_interval_secs` against local remotes (useful for deterministic tests).
    pub debounce_local_remotes: bool,
    /// Pass `--filter=blob:none` during staged `git fetch`.
    pub filter_blobless: bool,
}

impl Default for StagedControlSyncConfig {
    fn default() -> Self {
        Self {
            remote: "origin".to_owned(),
            namespace: "decapod".to_owned(),
            durable_subpaths: vec![
                "meta".to_owned(),
                "frontier".to_owned(),
                "policy".to_owned(),
                "governance".to_owned(),
                "presence".to_owned(),
            ],
            monotonic_subpaths: vec![
                "meta".to_owned(),
                "frontier".to_owned(),
                "policy".to_owned(),
                "governance".to_owned(),
            ],
            monotonic_refs: vec!["frontier/active".to_owned()],
            ephemeral_subpaths: vec!["leases".to_owned(), "resources".to_owned()],
            required_seeded_refs: vec!["frontier/active".to_owned()],
            sync_interval_secs: 0,
            force: false,
            debounce_local_remotes: false,
            filter_blobless: false,
        }
    }
}

/// Auditable result of a [`sync_control_refs_staged`] invocation.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct StagedControlSyncReport {
    pub remote: String,
    pub remote_url: Option<String>,
    pub namespace: String,
    pub is_network_remote: bool,
    pub fetched: bool,
    pub debounced: bool,
    pub remote_seeded: bool,
    pub staging_refs_seen: usize,
    pub promoted_refs: Vec<String>,
    pub unchanged_refs: Vec<String>,
    pub pruned_refs: Vec<String>,
    pub rewinds_refused: Vec<String>,
    pub diverged_refs: Vec<String>,
    pub last_fetch_unix: Option<u64>,
}

fn list_refs_under_prefix(
    repo_root: &Path,
    prefix_with_slash: &str,
) -> Result<BTreeMap<String, String>> {
    let prefix_trimmed = prefix_with_slash.trim_end_matches('/');
    let out = git_in_dir(
        repo_root,
        &[
            "for-each-ref",
            "--format=%(refname) %(objectname)",
            prefix_trimmed,
        ],
        &[],
    )?;
    let mut map = BTreeMap::new();
    for line in String::from_utf8_lossy(&out).lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let mut parts = trimmed.split_whitespace();
        let Some(refname) = parts.next() else {
            continue;
        };
        let Some(oid) = parts.next() else {
            continue;
        };
        if let Some(rel) = refname.strip_prefix(prefix_with_slash) {
            if !rel.is_empty() {
                map.insert(rel.to_owned(), oid.to_owned());
            }
        }
    }
    Ok(map)
}

fn normalize_rel_control_ref(spec: &str, namespace: &str) -> String {
    let trimmed = spec.trim().trim_matches('/');
    let full_prefix = format!("refs/{namespace}/");
    trimmed
        .strip_prefix(&full_prefix)
        .unwrap_or(trimmed)
        .trim_end_matches("/*")
        .trim_matches('/')
        .to_owned()
}

fn matches_subpath(rel: &str, patterns: &[String], namespace: &str) -> bool {
    patterns.iter().any(|raw| {
        let pat = normalize_rel_control_ref(raw, namespace);
        if pat.is_empty() {
            return false;
        }
        rel == pat
            || (rel.len() > pat.len() && rel.starts_with(&pat) && rel.as_bytes()[pat.len()] == b'/')
    })
}

fn is_monotonic_control_ref(rel: &str, config: &StagedControlSyncConfig, namespace: &str) -> bool {
    if matches_subpath(rel, &config.monotonic_subpaths, namespace) {
        return true;
    }
    config
        .monotonic_refs
        .iter()
        .any(|r| normalize_rel_control_ref(r, namespace) == rel)
}

fn is_durable_control_ref(rel: &str, config: &StagedControlSyncConfig, namespace: &str) -> bool {
    is_monotonic_control_ref(rel, config, namespace)
        || matches_subpath(rel, &config.durable_subpaths, namespace)
}

fn is_ephemeral_prunable_ref(rel: &str, config: &StagedControlSyncConfig, namespace: &str) -> bool {
    // Safety invariant: durable/monotonic refs ALWAYS override ephemeral classification.
    if is_durable_control_ref(rel, config, namespace) {
        return false;
    }
    matches_subpath(rel, &config.ephemeral_subpaths, namespace)
}

fn object_is_commit(repo_root: &Path, oid: &str) -> bool {
    git_in_dir(repo_root, &["cat-file", "-t", oid], &[])
        .map(|b| String::from_utf8_lossy(&b).trim() == "commit")
        .unwrap_or(false)
}

/// Safely synchronize bare Git control refs in two phases (#273):
///
/// 1. Stage remote control refs into private tracking namespace
///    `refs/remotes/<remote>/<namespace>/*` in ONE `git fetch --no-tags --prune` call —
///    NEVER directly pruning active `refs/<namespace>/*` refs.
/// 2. Inspect staged vs local refs and apply ALL promotions and safe ephemeral prunes
///    atomically in ONE `git update-ref --stdin` CAS transaction:
///    - Durable namespaces (`meta/*`, `frontier/*`, `policy/*`, `governance/*`, `presence/*`, ...)
///      are NEVER pruned if omitted by the remote.
///    - Protected monotonic refs (e.g. `frontier/active`, `meta/*`, `policy/*`, `governance/*`)
///      refuse rewind whenever local is strictly ahead of remote (`git merge-base --is-ancestor`)
///      and refuse silent overwrite on divergent histories.
///    - Ephemeral lock namespaces (`leases/*`, `resources/*`) are pruned ONLY when the remote
///      demonstrably advertises all `required_seeded_refs` (e.g. `frontier/active`).
/// 3. Honors cross-process read-fetch debouncing via `<store>/.local/last_fetch` when
///    `sync_interval_secs > 0` and `force == false` (bypassed for local filesystem remotes
///    unless `debounce_local_remotes == true`).
pub fn sync_control_refs_staged(
    repo_root: &Path,
    config: &StagedControlSyncConfig,
) -> Result<StagedControlSyncReport> {
    if !is_git_repository(repo_root) {
        return Err(format!(
            "{} is neither a Git worktree nor a bare Git repository",
            repo_root.display()
        ));
    }
    validate_remote_name(&config.remote)?;
    let ns = normalize_control_namespace(&config.namespace)?;
    let remote_url = remote_url_opt(repo_root, &config.remote)?;
    let is_network_remote = remote_url
        .as_deref()
        .map(is_network_remote_url)
        .unwrap_or(false);

    if should_skip_debounced_fetch(
        repo_root,
        remote_url.as_deref(),
        config.sync_interval_secs,
        config.force,
        config.debounce_local_remotes,
    ) {
        return Ok(StagedControlSyncReport {
            remote: config.remote.clone(),
            remote_url,
            namespace: ns,
            is_network_remote,
            fetched: false,
            debounced: true,
            last_fetch_unix: read_last_fetch_unix(repo_root),
            ..Default::default()
        });
    }

    let staging_prefix = format!("refs/remotes/{}/{ns}/", config.remote);
    let active_prefix = format!("refs/{ns}/");
    let refspec = format!("+{active_prefix}*:{staging_prefix}*");

    let mut fetch_args: Vec<&str> = vec![
        "fetch",
        "--refmap=",
        "--no-tags",
        "--no-write-fetch-head",
        "--no-auto-maintenance",
        "--no-recurse-submodules",
        "--prune",
    ];
    if config.filter_blobless {
        fetch_args.push("--filter=blob:none");
    }
    fetch_args.push(config.remote.as_str());
    fetch_args.push(refspec.as_str());
    git_in_dir(repo_root, &fetch_args, &[])?;

    let staging = list_refs_under_prefix(repo_root, &staging_prefix)?;
    let local = list_refs_under_prefix(repo_root, &active_prefix)?;

    let remote_seeded = if !config.required_seeded_refs.is_empty() {
        config.required_seeded_refs.iter().all(|req| {
            let rel = normalize_rel_control_ref(req, &ns);
            !rel.is_empty() && staging.contains_key(&rel)
        })
    } else {
        staging
            .keys()
            .any(|rel| is_durable_control_ref(rel, config, &ns))
    };

    let mut ops: Vec<RefCasOp> = Vec::new();
    let mut promoted_refs: Vec<String> = Vec::new();
    let mut unchanged_refs: Vec<String> = Vec::new();
    let mut pruned_refs: Vec<String> = Vec::new();
    let mut rewinds_refused: Vec<String> = Vec::new();
    let mut diverged_refs: Vec<String> = Vec::new();

    for (rel, remote_oid) in &staging {
        let full_ref = format!("{active_prefix}{rel}");
        match local.get(rel) {
            None => {
                ops.push(RefCasOp::Update {
                    ref_name: full_ref.clone(),
                    new_oid: remote_oid.clone(),
                    expected_old_oid: None,
                });
                promoted_refs.push(full_ref);
            }
            Some(local_oid) if local_oid == remote_oid => {
                unchanged_refs.push(full_ref);
            }
            Some(local_oid) => {
                let monotonic = is_monotonic_control_ref(rel, config, &ns);
                if monotonic {
                    if is_commit_ancestor(repo_root, remote_oid, local_oid)? {
                        rewinds_refused.push(full_ref);
                    } else if is_commit_ancestor(repo_root, local_oid, remote_oid)? {
                        ops.push(RefCasOp::Update {
                            ref_name: full_ref.clone(),
                            new_oid: remote_oid.clone(),
                            expected_old_oid: Some(local_oid.clone()),
                        });
                        promoted_refs.push(full_ref);
                    } else {
                        diverged_refs.push(full_ref);
                    }
                } else {
                    let both_commits = object_is_commit(repo_root, remote_oid)
                        && object_is_commit(repo_root, local_oid);
                    if both_commits && is_commit_ancestor(repo_root, remote_oid, local_oid)? {
                        rewinds_refused.push(full_ref);
                    } else {
                        ops.push(RefCasOp::Update {
                            ref_name: full_ref.clone(),
                            new_oid: remote_oid.clone(),
                            expected_old_oid: Some(local_oid.clone()),
                        });
                        promoted_refs.push(full_ref);
                    }
                }
            }
        }
    }

    if remote_seeded {
        for (rel, local_oid) in &local {
            if !staging.contains_key(rel) && is_ephemeral_prunable_ref(rel, config, &ns) {
                let full_ref = format!("{active_prefix}{rel}");
                ops.push(RefCasOp::Delete {
                    ref_name: full_ref.clone(),
                    expected_old_oid: local_oid.clone(),
                });
                pruned_refs.push(full_ref);
            }
        }
    }

    atomic_update_refs_local(repo_root, &ops)?;

    let now_ts = now_unix_secs();
    write_last_fetch_unix(repo_root, now_ts)?;

    Ok(StagedControlSyncReport {
        remote: config.remote.clone(),
        remote_url,
        namespace: ns,
        is_network_remote,
        fetched: true,
        debounced: false,
        remote_seeded,
        staging_refs_seen: staging.len(),
        promoted_refs,
        unchanged_refs,
        pruned_refs,
        rewinds_refused,
        diverged_refs,
        last_fetch_unix: Some(now_ts),
    })
}
