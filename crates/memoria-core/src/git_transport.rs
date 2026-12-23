//! Pure-Git embeddable transport, bare-repo support, persistent `git cat-file --batch`
//! reader, `--filter=blob:none` partial clone, atomic multi-ref CAS, and disjoint
//! per-agent writer-ref synchronization with true multi-parent rollups (#181).
//!
//! Zero Decapod dependencies, zero `gh` CLI invocation, `#![forbid(unsafe_code)]`,
//! and strictly daemonless (every scoped child process is cleanly reaped on `Drop`).

use serde::{Deserialize, Serialize};
use std::{
    io::{BufRead, BufReader, Read, Write},
    path::{Path, PathBuf},
    process::{Child, ChildStdin, ChildStdout, Command, Stdio},
    sync::atomic::{AtomicU64, Ordering},
    thread,
    time::Duration,
};

type Result<T> = std::result::Result<T, String>;

static STAGING_SEQ: AtomicU64 = AtomicU64::new(1);

pub const ZERO_OID: &str = "0000000000000000000000000000000000000000";

/// Returns the configured Git executable (`MEMORIA_GIT_BIN` or `"git"`).
pub fn git_binary() -> String {
    std::env::var("MEMORIA_GIT_BIN").unwrap_or_else(|_| "git".to_string())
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
/// Uses `MEMORIA_GIT_BIN`, `--no-replace-objects`, and deadlock-safe threaded stdin
/// writing above 32 KiB.
pub fn git_in_dir(repo_root: &Path, args: &[&str], input: &[u8]) -> Result<Vec<u8>> {
    git_in_dir_with_env(repo_root, args, input, &[])
}

/// Run a Git command explicitly scoped to `repo_root` with extra environment variables.
pub fn git_in_dir_with_env(
    repo_root: &Path,
    args: &[&str],
    input: &[u8],
    envs: &[(&str, &str)],
) -> Result<Vec<u8>> {
    let mut cmd = Command::new(git_binary());
    cmd.current_dir(repo_root)
        .arg("--no-replace-objects")
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    for &(k, v) in envs {
        cmd.env(k, v);
    }
    let mut child = cmd.spawn().map_err(|e| format!("spawn git failed: {e}"))?;
    let mut stdin = child.stdin.take().ok_or("missing git stdin pipe")?;
    let (sent, out) = if input.len() <= 32 * 1024 {
        let s = stdin.write_all(input);
        drop(stdin);
        let o = child.wait_with_output().map_err(|e| e.to_string());
        (s, o)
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
        let mut child = Command::new(git_binary())
            .current_dir(repo_root)
            .arg("--no-replace-objects")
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

    let out = Command::new(git_binary())
        .arg("--no-replace-objects")
        .args(&args)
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
    let mut args: Vec<&str> = vec!["fetch", "--no-tags"];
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
                let old = match expected_old_oid {
                    Some(o) => {
                        validate_oid(o)?;
                        o.as_str()
                    }
                    None => ZERO_OID,
                };
                script.push_str(&format!("update {ref_name} {new_oid} {old}\n"));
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
    git_in_dir(repo_root, &["update-ref", "--stdin"], script.as_bytes())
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
