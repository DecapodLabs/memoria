//! Submodule-free template-fork application upgrades (#31, #62).
//!
//! Uses the unambiguous `refs/heads/memoria-upgrade/<branch>` namespace so `memoria sync`
//! (which drains `refs/heads/memoria/*`) never publishes, deletes, or blocks on a pending
//! application upgrade. Preserves `note-data/` and user-local `memoria.json` byte-for-byte.

use crate::store::{git, oid, revision, Snapshot};
use serde_json::{json, Value};

type Result<T> = std::result::Result<T, String>;

const PRESERVED_ROOT_ENTRIES: [&[u8]; 3] = [b"note-data", b"memoria.json", b"config.toml"];
const UPSTREAM_SOURCE: &str = "https://github.com/DecapodLabs/memoria.git";
const UPGRADE_MSG_PREFIX: &str = "Upgrade Memoria application to ";

fn validate_upgrade_branch(branch: &str) -> Result<String> {
    if branch.is_empty()
        || branch.len() > 64
        || !branch
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || c == b'-')
    {
        return Err("invalid pending branch".into());
    }
    Ok(format!("refs/heads/memoria-upgrade/{branch}"))
}

fn root_entries(commit: &str) -> Result<Vec<Vec<u8>>> {
    Ok(git(&["ls-tree", "--full-tree", "-z", commit], &[])?
        .split(|&b| b == 0)
        .filter(|e| !e.is_empty())
        .map(|e| e.to_vec())
        .collect())
}

fn entry_name(entry: &[u8]) -> Result<&[u8]> {
    entry
        .splitn(2, |&b| b == b'\t')
        .nth(1)
        .ok_or_else(|| "invalid tree".into())
}

fn assert_no_submodules(commit: &str) -> Result<()> {
    for entry in git(&["ls-tree", "--full-tree", "-rz", commit], &[])?
        .split(|&b| b == 0)
        .filter(|e| !e.is_empty())
    {
        if entry.starts_with(b"160000 ") || entry_name(entry)? == b".gitmodules" {
            return Err("submodules are not supported".into());
        }
    }
    Ok(())
}

fn is_preserved_name(name: &[u8]) -> bool {
    PRESERVED_ROOT_ENTRIES.contains(&name)
}

fn upgrade_tree(base: &str, upstream: &str) -> Result<(String, Option<String>, Vec<String>)> {
    assert_no_submodules(upstream)?;
    let upstream_entries = root_entries(upstream)?;
    let base_entries = root_entries(base)?;

    let mut note_data_tree = None;
    let mut preserved_paths = Vec::new();
    let mut root = Vec::new();

    for entry in upstream_entries {
        if !is_preserved_name(entry_name(&entry)?) {
            root.extend_from_slice(&entry);
            root.push(0);
        }
    }
    for entry in base_entries {
        let name = entry_name(&entry)?;
        if is_preserved_name(name) {
            if name == b"note-data" {
                let header = entry
                    .splitn(2, |&b| b == b'\t')
                    .next()
                    .ok_or("invalid tree")?;
                let hash = std::str::from_utf8(header)
                    .map_err(|_| "invalid tree")?
                    .strip_prefix("040000 tree ")
                    .ok_or("unexpected mode for note-data")?;
                note_data_tree = Some(hash.to_owned());
            }
            preserved_paths.push(String::from_utf8_lossy(name).into_owned());
            root.extend_from_slice(&entry);
            root.push(0);
        }
    }
    let tree = oid(&["mktree", "-z"], &root)?;
    Ok((tree, note_data_tree, preserved_paths))
}

/// Preview what an upgrade from `upstream` onto `base` would change without creating commits or refs.
pub fn upgrade_dry_run(base: &str, upstream: &str) -> Result<Value> {
    let head = revision("HEAD")?;
    let base = revision(base)?;
    if base != head {
        return Err("stale base".into());
    }
    let upstream = revision(upstream)?;
    let before = Snapshot::load(&base)?;
    let (tree, note_data_tree, preserved_paths) = upgrade_tree(&base, &upstream)?;
    let base_tree = oid(&["rev-parse", "--verify", &format!("{base}^{{tree}}")], &[])?;
    if tree == base_tree {
        return Ok(json!({
            "status": "up_to_date",
            "base": base,
            "upstream": upstream,
            "note_data_tree": note_data_tree,
            "preserved_paths": preserved_paths,
            "changed_paths": [],
            "nodes": before.records.len()
        }));
    }
    let diff = git(
        &[
            "diff-tree",
            "--no-commit-id",
            "--no-renames",
            "-r",
            "--name-only",
            "-z",
            &base_tree,
            &tree,
        ],
        &[],
    )?;
    let changed_paths: Vec<String> = diff
        .split(|&b| b == 0)
        .filter(|p| !p.is_empty())
        .map(|p| String::from_utf8_lossy(p).into_owned())
        .collect();
    Ok(json!({
        "status": "dry_run",
        "base": base,
        "upstream": upstream,
        "target_tree": tree,
        "note_data_tree": note_data_tree,
        "preserved_paths": preserved_paths,
        "changed_paths": changed_paths,
        "nodes": before.records.len()
    }))
}

/// Replace all repository files outside `note-data/` and `memoria.json` with `upstream`,
/// preserving `note-data/` and `memoria.json` byte-for-byte on `refs/heads/memoria-upgrade/<branch>`.
pub fn upgrade(base: &str, upstream: &str, branch: &str) -> Result<Value> {
    if !git(&["rev-parse", "--show-prefix"], &[])?
        .iter()
        .all(u8::is_ascii_whitespace)
    {
        return Err("upgrade requires repository root".into());
    }
    let head = revision("HEAD")?;
    let base = revision(base)?;
    if base != head {
        return Err("stale base".into());
    }
    let upstream = revision(upstream)?;
    let branch = validate_upgrade_branch(branch)?;
    let before = Snapshot::load(&base)?;
    let (tree, note_data_tree, preserved_paths) = upgrade_tree(&base, &upstream)?;
    let base_tree = oid(&["rev-parse", "--verify", &format!("{base}^{{tree}}")], &[])?;
    if tree == base_tree {
        return Ok(json!({
            "status": "up_to_date",
            "base": base,
            "upstream": upstream,
            "note_data_tree": note_data_tree,
            "preserved_paths": preserved_paths,
            "nodes": before.records.len()
        }));
    }
    let msg = format!("Upgrade Memoria application to {upstream}");
    let mut args = vec!["commit-tree", &tree, "-p", &base, "-m", &msg];
    if git(&["config", "--bool", "--get", "commit.gpgsign"], &[]).as_deref() == Ok(b"true\n") {
        args.push("-S");
    }
    let commit = oid(&args, &[])?;
    verify_upgrade(&base, &upstream, &commit)?;
    let txn = format!("verify HEAD {base}\ncreate {branch} {commit}\n");
    let commit = if git(&["update-ref", "--stdin"], txn.as_bytes()).is_ok() {
        commit
    } else {
        let prior = revision(&branch)?;
        if oid(
            &["rev-parse", "--verify", &format!("{prior}^{{tree}}")],
            &[],
        )? != tree
        {
            return Err("pending branch contains a different upgrade".into());
        }
        verify_upgrade(&base, &upstream, &prior)?;
        let check = format!("verify HEAD {base}\nverify {branch} {prior}\n");
        git(&["update-ref", "--stdin"], check.as_bytes())?;
        prior
    };
    Ok(json!({
        "status": "pending",
        "commit": commit,
        "branch": branch,
        "base": base,
        "upstream": upstream,
        "note_data_tree": note_data_tree,
        "preserved_paths": preserved_paths,
        "nodes": before.records.len()
    }))
}

/// Verify a pending upgrade commit replaces only files outside `note-data/` and `memoria.json`
/// from `upstream`, preserves `note-data/` and `memoria.json` byte-for-byte, and has no submodules.
pub fn verify_upgrade(base: &str, upstream: &str, candidate: &str) -> Result<Value> {
    let base = revision(base)?;
    let upstream = revision(upstream)?;
    let commit = revision(candidate)?;
    let parents = git(&["rev-list", "--parents", "-n", "1", &commit], &[])?;
    if parents != format!("{commit} {base}\n").as_bytes() {
        return Err("expected a single upgrade based on the specified revision".into());
    }
    assert_no_submodules(&commit)?;
    let (expected_tree, note_data_tree, preserved_paths) = upgrade_tree(&base, &upstream)?;
    let base_tree = oid(&["rev-parse", "--verify", &format!("{base}^{{tree}}")], &[])?;
    let actual_tree = oid(
        &["rev-parse", "--verify", &format!("{commit}^{{tree}}")],
        &[],
    )?;
    if actual_tree != expected_tree {
        return Err(
            "upgrade tree does not match upstream application plus preserved note-data".into(),
        );
    }
    if actual_tree == base_tree {
        return Err("upgrade produced no application changes".into());
    }
    let before = Snapshot::load(&base)?;
    let after = Snapshot::load(&commit)?;
    if before.records.len() != after.records.len() {
        return Err("upgrade altered note-data graph".into());
    }
    Ok(json!({
        "base": base,
        "upstream": upstream,
        "commit": commit,
        "note_data_tree": note_data_tree,
        "preserved_paths": preserved_paths,
        "nodes": after.records.len()
    }))
}

fn clean_main() -> Result<()> {
    if git(&["symbolic-ref", "-q", "HEAD"], &[])? != b"refs/heads/main\n"
        || !git(&["rev-parse", "--show-prefix"], &[])?
            .iter()
            .all(u8::is_ascii_whitespace)
        || !git(&["status", "--porcelain", "--untracked-files=normal"], &[])?.is_empty()
    {
        return Err("update requires a clean main checkout at the repository root".into());
    }
    Ok(())
}

/// Read the locally accepted SSH allowed-signers trust policy before touching any candidate tree.
/// A candidate release can never authorize itself or replace this local trust policy (#77).
fn local_allowed_signers_file() -> Option<String> {
    git(&["config", "--local", "--get", "memoria.updateAllowedSigners"], &[])
        .ok()
        .and_then(|b| String::from_utf8(b).ok())
        .map(|s| s.trim().to_owned())
        .filter(|s| !s.is_empty())
}

/// Verify an upstream commit signature offline using Git's built-in SSH allowed-signers verification.
fn verify_commit_signature(commit: &str, allowed_signers: &str) -> bool {
    git(
        &[
            "-c",
            "gpg.format=ssh",
            "-c",
            &format!("gpg.ssh.allowedSignersFile={allowed_signers}"),
            "verify-commit",
            commit,
        ],
        &[],
    )
    .is_ok()
}

/// Return all previously applied upstream commits recorded in HEAD's upgrade history (newest first).
fn applied_upstream_history() -> Vec<String> {
    let Ok(raw) = git(
        &[
            "log",
            "--grep=^Upgrade Memoria application to ",
            "--format=%s",
            "HEAD",
        ],
        &[],
    ) else {
        return Vec::new();
    };
    let text = String::from_utf8_lossy(&raw);
    let mut out = Vec::new();
    for line in text.lines() {
        if let Some(sha) = line.strip_prefix(UPGRADE_MSG_PREFIX) {
            let trimmed = sha.trim();
            if trimmed.len() == 40 && trimmed.bytes().all(|b| b.is_ascii_hexdigit()) {
                out.push(trimmed.to_owned());
            }
        }
    }
    out
}

fn is_rollback_or_replay(candidate: &str, history: &[String]) -> bool {
    let Some(latest) = history.first() else {
        return false;
    };
    if candidate == latest {
        return false;
    }
    // Replay of any earlier applied upstream release recorded in HEAD history.
    if history.iter().skip(1).any(|h| h == candidate) {
        return true;
    }
    // Or candidate is a strict ancestor of the most recently applied upstream commit.
    git(&["merge-base", "--is-ancestor", candidate, latest], &[]).is_ok()
}

fn fetch_upstream_channel() -> Result<(String, String)> {
    // Isolate the public ref from concurrent private fetches and suppress local have advertisements.
    let channel = format!("refs/memoria-app/incoming-{}", std::process::id());
    let spec = format!("+refs/heads/main:{channel}");
    git(
        &[
            "-c",
            "fetch.negotiationAlgorithm=noop",
            "fetch",
            "--no-tags",
            "--no-write-fetch-head",
            "--no-recurse-submodules",
            "--",
            UPSTREAM_SOURCE,
            &spec,
        ],
        &[],
    )
    .map_err(|_| "upstream unavailable; local application unchanged")?;
    let source = revision(&channel)?;
    Ok((channel, source))
}

/// Read-only check for available upstream application updates (#77).
/// Never mutates HEAD, working tree, notes, or settings; handles offline gracefully.
pub fn update_check() -> Result<Value> {
    let base = revision("HEAD")?;
    let history = applied_upstream_history();
    let current_upstream = history.first().cloned();
    let allowed_signers = local_allowed_signers_file();

    let (channel, source) = match fetch_upstream_channel() {
        Ok(pair) => pair,
        Err(_) => {
            return Ok(json!({
                "status": "offline",
                "channel": "main",
                "upstream_source": UPSTREAM_SOURCE,
                "base": base,
                "current_upstream": current_upstream,
                "local_reads_blocked": false,
                "approval_required": allowed_signers.is_none(),
                "signed_policy_configured": allowed_signers.is_some()
            }));
        }
    };
    let cleanup = || {
        let _ = git(&["update-ref", "-d", &channel, &source], &[]);
    };

    if git(&["cat-file", "-e", &format!("{source}:src/upgrade.rs")], &[]).is_err() {
        cleanup();
        return Err(format!("invalid upstream release {source}: missing src/upgrade.rs"));
    }

    let signature_verified = allowed_signers
        .as_deref()
        .map(|policy| verify_commit_signature(&source, policy));
    let rollback_detected = is_rollback_or_replay(&source, &history);
    let preview = upgrade_dry_run(&base, &source);
    cleanup();
    let preview = preview?;

    if preview["status"] == "up_to_date" {
        return Ok(json!({
            "status": "up_to_date",
            "channel": "main",
            "upstream_source": UPSTREAM_SOURCE,
            "base": base,
            "upstream": source,
            "current_upstream": current_upstream,
            "changed_paths": [],
            "preserved_paths": preview["preserved_paths"],
            "signature_verified": signature_verified,
            "rollback_detected": false,
            "approval_required": false,
            "local_reads_blocked": false
        }));
    }

    let apply_command = if rollback_detected {
        format!("cargo run --locked -- update --approve {source} --allow-rollback")
    } else if signature_verified == Some(true) {
        "cargo run --locked -- update".to_owned()
    } else {
        format!("cargo run --locked -- update --approve {source}")
    };

    Ok(json!({
        "status": "update_available",
        "channel": "main",
        "upstream_source": UPSTREAM_SOURCE,
        "base": base,
        "upstream": source,
        "current_upstream": current_upstream,
        "changed_paths": preview["changed_paths"],
        "preserved_paths": preview["preserved_paths"],
        "signature_verified": signature_verified,
        "signed_policy_configured": allowed_signers.is_some(),
        "rollback_detected": rollback_detected,
        "approval_required": signature_verified != Some(true),
        "apply_command": apply_command,
        "local_reads_blocked": false
    }))
}

/// Refresh the application in a private checkout under the #77 release gate.
/// Requires either (a) a locally configured SSH `memoria.updateAllowedSigners` trust policy
/// verifying the upstream commit signature, or (b) explicit owner `--approve <exact_commit>`.
/// Rejects rollback/replay of older releases unless `--allow-rollback` is explicitly passed.
/// Never pushes or merges public history; preserves `note-data/`, `memoria.json`, and `config.toml`.
pub fn update_with_options(approved_commit: Option<&str>, allow_rollback: bool) -> Result<Value> {
    clean_main()?;
    let base = revision("HEAD")?;
    git(&["cat-file", "-e", "HEAD:src/upgrade.rs"], &[])?;
    if git(&["cat-file", "-e", "HEAD:notes-data"], &[]).is_ok() {
        return Err("unexpected notes-data directory; expected note-data".into());
    }
    if let Some(approved) = approved_commit {
        if approved.len() != 40 || !approved.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err("invalid --approve commit: expected full 40-character commit ID".into());
        }
    }

    // Read locally accepted trust policy and upgrade history BEFORE fetching or inspecting candidate.
    let allowed_signers = local_allowed_signers_file();
    let history = applied_upstream_history();

    let (channel, source) = fetch_upstream_channel()?;
    let cleanup = || {
        let _ = git(&["update-ref", "-d", &channel, &source], &[]);
    };

    if git(&["cat-file", "-e", &format!("{source}:src/upgrade.rs")], &[]).is_err() {
        cleanup();
        return Err(format!("invalid upstream release {source}: missing src/upgrade.rs"));
    }

    // 1. Check whether the checkout is already up to date (idempotent no-op).
    let dry = upgrade_dry_run(&base, &source);
    match dry {
        Ok(ref v) if v["status"] == "up_to_date" => {
            cleanup();
            return Ok(json!({
                "status": "up_to_date",
                "base": base,
                "upstream": source,
                "note_data_tree": v["note_data_tree"],
                "preserved_paths": v["preserved_paths"],
                "nodes": v["nodes"]
            }));
        }
        Err(e) => {
            cleanup();
            return Err(e);
        }
        _ => {}
    }

    // 2. Enforce exact-commit owner approval if provided (rejects moved ref after approval).
    if let Some(approved) = approved_commit {
        if !source.eq_ignore_ascii_case(approved) {
            cleanup();
            return Err(format!(
                "approved_commit_mismatch: upstream ref moved to {source} after approval of {approved}; checkout unchanged"
            ));
        }
    }

    // 3. Enforce anti-replay / rollback protection unless explicit owner rollback intent is given.
    if is_rollback_or_replay(&source, &history) && !allow_rollback {
        cleanup();
        return Err(format!(
            "rollback_requires_explicit_intent: upstream {source} is an older release; pass --allow-rollback with explicit approval to roll back"
        ));
    }

    // 4. Enforce release trust gate: locally accepted signed policy OR explicit owner commit approval.
    let authorization = if let Some(ref policy_path) = allowed_signers {
        if !verify_commit_signature(&source, policy_path) {
            cleanup();
            return Err(format!(
                "untrusted_or_unsigned_release: commit {source} failed verification against local memoria.updateAllowedSigners policy; checkout unchanged"
            ));
        }
        if approved_commit.is_some() {
            "signed_and_owner_approved"
        } else {
            "signed_release_policy"
        }
    } else if approved_commit.is_some() {
        "owner_approved_commit"
    } else {
        cleanup();
        return Err(format!(
            "approval_required: upstream {source} is unapproved; run 'memoria update-check' and pass '--approve {source}' or configure local 'memoria.updateAllowedSigners'"
        ));
    };

    let name = format!("app-{}-{}", &base[..16], &source[..16]);
    let res = upgrade(&base, &source, &name);
    cleanup();
    let mut result = res?;
    if result["status"] == "up_to_date" {
        return Ok(result);
    }
    let candidate = result["commit"].as_str().ok_or("missing upgrade commit")?;
    verify_upgrade(&base, &source, candidate)?;
    clean_main()?;
    if revision("HEAD")? != base {
        return Err("checkout changed during update".into());
    }
    git(&["merge", "--ff-only", "--no-overwrite-ignore", candidate], &[])?;
    if revision("HEAD")? != candidate {
        return Err("checkout changed after update".into());
    }
    let branch = validate_upgrade_branch(&name)?;
    let _ = git(&["update-ref", "-d", &branch, candidate], &[]);
    result["status"] = json!("updated");
    result["authorization"] = json!(authorization);
    result["rollback_applied"] = json!(allow_rollback);
    result.as_object_mut().unwrap().remove("branch");
    Ok(result)
}

/// Default `memoria update` entrypoint enforcing the #77 trust gate (requires local signed policy).
pub fn update() -> Result<Value> {
    update_with_options(None, false)
}
