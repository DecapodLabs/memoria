//! Submodule-free template-fork application upgrades (#31, #62).
//!
//! Uses the unambiguous `refs/heads/memoria-upgrade/<branch>` namespace so `memoria sync`
//! (which drains `refs/heads/memoria/*`) never publishes, deletes, or blocks on a pending
//! application upgrade. Preserves `note-data/` and user-local `memoria.json` byte-for-byte.

use crate::decapod_kernel;
use crate::store::{git, oid, revision, Snapshot};
use serde_json::{json, Value};

type Result<T> = std::result::Result<T, String>;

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

fn note_data_tree_oid(commit: &str) -> Result<Option<String>> {
    let out = git(&["ls-tree", "-z", commit, "--", "note-data"], &[])?;
    if out.is_empty() {
        return Ok(None);
    }
    let entry = out.split(|&b| b == 0).next().unwrap_or(&[]);
    let header = entry
        .splitn(2, |&b| b == b'\t')
        .next()
        .ok_or("invalid tree")?;
    let hash = std::str::from_utf8(header)
        .map_err(|_| "invalid tree")?
        .strip_prefix("040000 tree ")
        .ok_or("unexpected mode for note-data")?;
    Ok(Some(hash.to_owned()))
}

fn require_memoria_preservation(base: &str) -> Result<Value> {
    let policy = decapod_kernel::preservation(Some(base))?;
    let effective = policy["effective_paths"]
        .as_array()
        .ok_or("KERNEL_UNSUPPORTED: missing effective_paths in preservation report")?;
    let has_path = |needle: &str| effective.iter().any(|v| v.as_str() == Some(needle));
    if !has_path("note-data") || !has_path("config.toml") {
        return Err(
            "UPGRADE_POLICY_INCOMPLETE: accepted .decapod/config.toml must preserve both 'note-data' and 'config.toml'"
                .into(),
        );
    }
    Ok(policy)
}

fn preserved_path_names(kernel_report: &Value) -> Vec<String> {
    kernel_report["preserved_paths"]
        .as_array()
        .map(|arr| {
            arr.iter()
                .filter_map(|item| {
                    if item["present"].as_bool() == Some(true) {
                        item["path"].as_str().map(String::from)
                    } else {
                        None
                    }
                })
                .collect()
        })
        .unwrap_or_default()
}

/// Preview what an upgrade from `upstream` onto `base` would change without creating commits or refs.
pub fn upgrade_dry_run(base: &str, upstream: &str) -> Result<Value> {
    let head = revision("HEAD")?;
    let base = revision(base)?;
    if base != head {
        return Err("stale base".into());
    }
    let upstream = revision(upstream)?;
    require_memoria_preservation(&base)?;
    let before = Snapshot::load(&base)?;
    let plan = decapod_kernel::upgrade_plan(&base, &upstream, None)?;
    let note_data_tree = note_data_tree_oid(&base)?;
    let preserved_paths = preserved_path_names(&plan);
    if plan["status"].as_str() == Some("up_to_date") {
        return Ok(json!({
            "status": "up_to_date",
            "base": base,
            "upstream": upstream,
            "note_data_tree": note_data_tree,
            "preserved_paths": preserved_paths,
            "preserved_snapshots": plan["preserved_paths"],
            "changed_paths": [],
            "nodes": before.records.len()
        }));
    }
    Ok(json!({
        "status": "dry_run",
        "base": base,
        "upstream": upstream,
        "target_tree": plan["planned_tree"],
        "note_data_tree": note_data_tree,
        "preserved_paths": preserved_paths,
        "preserved_snapshots": plan["preserved_paths"],
        "changed_paths": plan["changed_paths"],
        "nodes": before.records.len()
    }))
}

/// Replace all repository files outside accepted preserved paths (`note-data/`, `config.toml`,
/// and legacy `memoria.json`) with `upstream` on `refs/heads/memoria-upgrade/<branch>`.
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
    require_memoria_preservation(&base)?;
    let before = Snapshot::load(&base)?;
    let plan = decapod_kernel::upgrade_plan(&base, &upstream, None)?;
    let note_data_tree = note_data_tree_oid(&base)?;
    let preserved_paths = preserved_path_names(&plan);
    if plan["status"].as_str() == Some("up_to_date") {
        return Ok(json!({
            "status": "up_to_date",
            "base": base,
            "upstream": upstream,
            "note_data_tree": note_data_tree,
            "preserved_paths": preserved_paths,
            "preserved_snapshots": plan["preserved_paths"],
            "nodes": before.records.len()
        }));
    }
    let tree = plan["planned_tree"]
        .as_str()
        .ok_or("KERNEL_UNSUPPORTED: missing planned_tree")?
        .to_owned();
    let msg = format!("{UPGRADE_MSG_PREFIX}{upstream}");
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
        "preserved_snapshots": plan["preserved_paths"],
        "nodes": before.records.len()
    }))
}

/// Verify a pending upgrade commit through Decapod's kernel verifier (#2601) and confirm
/// the note-data graph is untouched.
pub fn verify_upgrade(base: &str, upstream: &str, candidate: &str) -> Result<Value> {
    let base = revision(base)?;
    let upstream = revision(upstream)?;
    let commit = revision(candidate)?;
    require_memoria_preservation(&base)?;
    let verified = decapod_kernel::upgrade_verify(&base, &upstream, &commit)?;
    let before = Snapshot::load(&base)?;
    let after = Snapshot::load(&commit)?;
    if before.records.len() != after.records.len() {
        return Err("upgrade altered note-data graph".into());
    }
    let note_data_tree = note_data_tree_oid(&commit)?;
    let preserved_paths = preserved_path_names(&verified);
    Ok(json!({
        "base": base,
        "upstream": upstream,
        "commit": commit,
        "note_data_tree": note_data_tree,
        "preserved_paths": preserved_paths,
        "preserved_snapshots": verified["preserved_paths"],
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
    git(
        &["config", "--local", "--get", "memoria.updateAllowedSigners"],
        &[],
    )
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

fn configured_update_channel() -> Result<String> {
    match crate::config::resolve(&crate::config::ConfigOverrides::default()) {
        Ok(cfg) => Ok(cfg.updates.channel),
        Err(err) => {
            if std::path::Path::new("config.toml").exists() {
                Err(err)
            } else {
                Ok("main".to_string())
            }
        }
    }
}

fn parse_release_semver_tag(tag_name: &str) -> Option<(u64, u64, u64)> {
    let ver = tag_name.strip_prefix('v')?;
    let mut parts = ver.split('.');
    let major: u64 = parts.next()?.parse().ok()?;
    let minor: u64 = parts.next()?.parse().ok()?;
    let patch: u64 = parts.next()?.parse().ok()?;
    if parts.next().is_some() {
        return None;
    }
    Some((major, minor, patch))
}

/// Lightweight upstream discovery via `git ls-remote` (zero packfile download).
/// Returns `(remote_ref, commit_sha)`.
/// For `"latest"`, resolves the highest verified `vX.Y.Z` release tag and fails closed
/// (`latest_release_unavailable`) when no release tags exist.
fn ls_remote_channel(channel: &str) -> Result<(String, String)> {
    match channel {
        "main" => {
            let raw = git(
                &[
                    "ls-remote",
                    "--heads",
                    "--",
                    UPSTREAM_SOURCE,
                    "refs/heads/main",
                ],
                &[],
            )
            .map_err(|_| "upstream unavailable; local application unchanged")?;
            let text = String::from_utf8_lossy(&raw);
            let sha = text
                .lines()
                .next()
                .and_then(|l| l.split_whitespace().next())
                .filter(|s| matches!(s.len(), 40 | 64) && s.bytes().all(|b| b.is_ascii_hexdigit()))
                .ok_or("upstream unavailable; local application unchanged")?;
            Ok(("refs/heads/main".to_string(), sha.to_owned()))
        }
        "latest" => {
            let raw = git(
                &["ls-remote", "--tags", "--", UPSTREAM_SOURCE, "refs/tags/v*"],
                &[],
            )
            .map_err(|_| "upstream unavailable; local application unchanged")?;
            let text = String::from_utf8_lossy(&raw);
            let mut best: std::collections::BTreeMap<(u64, u64, u64), (String, String, bool)> =
                std::collections::BTreeMap::new();
            for line in text.lines() {
                let mut parts = line.split_whitespace();
                let Some(sha) = parts.next() else {
                    continue;
                };
                let Some(refname) = parts.next() else {
                    continue;
                };
                if !matches!(sha.len(), 40 | 64) || !sha.bytes().all(|b| b.is_ascii_hexdigit()) {
                    continue;
                }
                let (base_ref, peeled) = match refname.strip_suffix("^{}") {
                    Some(stripped) => (stripped, true),
                    None => (refname, false),
                };
                let Some(tag_name) = base_ref.strip_prefix("refs/tags/") else {
                    continue;
                };
                let Some(ver) = parse_release_semver_tag(tag_name) else {
                    continue;
                };
                match best.get(&ver) {
                    Some((_, _, true)) if !peeled => {}
                    _ => {
                        best.insert(ver, (base_ref.to_owned(), sha.to_owned(), peeled));
                    }
                }
            }
            let Some((_, (full_ref, sha, _))) = best.into_iter().next_back() else {
                return Err(
                    "latest_release_unavailable: no verified vX.Y.Z release tags found on upstream; checkout unchanged"
                        .into(),
                );
            };
            Ok((full_ref, sha))
        }
        other => Err(format!("invalid updates.channel '{other}'")),
    }
}

fn fetch_upstream_ref(remote_ref: &str) -> Result<(String, String)> {
    // Isolate the public ref from concurrent private fetches and suppress local have advertisements.
    let channel = format!("refs/memoria-app/incoming-{}", std::process::id());
    let spec = format!("+{remote_ref}:{channel}");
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
    let source = revision(&format!("{channel}^{{commit}}"))?;
    Ok((channel, source))
}

fn validate_approved_commit_format(approved_commit: Option<&str>) -> Result<()> {
    if let Some(approved) = approved_commit {
        if approved.len() != 40 || !approved.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err("invalid --approve commit: expected full 40-character commit ID".into());
        }
    }
    Ok(())
}

/// Shared release trust gate enforced identically across `update`, `update --branch`,
/// and `auto-update` / post-capture flywheel paths.
fn enforce_release_trust_gate(
    source: &str,
    approved_commit: Option<&str>,
    allow_rollback: bool,
    allowed_signers: Option<&str>,
    history: &[String],
) -> Result<&'static str> {
    if git(
        &["cat-file", "-e", &format!("{source}:src/upgrade.rs")],
        &[],
    )
    .is_err()
    {
        return Err(format!(
            "invalid upstream release {source}: missing src/upgrade.rs"
        ));
    }

    // 1. Enforce exact-commit owner approval if provided (rejects moved ref after approval).
    if let Some(approved) = approved_commit {
        if !source.eq_ignore_ascii_case(approved) {
            return Err(format!(
                "approved_commit_mismatch: upstream ref moved to {source} after approval of {approved}; checkout unchanged"
            ));
        }
    }

    // 2. Enforce anti-replay / rollback protection unless explicit owner rollback intent is given.
    if is_rollback_or_replay(source, history) && !allow_rollback {
        return Err(format!(
            "rollback_requires_explicit_intent: upstream {source} is an older release; pass --allow-rollback with explicit approval to roll back"
        ));
    }

    // 3. Enforce release trust gate: locally accepted signed policy OR explicit owner commit approval.
    if let Some(policy_path) = allowed_signers {
        if !verify_commit_signature(source, policy_path) {
            return Err(format!(
                "untrusted_or_unsigned_release: commit {source} failed verification against local memoria.updateAllowedSigners policy; checkout unchanged"
            ));
        }
        if approved_commit.is_some() {
            Ok("signed_and_owner_approved")
        } else {
            Ok("signed_release_policy")
        }
    } else if approved_commit.is_some() {
        Ok("owner_approved_commit")
    } else {
        Err(format!(
            "approval_required: upstream {source} is unapproved; run 'memoria update-check' and pass '--approve {source}' or configure local 'memoria.updateAllowedSigners'"
        ))
    }
}

fn fast_path_preserved_paths(base: &str) -> Result<Vec<String>> {
    let policy = require_memoria_preservation(base)?;
    Ok(policy["effective_paths"]
        .as_array()
        .map(|arr| {
            arr.iter()
                .filter_map(|v| v.as_str().map(String::from))
                .collect()
        })
        .unwrap_or_default())
}

/// Read-only check for available upstream application updates (#77).
/// Uses a lightweight `git ls-remote` pre-check to avoid packfile downloads when already up to date.
/// Never mutates HEAD, working tree, notes, or settings; handles offline gracefully.
pub fn update_check() -> Result<Value> {
    let base = revision("HEAD")?;
    let history = applied_upstream_history();
    let current_upstream = history.first().cloned();
    let allowed_signers = local_allowed_signers_file();
    let channel_name = configured_update_channel()?;

    let (remote_ref, remote_sha) = match ls_remote_channel(&channel_name) {
        Ok(pair) => pair,
        Err(err) if err.contains("upstream unavailable") => {
            return Ok(json!({
                "status": "offline",
                "channel": channel_name,
                "upstream_source": UPSTREAM_SOURCE,
                "base": base,
                "current_upstream": current_upstream,
                "local_reads_blocked": false,
                "approval_required": allowed_signers.is_none(),
                "signed_policy_configured": allowed_signers.is_some()
            }));
        }
        Err(err) => return Err(err),
    };

    if current_upstream.as_deref() == Some(remote_sha.as_str()) {
        let preserved_paths = fast_path_preserved_paths(&base)?;
        return Ok(json!({
            "status": "up_to_date",
            "channel": channel_name,
            "upstream_ref": remote_ref,
            "upstream_source": UPSTREAM_SOURCE,
            "base": base,
            "upstream": remote_sha,
            "current_upstream": current_upstream,
            "changed_paths": [],
            "preserved_paths": preserved_paths,
            "fast_path": true,
            "rollback_detected": false,
            "approval_required": false,
            "local_reads_blocked": false
        }));
    }

    let (channel, source) = match fetch_upstream_ref(&remote_ref) {
        Ok(pair) => pair,
        Err(_) => {
            return Ok(json!({
                "status": "offline",
                "channel": channel_name,
                "upstream_ref": remote_ref,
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

    if git(
        &["cat-file", "-e", &format!("{source}:src/upgrade.rs")],
        &[],
    )
    .is_err()
    {
        cleanup();
        return Err(format!(
            "invalid upstream release {source}: missing src/upgrade.rs"
        ));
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
            "channel": channel_name,
            "upstream_ref": remote_ref,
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
        "channel": channel_name,
        "upstream_ref": remote_ref,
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

fn apply_update_from_source(
    base: &str,
    source: &str,
    approved_commit: Option<&str>,
    allow_rollback: bool,
    allowed_signers: Option<&str>,
    history: &[String],
) -> Result<Value> {
    if git(
        &["cat-file", "-e", &format!("{source}:src/upgrade.rs")],
        &[],
    )
    .is_err()
    {
        return Err(format!(
            "invalid upstream release {source}: missing src/upgrade.rs"
        ));
    }

    let dry = upgrade_dry_run(base, source)?;
    if dry["status"] == "up_to_date" {
        return Ok(json!({
            "status": "up_to_date",
            "base": base,
            "upstream": source,
            "note_data_tree": dry["note_data_tree"],
            "preserved_paths": dry["preserved_paths"],
            "nodes": dry["nodes"]
        }));
    }

    let authorization = enforce_release_trust_gate(
        source,
        approved_commit,
        allow_rollback,
        allowed_signers,
        history,
    )?;

    let name = format!("app-{}-{}", &base[..16], &source[..16]);
    let mut result = upgrade(base, source, &name)?;
    if result["status"] == "up_to_date" {
        return Ok(result);
    }
    let candidate = result["commit"].as_str().ok_or("missing upgrade commit")?;
    verify_upgrade(base, source, candidate)?;
    clean_main()?;
    if revision("HEAD")? != base {
        return Err("checkout changed during update".into());
    }
    decapod_kernel::upgrade_apply(base, source, candidate)?;
    if revision("HEAD")? != candidate {
        return Err("checkout changed after update".into());
    }
    let branch = validate_upgrade_branch(&name)?;
    let _ = git(&["update-ref", "-d", &branch, candidate], &[]);
    result["status"] = json!("updated");
    result["authorization"] = json!(authorization);
    result["rollback_applied"] = json!(allow_rollback);
    result["reread_instructions"] = json!(true);
    result.as_object_mut().unwrap().remove("branch");
    Ok(result)
}

fn apply_update_to_branch_from_source(
    base: &str,
    source: &str,
    slug: &str,
    approved_commit: Option<&str>,
    allow_rollback: bool,
    allowed_signers: Option<&str>,
    history: &[String],
) -> Result<Value> {
    if git(
        &["cat-file", "-e", &format!("{source}:src/upgrade.rs")],
        &[],
    )
    .is_err()
    {
        return Err(format!(
            "invalid upstream release {source}: missing src/upgrade.rs"
        ));
    }

    let dry = upgrade_dry_run(base, source)?;
    if dry["status"] == "up_to_date" {
        return Ok(json!({
            "status": "up_to_date",
            "base": base,
            "upstream": source,
            "note_data_tree": dry["note_data_tree"],
            "preserved_paths": dry["preserved_paths"],
            "nodes": dry["nodes"]
        }));
    }

    let authorization = enforce_release_trust_gate(
        source,
        approved_commit,
        allow_rollback,
        allowed_signers,
        history,
    )?;

    let mut result = upgrade(base, source, slug)?;
    if result["status"] == "up_to_date" {
        return Ok(result);
    }
    let candidate = result["commit"].as_str().ok_or("missing upgrade commit")?;
    verify_upgrade(base, source, candidate)?;
    result["status"] = json!("branch_ready");
    result["authorization"] = json!(authorization);
    result["rollback_applied"] = json!(allow_rollback);
    Ok(result)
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
    validate_approved_commit_format(approved_commit)?;

    // Read locally accepted trust policy and upgrade history BEFORE fetching or inspecting candidate.
    let allowed_signers = local_allowed_signers_file();
    let history = applied_upstream_history();
    let channel_name = configured_update_channel()?;
    let (remote_ref, remote_sha) = ls_remote_channel(&channel_name)?;

    if history.first().map(String::as_str) == Some(remote_sha.as_str())
        && approved_commit.is_none_or(|a| a.eq_ignore_ascii_case(&remote_sha))
    {
        let preserved_paths = fast_path_preserved_paths(&base)?;
        let before = Snapshot::load(&base)?;
        return Ok(json!({
            "status": "up_to_date",
            "channel": channel_name,
            "upstream_ref": remote_ref,
            "base": base,
            "upstream": remote_sha,
            "note_data_tree": note_data_tree_oid(&base)?,
            "preserved_paths": preserved_paths,
            "fast_path": true,
            "nodes": before.records.len()
        }));
    }

    let (channel, source) = fetch_upstream_ref(&remote_ref)?;
    let cleanup = || {
        let _ = git(&["update-ref", "-d", &channel, &source], &[]);
    };
    let res = apply_update_from_source(
        &base,
        &source,
        approved_commit,
        allow_rollback,
        allowed_signers.as_deref(),
        &history,
    );
    cleanup();
    res
}

/// Stage a verified upgrade onto `refs/heads/memoria-upgrade/<slug>` without mutating `main`
/// (for protected-branch PR delivery, #77/#79), enforcing identical release trust, SSH signing,
/// and anti-rollback guarantees as `update_with_options`.
pub fn update_to_branch_with_options(
    slug: &str,
    approved_commit: Option<&str>,
    allow_rollback: bool,
) -> Result<Value> {
    clean_main()?;
    let base = revision("HEAD")?;
    git(&["cat-file", "-e", "HEAD:src/upgrade.rs"], &[])?;
    if git(&["cat-file", "-e", "HEAD:notes-data"], &[]).is_ok() {
        return Err("unexpected notes-data directory; expected note-data".into());
    }
    validate_approved_commit_format(approved_commit)?;
    require_memoria_preservation(&base)?;

    let allowed_signers = local_allowed_signers_file();
    let history = applied_upstream_history();
    let channel_name = configured_update_channel()?;
    let (remote_ref, remote_sha) = ls_remote_channel(&channel_name)?;

    if history.first().map(String::as_str) == Some(remote_sha.as_str())
        && approved_commit.is_none_or(|a| a.eq_ignore_ascii_case(&remote_sha))
    {
        let preserved_paths = fast_path_preserved_paths(&base)?;
        let before = Snapshot::load(&base)?;
        return Ok(json!({
            "status": "up_to_date",
            "channel": channel_name,
            "upstream_ref": remote_ref,
            "base": base,
            "upstream": remote_sha,
            "note_data_tree": note_data_tree_oid(&base)?,
            "preserved_paths": preserved_paths,
            "fast_path": true,
            "nodes": before.records.len()
        }));
    }

    let (channel, source) = fetch_upstream_ref(&remote_ref)?;
    let cleanup = || {
        let _ = git(&["update-ref", "-d", &channel, &source], &[]);
    };
    let res = apply_update_to_branch_from_source(
        &base,
        &source,
        slug,
        approved_commit,
        allow_rollback,
        allowed_signers.as_deref(),
        &history,
    );
    cleanup();
    res
}

/// Stage a verified upgrade onto `refs/heads/memoria-upgrade/<slug>` without mutating `main`.
pub fn update_to_branch(slug: &str, approved_commit: Option<&str>) -> Result<Value> {
    update_to_branch_with_options(slug, approved_commit, false)
}

/// Default `memoria update` entrypoint enforcing the #77 trust gate (requires local signed policy).
pub fn update() -> Result<Value> {
    update_with_options(None, false)
}

fn update_check_stamp_path() -> Option<std::path::PathBuf> {
    let raw = git(&["rev-parse", "--git-common-dir"], &[]).ok()?;
    let dir = std::str::from_utf8(&raw).ok()?.trim();
    (!dir.is_empty()).then(|| std::path::PathBuf::from(dir).join("memoria-last-update-check"))
}

fn now_unix_secs() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

fn stamp_within_interval(interval_hours: u64) -> bool {
    if interval_hours == 0 {
        return false;
    }
    let Some(path) = update_check_stamp_path() else {
        return false;
    };
    let Ok(raw) = std::fs::read_to_string(path) else {
        return false;
    };
    let Ok(last) = raw.trim().parse::<u64>() else {
        return false;
    };
    now_unix_secs().saturating_sub(last) < interval_hours.saturating_mul(3600)
}

fn write_update_check_stamp() {
    if let Some(path) = update_check_stamp_path() {
        let _ = std::fs::write(path, now_unix_secs().to_string());
    }
}

/// Config-driven on-the-fly update command (`memoria auto-update`).
///
/// Obeys `[updates]` in root `config.toml` (resolved via Decapod `config external`):
/// - `check_on_session_start = false` -> instant no-op (`disabled_by_config`)
/// - `check_interval_hours > 0` -> instant no-op when checked recently (`skipped_interval`)
/// - Uses `git ls-remote` pre-check (zero packfile download when up to date) and fetches at most once
/// - `auto_apply = false` (default) -> reports availability without mutating checkout
/// - `auto_apply = true` -> applies seamlessly (`ff_only` or `branch_only`) while still enforcing
///   Decapod preservation, `UPGRADE_POLICY_DOWNGRADE`, rollback protection, and SSH signing if configured.
/// - Stamps `.git/memoria-last-update-check` only after the check/apply succeeds.
pub fn auto_update() -> Result<Value> {
    let cfg = crate::config::resolve(&crate::config::ConfigOverrides::default())?;
    let upd = &cfg.updates;
    if !upd.check_on_session_start {
        return Ok(json!({
            "status": "disabled_by_config",
            "check_on_session_start": false,
            "auto_apply": upd.auto_apply,
            "mode": upd.mode,
            "channel": upd.channel
        }));
    }
    if stamp_within_interval(upd.check_interval_hours) {
        return Ok(json!({
            "status": "skipped_interval",
            "check_interval_hours": upd.check_interval_hours,
            "auto_apply": upd.auto_apply,
            "mode": upd.mode,
            "channel": upd.channel
        }));
    }

    let base = revision("HEAD")?;
    let history = applied_upstream_history();
    let current_upstream = history.first().cloned();
    let allowed_signers = local_allowed_signers_file();

    let (remote_ref, remote_sha) = match ls_remote_channel(&upd.channel) {
        Ok(pair) => pair,
        Err(err) if err.contains("upstream unavailable") => {
            return Ok(json!({
                "status": "offline",
                "local_reads_blocked": false,
                "auto_apply": upd.auto_apply,
                "mode": upd.mode,
                "channel": upd.channel,
                "base": base,
                "current_upstream": current_upstream
            }));
        }
        Err(err) => return Err(err),
    };

    if current_upstream.as_deref() == Some(remote_sha.as_str()) {
        let preserved_paths = fast_path_preserved_paths(&base)?;
        write_update_check_stamp();
        return Ok(json!({
            "status": "up_to_date",
            "auto_apply": upd.auto_apply,
            "mode": upd.mode,
            "channel": upd.channel,
            "upstream_ref": remote_ref,
            "upstream": remote_sha,
            "base": base,
            "preserved_paths": preserved_paths,
            "fast_path": true
        }));
    }

    // Single fetch shared across check and optional apply (no double-fetch).
    let (channel, source) = match fetch_upstream_ref(&remote_ref) {
        Ok(pair) => pair,
        Err(_) => {
            return Ok(json!({
                "status": "offline",
                "local_reads_blocked": false,
                "auto_apply": upd.auto_apply,
                "mode": upd.mode,
                "channel": upd.channel,
                "upstream_ref": remote_ref,
                "base": base,
                "current_upstream": current_upstream
            }));
        }
    };
    let cleanup = || {
        let _ = git(&["update-ref", "-d", &channel, &source], &[]);
    };

    if git(
        &["cat-file", "-e", &format!("{source}:src/upgrade.rs")],
        &[],
    )
    .is_err()
    {
        cleanup();
        return Err(format!(
            "invalid upstream release {source}: missing src/upgrade.rs"
        ));
    }

    let preview = match upgrade_dry_run(&base, &source) {
        Ok(p) => p,
        Err(e) => {
            cleanup();
            return Err(e);
        }
    };

    if preview["status"] == "up_to_date" {
        cleanup();
        write_update_check_stamp();
        return Ok(json!({
            "status": "up_to_date",
            "auto_apply": upd.auto_apply,
            "mode": upd.mode,
            "channel": upd.channel,
            "upstream_ref": remote_ref,
            "upstream": source,
            "base": base,
            "preserved_paths": preview["preserved_paths"]
        }));
    }

    if !upd.auto_apply {
        cleanup();
        write_update_check_stamp();
        return Ok(json!({
            "status": "update_available",
            "auto_apply": false,
            "mode": upd.mode,
            "channel": upd.channel,
            "upstream_ref": remote_ref,
            "upstream": source,
            "base": base,
            "changed_paths": preview["changed_paths"],
            "preserved_paths": preview["preserved_paths"],
            "next_command": format!("cargo run --locked -- update --approve {source}")
        }));
    }

    if let Err(e) = clean_main() {
        cleanup();
        return Err(e);
    }
    if let Err(e) = git(&["cat-file", "-e", "HEAD:src/upgrade.rs"], &[]) {
        cleanup();
        return Err(e);
    }
    if git(&["cat-file", "-e", "HEAD:notes-data"], &[]).is_ok() {
        cleanup();
        return Err("unexpected notes-data directory; expected note-data".into());
    }

    let res = if upd.mode == "branch_only" {
        let short = &source[..source.len().min(12)];
        let slug = format!("auto-{short}");
        apply_update_to_branch_from_source(
            &base,
            &source,
            &slug,
            Some(&source),
            false,
            allowed_signers.as_deref(),
            &history,
        )
    } else {
        apply_update_from_source(
            &base,
            &source,
            Some(&source),
            false,
            allowed_signers.as_deref(),
            &history,
        )
    };
    cleanup();
    let mut applied = res?;
    write_update_check_stamp();
    applied["auto_apply"] = json!(true);
    applied["mode"] = json!(upd.mode);
    applied["channel"] = json!(upd.channel);
    applied["upstream_ref"] = json!(remote_ref);
    Ok(applied)
}
