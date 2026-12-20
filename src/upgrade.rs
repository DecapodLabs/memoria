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
    decapod_kernel::upgrade_apply(&base, &source, candidate)?;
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

/// Stage a verified upgrade onto `refs/heads/memoria-upgrade/<slug>` without mutating `main`
/// (for protected-branch PR delivery, #77/#79).
pub fn update_to_branch(slug: &str, approved_commit: Option<&str>) -> Result<Value> {
    clean_main()?;
    let base = revision("HEAD")?;
    git(&["cat-file", "-e", "HEAD:src/upgrade.rs"], &[])?;
    require_memoria_preservation(&base)?;
    let (channel, source) = fetch_upstream_channel()?;
    let cleanup = || {
        let _ = git(&["update-ref", "-d", &channel, &source], &[]);
    };
    if let Some(approved) = approved_commit {
        if !source.eq_ignore_ascii_case(approved) {
            cleanup();
            return Err(format!(
                "approved_commit_mismatch: upstream ref moved to {source} after approval of {approved}; checkout unchanged"
            ));
        }
    }
    let res = upgrade(&base, &source, slug);
    cleanup();
    let mut result = res?;
    if result["status"] == "up_to_date" {
        return Ok(result);
    }
    let candidate = result["commit"].as_str().ok_or("missing upgrade commit")?;
    verify_upgrade(&base, &source, candidate)?;
    result["status"] = json!("branch_ready");
    Ok(result)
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
/// - `auto_apply = false` (default) -> runs read-only `update-check` and reports availability
/// - `auto_apply = true` -> applies seamlessly (`ff_only` or `branch_only`) while still enforcing
///   Decapod v0.196.4 preservation, `UPGRADE_POLICY_DOWNGRADE`, rollback protection, and SSH signing
///   if configured.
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

    let check = update_check()?;
    let status = check["status"].as_str().unwrap_or("unknown");
    if status == "offline" {
        return Ok(json!({
            "status": "offline",
            "local_reads_blocked": false,
            "auto_apply": upd.auto_apply,
            "mode": upd.mode,
            "channel": upd.channel,
            "check": check
        }));
    }

    write_update_check_stamp();

    if status != "update_available" {
        return Ok(json!({
            "status": status,
            "auto_apply": upd.auto_apply,
            "mode": upd.mode,
            "channel": upd.channel,
            "upstream": check["upstream"],
            "base": check["base"],
            "preserved_paths": check["preserved_paths"]
        }));
    }

    let upstream = check["upstream"]
        .as_str()
        .ok_or("missing upstream sha in update-check")?;

    if !upd.auto_apply {
        return Ok(json!({
            "status": "update_available",
            "auto_apply": false,
            "mode": upd.mode,
            "channel": upd.channel,
            "upstream": upstream,
            "base": check["base"],
            "changed_paths": check["changed_paths"],
            "next_command": format!("cargo run --locked -- update --approve {upstream}")
        }));
    }

    if upd.mode == "branch_only" {
        let short = &upstream[..upstream.len().min(12)];
        let slug = format!("auto-{short}");
        let mut staged = update_to_branch(&slug, Some(upstream))?;
        staged["auto_apply"] = json!(true);
        staged["mode"] = json!("branch_only");
        staged["channel"] = json!(upd.channel);
        return Ok(staged);
    }

    let mut applied = update_with_options(Some(upstream), false)?;
    applied["auto_apply"] = json!(true);
    applied["mode"] = json!("ff_only");
    applied["channel"] = json!(upd.channel);
    Ok(applied)
}
