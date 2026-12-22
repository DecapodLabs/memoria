//! Protected-branch private PR publication (#61).
//!
//! When a verified private remote rejects direct pushes to `main` (`pr_required`),
//! publishes a zero-PII data-only candidate branch (`memoria/pr-<short_tree>`),
//! opens or reuses a private PR, requests auto-merge without bypassing protections,
//! and verifies incorporation on remote `main` by `note-data` tree OID (tolerant of
//! squash/rebase SHA changes). Unknown visibility stays local.

use crate::{
    config::{is_public_memoria_url, remote_url},
    store::{git, oid},
    sync::{admit_outgoing, pinned_main},
};
use serde_json::{json, Value};
use std::process::Command;

type Result<T> = std::result::Result<T, String>;

fn gh_bin() -> String {
    std::env::var("MEMORIA_GH_BIN")
        .ok()
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| "gh".to_owned())
}

fn run_gh(args: &[&str]) -> std::result::Result<String, String> {
    let out = Command::new(gh_bin())
        .args(args)
        .output()
        .map_err(|e| format!("gh invocation failed: {e}"))?;
    if !out.status.success() {
        let stderr = String::from_utf8_lossy(&out.stderr).trim().to_owned();
        return Err(if stderr.is_empty() {
            format!(
                "gh {} exited with {}",
                args.first().copied().unwrap_or(""),
                out.status
            )
        } else {
            stderr
        });
    }
    Ok(String::from_utf8_lossy(&out.stdout).trim().to_owned())
}

/// Extract `owner/repo` slug from SSH or HTTPS GitHub URL (or `MEMORIA_REPO_SLUG` override in tests).
pub fn parse_github_slug(url: &str) -> Option<String> {
    // A fixture slug must never override a real hosted destination.
    if let Some(slug) = std::env::var("MEMORIA_REPO_SLUG")
        .ok()
        .filter(|_| std::path::Path::new(url).is_absolute())
    {
        let s = slug.trim();
        if !s.is_empty() {
            return Some(s.to_owned());
        }
    }
    let clean = url.trim().trim_end_matches('/').trim_end_matches(".git");
    if let Some(rest) = clean.strip_prefix("git@github.com:") {
        if rest.split('/').count() == 2 {
            return Some(rest.to_owned());
        }
    }
    for prefix in [
        "https://github.com/",
        "ssh://git@github.com/",
    ] {
        if let Some(rest) = clean.strip_prefix(prefix) {
            if rest.split('/').count() == 2 {
                return Some(rest.to_owned());
            }
        }
    }
    None
}

#[derive(Debug, PartialEq, Eq)]
pub enum Visibility {
    Private,
    Public,
    Unknown,
}

/// Verify remote repository visibility via `gh repo view`. Unknown visibility stays local.
pub fn check_visibility(url: &str, slug: Option<&str>) -> Visibility {
    if is_public_memoria_url(url) {
        return Visibility::Public;
    }
    let Some(repo) = slug else {
        return Visibility::Unknown;
    };
    match run_gh(&[
        "repo",
        "view",
        repo,
        "--json",
        "isPrivate",
        "--jq",
        ".isPrivate",
    ]) {
        Ok(s) if s.trim() == "true" => Visibility::Private,
        Ok(s) if s.trim() == "false" => Visibility::Public,
        _ => Visibility::Unknown,
    }
}

/// Publish a data-only candidate commit through a private PR when direct push to `base_branch`
/// is rejected by branch protection (`pr_required`).
pub fn publish_protected_pr(
    remote: &str,
    base_branch: &str,
    remote_tip: &str,
    candidate_commit: &str,
) -> Result<Value> {
    let Some(url) = remote_url(remote)? else {
        return Ok(json!({
            "sync_state": "local_only",
            "remote_verified": false,
            "pr": null
        }));
    };
    let slug = parse_github_slug(&url);
    match check_visibility(&url, slug.as_deref()) {
        Visibility::Public => {
            return Err("refusing to publish personal data to public repository".into());
        }
        Visibility::Unknown => {
            return Ok(json!({
                "sync_state": "privacy_unverified",
                "remote_verified": false,
                "pr": null
            }));
        }
        Visibility::Private => {}
    }
    let repo = slug.unwrap();

    // Ensure candidate is strictly data-only against remote_tip before pushing any branch.
    if base_branch != "main" || remote_tip == candidate_commit {
        return Err("expected private main and a nonempty data change".into());
    }
    admit_outgoing(remote_tip, candidate_commit)?;
    let note_tree = oid(
        &[
            "rev-parse",
            "--verify",
            &format!("{candidate_commit}:note-data"),
        ],
        &[],
    )?;
    let short_tree = &note_tree[..note_tree.len().min(12)];
    let pr_branch = format!("memoria/pr-{short_tree}");

    // Push candidate branch without `--force`.
    let refspec = format!("{candidate_commit}:refs/heads/{pr_branch}");
    if git(&["push", "--", remote, &refspec], &[]).is_err() {
        // Check if remote already has the exact same commit on pr_branch (idempotent retry).
        let ls = git(
            &[
                "ls-remote",
                "--",
                remote,
                &format!("refs/heads/{pr_branch}"),
            ],
            &[],
        );
        let already_present = ls
            .ok()
            .and_then(|b| {
                String::from_utf8_lossy(&b)
                    .split_whitespace()
                    .next()
                    .map(|s| s == candidate_commit)
            })
            .unwrap_or(false);
        if !already_present {
            return Ok(json!({
                "sync_state": "awaiting_push",
                "remote_verified": false,
                "pr_branch": pr_branch,
                "pr": null
            }));
        }
    }

    // Open or reuse existing open PR for `pr_branch` (zero personal data in title/body!).
    let existing = run_gh(&[
        "pr",
        "list",
        "--repo",
        &repo,
        "--head",
        &pr_branch,
        "--state",
        "all",
        "--base",
        base_branch,
        "--json",
        "number,url,reviewDecision,state,headRefOid",
    ])?;
    let items: Vec<Value> =
        serde_json::from_str(&existing).map_err(|_| "invalid private PR listing")?;
    let mut pr_number: Option<u64> = None;
    let mut pr_url: Option<String> = None;
    let mut review_decision: Option<String> = None;
    if let Some(first) = items.first() {
        if first["state"] == "CLOSED"
            || first["state"] == "MERGED"
            || first["headRefOid"]
                .as_str()
                .is_some_and(|id| id != candidate_commit)
        {
            return Ok(
                json!({"sync_state": "pr_closed_or_changed", "remote_verified":false,
                "pr":first, "pr_branch":pr_branch}),
            );
        }
        pr_number = Some(first["number"].as_u64().ok_or("missing PR identity")?);
        pr_url = first["url"].as_str().map(str::to_owned);
        review_decision = first["reviewDecision"].as_str().map(str::to_owned);
    }
    let reused = pr_number.is_some();
    if pr_number.is_none() {
        let title = format!("chore(memoria): sync note-data ({short_tree})");
        let body = format!(
            "Automated data-only Memoria synchronization.\n\n- `note-data` tree: `{note_tree}`\n"
        );
        let created = run_gh(&[
            "pr",
            "create",
            "--repo",
            &repo,
            "--base",
            base_branch,
            "--head",
            &pr_branch,
            "--title",
            &title,
            "--body",
            &body,
        ])?;
        pr_url = Some(created.clone());
        if let Some(num) = created
            .rsplit('/')
            .next()
            .and_then(|s| s.parse::<u64>().ok())
        {
            pr_number = Some(num);
        }
    }

    // Request auto-merge where supported (never `--admin`, never bypasses review/checks).
    let pr_target = pr_number
        .map(|n| n.to_string())
        .unwrap_or_else(|| pr_branch.clone());
    let mut merge_res = run_gh(&[
        "pr",
        "merge",
        &pr_target,
        "--repo",
        &repo,
        "--auto",
        "--merge",
        "--match-head-commit",
        candidate_commit,
    ]);

    // Bounded foreground observation. No cached tracking ref can certify a failed fetch.
    for attempt in 0..8 {
        let Ok(tip) = pinned_main(remote) else {
            return Ok(
                json!({"sync_state":"main_unavailable","remote_verified":false,
                "pr_branch":pr_branch,"pr":{"number":pr_number,"url":pr_url,"reused":reused}}),
            );
        };
        let tree = oid(&["rev-parse", "--verify", &format!("{tip}:note-data")], &[]).ok();
        if tree.as_deref() == Some(note_tree.as_str()) && tip != remote_tip {
            return Ok(
                json!({"sync_state":"remotely_integrated", "remote_verified":true,
                "accepted_revision":tip, "pr_branch":pr_branch,
                "pr":{"number":pr_number,"url":pr_url,"reused":reused}}),
            );
        }
        let state = run_gh(&[
            "pr",
            "view",
            &pr_target,
            "--repo",
            &repo,
            "--json",
            "state,reviewDecision,mergeStateStatus,headRefOid,baseRefOid",
        ]);
        let Some(info) = state
            .ok()
            .and_then(|s| serde_json::from_str::<Value>(&s).ok())
        else {
            break;
        };
        if info["state"] == "MERGED" && info["headRefOid"] == candidate_commit {
            // Read after observing MERGED. The previous pin may predate the merge.
            let Ok(tip) = pinned_main(remote) else {
                return Ok(
                    json!({"sync_state":"main_unavailable","remote_verified":false,
                    "pr_branch":pr_branch,"pr":{"number":pr_number,"url":pr_url,"reused":reused}}),
                );
            };
            // The remote may already contain subsequent unrelated writes.
            // Only the caller with the complete logical request can confirm it.
            return Ok(
                json!({"sync_state":"merged_needs_readback","remote_verified":false,
                "merged_revision":tip,"pr_branch":pr_branch,
                "pr":{"number":pr_number,"url":pr_url,"reused":reused}}),
            );
        }
        if info["state"] != "OPEN"
            || info["headRefOid"] != candidate_commit
            || info["baseRefOid"] != remote_tip
        {
            return Ok(
                json!({"sync_state":"pr_closed_or_changed","remote_verified":false,
                "pr":{"number":pr_number,"url":pr_url,"reused":reused},"pr_branch":pr_branch}),
            );
        }
        if info["reviewDecision"] == "REVIEW_REQUIRED"
            || info["reviewDecision"] == "CHANGES_REQUESTED"
        {
            merge_res = Err("review required".into());
            break;
        }
        if info["mergeStateStatus"] == "CLEAN" {
            merge_res = run_gh(&[
                "pr",
                "merge",
                &pr_target,
                "--repo",
                &repo,
                "--merge",
                "--match-head-commit",
                candidate_commit,
            ]);
        }
        if attempt < 7 {
            std::thread::sleep(std::time::Duration::from_secs(1 << attempt.min(3)));
        }
    }

    let sync_state = match merge_res {
        Ok(msg) if msg.to_ascii_lowercase().contains("review") => "pr_awaiting_review",
        Ok(msg) if msg.to_ascii_lowercase().contains("check") => "pr_awaiting_checks",
        Ok(_) => {
            if review_decision.as_deref() == Some("REVIEW_REQUIRED") {
                "pr_awaiting_review"
            } else {
                "pr_open"
            }
        }
        Err(err) => {
            let low = err.to_ascii_lowercase();
            if low.contains("review") {
                "pr_awaiting_review"
            } else if low.contains("check") || low.contains("status") {
                "pr_awaiting_checks"
            } else {
                "pr_merge_denied"
            }
        }
    };

    Ok(json!({
        "sync_state": sync_state,
        "remote_verified": false,
        "pr_branch": pr_branch,
        "pr": {
            "number": pr_number,
            "url": pr_url,
            "reused": reused
        }
    }))
}
