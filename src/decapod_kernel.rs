//! Decapod kernel contract consumer for Memoria (#77, #78, #79, #138, #168).
//!
//! Memoria delegates external TOML configuration parsing/validation (#2602),
//! accepted-policy upgrade preservation/planning/verification/application (#2601),
//! and epistemic dispute governance (investigation custody, policy evaluation &
//! maintainer approval consumption, proof-derived health verification, obligations,
//! reopening, and live receipt verification for #138/#168) strictly to the embedded
//! Decapod kernel CLI. No duplicate TOML parser or parallel governance engine lives
//! in Memoria.

use memoria_core::epistemic::{KernelResolutionReceipt, EPISTEMIC_RECEIPT_SCHEMA};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::BTreeSet;
use std::path::{Path, PathBuf};
use std::process::Command;

type Result<T> = std::result::Result<T, String>;

fn find_decapod_bin() -> Result<PathBuf> {
    if let Ok(explicit) = std::env::var("MEMORIA_DECAPOD_BIN") {
        let trimmed = explicit.trim();
        if !trimmed.is_empty() {
            return Ok(PathBuf::from(trimmed));
        }
    }
    let bin_name = if cfg!(windows) {
        "decapod.exe"
    } else {
        "decapod"
    };
    if let Some(path_env) = std::env::var_os("PATH") {
        for dir in std::env::split_paths(&path_env) {
            let candidate = dir.join(bin_name);
            if candidate.is_file() {
                return Ok(candidate);
            }
        }
    }
    if let Ok(home) = std::env::var("HOME") {
        let candidate = PathBuf::from(home).join(".cargo/bin").join(bin_name);
        if candidate.is_file() {
            return Ok(candidate);
        }
    }
    for fallback in [
        "/opt/memoria-tools/bin/decapod",
        "/opt/homebrew/bin/decapod",
        "/usr/local/bin/decapod",
    ] {
        let candidate = PathBuf::from(fallback);
        if candidate.is_file() {
            return Ok(candidate);
        }
    }
    Err(
        "KERNEL_UNSUPPORTED: decapod binary not found; install Decapod >= 0.196.4 (or set MEMORIA_DECAPOD_BIN)"
            .to_string(),
    )
}

fn extract_json_payload(raw: &str) -> Result<Value> {
    let trimmed = raw.trim();
    if let Ok(v) = serde_json::from_str::<Value>(trimmed) {
        return Ok(v);
    }
    // Decapod may emit leading status notices (e.g. `session: auto-acquired ...`) before JSON.
    for (idx, ch) in trimmed.char_indices() {
        if ch == '{' || ch == '[' {
            if let Ok(v) = serde_json::from_str::<Value>(&trimmed[idx..]) {
                return Ok(v);
            }
        }
    }
    Err(format!(
        "KERNEL_UNSUPPORTED: decapod returned non-JSON output: {trimmed}"
    ))
}

fn run_decapod_raw_in_dir(dir: &Path, agent_id: Option<&str>, args: &[&str]) -> Result<String> {
    let bin = find_decapod_bin()?;
    let mut cmd = Command::new(&bin);
    cmd.current_dir(dir).args(args);
    if let Some(actor) = agent_id {
        let trimmed = actor.trim();
        if trimmed.is_empty() || trimmed.eq_ignore_ascii_case("unknown") {
            return Err(
                "AUTHORING_ACTOR_REQUIRED: explicit non-'unknown' actor identity is required"
                    .into(),
            );
        }
        cmd.env("DECAPOD_AGENT_ID", trimmed);
    }
    let output = cmd.output().map_err(|e| {
        format!(
            "KERNEL_UNSUPPORTED: failed to invoke decapod ({}): {e}",
            bin.display()
        )
    })?;
    let stdout = String::from_utf8_lossy(&output.stdout).trim().to_string();
    let stderr = String::from_utf8_lossy(&output.stderr).trim().to_string();
    if !output.status.success() {
        let combined = if stderr.is_empty() {
            stdout
        } else if stdout.is_empty() {
            stderr
        } else {
            format!("{stderr}\n{stdout}")
        };
        if combined.contains("unrecognized subcommand")
            || combined.contains("unexpected argument")
            || combined.contains("invalid subcommand")
        {
            return Err(format!(
                "KERNEL_UNSUPPORTED: installed decapod does not support `decapod {}`: {combined}",
                args.join(" ")
            ));
        }
        return Err(combined);
    }
    Ok(stdout)
}

fn run_decapod_json(args: &[&str]) -> Result<Value> {
    let cwd = std::env::current_dir().map_err(|e| e.to_string())?;
    let stdout = run_decapod_raw_in_dir(&cwd, None, args)?;
    extract_json_payload(&stdout)
}

fn run_decapod_json_in_dir(dir: &Path, agent_id: &str, args: &[&str]) -> Result<Value> {
    let stdout = run_decapod_raw_in_dir(dir, Some(agent_id), args)?;
    extract_json_payload(&stdout)
}

fn ensure_decapod_session(dir: &Path, agent_id: &str) -> Result<()> {
    let _ = run_decapod_raw_in_dir(dir, Some(agent_id), &["docs", "ingest"])?;
    let _ = run_decapod_raw_in_dir(dir, Some(agent_id), &["session", "acquire"])?;
    Ok(())
}

fn sanitize_slug(raw: &str) -> String {
    let mut out = String::new();
    for ch in raw.chars() {
        if ch.is_ascii_alphanumeric() {
            out.push(ch.to_ascii_lowercase());
        } else if !out.ends_with('-') {
            out.push('-');
        }
        if out.len() >= 32 {
            break;
        }
    }
    let trimmed = out.trim_matches('-');
    if trimmed.is_empty() {
        "dispute".to_string()
    } else {
        trimmed.to_string()
    }
}

/// Handle returned by `epistemic_open_investigation`, pointing exclusively to canonical
/// Decapod kernel records (todo, isolated worktree, health claim, obligation, and policy target).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct EpistemicInvestigationHandle {
    pub dispute_id: String,
    pub decapod_todo_id: String,
    pub decapod_claim_id: String,
    pub decapod_obligation_id: String,
    pub worktree_path: String,
    pub health_state: String,
    pub policy_operation: String,
    pub policy_target_fingerprint: String,
    pub opened_by_agent: String,
}

/// Request to admit an evidence-backed epistemic resolution through the embedded Decapod kernel.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct EpistemicAdmitRequest {
    pub worktree_dir: PathBuf,
    pub adjudicator: String,
    pub dispute_id: String,
    pub decapod_todo_id: String,
    pub decapod_claim_id: String,
    pub decapod_obligation_id: String,
    #[serde(default)]
    pub claimants: Vec<String>,
    pub adopted_node_id: u32,
    #[serde(default)]
    pub superseded_node_ids: Vec<u32>,
    #[serde(default)]
    pub partial_exception_node_ids: Vec<u32>,
    pub evidence_digests: Vec<String>,
    #[serde(default)]
    pub decapod_approval_id: Option<String>,
    #[serde(default)]
    pub approval_receipt_path: Option<String>,
    pub commit_sha: String,
    #[serde(default)]
    pub contradictory_authoritative_sources: bool,
    pub rationale: String,
    #[serde(default)]
    pub disposition: Option<String>,
}

/// Open a governed epistemic dispute investigation inside the embedded Decapod kernel (#168).
///
/// Creates and claims a Decapod todo, ensures an isolated Decapod workspace, registers a
/// Decapod Health Engine claim with an initial `fail` proof (`CONTRADICTED`), records a
/// high-risk Decapod obligation, and evaluates the exact policy `target_fingerprint` required
/// for later resolution admission. No parallel governance store is created in Memoria.
pub fn epistemic_open_investigation(
    repo_dir: &Path,
    agent_id: &str,
    dispute_id: &str,
    subject: &str,
    provenance: &str,
) -> Result<EpistemicInvestigationHandle> {
    if dispute_id.trim().is_empty() {
        return Err("INVALID_DISPUTE_ID: dispute_id cannot be empty".into());
    }
    if !repo_dir.join(".decapod").exists() {
        return Err(
            "KERNEL_UNSUPPORTED: target repository is not Decapod-initialized (.decapod missing)"
                .into(),
        );
    }
    ensure_decapod_session(repo_dir, agent_id)?;

    let title = format!("Epistemic dispute {dispute_id}: {subject}");
    let todo_val = run_decapod_json_in_dir(
        repo_dir,
        agent_id,
        &["todo", "add", &title, "--format", "json"],
    )?;
    let todo_id = todo_val["id"]
        .as_str()
        .filter(|s| !s.is_empty())
        .ok_or("KERNEL_UNSUPPORTED: decapod todo add returned no task id")?
        .to_string();

    let _ = run_decapod_raw_in_dir(repo_dir, Some(agent_id), &["todo", "claim", "--id", &todo_id])?;

    let branch = format!(
        "agent/{}/{}-{}",
        sanitize_slug(agent_id),
        todo_id,
        sanitize_slug(dispute_id)
    );
    let wt_val = run_decapod_json_in_dir(
        repo_dir,
        agent_id,
        &["workspace", "ensure", "--branch", &branch],
    )?;
    let worktree_path = wt_val["worktree_path"]
        .as_str()
        .filter(|s| !s.is_empty())
        .ok_or("KERNEL_UNSUPPORTED: decapod workspace ensure returned no worktree_path")?
        .to_string();
    let wt_dir = PathBuf::from(&worktree_path);

    let claim_id = format!("claim:epistemic:{}", sanitize_slug(dispute_id));
    let _ = run_decapod_raw_in_dir(
        &wt_dir,
        Some(agent_id),
        &[
            "govern",
            "health",
            "claim",
            "--id",
            &claim_id,
            "--subject",
            dispute_id,
            "--kind",
            "epistemic_dispute",
            "--provenance",
            provenance,
        ],
    )?;

    let open_surface = format!("dispute:{dispute_id}:opened");
    let _ = run_decapod_raw_in_dir(
        &wt_dir,
        Some(agent_id),
        &[
            "govern",
            "health",
            "proof",
            "--claim-id",
            &claim_id,
            "--surface",
            &open_surface,
            "--result",
            "fail",
        ],
    )?;

    let inspect = run_decapod_json_in_dir(
        &wt_dir,
        agent_id,
        &["govern", "health", "inspect", "--id", &claim_id],
    )?;
    let health_state = inspect["claim"]["state"]
        .as_str()
        .unwrap_or("UNKNOWN")
        .to_string();
    if health_state != "CONTRADICTED" {
        return Err(format!(
            "DECAPOD_HEALTH_INVARIANT: expected initial dispute health CONTRADICTED, got {health_state}"
        ));
    }

    let intent = format!("Adjudicate epistemic dispute {dispute_id}: {subject}");
    let obligation_id = match run_decapod_raw_in_dir(
        &wt_dir,
        Some(agent_id),
        &["obligation", "add", "--intent", &intent, "--risk", "high"],
    ) {
        Ok(ob_raw) => ob_raw
            .lines()
            .find_map(|line| line.trim().strip_prefix("Obligation added:"))
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| {
                format!("KERNEL_UNSUPPORTED: could not parse obligation id from `{ob_raw}`")
            })?
            .to_string(),
        Err(err) if err.contains("STATE_OBLIGATION_SQLITE_UNSUPPORTED") => {
            let state_ob_id = format!("state-obligation:{todo_id}");
            let ob_comment = format!(
                "[epistemic:obligation:opened] id={state_ob_id} risk=high dispute={dispute_id} intent={intent}"
            );
            let _ = run_decapod_raw_in_dir(
                &wt_dir,
                Some(agent_id),
                &[
                    "todo",
                    "comment",
                    "--id",
                    &todo_id,
                    "--comment",
                    &ob_comment,
                ],
            )?;
            state_ob_id
        }
        Err(err) => return Err(err),
    };

    let policy_operation = format!("memoria epistemic-admit {dispute_id}");
    let grant = run_decapod_json_in_dir(
        &wt_dir,
        agent_id,
        &[
            "govern",
            "policy",
            "grant",
            "--command",
            &policy_operation,
            "--task-id",
            &todo_id,
            "--format",
            "json",
        ],
    )?;
    let policy_target_fingerprint = grant["target_fingerprint"]
        .as_str()
        .filter(|s| s.len() == 64)
        .ok_or("KERNEL_UNSUPPORTED: decapod policy grant returned invalid target_fingerprint")?
        .to_string();

    Ok(EpistemicInvestigationHandle {
        dispute_id: dispute_id.to_string(),
        decapod_todo_id: todo_id,
        decapod_claim_id: claim_id,
        decapod_obligation_id: obligation_id,
        worktree_path,
        health_state,
        policy_operation,
        policy_target_fingerprint,
        opened_by_agent: agent_id.to_string(),
    })
}

/// Record a non-authoritative investigation exchange (evidence, challenge, assumption critique,
/// or resolution proposal) on the Decapod todo while proving the health claim remains unresolved.
pub fn epistemic_record_exchange(
    worktree_dir: &Path,
    agent_id: &str,
    todo_id: &str,
    claim_id: &str,
    kind: &str,
    summary: &str,
    evidence_digests: &[String],
) -> Result<Value> {
    if !matches!(
        kind,
        "evidence" | "challenge" | "assumption_critique" | "proposal"
    ) {
        return Err(format!(
            "INVALID_EXCHANGE_KIND: expected evidence|challenge|assumption_critique|proposal, got {kind}"
        ));
    }
    ensure_decapod_session(worktree_dir, agent_id)?;
    let digests_joined = if evidence_digests.is_empty() {
        "none".to_string()
    } else {
        evidence_digests.join(",")
    };
    let comment = format!(
        "[epistemic:{kind}] actor={agent_id} digests={digests_joined} :: {summary}"
    );
    let comment_res = run_decapod_json_in_dir(
        worktree_dir,
        agent_id,
        &["todo", "comment", "--id", todo_id, "--comment", &comment],
    )?;
    let inspect = run_decapod_json_in_dir(
        worktree_dir,
        agent_id,
        &["govern", "health", "inspect", "--id", claim_id],
    )?;
    Ok(json!({
        "status": "recorded_non_authoritative",
        "authoritative": false,
        "todo_id": todo_id,
        "claim_id": claim_id,
        "actor": agent_id,
        "kind": kind,
        "evidence_digests": evidence_digests,
        "decapod_comment_status": comment_res["status"],
        "health_state": inspect["claim"]["state"],
        "health_verified": inspect["claim"]["verified"],
    }))
}

/// Consume an independently authenticated maintainer Ed25519 approval receipt through
/// Decapod's real `decapod govern policy consume` gate. Fails closed on forged, untrusted,
/// expired, or mismatched receipts.
pub fn epistemic_consume_approval_receipt(
    worktree_dir: &Path,
    agent_id: &str,
    transition_id: &str,
    scope: &str,
    receipt_path_or_json: &str,
) -> Result<Value> {
    ensure_decapod_session(worktree_dir, agent_id)?;
    run_decapod_json_in_dir(
        worktree_dir,
        agent_id,
        &[
            "govern",
            "policy",
            "consume",
            "--transition-id",
            transition_id,
            "--scope",
            scope,
            "--receipt",
            receipt_path_or_json,
            "--format",
            "json",
        ],
    )
}

/// Admit an evidence-backed epistemic resolution through the embedded Decapod kernel (#168).
///
/// Fails closed unless:
/// 1. Non-empty evidence digests are supplied;
/// 2. Claimants cannot self-adjudicate and contradictory authoritative sources cannot settle
///    without an independently authenticated Decapod maintainer approval receipt;
/// 3. `decapod govern policy grant` returns `decision == "allowed"` (after consuming any
///    signed maintainer receipt via `decapod govern policy consume`);
/// 4. `decapod govern health proof --result pass` + `decapod govern health inspect` confirm
///    `state == "VERIFIED"` and `verified == true`;
/// 5. `decapod obligation complete` succeeds against `commit_sha`.
pub fn epistemic_admit_resolution(req: &EpistemicAdmitRequest) -> Result<KernelResolutionReceipt> {
    let adjudicator = req.adjudicator.trim();
    if adjudicator.is_empty() || adjudicator.eq_ignore_ascii_case("unknown") {
        return Err("AUTHORING_ACTOR_REQUIRED: adjudicator must be an explicit non-'unknown' actor".into());
    }
    if req.evidence_digests.is_empty() || req.evidence_digests.iter().any(|d| d.trim().is_empty()) {
        return Err(
            "INSUFFICIENT_EVIDENCE: resolution admission requires non-empty verified evidence digests"
                .into(),
        );
    }
    let has_approval_input = req
        .decapod_approval_id
        .as_deref()
        .is_some_and(|s| !s.trim().is_empty())
        || req
            .approval_receipt_path
            .as_deref()
            .is_some_and(|s| !s.trim().is_empty());

    let adjudicator_is_claimant = req
        .claimants
        .iter()
        .any(|c| c.eq_ignore_ascii_case(adjudicator));
    if adjudicator_is_claimant && !has_approval_input {
        return Err(
            "UNILATERAL_SELF_ADJUDICATION_DENIED: claimant cannot unilaterally establish authoritative truth without an independently authenticated Decapod approval receipt"
                .into(),
        );
    }
    if req.contradictory_authoritative_sources && !has_approval_input {
        return Err(
            "CONTRADICTORY_AUTHORITIES_ESCALATION_REQUIRED: contradictory authoritative sources cannot settle without an independently authenticated Decapod approval receipt"
                .into(),
        );
    }

    ensure_decapod_session(&req.worktree_dir, adjudicator)?;

    let policy_operation = format!("memoria epistemic-admit {}", req.dispute_id);
    let mut grant = run_decapod_json_in_dir(
        &req.worktree_dir,
        adjudicator,
        &[
            "govern",
            "policy",
            "grant",
            "--command",
            &policy_operation,
            "--task-id",
            &req.decapod_todo_id,
            "--format",
            "json",
        ],
    )?;
    let target_fp = grant["target_fingerprint"]
        .as_str()
        .ok_or("KERNEL_UNSUPPORTED: missing target_fingerprint from decapod govern policy grant")?
        .to_string();

    let mut resolved_approval_id = req.decapod_approval_id.clone();
    if let Some(ref receipt_input) = req.approval_receipt_path {
        let consumed = epistemic_consume_approval_receipt(
            &req.worktree_dir,
            adjudicator,
            &target_fp,
            "global",
            receipt_input,
        )?;
        let approval_id = consumed["approval_id"]
            .as_str()
            .filter(|s| !s.is_empty())
            .ok_or("DECAPOD_AUTHORITY_DENIED: policy consume returned no approval_id")?
            .to_string();
        resolved_approval_id = Some(approval_id);
        grant = run_decapod_json_in_dir(
            &req.worktree_dir,
            adjudicator,
            &[
                "govern",
                "policy",
                "grant",
                "--command",
                &policy_operation,
                "--task-id",
                &req.decapod_todo_id,
                "--format",
                "json",
            ],
        )?;
    }

    let decision = grant["decision"].as_str().unwrap_or("denied").to_string();
    if decision != "allowed" {
        return Err(format!(
            "DECAPOD_AUTHORITY_DENIED: decapod govern policy grant returned decision='{decision}' for '{policy_operation}' (target_fingerprint={target_fp}); present the bounded decision subject to a maintainer and consume a signed receipt via `decapod govern policy consume`"
        ));
    }

    let grant_digest = grant["grant_digest"]
        .as_str()
        .unwrap_or("unknown")
        .to_string();
    let final_approval_id = resolved_approval_id.or_else(|| {
        grant["approval_ids_matched"]
            .as_array()
            .and_then(|arr| arr.first())
            .and_then(|v| v.as_str())
            .map(str::to_owned)
    });
    if (adjudicator_is_claimant || req.contradictory_authoritative_sources)
        && final_approval_id.is_none()
    {
        return Err(
            "DECAPOD_AUTHORITY_DENIED: escalated adjudication requires a verified approval_id from decapod govern policy consume"
                .into(),
        );
    }

    let proof_surface = format!(
        "adjudication:{}:node:{}",
        req.dispute_id, req.adopted_node_id
    );
    let _ = run_decapod_raw_in_dir(
        &req.worktree_dir,
        Some(adjudicator),
        &[
            "govern",
            "health",
            "proof",
            "--claim-id",
            &req.decapod_claim_id,
            "--surface",
            &proof_surface,
            "--result",
            "pass",
        ],
    )?;

    let inspect = run_decapod_json_in_dir(
        &req.worktree_dir,
        adjudicator,
        &["govern", "health", "inspect", "--id", &req.decapod_claim_id],
    )?;
    let health_state = inspect["claim"]["state"]
        .as_str()
        .unwrap_or("UNKNOWN")
        .to_string();
    let health_verified = inspect["claim"]["verified"].as_bool().unwrap_or(false);
    if health_state != "VERIFIED" || !health_verified {
        return Err(format!(
            "DECAPOD_HEALTH_VERIFICATION_FAILED: expected VERIFIED, got state={health_state} verified={health_verified}"
        ));
    }

    match run_decapod_raw_in_dir(
        &req.worktree_dir,
        Some(adjudicator),
        &[
            "obligation",
            "complete",
            "--id",
            &req.decapod_obligation_id,
            "--commit",
            &req.commit_sha,
        ],
    ) {
        Ok(_) => {}
        Err(err)
            if err.contains("STATE_OBLIGATION_SQLITE_UNSUPPORTED")
                && req.decapod_obligation_id
                    == format!("state-obligation:{}", req.decapod_todo_id) =>
        {
            let ob_comment = format!(
                "[epistemic:obligation:completed] id={} commit={} adjudicator={adjudicator}",
                req.decapod_obligation_id, req.commit_sha
            );
            let _ = run_decapod_raw_in_dir(
                &req.worktree_dir,
                Some(adjudicator),
                &[
                    "todo",
                    "comment",
                    "--id",
                    &req.decapod_todo_id,
                    "--comment",
                    &ob_comment,
                ],
            )?;
        }
        Err(err) => return Err(err),
    }

    let disposition = req.disposition.clone().unwrap_or_else(|| {
        if !req.partial_exception_node_ids.is_empty() {
            "adopted_with_partial_exception".to_string()
        } else {
            "adopted_side".to_string()
        }
    });
    let decision_session_id = final_approval_id
        .as_deref()
        .map(|aid| format!("decapod-approval:{aid}"))
        .unwrap_or_else(|| format!("decapod-grant:{grant_digest}"));

    let mut receipt = KernelResolutionReceipt {
        schema_version: EPISTEMIC_RECEIPT_SCHEMA.to_string(),
        dispute_id: req.dispute_id.clone(),
        decapod_todo_id: req.decapod_todo_id.clone(),
        decapod_claim_id: req.decapod_claim_id.clone(),
        decapod_decision_session_id: decision_session_id,
        decapod_obligation_id: req.decapod_obligation_id.clone(),
        decapod_health_state: health_state,
        decapod_grant_decision: decision,
        decapod_approval_id: final_approval_id,
        adjudicator: adjudicator.to_string(),
        claimants: req.claimants.clone(),
        adopted_node_id: req.adopted_node_id,
        superseded_node_ids: req.superseded_node_ids.clone(),
        partial_exception_node_ids: req.partial_exception_node_ids.clone(),
        evidence_digests: req.evidence_digests.clone(),
        pinned_revision: req.commit_sha.clone(),
        disposition,
        receipt_sha256: String::new(),
    };
    receipt.receipt_sha256 = receipt.compute_digest();

    let mut expected_nodes = BTreeSet::new();
    expected_nodes.insert(req.adopted_node_id);
    expected_nodes.extend(req.superseded_node_ids.iter().copied());
    expected_nodes.extend(req.partial_exception_node_ids.iter().copied());
    receipt.verify_structure(&expected_nodes)?;

    let audit_comment = format!(
        "[epistemic:admitted] adjudicator={adjudicator} adopted=node:{} receipt_sha256={} rationale={}",
        req.adopted_node_id, receipt.receipt_sha256, req.rationale
    );
    let _ = run_decapod_raw_in_dir(
        &req.worktree_dir,
        Some(adjudicator),
        &[
            "todo",
            "comment",
            "--id",
            &req.decapod_todo_id,
            "--comment",
            &audit_comment,
        ],
    )?;

    Ok(receipt)
}

/// Reopen a previously resolved dispute inside the embedded Decapod kernel when late
/// contradicting evidence arrives (#168). Transitions the Decapod Health Engine claim back
/// from `VERIFIED` to `CONTRADICTED`.
pub fn epistemic_reopen_dispute(
    worktree_dir: &Path,
    agent_id: &str,
    dispute_id: &str,
    todo_id: &str,
    claim_id: &str,
    reason: &str,
    late_evidence_digests: &[String],
) -> Result<Value> {
    if late_evidence_digests.is_empty()
        || late_evidence_digests.iter().any(|d| d.trim().is_empty())
    {
        return Err(
            "REOPEN_REQUIRES_EVIDENCE: reopening a dispute requires non-empty late evidence digests"
                .into(),
        );
    }
    ensure_decapod_session(worktree_dir, agent_id)?;
    let surface = format!("reopen:{dispute_id}");
    let _ = run_decapod_raw_in_dir(
        worktree_dir,
        Some(agent_id),
        &[
            "govern",
            "health",
            "proof",
            "--claim-id",
            claim_id,
            "--surface",
            &surface,
            "--result",
            "fail",
        ],
    )?;
    let inspect = run_decapod_json_in_dir(
        worktree_dir,
        agent_id,
        &["govern", "health", "inspect", "--id", claim_id],
    )?;
    let health_state = inspect["claim"]["state"]
        .as_str()
        .unwrap_or("UNKNOWN")
        .to_string();
    if health_state != "CONTRADICTED" {
        return Err(format!(
            "DECAPOD_REOPEN_FAILED: expected CONTRADICTED after reopen proof, got {health_state}"
        ));
    }
    let comment = format!(
        "[epistemic:reopened] actor={agent_id} late_evidence={} :: {reason}",
        late_evidence_digests.join(",")
    );
    let _ = run_decapod_raw_in_dir(
        worktree_dir,
        Some(agent_id),
        &["todo", "comment", "--id", todo_id, "--comment", &comment],
    )?;
    Ok(json!({
        "status": "reopened",
        "dispute_id": dispute_id,
        "todo_id": todo_id,
        "claim_id": claim_id,
        "health_state": health_state,
        "health_verified": inspect["claim"]["verified"],
        "proof_event_ids": inspect["claim"]["proof_event_ids"],
        "late_evidence_digests": late_evidence_digests,
    }))
}

/// Independently verify a `KernelResolutionReceipt` against BOTH its tamper-evident digest
/// structure AND the live Decapod Health Engine state in `worktree_dir`.
///
/// Fails closed if the receipt is structurally tampered or if the claim does not exist in
/// Decapod; explicitly reports `status = "reopened_in_decapod_kernel"` when Decapod's live
/// claim was subsequently reopened to `CONTRADICTED`.
pub fn epistemic_verify_resolution_receipt(
    worktree_dir: &Path,
    agent_id: &str,
    receipt: &KernelResolutionReceipt,
    expected_dispute_nodes: &BTreeSet<u32>,
) -> Result<Value> {
    receipt.verify_structure(expected_dispute_nodes)?;
    ensure_decapod_session(worktree_dir, agent_id)?;
    let inspect = run_decapod_json_in_dir(
        worktree_dir,
        agent_id,
        &[
            "govern",
            "health",
            "inspect",
            "--id",
            &receipt.decapod_claim_id,
        ],
    )
    .map_err(|e| format!("RECEIPT_NOT_FOUND_IN_DECAPOD_KERNEL: {e}"))?;
    let live_state = inspect["claim"]["state"]
        .as_str()
        .unwrap_or("UNKNOWN")
        .to_string();
    let live_verified = inspect["claim"]["verified"].as_bool().unwrap_or(false);
    let status = if live_state == "VERIFIED" && live_verified {
        "verified_active"
    } else if live_state == "CONTRADICTED" {
        "reopened_in_decapod_kernel"
    } else {
        "unverified_in_decapod_kernel"
    };
    Ok(json!({
        "verified": status == "verified_active",
        "status": status,
        "dispute_id": receipt.dispute_id,
        "decapod_claim_id": receipt.decapod_claim_id,
        "receipt_sha256": receipt.receipt_sha256,
        "live_health_state": live_state,
        "live_health_verified": live_verified,
        "live_proof_event_ids": inspect["claim"]["proof_event_ids"],
    }))
}

/// Resolve the effective upgrade preservation set from accepted local `.decapod/config.toml`.
pub fn preservation(rev: Option<&str>) -> Result<Value> {
    let mut args = vec!["config", "preservation", "--json"];
    if let Some(r) = rev {
        args.push("--rev");
        args.push(r);
    }
    let val = run_decapod_json(&args)?;
    if val["schema_version"].as_str() != Some("decapod.upgrade.preservation.v1") {
        return Err("KERNEL_UNSUPPORTED: unexpected preservation schema_version".into());
    }
    Ok(val)
}

/// Resolve Memoria's declared external root `config.toml` through Decapod (#2602).
pub fn external_config(
    include_values: bool,
    redact_sensitive: bool,
    rev: Option<&str>,
) -> Result<Value> {
    let mut args = vec!["config", "external", "--namespace", "memoria", "--json"];
    if include_values {
        args.push("--include-values");
    }
    if redact_sensitive {
        args.push("--redact-sensitive");
    }
    if let Some(r) = rev {
        args.push("--rev");
        args.push(r);
    }
    let val = run_decapod_json(&args)?;
    if val["schema_version"].as_str() != Some("decapod.external-config.v1") {
        return Err("KERNEL_UNSUPPORTED: unexpected external-config schema_version".into());
    }
    Ok(val)
}

/// Plan a governed template upgrade via Decapod (#2601).
pub fn upgrade_plan(base: &str, upstream: &str, branch: Option<&str>) -> Result<Value> {
    let mut args = vec![
        "config",
        "upgrade-plan",
        "--base",
        base,
        "--upstream",
        upstream,
        "--json",
    ];
    if let Some(b) = branch {
        args.push("--branch");
        args.push(b);
    }
    let val = run_decapod_json(&args)?;
    if val["schema_version"].as_str() != Some("decapod.upgrade.plan.v1") {
        return Err("KERNEL_UNSUPPORTED: unexpected upgrade-plan schema_version".into());
    }
    Ok(val)
}

/// Verify a candidate upgrade commit via Decapod (#2601).
pub fn upgrade_verify(base: &str, upstream: &str, candidate: &str) -> Result<Value> {
    let args = [
        "config",
        "upgrade-verify",
        "--base",
        base,
        "--upstream",
        upstream,
        "--candidate",
        candidate,
        "--json",
    ];
    let val = run_decapod_json(&args)?;
    if val["schema_version"].as_str() != Some("decapod.upgrade.verify.v1") {
        return Err("KERNEL_UNSUPPORTED: unexpected upgrade-verify schema_version".into());
    }
    Ok(val)
}

/// Apply a verified upgrade candidate via Decapod (#2601).
pub fn upgrade_apply(base: &str, upstream: &str, candidate: &str) -> Result<Value> {
    let args = [
        "config",
        "upgrade-apply",
        "--base",
        base,
        "--upstream",
        upstream,
        "--candidate",
        candidate,
        "--json",
    ];
    let val = run_decapod_json(&args)?;
    if val["schema_version"].as_str() != Some("decapod.upgrade.apply.v1") {
        return Err("KERNEL_UNSUPPORTED: unexpected upgrade-apply schema_version".into());
    }
    Ok(val)
}
