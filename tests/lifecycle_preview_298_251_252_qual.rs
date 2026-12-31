//! End-to-end qualification and regression suite for:
//! - #298: Read-only lifecycle preview, holds, forgetting vs withdrawal, net storage accounting
//! - #251: Batch cited revisions -> visible correction paths + decision reversal rationale (30 -> 7 -> 30)
//! - #252: Multi-assertion shared-origin provenance + counterfactual withdrawal + summary blocking
//! - #299: `git cat-file --batch` stdin/stdout pipe deadlock elimination
//! - #243 / #288 / #244: Delivery ledger, reliance attribution, consolidation, conflict & recovery qualification

use memoria::{
    lifecycle_delivery::{DeliveryCandidate, SessionDeliveryLedger},
    relevance::{save_link_in, why_now_in, SaveLinkRequest, WhyNowRequest},
    store::with_repo_root,
    views::{
        build_scoped_context_pack, DeliveredEvidenceRecord, ScopedContextPackRequest,
        VerificationClaimRecord,
    },
};
use serde_json::{json, Value};
use std::{
    fs,
    io::Write,
    path::{Path, PathBuf},
    process::{Command, Stdio},
    sync::atomic::{AtomicUsize, Ordering},
    time::{SystemTime, UNIX_EPOCH},
};

static TEST_SEQ: AtomicUsize = AtomicUsize::new(0);

struct TempRepo(PathBuf);
impl TempRepo {
    fn new(tag: &str) -> Self {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let seq = TEST_SEQ.fetch_add(1, Ordering::Relaxed);
        let p = std::env::temp_dir().join(format!(
            "memoria-qual-298-{tag}-{}-{nanos}-{seq}",
            std::process::id()
        ));
        fs::create_dir_all(&p).unwrap();
        let repo = Self(p);
        git_ok(&repo.0, &["init", "-q", "-b", "main"]);
        git_ok(&repo.0, &["config", "user.name", "Synthetic Qual"]);
        git_ok(&repo.0, &["config", "user.email", "qual@example.invalid"]);
        fs::write(repo.0.join("README.md"), "# Synthetic Store\n").unwrap();
        git_ok(&repo.0, &["add", "README.md"]);
        git_ok(&repo.0, &["commit", "-qm", "init"]);
        repo
    }
    fn path(&self) -> &Path {
        &self.0
    }
}
impl Drop for TempRepo {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn bin() -> &'static str {
    env!("CARGO_BIN_EXE_memoria")
}

fn full_14d(sensitivity: u8, node_kind: u8, derivation_kind: u8) -> Value {
    json!({
        "schema_version": 2,
        "fields": {
            "importance": 2,
            "priority": 1,
            "relation_weight": "unknown",
            "relation_depth": "unknown",
            "source_value": 2,
            "confidence": 2,
            "durability": 2,
            "sensitivity": sensitivity,
            "node_kind": node_kind,
            "source_kind": 2,
            "knowledge_kind": 0,
            "temporal_kind": 2,
            "derivation_kind": derivation_kind,
            "maintenance_state": 0
        }
    })
}

fn run_env(
    dir: &Path,
    program: &str,
    args: &[&str],
    input: &[u8],
    extra_env: &[(&str, &str)],
    expect_ok: bool,
) -> Vec<u8> {
    let mut cmd = Command::new(program);
    for (k, _) in std::env::vars_os() {
        let s = k.to_string_lossy();
        if s.starts_with("GIT_") || s.starts_with("MEMORIA_") {
            cmd.env_remove(k);
        }
    }
    cmd.current_dir(dir)
        .args(args)
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env("GIT_CONFIG_GLOBAL", "/dev/null")
        .env("GIT_AUTHOR_NAME", "Synthetic Qual")
        .env("GIT_AUTHOR_EMAIL", "qual@example.invalid")
        .env("GIT_COMMITTER_NAME", "Synthetic Qual")
        .env("GIT_COMMITTER_EMAIL", "qual@example.invalid")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    for &(k, v) in extra_env {
        cmd.env(k, v);
    }
    let mut child = cmd.spawn().unwrap();
    if !input.is_empty() {
        child.stdin.take().unwrap().write_all(input).unwrap();
    } else {
        drop(child.stdin.take());
    }
    let out = child.wait_with_output().unwrap();
    assert_eq!(
        out.status.success(),
        expect_ok,
        "cmd={program} {args:?}\nstdout={}\nstderr={}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    if expect_ok {
        out.stdout
    } else {
        out.stderr
    }
}

fn git_ok(dir: &Path, args: &[&str]) -> String {
    String::from_utf8(run_env(dir, "git", args, &[], &[], true))
        .unwrap()
        .trim()
        .to_string()
}

fn cli_env(dir: &Path, args: &[&str], stdin: Option<&Value>, extra_env: &[(&str, &str)], ok: bool) -> Value {
    let bytes = stdin.map(|v| serde_json::to_vec(v).unwrap()).unwrap_or_default();
    let out = run_env(dir, bin(), args, &bytes, extra_env, ok);
    serde_json::from_slice(&out).unwrap_or_else(|_| json!({"raw": String::from_utf8_lossy(&out)}))
}

fn capture_at(dir: &Path, mut req: Value, commit_unix: u64) -> String {
    let base = git_ok(dir, &["rev-parse", "HEAD"]);
    req["version"] = json!(2);
    req["base"] = json!(base);
    let ts = format!("{commit_unix} +0000");
    let out = cli_env(
        dir,
        &["capture"],
        Some(&req),
        &[("GIT_AUTHOR_DATE", &ts), ("GIT_COMMITTER_DATE", &ts)],
        true,
    );
    let branch = out["branch"].as_str().unwrap();
    git_ok(dir, &["merge", "--ff-only", branch]);
    git_ok(dir, &["rev-parse", "HEAD"])
}

fn assert_mcp_matches_cli(mcp_structured: &Value, cli_value: &Value) {
    assert_eq!(mcp_structured["timed_out"], false);
    assert_eq!(mcp_structured["partial_failure"], false);
    let mut normalized = mcp_structured.clone();
    if let Some(obj) = normalized.as_object_mut() {
        obj.remove("timed_out");
        obj.remove("partial_failure");
    }
    assert_eq!(normalized, *cli_value);
}

#[test]
fn red_baseline_298_recent_correction_to_old_event_must_not_age_out() {
    let repo = TempRepo::new("298-recent-corr");
    fs::create_dir_all(repo.path().join(".decapod")).unwrap();
    fs::write(
        repo.path().join(".decapod/config.toml"),
        "schema_version = \"1.0.0\"\n\n[repo]\nproduct_name = \"Memoria\"\nproduct_summary = \"Synthetic test store\"\nproduct_type = \"application\"\nprimary_languages = [\"rust\"]\n\n[[external_configs]]\nnamespace = \"memoria\"\npath = \"config.toml\"\npresence = \"optional\"\nprecedence = 10\nprotect_on_upgrade = true\ndescription = \"Owner-managed retention policy\"\n\n[external_configs.fields.\"retention.default_days\"]\ntype = \"integer\"\nmin = 0\nmax = 36500\n\n[external_configs.fields.\"retention.mode\"]\ntype = \"string\"\nallowed_values = [\"keep\", \"archive\", \"preview\"]\n\n[external_configs.fields.\"retention.auto_purge\"]\ntype = \"boolean\"\n",
    )
    .unwrap();
    fs::write(
        repo.path().join("config.toml"),
        "[retention]\ndefault_days = 30\nmode = \"preview\"\nauto_purge = false\n",
    )
    .unwrap();
    git_ok(repo.path(), &["add", ".decapod/config.toml", "config.toml"]);
    git_ok(repo.path(), &["commit", "-qm", "config"]);

    // 2026-12-19T00:00:00Z = 1797638400, 2026-12-20T00:00:00Z = 1797724800
    // Event occurred 10 years ago ("2016-01-01"), recorded & corrected TODAY (2026-12-19).
    let _rev = capture_at(
        repo.path(),
        json!({
            "branch": "recent-correction-old-event",
            "sources": {"1": "historical-ledger"},
            "times": {"1": "2016-01-01"},
            "labels": {"1": "audit"},
            "nodes": [{
                "id": 10,
                "payload": "Correction recorded today clarifying a 2016-01-01 boundary incident.",
                "source": 1,
                "time": 1,
                "classification": full_14d(1, 1, 0),
                "context": {"provenance": "audit-correction", "labels": [1], "edges": []}
            }]
        }),
        1_797_638_400,
    );

    let preview = cli_env(
        repo.path(),
        &["retention-preview", "HEAD", "1797724800"],
        None,
        &[],
        true,
    );
    let eligible = preview["eligible_for_retention_action"].as_array().unwrap();
    assert!(
        eligible.is_empty(),
        "a recently recorded correction to a 10-year-old event MUST NOT be flagged eligible for retention action: {preview}"
    );
}

#[test]
fn red_baseline_298_243_dismissal_and_dormant_must_not_report_withdrawn_or_archived() {
    let repo = TempRepo::new("298-att-vs-withdraw");
    let rev1 = capture_at(
        repo.path(),
        json!({
            "branch": "notes",
            "sources": {"1": "ops-log"},
            "times": {"1": "2026-12-10T00:00:00Z"},
            "labels": {"1": "ops"},
            "nodes": [
                {
                    "id": 1,
                    "payload": "Dismissed cooling reminder about cobalt valve calibration checks.",
                    "source": 1,
                    "time": 1,
                    "classification": full_14d(1, 1, 0),
                    "context": {"provenance": "user", "labels": [1], "edges": []}
                },
                {
                    "id": 2,
                    "payload": "Dormant reminder about tungsten backup turbine telemetry.",
                    "source": 1,
                    "time": 1,
                    "classification": full_14d(1, 1, 0),
                    "context": {"provenance": "user", "labels": [1], "edges": []}
                }
            ],
            "attention": {"1": "dismissed", "2": "dormant"}
        }),
        1_797_000_000,
    );

    save_link_in(
        repo.path(),
        &SaveLinkRequest {
            link_id: Some("doc-att".into()),
            url: Some("https://example.invalid/att".into()),
            title: Some("Valve and Turbine Ops".into()),
            raw_text: "Cobalt valve calibration and tungsten backup turbine telemetry.".into(),
            user_commentary: None,
            revision: rev1.clone(),
            now: 1_797_000_100,
            max_sensitivity: Some(2),
            skip_enrichment: false,
        },
        None,
    )
    .unwrap();

    let out = why_now_in(
        repo.path(),
        &WhyNowRequest {
            link_id: "doc-att".into(),
            revision: rev1,
            max_sensitivity: Some(2),
            now: 1_797_000_200,
            record: false,
        },
        None,
    )
    .unwrap();

    let reasons = &out["excluded_evidence_reasons"];
    assert_eq!(
        reasons["withdrawn"].as_u64().unwrap_or(0),
        0,
        "Attention::Dismissed MUST NOT be conflated with withdrawn evidence: {out}"
    );
    assert_eq!(
        reasons["archived"].as_u64().unwrap_or(0),
        0,
        "Attention::Dormant alone MUST NOT be conflated with physical archive transition: {out}"
    );
}

#[test]
fn red_baseline_243_session_delivery_ledger_aba_restoration_and_stale_digest() {
    let mut ledger = SessionDeliveryLedger::new();
    let v1 = DeliveryCandidate::new("rec-1", "one", "current");
    let d1 = ledger.filter_delivery("scope-a", 1, &[v1]);
    assert_eq!(d1.delivered.len(), 1);

    let mut v2 = DeliveryCandidate::new("rec-1", "two", "corrected");
    v2.is_status_or_correction_update = true;
    let d2 = ledger.filter_delivery("scope-a", 1, &[v2]);
    assert_eq!(d2.delivered.len(), 1);

    // Control 1: A -> B -> A restoration MUST resurface once, and only suppress an identical retry!
    let mut v3_restored = DeliveryCandidate::new("rec-1", "one", "current");
    v3_restored.is_status_or_correction_update = true;
    let d3 = ledger.filter_delivery("scope-a", 1, &[v3_restored.clone()]);
    assert_eq!(
        d3.delivered.len(),
        1,
        "A -> B -> A restoration MUST resurface once: {d3:?}"
    );
    let d3_retry = ledger.filter_delivery("scope-a", 1, &[v3_restored]);
    assert_eq!(d3_retry.delivered.len(), 0);

    // Control 2: Mutating `content` while retaining stale `record_content_sha256` MUST NOT suppress!
    let mut stale_digest_cand = DeliveryCandidate::new("rec-1", "one", "current");
    stale_digest_cand.content = "three mutated bytes with stale optional digest".into();
    stale_digest_cand.is_status_or_correction_update = true;
    let d4 = ledger.filter_delivery("scope-a", 1, &[stale_digest_cand]);
    assert_eq!(
        d4.delivered.len(),
        1,
        "changed content bytes with stale optional digest MUST NOT be silently suppressed: {d4:?}"
    );
}

#[test]
fn red_baseline_243_storeless_delivery_and_unperformed_verification_check() {
    let repo = TempRepo::new("243-reliance");
    let rev = capture_at(
        repo.path(),
        json!({
            "branch": "n1",
            "sources": {"1": "runbook"},
            "times": {"1": "2026-12-10T00:00:00Z"},
            "labels": {"1": "project:alpha"},
            "nodes": [{
                "id": 1,
                "payload": "Alpha deployment uses port 8443.",
                "source": 1,
                "time": 1,
                "classification": full_14d(1, 1, 0),
                "context": {"provenance": "ops", "labels": [1], "edges": []}
            }]
        }),
        1_797_000_000,
    );

    let pack = with_repo_root(repo.path(), || {
        let snap = memoria::store::Snapshot::load(&rev)?;
        let digest = memoria::retrieval::record_digest(&snap, 1)?;
        build_scoped_context_pack(&ScopedContextPackRequest {
            revision: rev.clone(),
            project: Some("alpha".into()),
            max_sensitivity: Some(1),
            include_reliance: true,
            delivered_evidence: vec![DeliveredEvidenceRecord {
                store: None, // storeless delivery!
                revision: rev.clone(),
                node_id: 1,
                record_sha256: digest.clone(),
                selection_digest: None,
                recipient: None,
                budget_items: None,
            }],
            verification_claims: vec![VerificationClaimRecord {
                check_id: "unperformed-check".into(),
                store: None,
                revision: rev.clone(),
                node_id: 1,
                record_sha256: digest,
                outcome: "passed".into(),
                verified_at: None, // unperformed check!
            }],
            ..Default::default()
        })
    })
    .unwrap();

    let rel = &pack["reliance_recovery"];
    let caller_del = rel["delivered_facts"]
        .as_array()
        .unwrap()
        .iter()
        .find(|d| d["source"] == "caller_delivery_receipt")
        .unwrap();
    assert_eq!(
        caller_del["store_matches_current"],
        json!(false),
        "storeless delivery MUST NOT be assigned to the inspected store: {caller_del}"
    );
    assert!(
        caller_del["store"].is_null(),
        "storeless delivery MUST preserve null store: {caller_del}"
    );

    let vc = &rel["verification_status"][0];
    assert_eq!(
        vc["credit_granted"],
        json!(false),
        "unperformed verification check (verified_at=None / store=None) MUST NOT be labeled verified: {vc}"
    );
}

#[test]
fn red_baseline_252_withdrawn_source_must_not_return_through_two_hop_summary() {
    let repo = TempRepo::new("252-summary-block");
    let _rev1 = capture_at(
        repo.path(),
        json!({
            "branch": "chain",
            "sources": {"1": "lab-exp-1", "2": "summary-agent"},
            "times": {"1": "2026-12-10T00:00:00Z"},
            "labels": {"1": "project:alpha", "2": "summary"},
            "nodes": [
                {
                    "id": 1,
                    "payload": "Experiment-X measured beryllium cache TTL as 99 seconds.",
                    "source": 1,
                    "time": 1,
                    "classification": full_14d(1, 1, 0),
                    "context": {"provenance": "lab-exp-1", "labels": [1], "edges": []}
                },
                {
                    "id": 2,
                    "payload": "Conclusion: set beryllium cache TTL to 99 seconds.",
                    "source": 2,
                    "time": 1,
                    "classification": full_14d(1, 1, 2),
                    "context": {"provenance": "agent-synth", "labels": [1], "edges": [{"kind": "derived_from", "target": 1}]}
                },
                {
                    "id": 3,
                    "payload": "Consolidated session summary: beryllium cache TTL is 99 seconds.",
                    "source": 2,
                    "time": 1,
                    "classification": full_14d(1, 1, 2),
                    "context": {"provenance": "agent-summary", "labels": [1, 2], "edges": [{"kind": "derived_from", "target": 2}]}
                }
            ]
        }),
        1_797_000_000,
    );

    // Withdraw primary source 1.
    let rev2 = capture_at(
        repo.path(),
        json!({
            "branch": "withdraw-1",
            "bitemporal": {
                "1": {
                    "status": {"state": "withdrawn", "withdrawn_at": 1797000500, "reason": "instrument miscalibrated"}
                }
            }
        }),
        1_797_000_500,
    );

    let pack = with_repo_root(repo.path(), || {
        build_scoped_context_pack(&ScopedContextPackRequest {
            revision: rev2.clone(),
            project: Some("alpha".into()),
            query: Some("beryllium cache TTL".into()),
            max_sensitivity: Some(1),
            max_items: 5,
            ..Default::default()
        })
    })
    .unwrap();

    // Neither conclusion 2 nor 2-hop summary 3 may be returned as a current supported answer!
    assert!(
        pack["current_answer"].is_null(),
        "withdrawn source MUST NOT return as current_answer through 1-hop conclusion or 2-hop summary: {pack}"
    );
    for bucket in ["stable_facts", "session_summaries"] {
        for item in pack[bucket].as_array().unwrap() {
            assert_eq!(
                item["applicability_uncertain"],
                json!(true),
                "derived node losing its last sufficient basis MUST be marked non-current/unsupported: {item}"
            );
        }
    }
}

#[test]
fn red_baseline_298_forgetting_newest_instruction_must_hide_it_and_never_revive_predecessor() {
    let repo = TempRepo::new("298-forget-v3");
    let rev = capture_at(
        repo.path(),
        json!({
            "branch": "three-revs",
            "sources": {"1": "policy"},
            "times": {"1": "2026-12-10T00:00:00Z"},
            "labels": {"1": "project:alpha"},
            "nodes": [
                {
                    "id": 1,
                    "payload": "Retention window instruction: keep 30 days.",
                    "source": 1,
                    "time": 1,
                    "classification": full_14d(1, 2, 0),
                    "context": {"provenance": "owner", "labels": [1], "edges": []}
                },
                {
                    "id": 2,
                    "payload": "Retention window instruction: change to 7 days.",
                    "source": 1,
                    "time": 1,
                    "classification": full_14d(1, 2, 0),
                    "context": {"provenance": "owner", "labels": [1], "edges": [{"kind": "supersedes", "target": 1, "reason": "tighten"}]}
                },
                {
                    "id": 3,
                    "payload": "Retention window instruction: return to 30 days for compliance.",
                    "source": 1,
                    "time": 1,
                    "classification": full_14d(1, 2, 0),
                    "context": {"provenance": "owner", "labels": [1], "edges": [{"kind": "supersedes", "target": 2, "reason": "compliance"}]}
                }
            ],
            "attention": {"3": "dismissed"}
        }),
        1_797_000_000,
    );

    let pack = with_repo_root(repo.path(), || {
        build_scoped_context_pack(&ScopedContextPackRequest {
            revision: rev.clone(),
            project: Some("alpha".into()),
            query: Some("Retention window instruction".into()),
            max_sensitivity: Some(1),
            max_items: 5,
            ..Default::default()
        })
    })
    .unwrap();

    // Node 3 is forgotten (dismissed) so it must not appear in stable_facts,
    // AND neither 1 nor 2 may be revived as current!
    let stable = pack["stable_facts"].as_array().unwrap();
    assert!(
        !stable.iter().any(|x| x["node_id"] == 3),
        "forgotten node 3 must leave ordinary context pack: {pack}"
    );
    assert!(
        pack["current_answer"].is_null(),
        "forgetting latest revision MUST leave no current answer and NEVER revive 1 or 2: {pack}"
    );
}

#[test]
fn red_baseline_244_reconcile_rejects_stale_edit_against_withdrawal_and_missing_ancestor() {
    let repo = TempRepo::new("244-reconcile-withdraw");
    let base = capture_at(
        repo.path(),
        json!({
            "branch": "base-node",
            "sources": {"1": "ops"},
            "times": {"1": "2026-12-10T00:00:00Z"},
            "labels": {"1": "ops"},
            "nodes": [{
                "id": 1,
                "payload": "Original assertion before withdrawal.",
                "source": 1,
                "time": 1,
                "classification": full_14d(1, 1, 0),
                "context": {"provenance": "ops", "labels": [1], "edges": []}
            }]
        }),
        1_797_000_000,
    );

    // Branch A: authorized withdrawal at T+100.
    let left_req = json!({
        "version": 2,
        "base": base,
        "branch": "withdraw-left",
        "bitemporal": {
            "1": {
                "status": {"state": "withdrawn", "withdrawn_at": 1797000100, "reason": "retracted"}
            }
        }
    });
    let left_out = cli_env(
        repo.path(),
        &["capture"],
        Some(&left_req),
        &[
            ("GIT_AUTHOR_DATE", "1797000100 +0000"),
            ("GIT_COMMITTER_DATE", "1797000100 +0000"),
        ],
        true,
    );
    let left_sha = left_out["commit"].as_str().unwrap().to_string();

    // Branch B: stale offline writer with clock AHEAD (+1 day!) editing node 1.
    let right_req = json!({
        "version": 2,
        "base": base,
        "branch": "stale-clock-ahead-right",
        "nodes": [{
            "id": 1,
            "replaces": true,
            "payload": "Stale offline edit with future clock attempting to keep node 1 live.",
            "source": 1,
            "time": 1,
            "classification": full_14d(1, 1, 0),
            "context": {"provenance": "stale-writer", "labels": [1], "edges": []}
        }]
    });
    let right_out = cli_env(
        repo.path(),
        &["capture"],
        Some(&right_req),
        &[
            ("GIT_AUTHOR_DATE", "1797086400 +0000"),
            ("GIT_COMMITTER_DATE", "1797086400 +0000"),
        ],
        true,
    );
    let right_sha = right_out["commit"].as_str().unwrap().to_string();

    let (res_lr, res_rl) = with_repo_root(repo.path(), || {
        Ok::<_, String>((
            memoria::sync::reconcile_commits(&base, &left_sha, &right_sha),
            memoria::sync::reconcile_commits(&base, &right_sha, &left_sha),
        ))
    })
    .unwrap();

    assert!(
        res_lr.is_err(),
        "stale offline edit against withdrawal MUST fail closed (left, right): {res_lr:?}"
    );
    assert!(
        res_rl.is_err(),
        "stale offline edit against withdrawal MUST fail closed (right, left): {res_rl:?}"
    );
}

// ===========================================================================
// Comprehensive Qualification & Adversarial Negative-Control Suite
// (#299, #298, #251, #252, #288, #243, #244)
// ===========================================================================

use memoria::{
    archive::{archive_at, build_index, DEFAULT_PARTITION_WINDOW_SECS},
    corrections::{
        Citation, CorrectionBatch, CorrectionLink, CorrectionRequest, Coverage,
        DecisionApplicabilityStatus, DecisionChainRequest, LinkKind, ScopedCorrectionRequest,
    },
    derived_views::{evaluate_independent_support_lineage, SupportEvidenceNode},
    engine::MemoriaEngine,
    librarian::{
        HostAuthorityProvider, HostAuthoritySnapshot, LibrarianAction, LibrarianGrant,
    },
    lifecycle_preview::{
        reconcile_snapshot_recovery, AgeStatus, AttentionTransition, ConsolidationApplyRequest,
        HoldKind, LifecyclePreviewRequest, PruneDisposableRequest, RecommendedLifecycleAction,
        RetentionPolicyInput, ReversibleAttentionRequest, SnapshotRecoveryRequest,
    },
    shared_origins::{
        simulate_origin_exclusion, ClaimSupportState, SharedOriginRequest, SupportCoverage,
    },
    store::{cat_file_batch, Snapshot},
};
use std::{
    collections::{BTreeMap, BTreeSet},
    sync::{atomic::AtomicU64, Mutex},
    time::Instant,
};

struct CountingAuthority {
    envelope: Mutex<HostAuthoritySnapshot>,
    now: Mutex<i64>,
    calls: AtomicU64,
    revoke_after_first: bool,
}

impl CountingAuthority {
    fn new(repo_root: &Path, project: Option<&str>, max_sensitivity: u8, now: i64) -> Self {
        let canon = repo_root.canonicalize().unwrap();
        let grant = LibrarianGrant {
            grant_id: "grant-251-qual".into(),
            caller_id: "qual-reviewer".into(),
            audience: "internal".into(),
            purpose: "citation-review".into(),
            permitted_stores: vec![canon.to_string_lossy().into_owned()],
            permitted_roots: Vec::new(),
            permitted_projects: project.map(|p| vec![p.to_owned()]).unwrap_or_default(),
            allow_personal: true,
            max_sensitivity,
            allowed_actions: BTreeSet::from([
                LibrarianAction::Search,
                LibrarianAction::Disclose,
                LibrarianAction::Cite,
            ]),
            expires_at: now + 3600,
            denied_by_empty_intersection: false,
            required_audiences: Vec::new(),
        };
        Self {
            envelope: Mutex::new(HostAuthoritySnapshot {
                authority_epoch: 1,
                revoked: false,
                grant,
                delegated_for: None,
            }),
            now: Mutex::new(now),
            calls: AtomicU64::new(0),
            revoke_after_first: false,
        }
    }

    fn call_count(&self) -> u64 {
        self.calls.load(Ordering::SeqCst)
    }
}

impl HostAuthorityProvider for CountingAuthority {
    fn resolve_live_authority(&self) -> Result<(HostAuthoritySnapshot, i64), String> {
        let n = self.calls.fetch_add(1, Ordering::SeqCst);
        let mut env = self.envelope.lock().unwrap().clone();
        if self.revoke_after_first && n >= 1 {
            env.revoked = true;
        }
        let now = *self.now.lock().unwrap();
        Ok((env, now))
    }
}

fn run_mcp_jsonl(store: &Path, msgs: &[String]) -> Vec<Value> {
    let mut cmd = Command::new(bin());
    for (k, _) in std::env::vars_os() {
        let s = k.to_string_lossy();
        if s.starts_with("GIT_") || s.starts_with("MEMORIA_") {
            cmd.env_remove(k);
        }
    }
    cmd.args([
        "--store",
        store.to_str().unwrap(),
        "mcp",
        "serve",
        "--framing",
        "jsonl",
    ])
    .env("GIT_CONFIG_NOSYSTEM", "1")
    .env("GIT_CONFIG_GLOBAL", "/dev/null");
    let mut child = cmd
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn mcp serve");
    {
        let stdin = child.stdin.as_mut().unwrap();
        for m in msgs {
            if let Err(e) = writeln!(stdin, "{m}") {
                assert_eq!(e.kind(), std::io::ErrorKind::BrokenPipe);
                break;
            }
        }
    }
    let out = child.wait_with_output().expect("wait mcp serve");
    assert!(
        out.status.success(),
        "mcp serve stderr={}",
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8_lossy(&out.stdout)
        .lines()
        .filter(|l| !l.trim().is_empty())
        .map(|l| serde_json::from_str(l).expect("valid JSON-RPC line"))
        .collect()
}

fn percentile_ms(samples: &[f64], p: f64) -> f64 {
    if samples.is_empty() {
        return 0.0;
    }
    let mut sorted = samples.to_vec();
    sorted.sort_by(|a, b| a.total_cmp(b));
    let idx = (((sorted.len() as f64) * p).ceil() as usize)
        .saturating_sub(1)
        .min(sorted.len() - 1);
    sorted[idx]
}

// ===========================================================================
// 1. #299: Batched `git cat-file --batch` pipe deadlock regression (600 blobs)
// ===========================================================================

#[test]
fn qual_299_cat_file_batch_600_blobs_no_pipe_deadlock() {
    let repo = TempRepo::new("299-pipe");
    // 600 blobs -> ~24.6 KiB stdin (exceeds macOS 16 KiB pipe buffer, previously fell inside <=32 KiB
    // synchronous write path!) and ~160 KiB stdout -> guaranteed deadlock without threaded stdin writer!
    let mut nodes = Vec::with_capacity(600);
    for i in 1..=600u32 {
        nodes.push(json!({
            "id": i,
            "payload": format!("Batched blob entry #{i:04}: deterministic payload padding to fill stdout pipe buffers safely across macOS and Linux."),
            "source": 1,
            "time": 1,
            "classification": full_14d(1, 1, 0),
            "context": {"provenance": "pipe-test", "labels": [1], "edges": []}
        }));
    }
    let rev = capture_at(
        repo.path(),
        json!({
            "branch": "batch-600",
            "sources": {"1": "pipe-bench"},
            "times": {"1": "2026-12-20T00:00:00Z"},
            "labels": {"1": "scale"},
            "nodes": nodes
        }),
        1_797_724_800,
    );

    let started = Instant::now();
    let (loaded_count, batch_count) = with_repo_root(repo.path(), || {
        let snap = Snapshot::load(&rev)?;
        let listing = memoria::store::git(
            &["ls-tree", "--full-tree", "-rz", &rev, "--", "note-data"],
            &[],
        )?;
        let mut oids = Vec::new();
        for entry in listing.split(|&b| b == 0).filter(|e| !e.is_empty()) {
            let s = std::str::from_utf8(entry).unwrap();
            if let Some((hdr, _)) = s.split_once('\t') {
                if let Some(oid) = hdr.strip_prefix("100644 blob ") {
                    oids.push(oid.to_owned());
                }
            }
        }
        let blobs = cat_file_batch(&oids)?;
        Ok::<_, String>((snap.records.len(), blobs.len()))
    })
    .unwrap();
    let elapsed_ms = started.elapsed().as_millis();
    assert_eq!(loaded_count, 600);
    assert_eq!(batch_count, 601); // 600 nodes + graph
    assert!(
        elapsed_ms < 15_000,
        "600-blob batch read took too long ({elapsed_ms} ms)"
    );
}

// ===========================================================================
// 2. #298: Extended Read-Only Lifecycle Preview, Holds, Storage Accounting,
//    Separately Authorized Cooling/Restore/Pruning, and Clean-Clone Recovery
// ===========================================================================

#[test]
fn qual_298_lifecycle_preview_holds_times_storage_and_authorized_maintenance() {
    let repo = TempRepo::new("298-full");
    let t_old: u64 = 1_704_067_200; // 2024-01-01T00:00:00Z
    let t_now: i64 = 1_797_724_800; // 2026-12-20T00:00:00Z
    let window_days: u64 = 30;
    let window_secs: i64 = (window_days * 86_400) as i64;
    let t_exact_cutoff: u64 = (t_now - window_secs) as u64;
    let t_just_inside: u64 = (t_now - window_secs + 1) as u64;
    let t_future_skew: u64 = (t_now + 86_400) as u64;

    // 1. Old notes at t_old:
    //    - 10: Unique evidence sole-supporting active conclusion 20 (MUST BE PROTECTED by HoldKind::UniqueEvidence!)
    //    - 11: Open commitment (MUST BE PROTECTED by HoldKind::OpenCommitment!)
    //    - 12: Active requirement P0 (MUST BE PROTECTED by HoldKind::ActiveRequirement!)
    //    - 13: Explicit legal-hold (MUST BE PROTECTED by HoldKind::ExplicitHold!)
    //    - 14 & 15: Unresolved dispute pair (MUST BE PROTECTED by HoldKind::UnresolvedDispute!)
    //    - 16: Resolved investigation (FAVORS CoolReversible!)
    //    - 17: Intentional dormant exclusion (MUST BE PreserveDormantExclusion, NOT withdrawn!)
    //    - 18: Restricted secret note (sensitivity=3, MUST NOT LEAK under max_sensitivity=1!)
    //    - 19: Old ordinary note with explicit unknown recording age (MUST BE UnknownAge -> KeepActive!)
    let mut active_req_cls = full_14d(1, 1, 0);
    active_req_cls["fields"]["priority"] = json!(0); // P0

    let _rev1 = capture_at(
        repo.path(),
        json!({
            "branch": "old-corpus",
            "sources": {"1": "archive-src", "2": "secret-vault"},
            "times": {"1": "2016-01-01", "2": "2024-01-01"},
            "labels": {
                "1": "project:alpha",
                "2": "commitment",
                "3": "active-requirement",
                "4": "legal-hold",
                "5": "investigation",
                "6": "resolved",
                "7": "conclusion"
            },
            "attention": {
                "16": "resolved",
                "17": "dormant"
            },
            "auxiliary": {
                "19": {
                    "node_id": 19,
                    "metadata": {"recording_time_unknown": true}
                }
            },
            "nodes": [
                {
                    "id": 10,
                    "payload": "Sole primary thermal-sensor observation backing active coolant policy.",
                    "source": 1,
                    "time": 2,
                    "classification": full_14d(1, 1, 0),
                    "context": {"provenance": "sensor-1", "labels": [1], "edges": []}
                },
                {
                    "id": 11,
                    "payload": "Open commitment: rotate signing key before Q2 audit.",
                    "source": 1,
                    "time": 2,
                    "classification": full_14d(1, 4, 0),
                    "context": {"provenance": "owner", "labels": [1, 2], "edges": []}
                },
                {
                    "id": 12,
                    "payload": "Active requirement: verify deterministic digest on every import.",
                    "source": 1,
                    "time": 2,
                    "classification": active_req_cls,
                    "context": {"provenance": "owner", "labels": [1, 3], "edges": []}
                },
                {
                    "id": 13,
                    "payload": "Contractual boundary under explicit retention hold.",
                    "source": 1,
                    "time": 2,
                    "classification": full_14d(1, 1, 0),
                    "context": {"provenance": "legal", "labels": [1, 4], "edges": []}
                },
                {
                    "id": 14,
                    "payload": "Disputed claim A: failover threshold should be 500ms.",
                    "source": 1,
                    "time": 2,
                    "classification": full_14d(1, 1, 0),
                    "context": {"provenance": "eng-a", "labels": [1], "edges": []}
                },
                {
                    "id": 15,
                    "payload": "Disputed claim B: failover threshold should be 1200ms.",
                    "source": 1,
                    "time": 2,
                    "classification": full_14d(1, 1, 0),
                    "context": {"provenance": "eng-b", "labels": [1], "edges": [{"kind": "contradicts", "target": 14}]}
                },
                {
                    "id": 16,
                    "payload": "Resolved investigation of legacy queue stall; root cause fixed.",
                    "source": 1,
                    "time": 2,
                    "classification": full_14d(1, 1, 0),
                    "context": {"provenance": "oncall", "labels": [1, 5, 6], "edges": []}
                },
                {
                    "id": 17,
                    "payload": "Dormant personal reminder about quarterly desk cleanup.",
                    "source": 1,
                    "time": 2,
                    "classification": full_14d(1, 1, 0),
                    "context": {"provenance": "user", "labels": [1], "edges": []}
                },
                {
                    "id": 18,
                    "payload": "CANARY_SECRET_298_RESTRICTED_PAYLOAD_DO_NOT_LEAK",
                    "source": 2,
                    "time": 2,
                    "classification": full_14d(3, 1, 0),
                    "context": {"provenance": "vault", "labels": [1], "edges": []}
                },
                {
                    "id": 19,
                    "payload": "Imported note with unknown recording timestamp.",
                    "source": 1,
                    "time": 2,
                    "classification": full_14d(1, 1, 0),
                    "context": {"provenance": "import", "labels": [1], "edges": []}
                }
            ]
        }),
        t_old,
    );

    // 2. Active conclusion 20 depending ONLY on unique evidence 10 + exact cutoff note 21 (age == cutoff)
    let _rev2 = capture_at(
        repo.path(),
        json!({
            "branch": "cutoff-exact",
            "nodes": [
                {
                    "id": 20,
                    "payload": "Active coolant decision derived solely from sensor observation 10.",
                    "source": 1,
                    "time": 2,
                    "classification": full_14d(1, 8, 2),
                    "context": {"provenance": "owner", "labels": [1, 7], "edges": [{"kind": "depends_on", "target": 10}]}
                },
                {
                    "id": 21,
                    "payload": "Routine note recorded at exact 30-day cutoff boundary.",
                    "source": 1,
                    "time": 2,
                    "classification": full_14d(1, 1, 0),
                    "context": {"provenance": "ops", "labels": [1], "edges": []}
                }
            ]
        }),
        t_exact_cutoff,
    );

    // 3. Note 22 recorded 1 second INSIDE window (age == cutoff - 1) + Note 23 recent correction to 10-year-old event!
    let _rev3 = capture_at(
        repo.path(),
        json!({
            "branch": "just-inside",
            "nodes": [
                {
                    "id": 22,
                    "payload": "Routine note recorded 1 second inside the 30-day cutoff window.",
                    "source": 1,
                    "time": 2,
                    "classification": full_14d(1, 1, 0),
                    "context": {"provenance": "ops", "labels": [1], "edges": []}
                },
                {
                    "id": 23,
                    "payload": "Recent correction clarifying an event from 2016-01-01 (ten years ago).",
                    "source": 1,
                    "time": 1,
                    "classification": full_14d(1, 1, 0),
                    "context": {"provenance": "owner", "labels": [1], "edges": [{"kind": "supersedes", "target": 21, "reason": "clarify 2016 detail"}]}
                }
            ]
        }),
        t_just_inside,
    );

    // 4. Note 24 with future clock skew (recorded after now_unix -> MUST keep fail-safe!)
    let head = capture_at(
        repo.path(),
        json!({
            "branch": "clock-skew",
            "nodes": [{
                "id": 24,
                "payload": "Note recorded by clock-skewed device ahead of now_unix.",
                "source": 1,
                "time": 2,
                "classification": full_14d(1, 1, 0),
                "context": {"provenance": "skewed-host", "labels": [1], "edges": []}
            }]
        }),
        t_future_skew,
    );

    // Build derived index + seal TWO archives covering same old versions so we can verify rebuildable-first
    // pruning and redundant archive removal while preserving the last required copy!
    with_repo_root(repo.path(), || {
        build_index(&head, DEFAULT_PARTITION_WINDOW_SECS)?;
        let a1 = archive_at(&head, t_now as u64, window_secs as u64)?;
        let a1_path = PathBuf::from(a1["archive_path"].as_str().unwrap());
        // Create an exact verified duplicate archive copy alongside a1 to test redundant-copy pruning.
        let dup_path = a1_path.with_file_name("memoria-archive-duplicate-copy.tar.gz");
        fs::copy(&a1_path, &dup_path).map_err(|e| e.to_string())?;
        Ok::<_, String>(())
    })
    .unwrap();

    // Run read-only preview under max_sensitivity=1 (must NEVER leak secret node 18!).
    let policy_archive = RetentionPolicyInput {
        default_days: window_days,
        mode: "archive".into(),
        auto_purge: false,
    };
    let head_before = git_ok(repo.path(), &["rev-parse", "HEAD"]);
    let engine = MemoriaEngine::open(repo.path()).unwrap();
    let preview_scoped = engine
        .lifecycle_preview(&LifecyclePreviewRequest {
            revision: head.clone(),
            accepted_tip: Some(head.clone()),
            now_unix: Some(t_now),
            policy: policy_archive.clone(),
            max_sensitivity: Some(1),
            ..Default::default()
        })
        .unwrap();

    // Verify zero mutation & zero hidden-record leaks!
    assert_eq!(git_ok(repo.path(), &["rev-parse", "HEAD"]), head_before);
    assert!(preview_scoped.read_only_no_mutation);
    assert!(!preview_scoped.auto_purge_executed);
    assert!(!preview_scoped.age_authorizes_destruction);
    assert!(preview_scoped.incomplete_coverage);
    let scoped_json = serde_json::to_string(&preview_scoped).unwrap();
    assert!(!scoped_json.contains("CANARY_SECRET_298"), "zero hidden payload leak");
    assert!(
        !preview_scoped.candidates.iter().any(|c| c.node_id == 18),
        "hidden node 18 ID must never appear under max_sensitivity=1"
    );

    // Run full owner preview (complete coverage) and verify every single classification!
    let preview = engine
        .lifecycle_preview(&LifecyclePreviewRequest {
            revision: head.clone(),
            accepted_tip: Some(head.clone()),
            now_unix: Some(t_now),
            policy: policy_archive.clone(),
            ..Default::default()
        })
        .unwrap();
    assert!(!preview.incomplete_coverage);
    let cand = |id: u32| preview.candidates.iter().find(|c| c.node_id == id).unwrap();

    // Unique evidence 10 -> PROTECTED with HoldKind::UniqueEvidence and affected_conclusions=[20]!
    assert_eq!(cand(10).action, RecommendedLifecycleAction::KeepActive);
    assert!(cand(10).holds.contains(&HoldKind::UniqueEvidence));
    assert!(cand(10).affected_conclusions.contains(&20));

    // Holds 11..15 -> ALL protected!
    assert!(cand(11).holds.contains(&HoldKind::OpenCommitment));
    assert!(cand(12).holds.contains(&HoldKind::ActiveRequirement));
    assert!(cand(13).holds.contains(&HoldKind::ExplicitHold));
    assert!(cand(14).holds.contains(&HoldKind::UnresolvedDispute));
    assert!(cand(15).holds.contains(&HoldKind::UnresolvedDispute));

    // Resolved investigation 16 -> favors reversible cooling!
    assert_eq!(cand(16).action, RecommendedLifecycleAction::CoolReversible);
    assert!(cand(16).leaves_ordinary_recall);
    assert!(cand(16).remains_recoverable);
    assert!(!cand(16).loses_evidentiary_value);
    assert!(!cand(16).is_withdrawal);
    assert!(cand(16).reversible);

    // Dormant exclusion 17 -> preserved WITHOUT conflation with withdrawal!
    assert_eq!(
        cand(17).action,
        RecommendedLifecycleAction::PreserveDormantExclusion
    );
    assert!(!cand(17).is_withdrawal);
    assert!(!cand(17).loses_evidentiary_value);

    // Unknown age 19 -> kept fail-safe!
    assert_eq!(cand(19).age_status, AgeStatus::UnknownAge);
    assert_eq!(cand(19).action, RecommendedLifecycleAction::KeepActive);

    // Exact cutoff 21 (age == cutoff) -> EligibleByAge; 1 sec inside 22 -> WithinWindow!
    assert_eq!(cand(21).age_status, AgeStatus::EligibleByAge);
    assert_eq!(cand(21).action, RecommendedLifecycleAction::ArchiveCold);
    assert_eq!(cand(22).age_status, AgeStatus::WithinWindow);
    assert_eq!(cand(22).action, RecommendedLifecycleAction::KeepActive);

    // Recent correction 23 to 10-year-old event ("2016-01-01") -> WithinWindow, KeepActive!
    assert_eq!(cand(23).age_status, AgeStatus::WithinWindow);
    assert_eq!(cand(23).action, RecommendedLifecycleAction::KeepActive);
    assert!(cand(23).event_time_unix.unwrap() < cand(23).recording_time_unix.unwrap());
    assert!(cand(23)
        .superseded_predecessors_blocked_from_reappearance
        .contains(&21));

    // Clock skew 24 -> ClockSkewFuture, KeepActive!
    assert_eq!(cand(24).age_status, AgeStatus::ClockSkewFuture);
    assert_eq!(cand(24).action, RecommendedLifecycleAction::KeepActive);

    // Invalid/missing policy keeps ALL data!
    let keep_preview = engine
        .lifecycle_preview(&LifecyclePreviewRequest {
            revision: head.clone(),
            now_unix: Some(t_now),
            policy: RetentionPolicyInput {
                default_days: 1,
                mode: "bogus_invalid_mode".into(),
                auto_purge: true,
            },
            ..Default::default()
        })
        .unwrap();
    assert!(!keep_preview.policy_valid);
    assert!(keep_preview.policy_keeps_all_data);
    assert!(keep_preview.eligible_for_retention_action.is_empty());

    // Net storage accounting separates Git objects, archives, rebuildable index, moved vs reclaimed!
    assert!(preview.storage_accounting.git_objects_bytes > 0);
    assert!(preview.storage_accounting.derived_index_bytes > 0);
    assert!(preview.storage_accounting.derived_archives_bytes > 0);
    assert!(preview.storage_accounting.prune_rebuildable_first_recommended);
    assert!(preview.storage_accounting.estimated_bytes_moved_not_reclaimed > 0);
    assert!(preview
        .storage_accounting
        .rejected_apparent_improvements
        .iter()
        .any(|r| r.kind == "rejected_would_lose_unique_evidence"));

    // Separately authorized reversible attention transition:
    // 1. Unauthorized fails closed!
    assert!(engine
        .apply_reversible_attention(&ReversibleAttentionRequest {
            authorized: false,
            expected_base: head.clone(),
            expected_policy_digest: preview.policy_digest.clone(),
            expected_preview_digest: preview.preview_digest.clone(),
            policy: policy_archive.clone(),
            now_unix: t_now,
            node_id: 16,
            transition: AttentionTransition::CoolDormant,
            branch: "cool-16-unauth".into(),
            max_sensitivity: None,
        })
        .is_err());
    // 2. Active hold on node 10 fails closed!
    assert!(engine
        .apply_reversible_attention(&ReversibleAttentionRequest {
            authorized: true,
            expected_base: head.clone(),
            expected_policy_digest: preview.policy_digest.clone(),
            expected_preview_digest: preview.preview_digest.clone(),
            policy: policy_archive.clone(),
            now_unix: t_now,
            node_id: 10,
            transition: AttentionTransition::ForgetDismissed,
            branch: "forget-10-held".into(),
            max_sensitivity: None,
        })
        .is_err());
    // 3. Stale policy digest fails closed!
    assert!(engine
        .apply_reversible_attention(&ReversibleAttentionRequest {
            authorized: true,
            expected_base: head.clone(),
            expected_policy_digest: "deadbeef".into(),
            expected_preview_digest: preview.preview_digest.clone(),
            policy: policy_archive.clone(),
            now_unix: t_now,
            node_id: 16,
            transition: AttentionTransition::CoolDormant,
            branch: "cool-16-stale-policy".into(),
            max_sensitivity: None,
        })
        .is_err());
    // 4. Valid authorized cooling of resolved investigation 16 succeeds + idempotent replay!
    let cooled = engine
        .apply_reversible_attention(&ReversibleAttentionRequest {
            authorized: true,
            expected_base: head.clone(),
            expected_policy_digest: preview.policy_digest.clone(),
            expected_preview_digest: preview.preview_digest.clone(),
            policy: policy_archive.clone(),
            now_unix: t_now,
            node_id: 16,
            transition: AttentionTransition::CoolDormant,
            branch: "cool-16".into(),
            max_sensitivity: None,
        })
        .unwrap();
    assert_eq!(cooled["status"], "applied");
    assert_eq!(cooled["is_withdrawal"], false);
    git_ok(
        repo.path(),
        &["merge", "--ff-only", cooled["branch"].as_str().unwrap()],
    );
    let head2 = git_ok(repo.path(), &["rev-parse", "HEAD"]);
    // Stale base after HEAD advanced fails closed!
    assert!(engine
        .apply_reversible_attention(&ReversibleAttentionRequest {
            authorized: true,
            expected_base: head.clone(),
            expected_policy_digest: preview.policy_digest.clone(),
            expected_preview_digest: preview.preview_digest.clone(),
            policy: policy_archive.clone(),
            now_unix: t_now,
            node_id: 16,
            transition: AttentionTransition::CoolDormant,
            branch: "cool-16-stale-base".into(),
            max_sensitivity: None,
        })
        .is_err());
    // Re-preview on head2 and re-apply same CoolDormant -> idempotent no-op!
    let preview2 = engine
        .lifecycle_preview(&LifecyclePreviewRequest {
            revision: head2.clone(),
            accepted_tip: Some(head2.clone()),
            now_unix: Some(t_now),
            policy: policy_archive.clone(),
            ..Default::default()
        })
        .unwrap();
    let idemp = engine
        .apply_reversible_attention(&ReversibleAttentionRequest {
            authorized: true,
            expected_base: head2.clone(),
            expected_policy_digest: preview2.policy_digest.clone(),
            expected_preview_digest: preview2.preview_digest.clone(),
            policy: policy_archive.clone(),
            now_unix: t_now,
            node_id: 16,
            transition: AttentionTransition::CoolDormant,
            branch: "cool-16-idemp".into(),
            max_sensitivity: None,
        })
        .unwrap();
    assert_eq!(idemp["status"], "idempotent_no_op");

    // CLI & Native MCP parity for `lifecycle-preview` + strict `-32602` unknown-arg rejection!
    let lp_req = LifecyclePreviewRequest {
        revision: head2.clone(),
        accepted_tip: Some(head2.clone()),
        now_unix: Some(t_now),
        policy: policy_archive.clone(),
        max_sensitivity: Some(1),
        ..Default::default()
    };
    let cli_lp = cli_env(
        repo.path(),
        &["lifecycle-preview"],
        Some(&serde_json::to_value(&lp_req).unwrap()),
        &[],
        true,
    );
    let mcp_lp = run_mcp_jsonl(
        repo.path(),
        &[
            json!({"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}).to_string(),
            json!({"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"memoria_lifecycle_preview","arguments":serde_json::to_value(&lp_req).unwrap()}}).to_string(),
            json!({"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"memoria_lifecycle_preview","arguments":{"revision":head2,"rogue":1}}}).to_string(),
        ],
    );
    assert_mcp_matches_cli(&mcp_lp[1]["result"]["structuredContent"], &cli_lp);
    assert_eq!(mcp_lp[2]["error"]["code"], -32602);

    // Corrupt archive negative control: when ONLY a corrupt archive exists, pruning MUST fail closed
    // (`CORRUPT_ARCHIVE_REFUSED_PRUNE`) and leave canonical Git untouched!
    let corrupt_repo = TempRepo::new("298-corrupt-archive");
    let corrupt_head = capture_at(
        corrupt_repo.path(),
        json!({
            "branch": "seed",
            "sources": {"1": "ops"},
            "times": {"1": "2026-01-01T00:00:00Z"},
            "labels": {"1": "audit"},
            "nodes": [{"id": 1, "payload": "Canonical record preserved despite corrupt archive.", "source": 1, "time": 1, "classification": full_14d(1, 1, 0), "context": {"provenance": "ops", "labels": [1], "edges": []}}]
        }),
        1_790_000_000,
    );
    let corrupt_archives_dir = corrupt_repo.path().join(".git/memoria/archives");
    fs::create_dir_all(&corrupt_archives_dir).unwrap();
    fs::write(
        corrupt_archives_dir.join("memoria-archive-corrupt.tar.gz"),
        b"NOT-A-VALID-GZIP-TAR",
    )
    .unwrap();
    let corrupt_engine = MemoriaEngine::open(corrupt_repo.path()).unwrap();
    let corrupt_err = corrupt_engine
        .prune_disposable_storage(&PruneDisposableRequest {
            authorized: true,
            expected_base: corrupt_head.clone(),
            evict_rebuildable_index: false,
            prune_redundant_archives: true,
            require_verified_survivor: true,
        })
        .unwrap_err();
    assert!(
        corrupt_err.to_string().contains("CORRUPT_ARCHIVE_REFUSED_PRUNE"),
        "expected CORRUPT_ARCHIVE_REFUSED_PRUNE, got: {corrupt_err}"
    );
    assert_eq!(git_ok(corrupt_repo.path(), &["rev-parse", "HEAD"]), corrupt_head);

    // Separately authorized rebuildable-first pruning: evicts index + redundant archive, retains last copy + Git!
    let pruned = engine
        .prune_disposable_storage(&PruneDisposableRequest {
            authorized: true,
            expected_base: head2.clone(),
            evict_rebuildable_index: true,
            prune_redundant_archives: true,
            require_verified_survivor: true,
        })
        .unwrap();
    assert_eq!(pruned["status"], "pruned");
    assert_eq!(pruned["git_history_rewritten"], false);
    assert_eq!(pruned["shared_git_objects_preserved"], true);
    assert!(pruned["evicted_rebuildable_index_bytes"].as_u64().unwrap() > 0);
    assert_eq!(pruned["pruned_archive_files"].as_array().unwrap().len(), 1);
    assert_eq!(pruned["retained_archive_files"].as_array().unwrap().len(), 1);
    assert!(pruned["net_reclaimed_bytes"].as_u64().unwrap() > 0);

    // Clean clone recovery after pruning: ordinary recall, exact lookup, and export work identically!
    let clone_parent = TempRepo::new("298-clean-clone");
    let clone_dir = clone_parent.path().join("cloned");
    git_ok(
        clone_parent.path(),
        &[
            "clone",
            "-q",
            repo.path().to_str().unwrap(),
            clone_dir.to_str().unwrap(),
        ],
    );
    let cloned_get = cli_env(&clone_dir, &["get", "HEAD", "10"], None, &[], true);
    assert!(cloned_get["node"]["payload"]
        .as_str()
        .unwrap()
        .contains("Sole primary thermal-sensor"));
    let cloned_export = cli_env(&clone_dir, &["export", "HEAD", "json"], None, &[], true);
    assert_eq!(
        cloned_export["export"]["exported_nodes"].as_u64().unwrap(),
        15
    );
}

// ===========================================================================
// 3. #251: Batch Citation Corrections (40 citations, fork/merge, late redaction,
//    mixed permissions, cycles, pagination, consumer replay) & 30->7->30 Decision Chain
// ===========================================================================

#[test]
fn qual_251_batch_citation_corrections_40_citations_and_consumer_replay() {
    // Load transport-neutral fixture from tests/fixtures/citation_corrections_251.json!
    let fixture_raw = fs::read_to_string(
        Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/citation_corrections_251.json"),
    )
    .expect("read #251 fixture");
    let fixture: Value = serde_json::from_str(&fixture_raw).unwrap();
    let release_pins = fixture["release_pins"].as_array().unwrap();
    assert_eq!(release_pins.len(), 3);

    let repo = TempRepo::new("251-batch");
    let now_ts = 1_797_724_800i64;

    // Revision 1: original cited items (1=v0.3.0, 10=restricted secret, 20=late-redacted target, 30=cycle-A)
    let rev1 = capture_at(
        repo.path(),
        json!({
            "branch": "r1",
            "sources": {"1": "cargo-manifest"},
            "times": {"1": "2026-12-01T00:00:00Z"},
            "labels": {"1": "project:alpha", "2": "project:secret"},
            "nodes": [
                {
                    "id": 1,
                    "payload": release_pins[0]["manifest_line"].as_str().unwrap(),
                    "source": 1,
                    "time": 1,
                    "classification": full_14d(1, 1, 0),
                    "context": {"provenance": "pin-1", "labels": [1], "edges": []}
                },
                {
                    "id": 10,
                    "payload": "RESTRICTED_CANARY_251_PROJECT_SECRET",
                    "source": 1,
                    "time": 1,
                    "classification": full_14d(3, 1, 0),
                    "context": {"provenance": "secret", "labels": [2], "edges": []}
                },
                {
                    "id": 20,
                    "payload": "Temporary advisory later redacted after as_of snapshot.",
                    "source": 1,
                    "time": 1,
                    "classification": full_14d(1, 1, 0),
                    "context": {"provenance": "advisory", "labels": [1], "edges": []}
                },
                {
                    "id": 30,
                    "payload": "Cycle node A.",
                    "source": 1,
                    "time": 1,
                    "classification": full_14d(1, 1, 0),
                    "context": {"provenance": "cycle", "labels": [1], "edges": []}
                }
            ]
        }),
        1_796_000_000,
    );

    // Revision 2 (as_of): fork (1 -> {2, 3}), merge (2 -> 4, 3 -> 4), disagreement (2 <-> 5),
    // invalidation (4 -> 6), cycle (30 <-> 31), plus hidden replacement (1 -> 11 restricted, MUST NOT LEAK!).
    let _rev2 = capture_at(
        repo.path(),
        json!({
            "branch": "r2-fork-merge",
            "nodes": [
                {
                    "id": 2,
                    "payload": release_pins[1]["manifest_line"].as_str().unwrap(),
                    "source": 1,
                    "time": 1,
                    "classification": full_14d(1, 1, 0),
                    "context": {"provenance": "pin-2", "labels": [1], "edges": [{"kind": "supersedes", "target": 1}]}
                },
                {
                    "id": 3,
                    "payload": "Competing fork replacement B for item 1.",
                    "source": 1,
                    "time": 1,
                    "classification": full_14d(1, 1, 0),
                    "context": {"provenance": "pin-3", "labels": [1], "edges": [{"kind": "supersedes", "target": 1}]}
                },
                {
                    "id": 4,
                    "payload": release_pins[2]["manifest_line"].as_str().unwrap(),
                    "source": 1,
                    "time": 1,
                    "classification": full_14d(1, 1, 0),
                    "context": {"provenance": "pin-4", "labels": [1], "edges": [{"kind": "supersedes", "target": 2}, {"kind": "supersedes", "target": 3}]}
                },
                {
                    "id": 5,
                    "payload": "Explicit disagreement challenging item 2.",
                    "source": 1,
                    "time": 1,
                    "classification": full_14d(1, 1, 0),
                    "context": {"provenance": "reviewer", "labels": [1], "edges": [{"kind": "contradicts", "target": 2}]}
                },
                {
                    "id": 6,
                    "payload": "Withdrawal notice invalidating item 4.",
                    "source": 1,
                    "time": 1,
                    "classification": full_14d(1, 1, 0),
                    "context": {"provenance": "reviewer", "labels": [1], "edges": [{"kind": "withdraws", "target": 4}]}
                },
                {
                    "id": 11,
                    "payload": "HIDDEN_REPLACEMENT_OF_1_SECRET_CANARY",
                    "source": 1,
                    "time": 1,
                    "classification": full_14d(3, 1, 0),
                    "context": {"provenance": "secret", "labels": [2], "edges": [{"kind": "supersedes", "target": 1}]}
                },
                {
                    "id": 31,
                    "payload": "Cycle node B.",
                    "source": 1,
                    "time": 1,
                    "classification": full_14d(1, 1, 0),
                    "context": {"provenance": "cycle", "labels": [1], "edges": [{"kind": "supersedes", "target": 30}]}
                }
            ]
        }),
        1_797_000_000,
    );
    // Close cycle 30 -> 31 as well (via bitemporal Superseded status on 31 -> 30).
    let rev2_cycle = capture_at(
        repo.path(),
        json!({
            "branch": "r2-close-cycle",
            "bitemporal": {
                "31": {"status": {"state": "superseded", "by": 30, "reason": "cycle-control"}}
            }
        }),
        1_797_000_050,
    );

    // Revision 3 (live main AFTER as_of): redact node 20! Reading at rev2_cycle MUST STILL withhold 20!
    let red_out = cli_env(
        repo.path(),
        &["redact", &rev2_cycle, "20", "redact-20"],
        None,
        &[],
        true,
    );
    git_ok(
        repo.path(),
        &["merge", "--ff-only", red_out["branch"].as_str().unwrap()],
    );

    let engine = MemoriaEngine::open(repo.path()).unwrap();
    let auth = CountingAuthority::new(repo.path(), Some("alpha"), 1, now_ts);

    // 1. Fork + merge + disagreement + invalidation matches transport-neutral fixture EXACTLY (and omits hidden 11!).
    let fork_batch = engine
        .citation_corrections(
            &CorrectionRequest {
                as_of: rev2_cycle.clone(),
                citations: vec![
                    Citation {
                        node_id: 1,
                        revision: rev1.clone(),
                    },
                    Citation {
                        node_id: 10,
                        revision: rev1.clone(),
                    }, // restricted
                    Citation {
                        node_id: 999,
                        revision: rev1.clone(),
                    }, // nonexistent
                    Citation {
                        node_id: 20,
                        revision: rev1.clone(),
                    }, // redacted AFTER as_of
                    Citation {
                        node_id: 30,
                        revision: rev1.clone(),
                    }, // cycle
                ],
                max_depth: 8,
                max_links: 64,
                page_size: 64,
                cursor: None,
            },
            &auth,
        )
        .unwrap();

    let expected_fork: memoria::corrections::CorrectionPath =
        serde_json::from_value(fixture["expected_fork_path"].clone()).unwrap();
    assert_eq!(fork_batch.results[0], expected_fork);
    // Restricted (10), nonexistent (999), and late-redacted (20) are INDISTINGUISHABLE (`Unavailable`, empty links)!
    for idx in [1usize, 2, 3] {
        assert_eq!(fork_batch.results[idx].coverage, Coverage::Unavailable);
        assert!(fork_batch.results[idx].links.is_empty());
    }
    // Cycle (30 <-> 31) terminates cleanly with Coverage::Visible!
    assert_eq!(fork_batch.results[4].coverage, Coverage::Visible);
    assert!(fork_batch.results[4]
        .links
        .contains(&CorrectionLink {
            from: 30,
            to: 31,
            kind: LinkKind::Replacement
        }));

    // 2. Downstream consumer replay (Darkmatter #173 style): serialize CorrectionBatch to JSON and
    //    verify an independent consumer reading ONLY the bounded response reproduces the fork & invalidation
    //    without touching Git storage or collapsing the fork {2, 3} into one winner!
    let wire_json = serde_json::to_string(&fork_batch).unwrap();
    assert!(!wire_json.contains("RESTRICTED_CANARY_251"));
    assert!(!wire_json.contains("HIDDEN_REPLACEMENT_OF_1"));
    let replayed: CorrectionBatch = serde_json::from_str(&wire_json).unwrap();
    let fork_targets: BTreeSet<u32> = replayed.results[0]
        .links
        .iter()
        .filter(|l| l.from == 1 && l.kind == LinkKind::Replacement)
        .map(|l| l.to)
        .collect();
    assert_eq!(
        fork_targets,
        BTreeSet::from([2, 3]),
        "consumer replay must preserve simultaneous fork without collapsing by timestamp"
    );
    assert!(replayed.results[0]
        .links
        .iter()
        .any(|l| l.kind == LinkKind::Invalidation && l.from == 4 && l.to == 6));

    // 3. 40 diverse citations in ONE batch vs individual single-citation calls:
    //    exact parity for every distinct case, 2 authority checks vs 2*N, measured speedup!
    let distinct_citations = vec![
        Citation { node_id: 1, revision: rev1.clone() },
        Citation { node_id: 2, revision: rev2_cycle.clone() },
        Citation { node_id: 3, revision: rev2_cycle.clone() },
        Citation { node_id: 4, revision: rev2_cycle.clone() },
        Citation { node_id: 30, revision: rev1.clone() },
        Citation { node_id: 10, revision: rev1.clone() },
        Citation { node_id: 20, revision: rev1.clone() },
        Citation { node_id: 999, revision: rev1.clone() },
    ];
    let forty: Vec<Citation> = (0..40)
        .map(|i| distinct_citations[i % distinct_citations.len()].clone())
        .collect();
    let auth_batch = CountingAuthority::new(repo.path(), Some("alpha"), 1, now_ts);
    let t_b = Instant::now();
    let batch_40 = engine
        .citation_corrections(
            &CorrectionRequest {
                as_of: rev2_cycle.clone(),
                citations: forty.clone(),
                max_depth: 8,
                max_links: 64,
                page_size: 64,
                cursor: None,
            },
            &auth_batch,
        )
        .unwrap();
    let batch_ms = t_b.elapsed().as_secs_f64() * 1000.0;
    assert_eq!(auth_batch.call_count(), 2, "one 40-citation batch uses exactly 2 host authority checks");

    let auth_single = CountingAuthority::new(repo.path(), Some("alpha"), 1, now_ts);
    let t_s = Instant::now();
    let mut single_by_case = Vec::with_capacity(distinct_citations.len());
    for c in &distinct_citations {
        let one = engine
            .citation_corrections(
                &CorrectionRequest {
                    as_of: rev2_cycle.clone(),
                    citations: vec![c.clone()],
                    max_depth: 8,
                    max_links: 64,
                    page_size: 1,
                    cursor: None,
                },
                &auth_single,
            )
            .unwrap();
        single_by_case.push((one.results[0].coverage, one.results[0].links.clone()));
    }
    let single_8_ms = t_s.elapsed().as_secs_f64() * 1000.0;
    let single_ms = single_8_ms * (40.0 / distinct_citations.len() as f64);
    assert_eq!(
        auth_single.call_count(),
        (distinct_citations.len() * 2) as u64,
        "8 separate lookups use 16 host authority checks (80 for 40 separate lookups)"
    );
    for i in 0..40 {
        let (exp_cov, ref exp_links) = single_by_case[i % distinct_citations.len()];
        assert_eq!(batch_40.results[i].coverage, exp_cov);
        assert_eq!(&batch_40.results[i].links, exp_links);
    }
    assert!(
        batch_ms < single_8_ms,
        "40-citation batch ({batch_ms:.2} ms) should outperform even 8 separate lookups ({single_8_ms:.2} ms)"
    );

    // 4. Pinned pagination & mid-read revocation fail-closed!
    let p1 = engine
        .citation_corrections(
            &CorrectionRequest {
                as_of: rev2_cycle.clone(),
                citations: forty.clone(),
                max_depth: 8,
                max_links: 64,
                page_size: 20,
                cursor: None,
            },
            &auth,
        )
        .unwrap();
    assert_eq!(p1.results.len(), 20);
    let p2 = engine
        .citation_corrections(
            &CorrectionRequest {
                as_of: rev2_cycle.clone(),
                citations: forty.clone(),
                max_depth: 8,
                max_links: 64,
                page_size: 20,
                cursor: p1.next.clone(),
            },
            &auth,
        )
        .unwrap();
    assert_eq!(p2.results.len(), 20);
    assert!(p2.next.is_none());
    assert_eq!(p2.results[0].input_index, 20);

    let mut revoking_auth = CountingAuthority::new(repo.path(), Some("alpha"), 1, now_ts);
    revoking_auth.revoke_after_first = true;
    assert!(
        engine
            .citation_corrections(
                &CorrectionRequest {
                    as_of: rev2_cycle.clone(),
                    citations: vec![Citation {
                        node_id: 1,
                        revision: rev1.clone(),
                    }],
                    max_depth: 8,
                    max_links: 64,
                    page_size: 1,
                    cursor: None,
                },
                &revoking_auth,
            )
            .is_err(),
        "mid-read host authority revocation MUST invalidate delivery fail-closed"
    );

    // 5. CLI & Native MCP parity for `citation-corrections` + strict `-32602` negative control!
    let scoped_req = ScopedCorrectionRequest {
        as_of: rev2_cycle.clone(),
        accepted_tip: None,
        citations: vec![Citation {
            node_id: 1,
            revision: rev1,
        }],
        max_depth: 8,
        max_links: 64,
        page_size: 16,
        cursor: None,
        max_sensitivity: Some(1),
        grant: None,
        now_unix: Some(now_ts),
    };
    let cli_cc = cli_env(
        repo.path(),
        &["citation-corrections"],
        Some(&serde_json::to_value(&scoped_req).unwrap()),
        &[],
        true,
    );
    let mcp_resps = run_mcp_jsonl(
        repo.path(),
        &[
            json!({"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}).to_string(),
            json!({"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"memoria_citation_corrections","arguments":serde_json::to_value(&scoped_req).unwrap()}}).to_string(),
            json!({"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"memoria_citation_corrections","arguments":{"as_of":rev2_cycle,"citations":[],"rogue_arg":true}}}).to_string(),
        ],
    );
    assert_mcp_matches_cli(&mcp_resps[1]["result"]["structuredContent"], &cli_cc);
    assert_eq!(mcp_resps[2]["error"]["code"], -32602);
    println!(
        "\n=== #251 BATCH TELEMETRY ===\n40_BATCH_MS={batch_ms:.2} (2 auth checks) | 40_SINGLE_MS={single_ms:.2} (80 auth checks) | SPEEDUP={:.2}x",
        single_ms / batch_ms.max(0.01)
    );
}

#[test]
fn qual_251_decision_reversal_30_7_30_rationale_and_non_applicable_controls() {
    let repo = TempRepo::new("251-30-7-30");
    let t_d1 = 1_796_000_000i64;
    let t_d2 = 1_796_500_000i64;
    let t_d3 = 1_797_000_000i64;
    let t_future = 1_800_000_000i64;

    let rev = capture_at(
        repo.path(),
        json!({
            "branch": "reversal-30-7-30",
            "sources": {"1": "architecture-board", "2": "advisory-note"},
            "times": {"1": "2026-12-01T00:00:00Z", "2": "2026-12-07T00:00:00Z", "3": "2026-12-13T00:00:00Z"},
            "labels": {
                "1": "project:alpha",
                "2": "decision",
                "3": "topic:retention-window",
                "4": "proposal",
                "5": "rejected",
                "6": "project:beta"
            },
            "bitemporal": {
                "1": {"topic_key": "retention-window", "temporal": {"known_at": {"timestamp": t_d1}, "valid_from": {"timestamp": t_d1}}},
                "2": {"topic_key": "retention-window", "temporal": {"known_at": {"timestamp": t_d2}, "valid_from": {"timestamp": t_d2}}},
                "3": {"topic_key": "retention-window", "temporal": {"known_at": {"timestamp": t_d3}, "valid_from": {"timestamp": t_d3}}},
                "4": {"topic_key": "retention-window", "temporal": {"known_at": {"timestamp": t_d3 + 10}, "valid_from": {"timestamp": t_d3 + 10}}},
                "5": {"topic_key": "retention-window", "temporal": {"known_at": {"timestamp": t_d3 + 20}, "valid_from": {"timestamp": t_d3 + 20}}},
                "6": {"topic_key": "retention-window", "temporal": {"known_at": {"timestamp": t_d3 + 30}, "valid_from": {"timestamp": t_future}}},
                "7": {"topic_key": "retention-window", "temporal": {"known_at": {"timestamp": t_d3 + 40}, "valid_from": {"timestamp": t_d3 + 40}}}
            },
            "auxiliary": {
                "1": {"node_id": 1, "metadata": {"authorized_by": "owner-alex", "reason": "initial 30-day default"}},
                "2": {"node_id": 2, "metadata": {"authorized_by": "owner-alex"}},
                "3": {"node_id": 3, "metadata": {"authorized_by": "owner-alex"}}
            },
            "nodes": [
                {
                    "id": 90,
                    "payload": "Supporting advice: cold storage costs drop 40% under 7-day window.",
                    "source": 2,
                    "time": 1,
                    "classification": full_14d(1, 1, 0),
                    "context": {"provenance": "analyst", "labels": [1], "edges": []}
                },
                {
                    "id": 1,
                    "payload": "Retention policy allows 30 days.",
                    "source": 1,
                    "time": 1,
                    "classification": full_14d(1, 8, 0),
                    "context": {"provenance": "proposer-a", "labels": [1, 2, 3], "edges": [{"kind": "informed_by", "target": 90}]}
                },
                {
                    "id": 2,
                    "payload": "Retention policy changes to 7 days.",
                    "source": 1,
                    "time": 2,
                    "classification": full_14d(1, 8, 0),
                    "context": {"provenance": "proposer-b", "labels": [1, 2, 3], "edges": [{"kind": "supersedes", "target": 1, "reason": "reduce hot storage footprint", "asserted_by": "proposer-b"}]}
                },
                {
                    "id": 3,
                    "payload": "Retention policy allows 30 days.",
                    "source": 1,
                    "time": 3,
                    "classification": full_14d(1, 8, 0),
                    "context": {"provenance": "proposer-c", "labels": [1, 2, 3], "edges": [{"kind": "supersedes", "target": 2, "reason": "regulatory audit requires 30-day lookback", "asserted_by": "proposer-c"}]}
                },
                {
                    "id": 4,
                    "payload": "Pending draft proposal: shorten retention to 3 days.",
                    "source": 1,
                    "time": 3,
                    "classification": full_14d(1, 8, 2),
                    "context": {"provenance": "agent-draft", "labels": [1, 2, 3, 4], "edges": [{"kind": "supersedes", "target": 3, "reason": "unaccepted draft"}]}
                },
                {
                    "id": 5,
                    "payload": "Rejected change: 1-day retention.",
                    "source": 1,
                    "time": 3,
                    "classification": full_14d(1, 8, 0),
                    "context": {"provenance": "proposer-d", "labels": [1, 2, 3, 5], "edges": [{"kind": "supersedes", "target": 3, "reason": "rejected"}]}
                },
                {
                    "id": 6,
                    "payload": "Future-effective replacement: 14 days starting next quarter.",
                    "source": 1,
                    "time": 3,
                    "classification": full_14d(1, 8, 0),
                    "context": {"provenance": "proposer-e", "labels": [1, 2, 3], "edges": [{"kind": "supersedes", "target": 3, "reason": "scheduled Q2 change"}]}
                },
                {
                    "id": 7,
                    "payload": "Unrelated project:beta retention policy: 90 days.",
                    "source": 1,
                    "time": 3,
                    "classification": full_14d(1, 8, 0),
                    "context": {"provenance": "beta-owner", "labels": [6, 2, 3], "edges": [{"kind": "supersedes", "target": 3, "reason": "beta scope only"}]}
                }
            ]
        }),
        t_d3 as u64,
    );

    let engine = MemoriaEngine::open(repo.path()).unwrap();

    // Walk backward from D3: D3 -> D2 -> D1!
    let rep_d3 = engine
        .decision_chain(&DecisionChainRequest {
            revision: rev.clone(),
            accepted_tip: Some(rev.clone()),
            start_node_id: Some(3),
            topic_key: Some("retention-window".into()),
            repository: Some("alpha".into()),
            as_of_valid: Some(t_d3 + 100),
            as_of_known: Some(t_d3 + 100),
            max_sensitivity: Some(1),
            ..Default::default()
        })
        .unwrap();

    assert_eq!(rep_d3.status, DecisionApplicabilityStatus::Applicable);
    assert_eq!(rep_d3.applicable_decisions.len(), 1);
    assert_eq!(rep_d3.applicable_decisions[0].node_id, 3);
    assert!(!rep_d3.adopts_proposal);
    assert!(!rep_d3.authority_to_act);
    assert!(!rep_d3.recency_selected);

    // D3 -> D2 -> D1 exact order & distinct version_identity despite identical wording between D3 and D1!
    let pred_ids: Vec<u32> = rep_d3.predecessor_chain.iter().map(|e| e.node_id).collect();
    assert_eq!(pred_ids, vec![3, 2, 1]);
    assert_eq!(rep_d3.predecessor_chain[0].payload, rep_d3.predecessor_chain[2].payload);
    assert_ne!(
        rep_d3.predecessor_chain[0].version_identity,
        rep_d3.predecessor_chain[2].version_identity,
        "identical wording MUST NOT collapse D3 into D1"
    );
    assert_eq!(
        rep_d3.predecessor_chain[0].change_reason,
        "regulatory audit requires 30-day lookback"
    );
    assert_eq!(
        rep_d3.predecessor_chain[1].change_reason,
        "reduce hot storage footprint"
    );
    assert_eq!(rep_d3.predecessor_chain[0].authorized_by, "owner-alex");
    assert_eq!(rep_d3.predecessor_chain[0].effective_until, "unavailable");
    // Supporting advice 90 kept strictly separate from decisions!
    assert_eq!(rep_d3.supporting_advice_ids, vec![90]);
    assert!(!rep_d3.applicable_decisions.iter().any(|d| d.node_id == 90));

    // Pending proposal (4), rejected (5), future-effective (6), and unrelated scope (7)
    // MUST NOT displace D3!
    let non_app_reasons: BTreeMap<u32, Option<String>> = rep_d3
        .non_applicable_candidates
        .iter()
        .map(|c| (c.node_id, c.excluded_from_current_reason.clone()))
        .collect();
    assert_eq!(non_app_reasons.get(&4).and_then(|o| o.as_deref()), Some("pending_proposal"));
    assert_eq!(non_app_reasons.get(&5).and_then(|o| o.as_deref()), Some("rejected_change"));
    assert_eq!(
        non_app_reasons.get(&6).and_then(|o| o.as_deref()),
        Some("future_effective_replacement")
    );
    assert_eq!(non_app_reasons.get(&7).and_then(|o| o.as_deref()), Some("unrelated_scope"));

    // Walk forward from D1: D1 -> D2 -> D3!
    let rep_d1 = engine
        .decision_chain(&DecisionChainRequest {
            revision: rev.clone(),
            start_node_id: Some(1),
            topic_key: Some("retention-window".into()),
            repository: Some("alpha".into()),
            as_of_valid: Some(t_d3 + 100),
            as_of_known: Some(t_d3 + 100),
            max_sensitivity: Some(1),
            ..Default::default()
        })
        .unwrap();
    let succ_ids: Vec<u32> = rep_d1.successor_chain.iter().map(|e| e.node_id).collect();
    assert!(succ_ids.starts_with(&[1, 2, 3]));

    // Historical query at t_d2 + 10: D2 applies (NOT D3!), separating "What applied then?" from "now"!
    let rep_at_d2 = engine
        .decision_chain(&DecisionChainRequest {
            revision: rev.clone(),
            topic_key: Some("retention-window".into()),
            repository: Some("alpha".into()),
            as_of_valid: Some(t_d2 + 10),
            as_of_known: Some(t_d2 + 10),
            max_sensitivity: Some(1),
            ..Default::default()
        })
        .unwrap();
    assert_eq!(rep_at_d2.status, DecisionApplicabilityStatus::Applicable);
    assert_eq!(rep_at_d2.applicable_decisions[0].node_id, 2);
    assert!(rep_at_d2.applicable_decisions[0].successor_ids.is_empty());
    assert!(rep_at_d2.non_applicable_candidates.iter().all(|d| d.node_id == 1));
    let historical = serde_json::to_string(&rep_at_d2).unwrap();
    assert!(!historical.contains(&rep_d3.predecessor_chain[0].change_reason));
    assert!(!historical.contains("unaccepted draft"));

    // CLI & Native MCP parity for `decision-chain` + strict `-32602` rejection!
    let dc_req = DecisionChainRequest {
        revision: rev.clone(),
        accepted_tip: Some(rev.clone()),
        start_node_id: Some(3),
        topic_key: Some("retention-window".into()),
        repository: Some("alpha".into()),
        as_of_valid: Some(t_d3 + 100),
        as_of_known: Some(t_d3 + 100),
        max_sensitivity: Some(1),
        ..Default::default()
    };
    let cli_dc = cli_env(
        repo.path(),
        &["decision-chain"],
        Some(&serde_json::to_value(&dc_req).unwrap()),
        &[],
        true,
    );
    let mcp_dc = run_mcp_jsonl(
        repo.path(),
        &[
            json!({"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}).to_string(),
            json!({"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"memoria_decision_chain","arguments":serde_json::to_value(&dc_req).unwrap()}}).to_string(),
            json!({"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"memoria_decision_chain","arguments":{"revision":rev,"rogue":true}}}).to_string(),
        ],
    );
    assert_mcp_matches_cli(&mcp_dc[1]["result"]["structuredContent"], &cli_dc);
    assert_eq!(mcp_dc[2]["error"]["code"], -32602);

    // #321: distinguish the accepted tip from an accepted historical ancestor.
    let mut single = serde_json::to_value(&dc_req).unwrap();
    single["view"] = json!("applicable");
    single["accepted_tip"] = json!("HEAD");
    let answer = cli_env(repo.path(), &["decision-chain"], Some(&single), &[], true);
    assert_eq!(answer["revision"], rev);
    assert_eq!(answer["decision"], cli_dc["applicable_decisions"][0]);
    assert_eq!(answer["authority_to_act"], false);
    assert!(answer.get("predecessor_chain").is_none());
    assert!(!answer.to_string().contains("unaccepted draft"));
    let mut stale = single.clone();
    stale["revision"] = json!("HEAD^");
    let err = cli_env(repo.path(), &["decision-chain"], Some(&stale), &[], false);
    assert!(err.to_string().contains("DECISION_REVISION_MISMATCH"));
    let mut invalid = single.clone();
    invalid["unexpected"] = json!(true);
    cli_env(repo.path(), &["decision-chain"], Some(&invalid), &[], false);
    invalid = single.clone();
    invalid.as_object_mut().unwrap().remove("accepted_tip");
    cli_env(repo.path(), &["decision-chain"], Some(&invalid), &[], false);
    let calls = run_mcp_jsonl(
        repo.path(),
        &[
            json!({"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}).to_string(),
            json!({"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"memoria_decision_chain","arguments":single}}).to_string(),
            json!({"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"memoria_decision_chain","arguments":stale}}).to_string(),
        ],
    );
    assert_mcp_matches_cli(&calls[1]["result"]["structuredContent"], &answer);
    assert!(calls[2].to_string().contains("DECISION_REVISION_MISMATCH"));

    // Edge cases: UnresolvedAlternatives (concurrent fork never broken by timestamp),
    // WithdrawnNoSuccessor, hidden predecessor (`incomplete_history=true`), AND
    // 3-revision hiding in ALL orders (hide middle V2, hide newest V3, restore V2 while V3 hidden ->
    // V2 NEVER revives; legitimate V4 applies)!
    let edge_repo = TempRepo::new("251-dc-edges");
    let edge_rev = capture_at(
        edge_repo.path(),
        json!({
            "branch": "edges",
            "sources": {"1": "board"},
            "times": {"1": "2026-12-01T00:00:00Z"},
            "labels": {
                "1": "project:edge",
                "2": "decision",
                "3": "topic:fork",
                "4": "topic:withdrawn-end",
                "5": "topic:hidden-pred",
                "6": "topic:hide-3rev",
                "7": "project:hide3"
            },
            "nodes": [
                // Unresolved fork: 11 and 12 both supersede 10 (neither supersedes the other!)
                {"id": 10, "payload": "Fork base decision.", "source": 1, "time": 1, "classification": full_14d(1, 1, 0), "context": {"provenance": "b", "labels": [1, 2, 3], "edges": []}},
                {"id": 11, "payload": "Fork branch A.", "source": 1, "time": 1, "classification": full_14d(1, 1, 0), "context": {"provenance": "b", "labels": [1, 2, 3], "edges": [{"kind": "supersedes", "target": 10, "reason": "branch A"}]}},
                {"id": 12, "payload": "Fork branch B.", "source": 1, "time": 1, "classification": full_14d(1, 1, 0), "context": {"provenance": "b", "labels": [1, 2, 3], "edges": [{"kind": "supersedes", "target": 10, "reason": "branch B"}]}},
                // Withdrawn with no successor: 20 withdrawn
                {"id": 20, "payload": "Standalone decision withdrawn with no replacement.", "source": 1, "time": 1, "classification": full_14d(1, 1, 0), "context": {"provenance": "b", "labels": [1, 2, 4], "edges": []}},
                // Hidden predecessor: 30 (sensitivity=3) superseded by 31 (sensitivity=1)
                {"id": 30, "payload": "RESTRICTED_PREDECESSOR_CANARY", "source": 1, "time": 1, "classification": full_14d(3, 1, 0), "context": {"provenance": "b", "labels": [1, 2, 5], "edges": []}},
                {"id": 31, "payload": "Public successor replacing hidden predecessor.", "source": 1, "time": 1, "classification": full_14d(1, 1, 0), "context": {"provenance": "b", "labels": [1, 2, 5], "edges": [{"kind": "supersedes", "target": 30, "reason": "public replacement"}]}},
                // 3-revision hiding chain: V1(40) -> V2(41) -> V3(42) in isolated project:hide3
                {"id": 40, "payload": "V1 instruction.", "source": 1, "time": 1, "classification": full_14d(1, 1, 0), "context": {"provenance": "b", "labels": [7, 2, 6], "edges": []}},
                {"id": 41, "payload": "V2 instruction.", "source": 1, "time": 1, "classification": full_14d(1, 1, 0), "context": {"provenance": "b", "labels": [7, 2, 6], "edges": [{"kind": "supersedes", "target": 40, "reason": "v2"}]}},
                {"id": 42, "payload": "V3 instruction.", "source": 1, "time": 1, "classification": full_14d(1, 1, 0), "context": {"provenance": "b", "labels": [7, 2, 6], "edges": [{"kind": "supersedes", "target": 41, "reason": "v3"}]}}
            ],
            "bitemporal": {
                "20": {"status": {"state": "withdrawn", "withdrawn_at": 1796500000, "reason": "retracted"}}
            }
        }),
        1_796_500_000,
    );
    let edge_engine = MemoriaEngine::open(edge_repo.path()).unwrap();

    // Unresolved fork -> UnresolvedAlternatives with BOTH 11 and 12, never picked by timestamp!
    let fork_dc = edge_engine
        .decision_chain(&DecisionChainRequest {
            revision: edge_rev.clone(),
            topic_key: Some("fork".into()),
            repository: Some("edge".into()),
            max_sensitivity: Some(1),
            ..Default::default()
        })
        .unwrap();
    assert_eq!(fork_dc.status, DecisionApplicabilityStatus::UnresolvedAlternatives);
    assert!(!fork_dc.recency_selected);
    assert!(fork_dc.predecessor_chain.is_empty());
    assert!(fork_dc.unresolved_alternatives.iter().all(|d| {
        !d.is_applicable_at_request
            && d.lifecycle_status == "unresolved_alternatives"
            && d.excluded_from_current_reason.as_deref() == Some("unresolved_alternatives")
    }));
    assert!(
        fork_dc.applicable_decisions.is_empty(),
        "unresolved fork must not elevate a winner into applicable_decisions"
    );
    let explicit = edge_engine
        .decision_chain(&DecisionChainRequest {
            revision: edge_rev.clone(),
            start_node_id: Some(11),
            topic_key: Some("fork".into()),
            repository: Some("edge".into()),
            max_sensitivity: Some(1),
            ..Default::default()
        })
        .unwrap();
    assert_eq!(explicit.status, DecisionApplicabilityStatus::UnresolvedAlternatives);
    assert_eq!(explicit.predecessor_chain[0].node_id, 11);
    assert!(explicit.predecessor_chain.iter().chain(&explicit.successor_chain)
        .all(|entry| !entry.is_applicable_at_request));
    let fork_ids: BTreeSet<u32> = fork_dc
        .unresolved_alternatives
        .iter()
        .map(|d| d.node_id)
        .collect();
    assert_eq!(fork_ids, BTreeSet::from([11, 12]));

    // Withdrawn with no successor -> WithdrawnNoSuccessor!
    let withdrawn_dc = edge_engine
        .decision_chain(&DecisionChainRequest {
            revision: edge_rev.clone(),
            topic_key: Some("withdrawn-end".into()),
            repository: Some("edge".into()),
            max_sensitivity: Some(1),
            ..Default::default()
        })
        .unwrap();
    assert_eq!(withdrawn_dc.status, DecisionApplicabilityStatus::WithdrawnNoSuccessor);

    // Hidden predecessor -> Applicable (31) + incomplete_history=true + zero canary leak!
    let hidden_dc = edge_engine
        .decision_chain(&DecisionChainRequest {
            revision: edge_rev.clone(),
            start_node_id: Some(31),
            topic_key: Some("hidden-pred".into()),
            repository: Some("edge".into()),
            max_sensitivity: Some(1),
            ..Default::default()
        })
        .unwrap();
    assert_eq!(hidden_dc.status, DecisionApplicabilityStatus::Applicable);
    assert!(hidden_dc.incomplete_history);
    assert!(!serde_json::to_string(&hidden_dc)
        .unwrap()
        .contains("RESTRICTED_PREDECESSOR_CANARY"));

    for topic in ["fork", "hidden-pred", "withdrawn-end"] {
        let req = json!({"view":"applicable","revision":edge_rev,"accepted_tip":"HEAD",
            "repository":"edge","topic_key":topic,"max_sensitivity":1});
        let err = cli_env(edge_repo.path(), &["decision-chain"], Some(&req), &[], false);
        assert!(err.to_string().contains("DECISION_UNAVAILABLE"), "{err}");
        assert!(!err.to_string().contains("RESTRICTED_PREDECESSOR_CANARY"));
    }

    // 3-revision hiding in ALL orders:
    // Step A: Hide middle V2(41) -> V3(42) remains current!
    let rev_hide_v2 = capture_at(
        edge_repo.path(),
        json!({"branch": "hide-v2", "attention": {"41": "dismissed"}}),
        1_796_500_100,
    );
    let pack_a = with_repo_root(edge_repo.path(), || {
        build_scoped_context_pack(&ScopedContextPackRequest {
            revision: rev_hide_v2.clone(),
            project: Some("hide3".into()),
            query: Some("instruction".into()),
            max_sensitivity: Some(1),
            ..Default::default()
        })
    })
    .unwrap();
    assert_eq!(pack_a["current_answer"]["node_id"], 42);

    // Step B: Also hide newest V3(42) -> NEITHER V2 NOR V1 may revive!
    let rev_hide_v2_v3 = capture_at(
        edge_repo.path(),
        json!({"branch": "hide-v3", "attention": {"42": "dismissed"}}),
        1_796_500_200,
    );
    let pack_b = with_repo_root(edge_repo.path(), || {
        build_scoped_context_pack(&ScopedContextPackRequest {
            revision: rev_hide_v2_v3.clone(),
            project: Some("hide3".into()),
            query: Some("instruction".into()),
            max_sensitivity: Some(1),
            ..Default::default()
        })
    })
    .unwrap();
    assert!(
        pack_b["current_answer"].is_null(),
        "hiding middle V2 then newest V3 MUST NOT revive V1: {pack_b}"
    );

    // Step C: Restore middle V2(41) while V3(42) stays hidden -> V2 stays superseded, NEVER revives!
    let rev_restore_v2 = capture_at(
        edge_repo.path(),
        json!({"branch": "restore-v2", "attention": {"41": "active"}}),
        1_796_500_300,
    );
    let pack_c = with_repo_root(edge_repo.path(), || {
        build_scoped_context_pack(&ScopedContextPackRequest {
            revision: rev_restore_v2.clone(),
            project: Some("hide3".into()),
            query: Some("instruction".into()),
            max_sensitivity: Some(1),
            ..Default::default()
        })
    })
    .unwrap();
    assert!(
        pack_c["current_answer"].is_null(),
        "restoring superseded middle V2 while V3 remains hidden MUST NOT revive V2: {pack_c}"
    );

    // Step D: Legitimate later correction V4(43) superseding V3(42) -> V4 applies cleanly!
    let rev_v4 = capture_at(
        edge_repo.path(),
        json!({
            "branch": "add-v4",
            "nodes": [{
                "id": 43,
                "payload": "V4 legitimate later correction instruction.",
                "source": 1,
                "time": 1,
                "classification": full_14d(1, 1, 0),
                "context": {"provenance": "b", "labels": [7, 2, 6], "edges": [{"kind": "supersedes", "target": 42, "reason": "legitimate v4"}]}
            }]
        }),
        1_796_500_400,
    );
    let pack_d = with_repo_root(edge_repo.path(), || {
        build_scoped_context_pack(&ScopedContextPackRequest {
            revision: rev_v4.clone(),
            project: Some("hide3".into()),
            query: Some("instruction".into()),
            max_sensitivity: Some(1),
            ..Default::default()
        })
    })
    .unwrap();
    assert_eq!(pack_d["current_answer"]["node_id"], 43);
}

// ===========================================================================
// 4. #252: Shared-Origin Convergence, All-Of vs Any-Of, Exhaustive Oracle,
//    Consumer-Side Exclusion, Real Withdrawal Parity, Replaces vs Depends-On
// ===========================================================================

#[test]
fn qual_252_shared_origins_diamond_all_of_any_of_replaces_vs_depends_and_real_withdrawal() {
    let repo = TempRepo::new("252-full");

    // Graph:
    //   S1 (node 1, origin "exp-alpha"): primary experiment
    //   E1..E4 (nodes 2,3,4,5): 4 echoes/quotations of S1 (derived_from -> 1)
    //   S2 (node 6, origin "exp-beta"): independent second experiment
    //   C_echo_2hop (node 10): 2-hop conclusion depending on all 4 echoes (2,3,4,5) -> ONLY 1 real origin!
    //   C_all_of (node 11, AllOf): requires BOTH S1 (via echo 2) AND S2 (node 6)
    //   C_any_of (node 12, AnyOf): accepts EITHER S1 (via echo 3) OR S2 (node 6)
    //   C_incidental (node 13): only `informed_by -> 1` (MUST NOT propagate support loss!)
    //   C_cycle_a / C_cycle_b (nodes 14, 15): pure citation cycle (Indeterminate!)
    //   C_hidden_mid (node 16 -> restricted node 17 -> S2): hidden intermediate (Indeterminate, zero leak!)
    //   Reversal chain (#251 x #252):
    //     D1 (node 20) depends_on B_old (node 25)
    //     D2 (node 21) supersedes D1, depends_on B_old (25) and B_shared (26)
    //     D3 (node 22) supersedes D2, depends_on B_shared (26) ONLY (NOT B_old!)
    let rev = capture_at(
        repo.path(),
        json!({
            "branch": "shared-origin-graph",
            "sources": {"1": "lab-alpha", "2": "lab-beta", "3": "blog-echo", "4": "basis-old", "5": "basis-shared"},
            "times": {"1": "2026-12-10T00:00:00Z"},
            "labels": {"1": "project:alpha", "2": "support:all_of", "3": "origin:exp-alpha", "4": "origin:exp-beta", "5": "origin:basis-old", "6": "origin:basis-shared"},
            "nodes": [
                {"id": 1, "payload": "Primary experiment Alpha measured 42ms.", "source": 1, "time": 1, "classification": full_14d(1, 1, 0), "context": {"provenance": "lab-alpha", "labels": [1, 3], "edges": []}},
                {"id": 2, "payload": "Quotation 1 of experiment Alpha.", "source": 3, "time": 1, "classification": full_14d(1, 1, 1), "context": {"provenance": "q1", "labels": [1], "edges": [{"kind": "derived_from", "target": 1}]}},
                {"id": 3, "payload": "Quotation 2 of experiment Alpha.", "source": 3, "time": 1, "classification": full_14d(1, 1, 1), "context": {"provenance": "q2", "labels": [1], "edges": [{"kind": "derived_from", "target": 1}]}},
                {"id": 4, "payload": "Quotation 3 of experiment Alpha.", "source": 3, "time": 1, "classification": full_14d(1, 1, 1), "context": {"provenance": "q3", "labels": [1], "edges": [{"kind": "derived_from", "target": 1}]}},
                {"id": 5, "payload": "Quotation 4 of experiment Alpha.", "source": 3, "time": 1, "classification": full_14d(1, 1, 1), "context": {"provenance": "q4", "labels": [1], "edges": [{"kind": "derived_from", "target": 1}]}},
                {"id": 6, "payload": "Independent second experiment Beta measured 42ms.", "source": 2, "time": 1, "classification": full_14d(1, 1, 0), "context": {"provenance": "lab-beta", "labels": [1, 4], "edges": []}},
                {"id": 10, "payload": "2-hop conclusion citing all 4 echoes of Alpha.", "source": 3, "time": 1, "classification": full_14d(1, 1, 2), "context": {"provenance": "synth", "labels": [1], "edges": [{"kind": "derived_from", "target": 2}, {"kind": "derived_from", "target": 3}, {"kind": "derived_from", "target": 4}, {"kind": "derived_from", "target": 5}]}},
                {"id": 11, "payload": "Conjunctive claim requiring BOTH Alpha and Beta.", "source": 3, "time": 1, "classification": full_14d(1, 1, 2), "context": {"provenance": "synth", "labels": [1, 2], "edges": [{"kind": "depends_on", "target": 2}, {"kind": "depends_on", "target": 6}]}},
                {"id": 12, "payload": "Disjunctive claim accepting EITHER Alpha or Beta.", "source": 3, "time": 1, "classification": full_14d(1, 1, 2), "context": {"provenance": "synth", "labels": [1], "edges": [{"kind": "supported_by", "target": 3}, {"kind": "supported_by", "target": 6}]}},
                {"id": 13, "payload": "Independent claim with only incidental reference to Alpha.", "source": 2, "time": 1, "classification": full_14d(1, 1, 0), "context": {"provenance": "indep", "labels": [1, 4], "edges": [{"kind": "informed_by", "target": 1}]}},
                {"id": 14, "payload": "Cyclic note A.", "source": 3, "time": 1, "classification": full_14d(1, 1, 2), "context": {"provenance": "cyc", "labels": [1], "edges": [{"kind": "derived_from", "target": 15}]}},
                {"id": 15, "payload": "Cyclic note B.", "source": 3, "time": 1, "classification": full_14d(1, 1, 2), "context": {"provenance": "cyc", "labels": [1], "edges": [{"kind": "derived_from", "target": 14}]}},
                {"id": 17, "payload": "RESTRICTED_INTERMEDIATE_252_CANARY", "source": 3, "time": 1, "classification": full_14d(3, 1, 1), "context": {"provenance": "vault", "labels": [1], "edges": [{"kind": "derived_from", "target": 6}]}},
                {"id": 16, "payload": "Claim traversing a hidden intermediate.", "source": 3, "time": 1, "classification": full_14d(1, 1, 2), "context": {"provenance": "synth", "labels": [1], "edges": [{"kind": "derived_from", "target": 17}]}},
                {"id": 25, "payload": "Old-only basis observation.", "source": 4, "time": 1, "classification": full_14d(1, 1, 0), "context": {"provenance": "b-old", "labels": [1, 5], "edges": []}},
                {"id": 26, "payload": "Shared basis observation.", "source": 5, "time": 1, "classification": full_14d(1, 1, 0), "context": {"provenance": "b-shared", "labels": [1, 6], "edges": []}},
                {"id": 20, "payload": "Decision D1: 30 days.", "source": 1, "time": 1, "classification": full_14d(1, 8, 0), "context": {"provenance": "owner", "labels": [1], "edges": [{"kind": "depends_on", "target": 25}]}},
                {"id": 21, "payload": "Decision D2: 7 days.", "source": 1, "time": 1, "classification": full_14d(1, 8, 0), "context": {"provenance": "owner", "labels": [1], "edges": [{"kind": "supersedes", "target": 20}, {"kind": "depends_on", "target": 25}, {"kind": "depends_on", "target": 26}]}},
                {"id": 22, "payload": "Decision D3: return to 30 days.", "source": 1, "time": 1, "classification": full_14d(1, 8, 0), "context": {"provenance": "owner", "labels": [1], "edges": [{"kind": "supersedes", "target": 21}, {"kind": "depends_on", "target": 26}]}}
            ]
        }),
        1_797_000_000,
    );

    let engine = MemoriaEngine::open(repo.path()).unwrap();
    let head_before = git_ok(repo.path(), &["rev-parse", "HEAD"]);

    // 1. Bounded ordinary read with in-memory exclusion of `exp-alpha` (zero graph writes!).
    let report = engine
        .analyze_shared_origins(&SharedOriginRequest {
            revision: rev.clone(),
            accepted_tip: Some(rev.clone()),
            claim_ids: vec![10, 11, 12, 13, 14, 16, 20, 21, 22],
            exclude_origins: vec!["exp-alpha".into()],
            max_sensitivity: Some(1),
            ..Default::default()
        })
        .unwrap();
    assert!(!report.graph_mutated);
    assert_eq!(git_ok(repo.path(), &["rev-parse", "HEAD"]), head_before);
    let rep_json = serde_json::to_string(&report).unwrap();
    assert!(!rep_json.contains("RESTRICTED_INTERMEDIATE_252_CANARY"));
    assert!(!rep_json.contains(":17"), "hidden intermediate ID 17 must never leak");

    // 4 echoes of S1 collapse to ONE independent origin `exp-alpha` on claim 10!
    let c10 = report.claims.iter().find(|c| c.claim_id == 10).unwrap();
    assert_eq!(c10.independent_origins, vec!["exp-alpha".to_string()]);
    assert_eq!(c10.collapsed_intermediate_nodes, vec![2, 3, 4, 5]);

    // Check counterfactual exclusion of `exp-alpha`:
    let cf = report.counterfactual.as_ref().unwrap();
    let disp = |id: u32| cf.dispositions.iter().find(|d| d.claim_id == id).unwrap();
    assert_eq!(disp(10).status, ClaimSupportState::UnsupportedForCurrentUse); // 4 echoes = 0 extra support!
    assert!(!disp(10).historically_falsified);
    assert_eq!(disp(11).status, ClaimSupportState::UnsupportedForCurrentUse); // AllOf lost required Alpha!
    assert_eq!(disp(12).status, ClaimSupportState::Supported); // AnyOf survives on independent Beta!
    assert_eq!(disp(12).surviving_alternatives, vec!["exp-beta".to_string()]);
    assert!(!disp(12).permits_repeating_excluded_material);
    assert_eq!(disp(13).status, ClaimSupportState::Supported); // Incidental informed_by unaffected!
    assert_eq!(disp(14).status, ClaimSupportState::Indeterminate); // Cycle = indeterminate!
    assert_eq!(disp(16).status, ClaimSupportState::Indeterminate); // Hidden intermediate = indeterminate!

    // 2. Pure consumer-side simulation from ONLY the bounded JSON response (zero extra store reads!):
    let consumer_cf =
        simulate_origin_exclusion(&report, &BTreeSet::from(["exp-alpha".to_owned()]));
    assert_eq!(&consumer_cf, cf);

    // 3. Replaces vs Depends-On in D1 -> D2 -> D3 reversal chain:
    //    - Excluding `basis-old` affects ONLY D1 (20) (and D2 (21) which depends on both if all_of, NOT D3 (22)!)
    let cf_old = simulate_origin_exclusion(&report, &BTreeSet::from(["basis-old".to_owned()]));
    assert!(cf_old.claims_support_lost.contains(&20));
    assert!(
        cf_old.claims_still_supported.contains(&22),
        "supersedes rationale link MUST NOT make D1/D2's old-only basis a premise of D3!"
    );
    //    - Excluding `basis-shared` affects D3 (22)!
    let cf_shared =
        simulate_origin_exclusion(&report, &BTreeSet::from(["basis-shared".to_owned()]));
    assert!(cf_shared.claims_support_lost.contains(&22));
    //    - D2 (21) and D3 (22) citing the same `basis-shared` still share ONE origin group!
    let shared_grp = report
        .shared_origins
        .iter()
        .find(|g| g.origin_id == "basis-shared")
        .unwrap();
    assert_eq!(shared_grp.claim_ids, vec![21, 22]);

    // 4. Omitted page control -> Indeterminate (NOT exact known lack of support)!
    let omitted_rep = engine
        .analyze_shared_origins(&SharedOriginRequest {
            revision: rev.clone(),
            claim_ids: vec![10],
            omitted_node_ids: BTreeSet::from([2, 3, 4, 5]),
            max_sensitivity: Some(1),
            ..Default::default()
        })
        .unwrap();
    assert_eq!(omitted_rep.claims[0].coverage, SupportCoverage::IncompleteOmittedPage);
    assert_eq!(omitted_rep.claims[0].state, ClaimSupportState::Indeterminate);

    // 5. Compare counterfactual prediction against a REAL separately authorized withdrawal of node 1!
    let rev_withdrawn = capture_at(
        repo.path(),
        json!({
            "branch": "real-withdraw-1",
            "bitemporal": {
                "1": {"status": {"state": "withdrawn", "withdrawn_at": 1797001000, "reason": "retracted"}}
            }
        }),
        1_797_001_000,
    );
    let after_real_w = engine
        .analyze_shared_origins(&SharedOriginRequest {
            revision: rev_withdrawn.clone(),
            claim_ids: vec![10, 11, 12, 13],
            max_sensitivity: Some(1),
            ..Default::default()
        })
        .unwrap();
    let real_state = |id: u32| after_real_w.claims.iter().find(|c| c.claim_id == id).unwrap().state;
    assert_eq!(real_state(10), disp(10).status);
    assert_eq!(real_state(11), disp(11).status);
    assert_eq!(real_state(12), disp(12).status);
    assert_eq!(real_state(13), disp(13).status);
    assert!(after_real_w
        .claims
        .iter()
        .find(|c| c.claim_id == 10)
        .unwrap()
        .blocked_returning_through_summary);

    // 6. Verify CLI & MCP parity for `shared-origins`!
    let req_cli = SharedOriginRequest {
        revision: rev_withdrawn,
        claim_ids: vec![10, 11, 12, 13],
        max_sensitivity: Some(1),
        ..Default::default()
    };
    let cli_so = cli_env(
        repo.path(),
        &["shared-origins"],
        Some(&serde_json::to_value(&req_cli).unwrap()),
        &[],
        true,
    );
    let mcp_so = run_mcp_jsonl(
        repo.path(),
        &[
            json!({"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}).to_string(),
            json!({"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"memoria_shared_origins","arguments":serde_json::to_value(&req_cli).unwrap()}}).to_string(),
            json!({"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"memoria_shared_origins","arguments":{"claim_ids":[10],"bogus":1}}}).to_string(),
        ],
    );
    assert_mcp_matches_cli(&mcp_so[1]["result"]["structuredContent"], &cli_so);
    assert_eq!(mcp_so[2]["error"]["code"], -32602);
}

// ===========================================================================
// 5. #288 + #243 + #244: Justified Consolidation, Cross-Store Attribution,
//    Pre-Removal Snapshot Recovery, Clock-Ahead Stale Replay, Planted-Fault Controls
// ===========================================================================

#[test]
fn qual_288_243_244_consolidation_snapshot_recovery_and_planted_fault_controls() {
    let repo = TempRepo::new("288-244-full");

    // Seed baseline with repeated coherent observations (1, 2), unrelated observation (3),
    // a proposal/goal (4), and a record to be redacted (5) + a record to be withdrawn (6).
    let rev_base = capture_at(
        repo.path(),
        json!({
            "branch": "seed",
            "sources": {"1": "ci-runner", "2": "ops"},
            "times": {"1": "2026-12-10T00:00:00Z"},
            "labels": {
                "1": "project:alpha",
                "2": "observation",
                "3": "topic:socket-timeout",
                "4": "proposal"
            },
            "nodes": [
                {"id": 1, "payload": "Observed socket timeout stall on idle keepalive pool after 60s.", "source": 1, "time": 1, "classification": full_14d(1, 11, 0), "context": {"provenance": "run-1", "labels": [1, 2, 3], "edges": []}},
                {"id": 2, "payload": "Second observed socket timeout stall on idle keepalive pool under retry.", "source": 1, "time": 1, "classification": full_14d(1, 11, 0), "context": {"provenance": "run-2", "labels": [1, 2, 3], "edges": []}},
                {"id": 3, "payload": "Unrelated coffee machine descaling reminder.", "source": 2, "time": 1, "classification": full_14d(1, 11, 0), "context": {"provenance": "office", "labels": [1, 2], "edges": []}},
                {"id": 4, "payload": "Agent completion claim: fixed keepalive forever.", "source": 2, "time": 1, "classification": full_14d(1, 1, 2), "context": {"provenance": "agent", "labels": [1, 4], "edges": []}},
                {"id": 5, "payload": "Sensitive record slated for authorized redaction.", "source": 2, "time": 1, "classification": full_14d(2, 1, 0), "context": {"provenance": "ops", "labels": [1], "edges": []}},
                {"id": 6, "payload": "Assertion slated for authorized withdrawal.", "source": 2, "time": 1, "classification": full_14d(1, 1, 0), "context": {"provenance": "ops", "labels": [1], "edges": []}}
            ]
        }),
        1_797_000_000,
    );

    let engine = MemoriaEngine::open(repo.path()).unwrap();

    // --- A. #288 Justified Consolidation (zero novel conclusions -> zero durable writes!) ---
    // 1. Unrelated observations (1, 3) -> 0 durable writes!
    let no_op_unrel = engine
        .apply_justified_consolidation(&ConsolidationApplyRequest {
            authorized: true,
            expected_base: rev_base.clone(),
            branch: "cons-unrel".into(),
            observation_node_ids: vec![1, 3],
            conclusion_text: "Bogus mashup".into(),
            assumptions: vec![],
            topic_label: None,
            supersedes_conclusion_id: None,
            sensitivity: 1,
        })
        .unwrap();
    assert_eq!(no_op_unrel["status"], "no_op_zero_novel_conclusions");
    assert_eq!(no_op_unrel["durable_writes"], 0);

    // 2. Agent proposal / completion claim (4) rejected as evidence!
    assert!(engine
        .apply_justified_consolidation(&ConsolidationApplyRequest {
            authorized: true,
            expected_base: rev_base.clone(),
            branch: "cons-prop".into(),
            observation_node_ids: vec![1, 4],
            conclusion_text: "Invalid promotion".into(),
            assumptions: vec![],
            topic_label: None,
            supersedes_conclusion_id: None,
            sensitivity: 1,
        })
        .is_err());

    // 3. Justified coherent observations (1, 2) -> writes ONE conclusion without disposing sources!
    let cons_ok = engine
        .apply_justified_consolidation(&ConsolidationApplyRequest {
            authorized: true,
            expected_base: rev_base.clone(),
            branch: "cons-ok".into(),
            observation_node_ids: vec![1, 2],
            conclusion_text: "Idle keepalive pool triggers socket timeout stalls under retry.".into(),
            assumptions: vec!["observed under 60s idle pool config".into()],
            topic_label: Some("topic:socket-timeout".into()),
            supersedes_conclusion_id: None,
            sensitivity: 1,
        })
        .unwrap();
    assert_eq!(cons_ok["status"], "consolidated");
    assert_eq!(cons_ok["durable_writes"], 1);
    assert_eq!(cons_ok["sources_disposed"], false);
    assert_eq!(cons_ok["independently_verified_outcome"], false);
    git_ok(
        repo.path(),
        &["merge", "--ff-only", cons_ok["branch"].as_str().unwrap()],
    );
    let rev_cons = git_ok(repo.path(), &["rev-parse", "HEAD"]);

    // 4. Re-running consolidation when conclusion already exists -> ZERO durable writes!
    let no_op_dup = engine
        .apply_justified_consolidation(&ConsolidationApplyRequest {
            authorized: true,
            expected_base: rev_cons.clone(),
            branch: "cons-dup".into(),
            observation_node_ids: vec![1, 2],
            conclusion_text: "Idle keepalive pool triggers socket timeout stalls under retry.".into(),
            assumptions: vec![],
            topic_label: None,
            supersedes_conclusion_id: None,
            sensitivity: 1,
        })
        .unwrap();
    assert_eq!(no_op_dup["status"], "no_op_zero_novel_conclusions");
    assert_eq!(no_op_dup["durable_writes"], 0);

    // --- B. #244 Pre-Removal Snapshot Recovery + Clock-Ahead Stale Offline Writers ---
    // Snapshot BEFORE removals is `rev_cons`!
    // Apply authorized redaction of node 5 AND authorized withdrawal of node 6 on main.
    let red5 = cli_env(
        repo.path(),
        &["redact", &rev_cons, "5", "redact-5"],
        None,
        &[],
        true,
    );
    git_ok(
        repo.path(),
        &["merge", "--ff-only", red5["branch"].as_str().unwrap()],
    );
    let rev_after_removals = capture_at(
        repo.path(),
        json!({
            "branch": "withdraw-6",
            "bitemporal": {
                "6": {"status": {"state": "withdrawn", "withdrawn_at": 1797000500, "reason": "retracted"}}
            }
        }),
        1_797_000_500,
    );

    // Realistic offline writer device: separate clone checked out at pre-removal snapshot `rev_cons`,
    // with device clock +24h ahead (`1797086400`), generating 3 offline commits + 2 conflicting live edits!
    let offline_wrap = TempRepo::new("288-offline-device");
    let offline_dir = offline_wrap.path().join("device");
    git_ok(
        offline_wrap.path(),
        &[
            "clone",
            "-q",
            repo.path().to_str().unwrap(),
            offline_dir.to_str().unwrap(),
        ],
    );
    git_ok(&offline_dir, &["checkout", "-q", &rev_cons]);

    // Stale offline writer 1 (clock +24h ahead!): tries to resurrect redacted node 5!
    let stale_red_out = cli_env(
        &offline_dir,
        &["capture"],
        Some(&json!({
            "version": 2,
            "base": rev_cons,
            "branch": "offline-resurrect-5",
            "nodes": [{
                "id": 5,
                "replaces": true,
                "payload": "Stale clock-ahead edit reviving redacted node 5!",
                "source": 2,
                "time": 1,
                "classification": full_14d(2, 1, 0),
                "context": {"provenance": "stale", "labels": [1], "edges": []}
            }]
        })),
        &[
            ("GIT_AUTHOR_DATE", "1797086400 +0000"),
            ("GIT_COMMITTER_DATE", "1797086400 +0000"),
        ],
        true,
    );
    let stale_red_sha = stale_red_out["commit"].as_str().unwrap().to_owned();

    // Stale offline writer 2 (clock +24h ahead!): tries to modify withdrawn node 6!
    let stale_w_out = cli_env(
        &offline_dir,
        &["capture"],
        Some(&json!({
            "version": 2,
            "base": rev_cons,
            "branch": "offline-resurrect-6",
            "nodes": [{
                "id": 6,
                "replaces": true,
                "payload": "Stale clock-ahead edit reviving withdrawn node 6!",
                "source": 2,
                "time": 1,
                "classification": full_14d(1, 1, 0),
                "context": {"provenance": "stale", "labels": [1], "edges": []}
            }]
        })),
        &[
            ("GIT_AUTHOR_DATE", "1797086400 +0000"),
            ("GIT_COMMITTER_DATE", "1797086400 +0000"),
        ],
        true,
    );
    let stale_w_sha = stale_w_out["commit"].as_str().unwrap().to_owned();

    // Offline writer 3: genuinely independent capture (node 50) compatible with removals
    // (also acts as omitted-row negative control: omitting nodes 1..4 in this capture MUST NOT delete them!).
    let indep_out = cli_env(
        &offline_dir,
        &["capture"],
        Some(&json!({
            "version": 2,
            "base": rev_cons,
            "branch": "offline-indep-50",
            "nodes": [{
                "id": 50,
                "payload": "Independent offline field observation compatible with removals.",
                "source": 2,
                "time": 1,
                "classification": full_14d(1, 1, 0),
                "context": {"provenance": "offline-ok", "labels": [1], "edges": []}
            }]
        })),
        &[
            ("GIT_AUTHOR_DATE", "1797086400 +0000"),
            ("GIT_COMMITTER_DATE", "1797086400 +0000"),
        ],
        true,
    );
    let indep_sha = indep_out["commit"].as_str().unwrap().to_owned();

    // Offline writer 4 & 5: two incompatible live edits to node 3 -> MUST conflict in reconcile_commits!
    let live_edit_a_out = cli_env(
        &offline_dir,
        &["capture"],
        Some(&json!({
            "version": 2,
            "base": rev_cons,
            "branch": "offline-live-3a",
            "nodes": [{
                "id": 3,
                "replaces": true,
                "payload": "Conflicting live edit A on node 3.",
                "source": 2,
                "time": 1,
                "classification": full_14d(1, 1, 0),
                "context": {"provenance": "a", "labels": [1], "edges": []}
            }]
        })),
        &[],
        true,
    );
    let live_edit_a = live_edit_a_out["commit"].as_str().unwrap().to_owned();
    let live_edit_b_out = cli_env(
        &offline_dir,
        &["capture"],
        Some(&json!({
            "version": 2,
            "base": rev_cons,
            "branch": "offline-live-3b",
            "nodes": [{
                "id": 3,
                "replaces": true,
                "payload": "Conflicting live edit B on node 3.",
                "source": 2,
                "time": 1,
                "classification": full_14d(1, 1, 0),
                "context": {"provenance": "b", "labels": [1], "edges": []}
            }]
        })),
        &[],
        true,
    );
    let live_edit_b = live_edit_b_out["commit"].as_str().unwrap().to_owned();

    // Fetch all offline writer branches back into `repo` for reconciliation!
    let fetch_specs = [
        format!(
            "{}:refs/remotes/offline/resurrect-5",
            stale_red_out["branch"].as_str().unwrap()
        ),
        format!(
            "{}:refs/remotes/offline/resurrect-6",
            stale_w_out["branch"].as_str().unwrap()
        ),
        format!(
            "{}:refs/remotes/offline/indep-50",
            indep_out["branch"].as_str().unwrap()
        ),
        format!(
            "{}:refs/remotes/offline/live-3a",
            live_edit_a_out["branch"].as_str().unwrap()
        ),
        format!(
            "{}:refs/remotes/offline/live-3b",
            live_edit_b_out["branch"].as_str().unwrap()
        ),
    ];
    git_ok(
        repo.path(),
        &[
            "fetch",
            "-q",
            offline_dir.to_str().unwrap(),
            &fetch_specs[0],
            &fetch_specs[1],
            &fetch_specs[2],
            &fetch_specs[3],
            &fetch_specs[4],
        ],
    );

    // 1. Recovery when required newer history is UNAVAILABLE -> MUST report `incomplete_newer_history_unavailable`!
    let incomplete_rec = with_repo_root(repo.path(), || {
        reconcile_snapshot_recovery(
            &SnapshotRecoveryRequest {
                restored_snapshot_rev: rev_cons.clone(),
                current_authorized_tip: None,
                offline_writer_commits: vec![stale_red_sha.clone()],
                rebuild_derived_index: false,
            },
            &memoria::sync::reconcile_commits,
        )
    })
    .unwrap();
    assert_eq!(
        incomplete_rec["recovery_status"],
        "incomplete_newer_history_unavailable"
    );
    assert_eq!(incomplete_rec["safe_to_serve"], false);

    // 2. Full pre-removal snapshot recovery reconciling removals FIRST + replaying offline writers + rebuilding index!
    let t_rec = Instant::now();
    let full_rec = with_repo_root(repo.path(), || {
        reconcile_snapshot_recovery(
            &SnapshotRecoveryRequest {
                restored_snapshot_rev: rev_cons.clone(),
                current_authorized_tip: Some(rev_after_removals.clone()),
                offline_writer_commits: vec![
                    stale_red_sha.clone(),
                    stale_w_sha.clone(),
                    indep_sha.clone(),
                ],
                rebuild_derived_index: true,
            },
            &memoria::sync::reconcile_commits,
        )
    })
    .unwrap();
    let recovery_ms = t_rec.elapsed().as_secs_f64() * 1000.0;

    assert_eq!(full_rec["recovery_status"], "reconciled_ready");
    assert_eq!(full_rec["safe_to_serve"], true);
    assert_eq!(full_rec["suppressed_or_removed_reappeared"], false);
    assert_eq!(full_rec["index_rebuilt"], true);
    assert_eq!(full_rec["reconciled_redactions"], json!([5]));
    assert_eq!(full_rec["reconciled_withdrawals"], json!([6]));

    let disps = full_rec["offline_dispositions"].as_array().unwrap();
    assert_eq!(disps[0]["status"], "rejected_conflict_preserves_accepted_removals");
    assert_eq!(disps[0]["rejected_in_both_orders"], true);
    assert_eq!(disps[1]["status"], "rejected_conflict_preserves_accepted_removals");
    assert_eq!(disps[1]["rejected_in_both_orders"], true);
    assert_eq!(disps[2]["status"], "compatible_reconcilable");

    // Verify incompatible live edits conflict in BOTH directions, while omitted rows in `indep_sha`
    // NEVER delete pre-existing nodes 1..4 when reconciled!
    with_repo_root(repo.path(), || {
        let ab = memoria::sync::reconcile_commits(&rev_cons, &live_edit_a, &live_edit_b);
        let ba = memoria::sync::reconcile_commits(&rev_cons, &live_edit_b, &live_edit_a);
        assert!(
            ab.as_ref().is_err_and(|e| e.contains("conflict")),
            "two incompatible live edits MUST conflict (A->B): {ab:?}"
        );
        assert!(
            ba.as_ref().is_err_and(|e| e.contains("conflict")),
            "two incompatible live edits MUST conflict (B->A): {ba:?}"
        );
        let merged_rev =
            memoria::sync::reconcile_commits(&rev_cons, &rev_after_removals, &indep_sha)
                .expect("compatible offline capture must reconcile cleanly");
        let snap = Snapshot::load(&merged_rev).unwrap();
        assert!(snap.records.contains_key(&1), "omitted row 1 MUST NOT be deleted");
        assert!(snap.records.contains_key(&50), "new offline node 50 must be merged");
        assert_eq!(snap.records[&5].payload, "[REDACTED]", "redaction of 5 preserved");
        assert!(
            matches!(
                snap.graph.bitemporal.get(&6).map(|b| &b.status),
                Some(memoria::bitemporal::GuidanceStatus::Withdrawn { .. })
            ),
            "withdrawal of 6 preserved"
        );
        Ok::<_, String>(())
    })
    .unwrap();

    // Full SessionDeliveryLedger lifecycle sequence (#243):
    // populated -> empty -> reset (new context epoch) -> interrupted retry -> replayed completion!
    let mut seq_ledger = SessionDeliveryLedger::new();
    let c_pop = DeliveryCandidate::new("rec:seq", "Populated guidance body", "current");
    let step_pop = seq_ledger.filter_delivery("scope:alpha", 1, &[c_pop.clone()]);
    assert_eq!(step_pop.delivered.len(), 1);
    let step_empty = seq_ledger.filter_delivery("scope:alpha", 1, &[]);
    assert!(step_empty.delivered.is_empty());
    // Context compaction/reset increments context_epoch from 1 -> 2, allowing fresh delivery once
    // and suppressing an immediate duplicate retry!
    let step_retry1 = seq_ledger.filter_delivery("scope:alpha", 2, &[c_pop.clone()]);
    assert_eq!(step_retry1.delivered.len(), 1);
    let step_retry2 = seq_ledger.filter_delivery("scope:alpha", 2, &[c_pop]);
    assert!(step_retry2.delivered.is_empty());
    assert_eq!(step_retry2.suppressed_record_ids.len(), 1);

    // 3. Cross-store attribution negative control (#243): two independent stores reusing local ID=1
    //    with identical text — verification credit from store B MUST NOT transfer to store A!
    let store_a = TempRepo::new("243-store-a");
    let store_b = TempRepo::new("243-store-b");
    git_ok(store_a.path(), &["config", "memoria.storeId", "store-alpha-id"]);
    git_ok(store_b.path(), &["config", "memoria.storeId", "store-beta-id"]);
    let rev_a = capture_at(
        store_a.path(),
        json!({
            "branch": "n1",
            "sources": {"1": "ops"},
            "times": {"1": "2026-12-10T00:00:00Z"},
            "labels": {"1": "project:shared"},
            "nodes": [{"id": 1, "payload": "Identical text across two independent stores.", "source": 1, "time": 1, "classification": full_14d(1, 1, 0), "context": {"provenance": "ops", "labels": [1], "edges": []}}]
        }),
        1_797_000_000,
    );
    let rev_b = capture_at(
        store_b.path(),
        json!({
            "branch": "n1",
            "sources": {"1": "ops"},
            "times": {"1": "2026-12-10T00:00:00Z"},
            "labels": {"1": "project:shared"},
            "nodes": [{"id": 1, "payload": "Identical text across two independent stores.", "source": 1, "time": 1, "classification": full_14d(1, 1, 0), "context": {"provenance": "ops", "labels": [1], "edges": []}}]
        }),
        1_797_000_000,
    );
    let digest_a = with_repo_root(store_a.path(), || {
        let s = Snapshot::load(&rev_a)?;
        memoria::retrieval::record_digest(&s, 1)
    })
    .unwrap();
    let cross_pack = with_repo_root(store_a.path(), || {
        build_scoped_context_pack(&ScopedContextPackRequest {
            revision: rev_a.clone(),
            project: Some("shared".into()),
            max_sensitivity: Some(1),
            include_reliance: true,
            verification_claims: vec![VerificationClaimRecord {
                check_id: "chk-from-store-b".into(),
                store: Some("store-beta-id".into()),
                revision: rev_b.clone(),
                node_id: 1,
                record_sha256: digest_a.clone(),
                outcome: "passed".into(),
                verified_at: Some(1_797_000_100),
            }],
            ..Default::default()
        })
    })
    .unwrap();
    let cross_vc = &cross_pack["reliance_recovery"]["verification_status"][0];
    assert_eq!(cross_vc["credit_granted"], false);
    assert!(cross_vc["mismatch_reasons"]
        .as_array()
        .unwrap()
        .contains(&json!("store_mismatch")));

    // 4. Planted-fault adversarial control: paraphrase echo counted twice MUST collapse to 1!
    let p_orig = SupportEvidenceNode::primary(
        "obs-1",
        "origin-1",
        "sensor:primary",
        "Keepalive pool stalls after 60 seconds of idle connection reuse.",
        1000,
    );
    let p_echo = SupportEvidenceNode::secondary(
        "obs-echo",
        "origin-agent-echo",
        "agent:session-2",
        "From earlier session: idle connection reuse causes keepalive pool stalls after 60 seconds.",
        1010,
    );
    let lineage_rep = evaluate_independent_support_lineage(&[p_orig, p_echo], &BTreeSet::new());
    assert_eq!(lineage_rep.independent_support_count, 1);
    assert!(lineage_rep.collapsed_echo_count >= 1);

    // 5. Measure p50/p95 preview latency & print deterministic qualification summary!
    let mut preview_latencies = Vec::with_capacity(5);
    for _ in 0..5 {
        let t0 = Instant::now();
        let _ = engine
            .lifecycle_preview(&LifecyclePreviewRequest {
                revision: rev_after_removals.clone(),
                now_unix: Some(1_797_724_800),
                policy: RetentionPolicyInput {
                    default_days: 30,
                    mode: "preview".into(),
                    auto_purge: false,
                },
                ..Default::default()
            })
            .unwrap();
        preview_latencies.push(t0.elapsed().as_secs_f64() * 1000.0);
    }
    let p50 = percentile_ms(&preview_latencies, 0.50);
    let p95 = percentile_ms(&preview_latencies, 0.95);
    println!(
        "\n=== #298/#244 QUALIFICATION TELEMETRY ===\nPREVIEW_P50_MS={p50:.2} | PREVIEW_P95_MS={p95:.2} | COLD_RECOVERY_MS={recovery_ms:.2}"
    );
}

// A shared word is not a substitute for two current observations.
#[test]
fn consolidation_uses_current_independent_observations_in_both_paths() {
    let repo = TempRepo::new("consolidation-support");
    let node = |id: u32, topic: u32, edge: Option<&str>| {
        let edges = edge
            .map(|kind| json!({"kind":kind,"target":id-1}))
            .into_iter()
            .collect::<Vec<_>>();
        json!({"id":id,"source":1,"time":1,"payload":format!("Network router clock reading {id}"),
          "classification":full_14d(1,11,0),
          "context":{"labels":[1,topic,6,7],"provenance":format!("reading-{id}"),"edges":edges}})
    };
    let mut replay = node(10, 8, None);
    replay["id"] = json!(11);
    let mut sibling = node(12, 5, None);
    sibling["context"]["labels"] = json!([1, 5, 9, 7]);
    let mut independent = node(7, 5, None);
    independent["id"] = json!(8);
    independent["context"]["provenance"] = json!("reading-8");
    let base = capture_at(
        repo.path(),
        json!({
            "branch":"seed","sources":{"1":"sensor"},"times":{"1":"2024-01-01T00:00:00Z"},
            "labels":{"1":"observation","2":"topic:dispute","3":"topic:correction",
            "4":"topic:copy","5":"topic:current","6":"project:alpha","7":"audience:operators","8":"topic:replay","9":"project:beta"},
            "nodes":[node(1,2,None),node(2,2,Some("contradicts")),node(3,3,None),
                     node(4,3,Some("supersedes")),node(5,4,None),node(6,4,Some("derived_from")),
                     node(7,5,None),independent,node(9,3,None),node(10,8,None),replay,sibling]
        }),
        1_797_000_000,
    );
    let engine = MemoriaEngine::open(repo.path()).unwrap();
    let refs = || git_ok(repo.path(), &["show-ref"]);
    let before = refs();
    let preview = engine.lifecycle_preview(&Default::default()).unwrap();
    let proposals: Vec<_> = preview
        .consolidation_proposals
        .iter()
        .map(|p| p.observation_node_ids.clone())
        .collect();
    assert_eq!(proposals, vec![vec![4, 9], vec![7, 8]]);
    let request = |branch: &str, ids: Vec<u32>| ConsolidationApplyRequest {
        authorized: true,
        expected_base: base.clone(),
        branch: branch.into(),
        observation_node_ids: ids,
        conclusion_text: "Network router clock readings repeated".into(),
        assumptions: vec![],
        topic_label: None,
        supersedes_conclusion_id: None,
        sensitivity: 1,
    };
    for pair in [[1, 2], [3, 4], [5, 6], [4, 7], [10, 11], [7, 12]] {
        let result = engine.apply_justified_consolidation(&request("unsupported", pair.to_vec()));
        if let Ok(out) = result {
            assert_eq!(out["durable_writes"], 0);
        }
        assert_eq!(refs(), before);
    }
    let mut invalid = request("not-a-conclusion", vec![7, 8]);
    invalid.supersedes_conclusion_id = Some(5);
    assert!(engine.apply_justified_consolidation(&invalid).is_err());
    assert_eq!(refs(), before);
    let mut lowered = request("less-restricted", vec![7, 8]);
    lowered.sensitivity = 0;
    assert!(engine.apply_justified_consolidation(&lowered).is_err());
    assert_eq!(refs(), before);

    let out = engine
        .apply_justified_consolidation(&request("supported", vec![9, 4, 9]))
        .unwrap();
    assert_eq!(out["durable_writes"], 1);
    assert_eq!(out["bound_observation_ids"], json!([4, 9]));
    git_ok(
        repo.path(),
        &["merge", "--ff-only", out["branch"].as_str().unwrap()],
    );
    let cid = out["conclusion_node_id"].as_u64().unwrap() as u32;
    let head = git_ok(repo.path(), &["rev-parse", "HEAD"]);
    let snapshot = with_repo_root(repo.path(), || Snapshot::load(&head)).unwrap();
    let aux: Value = serde_json::from_str(&git_ok(
        repo.path(),
        &["show", &format!("{head}:note-data/aux/{cid}.json")],
    ))
    .unwrap();
    let manifest = &aux["metadata"]["derivation_manifest"];
    assert_eq!(manifest["fenced_base_revision"], base);
    let pins = manifest["sources"].as_array().unwrap();
    assert_eq!(pins.len(), 2);
    let original = with_repo_root(repo.path(), || Snapshot::load(&base)).unwrap();
    for (pin, id) in pins.iter().zip([4, 9]) {
        assert_eq!(pin["node_id"], id);
        assert_eq!(pin["source_revision"], base);
        assert_eq!(
            pin["record_sha256"],
            memoria::retrieval::record_digest(&original, id).unwrap()
        );
    }
    let rec = &snapshot.records[&cid];
    assert_eq!(snapshot.graph.sources[&rec.source], "consolidation-engine");
    assert_eq!(rec.time, 0);
    let ctx = &snapshot.graph.nodes[&cid];
    assert!(ctx.labels.contains(&6) && ctx.labels.contains(&7));
    assert_eq!(
        ctx.edges.iter().map(|e| e.target).collect::<Vec<_>>(),
        [4, 9]
    );
    assert!(ctx
        .edges
        .iter()
        .all(|e| e.source_revision.as_deref() == Some(base.as_str())));
    let mut recursive = request("recursive", vec![cid, 4]);
    recursive.expected_base = head.clone();
    let saved = refs();
    assert!(engine.apply_justified_consolidation(&recursive).is_err());
    assert_eq!(refs(), saved);
    let after = engine.lifecycle_preview(&Default::default()).unwrap();
    assert_eq!(after.expected_consolidation_durable_writes, 1);
    assert_eq!(
        after.consolidation_proposals[0].observation_node_ids,
        [7, 8]
    );

    let mut correction = request("amended", vec![4, 9]);
    correction.expected_base = head.clone();
    correction.supersedes_conclusion_id = Some(cid);
    assert_eq!(
        engine.apply_justified_consolidation(&correction).unwrap()["durable_writes"],
        0
    );
    assert_eq!(refs(), saved);
    correction.conclusion_text = "Network router clock readings repeated during standby".into();
    let amended = engine.apply_justified_consolidation(&correction).unwrap();
    git_ok(
        repo.path(),
        &["merge", "--ff-only", amended["branch"].as_str().unwrap()],
    );
    let updated = with_repo_root(repo.path(), || Snapshot::load("HEAD")).unwrap();
    let successor = amended["conclusion_node_id"].as_u64().unwrap() as u32;
    assert_eq!(&updated.records[&cid], rec);
    assert!(updated.graph.nodes[&successor]
        .edges
        .iter()
        .any(|e| e.kind == "supersedes"
            && e.target == cid
            && e.source_revision.as_ref() == Some(&head)));
    correction.expected_base = git_ok(repo.path(), &["rev-parse", "HEAD"]);
    correction.conclusion_text = "Stale successor".into();
    correction.branch = "stale".into();
    let saved = refs();
    assert!(engine.apply_justified_consolidation(&correction).is_err());
    assert_eq!(refs(), saved);

    // Require the complete set for a joint synthesis. An independent
    // alternative remains eligible until the final observation is withdrawn.
    let before_loss = capture_at(
        repo.path(),
        json!({
            "branch":"independent-alternative",
            "nodes":[{"id":30, "source":1, "time":1, "payload":"Network router clock observed",
                "classification":full_14d(1,1,0),
                "context":{"labels":[6,7], "provenance":"reviewer", "edges":[
                    {"kind":"derived_from","target":4,"reason":"alternative"},
                    {"kind":"derived_from","target":9,"reason":"alternative"}
                ]}
            }]
        }),
        1_797_000_101,
    );
    let withdraw = |id: u32| {
        capture_at(
            repo.path(),
            json!({
                "branch":format!("withdraw-{id}"),
                "bitemporal":{(id.to_string()):{"status":{"state":"withdrawn","withdrawn_at":1797000200,"reason":"retracted"}}}
            }),
            1_797_000_200 + u64::from(id),
        )
    };
    let one_lost = withdraw(4);
    let both_lost = withdraw(9);
    let contains = |value: &Value, id: u32| {
        value
            .as_array()
            .unwrap()
            .iter()
            .any(|row| row["node_id"] == id)
    };
    for (rev, joint, alternative) in [
        (before_loss, true, true),
        (both_lost, false, false),
        (one_lost, false, true),
    ] {
        let mut req = json!({"query":"Network router clock","revision":rev,"limit":25});
        let out = cli_env(repo.path(), &["recall"], Some(&req), &[], true);
        req["now"] = json!(1797000500);
        let v2 = cli_env(repo.path(), &["evidence-v2"], Some(&req), &[], true);
        for facts in [
            &out["evidence"]["remembered_facts"],
            &v2["remembered_facts"],
        ] {
            assert!(!contains(facts, cid));
            assert_eq!(contains(facts, successor), joint, "joint support at {rev}");
            assert_eq!(
                contains(facts, 30),
                alternative,
                "independent alternative at {rev}"
            );
            assert_eq!(contains(facts, 9), alternative);
        }
        if !joint {
            assert!(!contains(&out["matches"], successor));
            assert!(!v2["revision_paths"]
                .as_array()
                .unwrap()
                .iter()
                .any(|p| p["current_terminal_id"] == successor));
        }
    }
}

#[test]
fn withdrawal_does_not_reinstate_a_superseded_observation() {
    check_withdrawn_replacement(json!({
        "branch":"withdrawn", "bitemporal":{
            "2":{"status":{"state":"withdrawn","withdrawn_at":1797000020,"reason":"retracted"}}
        }
    }));
    check_withdrawn_replacement(json!({
        "branch":"withdrawn", "nodes":[{
            "id":4, "source":1, "time":1, "payload":"Retraction",
            "classification":full_14d(1,1,0),
            "context":{"provenance":"station","labels":[],"edges":[{"kind":"withdraws","target":2}]}
        }]
    }));
}

fn check_withdrawn_replacement(withdrawal: Value) {
    let repo = TempRepo::new("244-withdrawal");
    let node = |id, text: &str, edges: Value| {
        json!({
            "id": id, "payload": text, "source": 1, "time": 1,
            "classification": full_14d(1, 1, 0),
            "context": {"provenance":"station", "labels":[], "edges":edges}
        })
    };
    let replace = json!([{"kind":"supersedes","target":1}]);
    let original = capture_at(
        repo.path(),
        json!({
            "branch":"original", "sources":{"1":"lab"}, "times":{"1":"2026-12-10T00:00:00Z"},
            "nodes":[node(1,"Garnet sensor reading 10",json!([]))]
        }),
        1_797_000_000,
    );
    let corrected = capture_at(
        repo.path(),
        json!({
            "branch":"corrected","nodes":[node(2,"Garnet sensor reading 20",replace.clone())]
        }),
        1_797_000_010,
    );
    let withdrawn = capture_at(repo.path(), withdrawal, 1_797_000_020);
    let export = cli_env(repo.path(), &["export", &withdrawn, "json"], None, &[], true);
    let nodes = export["export"]["nodes"].as_array().unwrap();
    assert!(nodes.iter().all(|n| n["id"] != 2));
    assert!(nodes
        .iter()
        .flat_map(|n| n["edges"].as_array().unwrap())
        .all(|edge| edge["target"] != 2));
    let alternative = capture_at(
        repo.path(),
        json!({
            "branch":"alternative","nodes":[node(3,"Garnet sensor reading 30",replace)]
        }),
        1_797_000_030,
    );
    let read = |rev: &str| {
        cli_env(
            repo.path(),
            &["recall"],
            Some(&json!({
                "query":"Garnet sensor", "revision":rev
            })),
            &[],
            true,
        )
    };
    let ids = |response: &Value| {
        response["remembered_facts"]
            .as_array()
            .unwrap()
            .iter()
            .map(|f| f["node_id"].as_u64().unwrap())
            .collect::<Vec<_>>()
    };
    assert_eq!(ids(&read(&original)["evidence"]), [1]);
    assert_eq!(ids(&read(&corrected)["evidence"]), [2]);
    let out = read(&withdrawn);
    assert_eq!(out["revision"], withdrawn);
    assert!(ids(&out["evidence"]).is_empty(), "obsolete answer revived");
    let matches = out["matches"].as_array().unwrap();
    assert!(matches.iter().all(|item| item["node_id"] != 2));
    let old = matches.iter().find(|item| item["node_id"] == 1).unwrap();
    assert_eq!(old["applicability"], "historical_superseded");
    assert_eq!(old["is_superseded"], true);
    assert_eq!(old["superseded_by"], json!([]));
    let newer = read(&alternative);
    assert_eq!(ids(&newer["evidence"]), [3]);
    for (rev, expected) in [(&withdrawn, vec![]), (&alternative, vec![3])] {
        let answer = cli_env(
            repo.path(),
            &["evidence-v2"],
            Some(&json!({
                "revision":rev, "query":"Garnet sensor", "now":1797000100
            })),
            &[],
            true,
        );
        assert_eq!(ids(&answer), expected);
        assert_eq!(answer["forks"], json!([]));
        assert!(!answer["matched_original_ids"]
            .as_array()
            .unwrap()
            .contains(&json!(2)));
        for path in answer["revision_paths"].as_array().unwrap() {
            for step in path["steps"].as_array().unwrap() {
                assert_ne!(step["to_revision"], 2);
            }
        }
    }
}

#[test]
fn withdrawal_closes_export_graph_and_honors_count_redaction() {
    let repo = TempRepo::new("withdrawal-exports");
    let node = |id: u32, source: u32, edges: Value| {
        json!({
            "id":id, "source":source, "time":source, "payload":format!("Station reading {id}"),
            "classification":full_14d(1,11,0),
            "context":{"labels":[source],"provenance":format!("station-{id}"),"edges":edges}
        })
    };
    let before = capture_at(
        repo.path(),
        json!({
            "branch":"readings",
            "sources":{"1":"retired-sensor","2":"live-sensor"},
            "times":{"1":"2024-01-01T00:00:00Z","2":"2024-02-01T00:00:00Z"},
            "labels":{"1":"topic:retired","2":"observation"},
            "nodes":[node(1,1,json!([])),node(2,2,json!([])),
                node(3,2,json!([{"kind":"derived_from","target":1},{"kind":"derived_from","target":2}]))]
        }),
        1_797_000_000,
    );
    let after = capture_at(
        repo.path(),
        json!({
            "branch":"withdraw",
            "bitemporal":{"1":{"status":{"state":"withdrawn","withdrawn_at":1797000200,"reason":"retired"}}}
        }),
        1_797_000_200,
    );
    let refs = git_ok(repo.path(), &["show-ref"]);
    for (rev, partial) in [(&after, true), (&before, false)] {
        let json = cli_env(repo.path(), &["export", rev, "json"], None, &[], true);
        let exchange = cli_env(
            repo.path(),
            &["exchange-export"],
            Some(&json!({"revision":rev,"redact_omitted_counts":true})),
            &[],
            true,
        );
        for view in [&json["export"], &exchange] {
            let nodes = view["nodes"].as_array().unwrap();
            let ids: Vec<_> = nodes.iter().map(|n| n["id"].as_u64().unwrap()).collect();
            assert_eq!(ids, if partial { vec![2, 3] } else { vec![1, 2, 3] });
            let edges = nodes.last().unwrap()["edges"].as_array().unwrap();
            assert!(edges
                .iter()
                .all(|e| ids.contains(&e["target"].as_u64().unwrap())));
            assert_eq!(edges.len(), if partial { 1 } else { 2 });
            for name in ["sources", "times", "labels"] {
                assert_eq!(view[name].get("1").is_none(), partial, "{name}");
                assert!(view[name].get("2").is_some(), "{name}");
            }
        }
        assert_eq!(json["filtered"], partial);
        let redacted = cli_env(
            repo.path(),
            &["export", rev, "json", "--redact-counts"],
            None,
            &[],
            true,
        );
        assert_eq!(
            redacted["export"]["excluded_by_sensitivity"].is_null(),
            partial
        );
        assert_eq!(
            redacted["export"]["excluded_by_sensitivity_redacted"],
            partial
        );
        assert_eq!(redacted["export"]["nodes"], json["export"]["nodes"]);
        assert_eq!(exchange["is_lossless_backup"], !partial);
        let omitted = &exchange["missing_or_withheld"];
        assert_eq!(omitted["any_withheld"], partial);
        assert_eq!(omitted["counts_redacted"], partial);
        assert_eq!(omitted["withheld_node_count"].is_null(), partial);
    }
    assert_eq!(git_ok(repo.path(), &["show-ref"]), refs);
}
