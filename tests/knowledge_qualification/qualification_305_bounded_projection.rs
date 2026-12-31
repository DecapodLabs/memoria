//! Qualification tests for `DecapodLabs/memoria#305`:
//! Deterministic, bounded, read-only knowledge projections for independent agent context reuse.

use memoria::{
    bitemporal::{BitemporalRecord, GuidanceStatus},
    lifecycle_preview::{
        apply_version_fenced_derivation, DerivationSourcePin, FencedDerivationRequest,
        StaleDerivationDisposition,
    },
    retrieval::record_digest,
    schema::explicit_form_from_logical_map,
    store::{capture_local, with_repo_root, Capture, Context, Edge, Input, Snapshot},
    views::{
        build_scoped_context_pack, ProjectionSelectionSpec, ScopedContextPackRequest,
        PROJECTION_SELECTION_SCHEMA_VERSION,
    },
    VERSION,
};
use serde_json::{json, Value};
use std::{
    collections::{BTreeMap as Map, BTreeSet as Set},
    fs,
    io::Write,
    path::{Path, PathBuf},
    process::{Command, Stdio},
    sync::atomic::{AtomicU64, Ordering},
};

static COUNTER_305: AtomicU64 = AtomicU64::new(1);

fn run_git(repo: &Path, args: &[&str]) -> String {
    let out = Command::new("git")
        .args(args)
        .current_dir(repo)
        .output()
        .expect("run git");
    assert!(
        out.status.success(),
        "git {args:?} failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8_lossy(&out.stdout).trim().to_string()
}

fn init_305_repo(tag: &str, store_id: &str) -> (PathBuf, String) {
    let n = COUNTER_305.fetch_add(1, Ordering::Relaxed);
    let repo =
        std::env::temp_dir().join(format!("memoria-qual-305-{tag}-{}-{n}", std::process::id()));
    let _ = fs::remove_dir_all(&repo);
    fs::create_dir_all(&repo).unwrap();
    run_git(&repo, &["init", "-q", "-b", "main"]);
    run_git(&repo, &["config", "user.name", "Memoria Test"]);
    run_git(&repo, &["config", "user.email", "test@memoria.local"]);
    run_git(&repo, &["config", "memoria.storeId", store_id]);
    fs::create_dir_all(repo.join("note-data")).unwrap();
    fs::write(
        repo.join("note-data/graph"),
        serde_json::to_vec_pretty(&memoria::store::Graph::default()).unwrap(),
    )
    .unwrap();
    run_git(&repo, &["add", "."]);
    run_git(&repo, &["commit", "-q", "-m", "init store"]);
    let head = run_git(&repo, &["rev-parse", "HEAD"]);
    (repo, head)
}

fn capture_to_main(repo: &Path, cap: Capture) -> String {
    let out = with_repo_root(repo, || capture_local(cap)).unwrap();
    let commit = out["commit"].as_str().unwrap().to_string();
    let branch = out["branch"].as_str().unwrap().to_string();
    run_git(repo, &["update-ref", "refs/heads/main", &commit]);
    let _ = run_git(repo, &["checkout", "-qf", "main"]);
    let _ = Command::new("git")
        .args(["branch", "-D", &branch])
        .current_dir(repo)
        .output();
    commit
}

fn run_memoria_cli(repo: &Path, args: &[&str], stdin_json: Option<&str>) -> Value {
    let bin = env!("CARGO_BIN_EXE_memoria");
    let mut cmd = Command::new(bin);
    cmd.args(args)
        .current_dir(repo)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    let mut child = cmd.spawn().expect("spawn memoria cli");
    if let Some(body) = stdin_json {
        child
            .stdin
            .as_mut()
            .unwrap()
            .write_all(body.as_bytes())
            .unwrap();
    }
    let out = child.wait_with_output().unwrap();
    assert!(
        out.status.success(),
        "memoria {args:?} failed:\nstdout={}\nstderr={}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    serde_json::from_slice(&out.stdout).expect("parse memoria json output")
}

fn call_mcp_tool(repo: &Path, tool_name: &str, tool_args: Value) -> Value {
    let bin = env!("CARGO_BIN_EXE_memoria");
    let init = json!({"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2024-11-05","capabilities":{},"clientInfo":{"name":"qual-305","version":"1.0"}}});
    let call = json!({"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":tool_name,"arguments":tool_args}});
    let payload = format!("{init}\n{call}\n");
    let mut child = Command::new(bin)
        .args(["mcp", "serve"])
        .current_dir(repo)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn memoria mcp");
    child
        .stdin
        .as_mut()
        .unwrap()
        .write_all(payload.as_bytes())
        .unwrap();
    let out = child.wait_with_output().unwrap();
    assert!(
        out.status.success(),
        "memoria mcp failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let stdout = String::from_utf8_lossy(&out.stdout);
    let resp_line = stdout
        .lines()
        .filter(|l| !l.trim().is_empty())
        .last()
        .expect("mcp response line");
    let rpc: Value = serde_json::from_str(resp_line).expect("parse rpc json");
    assert_eq!(rpc["result"]["isError"], false, "mcp error: {rpc}");
    let text = rpc["result"]["content"][0]["text"]
        .as_str()
        .unwrap_or_else(|| panic!("mcp tool text payload missing in rpc={rpc}"));
    serde_json::from_str(text).expect("parse tool json")
}

fn make_node(
    id: u32,
    payload: &str,
    source: u32,
    time: u32,
    labels: &[u32],
    edges: Vec<Edge>,
    overrides: &[(&str, u8)],
) -> Input {
    let mut logical = Map::from([
        ("importance".into(), 2u8),
        ("priority".into(), 1u8),
        ("source_value".into(), 2u8),
        ("confidence".into(), 2u8),
        ("durability".into(), 2u8),
        ("sensitivity".into(), 1u8),
        ("node_kind".into(), 0u8),
        ("source_kind".into(), 0u8),
        ("knowledge_kind".into(), 0u8),
        ("temporal_kind".into(), 2u8),
        ("derivation_kind".into(), 0u8),
        ("maintenance_state".into(), 0u8),
        ("relation_weight".into(), 1u8),
        ("relation_depth".into(), 0u8),
    ]);
    for &(k, v) in overrides {
        logical.insert(k.into(), v);
    }
    let classification = explicit_form_from_logical_map(&logical).unwrap();
    Input {
        id,
        payload: payload.into(),
        source,
        time,
        metadata: Map::new(),
        classification: Some(classification),
        context: Context {
            provenance: format!("prov://node-{id}"),
            labels: labels.iter().copied().collect::<Set<_>>(),
            edges,
        },
        replaces: false,
    }
}

#[test]
fn qualification_305_deterministic_content_digest_vs_provenance_receipt_and_selection_spec() {
    let (repo, r0) = init_305_repo("digest-spec", "store-305-digest");

    let r1 = capture_to_main(
        &repo,
        Capture {
            version: VERSION,
            base: r0,
            branch: "seed-305".into(),
            sources: Map::from([(1, "owner://profile".into()), (2, "architect://adr".into())]),
            times: Map::from([(1, "1700001000".into()), (2, "1700001100".into())]),
            labels: Map::from([
                (1, "project:alpha".into()),
                (2, "preference".into()),
                (3, "decision".into()),
                (4, "question".into()),
            ]),
            rename_labels: Map::new(),
            attention: Map::new(),
            attachments: Map::new(),
            bitemporal: Map::from([(
                4,
                BitemporalRecord {
                    status: GuidanceStatus::Withdrawn {
                        withdrawn_at: Some(1_700_001_200),
                        reason: Some("retracted".into()),
                        withdrawn_by: Some("owner".into()),
                    },
                    ..Default::default()
                },
            )]),
            auxiliary: Map::new(),
            nodes: vec![
                make_node(
                    1,
                    "Owner preference: prefer deterministic offline verification",
                    1,
                    1,
                    &[1, 2],
                    vec![],
                    &[("sensitivity", 1), ("node_kind", 2)],
                ),
                make_node(
                    2,
                    "Architecture decision: keep canonical state in Git snapshots",
                    2,
                    1,
                    &[1, 3],
                    vec![],
                    &[("sensitivity", 1), ("node_kind", 1)],
                ),
                make_node(
                    3,
                    "Restricted confidential secret key rotation schedule",
                    2,
                    2,
                    &[1, 3],
                    vec![],
                    &[("sensitivity", 3)],
                ),
                make_node(
                    4,
                    "Withdrawn draft note about legacy queue",
                    2,
                    2,
                    &[1, 4],
                    vec![],
                    &[("sensitivity", 1)],
                ),
            ],
            archive_now: None,
            archive_age_secs: None,
            auto_fetch: Some(false),
            auto_merge: Some(false),
            auto_push: Some(false),
            remote: None,
        },
    );

    let spec = ProjectionSelectionSpec {
        schema_version: PROJECTION_SELECTION_SCHEMA_VERSION.into(),
        purpose: Some("fresh_agent_onboarding".into()),
        preferences: vec![1],
        decisions: vec![2],
        ..Default::default()
    };

    let req_r1 = ScopedContextPackRequest {
        revision: r1.clone(),
        accepted_tip: Some(r1.clone()),
        project: Some("alpha".into()),
        max_sensitivity: Some(1),
        redact_omitted_counts: true,
        selection_spec: Some(spec.clone()),
        authorization_epoch: Some("epoch-1".into()),
        ..Default::default()
    };

    // Two independent clients on the same snapshot produce bit-identical content_digest,
    // selection_digest, and provenance_receipt.cache_key.
    let p1 = with_repo_root(&repo, || build_scoped_context_pack(&req_r1)).unwrap();
    let p2 = with_repo_root(&repo, || build_scoped_context_pack(&req_r1)).unwrap();
    assert_eq!(p1["content_digest"], p2["content_digest"]);
    assert_eq!(p1["selection_digest"], p2["selection_digest"]);
    assert_eq!(
        p1["provenance_receipt"]["cache_key"],
        p2["provenance_receipt"]["cache_key"]
    );
    assert_eq!(p1["projection_status"], "complete");
    assert_eq!(p1["read_only"], true);
    assert_eq!(p1["durable_writes"], 0);
    assert_eq!(p1["authority_to_act"], false);
    assert_eq!(p1["provenance_receipt"]["global_shared_prefix"], false);

    // Unrelated commit advances revision R1 -> R2 without touching nodes 1 or 2:
    // `content_digest` stays BIT-IDENTICAL, while `provenance_receipt` (revision + cache_key)
    // changes so renewed authorization & current-state verification cannot be bypassed!
    let r2 = capture_to_main(
        &repo,
        Capture {
            version: VERSION,
            base: r1.clone(),
            branch: "unrelated-beta".into(),
            sources: Map::new(),
            times: Map::new(),
            labels: Map::from([(5, "project:beta".into())]),
            rename_labels: Map::new(),
            attention: Map::new(),
            attachments: Map::new(),
            bitemporal: Map::new(),
            auxiliary: Map::new(),
            nodes: vec![make_node(
                5,
                "Unrelated project beta note",
                1,
                2,
                &[5],
                vec![],
                &[("sensitivity", 1)],
            )],
            archive_now: None,
            archive_age_secs: None,
            auto_fetch: Some(false),
            auto_merge: Some(false),
            auto_push: Some(false),
            remote: None,
        },
    );

    let req_r2 = ScopedContextPackRequest {
        revision: r2.clone(),
        accepted_tip: Some(r2.clone()),
        ..req_r1.clone()
    };
    let p_r2 = with_repo_root(&repo, || build_scoped_context_pack(&req_r2)).unwrap();
    assert_eq!(
        p_r2["content_digest"], p1["content_digest"],
        "unrelated edit must preserve canonical content_digest"
    );
    assert_ne!(
        p_r2["provenance_receipt"]["revision"],
        p1["provenance_receipt"]["revision"]
    );
    assert_ne!(
        p_r2["provenance_receipt"]["cache_key"],
        p1["provenance_receipt"]["cache_key"]
    );

    // Changing authorization_epoch invalidates cache_key while keeping content_digest identical.
    let req_epoch2 = ScopedContextPackRequest {
        authorization_epoch: Some("epoch-2".into()),
        ..req_r2.clone()
    };
    let p_epoch2 = with_repo_root(&repo, || build_scoped_context_pack(&req_epoch2)).unwrap();
    assert_eq!(p_epoch2["content_digest"], p_r2["content_digest"]);
    assert_ne!(
        p_epoch2["provenance_receipt"]["cache_key"],
        p_r2["provenance_receipt"]["cache_key"]
    );

    // Malformed selection_spec fails closed!
    let bad_spec_req = ScopedContextPackRequest {
        selection_spec: Some(ProjectionSelectionSpec {
            schema_version: "memoria.projection_selection.v999".into(),
            ..Default::default()
        }),
        ..req_r2.clone()
    };
    let err = with_repo_root(&repo, || build_scoped_context_pack(&bad_spec_req)).unwrap_err();
    assert!(err.contains("MALFORMED_SELECTION_SPEC"));

    // Conflicting selection categories surface explicitly without silently choosing a winner,
    // AND denied vs absent IDs under scope constraints both report "unavailable" without leaking
    // denied existence or counts!
    let conflict_and_scope_req = ScopedContextPackRequest {
        selection_spec: Some(ProjectionSelectionSpec {
            schema_version: PROJECTION_SELECTION_SCHEMA_VERSION.into(),
            purpose: Some("conflict-and-omission-test".into()),
            preferences: vec![1],
            decisions: vec![1, 3, 999],
            unresolved_questions: vec![4],
            ..Default::default()
        }),
        ..req_r2.clone()
    };
    let p_conf =
        with_repo_root(&repo, || build_scoped_context_pack(&conflict_and_scope_req)).unwrap();
    assert_eq!(p_conf["projection_status"], "partial");
    assert_eq!(p_conf["selection_conflicts"].as_array().unwrap().len(), 1);
    assert_eq!(p_conf["selection_conflicts"][0]["node_id"], 1);
    assert_eq!(p_conf["denied_or_redacted_count"], Value::Null);
    let omitted = p_conf["omitted_records"].as_array().unwrap();
    let reason_for = |nid: u64| {
        omitted
            .iter()
            .find(|o| o["node_id"] == nid)
            .and_then(|o| o["reason"].as_str())
    };
    assert_eq!(reason_for(3), Some("unavailable"));
    assert_eq!(reason_for(999), Some("unavailable"));

    // Without scope constraints, absent (999) and withdrawn (4) are explicitly distinguished!
    let unscoped_req = ScopedContextPackRequest {
        max_sensitivity: None,
        redact_omitted_counts: false,
        ..conflict_and_scope_req
    };
    let p_unscoped = with_repo_root(&repo, || build_scoped_context_pack(&unscoped_req)).unwrap();
    let u_omitted = p_unscoped["omitted_records"].as_array().unwrap();
    let u_reason_for = |nid: u64| {
        u_omitted
            .iter()
            .find(|o| o["node_id"] == nid)
            .and_then(|o| o["reason"].as_str())
    };
    assert_eq!(u_reason_for(999), Some("absent"));
    assert_eq!(u_reason_for(4), Some("withdrawn"));

    assert_eq!(run_git(&repo, &["rev-parse", "HEAD"]), r2);
    fs::remove_dir_all(repo).unwrap();
}

#[test]
fn qualification_305_one_item_budget_preserves_r2_correction_and_fresh_recovery_context() {
    let (repo, r0) = init_305_repo("limit-one-recovery", "store-305-limit1");

    // R1: verbose premise with high raw query token match + held worker's note.
    let r1 = capture_to_main(
        &repo,
        Capture {
            version: VERSION,
            base: r0,
            branch: "r1-premise".into(),
            sources: Map::from([
                (1, "worker-orig://run-1".into()),
                (2, "worker-held-1".into()),
            ]),
            times: Map::from([(1, "1700001000".into()), (2, "1700001050".into())]),
            labels: Map::from([(1, "project:ops".into()), (2, "guidance".into())]),
            rename_labels: Map::new(),
            attention: Map::new(),
            attachments: Map::new(),
            bitemporal: Map::new(),
            auxiliary: Map::new(),
            nodes: vec![
                make_node(
                    1,
                    "Deployment checklist: run migration script alpha-v1 before canary rollout",
                    1,
                    1,
                    &[1, 2],
                    vec![],
                    &[("sensitivity", 1), ("confidence", 2)],
                ),
                make_node(
                    2,
                    "Held worker rationale: paused canary due to elevated p99 latency on shard 3",
                    2,
                    2,
                    &[1, 2],
                    vec![],
                    &[("sensitivity", 1), ("confidence", 2)],
                ),
            ],
            archive_now: None,
            archive_age_secs: None,
            auto_fetch: Some(false),
            auto_merge: Some(false),
            auto_push: Some(false),
            remote: None,
        },
    );

    // R2: concise correction superseding node 1 without repeating all query tokens!
    let r2 = capture_to_main(
        &repo,
        Capture {
            version: VERSION,
            base: r1.clone(),
            branch: "r2-correction".into(),
            sources: Map::from([(3, "release-lead://verified".into())]),
            times: Map::from([(3, "1700002000".into())]),
            labels: Map::from([(3, "correction".into())]),
            rename_labels: Map::new(),
            attention: Map::new(),
            attachments: Map::new(),
            bitemporal: Map::new(),
            auxiliary: Map::new(),
            nodes: vec![make_node(
                3,
                "Use beta-v2 schema step instead",
                3,
                3,
                &[1, 3],
                vec![Edge {
                    kind: "supersedes".into(),
                    target: 1,
                    reason: Some("alpha-v1_deprecated".into()),
                    asserted_by: Some("release-lead".into()),
                    evidence_ref: None,
                    source_revision: Some(r1.clone()),
                }],
                &[("sensitivity", 1), ("confidence", 2)],
            )],
            archive_now: None,
            archive_age_secs: None,
            auto_fetch: Some(false),
            auto_merge: Some(false),
            auto_push: Some(false),
            remote: None,
        },
    );

    // Independent recipient with no acknowledged base and `max_items: 1`:
    // Even though raw query tokens match R1 (node 1) directly, R2 (node 3) MUST be selected
    // with its own exact attribution (`release-lead://verified`, r2, record_sha256)!
    let one_item_req = ScopedContextPackRequest {
        revision: r2.clone(),
        accepted_tip: Some(r2.clone()),
        project: Some("ops".into()),
        query: Some("deployment checklist migration script alpha-v1 canary rollout".into()),
        max_items: 1,
        max_bytes: 4096,
        max_sensitivity: Some(1),
        ..Default::default()
    };
    let p_one = with_repo_root(&repo, || build_scoped_context_pack(&one_item_req)).unwrap();
    assert_eq!(p_one["budget"]["delivered_items"], 1);
    assert_eq!(p_one["current_answer"]["node_id"], 3);
    assert_eq!(
        p_one["current_answer"]["citation"]["source"],
        "release-lead://verified"
    );
    assert_eq!(p_one["current_answer"]["citation"]["revision"], r2);
    assert_eq!(p_one["projection_status"], "partial");

    // Fresh recovery context for newly authorized recipient after worker-held-1 is held/replaced:
    // Displaced worker context is excluded from `current_answer` and `stable_facts`, while
    // historical rationale is retained ONLY in `historical_rationale` when authorized & requested.
    let recovery_req = ScopedContextPackRequest {
        revision: r2.clone(),
        accepted_tip: Some(r2.clone()),
        project: Some("ops".into()),
        max_sensitivity: Some(1),
        displaced_sources: vec!["worker-held-1".into()],
        include_historical_rationale: true,
        authorization_epoch: Some("recovery-epoch-2".into()),
        ..Default::default()
    };
    let p_rec = with_repo_root(&repo, || build_scoped_context_pack(&recovery_req)).unwrap();
    let stable_ids: Vec<u32> = p_rec["stable_facts"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|v| v["node_id"].as_u64().map(|n| n as u32))
        .collect();
    assert!(
        !stable_ids.contains(&2),
        "displaced worker node 2 must not appear in current stable_facts"
    );
    assert_ne!(p_rec["current_answer"]["node_id"], 2);
    let hist = p_rec["historical_rationale"].as_array().unwrap();
    assert_eq!(hist.len(), 1);
    assert_eq!(hist[0]["node_id"], 2);
    assert_eq!(hist[0]["historical_rationale_only"], true);
    assert_eq!(hist[0]["current_guidance"], false);
    assert_eq!(p_rec["authority_to_act"], false);
    assert_eq!(p_rec["read_only"], true);
    assert_eq!(p_rec["durable_writes"], 0);

    // Revoked recipient cannot disclose prior context!
    let revoked_req = ScopedContextPackRequest {
        host_authority_revoked: true,
        ..recovery_req
    };
    let p_rev = with_repo_root(&repo, || build_scoped_context_pack(&revoked_req)).unwrap();
    assert_eq!(p_rev["status"], "denied_revoked");
    assert_eq!(p_rev["access_denied"], true);
    assert!(p_rev["stable_facts"].as_array().unwrap().is_empty());

    assert_eq!(run_git(&repo, &["rev-parse", "HEAD"]), r2);
    fs::remove_dir_all(repo).unwrap();
}

#[test]
fn qualification_305_four_duration_bounded_budget_54s_derivative_and_3way_parity() {
    let (repo, r0) = init_305_repo("four-dur-parity", "store-305-4dur");

    // Two verbose 45s source observations (padded within fixed-width record limit so each
    // serialized item is strictly larger than the compact 54s synthesized derivative).
    let pad = " ".to_owned() + &"context-log-entry-details ".repeat(5);
    let r1 = capture_to_main(
        &repo,
        Capture {
            version: VERSION,
            base: r0,
            branch: "two-45s-sources".into(),
            sources: Map::from([
                (1, "writer-a://run-1".into()),
                (2, "writer-b://run-2".into()),
            ]),
            times: Map::from([(1, "1700001000".into()), (2, "1700001010".into())]),
            labels: Map::from([(1, "observation".into()), (2, "cache-tuning".into())]),
            rename_labels: Map::new(),
            attention: Map::new(),
            attachments: Map::new(),
            bitemporal: Map::new(),
            auxiliary: Map::new(),
            nodes: vec![
                make_node(
                    1,
                    &format!(
                        "Redis pipeline timeout resolved when pool idle_timeout set to 45s.{pad}"
                    ),
                    1,
                    1,
                    &[1, 2],
                    vec![],
                    &[("sensitivity", 1)],
                ),
                make_node(
                    2,
                    &format!(
                        "Redis pipeline timeout resolved when pool idle_timeout set to 45s.{pad}"
                    ),
                    2,
                    2,
                    &[1, 2],
                    vec![],
                    &[("sensitivity", 1)],
                ),
            ],
            archive_now: None,
            archive_age_secs: None,
            auto_fetch: Some(false),
            auto_merge: Some(false),
            auto_push: Some(false),
            remote: None,
        },
    );

    let (sha1, sha2) = with_repo_root(&repo, || {
        let s = Snapshot::load(&r1)?;
        Ok::<_, String>((record_digest(&s, 1)?, record_digest(&s, 2)?))
    })
    .unwrap();

    // Create compact 54s synthesized derivative on a pending branch (NOT yet on accepted main!).
    let deriv = with_repo_root(&repo, || {
        apply_version_fenced_derivation(&FencedDerivationRequest {
            authorized: true,
            expected_base: r1.clone(),
            branch: "pending-54s".into(),
            expected_store_id: Some("store-305-4dur".into()),
            sources: vec![
                DerivationSourcePin {
                    node_id: 1,
                    expected_revision: r1.clone(),
                    expected_record_sha256: sha1.clone(),
                    span: Some("lines:1-1".into()),
                    provenance: Some("writer-a://run-1".into()),
                },
                DerivationSourcePin {
                    node_id: 2,
                    expected_revision: r1.clone(),
                    expected_record_sha256: sha2.clone(),
                    span: Some("lines:1-1".into()),
                    provenance: Some("writer-b://run-2".into()),
                },
            ],
            derived_text: "Use 54s idle_timeout for Redis pipeline pool".into(),
            derivation_method: "cluster-synthesizer".into(),
            derivation_version: "1.0.0".into(),
            audience: Some("internal".into()),
            completeness: Some("complete".into()),
            assumptions: vec!["synthesized summary".into()],
            topic_label: Some("cache-tuning".into()),
            sensitivity: 1,
            stale_disposition: StaleDerivationDisposition::Reject,
            allow_unrelated_base_rebase: true,
            now_unix: Some(1_700_002_000),
            simulate_interrupted_before_publish: false,
        })
    })
    .unwrap();
    let pending_rev = deriv["commit"].as_str().unwrap().to_owned();
    let deriv_id = deriv["derived_node_id"].as_u64().unwrap() as u32;

    // 1. Ordinary accepted-tip recall MUST reject/exclude the pending commit!
    let pending_err = with_repo_root(&repo, || {
        build_scoped_context_pack(&ScopedContextPackRequest {
            revision: pending_rev.clone(),
            accepted_tip: Some(r1.clone()),
            ..Default::default()
        })
    })
    .unwrap_err();
    assert!(pending_err.contains("PENDING_OR_UNACCEPTED_REVISION"));

    // Explicit read of pending commit without accepted_tip succeeds and sets accepted_ancestry_verified=false.
    let pending_read = with_repo_root(&repo, || {
        build_scoped_context_pack(&ScopedContextPackRequest {
            revision: pending_rev.clone(),
            accepted_tip: None,
            ..Default::default()
        })
    })
    .unwrap();
    assert_eq!(pending_read["accepted_ancestry_verified"], false);

    // 2. Promote the 54s derivative onto main for bounded budget testing.
    run_git(&repo, &["update-ref", "refs/heads/main", &pending_rev]);
    run_git(&repo, &["checkout", "-qf", "main"]);
    let accepted = run_git(&repo, &["rev-parse", "HEAD"]);
    assert_eq!(accepted, pending_rev);

    // Full budget: measure exact serialized sizes of the 54s derivative vs the two 45s sources.
    let full_req = ScopedContextPackRequest {
        revision: accepted.clone(),
        accepted_tip: Some(accepted.clone()),
        query: Some("Redis pipeline idle_timeout".into()),
        max_bytes: 16_384,
        max_items: 10,
        max_sensitivity: Some(1),
        ..Default::default()
    };
    let full_pack = with_repo_root(&repo, || build_scoped_context_pack(&full_req)).unwrap();
    assert_eq!(full_pack["projection_status"], "complete");
    let sel = full_pack["selected_records"].as_array().unwrap();
    let deriv_bytes = sel.iter().find(|s| s["node_id"] == deriv_id).unwrap()["serialized_bytes"]
        .as_u64()
        .unwrap() as usize;
    let src1_bytes = sel.iter().find(|s| s["node_id"] == 1).unwrap()["serialized_bytes"]
        .as_u64()
        .unwrap() as usize;
    assert!(
        deriv_bytes < src1_bytes,
        "compact 54s derivative ({deriv_bytes}B) must be smaller than verbose 45s source ({src1_bytes}B)"
    );

    // 3. Budget where 54s derivative fits while its two 45s sources do NOT!
    let tight_budget = deriv_bytes + 32;
    assert!(tight_budget < src1_bytes);
    let tight_req = ScopedContextPackRequest {
        max_bytes: tight_budget,
        ..full_req.clone()
    };
    let emb_tight = with_repo_root(&repo, || build_scoped_context_pack(&tight_req)).unwrap();
    assert_eq!(emb_tight["budget"]["delivered_items"], 1);
    assert!(emb_tight["budget"]["delivered_bytes"].as_u64().unwrap() as usize <= tight_budget);
    assert_eq!(emb_tight["selected_records"][0]["node_id"], deriv_id);
    assert_eq!(emb_tight["projection_status"], "partial");
    assert_eq!(emb_tight["insufficient_evidence"], true);
    let sc = emb_tight["synthesis_coverage"].as_array().unwrap();
    assert_eq!(sc.len(), 1);
    assert_eq!(sc[0]["derived_node_id"], deriv_id);
    assert_eq!(sc[0]["is_synthesized"], true);
    assert_eq!(sc[0]["all_sources_visible"], false);
    assert_eq!(sc[0]["sources_verified_to_agree"], false);
    assert_eq!(
        sc[0]["coverage_status"],
        "partial_synthesis_sources_omitted"
    );
    assert_eq!(sc[0]["source_node_ids_omitted_by_budget"], json!([1, 2]));
    assert!(sc[0]["expansion_hint"].is_object());

    // Verify 3-way Embedded / CLI / MCP parity on the exact tight-budget projection!
    let req_json_str = serde_json::to_string(&tight_req).unwrap();
    let cli_tight = run_memoria_cli(&repo, &["context-pack"], Some(&req_json_str));
    let mcp_payload = call_mcp_tool(
        &repo,
        "memoria_context_pack",
        serde_json::to_value(&tight_req).unwrap(),
    );
    assert_eq!(emb_tight["content_digest"], cli_tight["content_digest"]);
    assert_eq!(emb_tight["content_digest"], mcp_payload["content_digest"]);
    assert_eq!(emb_tight["selection_digest"], cli_tight["selection_digest"]);
    assert_eq!(
        emb_tight["selection_digest"],
        mcp_payload["selection_digest"]
    );
    assert_eq!(
        emb_tight["projection_status"],
        cli_tight["projection_status"]
    );
    assert_eq!(
        emb_tight["projection_status"],
        mcp_payload["projection_status"]
    );

    // 4. One byte below the smallest complete answer -> empty, 0 delivered bytes, honest status!
    let under_req = ScopedContextPackRequest {
        max_bytes: deriv_bytes - 1,
        ..full_req.clone()
    };
    let emb_under = with_repo_root(&repo, || build_scoped_context_pack(&under_req)).unwrap();
    assert_eq!(emb_under["budget"]["delivered_items"], 0);
    assert_eq!(emb_under["budget"]["delivered_bytes"], 0);
    assert_eq!(emb_under["projection_status"], "empty");
    assert_eq!(emb_under["insufficient_evidence"], true);

    // 5. Stale cursor / grant change between pages MUST fail closed!
    let page1_req = ScopedContextPackRequest {
        max_items: 1,
        max_bytes: 16_384,
        ..full_req.clone()
    };
    let page1 = with_repo_root(&repo, || build_scoped_context_pack(&page1_req)).unwrap();
    let cursor = page1["next_cursor"].as_str().unwrap().to_owned();

    let stale_grant_req = ScopedContextPackRequest {
        cursor: Some(cursor.clone()),
        max_sensitivity: Some(0),
        ..page1_req.clone()
    };
    let cursor_err =
        with_repo_root(&repo, || build_scoped_context_pack(&stale_grant_req)).unwrap_err();
    assert!(
        cursor_err.contains("STALE_OR_MISMATCHED_CURSOR"),
        "expected cursor mismatch on grant change, got: {cursor_err}"
    );

    let stale_rev_req = ScopedContextPackRequest {
        revision: r1.clone(),
        accepted_tip: Some(r1.clone()),
        cursor: Some(cursor),
        ..page1_req
    };
    let rev_err = with_repo_root(&repo, || build_scoped_context_pack(&stale_rev_req)).unwrap_err();
    assert!(
        rev_err.contains("STALE_OR_MISMATCHED_CURSOR"),
        "expected cursor revision mismatch, got: {rev_err}"
    );

    assert_eq!(run_git(&repo, &["rev-parse", "HEAD"]), accepted);
    fs::remove_dir_all(repo).unwrap();
}
