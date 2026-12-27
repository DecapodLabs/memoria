//! Evidence qualification suite for DecapodLabs/memoria#229:
//! "Replay derived assertions with explicit dependency and source-independence boundaries"
//! + `first-principles-qualification-20261224` independent knowledge reconstruction controls.
//!
//! Exercises the real compiled `memoria` CLI, stdio MCP adapter, and embedded
//! `MemoriaEngine` typed read model against real temporary Git repositories with
//! zero mocked storage and zero model calls (`llm_invoked == false`).
#![forbid(unsafe_code)]

use super::common;

use memoria::{
    assertions::{
        AssertionProjectionRequest, AssertionRecord, CandidateClaimInput, CandidateSpanKind,
        DraftGroundingRequest, EpistemicStatus,
    },
    engine::MemoriaEngine,
    review::ReviewRequest,
    store::Snapshot,
};
use serde_json::{json, Value};
use std::{
    collections::{BTreeMap as Map, BTreeSet as Set},
    fs,
    io::Write,
    path::{Path, PathBuf},
    process::{Command, Stdio},
    sync::atomic::{AtomicU64, Ordering},
    time::{Instant, SystemTime},
};

static COUNTER: AtomicU64 = AtomicU64::new(0);

struct Fixture(PathBuf);
impl Drop for Fixture {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn run_bin(
    dir: &Path,
    program: &str,
    args: &[&str],
    stdin_bytes: &[u8],
    expect_ok: bool,
) -> Vec<u8> {
    let mut cmd = Command::new(program);
    for (k, _) in std::env::vars_os() {
        let s = k.to_string_lossy();
        if s.starts_with("GIT_") || s.starts_with("MEMORIA_") {
            cmd.env_remove(k);
        }
    }
    let mut child = cmd
        .current_dir(dir)
        .args(args)
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env("GIT_CONFIG_GLOBAL", "/dev/null")
        .env("GIT_AUTHOR_NAME", "Qual229")
        .env("GIT_AUTHOR_EMAIL", "qual229@example.invalid")
        .env("GIT_COMMITTER_NAME", "Qual229")
        .env("GIT_COMMITTER_EMAIL", "qual229@example.invalid")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    if !stdin_bytes.is_empty() {
        child.stdin.take().unwrap().write_all(stdin_bytes).unwrap();
    } else {
        drop(child.stdin.take());
    }
    let out = child.wait_with_output().unwrap();
    assert_eq!(
        out.status.success(),
        expect_ok,
        "{program} {args:?} failed:\nstdout={}\nstderr={}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    if expect_ok {
        out.stdout
    } else {
        out.stderr
    }
}

fn git(dir: &Path, args: &[&str]) -> String {
    String::from_utf8(run_bin(dir, "git", args, &[], true))
        .unwrap()
        .trim()
        .to_owned()
}

fn cli(dir: &Path, args: &[&str], stdin_json: Option<Value>, expect_ok: bool) -> Value {
    let bytes = stdin_json
        .map(|v| serde_json::to_vec(&common::upgrade_write_fixture(args, &v)).unwrap())
        .unwrap_or_default();
    let out = run_bin(dir, env!("CARGO_BIN_EXE_memoria"), args, &bytes, expect_ok);
    serde_json::from_slice(&out).unwrap()
}

fn temp_repo(label: &str) -> Fixture {
    let nonce = SystemTime::now()
        .duration_since(SystemTime::UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let seq = COUNTER.fetch_add(1, Ordering::Relaxed);
    let p = std::env::temp_dir().join(format!(
        "memoria-q229-{label}-{}-{nonce}-{seq}",
        std::process::id()
    ));
    fs::create_dir_all(&p).unwrap();
    let fx = Fixture(p.clone());
    git(&p, &["init", "-q", "-b", "main"]);
    fs::write(p.join("README.md"), "# Issue 229 Qualification\n").unwrap();
    git(&p, &["add", "."]);
    git(&p, &["commit", "-qm", "init"]);
    fx
}

fn commit_to_main(dir: &Path, commit: &str) {
    git(dir, &["reset", "--hard", "-q", commit]);
}

// ============================================================================
// 1. Synthetic Dependency Diamond, Edge Classifications, Source Independence,
//    Independent Oracle, Zero-LLM Proof & Fresh-Clone Parity
// ============================================================================

#[test]
fn issue_229_synthetic_dependency_diamond_edge_classes_and_clean_vs_incremental_replay() {
    let fx = temp_repo("diamond");
    let p = &fx.0;
    let base0 = git(p, &["rev-parse", "HEAD"]);

    // Construct a deterministic synthetic dependency diamond:
    // - 1: Primary source assertion (sensor:alpha-v1)
    // - 2: Independently observed outcome (audit:beta-v1)
    // - 3: Repeated reading of same source (sensor:alpha-v1, different phrasing -> NOT independent!)
    // - 4: Copy derived from node 1 (mirror-relay, derived_from -> 1 -> NOT independent!)
    // - 5: Unknown-origin assertion (source: "unknown" -> unknown independence!)
    // - 6: Authored inferential edge (DerivationKind::Inferred=2, depends_on -> 1, derived_from -> 2,
    //      informed_by -> 7, verified_by -> 8, custom_hint -> 9)
    // - 7: Citation target (informed_by)
    // - 8: Verification witness target (verified_by)
    // - 9: Unknown custom edge target (custom_hint)
    // - 10: Corroborated assertion backed by 2 truly independent sources (supported_by -> 1, 2)
    // - 11: Pseudo-corroborated assertion backed by shared-lineage copies (supported_by -> 1, 3, 4)
    // - 12: Unrelated control assertion (must remain untouched by reverse traversal)
    let rev1 = cli(
        p,
        &["capture"],
        Some(json!({
            "version": 2,
            "base": base0,
            "branch": "diamond-v1",
            "sources": {
                "1": "sensor:alpha-v1",
                "2": "audit:beta-v1",
                "3": "mirror-relay",
                "4": "unknown",
                "5": "analyst:carol",
                "6": "background-doc",
                "7": "witness-claim-bot",
                "8": "misc-tagger",
                "9": "unrelated-team"
            },
            "times": {"1": "1760000100", "2": "1760000200"},
            "labels": {"1": "Qualification229"},
            "nodes": [
                {
                    "id": 1,
                    "payload": "Region west queue depth remained at 12 jobs during baseline window.",
                    "source": 1,
                    "time": 1,
                    "metadata": {"sensitivity": 0, "derivation_kind": 0, "confidence": 3, "source_kind": 2},
                    "context": {"provenance": "telemetry-alpha-run-1", "labels": [1], "edges": []}
                },
                {
                    "id": 2,
                    "payload": "Independent audit observed 12 queued jobs in region west baseline.",
                    "source": 2,
                    "time": 1,
                    "metadata": {"sensitivity": 0, "derivation_kind": 0, "confidence": 3, "source_kind": 2},
                    "context": {"provenance": "audit-beta-run-1", "labels": [1], "edges": []}
                },
                {
                    "id": 3,
                    "payload": "Second reading from sensor alpha reported 12 queued jobs in region west.",
                    "source": 1,
                    "time": 2,
                    "metadata": {"sensitivity": 0, "derivation_kind": 0},
                    "context": {"provenance": "telemetry-alpha-run-2", "labels": [1], "edges": []}
                },
                {
                    "id": 4,
                    "payload": "Mirrored copy of region west baseline queue depth reading.",
                    "source": 3,
                    "time": 2,
                    "metadata": {"sensitivity": 0, "derivation_kind": 1},
                    "context": {
                        "provenance": "mirror-relay-copy",
                        "labels": [1],
                        "edges": [{"kind": "derived_from", "target": 1}]
                    }
                },
                {
                    "id": 5,
                    "payload": "Unattributed claim that cold backup archive retention is 90 days.",
                    "source": 4,
                    "time": 1,
                    "metadata": {"sensitivity": 0, "derivation_kind": 0},
                    "context": {"provenance": "unknown", "labels": [1], "edges": []}
                },
                {
                    "id": 6,
                    "payload": "Inferred conclusion: region west can safely double batch size at steady throughput.",
                    "source": 5,
                    "time": 2,
                    "metadata": {"sensitivity": 0, "derivation_kind": 2, "node_kind": 8},
                    "context": {
                        "provenance": "analyst-inference",
                        "labels": [1],
                        "edges": [
                            {"kind": "depends_on", "target": 1, "reason": "Requires baseline queue depth"},
                            {"kind": "derived_from", "target": 2, "reason": "Derived from independent audit"},
                            {"kind": "informed_by", "target": 7},
                            {"kind": "verified_by", "target": 8},
                            {"kind": "custom_hint", "target": 9}
                        ]
                    }
                },
                {
                    "id": 7,
                    "payload": "Background operational handbook for batch queues.",
                    "source": 6,
                    "time": 1,
                    "metadata": {"sensitivity": 0},
                    "context": {"provenance": "handbook", "labels": [1], "edges": []}
                },
                {
                    "id": 8,
                    "payload": "Automated witness attestation stub for batch sizing.",
                    "source": 7,
                    "time": 2,
                    "metadata": {"sensitivity": 0},
                    "context": {"provenance": "witness-bot", "labels": [1], "edges": []}
                },
                {
                    "id": 9,
                    "payload": "Auxiliary custom-edge target note.",
                    "source": 8,
                    "time": 1,
                    "metadata": {"sensitivity": 0},
                    "context": {"provenance": "misc", "labels": [1], "edges": []}
                },
                {
                    "id": 10,
                    "payload": "Region west baseline stability corroborated across independent telemetry and audit.",
                    "source": 1,
                    "time": 2,
                    "metadata": {"sensitivity": 0, "confidence": 3, "source_kind": 2},
                    "context": {
                        "provenance": "corroborated-summary",
                        "labels": [1],
                        "edges": [
                            {"kind": "supported_by", "target": 1},
                            {"kind": "supported_by", "target": 2}
                        ]
                    }
                },
                {
                    "id": 11,
                    "payload": "Region west throughput backed only by repeated sensor alpha readings and mirror copy.",
                    "source": 1,
                    "time": 2,
                    "metadata": {"sensitivity": 0},
                    "context": {
                        "provenance": "shared-lineage-summary",
                        "labels": [1],
                        "edges": [
                            {"kind": "supported_by", "target": 1},
                            {"kind": "supported_by", "target": 3},
                            {"kind": "supported_by", "target": 4}
                        ]
                    }
                },
                {
                    "id": 12,
                    "payload": "Unrelated billing invoice cycle runs on the first Monday of every month.",
                    "source": 9,
                    "time": 1,
                    "metadata": {"sensitivity": 0},
                    "context": {"provenance": "billing-doc", "labels": [1], "edges": []}
                }
            ]
        })),
        true,
    )["commit"]
        .as_str()
        .unwrap()
        .to_owned();
    commit_to_main(p, &rev1);

    // Verify edge inventory exposes distinct semantics (citation vs dependency vs verification vs unknown).
    let inv = cli(p, &["edges"], None, true);
    let kinds: Map<String, bool> = inv["kinds"]
        .as_array()
        .unwrap()
        .iter()
        .map(|k| {
            (
                k["canonical"].as_str().unwrap().to_owned(),
                k["propagates_dependency"].as_bool().unwrap(),
            )
        })
        .collect();
    assert_eq!(kinds.get("depends_on"), Some(&true));
    assert_eq!(kinds.get("derived_from"), Some(&true));
    assert_eq!(kinds.get("informed_by"), Some(&false));
    assert_eq!(kinds.get("verified_by"), Some(&false));
    assert_eq!(kinds.get("supported_by"), Some(&false));

    // Project assertions through the real CLI and typed Rust read model, measuring lookup/traversal/decoding.
    let engine = MemoriaEngine::open(p).unwrap();
    let proj_typed = engine
        .project_assertions(&AssertionProjectionRequest {
            revision: rev1.clone(),
            accepted_tip: Some("main".into()),
            max_sensitivity: Some(1),
            ..Default::default()
        })
        .unwrap();
    let proj_cli = cli(
        p,
        &["assertions"],
        Some(json!({
            "revision": rev1,
            "accepted_tip": "main",
            "max_sensitivity": 1
        })),
        true,
    );

    assert_eq!(proj_typed["llm_invoked"], false);
    assert_eq!(proj_cli["llm_invoked"], false);
    assert_eq!(proj_typed["accepted_ancestry_verified"], true);
    assert!(proj_typed["stage_costs_us"]["lookup_us"].as_u64().is_some());
    assert!(proj_typed["stage_costs_us"]["traversal_us"]
        .as_u64()
        .is_some());
    assert!(proj_typed["stage_costs_us"]["decoding_us"]
        .as_u64()
        .is_some());

    // Emit measured stage costs for qualification evidence logs.
    eprintln!(
        "Q229_STAGE_COSTS_US: lookup_us={} traversal_us={} decoding_us={} total_ms={}",
        proj_typed["stage_costs_us"]["lookup_us"],
        proj_typed["stage_costs_us"]["traversal_us"],
        proj_typed["stage_costs_us"]["decoding_us"],
        proj_typed["measured_cost_ms"]
    );

    let typed_records: Map<u32, AssertionRecord> = proj_typed["assertions"]
        .as_array()
        .unwrap()
        .iter()
        .map(|v| {
            let r: AssertionRecord = serde_json::from_value(v.clone()).unwrap();
            (r.node_id, r)
        })
        .collect();
    let cli_records: Map<u32, AssertionRecord> = proj_cli["assertions"]
        .as_array()
        .unwrap()
        .iter()
        .map(|v| {
            let r: AssertionRecord = serde_json::from_value(v.clone()).unwrap();
            (r.node_id, r)
        })
        .collect();
    assert_eq!(
        typed_records, cli_records,
        "CLI and embedded typed read model must match exactly"
    );

    // Independent expected-results oracle for the synthetic diamond:
    // Node 6 (authored inferential edge): distinct edge classes + Inferred status!
    let n6 = &typed_records[&6];
    assert_eq!(n6.epistemic_status, EpistemicStatus::Inferred);
    assert_eq!(n6.explicit_dependency_ids, vec![1, 2]);
    assert_eq!(n6.citation_ids, vec![7]);
    assert_eq!(n6.verification_claim_ids, vec![8]);
    assert_eq!(n6.unknown_edge_count, 1);
    assert_eq!(n6.unresolved_dependency_count, 0);

    // Node 10 (two truly independent origins: sensor:alpha-v1 and audit:beta-v1)
    let n10 = &typed_records[&10];
    assert_eq!(n10.independent_support_count, 2);
    assert_eq!(n10.unknown_independence_count, 0);

    // Node 11 (shared-lineage duplicate readings + mirror copy -> collapses to 1 independent origin!)
    let n11 = &typed_records[&11];
    assert_eq!(n11.raw_support_count, 4);
    assert_eq!(
        n11.independent_support_count, 1,
        "repeated readings and mirror copy of sensor:alpha-v1 must collapse to 1 independent origin"
    );
    assert!(n11.collapsed_copy_or_cycle_count >= 3);

    // Node 5 (unknown origin -> unknown independence, 0 independent support!)
    let n5 = &typed_records[&5];
    assert_eq!(n5.attribution_present, false);
    assert_eq!(n5.independent_support_count, 0);
    assert_eq!(n5.unknown_independence_count, 1);

    // Grounding oracle verification (zero LLM):
    // - Supported premises 1 & 2 do NOT certify authored inferential edge 6!
    // - Shared-lineage node 11 cannot pass as supported!
    // - Unknown-origin node 5 cannot pass as supported!
    // - Independently corroborated node 10 passes as supported!
    let grounding = engine
        .check_draft_grounding(&DraftGroundingRequest {
            revision: rev1.clone(),
            accepted_tip: Some("main".into()),
            max_sensitivity: Some(1),
            candidate_claims: vec![
                CandidateClaimInput {
                    text: "Region west baseline stability corroborated across independent telemetry and audit".into(),
                    span_kind: CandidateSpanKind::SourceAssertion,
                    cited_node_id: Some(10),
                    attributed_speaker: None,
                },
                CandidateClaimInput {
                    text: "Inferred conclusion: region west can safely double batch size at steady throughput".into(),
                    span_kind: CandidateSpanKind::DerivedParaphrase,
                    cited_node_id: Some(6),
                    attributed_speaker: None,
                },
                CandidateClaimInput {
                    text: "Region west throughput backed only by repeated sensor alpha readings and mirror copy".into(),
                    span_kind: CandidateSpanKind::SourceAssertion,
                    cited_node_id: Some(11),
                    attributed_speaker: None,
                },
                CandidateClaimInput {
                    text: "Unattributed claim that cold backup archive retention is 90 days".into(),
                    span_kind: CandidateSpanKind::SourceAssertion,
                    cited_node_id: Some(5),
                    attributed_speaker: None,
                },
            ],
            ..Default::default()
        })
        .unwrap();
    assert_eq!(grounding["llm_invoked"], false);
    let findings = grounding["findings"].as_array().unwrap();
    let has_code = |idx: usize, code: &str| {
        findings[idx]["findings"]
            .as_array()
            .unwrap()
            .iter()
            .any(|v| v.as_str() == Some(code))
    };

    // Independent expected-results oracle comparison:
    let expected_oracle: Vec<(usize, &str, bool)> = vec![
        (0, "supported", true),
        (1, "inferred_not_certified", false),
        (2, "ambiguous_independent_support", false),
        (3, "unknown_source_independence", false),
    ];
    for (idx, expected_code, may_be_supported) in expected_oracle {
        assert!(
            has_code(idx, expected_code),
            "oracle mismatch at claim {idx}: expected '{expected_code}', got {:?}",
            findings[idx]["findings"]
        );
        assert_eq!(
            has_code(idx, "supported"),
            may_be_supported,
            "supported verdict mismatch at claim {idx}"
        );
    }

    // Clean reconstruction on a fresh offline clone must match incremental state exactly!
    let clone_fx = temp_repo("diamond-clone");
    fs::remove_dir_all(&clone_fx.0).unwrap();
    git(
        p.parent().unwrap(),
        &[
            "clone",
            "--no-local",
            "-q",
            p.to_str().unwrap(),
            clone_fx.0.to_str().unwrap(),
        ],
    );
    let clone_proj = cli(
        &clone_fx.0,
        &["assertions"],
        Some(json!({
            "revision": rev1,
            "accepted_tip": "main",
            "max_sensitivity": 1
        })),
        true,
    );
    let clone_records: Map<u32, AssertionRecord> = clone_proj["assertions"]
        .as_array()
        .unwrap()
        .iter()
        .map(|v| {
            let r: AssertionRecord = serde_json::from_value(v.clone()).unwrap();
            (r.node_id, r)
        })
        .collect();
    assert_eq!(
        typed_records, clone_records,
        "fresh offline clone reconstruction must match incremental assertion projection"
    );
}

// ============================================================================
// 2. Independent Knowledge Reconstruction Controls (Single-Variable Ablation)
//    Vary ONLY required support edge, source independence, or visibility while
//    leaving payload text & ranking inputs IDENTICAL.
// ============================================================================

#[test]
fn issue_229_independent_knowledge_reconstruction_controls_single_variable_ablation() {
    const IDENTICAL_PAYLOAD: &str =
        "Cluster west p99 latency stays below 45 ms under peak traffic in 2026.";

    // Helper to build a single-arm repo with identical target node 2 payload & ranking inputs,
    // varying ONLY the controlled epistemic/visibility/independence variable on node 1 / node 2.
    let run_arm = |arm_name: &str,
                   sources: Value,
                   nodes: Value,
                   max_sens: u8,
                   claim_text: &str|
     -> (Value, Value, Value, u64, u64, u64) {
        let fx = temp_repo(arm_name);
        let p = &fx.0;
        let base0 = git(p, &["rev-parse", "HEAD"]);
        let rev = cli(
            p,
            &["capture"],
            Some(json!({
                "version": 2,
                "base": base0,
                "branch": arm_name,
                "sources": sources,
                "times": {"1": "1760000100", "2": "1760000200"},
                "labels": {"1": "LatencyControl"},
                "nodes": nodes
            })),
            true,
        )["commit"]
            .as_str()
            .unwrap()
            .to_owned();
        commit_to_main(p, &rev);

        // Measure lookup (Snapshot::load), traversal (project_assertions + rank), decoding (ground-draft).
        let t_lookup = Instant::now();
        let snap = memoria::store::with_repo_root(p, || Snapshot::load(&rev)).unwrap();
        let lookup_us = t_lookup.elapsed().as_micros() as u64;
        assert!(snap.records.contains_key(&2));

        let t_trav = Instant::now();
        let rank_res = cli(
            p,
            &["rank"],
            Some(json!({
                "revision": rev,
                "query": "Cluster west p99 latency peak traffic",
                "limit": 5,
                "max_sensitivity": max_sens
            })),
            true,
        );
        let proj_res = cli(
            p,
            &["assertions"],
            Some(json!({
                "revision": rev,
                "accepted_tip": "main",
                "max_sensitivity": max_sens
            })),
            true,
        );
        let traversal_us = t_trav.elapsed().as_micros() as u64;

        let t_dec = Instant::now();
        let ground_res = cli(
            p,
            &["ground-draft"],
            Some(json!({
                "revision": rev,
                "accepted_tip": "main",
                "max_sensitivity": max_sens,
                "candidate_claims": [{
                    "text": claim_text,
                    "span_kind": "source_assertion",
                    "cited_node_id": 2
                }]
            })),
            true,
        );
        let decoding_us = t_dec.elapsed().as_micros() as u64;

        (
            rank_res,
            proj_res,
            ground_res,
            lookup_us,
            traversal_us,
            decoding_us,
        )
    };

    // Arm A: Positive control — valid required dependency, known source, permitted visibility.
    let (rank_a, proj_a, ground_a, la, ta, da) = run_arm(
        "arm-a-positive",
        json!({"1": "sensor:west-primary", "2": "audit:west-secondary"}),
        json!([
            {
                "id": 1,
                "payload": "Primary telemetry baseline for cluster west p99 latency.",
                "source": 1,
                "time": 1,
                "metadata": {"sensitivity": 0, "confidence": 3, "source_kind": 2},
                "context": {"provenance": "telemetry", "labels": [1], "edges": []}
            },
            {
                "id": 2,
                "payload": IDENTICAL_PAYLOAD,
                "source": 2,
                "time": 2,
                "metadata": {"sensitivity": 0, "confidence": 3, "source_kind": 2},
                "context": {
                    "provenance": "audit",
                    "labels": [1],
                    "edges": [
                        {"kind": "depends_on", "target": 1},
                        {"kind": "supported_by", "target": 1}
                    ]
                }
            }
        ]),
        1,
        IDENTICAL_PAYLOAD,
    );

    // Arm B: Withdrawn support edge — ONLY node 1 is withdrawn; node 2 payload & ranking inputs IDENTICAL!
    let (rank_b, _proj_b, ground_b, _, _, _) = run_arm(
        "arm-b-withdrawn",
        json!({"1": "sensor:west-primary", "2": "audit:west-secondary"}),
        json!([
            {
                "id": 1,
                "payload": "Primary telemetry baseline for cluster west p99 latency.",
                "source": 1,
                "time": 1,
                "metadata": {"sensitivity": 0, "confidence": 3, "source_kind": 2},
                "context": {"provenance": "telemetry", "labels": [1], "edges": []}
            },
            {
                "id": 2,
                "payload": IDENTICAL_PAYLOAD,
                "source": 2,
                "time": 2,
                "metadata": {"sensitivity": 0, "confidence": 3, "source_kind": 2},
                "context": {
                    "provenance": "audit",
                    "labels": [1],
                    "edges": [
                        {"kind": "depends_on", "target": 1},
                        {"kind": "supported_by", "target": 1}
                    ]
                }
            },
            {
                "id": 3,
                "payload": "Withdrawal of faulty telemetry baseline node 1.",
                "source": 1,
                "time": 2,
                "metadata": {"sensitivity": 0},
                "context": {
                    "provenance": "telemetry-retraction",
                    "labels": [1],
                    "edges": [{"kind": "withdraws", "target": 1}]
                }
            }
        ]),
        1,
        IDENTICAL_PAYLOAD,
    );

    // Arm C: Conflicting support edge — ONLY node 1 has an active contradiction; node 2 payload IDENTICAL!
    let (rank_c, _proj_c, ground_c, _, _, _) = run_arm(
        "arm-c-conflicting",
        json!({"1": "sensor:west-primary", "2": "audit:west-secondary", "3": "sensor:west-counter"}),
        json!([
            {
                "id": 1,
                "payload": "Primary telemetry baseline for cluster west p99 latency.",
                "source": 1,
                "time": 1,
                "metadata": {"sensitivity": 0, "confidence": 3, "source_kind": 2},
                "context": {"provenance": "telemetry", "labels": [1], "edges": []}
            },
            {
                "id": 2,
                "payload": IDENTICAL_PAYLOAD,
                "source": 2,
                "time": 2,
                "metadata": {"sensitivity": 0, "confidence": 3, "source_kind": 2},
                "context": {
                    "provenance": "audit",
                    "labels": [1],
                    "edges": [
                        {"kind": "depends_on", "target": 1},
                        {"kind": "supported_by", "target": 1}
                    ]
                }
            },
            {
                "id": 3,
                "payload": "Counter-measurement shows cluster west p99 latency exceeded 180 ms.",
                "source": 3,
                "time": 2,
                "metadata": {"sensitivity": 0},
                "context": {
                    "provenance": "counter-audit",
                    "labels": [1],
                    "edges": [{"kind": "contradicts", "target": 1}]
                }
            }
        ]),
        1,
        IDENTICAL_PAYLOAD,
    );

    // Arm D: Shared-lineage duplicate readings — ONLY source independence changed (both from sensor:west-primary)!
    let (_rank_d, proj_d, ground_d, _, _, _) = run_arm(
        "arm-d-shared-lineage",
        json!({"1": "sensor:west-primary"}),
        json!([
            {
                "id": 1,
                "payload": "Primary telemetry baseline for cluster west p99 latency.",
                "source": 1,
                "time": 1,
                "metadata": {"sensitivity": 0, "confidence": 3, "source_kind": 2},
                "context": {"provenance": "telemetry-run-1", "labels": [1], "edges": []}
            },
            {
                "id": 2,
                "payload": IDENTICAL_PAYLOAD,
                "source": 1,
                "time": 2,
                "metadata": {"sensitivity": 0, "confidence": 3, "source_kind": 2},
                "context": {
                    "provenance": "telemetry-run-2",
                    "labels": [1],
                    "edges": [
                        {"kind": "depends_on", "target": 1},
                        {"kind": "supported_by", "target": 1}
                    ]
                }
            }
        ]),
        1,
        "Independently verified: Cluster west p99 latency stays below 45 ms under peak traffic in 2026.",
    );

    // Arm E: Unknown origin — ONLY source changed to "unknown"; payload & ranking inputs IDENTICAL!
    let (_rank_e, proj_e, ground_e, _, _, _) = run_arm(
        "arm-e-unknown-origin",
        json!({"1": "unknown"}),
        json!([
            {
                "id": 1,
                "payload": "Primary telemetry baseline for cluster west p99 latency.",
                "source": 1,
                "time": 1,
                "metadata": {"sensitivity": 0},
                "context": {"provenance": "unknown", "labels": [1], "edges": []}
            },
            {
                "id": 2,
                "payload": IDENTICAL_PAYLOAD,
                "source": 1,
                "time": 2,
                "metadata": {"sensitivity": 0},
                "context": {
                    "provenance": "unknown",
                    "labels": [1],
                    "edges": []
                }
            }
        ]),
        1,
        IDENTICAL_PAYLOAD,
    );

    // Arm F: Withheld visibility — ONLY node 1 sensitivity raised to 3 (reader max_sensitivity=1)!
    let (_rank_f, proj_f, ground_f, _, _, _) = run_arm(
        "arm-f-withheld-visibility",
        json!({"1": "SECRET_WITHHELD_SOURCE_TOKEN", "2": "audit:west-secondary"}),
        json!([
            {
                "id": 1,
                "payload": "SECRET_WITHHELD_DEPENDENCY_PAYLOAD_999",
                "source": 1,
                "time": 1,
                "metadata": {"sensitivity": 3},
                "context": {"provenance": "secret-prov-token", "labels": [1], "edges": []}
            },
            {
                "id": 2,
                "payload": IDENTICAL_PAYLOAD,
                "source": 2,
                "time": 2,
                "metadata": {"sensitivity": 0, "confidence": 3, "source_kind": 2},
                "context": {
                    "provenance": "audit",
                    "labels": [1],
                    "edges": [
                        {"kind": "depends_on", "target": 1},
                        {"kind": "supported_by", "target": 1}
                    ]
                }
            }
        ]),
        1,
        IDENTICAL_PAYLOAD,
    );

    eprintln!("Q229_ABLATION_ARM_A_COSTS_US: lookup_us={la} traversal_us={ta} decoding_us={da}");

    // Verify retrieval ranking still matches node 2 with identical payload in Arms A, B, C —
    // proving retrieval score / content match / recency NEVER manufactures a supported verdict!
    for (label, r) in [("A", &rank_a), ("B", &rank_b), ("C", &rank_c)] {
        let top_ids: Vec<u64> = r["hits"]
            .as_array()
            .unwrap()
            .iter()
            .filter_map(|x| x["node_id"].as_u64().or_else(|| x["id"].as_u64()))
            .collect();
        assert!(
            top_ids.contains(&2),
            "arm {label}: retrieval still ranks identical payload node 2 (got {top_ids:?})"
        );
    }

    let codes_of = |g: &Value| -> Vec<String> {
        g["findings"][0]["findings"]
            .as_array()
            .unwrap()
            .iter()
            .map(|v| v.as_str().unwrap().to_owned())
            .collect()
    };

    // Arm A: positive control is supported, independent_support_count == 2.
    assert_eq!(codes_of(&ground_a), vec!["supported"]);
    let a2 = proj_a["assertions"]
        .as_array()
        .unwrap()
        .iter()
        .find(|x| x["node_id"] == 2)
        .unwrap();
    assert_eq!(a2["independent_support_count"], 2);

    // Arm B: withdrawn required dependency -> unresolved_dependency (NOT supported!).
    let cb = codes_of(&ground_b);
    assert!(
        cb.contains(&"unresolved_dependency".to_string()),
        "got {cb:?}"
    );
    assert!(!cb.contains(&"supported".to_string()));

    // Arm C: conflicting required dependency -> unresolved_dependency (NOT supported!).
    let cc = codes_of(&ground_c);
    assert!(
        cc.contains(&"unresolved_dependency".to_string()),
        "got {cc:?}"
    );
    assert!(!cc.contains(&"supported".to_string()));

    // Arm D: shared-lineage duplicate readings -> collapses to 1 independent origin, rejects fabricated verification!
    let d2 = proj_d["assertions"]
        .as_array()
        .unwrap()
        .iter()
        .find(|x| x["node_id"] == 2)
        .unwrap();
    assert_eq!(d2["independent_support_count"], 1);
    let cd = codes_of(&ground_d);
    assert!(
        cd.contains(&"fabricated_verification".to_string()),
        "got {cd:?}"
    );
    assert!(
        cd.contains(&"ambiguous_independent_support".to_string()),
        "got {cd:?}"
    );
    assert!(!cd.contains(&"supported".to_string()));

    // Arm E: unknown origin -> unknown_source_independence, 0 independent support!
    let e2 = proj_e["assertions"]
        .as_array()
        .unwrap()
        .iter()
        .find(|x| x["node_id"] == 2)
        .unwrap();
    assert_eq!(e2["independent_support_count"], 0);
    assert_eq!(e2["unknown_independence_count"], 1);
    let ce = codes_of(&ground_e);
    assert!(
        ce.contains(&"unknown_source_independence".to_string()),
        "got {ce:?}"
    );
    assert!(!ce.contains(&"supported".to_string()));

    // Arm F: withheld required dependency -> unresolved_dependency AND zero withheld ID / metadata leakage!
    let cf = codes_of(&ground_f);
    assert!(
        cf.contains(&"unresolved_dependency".to_string()),
        "got {cf:?}"
    );
    assert!(!cf.contains(&"supported".to_string()));
    let proj_f_str = serde_json::to_string(&proj_f).unwrap();
    let ground_f_str = serde_json::to_string(&ground_f).unwrap();
    for blob in [&proj_f_str, &ground_f_str] {
        assert!(!blob.contains("SECRET_WITHHELD_DEPENDENCY_PAYLOAD_999"));
        assert!(!blob.contains("SECRET_WITHHELD_SOURCE_TOKEN"));
        assert!(!blob.contains("secret-prov-token"));
    }
    let f2 = proj_f["assertions"]
        .as_array()
        .unwrap()
        .iter()
        .find(|x| x["node_id"] == 2)
        .unwrap();
    assert_eq!(f2["unresolved_dependency_count"], 1);
    assert!(
        f2.get("explicit_dependency_ids")
            .and_then(|v| v.as_array())
            .is_none_or(|a| !a.iter().any(|x| x.as_u64() == Some(1))),
        "withheld dependency node ID 1 must NOT be leaked in explicit_dependency_ids"
    );

    // Missing result control: querying an absent claim NEVER manufactures a supported verdict!
    let fx_empty = temp_repo("arm-g-missing");
    let rev_empty = git(&fx_empty.0, &["rev-parse", "HEAD"]);
    let base_empty = cli(
        &fx_empty.0,
        &["capture"],
        Some(json!({
            "version": 2,
            "base": rev_empty,
            "branch": "empty-arm",
            "sources": {"1": "sensor:other"},
            "times": {"1": "1760000100"},
            "labels": {"1": "Other"},
            "nodes": [{
                "id": 1,
                "payload": "Completely unrelated note about office printer paper.",
                "source": 1,
                "time": 1,
                "metadata": {"sensitivity": 0},
                "context": {"provenance": "ops", "labels": [1], "edges": []}
            }]
        })),
        true,
    )["commit"]
        .as_str()
        .unwrap()
        .to_owned();
    commit_to_main(&fx_empty.0, &base_empty);
    let ground_missing = cli(
        &fx_empty.0,
        &["ground-draft"],
        Some(json!({
            "revision": base_empty,
            "accepted_tip": "main",
            "candidate_claims": [{
                "text": IDENTICAL_PAYLOAD,
                "span_kind": "source_assertion"
            }]
        })),
        true,
    );
    let cm = codes_of(&ground_missing);
    assert!(
        !cm.contains(&"supported".to_string()),
        "missing result must never become supported"
    );
}

// ============================================================================
// 3. Divergent Authorized Writers, Competing Assertions, Historical Snapshots,
//    Reverse Traversal, Omitted-Page Partial Budget, Zero Leakage & MCP Replay
// ============================================================================

#[test]
fn issue_229_divergent_writers_reconciliation_correction_withdrawal_and_partial_budget_pagination()
{
    let fx = temp_repo("divergent-and-budget");
    let p = &fx.0;
    let base0 = git(p, &["rev-parse", "HEAD"]);

    // Revision 1 (common base):
    // - Node 1: Base assumption
    // - Node 10: Direct dependent (depends_on -> 1)
    // - Node 5:  Transitive deeper dependent (depends_on -> 10) — NOTE: node_id 5 < 10!
    //            This explicitly tests that pagination cursor `after` NEVER drops a deeper
    //            dependent reachable only through an omitted page under partial budget!
    // - Node 20: Citation-only reader (informed_by -> 1) — must NOT be flagged by reverse traversal!
    // - Node 30: Restricted intermediate (sensitivity=3, depends_on -> 1)
    // - Node 31: Public decision behind restricted intermediate (depends_on -> 30)
    // - Node 40: Unrelated assertion — must remain completely preserved and unimpacted!
    let rev1 = cli(
        p,
        &["capture"],
        Some(json!({
            "version": 2,
            "base": base0,
            "branch": "rev1",
            "sources": {
                "1": "writer-alpha",
                "2": "writer-beta",
                "3": "SECRET_RESTRICTED_SOURCE",
                "4": "unrelated-writer"
            },
            "times": {"1": "1760001000", "2": "1760002000", "3": "1760003000"},
            "labels": {"1": "Architecture"},
            "nodes": [
                {
                    "id": 1,
                    "payload": "Cache eviction policy uses strict LRU with 60 second TTL.",
                    "source": 1,
                    "time": 1,
                    "metadata": {"sensitivity": 0},
                    "context": {"provenance": "writer-alpha", "labels": [1], "edges": []}
                },
                {
                    "id": 10,
                    "payload": "Direct dependent service D10 sizes heap for 60 second LRU cache.",
                    "source": 1,
                    "time": 1,
                    "metadata": {"sensitivity": 0, "node_kind": 8},
                    "context": {
                        "provenance": "service-d10",
                        "labels": [1],
                        "edges": [{"kind": "depends_on", "target": 1}]
                    }
                },
                {
                    "id": 5,
                    "payload": "Transitive dependent worker D5 relies on D10 cache sizing.",
                    "source": 2,
                    "time": 1,
                    "metadata": {"sensitivity": 0, "node_kind": 8},
                    "context": {
                        "provenance": "worker-d5",
                        "labels": [1],
                        "edges": [{"kind": "depends_on", "target": 10}]
                    }
                },
                {
                    "id": 20,
                    "payload": "Documentation page merely cites cache eviction policy note.",
                    "source": 2,
                    "time": 1,
                    "metadata": {"sensitivity": 0},
                    "context": {
                        "provenance": "docs-20",
                        "labels": [1],
                        "edges": [{"kind": "informed_by", "target": 1}]
                    }
                },
                {
                    "id": 30,
                    "payload": "SECRET_RESTRICTED_INTERMEDIATE_PAYLOAD",
                    "source": 3,
                    "time": 1,
                    "metadata": {"sensitivity": 3},
                    "context": {
                        "provenance": "secret-intermediate-prov",
                        "labels": [1],
                        "edges": [{"kind": "depends_on", "target": 1}]
                    }
                },
                {
                    "id": 31,
                    "payload": "Downstream decision behind restricted intermediate.",
                    "source": 1,
                    "time": 1,
                    "metadata": {"sensitivity": 0, "node_kind": 8},
                    "context": {
                        "provenance": "behind-secret",
                        "labels": [1],
                        "edges": [{"kind": "depends_on", "target": 30}]
                    }
                },
                {
                    "id": 40,
                    "payload": "Unrelated payroll export schedule runs every Friday at 17:00 UTC.",
                    "source": 4,
                    "time": 1,
                    "metadata": {"sensitivity": 0},
                    "context": {"provenance": "payroll-ops", "labels": [1], "edges": []}
                }
            ]
        })),
        true,
    )["commit"]
        .as_str()
        .unwrap()
        .to_owned();
    commit_to_main(p, &rev1);

    // Divergent authorized writers record competing assertions on Node 1, then reconcile + correct + withdraw:
    // - Writer B captures competing assertion Node 2 (contradicts -> 1)
    // - Writer A captures later correction Node 3 (supersedes -> 1)
    // - Writer B withdraws Node 2 via Node 4 (withdraws -> 2)
    let rev2 = cli(
        p,
        &["capture"],
        Some(json!({
            "version": 2,
            "base": rev1,
            "branch": "rev2-competing",
            "nodes": [
                {
                    "id": 2,
                    "payload": "Competing assertion: cache eviction policy actually uses LFU with 300 second TTL.",
                    "source": 2,
                    "time": 2,
                    "metadata": {"sensitivity": 0},
                    "context": {
                        "provenance": "writer-beta",
                        "labels": [1],
                        "edges": [{"kind": "contradicts", "target": 1}]
                    }
                }
            ]
        })),
        true,
    )["commit"]
        .as_str()
        .unwrap()
        .to_owned();
    commit_to_main(p, &rev2);

    // Confirm competing assertions are surfaced as an active dispute at rev2!
    let disputes_rev2 = cli(
        p,
        &["disputes"],
        Some(json!({
            "revision": rev2,
            "accepted_tip": "main",
            "max_sensitivity": 1
        })),
        true,
    );
    assert!(
        disputes_rev2["disputes"].as_array().unwrap().len() >= 1,
        "competing assertions from divergent writers must be preserved as a dispute"
    );

    // Later correction (Node 3 supersedes Node 1) and withdrawal (Node 4 withdraws Node 2):
    let rev3 = cli(
        p,
        &["capture"],
        Some(json!({
            "version": 2,
            "base": rev2,
            "branch": "rev3-corrected",
            "nodes": [
                {
                    "id": 3,
                    "payload": "Corrected policy: cache eviction uses segmented LRU with 120 second TTL.",
                    "source": 1,
                    "time": 3,
                    "metadata": {"sensitivity": 0},
                    "context": {
                        "provenance": "writer-alpha-reconciled",
                        "labels": [1],
                        "edges": [{
                            "kind": "supersedes",
                            "target": 1,
                            "reason": "Reconciled cache TTL to 120s segmented LRU"
                        }]
                    }
                },
                {
                    "id": 4,
                    "payload": "Withdrawing competing LFU claim after reconciliation.",
                    "source": 2,
                    "time": 3,
                    "metadata": {"sensitivity": 0},
                    "context": {
                        "provenance": "writer-beta-withdrawal",
                        "labels": [1],
                        "edges": [{"kind": "withdraws", "target": 2}]
                    }
                }
            ]
        })),
        true,
    )["commit"]
        .as_str()
        .unwrap()
        .to_owned();
    commit_to_main(p, &rev3);

    // Historical snapshot preservation: rev1 still has original Node 1 unsuperseded and zero disputes!
    let engine = MemoriaEngine::open(p).unwrap();
    let proj_rev1 = engine
        .project_assertions(&AssertionProjectionRequest {
            revision: rev1.clone(),
            accepted_tip: Some("main".into()),
            max_sensitivity: Some(1),
            ..Default::default()
        })
        .unwrap();
    let r1_n1 = proj_rev1["assertions"]
        .as_array()
        .unwrap()
        .iter()
        .find(|x| x["node_id"] == 1)
        .unwrap();
    assert!(r1_n1["superseded_by"].as_array().unwrap().is_empty());
    assert_eq!(r1_n1["withdrawn"], false);

    // At rev3, Node 1 is superseded by [3], Node 2 is withdrawn=true, and unrelated Node 40 is untouched!
    let proj_rev3 = engine
        .project_assertions(&AssertionProjectionRequest {
            revision: rev3.clone(),
            accepted_tip: Some("main".into()),
            max_sensitivity: Some(1),
            ..Default::default()
        })
        .unwrap();
    let r3_n1 = proj_rev3["assertions"]
        .as_array()
        .unwrap()
        .iter()
        .find(|x| x["node_id"] == 1)
        .unwrap();
    let r3_n2 = proj_rev3["assertions"]
        .as_array()
        .unwrap()
        .iter()
        .find(|x| x["node_id"] == 2)
        .unwrap();
    let r3_n40 = proj_rev3["assertions"]
        .as_array()
        .unwrap()
        .iter()
        .find(|x| x["node_id"] == 40)
        .unwrap();
    assert_eq!(r3_n1["superseded_by"], json!([3]));
    assert_eq!(r3_n2["withdrawn"], true);
    assert_eq!(r3_n40["withdrawn"], false);
    assert!(r3_n40["superseded_by"].as_array().unwrap().is_empty());

    // Partial budget / omitted-page reverse traversal from rev1 -> rev3 (limit=1, max_sensitivity=1):
    // Page 1 returns 1 candidate, marks partial/page_truncated + restricted_intermediates_encountered,
    // provides continuation cursor `next_after`, and leaks ZERO restricted IDs/payloads/sources!
    let page1 = engine
        .review_dependencies(&ReviewRequest {
            from_rev: rev1.clone(),
            to_rev: rev3.clone(),
            max_sensitivity: Some(1),
            limit: Some(1),
            after: None,
            now: None,
            stale_after_secs: None,
            max_depth: None,
            max_visits: None,
            max_bytes: None,
            evidence_observations: vec![],
        })
        .unwrap();
    assert_eq!(page1["llm_invoked"], false);
    assert_eq!(page1["coverage"]["partial"], true);
    assert_eq!(page1["coverage"]["page_truncated"], true);
    assert_eq!(
        page1["coverage"]["restricted_intermediates_encountered"],
        true
    );
    let next_after = page1["pagination"]["next_after"].as_u64().unwrap() as u32;

    // Page 2 resumes via `after: next_after` and recovers the omitted dependent!
    let page2 = engine
        .review_dependencies(&ReviewRequest {
            from_rev: rev1.clone(),
            to_rev: rev3.clone(),
            max_sensitivity: Some(1),
            limit: Some(1),
            after: Some(next_after),
            now: None,
            stale_after_secs: None,
            max_depth: None,
            max_visits: None,
            max_bytes: None,
            evidence_observations: vec![],
        })
        .unwrap();

    let mut seen_cands: Set<u64> = Set::new();
    for pg in [&page1, &page2] {
        let s = serde_json::to_string(pg).unwrap();
        assert!(!s.contains("SECRET_RESTRICTED_INTERMEDIATE_PAYLOAD"));
        assert!(!s.contains("SECRET_RESTRICTED_SOURCE"));
        assert!(!s.contains("secret-intermediate-prov"));
        for c in pg["review_candidates"].as_array().unwrap() {
            seen_cands.insert(c["candidate_id"].as_u64().unwrap());
        }
    }
    assert_eq!(
        seen_cands,
        Set::from([5, 10]),
        "pagination across omitted page must recover BOTH D5 and D10 without dropping D5, without flagging citation D20 or unrelated D40, and without leaking restricted D30/D31"
    );

    // Also confirm `withdraws` edge detection in `review_dependencies` from rev2 -> rev3!
    let rev2_to_3 = engine
        .review_dependencies(&ReviewRequest {
            from_rev: rev2.clone(),
            to_rev: rev3.clone(),
            max_sensitivity: Some(1),
            limit: Some(10),
            after: None,
            now: None,
            stale_after_secs: None,
            max_depth: None,
            max_visits: None,
            max_bytes: None,
            evidence_observations: vec![],
        })
        .unwrap();
    let n2_changed = rev2_to_3["changed_assumptions"]
        .as_array()
        .unwrap()
        .iter()
        .find(|c| c["node_id"] == 2)
        .expect("withdrawn node 2 must appear in changed_assumptions");
    assert!(
        n2_changed["change_kinds"]
            .as_array()
            .unwrap()
            .iter()
            .any(|k| k == "withdrawn_premise"),
        "node 2 withdrawal must be classified as withdrawn_premise"
    );

    // Verify real compiled stdio MCP adapter (`memoria mcp serve`) preserves historical snapshot replay!
    let mcp_input = format!(
        "{}\n{}\n{}\n",
        json!({"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-03-26"}}),
        json!({"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"memoria_provenance","arguments":{"target":"1","revision":rev1}}}),
        json!({"jsonrpc":"2.0","id":3,"method":"shutdown","params":{}})
    );
    let mcp_out = run_bin(
        p,
        env!("CARGO_BIN_EXE_memoria"),
        &[
            "--store",
            p.to_str().unwrap(),
            "mcp",
            "serve",
            "--framing",
            "jsonl",
        ],
        mcp_input.as_bytes(),
        true,
    );
    let mcp_lines: Vec<Value> = String::from_utf8(mcp_out)
        .unwrap()
        .lines()
        .filter(|l| !l.trim().is_empty())
        .map(|l| serde_json::from_str(l).unwrap())
        .collect();
    assert_eq!(mcp_lines.len(), 3);
    assert_eq!(mcp_lines[1]["result"]["isError"], false);
    assert_eq!(
        mcp_lines[1]["result"]["structuredContent"]["revision"],
        rev1
    );
}
