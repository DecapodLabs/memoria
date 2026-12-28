//! Acceptance tests for #100 (offline Git-native note lineage) and
//! #101 (explicit edge semantics, provenance, optional attachments, obsolete-statement queries).

use super::common;
use serde_json::{json, Value};
use std::{
    fs,
    io::Write,
    path::{Path, PathBuf},
    process::{Command, Stdio},
    sync::atomic::{AtomicU64, Ordering},
    time::SystemTime,
};

static COUNTER: AtomicU64 = AtomicU64::new(0);

struct Fixture(PathBuf);
impl Drop for Fixture {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn run(path: &Path, program: &str, args: &[&str], input: &[u8], ok: bool) -> Vec<u8> {
    let mut cmd = Command::new(program);
    for (k, _) in std::env::vars_os() {
        let s = k.to_string_lossy();
        if s.starts_with("GIT_") || s.starts_with("MEMORIA_") {
            cmd.env_remove(k);
        }
    }
    let mut child = cmd
        .current_dir(path)
        .args(args)
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env("GIT_CONFIG_GLOBAL", "/dev/null")
        .env("GIT_AUTHOR_NAME", "Tester")
        .env("GIT_AUTHOR_EMAIL", "tester@example.invalid")
        .env("GIT_COMMITTER_NAME", "Tester")
        .env("GIT_COMMITTER_EMAIL", "tester@example.invalid")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    if !input.is_empty() {
        let _ = child.stdin.take().unwrap().write_all(input);
    }
    let r = child.wait_with_output().unwrap();
    assert_eq!(
        r.status.success(),
        ok,
        "{args:?} stdout={} stderr={}",
        String::from_utf8_lossy(&r.stdout),
        String::from_utf8_lossy(&r.stderr)
    );
    if ok {
        r.stdout
    } else {
        r.stderr
    }
}

fn git(p: &Path, args: &[&str]) -> String {
    String::from_utf8(run(p, "git", args, &[], true))
        .unwrap()
        .trim()
        .to_owned()
}

fn cli(p: &Path, args: &[&str], body: Option<Value>, ok: bool) -> Value {
    let input = body
        .map(|v| serde_json::to_vec(&common::upgrade_write_fixture(args, &v)).unwrap())
        .unwrap_or_default();
    serde_json::from_slice(&run(p, env!("CARGO_BIN_EXE_memoria"), args, &input, ok)).unwrap()
}

fn temp_repo(tag: &str) -> Fixture {
    let nonce = SystemTime::now()
        .duration_since(SystemTime::UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let seq = COUNTER.fetch_add(1, Ordering::Relaxed);
    let p = std::env::temp_dir().join(format!(
        "memoria-100-101-{tag}-{}-{nonce}-{seq}",
        std::process::id()
    ));
    fs::create_dir_all(&p).unwrap();
    let fx = Fixture(p.clone());
    git(&p, &["init", "-q", "-b", "main"]);
    fs::write(p.join("README.md"), "# Memoria Test\n").unwrap();
    git(&p, &["add", "."]);
    git(&p, &["commit", "-qm", "init"]);
    fx
}

fn fast_forward(p: &Path, commit: &str) {
    git(p, &["reset", "--hard", "-q", commit]);
}

#[test]
fn lineage_a_b_a_recurrence_unrelated_skip_and_attribution_separation() {
    let fx = temp_repo("aba");
    let p = &fx.0;

    // Revision 1 (A): capture node 1
    let base0 = git(p, &["rev-parse", "HEAD"]);
    let c1 = cli(
        p,
        &["capture"],
        Some(json!({
            "version": 2,
            "base": base0,
            "branch": "step-a1",
            "sources": {"1": "rfc-001"},
            "times": {"1": "1750000000"},
            "labels": {"1": "Design"},
            "nodes": [{
                "id": 1,
                "payload": "Version A: primary queue uses FIFO ordering.",
                "source": 1,
                "time": 1,
                "metadata": {"sensitivity": 0, "durability": 3},
                "context": {"provenance": "claimed-by-alice", "labels": [1], "edges": []}
            }]
        })),
        true,
    )["commit"]
        .as_str()
        .unwrap()
        .to_owned();
    fast_forward(p, &c1);

    // Unrelated non-note-data commit (must be skipped without breaking ancestry).
    fs::write(p.join("NOTES.txt"), "unrelated doc edit\n").unwrap();
    git(p, &["add", "NOTES.txt"]);
    git(p, &["commit", "-qm", "unrelated doc"]);
    let base_after_unrel = git(p, &["rev-parse", "HEAD"]);

    // Revision 2 (B): semantic edit to node 1
    let c2 = cli(
        p,
        &["capture"],
        Some(json!({
            "version": 2,
            "base": base_after_unrel,
            "branch": "step-b",
            "nodes": [{
                "id": 1,
                "replaces": true,
                "payload": "Version B: primary queue uses priority heap.",
                "source": 1,
                "time": 1,
                "metadata": {"sensitivity": 0, "durability": 3},
                "context": {"provenance": "claimed-by-bob", "labels": [1], "edges": []}
            }]
        })),
        true,
    )["commit"]
        .as_str()
        .unwrap()
        .to_owned();
    fast_forward(p, &c2);

    // Unrelated note capture (node 2) — does not edit node 1's blob or context (storage/graph churn skipped).
    let c_other = cli(
        p,
        &["capture"],
        Some(json!({
            "version": 2,
            "base": c2,
            "branch": "step-other",
            "nodes": [{
                "id": 2,
                "payload": "Unrelated note 2.",
                "source": 1,
                "time": 1,
                "metadata": {"sensitivity": 0},
                "context": {"provenance": "other", "labels": [1], "edges": []}
            }]
        })),
        true,
    )["commit"]
        .as_str()
        .unwrap()
        .to_owned();
    fast_forward(p, &c_other);

    // Revision 3 (A again): revert to identical bytes of Version A
    let c3 = cli(
        p,
        &["capture"],
        Some(json!({
            "version": 2,
            "base": c_other,
            "branch": "step-a2",
            "nodes": [{
                "id": 1,
                "replaces": true,
                "payload": "Version A: primary queue uses FIFO ordering.",
                "source": 1,
                "time": 1,
                "metadata": {"sensitivity": 0, "durability": 3},
                "context": {"provenance": "claimed-by-alice", "labels": [1], "edges": []}
            }]
        })),
        true,
    )["commit"]
        .as_str()
        .unwrap()
        .to_owned();
    fast_forward(p, &c3);

    let lin = cli(
        p,
        &["lineage"],
        Some(json!({"revision": c3, "node_id": 1})),
        true,
    );
    assert_eq!(lin["fork_state"], "linear");
    assert_eq!(lin["timestamp_winner_used"], false);
    assert_eq!(lin["trusted_checkpoint"]["status"], "no_trusted_reference_supplied");

    let occs = lin["occurrences"].as_array().unwrap();
    assert_eq!(occs.len(), 3, "expected A -> B -> A (3 distinct occurrences)");
    assert_eq!(occs[0]["event_kind"], "created");
    assert_eq!(occs[0]["occurrence"]["commit"], c1);
    assert_eq!(occs[1]["event_kind"], "semantic_edit");
    assert_eq!(occs[1]["occurrence"]["commit"], c2);
    assert_eq!(occs[1]["parent_occurrences"], json!([c1]));
    assert_eq!(occs[2]["event_kind"], "reverted_to_prior_content");
    assert_eq!(occs[2]["recurs_prior_content"], true);
    assert_eq!(occs[2]["prior_occurrence_commit"], c1);
    assert_eq!(occs[2]["occurrence"]["content_ref"], occs[0]["occurrence"]["content_ref"]);
    assert_eq!(occs[2]["parent_occurrences"], json!([c2]));

    // Attribution separation check
    let attr = &occs[0]["attribution"];
    assert_eq!(attr["claimed_attribution"]["provenance"], "claimed-by-alice");
    assert_eq!(attr["claimed_attribution"]["trust_level"], "unverified_claim");
    assert_eq!(attr["commit_authorship"]["author_name"], "Tester");
    assert_eq!(attr["verified_evidence"]["git_ancestry_confers_no_trust"], true);
    assert!(lin["work"]["commits_scanned"].as_u64().unwrap() >= 4);
    assert!(lin["storage_rollover_commits_skipped"].as_u64().unwrap() >= 1);
}

#[test]
fn lineage_two_writers_unresolved_fork_merge_and_deletion_collision() {
    let fx = temp_repo("fork-merge-del");
    let p = &fx.0;

    let base0 = git(p, &["rev-parse", "HEAD"]);
    let c_base = cli(
        p,
        &["capture"],
        Some(json!({
            "version": 2,
            "base": base0,
            "branch": "base-1",
            "sources": {"1": "spec"},
            "times": {"1": "1750000000"},
            "labels": {"1": "Core"},
            "nodes": [{
                "id": 1,
                "payload": "Base claim: deploy on Friday.",
                "source": 1,
                "time": 1,
                "metadata": {"sensitivity": 0},
                "context": {"provenance": "writer-0", "labels": [1], "edges": []}
            }]
        })),
        true,
    )["commit"]
        .as_str()
        .unwrap()
        .to_owned();
    fast_forward(p, &c_base);

    // Two concurrent writers diverge from c_base
    let c_left = cli(
        p,
        &["capture"],
        Some(json!({
            "version": 2,
            "base": c_base,
            "branch": "writer-left",
            "nodes": [{
                "id": 1,
                "replaces": true,
                "payload": "Writer A: deploy on Monday.",
                "source": 1,
                "time": 1,
                "metadata": {"sensitivity": 0},
                "context": {"provenance": "writer-a", "labels": [1], "edges": []}
            }]
        })),
        true,
    )["commit"]
        .as_str()
        .unwrap()
        .to_owned();

    let c_right = cli(
        p,
        &["capture"],
        Some(json!({
            "version": 2,
            "base": c_base,
            "branch": "writer-right",
            "nodes": [{
                "id": 1,
                "replaces": true,
                "payload": "Writer B: deploy on Tuesday.",
                "source": 1,
                "time": 1,
                "metadata": {"sensitivity": 0},
                "context": {"provenance": "writer-b", "labels": [1], "edges": []}
            }]
        })),
        true,
    )["commit"]
        .as_str()
        .unwrap()
        .to_owned();

    // Unresolved fork when inspecting both heads
    let fork_lin = cli(
        p,
        &["lineage"],
        Some(json!({
            "revision": c_left,
            "node_id": 1,
            "additional_heads": [c_right]
        })),
        true,
    );
    assert_eq!(fork_lin["fork_state"], "unresolved_fork");
    assert_eq!(fork_lin["active_tips"].as_array().unwrap().len(), 2);

    // Explicit merge reconciliation commit with both parents
    fast_forward(p, &c_left);
    let reconciled_tree = git(p, &["rev-parse", &format!("{c_left}^{{tree}}")]);
    let c_merge = git(
        p,
        &[
            "commit-tree",
            &reconciled_tree,
            "-p",
            &c_left,
            "-p",
            &c_right,
            "-m",
            "reconcile writers",
        ],
    );
    fast_forward(p, &c_merge);

    let merged_lin = cli(
        p,
        &["lineage"],
        Some(json!({"revision": c_merge, "node_id": 1})),
        true,
    );
    assert_eq!(merged_lin["fork_state"], "reconciled");
    let merge_occ = merged_lin["occurrences"]
        .as_array()
        .unwrap()
        .iter()
        .find(|o| o["occurrence"]["commit"] == c_merge)
        .expect("merge occurrence present");
    assert_eq!(merge_occ["event_kind"], "reconciled_merge");
    assert_eq!(merge_occ["reconciled_parents"].as_array().unwrap().len(), 2);

    // Delete note-data/1 in a commit, then recreate ID 1 -> detects deletion and ID collision
    fs::remove_file(p.join("note-data/1")).unwrap();
    git(p, &["add", "-A", "note-data/1"]);
    git(p, &["commit", "-qm", "delete node 1"]);
    let c_del = git(p, &["rev-parse", "HEAD"]);

    // Recreate note-data/1 with new datagram bytes
    let raw_new = memoria::Datagram {
        metadata: memoria::Metadata::default(),
        source: 1,
        time: 1,
        payload: "Recreated node 1 after deletion.".into(),
    }
    .encode(&{
        struct R;
        impl memoria::References for R {
            fn source(&self, id: u32) -> bool { id == 1 }
            fn time(&self, id: u32) -> bool { id == 1 }
        }
        R
    })
    .unwrap();
    fs::write(p.join("note-data/1"), raw_new).unwrap();
    git(p, &["add", "note-data/1"]);
    git(p, &["commit", "-qm", "recreate node 1"]);
    let c_recreate = git(p, &["rev-parse", "HEAD"]);

    let del_lin = cli(
        p,
        &["lineage"],
        Some(json!({"revision": c_recreate, "node_id": 1})),
        true,
    );
    let occs = del_lin["occurrences"].as_array().unwrap();
    assert!(occs.iter().any(|o| o["occurrence"]["commit"] == c_del && o["event_kind"] == "deleted"));
    assert!(occs.iter().any(|o| o["occurrence"]["commit"] == c_recreate && o["event_kind"] == "recreated"));
    assert!(
        del_lin["id_collisions"]
            .as_array()
            .unwrap()
            .iter()
            .any(|c| c["kind"] == "recreated_after_deletion"),
        "expected recreated_after_deletion collision"
    );
}

#[test]
fn lineage_archive_clone_restricted_shallow_and_trusted_checkpoint() {
    let fx = temp_repo("full-env");
    let p = &fx.0;

    let base0 = git(p, &["rev-parse", "HEAD"]);
    let c1 = cli(
        p,
        &["capture"],
        Some(json!({
            "version": 2,
            "base": base0,
            "branch": "n1",
            "sources": {"1": "public-doc", "2": "secret-project-omega"},
            "times": {"1": "1700000000"},
            "labels": {"1": "Public", "2": "Secret"},
            "nodes": [
                {
                    "id": 1,
                    "payload": "Public architectural fact.",
                    "source": 1,
                    "time": 1,
                    "metadata": {"sensitivity": 0},
                    "context": {"provenance": "public-author", "labels": [1], "edges": []}
                },
                {
                    "id": 2,
                    "payload": "TOP_SECRET_ALPHA_TOKEN_999",
                    "source": 2,
                    "time": 1,
                    "metadata": {"sensitivity": 3},
                    "context": {"provenance": "secret-author-omega", "labels": [2], "edges": []}
                }
            ]
        })),
        true,
    )["commit"]
        .as_str()
        .unwrap()
        .to_owned();
    fast_forward(p, &c1);

    // Divergent branch for trusted_checkpoint test
    let c_div = cli(
        p,
        &["capture"],
        Some(json!({
            "version": 2,
            "base": c1,
            "branch": "diverged",
            "nodes": [{
                "id": 1,
                "replaces": true,
                "payload": "Divergent branch edit.",
                "source": 1,
                "time": 1,
                "metadata": {"sensitivity": 0},
                "context": {"provenance": "div-author", "labels": [1], "edges": []}
            }]
        })),
        true,
    )["commit"]
        .as_str()
        .unwrap()
        .to_owned();

    // Main advances separately
    let c2 = cli(
        p,
        &["capture"],
        Some(json!({
            "version": 2,
            "base": c1,
            "branch": "main-next",
            "nodes": [{
                "id": 1,
                "replaces": true,
                "payload": "Public architectural fact updated.",
                "source": 1,
                "time": 1,
                "metadata": {"sensitivity": 0},
                "context": {"provenance": "public-author", "labels": [1], "edges": []}
            }]
        })),
        true,
    )["commit"]
        .as_str()
        .unwrap()
        .to_owned();
    fast_forward(p, &c2);

    // Archive rollover on c2
    let arch = cli(p, &["archive", &c2, "1800000000", "1"], None, true);
    assert_eq!(arch["status"], "archived");

    // 1. Restricted note (#83/#84): zero hidden content or identifiers
    let restricted = cli(
        p,
        &["lineage"],
        Some(json!({"revision": c2, "node_id": 2, "max_sensitivity": 1})),
        true,
    );
    let restricted_str = serde_json::to_string(&restricted).unwrap();
    assert!(!restricted_str.contains("TOP_SECRET_ALPHA_TOKEN_999"));
    assert!(!restricted_str.contains("secret-project-omega"));
    assert!(!restricted_str.contains("secret-author-omega"));
    assert_eq!(restricted["occurrences"].as_array().unwrap().len(), 0);
    assert!(restricted["restricted_versions_omitted"].as_u64().unwrap() >= 1);

    // 2. Trusted checkpoint divergence
    let div_check = cli(
        p,
        &["lineage"],
        Some(json!({"revision": c2, "node_id": 1, "trusted_checkpoint": c_div})),
        true,
    );
    assert_eq!(div_check["trusted_checkpoint"]["status"], "divergent");
    assert_eq!(div_check["trusted_checkpoint"]["merge_base"], c1);

    // 3. Cold offline clone parity
    let clone_fx = temp_repo("cold-clone");
    fs::remove_dir_all(&clone_fx.0).unwrap();
    git(
        p.parent().unwrap(),
        &["clone", "--no-local", "-q", p.to_str().unwrap(), clone_fx.0.to_str().unwrap()],
    );
    let orig_lin = cli(
        p,
        &["lineage"],
        Some(json!({"revision": c2, "node_id": 1, "repo_id": "fixed-repo"})),
        true,
    );
    let clone_lin = cli(
        &clone_fx.0,
        &["lineage"],
        Some(json!({"revision": c2, "node_id": 1, "repo_id": "fixed-repo"})),
        true,
    );
    assert_eq!(orig_lin["occurrences"], clone_lin["occurrences"]);
    assert_eq!(orig_lin["fork_state"], clone_lin["fork_state"]);

    // 4. Shallow clone reports shallow_clone=true and partial=true with bounded explanation
    let shallow_fx = temp_repo("shallow-clone");
    fs::remove_dir_all(&shallow_fx.0).unwrap();
    let file_url = format!("file://{}", p.display());
    git(
        p.parent().unwrap(),
        &["clone", "--depth", "1", "-q", &file_url, shallow_fx.0.to_str().unwrap()],
    );
    let shallow_lin = cli(
        &shallow_fx.0,
        &["lineage"],
        Some(json!({"revision": "HEAD", "node_id": 1})),
        true,
    );
    assert_eq!(shallow_lin["shallow_clone"], true);
    assert_eq!(shallow_lin["partial"], true);
    assert!(shallow_lin["bounded_explanation"].as_str().unwrap().contains("shallow"));
}

#[test]
fn edges_inventory_roundtrip_legacy_unknown_attachments_and_obsolete_evidence_v2() {
    let fx = temp_repo("edges-101");
    let p = &fx.0;

    // 1. Edge inventory
    let inv = cli(p, &["edges"], None, true);
    let kinds: Vec<&str> = inv["kinds"]
        .as_array()
        .unwrap()
        .iter()
        .map(|k| k["canonical"].as_str().unwrap())
        .collect();
    for expected in [
        "supersedes",
        "contradicts",
        "depends_on",
        "derived_from",
        "supported_by",
        "informed_by",
        "verified_by",
    ] {
        assert!(kinds.contains(&expected), "missing edge kind {expected}");
    }

    // 2. Capture legacy note + unknown edge kind + duplicate material + similar claim +
    //    false signed claim + correction with reason + correction without reason + restricted fork + attachment
    let base0 = git(p, &["rev-parse", "HEAD"]);
    let c1 = cli(
        p,
        &["capture"],
        Some(json!({
            "version": 2,
            "base": base0,
            "branch": "edges-seed",
            "sources": {"1": "paper-v1", "2": "false-signed-source", "3": "restricted-src"},
            "times": {"1": "1750000000", "2": "1750001000"},
            "labels": {"1": "Architecture"},
            "attachments": {
                "2": [{
                    "kind": "evidence_digest",
                    "content_ref": "blob:deadbeef",
                    "sha256": "deadbeef",
                    "label": "benchmark-csv",
                    "asserted_by": "signed:alice",
                    "verified": false
                }]
            },
            "nodes": [
                {
                    "id": 1,
                    "payload": "Cache TTL is 60 seconds in production.",
                    "source": 1,
                    "time": 1,
                    "metadata": {"sensitivity": 0, "maintenance_state": 3},
                    "context": {"provenance": "legacy-note", "labels": [1], "edges": []}
                },
                {
                    "id": 2,
                    "payload": "Cache TTL was raised to 300 seconds after load test.",
                    "source": 1,
                    "time": 2,
                    "metadata": {"sensitivity": 0},
                    "context": {
                        "provenance": "ops-team",
                        "labels": [1],
                        "edges": [
                            {
                                "kind": "supersedes",
                                "target": 1,
                                "reason": "Load test showed 60s caused thrashing",
                                "asserted_by": "ops-lead",
                                "evidence_ref": "blob:deadbeef",
                                "source_revision": "rev-load-test"
                            },
                            {
                                "kind": "custom_legacy_link",
                                "target": 1
                            }
                        ]
                    }
                },
                {
                    "id": 3,
                    "payload": "Cache TTL is 60 seconds in production.",
                    "source": 1,
                    "time": 1,
                    "metadata": {"sensitivity": 0},
                    "context": {"provenance": "duplicate-note", "labels": [1], "edges": []}
                },
                {
                    "id": 4,
                    "payload": "Cache TTL is 1 second (false signed claim).",
                    "source": 2,
                    "time": 2,
                    "metadata": {"sensitivity": 0},
                    "context": {
                        "provenance": "signed:mallory",
                        "labels": [1],
                        "edges": [
                            {"kind": "verified_by", "target": 3, "asserted_by": "signed:mallory"}
                        ]
                    }
                },
                {
                    "id": 5,
                    "payload": "Correction with no reason supplied.",
                    "source": 1,
                    "time": 2,
                    "metadata": {"sensitivity": 0},
                    "context": {
                        "provenance": "anon",
                        "labels": [1],
                        "edges": [
                            {"kind": "corrects", "target": 3}
                        ]
                    }
                },
                {
                    "id": 6,
                    "payload": "SECRET_FORK_OVERRIDE_TTL_9999",
                    "source": 3,
                    "time": 2,
                    "metadata": {"sensitivity": 3},
                    "context": {
                        "provenance": "secret-ops",
                        "labels": [1],
                        "edges": [
                            {"kind": "contradicts", "target": 2}
                        ]
                    }
                }
            ]
        })),
        true,
    )["commit"]
        .as_str()
        .unwrap()
        .to_owned();
    fast_forward(p, &c1);

    // Verify 256-byte datagram invariant for every node blob on disk
    for id in 1..=6 {
        let blob = run(p, "git", &["cat-file", "blob", &format!("{c1}:note-data/{id}")], &[], true);
        assert!(blob.len() <= 256, "node {id} exceeded 256 bytes: {}", blob.len());
    }

    // Similarity detection suggests duplicates without mutating the graph
    let head_before = git(p, &["rev-parse", "HEAD"]);
    let dedupe = cli(p, &["dedupe", &c1], None, true);
    assert!(!dedupe["exact_groups"].as_array().unwrap().is_empty());
    assert_eq!(git(p, &["rev-parse", "HEAD"]), head_before);

    // Obsolete-statement query via evidence-v2 with max_sensitivity=1:
    // - resolves obsolete node 1 -> node 2 with full revision_path (including reason & asserted_by)
    // - omits restricted contrary node 6 without leaking its ID or payload, flagging missing_context
    // - respects max_bytes budget
    let ev = cli(
        p,
        &["evidence-v2"],
        Some(json!({
            "revision": c1,
            "query": "Cache TTL 60 seconds production",
            "now": 1750002000,
            "limit": 5,
            "max_sensitivity": 1
        })),
        true,
    );
    let ev_str = serde_json::to_string(&ev).unwrap();
    assert!(!ev_str.contains("SECRET_FORK_OVERRIDE_TTL_9999"));
    assert!(!ev_str.contains("restricted-src"));
    assert_eq!(ev["current_disposition"], "superseded");
    let paths = ev["revision_paths"].as_array().unwrap();
    assert!(paths.iter().any(|rp| {
        rp["matched_obsolete_id"] == 1
            && rp["current_terminal_id"] == 2
            && rp["steps"][0]["reason"] == "Load test showed 60s caused thrashing"
            && rp["steps"][0]["asserted_by"] == "ops-lead"
    }));
    assert!(ev["missing_context"]
        .as_array()
        .unwrap()
        .iter()
        .any(|m| m == "restricted_contrary_evidence_omitted"));

    // Tight budget triggers explicit budget.truncated=true
    let ev_tight = cli(
        p,
        &["evidence-v2"],
        Some(json!({
            "revision": c1,
            "query": "Cache TTL 60 seconds production",
            "now": 1750002000,
            "limit": 5,
            "max_sensitivity": 1,
            "max_bytes": 600
        })),
        true,
    );
    assert_eq!(ev_tight["budget"]["truncated"], true);
}
