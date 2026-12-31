//! Qualification closure suite for:
//! - Release-only CI workflow regression (`decapod-validate.yml` installs `decapod` before
//!   `cargo test --locked` so automated release PRs execute the full suite including
//!   Decapod-backed epistemic reconciliation).
//! - `#137` PRISM incremental-vs-clean recomputation controls across branch merge, reverted
//!   association correction, archived supporting/saved sources, and interrupted local refresh.
//! - `#167` Single-dimension tamper matrix on `verify-provenance` (varying ONLY accepted
//!   revision, ONLY writer binding, or ONLY record/edge scope while retaining identical
//!   displayed text and commit signature) plus `#86` evidence payload overhead telemetry.

use memoria::relevance::{
    archive_link_source_in, inspect_link_in, load_record_canonical_only_in,
    revert_association_correction_in, save_link_in, scoped_association_correction_in,
    what_changed_in, why_now_in, why_then_in, ReasonState, RelevanceCache, SaveLinkRequest,
    WhatChangedRequest, WhyNowRequest,
};
use serde_json::{json, Value};
use std::{
    collections::BTreeSet,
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

fn temp_dir(label: &str) -> Fixture {
    let nonce = SystemTime::now()
        .duration_since(SystemTime::UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let seq = COUNTER.fetch_add(1, Ordering::Relaxed);
    let p = std::env::temp_dir().join(format!(
        "memoria-137-167-{label}-{}-{nonce}-{seq}",
        std::process::id()
    ));
    fs::create_dir_all(&p).unwrap();
    Fixture(p)
}

fn memoria_bin() -> &'static str {
    env!("CARGO_BIN_EXE_memoria")
}

fn run_env(
    dir: &Path,
    program: &str,
    args: &[&str],
    input: &[u8],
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
        .env("GIT_AUTHOR_NAME", "Synthetic Fixture")
        .env("GIT_AUTHOR_EMAIL", "fixture@example.invalid")
        .env("GIT_COMMITTER_NAME", "Synthetic Fixture")
        .env("GIT_COMMITTER_EMAIL", "fixture@example.invalid")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    let mut child = cmd.spawn().unwrap_or_else(|e| panic!("spawn {program}: {e}"));
    let sent = child.stdin.take().unwrap().write_all(input);
    let out = child.wait_with_output().unwrap();
    if let Err(err) = sent {
        // Backend admission can reject before reading stdin. Still check the
        // exit status and the caller's exact error response below.
        assert!(!expect_ok && !out.status.success(), "{program} {args:?}: {err}");
        assert_eq!(err.kind(), std::io::ErrorKind::BrokenPipe);
    }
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

fn git(dir: &Path, args: &[&str]) -> String {
    String::from_utf8(run_env(dir, "git", args, &[], true))
        .unwrap()
        .trim()
        .to_string()
}

fn cli(dir: &Path, args: &[&str], input: &Option<Value>, expect_ok: bool) -> Value {
    let bytes = input
        .as_ref()
        .map(|v| serde_json::to_vec(v).unwrap())
        .unwrap_or_default();
    let out = run_env(dir, memoria_bin(), args, &bytes, expect_ok);
    serde_json::from_slice(&out).unwrap_or_else(|e| {
        panic!(
            "invalid JSON from memoria {args:?}: {e}\nraw={}",
            String::from_utf8_lossy(&out)
        )
    })
}

fn full_14d(sensitivity: u8, node_kind: u8) -> Value {
    json!({
        "schema_version": 2,
        "fields": {
            "importance": 2,
            "priority": 0,
            "relation_weight": "unknown",
            "relation_depth": "unknown",
            "source_value": "unknown",
            "confidence": 2,
            "durability": 2,
            "sensitivity": sensitivity,
            "node_kind": node_kind,
            "source_kind": 2,
            "knowledge_kind": "unknown",
            "temporal_kind": 2,
            "derivation_kind": 0,
            "maintenance_state": 0
        }
    })
}

fn init_store_with_remote(root: &Path, name: &str) -> PathBuf {
    let seed = root.join(format!("{name}-seed"));
    let bare = root.join(format!("{name}-origin.git"));
    let repo = root.join(name);
    fs::create_dir_all(&seed).unwrap();
    git(&seed, &["init", "-b", "main"]);
    git(&seed, &["config", "user.name", "Synthetic Fixture"]);
    git(&seed, &["config", "user.email", "fixture@example.invalid"]);
    fs::write(seed.join("README.md"), "# Synthetic Store\n").unwrap();
    git(&seed, &["add", "README.md"]);
    git(&seed, &["commit", "-m", "init"]);
    git(
        root,
        &["clone", "--bare", seed.to_str().unwrap(), bare.to_str().unwrap()],
    );
    git(
        root,
        &["clone", bare.to_str().unwrap(), repo.to_str().unwrap()],
    );
    git(&repo, &["config", "user.name", "Synthetic Fixture"]);
    git(&repo, &["config", "user.email", "fixture@example.invalid"]);
    repo
}

fn ssh_keygen(dir: &Path, key_path: &Path) -> String {
    run_env(
        dir,
        "ssh-keygen",
        &[
            "-q",
            "-t",
            "ed25519",
            "-N",
            "",
            "-f",
            key_path.to_str().unwrap(),
        ],
        &[],
        true,
    );
    fs::read_to_string(key_path.with_extension("pub"))
        .unwrap()
        .trim()
        .to_string()
}

fn configure_ssh_signing(repo: &Path, name: &str, email: &str, key_path: &Path) {
    git(repo, &["config", "user.name", name]);
    git(repo, &["config", "user.email", email]);
    git(repo, &["config", "gpg.format", "ssh"]);
    git(repo, &["config", "user.signingkey", key_path.to_str().unwrap()]);
    git(repo, &["config", "commit.gpgsign", "true"]);
}

fn flip_first_hex_char(hex: &str) -> String {
    let mut chars: Vec<char> = hex.chars().collect();
    assert!(!chars.is_empty());
    chars[0] = if chars[0] == 'a' { 'b' } else { 'a' };
    chars.into_iter().collect()
}

// ===========================================================================
// 1. Release-only workflow regression guard (#256 / decapod-validate.yml)
// ===========================================================================

#[test]
fn release_only_workflow_installs_decapod_before_cargo_test() {
    let repo_root = Path::new(env!("CARGO_MANIFEST_DIR"));
    let yml = fs::read_to_string(repo_root.join(".github/workflows/decapod-validate.yml"))
        .expect("read decapod-validate.yml");

    let cache_pos = yml
        .find("- name: Cache cargo-binstall and Decapod")
        .expect("Cache cargo-binstall and Decapod step present");
    let install_pos = yml
        .find("- name: Install Decapod")
        .expect("Install Decapod step present");
    let release_test_pos = yml
        .find("- name: Verify Rust and packaging tests (verified release-only PR)")
        .expect("Verify Rust and packaging tests (verified release-only PR) step present");

    assert!(
        cache_pos < install_pos && install_pos < release_test_pos,
        "decapod-validate.yml must cache and install decapod BEFORE release-only cargo test --locked"
    );

    // Ensure Install Decapod runs for release-only PRs (gated only on data_only != 'true').
    let install_block = &yml[install_pos..release_test_pos];
    assert!(
        install_block.contains("if: steps.classify.outputs.data_only != 'true' && steps.cache_decapod_tools.outputs.cache-hit != 'true'"),
        "Install Decapod must run whenever data_only != 'true' (including release_only PRs)"
    );
    assert!(
        !install_block.contains("release_only != 'true'"),
        "Install Decapod must not skip verified release-only PRs"
    );
}

#[test]
fn decapod_validate_workflow_pins_and_verifies_exact_decapod_version() {
    let repo_root = Path::new(env!("CARGO_MANIFEST_DIR"));
    let yml = fs::read_to_string(repo_root.join(".github/workflows/decapod-validate.yml"))
        .expect("read decapod-validate.yml");
    let agents_md = fs::read_to_string(repo_root.join("AGENTS.md")).expect("read AGENTS.md");

    let first_line = agents_md.lines().next().expect("AGENTS.md first line");
    let pinned_version = first_line
        .strip_prefix("<!-- decapod-release: ")
        .and_then(|s| s.strip_suffix(" -->"))
        .expect("AGENTS.md line 1 must declare <!-- decapod-release: X.Y.Z -->");
    let parts: Vec<&str> = pinned_version.split('.').collect();
    assert_eq!(
        parts.len(),
        3,
        "AGENTS.md decapod-release must be exact MAJOR.MINOR.PATCH semver, got {pinned_version:?}"
    );
    assert!(
        parts
            .iter()
            .all(|p| !p.is_empty() && p.bytes().all(|b| b.is_ascii_digit())),
        "AGENTS.md decapod-release must be numeric semver, got {pinned_version:?}"
    );

    let pin_pos = yml
        .find("- name: Resolve pinned Decapod version from AGENTS.md")
        .expect("Resolve pinned Decapod version step present");
    let cache_pos = yml
        .find("- name: Cache cargo-binstall and Decapod")
        .expect("Cache cargo-binstall and Decapod step present");
    let install_pos = yml
        .find("- name: Install Decapod")
        .expect("Install Decapod step present");
    let verify_pos = yml
        .find("- name: Verify pinned Decapod version")
        .expect("Verify pinned Decapod version step present");
    let validate_pos = yml
        .find("- name: Decapod Validate")
        .expect("Decapod Validate step present");

    assert!(
        pin_pos < cache_pos && cache_pos < install_pos && install_pos < verify_pos && verify_pos < validate_pos,
        "decapod-validate.yml must resolve pin -> cache -> install -> verify version -> run decapod validate"
    );

    let pin_block = &yml[pin_pos..cache_pos];
    assert!(
        pin_block.contains("decapod-release:") && pin_block.contains("AGENTS.md") && pin_block.contains("exit 1"),
        "Resolve pinned Decapod version step must parse AGENTS.md decapod-release and fail closed on invalid/missing version"
    );

    let cache_block = &yml[cache_pos..install_pos];
    assert!(
        cache_block.contains("steps.decapod_pin.outputs.version"),
        "Cache key must be keyed on the resolved pinned Decapod version"
    );

    let install_block = &yml[install_pos..verify_pos];
    assert!(
        install_block.contains(r#"cargo binstall --no-confirm --version "=${DECAPOD_VERSION}" decapod"#),
        "Install Decapod must pin exact --version \"=${{DECAPOD_VERSION}}\""
    );

    for line in yml.lines() {
        let trimmed = line.trim();
        if trimmed.contains("cargo binstall") && trimmed.contains("decapod") {
            assert!(
                trimmed.contains("--version"),
                "decapod-validate.yml must never invoke unpinned cargo binstall for decapod: {trimmed}"
            );
        }
    }

    let verify_block = &yml[verify_pos..validate_pos];
    assert!(
        verify_block.contains("decapod system version")
            && verify_block.contains(r#"[ "${INSTALLED_VERSION}" != "${DECAPOD_VERSION}" ]"#)
            && verify_block.contains("exit 1"),
        "Verify pinned Decapod version step must check `decapod system version` against DECAPOD_VERSION and fail closed on mismatch"
    );

    // Verify `decapod system version` output matches the line format parsed by the workflow.
    let ver_out = Command::new("decapod")
        .args(["system", "version"])
        .output()
        .expect("run decapod system version");
    assert!(ver_out.status.success(), "decapod system version must exit 0");
    let ver_stdout = String::from_utf8_lossy(&ver_out.stdout);
    let reported_version = ver_stdout
        .lines()
        .find_map(|line| line.strip_prefix("Decapod version: "))
        .expect("decapod system version must emit 'Decapod version: X.Y.Z'");
    let reported_parts: Vec<&str> = reported_version.trim().split('.').collect();
    assert_eq!(
        reported_parts.len(),
        3,
        "decapod system version must report MAJOR.MINOR.PATCH, got {reported_version:?}"
    );
    assert!(
        reported_parts
            .iter()
            .all(|p| !p.is_empty() && p.bytes().all(|b| b.is_ascii_digit())),
        "decapod system version must report numeric semver, got {reported_version:?}"
    );
}

// ===========================================================================
// 2. #137 PRISM Incremental-vs-Clean Recomputation Controls
//    (Branch Merge, Reverted Correction, Archived Source, Interrupted Refresh)
// ===========================================================================

#[test]
fn issue_137_incremental_vs_clean_branch_merge_revert_archive_interrupted() {
    let root = temp_dir("prism-137");
    let repo = init_store_with_remote(&root.0, "store");
    git(&repo, &["config", "memoria.storeId", "prism-137-store"]);

    // T1: Save initial battery experiment note on main.
    let n1 = cli(
        &repo,
        &["remember"],
        &Some(json!({
            "text": "Field trial battery telemetry measured lithium cell discharge endurance at 18 hours.",
            "source": "battery-lab-log",
            "time": 1_766_221_200u64,
            "labels": ["battery", "telemetry", "endurance"],
            "classification": full_14d(1, 1),
            "sync": true
        })),
        true,
    );
    assert_eq!(n1["remote_verified"], true);
    let battery_node_id = n1["node_ids"][0].as_u64().unwrap() as u32;
    let rev_t1 = git(&repo, &["rev-parse", "main"]);

    // Save multi-topic field report link at T1 (battery + accessibility passages).
    let link_text = concat!(
        "Section 1 Battery Telemetry: lithium cell discharge endurance reaches 18 hours under field telemetry loads.\n\n",
        "Section 2 Screen Reader Accessibility: braille keyboard focus navigation and tactile contrast controls reduce cognitive load."
    );
    let mut cache = RelevanceCache::new();
    let saved = save_link_in(
        &repo,
        &SaveLinkRequest {
            revision: rev_t1.clone(),
            link_id: Some("field-report-137".into()),
            url: Some("https://example.invalid/reports/field-137".into()),
            title: Some("Field Battery and Accessibility Report".into()),
            raw_text: link_text.into(),
            now: 1_766_221_200,
            user_commentary: Some("Saved for T1 battery endurance baselines.".into()),
            max_sensitivity: Some(2),
            skip_enrichment: false,
        },
        Some(&mut cache),
    )
    .expect("save link at T1");
    assert_eq!(saved["link_id"], "field-report-137");

    // -----------------------------------------------------------------------
    // Control A: BRANCH MERGE (divergent branch adding accessibility research
    //            reconciled onto main via a real Git merge commit)
    // -----------------------------------------------------------------------
    git(&repo, &["checkout", "-b", "branch-a11y", &rev_t1]);
    let n2 = cli(
        &repo,
        &["remember"],
        &Some(json!({
            "text": "Accessibility audit prioritizes braille keyboard focus navigation and tactile contrast controls for screen reader users.",
            "source": "accessibility-audit",
            "time": 1_766_307_600u64,
            "labels": ["accessibility", "braille", "tactile"],
            "classification": full_14d(1, 1),
            "sync": false
        })),
        true,
    );
    let a11y_node_id = n2["node_ids"][0].as_u64().unwrap() as u32;
    assert_ne!(a11y_node_id, battery_node_id);
    let a11y_commit = n2["pending_commit"]
        .as_str()
        .or_else(|| n2["head"].as_str())
        .expect("n2 pending/head commit")
        .to_owned();
    git(&repo, &["reset", "--hard", &a11y_commit]);

    git(&repo, &["checkout", "main"]);
    // Create an independent commit on main touching an unrelated non-note file so merge is a true 2-parent merge commit.
    fs::write(repo.join("NOTES.txt"), "main branch diverged commit\n").unwrap();
    git(&repo, &["add", "NOTES.txt"]);
    git(&repo, &["commit", "-m", "main: unrelated doc update"]);
    git(
        &repo,
        &["merge", "--no-ff", "branch-a11y", "-m", "merge branch-a11y into main"],
    );
    git(&repo, &["push", "origin", "main"]);
    let rev_merged = git(&repo, &["rev-parse", "main"]);
    // Confirm true 2-parent merge commit.
    let parents = git(&repo, &["rev-list", "--parents", "-n", "1", &rev_merged]);
    assert_eq!(
        parents.split_whitespace().count(),
        3,
        "expected true 2-parent merge commit: {parents}"
    );

    // Warm incremental cache vs clean recomputation across the branch merge.
    let diff_merge = what_changed_in(
        &repo,
        &WhatChangedRequest {
            link_id: "field-report-137".into(),
            from_revision: rev_t1.clone(),
            to_revision: rev_merged.clone(),
            max_sensitivity: Some(2),
            now: 1_766_307_600,
        },
        Some(&mut cache),
    )
    .expect("what_changed across branch merge");
    assert!(diff_merge.incremental_matches_clean);
    assert!(diff_merge.t0_preserved);
    assert!(diff_merge.source_unmodified);
    assert!(
        diff_merge.added_supporting_nodes.contains(&a11y_node_id),
        "merged accessibility note must appear in added_supporting_nodes: {diff_merge:?}"
    );

    // -----------------------------------------------------------------------
    // Control B: REVERTED CORRECTION (dismiss at T3, then non-destructively
    //            revert dismissal and prove incremental == clean & T0 intact)
    // -----------------------------------------------------------------------
    let dismissed = scoped_association_correction_in(
        &repo,
        "field-report-137",
        "project-battery-only",
        a11y_node_id,
        "Only track battery section during phase-1 review",
        1_766_310_000,
        &rev_merged,
    )
    .expect("apply scoped association dismissal");
    assert_eq!(dismissed["underlying_note_mutated"], false);
    assert_eq!(dismissed["t0_preserved"], true);

    let after_dismiss_inc = why_now_in(
        &repo,
        &WhyNowRequest {
            link_id: "field-report-137".into(),
            revision: rev_merged.clone(),
            max_sensitivity: Some(2),
            now: 1_766_310_100,
            record: false,
        },
        Some(&mut cache),
    )
    .expect("why_now after dismissal (incremental)");
    let after_dismiss_clean = why_now_in(
        &repo,
        &WhyNowRequest {
            link_id: "field-report-137".into(),
            revision: rev_merged.clone(),
            max_sensitivity: Some(2),
            now: 1_766_310_100,
            record: false,
        },
        None,
    )
    .expect("why_now after dismissal (clean)");
    assert_eq!(
        after_dismiss_inc["current_interpretation"]["supporting_evidence"],
        after_dismiss_clean["current_interpretation"]["supporting_evidence"]
    );
    let dismissed_support: BTreeSet<u32> = after_dismiss_inc["current_interpretation"]
        ["supporting_evidence"]
        .as_array()
        .unwrap()
        .iter()
        .map(|e| e["node_id"].as_u64().unwrap() as u32)
        .collect();
    assert!(!dismissed_support.contains(&a11y_node_id));
    assert!(dismissed_support.contains(&battery_node_id));

    // Revert the scoped correction non-destructively.
    let reverted = revert_association_correction_in(
        &repo,
        "field-report-137",
        "project-battery-only",
        a11y_node_id,
        "Phase-2 accessibility study resumed; restore association",
        1_766_315_000,
        &rev_merged,
    )
    .expect("revert scoped association dismissal");
    assert_eq!(reverted["was_dismissed"], true);
    assert_eq!(reverted["underlying_note_mutated"], false);
    assert_eq!(reverted["t0_preserved"], true);

    let after_revert_inc = why_now_in(
        &repo,
        &WhyNowRequest {
            link_id: "field-report-137".into(),
            revision: rev_merged.clone(),
            max_sensitivity: Some(2),
            now: 1_766_315_100,
            record: true,
        },
        Some(&mut cache),
    )
    .expect("why_now after revert (incremental)");
    let after_revert_clean = why_now_in(
        &repo,
        &WhyNowRequest {
            link_id: "field-report-137".into(),
            revision: rev_merged.clone(),
            max_sensitivity: Some(2),
            now: 1_766_315_100,
            record: false,
        },
        None,
    )
    .expect("why_now after revert (clean)");
    assert_eq!(
        after_revert_inc["current_interpretation"]["supporting_evidence"],
        after_revert_clean["current_interpretation"]["supporting_evidence"]
    );
    let restored_support: BTreeSet<u32> = after_revert_inc["current_interpretation"]
        ["supporting_evidence"]
        .as_array()
        .unwrap()
        .iter()
        .map(|e| e["node_id"].as_u64().unwrap() as u32)
        .collect();
    assert!(
        restored_support.contains(&a11y_node_id) && restored_support.contains(&battery_node_id),
        "reverted correction must restore accessibility support alongside battery support: {restored_support:?}"
    );
    // Both original T0 capture rationale, dismissal commentary, and revert commentary survive.
    let comments = after_revert_inc["user_commentary"].as_array().unwrap();
    assert!(comments.iter().any(|c| c["text"].as_str().unwrap().contains("T1 battery")));
    assert!(comments.iter().any(|c| c["text"].as_str().unwrap().contains("dismissed association")));
    assert!(comments.iter().any(|c| c["text"].as_str().unwrap().contains("[revert:scope:project-battery-only]")));

    // -----------------------------------------------------------------------
    // Control C: INTERRUPTED REFRESH (corrupted/truncated local mirror JSON +
    //            stale cache recovers automatically from canonical Git ref)
    // -----------------------------------------------------------------------
    let mirror_path = repo
        .join(".git")
        .join("memoria")
        .join("relevance")
        .join("field-report-137.json");
    assert!(mirror_path.exists());
    // Simulate mid-write crash leaving truncated corrupt JSON on disk.
    fs::write(&mirror_path, b"{\"schema_version\": 1, \"link_id\": \"field-report-137\", \"trun")
        .unwrap();

    let recovered_why_now = why_now_in(
        &repo,
        &WhyNowRequest {
            link_id: "field-report-137".into(),
            revision: rev_merged.clone(),
            max_sensitivity: Some(2),
            now: 1_766_316_000,
            record: false,
        },
        Some(&mut cache),
    )
    .expect("interrupted local mirror must recover cleanly from canonical refs/heads/memoria/relevance");
    let clean_after_interrupt = why_now_in(
        &repo,
        &WhyNowRequest {
            link_id: "field-report-137".into(),
            revision: rev_merged.clone(),
            max_sensitivity: Some(2),
            now: 1_766_316_000,
            record: false,
        },
        None,
    )
    .expect("clean recomputation after interrupted local mirror");
    assert_eq!(
        recovered_why_now["current_interpretation"]["supporting_evidence"],
        clean_after_interrupt["current_interpretation"]["supporting_evidence"]
    );
    let canonical_rec = load_record_canonical_only_in(&repo, "field-report-137").unwrap();
    assert_eq!(canonical_rec.link_id, "field-report-137");

    // -----------------------------------------------------------------------
    // Control D: ARCHIVED SOURCE
    //   (D1) Supporting note archived via `"archived"` label in Git graph ->
    //        excluded from active unsolicited suggestions (`archived` count),
    //        removed in `what_changed_in` with `incremental_matches_clean`,
    //        while direct `recall` & T0 `why_then_in` remain intact.
    //   (D2) Saved link itself archived via `archive_link_source_in` ->
    //        `why_now_in` returns Unknown (zero unsolicited suggestions) while
    //        `why_then_in` and `inspect_link_in` preserve T0 & source text.
    // -----------------------------------------------------------------------
    git(&repo, &["reset", "--hard", &rev_merged]);
    let graph_path = repo.join("note-data/graph");
    let mut graph: memoria::store::Graph =
        serde_json::from_slice(&fs::read(&graph_path).unwrap()).expect("parse note-data/graph");
    // Attach sequential "archived" label and Dormant attention without mutating or deleting the note blob.
    let archived_label_id = graph.labels.keys().copied().max().unwrap_or(0) + 1;
    graph.labels.insert(archived_label_id, "archived".into());
    graph
        .nodes
        .get_mut(&a11y_node_id)
        .unwrap()
        .labels
        .insert(archived_label_id);
    graph
        .attention
        .insert(a11y_node_id, memoria::store::Attention::Dormant);
    graph.postings = graph.index().unwrap();
    fs::write(&graph_path, serde_json::to_vec_pretty(&graph).unwrap()).unwrap();
    git(&repo, &["add", "note-data/graph"]);
    git(&repo, &["commit", "-m", "archive accessibility supporting note"]);
    git(&repo, &["push", "origin", "main"]);
    let rev_archived_note = git(&repo, &["rev-parse", "main"]);

    let diff_archived_note = what_changed_in(
        &repo,
        &WhatChangedRequest {
            link_id: "field-report-137".into(),
            from_revision: rev_merged.clone(),
            to_revision: rev_archived_note.clone(),
            max_sensitivity: Some(2),
            now: 1_766_320_000,
        },
        Some(&mut cache),
    )
    .expect("what_changed across archived supporting note");
    assert!(diff_archived_note.incremental_matches_clean);
    assert!(
        diff_archived_note
            .removed_supporting_nodes
            .contains(&a11y_node_id),
        "archived supporting note must drop from active suggestions: {diff_archived_note:?}"
    );
    let why_now_archived_note = why_now_in(
        &repo,
        &WhyNowRequest {
            link_id: "field-report-137".into(),
            revision: rev_archived_note.clone(),
            max_sensitivity: Some(2),
            now: 1_766_320_100,
            record: false,
        },
        Some(&mut cache),
    )
    .unwrap();
    assert_eq!(
        why_now_archived_note["excluded_evidence_reasons"]["archived"]
            .as_u64()
            .unwrap_or(0),
        1
    );
    // Direct lookup of the archived note still works under current permissions!
    let direct_recall = cli(
        &repo,
        &["recall"],
        &Some(json!({"query": "braille keyboard focus", "limit": 5})),
        true,
    );
    assert!(
        direct_recall["matches"]
            .as_array()
            .unwrap()
            .iter()
            .any(|m| {
                m.get("node_id")
                    .or_else(|| m.get("id"))
                    .and_then(Value::as_u64)
                    == Some(a11y_node_id as u64)
            }),
        "direct lookup of archived note must stay available under current permissions"
    );

    // Now archive the saved link source itself.
    let archived_link = archive_link_source_in(
        &repo,
        "field-report-137",
        "Report superseded by annual archive freeze",
        1_766_325_000,
        &rev_archived_note,
    )
    .expect("archive saved link source");
    assert_eq!(archived_link["source_archived"], true);
    assert_eq!(archived_link["t0_preserved"], true);

    let why_now_archived_link_inc = why_now_in(
        &repo,
        &WhyNowRequest {
            link_id: "field-report-137".into(),
            revision: rev_archived_note.clone(),
            max_sensitivity: Some(2),
            now: 1_766_325_100,
            record: false,
        },
        Some(&mut cache),
    )
    .unwrap();
    let why_now_archived_link_clean = why_now_in(
        &repo,
        &WhyNowRequest {
            link_id: "field-report-137".into(),
            revision: rev_archived_note.clone(),
            max_sensitivity: Some(2),
            now: 1_766_325_100,
            record: false,
        },
        None,
    )
    .unwrap();
    assert_eq!(
        why_now_archived_link_inc["current_interpretation"]["reason_state"],
        json!(ReasonState::Unknown)
    );
    assert_eq!(
        why_now_archived_link_inc["current_interpretation"]["supporting_evidence"],
        why_now_archived_link_clean["current_interpretation"]["supporting_evidence"]
    );
    assert!(why_now_archived_link_inc["current_interpretation"]["supporting_evidence"]
        .as_array()
        .unwrap()
        .is_empty());

    // Historical T0 why_then and direct inspect remain completely intact!
    let why_then = why_then_in(&repo, "field-report-137").unwrap();
    assert_eq!(why_then["source_unmodified"], true);
    assert_eq!(why_then["captured_revision"], rev_t1);
    assert_eq!(
        why_then["original_agent_interpretation"]["evaluated_revision"],
        rev_t1
    );
    let inspected = inspect_link_in(&repo, "field-report-137").unwrap();
    assert_eq!(inspected["record"]["source_archived"], true);
    assert!(inspected["record"]["source_material"]["passages"]
        .as_array()
        .unwrap()
        .len()
        >= 2);
}

// ===========================================================================
// 3. #167 Single-Dimension Tamper Matrix & #86 Evidence Payload Overhead
// ===========================================================================

#[test]
fn issue_167_single_dimension_tamper_matrix_and_evidence_overhead() {
    let root = temp_dir("tamper-167");
    let keys_dir = root.0.join("keys");
    fs::create_dir_all(&keys_dir).unwrap();
    let bot_key = keys_dir.join("bot_ana");
    let bot_pub = ssh_keygen(&root.0, &bot_key);

    let allowed_signers = root.0.join("allowed_signers");
    fs::write(&allowed_signers, format!("bot-ana@example.invalid {bot_pub}\n")).unwrap();

    let agent_bindings = root.0.join("agent_bindings.json");
    let write_bindings = |dedicated: bool| {
        fs::write(
            &agent_bindings,
            serde_json::to_vec_pretty(&json!({
                "schema_version": 1,
                "bindings": {
                    "bot-ana@example.invalid": {
                        "agent_identity": "agent:ana",
                        "dedicated_agent_key": dedicated
                    }
                }
            }))
            .unwrap(),
        )
        .unwrap();
    };
    write_bindings(true);

    let repo = init_store_with_remote(&root.0, "store");
    git(&repo, &["config", "memoria.storeId", "kestrel-167"]);
    configure_ssh_signing(&repo, "Bot Ana", "bot-ana@example.invalid", &bot_key);
    git(
        &repo,
        &[
            "config",
            "memoria.writerAllowedSigners",
            allowed_signers.to_str().unwrap(),
        ],
    );
    git(
        &repo,
        &[
            "config",
            "memoria.agentIdentityBindings",
            agent_bindings.to_str().unwrap(),
        ],
    );

    // Commit C1: signed note 1.
    let n1 = cli(
        &repo,
        &["remember"],
        &Some(json!({
            "text": "KESTREL-880 thermal calibration ceiling is 74 C under steady vacuum.",
            "source": "asserted-label-only",
            "time": 1_766_390_400u64,
            "labels": ["kestrel-880", "calibration"],
            "classification": full_14d(1, 1),
            "sync": true
        })),
        true,
    );
    assert_eq!(n1["remote_verified"], true);
    let node_id = n1["node_ids"][0].as_u64().unwrap();
    let rev_c1 = git(&repo, &["rev-parse", "main"]);
    let blob_c1 = git(&repo, &["rev-parse", &format!("{rev_c1}:note-data/{node_id}")]);

    let recall_c1 = cli(
        &repo,
        &["recall"],
        &Some(json!({"query": "KESTREL-880", "limit": 1, "revision": rev_c1})),
        true,
    );
    let prov_c1 = cli(
        &repo,
        &["provenance", &node_id.to_string(), &rev_c1],
        &None,
        true,
    );
    let ev_c1 = prov_c1["evidence"].clone();
    assert!(
        ev_c1.is_object(),
        "provenance must return inclusion evidence object: {prov_c1}"
    );

    // Baseline verification at C1: inclusion verified, writer verified, dedicated agent bound, current.
    let v_base = cli(
        &repo,
        &["verify-provenance"],
        &Some(json!({
            "evidence": ev_c1,
            "trusted_revision": rev_c1
        })),
        true,
    );
    assert_eq!(v_base["status"], "verified_inclusion");
    assert_eq!(v_base["writer_verified"], true);
    assert_eq!(v_base["verified_signing_principal"], "bot-ana@example.invalid");
    assert_eq!(v_base["agent_identity"], "agent:ana");
    assert_eq!(v_base["asserted_source_proves_writer"], false);
    assert_eq!(v_base["current_applicability"], "current");

    // -----------------------------------------------------------------------
    // Dimension 1: Vary ONLY ACCEPTED REVISION (identical displayed text,
    //              identical note-data/1 blob OID, valid C1 signature)
    // -----------------------------------------------------------------------
    let _unrelated = cli(
        &repo,
        &["remember"],
        &Some(json!({
            "text": "Unrelated warehouse inventory note leaving KESTREL-880 untouched.",
            "source": "inventory-bot",
            "time": 1_766_394_000u64,
            "labels": ["inventory"],
            "classification": full_14d(1, 0),
            "sync": true
        })),
        true,
    );
    let rev_c2 = git(&repo, &["rev-parse", "main"]);
    let blob_c2 = git(&repo, &["rev-parse", &format!("{rev_c2}:note-data/{node_id}")]);
    assert_eq!(
        blob_c1, blob_c2,
        "displayed text and note blob OID must remain identical across C1 -> C2"
    );

    // (1a) Presenting C1 evidence against trusted_revision C2 fails closed.
    let err_rev_pin = cli(
        &repo,
        &["verify-provenance"],
        &Some(json!({
            "evidence": ev_c1,
            "trusted_revision": rev_c2
        })),
        false,
    );
    assert!(
        err_rev_pin["error"]
            .as_str()
            .unwrap_or("")
            .contains("revision mismatch"),
        "expected revision mismatch error: {err_rev_pin}"
    );

    // (1b) Mutating ONLY evidence.revision to C2 while leaving C1 tree/graph fails closed.
    let mut ev_rev_only = ev_c1.clone();
    ev_rev_only["revision"] = json!(rev_c2);
    let err_rev_only = cli(
        &repo,
        &["verify-provenance"],
        &Some(json!({
            "evidence": ev_rev_only,
            "trusted_revision": rev_c2
        })),
        false,
    );
    assert!(
        err_rev_only["error"]
            .as_str()
            .unwrap_or("")
            .contains("record or graph binding mismatch"),
        "expected record or graph binding mismatch: {err_rev_only}"
    );

    // -----------------------------------------------------------------------
    // Dimension 2: Vary ONLY WRITER BINDING (exact same C1 revision, exact
    //              same displayed text, exact same evidence & valid SSH sig)
    // -----------------------------------------------------------------------
    // (2a) Switch agent binding from dedicated key to shared host key: writer principal stays
    //      verified, but bot `agent_identity` MUST NOT be attributed to a shared host key!
    write_bindings(false);
    let v_shared = cli(
        &repo,
        &["verify-provenance"],
        &Some(json!({
            "evidence": ev_c1,
            "trusted_revision": rev_c1
        })),
        true,
    );
    assert_eq!(v_shared["status"], "verified_inclusion");
    assert_eq!(v_shared["signature_status"], "verified");
    assert_eq!(v_shared["verified_signing_principal"], "bot-ana@example.invalid");
    assert_eq!(v_shared["writer_verified"], false);
    assert_eq!(v_shared["agent_binding_status"], "shared_or_unbound_signer");
    assert!(
        v_shared["agent_identity"].is_null(),
        "shared host key must never identify an individual bot: {v_shared}"
    );
    assert_ne!(
        v_shared["trust_policy"]["agent_identity_bindings_sha256"],
        v_base["trust_policy"]["agent_identity_bindings_sha256"]
    );

    // (2b) Revoke signer from owner allowed_signers while keeping C1 signature & text intact.
    fs::write(&allowed_signers, "").unwrap();
    let v_revoked = cli(
        &repo,
        &["verify-provenance"],
        &Some(json!({
            "evidence": ev_c1,
            "trusted_revision": rev_c1
        })),
        true,
    );
    assert_eq!(v_revoked["status"], "verified_inclusion");
    assert_eq!(v_revoked["writer_verified"], false);
    assert!(v_revoked["verified_signing_principal"].is_null());
    assert!(v_revoked["agent_identity"].is_null());

    // Restore trust policy for Dimension 3.
    fs::write(&allowed_signers, format!("bot-ana@example.invalid {bot_pub}\n")).unwrap();
    write_bindings(true);

    // -----------------------------------------------------------------------
    // Dimension 3: Vary ONLY RECORD / EDGE SCOPE (identical displayed text &
    //              blob OID, valid signature)
    // -----------------------------------------------------------------------
    // (3a) Single-field tamper on graph OID, presence mask, classification, and record_sha256.
    for (field, mut_fn) in [
        (
            "graph",
            Box::new(|e: &mut Value| {
                let flipped = flip_first_hex_char(e["graph"].as_str().unwrap());
                e["graph"] = json!(flipped);
            }) as Box<dyn Fn(&mut Value)>,
        ),
        (
            "presence",
            Box::new(|e: &mut Value| {
                let cur = e["presence"].as_u64().unwrap();
                e["presence"] = json!(cur ^ 1);
            }),
        ),
        (
            "classification.sensitivity",
            Box::new(|e: &mut Value| {
                e["classification"]["sensitivity"] = json!(3);
            }),
        ),
        (
            "record_sha256",
            Box::new(|e: &mut Value| {
                let flipped = flip_first_hex_char(e["record_sha256"].as_str().unwrap());
                e["record_sha256"] = json!(flipped);
            }),
        ),
    ] {
        let mut tampered = ev_c1.clone();
        mut_fn(&mut tampered);
        let err = cli(
            &repo,
            &["verify-provenance"],
            &Some(json!({
                "evidence": tampered,
                "trusted_revision": rev_c1
            })),
            false,
        );
        assert!(
            err["error"]
                .as_str()
                .unwrap_or("")
                .contains("record or graph binding mismatch"),
            "tampering {field} must fail closed: {err}"
        );
    }

    // (3b) Add a Supersedes edge (C3) and Withdraws edge (C4) targeting node 1 WITHOUT
    //      modifying `note-data/1` (identical displayed text & blob OID, valid C1 signature).
    let _superseding = cli(
        &repo,
        &["remember"],
        &Some(json!({
            "text": "KESTREL-880 thermal calibration ceiling corrected to 69 C under steady vacuum.",
            "source": "calibration-review",
            "time": 1_766_397_600u64,
            "labels": ["kestrel-880", "calibration"],
            "links": [{"kind": "supersedes", "target": node_id, "reason": "updated sensor curve", "source_revision": rev_c2}],
            "classification": full_14d(1, 1),
            "sync": true
        })),
        true,
    );
    let rev_c3 = git(&repo, &["rev-parse", "main"]);
    assert_eq!(
        blob_c1,
        git(&repo, &["rev-parse", &format!("{rev_c3}:note-data/{node_id}")]),
        "note-data/1 blob must stay identical when superseded via graph edge"
    );
    let prov_c3 = cli(
        &repo,
        &["provenance", &node_id.to_string(), &rev_c3],
        &None,
        true,
    );
    let ev_c3 = prov_c3["evidence"].clone();
    assert_ne!(ev_c3["graph"], ev_c1["graph"]);
    let v_c3 = cli(
        &repo,
        &["verify-provenance"],
        &Some(json!({
            "evidence": ev_c3,
            "trusted_revision": rev_c3
        })),
        true,
    );
    assert_eq!(v_c3["status"], "verified_inclusion");
    assert_eq!(v_c3["writer_verified"], true);
    assert_eq!(v_c3["current_applicability"], "superseded");

    // Also save a second signed note `node_id_w` so we independently test a pure Withdraws
    // edge without colliding with `node_id`'s Supersedes edge.
    let n1_w = cli(
        &repo,
        &["remember"],
        &Some(json!({
            "text": "KESTREL-880 secondary pressure baseline is 112 kPa before bench withdrawal.",
            "source": "asserted-label-only",
            "time": 1_766_399_000u64,
            "labels": ["kestrel-880", "pressure"],
            "classification": full_14d(1, 1),
            "sync": true
        })),
        true,
    );
    let node_id_w = n1_w["node_ids"][0].as_u64().unwrap();
    let rev_c3b = git(&repo, &["rev-parse", "main"]);
    let blob_w_before = git(&repo, &["rev-parse", &format!("{rev_c3b}:note-data/{node_id_w}")]);

    let _withdrawal = cli(
        &repo,
        &["remember"],
        &Some(json!({
            "text": "Withdraw KESTREL-880 secondary pressure reading after bench fault.",
            "source": "calibration-review",
            "time": 1_766_401_200u64,
            "labels": ["kestrel-880", "withdrawal"],
            "links": [{"kind": "withdraws", "target": node_id_w, "reason": "bench fault", "source_revision": rev_c3b}],
            "classification": full_14d(1, 1),
            "sync": true
        })),
        true,
    );
    let rev_c4 = git(&repo, &["rev-parse", "main"]);
    assert_eq!(
        blob_w_before,
        git(&repo, &["rev-parse", &format!("{rev_c4}:note-data/{node_id_w}")]),
        "note-data blob must stay identical when withdrawn via graph edge"
    );
    let prov_c4 = cli(
        &repo,
        &["provenance", &node_id_w.to_string(), &rev_c4],
        &None,
        true,
    );
    let v_c4 = cli(
        &repo,
        &["verify-provenance"],
        &Some(json!({
            "evidence": prov_c4["evidence"],
            "trusted_revision": rev_c4
        })),
        true,
    );
    assert_eq!(v_c4["status"], "verified_inclusion");
    assert_eq!(v_c4["writer_verified"], true);
    assert_eq!(v_c4["current_applicability"], "withdrawn");

    // -----------------------------------------------------------------------
    // #86 Evidence Payload Overhead Telemetry (bounded size & offline latency)
    // -----------------------------------------------------------------------
    let match_bytes = serde_json::to_vec(&recall_c1["matches"]).unwrap().len();
    let evidence_bytes = serde_json::to_vec(&recall_c1["evidence"]).unwrap().len();
    let inclusion_bytes = serde_json::to_vec(&ev_c1).unwrap().len();
    assert!(
        inclusion_bytes > 0 && inclusion_bytes <= 2_048,
        "per-record inclusion evidence must stay compact (<= 2 KiB), got {inclusion_bytes} B"
    );
    assert!(
        evidence_bytes <= 8_192,
        "limit-1 recall evidence block must stay bounded (<= 8 KiB), got {evidence_bytes} B"
    );

    let start = Instant::now();
    for _ in 0..5 {
        let ok = cli(
            &repo,
            &["verify-provenance"],
            &Some(json!({
                "evidence": ev_c1,
                "trusted_revision": rev_c1
            })),
            true,
        );
        assert_eq!(ok["status"], "verified_inclusion");
    }
    let avg_verify_ms = start.elapsed().as_secs_f64() * 1000.0 / 5.0;
    eprintln!(
        "ISSUE_167_OVERHEAD_TELEMETRY match_bytes={match_bytes} evidence_bytes={evidence_bytes} inclusion_bytes={inclusion_bytes} avg_verify_provenance_ms={avg_verify_ms:.2}"
    );
    assert!(
        avg_verify_ms < 5_000.0,
        "offline verify-provenance latency unexpectedly high: {avg_verify_ms:.2} ms"
    );
}

#[test]
fn reading_set_is_pinned_bounded_and_rechecks_current_visibility() {
    let fixture = temp_dir("reading");
    let repo = init_store_with_remote(&fixture.0, "choice");
    let node = |id: u32, payload: &str, edges: Value| {
        json!({
            "id":id,"payload":payload,"source":1,"time":1,"classification":full_14d(1,1),
            "context":{"provenance":format!("measurement-{id}"),"labels":[1],"edges":edges}
        })
    };
    let time = |observed: i64, known: Option<i64>| {
        json!({"temporal":{
            "observation_time":{"timestamp":observed,"precision":"second"},
            "known_at":{"timestamp":known,"precision":"second"},
            "valid_from":{"timestamp":10,"precision":"second"}
        }})
    };
    let capture = |branch: &str, nodes: Value, times: Value| {
        cli(
            &repo,
            &["capture"],
            &Some(json!({
                "version":2, "branch":branch, "base":git(&repo,&["rev-parse","HEAD"]),
                "sources":{"1":"lab"}, "times":{"1":"100"}, "labels":(if branch=="choice" {json!({"1":"topic"})} else {json!({})}),
                "nodes":nodes,"bitemporal":times
            })),
            true,
        )["commit"]
            .as_str()
            .unwrap()
            .to_owned()
    };
    let pin = capture(
        "choice",
        json!([
            node(1, "ALDER choose ü \"A\"", json!([])),
            node(2, "ALDER unknown clock", json!([])),
            node(3, "ALDER ambiguous", json!([])),
            node(4, "ALDER delayed", json!([])),
            node(
                5,
                "contrary observation",
                json!([{"kind":"contradicts","target":1}])
            ),
            node(6, "ALDER expired", json!([])),
        ]),
        json!({"1":time(100,Some(110)), "2":time(100,None),
        "3":time(300,Some(110)), "4":time(100,Some(300)), "5":time(50,Some(100)),
        "6":{"retention_until":150,"temporal":time(100,Some(110))["temporal"]}}),
    );
    let mut req =
        json!({"revision":pin,"cutoff":200,"max_bytes":1024,"query":"ALDER","max_sensitivity":1});
    let read = |op: &str, request: &Value, ok: bool| cli(&repo, &[op], &Some(request.clone()), ok);
    assert!(read("reading-set", &req, false)["error"]
        .as_str()
        .unwrap()
        .contains("UNACCEPTED"));
    git(&repo, &["merge", "--ff-only", &pin]);
    let first = read("reading-set", &req, true);
    assert_eq!(
        first["items"],
        json!([
            {"node_id":1,"payload":"ALDER choose ü \"A\""},
            {"node_id":5,"payload":"contrary observation"}
        ])
    );
    assert_eq!(first["recorded_retrieval"], false);
    assert!(!first.to_string().contains("delayed"));
    let later = capture(
        "later",
        json!([
            node(
                7,
                "ALDER corrected",
                json!([{"kind":"supersedes","target":1}])
            ),
            node(8, "ALDER unrelated", json!([]))
        ]),
        json!({"7":time(100,Some(400)),"8":time(500,Some(550))}),
    );
    git(&repo, &["merge", "--ff-only", &later]);
    assert_eq!(first, read("reading-set", &req, true));
    assert!(!first.to_string().contains(&later));
    assert_eq!(
        read("reading-reveal", &req, true)["items"],
        json!([
            {"node_id":4,"payload":"ALDER delayed"},{"node_id":7,"payload":"ALDER corrected"},
            {"node_id":8,"payload":"ALDER unrelated"}
        ])
    );
    let renamed = cli(
        &repo,
        &["capture"],
        &Some(json!({
            "version":2, "branch":"rename", "base":later,
            "rename_labels":{"1":"later-outcome-label"}
        })),
        true,
    );
    git(
        &repo,
        &["merge", "--ff-only", renamed["commit"].as_str().unwrap()],
    );
    assert_eq!(first, read("reading-set", &req, true));
    let budget = first.to_string().len();
    req["max_bytes"] = json!(budget + 1);
    assert_eq!(first, read("reading-set", &req, true));
    req["max_bytes"] = json!(budget);
    let small = read("reading-set", &req, true);
    assert!(small.to_string().len() < budget);
    req["max_bytes"] = json!(1);
    assert!(read("reading-set", &req, false)["error"]
        .as_str()
        .unwrap()
        .contains("BUDGET"));
    req["max_bytes"] = json!(1024);
    req["max_sensitivity"] = json!(0);
    for op in ["reading-set", "reading-reveal"] {
        assert_eq!(read(op, &req, true)["status"], "unknown");
    }
    req["max_sensitivity"] = json!(1);
    let withdrawal = capture(
        "withdrawal",
        json!([node(
            9,
            "withdrawn by owner",
            json!([{"kind":"withdraws","target":1}])
        )]),
        json!({"9":time(500,Some(600))}),
    );
    git(&repo, &["merge", "--ff-only", &withdrawal]);
    assert_eq!(read("reading-set", &req, true)["items"], json!([]));
    req["host_authority_revoked"] = json!(true);
    for op in ["reading-set", "reading-reveal"] {
        assert_eq!(read(op, &req, false)["error"], "READING_DENIED");
    }

    req["host_authority_revoked"] = json!(false);
    std::fs::create_dir_all(repo.join(".decapod")).unwrap();
    for backend in ["cloud", "darkmatter"] {
        std::fs::write(
            repo.join(".decapod/config.toml"),
            format!("[repo]\nbackend = \"{backend}\"\n"),
        )
        .unwrap();
        for op in ["reading-set", "reading-reveal"] {
            let error = read(op, &req, false);
            assert!(error["error"].as_str().unwrap().starts_with("CLOUD_"));
            assert!(error.get("items").is_none());
        }
    }
}
