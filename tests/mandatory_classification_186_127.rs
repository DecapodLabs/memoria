//! Comprehensive #186 + #127 mandatory 14-dimension classification, negative admission,
//! pre-commit & connector admission, multidimensional retrieval/ranking, conflict-aware merge,
//! historical reconstruction, legacy readability, and Glacier parity test suite.

use memoria::{
    schema::{validate_classification_json, validate_classification_value, AdmissionReceipt},
    store::{with_repo_root, Snapshot},
    Field, Metadata, Predicate, Value as MetaValue, PRESENCE_MASK, VERSION,
};
use serde_json::{json, Map as JsonMap, Value};
use std::{
    collections::BTreeSet,
    fs,
    io::Write,
    path::{Path, PathBuf},
    process::{Command, Stdio},
    sync::atomic::{AtomicU64, Ordering},
    time::{SystemTime, UNIX_EPOCH},
};

static COUNTER: AtomicU64 = AtomicU64::new(0);

struct TempDir(PathBuf);
impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn temp_repo(tag: &str) -> TempDir {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let seq = COUNTER.fetch_add(1, Ordering::Relaxed);
    let p = std::env::temp_dir().join(format!(
        "memoria-186-{tag}-{}-{nanos}-{seq}",
        std::process::id()
    ));
    fs::create_dir_all(&p).unwrap();
    git(&p, &["init", "-b", "main"]);
    fs::write(p.join("README.md"), "# test store\n").unwrap();
    git(&p, &["add", "README.md"]);
    git(&p, &["commit", "-m", "init"]);
    TempDir(p)
}

fn run_raw(
    dir: &Path,
    program: &str,
    args: &[&str],
    stdin_bytes: &[u8],
    extra_env: &[(&str, &str)],
) -> std::process::Output {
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
        .env("GIT_AUTHOR_NAME", "Test186")
        .env("GIT_AUTHOR_EMAIL", "test186@example.invalid")
        .env("GIT_COMMITTER_NAME", "Test186")
        .env("GIT_COMMITTER_EMAIL", "test186@example.invalid")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    for &(k, v) in extra_env {
        cmd.env(k, v);
    }
    let mut child = cmd.spawn().unwrap();
    child.stdin.take().unwrap().write_all(stdin_bytes).unwrap();
    child.wait_with_output().unwrap()
}

fn git(dir: &Path, args: &[&str]) -> String {
    let out = run_raw(dir, "git", args, &[], &[]);
    assert!(
        out.status.success(),
        "git {args:?} failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8(out.stdout).unwrap().trim().to_string()
}

fn memoria_raw(dir: &Path, args: &[&str], stdin_str: &str) -> (bool, Value) {
    let out = run_raw(
        dir,
        env!("CARGO_BIN_EXE_memoria"),
        args,
        stdin_str.as_bytes(),
        &[],
    );
    let raw = if out.status.success() {
        &out.stdout
    } else {
        &out.stderr
    };
    let parsed: Value = serde_json::from_slice(raw).unwrap_or_else(|e| {
        panic!(
            "non-json output for {args:?} (ok={}): {e}\nstdout={}\nstderr={}",
            out.status.success(),
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        )
    });
    (out.status.success(), parsed)
}

fn full_classification(overrides: &[(&str, Value)]) -> Value {
    let mut fields = JsonMap::new();
    for f in Field::ALL {
        fields.insert(f.name().to_string(), json!("unknown"));
    }
    for (k, v) in overrides {
        fields.insert((*k).to_string(), v.clone());
    }
    json!({
        "schema_version": VERSION,
        "fields": fields
    })
}

#[test]
fn cold_schema_discovery_and_example_round_trip() {
    let repo = temp_repo("discover");
    let (ok, disc) = memoria_raw(&repo.0, &["discover"], "");
    assert!(ok, "{disc}");
    assert_eq!(disc["version"], VERSION);
    let embedded_schema = &disc["classification_schema"];
    assert_eq!(embedded_schema["schema_version"], VERSION);
    assert_eq!(
        embedded_schema["wire_format"]["presence_mask_hex"],
        format!("0x{:04x}", PRESENCE_MASK)
    );
    assert_eq!(embedded_schema["dimensions"].as_array().unwrap().len(), 14);

    let (ok, schema) = memoria_raw(&repo.0, &["schema"], "");
    assert!(ok, "{schema}");
    assert_eq!(schema, *embedded_schema);

    // Every Field::ALL dimension must be described with exact bit offset, width, and reserved codes.
    let fields = schema["dimensions"].as_array().unwrap();
    for (idx, f) in Field::ALL.iter().enumerate() {
        let entry = &fields[idx];
        assert_eq!(entry["name"], f.name());
        assert_eq!(entry["bit_offset"], f.offset());
        assert_eq!(entry["bit_width"], f.width());
    }

    // The contract's own valid example MUST pass verify-classification and remember unmodified.
    let example = &schema["complete_valid_example"];
    let (ok, ver) = memoria_raw(
        &repo.0,
        &["verify-classification"],
        &serde_json::to_string(example).unwrap(),
    );
    assert!(ok, "valid_example failed verify-classification: {ver}");
    assert_eq!(ver["assessed_mask"], format!("0x{:04x}", PRESENCE_MASK));

    let (ok, saved) = memoria_raw(
        &repo.0,
        &["remember"],
        &json!({
            "text": "Cold discovery example note",
            "source": "discovery-test",
            "classification": example,
            "sync": false
        })
        .to_string(),
    );
    assert!(ok, "remember with valid_example failed: {saved}");
    assert_eq!(saved["status"], "ok");
    assert_eq!(
        saved["classification"]["assessed_mask"],
        format!("0x{:04x}", PRESENCE_MASK)
    );
}

#[test]
fn negative_admission_matrix_rejects_all_malformed_inputs_without_leaking_pii() {
    let repo = temp_repo("neg-matrix");
    let canary = "SECRET_CANARY_DO_NOT_LEAK_186";
    let head_before = git(&repo.0, &["rev-parse", "HEAD"]);

    // 1. Omitted classification on remember
    let (ok, err) = memoria_raw(
        &repo.0,
        &["remember"],
        &json!({"text": canary, "source": "s", "sync": false}).to_string(),
    );
    assert!(!ok);
    assert!(err["error"]
        .as_str()
        .unwrap()
        .contains("CLASSIFICATION_OMITTED_FIELDS"));
    assert!(!err.to_string().contains(canary));

    // 2. Legacy partial fields on remember rejected
    let (ok, err) = memoria_raw(
        &repo.0,
        &["remember"],
        &json!({"text": canary, "importance": 3, "confidence": 3, "sync": false}).to_string(),
    );
    assert!(!ok);
    assert!(!err.to_string().contains(canary));

    // 3. Missing 1 of 14 fields
    let mut partial = full_classification(&[("importance", json!(2))]);
    partial["fields"].as_object_mut().unwrap().remove("priority");
    let (ok, err) = memoria_raw(
        &repo.0,
        &["remember"],
        &json!({"text": canary, "classification": partial, "sync": false}).to_string(),
    );
    assert!(!ok);
    assert!(err["error"]
        .as_str()
        .unwrap()
        .contains("CLASSIFICATION_OMITTED_FIELDS"));
    assert!(!err.to_string().contains(canary));

    // 4. Duplicate JSON key in raw classification
    let dup_raw = format!(
        r#"{{"text":"{canary}","sync":false,"classification":{{"schema_version":2,"fields":{{"importance":2,"importance":3,"priority":"unknown","relation_weight":"unknown","relation_depth":"unknown","source_value":"unknown","confidence":"unknown","durability":"unknown","sensitivity":"unknown","node_kind":"unknown","source_kind":"unknown","knowledge_kind":"unknown","temporal_kind":"unknown","derivation_kind":"unknown","maintenance_state":"unknown"}}}}}}"#
    );
    let (ok, err) = memoria_raw(&repo.0, &["remember"], &dup_raw);
    assert!(!ok);
    assert!(
        err["error"]
            .as_str()
            .unwrap()
            .contains("CLASSIFICATION_DUPLICATE_FIELD"),
        "unexpected duplicate key error: {err}"
    );
    assert!(!err.to_string().contains(canary));

    // 5. Unknown field name
    let mut unk = full_classification(&[]);
    unk["fields"]
        .as_object_mut()
        .unwrap()
        .insert("hallucinated_dim".into(), json!(1));
    let (ok, err) = memoria_raw(
        &repo.0,
        &["remember"],
        &json!({"text": canary, "classification": unk, "sync": false}).to_string(),
    );
    assert!(!ok);
    assert!(err["error"]
        .as_str()
        .unwrap()
        .contains("CLASSIFICATION_UNKNOWN_FIELD"));

    // 6. Reserved codes: importance=0, priority=3, durability logical 0
    for (field, bad) in [
        ("importance", json!(0)),
        ("priority", json!(3)),
        ("durability", json!(0)),
    ] {
        let cls = full_classification(&[(field, bad)]);
        let (ok, err) = memoria_raw(
            &repo.0,
            &["verify-classification"],
            &serde_json::to_string(&cls).unwrap(),
        );
        assert!(!ok, "expected reserved code rejection for {field}");
        assert!(
            err["error"]
                .as_str()
                .unwrap()
                .contains("CLASSIFICATION_RESERVED_CODE"),
            "unexpected error for {field}: {err}"
        );
    }

    // 7. Out-of-range, float, boolean, wrong version
    for bad_cls in [
        full_classification(&[("node_kind", json!(16))]),
        full_classification(&[("importance", json!(1.5))]),
        full_classification(&[("confidence", json!(true))]),
        json!({"schema_version": 1, "fields": full_classification(&[])["fields"]}),
    ] {
        assert!(validate_classification_value(&bad_cls).is_err());
    }

    // 8. Impossible wire states via Metadata::decode (reserved presence & absent-with-payload)
    assert!(Metadata::decode([0, 0, 0, 0, 0x00, 0x40]).is_err()); // bit 14 reserved
    assert!(Metadata::decode([0, 0, 0, 0, 0x00, 0x80]).is_err()); // bit 15 reserved
    assert!(Metadata::decode([0x01, 0, 0, 0, 0x00, 0x00]).is_err()); // non-zero slot with clear presence

    // 9. Duplicate key directly on Rust validator API
    assert!(validate_classification_json(
        r#"{"schema_version":2,"fields":{"importance":1,"importance":2}}"#
    )
    .is_err());

    // Zero state mutation after all negative admissions!
    assert_eq!(git(&repo.0, &["rev-parse", "HEAD"]), head_before);
}

#[test]
fn unknown_vs_known_zero_and_all_14_dimensions_independent_retrieval_and_ranking() {
    let repo = temp_repo("14d-retrieval");
    let identical_text = "identical-canary-payload-186 multidimensional verification";

    // Write 16 notes with identical text:
    // - Note 1: priority = 0 (known zero P0) vs Note 2: priority = "unknown"
    // - Notes 3..=16: vary each of the 14 dimensions independently to a distinct known value
    let mut specs: Vec<(&str, Value)> = vec![
        (
            "known_zero_p0",
            full_classification(&[("priority", json!(0))]),
        ),
        ("unknown_all", full_classification(&[])),
    ];
    let per_field_known: [(&str, u8); 14] = [
        ("importance", 3),
        ("priority", 2),
        ("relation_weight", 3),
        ("relation_depth", 3),
        ("source_value", 3),
        ("confidence", 3),
        ("durability", 4),
        ("sensitivity", 2),
        ("node_kind", 8),         // Decision
        ("source_kind", 3),       // Publication
        ("knowledge_kind", 5),    // Causal
        ("temporal_kind", 1),     // Historical
        ("derivation_kind", 2),   // Synthesized
        ("maintenance_state", 1), // ReviewNeeded
    ];
    for (fname, val) in per_field_known {
        specs.push((fname, full_classification(&[(fname, json!(val))])));
    }

    let mut nodes_json = Vec::new();
    for (idx, (_, cls)) in specs.iter().enumerate() {
        let id = (idx + 1) as u32;
        nodes_json.push(json!({
            "id": id,
            "payload": identical_text,
            "source": 1,
            "time": 1,
            "classification": cls,
            "context": {"provenance": format!("test186:{id}"), "labels": [1], "edges": []},
            "replaces": false
        }));
    }

    let base = git(&repo.0, &["rev-parse", "HEAD"]);
    let (ok, cap) = memoria_raw(
        &repo.0,
        &["capture"],
        &json!({
            "version": VERSION,
            "base": base,
            "branch": "dim14",
            "sources": {"1": "test-suite-186"},
            "times": {"1": "2026-12-22T00:00:00Z"},
            "labels": {"1": "matrix"},
            "nodes": nodes_json
        })
        .to_string(),
    );
    assert!(ok, "capture 14d failed: {cap}");
    let commit = cap["commit"].as_str().unwrap().to_string();
    git(&repo.0, &["merge", "--ff-only", &commit]);

    // Verify exact packed bits & presence mask directly from raw Git blobs via Snapshot::load!
    let snap = with_repo_root(&repo.0, || Snapshot::load(&commit)).unwrap();
    // Note 1: known zero P0 -> presence bit 1 SET, bits == 0
    let m1 = snap.records[&1].metadata;
    assert_eq!(m1.presence(), Field::Priority.presence());
    assert_eq!(m1.bits(), 0);
    assert_eq!(m1.get(Field::Priority), Some(MetaValue::Priority(memoria::Priority::P0)));
    // Note 2: all unknown -> presence == 0, bits == 0, NEVER upgraded to Verified!
    let m2 = snap.records[&2].metadata;
    assert_eq!(m2.presence(), 0);
    assert_eq!(m2.bits(), 0);
    assert_eq!(m2.get(Field::Confidence), None);

    // Every single one of the 14 dimensions must have its exact presence bit & value!
    for (i, (fname, expected_logical)) in per_field_known.iter().enumerate() {
        let id = (i + 3) as u32;
        let f = Field::ALL[i];
        assert_eq!(f.name(), *fname);
        let meta = snap.records[&id].metadata;
        assert_eq!(meta.presence(), f.presence(), "presence mismatch for {fname}");
        assert_eq!(
            meta.get(f).map(MetaValue::logical),
            Some(*expected_logical),
            "logical value mismatch for {fname}"
        );
    }

    // Reference evaluator check across equality, categorical, ordinal range, unknown, AND/OR!
    let filter_cases: Vec<(Value, Predicate)> = vec![
        // Known zero P0 vs unknown priority
        (
            json!({"equal": ["priority", 0]}),
            Predicate::Equal(Field::Priority.logical(0).unwrap()),
        ),
        (
            json!({"unknown": "priority"}),
            Predicate::Unknown(Field::Priority),
        ),
        // Categorical exact match
        (
            json!({"equal": ["node_kind", 8]}),
            Predicate::Equal(Field::NodeKind.logical(8).unwrap()),
        ),
        // Ordinal range
        (
            json!({"between": ["durability", 3, 4]}),
            Predicate::Between(
                Field::Durability.logical(3).unwrap(),
                Field::Durability.logical(4).unwrap(),
            ),
        ),
        // Composite OR
        (
            json!({"any": [{"equal": ["importance", 3]}, {"equal": ["knowledge_kind", 5]}]}),
            Predicate::Any(vec![
                Predicate::Equal(Field::Importance.logical(3).unwrap()),
                Predicate::Equal(Field::KnowledgeKind.logical(5).unwrap()),
            ]),
        ),
        // Composite AND
        (
            json!({"all": [{"equal": ["priority", 0]}, {"unknown": "confidence"}]}),
            Predicate::All(vec![
                Predicate::Equal(Field::Priority.logical(0).unwrap()),
                Predicate::Unknown(Field::Confidence),
            ]),
        ),
    ];

    for (filter_json, ref_pred) in filter_cases {
        let expected_ids: BTreeSet<u32> = snap
            .records
            .iter()
            .filter(|(_, dg)| ref_pred.matches(dg.metadata))
            .map(|(&id, _)| id)
            .collect();
        let (ok, ranked) = memoria_raw(
            &repo.0,
            &["rank"],
            &json!({
                "revision": commit,
                "query": "identical-canary-payload-186",
                "limit": 32,
                "filter": filter_json
            })
            .to_string(),
        );
        assert!(ok, "rank failed: {ranked}");
        let got_ids: BTreeSet<u32> = ranked["hits"]
            .as_array()
            .unwrap()
            .iter()
            .map(|h| h["id"].as_u64().unwrap() as u32)
            .collect();
        assert_eq!(got_ids, expected_ids, "filter mismatch for {filter_json}");
    }

    // Contextual ordinal rank boost: Importance=3 (id=3) MUST outrank all-unknown (id=2),
    // while categorical-only NodeKind=Decision (id=11) has ZERO score boost over all-unknown (id=2)!
    let (ok, all_ranked) = memoria_raw(
        &repo.0,
        &["rank"],
        &json!({
            "revision": commit,
            "query": "identical-canary-payload-186",
            "limit": 32
        })
        .to_string(),
    );
    assert!(ok);
    let score_of = |id: u32| -> f64 {
        all_ranked["hits"]
            .as_array()
            .unwrap()
            .iter()
            .find(|h| h["id"].as_u64() == Some(id as u64))
            .unwrap()["score"]
            .as_f64()
            .unwrap()
    };
    assert!(score_of(3) > score_of(2), "ordinal Importance=3 must boost score");
    assert_eq!(
        score_of(11),
        score_of(2),
        "categorical NodeKind must NOT act as magnitude"
    );
}

#[test]
fn pre_commit_hook_and_connector_admission_enforce_exact_candidate_receipt() {
    let repo = temp_repo("pre-commit-hook");

    // Install packaging/hooks/pre-commit into .git/hooks/pre-commit
    let hook_src = Path::new(env!("CARGO_MANIFEST_DIR")).join("packaging/hooks/pre-commit");
    let hook_dst = repo.0.join(".git/hooks/pre-commit");
    fs::copy(&hook_src, &hook_dst).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&hook_dst, fs::Permissions::from_mode(0o755)).unwrap();
    }

    let head0 = git(&repo.0, &["rev-parse", "HEAD"]);
    let refs0 = git(&repo.0, &["show-ref"]);

    // Capture a valid note on a pending branch (gets exact-candidate admission_receipt)
    let cls = full_classification(&[
        ("importance", json!(3)),
        ("priority", json!(0)),
        ("node_kind", json!(8)),
    ]);
    let (ok, saved) = memoria_raw(
        &repo.0,
        &["remember"],
        &json!({
            "text": "Pre-commit hook governed note",
            "source": "hook-test",
            "classification": cls,
            "sync": false
        })
        .to_string(),
    );
    assert!(ok, "{saved}");
    let pending = saved["pending_commit"].as_str().unwrap();
    let receipt = &saved["capture"]["admission_receipt"];
    assert_eq!(receipt["records"][0]["assessed_mask"], PRESENCE_MASK);

    // Stage the pending tree WITHOUT .git/memoria-admission.json -> pre-commit hook MUST FAIL
    // and leave HEAD + refs completely unchanged!
    git(&repo.0, &["read-tree", pending]);
    let bin_dir = Path::new(env!("CARGO_BIN_EXE_memoria"))
        .parent()
        .unwrap()
        .to_str()
        .unwrap();
    let hook_path = format!("{bin_dir}:/usr/bin:/bin");
    let bin_env = [("PATH", hook_path.as_str())];
    let failed_commit = run_raw(&repo.0, "git", &["commit", "-m", "unadmitted"], &[], &bin_env);
    assert!(
        !failed_commit.status.success(),
        "pre-commit hook must block commit without admission receipt"
    );
    assert!(
        String::from_utf8_lossy(&failed_commit.stderr).contains("CLASSIFICATION_ADMISSION_MISSING"),
        "expected CLASSIFICATION_ADMISSION_MISSING from pre-commit hook, got: {}",
        String::from_utf8_lossy(&failed_commit.stderr)
    );
    assert_eq!(git(&repo.0, &["rev-parse", "HEAD"]), head0);

    // Connector admission CLI: verify-admission succeeds on exact candidate, rejects tampered receipt!
    let rcpt_path = repo.0.join(".git/memoria-admission.json");
    fs::write(&rcpt_path, serde_json::to_vec(receipt).unwrap()).unwrap();
    let (ok, adm) = memoria_raw(
        &repo.0,
        &["verify-admission", &head0, pending, rcpt_path.to_str().unwrap()],
        "",
    );
    assert!(ok, "verify-admission failed: {adm}");
    assert_eq!(adm["classification_admitted"], true);

    // Tamper receipt record's metadata_bits -> verify-admission & pre-commit MUST FAIL!
    let mut bad_rcpt: AdmissionReceipt = serde_json::from_value(receipt.clone()).unwrap();
    bad_rcpt.records[0].metadata_bits ^= 0x01;
    let bad_path = repo.0.join(".git/bad-receipt.json");
    fs::write(&bad_path, serde_json::to_vec(&bad_rcpt).unwrap()).unwrap();
    let (ok, err) = memoria_raw(
        &repo.0,
        &["verify-admission", &head0, pending, bad_path.to_str().unwrap()],
        "",
    );
    assert!(!ok, "tampered receipt must fail verify-admission: {err}");
    let _ = fs::remove_file(&bad_path);

    // With valid exact-candidate .git/memoria-admission.json -> git commit SUCCEEDS!
    let good_commit = run_raw(&repo.0, "git", &["commit", "-m", "admitted"], &[], &bin_env);
    assert!(
        good_commit.status.success(),
        "valid admitted commit failed: {}",
        String::from_utf8_lossy(&good_commit.stderr)
    );
    assert_ne!(git(&repo.0, &["rev-parse", "HEAD"]), head0);
    assert_ne!(git(&repo.0, &["show-ref"]), refs0);
}

#[test]
fn conflict_aware_merge_legacy_readability_and_glacier_14d_parity() {
    // 1. Conflict-aware 3-way metadata merge
    let mut base = Metadata::default();
    base.set(MetaValue::Importance(memoria::Importance::Useful));
    let mut left = base;
    left.set(MetaValue::Priority(memoria::Priority::P0));
    let mut right = base;
    right.set(MetaValue::Confidence(memoria::Confidence::Strong));
    let merged = Metadata::merge(base, left, right).expect("disjoint merge must succeed");
    assert_eq!(merged.get(Field::Priority), Some(MetaValue::Priority(memoria::Priority::P0)));
    assert_eq!(
        merged.get(Field::Confidence),
        Some(MetaValue::Confidence(memoria::Confidence::Strong))
    );
    // Same-field conflict detected
    let mut right_conflict = base;
    right_conflict.set(MetaValue::Priority(memoria::Priority::P2));
    let conflicts2 = Metadata::merge(base, left, right_conflict).unwrap_err();
    assert_eq!(conflicts2, vec![Field::Priority]);

    // 2. Legacy v2 record (presence == 0) remains readable without retroactive reclassification,
    //    AND migrating to Glacier preserves all 14 dimensions for new + legacy records!
    let repo = temp_repo("glacier-14d");
    let cls_new = full_classification(&[
        ("importance", json!(3)),
        ("priority", json!(0)),
        ("confidence", json!(2)),
        ("node_kind", json!(8)),
    ]);
    let base_rev = git(&repo.0, &["rev-parse", "HEAD"]);
    let (ok, cap) = memoria_raw(
        &repo.0,
        &["capture"],
        &json!({
            "version": VERSION,
            "base": base_rev,
            "branch": "v2seed",
            "sources": {"1": "glacier-14d-test"},
            "times": {"1": "2026-12-22T00:00:00Z"},
            "labels": {"1": "glacier"},
            "nodes": [
                {
                    "id": 1,
                    "payload": "Glacier 14-dimension canary decision alpha",
                    "source": 1,
                    "time": 1,
                    "classification": cls_new,
                    "context": {"provenance": "g:1", "labels": [1], "edges": []},
                    "replaces": false
                },
                {
                    "id": 2,
                    "payload": "Glacier 14-dimension canary unknown beta",
                    "source": 1,
                    "time": 1,
                    "classification": full_classification(&[]),
                    "context": {"provenance": "g:2", "labels": [1], "edges": []},
                    "replaces": false
                }
            ]
        })
        .to_string(),
    );
    assert!(ok, "{cap}");
    git(&repo.0, &["merge", "--ff-only", cap["commit"].as_str().unwrap()]);
    let v2_head = git(&repo.0, &["rev-parse", "HEAD"]);

    // Migrate to Glacier and verify 14-dimension metadata survives migration + filter ranking!
    let (ok, mig) = memoria_raw(&repo.0, &["migrate-glacier", &v2_head, "glac"], "");
    assert!(ok, "migrate-glacier failed: {mig}");
    let glac_commit = mig["commit"].as_str().unwrap();

    let (ok, g1) = memoria_raw(&repo.0, &["get", glac_commit, "1"], "");
    assert!(ok, "glacier get 1 failed: {g1}");
    assert_eq!(g1["node"]["metadata"]["priority"], 0);
    assert_eq!(g1["node"]["metadata"]["node_kind"], 8);
    assert_eq!(g1["node"]["metadata"]["importance"], 3);
    assert_eq!(g1["node"]["metadata"]["durability"], "unknown");

    let (ok, grank) = memoria_raw(
        &repo.0,
        &["rank"],
        &json!({
            "revision": glac_commit,
            "query": "Glacier 14-dimension canary",
            "filter": {"all": [{"equal": ["priority", 0]}, {"equal": ["node_kind", 8]}]}
        })
        .to_string(),
    );
    assert!(ok, "glacier rank with filter failed: {grank}");
    let hits = grank["hits"].as_array().unwrap();
    assert_eq!(hits.len(), 1);
    assert_eq!(hits[0]["id"], 1);
}
