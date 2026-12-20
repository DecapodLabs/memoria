//! Integration tests for #30 (portable export/exit), #28 (privacy audit & redaction),
//! #15 (deduplication), and #24 (contradictions & supersession anomalies).
use memoria::codec::{gzip_decompress, tar_extract};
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
        .env("GIT_AUTHOR_NAME", "Fixture")
        .env("GIT_AUTHOR_EMAIL", "test@example.invalid")
        .env("GIT_COMMITTER_NAME", "Fixture")
        .env("GIT_COMMITTER_EMAIL", "test@example.invalid")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    child.stdin.take().unwrap().write_all(input).unwrap();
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
        .into()
}

fn cli(p: &Path, args: &[&str], input: &Value, ok: bool) -> Value {
    let bytes = if input.is_null() {
        Vec::new()
    } else {
        serde_json::to_vec(input).unwrap()
    };
    serde_json::from_slice(&run(p, env!("CARGO_BIN_EXE_memoria"), args, &bytes, ok)).unwrap()
}

fn temp_repo(label: &str) -> Fixture {
    let nonce = SystemTime::now()
        .duration_since(SystemTime::UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let seq = COUNTER.fetch_add(1, Ordering::Relaxed);
    let p = std::env::temp_dir().join(format!(
        "memoria-life-{label}-{}-{nonce}-{seq}",
        std::process::id()
    ));
    fs::create_dir(&p).unwrap();
    let fixture = Fixture(p.clone());
    git(&p, &["init", "-q", "-b", "main"]);
    fs::write(p.join("README.md"), "life").unwrap();
    git(&p, &["add", "."]);
    git(&p, &["commit", "-qm", "initial"]);
    fixture
}

#[test]
fn export_privacy_redact_dedupe_and_contradictions() {
    let fix = temp_repo("all");
    let p = &fix.0;
    let base = git(p, &["rev-parse", "HEAD"]);

    let cap = cli(
        p,
        &["capture"],
        &json!({
            "version": 2,
            "base": base,
            "branch": "seed",
            "sources": {"1": "notes"},
            "times": {"1": "2026-12-19"},
            "labels": {"1": "Policy"},
            "nodes": [
                {
                    "id": 1,
                    "payload": "Weekly review is on Tuesday at 09:30 Pacific.",
                    "source": 1, "time": 1,
                    "metadata": {"sensitivity": 0, "durability": 3, "maintenance_state": 0},
                    "context": {"provenance": "m1", "labels": [1], "edges": []}
                },
                {
                    "id": 2,
                    "payload": "Weekly review is on Tuesday at 09:30 Pacific!",
                    "source": 1, "time": 1,
                    "metadata": {"sensitivity": 0, "durability": 3, "maintenance_state": 0},
                    "context": {"provenance": "m2", "labels": [1], "edges": []}
                },
                {
                    "id": 3,
                    "payload": "Weekly review moved to Thursday at 09:30 Pacific.",
                    "source": 1, "time": 1,
                    "metadata": {"sensitivity": 1, "durability": 3, "maintenance_state": 0},
                    "context": {
                        "provenance": "m3",
                        "labels": [1],
                        "edges": [
                            {"kind": "contradicts", "target": 1},
                            {"kind": "supersedes", "target": 2}
                        ]
                    }
                },
                {
                    "id": 4,
                    "payload": "RESTRICTED_SECRET_TOKEN_XYZ never export publicly.",
                    "source": 1, "time": 1,
                    "metadata": {"sensitivity": 3, "durability": 1, "maintenance_state": 0},
                    "context": {"provenance": "m4", "labels": [1], "edges": []}
                }
            ]
        }),
        true,
    );
    git(p, &["merge", "--ff-only", cap["branch"].as_str().unwrap()]);

    // 1. #30 Portable export: JSON, Markdown, and `.tar.gz` bundle with sensitivity filter!
    let exp_json = cli(p, &["export", "HEAD", "json"], &Value::Null, true);
    assert_eq!(exp_json["export"]["exported_nodes"], 4);

    let out_tar = p.join("exit-bundle.tar.gz");
    let exp_tar = cli(
        p,
        &["export", "HEAD", "tar.gz", out_tar.to_str().unwrap(), "1"],
        &Value::Null,
        true,
    );
    assert_eq!(exp_tar["exported_nodes"], 3);
    assert_eq!(exp_tar["excluded_by_sensitivity"], 1);
    let raw_tar = gzip_decompress(&fs::read(&out_tar).unwrap()).unwrap();
    let files = tar_extract(&raw_tar).unwrap();
    assert!(files.contains_key("manifest.json"));
    assert!(files.contains_key("export.json"));
    assert!(files.contains_key("export.md"));
    let md = String::from_utf8(files["export.md"].clone()).unwrap();
    assert!(!md.contains("RESTRICTED_SECRET_TOKEN_XYZ"));

    // 2. #28 Privacy audit & redaction (honestly reporting Git history retention).
    let audit = cli(p, &["privacy-audit", "HEAD"], &Value::Null, true);
    assert_eq!(audit["total_nodes"], 4);
    assert_eq!(audit["by_sensitivity"]["restricted"], json!([4]));

    let red = cli(p, &["redact", "HEAD", "4", "redact-4"], &Value::Null, true);
    assert_eq!(red["redacted_node_id"], 4);
    assert_eq!(red["history_retained_in_git"], true);
    git(p, &["merge", "--ff-only", red["branch"].as_str().unwrap()]);
    let audit2 = cli(p, &["privacy-audit", "HEAD"], &Value::Null, true);
    assert_eq!(audit2["redacted_nodes"], json!([4]));

    // 3. #15 Deduplication detects exact duplicate group [1, 2] without mutating state.
    let ded = cli(p, &["dedupe", "HEAD"], &Value::Null, true);
    assert_eq!(ded["exact_groups"].as_array().unwrap().len(), 1);
    assert_eq!(ded["exact_groups"][0]["canonical_keeper"], 1);
    assert_eq!(ded["exact_groups"][0]["duplicates"], json!([2]));

    // 4. #24 Contradictions detects active contradiction (3 -> 1) and supersession anomaly (3 -> 2 still active).
    let contr = cli(p, &["contradictions", "HEAD"], &Value::Null, true);
    assert_eq!(contr["active_contradictions"].as_array().unwrap().len(), 1);
    assert_eq!(contr["supersession_anomalies"].as_array().unwrap().len(), 1);
    assert_eq!(contr["supersession_chains"].as_array().unwrap().len(), 1);
}

#[test]
fn filtered_export_enforces_privacy_boundary_across_all_surfaces() {
    let fix = temp_repo("filtered-export-83");
    let p = &fix.0;
    let base = git(p, &["rev-parse", "HEAD"]);

    let cap = cli(
        p,
        &["capture"],
        &json!({
            "version": 2,
            "base": base,
            "branch": "seed-83",
            "sources": {
                "1": "https://public.example.invalid/handbook",
                "2": "https://canary-restricted-source.invalid/project-omega",
                "3": "https://canary-unclassified-source.invalid/draft"
            },
            "times": {
                "1": "2026-12-19T10:00:00Z",
                "2": "2026-12-19T23:59:59Z-CANARY-RESTRICTED-TIME",
                "3": "2026-12-19T11:11:11Z-CANARY-UNCLASSIFIED-TIME"
            },
            "labels": {
                "1": "SharedTopic",
                "2": "CANARY_RESTRICTED_LABEL",
                "3": "PublicOnly",
                "4": "CANARY_UNCLASSIFIED_LABEL"
            },
            "nodes": [
                {
                    "id": 1,
                    "payload": "Public architecture note referencing shared topic.",
                    "source": 1, "time": 1,
                    "metadata": {"sensitivity": 0, "durability": 3, "maintenance_state": 0},
                    "context": {
                        "provenance": "pub-prov-1",
                        "labels": [1, 3],
                        "edges": [
                            {"kind": "CANARY_CROSS_EDGE", "target": 2},
                            {"kind": "supports", "target": 4}
                        ]
                    }
                },
                {
                    "id": 2,
                    "payload": "CANARY_RESTRICTED_PAYLOAD confidential token alpha.",
                    "source": 2, "time": 2,
                    "metadata": {"sensitivity": 3, "durability": 1, "maintenance_state": 0},
                    "context": {
                        "provenance": "CANARY_RESTRICTED_PROVENANCE",
                        "labels": [1, 2],
                        "edges": [{"kind": "related", "target": 1}]
                    }
                },
                {
                    "id": 3,
                    "payload": "CANARY_UNCLASSIFIED_PAYLOAD without sensitivity field.",
                    "source": 3, "time": 3,
                    "metadata": {"durability": 2, "maintenance_state": 0},
                    "context": {
                        "provenance": "CANARY_UNCLASSIFIED_PROVENANCE",
                        "labels": [4],
                        "edges": []
                    }
                },
                {
                    "id": 4,
                    "payload": "Second public note for valid intra-boundary edge.",
                    "source": 1, "time": 1,
                    "metadata": {"sensitivity": 0, "durability": 3, "maintenance_state": 0},
                    "context": {
                        "provenance": "pub-prov-4",
                        "labels": [3],
                        "edges": []
                    }
                }
            ]
        }),
        true,
    );
    git(p, &["merge", "--ff-only", cap["branch"].as_str().unwrap()]);

    // Rename labels to create aliases: shared alias (must survive) and restricted alias (must be dropped).
    let base2 = git(p, &["rev-parse", "HEAD"]);
    let rename = cli(
        p,
        &["capture"],
        &json!({
            "version": 2,
            "base": base2,
            "branch": "rename-83",
            "rename_labels": {
                "1": "SharedTopicRenamed",
                "2": "CANARY_RESTRICTED_LABEL_RENAMED"
            }
        }),
        true,
    );
    git(p, &["merge", "--ff-only", rename["branch"].as_str().unwrap()]);

    let canaries = [
        "canary-restricted-source.invalid",
        "CANARY-RESTRICTED-TIME",
        "CANARY_RESTRICTED_LABEL",
        "CANARY_RESTRICTED_LABEL_RENAMED",
        "CANARY_CROSS_EDGE",
        "CANARY_RESTRICTED_PAYLOAD",
        "CANARY_RESTRICTED_PROVENANCE",
        "canary-unclassified-source.invalid",
        "CANARY-UNCLASSIFIED-TIME",
        "CANARY_UNCLASSIFIED_LABEL",
        "CANARY_UNCLASSIFIED_PAYLOAD",
        "CANARY_UNCLASSIFIED_PROVENANCE",
    ];

    // 1. Filtered JSON export (max_sensitivity = 0): public_safe only.
    let json_path = p.join("filtered.json");
    let json_cmd = cli(
        p,
        &["export", "HEAD", "json", json_path.to_str().unwrap(), "0"],
        &Value::Null,
        true,
    );
    let json_cmd_str = serde_json::to_string(&json_cmd).unwrap();
    let json_body = fs::read_to_string(&json_path).unwrap();
    for canary in &canaries {
        assert!(!json_cmd_str.contains(canary), "JSON cmd leaked canary: {canary}");
        assert!(!json_body.contains(canary), "JSON export leaked canary: {canary}");
    }
    let parsed: Value = serde_json::from_str(&json_body).unwrap();
    assert_eq!(parsed["exported_nodes"], 2);
    assert_eq!(parsed["excluded_by_sensitivity"], 2);
    assert_eq!(parsed["sources"].as_object().unwrap().len(), 1);
    assert!(parsed["sources"].get("1").is_some());
    assert_eq!(parsed["times"].as_object().unwrap().len(), 1);
    assert!(parsed["times"].get("1").is_some());
    assert_eq!(parsed["labels"].as_object().unwrap().len(), 2);
    assert_eq!(parsed["labels"]["1"], "SharedTopicRenamed");
    assert_eq!(parsed["labels"]["3"], "PublicOnly");
    // Shared alias survives; restricted alias is dropped.
    assert_eq!(parsed["aliases"].as_object().unwrap().len(), 1);
    assert_eq!(parsed["aliases"]["sharedtopic"], 1);
    // All retained node references resolve and dangling cross-boundary edge is removed.
    let nodes = parsed["nodes"].as_array().unwrap();
    assert_eq!(nodes.len(), 2);
    let node1 = nodes.iter().find(|n| n["id"] == 1).unwrap();
    let edges1 = node1["edges"].as_array().unwrap();
    assert_eq!(edges1.len(), 1);
    assert_eq!(edges1[0]["target"], 4);
    assert_eq!(edges1[0]["kind"], "supports");

    // 2. Filtered Markdown export (max_sensitivity = 0).
    let md_path = p.join("filtered.md");
    let md_cmd = cli(
        p,
        &["export", "HEAD", "markdown", md_path.to_str().unwrap(), "0"],
        &Value::Null,
        true,
    );
    let md_cmd_str = serde_json::to_string(&md_cmd).unwrap();
    let md_body = fs::read_to_string(&md_path).unwrap();
    for canary in &canaries {
        assert!(!md_cmd_str.contains(canary), "MD cmd leaked canary: {canary}");
        assert!(!md_body.contains(canary), "MD export leaked canary: {canary}");
    }
    assert!(md_body.contains("Public architecture note referencing shared topic."));
    assert!(md_body.contains("SharedTopicRenamed"));
    assert!(md_body.contains("supports -> 4"));
    assert!(!md_body.contains("-> 2"));

    // 3. Filtered tar.gz archive export: inspect EVERY decompressed member.
    let tar_path = p.join("filtered.tar.gz");
    let tar_cmd = cli(
        p,
        &["export", "HEAD", "tar.gz", tar_path.to_str().unwrap(), "0"],
        &Value::Null,
        true,
    );
    let tar_cmd_str = serde_json::to_string(&tar_cmd).unwrap();
    for canary in &canaries {
        assert!(!tar_cmd_str.contains(canary), "tar cmd leaked canary: {canary}");
    }
    let raw_tar = gzip_decompress(&fs::read(&tar_path).unwrap()).unwrap();
    let members = tar_extract(&raw_tar).unwrap();
    assert_eq!(members.len(), 3);
    for (name, bytes) in &members {
        let text = String::from_utf8(bytes.clone()).unwrap();
        for canary in &canaries {
            assert!(
                !text.contains(canary),
                "tar member {name} leaked canary: {canary}"
            );
        }
    }

    // 4. Filter allowing zero notes (new repo with only sensitivity=2 and unset).
    let fix_zero = temp_repo("filtered-zero-83");
    let pz = &fix_zero.0;
    let bz = git(pz, &["rev-parse", "HEAD"]);
    let cz = cli(
        pz,
        &["capture"],
        &json!({
            "version": 2,
            "base": bz,
            "branch": "seed-zero",
            "sources": {"1": "https://canary-zero-source.invalid/secret"},
            "times": {"1": "2026-12-19T00:00:00Z-CANARY-ZERO"},
            "labels": {"1": "CANARY_ZERO_LABEL"},
            "nodes": [{
                "id": 1,
                "payload": "CANARY_ZERO_PAYLOAD",
                "source": 1, "time": 1,
                "metadata": {"sensitivity": 2, "maintenance_state": 0},
                "context": {"provenance": "CANARY_ZERO_PROV", "labels": [1], "edges": []}
            }]
        }),
        true,
    );
    git(pz, &["merge", "--ff-only", cz["branch"].as_str().unwrap()]);
    let zero_json = pz.join("zero.json");
    let zero_cmd = cli(
        pz,
        &["export", "HEAD", "json", zero_json.to_str().unwrap(), "0"],
        &Value::Null,
        true,
    );
    assert_eq!(zero_cmd["exported_nodes"], 0);
    assert_eq!(zero_cmd["excluded_by_sensitivity"], 1);
    let zero_body = fs::read_to_string(&zero_json).unwrap();
    assert!(!zero_body.contains("CANARY_ZERO"));
    let zero_doc: Value = serde_json::from_str(&zero_body).unwrap();
    assert_eq!(zero_doc["nodes"].as_array().unwrap().len(), 0);
    assert!(zero_doc["sources"].as_object().unwrap().is_empty());
    assert!(zero_doc["times"].as_object().unwrap().is_empty());
    assert!(zero_doc["labels"].as_object().unwrap().is_empty());
    assert!(zero_doc["aliases"].as_object().unwrap().is_empty());

    // 5. Fail closed when sensitivity policy cannot be evaluated (out-of-range max_sensitivity).
    let bad_err = cli(
        p,
        &["export", "HEAD", "json", json_path.to_str().unwrap(), "4"],
        &Value::Null,
        false,
    );
    assert!(bad_err["error"].as_str().unwrap().contains("max_sensitivity"));

    // 6. Unfiltered export preserves full fidelity (all 4 nodes, all dictionaries, all edges).
    let full = cli(p, &["export", "HEAD", "json"], &Value::Null, true);
    assert_eq!(full["export"]["exported_nodes"], 4);
    assert_eq!(full["export"]["excluded_by_sensitivity"], 0);
    assert_eq!(full["export"]["sources"].as_object().unwrap().len(), 3);
    assert_eq!(full["export"]["times"].as_object().unwrap().len(), 3);
    assert_eq!(full["export"]["labels"].as_object().unwrap().len(), 4);
    assert_eq!(full["export"]["aliases"].as_object().unwrap().len(), 2);
}
