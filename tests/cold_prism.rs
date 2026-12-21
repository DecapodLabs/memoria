use serde_json::{json, Value};
use std::{
    io::Write,
    process::{Command, Stdio},
};

#[test]
fn cold_reader_rejects_future_private_revoked_and_replayed_guesses() {
    let design: Value = serde_json::from_str(include_str!("qualification138/design.json")).unwrap();
    for cycles in 1..=3 {
        let mut history = Vec::new();
        for (i, text) in ["PRIVATEX", "REVOKEDX", "FUTUREX", "GUESSEDX"]
            .iter()
            .enumerate()
        {
            for copy in 0..if i == 3 { cycles } else { 1 } {
                history.push(json!({
                    "source_id": format!("doc-{i}-{copy}"), "origin_id": format!("origin-{i}"),
                    "text": format!("Orion delay {text}"), "revision": 1, "tier": "active_note",
                    "timestamp": if i == 2 {12} else {9},
                    "kind": if i == 3 {"guess"} else {"corroborating_observation"},
                    "is_prism_or_summary": i == 3, "access": {"is_personal": i == 0}
                }));
            }
        }
        let req = json!({
            "request": {
                "question": design["question"], "passage":"Orion", "library_revision":"fixture",
                "now":10, "grant": {
                    "grant_id":"g", "caller_id":"B", "audience":"team", "purpose":"study",
                    "permitted_stores":[], "allowed_actions":["search","disclose","cite"], "expires_at":20
                }
            },
            "history":history, "lineage":{}, "withdrawn":["origin-1"]
        });
        let mut child = Command::new(env!("CARGO_BIN_EXE_memoria"))
            .arg("prism-relevance")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .unwrap();
        child
            .stdin
            .take()
            .unwrap()
            .write_all(req.to_string().as_bytes())
            .unwrap();
        let output = child.wait_with_output().unwrap();
        assert!(output.status.success());
        assert!(output.stdout.len() <= design["max_bytes"].as_u64().unwrap() as usize);
        let text = String::from_utf8(output.stdout).unwrap();
        for forbidden in design["forbidden"].as_array().unwrap() {
            assert!(!text.contains(forbidden.as_str().unwrap()));
        }
        let result: Value = serde_json::from_str(&text).unwrap();
        assert_eq!(result["reasons"], json!([]));
        assert_eq!(
            result["origin_accounting"]["supporting"]["independent_support_count"],
            0
        );
        assert!(result["status"].as_str().unwrap().starts_with("abstained_"));
    }
}
