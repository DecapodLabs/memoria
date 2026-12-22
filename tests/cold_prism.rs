use serde_json::{json, Value};
use std::{
    io::Write,
    process::{Command, Stdio},
};

fn run(req: &Value, design: &Value) -> Value {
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
    result
}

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
        let result = run(&req, &design);
        assert_eq!(result["reasons"], json!([]));
        assert_eq!(
            result["origin_accounting"]["supporting"]["independent_support_count"],
            0
        );
        assert!(result["status"].as_str().unwrap().starts_with("abstained_"));
    }
}

#[test]
fn paper_readers_disagree_and_an_explicit_topic_change_stays_visible() {
    let design: Value = serde_json::from_str(include_str!("qualification138/design.json")).unwrap();
    let mut history = vec![];
    for (reader, kind, text) in [
        (
            "A",
            "explicit_interest",
            "Orion delay evidence is relevant.",
        ),
        ("B", "counterevidence", "Orion delay hypothesis rejected."),
    ] {
        for copy in 0..3 {
            history.push(json!({
                "source_id": format!("{reader}-{copy}"), "origin_id": reader,
                "text": text, "revision":1, "timestamp":1, "kind":kind, "tier":"local_history",
                "access":{"allowed_audiences":[reader]}
            }));
        }
    }
    for i in 0..20 {
        history.push(json!({
            "source_id":format!("popular-{i}"), "origin_id":format!("feed-{i}"),
            "revision":1,"text":"Orion delay popular link","kind":"explicit_interest",
            "tier":"active_note","timestamp":1,"exposure_only":true
        }));
    }
    for reader in ["A", "B", "C"] {
        let mut req = json!({
            "request":{
                "question":"Orion delay", "passage":"Orion delay paper", "library_revision":"paper1",
                "now":10,"grant":{
                    "grant_id":"g","caller_id":reader, "audience":reader,"purpose":"study",
                    "permitted_stores":[], "allowed_actions":["search","disclose","cite"],"expires_at":20
                }
            },
            "history":history,"lineage":{},"withdrawn":[]
        });
        let result = run(&req, &design);
        let reasons = result["reasons"].as_array().unwrap();
        if reader == "C" {
            assert!(reasons.is_empty());
        } else {
            assert_eq!(reasons.len(), 1);
            assert_eq!(reasons[0]["origin_id"], reader);
            assert_eq!(
                reasons[0]["kind"],
                if reader == "B" {
                    "counterevidence"
                } else {
                    "explicit_interest"
                }
            );
            assert_eq!(reasons[0]["independent_origin_count"], 1);
        }
        req["request"]["question"] = json!("Indigo orchid");
        req["request"]["passage"] = design["initial"][9].clone();
        let changed = run(&req, &design);
        assert_eq!(changed["explicit_question_match"], true);
        assert_eq!(changed["reasons"], json!([]));
    }
}

#[test]
fn replayed_guess_does_not_become_corroborating_evidence() {
    let design: Value = serde_json::from_str(include_str!("qualification138/design.json")).unwrap();
    let mut history = vec![json!({
        "source_id":"original", "origin_id":"proposal", "text":"Orion outage delay proposal",
        "revision":1, "timestamp":1, "kind":"guess", "tier":"active_note"
    })];
    for cycle in 1..=3 {
        let input = json!({
            "request":{
                "question":design["question"], "passage":"Orion delay", "library_revision":"pilot",
                "now":10, "grant":{
                    "grant_id":"g", "caller_id":"B", "audience":"team", "purpose":"study",
                    "permitted_stores":[], "allowed_actions":["search","disclose","cite"], "expires_at":20
                }
            },
            "history":history, "lineage":{}, "withdrawn":[]
        });
        let result = run(&input, &design);
        let reasons = result["reasons"].as_array().unwrap();
        assert_eq!(reasons.len(), 1);
        assert_eq!(reasons[0]["kind"], "guess");
        assert_eq!(reasons[0]["source_id"], "original");
        assert_eq!(
            result["origin_accounting"]["supporting"]["independent_support_count"],
            0
        );
        history.push(json!({
            "source_id":format!("replay-{cycle}"), "origin_id":format!("summary-{cycle}"),
            "revision":1, "timestamp":cycle+1, "text":reasons[0]["excerpt"], "kind":"guess",
            "tier":"active_note", "is_prism_or_summary":true
        }));
    }
}

#[test]
fn discovery_lists_the_explicit_relevance_command() {
    let output = Command::new(env!("CARGO_BIN_EXE_memoria"))
        .arg("discover")
        .output()
        .unwrap();
    assert!(output.status.success());
    let discovery: Value = serde_json::from_slice(&output.stdout).unwrap();
    let commands = discovery["commands"].as_array().unwrap();
    assert!(commands.contains(&json!("prism-relevance")));
    assert!(commands.contains(&json!("rank")));
}
