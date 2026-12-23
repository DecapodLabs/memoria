//! Native Rust stdio MCP qualification tests (#182, #212).
use serde_json::{json, Value};
use std::io::Write;
use std::process::{Command, Stdio};

fn bin() -> &'static str {
    env!("CARGO_BIN_EXE_memoria")
}

fn classification() -> Value {
    json!({
        "schema_version": 2,
        "fields": {
            "confidence": 1,
            "derivation_kind": 1,
            "durability": 3,
            "importance": 2,
            "knowledge_kind": 0,
            "maintenance_state": 0,
            "node_kind": 1,
            "priority": 1,
            "relation_depth": "unknown",
            "relation_weight": "unknown",
            "sensitivity": 1,
            "source_kind": 2,
            "source_value": "unknown",
            "temporal_kind": 2
        }
    })
}

fn run_mcp_jsonl(store: &std::path::Path, msgs: &[String], allow_writes: bool) -> Vec<Value> {
    let mut cmd = Command::new(bin());
    cmd.args(["--store", store.to_str().unwrap(), "mcp", "serve", "--framing", "jsonl"]);
    if allow_writes {
        cmd.arg("--allow-writes");
    }
    let mut child = cmd
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn memoria mcp serve");
    {
        let stdin = child.stdin.as_mut().unwrap();
        for m in msgs {
            writeln!(stdin, "{m}").unwrap();
        }
    }
    let out = child.wait_with_output().expect("wait memoria mcp serve");
    assert!(out.status.success(), "mcp serve failed: {}", String::from_utf8_lossy(&out.stderr));
    String::from_utf8_lossy(&out.stdout)
        .lines()
        .filter(|l| !l.trim().is_empty())
        .map(|l| serde_json::from_str(l).expect("valid JSON-RPC line"))
        .collect()
}

#[test]
fn native_mcp_security_boundaries_and_cli_roundtrip() {
    let tmp = std::env::temp_dir().join(format!(
        "memoria-mcp-test-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    std::fs::create_dir_all(&tmp).unwrap();
    let origin = tmp.join("origin.git");
    let store_a = tmp.join("store_a");
    let store_b = tmp.join("store_b");

    assert!(Command::new("git").args(["init", "--bare", "-b", "main", origin.to_str().unwrap()]).status().unwrap().success());
    assert!(Command::new(bin()).args(["init", store_a.to_str().unwrap()]).status().unwrap().success());
    assert!(Command::new("git").args(["-C", store_a.to_str().unwrap(), "config", "user.name", "MCP Test"]).status().unwrap().success());
    assert!(Command::new("git").args(["-C", store_a.to_str().unwrap(), "config", "user.email", "mcp@example.invalid"]).status().unwrap().success());
    assert!(Command::new("git").args(["-C", store_a.to_str().unwrap(), "remote", "add", "origin", origin.to_str().unwrap()]).status().unwrap().success());
    assert!(Command::new("git").args(["-C", store_a.to_str().unwrap(), "push", "-u", "origin", "main"]).status().unwrap().success());

    // 1. CLI capture of >256B multilingual UTF-8 note
    let long_note = "Project Quartz multilingual record (canary-test-9042): Fallback port 48192. \
        Resumen en español: puerto de respaldo 48192. \
        中文摘要：石英项目备用端口为48192并保留完整审计轨迹。\
        Padding to exceed 256-byte datagram cap for lossless CLI-to-MCP verification.";
    let mut rem = Command::new(bin())
        .args(["--store", store_a.to_str().unwrap(), "remember"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    write!(
        rem.stdin.as_mut().unwrap(),
        "{}",
        json!({
            "text": long_note,
            "source": "cli:test",
            "title": "Quartz multilingual",
            "labels": ["quartz", "multilingual"],
            "classification": classification()
        })
    )
    .unwrap();
    assert!(rem.wait_with_output().unwrap().status.success());

    // Clone fresh store for MCP reader
    assert!(Command::new("git").args(["clone", origin.to_str().unwrap(), store_b.to_str().unwrap()]).status().unwrap().success());

    // 2. Read-only MCP session verifies protocol, ZH recall, store-override denial, RO denial, destructive-delete denial
    let ro_msgs = vec![
        json!({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"protocolVersion": "1999-01-01"}}).to_string(),
        json!({"jsonrpc": "2.0", "id": 2, "method": "initialize", "params": {"protocolVersion": "2025-03-26"}}).to_string(),
        json!({"jsonrpc": "2.0", "id": 3, "method": "tools/call", "params": {"name": "memoria_recall", "arguments": {"query": "石英项目备用端口"}}}).to_string(),
        json!({"jsonrpc": "2.0", "id": 4, "method": "tools/call", "params": {"name": "memoria_recall", "arguments": {"query": "Quartz", "store": "/tmp/evil"}}}).to_string(),
        json!({"jsonrpc": "2.0", "id": 5, "method": "tools/call", "params": {"name": "memoria_remember", "arguments": {"text": "blocked", "classification": classification()}}}).to_string(),
        json!({"jsonrpc": "2.0", "id": 6, "method": "tools/call", "params": {"name": "memory_delete", "arguments": {"path": "/projects/quartz"}}}).to_string(),
        json!({"jsonrpc": "2.0", "id": 7, "method": "shutdown"}).to_string(),
    ];
    let resps = run_mcp_jsonl(&store_b, &ro_msgs, false);
    assert_eq!(resps[0]["error"]["code"], -32602);
    assert_eq!(resps[1]["result"]["protocolVersion"], "2025-03-26");
    assert!(resps[2]["result"]["structuredContent"].to_string().contains("canary-test-9042"));
    assert_eq!(resps[3]["result"]["structuredContent"]["error_code"], "store_override_denied");
    assert_eq!(resps[4]["result"]["structuredContent"]["error_code"], "read_only_session_denied");
    assert_eq!(resps[5]["result"]["structuredContent"]["error_code"], "destructive_mutation_unsupported");
    assert_eq!(resps[6]["result"]["shutdown"], true);

    let _ = std::fs::remove_dir_all(&tmp);
}
