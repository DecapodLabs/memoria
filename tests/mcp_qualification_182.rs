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

fn run_mcp_content_length(store: &std::path::Path, msgs: &[String], allow_writes: bool) -> Vec<Value> {
    let mut cmd = Command::new(bin());
    cmd.args([
        "--store",
        store.to_str().unwrap(),
        "mcp",
        "serve",
        "--framing",
        "content-length",
    ]);
    if allow_writes {
        cmd.arg("--allow-writes");
    }
    let mut child = cmd
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn memoria mcp serve (content-length)");
    {
        let stdin = child.stdin.as_mut().unwrap();
        for m in msgs {
            write!(stdin, "Content-Length: {}\r\n\r\n{}", m.len(), m).unwrap();
        }
    }
    let out = child.wait_with_output().expect("wait memoria mcp serve");
    assert!(
        out.status.success(),
        "mcp content-length serve failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let raw = String::from_utf8(out.stdout).expect("utf8 stdout");
    let mut rest = raw.as_str();
    let mut parsed = Vec::new();
    while !rest.trim().is_empty() {
        let (hdr, after) = rest.split_once("\r\n\r\n").expect("Content-Length framing header");
        let len: usize = hdr
            .lines()
            .find_map(|l| l.strip_prefix("Content-Length:").or_else(|| l.strip_prefix("content-length:")))
            .expect("Content-Length value")
            .trim()
            .parse()
            .expect("numeric Content-Length");
        let body = &after[..len];
        parsed.push(serde_json::from_str(body).expect("valid framed JSON-RPC"));
        rest = &after[len..];
    }
    parsed
}

fn run_cli_json(store: &std::path::Path, args: &[&str], stdin_json: Option<&Value>, expect_ok: bool) -> Value {
    let mut cmd = Command::new(bin());
    cmd.args(["--store", store.to_str().unwrap()])
        .args(args)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    if stdin_json.is_some() {
        cmd.stdin(Stdio::piped());
    } else {
        cmd.stdin(Stdio::null());
    }
    let mut child = cmd.spawn().expect("spawn memoria cli");
    if let Some(payload) = stdin_json {
        write!(child.stdin.as_mut().unwrap(), "{payload}").unwrap();
    }
    let out = child.wait_with_output().expect("wait memoria cli");
    if expect_ok {
        assert!(
            out.status.success(),
            "memoria {:?} failed:\nstdout={}\nstderr={}",
            args,
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
    } else {
        assert!(
            !out.status.success(),
            "expected failure for memoria {:?}, got stdout={}",
            args,
            String::from_utf8_lossy(&out.stdout)
        );
    }
    let combined = if !out.stdout.is_empty() {
        String::from_utf8_lossy(&out.stdout).to_string()
    } else {
        String::from_utf8_lossy(&out.stderr).to_string()
    };
    serde_json::from_str(combined.trim()).unwrap_or_else(|_| json!({"raw_error": combined}))
}

fn git_ok(dir: &std::path::Path, args: &[&str]) -> String {
    let out = Command::new("git")
        .current_dir(dir)
        .args(args)
        .env("GIT_AUTHOR_NAME", "Qual Test")
        .env("GIT_AUTHOR_EMAIL", "qual@example.invalid")
        .env("GIT_COMMITTER_NAME", "Qual Test")
        .env("GIT_COMMITTER_EMAIL", "qual@example.invalid")
        .output()
        .expect("git");
    assert!(
        out.status.success(),
        "git {:?} failed: {}",
        args,
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8_lossy(&out.stdout).trim().to_string()
}

fn make_exact_utf8_note(target_bytes: usize, tag: &str) -> String {
    // Include 3-byte CJK + 4-byte emoji near the 232-byte boundary and pad ASCII to exact byte length.
    let prefix = format!("{tag} 中文边界🚀 ");
    assert!(
        target_bytes > prefix.len(),
        "target_bytes {target_bytes} must exceed prefix len {}",
        prefix.len()
    );
    let pad_len = target_bytes - prefix.len();
    let pad = "a".repeat(pad_len.saturating_sub(12));
    let suffix = if pad_len >= 12 { " end_utf8_ok" } else { "" };
    let mut s = format!("{prefix}{pad}{suffix}");
    while s.len() < target_bytes {
        s.push('z');
    }
    assert_eq!(s.len(), target_bytes);
    s
}

#[test]
fn issue_322_tail_hits_follow_logical_corrections_on_clean_clones() {
    let tmp = std::env::temp_dir().join(format!(
        "memoria-322-{}-{}", std::process::id(),
        std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_nanos(),
    ));
    std::fs::create_dir(&tmp).unwrap();
    let writer = tmp.join("writer");
    let reader = tmp.join("reader");
    run_cli_json(&tmp, &["init", writer.to_str().unwrap()], None, true);
    let prefix = "記録 note ".repeat(41);
    let original = format!("{prefix}id 39123");
    let correction = format!("{prefix}id 72584");
    assert_eq!(original.find("39123"), Some(495));
    let p1 = run_cli_json(&writer, &["remember"], Some(&json!({
        "text": original, "source": "station-a", "classification": classification(),
    })), true);
    let old = &p1["node_ids"][0];
    let mut private = classification();
    private["fields"]["sensitivity"] = json!(2);
    let c1 = run_cli_json(&writer, &["revise"], Some(&json!({
        "target_id": old, "new_text": correction, "source": "station-b", "classification": private,
    })), true);
    let current = &c1["result"]["node_ids"][0];
    assert_ne!(old, current);
    git_ok(&tmp, &["clone", "--no-local", "--single-branch", "writer", "reader"]);
    let recall = |req: Value| run_cli_json(&reader, &["recall"], Some(&req), true);
    let surface = |query: &str, dismissed: Value, max_tokens: usize| {
        run_cli_json(&reader, &["resurface-context"], Some(&json!({
            "revision": "HEAD", "now": 1800000000, "query": query, "max_items": 1,
            "max_tokens": max_tokens, "dismissed_ids": dismissed,
        })), true)
    };
    for query in ["39123", "72584"] {
        let read = recall(json!({"query": query, "limit": 1}));
        let facts = &read["evidence"]["remembered_facts"];
        assert_eq!(facts.as_array().unwrap().len(), 1);
        assert_eq!(facts[0]["node_id"], *current);
        assert_eq!(facts[0]["payload"], correction);
        assert_eq!(facts[0]["source"], "station-b");
        let items = &surface(query, json!([]), 2048)["items"];
        assert_eq!(items[0]["id"], *current);
        assert_eq!(items[0]["payload"], correction);
        if query == "39123" {
            assert_eq!(read["matches"][0]["applicability"], "historical_superseded");
            assert_eq!(facts[0]["superseded_from_node_ids"], json!([old]));
            assert_eq!(items[0]["superseded_from_node_ids"], json!([old]));
        }
    }
    assert_eq!(surface("39123", json!([current]), 2048)["items"], json!([]));
    assert_eq!(surface("72584", json!([]), 220)["items"], json!([]));
    let historical = recall(json!({"query":"39123", "limit":1, "revision":p1["head"]}));
    assert_eq!(historical["evidence"]["remembered_facts"][0]["payload"], original);
    let restricted = recall(json!({"query":"39123", "limit":1, "filter":{"between":["sensitivity",0,1]}}));
    assert_eq!(restricted["evidence"]["status"], "uncertain");
    assert_eq!(restricted["evidence"]["remembered_facts"], json!([]));
    run_cli_json(&reader, &["index", "HEAD"], None, true);
    let indexed = recall(json!({"query":"39123","limit":1}));
    assert_eq!(indexed["evidence"]["remembered_facts"][0]["payload"], correction);

    // Only the replacement's overflow is missing. The raw historical hit is still readable.
    git_ok(&reader, &["rm", &format!("note-data/aux/{current}.json")]);
    git_ok(&reader, &["commit", "-m", "incomplete correction"]);
    let missing = run_cli_json(&reader, &["recall"], Some(&json!({
        "revision":"HEAD", "query":"39123", "limit":1,
    })), false);
    assert!(missing["error"].as_str().unwrap().starts_with("MISSING_OVERFLOW_DATA"));
    std::fs::remove_dir_all(tmp).unwrap();
}

#[test]
fn issue_182_long_utf8_239_240_241_tail_recovery_cli_mcp_parity_and_missing_overflow() {
    let tmp = std::env::temp_dir().join(format!(
        "memoria-182-full-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    std::fs::create_dir_all(&tmp).unwrap();
    let origin = tmp.join("origin.git");
    let cli_writer = tmp.join("cli_writer");
    let mcp_reader = tmp.join("mcp_reader");
    let mcp_writer = tmp.join("mcp_writer");
    let cli_reader = tmp.join("cli_reader");

    git_ok(&tmp, &["init", "--bare", "-b", "main", origin.to_str().unwrap()]);
    run_cli_json(&tmp, &["init", cli_writer.to_str().unwrap()], None, true);
    git_ok(&cli_writer, &["remote", "add", "origin", origin.to_str().unwrap()]);
    git_ok(&cli_writer, &["config", "memoria.autoMerge", "true"]);
    git_ok(&cli_writer, &["config", "memoria.autoPush", "true"]);
    git_ok(&cli_writer, &["push", "-u", "origin", "main"]);

    // Exact 239, 240, 241 UTF-8 multibyte boundary notes + 1,050B note whose ONLY relevant sentence is near the end.
    let n239 = make_exact_utf8_note(239, "boundary239_token");
    let n240 = make_exact_utf8_note(240, "boundary240_token");
    let n241 = make_exact_utf8_note(241, "boundary241_token");
    let long_tail = format!(
        "Background operational log preamble without the target fact. {} Final critical finding: canary_tail_end_7419 docks at amber quay berth 19 with dual signatures.",
        "Neutral telemetry filler sentence verifying multi-chunk overflow handling. ".repeat(12)
    );
    assert!(long_tail.len() > 950);

    let mut saved_ids = Vec::new();
    for (label, text) in [
        ("b239", &n239),
        ("b240", &n240),
        ("b241", &n241),
        ("tail", &long_tail),
    ] {
        let res = run_cli_json(
            &cli_writer,
            &["remember"],
            Some(&json!({
                "text": text,
                "source": format!("cli-author:{label}"),
                "labels": ["qual182", label],
                "classification": classification(),
                "sync": true
            })),
            true,
        );
        assert_eq!(res["remote_verified"], true, "remember {label} failed sync: {res}");
        assert!(res["overflow_sha256"].is_string(), "expected verified overflow sha256 for {label}");
        saved_ids.push(res["node_ids"][0].as_u64().unwrap());
    }

    // Pending-only local write (sync: false) MUST remain invisible on accepted main!
    let pend = run_cli_json(
        &cli_writer,
        &["remember"],
        Some(&json!({
            "text": "Unpublished local draft xylophone_draft_z8812 never pushed to main.",
            "source": "cli-author:pending",
            "labels": ["qual182", "draft"],
            "classification": classification(),
            "sync": false
        })),
        true,
    );
    assert_eq!(pend["durability_state"], "pending");

    // Direction 1: CLI -> fresh-process MCP (Content-Length framing) on a fresh clone!
    git_ok(&tmp, &["clone", origin.to_str().unwrap(), mcp_reader.to_str().unwrap()]);
    let tail_root_id = saved_ids[3];
    let mcp_msgs = vec![
        json!({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"protocolVersion": "2025-03-26"}}).to_string(),
        json!({"jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": {"name": "memoria_recall", "arguments": {"query": "boundary239_token"}}}).to_string(),
        json!({"jsonrpc": "2.0", "id": 3, "method": "tools/call", "params": {"name": "memoria_recall", "arguments": {"query": "boundary240_token"}}}).to_string(),
        json!({"jsonrpc": "2.0", "id": 4, "method": "tools/call", "params": {"name": "memoria_recall", "arguments": {"query": "boundary241_token"}}}).to_string(),
        json!({"jsonrpc": "2.0", "id": 5, "method": "tools/call", "params": {"name": "memoria_recall", "arguments": {"query": "canary_tail_end_7419 amber quay berth 19"}}}).to_string(),
        json!({"jsonrpc": "2.0", "id": 6, "method": "tools/call", "params": {"name": "memoria_provenance", "arguments": {"target": tail_root_id.to_string()}}}).to_string(),
        json!({"jsonrpc": "2.0", "id": 7, "method": "tools/call", "params": {"name": "memoria_recall", "arguments": {"query": "xylophone_draft_z8812"}}}).to_string(),
        json!({"jsonrpc": "2.0", "id": 8, "method": "shutdown"}).to_string(),
    ];
    let resps = run_mcp_content_length(&mcp_reader, &mcp_msgs, false);
    assert_eq!(resps[1]["result"]["structuredContent"]["matches"][0]["text"], n239);
    assert_eq!(resps[1]["result"]["structuredContent"]["matches"][0]["overflow_verified"], true);
    assert_eq!(resps[2]["result"]["structuredContent"]["matches"][0]["text"], n240);
    assert_eq!(resps[2]["result"]["structuredContent"]["matches"][0]["overflow_verified"], true);
    assert_eq!(resps[3]["result"]["structuredContent"]["matches"][0]["text"], n241);
    assert_eq!(resps[3]["result"]["structuredContent"]["matches"][0]["overflow_verified"], true);

    let tail_match = &resps[4]["result"]["structuredContent"]["matches"][0];
    assert_eq!(tail_match["node_id"], tail_root_id, "tail chunk hit must resolve to canonical logical root ID");
    assert_eq!(tail_match["text"], long_tail, "full 1050B passage must be recovered verbatim");
    assert_eq!(tail_match["overflow_verified"], true);
    assert_eq!(tail_match["source"], "cli-author:tail");

    let tail_prov = &resps[5]["result"]["structuredContent"];
    assert_eq!(tail_prov["node_id"], tail_root_id);
    assert_eq!(tail_prov["text"], long_tail);
    assert_eq!(tail_prov["overflow_verified"], true);
    assert_eq!(tail_prov["recorded_source"], "cli-author:tail");

    assert_eq!(resps[6]["result"]["structuredContent"]["status"], "abstained", "pending-only write must be invisible on main");
    assert!(resps[6]["result"]["structuredContent"]["matches"].as_array().unwrap().is_empty());
    assert!(!resps[6].to_string().contains("never pushed to main"));

    // Direction 2: MCP (--allow-writes, JSONL) remember + linked revise -> fresh-process CLI on fresh clone!
    git_ok(&tmp, &["clone", origin.to_str().unwrap(), mcp_writer.to_str().unwrap()]);
    git_ok(&mcp_writer, &["config", "user.name", "MCP Writer"]);
    git_ok(&mcp_writer, &["config", "user.email", "mcp-writer@example.invalid"]);
    git_ok(&mcp_writer, &["config", "memoria.autoMerge", "true"]);
    git_ok(&mcp_writer, &["config", "memoria.autoPush", "true"]);

    let mcp_long = format!(
        "MCP-authored long architecture note 中文验证. {} Final directive near end: canary_mcp_tail_5520 uses vault region eu-central-9.",
        "Operational context block for MCP-to-CLI overflow parity verification. ".repeat(10)
    );
    assert!(mcp_long.len() > 800);
    let w_msgs = vec![
        json!({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"protocolVersion": "2025-03-26"}}).to_string(),
        json!({"jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": {"name": "memoria_remember", "arguments": {
            "text": mcp_long,
            "source": "mcp-author:agent-b",
            "labels": ["qual182", "mcp-long"],
            "classification": classification(),
            "sync": true
        }}}).to_string(),
        json!({"jsonrpc": "2.0", "id": 3, "method": "tools/call", "params": {"name": "memoria_revise", "arguments": {
            "target_id": tail_root_id,
            "new_text": "Corrected amber quay berth: canary_tail_corr_9102 moved to berth 24 after storm audit.",
            "reason": "storm safety audit",
            "classification": classification(),
            "sync": true
        }}}).to_string(),
        json!({"jsonrpc": "2.0", "id": 4, "method": "shutdown"}).to_string(),
    ];
    let w_resps = run_mcp_jsonl(&mcp_writer, &w_msgs, true);
    assert_eq!(w_resps[1]["result"]["isError"], false, "mcp remember failed: {}", w_resps[1]);
    assert_eq!(w_resps[1]["result"]["structuredContent"]["remote_verified"], true);
    let mcp_root_id = w_resps[1]["result"]["structuredContent"]["node_ids"][0].as_u64().unwrap();
    assert_eq!(w_resps[2]["result"]["isError"], false, "mcp revise failed: {}", w_resps[2]);
    assert_eq!(w_resps[2]["result"]["structuredContent"]["superseded_node_id"], tail_root_id);

    git_ok(&tmp, &["clone", origin.to_str().unwrap(), cli_reader.to_str().unwrap()]);
    let cli_mcp_recall = run_cli_json(&cli_reader, &["recall", "canary_mcp_tail_5520", "eu-central-9"], None, true);
    assert_eq!(cli_mcp_recall["matches"][0]["node_id"], mcp_root_id);
    assert_eq!(cli_mcp_recall["matches"][0]["text"], mcp_long);
    assert_eq!(cli_mcp_recall["matches"][0]["overflow_verified"], true);
    assert_eq!(cli_mcp_recall["matches"][0]["source"], "mcp-author:agent-b");

    let cli_corr_recall = run_cli_json(&cli_reader, &["recall", "canary_tail_corr_9102", "berth 24"], None, true);
    let corr_id = cli_corr_recall["matches"][0]["node_id"].as_u64().unwrap();
    let corr_prov = run_cli_json(&cli_reader, &["provenance", &corr_id.to_string()], None, true);
    assert!(
        corr_prov["edges"]
            .as_array()
            .unwrap()
            .iter()
            .any(|e| e["kind"] == "supersedes" && e["target"] == tail_root_id),
        "expected linked supersedes edge to {tail_root_id}, got: {corr_prov}"
    );

    // Negative Control: missing overflow file MUST fail explicitly in BOTH CLI and MCP (never silent truncation!).
    let aux_rel = format!("note-data/aux/{mcp_root_id}.json");
    git_ok(&cli_reader, &["rm", &aux_rel]);
    git_ok(&cli_reader, &["commit", "-m", "simulate missing overflow aux blob"]);
    let broken_rev = git_ok(&cli_reader, &["rev-parse", "HEAD"]);

    let cli_missing = run_cli_json(
        &cli_reader,
        &["recall"],
        Some(&json!({"query": "canary_mcp_tail_5520", "revision": broken_rev})),
        false,
    );
    assert!(
        cli_missing.to_string().contains("MISSING_OVERFLOW_DATA"),
        "CLI recall must fail explicitly on missing overflow data, got: {cli_missing}"
    );
    let cli_prov_missing = run_cli_json(&cli_reader, &["provenance", &mcp_root_id.to_string(), &broken_rev], None, false);
    assert!(
        cli_prov_missing.to_string().contains("MISSING_OVERFLOW_DATA"),
        "CLI provenance must fail explicitly on missing overflow data, got: {cli_prov_missing}"
    );

    let mcp_missing = run_mcp_jsonl(
        &cli_reader,
        &[
            json!({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"protocolVersion": "2025-03-26"}}).to_string(),
            json!({"jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": {"name": "memoria_provenance", "arguments": {"target": mcp_root_id.to_string(), "revision": broken_rev}}}).to_string(),
            json!({"jsonrpc": "2.0", "id": 3, "method": "shutdown"}).to_string(),
        ],
        false,
    );
    assert_eq!(mcp_missing[1]["result"]["isError"], true);
    assert!(
        mcp_missing[1]["result"]["structuredContent"]["error"]
            .as_str()
            .unwrap_or("")
            .contains("MISSING_OVERFLOW_DATA"),
        "MCP provenance must fail explicitly on missing overflow data: {}",
        mcp_missing[1]
    );

    let _ = std::fs::remove_dir_all(&tmp);
}

#[test]
fn issue_212_concurrent_writers_interrupted_sync_and_conflict_preservation() {
    let tmp = std::env::temp_dir().join(format!(
        "memoria-212-conc-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    std::fs::create_dir_all(&tmp).unwrap();
    let origin = tmp.join("origin.git");
    let writer_a = tmp.join("writer_a");
    let writer_b = tmp.join("writer_b");
    let fresh = tmp.join("fresh_verify");

    git_ok(&tmp, &["init", "--bare", "-b", "main", origin.to_str().unwrap()]);
    run_cli_json(&tmp, &["init", writer_a.to_str().unwrap()], None, true);
    git_ok(&writer_a, &["remote", "add", "origin", origin.to_str().unwrap()]);
    git_ok(&writer_a, &["config", "memoria.autoMerge", "true"]);
    git_ok(&writer_a, &["config", "memoria.autoPush", "true"]);
    git_ok(&writer_a, &["push", "-u", "origin", "main"]);

    git_ok(&tmp, &["clone", origin.to_str().unwrap(), writer_b.to_str().unwrap()]);
    git_ok(&writer_b, &["config", "user.name", "Writer B"]);
    git_ok(&writer_b, &["config", "user.email", "b@example.invalid"]);
    git_ok(&writer_b, &["config", "memoria.autoMerge", "true"]);
    git_ok(&writer_b, &["config", "memoria.autoPush", "true"]);

    // 1. Concurrent interrupted / stale-base `remember` with >240B overflow notes:
    //    Writer A captures offline (`sync: false`) and later syncs first; Writer B (still on old base!)
    //    captures a >240B note AND triggers canonical ID-collision-safe retry + CAS onto origin/main!
    let long_a = format!(
        "Writer A offline long record alpha_conc_101. {} Final clause A: port 5401.",
        "Concurrent offline writer A context padding block. ".repeat(6)
    );
    let long_b = format!(
        "Writer B offline long record bravo_conc_202. {} Final clause B: port 5402.",
        "Concurrent offline writer B context padding block. ".repeat(6)
    );
    let cap_a = run_cli_json(
        &writer_a,
        &["remember"],
        Some(&json!({
            "text": long_a,
            "source": "writer-a",
            "labels": ["interop", "conc-a"],
            "classification": classification(),
            "sync": false
        })),
        true,
    );
    assert_eq!(cap_a["durability_state"], "pending");

    // Writer A reconnects and pushes first (advancing origin/main with IDs [1, 2]).
    let a_sync = run_cli_json(&writer_a, &["sync"], None, true);
    assert_eq!(a_sync["remote_verified"], true);

    // Writer B (still at initial base before fetch!) remembers `long_b` with `sync: true`:
    // allocates colliding IDs [1, 2] initially, detects conflict via canonical sync, replays cleanly
    // onto origin/main with fresh non-colliding IDs + fresh overflow aux, and reaches remote_verified!
    let b_retry_sync = run_cli_json(
        &writer_b,
        &["remember"],
        Some(&json!({
            "text": long_b,
            "source": "writer-b",
            "labels": ["interop", "conc-b"],
            "classification": classification(),
            "sync": true
        })),
        true,
    );
    assert_eq!(
        b_retry_sync["remote_verified"], true,
        "stale-base concurrent remember with >240B overflow must reconcile cleanly via CAS retry: {b_retry_sync}"
    );
    // Also verify an unpublished pending-only note on Writer B stays invisible on origin/main!
    let b_pending = run_cli_json(
        &writer_b,
        &["remember"],
        Some(&json!({
            "text": "Writer B interrupted pending-only draft zeppelin_pending_777 never synced.",
            "source": "writer-b",
            "labels": ["interop", "pending-draft"],
            "classification": classification(),
            "sync": false
        })),
        true,
    );
    assert_eq!(b_pending["durability_state"], "pending");
    // Delete Writer B's pending branch after checking fresh clone below (so Case 2 tests clean 3-way sync).
    let b_pending_branch = format!("refs/heads/memoria/{}", b_pending["branch"].as_str().unwrap());

    // Verify pending-only note is invisible on origin before Case 2.
    let pre_fresh = tmp.join("pre_fresh");
    git_ok(&tmp, &["clone", origin.to_str().unwrap(), pre_fresh.to_str().unwrap()]);
    let pend_check = run_cli_json(&pre_fresh, &["recall", "zeppelin_pending_777"], None, true);
    assert_eq!(pend_check["status"], "abstained");
    assert!(pend_check["matches"].as_array().unwrap().is_empty());
    assert!(!pend_check.to_string().contains("never synced"));
    git_ok(&writer_b, &["update-ref", "-d", &b_pending_branch]);

    // 2. Disjoint-ID concurrent writers reconcile automatically via 3-way v2 merge preserving aux overflow!
    run_cli_json(&writer_a, &["sync"], None, true);
    let shared_rev = git_ok(&writer_a, &["rev-parse", "HEAD"]);
    assert_eq!(shared_rev, git_ok(&writer_b, &["rev-parse", "HEAD"]));

    let long_disjoint_a = format!(
        "Disjoint 3-way merge long A cobalt_3way_401. {} Tail A verified.",
        "Three-way aux merge verification block A. ".repeat(7)
    );
    let long_disjoint_b = format!(
        "Disjoint 3-way merge long B garnet_3way_502. {} Tail B verified.",
        "Three-way aux merge verification block B. ".repeat(7)
    );
    let aux_a = memoria::engine::AuxiliaryRecord::with_long_body(101, None, long_disjoint_a.clone());
    let aux_b = memoria::engine::AuxiliaryRecord::with_long_body(202, None, long_disjoint_b.clone());

    run_cli_json(
        &writer_a,
        &["capture"],
        Some(&json!({
            "version": 2, "base": shared_rev, "branch": "disjoint-a",
            "sources": {"101": "writer-a-3way"}, "times": {"101": "1766001001"}, "labels": {"101": "disjoint-a"},
            "auxiliary": {"101": aux_a},
            "nodes": [{
                "id": 101, "payload": "Disjoint 3-way merge long A cobalt_3way_401",
                "source": 101, "time": 101, "metadata": {}, "classification": classification(),
                "context": {"provenance": "writer-a", "labels": [101], "edges": []}
            }]
        })),
        true,
    );
    assert_eq!(run_cli_json(&writer_a, &["sync"], None, true)["remote_verified"], true);

    run_cli_json(
        &writer_b,
        &["capture"],
        Some(&json!({
            "version": 2, "base": shared_rev, "branch": "disjoint-b",
            "sources": {"202": "writer-b-3way"}, "times": {"202": "1766001002"}, "labels": {"202": "disjoint-b"},
            "auxiliary": {"202": aux_b},
            "nodes": [{
                "id": 202, "payload": "Disjoint 3-way merge long B garnet_3way_502",
                "source": 202, "time": 202, "metadata": {}, "classification": classification(),
                "context": {"provenance": "writer-b", "labels": [202], "edges": []}
            }]
        })),
        true,
    );
    let merged_b = run_cli_json(&writer_b, &["sync"], None, true);
    assert_eq!(merged_b["remote_verified"], true, "disjoint 3-way sync with aux failed: {merged_b}");
    assert_eq!(merged_b["conflicts"].as_array().unwrap().len(), 0);

    // 3. Genuine contradictory same-ID edit from same base MUST fail closed and preserve conflicting branch!
    run_cli_json(&writer_a, &["sync"], None, true);
    let conflict_base = git_ok(&writer_a, &["rev-parse", "HEAD"]);
    run_cli_json(
        &writer_a,
        &["capture"],
        Some(&json!({
            "version": 2, "base": conflict_base, "branch": "same-id-a",
            "nodes": [{
                "id": 999, "payload": "Contradictory claim A value=100",
                "source": 101, "time": 101, "metadata": {}, "classification": classification(),
                "context": {"provenance": "writer-a", "labels": [101], "edges": []}
            }]
        })),
        true,
    );
    assert_eq!(run_cli_json(&writer_a, &["sync"], None, true)["remote_verified"], true);

    run_cli_json(
        &writer_b,
        &["capture"],
        Some(&json!({
            "version": 2, "base": conflict_base, "branch": "same-id-b",
            "nodes": [{
                "id": 999, "payload": "Contradictory claim B value=200",
                "source": 202, "time": 202, "metadata": {}, "classification": classification(),
                "context": {"provenance": "writer-b", "labels": [202], "edges": []}
            }]
        })),
        true,
    );
    let conflict_sync = run_cli_json(&writer_b, &["sync"], None, true);
    assert_eq!(
        conflict_sync["conflicts"].as_array().unwrap().len(),
        1,
        "contradictory same-ID edit must be preserved as unresolved conflict: {conflict_sync}"
    );
    let conflict_ref_oid = git_ok(&writer_b, &["rev-parse", "--verify", "refs/heads/memoria/same-id-b"]);
    assert!(!conflict_ref_oid.is_empty());

    // 4. Fresh clone verifies ALL accepted notes (including both 3-way merged >240B aux notes) with zero loss/duplication!
    git_ok(&tmp, &["clone", origin.to_str().unwrap(), fresh.to_str().unwrap()]);
    for (needle, expected_text) in [
        ("alpha_conc_101", &long_a),
        ("bravo_conc_202", &long_b),
        ("cobalt_3way_401", &long_disjoint_a),
        ("garnet_3way_502", &long_disjoint_b),
    ] {
        let r = run_cli_json(&fresh, &["recall", needle], None, true);
        assert_eq!(r["status"], "ok", "missing accepted note {needle} on fresh clone");
        assert_eq!(r["matches"][0]["text"], *expected_text);
        assert_eq!(r["matches"][0]["overflow_verified"], true);
    }

    let _ = std::fs::remove_dir_all(&tmp);
}

#[test]
fn issue_212_real_cross_principal_os_acl_and_mediated_revocation() {
    use std::os::unix::fs::PermissionsExt;

    let tmp = std::env::temp_dir().join(format!(
        "memoria-212-xprin-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    std::fs::create_dir_all(&tmp).unwrap();

    // Separate OS-permissioned (chmod 0700) principal directories: Private A, Private B, Shared S, Host Policy!
    let dir_a = tmp.join("principal_a");
    let dir_b = tmp.join("principal_b");
    let dir_s = tmp.join("shared_s");
    let dir_host = tmp.join("host_authority");
    for d in [&dir_a, &dir_b, &dir_s, &dir_host] {
        std::fs::create_dir_all(d).unwrap();
        std::fs::set_permissions(d, std::fs::Permissions::from_mode(0o700)).unwrap();
    }
    let store_a = dir_a.join("private_store");
    let store_b = dir_b.join("private_store");
    let store_s = dir_s.join("shared_store");
    let ro_clone = dir_s.join("ro_clone");

    run_cli_json(&dir_a, &["init", store_a.to_str().unwrap()], None, true);
    run_cli_json(&dir_b, &["init", store_b.to_str().unwrap()], None, true);
    run_cli_json(&dir_s, &["init", store_s.to_str().unwrap()], None, true);

    run_cli_json(
        &store_a,
        &["remember"],
        Some(&json!({
            "text": "Private A secret orchid_private_alpha_7711 budget alpha.",
            "source": "principal-a",
            "labels": ["private-a"],
            "classification": classification(),
            "sync": true
        })),
        true,
    );
    run_cli_json(
        &store_b,
        &["remember"],
        Some(&json!({
            "text": "Private B secret walrus_private_beta_8822 payroll beta.",
            "source": "principal-b",
            "labels": ["private-b"],
            "classification": classification(),
            "sync": true
        })),
        true,
    );
    run_cli_json(
        &store_s,
        &["remember"],
        Some(&json!({
            "text": "Shared S approved runbook quartz_shared_team_9933 port 6200.",
            "source": "shared-team",
            "labels": ["project:shared"],
            "classification": classification(),
            "sync": true
        })),
        true,
    );

    // 1. Separate-process MCP scoped strictly to store_s CANNOT read Private A/B or override store path!
    let mcp_s = run_mcp_jsonl(
        &store_s,
        &[
            json!({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"protocolVersion": "2025-03-26"}}).to_string(),
            json!({"jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": {"name": "memoria_recall", "arguments": {"query": "quartz_shared_team_9933"}}}).to_string(),
            json!({"jsonrpc": "2.0", "id": 3, "method": "tools/call", "params": {"name": "memoria_recall", "arguments": {"query": "orchid_private_alpha_7711"}}}).to_string(),
            json!({"jsonrpc": "2.0", "id": 4, "method": "tools/call", "params": {"name": "memoria_recall", "arguments": {"query": "orchid_private_alpha_7711", "store": store_a.to_str().unwrap()}}}).to_string(),
            json!({"jsonrpc": "2.0", "id": 5, "method": "shutdown"}).to_string(),
        ],
        false,
    );
    assert!(mcp_s[1]["result"]["structuredContent"].to_string().contains("quartz_shared_team_9933"));
    assert_eq!(mcp_s[2]["result"]["structuredContent"]["status"], "abstained");
    assert!(mcp_s[2]["result"]["structuredContent"]["matches"].as_array().unwrap().is_empty());
    assert!(!mcp_s[2].to_string().contains("budget alpha"));
    assert_eq!(mcp_s[3]["result"]["structuredContent"]["error_code"], "store_override_denied");

    // 2. OS-ACL read-only clone refuses writes fail-closed leaving refs unchanged!
    git_ok(&dir_s, &["clone", store_s.to_str().unwrap(), ro_clone.to_str().unwrap()]);
    let ro_refs_before = git_ok(&ro_clone, &["show-ref"]);
    fn chmod_recursive(path: &std::path::Path, mode_dir: u32, mode_file: u32) {
        if let Ok(entries) = std::fs::read_dir(path) {
            for e in entries.flatten() {
                let p = e.path();
                if p.is_dir() {
                    chmod_recursive(&p, mode_dir, mode_file);
                    let _ = std::fs::set_permissions(&p, std::fs::Permissions::from_mode(mode_dir));
                } else {
                    let _ = std::fs::set_permissions(&p, std::fs::Permissions::from_mode(mode_file));
                }
            }
        }
        let _ = std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode_dir));
    }
    chmod_recursive(&ro_clone, 0o500, 0o400);
    let ro_write_denied = run_cli_json(
        &ro_clone,
        &["remember"],
        Some(&json!({
            "text": "Unauthorized write attempt to read-only clone",
            "source": "rogue-session",
            "labels": ["project:shared"],
            "classification": classification(),
            "sync": false
        })),
        false,
    );
    assert!(!ro_write_denied.to_string().is_empty());
    chmod_recursive(&ro_clone, 0o700, 0o600);
    assert_eq!(git_ok(&ro_clone, &["show-ref"]), ro_refs_before);

    // 3. Host-mediated LibrarianGrant (`FileBackedHostAuthority`) with delivery-time revocation recheck!
    let conv_a = dir_a.join("conv_a");
    let conv_s = dir_s.join("conv_s");
    let idx_dir = dir_host.join("mediated_index");
    std::fs::create_dir_all(&conv_a).unwrap();
    std::fs::create_dir_all(&conv_s).unwrap();
    std::fs::create_dir_all(&idx_dir).unwrap();
    std::fs::write(
        conv_a.join("a.jsonl"),
        "{\"thread_id\":\"t-a\",\"turn_id\":\"a1\",\"turn_index\":1,\"role\":\"user\",\"content\":\"orchid_private_alpha_7711 personal credential vault\",\"timestamp\":1766000100,\"project\":\"priv-a\"}\n",
    )
    .unwrap();
    std::fs::write(
        conv_s.join("s.jsonl"),
        "{\"thread_id\":\"t-s\",\"turn_id\":\"s1\",\"turn_index\":1,\"role\":\"user\",\"content\":\"quartz_shared_team_9933 shared runbook port 6200\",\"timestamp\":1766000200,\"project\":\"shared\"}\n",
    )
    .unwrap();

    use memoria::local_conversations::{
        index_local_conversations, AdapterKind, AuthorizedRoot, AuthorizedScopeGrant,
        ConversationScopeKind, CrashPoint, IndexConversationsRequest,
    };
    let idx_str = idx_dir.to_string_lossy().to_string();
    index_local_conversations(&IndexConversationsRequest {
        index_dir: idx_str.clone(),
        grant: AuthorizedScopeGrant {
            grant_id: "ingest-212".into(),
            owner: "host-admin".into(),
            publication_granted: false,
            expires_at: None,
            roots: vec![
                AuthorizedRoot {
                    root_id: "root-priv-a".into(),
                    path: conv_a.to_string_lossy().into(),
                    adapter: AdapterKind::CodexJsonl,
                    account_id: "acct-a".into(),
                    profile: Some("personal".into()),
                    project: Some("priv-a".into()),
                    scope_kind: ConversationScopeKind::Personal,
                    exclusions: vec![],
                    allow_symlinks: false,
                    sensitivity: 3,
                },
                AuthorizedRoot {
                    root_id: "root-shared-s".into(),
                    path: conv_s.to_string_lossy().into(),
                    adapter: AdapterKind::CodexJsonl,
                    account_id: "acct-shared".into(),
                    profile: Some("team".into()),
                    project: Some("shared".into()),
                    scope_kind: ConversationScopeKind::Repository,
                    exclusions: vec![],
                    allow_symlinks: false,
                    sensitivity: 1,
                },
            ],
        },
        preview: false,
        force_rebuild: false,
        now: None,
        crash_point: CrashPoint::None,
    })
    .unwrap();

    let policy_path = dir_host.join("authority.json");
    let write_host_policy = |epoch: u64, revoked: bool| {
        let snap = memoria::librarian::HostAuthoritySnapshot {
            authority_epoch: epoch,
            revoked,
            grant: memoria::librarian::LibrarianGrant {
                grant_id: "grant-shared-s".into(),
                caller_id: "shared-session-agent".into(),
                audience: "team:shared".into(),
                purpose: "issue_212_cross_principal_qualification".into(),
                permitted_stores: vec![idx_str.clone()],
                permitted_roots: vec!["root-shared-s".into()],
                permitted_projects: vec!["shared".into()],
                allow_personal: false,
                max_sensitivity: 1,
                allowed_actions: [
                    memoria::librarian::LibrarianAction::Search,
                    memoria::librarian::LibrarianAction::Disclose,
                ]
                .into_iter()
                .collect(),
                expires_at: 2_500_000_000,
                denied_by_empty_intersection: false,
                required_audiences: Vec::new(),
            },
            delegated_for: None,
        };
        std::fs::write(&policy_path, serde_json::to_vec_pretty(&snap).unwrap()).unwrap();
        std::fs::set_permissions(&policy_path, std::fs::Permissions::from_mode(0o600)).unwrap();
    };

    let run_mediated = |query: &str, with_env: bool| -> (bool, Value) {
        let mut cmd = Command::new(bin());
        cmd.arg("librarian-mediated")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        if with_env {
            cmd.env("MEMORIA_HOST_AUTHORITY_FILE", &policy_path);
        } else {
            cmd.env_remove("MEMORIA_HOST_AUTHORITY_FILE");
        }
        let mut child = cmd.spawn().unwrap();
        write!(
            child.stdin.as_mut().unwrap(),
            "{}",
            json!({
                "store_dir": idx_str,
                "query": query,
                "requested_action": "disclose",
                "prompt_claimed_role": "librarian",
                "max_results": 5
            })
        )
        .unwrap();
        let out = child.wait_with_output().unwrap();
        let v: Value = serde_json::from_slice(&out.stdout)
            .unwrap_or_else(|_| json!({"stderr": String::from_utf8_lossy(&out.stderr)}));
        (out.status.success(), v)
    };

    // Missing host authority file fails closed!
    let (ok_no_env, _) = run_mediated("quartz_shared_team_9933", false);
    assert!(!ok_no_env, "librarian-mediated must fail closed without MEMORIA_HOST_AUTHORITY_FILE");

    // Epoch 1 (active): discloses shared S, withholds private A even with claimed role "librarian".
    write_host_policy(1, false);
    let (ok_s, resp_s) = run_mediated("quartz_shared_team_9933", true);
    assert!(ok_s);
    assert_eq!(resp_s["status"], "ok");
    assert_eq!(resp_s["mediation_mode"], "host_mediated");
    assert_eq!(resp_s["claimed_role_ignored"], true);
    assert!(resp_s.to_string().contains("quartz_shared_team_9933"));
    assert!(!resp_s.to_string().contains("orchid_private_alpha_7711"));

    let (ok_a, resp_a) = run_mediated("orchid_private_alpha_7711", true);
    assert!(ok_a);
    assert_eq!(resp_a["status"], "abstained");
    assert!(resp_a["matches"].as_array().unwrap().is_empty());
    assert!(!resp_a.to_string().contains("personal credential vault"));

    // Epoch 2 (revoked at host boundary): delivery-time recheck immediately blocks previously authorized query!
    write_host_policy(2, true);
    let (ok_rev, resp_rev) = run_mediated("quartz_shared_team_9933", true);
    assert!(ok_rev);
    assert_eq!(resp_rev["status"], "abstained");
    assert!(resp_rev["matches"].as_array().unwrap().is_empty());
    assert!(!resp_rev.to_string().contains("shared runbook port 6200"));

    let _ = std::fs::remove_dir_all(&tmp);
}
