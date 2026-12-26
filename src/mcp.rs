//! Optional native Rust stdio MCP adapter over Memoria's canonical core operations (#182).
//!
//! Design invariants:
//! - Zero external MCP crate dependencies; pure stdlib stdio + `serde_json`.
//! - Daemonless, single-process, scoped strictly to the configured `--store` / `MEMORIA_STORE`.
//! - Tool arguments can NEVER override the configured store path (principal/store boundary).
//! - Read-only by default; `--allow-writes` is required to admit `memoria_remember` / `memoria_revise`.
//! - Preserves mandatory 14-field classification, accepted-main visibility, provenance, and
//!   append-only non-destructive history (no destructive overwrite/delete tools).
#![forbid(unsafe_code)]

use crate::ops::{
    provenance, recall, remember_scoped_with_client_context, revise_scoped_with_client_context,
    withdraw_with_client_context, RecallRequest, ScopedRememberRequest, ScopedReviseRequest,
    WithdrawRequest,
};
use crate::retrieval::scan_injection;
use crate::store::status;
use serde_json::{json, Value};
use std::io::{self, BufRead, BufReader, Write};

const SUPPORTED_PROTOCOL_VERSIONS: &[&str] = &["2025-03-26", "2024-11-05"];
const MAX_FRAME_BYTES: usize = 1024 * 1024; // 1 MiB bounded frame cap

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Framing {
    Jsonl,
    ContentLength,
}

#[derive(Clone, Debug)]
pub struct McpConfig {
    pub framing: Framing,
    pub allow_writes: bool,
}

pub fn mcp_schema(allow_writes: bool) -> Value {
    let mut tools = vec![
        json!({
            "name": "memoria_recall",
            "description": "Search accepted-main Memoria records in the configured store. Read-only; returns schema-validated records, attribution, and explicit abstention when absent.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "query": { "type": "string", "description": "Natural-language search query" },
                    "limit": { "type": "integer", "minimum": 1, "maximum": 50 }
                },
                "required": ["query"],
                "additionalProperties": false
            }
        }),
        json!({
            "name": "memoria_provenance",
            "description": "Inspect full temporal provenance, source, and superseding revision chain for a note ID or query in the configured store.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "target": { "type": "string", "description": "Node ID or query string" },
                    "revision": { "type": "string", "description": "Optional Git revision (defaults to accepted main)" }
                },
                "required": ["target"],
                "additionalProperties": false
            }
        }),
        json!({
            "name": "memoria_status",
            "description": "Inspect store status at a Git revision (defaults to HEAD).",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "revision": { "type": "string" }
                },
                "additionalProperties": false
            }
        }),
        json!({
            "name": "memoria_scan_injection",
            "description": "Scan stored notes at a revision for untrusted prompt-injection patterns and verify non-executable data envelopes.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "revision": { "type": "string" },
                    "node_id": { "type": "integer", "minimum": 1 }
                },
                "additionalProperties": false
            }
        }),
    ];

    if allow_writes {
        let expected_schema = json!({
            "type": "object",
            "properties": {
                "store": { "type": "string" },
                "revision": { "type": "string" },
                "node_id": { "type": "integer", "minimum": 1 },
                "record_sha256": { "type": "string" }
            },
            "required": ["store", "revision", "node_id", "record_sha256"],
            "additionalProperties": false
        });
        let owner_auth_schema = json!({
            "type": "object",
            "properties": {
                "approved": { "type": "boolean" },
                "owner_id": { "type": "string" },
                "approval_ref": { "type": "string" },
                "store_id": { "type": "string" }
            },
            "required": ["approved", "owner_id"],
            "additionalProperties": false
        });
        tools.push(json!({
            "name": "memoria_remember",
            "description": "Append a new schema-validated note (requires complete 14-field classification) to the configured store. Enforces pre-publication secret/injection checks, versioned expected pins, near-match review candidates, and explicit owner authorization for preference/profile promotion. Never overwrites existing history.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "text": { "type": "string" },
                    "source": { "type": "string" },
                    "title": { "type": "string" },
                    "url": { "type": "string" },
                    "labels": { "type": "array", "items": { "type": "string" } },
                    "time": { "type": "integer", "minimum": 0 },
                    "sync": { "type": "boolean" },
                    "no_pr": { "type": "boolean" },
                    "classification": { "type": "object" },
                    "supersedes": { "type": "integer", "minimum": 1 },
                    "supersedes_reason": { "type": "string" },
                    "evidence_ref": { "type": "string" },
                    "asserted_by": { "type": "string" },
                    "source_revision": { "type": "string" },
                    "links": { "type": "array", "items": { "type": "object" } },
                    "expected": expected_schema,
                    "expected_revision": { "type": "string" },
                    "expected_version": { "type": "string" },
                    "expected_store": { "type": "string" },
                    "expected_store_id": { "type": "string" },
                    "expected_record_sha256": { "type": "string" },
                    "destination": { "type": "object" },
                    "audience": { "type": "string" },
                    "store_kind": { "type": "string" },
                    "owner_authorized": { "type": "boolean" },
                    "owner_authorization": owner_auth_schema,
                    "preview": { "type": "boolean" },
                    "approval": { "type": "string" }
                },
                "required": ["text", "classification"],
                "additionalProperties": false
            }
        }));
        tools.push(json!({
            "name": "memoria_revise",
            "description": "Record a linked superseding revision for an existing note in the configured store, enforcing expected version/store conflict detection, near-match review abstention, explicit owner authorization for preference promotion, and pre-publication safety checks while preserving full temporal history.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "target_id": { "type": "integer", "minimum": 1 },
                    "query": { "type": "string" },
                    "new_text": { "type": "string" },
                    "reason": { "type": "string" },
                    "evidence_ref": { "type": "string" },
                    "source": { "type": "string" },
                    "labels": { "type": "array", "items": { "type": "string" } },
                    "links": { "type": "array", "items": { "type": "object" } },
                    "classification": { "type": "object" },
                    "expected": expected_schema,
                    "expected_revision": { "type": "string" },
                    "expected_version": { "type": "string" },
                    "expected_store": { "type": "string" },
                    "expected_store_id": { "type": "string" },
                    "expected_record_sha256": { "type": "string" },
                    "revision": { "type": "string" },
                    "destination": { "type": "object" },
                    "audience": { "type": "string" },
                    "store_kind": { "type": "string" },
                    "owner_authorized": { "type": "boolean" },
                    "owner_authorization": owner_auth_schema,
                    "sync": { "type": "boolean" },
                    "no_pr": { "type": "boolean" }
                },
                "required": ["new_text"],
                "additionalProperties": false
            }
        }));
        tools.push(json!({
            "name": "memoria_withdraw",
            "description": "Withdraw exactly one logical assertion (including all of its derived_from chunks and derived views) while preserving unrelated assertions and original Git history. Distinct from revision/supersession and hard redaction.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "target_id": { "type": "integer", "minimum": 1 },
                    "reason": { "type": "string" },
                    "source": { "type": "string" },
                    "asserted_by": { "type": "string" },
                    "evidence_ref": { "type": "string" },
                    "expected": expected_schema,
                    "expected_revision": { "type": "string" },
                    "expected_version": { "type": "string" },
                    "expected_store": { "type": "string" },
                    "expected_store_id": { "type": "string" },
                    "expected_record_sha256": { "type": "string" },
                    "destination": { "type": "object" },
                    "audience": { "type": "string" },
                    "store_kind": { "type": "string" },
                    "owner_authorized": { "type": "boolean" },
                    "owner_authorization": owner_auth_schema,
                    "derived_view_path": { "type": "string" },
                    "time": { "type": "integer", "minimum": 0 },
                    "sync": { "type": "boolean" },
                    "no_pr": { "type": "boolean" }
                },
                "required": ["target_id", "reason"],
                "additionalProperties": false
            }
        }));
    }

    json!({
        "schema_version": "memoria.mcp.v1",
        "server_name": "memoria-mcp",
        "server_version": env!("CARGO_PKG_VERSION"),
        "supported_protocol_versions": SUPPORTED_PROTOCOL_VERSIONS,
        "allow_writes": allow_writes,
        "destructive_overwrite_or_delete_supported": false,
        "store_override_via_tool_args_allowed": false,
        "edit_policy_enforcement": crate::scoped_edits::edit_policy_enforcement_report(),
        "tools": tools
    })
}

fn read_frame<R: BufRead>(reader: &mut R, framing: Framing) -> io::Result<Option<String>> {
    match framing {
        Framing::Jsonl => {
            let mut line = String::new();
            loop {
                line.clear();
                let n = reader.read_line(&mut line)?;
                if n == 0 {
                    return Ok(None);
                }
                if line.len() > MAX_FRAME_BYTES {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "frame exceeds max_frame_bytes",
                    ));
                }
                let trimmed = line.trim();
                if !trimmed.is_empty() {
                    return Ok(Some(trimmed.to_string()));
                }
            }
        }
        Framing::ContentLength => {
            let mut content_length: Option<usize> = None;
            let mut header_line = String::new();
            loop {
                header_line.clear();
                let n = reader.read_line(&mut header_line)?;
                if n == 0 {
                    return Ok(None);
                }
                let trimmed = header_line.trim();
                if trimmed.is_empty() {
                    if content_length.is_some() {
                        break;
                    }
                    continue;
                }
                if let Some((k, v)) = trimmed.split_once(':') {
                    if k.trim().eq_ignore_ascii_case("content-length") {
                        let len = v.trim().parse::<usize>().map_err(|_| {
                            io::Error::new(io::ErrorKind::InvalidData, "invalid Content-Length")
                        })?;
                        if len > MAX_FRAME_BYTES {
                            return Err(io::Error::new(
                                io::ErrorKind::InvalidData,
                                "frame exceeds max_frame_bytes",
                            ));
                        }
                        content_length = Some(len);
                    }
                }
            }
            let len = content_length.ok_or_else(|| {
                io::Error::new(io::ErrorKind::InvalidData, "missing Content-Length header")
            })?;
            let mut buf = vec![0u8; len];
            reader.read_exact(&mut buf)?;
            let body = String::from_utf8(buf)
                .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "invalid UTF-8 frame"))?;
            Ok(Some(body))
        }
    }
}

fn write_frame<W: Write>(writer: &mut W, framing: Framing, payload: &Value) -> io::Result<()> {
    let body = serde_json::to_string(payload)
        .map_err(|e| io::Error::new(io::ErrorKind::Other, e.to_string()))?;
    match framing {
        Framing::Jsonl => {
            writer.write_all(body.as_bytes())?;
            writer.write_all(b"\n")?;
        }
        Framing::ContentLength => {
            write!(writer, "Content-Length: {}\r\n\r\n{}", body.len(), body)?;
        }
    }
    writer.flush()
}

fn rpc_ok(id: Value, result: Value) -> Value {
    json!({ "jsonrpc": "2.0", "id": id, "result": result })
}

fn rpc_err(id: Value, code: i64, message: &str) -> Value {
    json!({ "jsonrpc": "2.0", "id": id, "error": { "code": code, "message": message } })
}

fn tool_ok(payload: Value) -> Value {
    let text = serde_json::to_string(&payload).unwrap_or_else(|_| "{}".to_string());
    json!({
        "content": [{ "type": "text", "text": text }],
        "structuredContent": payload,
        "isError": false
    })
}

fn tool_err(code: &str, message: &str) -> Value {
    let payload = json!({ "error_code": code, "error": message });
    let text = serde_json::to_string(&payload).unwrap_or_else(|_| message.to_string());
    json!({
        "content": [{ "type": "text", "text": text }],
        "structuredContent": payload,
        "isError": true
    })
}

fn tool_err_classified(default_code: &str, message: &str) -> Value {
    let code = if message.starts_with("CLOUD_AUTH_REQUIRED:") {
        "cloud_auth_required"
    } else if message.starts_with("CLOUD_TRANSPORT_UNAVAILABLE:") {
        "cloud_transport_unavailable"
    } else if message.starts_with("PREFERENCE_PROMOTION_UNAUTHORIZED:") {
        "preference_promotion_unauthorized"
    } else if message.starts_with("SENSITIVE_INPUT_REJECTED:") {
        "sensitive_input_rejected"
    } else if message.starts_with("UNTRUSTED_INSTRUCTION_REJECTED:") {
        "untrusted_instruction_rejected"
    } else if message.starts_with("WRONG_STORE_ID:")
        || message.starts_with("WRONG_STORE_KIND:")
        || message.starts_with("AUDIENCE_MISMATCH:")
        || message.starts_with("AMBIGUOUS_DESTINATION:")
        || message.starts_with("CROSS_STORE_OR_UNRELATED_REVISION:")
    {
        "store_binding_denied"
    } else if message.starts_with("READ_ONLY_ROLE_DENIED:") {
        "read_only_role_denied"
    } else if message.starts_with("AMBIGUOUS_TARGET:") {
        "ambiguous_target"
    } else if message.starts_with("CLASSIFICATION_") {
        "classification_invalid"
    } else if message.starts_with("EXPECTED_PIN_") {
        "expected_pin_invalid"
    } else {
        default_code
    };
    tool_err(code, message)
}

fn reject_store_override(args: &Value) -> Result<(), Value> {
    if let Some(obj) = args.as_object() {
        for forbidden in ["store", "repo", "store_path", "repo_path"] {
            if obj.contains_key(forbidden) {
                return Err(tool_err(
                    "store_override_denied",
                    "store path is strictly scoped by server configuration; tool arguments cannot select another store",
                ));
            }
        }
    }
    Ok(())
}

pub fn handle_message(raw: &str, cfg: &McpConfig) -> Option<Value> {
    if let Err(e) = memoria_core::schema::reject_duplicate_json_keys(raw) {
        return Some(rpc_err(Value::Null, -32700, &format!("{}: {}", e.code(), e)));
    }
    let msg: Value = match serde_json::from_str(raw) {
        Ok(v) => v,
        Err(_) => return Some(rpc_err(Value::Null, -32700, "parse error: invalid JSON")),
    };
    let id = msg.get("id").cloned();
    let method = match msg.get("method").and_then(|m| m.as_str()) {
        Some(m) => m,
        None => {
            return id.map(|i| rpc_err(i, -32600, "invalid request: missing method"));
        }
    };
    let id = match id {
        Some(i) => i,
        None => return None,
    };
    let params = msg.get("params").cloned().unwrap_or_else(|| json!({}));

    match method {
        "initialize" => {
            let requested = params
                .get("protocolVersion")
                .and_then(|v| v.as_str())
                .unwrap_or("2025-03-26");
            if !SUPPORTED_PROTOCOL_VERSIONS.contains(&requested) {
                return Some(rpc_err(
                    id,
                    -32602,
                    &format!("unsupported protocolVersion '{requested}'"),
                ));
            }
            Some(rpc_ok(
                id,
                json!({
                    "protocolVersion": requested,
                    "capabilities": { "tools": { "listChanged": false } },
                    "serverInfo": {
                        "name": "memoria-mcp",
                        "version": env!("CARGO_PKG_VERSION")
                    }
                }),
            ))
        }
        "ping" => Some(rpc_ok(id, json!({}))),
        "shutdown" => Some(rpc_ok(id, json!({ "shutdown": true }))),
        "tools/list" => {
            let schema = mcp_schema(cfg.allow_writes);
            Some(rpc_ok(id, json!({ "tools": schema["tools"] })))
        }
        "tools/call" => {
            let name = match params.get("name").and_then(|n| n.as_str()) {
                Some(n) => n,
                None => return Some(rpc_err(id, -32602, "missing tool name")),
            };
            let args = params.get("arguments").cloned().unwrap_or_else(|| json!({}));
            if let Err(denied) = reject_store_override(&args) {
                return Some(rpc_ok(id, denied));
            }
            let result = match name {
                "memoria_recall" => {
                    let query = match args.get("query").and_then(|q| q.as_str()) {
                        Some(q) if !q.trim().is_empty() => q.to_string(),
                        _ => {
                            return Some(rpc_ok(
                                id,
                                tool_err("invalid_arguments", "query must be a non-empty string"),
                            ))
                        }
                    };
                    let limit = args.get("limit").and_then(|v| v.as_u64()).map(|n| n as usize);
                    let req = RecallRequest {
                        query,
                        revision: None,
                        limit,
                        filter: None,
                    };
                    match recall(req) {
                        Ok(v) => tool_ok(v),
                        Err(e) => tool_err_classified("recall_failed", &e),
                    }
                }
                "memoria_provenance" => {
                    let target = match args.get("target").and_then(|q| q.as_str()) {
                        Some(q) if !q.trim().is_empty() => q,
                        _ => {
                            return Some(rpc_ok(
                                id,
                                tool_err("invalid_arguments", "target must be a non-empty string"),
                            ))
                        }
                    };
                    let rev = args.get("revision").and_then(|v| v.as_str());
                    match provenance(target, rev) {
                        Ok(v) => tool_ok(v),
                        Err(e) => tool_err_classified("provenance_failed", &e),
                    }
                }
                "memoria_status" => {
                    let rev = args.get("revision").and_then(|v| v.as_str()).unwrap_or("HEAD");
                    match status(rev) {
                        Ok(v) => tool_ok(v),
                        Err(e) => tool_err_classified("status_failed", &e),
                    }
                }
                "memoria_scan_injection" => {
                    if let Err(e) = crate::config::ensure_local_or_fail_closed_cloud("mcp.scan_injection") {
                        tool_err_classified("scan_injection_failed", &e)
                    } else {
                        let rev = args.get("revision").and_then(|v| v.as_str()).unwrap_or("HEAD");
                        let node_id = args.get("node_id").and_then(|v| v.as_u64()).map(|n| n as u32);
                        match scan_injection(rev, node_id) {
                            Ok(v) => tool_ok(v),
                            Err(e) => tool_err_classified("scan_injection_failed", &e),
                        }
                    }
                }
                "memoria_remember" => {
                    if !cfg.allow_writes {
                        tool_err(
                            "read_only_session_denied",
                            "memoria_remember requires starting `memoria mcp serve --allow-writes`",
                        )
                    } else {
                        match serde_json::from_value::<ScopedRememberRequest>(args) {
                            Ok(req) => match remember_scoped_with_client_context(req, true) {
                                Ok(v) => tool_ok(v),
                                Err(e) => tool_err_classified("remember_failed", &e),
                            },
                            Err(e) => {
                                tool_err("invalid_arguments", &format!("invalid RememberRequest: {e}"))
                            }
                        }
                    }
                }
                "memoria_revise" => {
                    if !cfg.allow_writes {
                        tool_err(
                            "read_only_session_denied",
                            "memoria_revise requires starting `memoria mcp serve --allow-writes`",
                        )
                    } else {
                        match serde_json::from_value::<ScopedReviseRequest>(args) {
                            Ok(req) => match revise_scoped_with_client_context(req, true) {
                                Ok(v) => tool_ok(v),
                                Err(e) => tool_err_classified("revise_failed", &e),
                            },
                            Err(e) => {
                                tool_err("invalid_arguments", &format!("invalid ReviseRequest: {e}"))
                            }
                        }
                    }
                }
                "memoria_withdraw" => {
                    if !cfg.allow_writes {
                        tool_err(
                            "read_only_session_denied",
                            "memoria_withdraw requires starting `memoria mcp serve --allow-writes`",
                        )
                    } else {
                        match serde_json::from_value::<WithdrawRequest>(args) {
                            Ok(req) => match withdraw_with_client_context(req, true) {
                                Ok(v) => tool_ok(v),
                                Err(e) => tool_err_classified("withdraw_failed", &e),
                            },
                            Err(e) => {
                                tool_err("invalid_arguments", &format!("invalid WithdrawRequest: {e}"))
                            }
                        }
                    }
                }
                "memory_write" | "memory_delete" => tool_err(
                    "destructive_mutation_unsupported",
                    "Memoria is append-only Git-native; destructive path overwrite/delete is refused by design (use memoria_remember / memoria_revise / memoria_withdraw)",
                ),
                other => tool_err("unknown_tool", &format!("unknown tool '{other}'")),
            };
            Some(rpc_ok(id, result))
        }
        other => Some(rpc_err(id, -32601, &format!("method not found: {other}"))),
    }
}

pub fn serve_stdio(cfg: McpConfig) -> Result<(), String> {
    let stdin = io::stdin();
    let stdout = io::stdout();
    let mut reader = BufReader::new(stdin.lock());
    let mut writer = stdout.lock();

    loop {
        match read_frame(&mut reader, cfg.framing) {
            Ok(Some(raw)) => {
                let is_shutdown = serde_json::from_str::<Value>(&raw)
                    .ok()
                    .and_then(|v| {
                        v.get("method")
                            .and_then(|m| m.as_str())
                            .map(|s| s == "shutdown")
                    })
                    .unwrap_or(false);
                if let Some(resp) = handle_message(&raw, &cfg) {
                    write_frame(&mut writer, cfg.framing, &resp).map_err(|e| e.to_string())?;
                }
                if is_shutdown {
                    break;
                }
            }
            Ok(None) => break,
            Err(e) => {
                let resp = rpc_err(Value::Null, -32600, &format!("framing error: {e}"));
                let _ = write_frame(&mut writer, cfg.framing, &resp);
                break;
            }
        }
    }
    Ok(())
}
