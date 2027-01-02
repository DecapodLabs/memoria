#![forbid(unsafe_code)]
use memoria::{
    archive::{archive_at, archive_status, build_index, DEFAULT_PARTITION_WINDOW_SECS},
    assertions::{check_draft_grounding, project_assertions},
    bitemporal::bitemporal_recall,
    cited_retrieval::{extract_authorized_document, recall_cited_passages},
    config::{migrate_config, retention_preview, show_config, show_config_view, ConfigOverrides},
    conversation_recall::conversation_recall,
    corrections::resolve_scoped_citation_corrections,
    derived_views::handle_derived_view,
    edges::edge_inventory,
    engine::core_info,
    epistemic::{
        compute_correction_advisories, discover_semantic_contradictions, get_dispute,
        list_disputes, DisputeQuery, KernelResolutionReceipt,
    },
    exchange::{export_exchange, export_lossy_projection, import_exchange},
    follow::{
        follow_add, follow_import, follow_list, follow_recall, follow_refresh, follow_remove,
    },
    graph_analysis::{
        analyze_graph, audit_graph_integrity, diff_graph_snapshots, generate_maintenance_review,
    },
    ingest::{
        blob_put, blob_verify, import_bookmarks, import_messages, inbox_list, validate_safe_url,
    },
    intake_profiles::{
        apply_profile_intake, export_intake_profile, import_intake_profile_json,
        list_intake_profiles, preview_profile_intake, select_intake_profile,
    },
    librarian::{
        librarian_query, librarian_query_mediated, os_isolation_boundaries, FileBackedHostAuthority,
    },
    lifecycle::{export_rev, find_contradictions, find_duplicates, privacy_audit, redact_node},
    lifecycle_preview::preview_lifecycle,
    lineage::note_lineage,
    local_conversations::{
        index_local_conversations, local_adapter_capabilities, revoke_local_conversation,
    },
    mascot::run_mascot_cmd,
    ops::{
        help_info, init_store_with_options, provenance, recall, recover_store, setup_store,
        version_info, withdraw, RecallRequest,
    },
    provenance::{capture_conversation_notes, client_capabilities},
    reading_list::{save_reading_item, search_reading_list, update_reading_state},
    relevance::{
        add_user_commentary, inspect_link, revise_interpretation, save_link, why_now, why_then,
        WhyNowRequest,
    },
    retrieval::{
        evidence_query, evidence_query_v2, rank_search, recover_related_research,
        resurface_context, scan_injection, DEFAULT_STALE_AFTER_SECS,
    },
    review::{review_dependencies_page, ReviewCursor},
    selective_publish::{publish_apply, publish_preview, publish_withdraw},
    share_intake::{drain_share_queue, enqueue_share, list_share_queue},
    shared_origins::analyze_shared_origins,
    store::{capture, discover, lookup, recover, resurface, search, snapshot, status, verify},
    sync::{check_ci_diff, sync_repo, verify_data_only, verify_single_append},
    unified_recall::{build_portable_handoff, run_retrieval_ablation, search_turns_and_notes},
    upgrade::{upgrade, upgrade_dry_run, verify_upgrade},
    views::{
        build_scoped_context_pack_with_payload_budget, evaluate_view, list_view_definitions,
        save_view_definition_json, PayloadBoundedContextPackRequest,
    },
    Field, Predicate, VERSION,
};
use serde::Deserialize;
use serde_json::{json, Value};
use std::io::{IsTerminal, Read};

#[derive(Deserialize)]
#[serde(rename_all = "snake_case")]
enum Filter {
    Equal(String, u8),
    Between(String, u8, u8),
    Unknown(String),
    All(Vec<Filter>),
    Any(Vec<Filter>),
}
impl Filter {
    fn compile(self) -> Result<Predicate, String> {
        let field = |name: String| {
            Field::ALL
                .into_iter()
                .find(|f| f.name() == name)
                .ok_or_else(|| "unknown field".to_string())
        };
        let val = |f: Field, n| f.logical(n).map_err(|e| format!("{e:?}"));
        Ok(match self {
            Self::Equal(name, n) => Predicate::Equal(val(field(name)?, n)?),
            Self::Unknown(name) => Predicate::Unknown(field(name)?),
            Self::Between(name, a, b) => {
                let f = field(name)?;
                if f as u8 >= 8 || a > b {
                    return Err("invalid ordinal range".into());
                }
                Predicate::Between(val(f, a)?, val(f, b)?)
            }
            Self::All(v) => {
                Predicate::All(v.into_iter().map(Self::compile).collect::<Result<_, _>>()?)
            }
            Self::Any(v) => {
                Predicate::Any(v.into_iter().map(Self::compile).collect::<Result<_, _>>()?)
            }
        })
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Query {
    #[serde(default)]
    backlinks: bool,
    #[serde(default = "current_version")]
    version: u8,
    limit: Option<usize>,
    after: Option<u32>,
    revision: String,
    label: Option<Label>,
    text: Option<String>,
    hops: u8,
    time: Option<u32>,
    filter: Filter,
}
#[derive(Deserialize)]
#[serde(untagged)]
enum Label {
    Name(String),
    Id(u32),
}
fn current_version() -> u8 {
    VERSION
}
#[derive(Clone, Debug, PartialEq, Eq)]
enum InputSource {
    Stdin,
    Inline(String),
    File(std::path::PathBuf),
}

const MAX_STDIN_BYTES: usize = 8 * 1024 * 1024;

fn read_request_utf8<R: Read>(
    source: &InputSource,
    is_tty: bool,
    reader: R,
    command: &str,
) -> Result<String, String> {
    match source {
        InputSource::Inline(raw) => {
            if raw.len() > MAX_STDIN_BYTES {
                return Err("input exceeds 8 MiB".into());
            }
            Ok(raw.clone())
        }
        InputSource::File(path) => {
            let bytes = std::fs::read(path)
                .map_err(|_| format!("failed reading input file '{}'", path.display()))?;
            if bytes.len() > MAX_STDIN_BYTES {
                return Err("input exceeds 8 MiB".into());
            }
            String::from_utf8(bytes).map_err(|_| "invalid UTF-8 input".into())
        }
        InputSource::Stdin => {
            if is_tty {
                return Err(format!(
                    "INTERACTIVE_STDIN_REQUIRED: '{command}' reads JSON from stdin; pipe JSON, pass --input '<JSON>' or --file <PATH>, or run 'memoria {command} --help'"
                ));
            }
            let mut bytes = Vec::new();
            reader
                .take((MAX_STDIN_BYTES + 1) as u64)
                .read_to_end(&mut bytes)
                .map_err(|_| "input error")?;
            if bytes.len() > MAX_STDIN_BYTES {
                return Err("input exceeds 8 MiB".into());
            }
            String::from_utf8(bytes).map_err(|_| "invalid UTF-8 input".into())
        }
    }
}

fn input_from<T: serde::de::DeserializeOwned>(
    source: &InputSource,
    command: &str,
) -> Result<T, String> {
    let raw = read_request_utf8(
        source,
        std::io::stdin().is_terminal(),
        std::io::stdin(),
        command,
    )?;
    serde_json::from_str(&raw).map_err(|_| "invalid request JSON".into())
}

fn input_strict_from<T: serde::de::DeserializeOwned>(
    source: &InputSource,
    command: &str,
) -> Result<T, String> {
    let raw = read_request_utf8(
        source,
        std::io::stdin().is_terminal(),
        std::io::stdin(),
        command,
    )?;
    memoria::schema::reject_duplicate_json_keys(&raw)
        .map_err(|e| format!("{}: {}", e.code(), e))?;
    serde_json::from_str(&raw).map_err(|_| "invalid request JSON".into())
}

fn subcommand_help(cmd: &str) -> Option<Value> {
    let stdin_opts = json!(["piped stdin JSON", "--input '<JSON>'", "--file <PATH>"]);
    let (usage, reads_stdin, example): (&str, bool, Value) = match cmd {
        "remember" => (
            "memoria [--store PATH] remember [--input JSON | --file PATH] < request.json",
            true,
            json!({
                "text": "Example note",
                "source": "agent",
                "labels": ["project:demo"],
                "classification": {
                    "schema_version": 2,
                    "fields": {
                        "importance": "unknown", "priority": "unknown",
                        "relation_weight": "unknown", "relation_depth": "unknown",
                        "source_value": "unknown", "confidence": "unknown",
                        "durability": "unknown", "sensitivity": "internal",
                        "node_kind": "unknown", "source_kind": "unknown",
                        "knowledge_kind": "unknown", "temporal_kind": "unknown",
                        "derivation_kind": "unknown", "maintenance_state": "unknown"
                    }
                }
            }),
        ),
        "revise" => (
            "memoria [--store PATH] revise [--input JSON | --file PATH] < request.json",
            true,
            json!({
                "target_id": 1,
                "new_text": "Corrected note",
                "reason": "updated evidence",
                "expected": {"store": "<store_binding>", "revision": "<sha>", "node_id": 1, "record_sha256": "<sha256>"},
                "classification": {"schema_version": 2, "fields": {"sensitivity": "internal"}}
            }),
        ),
        "withdraw" => (
            "memoria [--store PATH] withdraw [--input JSON | --file PATH] < request.json",
            true,
            json!({
                "target_id": 1,
                "reason": "retracted assertion; original bytes preserved in Git history",
                "expected": {"store": "<store_binding>", "revision": "<sha>", "node_id": 1, "record_sha256": "<sha256>"}
            }),
        ),
        "recall" => (
            "memoria [--store PATH] recall <QUERY>  |  memoria recall [--input JSON] < request.json",
            false,
            json!({"query": "topic", "limit": 5}),
        ),
        "reading-set" | "reading-reveal" => (
            "memoria [--store PATH] reading-set|reading-reveal < request.json",
            true,
            json!({"revision": "<accepted commit oid>", "cutoff": 1700000000, "query": "deployment", "max_bytes": 2048, "max_sensitivity": 0}),
        ),
        "capture" => (
            "memoria [--store PATH] capture [--stream] [--input JSON | --file PATH] < capture.json",
            true,
            json!({"version": 2, "base": "HEAD", "branch": "note-1", "nodes": []}),
        ),
        "query" => (
            "memoria [--store PATH] query [--input JSON | --file PATH] < query.json",
            true,
            json!({"version": 2, "revision": "HEAD", "text": "search terms", "hops": 0, "filter": {"all": []}}),
        ),
        "rank" => (
            "memoria [--store PATH] rank [--input JSON | --file PATH] < rank.json",
            true,
            json!({"query": "search terms", "revision": "main", "limit": 5, "mode": "local_hybrid"}),
        ),
        "get" => (
            "memoria [--store PATH] get <REV> <ID>",
            false,
            json!({"command": "memoria get main 1", "formats": ["v2_flat", "memoria.scale.v1"]}),
        ),
        "continuity" => (
            "memoria [--store PATH] continuity [--input JSON | --file PATH] < continuity.json",
            true,
            json!({"project": "ops", "recipient": "lee", "as_of": 10, "include_text": true}),
        ),
        "ibc" => (
            "memoria [--store PATH] ibc <send|reply|ack|inbox|thread|cursor-get|cursor-set> [--input JSON | --file PATH] < request.json",
            true,
            json!({
                "inbox": {"project": "ops", "recipient": "lee", "reader_id": "reader-lee", "include_text": true},
                "send": {"project": "ops", "to": "lee", "text": "Message", "ack_requested": true, "classification": {"schema_version": 2, "fields": {"sensitivity": "internal"}}},
                "reply": {"project": "ops", "to": "lee", "target_node_id": 1, "target_revision": "<sha>", "text": "Reply"},
                "ack": {"project": "ops", "to": "lee", "target_node_id": 1, "target_revision": "<sha>", "target_record_sha256": "<sha256>"},
                "thread": {"project": "ops", "recipient": "lee", "node_id": 1},
                "cursor-get": {"reader_id": "reader-lee", "project": "ops"},
                "cursor-set": {"reader_id": "reader-lee", "project": "ops", "last_read_revision": "<sha>", "read_node_ids": [1]}
            }),
        ),
        "prism-graph" | "prism-graph-mediated" => (
            "memoria [--store PATH] prism-graph [--input JSON | --file PATH] < request.json",
            true,
            json!({"revision": "main", "passage": "", "question": "query", "now": 1773273599}),
        ),
        "disputes" | "dispute-get" | "semantic-contradictions" | "correction-advisories" => (
            "memoria [--store PATH] <epistemic-cmd> [REV] [--input JSON | --file PATH]",
            true,
            json!({"revision": "main"}),
        ),
        "sync" => (
            "memoria [--store PATH] sync [--input JSON | --file PATH]",
            false,
            json!({"auto_fetch": true, "auto_merge": true, "auto_push": true}),
        ),
        "status" => ("memoria [--store PATH] status <REV>", false, json!({"command": "memoria status main"})),
        "lookup" => ("memoria [--store PATH] lookup <REV> <LABEL> <HOPS>", false, json!({"command": "memoria lookup main project:demo 1"})),
        "provenance" => ("memoria [--store PATH] provenance <ID_OR_QUERY> [REV]", false, json!({"command": "memoria provenance 1 main"})),
        "redact" => ("memoria [--store PATH] redact <BASE> <NODE_ID> <BRANCH>", false, json!({"command": "memoria redact main 1 redact-1"})),
        "export" => ("memoria [--store PATH] export <REV> <json|markdown|tar.gz> [OUT_PATH] [MAX_SENS] [--redact-counts]", false, json!({"command": "memoria export main json"})),
        "mcp" => ("memoria [--store PATH] mcp <schema|serve> [--framing jsonl|content-length] [--allow-writes]", false, json!({"command": "memoria mcp schema"})),
        "object" => (
            "memoria [--store PATH] object <put|get|head|list> [args...]",
            false,
            json!({"put": {"object_key": "docs/hello.txt", "text": "hello"}, "get": "memoria object get docs/hello.txt", "head": "memoria object head docs/hello.txt", "list": "memoria object list --prefix docs/"}),
        ),
        "ledger" => (
            "memoria [--store PATH] ledger <append|stream> [args...]",
            false,
            json!({"append": {"ledger_name": "audit/events", "entry_kind": "note.saved", "payload_json": {"ok": true}}, "stream": "memoria ledger stream audit/events --after-seq 0 --limit 50"}),
        ),
        "archive" => (
            "memoria [--store PATH] archive <seal|list|get> [args...]  |  memoria archive <REV> <NOW> <CUTOFF>",
            false,
            json!({"seal": {"archive_id": "snap-001", "format": "snapshot_v1", "text": "{}"}, "list": "memoria archive list", "get": "memoria archive get snap-001 --include-data"}),
        ),
        "cloud-git" => (
            "memoria [--store PATH] cloud-git <refs|push|fetch|sync|clone|verify> [args...]",
            false,
            json!({
                "refs": "memoria cloud-git refs",
                "push": "memoria cloud-git push [--ref refs/heads/main] [--all] [--force-with-lease] [--no-ledger]",
                "fetch": "memoria cloud-git fetch [--remote cloud] [--ref refs/heads/main]",
                "sync": "memoria cloud-git sync [--remote cloud] [--branch main] [--no-push]",
                "clone": "memoria cloud-git clone <TARGET_DIR> [--bare] [--remote cloud] [--branch main]",
                "verify": "memoria cloud-git verify"
            }),
        ),
        "git-remote-helper" => (
            "memoria [--store PATH] git-remote-helper [REMOTE] [URL]",
            false,
            json!({"protocol": "gitremote-helpers(7)", "capabilities": ["list", "fetch", "push"]}),
        ),
        "init" => ("memoria init [PATH] [--local-only] [--bare]", false, json!({"command": "memoria init --bare ./my-memoria"})),
        "setup" => ("memoria [--store PATH] setup [--provision-private [--name REPO] [--owner OWNER]]", false, json!({"command": "memoria setup"})),
        "profile-list" | "view-list" | "share-queue" => (
            "memoria [--store PATH] <command>",
            false,
            json!({"command": format!("memoria {cmd}")}),
        ),
        "profile-preview" | "profile-apply" | "profile-select" | "profile-import" => (
            "memoria [--store PATH] <profile-cmd> [--input JSON | --file PATH]",
            true,
            json!({"profile_id": "observation", "user_statement": "Observed p95 latency 12ms", "captured_at": "2026-12-23T00:00:00Z"}),
        ),
        "exchange-export" | "exchange-import" => (
            "memoria [--store PATH] <exchange-cmd> [--input JSON | --file PATH]",
            true,
            json!({"revision": "main"}),
        ),
        "view-eval" | "view-save" | "context-pack" => (
            "memoria [--store PATH] <view-cmd> [--input JSON | --file PATH]",
            true,
            json!({"revision": "main", "max_bytes": 16384}),
        ),
        "graph-analyze" | "graph-maintenance-review" | "assertions" | "ground-draft" | "extract-document" | "lifecycle-preview" | "citation-corrections" | "decision-chain" | "shared-origins" | "compose-write" | "compose-rollup" | "compose-query" | "compose-reconcile" | "embedded-store-status" => (
            "memoria [--store PATH] <cmd> [--input JSON | --file PATH]",
            true,
            json!({"revision": "main"}),
        ),
        "schema" | "discover" | "version" | "help" | "store-boundaries" | "core-info" | "edges" => (
            "memoria <command>",
            false,
            json!({"command": format!("memoria {cmd}")}),
        ),
        other => {
            let known = discover()["commands"]
                .as_array()
                .is_some_and(|cmds| {
                    cmds.iter().any(|c| {
                        c.as_str()
                            .and_then(|s| s.split_whitespace().next())
                            == Some(other)
                    })
                });
            if !known {
                return None;
            }
            ("memoria [--store PATH] <command> [--input JSON | --file PATH]", true, json!({"command": format!("memoria {other}")}))
        }
    };
    Some(json!({
        "command": cmd,
        "usage": usage,
        "reads_stdin_json": reads_stdin,
        "input_options": if reads_stdin { stdin_opts } else { json!(["CLI positional arguments"]) },
        "minimal_example": example,
        "note": "Run `memoria schema` for mandatory 14-field classification or `memoria discover` for all commands."
    }))
}
/// A pure transform over caller-supplied history. No implicit store access.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct PrismInput {
    request: memoria_core::prism::PrismRelevanceRequest,
    history: Vec<memoria_core::prism::PrismHistoryItem>,
    lineage: std::collections::BTreeMap<String, memoria_core::derived_views::OriginLineageRecord>,
    withdrawn: std::collections::BTreeSet<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct EpistemicOpenInput {
    repo_dir: std::path::PathBuf,
    agent_id: String,
    dispute_id: String,
    subject: String,
    provenance: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct EpistemicExchangeInput {
    worktree_dir: std::path::PathBuf,
    agent_id: String,
    todo_id: String,
    claim_id: String,
    kind: String,
    summary: String,
    #[serde(default)]
    evidence_digests: Vec<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct EpistemicConsumeApprovalInput {
    worktree_dir: std::path::PathBuf,
    agent_id: String,
    transition_id: String,
    #[serde(default = "default_global_scope")]
    scope: String,
    receipt: String,
}

fn default_global_scope() -> String {
    "global".to_string()
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct EpistemicReopenInput {
    worktree_dir: std::path::PathBuf,
    agent_id: String,
    dispute_id: String,
    todo_id: String,
    claim_id: String,
    reason: String,
    late_evidence_digests: Vec<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct EpistemicVerifyInput {
    worktree_dir: std::path::PathBuf,
    agent_id: String,
    receipt: KernelResolutionReceipt,
    #[serde(default)]
    expected_dispute_nodes: std::collections::BTreeSet<u32>,
}

fn run() -> Result<Value, String> {
    let raw_args: Vec<String> = std::env::args().skip(1).collect();
    let mut store_override: Option<String> = std::env::var("MEMORIA_STORE")
        .ok()
        .filter(|s| !s.trim().is_empty());
    let mut input_source = InputSource::Stdin;
    let mut args: Vec<String> = Vec::with_capacity(raw_args.len());
    let mut idx = 0usize;
    while idx < raw_args.len() {
        if (raw_args[idx] == "--store" || raw_args[idx] == "--repo") && idx + 1 < raw_args.len() {
            store_override = Some(raw_args[idx + 1].clone());
            idx += 2;
        } else if let Some(val) = raw_args[idx]
            .strip_prefix("--store=")
            .or_else(|| raw_args[idx].strip_prefix("--repo="))
        {
            store_override = Some(val.to_string());
            idx += 1;
        } else if raw_args[idx] == "--input" && idx + 1 < raw_args.len() {
            input_source = InputSource::Inline(raw_args[idx + 1].clone());
            idx += 2;
        } else if let Some(val) = raw_args[idx].strip_prefix("--input=") {
            input_source = InputSource::Inline(val.to_string());
            idx += 1;
        } else if raw_args[idx] == "--file"
            && idx + 1 < raw_args.len()
            && args.first().map(|s| s.as_str()) != Some("verify-classification")
        {
            input_source = InputSource::File(std::path::PathBuf::from(&raw_args[idx + 1]));
            idx += 2;
        } else if let Some(val) = raw_args[idx].strip_prefix("--file=") {
            if args.first().map(|s| s.as_str()) != Some("verify-classification") {
                input_source = InputSource::File(std::path::PathBuf::from(val));
                idx += 1;
            } else {
                args.push(raw_args[idx].clone());
                idx += 1;
            }
        } else {
            args.push(raw_args[idx].clone());
            idx += 1;
        }
    }

    // Handle per-subcommand help (`memoria <cmd> --help|-h` or `memoria help <cmd>`) before any store access.
    match args.as_slice() {
        [op, flag] if (flag == "--help" || flag == "-h") && op != "help" => {
            if let Some(doc) = subcommand_help(op) {
                return Ok(doc);
            }
        }
        [h, op] if h == "help" => {
            if op == "--help" || op == "-h" {
                return Ok(help_info());
            }
            if let Some(doc) = subcommand_help(op) {
                return Ok(doc);
            }
        }
        _ => {}
    }

    let cmd_name = args.first().map(|s| s.as_str()).unwrap_or("");

    // Handle init before changing cwd (since init may create the target directory).
    if cmd_name == "init" {
        let mut bare = false;
        let mut path_arg: Option<&str> = None;
        for arg in &args[1..] {
            match arg.as_str() {
                "--bare" => bare = true,
                "--local-only" => {}
                other if other.starts_with('-') => {
                    return Err(format!(
                        "unknown init option '{other}' (expected --bare or --local-only)"
                    ));
                }
                other => {
                    if path_arg.is_some() {
                        return Err("usage: memoria init [PATH] [--local-only] [--bare]".into());
                    }
                    path_arg = Some(other);
                }
            }
        }
        return init_store_with_options(path_arg.or(store_override.as_deref()), bare);
    }

    if let Some(ref store_path) = store_override {
        std::env::set_current_dir(store_path)
            .map_err(|e| format!("cannot access store directory '{store_path}': {e}"))?;
    }

    if args.first().map(|s| s.as_str()) == Some("object") {
        let sub = args.get(1).map(|s| s.as_str()).unwrap_or("");
        return match sub {
            "put" => {
                let req: memoria::ops::ObjectPutCliRequest =
                    input_strict_from(&input_source, "object put")?;
                let (_, backend) = memoria::config::open_configured_storage_backend("object.put")?;
                memoria::ops::object_put_op(backend.as_ref(), req)
            }
            "get" => {
                let key = args
                    .get(2)
                    .ok_or("usage: memoria object get <OBJECT_KEY>")?;
                let (_, backend) = memoria::config::open_configured_storage_backend("object.get")?;
                memoria::ops::object_get_op(backend.as_ref(), key)
            }
            "head" => {
                if args.len() < 3 {
                    return Err("usage: memoria object head <OBJECT_KEY>...".into());
                }
                let (_, backend) = memoria::config::open_configured_storage_backend("object.head")?;
                memoria::ops::object_head_op(backend.as_ref(), &args[2..])
            }
            "list" => {
                let mut query = memoria::storage_backend::ObjectListQuery::default();
                let mut i = 2usize;
                while i < args.len() {
                    match args[i].as_str() {
                        "--prefix" if i + 1 < args.len() => {
                            query.prefix = Some(args[i + 1].clone());
                            i += 2;
                        }
                        "--kind" if i + 1 < args.len() => {
                            query.object_kind = Some(
                                memoria::storage_backend::StoredObjectKind::parse(&args[i + 1])?,
                            );
                            i += 2;
                        }
                        "--cursor" if i + 1 < args.len() => {
                            query.cursor = Some(args[i + 1].clone());
                            i += 2;
                        }
                        "--limit" if i + 1 < args.len() => {
                            query.limit = args[i + 1].parse().map_err(|_| "invalid --limit")?;
                            i += 2;
                        }
                        "--include-data" => {
                            query.include_data = true;
                            i += 1;
                        }
                        other => return Err(format!("unknown object list flag '{other}'")),
                    }
                }
                let (_, backend) = memoria::config::open_configured_storage_backend("object.list")?;
                memoria::ops::object_list_op(backend.as_ref(), query)
            }
            other => Err(format!(
                "unknown object subcommand '{other}' (expected put, get, head, or list)"
            )),
        };
    }

    if args.first().map(|s| s.as_str()) == Some("ledger") {
        let sub = args.get(1).map(|s| s.as_str()).unwrap_or("");
        return match sub {
            "append" => {
                let req: memoria::ops::LedgerAppendCliRequest =
                    input_strict_from(&input_source, "ledger append")?;
                let (_, backend) =
                    memoria::config::open_configured_storage_backend("ledger.append")?;
                memoria::ops::ledger_append_op(backend.as_ref(), req)
            }
            "stream" => {
                let ledger_name = args
                    .get(2)
                    .ok_or("usage: memoria ledger stream <LEDGER_NAME> [--after-seq N] [--kind KIND] [--limit N] [--anchor SHA]")?;
                let mut query = memoria::storage_backend::LedgerReadQuery::new(ledger_name.clone());
                let mut i = 3usize;
                while i < args.len() {
                    match args[i].as_str() {
                        "--after-seq" if i + 1 < args.len() => {
                            query.after_seq =
                                args[i + 1].parse().map_err(|_| "invalid --after-seq")?;
                            i += 2;
                        }
                        "--kind" if i + 1 < args.len() => {
                            query.entry_kind = Some(args[i + 1].clone());
                            i += 2;
                        }
                        "--limit" if i + 1 < args.len() => {
                            query.limit = args[i + 1].parse().map_err(|_| "invalid --limit")?;
                            i += 2;
                        }
                        "--anchor" if i + 1 < args.len() => {
                            query.expected_anchor_sha256 = Some(args[i + 1].clone());
                            i += 2;
                        }
                        other => return Err(format!("unknown ledger stream flag '{other}'")),
                    }
                }
                let (_, backend) =
                    memoria::config::open_configured_storage_backend("ledger.stream")?;
                memoria::ops::ledger_stream_op(backend.as_ref(), query)
            }
            other => Err(format!(
                "unknown ledger subcommand '{other}' (expected append or stream)"
            )),
        };
    }

    if args.first().map(|s| s.as_str()) == Some("archive")
        && matches!(
            args.get(1).map(|s| s.as_str()),
            Some("seal" | "list" | "get")
        )
    {
        let sub = args[1].as_str();
        return match sub {
            "seal" => {
                let req: memoria::ops::ArchiveSealCliRequest =
                    input_strict_from(&input_source, "archive seal")?;
                let (_, backend) =
                    memoria::config::open_configured_storage_backend("archive.seal")?;
                memoria::ops::archive_seal_op(backend.as_ref(), req)
            }
            "list" => {
                let mut query = memoria::storage_backend::ArchiveListQuery::default();
                let mut i = 2usize;
                while i < args.len() {
                    match args[i].as_str() {
                        "--prefix" if i + 1 < args.len() => {
                            query.prefix = Some(args[i + 1].clone());
                            i += 2;
                        }
                        "--format" if i + 1 < args.len() => {
                            query.format = Some(memoria::storage_backend::ArchiveFormat::parse(
                                &args[i + 1],
                            )?);
                            i += 2;
                        }
                        "--cursor" if i + 1 < args.len() => {
                            query.cursor = Some(args[i + 1].clone());
                            i += 2;
                        }
                        "--limit" if i + 1 < args.len() => {
                            query.limit = args[i + 1].parse().map_err(|_| "invalid --limit")?;
                            i += 2;
                        }
                        other => return Err(format!("unknown archive list flag '{other}'")),
                    }
                }
                let (_, backend) =
                    memoria::config::open_configured_storage_backend("archive.list")?;
                memoria::ops::archive_list_op(backend.as_ref(), query)
            }
            "get" => {
                let archive_id = args
                    .get(2)
                    .ok_or("usage: memoria archive get <ARCHIVE_ID> [--include-data]")?;
                let include_data = args.get(3).map(|s| s.as_str()) == Some("--include-data");
                let (_, backend) = memoria::config::open_configured_storage_backend("archive.get")?;
                memoria::ops::archive_get_op(backend.as_ref(), archive_id, include_data)
            }
            _ => unreachable!(),
        };
    }

    if args.first().map(|s| s.as_str()) == Some("cloud-git") {
        let sub = args.get(1).map(|s| s.as_str()).unwrap_or("");
        let cwd = std::env::current_dir().map_err(|e| format!("cannot resolve cwd: {e}"))?;
        return match sub {
            "refs" => {
                let (_, backend) =
                    memoria::config::open_configured_storage_backend("cloud-git.refs")?;
                memoria::ops::cloud_git_refs_op(backend.as_ref())
            }
            "verify" => {
                let (_, backend) =
                    memoria::config::open_configured_storage_backend("cloud-git.verify")?;
                memoria::ops::cloud_git_verify_op(backend.as_ref())
            }
            "push" => {
                let mut opts =
                    memoria::git_object_store::GitCloudPushOptions::for_current_branch(
                        "memoria-cli",
                    );
                let mut i = 2usize;
                while i < args.len() {
                    match args[i].as_str() {
                        "--ref" if i + 1 < args.len() => {
                            opts.refs.push(args[i + 1].clone());
                            i += 2;
                        }
                        "--all" => {
                            opts.all_refs = true;
                            i += 1;
                        }
                        "--force-with-lease" => {
                            opts.force_with_lease = true;
                            i += 1;
                        }
                        "--no-ledger" => {
                            opts.record_audit_ledger = false;
                            i += 1;
                        }
                        "--actor" if i + 1 < args.len() => {
                            opts.actor = args[i + 1].clone();
                            i += 2;
                        }
                        "--head" if i + 1 < args.len() => {
                            opts.update_head_symbolic_ref = Some(args[i + 1].clone());
                            i += 2;
                        }
                        other => return Err(format!("unknown cloud-git push flag '{other}'")),
                    }
                }
                let (_, backend) =
                    memoria::config::open_configured_storage_backend("cloud-git.push")?;
                memoria::ops::cloud_git_push_op(&cwd, backend.as_ref(), &opts)
            }
            "fetch" => {
                let mut opts = memoria::git_object_store::GitCloudFetchOptions {
                    refs: Vec::new(),
                    remote_tracking_name: Some("cloud".to_owned()),
                };
                let mut i = 2usize;
                while i < args.len() {
                    match args[i].as_str() {
                        "--ref" if i + 1 < args.len() => {
                            opts.refs.push(args[i + 1].clone());
                            i += 2;
                        }
                        "--remote" if i + 1 < args.len() => {
                            opts.remote_tracking_name = Some(args[i + 1].clone());
                            i += 2;
                        }
                        "--direct" => {
                            opts.remote_tracking_name = None;
                            i += 1;
                        }
                        other => return Err(format!("unknown cloud-git fetch flag '{other}'")),
                    }
                }
                let (_, backend) =
                    memoria::config::open_configured_storage_backend("cloud-git.fetch")?;
                memoria::ops::cloud_git_fetch_op(&cwd, backend.as_ref(), &opts)
            }
            "sync" => {
                let mut remote_name = "cloud".to_owned();
                let mut branch: Option<String> = None;
                let mut auto_push = true;
                let mut actor = "memoria-cli".to_owned();
                let mut i = 2usize;
                while i < args.len() {
                    match args[i].as_str() {
                        "--remote" if i + 1 < args.len() => {
                            remote_name = args[i + 1].clone();
                            i += 2;
                        }
                        "--branch" if i + 1 < args.len() => {
                            branch = Some(args[i + 1].clone());
                            i += 2;
                        }
                        "--no-push" => {
                            auto_push = false;
                            i += 1;
                        }
                        "--actor" if i + 1 < args.len() => {
                            actor = args[i + 1].clone();
                            i += 2;
                        }
                        other => return Err(format!("unknown cloud-git sync flag '{other}'")),
                    }
                }
                let (_, backend) =
                    memoria::config::open_configured_storage_backend("cloud-git.sync")?;
                memoria::ops::cloud_git_sync_op(
                    &cwd,
                    backend.as_ref(),
                    &remote_name,
                    branch.as_deref(),
                    auto_push,
                    &actor,
                )
            }
            "clone" => {
                let target_dir = args
                    .get(2)
                    .ok_or("usage: memoria cloud-git clone <TARGET_DIR> [--bare] [--remote NAME] [--branch BRANCH] [--no-fsck]")?;
                let mut opts = memoria::git_object_store::GitCloudCloneOptions::default();
                let mut i = 3usize;
                while i < args.len() {
                    match args[i].as_str() {
                        "--bare" => {
                            opts.bare = true;
                            i += 1;
                        }
                        "--remote" if i + 1 < args.len() => {
                            opts.remote_name = args[i + 1].clone();
                            i += 2;
                        }
                        "--branch" if i + 1 < args.len() => {
                            opts.branch = Some(args[i + 1].clone());
                            i += 2;
                        }
                        "--no-fsck" => {
                            opts.verify_fsck = false;
                            i += 1;
                        }
                        other => return Err(format!("unknown cloud-git clone flag '{other}'")),
                    }
                }
                let (_, backend) =
                    memoria::config::open_configured_storage_backend("cloud-git.clone")?;
                memoria::ops::cloud_git_clone_op(
                    backend.as_ref(),
                    std::path::Path::new(target_dir),
                    &opts,
                )
            }
            other => Err(format!(
                "unknown cloud-git subcommand '{other}' (expected refs, push, fetch, sync, clone, or verify)"
            )),
        };
    }

    if args.first().map(|s| s.as_str()) == Some("git-remote-helper") {
        let remote_name = args.get(1).map(|s| s.as_str()).unwrap_or("cloud");
        let cwd = std::env::current_dir().map_err(|e| format!("cannot resolve cwd: {e}"))?;
        let (_, backend) = memoria::config::open_configured_storage_backend("git-remote-helper")?;
        let stdin = std::io::stdin();
        let stdout = std::io::stdout();
        let mut out = stdout.lock();
        memoria::git_object_store::run_git_remote_helper(
            &cwd,
            remote_name,
            backend.as_ref(),
            stdin.lock(),
            &mut out,
        )?;
        std::process::exit(0);
    }

    if args.first().map(|s| s.as_str()) == Some("mcp") {
        let mut allow_writes = false;
        let mut framing = memoria::mcp::Framing::Jsonl;
        let sub = args.get(1).map(|s| s.as_str()).unwrap_or("schema");
        let mut i = 2usize;
        while i < args.len() {
            match args[i].as_str() {
                "--allow-writes" => {
                    allow_writes = true;
                    i += 1;
                }
                "--framing" if i + 1 < args.len() => {
                    framing = match args[i + 1].as_str() {
                        "jsonl" => memoria::mcp::Framing::Jsonl,
                        "content-length" => memoria::mcp::Framing::ContentLength,
                        other => {
                            return Err(format!(
                                "unsupported --framing '{other}' (expected jsonl or content-length)"
                            ))
                        }
                    };
                    i += 2;
                }
                other => return Err(format!("unknown mcp flag '{other}'")),
            }
        }
        return match sub {
            "schema" => Ok(memoria::mcp::mcp_schema(allow_writes)),
            "serve" => {
                memoria::mcp::serve_stdio(memoria::mcp::McpConfig {
                    framing,
                    allow_writes,
                })?;
                std::process::exit(0);
            }
            other => Err(format!(
                "unknown mcp subcommand '{other}' (expected schema or serve)"
            )),
        };
    }

    match args.as_slice() {
        [] | [..] if args.is_empty() => Ok(help_info()),
        [op] if op == "--version" || op == "-V" || op == "version" => Ok(version_info()),
        [op] if op == "--help" || op == "-h" || op == "help" => Ok(help_info()),
        [op] if op == "setup" || op == "doctor" || op == "inspect-store" => {
            setup_store(false, None, None)
        }
        [op, rest @ ..]
            if op == "setup" && rest.first().map(String::as_str) == Some("--provision-private") =>
        {
            let mut repo_name: Option<&str> = None;
            let mut owner: Option<&str> = None;
            let mut idx = 1usize;
            while idx < rest.len() {
                match rest[idx].as_str() {
                    "--name" => {
                        let val = rest
                            .get(idx + 1)
                            .ok_or("--name requires a repository name")?;
                        repo_name = Some(val.as_str());
                        idx += 2;
                    }
                    "--owner" => {
                        let val = rest.get(idx + 1).ok_or("--owner requires an owner name")?;
                        owner = Some(val.as_str());
                        idx += 2;
                    }
                    other => {
                        return Err(format!(
                            "unknown setup option '{other}' (usage: memoria setup [--provision-private [--name REPO] [--owner OWNER]])"
                        ));
                    }
                }
            }
            setup_store(true, repo_name, owner)
        }
        [op] if op == "schema" => Ok(memoria::schema::schema_contract_json()),
        [op] if op == "store-boundaries" => Ok(memoria::shared_domain::store_boundaries_json()),
        [op, flag] if op == "store-boundaries" && flag == "--check" => {
            memoria::shared_domain::validate_enforcement_request(&input_strict_from(
                &input_source,
                cmd_name,
            )?)
        }
        [op] if op == "verify-forwarded-reference" => memoria::ops::verify_forwarded_reference_cli(
            input_strict_from(&input_source, cmd_name)?,
        ),
        [op] if op == "verify-classification" => {
            let raw = read_request_utf8(
                &input_source,
                std::io::stdin().is_terminal(),
                std::io::stdin(),
                cmd_name,
            )?;
            let v = memoria::schema::validate_classification_json(&raw)
                .map_err(|e| format!("{}: {}", e.code(), e))?;
            Ok(v.summary_json())
        }
        [op, flag, path] if op == "verify-classification" && flag == "--file" => {
            let raw =
                std::fs::read_to_string(path).map_err(|_| "failed reading classification file")?;
            let v = memoria::schema::validate_classification_json(&raw)
                .map_err(|e| format!("{}: {}", e.code(), e))?;
            Ok(v.summary_json())
        }
        [op, base, candidate, receipt_path] if op == "verify-admission" => {
            let raw = std::fs::read_to_string(receipt_path)
                .map_err(|_| "failed reading admission receipt file")?;
            let rcpt: memoria::schema::AdmissionReceipt = serde_json::from_str(&raw)
                .map_err(|_| "CLASSIFICATION_ADMISSION_INVALID: malformed admission receipt")?;
            memoria::admission::verify_admission_with_receipt(base, candidate, &rcpt)
        }
        [op] if op == "remember" => {
            memoria::ops::remember_scoped(input_strict_from(&input_source, cmd_name)?)
        }
        [op] if op == "recall" => recall(input_from(&input_source, cmd_name)?),
        [op, query @ ..] if op == "recall" && !query.is_empty() => recall(RecallRequest {
            query: query.join(" "),
            revision: None,
            limit: None,
            filter: None,
        }),
        [op] if op == "revise" => {
            memoria::ops::revise_scoped(input_strict_from(&input_source, cmd_name)?)
        }
        [op] if op == "withdraw" => withdraw(input_strict_from(&input_source, cmd_name)?),
        [op] if op == "continuity" => {
            memoria::ops::continuity(input_strict_from(&input_source, cmd_name)?)
        }
        [op, sub] if op == "ibc" && sub == "send" => {
            memoria::ops::ibc_send(input_strict_from(&input_source, "ibc send")?)
        }
        [op, sub] if op == "ibc" && sub == "reply" => {
            memoria::ops::ibc_reply(input_strict_from(&input_source, "ibc reply")?)
        }
        [op, sub] if op == "ibc" && sub == "ack" => {
            memoria::ops::ibc_ack(input_strict_from(&input_source, "ibc ack")?)
        }
        [op, sub] if op == "ibc" && sub == "inbox" => {
            memoria::ops::ibc_inbox(input_strict_from(&input_source, "ibc inbox")?)
        }
        [op, sub] if op == "ibc" && sub == "thread" => {
            memoria::ops::ibc_thread(input_strict_from(&input_source, "ibc thread")?)
        }
        [op, sub] if op == "ibc" && sub == "cursor-get" => {
            memoria::ops::ibc_cursor_get(input_strict_from(&input_source, "ibc cursor-get")?)
        }
        [op, sub] if op == "ibc" && sub == "cursor-set" => {
            memoria::ops::ibc_cursor_set(input_strict_from(&input_source, "ibc cursor-set")?)
        }
        [op] if op == "verify-provenance" => {
            memoria::ops::verify_provenance(input_strict_from(&input_source, cmd_name)?)
        }
        [op, target] if op == "provenance" => provenance(target, None),
        [op, target, rev] if op == "provenance" => provenance(target, Some(rev)),
        [op] if op == "recover-store" => recover_store(None),
        [op, rev] if op == "recover-store" => recover_store(Some(rev)),
        [op] if op == "verify-staged" => memoria::sync::verify_staged(),
        [op, base, candidate] if op == "verify-append" => verify_single_append(base, candidate),
        [op] if op == "auto-update" => memoria::upgrade::auto_update(),
        [op] if op == "update-check" => memoria::upgrade::update_check(),
        [op] if op == "update" => memoria::upgrade::update_with_options(None, false),
        [op, flag, commit] if op == "update" && flag == "--approve" => {
            memoria::upgrade::update_with_options(Some(commit), false)
        }
        [op, flag1, commit, flag2]
            if op == "update" && flag1 == "--approve" && flag2 == "--allow-rollback" =>
        {
            memoria::upgrade::update_with_options(Some(commit), true)
        }
        [op, flag1, flag2, commit]
            if op == "update" && flag1 == "--allow-rollback" && flag2 == "--approve" =>
        {
            memoria::upgrade::update_with_options(Some(commit), true)
        }
        [op, flag] if op == "update" && flag == "--allow-rollback" => {
            memoria::upgrade::update_with_options(None, true)
        }
        [op, flag, slug] if op == "update" && flag == "--branch" => {
            memoria::upgrade::update_to_branch(slug, None)
        }
        [op, flag1, slug, flag2, commit]
            if op == "update" && flag1 == "--branch" && flag2 == "--approve" =>
        {
            memoria::upgrade::update_to_branch(slug, Some(commit))
        }
        [op, flag1, slug, flag2, commit, flag3]
            if op == "update"
                && flag1 == "--branch"
                && flag2 == "--approve"
                && flag3 == "--allow-rollback" =>
        {
            memoria::upgrade::update_to_branch_with_options(slug, Some(commit), true)
        }
        [op, flag1, slug, flag2]
            if op == "update" && flag1 == "--branch" && flag2 == "--allow-rollback" =>
        {
            memoria::upgrade::update_to_branch_with_options(slug, None, true)
        }
        [op] if op == "discover" => Ok(discover()),
        [op] if op == "status" => status("HEAD"),
        [op, rev] if op == "status" => status(rev),
        [op, id] if op == "get" => {
            if let Some(cloud) = memoria::config::open_cloud_storage_backend_if_configured("get")? {
                return memoria::ops::get_via_backend(cloud.as_ref(), id);
            }
            Err("usage: memoria get <REV> <ID>".into())
        }
        [op, rev, id] if op == "get" => {
            if let Some(cloud) = memoria::config::open_cloud_storage_backend_if_configured("get")? {
                return memoria::ops::get_via_backend(cloud.as_ref(), id);
            }
            memoria::glacier_cli::get_node_by_id(rev, id.parse().map_err(|_| "invalid id")?)
        }
        [op, base, branch] if op == "migrate-glacier" => {
            memoria::glacier_cli::migrate_v2_to_glacier(base, branch)
        }
        [op, rev, id] if op == "scale-deps" => memoria::glacier_cli::glacier_reverse_deps(
            rev,
            id.parse().map_err(|_| "invalid note_id")?,
            3,
            100,
        ),
        [op, rev, id, hops] if op == "scale-deps" => memoria::glacier_cli::glacier_reverse_deps(
            rev,
            id.parse().map_err(|_| "invalid note_id")?,
            hops.parse().map_err(|_| "invalid hops")?,
            100,
        ),
        [op, rev, id, hops, max_res] if op == "scale-deps" => {
            memoria::glacier_cli::glacier_reverse_deps(
                rev,
                id.parse().map_err(|_| "invalid note_id")?,
                hops.parse().map_err(|_| "invalid hops")?,
                max_res.parse().map_err(|_| "invalid max_results")?,
            )
        }
        [op, id, revs @ ..] if op == "scale-history" && !revs.is_empty() => {
            let rev_refs: Vec<&str> = revs.iter().map(String::as_str).collect();
            memoria::glacier_cli::glacier_trace_history(
                id.parse().map_err(|_| "invalid note_id")?,
                &rev_refs,
            )
        }
        [op, flag] if op == "capture" && flag == "--stream" => {
            use std::io::Write;
            let request = input_strict_from(&input_source, cmd_name)?;
            let mut result = memoria::store::capture_with_local_ack(request, |local| {
                let mut out = std::io::stdout().lock();
                writeln!(out, "{}", json!({"event":"local","capture":local}))
                    .and_then(|_| out.flush())
                    .map_err(|e| format!("local capture saved, acknowledgement failed: {e}"))
            })?;
            match result.get_mut("sync") {
                Some(sync) => Ok(json!({"event":"sync","sync":sync.take()})),
                None => Ok(json!({"event":"local","capture":result})),
            }
        }
        [op] if op == "capture" => capture(input_strict_from(&input_source, cmd_name)?),
        [op] if op == "query" => {
            if let Some(cloud) = memoria::config::open_cloud_storage_backend_if_configured("query")?
            {
                let q: Query = input_from(&input_source, cmd_name)?;
                let label_id = match q.label {
                    Some(Label::Id(id)) => Some(id),
                    _ => None,
                };
                return memoria::ops::query_via_backend(
                    cloud.as_ref(),
                    q.text.as_deref(),
                    label_id,
                    q.limit,
                );
            }
            let q: Query = input_from(&input_source, cmd_name)?;
            if q.version != VERSION {
                return Err("unsupported query version".into());
            }
            use memoria::store::Selector;
            let selector = match (q.label.as_ref(), q.text.as_deref()) {
                (Some(Label::Name(name)), None) => Selector::Name(name),
                (Some(Label::Id(id)), None) => Selector::Id(*id),
                (None, Some(text)) => Selector::Text(text),
                _ => return Err("expected exactly one of label or text".into()),
            };
            search(
                &q.revision,
                selector,
                q.hops,
                &q.filter.compile()?,
                q.time,
                memoria::store::QueryOptions {
                    limit: q.limit,
                    after: q.after,
                    backlinks: q.backlinks,
                },
            )
        }
        [op, rev, label, hops] if op == "lookup" => {
            lookup(rev, label, hops.parse().map_err(|_| "invalid hops")?)
        }
        [op, base, candidate] if op == "verify" => verify(base, candidate),
        [op, base, candidate] if op == "verify-data" => verify_data_only(base, candidate),
        [op, base, candidate] if op == "check-ci-diff" => check_ci_diff(base, candidate),
        [op, base, upstream, branch] if op == "upgrade" => upgrade(base, upstream, branch),
        [op, base, upstream] if op == "upgrade-dry-run" => upgrade_dry_run(base, upstream),
        [op, base, upstream, candidate] if op == "verify-upgrade" => {
            verify_upgrade(base, upstream, candidate)
        }
        [op] if op == "config" => show_config(),
        [op, flag] if op == "config" && flag == "--redacted" => show_config_view(true),
        [op] if op == "migrate-config" => migrate_config(),
        [op, rev] if op == "retention-preview" => retention_preview(rev, None),
        [op, rev, now] if op == "retention-preview" => retention_preview(
            rev,
            Some(now.parse().map_err(|_| "invalid unix timestamp")?),
        ),
        [op] if op == "lifecycle-preview" => {
            let req = input_from(&input_source, cmd_name)?;
            let rep = preview_lifecycle(&req)?;
            serde_json::to_value(rep).map_err(|e| e.to_string())
        }
        [op] if op == "citation-corrections" => {
            let req = input_from(&input_source, cmd_name)?;
            let batch = resolve_scoped_citation_corrections(&req)?;
            serde_json::to_value(batch).map_err(|e| e.to_string())
        }
        [op] if op == "decision-chain" => {
            memoria::ops::decision_chain(input_from(&input_source, cmd_name)?)
        }
        [op] if op == "shared-origins" => {
            let req = input_from(&input_source, cmd_name)?;
            let rep = analyze_shared_origins(&req)?;
            serde_json::to_value(rep).map_err(|e| e.to_string())
        }
        [op] if op == "sync" => {
            let overrides = match &input_source {
                InputSource::Stdin => {
                    parse_sync_overrides(std::io::stdin().is_terminal(), std::io::stdin())?
                }
                _ => {
                    let raw = read_request_utf8(&input_source, false, std::io::empty(), cmd_name)?;
                    parse_sync_overrides(false, std::io::Cursor::new(raw.into_bytes()))?
                }
            };
            sync_repo(&overrides)
        }
        [op, rev, name] if op == "snapshot" => snapshot(rev, name),
        [op, rev, tree] if op == "recover" => recover(rev, tree),
        [op, rev, label, now] if op == "resurface" => resurface(
            rev,
            label,
            now.parse().map_err(|_| "invalid Unix timestamp")?,
        ),
        [op, rev, now, cutoff] if op == "archive" => archive_at(
            rev,
            now.parse().map_err(|_| "invalid Unix timestamp")?,
            cutoff.parse().map_err(|_| "invalid cutoff seconds")?,
        ),
        [op, rev, now, cutoff] if op == "archive-status" => archive_status(
            rev,
            now.parse().map_err(|_| "invalid Unix timestamp")?,
            cutoff.parse().map_err(|_| "invalid cutoff seconds")?,
        ),
        [op, rev] if op == "index" => build_index(rev, DEFAULT_PARTITION_WINDOW_SECS),
        [op, rev, fmt] if op == "export" => export_rev(rev, fmt, None, None),
        [op, rev, fmt, flag] if op == "export" && flag == "--redact-counts" => {
            memoria::lifecycle::export_rev_with_options(rev, fmt, None, None, true)
        }
        [op, rev, fmt, out, flag] if op == "export" && flag == "--redact-counts" => {
            memoria::lifecycle::export_rev_with_options(rev, fmt, Some(out), None, true)
        }
        [op, rev, fmt, out] if op == "export" => export_rev(rev, fmt, Some(out), None),
        [op, rev, fmt, out, max_sens] if op == "export" => export_rev(
            rev,
            fmt,
            Some(out),
            Some(max_sens.parse().map_err(|_| "invalid max_sensitivity")?),
        ),
        [op, rev, fmt, out, max_sens, flag] if op == "export" && flag == "--redact-counts" => {
            memoria::lifecycle::export_rev_with_options(
                rev,
                fmt,
                Some(out),
                Some(max_sens.parse().map_err(|_| "invalid max_sensitivity")?),
                true,
            )
        }
        [op, rev] if op == "privacy-audit" => privacy_audit(rev),
        [op, base, node_id, branch] if op == "redact" => redact_node(
            base,
            node_id.parse().map_err(|_| "invalid node_id")?,
            branch,
        ),
        [op, rev] if op == "dedupe" => find_duplicates(rev),
        [op, rev] if op == "contradictions" => find_contradictions(rev),
        [op] if op == "inbox-list" => inbox_list(),
        [op, path] if op == "import-bookmarks" => import_bookmarks(path),
        [op, path] if op == "import-messages" => import_messages(path),
        [op, url] if op == "check-url" => validate_safe_url(url),
        [op, path] if op == "blob-put" => blob_put(path),
        [op, sha] if op == "blob-verify" => blob_verify(sha),
        [op] if op == "prism-relevance" => {
            let args: PrismInput = input_strict_from(&input_source, cmd_name)?;
            serde_json::to_value(memoria_core::prism::derive_prism_relevance(
                &args.request,
                &args.history,
                &args.lineage,
                &args.withdrawn,
            ))
            .map_err(|e| e.to_string())
        }
        [op] if op == "prism-graph" => {
            let req: memoria_core::prism::GraphPrismRequest =
                input_strict_from(&input_source, cmd_name)?;
            let resp = memoria_core::prism::derive_prism_relevance_from_graph(&req)?;
            serde_json::to_value(resp).map_err(|e| e.to_string())
        }
        [op] if op == "prism-graph-mediated" => {
            let policy_path = std::env::var("MEMORIA_HOST_AUTHORITY_FILE").map_err(|_| {
                "MEMORIA_HOST_AUTHORITY_FILE must be set by the trusted host boundary (fail-closed)"
                    .to_string()
            })?;
            let provider = FileBackedHostAuthority {
                policy_path: std::path::PathBuf::from(policy_path),
            };
            let req: memoria_core::prism::GraphPrismRequest =
                input_strict_from(&input_source, cmd_name)?;
            let resp =
                memoria_core::prism::derive_prism_relevance_from_graph_mediated(&provider, &req)?;
            serde_json::to_value(resp).map_err(|e| e.to_string())
        }
        [op] if op == "semantic-contradictions" => {
            let resp =
                discover_semantic_contradictions(&input_strict_from(&input_source, cmd_name)?)?;
            serde_json::to_value(resp).map_err(|e| e.to_string())
        }
        [op, rev] if op == "semantic-contradictions" => {
            let resp = discover_semantic_contradictions(
                &memoria::epistemic::SemanticContradictionRequest {
                    revision: rev.clone(),
                    accepted_tip: None,
                    as_of_valid: None,
                    as_of_known: None,
                    max_sensitivity: None,
                    project: None,
                    subject: None,
                    grant: None,
                    include_explicitly_linked: true,
                    include_non_conflicts: true,
                },
            )?;
            serde_json::to_value(resp).map_err(|e| e.to_string())
        }
        [op] if op == "disputes" => {
            let resp = list_disputes(&input_strict_from(&input_source, cmd_name)?)?;
            serde_json::to_value(resp).map_err(|e| e.to_string())
        }
        [op, rev] if op == "disputes" => {
            let resp = list_disputes(&DisputeQuery {
                revision: rev.clone(),
                accepted_tip: None,
                dispute_id: None,
                node_id: None,
                participant: None,
                subject: None,
                project: None,
                state: None,
                as_of_valid: None,
                as_of_known: None,
                max_sensitivity: None,
                grant: None,
                include_unlinked_semantic: true,
                limit: None,
            })?;
            serde_json::to_value(resp).map_err(|e| e.to_string())
        }
        [op] if op == "dispute-get" => {
            let q: DisputeQuery = input_strict_from(&input_source, cmd_name)?;
            get_dispute(&q)
        }
        [op, rev, dispute_id] if op == "dispute-get" => {
            let q = DisputeQuery {
                revision: rev.clone(),
                accepted_tip: None,
                dispute_id: Some(dispute_id.clone()),
                node_id: None,
                participant: None,
                subject: None,
                project: None,
                state: None,
                as_of_valid: None,
                as_of_known: None,
                max_sensitivity: None,
                grant: None,
                include_unlinked_semantic: true,
                limit: None,
            };
            get_dispute(&q)
        }
        [op] if op == "correction-advisories" => {
            let resp = compute_correction_advisories(&input_strict_from(&input_source, cmd_name)?)?;
            serde_json::to_value(resp).map_err(|e| e.to_string())
        }
        [op] if op == "epistemic-open" => {
            let req: EpistemicOpenInput = input_strict_from(&input_source, cmd_name)?;
            let handle = memoria::decapod_kernel::epistemic_open_investigation(
                &req.repo_dir,
                &req.agent_id,
                &req.dispute_id,
                &req.subject,
                &req.provenance,
            )?;
            serde_json::to_value(handle).map_err(|e| e.to_string())
        }
        [op] if op == "epistemic-exchange" => {
            let req: EpistemicExchangeInput = input_strict_from(&input_source, cmd_name)?;
            memoria::decapod_kernel::epistemic_record_exchange(
                &req.worktree_dir,
                &req.agent_id,
                &req.todo_id,
                &req.claim_id,
                &req.kind,
                &req.summary,
                &req.evidence_digests,
            )
        }
        [op] if op == "epistemic-consume-approval" => {
            let req: EpistemicConsumeApprovalInput = input_strict_from(&input_source, cmd_name)?;
            memoria::decapod_kernel::epistemic_consume_approval_receipt(
                &req.worktree_dir,
                &req.agent_id,
                &req.transition_id,
                &req.scope,
                &req.receipt,
            )
        }
        [op] if op == "epistemic-admit" => {
            let req: memoria::decapod_kernel::EpistemicAdmitRequest =
                input_strict_from(&input_source, cmd_name)?;
            let receipt = memoria::decapod_kernel::epistemic_admit_resolution(&req)?;
            let evidence_ref = receipt.to_evidence_ref()?;
            Ok(json!({
                "receipt": receipt,
                "evidence_ref": evidence_ref,
            }))
        }
        [op] if op == "epistemic-reopen" => {
            let req: EpistemicReopenInput = input_strict_from(&input_source, cmd_name)?;
            memoria::decapod_kernel::epistemic_reopen_dispute(
                &req.worktree_dir,
                &req.agent_id,
                &req.dispute_id,
                &req.todo_id,
                &req.claim_id,
                &req.reason,
                &req.late_evidence_digests,
            )
        }
        [op] if op == "epistemic-verify" => {
            let req: EpistemicVerifyInput = input_strict_from(&input_source, cmd_name)?;
            memoria::decapod_kernel::epistemic_verify_resolution_receipt(
                &req.worktree_dir,
                &req.agent_id,
                &req.receipt,
                &req.expected_dispute_nodes,
            )
        }
        [op] if op == "rank" => rank_search(&input_from(&input_source, cmd_name)?),
        [op] if op == "recover-research" => {
            recover_related_research(&input_from(&input_source, cmd_name)?)
        }
        [op] if op == "resurface-context" => {
            resurface_context(&input_from(&input_source, cmd_name)?)
        }
        [op, rev, query, now] if op == "evidence" => evidence_query(
            rev,
            query,
            now.parse().map_err(|_| "invalid Unix timestamp")?,
            5,
            DEFAULT_STALE_AFTER_SECS,
        ),
        [op, rev, query, now, limit] if op == "evidence" => evidence_query(
            rev,
            query,
            now.parse().map_err(|_| "invalid Unix timestamp")?,
            limit.parse().map_err(|_| "invalid limit")?,
            DEFAULT_STALE_AFTER_SECS,
        ),
        [op] if op == "evidence-v2" => evidence_query_v2(&input_from(&input_source, cmd_name)?),
        [op] if op == "lineage" => note_lineage(&input_from(&input_source, cmd_name)?),
        [op] if op == "edges" => Ok(edge_inventory()),
        [op] if op == "review-dependencies" => {
            review_dependencies_page::<ReviewCursor>(&input_from(&input_source, cmd_name)?)
        }
        [op] if op == "bitemporal-recall" => {
            bitemporal_recall(&input_from(&input_source, cmd_name)?)
        }
        [op] if op == "capture-provenance" => {
            capture_conversation_notes(&input_from(&input_source, cmd_name)?)
        }
        [op] if op == "conversation-recall" => {
            conversation_recall(&input_from(&input_source, cmd_name)?)
        }
        [op] if op == "client-capabilities" => Ok(client_capabilities()),
        [op] if op == "share-enqueue" => enqueue_share(&input_from(&input_source, cmd_name)?),
        [op] if op == "share-queue" => list_share_queue(),
        [op] if op == "share-drain" => drain_share_queue(&input_from(&input_source, cmd_name)?),
        [op] if op == "reading-save" => save_reading_item(&input_from(&input_source, cmd_name)?),
        [op] if op == "reading-state" => {
            update_reading_state(&input_from(&input_source, cmd_name)?)
        }
        [op] if op == "reading-search" => {
            search_reading_list(&input_from(&input_source, cmd_name)?)
        }
        [op] if op == "cited-recall" => {
            recall_cited_passages(&input_from(&input_source, cmd_name)?)
        }
        [op] if op == "index-conversations" => {
            let report = index_local_conversations(&input_from(&input_source, cmd_name)?)?;
            serde_json::to_value(report).map_err(|e| e.to_string())
        }
        [op] if op == "adapter-capabilities" => Ok(local_adapter_capabilities()),
        [op] if op == "revoke-conversation" => {
            revoke_local_conversation(&input_from(&input_source, cmd_name)?)
        }
        [op] if op == "search-history" => {
            let resp = search_turns_and_notes(&input_from(&input_source, cmd_name)?)?;
            serde_json::to_value(resp).map_err(|e| e.to_string())
        }
        [op] if op == "handoff" => {
            let h = build_portable_handoff(&input_from(&input_source, cmd_name)?)?;
            serde_json::to_value(h).map_err(|e| e.to_string())
        }
        [op] if op == "ablation-bench" => {
            let report = run_retrieval_ablation(None);
            serde_json::to_value(report).map_err(|e| e.to_string())
        }
        [op] if op == "derived-view" => handle_derived_view(&input_from(&input_source, cmd_name)?),
        [op] if op == "librarian" => {
            let resp = librarian_query(&input_from(&input_source, cmd_name)?)?;
            serde_json::to_value(resp).map_err(|e| e.to_string())
        }
        [op] if op == "librarian-mediated" => {
            // Drain stdin request before failing closed on missing host authority env
            // so piped callers never observe a transient SIGPIPE/BrokenPipe race.
            let req = input_from(&input_source, cmd_name)?;
            let policy_path = std::env::var("MEMORIA_HOST_AUTHORITY_FILE").map_err(|_| {
                "MEMORIA_HOST_AUTHORITY_FILE must be set by the trusted host boundary (fail-closed)"
                    .to_string()
            })?;
            let provider = FileBackedHostAuthority {
                policy_path: std::path::PathBuf::from(policy_path),
            };
            let resp = librarian_query_mediated(&provider, &req, None)?;
            serde_json::to_value(resp).map_err(|e| e.to_string())
        }
        [op] if op == "librarian-boundaries" => Ok(os_isolation_boundaries()),
        [op] if op == "publish-preview" => {
            publish_preview(&input_strict_from(&input_source, cmd_name)?)
        }
        [op] if op == "publish-apply" => {
            publish_apply(&input_strict_from(&input_source, cmd_name)?)
        }
        [op] if op == "publish-withdraw" => {
            publish_withdraw(&input_strict_from(&input_source, cmd_name)?)
        }
        [op] if op == "follow-add" => follow_add(&input_strict_from(&input_source, cmd_name)?),
        [op] if op == "follow-list" => follow_list(),
        [op] if op == "follow-remove" => {
            follow_remove(&input_strict_from(&input_source, cmd_name)?)
        }
        [op] if op == "follow-refresh" => {
            follow_refresh(&input_strict_from(&input_source, cmd_name)?)
        }
        [op] if op == "follow-recall" => {
            follow_recall(&input_strict_from(&input_source, cmd_name)?)
        }
        [op] if op == "follow-import" => {
            follow_import(&input_strict_from(&input_source, cmd_name)?)
        }
        [op] if op == "core-info" => Ok(core_info()),
        [op, rev] if op == "scan-injection" => scan_injection(rev, None),
        [op, rev, node_id] if op == "scan-injection" => {
            scan_injection(rev, Some(node_id.parse().map_err(|_| "invalid node_id")?))
        }
        [op] if op == "save-link" => save_link(&input_from(&input_source, cmd_name)?),
        [op, link_id] if op == "why-then" => why_then(link_id),
        [op] if op == "why-now" => why_now(&input_from(&input_source, cmd_name)?),
        [op, link_id, rev, now] if op == "why-now" => why_now(&WhyNowRequest {
            link_id: link_id.clone(),
            revision: rev.clone(),
            now: now.parse().map_err(|_| "invalid Unix timestamp")?,
            max_sensitivity: None,
            record: true,
        }),
        [op] if op == "link-comment" => add_user_commentary(&input_from(&input_source, cmd_name)?),
        [op] if op == "revise-interpretation" => {
            revise_interpretation(&input_from(&input_source, cmd_name)?)
        }
        [op, link_id] if op == "inspect-link" => inspect_link(link_id),
        [op] if op == "extract-document" => {
            let rep = extract_authorized_document(&input_strict_from(&input_source, cmd_name)?)?;
            serde_json::to_value(rep).map_err(|e| e.to_string())
        }
        [op] if op == "profile-list" => list_intake_profiles(),
        [op] if op == "profile-select" => {
            let sel = select_intake_profile(&input_strict_from(&input_source, cmd_name)?)?;
            serde_json::to_value(sel).map_err(|e| e.to_string())
        }
        [op] if op == "profile-preview" => {
            preview_profile_intake(&input_strict_from(&input_source, cmd_name)?)
        }
        [op] if op == "profile-apply" => {
            apply_profile_intake(&input_strict_from(&input_source, cmd_name)?)
        }
        [op, profile_id] if op == "profile-export" => export_intake_profile(profile_id),
        [op] if op == "profile-import" => {
            let raw = read_request_utf8(
                &input_source,
                std::io::stdin().is_terminal(),
                std::io::stdin(),
                cmd_name,
            )?;
            import_intake_profile_json(&raw)
        }
        [op] if op == "exchange-export" => {
            let env = export_exchange(&input_strict_from(&input_source, cmd_name)?)?;
            serde_json::to_value(env).map_err(|e| e.to_string())
        }
        [op, format] if op == "exchange-lossy" => {
            let req = input_strict_from(&input_source, cmd_name)?;
            export_lossy_projection(&req, format)
        }
        [op] if op == "exchange-import" => {
            let rep = import_exchange(&input_strict_from(&input_source, cmd_name)?)?;
            serde_json::to_value(rep).map_err(|e| e.to_string())
        }
        [op] if op == "view-list" => list_view_definitions(),
        [op] if op == "view-save" => {
            let raw = read_request_utf8(
                &input_source,
                std::io::stdin().is_terminal(),
                std::io::stdin(),
                cmd_name,
            )?;
            save_view_definition_json(&raw)
        }
        [op] if op == "view-eval" => evaluate_view(&input_strict_from(&input_source, cmd_name)?),
        [op] if op == "reading-set" || op == "reading-reveal" => {
            memoria::config::ensure_local_or_fail_closed_cloud(op)?;
            memoria::views::reading_set(
                &input_strict_from(&input_source, cmd_name)?,
                op == "reading-reveal",
            )
        }
        [op] if op == "context-pack" => {
            let raw: Value = input_strict_from(&input_source, cmd_name)?;
            let parsed = PayloadBoundedContextPackRequest::from_json_value(raw)?;
            build_scoped_context_pack_with_payload_budget(&parsed.scoped, parsed.max_payload_bytes)
        }
        [op] if op == "graph-analyze" => {
            analyze_graph(&input_strict_from(&input_source, cmd_name)?)
        }
        [op, from_rev, to_rev] if op == "graph-diff" => {
            diff_graph_snapshots(from_rev, to_rev, None)
        }
        [op, rev] if op == "graph-integrity" => audit_graph_integrity(rev, true),
        [op] if op == "graph-maintenance-review" => {
            generate_maintenance_review(&input_strict_from(&input_source, cmd_name)?)
        }
        [op] if op == "assertions" => {
            project_assertions(&input_strict_from(&input_source, cmd_name)?)
        }
        [op] if op == "ground-draft" => {
            check_draft_grounding(&input_strict_from(&input_source, cmd_name)?)
        }
        [op] if op == "compose-write" => {
            #[derive(Deserialize)]
            #[serde(deny_unknown_fields)]
            struct CliComposeWrite {
                target: memoria::composition::StoreTargetSpec,
                #[serde(flatten)]
                request: memoria::composition::ComposeWriteRequest,
            }
            let req: CliComposeWrite = input_strict_from(&input_source, cmd_name)?;
            let cwd = std::env::current_dir().map_err(|e| e.to_string())?;
            let store = req.target.open_in(&cwd)?;
            let resp = memoria::composition::write_contribution_to_lane(&store, &req.request)?;
            serde_json::to_value(resp).map_err(|e| e.to_string())
        }
        [op] if op == "compose-rollup" => {
            #[derive(Deserialize)]
            #[serde(deny_unknown_fields)]
            struct CliComposeRollup {
                target: memoria::composition::StoreTargetSpec,
                #[serde(flatten)]
                request: memoria::composition::ComposeRollupRequest,
            }
            let req: CliComposeRollup = input_strict_from(&input_source, cmd_name)?;
            let cwd = std::env::current_dir().map_err(|e| e.to_string())?;
            let store = req.target.open_in(&cwd)?;
            let resp = memoria::composition::rollup_writers_to_accepted(&store, &req.request)?;
            serde_json::to_value(resp).map_err(|e| e.to_string())
        }
        [op] if op == "compose-query" => {
            #[derive(Deserialize)]
            #[serde(deny_unknown_fields)]
            struct CliComposeQuery {
                target: memoria::composition::StoreTargetSpec,
                #[serde(flatten)]
                request: memoria::composition::ComposeQueryRequest,
            }
            let req: CliComposeQuery = input_strict_from(&input_source, cmd_name)?;
            let cwd = std::env::current_dir().map_err(|e| e.to_string())?;
            let store = req.target.open_in(&cwd)?;
            let resp = memoria::composition::query_with_session_floor(&store, &req.request)?;
            serde_json::to_value(resp).map_err(|e| e.to_string())
        }
        [op] if op == "compose-reconcile" => {
            #[derive(Deserialize)]
            #[serde(deny_unknown_fields)]
            struct CliComposeReconcile {
                target: memoria::composition::StoreTargetSpec,
                op_id: String,
                #[serde(default)]
                expected_body_sha256: Option<String>,
            }
            let req: CliComposeReconcile = input_strict_from(&input_source, cmd_name)?;
            let cwd = std::env::current_dir().map_err(|e| e.to_string())?;
            let store = req.target.open_in(&cwd)?;
            let resp = memoria::composition::reconcile_operation(
                &store,
                &req.op_id,
                req.expected_body_sha256.as_deref(),
            )?;
            serde_json::to_value(resp).map_err(|e| e.to_string())
        }
        [op] if op == "embedded-store-status" => {
            let target: memoria::composition::StoreTargetSpec =
                input_strict_from(&input_source, cmd_name)?;
            let cwd = std::env::current_dir().map_err(|e| e.to_string())?;
            let store = target.open_in(&cwd)?;
            let manifest = store.read_local_manifest()?;
            let owned_refs = store.list_owned_refs()?;
            Ok(json!({
                "store_id": store.store_id(),
                "ref_prefix": store.ref_prefix(),
                "placement": store.placement(),
                "layout": store.layout(),
                "manifest": manifest,
                "owned_refs": owned_refs,
                "accepted_ref": store.accepted_ref(),
            }))
        }
        [op, mode] if op == "mascot" => run_mascot_cmd(mode, None),
        [op, mode, out] if op == "mascot" => run_mascot_cmd(mode, Some(out)),
        _ => Err("unknown command or arguments, use memoria discover".into()),
    }
}
fn parse_sync_overrides<R: Read>(is_tty: bool, reader: R) -> Result<ConfigOverrides, String> {
    if is_tty {
        return Ok(ConfigOverrides::default());
    }
    let mut bytes = Vec::new();
    reader
        .take(65537)
        .read_to_end(&mut bytes)
        .map_err(|_| "input error")?;
    if bytes.iter().all(u8::is_ascii_whitespace) {
        Ok(ConfigOverrides::default())
    } else {
        serde_json::from_slice(&bytes).map_err(|_| "invalid sync JSON".into())
    }
}

fn main() {
    match run() {
        Ok(v) => println!("{v}"),
        Err(e) => {
            eprintln!("{}", json!({"error":e}));
            std::process::exit(1)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    struct BlockingReader;
    impl Read for BlockingReader {
        fn read(&mut self, _buf: &mut [u8]) -> std::io::Result<usize> {
            panic!("parse_sync_overrides must not read from stdin when stdin is a TTY");
        }
    }

    #[test]
    fn sync_tty_skips_stdin_without_blocking() {
        let overrides = parse_sync_overrides(true, BlockingReader).expect("tty returns defaults");
        assert!(overrides.auto_fetch.is_none());
        assert!(overrides.auto_merge.is_none());
        assert!(overrides.auto_push.is_none());
        assert!(overrides.remote.is_none());
    }

    #[test]
    fn sync_piped_empty_and_json_overrides() {
        let empty = parse_sync_overrides(false, std::io::Cursor::new(b"   \n"))
            .expect("whitespace stdin returns defaults");
        assert!(empty.auto_push.is_none());

        let parsed = parse_sync_overrides(
            false,
            std::io::Cursor::new(br#"{"auto_push": false, "remote": "origin"}"#),
        )
        .expect("valid JSON overrides parse");
        assert_eq!(parsed.auto_push, Some(false));
        assert_eq!(parsed.remote.as_deref(), Some("origin"));

        assert!(parse_sync_overrides(false, std::io::Cursor::new(b"{not-json")).is_err());
    }

    #[test]
    fn stdin_json_commands_fail_fast_on_tty_without_blocking() {
        let err = read_request_utf8(&InputSource::Stdin, true, BlockingReader, "remember")
            .expect_err("TTY stdin must fail fast without reading");
        assert!(
            err.contains("INTERACTIVE_STDIN_REQUIRED"),
            "expected structured INTERACTIVE_STDIN_REQUIRED error, got: {err}"
        );
        assert!(err.contains("remember"));
        assert!(err.contains("--input"));
        assert!(err.contains("--help"));
    }

    #[test]
    fn inline_and_file_input_sources_bypass_tty_without_blocking() {
        let inline = read_request_utf8(
            &InputSource::Inline(r#"{"text":"ok"}"#.into()),
            true,
            BlockingReader,
            "remember",
        )
        .expect("inline input works on TTY");
        assert_eq!(inline, r#"{"text":"ok"}"#);

        let tmp = std::env::temp_dir().join(format!(
            "memoria-main-input-test-{}.json",
            std::process::id()
        ));
        std::fs::write(&tmp, r#"{"query":"harbor"}"#).unwrap();
        let file_res = read_request_utf8(
            &InputSource::File(tmp.clone()),
            true,
            BlockingReader,
            "rank",
        )
        .expect("file input works on TTY");
        let _ = std::fs::remove_file(&tmp);
        assert_eq!(file_res, r#"{"query":"harbor"}"#);
    }

    #[test]
    fn subcommand_help_covers_core_and_discover_commands() {
        for cmd in [
            "remember", "revise", "get", "rank", "capture", "disputes", "mcp",
        ] {
            let doc = subcommand_help(cmd).expect("known command must return help JSON");
            assert_eq!(doc["command"], cmd);
            assert!(doc["usage"].as_str().is_some_and(|s| !s.is_empty()));
        }
        assert!(subcommand_help("totally-nonexistent-subcommand").is_none());
    }
}
