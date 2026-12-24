#![forbid(unsafe_code)]
use memoria::{
    archive::{archive_at, archive_status, build_index, DEFAULT_PARTITION_WINDOW_SECS},
    bitemporal::bitemporal_recall,
    cited_retrieval::recall_cited_passages,
    config::{migrate_config, retention_preview, show_config, show_config_view, ConfigOverrides},
    conversation_recall::conversation_recall,
    derived_views::handle_derived_view,
    edges::edge_inventory,
    engine::core_info,
    epistemic::{
        compute_correction_advisories, discover_semantic_contradictions, get_dispute,
        list_disputes, DisputeQuery, KernelResolutionReceipt,
    },
    follow::{
        follow_add, follow_import, follow_list, follow_recall, follow_refresh, follow_remove,
    },
    ingest::{
        blob_put, blob_verify, import_bookmarks, import_messages, inbox_list, validate_safe_url,
    },
    librarian::{
        librarian_query, librarian_query_mediated, os_isolation_boundaries, FileBackedHostAuthority,
    },
    lifecycle::{export_rev, find_contradictions, find_duplicates, privacy_audit, redact_node},
    lineage::note_lineage,
    local_conversations::{
        index_local_conversations, local_adapter_capabilities, revoke_local_conversation,
    },
    mascot::run_mascot_cmd,
    ops::{
        help_info, init_store, provenance, recall, recover_store, remember, revise, setup_store,
        version_info, RecallRequest,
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
    review::review_dependencies,
    selective_publish::{publish_apply, publish_preview, publish_withdraw},
    share_intake::{drain_share_queue, enqueue_share, list_share_queue},
    store::{capture, discover, lookup, recover, resurface, search, snapshot, status, verify},
    sync::{check_ci_diff, sync_repo, verify_data_only, verify_single_append},
    unified_recall::{build_portable_handoff, run_retrieval_ablation, search_turns_and_notes},
    upgrade::{upgrade, upgrade_dry_run, verify_upgrade},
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
fn input<T: serde::de::DeserializeOwned>() -> Result<T, String> {
    let raw = read_stdin_utf8()?;
    serde_json::from_str(&raw).map_err(|_| "invalid request JSON".into())
}
fn input_strict<T: serde::de::DeserializeOwned>() -> Result<T, String> {
    let raw = read_stdin_utf8()?;
    memoria::schema::reject_duplicate_json_keys(&raw)
        .map_err(|e| format!("{}: {}", e.code(), e))?;
    serde_json::from_str(&raw).map_err(|_| "invalid request JSON".into())
}
fn read_stdin_utf8() -> Result<String, String> {
    const MAX_STDIN_BYTES: usize = 8 * 1024 * 1024;
    let mut bytes = Vec::new();
    std::io::stdin()
        .take((MAX_STDIN_BYTES + 1) as u64)
        .read_to_end(&mut bytes)
        .map_err(|_| "input error")?;
    if bytes.len() > MAX_STDIN_BYTES {
        return Err("input exceeds 8 MiB".into());
    }
    String::from_utf8(bytes).map_err(|_| "invalid UTF-8 input".into())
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
        } else {
            args.push(raw_args[idx].clone());
            idx += 1;
        }
    }

    // Handle init before changing cwd (since init may create the target directory).
    match args.as_slice() {
        [op] if op == "init" => return init_store(store_override.as_deref()),
        [op, path] if op == "init" => return init_store(Some(path)),
        [op, flag] if op == "init" && flag == "--local-only" => {
            return init_store(store_override.as_deref())
        }
        [op, path, flag] if op == "init" && flag == "--local-only" => {
            return init_store(Some(path))
        }
        _ => {}
    }

    if let Some(ref store_path) = store_override {
        std::env::set_current_dir(store_path)
            .map_err(|e| format!("cannot access store directory '{store_path}': {e}"))?;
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
        [op, flag] if op == "setup" && flag == "--provision-private" => {
            setup_store(true, None, None)
        }
        [op, flag1, flag2, name]
            if op == "setup" && flag1 == "--provision-private" && flag2 == "--name" =>
        {
            setup_store(true, Some(name), None)
        }
        [op, flag1, flag2, name, flag3, owner]
            if op == "setup"
                && flag1 == "--provision-private"
                && flag2 == "--name"
                && flag3 == "--owner" =>
        {
            setup_store(true, Some(name), Some(owner))
        }
        [op] if op == "schema" => Ok(memoria::schema::schema_contract_json()),
        [op] if op == "store-boundaries" => Ok(memoria::shared_domain::store_boundaries_json()),
        [op, flag] if op == "store-boundaries" && flag == "--check" => {
            memoria::shared_domain::validate_enforcement_request(&input_strict()?)
        }
        [op] if op == "verify-forwarded-reference" => {
            memoria::ops::verify_forwarded_reference_cli(input_strict()?)
        }
        [op] if op == "verify-classification" => {
            let raw = read_stdin_utf8()?;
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
        [op] if op == "remember" => remember(input_strict()?),
        [op] if op == "recall" => recall(input()?),
        [op, query @ ..] if op == "recall" && !query.is_empty() => recall(RecallRequest {
            query: query.join(" "),
            revision: None,
            limit: None,
            filter: None,
        }),
        [op] if op == "revise" => revise(input_strict()?),
        [op] if op == "continuity" => memoria::ops::continuity(input_strict()?),
        [op] if op == "verify-provenance" => memoria::ops::verify_provenance(input_strict()?),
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
        [op, rev] if op == "status" => status(rev),
        [op, rev, id] if op == "get" => {
            memoria::glacier_cli::glacier_get_by_id(rev, id.parse().map_err(|_| "invalid id")?)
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
        [op] if op == "capture" => capture(input_strict()?),
        [op] if op == "query" => {
            let q: Query = input()?;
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
        [op] if op == "sync" => {
            let overrides = parse_sync_overrides(std::io::stdin().is_terminal(), std::io::stdin())?;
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
            let args: PrismInput = input_strict()?;
            serde_json::to_value(memoria_core::prism::derive_prism_relevance(
                &args.request,
                &args.history,
                &args.lineage,
                &args.withdrawn,
            ))
            .map_err(|e| e.to_string())
        }
        [op] if op == "prism-graph" => {
            let req: memoria_core::prism::GraphPrismRequest = input_strict()?;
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
            let req: memoria_core::prism::GraphPrismRequest = input_strict()?;
            let resp =
                memoria_core::prism::derive_prism_relevance_from_graph_mediated(&provider, &req)?;
            serde_json::to_value(resp).map_err(|e| e.to_string())
        }
        [op] if op == "semantic-contradictions" => {
            let resp = discover_semantic_contradictions(&input_strict()?)?;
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
            let resp = list_disputes(&input_strict()?)?;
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
            let q: DisputeQuery = input_strict()?;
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
            let resp = compute_correction_advisories(&input_strict()?)?;
            serde_json::to_value(resp).map_err(|e| e.to_string())
        }
        [op] if op == "epistemic-open" => {
            let req: EpistemicOpenInput = input_strict()?;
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
            let req: EpistemicExchangeInput = input_strict()?;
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
            let req: EpistemicConsumeApprovalInput = input_strict()?;
            memoria::decapod_kernel::epistemic_consume_approval_receipt(
                &req.worktree_dir,
                &req.agent_id,
                &req.transition_id,
                &req.scope,
                &req.receipt,
            )
        }
        [op] if op == "epistemic-admit" => {
            let req: memoria::decapod_kernel::EpistemicAdmitRequest = input_strict()?;
            let receipt = memoria::decapod_kernel::epistemic_admit_resolution(&req)?;
            let evidence_ref = receipt.to_evidence_ref()?;
            Ok(json!({
                "receipt": receipt,
                "evidence_ref": evidence_ref,
            }))
        }
        [op] if op == "epistemic-reopen" => {
            let req: EpistemicReopenInput = input_strict()?;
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
            let req: EpistemicVerifyInput = input_strict()?;
            memoria::decapod_kernel::epistemic_verify_resolution_receipt(
                &req.worktree_dir,
                &req.agent_id,
                &req.receipt,
                &req.expected_dispute_nodes,
            )
        }
        [op] if op == "rank" => rank_search(&input()?),
        [op] if op == "recover-research" => recover_related_research(&input()?),
        [op] if op == "resurface-context" => resurface_context(&input()?),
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
        [op] if op == "evidence-v2" => evidence_query_v2(&input()?),
        [op] if op == "lineage" => note_lineage(&input()?),
        [op] if op == "edges" => Ok(edge_inventory()),
        [op] if op == "review-dependencies" => review_dependencies(&input()?),
        [op] if op == "bitemporal-recall" => bitemporal_recall(&input()?),
        [op] if op == "capture-provenance" => capture_conversation_notes(&input()?),
        [op] if op == "conversation-recall" => conversation_recall(&input()?),
        [op] if op == "client-capabilities" => Ok(client_capabilities()),
        [op] if op == "share-enqueue" => enqueue_share(&input()?),
        [op] if op == "share-queue" => list_share_queue(),
        [op] if op == "share-drain" => drain_share_queue(&input()?),
        [op] if op == "reading-save" => save_reading_item(&input()?),
        [op] if op == "reading-state" => update_reading_state(&input()?),
        [op] if op == "reading-search" => search_reading_list(&input()?),
        [op] if op == "cited-recall" => recall_cited_passages(&input()?),
        [op] if op == "index-conversations" => {
            let report = index_local_conversations(&input()?)?;
            serde_json::to_value(report).map_err(|e| e.to_string())
        }
        [op] if op == "adapter-capabilities" => Ok(local_adapter_capabilities()),
        [op] if op == "revoke-conversation" => revoke_local_conversation(&input()?),
        [op] if op == "search-history" => {
            let resp = search_turns_and_notes(&input()?)?;
            serde_json::to_value(resp).map_err(|e| e.to_string())
        }
        [op] if op == "handoff" => {
            let h = build_portable_handoff(&input()?)?;
            serde_json::to_value(h).map_err(|e| e.to_string())
        }
        [op] if op == "ablation-bench" => {
            let report = run_retrieval_ablation(None);
            serde_json::to_value(report).map_err(|e| e.to_string())
        }
        [op] if op == "derived-view" => handle_derived_view(&input()?),
        [op] if op == "librarian" => {
            let resp = librarian_query(&input()?)?;
            serde_json::to_value(resp).map_err(|e| e.to_string())
        }
        [op] if op == "librarian-mediated" => {
            let policy_path = std::env::var("MEMORIA_HOST_AUTHORITY_FILE").map_err(|_| {
                "MEMORIA_HOST_AUTHORITY_FILE must be set by the trusted host boundary (fail-closed)"
                    .to_string()
            })?;
            let provider = FileBackedHostAuthority {
                policy_path: std::path::PathBuf::from(policy_path),
            };
            let resp = librarian_query_mediated(&provider, &input()?, None)?;
            serde_json::to_value(resp).map_err(|e| e.to_string())
        }
        [op] if op == "librarian-boundaries" => Ok(os_isolation_boundaries()),
        [op] if op == "publish-preview" => publish_preview(&input_strict()?),
        [op] if op == "publish-apply" => publish_apply(&input_strict()?),
        [op] if op == "publish-withdraw" => publish_withdraw(&input_strict()?),
        [op] if op == "follow-add" => follow_add(&input_strict()?),
        [op] if op == "follow-list" => follow_list(),
        [op] if op == "follow-remove" => follow_remove(&input_strict()?),
        [op] if op == "follow-refresh" => follow_refresh(&input_strict()?),
        [op] if op == "follow-recall" => follow_recall(&input_strict()?),
        [op] if op == "follow-import" => follow_import(&input_strict()?),
        [op] if op == "core-info" => Ok(core_info()),
        [op, rev] if op == "scan-injection" => scan_injection(rev, None),
        [op, rev, node_id] if op == "scan-injection" => {
            scan_injection(rev, Some(node_id.parse().map_err(|_| "invalid node_id")?))
        }
        [op] if op == "save-link" => save_link(&input()?),
        [op, link_id] if op == "why-then" => why_then(link_id),
        [op] if op == "why-now" => why_now(&input()?),
        [op, link_id, rev, now] if op == "why-now" => why_now(&WhyNowRequest {
            link_id: link_id.clone(),
            revision: rev.clone(),
            now: now.parse().map_err(|_| "invalid Unix timestamp")?,
            max_sensitivity: None,
            record: true,
        }),
        [op] if op == "link-comment" => add_user_commentary(&input()?),
        [op] if op == "revise-interpretation" => revise_interpretation(&input()?),
        [op, link_id] if op == "inspect-link" => inspect_link(link_id),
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
}
