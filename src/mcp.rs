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

use crate::ibc::{IbcCursorGetRequest, IbcCursorSetRequest, IbcInboxRequest, IbcThreadRequest};
use crate::ops::{
    continuity, ibc_ack_with_client_context, ibc_cursor_get, ibc_cursor_set, ibc_inbox,
    ibc_reply_with_client_context, ibc_send_with_client_context, ibc_thread, provenance, recall,
    remember_scoped_with_client_context, revise_scoped_with_client_context, verify_provenance,
    withdraw_with_client_context, IbcAckRequest, IbcReplyRequest, IbcSendRequest, RecallRequest,
    ScopedRememberRequest, ScopedReviseRequest, VerifyProvenance, WithdrawRequest,
};
use crate::retrieval::{
    evidence_query_v2, scan_injection, EvidenceV2Request, RetrievalCompleteness,
    RetrievalCompletenessStatus, DEFAULT_STALE_AFTER_SECS,
};
use crate::review::{review_dependencies_page, ContinuityRequest, ReviewCursor, ReviewRequest};
use crate::store::status;
use crate::views::{
    build_scoped_context_pack_with_options, ContextPackExecutionOptions,
    PayloadBoundedContextPackRequest,
};
use serde_json::{json, Value};
use std::io::{self, BufRead, BufReader, Write};
use std::time::{Instant, SystemTime, UNIX_EPOCH};

const SUPPORTED_PROTOCOL_VERSIONS: &[&str] = &["2025-03-26", "2024-11-05"];
const MAX_FRAME_BYTES: usize = 1024 * 1024; // 1 MiB bounded frame cap
const MAX_TIMEOUT_MS: u64 = 60_000;

const ALLOWED_RECALL_ARGS: &[&str] = &["query", "limit", "revision", "filter", "timeout_ms"];
const ALLOWED_PROVENANCE_ARGS: &[&str] = &["target", "revision", "timeout_ms"];
const ALLOWED_STATUS_ARGS: &[&str] = &["revision", "timeout_ms"];
const ALLOWED_SCAN_INJECTION_ARGS: &[&str] = &["revision", "node_id", "timeout_ms"];
const ALLOWED_EVIDENCE_V2_ARGS: &[&str] = &[
    "query",
    "revision",
    "now",
    "limit",
    "stale_after_secs",
    "max_sensitivity",
    "max_tokens",
    "max_bytes",
    "timeout_ms",
];
const ALLOWED_VERIFY_PROVENANCE_ARGS: &[&str] =
    &["evidence", "trusted_revision", "receipt", "timeout_ms"];
const ALLOWED_CONTEXT_PACK_ARGS: &[&str] = &[
    "revision",
    "accepted_tip",
    "project",
    "query",
    "max_sensitivity",
    "grant",
    "now_unix",
    "max_bytes",
    "max_payload_bytes",
    "max_items",
    "redact_omitted_counts",
    "since",
    "cursor",
    "as_of",
    "excerpt_max_bytes",
    "role",
    "recipient",
    "recipient_ref",
    "reader_id",
    "alias",
    "expected_store_id",
    "authorized_projects",
    "host_authority_revoked",
    "check_index",
    "include_ibc",
    "include_reliance",
    "include_references",
    "delivered_evidence",
    "verification_claims",
    "timeout_ms",
];
const ALLOWED_REVIEW_DEPENDENCIES_ARGS: &[&str] = &[
    "from_rev",
    "to_rev",
    "now",
    "stale_after_secs",
    "max_depth",
    "max_visits",
    "max_bytes",
    "limit",
    "after",
    "max_sensitivity",
    "evidence_observations",
    "timeout_ms",
];
const ALLOWED_LIFECYCLE_PREVIEW_ARGS: &[&str] = &[
    "revision",
    "accepted_tip",
    "now_unix",
    "policy",
    "max_sensitivity",
    "grant",
    "support_requirements",
    "max_candidates",
    "timeout_ms",
];
const ALLOWED_CITATION_CORRECTIONS_ARGS: &[&str] = &[
    "as_of",
    "accepted_tip",
    "citations",
    "max_depth",
    "max_links",
    "page_size",
    "cursor",
    "max_sensitivity",
    "grant",
    "now_unix",
    "timeout_ms",
];
const ALLOWED_DECISION_CHAIN_ARGS: &[&str] = &[
    "view",
    "revision",
    "accepted_tip",
    "start_node_id",
    "topic_key",
    "domain",
    "repository",
    "path",
    "as_of_valid",
    "as_of_known",
    "max_sensitivity",
    "grant",
    "now_unix",
    "max_depth",
    "timeout_ms",
];
const ALLOWED_SHARED_ORIGINS_ARGS: &[&str] = &[
    "revision",
    "accepted_tip",
    "claim_ids",
    "support_requirements",
    "portfolios",
    "exclude_origins",
    "exclude_node_ids",
    "omitted_node_ids",
    "max_depth",
    "max_visits",
    "max_sensitivity",
    "grant",
    "now_unix",
    "timeout_ms",
];
const ALLOWED_COMPOSE_QUERY_ARGS: &[&str] = &[
    "target",
    "context_schema",
    "evaluator_mode",
    "policy",
    "current_authorization_epoch",
    "floor",
    "conjunctive_query",
    "disagreement_claim_keys",
    "page_offset",
    "page_max_items",
    "page_max_bytes",
    "timeout_ms",
];
const ALLOWED_COMPOSE_RECONCILE_ARGS: &[&str] = &[
    "target",
    "op_id",
    "expected_body_sha256",
    "timeout_ms",
];
const ALLOWED_COMPOSE_WRITE_ARGS: &[&str] = &[
    "target",
    "envelope",
    "context_schema",
    "publish_remote",
    "max_same_lane_retries",
];
const ALLOWED_COMPOSE_ROLLUP_ARGS: &[&str] = &[
    "target",
    "context_schema",
    "writer_ids",
    "fetch_remote",
    "publish_remote",
    "max_cas_retries",
];
const ALLOWED_REMEMBER_ARGS: &[&str] = &[
    "text",
    "source",
    "title",
    "url",
    "labels",
    "time",
    "sync",
    "no_pr",
    "classification",
    "supersedes",
    "supersedes_reason",
    "evidence_ref",
    "asserted_by",
    "source_revision",
    "source_time",
    "links",
    "expected",
    "expected_revision",
    "expected_version",
    "expected_store",
    "expected_store_id",
    "expected_record_sha256",
    "destination",
    "audience",
    "store_kind",
    "owner_authorized",
    "owner_authorization",
    "preview",
    "approval",
];
const ALLOWED_REVISE_ARGS: &[&str] = &[
    "target_id",
    "query",
    "new_text",
    "reason",
    "evidence_ref",
    "source",
    "labels",
    "links",
    "classification",
    "expected",
    "expected_revision",
    "expected_version",
    "expected_store",
    "expected_store_id",
    "expected_record_sha256",
    "revision",
    "destination",
    "audience",
    "store_kind",
    "owner_authorized",
    "owner_authorization",
    "sync",
    "no_pr",
];
const ALLOWED_WITHDRAW_ARGS: &[&str] = &[
    "target_id",
    "reason",
    "source",
    "asserted_by",
    "evidence_ref",
    "expected",
    "expected_revision",
    "expected_version",
    "expected_store",
    "expected_store_id",
    "expected_record_sha256",
    "destination",
    "audience",
    "store_kind",
    "owner_authorized",
    "owner_authorization",
    "derived_view_path",
    "time",
    "sync",
    "no_pr",
];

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
            "description": "Search accepted-main Memoria records in the configured store. Read-only; returns schema-validated records, attribution, read-time applicability labels, completeness metadata, and explicit abstention when absent.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "query": { "type": "string", "description": "Natural-language search query" },
                    "limit": { "type": "integer", "minimum": 1, "maximum": 50 },
                    "revision": { "type": "string", "description": "Optional pinned Git revision (defaults to accepted main)" },
                    "filter": { "type": "object", "description": "Optional multidimensional classification Predicate JSON filter" },
                    "timeout_ms": { "type": "integer", "minimum": 0, "maximum": MAX_TIMEOUT_MS, "description": "Optional bounded execution timeout in milliseconds" }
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
                    "revision": { "type": "string", "description": "Optional Git revision (defaults to accepted main)" },
                    "timeout_ms": { "type": "integer", "minimum": 0, "maximum": MAX_TIMEOUT_MS }
                },
                "required": ["target"],
                "additionalProperties": false
            }
        }),
        json!({
            "name": "memoria_evidence_v2",
            "description": "Resolve obsolete-statement-aware grounded evidence, supersession paths, forks, contrary evidence, and non-leaking completeness metadata at a pinned revision.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "query": { "type": "string", "description": "Natural-language evidence query" },
                    "revision": { "type": "string", "description": "Optional pinned Git revision (defaults to HEAD)" },
                    "now": { "type": "integer", "minimum": 0, "description": "Optional evaluation Unix timestamp seconds" },
                    "limit": { "type": "integer", "minimum": 1, "maximum": 50 },
                    "stale_after_secs": { "type": "integer", "minimum": 1 },
                    "max_sensitivity": { "type": "integer", "minimum": 0, "maximum": 3 },
                    "max_tokens": { "type": "integer", "minimum": 1 },
                    "max_bytes": { "type": "integer", "minimum": 1 },
                    "timeout_ms": { "type": "integer", "minimum": 0, "maximum": MAX_TIMEOUT_MS }
                },
                "required": ["query"],
                "additionalProperties": false
            }
        }),
        json!({
            "name": "memoria_verify_provenance",
            "description": "Independently recompute inclusion, record SHA-256 binding, and local writer signature policy for a memoria.inclusion.v1 evidence object.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "evidence": { "type": "object", "description": "memoria.inclusion.v1 evidence object" },
                    "trusted_revision": { "type": "string", "description": "Full independently trusted commit OID" },
                    "receipt": { "type": "object", "description": "Optional AdmissionReceipt" },
                    "timeout_ms": { "type": "integer", "minimum": 0, "maximum": MAX_TIMEOUT_MS }
                },
                "required": ["evidence"],
                "additionalProperties": false
            }
        }),
        json!({
            "name": "memoria_context_pack",
            "description": "Build a bounded, role-scoped, revision-pinned, scope-safe session handoff context pack (#170, #243) prioritizing current verified corrections over superseded records and session summaries, with revision deltas, #169 IBC messages, #176 commitments, #177 aliases, #178 index diagnostics, portable walkthrough/investigation references, and three-fact reliance recovery.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "revision": { "type": "string", "description": "Optional pinned Git revision (defaults to HEAD)" },
                    "accepted_tip": { "type": "string" },
                    "project": { "type": "string" },
                    "query": { "type": "string" },
                    "max_sensitivity": { "type": "integer", "minimum": 0, "maximum": 3 },
                    "grant": { "type": "object" },
                    "now_unix": { "type": "integer" },
                    "max_bytes": { "type": "integer", "minimum": 0 },
                    "max_payload_bytes": { "type": "integer", "minimum": 0 },
                    "max_items": { "type": "integer", "minimum": 0, "maximum": 200 },
                    "redact_omitted_counts": { "type": "boolean" },
                    "since": { "type": "string" },
                    "cursor": { "type": "string" },
                    "as_of": { "type": "string" },
                    "excerpt_max_bytes": { "type": "integer", "minimum": 1 },
                    "role": { "type": "string" },
                    "recipient": { "type": "string" },
                    "recipient_ref": { "type": "string" },
                    "reader_id": { "type": "string" },
                    "alias": { "type": "string" },
                    "expected_store_id": { "type": "string" },
                    "authorized_projects": { "type": "array", "items": { "type": "string" } },
                    "host_authority_revoked": { "type": "boolean" },
                    "check_index": { "type": "boolean" },
                    "include_ibc": { "type": "boolean" },
                    "include_reliance": { "type": "boolean" },
                    "include_references": { "type": "boolean" },
                    "delivered_evidence": { "type": "array", "items": { "type": "object" } },
                    "verification_claims": { "type": "array", "items": { "type": "object" } },
                    "timeout_ms": { "type": "integer", "minimum": 0, "maximum": MAX_TIMEOUT_MS }
                },
                "additionalProperties": false
            }
        }),
        json!({
            "name": "memoria_status",
            "description": "Inspect store status at a Git revision (defaults to HEAD).",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "revision": { "type": "string" },
                    "timeout_ms": { "type": "integer", "minimum": 0, "maximum": MAX_TIMEOUT_MS }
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
                    "node_id": { "type": "integer", "minimum": 1 },
                    "timeout_ms": { "type": "integer", "minimum": 0, "maximum": MAX_TIMEOUT_MS }
                },
                "additionalProperties": false
            }
        }),
        json!({
            "name": "memoria_continuity",
            "description": "Read-only scoped continuity projection of commitments, replies, aliases, and disputes at accepted Git revisions.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "project": { "type": "string" },
                    "as_of": { "type": "integer", "minimum": 0 },
                    "recipient": { "type": "string" },
                    "role": { "type": "string" },
                    "alias": { "type": "string" },
                    "dispute": { "type": "string" },
                    "revision": { "type": "string" },
                    "since": { "type": "string" },
                    "online": { "type": "boolean" },
                    "outstanding_only": { "type": "boolean" },
                    "check_index": { "type": "boolean" },
                    "max_sensitivity": { "type": "integer", "minimum": 0, "maximum": 3 },
                    "limit": { "type": "integer", "minimum": 1, "maximum": 100 },
                    "after": { "type": "integer", "minimum": 0 },
                    "include_text": { "type": "boolean" }
                },
                "required": ["project", "as_of"],
                "additionalProperties": false
            }
        }),
        json!({
            "name": "memoria_ibc_inbox",
            "description": "Strictly read-only Inter-Bot Communications (IBC) inbox query by recipient (stable ref or scoped alias) and authorized project since a checkpoint or local reader cursor. Never acknowledges messages, claims work, or mutates any cursor or Git state (#169).",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "project": { "type": "string" },
                    "recipient": { "type": "string" },
                    "recipient_ref": { "type": "string" },
                    "reader_id": { "type": "string" },
                    "role": { "type": "string" },
                    "since": { "type": "string" },
                    "revision": { "type": "string" },
                    "as_of": { "type": "integer", "minimum": 0 },
                    "online": { "type": "boolean" },
                    "include_text": { "type": "boolean" },
                    "include_superseded": { "type": "boolean" },
                    "include_withdrawn": { "type": "boolean" },
                    "include_advisories": { "type": "boolean" },
                    "outstanding_only": { "type": "boolean" },
                    "expected_store_id": { "type": "string" },
                    "authorized_projects": { "type": "array", "items": { "type": "string" } },
                    "max_sensitivity": { "type": "integer", "minimum": 0, "maximum": 3 },
                    "host_authority_revoked": { "type": "boolean" },
                    "delivered_events": { "type": "array", "items": { "type": "object" } },
                    "limit": { "type": "integer", "minimum": 1, "maximum": 100 },
                    "after": { "type": "integer", "minimum": 0 }
                },
                "required": ["project", "recipient"],
                "additionalProperties": false
            }
        }),
        json!({
            "name": "memoria_ibc_thread",
            "description": "Strictly read-only IBC thread inspection returning message revisions, supersession chain, concurrent/stale replies, current/stale exact-revision acknowledgments, and #167 inclusion evidence (#169).",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "project": { "type": "string" },
                    "recipient": { "type": "string" },
                    "recipient_ref": { "type": "string" },
                    "reader_id": { "type": "string" },
                    "node_id": { "type": "integer", "minimum": 1 },
                    "thread_id": { "type": "string" },
                    "revision": { "type": "string" },
                    "as_of": { "type": "integer", "minimum": 0 },
                    "online": { "type": "boolean" },
                    "include_text": { "type": "boolean" },
                    "expected_store_id": { "type": "string" },
                    "authorized_projects": { "type": "array", "items": { "type": "string" } },
                    "max_sensitivity": { "type": "integer", "minimum": 0, "maximum": 3 },
                    "host_authority_revoked": { "type": "boolean" }
                },
                "required": ["project"],
                "additionalProperties": false
            }
        }),
        json!({
            "name": "memoria_ibc_cursor_get",
            "description": "Strictly read-only lookup of a reader's local IBC read cursor without mutating any state (#169).",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "reader_id": { "type": "string" },
                    "project": { "type": "string" },
                    "expected_store_id": { "type": "string" }
                },
                "required": ["reader_id", "project"],
                "additionalProperties": false
            }
        }),
        json!({
            "name": "memoria_review_dependencies",
            "description": "Read-only reverse-dependency review comparing two accepted Git revisions to identify decisions with explicit dependencies on changed, corrected, disputed, or withdrawn premises (#102, #170).",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "from_rev": { "type": "string" },
                    "to_rev": { "type": "string" },
                    "now": { "type": "integer", "minimum": 0 },
                    "stale_after_secs": { "type": "integer", "minimum": 0 },
                    "max_depth": { "type": "integer", "minimum": 1 },
                    "max_visits": { "type": "integer", "minimum": 1 },
                    "max_bytes": { "type": "integer", "minimum": 512 },
                    "limit": { "type": "integer", "minimum": 1 },
                    "after": {
                        "description": "Replay pagination.next_after unchanged with the same revisions, scope and traversal bounds.",
                        "oneOf": [
                            { "type": "integer", "minimum": 0, "maximum": u32::MAX },
                            {
                                "type": "object",
                                "properties": {
                                    "candidate_id": { "type": "integer", "minimum": 0, "maximum": u32::MAX },
                                    "assumption_id": { "type": "integer", "minimum": 0, "maximum": u32::MAX }
                                },
                                "required": ["candidate_id", "assumption_id"],
                                "additionalProperties": false
                            }
                        ]
                    },
                    "max_sensitivity": { "type": "integer", "minimum": 0, "maximum": 3 },
                    "evidence_observations": { "type": "array", "items": { "type": "object" } },
                    "timeout_ms": { "type": "integer", "minimum": 0, "maximum": MAX_TIMEOUT_MS }
                },
                "required": ["from_rev", "to_rev"],
                "additionalProperties": false
            }
        }),
        json!({
            "name": "memoria_lifecycle_preview",
            "description": "Read-only lifecycle preview (#298) distinguishing event/recording/correction time, active holds, dormant exclusions vs withdrawals, unique evidence, consolidation proposals, and net storage across retained Git objects and derived artifacts.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "revision": { "type": "string" },
                    "accepted_tip": { "type": "string" },
                    "now_unix": { "type": "integer" },
                    "policy": { "type": "object" },
                    "max_sensitivity": { "type": "integer", "minimum": 0, "maximum": 3 },
                    "grant": { "type": "object" },
                    "support_requirements": { "type": "object" },
                    "max_candidates": { "type": "integer", "minimum": 1 },
                    "timeout_ms": { "type": "integer", "minimum": 0, "maximum": MAX_TIMEOUT_MS }
                },
                "additionalProperties": false
            }
        }),
        json!({
            "name": "memoria_citation_corrections",
            "description": "Read-only bounded batch resolution of exact cited (node_id, revision) pairs to visible replacement, withdrawal, and disagreement paths at a pinned accepted snapshot (#251).",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "as_of": { "type": "string" },
                    "accepted_tip": { "type": "string" },
                    "citations": { "type": "array", "items": { "type": "object" } },
                    "max_depth": { "type": "integer", "minimum": 1, "maximum": 16 },
                    "max_links": { "type": "integer", "minimum": 1, "maximum": 128 },
                    "page_size": { "type": "integer", "minimum": 1, "maximum": 64 },
                    "cursor": { "type": "object" },
                    "max_sensitivity": { "type": "integer", "minimum": 0, "maximum": 3 },
                    "grant": { "type": "object" },
                    "now_unix": { "type": "integer" },
                    "timeout_ms": { "type": "integer", "minimum": 0, "maximum": MAX_TIMEOUT_MS }
                },
                "required": ["as_of", "citations"],
                "additionalProperties": false
            }
        }),
        json!({
            "name": "memoria_decision_chain",
            "description": "Read-only bidirectional decision reversal rationale walk (D3 -> D2 -> D1 and D1 -> D2 -> D3) separating current applicability from historical rationale without adopting proposals (#251).",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "view": { "type": "string", "enum": ["full", "applicable"], "description": "Applicable requires revision to match accepted_tip and a single unambiguous decision at the requested times." },
                    "revision": { "type": "string" },
                    "accepted_tip": { "type": "string" },
                    "start_node_id": { "type": "integer", "minimum": 1 },
                    "topic_key": { "type": "string" },
                    "domain": { "type": "string" },
                    "repository": { "type": "string" },
                    "path": { "type": "string" },
                    "as_of_valid": { "type": "integer" },
                    "as_of_known": { "type": "integer" },
                    "max_sensitivity": { "type": "integer", "minimum": 0, "maximum": 3 },
                    "grant": { "type": "object" },
                    "now_unix": { "type": "integer" },
                    "max_depth": { "type": "integer", "minimum": 1, "maximum": 64 },
                    "timeout_ms": { "type": "integer", "minimum": 0, "maximum": MAX_TIMEOUT_MS }
                },
                "additionalProperties": false
            }
        }),
        json!({
            "name": "memoria_shared_origins",
            "description": "Read-only multi-assertion shared-origin provenance with permitted witness paths, all-of/any-of support, and in-memory counterfactual exclusion without graph writes (#252).",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "revision": { "type": "string" },
                    "accepted_tip": { "type": "string" },
                    "claim_ids": { "type": "array", "items": { "type": "integer", "minimum": 1 } },
                    "support_requirements": { "type": "object" },
                    "portfolios": {
                        "type": "array",
                        "description": "Optional correlated OR-of-AND proof portfolios evaluated without role-marginalization (#360)",
                        "items": {
                            "type": "object",
                            "properties": {
                                "portfolio_id": { "type": "string" },
                                "clauses": {
                                    "type": "array",
                                    "items": {
                                        "type": "object",
                                        "properties": {
                                            "clause_id": { "type": "string" },
                                            "required_origins": { "type": "array", "items": { "type": "string" } },
                                            "required_claim_ids": { "type": "array", "items": { "type": "integer", "minimum": 1 } }
                                        },
                                        "required": ["clause_id"],
                                        "additionalProperties": false
                                    }
                                }
                            },
                            "required": ["portfolio_id", "clauses"],
                            "additionalProperties": false
                        }
                    },
                    "exclude_origins": { "type": "array", "items": { "type": "string" } },
                    "exclude_node_ids": { "type": "array", "items": { "type": "integer", "minimum": 1 } },
                    "omitted_node_ids": { "type": "array", "items": { "type": "integer", "minimum": 1 } },
                    "max_depth": { "type": "integer", "minimum": 1, "maximum": 32 },
                    "max_visits": { "type": "integer", "minimum": 1, "maximum": 2048 },
                    "max_sensitivity": { "type": "integer", "minimum": 0, "maximum": 3 },
                    "grant": { "type": "object" },
                    "now_unix": { "type": "integer" },
                    "timeout_ms": { "type": "integer", "minimum": 0, "maximum": MAX_TIMEOUT_MS }
                },
                "required": ["claim_ids"],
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
                    "source_time": { "type": "integer", "description": "Optional source publication/effective Unix timestamp (never moves known_at earlier than ingestion, #317)" },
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
                    "source_time": { "type": "integer", "description": "Optional source publication/effective Unix timestamp (never moves known_at earlier than ingestion, #317)" },
                    "sync": { "type": "boolean" },
                    "no_pr": { "type": "boolean" }
                },
                "required": ["target_id", "reason"],
                "additionalProperties": false
            }
        }));
        tools.push(json!({
            "name": "memoria_ibc_send",
            "description": "Send a directed IBC message in the configured store. Distinct from durable knowledge; never mutates owner preferences, grants execution authority, or establishes exclusive ownership (#169).",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "project": { "type": "string" },
                    "to": { "type": "string" },
                    "recipient_ref": { "type": "string" },
                    "role": { "type": "string" },
                    "thread_id": { "type": "string" },
                    "text": { "type": "string" },
                    "source": { "type": "string" },
                    "labels": { "type": "array", "items": { "type": "string" } },
                    "classification": { "type": "object" },
                    "time": { "type": "integer", "minimum": 0 },
                    "ack_requested": { "type": "boolean" },
                    "reply_requested": { "type": "boolean" },
                    "proposed_claim": { "type": "boolean" },
                    "links": { "type": "array", "items": { "type": "object" } },
                    "supersedes": { "type": "integer", "minimum": 1 },
                    "supersedes_reason": { "type": "string" },
                    "expected": expected_schema,
                    "preview": { "type": "boolean" },
                    "approval": { "type": "string" },
                    "destination": { "type": "object" },
                    "expected_store_id": { "type": "string" },
                    "audience": { "type": "string" },
                    "store_kind": { "type": "string" },
                    "sync": { "type": "boolean" },
                    "no_pr": { "type": "boolean" }
                },
                "required": ["project", "to", "text", "classification"],
                "additionalProperties": false
            }
        }));
        tools.push(json!({
            "name": "memoria_ibc_reply",
            "description": "Send a threaded IBC reply linked to an exact message revision, preserving simultaneous responders and stale replies without dropping threads (#169).",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "project": { "type": "string" },
                    "to": { "type": "string" },
                    "recipient_ref": { "type": "string" },
                    "role": { "type": "string" },
                    "target_node_id": { "type": "integer", "minimum": 1 },
                    "target_revision": { "type": "string" },
                    "target_record_sha256": { "type": "string" },
                    "text": { "type": "string" },
                    "source": { "type": "string" },
                    "labels": { "type": "array", "items": { "type": "string" } },
                    "classification": { "type": "object" },
                    "time": { "type": "integer", "minimum": 0 },
                    "answers_request": { "type": "boolean" },
                    "allow_stale_reply": { "type": "boolean" },
                    "proposed_claim": { "type": "boolean" },
                    "destination": { "type": "object" },
                    "expected_store_id": { "type": "string" },
                    "audience": { "type": "string" },
                    "store_kind": { "type": "string" },
                    "sync": { "type": "boolean" },
                    "no_pr": { "type": "boolean" }
                },
                "required": ["project", "to", "target_node_id", "target_revision", "text", "classification"],
                "additionalProperties": false
            }
        }));
        tools.push(json!({
            "name": "memoria_ibc_ack",
            "description": "Record an explicit exact-revision receipt acknowledgment linked to target_node_id, target_revision, and target_record_sha256. Fails closed on stale/superseded/withdrawn targets; receipt only, never grants authority (#169).",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "project": { "type": "string" },
                    "to": { "type": "string" },
                    "recipient_ref": { "type": "string" },
                    "role": { "type": "string" },
                    "target_node_id": { "type": "integer", "minimum": 1 },
                    "target_revision": { "type": "string" },
                    "target_record_sha256": { "type": "string" },
                    "text": { "type": "string" },
                    "source": { "type": "string" },
                    "labels": { "type": "array", "items": { "type": "string" } },
                    "classification": { "type": "object" },
                    "time": { "type": "integer", "minimum": 0 },
                    "destination": { "type": "object" },
                    "expected_store_id": { "type": "string" },
                    "audience": { "type": "string" },
                    "store_kind": { "type": "string" },
                    "sync": { "type": "boolean" },
                    "no_pr": { "type": "boolean" }
                },
                "required": ["project", "to", "target_node_id", "target_revision", "target_record_sha256", "classification"],
                "additionalProperties": false
            }
        }));
        tools.push(json!({
            "name": "memoria_ibc_cursor_set",
            "description": "Advance only this reader's own local read cursor under .git/memoria-ibc/cursors/. Never acknowledges messages, claims work, or mutates Git refs/other readers (#169).",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "reader_id": { "type": "string" },
                    "project": { "type": "string" },
                    "recipient": { "type": "string" },
                    "last_read_revision": { "type": "string" },
                    "read_node_ids": { "type": "array", "items": { "type": "integer", "minimum": 1 } },
                    "expected_store_id": { "type": "string" },
                    "authorized_projects": { "type": "array", "items": { "type": "string" } },
                    "host_authority_revoked": { "type": "boolean" },
                    "now": { "type": "integer", "minimum": 0 },
                    "simulate_interrupted_commit": { "type": "boolean" }
                },
                "required": ["reader_id", "project", "last_read_revision"],
                "additionalProperties": false
            }
        }));
        tools.push(json!({
            "name": "memoria_compose_write",
            "description": "Write an atomic multi-record contribution envelope with exact correlated context, 14D classification, and stage-bound readback receipt onto a disjoint writer lane (#341/#348/#349/#350/#354).",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "target": { "type": "object" },
                    "envelope": { "type": "object" },
                    "context_schema": { "type": "object" },
                    "publish_remote": { "type": "boolean" },
                    "max_same_lane_retries": { "type": "integer", "minimum": 1 }
                },
                "required": ["target", "envelope"],
                "additionalProperties": false
            }
        }));
        tools.push(json!({
            "name": "memoria_compose_rollup",
            "description": "Roll up disjoint writer lanes into the owned accepted frontier via ACI union, atomic conditional checks, and multi-parent Git custody (#350/#349/#354).",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "target": { "type": "object" },
                    "context_schema": { "type": "object" },
                    "writer_ids": { "type": "array", "items": { "type": "string" } },
                    "fetch_remote": { "type": "boolean" },
                    "publish_remote": { "type": "boolean" },
                    "max_cas_retries": { "type": "integer", "minimum": 1 }
                },
                "required": ["target", "context_schema"],
                "additionalProperties": false
            }
        }));
    }

    // Read-only composition query and reconciliation tools (available in both read-only and read-write sessions).
    tools.push(json!({
        "name": "memoria_compose_query",
        "description": "Evaluate exact or indexed common-context conjunctive witnesses, correlated proof portfolios, context-local disagreement partitions, and optional session/receipt frontier floors (#342/#343/#344/#351/#355).",
        "inputSchema": {
            "type": "object",
            "properties": {
                "target": { "type": "object" },
                "context_schema": { "type": "object" },
                "evaluator_mode": { "type": "string", "enum": ["exact_reference", "indexed_factorized"] },
                "policy": { "type": "object" },
                "current_authorization_epoch": { "type": "integer", "minimum": 0 },
                "floor": { "type": "object" },
                "conjunctive_query": { "type": "object" },
                "disagreement_claim_keys": { "type": "array", "items": { "type": "string" } },
                "page_offset": { "type": "integer", "minimum": 0 },
                "page_max_items": { "type": "integer", "minimum": 1 },
                "page_max_bytes": { "type": "integer", "minimum": 1 },
                "timeout_ms": { "type": "integer", "minimum": 0, "maximum": 60000 }
            },
            "required": ["target", "context_schema"],
            "additionalProperties": false
        }
    }));
    tools.push(json!({
        "name": "memoria_compose_reconcile",
        "description": "Independently reconcile an operation ID against local, writer, remote-tracking, and accepted Git refs without trusting client caches (#349).",
        "inputSchema": {
            "type": "object",
            "properties": {
                "target": { "type": "object" },
                "op_id": { "type": "string" },
                "expected_body_sha256": { "type": "string" },
                "timeout_ms": { "type": "integer", "minimum": 0, "maximum": 60000 }
            },
            "required": ["target", "op_id"],
            "additionalProperties": false
        }
    }));

    json!({
        "schema_version": "memoria.mcp.v1",
        "server_name": "memoria-mcp",
        "server_version": env!("CARGO_PKG_VERSION"),
        "supported_protocol_versions": SUPPORTED_PROTOCOL_VERSIONS,
        "allow_writes": allow_writes,
        "destructive_overwrite_or_delete_supported": false,
        "store_override_via_tool_args_allowed": false,
        "composition": memoria_core::composition::composition_capabilities_json(),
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

fn rpc_err_with_data(id: Value, code: i64, message: &str, data: Value) -> Value {
    json!({
        "jsonrpc": "2.0",
        "id": id,
        "error": { "code": code, "message": message, "data": data }
    })
}

/// Strictly enforce `"additionalProperties": false` at runtime on every MCP tool (#182, #212, #243).
/// Returns JSON-RPC `-32602` with typed `code: "unknown_argument"` and sorted offending key names.
pub fn validate_tool_arguments(
    tool_name: &str,
    args: &Value,
    allowed_keys: &[&str],
) -> Result<(), (i64, String, Value)> {
    let Some(obj) = args.as_object() else {
        return Err((
            -32602,
            format!("invalid_arguments: tool '{tool_name}' expects a JSON object"),
            json!({
                "code": "invalid_arguments",
                "tool": tool_name
            }),
        ));
    };
    let mut unknown: Vec<String> = obj
        .keys()
        .filter(|k| !allowed_keys.iter().any(|allowed| *allowed == k.as_str()))
        .cloned()
        .collect();
    if !unknown.is_empty() {
        unknown.sort();
        return Err((
            -32602,
            format!(
                "unknown_argument: tool '{tool_name}' rejected unexpected argument(s): {}",
                unknown.join(", ")
            ),
            json!({
                "code": "unknown_argument",
                "tool": tool_name,
                "unknown_keys": unknown
            }),
        ));
    }
    Ok(())
}

fn parse_timeout_ms(tool_name: &str, args: &Value) -> Result<Option<u64>, (i64, String, Value)> {
    match args.get("timeout_ms") {
        None | Some(Value::Null) => Ok(None),
        Some(v) => match v.as_u64() {
            Some(ms) if ms <= MAX_TIMEOUT_MS => Ok(Some(ms)),
            _ => Err((
                -32602,
                format!(
                    "invalid_arguments: tool '{tool_name}' timeout_ms must be an integer in 0..={MAX_TIMEOUT_MS}"
                ),
                json!({
                    "code": "invalid_arguments",
                    "tool": tool_name,
                    "field": "timeout_ms"
                }),
            )),
        },
    }
}

fn timeout_partial_response(
    tool_name: &str,
    timeout_ms: u64,
    elapsed_ms: u64,
    scope_constrained: bool,
    pinned_revision: Option<&str>,
    partial_payload: Option<Value>,
) -> Value {
    let completeness = RetrievalCompleteness {
        status: RetrievalCompletenessStatus::PartialExecution,
        pinned_revision: pinned_revision.unwrap_or("unknown").to_owned(),
        scope_constrained,
        authorized_scanned: 0,
        corpus_total: None,
        index_status: "timeout_aborted".to_owned(),
        invalidated_or_withdrawn_excluded: false,
    };
    let mut map = match partial_payload {
        Some(Value::Object(m)) => m,
        _ => serde_json::Map::new(),
    };
    map.insert("status".into(), json!("partial_timeout"));
    map.insert("error_code".into(), json!("timeout_exceeded"));
    map.insert("tool".into(), json!(tool_name));
    map.insert("timed_out".into(), json!(true));
    map.insert("partial_failure".into(), json!(true));
    map.insert("timeout_ms".into(), json!(timeout_ms));
    map.insert("elapsed_ms".into(), json!(elapsed_ms));
    map.insert("completeness".into(), json!(completeness));
    let payload = Value::Object(map);
    let text = serde_json::to_string(&payload).unwrap_or_else(|_| "{}".to_owned());
    json!({
        "content": [{ "type": "text", "text": text }],
        "structuredContent": payload,
        "isError": true
    })
}

fn finalize_bounded_tool_ok(
    tool_name: &str,
    mut payload: Value,
    timeout_ms: Option<u64>,
    started: Instant,
    scope_constrained: bool,
    attach_recall_completeness: bool,
) -> Value {
    let elapsed_ms = started.elapsed().as_millis() as u64;
    let pinned_rev = payload
        .get("revision")
        .and_then(Value::as_str)
        .map(str::to_owned);

    if let Some(budget_ms) = timeout_ms {
        if elapsed_ms > budget_ms {
            return timeout_partial_response(
                tool_name,
                budget_ms,
                elapsed_ms,
                scope_constrained,
                pinned_rev.as_deref(),
                Some(payload),
            );
        }
    }

    if let Some(obj) = payload.as_object_mut() {
        obj.insert("timed_out".into(), json!(false));
        obj.insert("partial_failure".into(), json!(false));
        if attach_recall_completeness && !obj.contains_key("completeness") {
            let matches_len = obj
                .get("matches")
                .and_then(Value::as_array)
                .map_or(0, Vec::len);
            let completeness = RetrievalCompleteness {
                status: RetrievalCompletenessStatus::ExhaustiveWithinAuthorizedDomain,
                pinned_revision: pinned_rev.unwrap_or_else(|| "HEAD".to_owned()),
                scope_constrained,
                authorized_scanned: matches_len,
                corpus_total: None,
                index_status: "canonical_or_indexed".to_owned(),
                invalidated_or_withdrawn_excluded: false,
            };
            obj.insert("completeness".into(), json!(completeness));
        }
    }
    tool_ok(payload)
}

fn current_unix_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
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
    } else if message.starts_with("STALE_ACK_TARGET_SUPERSEDED:") {
        "stale_ack_target_superseded"
    } else if message.starts_with("STALE_ACK_TARGET_WITHDRAWN:") {
        "stale_ack_target_withdrawn"
    } else if message.starts_with("STALE_REPLY_TARGET_SUPERSEDED:") {
        "stale_reply_target_superseded"
    } else if message.starts_with("STALE_REPLY_TARGET_WITHDRAWN:") {
        "stale_reply_target_withdrawn"
    } else if message.starts_with("TARGET_DIGEST_MISMATCH:") {
        "target_digest_mismatch"
    } else if message.starts_with("UNAUTHORIZED_PROJECT_SCOPE:") {
        "unauthorized_project_scope"
    } else if message.starts_with("ACCESS_REVOKED:") {
        "access_revoked"
    } else if message.starts_with("LINK_RECIPIENT_ENTITY_MISMATCH:") {
        "link_recipient_entity_mismatch"
    } else if message.starts_with("REVISION_OUTSIDE_ACCEPTED_HISTORY:") {
        "revision_outside_accepted_history"
    } else if message.starts_with("CURSOR_COMMIT_INTERRUPTED:") {
        "cursor_commit_interrupted"
    } else if message.starts_with("STALE_OR_MISMATCHED_CURSOR:") {
        "stale_or_mismatched_cursor"
    } else if message.starts_with("PENDING_OR_UNACCEPTED_REVISION:") {
        "pending_or_unaccepted_revision"
    } else if message.starts_with("INVALID_AS_OF_TIMESTAMP:") {
        "invalid_as_of_timestamp"
    } else if message.starts_with("INVALID_IBC_SCOPE:") || message.starts_with("INVALID_READER_ID:") {
        "invalid_ibc_scope"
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
        return Some(rpc_err(
            Value::Null,
            -32700,
            &format!("{}: {}", e.code(), e),
        ));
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
            let args = params
                .get("arguments")
                .cloned()
                .unwrap_or_else(|| json!({}));
            if let Err(denied) = reject_store_override(&args) {
                return Some(rpc_ok(id, denied));
            }
            let allowed_keys: Option<&[&str]> = match name {
                "memoria_recall" => Some(ALLOWED_RECALL_ARGS),
                "memoria_provenance" => Some(ALLOWED_PROVENANCE_ARGS),
                "memoria_evidence_v2" => Some(ALLOWED_EVIDENCE_V2_ARGS),
                "memoria_verify_provenance" => Some(ALLOWED_VERIFY_PROVENANCE_ARGS),
                "memoria_context_pack" => Some(ALLOWED_CONTEXT_PACK_ARGS),
                "memoria_review_dependencies" => Some(ALLOWED_REVIEW_DEPENDENCIES_ARGS),
                "memoria_lifecycle_preview" => Some(ALLOWED_LIFECYCLE_PREVIEW_ARGS),
                "memoria_citation_corrections" => Some(ALLOWED_CITATION_CORRECTIONS_ARGS),
                "memoria_decision_chain" => Some(ALLOWED_DECISION_CHAIN_ARGS),
                "memoria_shared_origins" => Some(ALLOWED_SHARED_ORIGINS_ARGS),
                "memoria_compose_query" => Some(ALLOWED_COMPOSE_QUERY_ARGS),
                "memoria_compose_reconcile" => Some(ALLOWED_COMPOSE_RECONCILE_ARGS),
                "memoria_compose_write" => Some(ALLOWED_COMPOSE_WRITE_ARGS),
                "memoria_compose_rollup" => Some(ALLOWED_COMPOSE_ROLLUP_ARGS),
                "memoria_status" => Some(ALLOWED_STATUS_ARGS),
                "memoria_scan_injection" => Some(ALLOWED_SCAN_INJECTION_ARGS),
                "memoria_remember" => Some(ALLOWED_REMEMBER_ARGS),
                "memoria_revise" => Some(ALLOWED_REVISE_ARGS),
                "memoria_withdraw" => Some(ALLOWED_WITHDRAW_ARGS),
                _ => None,
            };
            if let Some(allowed) = allowed_keys {
                if let Err((code, message, data)) = validate_tool_arguments(name, &args, allowed) {
                    return Some(rpc_err_with_data(id, code, &message, data));
                }
            }
            let result = match name {
                "memoria_recall" => {
                    let timeout_ms = match parse_timeout_ms(name, &args) {
                        Ok(t) => t,
                        Err((c, m, d)) => return Some(rpc_err_with_data(id, c, &m, d)),
                    };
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
                    let rev = args
                        .get("revision")
                        .and_then(|v| v.as_str())
                        .map(str::to_owned);
                    let filter = args.get("filter").filter(|v| !v.is_null()).cloned();
                    let scope_constrained = filter.is_some();
                    if timeout_ms == Some(0) {
                        timeout_partial_response(
                            name,
                            0,
                            0,
                            scope_constrained,
                            rev.as_deref(),
                            None,
                        )
                    } else {
                        let started = Instant::now();
                        let req = RecallRequest {
                            query,
                            revision: rev,
                            limit,
                            filter,
                        };
                        match recall(req) {
                            Ok(v) => finalize_bounded_tool_ok(
                                name,
                                v,
                                timeout_ms,
                                started,
                                scope_constrained,
                                true,
                            ),
                            Err(e) => tool_err_classified("recall_failed", &e),
                        }
                    }
                }
                "memoria_provenance" => {
                    let timeout_ms = match parse_timeout_ms(name, &args) {
                        Ok(t) => t,
                        Err((c, m, d)) => return Some(rpc_err_with_data(id, c, &m, d)),
                    };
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
                    if timeout_ms == Some(0) {
                        timeout_partial_response(name, 0, 0, false, rev, None)
                    } else {
                        let started = Instant::now();
                        match provenance(target, rev) {
                            Ok(v) => finalize_bounded_tool_ok(
                                name, v, timeout_ms, started, false, false,
                            ),
                            Err(e) => tool_err_classified("provenance_failed", &e),
                        }
                    }
                }
                "memoria_evidence_v2" => {
                    let timeout_ms = match parse_timeout_ms(name, &args) {
                        Ok(t) => t,
                        Err((c, m, d)) => return Some(rpc_err_with_data(id, c, &m, d)),
                    };
                    let query = match args.get("query").and_then(|q| q.as_str()) {
                        Some(q) if !q.trim().is_empty() => q.to_owned(),
                        _ => {
                            return Some(rpc_ok(
                                id,
                                tool_err("invalid_arguments", "query must be a non-empty string"),
                            ))
                        }
                    };
                    let rev = args
                        .get("revision")
                        .and_then(|v| v.as_str())
                        .unwrap_or("HEAD")
                        .to_owned();
                    let max_sensitivity = args
                        .get("max_sensitivity")
                        .and_then(|v| v.as_u64())
                        .and_then(|n| u8::try_from(n).ok());
                    let scope_constrained = max_sensitivity.is_some();
                    if let Err(e) =
                        crate::config::ensure_local_or_fail_closed_cloud("mcp.evidence_v2")
                    {
                        tool_err_classified("evidence_v2_failed", &e)
                    } else if timeout_ms == Some(0) {
                        timeout_partial_response(
                            name,
                            0,
                            0,
                            scope_constrained,
                            Some(&rev),
                            None,
                        )
                    } else {
                        let started = Instant::now();
                        let ev_req = EvidenceV2Request {
                            revision: rev,
                            query,
                            now: args
                                .get("now")
                                .and_then(|v| v.as_u64())
                                .unwrap_or_else(current_unix_secs),
                            limit: args
                                .get("limit")
                                .and_then(|v| v.as_u64())
                                .map(|n| n as usize)
                                .unwrap_or(5),
                            stale_after_secs: args
                                .get("stale_after_secs")
                                .and_then(|v| v.as_u64())
                                .unwrap_or(DEFAULT_STALE_AFTER_SECS),
                            max_sensitivity,
                            max_tokens: args
                                .get("max_tokens")
                                .and_then(|v| v.as_u64())
                                .map(|n| n as usize),
                            max_bytes: args
                                .get("max_bytes")
                                .and_then(|v| v.as_u64())
                                .map(|n| n as usize),
                        };
                        match evidence_query_v2(&ev_req) {
                            Ok(v) => finalize_bounded_tool_ok(
                                name,
                                v,
                                timeout_ms,
                                started,
                                scope_constrained,
                                false,
                            ),
                            Err(e) => tool_err_classified("evidence_v2_failed", &e),
                        }
                    }
                }
                "memoria_verify_provenance" => {
                    let timeout_ms = match parse_timeout_ms(name, &args) {
                        Ok(t) => t,
                        Err((c, m, d)) => return Some(rpc_err_with_data(id, c, &m, d)),
                    };
                    if let Err(e) =
                        crate::config::ensure_local_or_fail_closed_cloud("mcp.verify_provenance")
                    {
                        tool_err_classified("verify_provenance_failed", &e)
                    } else if timeout_ms == Some(0) {
                        let rev = args.get("trusted_revision").and_then(|v| v.as_str());
                        timeout_partial_response(name, 0, 0, false, rev, None)
                    } else {
                        let started = Instant::now();
                        let mut vp_args = args.clone();
                        if let Some(obj) = vp_args.as_object_mut() {
                            obj.remove("timeout_ms");
                        }
                        match serde_json::from_value::<VerifyProvenance>(vp_args) {
                            Ok(req) => match verify_provenance(req) {
                                Ok(v) => finalize_bounded_tool_ok(
                                    name, v, timeout_ms, started, false, false,
                                ),
                                Err(e) => tool_err_classified("verify_provenance_failed", &e),
                            },
                            Err(e) => tool_err(
                                "invalid_arguments",
                                &format!("invalid VerifyProvenance: {e}"),
                            ),
                        }
                    }
                }
                "memoria_context_pack" => {
                    let timeout_ms = match parse_timeout_ms(name, &args) {
                        Ok(t) => t,
                        Err((c, m, d)) => return Some(rpc_err_with_data(id, c, &m, d)),
                    };
                    if let Err(e) =
                        crate::config::ensure_local_or_fail_closed_cloud("mcp.context_pack")
                    {
                        tool_err_classified("context_pack_failed", &e)
                    } else {
                        let scope_constrained = args
                            .get("max_sensitivity")
                            .is_some_and(|v| !v.is_null())
                            || args.get("grant").is_some_and(|v| !v.is_null())
                            || args.get("project").is_some_and(|v| !v.is_null())
                            || args.get("role").is_some_and(|v| !v.is_null())
                            || args.get("recipient").is_some_and(|v| !v.is_null())
                            || args.get("recipient_ref").is_some_and(|v| !v.is_null())
                            || args
                                .get("authorized_projects")
                                .is_some_and(|v| !v.is_null());
                        let rev = args.get("revision").and_then(|v| v.as_str());
                        if timeout_ms == Some(0) {
                            timeout_partial_response(name, 0, 0, scope_constrained, rev, None)
                        } else {
                            let started = Instant::now();
                            let mut cp_args = args.clone();
                            if let Some(obj) = cp_args.as_object_mut() {
                                obj.remove("timeout_ms");
                            }
                            match PayloadBoundedContextPackRequest::from_json_value(cp_args) {
                                Ok(parsed) => {
                                    let exec_opts = ContextPackExecutionOptions {
                                        max_payload_bytes: parsed.max_payload_bytes,
                                        extra_envelope_fields: vec![
                                            ("timed_out".into(), json!(false)),
                                            ("partial_failure".into(), json!(false)),
                                        ],
                                        elapsed_ms_override: None,
                                    };
                                    match build_scoped_context_pack_with_options(
                                        &parsed.scoped,
                                        &exec_opts,
                                    ) {
                                        Ok(v) => finalize_bounded_tool_ok(
                                            name,
                                            v,
                                            timeout_ms,
                                            started,
                                            scope_constrained,
                                            false,
                                        ),
                                        Err(e) => tool_err_classified("context_pack_failed", &e),
                                    }
                                }
                                Err(e) => tool_err("invalid_arguments", &e),
                            }
                        }
                    }
                }
                "memoria_status" => {
                    let timeout_ms = match parse_timeout_ms(name, &args) {
                        Ok(t) => t,
                        Err((c, m, d)) => return Some(rpc_err_with_data(id, c, &m, d)),
                    };
                    let rev = args.get("revision").and_then(|v| v.as_str()).unwrap_or("HEAD");
                    if timeout_ms == Some(0) {
                        timeout_partial_response(name, 0, 0, false, Some(rev), None)
                    } else {
                        let started = Instant::now();
                        match status(rev) {
                            Ok(v) => finalize_bounded_tool_ok(
                                name, v, timeout_ms, started, false, false,
                            ),
                            Err(e) => tool_err_classified("status_failed", &e),
                        }
                    }
                }
                "memoria_scan_injection" => {
                    let timeout_ms = match parse_timeout_ms(name, &args) {
                        Ok(t) => t,
                        Err((c, m, d)) => return Some(rpc_err_with_data(id, c, &m, d)),
                    };
                    if let Err(e) = crate::config::ensure_local_or_fail_closed_cloud("mcp.scan_injection") {
                        tool_err_classified("scan_injection_failed", &e)
                    } else if timeout_ms == Some(0) {
                        let rev = args.get("revision").and_then(|v| v.as_str()).unwrap_or("HEAD");
                        timeout_partial_response(name, 0, 0, false, Some(rev), None)
                    } else {
                        let started = Instant::now();
                        let rev = args.get("revision").and_then(|v| v.as_str()).unwrap_or("HEAD");
                        let node_id = args.get("node_id").and_then(|v| v.as_u64()).map(|n| n as u32);
                        match scan_injection(rev, node_id) {
                            Ok(v) => finalize_bounded_tool_ok(
                                name, v, timeout_ms, started, false, false,
                            ),
                            Err(e) => tool_err_classified("scan_injection_failed", &e),
                        }
                    }
                }
                "memoria_continuity" => match serde_json::from_value::<ContinuityRequest>(args) {
                    Ok(req) => match continuity(req) {
                        Ok(v) => tool_ok(v),
                        Err(e) => tool_err_classified("continuity_failed", &e),
                    },
                    Err(e) => {
                        tool_err("invalid_arguments", &format!("invalid ContinuityRequest: {e}"))
                    }
                },
                "memoria_ibc_inbox" => match serde_json::from_value::<IbcInboxRequest>(args) {
                    Ok(req) => match ibc_inbox(req) {
                        Ok(v) => tool_ok(v),
                        Err(e) => tool_err_classified("ibc_inbox_failed", &e),
                    },
                    Err(e) => {
                        tool_err("invalid_arguments", &format!("invalid IbcInboxRequest: {e}"))
                    }
                },
                "memoria_ibc_thread" => match serde_json::from_value::<IbcThreadRequest>(args) {
                    Ok(req) => match ibc_thread(req) {
                        Ok(v) => tool_ok(v),
                        Err(e) => tool_err_classified("ibc_thread_failed", &e),
                    },
                    Err(e) => {
                        tool_err("invalid_arguments", &format!("invalid IbcThreadRequest: {e}"))
                    }
                },
                "memoria_ibc_cursor_get" => {
                    match serde_json::from_value::<IbcCursorGetRequest>(args) {
                        Ok(req) => match ibc_cursor_get(req) {
                            Ok(v) => tool_ok(v),
                            Err(e) => tool_err_classified("ibc_cursor_get_failed", &e),
                        },
                        Err(e) => tool_err(
                            "invalid_arguments",
                            &format!("invalid IbcCursorGetRequest: {e}"),
                        ),
                    }
                }
                "memoria_review_dependencies" => {
                    let timeout_ms = match parse_timeout_ms(name, &args) {
                        Ok(t) => t,
                        Err((c, m, d)) => return Some(rpc_err_with_data(id, c, &m, d)),
                    };
                    if let Err(e) =
                        crate::config::ensure_local_or_fail_closed_cloud("mcp.review_dependencies")
                    {
                        tool_err_classified("review_dependencies_failed", &e)
                    } else if timeout_ms == Some(0) {
                        let rev = args.get("to_rev").and_then(|v| v.as_str());
                        timeout_partial_response(name, 0, 0, false, rev, None)
                    } else {
                        let started = Instant::now();
                        let mut rd_args = args.clone();
                        if let Some(obj) = rd_args.as_object_mut() {
                            obj.remove("timeout_ms");
                        }
                        match serde_json::from_value::<ReviewRequest<ReviewCursor>>(rd_args) {
                            Ok(req) => match review_dependencies_page(&req) {
                                Ok(v) => finalize_bounded_tool_ok(
                                    name, v, timeout_ms, started, false, false,
                                ),
                                Err(e) => tool_err_classified("review_dependencies_failed", &e),
                            },
                            Err(e) => tool_err(
                                "invalid_arguments",
                                &format!("invalid ReviewRequest: {e}"),
                            ),
                        }
                    }
                }
                "memoria_lifecycle_preview" => {
                    let timeout_ms = match parse_timeout_ms(name, &args) {
                        Ok(t) => t,
                        Err((c, m, d)) => return Some(rpc_err_with_data(id, c, &m, d)),
                    };
                    if let Err(e) =
                        crate::config::ensure_local_or_fail_closed_cloud("mcp.lifecycle_preview")
                    {
                        tool_err_classified("lifecycle_preview_failed", &e)
                    } else if timeout_ms == Some(0) {
                        let rev = args.get("revision").and_then(|v| v.as_str());
                        timeout_partial_response(name, 0, 0, false, rev, None)
                    } else {
                        let started = Instant::now();
                        let mut lp_args = args.clone();
                        if let Some(obj) = lp_args.as_object_mut() {
                            obj.remove("timeout_ms");
                        }
                        match serde_json::from_value::<
                            memoria_core::lifecycle_preview::LifecyclePreviewRequest,
                        >(lp_args)
                        {
                            Ok(req) => match memoria_core::lifecycle_preview::preview_lifecycle(&req)
                            {
                                Ok(rep) => match serde_json::to_value(rep) {
                                    Ok(v) => finalize_bounded_tool_ok(
                                        name, v, timeout_ms, started, false, false,
                                    ),
                                    Err(e) => tool_err("encode_failed", &e.to_string()),
                                },
                                Err(e) => tool_err_classified("lifecycle_preview_failed", &e),
                            },
                            Err(e) => tool_err(
                                "invalid_arguments",
                                &format!("invalid LifecyclePreviewRequest: {e}"),
                            ),
                        }
                    }
                }
                "memoria_citation_corrections" => {
                    let timeout_ms = match parse_timeout_ms(name, &args) {
                        Ok(t) => t,
                        Err((c, m, d)) => return Some(rpc_err_with_data(id, c, &m, d)),
                    };
                    if let Err(e) =
                        crate::config::ensure_local_or_fail_closed_cloud("mcp.citation_corrections")
                    {
                        tool_err_classified("citation_corrections_failed", &e)
                    } else if timeout_ms == Some(0) {
                        let rev = args.get("as_of").and_then(|v| v.as_str());
                        timeout_partial_response(name, 0, 0, false, rev, None)
                    } else {
                        let started = Instant::now();
                        let mut cc_args = args.clone();
                        if let Some(obj) = cc_args.as_object_mut() {
                            obj.remove("timeout_ms");
                        }
                        match serde_json::from_value::<
                            memoria_core::corrections::ScopedCorrectionRequest,
                        >(cc_args)
                        {
                            Ok(req) => match memoria_core::corrections::resolve_scoped_citation_corrections(&req)
                            {
                                Ok(batch) => match serde_json::to_value(batch) {
                                    Ok(v) => finalize_bounded_tool_ok(
                                        name, v, timeout_ms, started, false, false,
                                    ),
                                    Err(e) => tool_err("encode_failed", &e.to_string()),
                                },
                                Err(e) => tool_err_classified("citation_corrections_failed", &e),
                            },
                            Err(e) => tool_err(
                                "invalid_arguments",
                                &format!("invalid ScopedCorrectionRequest: {e}"),
                            ),
                        }
                    }
                }
                "memoria_decision_chain" => {
                    let timeout_ms = match parse_timeout_ms(name, &args) {
                        Ok(t) => t,
                        Err((c, m, d)) => return Some(rpc_err_with_data(id, c, &m, d)),
                    };
                    if let Err(e) =
                        crate::config::ensure_local_or_fail_closed_cloud("mcp.decision_chain")
                    {
                        tool_err_classified("decision_chain_failed", &e)
                    } else if timeout_ms == Some(0) {
                        let rev = args.get("revision").and_then(|v| v.as_str());
                        timeout_partial_response(name, 0, 0, false, rev, None)
                    } else {
                        let started = Instant::now();
                        let mut dc_args = args.clone();
                        if let Some(obj) = dc_args.as_object_mut() {
                            obj.remove("timeout_ms");
                        }
                        match serde_json::from_value::<crate::ops::DecisionChainInput>(dc_args) {
                            Ok(req) => match crate::ops::decision_chain(req) {
                                Ok(v) => finalize_bounded_tool_ok(
                                    name, v, timeout_ms, started, false, false,
                                ),
                                Err(e) => tool_err_classified("decision_chain_failed", &e),
                            },
                            Err(e) => tool_err(
                                "invalid_arguments",
                                &format!("invalid DecisionChainRequest: {e}"),
                            ),
                        }
                    }
                }
                "memoria_shared_origins" => {
                    let timeout_ms = match parse_timeout_ms(name, &args) {
                        Ok(t) => t,
                        Err((c, m, d)) => return Some(rpc_err_with_data(id, c, &m, d)),
                    };
                    if let Err(e) =
                        crate::config::ensure_local_or_fail_closed_cloud("mcp.shared_origins")
                    {
                        tool_err_classified("shared_origins_failed", &e)
                    } else if timeout_ms == Some(0) {
                        let rev = args.get("revision").and_then(|v| v.as_str());
                        timeout_partial_response(name, 0, 0, false, rev, None)
                    } else {
                        let started = Instant::now();
                        let mut so_args = args.clone();
                        if let Some(obj) = so_args.as_object_mut() {
                            obj.remove("timeout_ms");
                        }
                        match serde_json::from_value::<
                            memoria_core::shared_origins::SharedOriginRequest,
                        >(so_args)
                        {
                            Ok(req) => match memoria_core::shared_origins::analyze_shared_origins(&req)
                            {
                                Ok(rep) => match serde_json::to_value(rep) {
                                    Ok(v) => finalize_bounded_tool_ok(
                                        name, v, timeout_ms, started, false, false,
                                    ),
                                    Err(e) => tool_err("encode_failed", &e.to_string()),
                                },
                                Err(e) => tool_err_classified("shared_origins_failed", &e),
                            },
                            Err(e) => tool_err(
                                "invalid_arguments",
                                &format!("invalid SharedOriginRequest: {e}"),
                            ),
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
                "memoria_ibc_send" => {
                    if !cfg.allow_writes {
                        tool_err(
                            "read_only_session_denied",
                            "memoria_ibc_send requires starting `memoria mcp serve --allow-writes`",
                        )
                    } else {
                        match serde_json::from_value::<IbcSendRequest>(args) {
                            Ok(req) => match ibc_send_with_client_context(req, true) {
                                Ok(v) => tool_ok(v),
                                Err(e) => tool_err_classified("ibc_send_failed", &e),
                            },
                            Err(e) => {
                                tool_err("invalid_arguments", &format!("invalid IbcSendRequest: {e}"))
                            }
                        }
                    }
                }
                "memoria_ibc_reply" => {
                    if !cfg.allow_writes {
                        tool_err(
                            "read_only_session_denied",
                            "memoria_ibc_reply requires starting `memoria mcp serve --allow-writes`",
                        )
                    } else {
                        match serde_json::from_value::<IbcReplyRequest>(args) {
                            Ok(req) => match ibc_reply_with_client_context(req, true) {
                                Ok(v) => tool_ok(v),
                                Err(e) => tool_err_classified("ibc_reply_failed", &e),
                            },
                            Err(e) => tool_err(
                                "invalid_arguments",
                                &format!("invalid IbcReplyRequest: {e}"),
                            ),
                        }
                    }
                }
                "memoria_ibc_ack" => {
                    if !cfg.allow_writes {
                        tool_err(
                            "read_only_session_denied",
                            "memoria_ibc_ack requires starting `memoria mcp serve --allow-writes`",
                        )
                    } else {
                        match serde_json::from_value::<IbcAckRequest>(args) {
                            Ok(req) => match ibc_ack_with_client_context(req, true) {
                                Ok(v) => tool_ok(v),
                                Err(e) => tool_err_classified("ibc_ack_failed", &e),
                            },
                            Err(e) => {
                                tool_err("invalid_arguments", &format!("invalid IbcAckRequest: {e}"))
                            }
                        }
                    }
                }
                "memoria_ibc_cursor_set" => {
                    if !cfg.allow_writes {
                        tool_err(
                            "read_only_session_denied",
                            "memoria_ibc_cursor_set requires starting `memoria mcp serve --allow-writes`",
                        )
                    } else {
                        match serde_json::from_value::<IbcCursorSetRequest>(args) {
                            Ok(req) => match ibc_cursor_set(req) {
                                Ok(v) => tool_ok(v),
                                Err(e) => tool_err_classified("ibc_cursor_set_failed", &e),
                            },
                            Err(e) => tool_err(
                                "invalid_arguments",
                                &format!("invalid IbcCursorSetRequest: {e}"),
                            ),
                        }
                    }
                }
                "memoria_compose_query" => {
                    let timeout_ms = match parse_timeout_ms(name, &args) {
                        Ok(t) => t,
                        Err((c, m, d)) => return Some(rpc_err_with_data(id, c, &m, d)),
                    };
                    if timeout_ms == Some(0) {
                        timeout_partial_response(name, 0, 0, false, None, None)
                    } else {
                        let started = Instant::now();
                        let mut q_args = args.clone();
                        if let Some(obj) = q_args.as_object_mut() {
                            obj.remove("timeout_ms");
                        }
                        #[derive(serde::Deserialize)]
                        #[serde(deny_unknown_fields)]
                        struct McpComposeQuery {
                            target: memoria_core::composition::StoreTargetSpec,
                            #[serde(flatten)]
                            request: memoria_core::composition::ComposeQueryRequest,
                        }
                        match serde_json::from_value::<McpComposeQuery>(q_args) {
                            Ok(req) => match std::env::current_dir()
                                .map_err(|e| e.to_string())
                                .and_then(|cwd| req.target.open_in(&cwd))
                                .and_then(|store| {
                                    memoria_core::composition::query_with_session_floor(
                                        &store,
                                        &req.request,
                                    )
                                }) {
                                Ok(rep) => match serde_json::to_value(rep) {
                                    Ok(v) => finalize_bounded_tool_ok(
                                        name, v, timeout_ms, started, false, false,
                                    ),
                                    Err(e) => tool_err("encode_failed", &e.to_string()),
                                },
                                Err(e) => tool_err_classified("compose_query_failed", &e),
                            },
                            Err(e) => tool_err(
                                "invalid_arguments",
                                &format!("invalid ComposeQueryRequest: {e}"),
                            ),
                        }
                    }
                }
                "memoria_compose_reconcile" => {
                    let timeout_ms = match parse_timeout_ms(name, &args) {
                        Ok(t) => t,
                        Err((c, m, d)) => return Some(rpc_err_with_data(id, c, &m, d)),
                    };
                    if timeout_ms == Some(0) {
                        timeout_partial_response(name, 0, 0, false, None, None)
                    } else {
                        let started = Instant::now();
                        let mut r_args = args.clone();
                        if let Some(obj) = r_args.as_object_mut() {
                            obj.remove("timeout_ms");
                        }
                        #[derive(serde::Deserialize)]
                        #[serde(deny_unknown_fields)]
                        struct McpComposeReconcile {
                            target: memoria_core::composition::StoreTargetSpec,
                            op_id: String,
                            #[serde(default)]
                            expected_body_sha256: Option<String>,
                        }
                        match serde_json::from_value::<McpComposeReconcile>(r_args) {
                            Ok(req) => match std::env::current_dir()
                                .map_err(|e| e.to_string())
                                .and_then(|cwd| req.target.open_in(&cwd))
                                .and_then(|store| {
                                    memoria_core::composition::reconcile_operation(
                                        &store,
                                        &req.op_id,
                                        req.expected_body_sha256.as_deref(),
                                    )
                                }) {
                                Ok(rep) => match serde_json::to_value(rep) {
                                    Ok(v) => finalize_bounded_tool_ok(
                                        name, v, timeout_ms, started, false, false,
                                    ),
                                    Err(e) => tool_err("encode_failed", &e.to_string()),
                                },
                                Err(e) => tool_err_classified("compose_reconcile_failed", &e),
                            },
                            Err(e) => tool_err(
                                "invalid_arguments",
                                &format!("invalid ComposeReconcileRequest: {e}"),
                            ),
                        }
                    }
                }
                "memoria_compose_write" => {
                    if !cfg.allow_writes {
                        tool_err(
                            "read_only_session_denied",
                            "memoria_compose_write requires starting `memoria mcp serve --allow-writes`",
                        )
                    } else {
                        #[derive(serde::Deserialize)]
                        #[serde(deny_unknown_fields)]
                        struct McpComposeWrite {
                            target: memoria_core::composition::StoreTargetSpec,
                            #[serde(flatten)]
                            request: memoria_core::composition::ComposeWriteRequest,
                        }
                        match serde_json::from_value::<McpComposeWrite>(args) {
                            Ok(req) => match std::env::current_dir()
                                .map_err(|e| e.to_string())
                                .and_then(|cwd| req.target.open_in(&cwd))
                                .and_then(|store| {
                                    memoria_core::composition::write_contribution_to_lane(
                                        &store,
                                        &req.request,
                                    )
                                }) {
                                Ok(rep) => match serde_json::to_value(rep) {
                                    Ok(v) => tool_ok(v),
                                    Err(e) => tool_err("encode_failed", &e.to_string()),
                                },
                                Err(e) => tool_err_classified("compose_write_failed", &e),
                            },
                            Err(e) => tool_err(
                                "invalid_arguments",
                                &format!("invalid ComposeWriteRequest: {e}"),
                            ),
                        }
                    }
                }
                "memoria_compose_rollup" => {
                    if !cfg.allow_writes {
                        tool_err(
                            "read_only_session_denied",
                            "memoria_compose_rollup requires starting `memoria mcp serve --allow-writes`",
                        )
                    } else {
                        #[derive(serde::Deserialize)]
                        #[serde(deny_unknown_fields)]
                        struct McpComposeRollup {
                            target: memoria_core::composition::StoreTargetSpec,
                            #[serde(flatten)]
                            request: memoria_core::composition::ComposeRollupRequest,
                        }
                        match serde_json::from_value::<McpComposeRollup>(args) {
                            Ok(req) => match std::env::current_dir()
                                .map_err(|e| e.to_string())
                                .and_then(|cwd| req.target.open_in(&cwd))
                                .and_then(|store| {
                                    memoria_core::composition::rollup_writers_to_accepted(
                                        &store,
                                        &req.request,
                                    )
                                }) {
                                Ok(rep) => match serde_json::to_value(rep) {
                                    Ok(v) => tool_ok(v),
                                    Err(e) => tool_err("encode_failed", &e.to_string()),
                                },
                                Err(e) => tool_err_classified("compose_rollup_failed", &e),
                            },
                            Err(e) => tool_err(
                                "invalid_arguments",
                                &format!("invalid ComposeRollupRequest: {e}"),
                            ),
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
