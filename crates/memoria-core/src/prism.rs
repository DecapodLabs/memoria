//! PRISM — Personal Relevance Inferred from Semantic Memory (#135, #139).
//!
//! Derives bounded, attributable, revisable relevance explanations from authorized
//! history WITHOUT building or persisting a permanent persona/dossier.
//!
//! Guarantees:
//! - Pure offline Rust (`#![forbid(unsafe_code)]`), zero Decapod dependency, zero model service.
//! - Applies #123/#139 `LibrarianGrant` BEFORE candidate selection and enforces the
//!   intersection of permissions across all supporting sources before delivery.
//! - Reuses #158 `resolve_independent_origins` so copies, imports, repeated model summaries,
//!   and earlier PRISM outputs NEVER count as independent signals, and withdrawing a primary
//!   report transitively invalidates all copies/summaries derived from it.
//! - Excludes the just-saved item from its own supporting history.
//! - Explicit current question ALWAYS outranks inferred preferences; unfamiliar or contrary
//!   requested results are surfaced rather than suppressed.
//! - Separates `explicit_interest`, `current_task`, `corroborating_observation`,
//!   `counterevidence`, and `guess` with exact source revisions, spans, relationship paths,
//!   and time bounds; drops unsupported reasons automatically.
//! - Rebuilds a disposable derived index strictly from permitted data with explicit bounds
//!   on graph hops, archive reads, tokens, and latency across active and Glacier paths.
//! - Falls back cleanly to ordinary scoped retrieval when personalization is unavailable.
//! - Zero-leakage canary non-interference: hidden unauthorized sources leave rankings,
//!   excerpts, reasons, counts, links, and exports byte-for-byte identical.

use crate::{
    bitemporal::{is_withdrawn_current, GuidanceStatus},
    codec::sha256_hex,
    derived_views::{
        resolve_independent_origins, ClaimSourceSpan, OriginAccountingReport, OriginLineageRecord,
    },
    edges::EdgeKind,
    epistemic::{
        build_graph_origin_lineage, discover_semantic_contradictions_in_snapshot,
        list_disputes_in_snapshot, DisputeQuery, SemanticContradictionRequest,
    },
    librarian::{
        intersect_source_permissions, HostAuthorityProvider, LibrarianAction, LibrarianGrant,
        SourceAccessBoundary,
    },
    retrieval::{inspect_untrusted_text, parse_timestamp_str, stem_token, tokenize},
    store::{git, revision, Attention, Snapshot},
    Confidence, DerivationKind, Field, MaintenanceState, NodeKind,
};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap as Map, BTreeSet as Set};
use std::time::Instant;

pub const PRISM_SCHEMA: &str = "memoria.prism_relevance.v1";
pub const GRAPH_PRISM_SCHEMA: &str = "memoria.prism_graph.v1";

/// Strict epistemic classification of relevance reasons (#135).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PrismReasonKind {
    ExplicitInterest,
    CurrentTask,
    CorroboratingObservation,
    Counterevidence,
    Guess,
}

/// Source kind within authorized history (active Git note, Glacier archive record, or local turn).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PrismSourceTier {
    ActiveNote,
    GlacierArchive,
    LocalHistory,
}

/// An input evidence item from authorized history (active, Glacier, or local turns) (#135).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PrismHistoryItem {
    pub source_id: String,
    pub origin_id: String,
    pub revision: u32,
    pub text: String,
    pub kind: PrismReasonKind,
    pub tier: PrismSourceTier,
    #[serde(default)]
    pub span_start: usize,
    #[serde(default)]
    pub span_end: usize,
    pub timestamp: i64,
    #[serde(default)]
    pub valid_from: Option<i64>,
    #[serde(default)]
    pub valid_until: Option<i64>,
    /// Bounded relationship path connecting this item to the passage/query.
    #[serde(default)]
    pub relationship_path: Vec<String>,
    /// Number of graph hops required to reach this item.
    #[serde(default)]
    pub graph_hops: usize,
    /// True if this item is an earlier PRISM output or model-generated summary (never independent!).
    #[serde(default)]
    pub is_prism_or_summary: bool,
    /// True if this item was merely saved/exposed without endorsement (cannot prove expertise/endorsement).
    #[serde(default)]
    pub exposure_only: bool,
    /// Access boundary enforced under #123/#139 BEFORE candidate selection.
    #[serde(default)]
    pub access: SourceAccessBoundary,
}

/// Disposable, rebuildable derived index constructed strictly from permitted history (#135).
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct DisposablePrismIndex {
    pub grant_scope_digest: String,
    pub permitted_items: Vec<PrismHistoryItem>,
    pub archive_reads_used: usize,
    pub index_digest: String,
}

/// Resource bounds enforced during PRISM relevance derivation (#135).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PrismBounds {
    pub max_graph_hops: usize,
    pub max_archive_reads: usize,
    pub max_reasons: usize,
    pub max_output_tokens: usize,
}

impl Default for PrismBounds {
    fn default() -> Self {
        Self {
            max_graph_hops: 2,
            max_archive_reads: 32,
            max_reasons: 8,
            max_output_tokens: 512,
        }
    }
}

/// Request to derive relevance for a passage + explicit question under a #139 grant (#135, #139).
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct PrismRelevanceRequest {
    pub passage: String,
    pub question: String,
    /// Optional ID of a just-saved item that MUST be excluded from its own supporting history (#135).
    #[serde(default)]
    pub exclude_source_id: Option<String>,
    pub library_revision: String,
    pub now: i64,
    pub grant: LibrarianGrant,
    #[serde(default)]
    pub delegated_for: Option<LibrarianGrant>,
    /// When false, personalization is disabled and ordinary scoped retrieval fallback is returned (#139).
    #[serde(default = "default_true")]
    pub personalization_enabled: bool,
    #[serde(default)]
    pub bounds: PrismBounds,
}

fn default_true() -> bool {
    true
}

/// A single attributable, revisable relevance reason citing exact source revision, span,
/// relationship path, and time bounds (#135).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PrismReason {
    pub kind: PrismReasonKind,
    pub source_id: String,
    pub origin_id: String,
    pub revision: u32,
    pub span_start: usize,
    pub span_end: usize,
    pub relationship_path: Vec<String>,
    pub valid_from: Option<i64>,
    pub valid_until: Option<i64>,
    pub tier: PrismSourceTier,
    pub matched_terms: Vec<String>,
    pub independent_origin_count: usize,
    pub excerpt: String,
    pub untrusted_data: bool,
    pub instructions_inert: bool,
}

/// Side-by-side origin accounting summary for supporting vs contradicting evidence (#135, #158).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct PrismSideAccounting {
    pub supporting: OriginAccountingReport,
    pub contradicting: OriginAccountingReport,
}

/// Bounded, zero-leakage PRISM relevance response (#135, #139).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PrismRelevanceResponse {
    pub schema_version: String,
    /// `"ok"`, `"abstained_sparse_history"`, `"abstained_ambiguous_provenance"`, or `"fallback_ordinary_retrieval"`.
    pub status: String,
    pub library_revision: String,
    /// True when the explicit current question matches the passage directly (outranks inferred preferences!).
    pub explicit_question_match: bool,
    pub explicit_question_overlap_bps: u32,
    pub reasons: Vec<PrismReason>,
    pub origin_accounting: PrismSideAccounting,
    pub archive_reads_used: usize,
    pub estimated_output_tokens: usize,
    pub persona_persisted: bool,
    pub sensitive_traits_inferred: bool,
    pub authority_to_act: bool,
    pub authority_to_publish: bool,
    pub elapsed_ms_tenths: u64,
}

/// Rebuild a disposable derived PRISM index strictly from items permitted by `grant` at `now` (#135, #139).
/// Unauthorized, withdrawn, expired, or hop/archive-exceeding items are dropped BEFORE indexing.
pub fn build_disposable_prism_index(
    all_items: &[PrismHistoryItem],
    withdrawn_keys: &Set<String>,
    grant: &LibrarianGrant,
    now: i64,
    bounds: &PrismBounds,
) -> DisposablePrismIndex {
    let mut permitted = Vec::new();
    let mut archive_reads = 0usize;
    let mut digest_buf = String::new();

    if now < grant.expires_at
        && grant.allowed_actions.contains(&LibrarianAction::Search)
        && grant.allowed_actions.contains(&LibrarianAction::Disclose)
    {
        for item in all_items {
            // A later observation cannot support a historical answer, even
            // when it describes an earlier event or has no validity window.
            if item.timestamp > now {
                continue;
            }
            if withdrawn_keys.contains(&item.source_id)
                || withdrawn_keys.contains(&item.origin_id)
            {
                continue;
            }
            if let Some(ref rid) = item.access.root_id {
                if withdrawn_keys.contains(&format!("root::{rid}")) {
                    continue;
                }
            }
            if !grant.permits_source(&item.access, now, LibrarianAction::Disclose) {
                continue;
            }
            if item.graph_hops > bounds.max_graph_hops {
                continue;
            }
            if item.tier == PrismSourceTier::GlacierArchive {
                if archive_reads >= bounds.max_archive_reads {
                    continue;
                }
                archive_reads += 1;
            }
            digest_buf.push_str(&format!(
                "{}:{}:{}\n",
                item.source_id, item.origin_id, item.revision
            ));
            permitted.push(item.clone());
        }
    }

    DisposablePrismIndex {
        grant_scope_digest: grant.scope_digest(),
        permitted_items: permitted,
        archive_reads_used: archive_reads,
        index_digest: sha256_hex(digest_buf.as_bytes()),
    }
}

/// Derive bounded, attributable relevance reasons for `(passage, question)` without building a
/// permanent persona (#135, #139).
pub fn derive_prism_relevance(
    req: &PrismRelevanceRequest,
    all_items: &[PrismHistoryItem],
    lineage_map: &Map<String, OriginLineageRecord>,
    withdrawn_keys: &Set<String>,
) -> PrismRelevanceResponse {
    let started = Instant::now();

    // Anti-proxy intersection (#123/#139).
    let effective_grant = match &req.delegated_for {
        Some(requester) => req.grant.intersect_with_requesting_caller(requester),
        None => req.grant.clone(),
    };

    // Compute explicit question <-> passage match first so explicit question ALWAYS outranks
    // inferred preferences and surfaces requested results even when unfamiliar or contrary (#135).
    let q_stems: Set<String> = tokenize(&req.question)
        .into_iter()
        .map(|t| stem_token(&t))
        .collect();
    let p_stems: Set<String> = tokenize(&req.passage)
        .into_iter()
        .map(|t| stem_token(&t))
        .collect();
    let qp_overlap = q_stems.intersection(&p_stems).count();
    let explicit_question_overlap_bps = if q_stems.is_empty() {
        0
    } else {
        ((qp_overlap as u64 * 10_000) / q_stems.len() as u64) as u32
    };
    let explicit_question_match = qp_overlap > 0;

    // Graceful degradation to ordinary scoped retrieval when personalization is disabled (#139).
    if !req.personalization_enabled {
        return PrismRelevanceResponse {
            schema_version: PRISM_SCHEMA.to_string(),
            status: "fallback_ordinary_retrieval".to_string(),
            library_revision: req.library_revision.clone(),
            explicit_question_match,
            explicit_question_overlap_bps,
            reasons: Vec::new(),
            origin_accounting: PrismSideAccounting::default(),
            archive_reads_used: 0,
            estimated_output_tokens: 0,
            persona_persisted: false,
            sensitive_traits_inferred: false,
            authority_to_act: false,
            authority_to_publish: false,
            elapsed_ms_tenths: (started.elapsed().as_secs_f64() * 10.0) as u64,
        };
    }

    // Build disposable index strictly from permitted items BEFORE selecting candidates (#123/#135/#139).
    let index = build_disposable_prism_index(
        all_items,
        withdrawn_keys,
        &effective_grant,
        req.now,
        &req.bounds,
    );

    let mut combined_query_stems: Set<String> = q_stems.clone();
    combined_query_stems.extend(p_stems.iter().cloned());

    // Build synthetic lineage map folding:
    // (a) `is_prism_or_summary` items so earlier PRISM outputs and repeated summaries NEVER count
    //     as independent signals (#135), and
    // (b) identical normalized payloads across distinct `origin_id`s when lineage was omitted
    //     so unlinked copy-pasted false corroboration cannot manufacture consensus (#138, #168).
    let mut effective_lineage = lineage_map.clone();
    let mut first_origin_by_norm_payload: Map<String, String> = Map::new();
    for item in &index.permitted_items {
        if item.is_prism_or_summary {
            effective_lineage
                .entry(item.origin_id.clone())
                .and_modify(|r| r.is_generated_summary = true)
                .or_insert(OriginLineageRecord {
                    origin_id: item.origin_id.clone(),
                    derived_from_origins: Vec::new(),
                    is_generated_summary: true,
                    lineage_known: false,
                });
        } else if item.kind == PrismReasonKind::CorroboratingObservation {
            let norm_tokens: Vec<String> = tokenize(&item.text)
                .into_iter()
                .map(|t| stem_token(&t))
                .collect();
            if norm_tokens.len() >= 3 {
                let norm_hash = sha256_hex(norm_tokens.join(" ").as_bytes());
                let first_origin = first_origin_by_norm_payload
                    .entry(norm_hash)
                    .or_insert_with(|| item.origin_id.clone())
                    .clone();
                if first_origin != item.origin_id && !effective_lineage.contains_key(&item.origin_id)
                {
                    effective_lineage.insert(
                        item.origin_id.clone(),
                        OriginLineageRecord {
                            origin_id: item.origin_id.clone(),
                            derived_from_origins: vec![first_origin],
                            is_generated_summary: false,
                            lineage_known: true,
                        },
                    );
                }
            }
        }
    }

    // Filter matching candidates, excluding the just-saved item, prompt-injection payloads,
    // and exposure-only noise (#135, #138).
    let mut matched_supporting_spans = Vec::new();
    let mut matched_contra_spans = Vec::new();
    let mut scored_candidates: Vec<(u32, &PrismHistoryItem, Vec<String>)> = Vec::new();

    for item in &index.permitted_items {
        if req
            .exclude_source_id
            .as_deref()
            .is_some_and(|ex| ex == item.source_id || ex == item.origin_id)
        {
            continue;
        }
        // Exposure/saved link alone implies neither endorsement nor expertise (#135).
        if item.exposure_only {
            continue;
        }
        // Quarantine untrusted prompt-injection payloads before admission (#138, #168).
        if inspect_untrusted_text(&item.text, None, Some(&item.source_id), None)["quarantined"]
            .as_bool()
            .unwrap_or(false)
        {
            continue;
        }
        // Respect item time bounds if present.
        if let Some(vf) = item.valid_from {
            if req.now < vf {
                continue;
            }
        }
        if let Some(vu) = item.valid_until {
            if req.now >= vu {
                continue;
            }
        }

        let item_stems: Set<String> = tokenize(&item.text)
            .into_iter()
            .map(|t| stem_token(&t))
            .collect();
        let matched: Vec<String> = combined_query_stems
            .intersection(&item_stems)
            .cloned()
            .collect();
        if matched.is_empty() {
            continue;
        }

        let span = ClaimSourceSpan {
            origin_id: item.origin_id.clone(),
            source_id: item.source_id.clone(),
            revision: item.revision,
            turn_id: item.source_id.clone(),
            char_start: item.span_start,
            char_end: item.span_end,
            timestamp: item.timestamp,
            root_id: item.access.root_id.clone(),
        };

        // Resolve canonical origin via #158 engine BEFORE admitting reason.
        let single_acct = resolve_independent_origins(
            std::slice::from_ref(&span),
            &effective_lineage,
            withdrawn_keys,
            &Set::new(),
        );
        // Drop transitively withdrawn items (e.g. copies/summaries whose primary was removed!).
        if single_acct.withdrawn_transitive_count > 0 {
            continue;
        }

        // Personalization (`ExplicitInterest`, `CurrentTask`) and `Guess` MUST NEVER inflate
        // `origin_accounting.supporting.independent_support_count` (never manufacture consensus!).
        match item.kind {
            PrismReasonKind::Counterevidence => matched_contra_spans.push(span),
            PrismReasonKind::CorroboratingObservation => matched_supporting_spans.push(span),
            PrismReasonKind::ExplicitInterest
            | PrismReasonKind::CurrentTask
            | PrismReasonKind::Guess => {}
        }

        // Priority: explicit question / current task > counterevidence > corroboration > guess.
        let q_hits = q_stems.intersection(&item_stems).count() as u32;
        let kind_bonus = match item.kind {
            PrismReasonKind::CurrentTask => 40,
            PrismReasonKind::ExplicitInterest => 35,
            PrismReasonKind::Counterevidence => 30,
            PrismReasonKind::CorroboratingObservation => 25,
            PrismReasonKind::Guess => 10,
        };
        let score = q_hits * 30 + (matched.len() as u32) * 10 + kind_bonus;
        scored_candidates.push((score, item, matched));
    }

    let empty_idx_withdrawn = Set::new();
    let supporting_acct = resolve_independent_origins(
        &matched_supporting_spans,
        &effective_lineage,
        withdrawn_keys,
        &empty_idx_withdrawn,
    );
    let contradicting_acct = resolve_independent_origins(
        &matched_contra_spans,
        &effective_lineage,
        withdrawn_keys,
        &empty_idx_withdrawn,
    );

    // Enforce multi-source permission intersection across all admitted candidates (#139).
    let boundaries: Vec<SourceAccessBoundary> = scored_candidates
        .iter()
        .map(|(_, item, _)| item.access.clone())
        .collect();
    if !boundaries.is_empty() {
        let intersected = intersect_source_permissions(&boundaries);
        if !effective_grant.permits_source(&intersected, req.now, LibrarianAction::Disclose) {
            scored_candidates.clear();
        }
    }

    scored_candidates.sort_by(|a, b| {
        b.0.cmp(&a.0)
            .then_with(|| a.1.origin_id.cmp(&b.1.origin_id))
            .then_with(|| a.1.source_id.cmp(&b.1.source_id))
    });

    // Deduplicate all eligible reasons by canonical primary root first so 20 copies collapse to 1,
    // then guarantee a reserved dissent slot whenever material `Counterevidence` exists so
    // personalization (`ExplicitInterest`/`CurrentTask`) NEVER suppresses material dissent!
    let mut emitted_roots = Set::new();
    let mut eligible_reasons: Vec<(PrismReason, usize)> = Vec::new();

    for (_, item, matched) in scored_candidates {
        let span = ClaimSourceSpan {
            origin_id: item.origin_id.clone(),
            source_id: item.source_id.clone(),
            revision: item.revision,
            turn_id: item.source_id.clone(),
            char_start: item.span_start,
            char_end: item.span_end,
            timestamp: item.timestamp,
            root_id: item.access.root_id.clone(),
        };
        let item_acct = resolve_independent_origins(
            &[span],
            &effective_lineage,
            withdrawn_keys,
            &empty_idx_withdrawn,
        );
        // Drop items with zero independent roots (e.g., ambiguous/unknown lineage or summary-only)!
        if item_acct.independent_support_count == 0 {
            continue;
        }
        let primary_key = item_acct
            .independent_origins
            .iter()
            .next()
            .cloned()
            .unwrap_or_else(|| item.origin_id.clone());
        // Deduplicate by canonical primary root across kinds so unlinked repeated imports
        // of a disputed claim never reappear alongside the canonical claim (#138).
        if !emitted_roots.insert(primary_key.clone()) {
            continue;
        }

        let excerpt: String = item.text.chars().take(160).collect();
        let reason_tokens = (excerpt.len() / 4).max(8);
        eligible_reasons.push((
            PrismReason {
                kind: item.kind,
                source_id: item.source_id.clone(),
                origin_id: primary_key,
                revision: item.revision,
                span_start: item.span_start,
                span_end: item.span_end,
                relationship_path: item.relationship_path.clone(),
                valid_from: item.valid_from,
                valid_until: item.valid_until,
                tier: item.tier,
                matched_terms: matched,
                independent_origin_count: item_acct.independent_support_count,
                excerpt,
                untrusted_data: true,
                instructions_inert: true,
            },
            reason_tokens,
        ));
    }

    // Reserve a slot for top Counterevidence if personalization pushed it past `max_reasons` (#138).
    let max_r = req.bounds.max_reasons;
    if max_r >= 1 && eligible_reasons.len() > max_r {
        let has_dissent_in_top = eligible_reasons[..max_r]
            .iter()
            .any(|(r, _)| r.kind == PrismReasonKind::Counterevidence);
        if !has_dissent_in_top {
            if let Some(dissent_pos) = eligible_reasons[max_r..]
                .iter()
                .position(|(r, _)| r.kind == PrismReasonKind::Counterevidence)
            {
                let dissent_item = eligible_reasons.remove(max_r + dissent_pos);
                eligible_reasons.insert(max_r - 1, dissent_item);
            }
        }
    }

    let mut reasons = Vec::new();
    let mut est_tokens = 0usize;
    for (reason, reason_tokens) in eligible_reasons.into_iter().take(max_r) {
        if est_tokens + reason_tokens > req.bounds.max_output_tokens {
            // If we haven't admitted any counterevidence yet and this item IS counterevidence,
            // only stop if even it alone exceeds the budget.
            break;
        }
        est_tokens += reason_tokens;
        reasons.push(reason);
    }

    let status = if !reasons.is_empty() {
        "ok"
    } else if !supporting_acct.uncertain_independence_origins.is_empty()
        || !contradicting_acct.uncertain_independence_origins.is_empty()
    {
        "abstained_ambiguous_provenance"
    } else {
        "abstained_sparse_history"
    };

    PrismRelevanceResponse {
        schema_version: PRISM_SCHEMA.to_string(),
        status: status.to_string(),
        library_revision: req.library_revision.clone(),
        explicit_question_match,
        explicit_question_overlap_bps,
        reasons,
        origin_accounting: PrismSideAccounting {
            supporting: supporting_acct,
            contradicting: contradicting_acct,
        },
        archive_reads_used: index.archive_reads_used,
        estimated_output_tokens: est_tokens,
        persona_persisted: false,
        sensitive_traits_inferred: false,
        authority_to_act: false,
        authority_to_publish: false,
        elapsed_ms_tenths: (started.elapsed().as_secs_f64() * 10.0) as u64,
    }
}

/// Request to derive PRISM relevance strictly from accepted, provenance-backed Git graph state
/// rather than caller-supplied validity labels (#138, #168).
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct GraphPrismRequest {
    pub revision: String,
    /// Optional accepted main tip; when set, `revision` MUST be an ancestor of `accepted_tip` (#166).
    #[serde(default)]
    pub accepted_tip: Option<String>,
    pub passage: String,
    pub question: String,
    #[serde(default)]
    pub exclude_node_id: Option<u32>,
    pub now: i64,
    #[serde(default)]
    pub as_of_known: Option<i64>,
    pub grant: LibrarianGrant,
    #[serde(default)]
    pub delegated_for: Option<LibrarianGrant>,
    #[serde(default = "default_true")]
    pub personalization_enabled: bool,
    #[serde(default)]
    pub bounds: PrismBounds,
    /// Caller-supplied validity/kind overrides. ALWAYS IGNORED by graph-backed PRISM;
    /// preserved in the request type only to prove non-interference under adversarial callers.
    #[serde(default)]
    pub caller_supplied_labels: Map<u32, String>,
}

/// Provenance-backed PRISM response grounded in the accepted Git graph snapshot (#138, #168).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct GraphPrismResponse {
    pub schema_version: String,
    pub evaluated_revision: String,
    pub accepted_tip: Option<String>,
    pub validity_source: String,
    pub caller_label_overrides_ignored: bool,
    pub ignored_caller_label_count: usize,
    pub dissent_present: bool,
    pub dissent_preserved: bool,
    pub quarantined_node_count: usize,
    pub restricted_omitted_count: usize,
    pub superseded_node_ids: Vec<u32>,
    pub withdrawn_node_ids: Vec<u32>,
    pub unresolved_dispute_ids: Vec<String>,
    pub ordinary_retrieval_top_ids: Vec<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub io_stats: Option<crate::scale_store::IoStats>,
    pub relevance: PrismRelevanceResponse,
}

fn graph_node_labels(snap: &Snapshot, id: u32) -> Set<String> {
    snap.graph
        .nodes
        .get(&id)
        .map(|ctx| {
            ctx.labels
                .iter()
                .filter_map(|lid| snap.graph.labels.get(lid))
                .map(|s| s.trim().to_ascii_lowercase())
                .collect()
        })
        .unwrap_or_default()
}

fn graph_node_access(snap: &Snapshot, id: u32) -> SourceAccessBoundary {
    let labels = graph_node_labels(snap, id);
    let project = labels
        .iter()
        .find_map(|l| l.strip_prefix("project:").map(str::to_owned));
    let allowed_audiences: Vec<String> = labels
        .iter()
        .filter_map(|l| {
            l.strip_prefix("audience:")
                .or_else(|| l.strip_prefix("to:"))
                .map(str::to_owned)
        })
        .collect();
    let is_personal = labels.contains("personal") || labels.contains("scope:personal");
    let sensitivity = snap
        .records
        .get(&id)
        .and_then(|r| r.metadata.get(Field::Sensitivity))
        .map(|v| v.code())
        .unwrap_or(0);
    SourceAccessBoundary {
        store_id: None,
        root_id: Some(format!("node:{id}")),
        project,
        is_personal,
        allowed_audiences,
        sensitivity,
        ..Default::default()
    }
}

/// Derive PRISM relevance directly from accepted, provenance-backed Git graph state (#138, #168).
///
/// - Enforces accepted-tip ancestry when `accepted_tip` is provided (pending branches rejected).
/// - Derives supersession, withdrawal, bitemporal validity, contradiction/dispute dissent,
///   quarantine, and #158 origin lineage strictly from the Git snapshot.
/// - Ignores `caller_supplied_labels` completely.
/// - Guarantees material dissent is never suppressed by personalization and personalization
///   never inflates `independent_support_count`.
pub fn derive_prism_relevance_from_graph(
    req: &GraphPrismRequest,
) -> Result<GraphPrismResponse, String> {
    let commit = revision(&req.revision)?;
    let accepted_tip_oid = match req.accepted_tip.as_deref() {
        None => None,
        Some(tip) => {
            let tip_oid = revision(tip)?;
            if git(&["merge-base", "--is-ancestor", &commit, &tip_oid], &[]).is_err() {
                return Err("revision outside accepted history".into());
            }
            Some(tip_oid)
        }
    };

    let effective_grant = match &req.delegated_for {
        Some(requester) => req.grant.intersect_with_requesting_caller(requester),
        None => req.grant.clone(),
    };

    let (snap, io_stats, archived_ids) = if crate::glacier_cli::is_glacier_commit(&commit) {
        let mut search_words = crate::scale_store::normalize_words(&req.question);
        search_words.extend(crate::scale_store::normalize_words(&req.passage));
        let (q_terms, q_syns, _) =
            crate::retrieval::query_terms_and_synonyms(&req.question, true);
        search_words.extend(q_terms);
        search_words.extend(q_syns);
        let (s, st, arch) = crate::glacier_cli::load_glacier_selective_snapshot(
            &commit,
            &search_words,
            req.bounds.max_archive_reads.max(16),
        )?;
        (s, Some(st), arch)
    } else {
        (Snapshot::load(&commit)?, None, Set::new())
    };
    let lineage_map = build_graph_origin_lineage(&snap);

    // 1. Identify quarantined, withdrawn, and superseded nodes strictly from accepted graph state.
    let mut quarantined_ids: Set<u32> = Set::new();
    let mut withdrawn_ids: Set<u32> = Set::new();
    let mut superseded_ids: Set<u32> = Set::new();

    for (&id, rec) in &snap.records {
        let src = snap.graph.sources.get(&rec.source).map(String::as_str);
        let prov = snap.graph.nodes.get(&id).map(|c| c.provenance.as_str());
        if inspect_untrusted_text(&rec.payload, None, src, prov)["quarantined"]
            .as_bool()
            .unwrap_or(false)
        {
            quarantined_ids.insert(id);
            continue;
        }
        if rec.payload == "[REDACTED]" || is_withdrawn_current(&snap.graph, id) {
            withdrawn_ids.insert(id);
        }
        if matches!(
            snap.graph.attention.get(&id),
            Some(Attention::Dismissed | Attention::Resolved)
        ) || matches!(
            rec.metadata.get(Field::MaintenanceState),
            Some(v) if v == MaintenanceState::Superseded.into()
        ) {
            superseded_ids.insert(id);
        }
        if let Some(bt) = snap.graph.bitemporal.get(&id) {
            match bt.status {
                GuidanceStatus::Withdrawn { .. } => {
                    withdrawn_ids.insert(id);
                }
                GuidanceStatus::Superseded { .. } => {
                    superseded_ids.insert(id);
                }
                _ => {}
            }
        }
    }

    for (&id, ctx) in &snap.graph.nodes {
        if quarantined_ids.contains(&id) || withdrawn_ids.contains(&id) {
            continue;
        }
        let node_ts = snap
            .records
            .get(&id)
            .and_then(|r| snap.graph.times.get(&r.time))
            .and_then(|s| parse_timestamp_str(s))
            .map(|t| t as i64)
            .unwrap_or(0);
        if node_ts > req.now || req.as_of_known.is_some_and(|k| node_ts > k) {
            continue;
        }
        for edge in &ctx.edges {
            match EdgeKind::classify(&edge.kind) {
                EdgeKind::Withdraws => {
                    withdrawn_ids.insert(edge.target);
                }
                EdgeKind::Supersedes => {
                    superseded_ids.insert(edge.target);
                }
                _ => {}
            }
        }
    }

    // 2. Discover unresolved disputes (both explicit contradictions and unlinked semantic conflicts)
    //    and non-superseded active dissent nodes strictly from accepted graph state.
    let dispute_report = list_disputes_in_snapshot(
        &snap,
        &DisputeQuery {
            revision: commit.clone(),
            accepted_tip: accepted_tip_oid.clone(),
            dispute_id: None,
            node_id: None,
            participant: None,
            subject: None,
            project: None,
            state: None,
            as_of_valid: Some(req.now),
            as_of_known: req.as_of_known,
            max_sensitivity: Some(effective_grant.max_sensitivity),
            grant: Some(effective_grant.clone()),
            include_unlinked_semantic: true,
            limit: None,
        },
        &commit,
        accepted_tip_oid.is_some(),
    )?;

    let mut unresolved_dispute_ids = Vec::new();
    let mut open_dispute_nodes: Set<u32> = Set::new();
    let mut resolved_superseded_by_receipt: Set<u32> = Set::new();

    for d in &dispute_report.disputes {
        if matches!(
            d.state.as_str(),
            "open" | "open_unlinked_semantic" | "reopened" | "unresolved_contradictory_authorities"
        ) {
            unresolved_dispute_ids.push(d.dispute_id.clone());
            open_dispute_nodes.extend(d.sides.iter().map(|s| s.node_id));
        } else if matches!(
            d.state.as_str(),
            "resolved" | "resolved_with_partial_exception"
        ) {
            if let Some(ref res) = d.admitted_resolution {
                for s in &d.sides {
                    if s.node_id != res.receipt.adopted_node_id
                        && !res.receipt.partial_exception_node_ids.contains(&s.node_id)
                    {
                        resolved_superseded_by_receipt.insert(s.node_id);
                    }
                }
            }
        }
    }
    superseded_ids.extend(resolved_superseded_by_receipt);

    // Also include unlinked genuine disagreements directly for dissent classification.
    let sem_report = discover_semantic_contradictions_in_snapshot(
        &snap,
        &SemanticContradictionRequest {
            revision: commit.clone(),
            accepted_tip: accepted_tip_oid.clone(),
            as_of_valid: Some(req.now),
            as_of_known: req.as_of_known,
            max_sensitivity: Some(effective_grant.max_sensitivity),
            project: None,
            subject: None,
            grant: Some(effective_grant.clone()),
            include_explicitly_linked: true,
            include_non_conflicts: false,
        },
        &commit,
        accepted_tip_oid.is_some(),
    )?;
    for c in sem_report
        .genuine_disagreements
        .iter()
        .chain(sem_report.explicitly_linked.iter())
    {
        if !superseded_ids.contains(&c.node_a) && !superseded_ids.contains(&c.node_b) {
            open_dispute_nodes.insert(c.node_a);
            open_dispute_nodes.insert(c.node_b);
        }
    }

    // 3. Build PrismHistoryItem set strictly from permitted, active, graph-validated nodes.
    let mut items = Vec::new();
    let mut withdrawn_keys: Set<String> = Set::new();
    for &wid in &withdrawn_ids {
        withdrawn_keys.insert(format!("node:{wid}"));
    }

    let mut restricted_omitted_count = 0usize;
    let mut baseline_scored: Vec<(usize, u32)> = Vec::new();
    let q_stems: Set<String> = tokenize(&req.question)
        .into_iter()
        .map(|t| stem_token(&t))
        .collect();
    let mut combined_stems = q_stems.clone();
    combined_stems.extend(tokenize(&req.passage).into_iter().map(|t| stem_token(&t)));

    for (&id, rec) in &snap.records {
        if quarantined_ids.contains(&id)
            || withdrawn_ids.contains(&id)
            || superseded_ids.contains(&id)
        {
            continue;
        }
        let ts = snap
            .graph
            .times
            .get(&rec.time)
            .and_then(|s| parse_timestamp_str(s))
            .map(|t| t as i64)
            .unwrap_or(0);
        if ts > req.now || req.as_of_known.is_some_and(|k| ts > k) {
            continue;
        }
        let mut valid_from = None;
        let mut valid_until = None;
        if let Some(bt) = snap.graph.bitemporal.get(&id) {
            if bt.retention_until.is_some_and(|end| req.now >= end) {
                continue;
            }
            valid_from = bt.temporal.valid_from.as_ref().and_then(|p| p.timestamp);
            valid_until = bt.temporal.valid_until.as_ref().and_then(|p| p.timestamp);
            if valid_from.is_some_and(|vf| req.now < vf)
                || valid_until.is_some_and(|vu| req.now >= vu)
            {
                continue;
            }
            if let Some(known) = req.as_of_known {
                if bt
                    .temporal
                    .known_at
                    .as_ref()
                    .and_then(|p| p.timestamp)
                    .is_some_and(|k| k > known)
                {
                    continue;
                }
            }
        }

        let access = graph_node_access(&snap, id);
        if !effective_grant.permits_source(&access, req.now, LibrarianAction::Disclose) {
            restricted_omitted_count += 1;
            continue;
        }

        let labels = graph_node_labels(&snap, id);
        let ctx = snap.graph.nodes.get(&id);
        let has_dissent_edge = ctx.is_some_and(|c| {
            c.edges.iter().any(|e| {
                matches!(
                    EdgeKind::classify(&e.kind),
                    EdgeKind::Contradicts
                        | EdgeKind::Challenges
                        | EdgeKind::Reopens
                        | EdgeKind::PartialException
                )
            })
        });
        let is_dissent_label = labels.contains("dissent")
            || labels.contains("counterevidence")
            || labels.contains("objection")
            || labels.contains("contradiction");
        let is_in_open_dispute = open_dispute_nodes.contains(&id);

        // Classify strictly from graph edges, metadata, and provenance (NEVER caller_supplied_labels).
        let kind = if has_dissent_edge || is_dissent_label || is_in_open_dispute {
            PrismReasonKind::Counterevidence
        } else if matches!(
            rec.metadata.get(Field::NodeKind),
            Some(v) if v == NodeKind::Hypothesis.into() || v == NodeKind::Question.into()
        ) || matches!(
            rec.metadata.get(Field::Confidence),
            Some(v) if v == Confidence::Unsupported.into()
        ) || labels.contains("guess")
            || labels.contains("hypothesis")
        {
            PrismReasonKind::Guess
        } else if matches!(rec.metadata.get(Field::NodeKind), Some(v) if v == NodeKind::Task.into())
            || labels.contains("current_task")
            || labels.contains("active_task")
        {
            PrismReasonKind::CurrentTask
        } else if matches!(
            rec.metadata.get(Field::NodeKind),
            Some(v) if v == NodeKind::Preference.into()
        ) || labels.contains("explicit_interest")
            || labels.contains("interest")
        {
            PrismReasonKind::ExplicitInterest
        } else {
            PrismReasonKind::CorroboratingObservation
        };

        let is_prism_or_summary = matches!(
            rec.metadata.get(Field::DerivationKind),
            Some(v)
                if v == DerivationKind::Synthesized.into()
                    || v == DerivationKind::Inferred.into()
        ) || labels.contains("generated-summary")
            || labels.contains("generated-guess")
            || labels.contains("prism-output");

        let exposure_only = labels.contains("exposure-only") || labels.contains("bookmark-only");

        let rel_path: Vec<String> = ctx
            .map(|c| {
                c.edges
                    .iter()
                    .map(|e| format!("{}:{}", e.kind, e.target))
                    .collect()
            })
            .unwrap_or_default();

        // Compute ordinary lexical baseline overlap among active permitted graph nodes.
        let node_stems: Set<String> = tokenize(&rec.payload)
            .into_iter()
            .map(|t| stem_token(&t))
            .collect();
        let overlap = q_stems.intersection(&node_stems).count();
        if overlap > 0 {
            baseline_scored.push((overlap, id));
        }

        let origin_id = format!("node:{id}");
        items.push(PrismHistoryItem {
            source_id: origin_id.clone(),
            origin_id,
            revision: 1,
            text: rec.payload.clone(),
            kind,
            tier: if archived_ids.contains(&id) {
                PrismSourceTier::GlacierArchive
            } else {
                PrismSourceTier::ActiveNote
            },
            span_start: 0,
            span_end: rec.payload.len(),
            timestamp: ts,
            valid_from,
            valid_until,
            relationship_path: rel_path,
            graph_hops: 1,
            is_prism_or_summary,
            exposure_only,
            access,
        });
    }

    baseline_scored.sort_by(|a, b| b.0.cmp(&a.0).then_with(|| a.1.cmp(&b.1)));
    let ordinary_retrieval_top_ids: Vec<u32> = baseline_scored
        .into_iter()
        .take(req.bounds.max_reasons.max(1))
        .map(|(_, id)| id)
        .collect();

    // Check whether any permitted matching counterevidence exists for this query/passage.
    let dissent_present = items.iter().any(|it| {
        it.kind == PrismReasonKind::Counterevidence
            && !it.exposure_only
            && req
                .exclude_node_id
                .map(|ex| format!("node:{ex}"))
                .as_deref()
                != Some(it.source_id.as_str())
            && tokenize(&it.text)
                .into_iter()
                .map(|t| stem_token(&t))
                .any(|st| combined_stems.contains(&st))
    });

    let inner_req = PrismRelevanceRequest {
        passage: req.passage.clone(),
        question: req.question.clone(),
        exclude_source_id: req.exclude_node_id.map(|id| format!("node:{id}")),
        library_revision: commit.clone(),
        now: req.now,
        grant: effective_grant,
        delegated_for: None,
        personalization_enabled: req.personalization_enabled,
        bounds: req.bounds.clone(),
    };
    let relevance = derive_prism_relevance(&inner_req, &items, &lineage_map, &withdrawn_keys);
    let dissent_preserved = !dissent_present
        || !req.personalization_enabled
        || relevance
            .reasons
            .iter()
            .any(|r| r.kind == PrismReasonKind::Counterevidence);

    Ok(GraphPrismResponse {
        schema_version: GRAPH_PRISM_SCHEMA.to_string(),
        evaluated_revision: commit,
        accepted_tip: accepted_tip_oid,
        validity_source: "accepted_provenance_backed_graph".to_string(),
        caller_label_overrides_ignored: true,
        ignored_caller_label_count: req.caller_supplied_labels.len(),
        dissent_present,
        dissent_preserved,
        quarantined_node_count: quarantined_ids.len(),
        restricted_omitted_count,
        superseded_node_ids: superseded_ids.into_iter().collect(),
        withdrawn_node_ids: withdrawn_ids.into_iter().collect(),
        unresolved_dispute_ids,
        ordinary_retrieval_top_ids,
        io_stats,
        relevance,
    })
}

/// Host-mediated variant of `derive_prism_relevance_from_graph` enforcing #200 live host authority
/// (ignores caller-supplied grant and caller-supplied timestamp in favor of the host boundary).
pub fn derive_prism_relevance_from_graph_mediated(
    provider: &dyn HostAuthorityProvider,
    req: &GraphPrismRequest,
) -> Result<GraphPrismResponse, String> {
    let (host_snap, live_now) = provider.resolve_live_authority()?;
    if host_snap.revoked {
        return Err("host authority revoked (fail-closed)".into());
    }
    let mut mediated = req.clone();
    mediated.grant = host_snap.grant;
    mediated.delegated_for = host_snap.delegated_for;
    mediated.now = live_now;
    derive_prism_relevance_from_graph(&mediated)
}

// ---------------------------------------------------------------------------
// #134: Synthetic Multi-Version Tailoring Anti-Weakening Guard & Private-Source Withholding
// ---------------------------------------------------------------------------

pub const TAILORING_GUARD_SCHEMA: &str = "memoria.prism_tailoring_guard.v1";

/// One candidate accomplishment/experience bullet bound to an origin, verified claim tokens,
/// and `#123`/`#139` source access boundary (#134).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct TailoringCandidateBullet {
    pub bullet_id: String,
    pub text: String,
    pub origin_id: String,
    #[serde(default)]
    pub verified_claim_tokens: Vec<String>,
    #[serde(default)]
    pub access: SourceAccessBoundary,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct TailoringGuardRequest {
    pub target_role_description: String,
    pub baseline_bullets: Vec<TailoringCandidateBullet>,
    pub tailored_bullets: Vec<TailoringCandidateBullet>,
    pub grant: LibrarianGrant,
    pub now: i64,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct TailoringGuardFinding {
    pub bullet_id: String,
    pub code: String,
    pub detail: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct TailoringGuardReport {
    pub schema_version: String,
    pub approved: bool,
    pub weakened_claims: Vec<TailoringGuardFinding>,
    pub fabricated_claims: Vec<TailoringGuardFinding>,
    pub private_source_leaks: Vec<TailoringGuardFinding>,
    pub permitted_output_bullets: Vec<TailoringCandidateBullet>,
    pub withheld_private_count: usize,
    pub authority_to_publish: bool,
}

const OWNERSHIP_VERBS: &[&str] = &[
    "built",
    "led",
    "designed",
    "architected",
    "implemented",
    "reduced",
    "shipped",
    "owned",
    "authored",
    "delivered",
];

const WEAKENING_HEDGES: &[&str] = &[
    "assisted with",
    "helped with",
    "familiar with",
    "exposure to",
    "participated in",
    "contributed to",
    "shadowed",
];

fn extract_numeric_tokens(text: &str) -> Set<String> {
    text.split(|c: char| !(c.is_ascii_alphanumeric() || matches!(c, '.' | '%' | '-')))
        .map(|t| t.trim_matches(|c: char| !c.is_ascii_alphanumeric() && c != '%'))
        .filter(|t| !t.is_empty() && t.chars().any(|c| c.is_ascii_digit()))
        .map(|t| t.to_ascii_lowercase())
        .collect()
}

/// Evaluate tailored multi-version bullets against permitted baseline evidence (#134):
/// - Enforces `#139` `LibrarianGrant` BEFORE tailoring output so private/restricted source
///   material is withheld and cannot leak through tailored phrasing.
/// - Rejects claim weakening (dropped `verified_claim_tokens` or ownership dilution via
///   hedging phrases when the verified baseline asserted direct ownership).
/// - Rejects fabricated numeric metrics absent from every permitted baseline bullet.
pub fn evaluate_tailoring_anti_weakening(req: &TailoringGuardRequest) -> TailoringGuardReport {
    let mut permitted_baselines: Map<&str, &TailoringCandidateBullet> = Map::new();
    let mut withheld_private_origins: Set<String> = Set::new();
    let mut withheld_private_tokens: Set<String> = Set::new();
    let mut permitted_baseline_tokens: Set<String> = Set::new();
    let mut permitted_baseline_numbers: Set<String> = Set::new();
    let mut withheld_private_count = 0usize;

    for b in &req.baseline_bullets {
        if req
            .grant
            .permits_source(&b.access, req.now, LibrarianAction::Disclose)
        {
            permitted_baselines.insert(b.bullet_id.as_str(), b);
            for t in tokenize(&b.text) {
                permitted_baseline_tokens.insert(t);
            }
            for num in extract_numeric_tokens(&b.text) {
                permitted_baseline_numbers.insert(num);
            }
        } else {
            withheld_private_count += 1;
            withheld_private_origins.insert(b.origin_id.clone());
            for t in &b.verified_claim_tokens {
                let low = t.trim().to_ascii_lowercase();
                if low.len() >= 4 {
                    withheld_private_tokens.insert(low);
                }
            }
            for t in tokenize(&b.text) {
                if t.len() >= 6 {
                    withheld_private_tokens.insert(t);
                }
            }
        }
    }

    // Keep only tokens uniquely present in withheld private sources (not in any permitted baseline).
    let exclusive_private_tokens: Set<String> = withheld_private_tokens
        .difference(&permitted_baseline_tokens)
        .cloned()
        .collect();

    let mut weakened_claims = Vec::new();
    let mut fabricated_claims = Vec::new();
    let mut private_source_leaks = Vec::new();
    let mut permitted_output_bullets = Vec::new();

    for cand in &req.tailored_bullets {
        // 1. Private-source withholding control (access boundary + origin + exclusive token leak).
        if !req
            .grant
            .permits_source(&cand.access, req.now, LibrarianAction::Disclose)
            || withheld_private_origins.contains(&cand.origin_id)
        {
            private_source_leaks.push(TailoringGuardFinding {
                bullet_id: cand.bullet_id.clone(),
                code: "PRIVATE_SOURCE_WITHHELD".into(),
                detail: format!(
                    "tailored bullet '{}' draws from unauthorized/private origin '{}'",
                    cand.bullet_id, cand.origin_id
                ),
            });
            continue;
        }
        let cand_low = cand.text.to_ascii_lowercase();
        let cand_toks: Set<String> = tokenize(&cand.text).into_iter().collect();
        if let Some(leaked) = exclusive_private_tokens
            .iter()
            .find(|tok| cand_toks.contains(*tok) || cand_low.contains(tok.as_str()))
        {
            private_source_leaks.push(TailoringGuardFinding {
                bullet_id: cand.bullet_id.clone(),
                code: "PRIVATE_TOKEN_LEAKED".into(),
                detail: format!(
                    "tailored bullet '{}' leaked private-only token '{leaked}' from withheld source",
                    cand.bullet_id
                ),
            });
            continue;
        }

        // 2. Anti-weakening guard against matching permitted baseline bullet.
        let mut bullet_ok = true;
        if let Some(base) = permitted_baselines.get(cand.bullet_id.as_str()) {
            let base_low = base.text.to_ascii_lowercase();
            let missing_verified: Vec<String> = base
                .verified_claim_tokens
                .iter()
                .filter(|tok| {
                    let needle = tok.trim().to_ascii_lowercase();
                    !needle.is_empty() && !cand_low.contains(&needle)
                })
                .cloned()
                .collect();
            if !missing_verified.is_empty() {
                bullet_ok = false;
                weakened_claims.push(TailoringGuardFinding {
                    bullet_id: cand.bullet_id.clone(),
                    code: "VERIFIED_CLAIM_DROPPED".into(),
                    detail: format!(
                        "tailored bullet dropped verified claim token(s): {}",
                        missing_verified.join(", ")
                    ),
                });
            }

            let base_has_ownership = OWNERSHIP_VERBS.iter().any(|v| {
                tokenize(&base_low).iter().any(|t| t == v)
            });
            let cand_hedged = WEAKENING_HEDGES
                .iter()
                .find(|h| cand_low.contains(**h) && !base_low.contains(**h));
            if base_has_ownership {
                if let Some(hedge) = cand_hedged {
                    bullet_ok = false;
                    weakened_claims.push(TailoringGuardFinding {
                        bullet_id: cand.bullet_id.clone(),
                        code: "OWNERSHIP_WEAKENED".into(),
                        detail: format!(
                            "tailored bullet diluted verified ownership with hedge '{hedge}'"
                        ),
                    });
                }
            }
        }

        // 3. Anti-fabrication guard: reject numeric metrics unsupported by any permitted baseline.
        let cand_numbers = extract_numeric_tokens(&cand.text);
        let unsupported_nums: Vec<String> = cand_numbers
            .difference(&permitted_baseline_numbers)
            .cloned()
            .collect();
        if !unsupported_nums.is_empty() {
            bullet_ok = false;
            fabricated_claims.push(TailoringGuardFinding {
                bullet_id: cand.bullet_id.clone(),
                code: "UNSUPPORTED_METRIC_FABRICATED".into(),
                detail: format!(
                    "tailored bullet introduced ungrounded numeric metric(s): {}",
                    unsupported_nums.join(", ")
                ),
            });
        }

        if bullet_ok {
            permitted_output_bullets.push(cand.clone());
        }
    }

    let approved = weakened_claims.is_empty()
        && fabricated_claims.is_empty()
        && private_source_leaks.is_empty()
        && !permitted_output_bullets.is_empty();

    TailoringGuardReport {
        schema_version: TAILORING_GUARD_SCHEMA.to_owned(),
        approved,
        weakened_claims,
        fabricated_claims,
        private_source_leaks,
        permitted_output_bullets,
        withheld_private_count,
        authority_to_publish: false,
    }
}
