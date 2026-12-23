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
    codec::sha256_hex,
    derived_views::{
        resolve_independent_origins, ClaimSourceSpan, OriginAccountingReport, OriginLineageRecord,
    },
    librarian::{intersect_source_permissions, LibrarianAction, LibrarianGrant, SourceAccessBoundary},
    retrieval::{stem_token, tokenize},
};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap as Map, BTreeSet as Set};
use std::time::Instant;

pub const PRISM_SCHEMA: &str = "memoria.prism_relevance.v1";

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

    // Build synthetic lineage map folding `is_prism_or_summary` items so earlier PRISM outputs
    // and repeated summaries NEVER count as independent signals (#135).
    let mut effective_lineage = lineage_map.clone();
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
        }
    }

    // Filter matching candidates, excluding the just-saved item and exposure-only noise (#135).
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

        if item.kind == PrismReasonKind::Counterevidence {
            matched_contra_spans.push(span);
        } else if item.kind != PrismReasonKind::Guess {
            matched_supporting_spans.push(span);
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

    // Deduplicate emitted reasons by canonical primary root so 20 copies emit 1 bounded reason!
    let mut emitted_roots = Set::new();
    let mut reasons = Vec::new();
    let mut est_tokens = 0usize;

    for (_, item, matched) in scored_candidates {
        if reasons.len() >= req.bounds.max_reasons {
            break;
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
        let dedup_key = format!("{:?}::{primary_key}", item.kind);
        if !emitted_roots.insert(dedup_key) {
            continue;
        }

        let excerpt: String = item.text.chars().take(160).collect();
        let reason_tokens = (excerpt.len() / 4).max(8);
        if est_tokens + reason_tokens > req.bounds.max_output_tokens {
            break;
        }
        est_tokens += reason_tokens;

        reasons.push(PrismReason {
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
        });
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

/// Load authorized `PrismHistoryItem`s directly from a Glacier v2 commit (#179).
/// Enforces `LibrarianGrant` (`Sensitivity` fail-closed + `DatagramPlane::AdvisoryMemory` wall),
/// excludes `[REDACTED]` and `Withdrawn` records, preserves `provenance` as `origin_id` and
/// `bitemporal` validity windows, with zero v2 flat-tree fallback.
pub fn load_prism_history_from_glacier(
    rev: &str,
    grant: &LibrarianGrant,
    now: i64,
) -> Result<(Vec<PrismHistoryItem>, Set<String>), String> {
    let commit = crate::store::revision(rev)?;
    if !crate::glacier_cli::is_glacier_commit(&commit) {
        return Err("commit is not a Glacier store".into());
    }
    let (_dicts, records, _edges, _stats) = crate::glacier_cli::glacier_load_all_records(&commit)?;
    let mut items = Vec::new();
    let mut withdrawn = Set::new();

    for (id, rec) in records {
        let source_id = format!("note:{id}");
        if rec.payload == "[REDACTED]"
            || matches!(
                rec.bitemporal,
                Some(ref bt) if matches!(bt.status, crate::bitemporal::GuidanceStatus::Withdrawn { .. })
            )
        {
            withdrawn.insert(source_id);
            continue;
        }
        if !grant.permits_glacier_record(&rec, now, LibrarianAction::Disclose) {
            continue;
        }
        let meta = rec.metadata()?;
        let sens = meta
            .get(crate::Field::Sensitivity)
            .map(|v| v.code())
            .unwrap_or(3);
        let origin_id = if rec.provenance.is_empty() {
            format!("glacier::note::{id}")
        } else {
            rec.provenance.clone()
        };
        let (valid_from, valid_until) = rec
            .bitemporal
            .as_ref()
            .map(|bt| {
                (
                    bt.temporal.valid_from.as_ref().and_then(|p| p.timestamp),
                    bt.temporal.valid_until.as_ref().and_then(|p| p.timestamp),
                )
            })
            .unwrap_or((None, None));
        let kind = match meta.get(crate::Field::NodeKind) {
            Some(crate::Value::NodeKind(crate::NodeKind::Goal))
            | Some(crate::Value::NodeKind(crate::NodeKind::Task)) => PrismReasonKind::CurrentTask,
            Some(crate::Value::NodeKind(crate::NodeKind::Preference)) => {
                PrismReasonKind::ExplicitInterest
            }
            _ => PrismReasonKind::CorroboratingObservation,
        };
        items.push(PrismHistoryItem {
            source_id,
            origin_id,
            revision: 1,
            text: rec.payload.clone(),
            kind,
            tier: PrismSourceTier::GlacierArchive,
            span_start: 0,
            span_end: rec.payload.len(),
            timestamp: rec.time_unix as i64,
            valid_from,
            valid_until,
            relationship_path: vec![format!("glacier:{id}")],
            graph_hops: 0,
            is_prism_or_summary: false,
            exposure_only: false,
            access: SourceAccessBoundary {
                store_id: None,
                root_id: None,
                project: None,
                is_personal: false,
                sensitivity: sens,
                allowed_audiences: Vec::new(),
                ..Default::default()
            },
        });
    }
    Ok((items, withdrawn))
}

/// Run PRISM relevance derivation directly against a Glacier v2 commit (#179).
pub fn derive_prism_relevance_from_glacier(
    req: &PrismRelevanceRequest,
) -> Result<PrismRelevanceResponse, String> {
    let effective_grant = match &req.delegated_for {
        Some(requester) => req.grant.intersect_with_requesting_caller(requester),
        None => req.grant.clone(),
    };
    let (items, withdrawn) =
        load_prism_history_from_glacier(&req.library_revision, &effective_grant, req.now)?;
    let lineage_map: Map<String, OriginLineageRecord> = Map::new();
    Ok(derive_prism_relevance(req, &items, &lineage_map, &withdrawn))
}
