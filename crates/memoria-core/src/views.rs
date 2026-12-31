//! Typed, revision-pinned knowledge views, presentation renderers, and bounded
//! session-start context packs (#224, #121, #170).
//!
//! All views are pure, inert, declarative projections over accepted Git commits
//! (`Snapshot::load`, supporting both v2 flat and Glacier repositories) with:
//! - Strict fail-closed sensitivity/grant/withdrawal filtering BEFORE counting,
//!   grouping, sorting, or computed-field evaluation.
//! - Explicit separation of `Unknown`/`Null` vs known `0` (e.g. `Priority::P0`)
//!   and `missing` vs `redacted`.
//! - Snapshot- and query-digest-pinned cursors (`STALE_OR_MISMATCHED_CURSOR`).
//! - Bounded, typechecked pure computed fields (checked overflow & div-by-zero).
//! - Equivalent JSON, RFC-4180 CSV, tabular text, and bounded directed graph
//!   projections from one canonical evaluated result set.
#![forbid(unsafe_code)]

use crate::{
    archive::{inspect_index, memoria_derived_dir},
    bitemporal::{is_withdrawn_current, GuidanceStatus},
    codec::sha256_hex,
    edges::EdgeKind,
    epistemic::{
        list_disputes_in_snapshot, node_labels_lower, node_source_str, node_timestamp_i64,
        verify_accepted_ancestry, DisputeQuery,
    },
    ibc::{ibc_inbox, resolve_project_aliases, IbcInboxRequest, IntendedRecipient, ResolvedIdentity},
    librarian::{LibrarianAction, LibrarianGrant, SourceAccessBoundary},
    provenance::load_all_auxiliary,
    reading_list::load_all_reading_entries,
    retrieval::{
        fuzzy_token_similarity, inspect_untrusted_text, parse_timestamp_str, record_digest,
        stem_token, store_binding_from_git, tokenize,
    },
    schema::{field_from_name, metadata_logical_map, reject_duplicate_json_keys},
    scoped_edits::store_binding_matches,
    shared_domain::read_local_store_binding_context,
    store::{git, revision, Attention, Snapshot},
    Confidence, DerivationKind, Field, MaintenanceState, NodeKind,
};
use serde::{Deserialize, Serialize};
use serde_json::{json, Map as JsonMap, Value as JsonValue};
use std::{
    cmp::Ordering,
    collections::{BTreeMap as Map, BTreeSet as Set},
    fs,
    io::Write,
    path::{Path, PathBuf},
    time::Instant,
};

type Result<T> = std::result::Result<T, String>;

mod reading;
pub use reading::{reading_set, ReadingRequest};

pub const VIEW_SCHEMA_VERSION: &str = "memoria.view.v1";
pub const CONTEXT_PACK_SCHEMA_VERSION: &str = "memoria.context_pack.v1";
pub const MAX_VIEW_LIMIT: usize = 500;
const MAX_COMPUTED_DEPTH: usize = 8;
const MAX_COMPUTED_OPS: usize = 16;

/// Known non-14D canonical property names permitted in view descriptors.
const CORE_VIEW_FIELDS: &[&str] = &[
    "node_id",
    "payload",
    "source",
    "provenance",
    "time",
    "timestamp_unix",
    "labels",
    "attention",
    "edge_count",
    "valid_from",
    "valid_until",
    "known_at",
    "topic_key",
    "reading_url",
    "read_state",
    "source_health",
    "coverage",
    "has_open_followup",
    "lat",
    "lon",
];

fn is_valid_view_field(name: &str, computed_names: &Set<String>) -> bool {
    field_from_name(name).is_some()
        || CORE_VIEW_FIELDS.contains(&name)
        || computed_names.contains(name)
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ViewPresentation {
    #[default]
    Table,
    List,
    Grouped,
    Timeline,
    Comparison,
    Map,
    Graph,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ViewOutputFormat {
    #[default]
    Json,
    Csv,
    TextTable,
    GraphJson,
}

/// Declarative, inert predicate AST preserving `Unknown`/`Null` distinct from known `0`.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case")]
pub enum ViewPredicate {
    All { predicates: Vec<ViewPredicate> },
    Any { predicates: Vec<ViewPredicate> },
    Not { predicate: Box<ViewPredicate> },
    Eq { field: String, value: JsonValue },
    Ne { field: String, value: JsonValue },
    Lt { field: String, value: f64 },
    Lte { field: String, value: f64 },
    Gt { field: String, value: f64 },
    Gte { field: String, value: f64 },
    Between { field: String, min: f64, max: f64 },
    In { field: String, values: Vec<JsonValue> },
    Contains { field: String, substring: String },
    HasLabel { label: String },
    IsUnknown { field: String },
    IsKnown { field: String },
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SortKey {
    pub field: String,
    #[serde(default)]
    pub descending: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AggregateOp {
    Count,
    CountKnown,
    CountUnknown,
    Min,
    Max,
    Sum,
    Avg,
    Histogram,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AggregateSpec {
    pub name: String,
    pub op: AggregateOp,
    #[serde(default)]
    pub field: Option<String>,
}

/// Pure, bounded, typechecked expression AST for computed view fields (#224).
/// Rejects unknown fields, division by zero, numeric overflow, and any script/side effects.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case")]
pub enum ComputedExpr {
    Field { name: String },
    Number { value: f64 },
    Add { left: Box<ComputedExpr>, right: Box<ComputedExpr> },
    Sub { left: Box<ComputedExpr>, right: Box<ComputedExpr> },
    Mul { left: Box<ComputedExpr>, right: Box<ComputedExpr> },
    Div { left: Box<ComputedExpr>, right: Box<ComputedExpr> },
    Coalesce { primary: Box<ComputedExpr>, fallback: Box<ComputedExpr> },
    DurationSeconds { start_field: String, end_field: String },
    Bucket { expr: Box<ComputedExpr>, size: f64 },
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ComputedFieldSpec {
    pub name: String,
    pub expr: ComputedExpr,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub unit: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ViewBounds {
    #[serde(default = "default_limit")]
    pub limit: usize,
    #[serde(default = "default_max_bytes")]
    pub max_bytes: usize,
    #[serde(default = "default_max_scan")]
    pub max_scan_nodes: usize,
}

fn default_limit() -> usize {
    100
}
fn default_max_bytes() -> usize {
    512 * 1024
}
fn default_max_scan() -> usize {
    50_000
}

impl Default for ViewBounds {
    fn default() -> Self {
        Self {
            limit: default_limit(),
            max_bytes: default_max_bytes(),
            max_scan_nodes: default_max_scan(),
        }
    }
}

/// Versioned, inert, portable view definition (#224).
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ViewDescriptor {
    pub schema_version: String,
    pub view_id: String,
    pub name: String,
    #[serde(default)]
    pub description: String,
    #[serde(default)]
    pub fields: Vec<String>,
    #[serde(default)]
    pub filter: Option<ViewPredicate>,
    #[serde(default)]
    pub as_of_valid: Option<i64>,
    #[serde(default)]
    pub as_of_known: Option<i64>,
    #[serde(default)]
    pub time_window_start: Option<i64>,
    #[serde(default)]
    pub time_window_end: Option<i64>,
    #[serde(default)]
    pub sort: Vec<SortKey>,
    #[serde(default)]
    pub group_by: Option<String>,
    #[serde(default)]
    pub aggregates: Vec<AggregateSpec>,
    #[serde(default)]
    pub computed_fields: Vec<ComputedFieldSpec>,
    #[serde(default)]
    pub presentation: ViewPresentation,
    /// Optional non-canonical presentation/layout hints (never mutates canonical data).
    #[serde(default)]
    pub layout: Map<String, JsonValue>,
    #[serde(default)]
    pub bounds: ViewBounds,
}

impl ViewDescriptor {
    pub fn query_digest(&self) -> Result<String> {
        let bytes = serde_json::to_vec(self).map_err(|e| format!("hash view descriptor: {e}"))?;
        Ok(sha256_hex(&bytes))
    }
}

fn validate_computed_expr(
    expr: &ComputedExpr,
    depth: usize,
    ops: &mut usize,
    prior_computed: &Set<String>,
) -> Result<()> {
    if depth > MAX_COMPUTED_DEPTH {
        return Err("COMPUTED_DEPTH_EXCEEDED: expression exceeds max depth 8".into());
    }
    *ops += 1;
    if *ops > MAX_COMPUTED_OPS {
        return Err("COMPUTED_OPS_EXCEEDED: expression exceeds max ops 16".into());
    }
    match expr {
        ComputedExpr::Field { name } => {
            if !is_valid_view_field(name, prior_computed) {
                return Err(format!(
                    "COMPUTED_UNKNOWN_FIELD: unknown property '{name}' in computed expression"
                ));
            }
            Ok(())
        }
        ComputedExpr::Number { value } => {
            if !value.is_finite() {
                return Err("COMPUTED_NON_FINITE_NUMBER: NaN/Infinity forbidden".into());
            }
            Ok(())
        }
        ComputedExpr::Add { left, right }
        | ComputedExpr::Sub { left, right }
        | ComputedExpr::Mul { left, right }
        | ComputedExpr::Div { left, right } => {
            validate_computed_expr(left, depth + 1, ops, prior_computed)?;
            validate_computed_expr(right, depth + 1, ops, prior_computed)
        }
        ComputedExpr::Coalesce { primary, fallback } => {
            validate_computed_expr(primary, depth + 1, ops, prior_computed)?;
            validate_computed_expr(fallback, depth + 1, ops, prior_computed)
        }
        ComputedExpr::DurationSeconds {
            start_field,
            end_field,
        } => {
            if !is_valid_view_field(start_field, prior_computed) {
                return Err(format!("COMPUTED_UNKNOWN_FIELD: '{start_field}'"));
            }
            if !is_valid_view_field(end_field, prior_computed) {
                return Err(format!("COMPUTED_UNKNOWN_FIELD: '{end_field}'"));
            }
            Ok(())
        }
        ComputedExpr::Bucket { expr, size } => {
            if !size.is_finite() || *size <= 0.0 {
                return Err("COMPUTED_INVALID_BUCKET_SIZE: bucket size must be finite > 0".into());
            }
            validate_computed_expr(expr, depth + 1, ops, prior_computed)
        }
    }
}

fn validate_predicate(pred: &ViewPredicate, computed: &Set<String>, depth: usize) -> Result<()> {
    if depth > 16 {
        return Err("VIEW_PREDICATE_DEPTH_EXCEEDED: predicate nesting exceeds max depth 16".into());
    }
    let check_field = |f: &str| -> Result<()> {
        if !is_valid_view_field(f, computed) {
            return Err(format!("VIEW_UNKNOWN_FIELD: unknown predicate field '{f}'"));
        }
        Ok(())
    };
    match pred {
        ViewPredicate::All { predicates } | ViewPredicate::Any { predicates } => {
            for p in predicates {
                validate_predicate(p, computed, depth + 1)?;
            }
            Ok(())
        }
        ViewPredicate::Not { predicate } => validate_predicate(predicate, computed, depth + 1),
        ViewPredicate::Eq { field, .. }
        | ViewPredicate::Ne { field, .. }
        | ViewPredicate::Lt { field, .. }
        | ViewPredicate::Lte { field, .. }
        | ViewPredicate::Gt { field, .. }
        | ViewPredicate::Gte { field, .. }
        | ViewPredicate::In { field, .. }
        | ViewPredicate::Contains { field, .. }
        | ViewPredicate::IsUnknown { field }
        | ViewPredicate::IsKnown { field } => check_field(field),
        ViewPredicate::Between { field, min, max } => {
            check_field(field)?;
            if !min.is_finite() || !max.is_finite() || min > max {
                return Err("VIEW_INVALID_BETWEEN_RANGE".into());
            }
            Ok(())
        }
        ViewPredicate::HasLabel { label } => {
            if label.trim().is_empty() {
                return Err("VIEW_EMPTY_LABEL_FILTER".into());
            }
            Ok(())
        }
    }
}

/// Strictly validate a `ViewDescriptor` before execution or storage (#224).
pub fn validate_view_descriptor(desc: &ViewDescriptor) -> Result<String> {
    if desc.schema_version != VIEW_SCHEMA_VERSION {
        return Err(format!(
            "VIEW_SCHEMA_VERSION_MISMATCH: expected '{VIEW_SCHEMA_VERSION}', got '{}'",
            desc.schema_version
        ));
    }
    if desc.view_id.trim().is_empty() || desc.view_id.len() > 64 {
        return Err("VIEW_INVALID_ID: view_id must be 1..=64 chars".into());
    }
    if desc.bounds.limit == 0 || desc.bounds.limit > MAX_VIEW_LIMIT {
        return Err(format!(
            "VIEW_INVALID_LIMIT: limit {} must be within 1..={MAX_VIEW_LIMIT}",
            desc.bounds.limit
        ));
    }
    let mut computed_names = Set::new();
    for cf in &desc.computed_fields {
        if cf.name.trim().is_empty() || CORE_VIEW_FIELDS.contains(&cf.name.as_str()) || field_from_name(&cf.name).is_some() {
            return Err(format!(
                "COMPUTED_INVALID_NAME: '{}' is empty or collides with a canonical field",
                cf.name
            ));
        }
        let mut ops = 0usize;
        validate_computed_expr(&cf.expr, 0, &mut ops, &computed_names)?;
        if !computed_names.insert(cf.name.clone()) {
            return Err(format!("COMPUTED_DUPLICATE_NAME: '{}'", cf.name));
        }
    }
    for f in &desc.fields {
        if !is_valid_view_field(f, &computed_names) {
            return Err(format!("VIEW_UNKNOWN_FIELD: unknown projected field '{f}'"));
        }
    }
    if let Some(ref pred) = desc.filter {
        validate_predicate(pred, &computed_names, 0)?;
    }
    for sk in &desc.sort {
        if !is_valid_view_field(&sk.field, &computed_names) {
            return Err(format!("VIEW_UNKNOWN_SORT_FIELD: '{}'", sk.field));
        }
    }
    if let Some(ref gb) = desc.group_by {
        if !is_valid_view_field(gb, &computed_names) {
            return Err(format!("VIEW_UNKNOWN_GROUP_FIELD: '{gb}'"));
        }
    }
    for agg in &desc.aggregates {
        if let Some(ref f) = agg.field {
            if !is_valid_view_field(f, &computed_names) {
                return Err(format!("VIEW_UNKNOWN_AGGREGATE_FIELD: '{f}'"));
            }
        } else if agg.op != AggregateOp::Count {
            return Err(format!(
                "VIEW_AGGREGATE_REQUIRES_FIELD: aggregate '{}' requires a target field",
                agg.name
            ));
        }
    }
    desc.query_digest()
}

/// Typed field value preserving strict distinction between `Unknown` and known `0`.
#[derive(Clone, Debug, PartialEq)]
enum FieldVal {
    Unknown,
    Number(f64),
    Text(String),
    Bool(bool),
    List(Vec<String>),
}

impl FieldVal {
    fn to_json(&self) -> JsonValue {
        match self {
            Self::Unknown => JsonValue::String("unknown".into()),
            Self::Number(n) => {
                if n.fract() == 0.0 && *n >= i64::MIN as f64 && *n <= i64::MAX as f64 {
                    json!(*n as i64)
                } else {
                    json!((*n * 10_000.0).round() / 10_000.0)
                }
            }
            Self::Text(s) => JsonValue::String(s.clone()),
            Self::Bool(b) => JsonValue::Bool(*b),
            Self::List(v) => json!(v),
        }
    }

    fn as_f64(&self) -> Option<f64> {
        match self {
            Self::Number(n) => Some(*n),
            _ => None,
        }
    }

    fn as_key_string(&self) -> String {
        match self {
            Self::Unknown => "unknown".into(),
            Self::Number(n) => {
                if n.fract() == 0.0 {
                    format!("{}", *n as i64)
                } else {
                    format!("{n:.4}")
                }
            }
            Self::Text(s) => s.clone(),
            Self::Bool(b) => b.to_string(),
            Self::List(v) => v.join(";"),
        }
    }

    fn cmp_sort(&self, other: &Self) -> Ordering {
        match (self, other) {
            // Unknown always sorts deterministically after known values.
            (Self::Unknown, Self::Unknown) => Ordering::Equal,
            (Self::Unknown, _) => Ordering::Greater,
            (_, Self::Unknown) => Ordering::Less,
            (Self::Number(a), Self::Number(b)) => a.partial_cmp(b).unwrap_or(Ordering::Equal),
            (Self::Bool(a), Self::Bool(b)) => a.cmp(b),
            _ => self.as_key_string().cmp(&other.as_key_string()),
        }
    }
}

fn eval_computed(expr: &ComputedExpr, vals: &Map<String, FieldVal>) -> Result<FieldVal> {
    match expr {
        ComputedExpr::Field { name } => Ok(vals.get(name).cloned().unwrap_or(FieldVal::Unknown)),
        ComputedExpr::Number { value } => Ok(FieldVal::Number(*value)),
        ComputedExpr::Coalesce { primary, fallback } => {
            let p = eval_computed(primary, vals)?;
            if matches!(p, FieldVal::Unknown) {
                eval_computed(fallback, vals)
            } else {
                Ok(p)
            }
        }
        ComputedExpr::DurationSeconds {
            start_field,
            end_field,
        } => {
            let s = vals.get(start_field).unwrap_or(&FieldVal::Unknown);
            let e = vals.get(end_field).unwrap_or(&FieldVal::Unknown);
            match (s, e) {
                (FieldVal::Unknown, _) | (_, FieldVal::Unknown) => Ok(FieldVal::Unknown),
                (FieldVal::Number(a), FieldVal::Number(b)) => {
                    let diff = b - a;
                    if !diff.is_finite() {
                        return Err("COMPUTED_OVERFLOW: duration calculation overflowed".into());
                    }
                    Ok(FieldVal::Number(diff))
                }
                _ => Err("COMPUTED_TYPE_MISMATCH: duration_seconds requires numeric timestamps".into()),
            }
        }
        ComputedExpr::Bucket { expr, size } => {
            let v = eval_computed(expr, vals)?;
            match v {
                FieldVal::Unknown => Ok(FieldVal::Unknown),
                FieldVal::Number(n) => {
                    let b = (n / *size).floor() * *size;
                    if !b.is_finite() {
                        return Err("COMPUTED_OVERFLOW: bucket overflow".into());
                    }
                    Ok(FieldVal::Number(b))
                }
                _ => Err("COMPUTED_TYPE_MISMATCH: bucket requires numeric input".into()),
            }
        }
        ComputedExpr::Add { left, right }
        | ComputedExpr::Sub { left, right }
        | ComputedExpr::Mul { left, right }
        | ComputedExpr::Div { left, right } => {
            let lv = eval_computed(left, vals)?;
            let rv = eval_computed(right, vals)?;
            match (lv, rv) {
                (FieldVal::Unknown, _) | (_, FieldVal::Unknown) => Ok(FieldVal::Unknown),
                (FieldVal::Number(a), FieldVal::Number(b)) => {
                    let res = match expr {
                        ComputedExpr::Add { .. } => a + b,
                        ComputedExpr::Sub { .. } => a - b,
                        ComputedExpr::Mul { .. } => a * b,
                        ComputedExpr::Div { .. } => {
                            if b == 0.0 {
                                return Err("COMPUTED_DIV_BY_ZERO: division by zero rejected".into());
                            }
                            a / b
                        }
                        _ => unreachable!(),
                    };
                    if !res.is_finite() {
                        return Err("COMPUTED_OVERFLOW: arithmetic result overflowed".into());
                    }
                    Ok(FieldVal::Number(res))
                }
                _ => Err("COMPUTED_TYPE_MISMATCH: arithmetic requires numeric operands".into()),
            }
        }
    }
}

fn eval_predicate(pred: &ViewPredicate, vals: &Map<String, FieldVal>, labels: &Set<String>) -> bool {
    match pred {
        ViewPredicate::All { predicates } => {
            predicates.iter().all(|p| eval_predicate(p, vals, labels))
        }
        ViewPredicate::Any { predicates } => {
            predicates.iter().any(|p| eval_predicate(p, vals, labels))
        }
        ViewPredicate::Not { predicate } => !eval_predicate(predicate, vals, labels),
        ViewPredicate::IsUnknown { field } => {
            matches!(vals.get(field).unwrap_or(&FieldVal::Unknown), FieldVal::Unknown)
        }
        ViewPredicate::IsKnown { field } => {
            !matches!(vals.get(field).unwrap_or(&FieldVal::Unknown), FieldVal::Unknown)
        }
        ViewPredicate::HasLabel { label } => labels.contains(&label.trim().to_ascii_lowercase()),
        ViewPredicate::Eq { field, value } => match vals.get(field).unwrap_or(&FieldVal::Unknown) {
            FieldVal::Unknown => value.is_null() || value.as_str() == Some("unknown"),
            FieldVal::Number(n) => value.as_f64().is_some_and(|v| (*n - v).abs() < 1e-9),
            FieldVal::Text(s) => value
                .as_str()
                .is_some_and(|v| s.eq_ignore_ascii_case(v)),
            FieldVal::Bool(b) => value.as_bool() == Some(*b),
            FieldVal::List(l) => value
                .as_str()
                .is_some_and(|v| l.iter().any(|x| x.eq_ignore_ascii_case(v))),
        },
        ViewPredicate::Ne { field, value } => {
            !eval_predicate(
                &ViewPredicate::Eq {
                    field: field.clone(),
                    value: value.clone(),
                },
                vals,
                labels,
            )
        }
        ViewPredicate::Lt { field, value } => vals
            .get(field)
            .and_then(FieldVal::as_f64)
            .is_some_and(|n| n < *value),
        ViewPredicate::Lte { field, value } => vals
            .get(field)
            .and_then(FieldVal::as_f64)
            .is_some_and(|n| n <= *value),
        ViewPredicate::Gt { field, value } => vals
            .get(field)
            .and_then(FieldVal::as_f64)
            .is_some_and(|n| n > *value),
        ViewPredicate::Gte { field, value } => vals
            .get(field)
            .and_then(FieldVal::as_f64)
            .is_some_and(|n| n >= *value),
        ViewPredicate::Between { field, min, max } => vals
            .get(field)
            .and_then(FieldVal::as_f64)
            .is_some_and(|n| n >= *min && n <= *max),
        ViewPredicate::In { field, values } => values.iter().any(|v| {
            eval_predicate(
                &ViewPredicate::Eq {
                    field: field.clone(),
                    value: v.clone(),
                },
                vals,
                labels,
            )
        }),
        ViewPredicate::Contains { field, substring } => {
            let sub = substring.to_ascii_lowercase();
            match vals.get(field).unwrap_or(&FieldVal::Unknown) {
                FieldVal::Text(s) => s.to_ascii_lowercase().contains(&sub),
                FieldVal::List(l) => l.iter().any(|x| x.to_ascii_lowercase().contains(&sub)),
                _ => false,
            }
        }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct ViewCursor {
    revision: String,
    query_digest: String,
    offset: usize,
    last_node_id: u32,
}

fn encode_cursor(c: &ViewCursor) -> Result<String> {
    let raw = serde_json::to_string(c).map_err(|e| format!("encode cursor: {e}"))?;
    let sig = &sha256_hex(raw.as_bytes())[..16];
    Ok(format!("{sig}:{raw}"))
}

fn decode_and_verify_cursor(
    token: &str,
    expected_rev: &str,
    expected_digest: &str,
) -> Result<ViewCursor> {
    let Some((sig, raw)) = token.split_once(':') else {
        return Err("STALE_OR_MISMATCHED_CURSOR: malformed cursor token".into());
    };
    let actual_sig = &sha256_hex(raw.as_bytes())[..16];
    if sig != actual_sig {
        return Err("STALE_OR_MISMATCHED_CURSOR: cursor integrity signature mismatch".into());
    }
    let cursor: ViewCursor = serde_json::from_str(raw)
        .map_err(|_| "STALE_OR_MISMATCHED_CURSOR: invalid cursor payload".to_string())?;
    if cursor.revision != expected_rev || cursor.query_digest != expected_digest {
        return Err(
            "STALE_OR_MISMATCHED_CURSOR: cursor does not match pinned revision and query digest"
                .into(),
        );
    }
    if cursor.offset == 0 {
        return Err("STALE_OR_MISMATCHED_CURSOR: non-advancing cursor offset".into());
    }
    Ok(cursor)
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ViewEvalRequest {
    #[serde(default = "default_head")]
    pub revision: String,
    #[serde(default)]
    pub accepted_tip: Option<String>,
    pub descriptor: ViewDescriptor,
    #[serde(default)]
    pub cursor: Option<String>,
    #[serde(default)]
    pub max_sensitivity: Option<u8>,
    #[serde(default)]
    pub grant: Option<LibrarianGrant>,
    #[serde(default)]
    pub now_unix: Option<i64>,
    #[serde(default)]
    pub project: Option<String>,
    #[serde(default)]
    pub redact_omitted_counts: bool,
    #[serde(default)]
    pub format: ViewOutputFormat,
}

fn default_head() -> String {
    "HEAD".into()
}

fn parse_as_of_unix(raw: &str) -> Result<i64> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err("INVALID_AS_OF_TIMESTAMP: empty as_of timestamp".into());
    }
    if let Ok(ts) = trimmed.parse::<i64>() {
        return Ok(ts);
    }
    if let Some(ts) = parse_timestamp_str(trimmed) {
        return Ok(i64::try_from(ts).unwrap_or(i64::MAX));
    }
    Err(format!(
        "INVALID_AS_OF_TIMESTAMP: cannot parse '{trimmed}' as Unix seconds or ISO-8601 timestamp"
    ))
}

fn node_permitted_fail_closed(
    snap: &Snapshot,
    id: u32,
    max_sensitivity: Option<u8>,
    grant: Option<&LibrarianGrant>,
    now: i64,
    project: Option<&str>,
    as_of_unix: Option<i64>,
) -> (bool, bool) {
    let Some(rec) = snap.records.get(&id) else {
        return (false, false);
    };
    if is_withdrawn_current(&snap.graph, id) || rec.payload == "[REDACTED]" {
        return (false, true);
    }
    // Fail-closed prompt-injection quarantine before counting, grouping, or ranking.
    let src_opt = snap.graph.sources.get(&rec.source).map(String::as_str);
    let prov_opt = snap.graph.nodes.get(&id).map(|c| c.provenance.as_str());
    if inspect_untrusted_text(&rec.payload, None, src_opt, prov_opt)["quarantined"]
        .as_bool()
        .unwrap_or(false)
    {
        return (false, true);
    }
    let bt = snap.graph.bitemporal.get(&id);
    if now > 0 && bt.and_then(|b| b.retention_until).is_some_and(|ret| now >= ret) {
        return (false, true);
    }
    if let Some(as_of) = as_of_unix {
        if let Some(b) = bt {
            if b.retention_until.is_some_and(|ret| as_of >= ret) {
                return (false, true);
            }
            if b.temporal
                .known_at
                .as_ref()
                .and_then(|p| p.timestamp)
                .is_some_and(|k| k > as_of)
            {
                return (false, false);
            }
            if b.temporal
                .valid_from
                .as_ref()
                .and_then(|p| p.timestamp)
                .is_some_and(|vf| vf > as_of)
            {
                return (false, false);
            }
            if b.temporal
                .valid_until
                .as_ref()
                .and_then(|p| p.timestamp)
                .is_some_and(|vu| vu <= as_of)
            {
                return (false, false);
            }
            if b.scopes.iter().any(|sc| {
                sc.negative
                    && sc.expires_at.is_none_or(|exp| as_of < exp)
                    && sc.matches_context(project, project, None)
            }) {
                return (false, false);
            }
        }
        if bt
            .and_then(|b| b.temporal.known_at.as_ref().and_then(|p| p.timestamp))
            .is_none()
            && node_timestamp_i64(snap, id).is_some_and(|t| t > as_of)
        {
            return (false, false);
        }
    }
    if let Some(max_s) = max_sensitivity {
        // Fail closed: unset sensitivity is NOT permitted under a sensitivity cap.
        let allowed = rec
            .metadata
            .get(Field::Sensitivity)
            .is_some_and(|v| v.code() <= max_s);
        if !allowed {
            return (false, true);
        }
    }
    if let Some(g) = grant {
        let labels = node_labels_lower(snap, id);
        let proj = labels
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
        let sensitivity = rec
            .metadata
            .get(Field::Sensitivity)
            .map(|v| v.code())
            .unwrap_or(3);
        let boundary = SourceAccessBoundary {
            store_id: None,
            root_id: Some(format!("node:{id}")),
            project: proj,
            is_personal,
            allowed_audiences,
            sensitivity,
            ..Default::default()
        };
        if !g.permits_source(&boundary, now, LibrarianAction::Disclose) {
            return (false, true);
        }
    }
    if let Some(proj) = project {
        let target = format!("project:{}", proj.trim().to_ascii_lowercase());
        if !node_labels_lower(snap, id).contains(&target) {
            return (false, false);
        }
    }
    (true, false)
}

/// Evaluate a declarative `ViewDescriptor` at a pinned accepted revision (#224).
pub fn evaluate_view(req: &ViewEvalRequest) -> Result<JsonValue> {
    let started = Instant::now();
    let query_digest = validate_view_descriptor(&req.descriptor)?;
    let (commit, accepted_ancestry_verified) =
        verify_accepted_ancestry(&req.revision, req.accepted_tip.as_deref())?;
    let start_offset = match req.cursor.as_deref() {
        Some(tok) => decode_and_verify_cursor(tok, &commit, &query_digest)?.offset,
        None => 0,
    };

    let (snap, blobs_read, bytes_read) = Snapshot::load_with_counts(&commit)?;
    let reading_entries = load_all_reading_entries(&commit).unwrap_or_default();
    let all_aux = load_all_auxiliary(&commit).unwrap_or_default();
    let view_grant_clock_missing =
        req.grant.is_some() && req.now_unix.is_none_or(|ts| ts < 0);
    let grant_now = match req.now_unix {
        Some(ts) if ts >= 0 => ts,
        _ if req.grant.is_some() => i64::MAX,
        Some(ts) => ts,
        None => 0,
    };
    let view_grant_expired_or_denied = req.grant.as_ref().is_some_and(|g| {
        g.denied_by_empty_intersection || view_grant_clock_missing || grant_now >= g.expires_at
    });

    let mut permitted_ids = Set::new();
    let mut redacted_or_denied_count = 0usize;
    let mut scanned = 0usize;
    let mut scan_truncated = false;

    for &id in snap.records.keys() {
        if scanned >= req.descriptor.bounds.max_scan_nodes {
            scan_truncated = true;
            break;
        }
        scanned += 1;
        let (ok, is_redacted) = node_permitted_fail_closed(
            &snap,
            id,
            req.max_sensitivity,
            req.grant.as_ref(),
            grant_now,
            req.project.as_deref(),
            None,
        );
        if ok {
            permitted_ids.insert(id);
        } else if is_redacted {
            redacted_or_denied_count += 1;
        }
    }

    struct EvalRow {
        node_id: u32,
        record_sha256: String,
        canonical: Map<String, FieldVal>,
        derived: Map<String, FieldVal>,
        edges_json: Vec<JsonValue>,
        source_or_interpretation: &'static str,
        temporal_status: String,
    }

    let mut rows: Vec<EvalRow> = Vec::new();
    for &id in &permitted_ids {
        let rec = &snap.records[&id];
        let ctx = &snap.graph.nodes[&id];
        let labels_lower = node_labels_lower(&snap, id);
        let ts_unix = node_timestamp_i64(&snap, id);

        // Temporal filters (`as_of_valid`, `as_of_known`, `time_window`).
        let bt = snap.graph.bitemporal.get(&id);
        if let Some(as_of_k) = req.descriptor.as_of_known {
            let known_ts = bt
                .and_then(|b| b.temporal.known_at.as_ref().and_then(|p| p.timestamp))
                .or(ts_unix);
            if known_ts.is_some_and(|k| k > as_of_k) {
                continue;
            }
        }
        if let Some(as_of_v) = req.descriptor.as_of_valid {
            if let Some(b) = bt {
                let vf = b.temporal.valid_from.as_ref().and_then(|p| p.timestamp);
                let vu = b.temporal.valid_until.as_ref().and_then(|p| p.timestamp);
                if vf.is_some_and(|s| s > as_of_v) || vu.is_some_and(|e| e <= as_of_v) {
                    continue;
                }
            }
        }
        if let Some(w_start) = req.descriptor.time_window_start {
            if ts_unix.is_none_or(|t| t < w_start) {
                continue;
            }
        }
        if let Some(w_end) = req.descriptor.time_window_end {
            if ts_unix.is_none_or(|t| t > w_end) {
                continue;
            }
        }

        let mut vals: Map<String, FieldVal> = Map::new();
        vals.insert("node_id".into(), FieldVal::Number(id as f64));
        vals.insert("payload".into(), FieldVal::Text(rec.payload.clone()));
        vals.insert("source".into(), FieldVal::Text(node_source_str(&snap, id)));
        vals.insert("provenance".into(), FieldVal::Text(ctx.provenance.clone()));
        if let Some(t) = snap.graph.times.get(&rec.time) {
            vals.insert("time".into(), FieldVal::Text(t.clone()));
        } else {
            vals.insert("time".into(), FieldVal::Unknown);
        }
        vals.insert(
            "timestamp_unix".into(),
            ts_unix.map(|t| FieldVal::Number(t as f64)).unwrap_or(FieldVal::Unknown),
        );
        let lbl_list: Vec<String> = ctx
            .labels
            .iter()
            .filter_map(|lid| snap.graph.labels.get(lid).cloned())
            .collect();
        vals.insert("labels".into(), FieldVal::List(lbl_list));
        let att = snap.graph.attention.get(&id).copied().unwrap_or_default();
        vals.insert("attention".into(), FieldVal::Text(format!("{att:?}").to_ascii_lowercase()));

        let vis_edges: Vec<JsonValue> = ctx
            .edges
            .iter()
            .filter(|e| permitted_ids.contains(&e.target))
            .map(|e| {
                json!({
                    "source": id,
                    "target": e.target,
                    "kind": e.kind,
                    "canonical_kind": EdgeKind::classify(&e.kind).canonical_name(),
                    "reason": e.reason,
                    "asserted_by": e.asserted_by,
                })
            })
            .collect();
        vals.insert("edge_count".into(), FieldVal::Number(vis_edges.len() as f64));

        // Canonical 14D fields — preserving Unknown distinct from known 0 (e.g. Priority::P0 = 0)!
        for f in Field::ALL {
            let fv = match rec.metadata.get(f) {
                Some(v) => FieldVal::Number(f64::from(v.logical())),
                None => FieldVal::Unknown,
            };
            vals.insert(f.name().to_owned(), fv);
        }

        // Bitemporal fields
        vals.insert(
            "valid_from".into(),
            bt.and_then(|b| b.temporal.valid_from.as_ref().and_then(|p| p.timestamp))
                .map(|t| FieldVal::Number(t as f64))
                .unwrap_or(FieldVal::Unknown),
        );
        vals.insert(
            "valid_until".into(),
            bt.and_then(|b| b.temporal.valid_until.as_ref().and_then(|p| p.timestamp))
                .map(|t| FieldVal::Number(t as f64))
                .unwrap_or(FieldVal::Unknown),
        );
        vals.insert(
            "known_at".into(),
            bt.and_then(|b| b.temporal.known_at.as_ref().and_then(|p| p.timestamp))
                .map(|t| FieldVal::Number(t as f64))
                .unwrap_or(FieldVal::Unknown),
        );
        vals.insert(
            "topic_key".into(),
            bt.and_then(|b| b.topic_key.clone())
                .map(FieldVal::Text)
                .unwrap_or(FieldVal::Unknown),
        );

        // Reading-list fields (canonical view over existing nodes without duplication!)
        if let Some(rl) = reading_entries.get(&id) {
            vals.insert("reading_url".into(), FieldVal::Text(rl.canonical_url.clone()));
            vals.insert("read_state".into(), FieldVal::Text(rl.read_state.as_str().into()));
            vals.insert("source_health".into(), FieldVal::Text(format!("{:?}", rl.source_health)));
            vals.insert("coverage".into(), FieldVal::Text(format!("{:?}", rl.coverage)));
            vals.insert("has_open_followup".into(), FieldVal::Bool(rl.has_open_followup));
        } else {
            for k in ["reading_url", "read_state", "source_health", "coverage", "has_open_followup"] {
                vals.insert(k.into(), FieldVal::Unknown);
            }
        }

        // Explicit optional coordinates from aux metadata (`lat`, `lon`).
        let aux_lat = all_aux
            .get(&id)
            .and_then(|a| a.metadata.get("lat").and_then(JsonValue::as_f64));
        let aux_lon = all_aux
            .get(&id)
            .and_then(|a| a.metadata.get("lon").and_then(JsonValue::as_f64));
        vals.insert(
            "lat".into(),
            aux_lat.map(FieldVal::Number).unwrap_or(FieldVal::Unknown),
        );
        vals.insert(
            "lon".into(),
            aux_lon.map(FieldVal::Number).unwrap_or(FieldVal::Unknown),
        );

        // Evaluate pure bounded computed fields strictly after canonical values are populated.
        let mut derived = Map::new();
        let mut eval_env = vals.clone();
        for cf in &req.descriptor.computed_fields {
            let v = eval_computed(&cf.expr, &eval_env)?;
            eval_env.insert(cf.name.clone(), v.clone());
            derived.insert(cf.name.clone(), v);
        }

        if let Some(ref pred) = req.descriptor.filter {
            if !eval_predicate(pred, &eval_env, &labels_lower) {
                continue;
            }
        }

        let source_or_interpretation = match rec.metadata.get(Field::DerivationKind) {
            Some(crate::Value::DerivationKind(
                crate::DerivationKind::Inferred | crate::DerivationKind::Synthesized,
            )) => "interpretation",
            Some(crate::Value::DerivationKind(
                crate::DerivationKind::Original | crate::DerivationKind::Extracted,
            )) => "source_or_user_record",
            _ => "unknown_derivation",
        };
        let temporal_status = match rec.metadata.get(Field::MaintenanceState) {
            Some(crate::Value::MaintenanceState(MaintenanceState::Superseded)) => "superseded",
            Some(crate::Value::MaintenanceState(MaintenanceState::Stale)) => "stale",
            Some(crate::Value::MaintenanceState(MaintenanceState::ReviewNeeded)) => "review_needed",
            Some(crate::Value::MaintenanceState(MaintenanceState::Current)) => "current",
            _ => "unknown",
        }
        .to_owned();

        rows.push(EvalRow {
            node_id: id,
            record_sha256: record_digest(&snap, id)?,
            canonical: vals,
            derived,
            edges_json: vis_edges,
            source_or_interpretation,
            temporal_status,
        });
    }

    // Deterministic multi-key sort with mandatory `node_id ASC` tie-breaker!
    rows.sort_by(|a, b| {
        for sk in &req.descriptor.sort {
            let av = a
                .derived
                .get(&sk.field)
                .or_else(|| a.canonical.get(&sk.field))
                .unwrap_or(&FieldVal::Unknown);
            let bv = b
                .derived
                .get(&sk.field)
                .or_else(|| b.canonical.get(&sk.field))
                .unwrap_or(&FieldVal::Unknown);
            let ord = av.cmp_sort(bv);
            if ord != Ordering::Equal {
                return if sk.descending { ord.reverse() } else { ord };
            }
        }
        a.node_id.cmp(&b.node_id)
    });

    // Compute permitted aggregates over the pre-filtered matched set (explicit exact vs truncated!).
    let total_matched = rows.len();
    let agg_coverage = if scan_truncated { "truncated" } else { "exact" };
    let mut aggregates_out = JsonMap::new();
    for agg in &req.descriptor.aggregates {
        let val = match agg.op {
            AggregateOp::Count => json!({"value": total_matched, "coverage": agg_coverage}),
            AggregateOp::CountKnown => {
                let f = agg.field.as_deref().unwrap();
                let c = rows
                    .iter()
                    .filter(|r| {
                        !matches!(
                            r.derived.get(f).or_else(|| r.canonical.get(f)).unwrap_or(&FieldVal::Unknown),
                            FieldVal::Unknown
                        )
                    })
                    .count();
                json!({"value": c, "coverage": agg_coverage})
            }
            AggregateOp::CountUnknown => {
                let f = agg.field.as_deref().unwrap();
                let c = rows
                    .iter()
                    .filter(|r| {
                        matches!(
                            r.derived.get(f).or_else(|| r.canonical.get(f)).unwrap_or(&FieldVal::Unknown),
                            FieldVal::Unknown
                        )
                    })
                    .count();
                json!({"value": c, "coverage": agg_coverage})
            }
            AggregateOp::Min | AggregateOp::Max | AggregateOp::Sum | AggregateOp::Avg => {
                let f = agg.field.as_deref().unwrap();
                let mut nums = Vec::new();
                let mut unknown_count = 0usize;
                for r in &rows {
                    match r.derived.get(f).or_else(|| r.canonical.get(f)).unwrap_or(&FieldVal::Unknown) {
                        FieldVal::Number(n) => nums.push(*n),
                        FieldVal::Unknown => unknown_count += 1,
                        _ => {}
                    }
                }
                let computed = if nums.is_empty() {
                    JsonValue::Null
                } else {
                    match agg.op {
                        AggregateOp::Min => json!(nums.iter().copied().fold(f64::INFINITY, f64::min)),
                        AggregateOp::Max => json!(nums.iter().copied().fold(f64::NEG_INFINITY, f64::max)),
                        AggregateOp::Sum => json!(nums.iter().sum::<f64>()),
                        AggregateOp::Avg => json!(nums.iter().sum::<f64>() / nums.len() as f64),
                        _ => unreachable!(),
                    }
                };
                json!({
                    "value": computed,
                    "known_count": nums.len(),
                    "unknown_count": unknown_count,
                    "coverage": agg_coverage,
                })
            }
            AggregateOp::Histogram => {
                let f = agg.field.as_deref().unwrap();
                let mut buckets: Map<String, usize> = Map::new();
                for r in &rows {
                    let key = r
                        .derived
                        .get(f)
                        .or_else(|| r.canonical.get(f))
                        .unwrap_or(&FieldVal::Unknown)
                        .as_key_string();
                    *buckets.entry(key).or_insert(0) += 1;
                }
                json!({"buckets": buckets, "coverage": agg_coverage})
            }
        };
        aggregates_out.insert(agg.name.clone(), val);
    }

    // Grouping (explicitly counts only permitted rows!).
    let groups_out = if let Some(ref gb) = req.descriptor.group_by {
        let mut gmap: Map<String, Vec<u32>> = Map::new();
        for r in &rows {
            let key = r
                .derived
                .get(gb)
                .or_else(|| r.canonical.get(gb))
                .unwrap_or(&FieldVal::Unknown)
                .as_key_string();
            gmap.entry(key).or_default().push(r.node_id);
        }
        Some(json!(gmap))
    } else {
        None
    };

    let projected_fields: Vec<String> = if req.descriptor.fields.is_empty() {
        vec![
            "node_id".into(),
            "time".into(),
            "source".into(),
            "sensitivity".into(),
            "node_kind".into(),
            "priority".into(),
            "payload".into(),
        ]
    } else {
        req.descriptor.fields.clone()
    };

    let serialize_eval_row = |r: &EvalRow| -> JsonValue {
        let mut canonical_fields = JsonMap::new();
        for f in &projected_fields {
            if let Some(v) = r.canonical.get(f) {
                canonical_fields.insert(f.clone(), v.to_json());
            }
        }
        let mut derived_values = JsonMap::new();
        for (k, v) in &r.derived {
            derived_values.insert(k.clone(), v.to_json());
        }
        json!({
            "node_id": r.node_id,
            "record_sha256": r.record_sha256,
            "canonical_fields": canonical_fields,
            "derived_values": derived_values,
            "presentation_labels": {
                "record_role": r.source_or_interpretation,
                "temporal_status": r.temporal_status,
            },
            "citations": {
                "revision": commit,
                "node_id": r.node_id,
                "record_sha256": r.record_sha256,
            },
            "edges": r.edges_json,
        })
    };

    // Paginate cleanly with checked first-row serialized byte bound + snapshot/query-pinned cursor.
    let limit = req.descriptor.bounds.limit;
    let slice = if start_offset < rows.len() {
        &rows[start_offset..]
    } else {
        &[]
    };
    let mut page_rows: Vec<&EvalRow> = Vec::new();
    let mut rows_json: Vec<JsonValue> = Vec::new();
    let mut delivered_bytes = 0usize;
    let mut byte_truncated = false;
    if limit == 0 && !slice.is_empty() {
        byte_truncated = true;
    }
    for r in slice.iter().take(limit) {
        let row_val = serialize_eval_row(r);
        let row_bytes = serde_json::to_vec(&row_val).map(|v| v.len()).unwrap_or(256);
        let Some(next_bytes) = delivered_bytes.checked_add(row_bytes) else {
            byte_truncated = true;
            break;
        };
        if next_bytes > req.descriptor.bounds.max_bytes {
            byte_truncated = true;
            break;
        }
        delivered_bytes = next_bytes;
        page_rows.push(r);
        rows_json.push(row_val);
    }
    let next_offset = start_offset + page_rows.len();
    // Never emit a non-advancing cursor when 0 rows fit.
    let next_cursor = if !page_rows.is_empty() && next_offset < rows.len() {
        let last_id = page_rows.last().map(|r| r.node_id).unwrap_or(0);
        Some(encode_cursor(&ViewCursor {
            revision: commit.clone(),
            query_digest: query_digest.clone(),
            offset: next_offset,
            last_node_id: last_id,
        })?)
    } else {
        None
    };

    let elapsed_ms = started.elapsed().as_millis() as u64;
    let view_truncated =
        scan_truncated || byte_truncated || next_offset < rows.len() || view_grant_expired_or_denied;
    let coverage_label = if view_truncated { "partial" } else { "total" };
    let view_scope_constrained =
        req.max_sensitivity.is_some() || req.grant.is_some() || req.project.is_some();
    let redacted_count_json = if req.redact_omitted_counts && view_scope_constrained {
        JsonValue::Null
    } else {
        json!(redacted_or_denied_count)
    };

    match req.format {
        ViewOutputFormat::Json => Ok(json!({
            "schema_version": VIEW_SCHEMA_VERSION,
            "view_id": req.descriptor.view_id,
            "name": req.descriptor.name,
            "presentation": req.descriptor.presentation,
            "layout": req.descriptor.layout,
            "revision": commit,
            "accepted_ancestry_verified": accepted_ancestry_verified,
            "query_digest": query_digest,
            "coverage": coverage_label,
            "truncated": view_truncated,
            "delivered_bytes": delivered_bytes,
            "total_matched": total_matched,
            "returned": rows_json.len(),
            "next_cursor": next_cursor,
            "redacted_or_denied_count": redacted_count_json,
            "missing_distinct_from_redacted": true,
            "unknown_distinct_from_zero": true,
            "aggregates": aggregates_out,
            "groups": groups_out,
            "rows": rows_json,
            "measured_cost": {
                "elapsed_ms": elapsed_ms,
                "blobs_read": blobs_read,
                "bytes_read": bytes_read,
                "scanned_nodes": scanned,
            },
        })),
        ViewOutputFormat::Csv => {
            let esc = |s: &str| {
                if s.contains([',', '"', '\n', '\r']) {
                    format!("\"{}\"", s.replace('"', "\"\""))
                } else {
                    s.to_owned()
                }
            };
            let mut all_cols = projected_fields.clone();
            for cf in &req.descriptor.computed_fields {
                if !all_cols.contains(&cf.name) {
                    all_cols.push(cf.name.clone());
                }
            }
            let mut csv = format!("{}\n", all_cols.join(","));
            for r in &page_rows {
                let vals: Vec<String> = all_cols
                    .iter()
                    .map(|c| {
                        let fv = r
                            .derived
                            .get(c)
                            .or_else(|| r.canonical.get(c))
                            .unwrap_or(&FieldVal::Unknown);
                        esc(&fv.as_key_string())
                    })
                    .collect();
                csv.push_str(&vals.join(","));
                csv.push('\n');
            }
            Ok(json!({
                "schema_version": VIEW_SCHEMA_VERSION,
                "format": "csv",
                "revision": commit,
                "query_digest": query_digest,
                "coverage": coverage_label,
                "next_cursor": next_cursor,
                "content": csv,
            }))
        }
        ViewOutputFormat::TextTable => {
            let mut all_cols = projected_fields.clone();
            for cf in &req.descriptor.computed_fields {
                if !all_cols.contains(&cf.name) {
                    all_cols.push(cf.name.clone());
                }
            }
            let mut out = format!("| {} |\n", all_cols.join(" | "));
            out.push_str(&format!(
                "|{}|\n",
                all_cols.iter().map(|_| "---").collect::<Vec<_>>().join("|")
            ));
            for r in &page_rows {
                let cells: Vec<String> = all_cols
                    .iter()
                    .map(|c| {
                        r.derived
                            .get(c)
                            .or_else(|| r.canonical.get(c))
                            .unwrap_or(&FieldVal::Unknown)
                            .as_key_string()
                            .replace('|', "\\|")
                    })
                    .collect();
                out.push_str(&format!("| {} |\n", cells.join(" | ")));
            }
            Ok(json!({
                "schema_version": VIEW_SCHEMA_VERSION,
                "format": "text_table",
                "revision": commit,
                "query_digest": query_digest,
                "coverage": coverage_label,
                "next_cursor": next_cursor,
                "content": out,
            }))
        }
        ViewOutputFormat::GraphJson => {
            let page_ids: Set<u32> = page_rows.iter().map(|r| r.node_id).collect();
            let mut gedges = Vec::new();
            for r in &page_rows {
                for e in &r.edges_json {
                    if let Some(t) = e["target"].as_u64().map(|x| x as u32) {
                        if page_ids.contains(&t) {
                            let mut ej = e.clone();
                            ej["relationship_layer"] = json!("semantic");
                            gedges.push(ej);
                        }
                    }
                }
            }
            Ok(json!({
                "schema_version": VIEW_SCHEMA_VERSION,
                "format": "graph_json",
                "revision": commit,
                "query_digest": query_digest,
                "coverage": coverage_label,
                "next_cursor": next_cursor,
                "relationship_layer": "semantic_distinct_from_visual_navigation",
                "nodes": rows_json,
                "edges": gedges,
            }))
        }
    }
}

/// Canonical built-in view descriptors over accepted nodes without duplication (#224, #121).
pub fn canonical_reading_list_view() -> ViewDescriptor {
    ViewDescriptor {
        schema_version: VIEW_SCHEMA_VERSION.into(),
        view_id: "canonical-reading-list".into(),
        name: "Source Reading List".into(),
        description: "Derived reading list view over accepted reading-list nodes without duplicating storage.".into(),
        fields: vec![
            "node_id".into(),
            "reading_url".into(),
            "read_state".into(),
            "source_health".into(),
            "coverage".into(),
            "has_open_followup".into(),
            "time".into(),
            "payload".into(),
        ],
        filter: Some(ViewPredicate::IsKnown {
            field: "reading_url".into(),
        }),
        as_of_valid: None,
        as_of_known: None,
        time_window_start: None,
        time_window_end: None,
        sort: vec![
            SortKey {
                field: "timestamp_unix".into(),
                descending: true,
            },
        ],
        group_by: Some("read_state".into()),
        aggregates: vec![
            AggregateSpec {
                name: "total_items".into(),
                op: AggregateOp::Count,
                field: None,
            },
            AggregateSpec {
                name: "by_read_state".into(),
                op: AggregateOp::Histogram,
                field: Some("read_state".into()),
            },
        ],
        computed_fields: Vec::new(),
        presentation: ViewPresentation::Grouped,
        layout: Map::new(),
        bounds: ViewBounds::default(),
    }
}

pub fn canonical_knowledge_by_topic_time_view() -> ViewDescriptor {
    ViewDescriptor {
        schema_version: VIEW_SCHEMA_VERSION.into(),
        view_id: "canonical-topic-time".into(),
        name: "Knowledge by Topic and Time".into(),
        description: "Groups accepted knowledge by topic key and orders chronologically.".into(),
        fields: vec![
            "node_id".into(),
            "topic_key".into(),
            "time".into(),
            "node_kind".into(),
            "confidence".into(),
            "payload".into(),
        ],
        filter: None,
        as_of_valid: None,
        as_of_known: None,
        time_window_start: None,
        time_window_end: None,
        sort: vec![SortKey {
            field: "timestamp_unix".into(),
            descending: false,
        }],
        group_by: Some("topic_key".into()),
        aggregates: vec![AggregateSpec {
            name: "total_notes".into(),
            op: AggregateOp::Count,
            field: None,
        }],
        computed_fields: Vec::new(),
        presentation: ViewPresentation::Timeline,
        layout: Map::new(),
        bounds: ViewBounds::default(),
    }
}

pub fn canonical_correction_timeline_view() -> ViewDescriptor {
    ViewDescriptor {
        schema_version: VIEW_SCHEMA_VERSION.into(),
        view_id: "canonical-correction-timeline".into(),
        name: "Correction & Supersession Timeline".into(),
        description: "Tracks superseded, stale, and review-needed records over time.".into(),
        fields: vec![
            "node_id".into(),
            "time".into(),
            "maintenance_state".into(),
            "confidence".into(),
            "edge_count".into(),
            "payload".into(),
        ],
        filter: Some(ViewPredicate::Any {
            predicates: vec![
                ViewPredicate::Gte {
                    field: "maintenance_state".into(),
                    value: 1.0,
                },
                ViewPredicate::HasLabel {
                    label: "correction".into(),
                },
            ],
        }),
        as_of_valid: None,
        as_of_known: None,
        time_window_start: None,
        time_window_end: None,
        sort: vec![SortKey {
            field: "timestamp_unix".into(),
            descending: false,
        }],
        group_by: Some("maintenance_state".into()),
        aggregates: vec![AggregateSpec {
            name: "correction_states".into(),
            op: AggregateOp::Histogram,
            field: Some("maintenance_state".into()),
        }],
        computed_fields: Vec::new(),
        presentation: ViewPresentation::Timeline,
        layout: Map::new(),
        bounds: ViewBounds::default(),
    }
}

fn saved_views_dir() -> Result<PathBuf> {
    let dir = memoria_derived_dir()?.join("views");
    fs::create_dir_all(&dir).map_err(|e| format!("create views dir: {e}"))?;
    Ok(dir)
}

fn atomic_write_view(path: &Path, bytes: &[u8]) -> Result<()> {
    let parent = path.parent().ok_or("invalid view path")?;
    fs::create_dir_all(parent).map_err(|e| format!("create parent dir: {e}"))?;
    let name = path.file_name().and_then(|n| n.to_str()).unwrap_or("view");
    let tmp = parent.join(format!(".{name}.{}.tmp", std::process::id()));
    {
        let mut f = fs::File::create(&tmp).map_err(|e| format!("create tmp view: {e}"))?;
        f.write_all(bytes).map_err(|e| format!("write tmp view: {e}"))?;
        f.sync_all().map_err(|e| format!("fsync tmp view: {e}"))?;
    }
    fs::rename(&tmp, path).map_err(|e| {
        let _ = fs::remove_file(&tmp);
        format!("rename view file: {e}")
    })?;
    Ok(())
}

/// Save a portable inert `ViewDescriptor` under `<git-common-dir>/memoria/views/`.
pub fn save_view_definition_json(raw_json: &str) -> Result<JsonValue> {
    reject_duplicate_json_keys(raw_json).map_err(|e| format!("{}: {e}", e.code()))?;
    let desc: ViewDescriptor =
        serde_json::from_str(raw_json).map_err(|e| format!("VIEW_INVALID_JSON: {e}"))?;
    let digest = validate_view_descriptor(&desc)?;
    if !desc
        .view_id
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
    {
        return Err("VIEW_INVALID_ID: only ASCII [a-zA-Z0-9_-] permitted for saved views".into());
    }
    let path = saved_views_dir()?.join(format!("{}.json", desc.view_id));
    let bytes = serde_json::to_vec_pretty(&desc).map_err(|e| format!("encode view: {e}"))?;
    atomic_write_view(&path, &bytes)?;
    Ok(json!({
        "status": "saved",
        "view_id": desc.view_id,
        "query_digest": digest,
        "schema_version": VIEW_SCHEMA_VERSION,
    }))
}

/// List built-in canonical views plus user-saved portable view definitions.
pub fn list_view_definitions() -> Result<JsonValue> {
    let mut views: Map<String, ViewDescriptor> = Map::new();
    for v in [
        canonical_reading_list_view(),
        canonical_knowledge_by_topic_time_view(),
        canonical_correction_timeline_view(),
    ] {
        views.insert(v.view_id.clone(), v);
    }
    if let Ok(dir) = memoria_derived_dir().map(|d| d.join("views")) {
        if dir.is_dir() {
            for entry in fs::read_dir(&dir).into_iter().flatten().flatten() {
                let p = entry.path();
                if p.extension().and_then(|e| e.to_str()) == Some("json") {
                    if let Ok(raw) = fs::read_to_string(&p) {
                        if let Ok(desc) = serde_json::from_str::<ViewDescriptor>(&raw) {
                            if validate_view_descriptor(&desc).is_ok() {
                                views.insert(desc.view_id.clone(), desc);
                            }
                        }
                    }
                }
            }
        }
    }
    let items: Vec<JsonValue> = views
        .values()
        .map(|v| {
            json!({
                "view_id": v.view_id,
                "name": v.name,
                "description": v.description,
                "presentation": v.presentation,
                "query_digest": v.query_digest().unwrap_or_default(),
            })
        })
        .collect();
    Ok(json!({
        "schema_version": VIEW_SCHEMA_VERSION,
        "count": items.len(),
        "views": items,
    }))
}

// ---------------------------------------------------------------------------
// Bounded Session-Start Context Pack (#170 + #224)
// ---------------------------------------------------------------------------

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ContextPackRequest {
    #[serde(default = "default_head")]
    pub revision: String,
    #[serde(default)]
    pub accepted_tip: Option<String>,
    #[serde(default)]
    pub project: Option<String>,
    #[serde(default)]
    pub query: Option<String>,
    #[serde(default)]
    pub max_sensitivity: Option<u8>,
    #[serde(default)]
    pub grant: Option<LibrarianGrant>,
    #[serde(default)]
    pub now_unix: Option<i64>,
    #[serde(default = "default_pack_bytes")]
    pub max_bytes: usize,
    #[serde(default = "default_pack_items")]
    pub max_items: usize,
    #[serde(default)]
    pub redact_omitted_counts: bool,
    #[serde(default)]
    pub since: Option<String>,
    #[serde(default)]
    pub cursor: Option<String>,
    #[serde(default)]
    pub as_of: Option<String>,
    #[serde(default)]
    pub excerpt_max_bytes: Option<usize>,
}

impl Default for ContextPackRequest {
    fn default() -> Self {
        Self {
            revision: default_head(),
            accepted_tip: None,
            project: None,
            query: None,
            max_sensitivity: None,
            grant: None,
            now_unix: None,
            max_bytes: default_pack_bytes(),
            max_items: default_pack_items(),
            redact_omitted_counts: false,
            since: None,
            cursor: None,
            as_of: None,
            excerpt_max_bytes: None,
        }
    }
}

/// Caller-supplied or handoff-emitted record of what bounded evidence was delivered
/// at a pinned accepted revision (`(a) what was delivered`, strictly distinct from
/// decision reliance and later verification, #170).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DeliveredEvidenceRecord {
    #[serde(default)]
    pub store: Option<String>,
    pub revision: String,
    pub node_id: u32,
    pub record_sha256: String,
    #[serde(default)]
    pub selection_digest: Option<String>,
    #[serde(default)]
    pub recipient: Option<String>,
    #[serde(default)]
    pub budget_items: Option<usize>,
}

/// Independently checkable later verification record bound strictly to one exact
/// `(store, revision, node_id, record_sha256)` tuple (`(c) what a later verification
/// established`; credit NEVER transfers across revisions, stores, or digests, #170/#243).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct VerificationClaimRecord {
    pub check_id: String,
    #[serde(default)]
    pub store: Option<String>,
    pub revision: String,
    pub node_id: u32,
    pub record_sha256: String,
    pub outcome: String,
    #[serde(default)]
    pub verified_at: Option<u64>,
}

/// Strictly-additive role-scoped handoff request extending `ContextPackRequest` with
/// role scoping, `#169` IBC inbox projection, `#176` commitment delta citations,
/// `#177` temporal alias lookup, `#178` derived index diagnostics, portable walkthrough
/// and investigation references, and three-fact `#170` reliance recovery while
/// preserving 100% struct-literal compatibility for `ContextPackRequest`.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ScopedContextPackRequest {
    #[serde(default = "default_head")]
    pub revision: String,
    #[serde(default)]
    pub accepted_tip: Option<String>,
    #[serde(default)]
    pub project: Option<String>,
    #[serde(default)]
    pub query: Option<String>,
    #[serde(default)]
    pub max_sensitivity: Option<u8>,
    #[serde(default)]
    pub grant: Option<LibrarianGrant>,
    #[serde(default)]
    pub now_unix: Option<i64>,
    #[serde(default = "default_pack_bytes")]
    pub max_bytes: usize,
    #[serde(default = "default_pack_items")]
    pub max_items: usize,
    #[serde(default)]
    pub redact_omitted_counts: bool,
    #[serde(default)]
    pub since: Option<String>,
    #[serde(default)]
    pub cursor: Option<String>,
    #[serde(default)]
    pub as_of: Option<String>,
    #[serde(default)]
    pub excerpt_max_bytes: Option<usize>,
    #[serde(default)]
    pub role: Option<String>,
    #[serde(default)]
    pub recipient: Option<String>,
    #[serde(default)]
    pub recipient_ref: Option<String>,
    #[serde(default)]
    pub reader_id: Option<String>,
    #[serde(default)]
    pub alias: Option<String>,
    #[serde(default)]
    pub expected_store_id: Option<String>,
    #[serde(default)]
    pub authorized_projects: Option<Vec<String>>,
    #[serde(default)]
    pub host_authority_revoked: bool,
    #[serde(default)]
    pub check_index: bool,
    #[serde(default)]
    pub include_ibc: bool,
    #[serde(default)]
    pub include_reliance: bool,
    #[serde(default)]
    pub include_references: bool,
    #[serde(default)]
    pub delivered_evidence: Vec<DeliveredEvidenceRecord>,
    #[serde(default)]
    pub verification_claims: Vec<VerificationClaimRecord>,
}

impl Default for ScopedContextPackRequest {
    fn default() -> Self {
        Self::from(&ContextPackRequest::default())
    }
}

impl From<&ContextPackRequest> for ScopedContextPackRequest {
    fn from(r: &ContextPackRequest) -> Self {
        Self {
            revision: r.revision.clone(),
            accepted_tip: r.accepted_tip.clone(),
            project: r.project.clone(),
            query: r.query.clone(),
            max_sensitivity: r.max_sensitivity,
            grant: r.grant.clone(),
            now_unix: r.now_unix,
            max_bytes: r.max_bytes,
            max_items: r.max_items,
            redact_omitted_counts: r.redact_omitted_counts,
            since: r.since.clone(),
            cursor: r.cursor.clone(),
            as_of: r.as_of.clone(),
            excerpt_max_bytes: r.excerpt_max_bytes,
            role: None,
            recipient: None,
            recipient_ref: None,
            reader_id: None,
            alias: None,
            expected_store_id: None,
            authorized_projects: None,
            host_authority_revoked: false,
            check_index: false,
            include_ibc: false,
            include_reliance: false,
            include_references: false,
            delivered_evidence: Vec::new(),
            verification_claims: Vec::new(),
        }
    }
}

impl From<ContextPackRequest> for ScopedContextPackRequest {
    fn from(r: ContextPackRequest) -> Self {
        Self::from(&r)
    }
}

/// Strictly-additive total-payload-bounded handoff request extending
/// `ScopedContextPackRequest` with an optional total serialized recipient
/// payload ceiling (`max_payload_bytes`), preserving 100% struct-literal
/// compatibility for both `ContextPackRequest` and `ScopedContextPackRequest`.
#[derive(Clone, Debug, Default)]
pub struct PayloadBoundedContextPackRequest {
    pub scoped: ScopedContextPackRequest,
    pub max_payload_bytes: Option<usize>,
}

impl PayloadBoundedContextPackRequest {
    pub fn from_json_value(mut value: JsonValue) -> Result<Self> {
        let max_payload_bytes = if let Some(obj) = value.as_object_mut() {
            match obj.remove("max_payload_bytes") {
                None | Some(JsonValue::Null) => None,
                Some(v) => Some(
                    serde_json::from_value::<usize>(v)
                        .map_err(|e| format!("invalid max_payload_bytes: {e}"))?,
                ),
            }
        } else {
            None
        };
        let scoped: ScopedContextPackRequest = serde_json::from_value(value)
            .map_err(|e| format!("invalid ScopedContextPackRequest: {e}"))?;
        Ok(Self {
            scoped,
            max_payload_bytes,
        })
    }

    pub fn to_json_value(&self) -> Result<JsonValue> {
        let mut value = serde_json::to_value(&self.scoped)
            .map_err(|e| format!("serialize ScopedContextPackRequest: {e}"))?;
        if let Some(cap) = self.max_payload_bytes {
            if let Some(obj) = value.as_object_mut() {
                obj.insert("max_payload_bytes".into(), json!(cap));
            }
        }
        Ok(value)
    }
}

fn default_pack_bytes() -> usize {
    16 * 1024
}
fn default_pack_items() -> usize {
    24
}

fn is_context_stopword(w: &str) -> bool {
    matches!(
        w,
        "a" | "an"
            | "and"
            | "are"
            | "as"
            | "at"
            | "be"
            | "by"
            | "for"
            | "from"
            | "in"
            | "is"
            | "it"
            | "of"
            | "on"
            | "or"
            | "that"
            | "the"
            | "this"
            | "to"
            | "was"
            | "we"
            | "what"
            | "when"
            | "where"
            | "which"
            | "with"
    )
}

fn truncate_utf8_bytes(s: &str, max_bytes: usize) -> (&str, bool) {
    if s.len() <= max_bytes {
        return (s, false);
    }
    let mut end = max_bytes;
    while end > 0 && !s.is_char_boundary(end) {
        end -= 1;
    }
    (&s[..end], true)
}

fn node_single_label_field(labels: &Set<String>, prefix: &str) -> Option<String> {
    let mut it = labels.iter().filter_map(|l| l.strip_prefix(prefix));
    let first = it.next()?;
    if it.next().is_none() && !first.is_empty() {
        Some(first.to_owned())
    } else {
        None
    }
}

fn node_belongs_to_conflicting_project(snap: &Snapshot, id: u32, project: Option<&str>) -> bool {
    let Some(proj) = project.map(|p| p.trim().to_ascii_lowercase()) else {
        return false;
    };
    let labels = node_labels_lower(snap, id);
    let node_projs: Vec<&str> = labels
        .iter()
        .filter_map(|l| l.strip_prefix("project:"))
        .collect();
    !node_projs.is_empty() && !node_projs.contains(&proj.as_str())
}

#[allow(clippy::too_many_arguments)]
fn collect_permitted_scope(
    snap: &Snapshot,
    commit: &str,
    max_sensitivity: Option<u8>,
    grant: Option<&LibrarianGrant>,
    now: i64,
    project: Option<&str>,
    as_of_unix: Option<i64>,
    role: Option<&str>,
    recipient: Option<&str>,
    recipient_ref: Option<&str>,
    enforce_recipient_isolation: bool,
) -> (Set<u32>, usize, Map<u32, Vec<u32>>, Set<u32>, Set<u32>, Set<u32>) {
    let norm_role = role.map(|r| r.trim().to_ascii_lowercase());
    let alias_dir = if recipient.is_some() {
        project.map(|p| {
            let as_of_u64 = as_of_unix
                .and_then(|v| u64::try_from(v).ok())
                .or_else(|| u64::try_from(now).ok().filter(|&n| n > 0))
                .unwrap_or(u64::MAX / 2);
            resolve_project_aliases(snap, commit, p, as_of_u64)
        })
    } else {
        None
    };
    let reader_identity = match (recipient, alias_dir.as_ref()) {
        (Some(rec), Some(dir)) => {
            let as_of_u64 = as_of_unix
                .and_then(|v| u64::try_from(v).ok())
                .or_else(|| u64::try_from(now).ok().filter(|&n| n > 0))
                .unwrap_or(u64::MAX / 2);
            Some(dir.resolve_reader_identity(rec, recipient_ref, as_of_u64))
        }
        (Some(rec), None) => Some(ResolvedIdentity::LiteralHandle(
            rec.trim().to_ascii_lowercase(),
        )),
        (None, _) => None,
    };

    let mut permitted = Set::new();
    let mut denied_or_redacted = 0usize;

    for &id in snap.records.keys() {
        // Reversible ordinary-recall suppression (`Attention::Dismissed`) excludes the forgotten
        // node from ordinary context packs without conflating it with a withdrawal or permission denial (#298).
        if matches!(snap.graph.attention.get(&id), Some(Attention::Dismissed)) {
            continue;
        }
        let (ok, is_redacted) =
            node_permitted_fail_closed(snap, id, max_sensitivity, grant, now, project, as_of_unix);
        if !ok {
            if is_redacted {
                denied_or_redacted += 1;
            }
            continue;
        }
        let labels = node_labels_lower(snap, id);
        // Role-scoped pre-filter before ranking, counting, or delta (#170).
        if labels.iter().any(|l| l.starts_with("role:")) {
            let matches_role = norm_role
                .as_deref()
                .is_some_and(|r| node_single_label_field(&labels, "role:").as_deref() == Some(r));
            if !matches_role {
                continue;
            }
        }
        // Directed message (`to:*`) routing-hint pre-filter when role/recipient isolation is active.
        if labels.iter().any(|l| l.starts_with("to:")) {
            if enforce_recipient_isolation || recipient.is_some() {
                let Some(ref r_id) = reader_identity else {
                    continue;
                };
                let to_raw = node_single_label_field(&labels, "to:");
                let ref_raw = node_single_label_field(&labels, "recipient-ref:");
                let msg_ok = if let Some(ref dir) = alias_dir {
                    let intended = if let Some(rr) = ref_raw {
                        let clean = rr.strip_prefix("entity:").unwrap_or(&rr).to_owned();
                        Some(IntendedRecipient::Entity(clean))
                    } else if let Some(tr) = to_raw {
                        let t_u64 = node_timestamp_i64(snap, id)
                            .and_then(|v| u64::try_from(v).ok())
                            .unwrap_or(0);
                        match dir.resolve_reader_identity(&tr, None, t_u64) {
                            ResolvedIdentity::Entity(e) => Some(IntendedRecipient::Entity(e)),
                            ResolvedIdentity::LiteralHandle(h) => {
                                Some(IntendedRecipient::Literal(h))
                            }
                            ResolvedIdentity::Ambiguous(c) => {
                                Some(IntendedRecipient::AmbiguousAtSendTime(c))
                            }
                        }
                    } else {
                        None
                    };
                    intended.is_some_and(|int| dir.matches_reader(&int, r_id))
                } else {
                    match (to_raw.as_deref(), r_id) {
                        (Some(t), ResolvedIdentity::LiteralHandle(h)) => t == h,
                        (Some(t), ResolvedIdentity::Entity(e)) => t == e,
                        _ => false,
                    }
                };
                if !msg_ok {
                    continue;
                }
            }
        }
        permitted.insert(id);
    }

    // Apply live `EdgeKind::Withdraws` edges (from non-quarantined, known-at-as_of records) fail-closed.
    let mut withdrawn_by_edge = Set::new();
    for (&src_id, ctx) in &snap.graph.nodes {
        let Some(src_rec) = snap.records.get(&src_id) else {
            continue;
        };
        if src_rec.payload == "[REDACTED]" || is_withdrawn_current(&snap.graph, src_id) {
            continue;
        }
        let src_opt = snap.graph.sources.get(&src_rec.source).map(String::as_str);
        if inspect_untrusted_text(&src_rec.payload, None, src_opt, Some(&ctx.provenance))
            ["quarantined"]
            .as_bool()
            .unwrap_or(false)
        {
            continue;
        }
        if let Some(as_of) = as_of_unix {
            let known_ts = snap
                .graph
                .bitemporal
                .get(&src_id)
                .and_then(|b| b.temporal.known_at.as_ref().and_then(|p| p.timestamp))
                .or_else(|| node_timestamp_i64(snap, src_id));
            if known_ts.is_some_and(|k| k > as_of) {
                continue;
            }
        }
        for e in &ctx.edges {
            if EdgeKind::classify(&e.kind) == EdgeKind::Withdraws && e.target != src_id {
                for member in crate::bitemporal::logical_assertion_members(&snap.graph, e.target) {
                    withdrawn_by_edge.insert(member);
                }
                withdrawn_by_edge.insert(e.target);
            }
        }
    }
    for wid in &withdrawn_by_edge {
        if permitted.remove(wid) {
            denied_or_redacted += 1;
        }
    }

    // Detect live `EdgeKind::Supersedes` and bitemporal `GuidanceStatus::Superseded` strictly within
    // the permitted set so hidden-scope notes never leak through `superseded_by` or scoring.
    // Simultaneously detect same-scope inaccessible/revoked supersessors (`restricted_superseded_ids`)
    // WITHOUT leaking their IDs, payloads, or cross-project existence (#170 / #243 revoked control).
    let mut superseded_by_map: Map<u32, Vec<u32>> = Map::new();
    let mut restricted_superseded_ids: Set<u32> = Set::new();

    for (&src_id, ctx) in &snap.graph.nodes {
        let Some(src_rec) = snap.records.get(&src_id) else {
            continue;
        };
        if is_withdrawn_current(&snap.graph, src_id) || withdrawn_by_edge.contains(&src_id) {
            continue;
        }
        let src_opt = snap.graph.sources.get(&src_rec.source).map(String::as_str);
        if inspect_untrusted_text(&src_rec.payload, None, src_opt, Some(&ctx.provenance))
            ["quarantined"]
            .as_bool()
            .unwrap_or(false)
        {
            continue;
        }
        if let Some(as_of) = as_of_unix {
            let known_ts = snap
                .graph
                .bitemporal
                .get(&src_id)
                .and_then(|b| b.temporal.known_at.as_ref().and_then(|p| p.timestamp))
                .or_else(|| node_timestamp_i64(snap, src_id));
            if known_ts.is_some_and(|k| k > as_of) {
                continue;
            }
        }
        let src_is_permitted = permitted.contains(&src_id);
        let src_conflicting_project = node_belongs_to_conflicting_project(snap, src_id, project);
        for e in &ctx.edges {
            if EdgeKind::classify(&e.kind).is_supersession()
                && e.target != src_id
                && permitted.contains(&e.target)
            {
                if src_is_permitted {
                    superseded_by_map.entry(e.target).or_default().push(src_id);
                } else if !src_conflicting_project {
                    // Same-scope (or unscoped) correction exists whose access was revoked/restricted/redacted.
                    // Never leak `src_id`; mark `e.target` as applicability-uncertain!
                    restricted_superseded_ids.insert(e.target);
                }
            }
        }
    }
    for &id in &permitted {
        if let Some(GuidanceStatus::Superseded { by, .. }) =
            snap.graph.bitemporal.get(&id).map(|b| &b.status)
        {
            if *by != id {
                if permitted.contains(by) {
                    superseded_by_map.entry(id).or_default().push(*by);
                } else if !node_belongs_to_conflicting_project(snap, *by, project) {
                    restricted_superseded_ids.insert(id);
                }
            }
        }
    }
    for v in superseded_by_map.values_mut() {
        v.sort_unstable();
        v.dedup();
    }
    // If a permitted supersessor already makes supersession visible, remove from restricted-only set.
    restricted_superseded_ids.retain(|id| !superseded_by_map.contains_key(id));

    let mut active_supersessors = Set::new();
    for sups in superseded_by_map.values() {
        for &sid in sups {
            if !superseded_by_map.contains_key(&sid) {
                active_supersessors.insert(sid);
            }
        }
    }

    (
        permitted,
        denied_or_redacted,
        superseded_by_map,
        active_supersessors,
        restricted_superseded_ids,
        withdrawn_by_edge,
    )
}

fn is_node_superseded(
    snap: &Snapshot,
    id: u32,
    superseded_by_map: &Map<u32, Vec<u32>>,
) -> bool {
    superseded_by_map
        .get(&id)
        .is_some_and(|v| !v.is_empty())
        || snap
            .records
            .get(&id)
            .is_some_and(|r| r.metadata.get(Field::MaintenanceState) == Some(MaintenanceState::Superseded.into()))
        || matches!(
            snap.graph.bitemporal.get(&id).map(|b| &b.status),
            Some(GuidanceStatus::Superseded { .. })
        )
}

fn commitment_state_in_snapshot(
    snap: &Snapshot,
    permitted_ids: &Set<u32>,
    superseded_by_map: &Map<u32, Vec<u32>>,
    id: u32,
    as_of_u64: u64,
) -> (&'static str, Vec<u32>, Option<u32>) {
    // Only explicit live `EdgeKind::Contradicts` edges dispute a commitment or its settlement
    // event (never an unlinked semantic heuristic matching opposite words like "provision" vs "cancelled").
    let mut explicitly_disputed: Set<u32> = Set::new();
    for &src_id in permitted_ids {
        if is_node_superseded(snap, src_id, superseded_by_map) {
            continue;
        }
        if let Some(ctx) = snap.graph.nodes.get(&src_id) {
            for e in &ctx.edges {
                if permitted_ids.contains(&e.target) && EdgeKind::classify(&e.kind).is_contradiction()
                {
                    explicitly_disputed.insert(src_id);
                    explicitly_disputed.insert(e.target);
                }
            }
        }
    }
    let labels = node_labels_lower(snap, id);
    let due = node_single_label_field(&labels, "due:").and_then(|s| s.parse::<u64>().ok());
    let mut state = "waiting";
    let mut evidence = Vec::new();
    let mut events: Vec<(i64, u32, &str)> = Vec::new();
    for &src_id in permitted_ids {
        if src_id == id || is_node_superseded(snap, src_id, superseded_by_map) {
            continue;
        }
        if let Some(ctx) = snap.graph.nodes.get(&src_id) {
            let ts = node_timestamp_i64(snap, src_id).unwrap_or(0);
            for e in &ctx.edges {
                if e.target == id
                    && matches!(e.kind.as_str(), "fulfills" | "cancels" | "reschedules")
                {
                    events.push((ts, src_id, e.kind.as_str()));
                }
            }
        }
    }
    events.sort_by_key(|(ts, sid, _)| (*ts, *sid));
    let mut eff_due = due;
    for (_, child, kind) in events {
        if explicitly_disputed.contains(&child) {
            continue;
        }
        match kind {
            "fulfills" => {
                state = "fulfilled";
                evidence.push(child);
            }
            "cancels" => {
                state = "cancelled";
                evidence.push(child);
            }
            "reschedules" if state == "waiting" => {
                let child_lbls = node_labels_lower(snap, child);
                if let Some(d) =
                    node_single_label_field(&child_lbls, "due:").and_then(|s| s.parse::<u64>().ok())
                {
                    eff_due = Some(d);
                }
                evidence.push(child);
            }
            _ => {}
        }
    }
    if state == "waiting" && eff_due.is_some_and(|d| as_of_u64 > 0 && d < as_of_u64) {
        state = "overdue";
    }
    if explicitly_disputed.contains(&id) {
        state = "disputed";
    }
    // Originating request citation: explicit outgoing `derived_from` / `supported_by` / `informed_by`
    // pointing to a permitted request node if present.
    let originating_node = snap.graph.nodes.get(&id).and_then(|ctx| {
        ctx.edges
            .iter()
            .find(|e| {
                permitted_ids.contains(&e.target)
                    && matches!(
                        EdgeKind::classify(&e.kind),
                        EdgeKind::DerivedFrom | EdgeKind::SupportedBy | EdgeKind::InformedBy
                    )
            })
            .map(|e| e.target)
    });
    (state, evidence, originating_node)
}

#[allow(clippy::too_many_arguments)]
fn build_reliance_recovery(
    snap: &Snapshot,
    commit: &str,
    store_hash: Option<&str>,
    raw_store_id: Option<&str>,
    selection_digest: &str,
    permitted_ids: &Set<u32>,
    superseded_by_map: &Map<u32, Vec<u32>>,
    restricted_superseded_ids: &Set<u32>,
    withdrawn_by_edge: &Set<u32>,
    disputed_node_ids: &Set<u32>,
    prior_snap_opt: Option<(&str, &Snapshot, &Set<u32>, &Map<u32, Vec<u32>>)>,
    delivered_items_snapshot: &[(u32, String)],
    req: &ScopedContextPackRequest,
) -> Result<JsonValue> {
    // (a) What was delivered — strictly descriptive of delivery/exposure, NEVER proves reliance or truth!
    // Storeless deliveries (`store == None`) MUST stay unbound (`store: null`, `store_matches_current: false`)
    // and never be silently assigned to the inspected store (#243).
    let mut delivered_facts: Vec<JsonValue> = Vec::new();
    for d in &req.delivered_evidence {
        let store_matches = match d.store.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
            Some(s) => store_binding_matches(s, store_hash, raw_store_id),
            None => false,
        };
        delivered_facts.push(json!({
            "store": d.store.clone(),
            "store_matches_current": store_matches,
            "pinned_revision": d.revision,
            "node_id": d.node_id,
            "record_sha256": d.record_sha256,
            "selection_digest": d.selection_digest,
            "recipient": d.recipient,
            "budget_items": d.budget_items,
            "source": "caller_delivery_receipt",
            "proves_reliance": false,
            "proves_truth": false,
            "grants_authority": false,
        }));
    }
    for (nid, digest) in delivered_items_snapshot {
        delivered_facts.push(json!({
            "store": store_hash,
            "store_matches_current": true,
            "pinned_revision": commit,
            "node_id": nid,
            "record_sha256": digest,
            "selection_digest": selection_digest,
            "budget_items": req.max_items,
            "source": "current_handoff_delivery",
            "proves_reliance": false,
            "proves_truth": false,
            "grants_authority": false,
        }));
    }

    // (b) What each decision actually required — strictly from explicit typed edges; unknown stays unknown!
    let mut decision_requirements: Vec<JsonValue> = Vec::new();
    let mut review_candidates: Vec<JsonValue> = Vec::new();
    let mut unchanged_citation_decisions: Vec<JsonValue> = Vec::new();
    let mut unknown_reliance_decisions: Vec<JsonValue> = Vec::new();

    for &id in permitted_ids {
        let rec = &snap.records[&id];
        let ctx = &snap.graph.nodes[&id];
        let labels = node_labels_lower(snap, id);
        let is_decision = rec.metadata.get(Field::NodeKind) == Some(NodeKind::Decision.into())
            || labels.contains("decision");
        if !is_decision || is_node_superseded(snap, id, superseded_by_map) {
            continue;
        }

        let mut explicit_deps: Vec<JsonValue> = Vec::new();
        let mut advisory_cites: Vec<JsonValue> = Vec::new();
        let mut restricted_dep_count = 0usize;
        let mut changed_dep_candidates: Vec<JsonValue> = Vec::new();
        let mut cited_changed_premise = false;

        for e in &ctx.edges {
            let kind = EdgeKind::classify(&e.kind);
            if kind.propagates_dependency() {
                if permitted_ids.contains(&e.target) {
                    let target_digest = record_digest(snap, e.target)?;
                    let target_sup = is_node_superseded(snap, e.target, superseded_by_map);
                    let target_restricted_sup = restricted_superseded_ids.contains(&e.target);
                    let target_disputed = disputed_node_ids.contains(&e.target);
                    let target_sups = superseded_by_map
                        .get(&e.target)
                        .cloned()
                        .unwrap_or_default();

                    explicit_deps.push(json!({
                        "reliance_kind": "explicit_dependency",
                        "target_node_id": e.target,
                        "target_record_sha256": target_digest,
                        "edge_kind": e.kind,
                        "canonical_kind": kind.canonical_name(),
                        "reason": e.reason,
                        "asserted_by": e.asserted_by,
                        "evidence_ref": e.evidence_ref,
                        "source_revision": e.source_revision,
                    }));

                    let changed_since = match prior_snap_opt {
                        Some((_, prior_snap, prior_perm, prior_sup)) => {
                            let was_sup = prior_perm.contains(&e.target)
                                && is_node_superseded(prior_snap, e.target, prior_sup);
                            (!was_sup && target_sup)
                                || target_restricted_sup
                                || target_disputed
                                || (prior_perm.contains(&e.target)
                                    && record_digest(prior_snap, e.target).ok()
                                        != Some(target_digest.clone()))
                        }
                        None => target_sup || target_restricted_sup || target_disputed,
                    };

                    if changed_since {
                        let current_disposition = if target_restricted_sup {
                            "uncertain_revoked_evidence"
                        } else if target_sup {
                            "superseded"
                        } else if target_disputed {
                            "disputed"
                        } else {
                            "changed"
                        };
                        let orig_premise = match prior_snap_opt {
                            Some((p_rev, p_snap, p_perm, _)) if p_perm.contains(&e.target) => json!({
                                "revision": p_rev,
                                "node_id": e.target,
                                "record_sha256": record_digest(p_snap, e.target).ok(),
                                "payload": p_snap.records.get(&e.target).map(|r| r.payload.as_str()),
                                "source": node_source_str(p_snap, e.target),
                            }),
                            _ => json!({
                                "revision": e.source_revision.as_deref().unwrap_or(commit),
                                "node_id": e.target,
                                "record_sha256": target_digest,
                                "payload": snap.records.get(&e.target).map(|r| r.payload.as_str()),
                                "source": node_source_str(snap, e.target),
                            }),
                        };
                        let current_premise_payload = target_sups
                            .first()
                            .and_then(|sid| snap.records.get(sid))
                            .map(|r| r.payload.as_str());
                        changed_dep_candidates.push(json!({
                            "candidate_id": id,
                            "candidate_record_sha256": record_digest(snap, id)?,
                            "candidate_payload": rec.payload,
                            "reliance_kind": "explicit_dependency",
                            "premise_node_id": e.target,
                            "original_premise": orig_premise,
                            "current_disposition": current_disposition,
                            "superseded_by": target_sups,
                            "current_premise_payload": current_premise_payload,
                            "evidence_revoked": target_restricted_sup,
                            "witness_path": [{
                                "from": id,
                                "to": e.target,
                                "edge_kind": e.kind,
                                "canonical_kind": kind.canonical_name(),
                                "reason": e.reason,
                                "asserted_by": e.asserted_by,
                                "evidence_ref": e.evidence_ref,
                                "source_revision": e.source_revision,
                            }],
                            "decision_reversed": false,
                            "authority_changed": false,
                        }));
                    }
                } else {
                    // Target was withdrawn, redacted, or access-revoked: fail closed without
                    // leaking restricted target text/source; surface review candidate honestly!
                    let target_withdrawn = withdrawn_by_edge.contains(&e.target)
                        || is_withdrawn_current(&snap.graph, e.target);
                    let target_conflicting_proj =
                        node_belongs_to_conflicting_project(snap, e.target, req.project.as_deref());
                    if !target_conflicting_proj {
                        restricted_dep_count += 1;
                        let disposition = if target_withdrawn {
                            "withdrawn"
                        } else {
                            "uncertain_revoked_evidence"
                        };
                        changed_dep_candidates.push(json!({
                            "candidate_id": id,
                            "candidate_record_sha256": record_digest(snap, id)?,
                            "candidate_payload": rec.payload,
                            "reliance_kind": "explicit_dependency",
                            "premise_node_id": if target_withdrawn { json!(e.target) } else { JsonValue::Null },
                            "original_premise": {
                                "revision": e.source_revision.as_deref().unwrap_or(commit),
                                "redacted_or_revoked": !target_withdrawn,
                                "withdrawn": target_withdrawn,
                            },
                            "current_disposition": disposition,
                            "superseded_by": [],
                            "current_premise_payload": JsonValue::Null,
                            "evidence_revoked": !target_withdrawn,
                            "witness_path": [{
                                "from": id,
                                "to": if target_withdrawn { json!(e.target) } else { JsonValue::Null },
                                "edge_kind": e.kind,
                                "canonical_kind": kind.canonical_name(),
                                "target_withheld": !target_withdrawn,
                            }],
                            "decision_reversed": false,
                            "authority_changed": false,
                        }));
                    }
                }
            } else if kind == EdgeKind::InformedBy {
                if permitted_ids.contains(&e.target) {
                    let target_changed = is_node_superseded(snap, e.target, superseded_by_map)
                        || restricted_superseded_ids.contains(&e.target)
                        || disputed_node_ids.contains(&e.target);
                    if target_changed {
                        cited_changed_premise = true;
                    }
                    advisory_cites.push(json!({
                        "reliance_kind": "advisory_citation",
                        "target_node_id": e.target,
                        "edge_kind": e.kind,
                        "canonical_kind": kind.canonical_name(),
                        "triggers_review": false,
                    }));
                } else if !node_belongs_to_conflicting_project(snap, e.target, req.project.as_deref()) {
                    cited_changed_premise = true;
                }
            }
        }

        let reliance_classification = if !explicit_deps.is_empty() || restricted_dep_count > 0 {
            "explicit_dependency"
        } else if !advisory_cites.is_empty() {
            "advisory_citation"
        } else {
            "unknown"
        };

        decision_requirements.push(json!({
            "decision_node_id": id,
            "decision_record_sha256": record_digest(snap, id)?,
            "reliance_kind": reliance_classification,
            "explicit_dependencies": explicit_deps,
            "advisory_citations": advisory_cites,
            "restricted_dependency_count": restricted_dep_count,
            "unknown_stays_unknown": true,
            "inferred_from_delivery": false,
        }));

        if !changed_dep_candidates.is_empty() {
            review_candidates.extend(changed_dep_candidates);
        } else if reliance_classification == "advisory_citation" {
            unchanged_citation_decisions.push(json!({
                "decision_node_id": id,
                "reliance_kind": "advisory_citation",
                "status": "unchanged",
                "requires_review": false,
                "cited_premise_changed": cited_changed_premise,
                "decision_reversed": false,
            }));
        } else if reliance_classification == "unknown" {
            unknown_reliance_decisions.push(json!({
                "decision_node_id": id,
                "reliance_kind": "unknown",
                "status": "unknown",
                "requires_review": false,
                "inferred_from_delivery": false,
            }));
        }
    }

    // (c) What a later verification established — non-transferable proof credit!
    // Credit applies ONLY when ALL FOUR (explicit store, revision, node_id, record_sha256) match
    // AND the check was actually performed (`check_id` non-empty and `verified_at` present, #170/#243).
    let mut verification_records: Vec<JsonValue> = Vec::new();
    for vc in &req.verification_claims {
        let mut mismatch_reasons: Vec<&'static str> = Vec::new();
        let store_ok = match vc.store.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
            Some(s) => store_binding_matches(s, store_hash, raw_store_id),
            None => {
                mismatch_reasons.push("store_unbound");
                false
            }
        };
        if !store_ok && !mismatch_reasons.contains(&"store_unbound") {
            mismatch_reasons.push("store_mismatch");
        }
        if vc.check_id.trim().is_empty() || vc.verified_at.is_none() {
            mismatch_reasons.push("unperformed_check");
        }
        let rev_ok = vc.revision == commit;
        if !rev_ok {
            mismatch_reasons.push("revision_mismatch");
        }
        let target_permitted = permitted_ids.contains(&vc.node_id);
        let actual_digest = if target_permitted {
            record_digest(snap, vc.node_id).ok()
        } else {
            None
        };
        if !target_permitted {
            mismatch_reasons.push("node_unavailable_or_revoked");
        } else if actual_digest.as_deref() != Some(vc.record_sha256.as_str()) {
            mismatch_reasons.push("record_digest_mismatch");
        }
        let applies = mismatch_reasons.is_empty();
        let credit_granted = applies && vc.outcome.eq_ignore_ascii_case("passed");
        verification_records.push(json!({
            "check_id": vc.check_id,
            "claimed_store": vc.store,
            "claimed_revision": vc.revision,
            "inspected_revision": commit,
            "node_id": if target_permitted { json!(vc.node_id) } else { JsonValue::Null },
            "claimed_record_sha256": vc.record_sha256,
            "outcome": vc.outcome,
            "verified_at": vc.verified_at,
            "applies_to_inspected_revision": applies,
            "credit_granted": credit_granted,
            "credit_transferred": false,
            "credit_transferable": false,
            "status": if credit_granted {
                "verified_for_exact_revision"
            } else if applies {
                "checked_not_passed"
            } else {
                "unverified_at_inspected_revision"
            },
            "mismatch_reasons": mismatch_reasons,
        }));
    }

    Ok(json!({
        "store": store_hash,
        "inspected_revision": commit,
        "facts_strictly_separated": true,
        "credit_transferable": false,
        "delivered_facts": delivered_facts,
        "decision_requirements": decision_requirements,
        "verification_status": verification_records,
        "review_candidates": review_candidates,
        "unchanged_citation_decisions": unchanged_citation_decisions,
        "unknown_reliance_decisions": unknown_reliance_decisions,
    }))
}

/// Checks whether the caller's policy scope (`max_sensitivity`, `grant` at `grant_now`,
/// `project`, `role`, `grant_expired_or_denied`, and non-redaction) authorizes visibility
/// of `id` independently of withdrawal or retention expiry.
/// Prevents withdrawn/expired restricted `NodeKind::Reference` entries, withdrawn linked
/// targets, or unauthorized IBC sibling arrays from leaking node IDs or existence.
#[allow(clippy::too_many_arguments)]
fn node_policy_authorized_ignoring_lifecycle(
    snap: &Snapshot,
    id: u32,
    max_sensitivity: Option<u8>,
    grant: Option<&LibrarianGrant>,
    grant_now: i64,
    grant_expired_or_denied: bool,
    project: Option<&str>,
    role: Option<&str>,
) -> bool {
    if grant_expired_or_denied {
        return false;
    }
    let Some(rec) = snap.records.get(&id) else {
        return false;
    };
    if rec.payload == "[REDACTED]" {
        return false;
    }
    let labels = node_labels_lower(snap, id);
    if let Some(proj) = project {
        let target = format!("project:{}", proj.trim().to_ascii_lowercase());
        if !labels.contains(&target) {
            return false;
        }
    }
    if let Some(max_s) = max_sensitivity {
        let allowed = rec
            .metadata
            .get(Field::Sensitivity)
            .is_some_and(|v| v.code() <= max_s);
        if !allowed {
            return false;
        }
    }
    if labels.iter().any(|l| l.starts_with("role:")) {
        let norm_role = role.map(|r| r.trim().to_ascii_lowercase());
        let matches_role = norm_role
            .as_deref()
            .is_some_and(|r| node_single_label_field(&labels, "role:").as_deref() == Some(r));
        if !matches_role {
            return false;
        }
    }
    if let Some(g) = grant {
        let proj = labels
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
        let sensitivity = rec
            .metadata
            .get(Field::Sensitivity)
            .map(|v| v.code())
            .unwrap_or(3);
        let boundary = SourceAccessBoundary {
            store_id: None,
            root_id: Some(format!("node:{id}")),
            project: proj,
            is_personal,
            allowed_audiences,
            sensitivity,
            ..Default::default()
        };
        if !g.permits_source(&boundary, grant_now, LibrarianAction::Disclose) {
            return false;
        }
    }
    true
}

#[allow(clippy::too_many_arguments)]
fn build_portable_references_summary(
    snap: &Snapshot,
    commit: &str,
    all_aux: &Map<u32, crate::engine::AuxiliaryRecord>,
    permitted_ids: &Set<u32>,
    superseded_by_map: &Map<u32, Vec<u32>>,
    restricted_superseded_ids: &Set<u32>,
    withdrawn_by_edge: &Set<u32>,
    max_sensitivity: Option<u8>,
    grant: Option<&LibrarianGrant>,
    grant_now: i64,
    grant_expired_or_denied: bool,
    project: Option<&str>,
    role: Option<&str>,
    now: i64,
) -> (Vec<JsonValue>, Vec<JsonValue>) {
    let mut walkthroughs = Vec::new();
    let mut investigations = Vec::new();
    if grant_expired_or_denied {
        return (walkthroughs, investigations);
    }

    for (&id, rec) in &snap.records {
        let is_ref_kind = rec.metadata.get(Field::NodeKind) == Some(NodeKind::Reference.into());
        if !is_ref_kind {
            continue;
        }
        let labels = node_labels_lower(snap, id);
        if node_belongs_to_conflicting_project(snap, id, project) {
            continue;
        }
        let is_walkthrough = labels.contains("walkthrough")
            || labels.contains("guided-walkthrough")
            || all_aux
                .get(&id)
                .is_some_and(|a| a.metadata.contains_key("walkthrough_version"));
        let is_investigation = labels.contains("investigation")
            || labels.contains("incident-investigation")
            || all_aux
                .get(&id)
                .is_some_and(|a| a.metadata.contains_key("query_version"));
        if !is_walkthrough && !is_investigation {
            continue;
        }

        let is_permitted = permitted_ids.contains(&id);
        let is_withdrawn = withdrawn_by_edge.contains(&id) || is_withdrawn_current(&snap.graph, id);
        let is_expired = now > 0
            && snap
                .graph
                .bitemporal
                .get(&id)
                .and_then(|b| b.retention_until)
                .is_some_and(|ret| now >= ret);
        if !is_permitted {
            // Disclose withdrawn/expired status ONLY if the caller's policy scope (sensitivity,
            // grant, project, role) authorizes visibility of this reference prior to withdrawal/expiry.
            let lifecycle_disclosable = (is_withdrawn || is_expired)
                && node_policy_authorized_ignoring_lifecycle(
                    snap,
                    id,
                    max_sensitivity,
                    grant,
                    grant_now,
                    grant_expired_or_denied,
                    project,
                    role,
                );
            if !lifecycle_disclosable {
                continue;
            }
        }

        let aux = all_aux.get(&id);
        let avail = aux
            .and_then(|a| a.metadata.get("locator_availability").and_then(JsonValue::as_str))
            .unwrap_or("available");
        let is_sup = is_permitted && is_node_superseded(snap, id, superseded_by_map);
        let is_uncertain = is_permitted && restricted_superseded_ids.contains(&id);
        let ref_status = if is_withdrawn {
            "withdrawn"
        } else if is_expired {
            "expired"
        } else if avail.contains("missing") {
            "missing"
        } else if avail.contains("unavailable") || avail.contains("deleted") {
            "unavailable"
        } else if is_uncertain {
            "uncertain"
        } else if is_sup {
            "corrected"
        } else {
            "current"
        };

        let mut linked_sources: Vec<JsonValue> = Vec::new();
        let mut restricted_links_omitted = false;
        if is_permitted {
            if let Some(ctx) = snap.graph.nodes.get(&id) {
                for e in &ctx.edges {
                    if permitted_ids.contains(&e.target) {
                        let t_sup = is_node_superseded(snap, e.target, superseded_by_map);
                        linked_sources.push(json!({
                            "node_id": e.target,
                            "edge_kind": e.kind,
                            "status": if t_sup { "corrected" } else { "current" },
                            "superseded_by": superseded_by_map.get(&e.target).cloned().unwrap_or_default(),
                        }));
                    } else if (withdrawn_by_edge.contains(&e.target)
                        || is_withdrawn_current(&snap.graph, e.target))
                        && node_policy_authorized_ignoring_lifecycle(
                            snap,
                            e.target,
                            max_sensitivity,
                            grant,
                            grant_now,
                            grant_expired_or_denied,
                            project,
                            role,
                        )
                    {
                        linked_sources.push(json!({
                            "node_id": e.target,
                            "edge_kind": e.kind,
                            "status": "withdrawn",
                        }));
                    } else {
                        // Never leak restricted target ID or payload!
                        restricted_links_omitted = true;
                    }
                }
            }
        }

        let pinned_version = aux
            .and_then(|a| {
                a.metadata
                    .get("walkthrough_version")
                    .or_else(|| a.metadata.get("query_version"))
                    .or_else(|| a.metadata.get("route_version"))
                    .and_then(JsonValue::as_str)
            })
            .map(str::to_owned);
        let entry = json!({
            "node_id": id,
            "revision": commit,
            "node_kind": 6,
            "reference_status": ref_status,
            "pinned_version": pinned_version,
            "superseded_by": if is_permitted {
                superseded_by_map.get(&id).cloned().unwrap_or_default()
            } else {
                Vec::<u32>::new()
            },
            "payload": if is_permitted { Some(rec.payload.as_str()) } else { None },
            "has_outline": is_permitted && aux.and_then(|a| a.long_body.as_ref()).is_some(),
            "outline_locator": if is_permitted && aux.is_some() {
                Some(format!("note-data/aux/{id}.json"))
            } else {
                None
            },
            "linked_sources": linked_sources,
            "restricted_links_omitted": restricted_links_omitted,
            "canonical_knowledge": false,
            "grants_access": false,
            "requires_gui": false,
            "raw_telemetry_copied": false,
            "private_exported_by_default": false,
        });
        if is_walkthrough {
            walkthroughs.push(entry.clone());
        }
        if is_investigation {
            investigations.push(entry);
        }
    }

    (walkthroughs, investigations)
}

/// Build a compact, revision-pinned, budget-bounded session-start Context Pack (#170).
/// Delegates directly to `build_scoped_context_pack` while preserving 100% struct-literal
/// compatibility for `ContextPackRequest`.
pub fn build_context_pack(req: &ContextPackRequest) -> Result<JsonValue> {
    build_scoped_context_pack(&ScopedContextPackRequest::from(req))
}

/// Strictly-additive execution options for `build_scoped_context_pack_with_options`,
/// carrying an optional total serialized recipient payload ceiling (`max_payload_bytes`),
/// optional transport-wrapper extra fields (such as MCP `timed_out`/`partial_failure`)
/// accounted inside payload-budget convergence, and an optional deterministic `elapsed_ms`
/// override for invariance testing.
#[derive(Clone, Debug, Default)]
pub struct ContextPackExecutionOptions {
    pub max_payload_bytes: Option<usize>,
    pub extra_envelope_fields: Vec<(String, JsonValue)>,
    pub elapsed_ms_override: Option<u64>,
}

/// Canonical fixed-width worst-case `measured_cost_ms` placeholder (9 digits, covering up to
/// ~11.5 days) used to compute deterministic `canonical_payload_bytes` so selection and
/// exact-fit `max_payload_bytes` gating are 100% invariant to wall-clock timing jitter while
/// guaranteeing actual serialized wire bytes NEVER exceed `max_payload_bytes`.
const CANONICAL_MEASURED_COST_MS_PLACEHOLDER: u64 = 999_999_999;

/// Build a full bounded, role-scoped handoff view from one accepted snapshot (#170),
/// integrating `#169` IBC messages, `#176` commitments, `#171` withdrawals/corrections,
/// `#177` temporal aliases, `#178` derived index diagnostics, `#243` limit-one controls,
/// portable walkthrough/investigation references, and three-fact reliance recovery.
pub fn build_scoped_context_pack(req: &ScopedContextPackRequest) -> Result<JsonValue> {
    build_scoped_context_pack_with_payload_budget(req, None)
}

/// Strictly-additive variant of `build_scoped_context_pack` supporting an optional
/// total serialized recipient payload ceiling (`max_payload_bytes`, `#305`) while
/// preserving 100% struct-literal compatibility for both `ContextPackRequest` and
/// `ScopedContextPackRequest`.
pub fn build_scoped_context_pack_with_payload_budget(
    req: &ScopedContextPackRequest,
    max_payload_bytes: Option<usize>,
) -> Result<JsonValue> {
    build_scoped_context_pack_with_options(
        req,
        &ContextPackExecutionOptions {
            max_payload_bytes,
            ..Default::default()
        },
    )
}

/// Strictly-additive variant of `build_scoped_context_pack` accounting for optional
/// `max_payload_bytes`, transport envelope extra fields (e.g. MCP `timed_out`/`partial_failure`),
/// and deterministic `elapsed_ms` overrides.
pub fn build_scoped_context_pack_with_options(
    req: &ScopedContextPackRequest,
    options: &ContextPackExecutionOptions,
) -> Result<JsonValue> {
    let max_payload_bytes = options.max_payload_bytes;
    let started = Instant::now();
    let binding_ctx = read_local_store_binding_context(store_binding_from_git(None));
    let store_hash = binding_ctx.configured_store_binding_hash.clone();
    let raw_store_id = binding_ctx.configured_store_id_raw.clone();

    // Fail-closed revocation gate before reading any repository records.
    if req.host_authority_revoked {
        let elapsed_ms = options
            .elapsed_ms_override
            .unwrap_or_else(|| started.elapsed().as_millis() as u64);
        let mut revoked = json!({
            "schema_version": CONTEXT_PACK_SCHEMA_VERSION,
            "status": "denied_revoked",
            "access_denied": true,
            "store": store_hash,
            "revision": JsonValue::Null,
            "accepted_ancestry_verified": false,
            "truncated": false,
            "applicability_uncertain": true,
            "stable_facts": [],
            "open_disputes": [],
            "commitments": [],
            "session_summaries": [],
            "addressed_messages": [],
            "untrusted_data": true,
            "authority_to_act": false,
            "llm_invoked": false,
            "measured_cost_ms": elapsed_ms,
        });
        if let Some(obj) = revoked.as_object_mut() {
            for (k, v) in &options.extra_envelope_fields {
                obj.insert(k.clone(), v.clone());
            }
        }
        return Ok(revoked);
    }

    // Fail-closed store binding check (#169/#171).
    if let Some(ref exp_store) = req.expected_store_id {
        if !store_binding_matches(exp_store, store_hash.as_deref(), raw_store_id.as_deref()) {
            return Err(format!(
                "WRONG_STORE_ID: expected_store_id '{}' does not match active store binding",
                exp_store
            ));
        }
    }

    // Fail-closed authorized project boundary check (#169/#170).
    if let Some(ref auth_projs) = req.authorized_projects {
        let allowed: Set<String> = auth_projs
            .iter()
            .map(|p| p.trim().to_ascii_lowercase())
            .filter(|p| !p.is_empty())
            .collect();
        let req_proj = req
            .project
            .as_deref()
            .map(|p| p.trim().to_ascii_lowercase())
            .unwrap_or_default();
        if req_proj.is_empty() || !allowed.contains(&req_proj) {
            return Err(format!(
                "UNAUTHORIZED_PROJECT_SCOPE: project '{}' is not in authorized_projects",
                req_proj
            ));
        }
    }

    let as_of_unix = req
        .as_of
        .as_deref()
        .map(parse_as_of_unix)
        .transpose()?;
    let (commit, accepted_ancestry_verified) =
        verify_accepted_ancestry(&req.revision, req.accepted_tip.as_deref())?;

    let query_digest = sha256_hex(
        &serde_json::to_vec(&json!({
            "revision": commit,
            "project": req.project,
            "role": req.role,
            "recipient": req.recipient,
            "recipient_ref": req.recipient_ref,
            "alias": req.alias,
            "query": req.query,
            "max_sensitivity": req.max_sensitivity,
            "grant_scope_digest": req.grant.as_ref().map(|g| g.scope_digest()),
            "as_of_unix": as_of_unix,
            "since": req.since,
            "max_bytes": req.max_bytes,
            "max_payload_bytes": max_payload_bytes,
            "max_items": req.max_items,
            "excerpt_max_bytes": req.excerpt_max_bytes,
            "redact_omitted_counts": req.redact_omitted_counts,
            "include_ibc": req.include_ibc,
            "include_reliance": req.include_reliance,
            "include_references": req.include_references,
        }))
        .map_err(|e| format!("hash context pack query: {e}"))?,
    );

    let start_offset = match req.cursor.as_deref() {
        Some(tok) => decode_and_verify_cursor(tok, &commit, &query_digest)?.offset,
        None => 0,
    };

    let snap = Snapshot::load(&commit)?;
    let all_aux = load_all_auxiliary(&commit).unwrap_or_default();
    let grant_clock_missing = req.grant.is_some() && req.now_unix.is_none_or(|ts| ts < 0);
    let grant_now = match req.now_unix {
        Some(ts) if ts >= 0 => ts,
        _ if req.grant.is_some() => i64::MAX,
        Some(ts) => ts,
        None => 0,
    };
    let as_of_u64 = as_of_unix
        .and_then(|v| u64::try_from(v).ok())
        .or_else(|| req.now_unix.and_then(|n| u64::try_from(n).ok()).filter(|&n| n > 0))
        .unwrap_or(u64::MAX / 2);

    let raw_query_tokens: Vec<String> = req
        .query
        .as_deref()
        .map(tokenize)
        .unwrap_or_default();
    let filtered_query_tokens: Set<String> = raw_query_tokens
        .iter()
        .filter(|t| !is_context_stopword(t))
        .cloned()
        .collect();
    let query_tokens: Set<String> = if filtered_query_tokens.is_empty() {
        raw_query_tokens.into_iter().collect()
    } else {
        filtered_query_tokens
    };
    let query_stems: Set<String> = query_tokens.iter().map(|t| stem_token(t)).collect();

    let enforce_recipient_isolation = req.role.is_some() || req.recipient.is_some() || req.include_ibc;
    let (
        permitted_ids,
        denied_or_redacted,
        superseded_by_map,
        active_supersessors,
        restricted_superseded_ids,
        withdrawn_by_edge,
    ) = collect_permitted_scope(
        &snap,
        &commit,
        req.max_sensitivity,
        req.grant.as_ref(),
        grant_now,
        req.project.as_deref(),
        as_of_unix,
        req.role.as_deref(),
        req.recipient.as_deref(),
        req.recipient_ref.as_deref(),
        enforce_recipient_isolation,
    );

    // Optional `since` revision delta ("what changed since my last visit?"), rebuilding safely
    // with explicit `unknown_history` if the checkpoint is outside accepted history.
    let mut checkpoint: &'static str = "none";
    let mut unknown_history = false;
    let mut history_note: Option<&'static str> = None;
    let mut delta_since_oid: Option<String> = None;
    let mut delta_added: Vec<u32> = Vec::new();
    let mut delta_updated: Vec<u32> = Vec::new();
    let mut delta_superseded_or_withdrawn: Vec<u32> = Vec::new();
    let mut delta_withdrawals: Vec<u32> = Vec::new();
    let mut delta_invalidated_decisions: Vec<u32> = Vec::new();
    let mut delta_commitments_fulfilled: Vec<u32> = Vec::new();
    let mut delta_commitments_cancelled: Vec<u32> = Vec::new();
    let mut item_change_map: Map<u32, &'static str> = Map::new();
    let mut prior_bundle: Option<(String, Snapshot, Set<u32>, Map<u32, Vec<u32>>)> = None;

    if let Some(ref since_raw) = req.since {
        let valid_prior = revision(since_raw)
            .ok()
            .filter(|oid| git(&["merge-base", "--is-ancestor", oid, &commit], &[]).is_ok())
            .and_then(|oid| Snapshot::load(&oid).ok().map(|ps| (oid, ps)));

        if let Some((since_oid, prior_snap)) = valid_prior {
            checkpoint = "accepted";
            delta_since_oid = Some(since_oid.clone());
            let (prior_permitted, _, prior_sup_map, _, _, _) = collect_permitted_scope(
                &prior_snap,
                &since_oid,
                req.max_sensitivity,
                req.grant.as_ref(),
                grant_now,
                req.project.as_deref(),
                as_of_unix,
                req.role.as_deref(),
                req.recipient.as_deref(),
                req.recipient_ref.as_deref(),
                enforce_recipient_isolation,
            );
            for &id in &permitted_ids {
                let now_sup = is_node_superseded(&snap, id, &superseded_by_map);
                if !prior_permitted.contains(&id) {
                    delta_added.push(id);
                    item_change_map.insert(id, "added");
                } else {
                    let was_sup = is_node_superseded(&prior_snap, id, &prior_sup_map);
                    if !was_sup && now_sup {
                        delta_superseded_or_withdrawn.push(id);
                        item_change_map.insert(id, "superseded");
                        let lbls = node_labels_lower(&snap, id);
                        let is_dec = lbls.contains("decision")
                            || snap
                                .records
                                .get(&id)
                                .is_some_and(|r| r.metadata.get(Field::NodeKind) == Some(NodeKind::Decision.into()));
                        if is_dec {
                            delta_invalidated_decisions.push(id);
                        }
                    } else if record_digest(&snap, id).ok() != record_digest(&prior_snap, id).ok() {
                        delta_updated.push(id);
                        item_change_map.insert(id, "updated");
                    } else {
                        item_change_map.insert(id, "unchanged");
                    }
                }
            }
            for &pid in &prior_permitted {
                let was_sup = is_node_superseded(&prior_snap, pid, &prior_sup_map);
                if !permitted_ids.contains(&pid) && !was_sup {
                    delta_superseded_or_withdrawn.push(pid);
                    if withdrawn_by_edge.contains(&pid) || is_withdrawn_current(&snap.graph, pid) {
                        delta_withdrawals.push(pid);
                    }
                    let lbls = node_labels_lower(&prior_snap, pid);
                    let is_dec = lbls.contains("decision")
                        || prior_snap
                            .records
                            .get(&pid)
                            .is_some_and(|r| r.metadata.get(Field::NodeKind) == Some(NodeKind::Decision.into()));
                    if is_dec {
                        delta_invalidated_decisions.push(pid);
                    }
                }
            }
            delta_added.sort_unstable();
            delta_updated.sort_unstable();
            delta_superseded_or_withdrawn.sort_unstable();
            delta_superseded_or_withdrawn.dedup();
            delta_withdrawals.sort_unstable();
            delta_withdrawals.dedup();
            delta_invalidated_decisions.sort_unstable();
            delta_invalidated_decisions.dedup();
            prior_bundle = Some((since_oid, prior_snap, prior_permitted, prior_sup_map));
        } else {
            checkpoint = "rebuilt";
            unknown_history = true;
            history_note = Some("checkpoint_outside_accepted_history");
        }
    }

    // Active disputes (filtered to reader's scope and `as_of`).
    let disputes = list_disputes_in_snapshot(
        &snap,
        &DisputeQuery {
            revision: commit.clone(),
            accepted_tip: req.accepted_tip.clone(),
            dispute_id: None,
            node_id: None,
            participant: None,
            subject: None,
            project: req.project.clone(),
            state: None,
            as_of_valid: as_of_unix,
            as_of_known: as_of_unix,
            max_sensitivity: req.max_sensitivity,
            grant: req.grant.clone(),
            include_unlinked_semantic: true,
            limit: None,
        },
        &commit,
        accepted_ancestry_verified,
    )
    .map(|d| d.disputes)
    .unwrap_or_default();
    let disputed_node_ids: Set<u32> = disputes
        .iter()
        .flat_map(|d| d.sides.iter().map(|s| s.node_id))
        .filter(|id| permitted_ids.contains(id))
        .collect();

    // Propagate uncertainty to derived summaries that cite/derive from a superseded,
    // applicability-uncertain, or withdrawn/redacted source record (1-hop, 2-hop, N-hop, #252/#243).
    let mut derived_uncertain_ids: Set<u32> = Set::new();
    let mut derived_from_superseded_ids: Set<u32> = Set::new();
    let derived_from_withdrawn_ids: Set<u32> =
        crate::shared_origins::detect_derived_nodes_losing_basis(&snap, &withdrawn_by_edge);
    derived_uncertain_ids.extend(derived_from_withdrawn_ids.iter().copied());
    // Also detect nodes whose direct supersessor was owner-suppressed (`Attention::Dismissed`),
    // distinct from sensitivity-restricted supersessors so forgetting latest never revives older
    // predecessors as `current_answer` (#298, #251).
    let mut dismissed_superseded_ids: Set<u32> = Set::new();
    for (&src_id, ctx) in &snap.graph.nodes {
        if !matches!(snap.graph.attention.get(&src_id), Some(Attention::Dismissed)) {
            continue;
        }
        if is_withdrawn_current(&snap.graph, src_id) || withdrawn_by_edge.contains(&src_id) {
            continue;
        }
        for e in &ctx.edges {
            if EdgeKind::classify(&e.kind).is_supersession() && permitted_ids.contains(&e.target) {
                dismissed_superseded_ids.insert(e.target);
            }
        }
    }
    for &id in &permitted_ids {
        let rec = &snap.records[&id];
        let labels = node_labels_lower(&snap, id);
        let is_derived_or_sum = labels.contains("session-summary")
            || labels.contains("summary")
            || labels.contains("derived-observation")
            || labels.contains("historical-speculative")
            || matches!(
                rec.metadata.get(Field::DerivationKind),
                Some(crate::Value::DerivationKind(
                    DerivationKind::Inferred | DerivationKind::Synthesized
                ))
            );
        if !is_derived_or_sum {
            continue;
        }
        if let Some(ctx) = snap.graph.nodes.get(&id) {
            for e in &ctx.edges {
                if matches!(
                    EdgeKind::classify(&e.kind),
                    EdgeKind::DerivedFrom
                        | EdgeKind::DependsOn
                        | EdgeKind::InformedBy
                        | EdgeKind::SupportedBy
                ) {
                    if restricted_superseded_ids.contains(&e.target) {
                        derived_uncertain_ids.insert(id);
                    }
                    if is_node_superseded(&snap, e.target, &superseded_by_map) {
                        derived_from_superseded_ids.insert(id);
                    }
                }
            }
        }
    }

    // Track `#176` commitment states & fulfilled/cancelled deltas since checkpoint.
    let mut commitment_entries: Vec<JsonValue> = Vec::new();
    for &id in &permitted_ids {
        let labels = node_labels_lower(&snap, id);
        if !(labels.contains("commitment") || labels.contains("profile:commitment")) {
            continue;
        }
        let (cur_state, ev_ids, orig_node) = commitment_state_in_snapshot(
            &snap,
            &permitted_ids,
            &superseded_by_map,
            id,
            as_of_u64,
        );
        let prior_state = prior_bundle.as_ref().and_then(|(_, ps, pp, psm)| {
            pp.contains(&id).then(|| {
                commitment_state_in_snapshot(ps, pp, psm, id, as_of_u64).0
            })
        });
        let delta_label = match (prior_state, cur_state) {
            (None, _) if prior_bundle.is_some() => "added",
            (Some(ps), "fulfilled") if ps != "fulfilled" => {
                delta_commitments_fulfilled.push(id);
                "fulfilled_since_checkpoint"
            }
            (Some(ps), "cancelled") if ps != "cancelled" => {
                delta_commitments_cancelled.push(id);
                "cancelled_since_checkpoint"
            }
            (Some(_), _) => "unchanged",
            (None, _) => "current",
        };
        commitment_entries.push(json!({
            "node_id": id,
            "state": cur_state,
            "delta_state": delta_label,
            "owner": node_single_label_field(&labels, "owner:"),
            "due": node_single_label_field(&labels, "due:").and_then(|s| s.parse::<u64>().ok()),
            "originating_request": {
                "node_id": orig_node,
                "source": node_source_str(&snap, orig_node.unwrap_or(id)),
                "revision": commit,
            },
            "settlement_evidence_ids": ev_ids,
        }));
    }
    delta_commitments_fulfilled.sort_unstable();
    delta_commitments_cancelled.sort_unstable();

    struct ScoredCandidate {
        query_miss: bool,
        superseded: bool,
        blocked_from_current_answer: bool,
        is_derived_or_summary: bool,
        score: i64,
        id: u32,
        tier: &'static str,
        current_applicability: &'static str,
        applicability_uncertain: bool,
        record_role: &'static str,
        item: JsonValue,
    }

    let mut scored: Vec<ScoredCandidate> = Vec::new();
    let mut any_applicability_uncertain = !restricted_superseded_ids.is_empty();

    for &id in &permitted_ids {
        let rec = &snap.records[&id];
        let labels = node_labels_lower(&snap, id);
        let ctx = &snap.graph.nodes[&id];
        let is_summary = labels.contains("session-summary") || labels.contains("summary");
        let tier = if is_summary {
            "session_summary"
        } else if disputed_node_ids.contains(&id) {
            "open_dispute"
        } else if labels.contains("commitment") || labels.contains("profile:commitment") {
            "commitment"
        } else {
            "stable_fact"
        };

        // Evidence-backed relevance scoring with exact + label + stem/approximate matching.
        let mut score: i64 = 10;
        let mut selection_reasons: Vec<&'static str> = Vec::new();
        let mut match_kind: &'static str = "none";

        if !query_tokens.is_empty() {
            let payload_toks: Set<String> = tokenize(&rec.payload).into_iter().collect();
            let mut label_toks: Set<String> = Set::new();
            for lbl in &labels {
                label_toks.insert(lbl.clone());
                for lt in tokenize(lbl) {
                    label_toks.insert(lt);
                }
            }
            let mut doc_toks: Set<String> = payload_toks.clone();
            doc_toks.extend(label_toks.iter().cloned());
            let doc_stems: Set<String> = doc_toks.iter().map(|t| stem_token(t)).collect();

            let mut exact_hits = 0usize;
            let mut approx_hits = 0usize;
            let mut matched_label = false;

            for qt in &query_tokens {
                let in_payload = payload_toks.contains(qt);
                let in_label = label_toks.contains(qt);
                if in_label {
                    matched_label = true;
                }
                if in_payload || in_label {
                    exact_hits += 1;
                } else {
                    let q_stem = stem_token(qt);
                    let stem_hit = !q_stem.is_empty()
                        && query_stems.contains(&q_stem)
                        && doc_stems.contains(&q_stem);
                    let fuzzy_hit = !stem_hit
                        && doc_toks
                            .iter()
                            .any(|dt| fuzzy_token_similarity(qt, dt) >= 0.60);
                    if stem_hit || fuzzy_hit {
                        approx_hits += 1;
                    }
                }
            }

            if exact_hits > 0 {
                match_kind = "exact";
                score += (exact_hits as i64) * 40;
                selection_reasons.push("exact_query_match");
                if matched_label {
                    score += 10;
                    selection_reasons.push("label_match");
                }
                if approx_hits > 0 {
                    score += (approx_hits as i64) * 20;
                    selection_reasons.push("approximate_query_match");
                }
            } else if approx_hits > 0 {
                match_kind = "approximate";
                score += (approx_hits as i64) * 28;
                selection_reasons.push("approximate_query_match");
            }
        }

        if disputed_node_ids.contains(&id) {
            score += 35;
            selection_reasons.push("active_dispute");
        }
        if rec.metadata.get(Field::Confidence) == Some(Confidence::Verified.into()) {
            score += 25;
            selection_reasons.push("verified_confidence");
        }
        if labels.contains("decision")
            || labels.contains("correction")
            || labels.contains("commitment")
            || active_supersessors.contains(&id)
        {
            score += 20;
            selection_reasons.push("decision_or_correction");
        }
        if let Some(&chg) = item_change_map.get(&id) {
            if chg == "added" {
                score += 12;
                selection_reasons.push("added_since_checkpoint");
            } else if chg == "updated" {
                score += 12;
                selection_reasons.push("updated_since_checkpoint");
            }
        }
        let superseded_by = superseded_by_map.get(&id).cloned().unwrap_or_default();
        let dismissed_sup = dismissed_superseded_ids.contains(&id);
        let superseded = is_node_superseded(&snap, id, &superseded_by_map) || dismissed_sup;
        let withdrawn_basis_lost = derived_from_withdrawn_ids.contains(&id);
        let derived_from_superseded = derived_from_superseded_ids.contains(&id);
        let stale_or_historical_speculative =
            rec.metadata.get(Field::MaintenanceState) == Some(MaintenanceState::Stale.into())
                || labels.contains("historical-speculative");
        let restricted_sup =
            restricted_superseded_ids.contains(&id) || derived_uncertain_ids.contains(&id);
        let blocked_from_current_answer = superseded
            || dismissed_sup
            || withdrawn_basis_lost
            || stale_or_historical_speculative
            || derived_from_superseded;
        if superseded {
            score -= 30;
            selection_reasons.push("superseded");
        }
        if withdrawn_basis_lost {
            score -= 40;
            selection_reasons.push("derived_basis_withdrawn");
        }
        if stale_or_historical_speculative {
            score -= 35;
            selection_reasons.push("stale_or_historical_speculative");
        }
        if derived_from_superseded {
            score -= 35;
            selection_reasons.push("derived_from_superseded");
        }
        if restricted_sup {
            any_applicability_uncertain = true;
            selection_reasons.push("applicability_uncertain");
        }
        if is_summary {
            score -= 10; // Stable facts outrank raw session summaries at equal relevance.
            selection_reasons.push("session_summary");
        }
        if snap.graph.attention.get(&id) == Some(&Attention::Active) {
            score += 5;
            selection_reasons.push("active_attention");
        }
        if selection_reasons.is_empty() {
            selection_reasons.push("scoped_baseline");
        }

        let record_role = match rec.metadata.get(Field::DerivationKind) {
            Some(crate::Value::DerivationKind(
                DerivationKind::Inferred | DerivationKind::Synthesized,
            )) => "derived_inference",
            Some(crate::Value::DerivationKind(
                DerivationKind::Original | DerivationKind::Extracted,
            )) => "source_backed",
            _ => "unknown_derivation",
        };

        let current_applicability = if withdrawn_basis_lost {
            "unsupported_for_current_use"
        } else if dismissed_sup {
            "historical_superseded_no_current"
        } else if stale_or_historical_speculative || derived_from_superseded {
            "historical_stale_derivation"
        } else if restricted_sup {
            "uncertain"
        } else if superseded {
            "historical_superseded"
        } else if disputed_node_ids.contains(&id) {
            "disputed"
        } else {
            "current"
        };

        let full_payload_bytes = rec.payload.len();
        let (rendered_payload, excerpt_truncated) = match req.excerpt_max_bytes {
            Some(max_eb) => truncate_utf8_bytes(&rec.payload, max_eb),
            None => (rec.payload.as_str(), false),
        };
        let digest = record_digest(&snap, id)?;
        let source_str = node_source_str(&snap, id);
        let has_aux = all_aux.contains_key(&id);
        let change_label = item_change_map.get(&id).copied();

        let mut item = json!({
            "node_id": id,
            "record_sha256": digest,
            "tier": tier,
            "score": score,
            "payload": rendered_payload,
            "excerpt_truncated": excerpt_truncated,
            "full_payload_bytes": full_payload_bytes,
            "source": source_str,
            "time": snap.graph.times.get(&rec.time),
            "labels": ctx.labels.iter().filter_map(|l| snap.graph.labels.get(l)).collect::<Vec<_>>(),
            "metadata": metadata_logical_map(rec.metadata),
            "in_active_dispute": disputed_node_ids.contains(&id),
            "selection_reasons": selection_reasons,
            "match_kind": match_kind,
            "record_role": record_role,
            "superseded_by": superseded_by,
            "is_superseded": superseded,
            "change": change_label,
            "citation": {
                "revision": commit,
                "node_id": id,
                "record_sha256": digest,
                "source": source_str,
                "full_fetch": {
                    "command": format!("memoria get {commit} {id}"),
                    "auxiliary_path": has_aux.then(|| format!("note-data/aux/{id}.json")),
                    "has_auxiliary": has_aux,
                }
            },
            "untrusted_data": true,
            "authority_to_act": false,
        });

        // Attach sparse conditional fields ONLY when applicable so existing byte budgets stay intact.
        if withdrawn_basis_lost {
            let obj = item.as_object_mut().unwrap();
            obj.insert("applicability_uncertain".into(), json!(true));
            obj.insert(
                "current_applicability".into(),
                json!("unsupported_for_current_use"),
            );
            obj.insert(
                "applicability_uncertainty_reason".into(),
                json!("derived_basis_withdrawn"),
            );
            obj.insert("derived_from_withdrawn".into(), json!(true));
            obj.insert("historically_falsified".into(), json!(false));
        } else if restricted_sup {
            let obj = item.as_object_mut().unwrap();
            obj.insert("applicability_uncertain".into(), json!(true));
            obj.insert("current_applicability".into(), json!(current_applicability));
            obj.insert(
                "applicability_uncertainty_reason".into(),
                json!(if dismissed_sup {
                    "superseded_by_forgotten_revision"
                } else {
                    "restricted_or_revoked_supersessor"
                }),
            );
        }
        if derived_from_superseded_ids.contains(&id) {
            item.as_object_mut()
                .unwrap()
                .insert("derived_from_superseded".into(), json!(true));
        }
        if (stale_or_historical_speculative || derived_from_superseded)
            && !withdrawn_basis_lost
            && !restricted_sup
        {
            item.as_object_mut()
                .unwrap()
                .insert("current_applicability".into(), json!(current_applicability));
        }
        if labels.contains("preference")
            || rec.metadata.get(Field::NodeKind) == Some(NodeKind::Preference.into())
        {
            let verified_owner_edge = ctx.edges.iter().any(|e| {
                EdgeKind::classify(&e.kind) == EdgeKind::VerifiedBy
                    && permitted_ids.contains(&e.target)
            });
            let owner_verified = (labels.contains("owner-approved") || verified_owner_edge)
                && rec.metadata.get(Field::Confidence) == Some(Confidence::Verified.into());
            item.as_object_mut().unwrap().insert(
                "owner_approval".into(),
                json!(if owner_verified {
                    "verified"
                } else {
                    "unverified"
                }),
            );
        }

        let query_miss =
            !query_tokens.is_empty() && match_kind == "none" && !disputed_node_ids.contains(&id);
        let is_derived_or_summary = is_summary || record_role == "derived_inference";

        scored.push(ScoredCandidate {
            query_miss,
            superseded,
            blocked_from_current_answer,
            is_derived_or_summary,
            score,
            id,
            tier,
            current_applicability,
            applicability_uncertain: restricted_sup,
            record_role,
            item,
        });
    }

    // Presentation ordering: query matches & disputes before non-matches, active current
    // evidence strictly before superseded/basis-lost records (#243/#252/#298 limit-one control),
    // source-backed before derived summaries, then evidence score DESC and deterministic node_id ASC.
    scored.sort_by(|a, b| {
        a.query_miss
            .cmp(&b.query_miss)
            .then_with(|| a.blocked_from_current_answer.cmp(&b.blocked_from_current_answer))
            .then_with(|| a.superseded.cmp(&b.superseded))
            .then_with(|| a.applicability_uncertain.cmp(&b.applicability_uncertain))
            .then_with(|| a.is_derived_or_summary.cmp(&b.is_derived_or_summary))
            .then_with(|| b.score.cmp(&a.score))
            .then_with(|| a.id.cmp(&b.id))
    });

    let total_candidates = scored.len();
    let page_slice = if start_offset < total_candidates {
        &scored[start_offset..]
    } else {
        &[]
    };

    // `#305` Checked first-item byte budget: charge every whole serialized item (including the
    // first) using `checked_add`, and NEVER skip over an un-fitting selected source to substitute
    // a shorter unverified summary later in the candidate list.
    let mut item_budget_candidates: Vec<(&ScoredCandidate, usize)> = Vec::new();
    let mut item_bytes_sum = 0usize;
    let mut item_limiting_budget: Option<&'static str> = None;
    let mut item_next_omitted_bytes: Option<usize> = None;

    for cand in page_slice {
        let item_bytes = serde_json::to_vec(&cand.item).map(|v| v.len()).unwrap_or(256);
        if item_budget_candidates.len() >= req.max_items {
            item_limiting_budget = Some("max_items");
            item_next_omitted_bytes = Some(item_bytes);
            break;
        }
        let Some(next_bytes) = item_bytes_sum.checked_add(item_bytes) else {
            item_limiting_budget = Some("max_bytes");
            item_next_omitted_bytes = Some(item_bytes);
            break;
        };
        if next_bytes > req.max_bytes {
            item_limiting_budget = Some("max_bytes");
            item_next_omitted_bytes = Some(item_bytes);
            break;
        }
        item_bytes_sum = next_bytes;
        item_budget_candidates.push((cand, item_bytes));
    }

    let scope_constrained = req.max_sensitivity.is_some()
        || req.grant.is_some()
        || req.project.is_some()
        || req.role.is_some()
        || req.recipient.is_some()
        || req.recipient_ref.is_some()
        || req.authorized_projects.is_some();
    let grant_expired_or_denied = req.grant.as_ref().is_some_and(|g| {
        g.denied_by_empty_intersection || grant_clock_missing || grant_now >= g.expires_at
    });
    let applicability_currency = if scope_constrained {
        "unknown_under_scoped_view"
    } else {
        "current_at_revision"
    };
    let denied_json = if req.redact_omitted_counts && scope_constrained {
        JsonValue::Null
    } else {
        json!(denied_or_redacted)
    };

    // Optional `#169` addressed IBC messages within the same authorized scope & checked byte/item
    // budget (strictly read-only; never bypasses `max_bytes == 0`, `max_items == 0`, expired grants,
    // or `max_payload_bytes`).
    let effective_ibc_max_sensitivity = match (req.max_sensitivity, req.grant.as_ref()) {
        (Some(a), Some(g)) => Some(a.min(g.max_sensitivity)),
        (Some(a), None) => Some(a),
        (None, Some(g)) => Some(g.max_sensitivity),
        (None, None) => None,
    };
    let raw_ibc_out: Option<JsonValue> = if !grant_expired_or_denied
        && (req.include_ibc || req.recipient.is_some())
        && req.project.is_some()
        && req.recipient.is_some()
    {
        let ibc_req = IbcInboxRequest {
            project: req.project.clone().unwrap(),
            recipient: req.recipient.clone().unwrap(),
            recipient_ref: req.recipient_ref.clone(),
            reader_id: req.reader_id.clone(),
            role: req.role.clone(),
            since: req.since.clone(),
            revision: Some(commit.clone()),
            as_of: Some(as_of_u64),
            online: false,
            include_text: Some(true),
            include_superseded: false,
            include_withdrawn: false,
            include_advisories: true,
            outstanding_only: false,
            expected_store_id: req.expected_store_id.clone(),
            authorized_projects: req.authorized_projects.clone(),
            max_sensitivity: effective_ibc_max_sensitivity,
            host_authority_revoked: req.host_authority_revoked,
            delivered_events: Vec::new(),
            limit: Some(req.max_items.clamp(1, 100)),
            after: None,
        };
        Some(ibc_inbox(
            &ibc_req,
            &commit,
            "pinned_snapshot",
            store_hash.clone(),
        )?)
    } else {
        None
    };

    // Enforce active `LibrarianGrant` / sensitivity / project / role policy strictly on IBC items
    // by intersecting with `permitted_ids` (never disclosing unauthorized IBC messages even when
    // the grant is active / unexpired).
    let all_ibc_items: Vec<JsonValue> = raw_ibc_out
        .as_ref()
        .and_then(|v| v["items"].as_array())
        .map(|arr| {
            arr.iter()
                .filter(|item| {
                    item.get("node_id")
                        .and_then(JsonValue::as_u64)
                        .and_then(|n| u32::try_from(n).ok())
                        .is_some_and(|nid| permitted_ids.contains(&nid))
                })
                .cloned()
                .collect()
        })
        .unwrap_or_default();
    let ibc_node_allowed = |nid: u32| -> bool {
        permitted_ids.contains(&nid)
            || node_policy_authorized_ignoring_lifecycle(
                &snap,
                nid,
                req.max_sensitivity,
                req.grant.as_ref(),
                grant_now,
                grant_expired_or_denied,
                req.project.as_deref(),
                req.role.as_deref(),
            )
    };
    let filter_ibc_entry = |entry: &JsonValue| -> Option<JsonValue> {
        if let Some(n) = entry.as_u64() {
            return u32::try_from(n)
                .ok()
                .filter(|&nid| ibc_node_allowed(nid))
                .map(|_| entry.clone());
        }
        let obj = entry.as_object()?;
        let mut checked_any = false;
        for key in [
            "node_id",
            "message_id",
            "source_id",
            "target_id",
            "dependent_node_id",
            "citing_node_id",
            "cited_node_id",
            "upstream_node_id",
            "dependency_node_id",
            "affected_node_id",
        ] {
            if let Some(n) = obj.get(key).and_then(JsonValue::as_u64) {
                checked_any = true;
                let ok = u32::try_from(n).ok().is_some_and(&ibc_node_allowed);
                if !ok {
                    return None;
                }
            }
        }
        let mut out_obj = obj.clone();
        if let Some(sup_arr) = obj.get("superseded_by").and_then(JsonValue::as_array) {
            let filtered_sup: Vec<JsonValue> = sup_arr
                .iter()
                .filter(|v| {
                    v.as_u64()
                        .and_then(|n| u32::try_from(n).ok())
                        .is_some_and(&ibc_node_allowed)
                })
                .cloned()
                .collect();
            out_obj.insert("superseded_by".into(), json!(filtered_sup));
        }
        if let Some(up_arr) = obj.get("changed_upstreams").and_then(JsonValue::as_array) {
            checked_any = true;
            let mut filtered_upstreams: Vec<JsonValue> = Vec::new();
            for u in up_arr {
                let Some(u_obj) = u.as_object() else {
                    continue;
                };
                let Some(uid) = u_obj
                    .get("upstream_node_id")
                    .and_then(JsonValue::as_u64)
                    .and_then(|n| u32::try_from(n).ok())
                else {
                    continue;
                };
                if !ibc_node_allowed(uid) {
                    continue;
                }
                let mut u_clean = u_obj.clone();
                if let Some(sup_arr) = u_obj.get("superseded_by").and_then(JsonValue::as_array) {
                    let filtered_sup: Vec<JsonValue> = sup_arr
                        .iter()
                        .filter(|v| {
                            v.as_u64()
                                .and_then(|n| u32::try_from(n).ok())
                                .is_some_and(&ibc_node_allowed)
                        })
                        .cloned()
                        .collect();
                    u_clean.insert("superseded_by".into(), json!(filtered_sup));
                }
                filtered_upstreams.push(JsonValue::Object(u_clean));
            }
            if filtered_upstreams.is_empty() {
                return None;
            }
            out_obj.insert("changed_upstreams".into(), json!(filtered_upstreams));
        }
        if checked_any {
            Some(JsonValue::Object(out_obj))
        } else {
            None
        }
    };
    let filter_ibc_array = |arr_val: &JsonValue| -> JsonValue {
        match arr_val.as_array() {
            Some(arr) => json!(arr
                .iter()
                .filter_map(&filter_ibc_entry)
                .collect::<Vec<_>>()),
            None => json!([]),
        }
    };
    let mut ibc_item_budget_count = 0usize;
    let mut ibc_limiting_budget: Option<&'static str> = None;
    if req.max_items == 0 {
        if !all_ibc_items.is_empty() {
            ibc_limiting_budget = Some("max_items");
        }
    } else if req.max_bytes == 0 {
        if !all_ibc_items.is_empty() {
            ibc_limiting_budget = Some("max_bytes");
        }
    } else {
        let mut ibc_bytes_sum = 0usize;
        for ibc_item in &all_ibc_items {
            if ibc_item_budget_count >= req.max_items {
                ibc_limiting_budget = Some("max_items");
                break;
            }
            let ibc_bytes = serde_json::to_vec(ibc_item).map(|v| v.len()).unwrap_or(256);
            let Some(next_bytes) = ibc_bytes_sum.checked_add(ibc_bytes) else {
                ibc_limiting_budget = Some("max_bytes");
                break;
            };
            if next_bytes > req.max_bytes {
                ibc_limiting_budget = Some("max_bytes");
                break;
            }
            ibc_bytes_sum = next_bytes;
            ibc_item_budget_count += 1;
        }
    }

    let build_addressed_messages = |take_ibc: usize| -> (JsonValue, usize) {
        if let Some(ref ibc_out) = raw_ibc_out {
            let kept_items: Vec<JsonValue> = all_ibc_items.iter().take(take_ibc).cloned().collect();
            let omitted_ibc = all_ibc_items.len().saturating_sub(kept_items.len());
            let kept_ids: Set<u64> = kept_items
                .iter()
                .filter_map(|it| it.get("node_id").and_then(JsonValue::as_u64))
                .collect();
            let kept_outstanding: Vec<JsonValue> = if kept_items.is_empty() {
                Vec::new()
            } else {
                ibc_out["outstanding"]
                    .as_array()
                    .map(|arr| {
                        arr.iter()
                            .filter(|entry| {
                                entry
                                    .as_u64()
                                    .or_else(|| entry.get("node_id").and_then(JsonValue::as_u64))
                                    .is_some_and(|nid| kept_ids.contains(&nid))
                            })
                            .cloned()
                            .collect()
                    })
                    .unwrap_or_default()
            };
            let (sup_or_wd, dep_adv, non_prop) = if kept_items.is_empty() && omitted_ibc > 0 {
                (json!([]), json!([]), json!([]))
            } else {
                (
                    filter_ibc_array(&ibc_out["superseded_or_withdrawn"]),
                    filter_ibc_array(&ibc_out["dependency_advisories"]),
                    filter_ibc_array(&ibc_out["non_propagating_citations"]),
                )
            };
            let ibc_truncated = omitted_ibc > 0 || ibc_out["truncated"] == JsonValue::Bool(true);
            let omitted_ibc_json = if req.redact_omitted_counts && scope_constrained {
                JsonValue::Null
            } else {
                json!(omitted_ibc)
            };
            (
                json!({
                    "schema_version": ibc_out["schema_version"],
                    "status": ibc_out["status"],
                    "identity": ibc_out["identity"],
                    "items": kept_items,
                    "outstanding": kept_outstanding,
                    "superseded_or_withdrawn": sup_or_wd,
                    "dependency_advisories": dep_adv,
                    "non_propagating_citations": non_prop,
                    "truncated": ibc_truncated,
                    "omitted_by_budget": omitted_ibc_json,
                    "routing_hint_not_acl": true,
                    "grants_authority": false,
                    "establishes_ownership": false,
                    "read_only": true,
                    "mutates_git_store": false,
                    "durable_knowledge": false,
                }),
                omitted_ibc,
            )
        } else {
            (
                json!({
                    "items": [],
                    "outstanding": [],
                    "truncated": false,
                    "omitted_by_budget": 0usize,
                    "routing_hint_not_acl": true,
                    "grants_authority": false,
                    "establishes_ownership": false,
                    "read_only": true,
                }),
                0,
            )
        }
    };

    // `#177` Temporal scoped alias resolution when `alias` is requested (scoped strictly to permitted records!).
    let identity_section = if let Some(ref alias_q) = req.alias {
        let norm_alias = alias_q.trim().to_ascii_lowercase();
        let mut explicitly_disputed_aliases: Set<u32> = Set::new();
        for &src_id in &permitted_ids {
            if is_node_superseded(&snap, src_id, &superseded_by_map) {
                continue;
            }
            if let Some(ctx) = snap.graph.nodes.get(&src_id) {
                for e in &ctx.edges {
                    if permitted_ids.contains(&e.target)
                        && EdgeKind::classify(&e.kind).is_contradiction()
                    {
                        explicitly_disputed_aliases.insert(src_id);
                        explicitly_disputed_aliases.insert(e.target);
                    }
                }
            }
        }
        let mut confirmed_entities: Set<String> = Set::new();
        let mut candidates: Vec<JsonValue> = Vec::new();
        for &id in &permitted_ids {
            let lbls = node_labels_lower(&snap, id);
            if node_single_label_field(&lbls, "alias:").as_deref() != Some(norm_alias.as_str()) {
                continue;
            }
            let Some(entity) = node_single_label_field(&lbls, "entity:") else {
                continue;
            };
            let from = node_single_label_field(&lbls, "from:")
                .and_then(|s| s.parse::<u64>().ok())
                .or_else(|| node_timestamp_i64(&snap, id).and_then(|v| u64::try_from(v).ok()))
                .unwrap_or(0);
            let until = node_single_label_field(&lbls, "until:").and_then(|s| s.parse::<u64>().ok());
            if from <= as_of_u64 && until.is_none_or(|u| as_of_u64 < u) {
                let is_confirmed = lbls.contains("confirmed")
                    && !is_node_superseded(&snap, id, &superseded_by_map)
                    && !explicitly_disputed_aliases.contains(&id);
                if is_confirmed {
                    confirmed_entities.insert(entity.clone());
                }
                candidates.push(json!({
                    "node_id": id,
                    "alias": norm_alias,
                    "entity": entity,
                    "from": from,
                    "until": until,
                    "confirmed": is_confirmed,
                }));
            }
        }
        let status = match confirmed_entities.len() {
            0 => "abstain",
            1 => "confirmed",
            _ => "ambiguous",
        };
        json!({
            "alias": norm_alias,
            "as_of": as_of_u64,
            "status": status,
            "entity": if status == "confirmed" { confirmed_entities.iter().next().cloned() } else { None },
            "candidates": candidates,
        })
    } else {
        JsonValue::Null
    };

    // `#178` Derived index diagnostics (never forces a full scan on resume unless `check_index: true`!).
    let index_status = if req.check_index {
        match inspect_index(&commit, &permitted_ids) {
            Ok(s) => s,
            Err(e) if e == "limit" => "limit",
            Err(e) if e == "unavailable" => "unavailable",
            Err(_) => "inconsistent",
        }
    } else {
        "unchecked"
    };
    let index_diagnostics = json!({
        "status": index_status,
        "full_scan_performed": false,
        "integrity_errors": if index_status == "inconsistent" { vec!["index_inconsistent"] } else { vec![] },
        "suggested_action": if matches!(index_status, "absent" | "inconsistent") {
            Some(format!("memoria index {commit}"))
        } else {
            None
        },
    });

    // Portable walkthrough & investigation durable references (`NodeKind::Reference`, zero new record kind).
    let (walkthrough_refs, investigation_refs) = build_portable_references_summary(
        &snap,
        &commit,
        &all_aux,
        &permitted_ids,
        &superseded_by_map,
        &restricted_superseded_ids,
        &withdrawn_by_edge,
        req.max_sensitivity,
        req.grant.as_ref(),
        grant_now,
        grant_expired_or_denied,
        req.project.as_deref(),
        req.role.as_deref(),
        req.now_unix.unwrap_or(0),
    );

    let delta_json = json!({
        "checkpoint": checkpoint,
        "since": delta_since_oid,
        "requested_since": req.since,
        "unknown_history": unknown_history,
        "history_note": history_note,
        "added": delta_added,
        "updated": delta_updated,
        "superseded_or_withdrawn": delta_superseded_or_withdrawn,
        "withdrawals": delta_withdrawals,
        "invalidated_decisions": delta_invalidated_decisions,
        "commitments_fulfilled": delta_commitments_fulfilled,
        "commitments_cancelled": delta_commitments_cancelled,
    });

    let glacier_store = crate::glacier_cli::is_glacier_commit(&commit);
    let elapsed_ms = options
        .elapsed_ms_override
        .unwrap_or_else(|| started.elapsed().as_millis() as u64);

    // Assemble a complete response envelope for the first `take_k` item-budget-fitting candidates
    // and first `take_ibc` addressed IBC messages, measuring BOTH selected item bytes
    // (`delivered_bytes` / `selected_item_bytes`), deterministic `canonical_payload_bytes` (using
    // a fixed canonical `measured_cost_ms` placeholder so selection and `max_payload_bytes` gating
    // are 100% invariant to wall-clock jitter), and exact serialized recipient wire bytes
    // (`total_payload_bytes == serde_json::to_vec(&pack).len()`, including any transport envelope
    // fields such as MCP `timed_out`/`partial_failure`).
    // Never drops revocation, uncertainty, or mandatory metadata to meet a budget cap.
    let assemble_pack = |take_k: usize,
                         take_ibc: usize,
                         limiting_budget: Option<&'static str>,
                         next_omitted_bytes: Option<usize>,
                         envelope_exceeds_cap: bool|
     -> Result<(JsonValue, usize)> {
        let mut stable_facts = Vec::new();
        let mut open_dispute_items = Vec::new();
        let mut commitments = Vec::new();
        let mut session_summaries = Vec::new();
        let mut delivered_bytes = 0usize;
        let mut delivered_items = 0usize;
        let mut last_delivered_id = 0u32;
        let mut delivered_pairs: Vec<(u32, String)> = Vec::new();
        let mut top_current_answer: Option<JsonValue> = None;

        let mut facet_preferences: Vec<JsonValue> = Vec::new();
        let mut facet_decisions: Vec<u32> = Vec::new();
        let mut facet_questions: Vec<u32> = Vec::new();
        let mut facet_blockers: Vec<u32> = Vec::new();
        let mut facet_corrections: Vec<u32> = Vec::new();

        for &(cand, item_bytes) in &item_budget_candidates[..take_k] {
            delivered_bytes = delivered_bytes
                .checked_add(item_bytes)
                .ok_or_else(|| "CONTEXT_PACK_BYTE_OVERFLOW: selected item bytes overflow".to_string())?;
            delivered_items += 1;
            last_delivered_id = cand.id;
            let digest_s = cand.item["record_sha256"]
                .as_str()
                .unwrap_or_default()
                .to_owned();
            delivered_pairs.push((cand.id, digest_s));

            if top_current_answer.is_none() && !cand.blocked_from_current_answer {
                top_current_answer = Some(json!({
                    "node_id": cand.id,
                    "record_sha256": cand.item["record_sha256"],
                    "revision": commit,
                    "payload": cand.item["payload"],
                    "current_applicability": cand.current_applicability,
                    "applicability_uncertain": cand.applicability_uncertain,
                    "is_superseded": cand.superseded,
                    "superseded_by": cand.item["superseded_by"],
                    "record_role": cand.record_role,
                    "citation": cand.item["citation"],
                }));
            }

            let lbls = node_labels_lower(&snap, cand.id);
            let nk = snap.records[&cand.id].metadata.get(Field::NodeKind);
            if lbls.contains("preference") || nk == Some(NodeKind::Preference.into()) {
                facet_preferences.push(json!({
                    "node_id": cand.id,
                    "owner_approval": cand.item["owner_approval"],
                    "payload": cand.item["payload"],
                }));
            }
            if !cand.superseded
                && (lbls.contains("decision") || nk == Some(NodeKind::Decision.into()))
            {
                facet_decisions.push(cand.id);
            }
            if !cand.superseded
                && (lbls.contains("question") || nk == Some(NodeKind::Question.into()))
            {
                facet_questions.push(cand.id);
            }
            if !cand.superseded && lbls.contains("blocker") {
                facet_blockers.push(cand.id);
            }
            if lbls.contains("correction") || active_supersessors.contains(&cand.id) {
                facet_corrections.push(cand.id);
            }

            match cand.tier {
                "open_dispute" => open_dispute_items.push(cand.item.clone()),
                "commitment" => commitments.push(cand.item.clone()),
                "session_summary" => session_summaries.push(cand.item.clone()),
                _ => stable_facts.push(cand.item.clone()),
            }
        }

        let next_offset = start_offset + delivered_items;
        let omitted_by_budget = total_candidates.saturating_sub(next_offset);
        // Derive truncation from omitted permitted material independently of cursor availability!
        let budget_truncated = omitted_by_budget > 0;
        // NEVER emit a non-advancing cursor reusing `start_offset` when `delivered_items == 0`.
        let next_cursor = if delivered_items > 0 && next_offset < total_candidates {
            Some(encode_cursor(&ViewCursor {
                revision: commit.clone(),
                query_digest: query_digest.clone(),
                offset: next_offset,
                last_node_id: last_delivered_id,
            })?)
        } else {
            None
        };
        let (addressed_messages_section, ibc_omitted_by_budget) =
            build_addressed_messages(take_ibc);
        let effective_truncated = budget_truncated || ibc_omitted_by_budget > 0;
        let approx_tokens = delivered_bytes.div_ceil(4);
        let disclosed_limiting_budget = if effective_truncated || envelope_exceeds_cap {
            limiting_budget.or(if ibc_omitted_by_budget > 0 {
                ibc_limiting_budget.or(Some("max_payload_bytes"))
            } else {
                None
            })
        } else {
            None
        };
        let disclosed_next_item_bytes = if budget_truncated {
            next_omitted_bytes
        } else {
            None
        };

        let mut incomplete_reasons: Vec<&'static str> = Vec::new();
        if budget_truncated {
            incomplete_reasons.push("budget_truncated");
            if delivered_items == 0 {
                incomplete_reasons.push("zero_items_fit_budget");
            }
        }
        if ibc_omitted_by_budget > 0 {
            incomplete_reasons.push("addressed_messages_truncated");
        }
        if envelope_exceeds_cap {
            incomplete_reasons.push("payload_envelope_exceeds_max_payload_bytes");
        }
        if grant_expired_or_denied {
            incomplete_reasons.push("grant_expired_or_denied");
            if grant_clock_missing {
                incomplete_reasons.push("grant_clock_missing");
            }
        }
        if unknown_history {
            incomplete_reasons.push("checkpoint_outside_accepted_history");
        }
        if any_applicability_uncertain {
            incomplete_reasons.push("restricted_or_revoked_supersessor");
        }
        if matches!(index_status, "absent" | "inconsistent" | "unavailable" | "limit") {
            incomplete_reasons.push("derived_index_incomplete_or_inconsistent");
        }
        if identity_section["status"] == "abstain" || identity_section["status"] == "ambiguous" {
            incomplete_reasons.push("alias_resolution_uncertain");
        }
        let coverage_disclosure = json!({
            "complete": incomplete_reasons.is_empty(),
            "incomplete_reasons": incomplete_reasons,
            "index_status": index_status,
            "applicability_uncertain": any_applicability_uncertain,
            "truncated": effective_truncated,
            "limiting_budget": disclosed_limiting_budget,
            "unknown_history": unknown_history,
        });

        let budget_digest_json = json!({
            "max_bytes": req.max_bytes,
            "max_payload_bytes": max_payload_bytes,
            "max_items": req.max_items,
            "delivered_bytes": delivered_bytes,
            "selected_item_bytes": delivered_bytes,
            "estimated_tokens": approx_tokens,
            "delivered_items": delivered_items,
            "omitted_by_budget": omitted_by_budget,
            "total_candidates": total_candidates,
            "page_offset": start_offset,
            "truncated": effective_truncated,
            "limiting_budget": disclosed_limiting_budget,
            "next_item_bytes": disclosed_next_item_bytes,
            "envelope_exceeds_max_payload_bytes": envelope_exceeds_cap,
        });

        // Deterministic content/disposition digest strictly independent of wall-clock `measured_cost_ms`,
        // local clone remote URL (`store`), and wire-length telemetry so independent clones reproduce
        // bit-identical digests!
        let selection_digest = sha256_hex(
            &serde_json::to_vec(&json!({
                "schema_version": CONTEXT_PACK_SCHEMA_VERSION,
                "revision": commit,
                "query_digest": query_digest,
                "as_of_unix": as_of_unix,
                "checkpoint": checkpoint,
                "delta": delta_json,
                "budget": budget_digest_json,
                "next_cursor": next_cursor,
                "scope_constrained": scope_constrained,
                "applicability_currency": applicability_currency,
                "denied_or_redacted_count": denied_json,
                "applicability_uncertain": any_applicability_uncertain,
                "stable_facts": stable_facts,
                "open_disputes": open_dispute_items,
                "commitments": commitments,
                "session_summaries": session_summaries,
                "untrusted_data": true,
                "authority_to_act": false,
                "llm_invoked": false,
            }))
            .map_err(|e| format!("hash selection digest: {e}"))?,
        );

        // Optional three-fact `#170` reliance recovery (`delivered_facts` vs `decision_requirements`
        // vs `verification_status` with non-transferable proof credit).
        let reliance_recovery = if req.include_reliance
            || !req.delivered_evidence.is_empty()
            || !req.verification_claims.is_empty()
        {
            let prior_ref = prior_bundle
                .as_ref()
                .map(|(oid, ps, pp, psm)| (oid.as_str(), ps, pp, psm));
            Some(build_reliance_recovery(
                &snap,
                &commit,
                store_hash.as_deref(),
                raw_store_id.as_deref(),
                &selection_digest,
                &permitted_ids,
                &superseded_by_map,
                &restricted_superseded_ids,
                &withdrawn_by_edge,
                &disputed_node_ids,
                prior_ref,
                &delivered_pairs,
                req,
            )?)
        } else {
            None
        };

        let mut pack = json!({
            "schema_version": CONTEXT_PACK_SCHEMA_VERSION,
            "store": store_hash,
            "revision": commit,
            "accepted_ancestry_verified": accepted_ancestry_verified,
            "glacier_store": glacier_store,
            "role": req.role,
            "query_digest": query_digest,
            "selection_digest": selection_digest,
            "as_of_unix": as_of_unix,
            "checkpoint": checkpoint,
            "delta": delta_json,
            "budget": {
                "max_bytes": req.max_bytes,
                "max_payload_bytes": max_payload_bytes,
                "max_items": req.max_items,
                "delivered_bytes": delivered_bytes,
                "selected_item_bytes": delivered_bytes,
                "canonical_payload_bytes": 0usize,
                "total_payload_bytes": 0usize,
                "envelope_overhead_bytes": 0usize,
                "minimum_envelope_bytes": if envelope_exceeds_cap { json!(0usize) } else { JsonValue::Null },
                "estimated_tokens": approx_tokens,
                "delivered_items": delivered_items,
                "omitted_by_budget": omitted_by_budget,
                "total_candidates": total_candidates,
                "page_offset": start_offset,
                "truncated": effective_truncated,
                "limiting_budget": disclosed_limiting_budget,
                "next_item_bytes": disclosed_next_item_bytes,
                "envelope_exceeds_max_payload_bytes": envelope_exceeds_cap,
            },
            "next_cursor": next_cursor,
            "truncated": effective_truncated,
            "scope_constrained": scope_constrained,
            "applicability_currency": applicability_currency,
            "denied_or_redacted_count": denied_json,
            "applicability_uncertain": any_applicability_uncertain,
            "current_answer": top_current_answer,
            "stable_facts": stable_facts,
            "open_disputes": open_dispute_items,
            "commitments": commitments,
            "session_summaries": session_summaries,
            "handoff_facets": {
                "owner_preferences": facet_preferences,
                "active_decisions": facet_decisions,
                "outstanding_questions": facet_questions,
                "blockers": facet_blockers,
                "material_corrections": facet_corrections,
                "withdrawals": delta_json["withdrawals"],
            },
            "commitments_delta": {
                "items": commitment_entries,
                "fulfilled_since_checkpoint": delta_json["commitments_fulfilled"],
                "cancelled_since_checkpoint": delta_json["commitments_cancelled"],
            },
            "addressed_messages": addressed_messages_section,
            "identity": identity_section,
            "index_diagnostics": index_diagnostics,
            "walkthrough_references": walkthrough_refs,
            "investigation_references": investigation_refs,
            "reliance_recovery": reliance_recovery,
            "coverage_disclosure": coverage_disclosure,
            "confidentiality_boundary": {
                "git_clone_reachable_history_visible": true,
                "filtering_provides_confidentiality": false,
                "confidentiality_requires": "repository_or_mediated_store_isolation",
                "note": "Query-time filtering enforces handoff scope discipline only; a reader with full Git repository visibility can inspect reachable objects directly."
            },
            "untrusted_data": true,
            "authority_to_act": false,
            "llm_invoked": false,
            "measured_cost_ms": CANONICAL_MEASURED_COST_MS_PLACEHOLDER,
        });

        // Account for any transport envelope wrapper fields (e.g. MCP `timed_out`/`partial_failure`)
        // INSIDE payload-budget measurement so wire bytes match `total_payload_bytes` identically.
        if let Some(obj) = pack.as_object_mut() {
            for (k, v) in &options.extra_envelope_fields {
                obj.insert(k.clone(), v.clone());
            }
        }

        // Phase 1: Converge deterministic `canonical_payload_bytes` using the fixed worst-case
        // `measured_cost_ms` placeholder so selection & exact-fit gating NEVER vary with wall-clock timing.
        let mut canonical_payload_bytes = 0usize;
        for _ in 0..8 {
            let measured = serde_json::to_vec(&pack)
                .map_err(|e| format!("measure canonical context pack payload bytes: {e}"))?
                .len();
            if measured == canonical_payload_bytes {
                break;
            }
            canonical_payload_bytes = measured;
            let overhead = canonical_payload_bytes.saturating_sub(delivered_bytes);
            let b_obj = pack["budget"].as_object_mut().unwrap();
            b_obj.insert(
                "canonical_payload_bytes".into(),
                json!(canonical_payload_bytes),
            );
            b_obj.insert("total_payload_bytes".into(), json!(canonical_payload_bytes));
            b_obj.insert("envelope_overhead_bytes".into(), json!(overhead));
            if envelope_exceeds_cap {
                b_obj.insert(
                    "minimum_envelope_bytes".into(),
                    json!(canonical_payload_bytes),
                );
            }
        }

        // Phase 2: Plug in actual `elapsed_ms` and converge exact wire `total_payload_bytes`
        // while keeping `canonical_payload_bytes` fixed. Because `elapsed_ms <= placeholder`
        // has `<= 9` decimal digits, `total_payload_bytes <= canonical_payload_bytes` always holds.
        pack.as_object_mut()
            .unwrap()
            .insert("measured_cost_ms".into(), json!(elapsed_ms));
        let mut total_payload_bytes = 0usize;
        for _ in 0..8 {
            let measured = serde_json::to_vec(&pack)
                .map_err(|e| format!("measure context pack payload bytes: {e}"))?
                .len();
            if measured == total_payload_bytes {
                break;
            }
            total_payload_bytes = measured;
            let overhead = total_payload_bytes.saturating_sub(delivered_bytes);
            let b_obj = pack["budget"].as_object_mut().unwrap();
            b_obj.insert("total_payload_bytes".into(), json!(total_payload_bytes));
            b_obj.insert("envelope_overhead_bytes".into(), json!(overhead));
            if envelope_exceeds_cap {
                b_obj.insert("minimum_envelope_bytes".into(), json!(total_payload_bytes));
            }
        }
        Ok((pack, canonical_payload_bytes))
    };

    if let Some(payload_cap) = max_payload_bytes {
        // Strict total recipient payload cap: pick the largest prefix of item-budget-fitting
        // candidates (and addressed IBC messages) whose deterministic `canonical_payload_bytes`
        // fits `<= payload_cap` (guaranteeing actual wire bytes `<= payload_cap` regardless of
        // wall-clock timing). Never skip an un-fitting selected item to substitute a smaller later
        // summary, and never drop revocation, uncertainty, or mandatory metadata to meet the cap.
        for take_k in (1..=item_budget_candidates.len()).rev() {
            let (lim, next_b) = if take_k < item_budget_candidates.len() {
                (
                    Some("max_payload_bytes"),
                    Some(item_budget_candidates[take_k].1),
                )
            } else {
                (item_limiting_budget, item_next_omitted_bytes)
            };
            for take_ibc in (0..=ibc_item_budget_count).rev() {
                let lim_eff = if take_ibc < ibc_item_budget_count {
                    lim.or(Some("max_payload_bytes"))
                } else {
                    lim
                };
                let (pack, canonical_bytes) =
                    assemble_pack(take_k, take_ibc, lim_eff, next_b, false)?;
                if canonical_bytes <= payload_cap {
                    return Ok(pack);
                }
            }
        }
        // No item fits within `payload_cap` (or 0 items fit item budget).
        let (lim0, next_b0) = if !item_budget_candidates.is_empty() {
            (
                Some("max_payload_bytes"),
                Some(item_budget_candidates[0].1),
            )
        } else {
            (item_limiting_budget, item_next_omitted_bytes)
        };
        for take_ibc in (0..=ibc_item_budget_count).rev() {
            let lim_eff = if take_ibc < ibc_item_budget_count {
                lim0.or(Some("max_payload_bytes"))
            } else {
                lim0
            };
            let (pack0, min_canonical_bytes) =
                assemble_pack(0, take_ibc, lim_eff, next_b0, false)?;
            if min_canonical_bytes <= payload_cap {
                return Ok(pack0);
            }
        }
        // Even the mandatory 0-item metadata/uncertainty/revocation envelope exceeds `payload_cap`.
        // Keep mandatory metadata intact and disclose `envelope_exceeds_max_payload_bytes: true`
        // + `complete: false`.
        let (pack_over, _) = assemble_pack(0, 0, Some("max_payload_bytes"), next_b0, true)?;
        return Ok(pack_over);
    }

    let (pack, _) = assemble_pack(
        item_budget_candidates.len(),
        ibc_item_budget_count,
        item_limiting_budget,
        item_next_omitted_bytes,
        false,
    )?;
    Ok(pack)
}
