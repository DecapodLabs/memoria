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
    archive::memoria_derived_dir,
    bitemporal::{is_withdrawn_current, GuidanceStatus},
    codec::sha256_hex,
    edges::EdgeKind,
    epistemic::{
        list_disputes_in_snapshot, node_labels_lower, node_source_str, node_timestamp_i64,
        verify_accepted_ancestry, DisputeQuery,
    },
    librarian::{LibrarianAction, LibrarianGrant, SourceAccessBoundary},
    provenance::load_all_auxiliary,
    reading_list::load_all_reading_entries,
    retrieval::{
        fuzzy_token_similarity, inspect_untrusted_text, parse_timestamp_str, record_digest,
        stem_token, tokenize,
    },
    schema::{field_from_name, metadata_logical_map, reject_duplicate_json_keys},
    store::{git, revision, Attention, Snapshot},
    Confidence, DerivationKind, Field, MaintenanceState,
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
    let now = req.now_unix.unwrap_or(0);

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
            now,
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

    // Paginate cleanly with byte bound + snapshot/query-pinned cursor.
    let limit = req.descriptor.bounds.limit;
    let slice = if start_offset < rows.len() {
        &rows[start_offset..]
    } else {
        &[]
    };
    let mut page_rows: Vec<&EvalRow> = Vec::new();
    let mut approx_bytes = 0usize;
    let mut byte_truncated = false;
    for r in slice.iter().take(limit) {
        let est = r
            .canonical
            .get("payload")
            .map(|v| v.as_key_string().len() + 256)
            .unwrap_or(256);
        if !page_rows.is_empty() && approx_bytes + est > req.descriptor.bounds.max_bytes {
            byte_truncated = true;
            break;
        }
        approx_bytes += est;
        page_rows.push(r);
    }
    let next_offset = start_offset + page_rows.len();
    let next_cursor = if next_offset < rows.len() {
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

    let elapsed_ms = started.elapsed().as_millis() as u64;
    let coverage_label = if scan_truncated || byte_truncated || next_cursor.is_some() {
        "partial"
    } else {
        "total"
    };
    let redacted_count_json =
        if req.redact_omitted_counts && (req.max_sensitivity.is_some() || req.grant.is_some()) {
            JsonValue::Null
        } else {
            json!(redacted_or_denied_count)
        };

    // Build canonical structured row payloads (clean separation of canonical, derived, presentation, layout).
    let rows_json: Vec<JsonValue> = page_rows
        .iter()
        .map(|r| {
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
        })
        .collect();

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

fn collect_permitted_scope(
    snap: &Snapshot,
    max_sensitivity: Option<u8>,
    grant: Option<&LibrarianGrant>,
    now: i64,
    project: Option<&str>,
    as_of_unix: Option<i64>,
) -> (Set<u32>, usize, Map<u32, Vec<u32>>, Set<u32>) {
    let mut permitted = Set::new();
    let mut denied_or_redacted = 0usize;

    for &id in snap.records.keys() {
        let (ok, is_redacted) =
            node_permitted_fail_closed(snap, id, max_sensitivity, grant, now, project, as_of_unix);
        if ok {
            permitted.insert(id);
        } else if is_redacted {
            denied_or_redacted += 1;
        }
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
    let mut superseded_by_map: Map<u32, Vec<u32>> = Map::new();
    for &src_id in &permitted {
        if let Some(ctx) = snap.graph.nodes.get(&src_id) {
            for e in &ctx.edges {
                if EdgeKind::classify(&e.kind).is_supersession()
                    && e.target != src_id
                    && permitted.contains(&e.target)
                {
                    superseded_by_map.entry(e.target).or_default().push(src_id);
                }
            }
        }
        if let Some(GuidanceStatus::Superseded { by, .. }) =
            snap.graph.bitemporal.get(&src_id).map(|b| &b.status)
        {
            if *by != src_id && permitted.contains(by) {
                superseded_by_map.entry(src_id).or_default().push(*by);
            }
        }
    }
    for v in superseded_by_map.values_mut() {
        v.sort_unstable();
        v.dedup();
    }

    let mut active_supersessors = Set::new();
    for sups in superseded_by_map.values() {
        for &sid in sups {
            if !superseded_by_map.contains_key(&sid) {
                active_supersessors.insert(sid);
            }
        }
    }

    (permitted, denied_or_redacted, superseded_by_map, active_supersessors)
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

/// Build a compact, revision-pinned, budget-bounded session-start Context Pack (#170).
/// Prioritizes evidence-backed relevance (query match, verified decisions, active disputes,
/// commitments, and dependencies) over recency alone, separates stable facts from session
/// summaries, works across v2 flat & Glacier stores, and accounts exact delivered bytes/tokens.
pub fn build_context_pack(req: &ContextPackRequest) -> Result<JsonValue> {
    let started = Instant::now();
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
            "query": req.query,
            "max_sensitivity": req.max_sensitivity,
            "grant_scope_digest": req.grant.as_ref().map(|g| g.scope_digest()),
            "as_of_unix": as_of_unix,
            "since": req.since,
            "max_bytes": req.max_bytes,
            "max_items": req.max_items,
            "excerpt_max_bytes": req.excerpt_max_bytes,
            "redact_omitted_counts": req.redact_omitted_counts,
        }))
        .map_err(|e| format!("hash context pack query: {e}"))?,
    );

    let start_offset = match req.cursor.as_deref() {
        Some(tok) => decode_and_verify_cursor(tok, &commit, &query_digest)?.offset,
        None => 0,
    };

    let snap = Snapshot::load(&commit)?;
    let all_aux = load_all_auxiliary(&commit).unwrap_or_default();
    let now = req.now_unix.unwrap_or(0);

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

    let (permitted_ids, denied_or_redacted, superseded_by_map, active_supersessors) =
        collect_permitted_scope(
            &snap,
            req.max_sensitivity,
            req.grant.as_ref(),
            now,
            req.project.as_deref(),
            as_of_unix,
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
    let mut item_change_map: Map<u32, &'static str> = Map::new();

    if let Some(ref since_raw) = req.since {
        let valid_prior = revision(since_raw)
            .ok()
            .filter(|oid| git(&["merge-base", "--is-ancestor", oid, &commit], &[]).is_ok())
            .and_then(|oid| Snapshot::load(&oid).ok().map(|ps| (oid, ps)));

        if let Some((since_oid, prior_snap)) = valid_prior {
            checkpoint = "accepted";
            delta_since_oid = Some(since_oid);
            let (prior_permitted, _, prior_sup_map, _) = collect_permitted_scope(
                &prior_snap,
                req.max_sensitivity,
                req.grant.as_ref(),
                now,
                req.project.as_deref(),
                as_of_unix,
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
                }
            }
            delta_added.sort_unstable();
            delta_updated.sort_unstable();
            delta_superseded_or_withdrawn.sort_unstable();
            delta_superseded_or_withdrawn.dedup();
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

    let mut scored: Vec<(i64, u32, &'static str, JsonValue)> = Vec::new();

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
        let superseded = is_node_superseded(&snap, id, &superseded_by_map);
        if superseded {
            score -= 30;
            selection_reasons.push("superseded");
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

        let full_payload_bytes = rec.payload.len();
        let (rendered_payload, excerpt_truncated) = match req.excerpt_max_bytes {
            Some(max_eb) => truncate_utf8_bytes(&rec.payload, max_eb),
            None => (rec.payload.as_str(), false),
        };
        let digest = record_digest(&snap, id)?;
        let source_str = node_source_str(&snap, id);
        let has_aux = all_aux.contains_key(&id);
        let change_label = item_change_map.get(&id).copied();

        let item = json!({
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
        scored.push((score, id, tier, item));
    }

    scored.sort_by(|a, b| b.0.cmp(&a.0).then_with(|| a.1.cmp(&b.1)));

    let total_candidates = scored.len();
    let page_slice = if start_offset < total_candidates {
        &scored[start_offset..]
    } else {
        &[]
    };

    let mut stable_facts = Vec::new();
    let mut open_dispute_items = Vec::new();
    let mut commitments = Vec::new();
    let mut session_summaries = Vec::new();
    let mut delivered_bytes = 0usize;
    let mut delivered_items = 0usize;
    let mut last_delivered_id = 0u32;

    for (_, id, tier, item) in page_slice {
        let item_bytes = serde_json::to_vec(item).map(|v| v.len()).unwrap_or(256);
        if delivered_items >= req.max_items
            || (delivered_items > 0 && delivered_bytes + item_bytes > req.max_bytes)
        {
            break;
        }
        delivered_bytes += item_bytes;
        delivered_items += 1;
        last_delivered_id = *id;
        match *tier {
            "open_dispute" => open_dispute_items.push(item.clone()),
            "commitment" => commitments.push(item.clone()),
            "session_summary" => session_summaries.push(item.clone()),
            _ => stable_facts.push(item.clone()),
        }
    }

    let next_offset = start_offset + delivered_items;
    let omitted_by_budget = total_candidates.saturating_sub(next_offset);
    let next_cursor = if next_offset < total_candidates {
        Some(encode_cursor(&ViewCursor {
            revision: commit.clone(),
            query_digest: query_digest.clone(),
            offset: next_offset,
            last_node_id: last_delivered_id,
        })?)
    } else {
        None
    };

    let approx_tokens = delivered_bytes.div_ceil(4);
    let scope_constrained = req.max_sensitivity.is_some() || req.grant.is_some();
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

    let delta_json = json!({
        "checkpoint": checkpoint,
        "since": delta_since_oid,
        "requested_since": req.since,
        "unknown_history": unknown_history,
        "history_note": history_note,
        "added": delta_added,
        "updated": delta_updated,
        "superseded_or_withdrawn": delta_superseded_or_withdrawn,
    });

    let budget_json = json!({
        "max_bytes": req.max_bytes,
        "max_items": req.max_items,
        "delivered_bytes": delivered_bytes,
        "estimated_tokens": approx_tokens,
        "delivered_items": delivered_items,
        "omitted_by_budget": omitted_by_budget,
        "total_candidates": total_candidates,
        "page_offset": start_offset,
        "truncated": next_cursor.is_some(),
    });

    // Deterministic content/disposition digest strictly independent of wall-clock `measured_cost_ms`.
    let selection_digest = sha256_hex(
        &serde_json::to_vec(&json!({
            "schema_version": CONTEXT_PACK_SCHEMA_VERSION,
            "revision": commit,
            "query_digest": query_digest,
            "as_of_unix": as_of_unix,
            "checkpoint": checkpoint,
            "delta": delta_json,
            "budget": budget_json,
            "next_cursor": next_cursor,
            "scope_constrained": scope_constrained,
            "applicability_currency": applicability_currency,
            "denied_or_redacted_count": denied_json,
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

    Ok(json!({
        "schema_version": CONTEXT_PACK_SCHEMA_VERSION,
        "revision": commit,
        "accepted_ancestry_verified": accepted_ancestry_verified,
        "glacier_store": crate::glacier_cli::is_glacier_commit(&commit),
        "query_digest": query_digest,
        "selection_digest": selection_digest,
        "as_of_unix": as_of_unix,
        "checkpoint": checkpoint,
        "delta": delta_json,
        "budget": budget_json,
        "next_cursor": next_cursor,
        "truncated": next_cursor.is_some(),
        "scope_constrained": scope_constrained,
        "applicability_currency": applicability_currency,
        "denied_or_redacted_count": denied_json,
        "stable_facts": stable_facts,
        "open_disputes": open_dispute_items,
        "commitments": commitments,
        "session_summaries": session_summaries,
        "untrusted_data": true,
        "authority_to_act": false,
        "llm_invoked": false,
        "measured_cost_ms": started.elapsed().as_millis() as u64,
    }))
}
