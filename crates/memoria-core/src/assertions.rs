//! Reusable time-qualified assertion projections and report-only draft grounding
//! checks (#227, #134, #136, #137).
//!
//! Projects existing canonical Git snapshots (`Snapshot::load`) into bounded,
//! revision-pinned `AssertionRecord` views without creating a second database,
//! preserving:
//! - Measurements with exact vs approximate qualifiers, units, and denominators.
//! - Independent origin support counting (collapsing copies and cycles via #158).
//! - Explicit epistemic distinctions (`asserted`, `inferred`,
//!   `independently_verified_publication`, `human_reviewed` bound to exact
//!   `record_sha256` with post-review staleness invalidation).
//! - Report-only `check_draft_grounding` that NEVER mutates state, NEVER rewrites
//!   the user's draft, NEVER leaks inaccessible evidence, and NEVER certifies
//!   unsupported claims with a heuristic (`unknown_requires_agent_judgment`).
#![forbid(unsafe_code)]

use crate::{
    bitemporal::{is_withdrawn_current, ApplicabilityScope, ScopeKind, TimePrecision},
    cited_retrieval::load_all_cited_passages,
    derived_views::{resolve_independent_origins, ClaimSourceSpan, TimeSemantics},
    edges::EdgeKind,
    epistemic::{
        build_graph_origin_lineage, content_stems, detect_incompatibility_signals,
        effective_scopes, list_disputes_in_snapshot, node_labels_lower, node_source_str,
        node_timestamp_i64, valid_interval, verify_accepted_ancestry, DisputeQuery,
    },
    librarian::{LibrarianAction, LibrarianGrant, SourceAccessBoundary},
    provenance::load_all_auxiliary,
    retrieval::record_digest,
    store::Snapshot,
    Confidence, DerivationKind, Field, MaintenanceState, SourceKind,
};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value as JsonValue};
use std::{
    collections::{BTreeMap as Map, BTreeSet as Set},
    time::Instant,
};

type Result<T> = std::result::Result<T, String>;

pub const ASSERTIONS_SCHEMA_VERSION: &str = "memoria.assertions.v1";
pub const GROUNDING_REPORT_SCHEMA_VERSION: &str = "memoria.grounding_report.v1";
pub const AUX_HUMAN_REVIEW_KEY: &str = "human_review_attestation";

const APPROX_MARKERS: &[&str] = &[
    "~",
    "about",
    "roughly",
    "approximately",
    "approx",
    "around",
    "nearly",
    "almost",
    "over",
    "under",
    "at least",
    "up to",
    "circa",
];

const ABSOLUTE_MARKERS: &[&str] = &[
    "always",
    "never",
    "guaranteed",
    "100%",
    "zero failures",
    "impossible",
    "unconditionally",
    "universally",
    "proven beyond doubt",
];

const VERIFICATION_CLAIM_MARKERS: &[&str] = &[
    "independently verified",
    "verified by audit",
    "externally verified",
    "confirmed by independent",
    "officially certified",
];

const QUALIFIER_MARKERS: &[&str] = &[
    "only in",
    "only for",
    "except",
    "unless",
    "staging",
    "canary",
    "preview",
    "beta",
    "provisional",
    "tentative",
    "conditional",
];

/// Parsed quantitative measurement with unit, denominator, and approximation qualifier (#227).
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct ParsedMeasurement {
    pub raw: String,
    pub value: f64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub unit: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub denominator: Option<String>,
    pub approximate: bool,
    pub dated: bool,
}

fn normalize_unit(u: &str) -> String {
    match u.trim().to_ascii_lowercase().as_str() {
        "us" | "usec" | "usecs" | "microsecond" | "microseconds" => "us".into(),
        "ms" | "millisecond" | "milliseconds" => "ms".into(),
        "s" | "sec" | "secs" | "second" | "seconds" => "s".into(),
        "min" | "mins" | "minute" | "minutes" => "min".into(),
        "hr" | "hrs" | "hour" | "hours" => "hour".into(),
        "day" | "days" => "day".into(),
        "week" | "weeks" => "week".into(),
        "month" | "months" => "month".into(),
        "year" | "years" | "yr" | "yrs" => "year".into(),
        "%" | "percent" | "pct" => "percent".into(),
        "$" | "usd" | "dollar" | "dollars" => "usd".into(),
        "kb" => "kb".into(),
        "mb" => "mb".into(),
        "gb" => "gb".into(),
        "tb" => "tb".into(),
        "kib" => "kib".into(),
        "mib" => "mib".into(),
        "gib" => "gib".into(),
        "tib" => "tib".into(),
        "b" | "byte" | "bytes" => "bytes".into(),
        "req" | "reqs" | "request" | "requests" => "requests".into(),
        "user" | "users" => "users".into(),
        "engineer" | "engineers" | "person" | "people" | "report" | "reports" => "people".into(),
        other => other.to_owned(),
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum UnitDimension {
    TimeSeconds,
    Bytes,
}

impl UnitDimension {
    fn base_label(self) -> &'static str {
        match self {
            Self::TimeSeconds => "s",
            Self::Bytes => "bytes",
        }
    }
}

/// Generic dimensional conversion scale to canonical base units (seconds for time, bytes for size).
/// Strictly domain-independent: encodes only SI/IEC unit factors.
fn canonical_unit_scale(unit: &str) -> Option<(UnitDimension, f64)> {
    match unit {
        "us" => Some((UnitDimension::TimeSeconds, 1e-6)),
        "ms" => Some((UnitDimension::TimeSeconds, 1e-3)),
        "s" => Some((UnitDimension::TimeSeconds, 1.0)),
        "min" => Some((UnitDimension::TimeSeconds, 60.0)),
        "hour" => Some((UnitDimension::TimeSeconds, 3_600.0)),
        "day" => Some((UnitDimension::TimeSeconds, 86_400.0)),
        "week" => Some((UnitDimension::TimeSeconds, 604_800.0)),
        "bytes" => Some((UnitDimension::Bytes, 1.0)),
        "kb" => Some((UnitDimension::Bytes, 1_000.0)),
        "mb" => Some((UnitDimension::Bytes, 1_000_000.0)),
        "gb" => Some((UnitDimension::Bytes, 1_000_000_000.0)),
        "tb" => Some((UnitDimension::Bytes, 1_000_000_000_000.0)),
        "kib" => Some((UnitDimension::Bytes, 1_024.0)),
        "mib" => Some((UnitDimension::Bytes, 1_048_576.0)),
        "gib" => Some((UnitDimension::Bytes, 1_073_741_824.0)),
        "tib" => Some((UnitDimension::Bytes, 1_099_511_627_776.0)),
        _ => None,
    }
}

fn approx_canonical_equal(a: f64, b: f64) -> bool {
    (a - b).abs() <= 1e-6_f64.max(b.abs() * 1e-9)
}

fn format_canonical_number(v: f64) -> String {
    if (v - v.round()).abs() < 1e-9 && v.abs() < 1e15 {
        format!("{}", v.round() as i64)
    } else {
        format!("{v:.6}")
            .trim_end_matches('0')
            .trim_end_matches('.')
            .to_owned()
    }
}

#[derive(Clone, Debug, PartialEq)]
enum MeasurementComparison {
    ExactMatch,
    EquivalentUnit {
        diagnostic: String,
    },
    ValueMismatch {
        diagnostic: String,
    },
    UnitOrDenominatorMismatch {
        diagnostic: String,
    },
}

fn compare_measurements(
    cm: &ParsedMeasurement,
    sm: &ParsedMeasurement,
    source_node_id: u32,
) -> MeasurementComparison {
    if sm.unit == cm.unit && sm.denominator == cm.denominator {
        if (sm.value - cm.value).abs() < 1e-6 {
            return MeasurementComparison::ExactMatch;
        }
        return MeasurementComparison::ValueMismatch {
            diagnostic: format!(
                "value mismatch: draft states {} vs source {} (node {})",
                cm.value, sm.value, source_node_id
            ),
        };
    }

    // Check generic dimensional equivalence when denominators match.
    if cm.denominator == sm.denominator {
        if let (Some(cu), Some(su)) = (cm.unit.as_deref(), sm.unit.as_deref()) {
            if let (Some((cdim, cscale)), Some((sdim, sscale))) =
                (canonical_unit_scale(cu), canonical_unit_scale(su))
            {
                if cdim == sdim {
                    let c_canon = cm.value * cscale;
                    let s_canon = sm.value * sscale;
                    if approx_canonical_equal(c_canon, s_canon) {
                        return MeasurementComparison::EquivalentUnit {
                            diagnostic: format!(
                                "equivalent unit conversion: draft '{}' ({} {}) matches source '{}' ({} {}) (node {})",
                                cm.raw,
                                format_canonical_number(c_canon),
                                cdim.base_label(),
                                sm.raw,
                                format_canonical_number(s_canon),
                                sdim.base_label(),
                                source_node_id
                            ),
                        };
                    }
                    if (sm.value - cm.value).abs() < 1e-6 {
                        return MeasurementComparison::UnitOrDenominatorMismatch {
                            diagnostic: format!(
                                "unit/denominator mismatch: draft ({:?}/{:?}) vs source ({:?}/{:?})",
                                cm.unit, cm.denominator, sm.unit, sm.denominator
                            ),
                        };
                    }
                    return MeasurementComparison::ValueMismatch {
                        diagnostic: format!(
                            "value mismatch after unit normalization: draft '{}' ({} {}) vs source '{}' ({} {}) (node {})",
                            cm.raw,
                            format_canonical_number(c_canon),
                            cdim.base_label(),
                            sm.raw,
                            format_canonical_number(s_canon),
                            sdim.base_label(),
                            source_node_id
                        ),
                    };
                }
            }
        }
    }

    // Check generic dimensional rate equivalence when units match and denominators convert (e.g., req/hour vs req/min).
    if cm.unit == sm.unit {
        if let (Some(cd), Some(sd)) = (cm.denominator.as_deref(), sm.denominator.as_deref()) {
            if let (Some((cdim, cscale)), Some((sdim, sscale))) =
                (canonical_unit_scale(cd), canonical_unit_scale(sd))
            {
                if cdim == sdim {
                    let c_rate = cm.value / cscale;
                    let s_rate = sm.value / sscale;
                    if approx_canonical_equal(c_rate, s_rate) {
                        return MeasurementComparison::EquivalentUnit {
                            diagnostic: format!(
                                "equivalent rate unit conversion: draft '{}' ({}/{}) matches source '{}' ({}/{}) (node {})",
                                cm.raw,
                                cm.unit.as_deref().unwrap_or("unit"),
                                cd,
                                sm.raw,
                                sm.unit.as_deref().unwrap_or("unit"),
                                sd,
                                source_node_id
                            ),
                        };
                    }
                }
            }
        }
    }

    // Check combined unit + denominator dimensional conversion (e.g., KB/s vs bytes/ms).
    if let (Some(cu), Some(su), Some(cd), Some(sd)) = (
        cm.unit.as_deref(),
        sm.unit.as_deref(),
        cm.denominator.as_deref(),
        sm.denominator.as_deref(),
    ) {
        if let (
            Some((cudim, cuscale)),
            Some((sudim, suscale)),
            Some((cddim, cdscale)),
            Some((sddim, sdscale)),
        ) = (
            canonical_unit_scale(cu),
            canonical_unit_scale(su),
            canonical_unit_scale(cd),
            canonical_unit_scale(sd),
        ) {
            if cudim == sudim && cddim == sddim {
                let c_canon = (cm.value * cuscale) / cdscale;
                let s_canon = (sm.value * suscale) / sdscale;
                if approx_canonical_equal(c_canon, s_canon) {
                    return MeasurementComparison::EquivalentUnit {
                        diagnostic: format!(
                            "equivalent unit conversion: draft '{}' ({} {}/{}) matches source '{}' ({} {}/{}) (node {})",
                            cm.raw,
                            format_canonical_number(c_canon),
                            cudim.base_label(),
                            cddim.base_label(),
                            sm.raw,
                            format_canonical_number(s_canon),
                            sudim.base_label(),
                            sddim.base_label(),
                            source_node_id
                        ),
                    };
                }
            }
        }
    }

    if (sm.value - cm.value).abs() < 1e-6 {
        MeasurementComparison::UnitOrDenominatorMismatch {
            diagnostic: format!(
                "unit/denominator mismatch: draft ({:?}/{:?}) vs source ({:?}/{:?})",
                cm.unit, cm.denominator, sm.unit, sm.denominator
            ),
        }
    } else {
        MeasurementComparison::UnitOrDenominatorMismatch {
            diagnostic: format!(
                "unit/denominator mismatch: draft '{}' ({:?}/{:?}) vs source '{}' ({:?}/{:?})",
                cm.raw, cm.unit, cm.denominator, sm.raw, sm.unit, sm.denominator
            ),
        }
    }
}

fn is_spelled_number_word(w: &str) -> bool {
    matches!(
        w,
        "zero"
            | "one"
            | "two"
            | "three"
            | "four"
            | "five"
            | "six"
            | "seven"
            | "eight"
            | "nine"
            | "ten"
            | "eleven"
            | "twelve"
            | "thirteen"
            | "fourteen"
            | "fifteen"
            | "sixteen"
            | "seventeen"
            | "eighteen"
            | "nineteen"
            | "twenty"
            | "thirty"
            | "forty"
            | "fifty"
            | "sixty"
            | "seventy"
            | "eighty"
            | "ninety"
            | "hundred"
            | "thousand"
            | "million"
            | "billion"
            | "half"
            | "quarter"
            | "dozen"
    )
}

fn is_iso8601_duration_token(tok: &str) -> bool {
    let up = tok.to_ascii_uppercase();
    let Some(rest) = up.strip_prefix('P') else {
        return false;
    };
    if rest.is_empty() {
        return false;
    }
    let mut saw_digit = false;
    let mut saw_unit = false;
    let mut last_ch = '\0';
    for ch in rest.chars() {
        if ch.is_ascii_digit() {
            saw_digit = true;
        } else if matches!(ch, 'T' | 'Y' | 'M' | 'W' | 'D' | 'H' | 'S') {
            if ch != 'T' {
                saw_unit = true;
            }
        } else if matches!(ch, '.' | ',') {
            if !saw_digit {
                return false;
            }
        } else {
            return false;
        }
        last_ch = ch;
    }
    saw_digit && saw_unit && matches!(last_ch, 'Y' | 'M' | 'W' | 'D' | 'H' | 'S')
}

fn classify_unsupported_numeric_suffix(suffix: &str) -> Option<&'static str> {
    if suffix.is_empty() {
        return None;
    }
    if suffix.starts_with('_') && suffix[1..].chars().any(|c| c.is_ascii_digit()) {
        return Some("underscore_numeric_literal");
    }
    if let Some(rest) = suffix.strip_prefix('e').or_else(|| suffix.strip_prefix('E')) {
        let rest = rest
            .strip_prefix('+')
            .or_else(|| rest.strip_prefix('-'))
            .unwrap_or(rest);
        if rest.chars().next().is_some_and(|c| c.is_ascii_digit()) {
            return Some("scientific_notation_literal");
        }
    }
    if suffix.chars().any(|c| c.is_ascii_digit()) {
        return Some("compound_numeric_literal");
    }
    None
}

/// Detect quantitative / duration expressions that `extract_measurements` intentionally
/// does not parse so `check_draft_grounding` never silently certifies unparsed quantities.
fn detect_unsupported_quantitative_grammar(text: &str) -> Vec<String> {
    let tokens: Vec<&str> = text.split_whitespace().collect();
    let mut out = Vec::new();
    let mut idx = 0usize;
    while idx < tokens.len() {
        let raw_tok = tokens[idx];
        let tok = raw_tok
            .trim_matches(|c: char| matches!(c, ',' | ';' | '(' | ')' | '"' | '\'' | '.'));
        if tok.is_empty() {
            idx += 1;
            continue;
        }

        if is_iso8601_duration_token(tok) {
            out.push(format!("{tok} (iso8601_duration)"));
            idx += 1;
            continue;
        }

        // Check numeric literal with unsupported suffix (e.g. `45_000ms`, `4.5e4ms`, `1m30s`).
        let stripped = tok
            .strip_prefix('~')
            .unwrap_or(tok)
            .strip_prefix('$')
            .unwrap_or_else(|| tok.strip_prefix('~').unwrap_or(tok));
        let mut num_end = 0usize;
        let mut seen_dot = false;
        for (bi, ch) in stripped.char_indices() {
            if ch.is_ascii_digit() || (bi == 0 && ch == '-') {
                num_end = bi + ch.len_utf8();
            } else if ch == '.' && !seen_dot && num_end > 0 {
                seen_dot = true;
                num_end = bi + 1;
            } else if ch == ',' && num_end > 0 {
                num_end = bi + 1;
            } else {
                break;
            }
        }
        if num_end > 0 {
            let suffix = &stripped[num_end..];
            if let Some(kind) = classify_unsupported_numeric_suffix(suffix) {
                out.push(format!("{tok} ({kind})"));
                idx += 1;
                continue;
            }
        }

        // Check spelled-out cardinal/compound numbers (e.g. "forty-five seconds", "fifty-four").
        let low = tok.to_ascii_lowercase();
        let parts: Vec<&str> = low.split('-').filter(|p| !p.is_empty()).collect();
        let is_compound_spelled =
            parts.len() >= 2 && parts.iter().all(|p| is_spelled_number_word(p));
        let is_single_spelled = parts.len() == 1 && is_spelled_number_word(parts[0]);
        if is_compound_spelled || is_single_spelled {
            let next_clean = tokens
                .get(idx + 1)
                .map(|s| {
                    s.trim_matches(|c: char| matches!(c, ',' | ';' | '.' | ')' | '('))
                        .to_ascii_lowercase()
                })
                .unwrap_or_default();
            let next2_clean = tokens
                .get(idx + 2)
                .map(|s| {
                    s.trim_matches(|c: char| matches!(c, ',' | ';' | '.' | ')' | '('))
                        .to_ascii_lowercase()
                })
                .unwrap_or_default();
            if is_known_unit_word(&next_clean) {
                out.push(format!("{tok} {next_clean} (spelled_out_quantity)"));
                idx += 2;
                continue;
            } else if (next_clean == "a" || next_clean == "an" || is_spelled_number_word(&next_clean))
                && is_known_unit_word(&next2_clean)
            {
                out.push(format!(
                    "{tok} {next_clean} {next2_clean} (spelled_out_quantity)"
                ));
                idx += 3;
                continue;
            } else if is_compound_spelled {
                out.push(format!("{tok} (spelled_out_quantity)"));
                idx += 1;
                continue;
            }
        }

        idx += 1;
    }
    out
}

fn text_has_explicit_date(text: &str) -> bool {
    let bytes = text.as_bytes();
    for i in 0..bytes.len().saturating_sub(3) {
        if (bytes[i] == b'1' && bytes[i + 1] == b'9' || bytes[i] == b'2' && bytes[i + 1] == b'0')
            && bytes[i + 2].is_ascii_digit()
            && bytes[i + 3].is_ascii_digit()
        {
            return true;
        }
    }
    let low = text.to_ascii_lowercase();
    low.contains("as of ")
        || low.contains("q1 ")
        || low.contains("q2 ")
        || low.contains("q3 ")
        || low.contains("q4 ")
}

/// Extract quantitative measurements (value, unit, denominator, approx qualifier, dated flag)
/// from free-form text without external regex crates.
pub fn extract_measurements(text: &str) -> Vec<ParsedMeasurement> {
    let dated = text_has_explicit_date(text);
    let tokens: Vec<&str> = text.split_whitespace().collect();
    let mut out = Vec::new();

    for (idx, raw_tok) in tokens.iter().enumerate() {
        let mut tok =
            raw_tok.trim_matches(|c: char| matches!(c, ',' | ';' | '(' | ')' | '"' | '\'' | '.'));
        if tok.is_empty() {
            continue;
        }
        let mut approx = tok.starts_with('~');
        if approx {
            tok = &tok[1..];
        }
        if idx > 0 {
            let prev = tokens[idx - 1].to_ascii_lowercase();
            let prev2 = if idx > 1 {
                format!("{} {}", tokens[idx - 2].to_ascii_lowercase(), prev)
            } else {
                String::new()
            };
            if APPROX_MARKERS.iter().any(|m| prev == *m || prev2 == *m) {
                approx = true;
            }
        }

        let mut leading_unit: Option<String> = None;
        if let Some(rest) = tok.strip_prefix('$') {
            leading_unit = Some("usd".into());
            tok = rest;
        }

        // Split leading numeric portion (ignoring thousands commas).
        let mut num_end = 0usize;
        let mut seen_dot = false;
        for (bi, ch) in tok.char_indices() {
            if ch.is_ascii_digit() || (bi == 0 && ch == '-') {
                num_end = bi + ch.len_utf8();
            } else if ch == '.' && !seen_dot && num_end > 0 {
                seen_dot = true;
                num_end = bi + 1;
            } else if ch == ',' && num_end > 0 {
                num_end = bi + 1;
            } else {
                break;
            }
        }
        if num_end == 0 {
            continue;
        }
        let num_str = tok[..num_end].replace(',', "");
        let Ok(value) = num_str.parse::<f64>() else {
            continue;
        };
        if !value.is_finite() {
            continue;
        }
        // Skip bare 4-digit calendar years (1900..=2100) with no attached unit or denominator.
        let suffix = &tok[num_end..];
        // Do not misparse unsupported numeric literals (e.g. `45_000ms`, `4.5e4ms`, `1m30s`)
        // into truncated values with bogus units; let unsupported-grammar detection report them honestly.
        if classify_unsupported_numeric_suffix(suffix).is_some() {
            continue;
        }
        let next_tok = tokens
            .get(idx + 1)
            .map(|s| s.trim_matches(|c: char| matches!(c, ',' | ';' | '.' | ')' | '(')))
            .unwrap_or("");
        let next2_tok = tokens
            .get(idx + 2)
            .map(|s| s.trim_matches(|c: char| matches!(c, ',' | ';' | '.' | ')' | '(')))
            .unwrap_or("");
        let next3_tok = tokens
            .get(idx + 3)
            .map(|s| s.trim_matches(|c: char| matches!(c, ',' | ';' | '.' | ')' | '(')))
            .unwrap_or("");

        let mut unit: Option<String> = leading_unit;
        let mut denominator: Option<String> = None;

        if !suffix.is_empty() {
            if let Some((u_part, d_part)) = suffix.split_once('/') {
                if !u_part.is_empty() {
                    unit = Some(normalize_unit(u_part));
                }
                if !d_part.is_empty() {
                    denominator = Some(normalize_unit(d_part));
                }
            } else {
                unit = Some(normalize_unit(suffix));
            }
        }

        if unit.is_none() && !next_tok.is_empty() {
            let nl = next_tok.to_ascii_lowercase();
            if nl == "per" && !next2_tok.is_empty() {
                denominator = Some(normalize_unit(next2_tok));
            } else if let Some((u_part, d_part)) = nl.split_once('/') {
                if !u_part.is_empty() {
                    unit = Some(normalize_unit(u_part));
                }
                if !d_part.is_empty() {
                    denominator = Some(normalize_unit(d_part));
                }
            } else if is_known_unit_word(&nl) {
                unit = Some(normalize_unit(&nl));
                if next2_tok.eq_ignore_ascii_case("per") && !next3_tok.is_empty() {
                    denominator = Some(normalize_unit(next3_tok));
                } else if let Some(d) = next2_tok.strip_prefix('/') {
                    if !d.is_empty() {
                        denominator = Some(normalize_unit(d));
                    }
                }
            }
        } else if denominator.is_none() {
            if next_tok.eq_ignore_ascii_case("per") && !next2_tok.is_empty() {
                denominator = Some(normalize_unit(next2_tok));
            } else if let Some(d) = next_tok.strip_prefix('/') {
                if !d.is_empty() {
                    denominator = Some(normalize_unit(d));
                }
            }
        }

        if unit.is_none()
            && denominator.is_none()
            && value.fract() == 0.0
            && (1900.0..=2100.0).contains(&value)
        {
            continue;
        }

        out.push(ParsedMeasurement {
            raw: (*raw_tok).to_owned(),
            value,
            unit,
            denominator,
            approximate: approx,
            dated,
        });
    }
    out
}

fn is_known_unit_word(w: &str) -> bool {
    matches!(
        w,
        "us" | "usec"
            | "usecs"
            | "microsecond"
            | "microseconds"
            | "ms"
            | "millisecond"
            | "milliseconds"
            | "s"
            | "sec"
            | "secs"
            | "second"
            | "seconds"
            | "min"
            | "mins"
            | "minute"
            | "minutes"
            | "hr"
            | "hrs"
            | "hour"
            | "hours"
            | "day"
            | "days"
            | "week"
            | "weeks"
            | "month"
            | "months"
            | "year"
            | "years"
            | "percent"
            | "pct"
            | "usd"
            | "dollar"
            | "dollars"
            | "kb"
            | "mb"
            | "gb"
            | "tb"
            | "kib"
            | "mib"
            | "gib"
            | "tib"
            | "byte"
            | "bytes"
            | "req"
            | "reqs"
            | "request"
            | "requests"
            | "user"
            | "users"
            | "engineer"
            | "engineers"
            | "person"
            | "people"
            | "report"
            | "reports"
            | "records"
            | "nodes"
            | "items"
    )
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum EpistemicStatus {
    Asserted,
    Inferred,
    IndependentlyVerifiedPublication,
    HumanReviewed {
        reviewed_by: String,
        reviewed_at_unix: i64,
        reviewed_record_sha256: String,
        review_stale: bool,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        stale_reason: Option<String>,
    },
}

/// Persisted optional human-review attestation stored in `AuxiliaryRecord.metadata["human_review_attestation"]`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct HumanReviewAttestation {
    pub reviewed_by: String,
    pub reviewed_at_unix: i64,
    pub reviewed_record_sha256: String,
}

/// Bounded, revision-pinned reusable assertion projected from canonical Git nodes (#227).
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct AssertionRecord {
    pub assertion_id: String,
    pub node_id: u32,
    pub record_sha256: String,
    pub revision: String,
    pub payload: String,
    pub author_or_source: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source_span: Option<String>,
    pub attribution_present: bool,
    pub approval_present: bool,
    pub measurements: Vec<ParsedMeasurement>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub as_of_time: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub effective_from: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub effective_until: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub captured_at: Option<String>,
    pub time_precision: TimePrecision,
    pub scopes: Vec<ApplicabilityScope>,
    pub independent_support_count: usize,
    pub raw_support_count: usize,
    pub collapsed_copy_or_cycle_count: usize,
    #[serde(default)]
    pub unknown_independence_count: usize,
    #[serde(default)]
    pub unresolved_dependency_count: usize,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub explicit_dependency_ids: Vec<u32>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub citation_ids: Vec<u32>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub verification_claim_ids: Vec<u32>,
    #[serde(default)]
    pub unknown_edge_count: usize,
    pub open_dispute_ids: Vec<String>,
    pub superseded_by: Vec<u32>,
    pub withdrawn: bool,
    pub epistemic_status: EpistemicStatus,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AssertionProjectionRequest {
    #[serde(default = "default_head")]
    pub revision: String,
    #[serde(default)]
    pub accepted_tip: Option<String>,
    #[serde(default)]
    pub time_semantics: Option<TimeSemantics>,
    #[serde(default)]
    pub as_of_valid: Option<i64>,
    #[serde(default)]
    pub as_of_known: Option<i64>,
    #[serde(default)]
    pub max_sensitivity: Option<u8>,
    #[serde(default)]
    pub grant: Option<LibrarianGrant>,
    #[serde(default)]
    pub now_unix: Option<i64>,
    #[serde(default = "default_max_assertions")]
    pub limit: usize,
}

impl Default for AssertionProjectionRequest {
    fn default() -> Self {
        Self {
            revision: default_head(),
            accepted_tip: None,
            time_semantics: None,
            as_of_valid: None,
            as_of_known: None,
            max_sensitivity: None,
            grant: None,
            now_unix: None,
            limit: default_max_assertions(),
        }
    }
}

fn default_head() -> String {
    "HEAD".into()
}
fn default_max_assertions() -> usize {
    500
}

fn node_eligible_fail_closed(
    snap: &Snapshot,
    id: u32,
    max_sensitivity: Option<u8>,
    grant: Option<&LibrarianGrant>,
    now: i64,
) -> bool {
    let Some(rec) = snap.records.get(&id) else {
        return false;
    };
    if rec.payload == "[REDACTED]" {
        return false;
    }
    if let Some(max_s) = max_sensitivity {
        if !rec
            .metadata
            .get(Field::Sensitivity)
            .is_some_and(|v| v.code() <= max_s)
        {
            return false;
        }
    }
    if let Some(g) = grant {
        let labels = node_labels_lower(snap, id);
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
        let sensitivity = rec
            .metadata
            .get(Field::Sensitivity)
            .map(|v| v.code())
            .unwrap_or(3);
        let boundary = SourceAccessBoundary {
            store_id: None,
            root_id: Some(format!("node:{id}")),
            project,
            is_personal,
            allowed_audiences,
            sensitivity,
            ..Default::default()
        };
        if !g.permits_source(&boundary, now, LibrarianAction::Disclose) {
            return false;
        }
    }
    true
}

/// Project canonical Git nodes into bounded, revision-pinned time-qualified assertions (#227).
pub fn project_assertions(req: &AssertionProjectionRequest) -> Result<JsonValue> {
    let started = Instant::now();
    let lookup_started = Instant::now();
    let (commit, accepted_ancestry_verified) =
        verify_accepted_ancestry(&req.revision, req.accepted_tip.as_deref())?;
    let snap = Snapshot::load(&commit)?;
    let lookup_us = lookup_started.elapsed().as_micros() as u64;

    let traversal_started = Instant::now();
    let assertions =
        project_assertions_from_snapshot(&snap, &commit, accepted_ancestry_verified, req)?;
    let traversal_us = traversal_started.elapsed().as_micros() as u64;

    let decoding_started = Instant::now();
    let assertions_json = serde_json::to_value(&assertions).map_err(|e| e.to_string())?;
    let decoding_us = decoding_started.elapsed().as_micros() as u64;

    Ok(json!({
        "schema_version": ASSERTIONS_SCHEMA_VERSION,
        "revision": commit,
        "accepted_ancestry_verified": accepted_ancestry_verified,
        "count": assertions.len(),
        "llm_invoked": false,
        "absence_of_attribution_is_not_truth": true,
        "assertions": assertions_json,
        "stage_costs_us": {
            "lookup_us": lookup_us,
            "traversal_us": traversal_us,
            "decoding_us": decoding_us,
        },
        "measured_cost_ms": started.elapsed().as_millis() as u64,
    }))
}

fn project_assertions_from_snapshot(
    snap: &Snapshot,
    commit: &str,
    accepted_ancestry_verified: bool,
    req: &AssertionProjectionRequest,
) -> Result<Vec<AssertionRecord>> {
    let now = req.now_unix.unwrap_or(0);
    let aux_map = load_all_auxiliary(commit).unwrap_or_default();
    let cited_map = load_all_cited_passages(commit).unwrap_or_default();
    let lineage = build_graph_origin_lineage(snap);

    let disputes = list_disputes_in_snapshot(
        snap,
        &DisputeQuery {
            revision: commit.to_owned(),
            accepted_tip: req.accepted_tip.clone(),
            dispute_id: None,
            node_id: None,
            participant: None,
            subject: None,
            project: None,
            state: None,
            as_of_valid: req.as_of_valid,
            as_of_known: req.as_of_known,
            max_sensitivity: req.max_sensitivity,
            grant: req.grant.clone(),
            include_unlinked_semantic: true,
            limit: None,
        },
        commit,
        accepted_ancestry_verified,
    )
    .map(|d| d.disputes)
    .unwrap_or_default();

    let mut disputes_by_node: Map<u32, Vec<String>> = Map::new();
    for d in &disputes {
        for s in &d.sides {
            disputes_by_node
                .entry(s.node_id)
                .or_default()
                .push(d.dispute_id.clone());
        }
    }

    // Map superseding edges, withdrawal edges, and incoming support edges.
    let mut superseded_by: Map<u32, Vec<u32>> = Map::new();
    let mut supported_by_nodes: Map<u32, Vec<u32>> = Map::new();
    let mut withdrawn_node_ids: Set<u32> = Set::new();
    let mut withdrawn_nodes: Set<String> = Set::new();
    for (&nid, rec) in &snap.records {
        if is_withdrawn_current(&snap.graph, nid) || rec.payload == "[REDACTED]" {
            withdrawn_node_ids.insert(nid);
            withdrawn_nodes.insert(format!("node:{nid}"));
        }
    }
    for (&u, ctx) in &snap.graph.nodes {
        let u_ts = node_timestamp_i64(snap, u);
        if let Some(as_of_k) = req.as_of_known {
            if u_ts.is_some_and(|t| t > as_of_k) {
                continue;
            }
        }
        for e in &ctx.edges {
            match EdgeKind::classify(&e.kind) {
                EdgeKind::Supersedes => {
                    superseded_by.entry(e.target).or_default().push(u);
                }
                EdgeKind::Withdraws => {
                    for member in
                        crate::bitemporal::logical_assertion_members(&snap.graph, e.target)
                    {
                        withdrawn_node_ids.insert(member);
                        withdrawn_nodes.insert(format!("node:{member}"));
                    }
                    withdrawn_node_ids.insert(e.target);
                    withdrawn_nodes.insert(format!("node:{}", e.target));
                }
                EdgeKind::SupportedBy | EdgeKind::VerifiedBy => {
                    supported_by_nodes.entry(u).or_default().push(e.target);
                }
                _ => {}
            }
        }
    }

    let mut out = Vec::new();
    for (&id, rec) in &snap.records {
        if out.len() >= req.limit {
            break;
        }
        if !node_eligible_fail_closed(snap, id, req.max_sensitivity, req.grant.as_ref(), now) {
            continue;
        }
        let ts_unix = node_timestamp_i64(snap, id);
        if let Some(as_of_k) = req.as_of_known {
            if ts_unix.is_some_and(|t| t > as_of_k) {
                continue;
            }
        }
        let (eff_from, eff_until) = valid_interval(snap, id);
        if let Some(as_of_v) = req.as_of_valid {
            if eff_from.is_some_and(|s| s > as_of_v) {
                continue;
            }
        }

        let sha = record_digest(snap, id)?;
        let src_str = node_source_str(snap, id);
        let attribution_present =
            !src_str.eq_ignore_ascii_case("unknown") && !src_str.trim().is_empty();
        let source_span = cited_map
            .get(&id)
            .and_then(|cp| {
                cp.section
                    .clone()
                    .or_else(|| cp.page.map(|p| format!("page:{p}")))
            })
            .or_else(|| {
                aux_map.get(&id).and_then(|a| {
                    a.metadata.get("intake_profile_provenance").and_then(|p| {
                        p["source_metadata"]["source_span"]
                            .as_str()
                            .map(str::to_owned)
                    })
                })
            });

        // Classify explicit outgoing edges with fail-closed visibility (#229).
        let mut explicit_dependency_ids: Vec<u32> = Vec::new();
        let mut citation_ids: Vec<u32> = Vec::new();
        let mut verification_claim_ids: Vec<u32> = Vec::new();
        let mut unknown_edge_count: usize = 0;
        let mut unresolved_dependency_count: usize = 0;
        if let Some(ctx) = snap.graph.nodes.get(&id) {
            for e in &ctx.edges {
                let target_permitted = node_eligible_fail_closed(
                    snap,
                    e.target,
                    req.max_sensitivity,
                    req.grant.as_ref(),
                    now,
                );
                match EdgeKind::classify(&e.kind) {
                    EdgeKind::DependsOn | EdgeKind::DerivedFrom => {
                        if target_permitted {
                            explicit_dependency_ids.push(e.target);
                            let target_withdrawn = withdrawn_node_ids.contains(&e.target);
                            let target_superseded =
                                superseded_by.get(&e.target).is_some_and(|v| !v.is_empty())
                                    || snap
                                        .records
                                        .get(&e.target)
                                        .and_then(|r| r.metadata.get(Field::MaintenanceState))
                                        == Some(MaintenanceState::Superseded.into());
                            let target_disputed = disputes_by_node
                                .get(&e.target)
                                .is_some_and(|v| !v.is_empty());
                            if target_withdrawn || target_superseded || target_disputed {
                                unresolved_dependency_count += 1;
                            }
                        } else {
                            // Fail closed: count unresolved dependency without leaking withheld target ID.
                            unresolved_dependency_count += 1;
                        }
                    }
                    EdgeKind::InformedBy => {
                        if target_permitted {
                            citation_ids.push(e.target);
                        }
                    }
                    EdgeKind::VerifiedBy => {
                        if target_permitted {
                            verification_claim_ids.push(e.target);
                        }
                    }
                    EdgeKind::Unknown(_) => {
                        unknown_edge_count += 1;
                    }
                    _ => {}
                }
            }
        }
        explicit_dependency_ids.sort_unstable();
        explicit_dependency_ids.dedup();
        citation_ids.sort_unstable();
        citation_ids.dedup();
        verification_claim_ids.sort_unstable();
        verification_claim_ids.dedup();

        // Origin accounting (#158, #229): count independent supporting origins, collapsing
        // copies, shared-source duplicate readings & cycles, excluding withdrawn or withheld targets!
        let mut support_spans = vec![ClaimSourceSpan {
            origin_id: format!("node:{id}"),
            source_id: format!("node:{id}"),
            revision: 1,
            turn_id: format!("node:{id}"),
            char_start: 0,
            char_end: 0,
            timestamp: ts_unix.unwrap_or(0),
            root_id: None,
        }];
        if let Some(sup_ids) = supported_by_nodes.get(&id) {
            for &sid in sup_ids {
                if node_eligible_fail_closed(
                    snap,
                    sid,
                    req.max_sensitivity,
                    req.grant.as_ref(),
                    now,
                ) {
                    support_spans.push(ClaimSourceSpan {
                        origin_id: format!("node:{sid}"),
                        source_id: format!("node:{sid}"),
                        revision: 1,
                        turn_id: format!("node:{sid}"),
                        char_start: 0,
                        char_end: 0,
                        timestamp: node_timestamp_i64(snap, sid).unwrap_or(0),
                        root_id: None,
                    });
                }
            }
        }
        let raw_support_count = support_spans.len();
        let empty_w = Set::new();
        let accounting =
            resolve_independent_origins(&support_spans, &lineage, &withdrawn_nodes, &empty_w);
        let independent_support_count = accounting.independent_support_count;
        let unknown_independence_count = accounting.uncertain_independence_origins.len();
        let collapsed_copy_or_cycle_count = raw_support_count.saturating_sub(
            independent_support_count
                + unknown_independence_count
                + accounting.withdrawn_transitive_count,
        );

        let open_dispute_ids = disputes_by_node.get(&id).cloned().unwrap_or_default();
        let sup_list = superseded_by.get(&id).cloned().unwrap_or_default();
        let withdrawn = withdrawn_node_ids.contains(&id);

        // Epistemic status: strict separation of asserted, inferred, independently verified publication,
        // and human reviewed (with post-review staleness invalidation!).
        let review_att: Option<HumanReviewAttestation> = aux_map
            .get(&id)
            .and_then(|a| a.metadata.get(AUX_HUMAN_REVIEW_KEY))
            .and_then(|v| serde_json::from_value(v.clone()).ok());

        let is_derived_or_inferred = matches!(
            rec.metadata.get(Field::DerivationKind),
            Some(crate::Value::DerivationKind(
                DerivationKind::Inferred | DerivationKind::Synthesized
            ))
        );

        let (epistemic_status, approval_present) = if let Some(att) = review_att {
            let mut stale = att.reviewed_record_sha256 != sha;
            let mut stale_reason = if stale {
                Some("material_record_changed_after_review".into())
            } else {
                None
            };
            if !stale && (!open_dispute_ids.is_empty() || !sup_list.is_empty() || withdrawn) {
                // Check if contradicting/superseding evidence arrived after `reviewed_at_unix`.
                let newer_conflict = sup_list
                    .iter()
                    .filter_map(|&sid| node_timestamp_i64(snap, sid))
                    .any(|t| t > att.reviewed_at_unix)
                    || !open_dispute_ids.is_empty();
                if newer_conflict || withdrawn {
                    stale = true;
                    stale_reason =
                        Some("newer_contradicting_or_superseding_evidence_after_review".into());
                }
            }
            (
                EpistemicStatus::HumanReviewed {
                    reviewed_by: att.reviewed_by,
                    reviewed_at_unix: att.reviewed_at_unix,
                    reviewed_record_sha256: att.reviewed_record_sha256,
                    review_stale: stale,
                    stale_reason,
                },
                !stale,
            )
        } else if is_derived_or_inferred {
            // Synthesized or inferred derivations never gain verified-publication authority from confidence alone.
            (EpistemicStatus::Inferred, false)
        } else if rec.metadata.get(Field::Confidence) == Some(Confidence::Verified.into())
            && rec.metadata.get(Field::SourceKind) == Some(SourceKind::Publication.into())
            && independent_support_count >= 1
        {
            (EpistemicStatus::IndependentlyVerifiedPublication, false)
        } else {
            (EpistemicStatus::Asserted, false)
        };

        let bt = snap.graph.bitemporal.get(&id);
        let time_precision = bt
            .and_then(|b| b.temporal.valid_from.as_ref().map(|p| p.precision))
            .unwrap_or(if ts_unix.is_some() {
                TimePrecision::Second
            } else {
                TimePrecision::Unknown
            });

        out.push(AssertionRecord {
            assertion_id: format!("asrt:{id}:{}", &sha[..12]),
            node_id: id,
            record_sha256: sha,
            revision: commit.to_owned(),
            payload: rec.payload.clone(),
            author_or_source: src_str,
            source_span,
            attribution_present,
            approval_present,
            measurements: extract_measurements(&rec.payload),
            as_of_time: ts_unix,
            effective_from: eff_from,
            effective_until: eff_until,
            captured_at: snap.graph.times.get(&rec.time).cloned(),
            time_precision,
            scopes: effective_scopes(snap, id),
            independent_support_count,
            raw_support_count,
            collapsed_copy_or_cycle_count,
            unknown_independence_count,
            unresolved_dependency_count,
            explicit_dependency_ids,
            citation_ids,
            verification_claim_ids,
            unknown_edge_count,
            open_dispute_ids,
            superseded_by: sup_list,
            withdrawn,
            epistemic_status,
        });
    }
    Ok(out)
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CandidateSpanKind {
    DirectQuote,
    #[default]
    SourceAssertion,
    DerivedParaphrase,
    UserRecommendation,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CandidateClaimInput {
    pub text: String,
    #[serde(default)]
    pub span_kind: CandidateSpanKind,
    #[serde(default)]
    pub cited_node_id: Option<u32>,
    #[serde(default)]
    pub attributed_speaker: Option<String>,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DraftGroundingRequest {
    #[serde(default = "default_head")]
    pub revision: String,
    #[serde(default)]
    pub accepted_tip: Option<String>,
    #[serde(default)]
    pub as_of_valid: Option<i64>,
    #[serde(default)]
    pub as_of_known: Option<i64>,
    #[serde(default)]
    pub max_sensitivity: Option<u8>,
    #[serde(default)]
    pub grant: Option<LibrarianGrant>,
    #[serde(default)]
    pub now_unix: Option<i64>,
    #[serde(default)]
    pub draft_text: Option<String>,
    #[serde(default)]
    pub candidate_claims: Vec<CandidateClaimInput>,
}

fn split_draft_sentences(text: &str) -> Vec<CandidateClaimInput> {
    text.split(['\n', '.'])
        .map(str::trim)
        .filter(|s| s.len() >= 6)
        .map(|s| CandidateClaimInput {
            text: s.to_owned(),
            span_kind: if s.contains('"') || s.contains('“') {
                CandidateSpanKind::DirectQuote
            } else {
                CandidateSpanKind::SourceAssertion
            },
            cited_node_id: None,
            attributed_speaker: None,
        })
        .collect()
}

/// Report-only candidate draft grounding checker (#227, #134).
/// Evaluates candidate claims against eligible projected assertions without mutating state,
/// rewriting the draft, invoking models, or leaking inaccessible private evidence.
pub fn check_draft_grounding(req: &DraftGroundingRequest) -> Result<JsonValue> {
    let started = Instant::now();
    let (commit, accepted_ancestry_verified) =
        verify_accepted_ancestry(&req.revision, req.accepted_tip.as_deref())?;
    let snap = Snapshot::load(&commit)?;
    let assertions = project_assertions_from_snapshot(
        &snap,
        &commit,
        accepted_ancestry_verified,
        &AssertionProjectionRequest {
            revision: commit.clone(),
            accepted_tip: req.accepted_tip.clone(),
            time_semantics: None,
            as_of_valid: req.as_of_valid,
            as_of_known: req.as_of_known,
            max_sensitivity: req.max_sensitivity,
            grant: req.grant.clone(),
            now_unix: req.now_unix,
            limit: 2000,
        },
    )?;

    let claims: Vec<CandidateClaimInput> = if !req.candidate_claims.is_empty() {
        req.candidate_claims.clone()
    } else if let Some(ref draft) = req.draft_text {
        split_draft_sentences(draft)
    } else {
        return Err("GROUNDING_EMPTY_INPUT: supply draft_text or candidate_claims".into());
    };

    let by_id: Map<u32, &AssertionRecord> = assertions.iter().map(|a| (a.node_id, a)).collect();
    let mut findings = Vec::new();
    let mut summary_counts: Map<String, usize> = Map::new();

    for (idx, claim) in claims.iter().enumerate() {
        let low = claim.text.to_ascii_lowercase();
        let claim_stems = content_stems(&claim.text);
        let claim_meas = extract_measurements(&claim.text);
        let unsupported_quant = detect_unsupported_quantitative_grammar(&claim.text);
        let mut codes: Vec<&'static str> = Vec::new();
        let mut details: Vec<String> = Vec::new();

        // Check explicit citation first if supplied.
        let mut matched: Vec<(usize, &AssertionRecord)> = Vec::new();
        if let Some(cid) = claim.cited_node_id {
            match by_id.get(&cid) {
                Some(&asrt) => {
                    let overlap = claim_stems
                        .intersection(&content_stems(&asrt.payload))
                        .count();
                    if overlap == 0 {
                        codes.push("stale_or_mismatched_citation");
                        details.push(format!(
                            "cited node {cid} has zero topical overlap with claim"
                        ));
                    }
                    matched.push((overlap.max(1), asrt));
                }
                None => {
                    codes.push("stale_or_mismatched_citation");
                    details.push(
                        "cited node is unavailable, withdrawn, redacted, or outside reader scope"
                            .into(),
                    );
                }
            }
        } else {
            for asrt in &assertions {
                let astems = content_stems(&asrt.payload);
                let overlap = claim_stems.intersection(&astems).count();
                if overlap >= 2 || (!claim_stems.is_empty() && overlap == claim_stems.len()) {
                    matched.push((overlap, asrt));
                }
            }
            matched.sort_by(|a, b| b.0.cmp(&a.0).then_with(|| a.1.node_id.cmp(&b.1.node_id)));
        }

        // Check unsupported absolutes.
        if ABSOLUTE_MARKERS.iter().any(|m| low.contains(m)) {
            let backed_by_verified = matched.iter().any(|(_, a)| {
                matches!(
                    a.epistemic_status,
                    EpistemicStatus::IndependentlyVerifiedPublication
                ) && a.open_dispute_ids.is_empty()
                    && !a.withdrawn
                    && a.superseded_by.is_empty()
            });
            if !backed_by_verified {
                codes.push("unsupported_absolute");
                details
                    .push("absolute claim lacks uncontested independently verified backing".into());
            }
        }

        // Check fabricated verification claims (#134, #227).
        if VERIFICATION_CLAIM_MARKERS.iter().any(|m| low.contains(m)) {
            let truly_verified = matched.iter().any(|(_, a)| {
                matches!(
                    a.epistemic_status,
                    EpistemicStatus::IndependentlyVerifiedPublication
                ) && a.independent_support_count >= 2
            });
            if !truly_verified {
                codes.push("fabricated_verification");
                details.push("claim asserts independent verification not backed by >=2 independent verified origins".into());
            }
        }

        if matched.is_empty() {
            if !claim_meas.is_empty() {
                codes.push("unsupported_or_undated_number");
                details.push("quantitative claim has zero eligible supporting evidence".into());
            } else {
                codes.push("no_evidence");
                details.push("no eligible supporting assertion found in pinned snapshot".into());
            }
        } else {
            let (best_overlap, best) = matched[0];

            // Active withdrawal / supersession / reversal check.
            if best.withdrawn
                || !best.superseded_by.is_empty()
                || snap
                    .records
                    .get(&best.node_id)
                    .and_then(|r| r.metadata.get(Field::MaintenanceState))
                    == Some(MaintenanceState::Superseded.into())
            {
                codes.push("outdated_or_reversed_claim");
                details.push(format!(
                    "matched assertion node {} is withdrawn or superseded by {:?}",
                    best.node_id, best.superseded_by
                ));
            } else if !detect_incompatibility_signals(&claim.text, &best.payload).is_empty() {
                codes.push("outdated_or_reversed_claim");
                details.push(format!(
                    "candidate claim reverses or contradicts accepted assertion node {}",
                    best.node_id
                ));
            }

            // Active dispute / competing sources check.
            if !best.open_dispute_ids.is_empty() {
                codes.push("active_conflict");
                details.push(format!(
                    "matched assertion node {} participates in open dispute(s) {:?}",
                    best.node_id, best.open_dispute_ids
                ));
            }

            // Stale human review check.
            if let EpistemicStatus::HumanReviewed {
                review_stale: true,
                ref stale_reason,
                ..
            } = best.epistemic_status
            {
                codes.push("stale_prior_review");
                details.push(format!(
                    "prior review on node {} is stale ({})",
                    best.node_id,
                    stale_reason.as_deref().unwrap_or("changed")
                ));
            }

            // Ambiguous independent support (copied/circular corroboration).
            if best.collapsed_copy_or_cycle_count > 0 && best.independent_support_count < 2 {
                codes.push("ambiguous_independent_support");
                details.push(format!(
                    "raw support ({}) collapses to {} independent origin(s)",
                    best.raw_support_count, best.independent_support_count
                ));
            }

            // Unknown origin is unknown independence (#229).
            if best.independent_support_count == 0 && best.unknown_independence_count > 0 {
                codes.push("unknown_source_independence");
                details.push(
                    "matched assertion has unknown origin; unknown origin cannot establish independent support"
                        .into(),
                );
            }

            // Supported premise does NOT certify an authored inferential edge (#229).
            if matches!(best.epistemic_status, EpistemicStatus::Inferred) {
                codes.push("inferred_not_certified");
                details.push(
                    "matched assertion is an authored inference; supported premises do not certify an inferential edge"
                        .into(),
                );
            }

            // Unresolved, withdrawn, disputed, or withheld required dependency (#229).
            if best.unresolved_dependency_count > 0 {
                codes.push("unresolved_dependency");
                details.push(format!(
                    "matched assertion has {} unresolved, withdrawn, disputed, or withheld required dependency(ies)",
                    best.unresolved_dependency_count
                ));
            }

            // Wrong attribution check (speaker/source explicitly named in draft or input diverges from source).
            if let Some(ref speaker) = claim.attributed_speaker {
                let sp_low = speaker.trim().to_ascii_lowercase();
                if !sp_low.is_empty()
                    && !best.author_or_source.to_ascii_lowercase().contains(&sp_low)
                    && !snap
                        .graph
                        .nodes
                        .get(&best.node_id)
                        .map(|c| c.provenance.to_ascii_lowercase().contains(&sp_low))
                        .unwrap_or(false)
                {
                    codes.push("wrong_attribution");
                    details.push(format!(
                        "draft attributes claim to '{speaker}', but matched source is '{}'",
                        best.author_or_source
                    ));
                }
            }

            // Quantitative checks: generic dimensional equivalence, unit/denominator mismatch,
            // approximate-vs-exact omission, undated numbers, and honest unsupported-grammar reporting.
            for cm in &claim_meas {
                if !cm.dated && best.effective_until.is_some() {
                    codes.push("unsupported_or_undated_number");
                    details.push(format!(
                        "quantitative claim '{}' omits date/as_of for time-bounded source node {}",
                        cm.raw, best.node_id
                    ));
                }
                let best_sm = best
                    .measurements
                    .iter()
                    .find(|m| {
                        matches!(
                            compare_measurements(cm, m, best.node_id),
                            MeasurementComparison::ExactMatch
                        )
                    })
                    .or_else(|| {
                        best.measurements.iter().find(|m| {
                            matches!(
                                compare_measurements(cm, m, best.node_id),
                                MeasurementComparison::EquivalentUnit { .. }
                            )
                        })
                    })
                    .or_else(|| {
                        best.measurements
                            .iter()
                            .find(|m| (m.value - cm.value).abs() < 1e-6)
                    })
                    .or_else(|| {
                        best.measurements.iter().find(|m| {
                            m.unit == cm.unit
                                || match (
                                    m.unit.as_deref().and_then(canonical_unit_scale),
                                    cm.unit.as_deref().and_then(canonical_unit_scale),
                                ) {
                                    (Some((sd, _)), Some((cd, _))) => sd == cd,
                                    _ => false,
                                }
                        })
                    })
                    .or_else(|| best.measurements.first());

                if let Some(sm) = best_sm {
                    match compare_measurements(cm, sm, best.node_id) {
                        MeasurementComparison::ExactMatch => {
                            if sm.approximate && !cm.approximate {
                                codes.push("approximate_vs_exact_mismatch");
                                details.push(format!(
                                    "source value '{}' is approximate, but draft presents it as exact",
                                    sm.raw
                                ));
                            }
                        }
                        MeasurementComparison::EquivalentUnit { diagnostic } => {
                            details.push(diagnostic);
                            if sm.approximate && !cm.approximate {
                                codes.push("approximate_vs_exact_mismatch");
                                details.push(format!(
                                    "source value '{}' is approximate, but draft presents it as exact",
                                    sm.raw
                                ));
                            }
                        }
                        MeasurementComparison::ValueMismatch { diagnostic } => {
                            codes.push("outdated_or_reversed_claim");
                            details.push(diagnostic);
                        }
                        MeasurementComparison::UnitOrDenominatorMismatch { diagnostic } => {
                            codes.push("unit_or_denominator_mismatch");
                            details.push(diagnostic);
                            if sm.approximate && !cm.approximate {
                                codes.push("approximate_vs_exact_mismatch");
                                details.push(format!(
                                    "source value '{}' is approximate, but draft presents it as exact",
                                    sm.raw
                                ));
                            }
                        }
                    }
                } else {
                    codes.push("unsupported_or_undated_number");
                    details.push(format!(
                        "draft states quantitative value '{}' absent from matched source node {}",
                        cm.raw, best.node_id
                    ));
                }
            }

            if !unsupported_quant.is_empty() && !best.measurements.is_empty() {
                codes.push("unknown_requires_agent_judgment");
                details.push(format!(
                    "unsupported quantitative grammar [{}] against quantitative source node {}; deterministic grounding cannot certify unparsed expressions",
                    unsupported_quant.join(", "),
                    best.node_id
                ));
            }

            // Omitted qualifier or non-global scope check.
            let src_low = best.payload.to_ascii_lowercase();
            let has_non_global_scope = best.scopes.iter().any(|s| s.kind != ScopeKind::Global);
            let src_has_qualifier = QUALIFIER_MARKERS.iter().any(|q| src_low.contains(q));
            let draft_has_qualifier = QUALIFIER_MARKERS.iter().any(|q| low.contains(q))
                || best.scopes.iter().any(|s| {
                    s.target
                        .as_deref()
                        .is_some_and(|t| low.contains(&t.to_ascii_lowercase()))
                });
            if (has_non_global_scope || src_has_qualifier) && !draft_has_qualifier {
                codes.push("omitted_qualifier_or_scope");
                details.push(format!(
                    "source node {} carries scope/qualifier constraints omitted by candidate draft",
                    best.node_id
                ));
            }

            // If no explicit error fired, distinguish clear support from low-overlap uncertainty!
            if codes.is_empty() {
                let ratio_ok = claim_stems.is_empty()
                    || (best_overlap * 2 >= claim_stems.len() && best_overlap >= 2);
                if ratio_ok {
                    codes.push("supported");
                } else {
                    codes.push("unknown_requires_agent_judgment");
                    details.push("partial topical overlap only; deterministic grounding cannot certify support".into());
                }
            }
        }

        codes.sort_unstable();
        codes.dedup();
        let primary = codes[0];
        *summary_counts.entry(primary.to_owned()).or_insert(0) += 1;

        findings.push(json!({
            "claim_index": idx,
            "span_kind": claim.span_kind,
            "claim_text": claim.text,
            "primary_finding": primary,
            "findings": codes,
            "details": details,
            "matched_node_ids": matched.iter().take(3).map(|(_, a)| a.node_id).collect::<Vec<_>>(),
            "matched_revisions": matched.iter().take(3).map(|(_, a)| a.record_sha256.clone()).collect::<Vec<_>>(),
        }));
    }

    Ok(json!({
        "schema_version": GROUNDING_REPORT_SCHEMA_VERSION,
        "revision": commit,
        "accepted_ancestry_verified": accepted_ancestry_verified,
        "llm_invoked": false,
        "advisory_only": true,
        "rewrote_draft": false,
        "mutated_store": false,
        "claims_evaluated": claims.len(),
        "summary_counts": summary_counts,
        "findings": findings,
        "measured_cost_ms": started.elapsed().as_millis() as u64,
    }))
}

/// Precision / recall / uncertainty scorer for grounding benchmark qualification (#227).
pub fn score_grounding_benchmark(
    expected_issue_flags: &[bool],
    predicted_primary: &[&str],
) -> JsonValue {
    let mut tp = 0usize;
    let mut fp = 0usize;
    let mut fn_count = 0usize;
    let mut tn = 0usize;
    let mut unknown = 0usize;

    for (&exp_issue, &pred) in expected_issue_flags.iter().zip(predicted_primary.iter()) {
        if pred == "unknown_requires_agent_judgment" {
            unknown += 1;
            continue;
        }
        let pred_issue = pred != "supported";
        match (exp_issue, pred_issue) {
            (true, true) => tp += 1,
            (false, true) => fp += 1,
            (true, false) => fn_count += 1,
            (false, false) => tn += 1,
        }
    }
    let precision = if tp + fp == 0 {
        1.0
    } else {
        tp as f64 / (tp + fp) as f64
    };
    let recall = if tp + fn_count == 0 {
        1.0
    } else {
        tp as f64 / (tp + fn_count) as f64
    };
    json!({
        "total": expected_issue_flags.len(),
        "tp": tp,
        "fp": fp,
        "fn": fn_count,
        "tn": tn,
        "unknown": unknown,
        "precision": (precision * 10_000.0).round() / 10_000.0,
        "recall": (recall * 10_000.0).round() / 10_000.0,
    })
}
