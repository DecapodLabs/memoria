//! Single canonical 14-dimension datagram classification schema, validator,
//! discovery contract, and exact-candidate admission receipt (#186, #127).
//!
//! All field metadata, bit offsets/widths, reserved codes, and logical-to-wire
//! mappings are derived directly from `crate::Field`, `crate::Value`, `crate::Metadata`,
//! `crate::VERSION`, and `crate::PRESENCE_MASK` in `lib.rs`.
#![forbid(unsafe_code)]

use crate::codec::sha256_hex;
use crate::{
    Confidence, DerivationKind, Durability, Error as WireError, Field, Importance, KnowledgeKind,
    MaintenanceState, Metadata, NodeKind, Predicate, Priority, RelationDepth, RelationWeight,
    Sensitivity, SourceKind, SourceValue, TemporalKind, Value, PRESENCE_MASK, VERSION,
};
use serde::{Deserialize, Serialize};
use serde_json::{json, Map as JsonMap, Value as JsonValue};
use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

/// Canonical snake_case field name for a `Field`.
pub fn field_name(field: Field) -> &'static str {
    field.name()
}

/// Convert a wire code for `field` to its canonical logical integer value.
pub fn wire_to_logical(field: Field, code: u8) -> u8 {
    field.value(code).map(Value::logical).unwrap_or(code)
}

/// Logical-value map of all 14 dimensions (`"unknown"` when presence bit is clear).
pub fn metadata_logical_map(meta: Metadata) -> BTreeMap<&'static str, JsonValue> {
    Field::ALL
        .iter()
        .map(|&f| match meta.get(f) {
            Some(v) => (f.name(), json!(v.logical())),
            None => (f.name(), json!("unknown")),
        })
        .collect()
}

pub const CLASSIFICATION_CONTRACT: &str = "memoria.classification.v2";
pub const CLASSIFICATION_SCHEMA_VERSION: u8 = VERSION;
pub const ADMISSION_RECEIPT_SCHEMA: &str = "memoria.admission-receipt.v1";

/// Explicit assessment of a single dimension in the transient classification form.
/// Unknown is legitimate and distinct from both omitted input (rejected) and known zero (e.g., P0).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FieldAssessment {
    Known(Value),
    Unknown(Field),
}

impl FieldAssessment {
    pub const fn field(self) -> Field {
        match self {
            Self::Known(v) => v.field(),
            Self::Unknown(f) => f,
        }
    }

    pub const fn is_known(self) -> bool {
        matches!(self, Self::Known(_))
    }

    pub fn apply(self, meta: &mut Metadata) {
        match self {
            Self::Known(v) => meta.set(v),
            Self::Unknown(f) => meta.clear(f),
        }
    }
}

/// Complete, validated 14-dimension classification bound to compact 6-byte wire `Metadata`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ValidatedClassification {
    pub schema_version: u8,
    pub metadata: Metadata,
    pub assessed_mask: u16,
    pub known_mask: u16,
    pub unknown_mask: u16,
    pub form_sha256: String,
    pub assessments: [FieldAssessment; 14],
}

impl ValidatedClassification {
    /// Validate an array of 14 explicit assessments (one per `Field::ALL`).
    pub fn from_assessments(
        schema_version: u8,
        assessments: [FieldAssessment; 14],
    ) -> Result<Self, ClassificationError> {
        if schema_version != CLASSIFICATION_SCHEMA_VERSION {
            return Err(ClassificationError::VersionMismatch {
                expected: CLASSIFICATION_SCHEMA_VERSION,
                found: u64::from(schema_version),
            });
        }
        let mut meta = Metadata::default();
        let mut seen = 0u16;
        let mut canonical = String::with_capacity(256);
        canonical.push_str("v2;");
        for (idx, item) in assessments.iter().enumerate() {
            let expected = Field::ALL[idx];
            if item.field() != expected {
                return Err(ClassificationError::MissingFields(vec![expected.name()]));
            }
            seen |= expected.presence();
            item.apply(&mut meta);
            canonical.push_str(expected.name());
            canonical.push('=');
            match item {
                FieldAssessment::Unknown(_) => canonical.push_str("unknown"),
                FieldAssessment::Known(v) => {
                    canonical.push_str(&v.logical().to_string());
                    canonical.push(':');
                    canonical.push_str(&v.code().to_string());
                }
            }
            canonical.push(';');
        }
        if seen != PRESENCE_MASK {
            let missing: Vec<&'static str> = Field::ALL
                .iter()
                .filter(|f| seen & f.presence() == 0)
                .map(|f| f.name())
                .collect();
            return Err(ClassificationError::MissingFields(missing));
        }
        // Re-verify wire encoding round-trip through the canonical decoder.
        let encoded = meta.encode();
        let decoded = Metadata::decode(encoded).map_err(ClassificationError::ImpossibleWireState)?;
        if decoded != meta {
            return Err(ClassificationError::ImpossibleWireState(
                WireError::ReservedPresence(meta.presence()),
            ));
        }
        let digest = sha256_hex(canonical.as_bytes());
        Ok(Self {
            schema_version,
            metadata: decoded,
            assessed_mask: PRESENCE_MASK,
            known_mask: decoded.presence(),
            unknown_mask: PRESENCE_MASK & !decoded.presence(),
            form_sha256: digest,
            assessments,
        })
    }

    /// Build a complete, explicit all-unknown classification (zero fabricated defaults).
    pub fn all_unknown() -> Self {
        let mut arr = [FieldAssessment::Unknown(Field::Importance); 14];
        for (i, f) in Field::ALL.iter().enumerate() {
            arr[i] = FieldAssessment::Unknown(*f);
        }
        Self::from_assessments(CLASSIFICATION_SCHEMA_VERSION, arr)
            .expect("all_unknown is always valid")
    }

    /// Construct a validated classification from a set of explicit known values;
    /// every remaining dimension is explicitly marked `Unknown` (never defaulted to Verified/etc.).
    pub fn from_explicit_known_and_unknown(values: &[Value]) -> Result<Self, ClassificationError> {
        let mut arr = [FieldAssessment::Unknown(Field::Importance); 14];
        for (i, f) in Field::ALL.iter().enumerate() {
            arr[i] = FieldAssessment::Unknown(*f);
        }
        let mut seen = 0u16;
        for &v in values {
            let f = v.field();
            if seen & f.presence() != 0 {
                return Err(ClassificationError::DuplicateField(f.name().to_owned()));
            }
            seen |= f.presence();
            arr[f as usize] = FieldAssessment::Known(v);
        }
        Self::from_assessments(CLASSIFICATION_SCHEMA_VERSION, arr)
    }

    /// Emit a complete, valid JSON classification form representing this validated state.
    pub fn to_form_json(&self) -> JsonValue {
        let mut fields = JsonMap::new();
        for item in self.assessments {
            match item {
                FieldAssessment::Unknown(f) => {
                    fields.insert(f.name().to_owned(), JsonValue::String("unknown".into()));
                }
                FieldAssessment::Known(v) => {
                    fields.insert(
                        v.field().name().to_owned(),
                        JsonValue::Number(serde_json::Number::from(v.logical())),
                    );
                }
            }
        }
        json!({
            "schema_version": self.schema_version,
            "fields": fields
        })
    }

    /// Emit a redacted diagnostic summary (zero note content / zero PII).
    pub fn summary_json(&self) -> JsonValue {
        let mut fields = JsonMap::new();
        for item in self.assessments {
            match item {
                FieldAssessment::Unknown(f) => {
                    fields.insert(f.name().to_owned(), JsonValue::String("unknown".into()));
                }
                FieldAssessment::Known(v) => {
                    fields.insert(
                        v.field().name().to_owned(),
                        json!({
                            "name": value_variant_name(v),
                            "logical": v.logical(),
                            "wire_code": v.code()
                        }),
                    );
                }
            }
        }
        json!({
            "contract": CLASSIFICATION_CONTRACT,
            "schema_version": self.schema_version,
            "assessed_mask": format!("0x{:04x}", self.assessed_mask),
            "known_mask": format!("0x{:04x}", self.known_mask),
            "unknown_mask": format!("0x{:04x}", self.unknown_mask),
            "metadata_bits": format!("0x{:08x}", self.metadata.bits()),
            "metadata_present": format!("0x{:04x}", self.metadata.presence()),
            "wire_hex": hex_lower(&self.metadata.encode()),
            "form_sha256": self.form_sha256,
            "fields": fields
        })
    }
}

/// Typed, redacted classification admission errors (never contain note payload or PII).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ClassificationError {
    InvalidJson(String),
    NotAnObject,
    MissingSchemaVersion,
    VersionMismatch { expected: u8, found: u64 },
    MissingFieldsContainer,
    DuplicateField(String),
    UnknownField(String),
    MissingFields(Vec<&'static str>),
    InvalidValueType { field: &'static str, expected: &'static str },
    InvalidVariant { field: &'static str },
    ReservedCode { field: &'static str, code: u8 },
    OutOfRange { field: &'static str, value: i64 },
    ImpossibleWireState(WireError),
}

impl ClassificationError {
    pub fn code(&self) -> &'static str {
        match self {
            Self::InvalidJson(_) => "CLASSIFICATION_INVALID_JSON",
            Self::NotAnObject => "CLASSIFICATION_NOT_OBJECT",
            Self::MissingSchemaVersion => "CLASSIFICATION_MISSING_SCHEMA_VERSION",
            Self::VersionMismatch { .. } => "CLASSIFICATION_VERSION_MISMATCH",
            Self::MissingFieldsContainer => "CLASSIFICATION_MISSING_FIELDS",
            Self::DuplicateField(_) => "CLASSIFICATION_DUPLICATE_FIELD",
            Self::UnknownField(_) => "CLASSIFICATION_UNKNOWN_FIELD",
            Self::MissingFields(_) => "CLASSIFICATION_OMITTED_FIELDS",
            Self::InvalidValueType { .. } => "CLASSIFICATION_INVALID_VALUE_TYPE",
            Self::InvalidVariant { .. } => "CLASSIFICATION_INVALID_VARIANT",
            Self::ReservedCode { .. } => "CLASSIFICATION_RESERVED_CODE",
            Self::OutOfRange { .. } => "CLASSIFICATION_OUT_OF_RANGE",
            Self::ImpossibleWireState(_) => "CLASSIFICATION_IMPOSSIBLE_WIRE_STATE",
        }
    }

    pub fn to_redacted_json(&self) -> JsonValue {
        json!({
            "error_code": self.code(),
            "message": self.to_string(),
            "contract": CLASSIFICATION_CONTRACT,
            "schema_version": CLASSIFICATION_SCHEMA_VERSION,
            "redacted": true
        })
    }
}

impl fmt::Display for ClassificationError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidJson(msg) => write!(f, "invalid classification JSON: {msg}"),
            Self::NotAnObject => write!(f, "classification form must be a JSON object"),
            Self::MissingSchemaVersion => {
                write!(
                    f,
                    "classification form requires integer schema_version={CLASSIFICATION_SCHEMA_VERSION}"
                )
            }
            Self::VersionMismatch { expected, found } => {
                write!(
                    f,
                    "unsupported classification schema_version={found}; expected {expected}"
                )
            }
            Self::MissingFieldsContainer => {
                write!(
                    f,
                    "classification form must provide a 'fields' object with all 14 dimensions"
                )
            }
            Self::DuplicateField(name) => {
                write!(f, "duplicate classification field '{name}'")
            }
            Self::UnknownField(name) => {
                write!(f, "unknown classification field '{name}'")
            }
            Self::MissingFields(missing) => {
                write!(
                    f,
                    "incomplete classification form; omitted {} required field(s): {}",
                    missing.len(),
                    missing.join(", ")
                )
            }
            Self::InvalidValueType { field, expected } => {
                write!(
                    f,
                    "invalid value type for field '{field}'; expected {expected}"
                )
            }
            Self::InvalidVariant { field } => {
                write!(
                    f,
                    "unknown variant name for field '{field}'; use a normative variant name, valid integer code, or \"unknown\""
                )
            }
            Self::ReservedCode { field, code } => {
                write!(f, "reserved code {code} rejected for field '{field}'")
            }
            Self::OutOfRange { field, value } => {
                write!(f, "out-of-range integer {value} for field '{field}'")
            }
            Self::ImpossibleWireState(err) => {
                write!(f, "impossible wire metadata state: {err:?}")
            }
        }
    }
}

impl std::error::Error for ClassificationError {}

/// Parse and validate a raw JSON classification string, rejecting duplicate JSON keys
/// before deserialization, plus omitted fields, unknown fields, reserved codes,
/// non-integer numbers, and version mismatches.
pub fn validate_classification_json(raw: &str) -> Result<ValidatedClassification, ClassificationError> {
    reject_duplicate_json_keys(raw)?;
    let value: JsonValue = serde_json::from_str(raw)
        .map_err(|_| ClassificationError::InvalidJson("malformed JSON syntax".into()))?;
    validate_classification_value(&value)
}

/// Validate a parsed JSON classification form (`{"schema_version": 2, "fields": { ...14 fields... }}`).
pub fn validate_classification_value(
    value: &JsonValue,
) -> Result<ValidatedClassification, ClassificationError> {
    let root = value.as_object().ok_or(ClassificationError::NotAnObject)?;
    for key in root.keys() {
        if !matches!(key.as_str(), "schema_version" | "fields" | "contract") {
            return Err(ClassificationError::UnknownField(sanitize_key(key)));
        }
    }
    if let Some(contract) = root.get("contract") {
        if contract.as_str() != Some(CLASSIFICATION_CONTRACT) {
            return Err(ClassificationError::InvalidValueType {
                field: "contract",
                expected: CLASSIFICATION_CONTRACT,
            });
        }
    }
    let version_val = root
        .get("schema_version")
        .ok_or(ClassificationError::MissingSchemaVersion)?;
    let version_u64 = strict_u64(version_val).ok_or(ClassificationError::InvalidValueType {
        field: "schema_version",
        expected: "unsigned integer 2",
    })?;
    if version_u64 != u64::from(CLASSIFICATION_SCHEMA_VERSION) {
        return Err(ClassificationError::VersionMismatch {
            expected: CLASSIFICATION_SCHEMA_VERSION,
            found: version_u64,
        });
    }
    let fields_obj = root
        .get("fields")
        .and_then(JsonValue::as_object)
        .ok_or(ClassificationError::MissingFieldsContainer)?;

    let mut parsed: [Option<FieldAssessment>; 14] = [None; 14];
    for (raw_key, raw_val) in fields_obj {
        let field = field_from_name(raw_key)
            .ok_or_else(|| ClassificationError::UnknownField(sanitize_key(raw_key)))?;
        if parsed[field as usize].is_some() {
            return Err(ClassificationError::DuplicateField(field.name().to_owned()));
        }
        let assessment = parse_field_assessment(field, raw_val)?;
        parsed[field as usize] = Some(assessment);
    }

    let mut missing = Vec::new();
    let mut assessments = [FieldAssessment::Unknown(Field::Importance); 14];
    for (idx, field) in Field::ALL.iter().enumerate() {
        match parsed[idx] {
            Some(a) => assessments[idx] = a,
            None => missing.push(field.name()),
        }
    }
    if !missing.is_empty() {
        return Err(ClassificationError::MissingFields(missing));
    }

    ValidatedClassification::from_assessments(CLASSIFICATION_SCHEMA_VERSION, assessments)
}

fn parse_field_assessment(
    field: Field,
    raw: &JsonValue,
) -> Result<FieldAssessment, ClassificationError> {
    match raw {
        JsonValue::Null => Ok(FieldAssessment::Unknown(field)),
        JsonValue::String(s) => {
            let trimmed = s.trim();
            if trimmed == "unknown" {
                return Ok(FieldAssessment::Unknown(field));
            }
            if let Some(val) = parse_variant_name(field, trimmed) {
                return Ok(FieldAssessment::Known(val));
            }
            Err(ClassificationError::InvalidVariant {
                field: field.name(),
            })
        }
        JsonValue::Number(num) => {
            if num.is_f64() && num.as_i64().is_none() && num.as_u64().is_none() {
                return Err(ClassificationError::InvalidValueType {
                    field: field.name(),
                    expected: "integer logical code, variant name, or \"unknown\"",
                });
            }
            if let Some(n) = num.as_i64() {
                if n < 0 || n > i64::from(u8::MAX) {
                    return Err(ClassificationError::OutOfRange {
                        field: field.name(),
                        value: n,
                    });
                }
                let logical = n as u8;
                return match field.logical(logical) {
                    Ok(v) => Ok(FieldAssessment::Known(v)),
                    Err(WireError::ReservedCode(_, code)) => {
                        if is_reserved_logical(field, logical) {
                            Err(ClassificationError::ReservedCode {
                                field: field.name(),
                                code,
                            })
                        } else {
                            Err(ClassificationError::OutOfRange {
                                field: field.name(),
                                value: n,
                            })
                        }
                    }
                    Err(other) => Err(ClassificationError::ImpossibleWireState(other)),
                };
            }
            Err(ClassificationError::InvalidValueType {
                field: field.name(),
                expected: "integer logical code, variant name, or \"unknown\"",
            })
        }
        _ => Err(ClassificationError::InvalidValueType {
            field: field.name(),
            expected: "integer logical code, variant name, or \"unknown\"",
        }),
    }
}

fn is_reserved_logical(field: Field, logical: u8) -> bool {
    matches!(
        (field, logical),
        (Field::Importance, 0) | (Field::Priority, 3) | (Field::Durability, 0)
    )
}

fn strict_u64(v: &JsonValue) -> Option<u64> {
    let n = v.as_number()?;
    if n.is_f64() && n.as_u64().is_none() {
        return None;
    }
    n.as_u64()
}

fn sanitize_key(raw: &str) -> String {
    let clean: String = raw
        .chars()
        .take(48)
        .filter(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.'))
        .collect();
    if clean.is_empty() {
        "<redacted>".into()
    } else {
        clean
    }
}

/// Lightweight RFC 8259 raw-JSON scanner that detects duplicate keys inside any JSON object
/// before `serde_json::Value` silently overwrites earlier occurrences.
pub fn reject_duplicate_json_keys(raw: &str) -> Result<(), ClassificationError> {
    let bytes = raw.as_bytes();
    let mut pos = 0usize;
    skip_ws(bytes, &mut pos);
    scan_value(bytes, &mut pos)?;
    Ok(())
}

fn skip_ws(b: &[u8], p: &mut usize) {
    while *p < b.len() && matches!(b[*p], b' ' | b'\t' | b'\r' | b'\n') {
        *p += 1;
    }
}

fn scan_string(b: &[u8], p: &mut usize) -> Result<String, ClassificationError> {
    if *p >= b.len() || b[*p] != b'"' {
        return Err(ClassificationError::InvalidJson("expected string".into()));
    }
    let start = *p;
    *p += 1;
    while *p < b.len() {
        match b[*p] {
            b'\\' => {
                *p += 2;
            }
            b'"' => {
                *p += 1;
                let slice = std::str::from_utf8(&b[start..*p])
                    .map_err(|_| ClassificationError::InvalidJson("invalid UTF-8".into()))?;
                let decoded: String = serde_json::from_str(slice)
                    .map_err(|_| ClassificationError::InvalidJson("invalid string escape".into()))?;
                return Ok(decoded);
            }
            _ => *p += 1,
        }
    }
    Err(ClassificationError::InvalidJson("unterminated string".into()))
}

fn scan_value(b: &[u8], p: &mut usize) -> Result<(), ClassificationError> {
    skip_ws(b, p);
    if *p >= b.len() {
        return Err(ClassificationError::InvalidJson("unexpected EOF".into()));
    }
    match b[*p] {
        b'{' => {
            *p += 1;
            skip_ws(b, p);
            let mut seen = BTreeSet::new();
            if *p < b.len() && b[*p] == b'}' {
                *p += 1;
                return Ok(());
            }
            loop {
                skip_ws(b, p);
                let key = scan_string(b, p)?;
                if !seen.insert(key.clone()) {
                    return Err(ClassificationError::DuplicateField(sanitize_key(&key)));
                }
                skip_ws(b, p);
                if *p >= b.len() || b[*p] != b':' {
                    return Err(ClassificationError::InvalidJson("expected ':'".into()));
                }
                *p += 1;
                scan_value(b, p)?;
                skip_ws(b, p);
                if *p < b.len() && b[*p] == b',' {
                    *p += 1;
                    continue;
                }
                if *p < b.len() && b[*p] == b'}' {
                    *p += 1;
                    return Ok(());
                }
                return Err(ClassificationError::InvalidJson("expected ',' or '}'".into()));
            }
        }
        b'[' => {
            *p += 1;
            skip_ws(b, p);
            if *p < b.len() && b[*p] == b']' {
                *p += 1;
                return Ok(());
            }
            loop {
                scan_value(b, p)?;
                skip_ws(b, p);
                if *p < b.len() && b[*p] == b',' {
                    *p += 1;
                    continue;
                }
                if *p < b.len() && b[*p] == b']' {
                    *p += 1;
                    return Ok(());
                }
                return Err(ClassificationError::InvalidJson("expected ',' or ']'".into()));
            }
        }
        b'"' => {
            let _ = scan_string(b, p)?;
            Ok(())
        }
        _ => {
            while *p < b.len()
                && !matches!(b[*p], b' ' | b'\t' | b'\r' | b'\n' | b',' | b'}' | b']')
            {
                *p += 1;
            }
            Ok(())
        }
    }
}

pub fn field_from_name(name: &str) -> Option<Field> {
    Field::ALL.into_iter().find(|f| f.name() == name)
}

pub fn field_is_ordinal(field: Field) -> bool {
    (field as u8) < 8
}

pub fn field_variants(field: Field) -> &'static [(&'static str, Value)] {
    match field {
        Field::Importance => &[
            ("Minor", Value::Importance(Importance::Minor)),
            ("Useful", Value::Importance(Importance::Useful)),
            ("Essential", Value::Importance(Importance::Essential)),
        ],
        Field::Priority => &[
            ("P0", Value::Priority(Priority::P0)),
            ("P1", Value::Priority(Priority::P1)),
            ("P2", Value::Priority(Priority::P2)),
        ],
        Field::RelationWeight => &[
            ("Incidental", Value::RelationWeight(RelationWeight::Incidental)),
            ("Related", Value::RelationWeight(RelationWeight::Related)),
            (
                "ValuableReference",
                Value::RelationWeight(RelationWeight::ValuableReference),
            ),
            (
                "Foundational",
                Value::RelationWeight(RelationWeight::Foundational),
            ),
        ],
        Field::RelationDepth => &[
            ("SelfOnly", Value::RelationDepth(RelationDepth::SelfOnly)),
            ("OneHop", Value::RelationDepth(RelationDepth::OneHop)),
            ("TwoHops", Value::RelationDepth(RelationDepth::TwoHops)),
            ("ThreeHops", Value::RelationDepth(RelationDepth::ThreeHops)),
        ],
        Field::SourceValue => &[
            ("Incidental", Value::SourceValue(SourceValue::Incidental)),
            ("Useful", Value::SourceValue(SourceValue::Useful)),
            ("Significant", Value::SourceValue(SourceValue::Significant)),
            (
                "Irreplaceable",
                Value::SourceValue(SourceValue::Irreplaceable),
            ),
        ],
        Field::Confidence => &[
            ("Unsupported", Value::Confidence(Confidence::Unsupported)),
            ("Plausible", Value::Confidence(Confidence::Plausible)),
            ("Strong", Value::Confidence(Confidence::Strong)),
            ("Verified", Value::Confidence(Confidence::Verified)),
        ],
        Field::Durability => &[
            ("Fleeting", Value::Durability(Durability::Fleeting)),
            ("ShortTerm", Value::Durability(Durability::ShortTerm)),
            ("LongTerm", Value::Durability(Durability::LongTerm)),
            ("Enduring", Value::Durability(Durability::Enduring)),
        ],
        Field::Sensitivity => &[
            ("PublicSafe", Value::Sensitivity(Sensitivity::PublicSafe)),
            ("Internal", Value::Sensitivity(Sensitivity::Internal)),
            ("Confidential", Value::Sensitivity(Sensitivity::Confidential)),
            ("Restricted", Value::Sensitivity(Sensitivity::Restricted)),
        ],
        Field::NodeKind => &[
            ("Note", Value::NodeKind(NodeKind::Note)),
            ("Fact", Value::NodeKind(NodeKind::Fact)),
            ("Idea", Value::NodeKind(NodeKind::Idea)),
            ("Question", Value::NodeKind(NodeKind::Question)),
            ("Task", Value::NodeKind(NodeKind::Task)),
            ("Event", Value::NodeKind(NodeKind::Event)),
            ("Reference", Value::NodeKind(NodeKind::Reference)),
            ("Collection", Value::NodeKind(NodeKind::Collection)),
            ("Decision", Value::NodeKind(NodeKind::Decision)),
            ("Obligation", Value::NodeKind(NodeKind::Obligation)),
            ("Instruction", Value::NodeKind(NodeKind::Instruction)),
            ("Observation", Value::NodeKind(NodeKind::Observation)),
            ("Hypothesis", Value::NodeKind(NodeKind::Hypothesis)),
            ("Preference", Value::NodeKind(NodeKind::Preference)),
            ("Goal", Value::NodeKind(NodeKind::Goal)),
            ("Principle", Value::NodeKind(NodeKind::Principle)),
        ],
        Field::SourceKind => &[
            ("Personal", Value::SourceKind(SourceKind::Personal)),
            ("Conversation", Value::SourceKind(SourceKind::Conversation)),
            ("Document", Value::SourceKind(SourceKind::Document)),
            ("Publication", Value::SourceKind(SourceKind::Publication)),
            ("Media", Value::SourceKind(SourceKind::Media)),
            ("Observation", Value::SourceKind(SourceKind::Observation)),
            ("System", Value::SourceKind(SourceKind::System)),
            ("Other", Value::SourceKind(SourceKind::Other)),
        ],
        Field::KnowledgeKind => &[
            ("Declarative", Value::KnowledgeKind(KnowledgeKind::Declarative)),
            ("Procedural", Value::KnowledgeKind(KnowledgeKind::Procedural)),
            ("Conceptual", Value::KnowledgeKind(KnowledgeKind::Conceptual)),
            ("Experiential", Value::KnowledgeKind(KnowledgeKind::Experiential)),
            ("Relational", Value::KnowledgeKind(KnowledgeKind::Relational)),
            ("Causal", Value::KnowledgeKind(KnowledgeKind::Causal)),
            ("Conditional", Value::KnowledgeKind(KnowledgeKind::Conditional)),
            ("Predictive", Value::KnowledgeKind(KnowledgeKind::Predictive)),
        ],
        Field::TemporalKind => &[
            ("Timeless", Value::TemporalKind(TemporalKind::Timeless)),
            ("Historical", Value::TemporalKind(TemporalKind::Historical)),
            ("Current", Value::TemporalKind(TemporalKind::Current)),
            ("Prospective", Value::TemporalKind(TemporalKind::Prospective)),
        ],
        Field::DerivationKind => &[
            ("Original", Value::DerivationKind(DerivationKind::Original)),
            ("Extracted", Value::DerivationKind(DerivationKind::Extracted)),
            ("Synthesized", Value::DerivationKind(DerivationKind::Synthesized)),
            ("Inferred", Value::DerivationKind(DerivationKind::Inferred)),
        ],
        Field::MaintenanceState => &[
            ("Current", Value::MaintenanceState(MaintenanceState::Current)),
            (
                "ReviewNeeded",
                Value::MaintenanceState(MaintenanceState::ReviewNeeded),
            ),
            ("Stale", Value::MaintenanceState(MaintenanceState::Stale)),
            (
                "Superseded",
                Value::MaintenanceState(MaintenanceState::Superseded),
            ),
        ],
    }
}

pub fn value_variant_name(value: Value) -> &'static str {
    field_variants(value.field())
        .iter()
        .find(|(_, v)| *v == value)
        .map(|(n, _)| *n)
        .expect("all enum variants are registered")
}

pub fn parse_variant_name(field: Field, raw: &str) -> Option<Value> {
    let norm = normalize_ident(raw);
    field_variants(field)
        .iter()
        .find(|(name, _)| normalize_ident(name) == norm)
        .map(|(_, v)| *v)
}

fn normalize_ident(s: &str) -> String {
    s.chars()
        .filter(|c| c.is_ascii_alphanumeric())
        .map(|c| c.to_ascii_lowercase())
        .collect()
}

fn field_reserved_wire_codes(field: Field) -> &'static [u8] {
    match field {
        Field::Importance => &[0],
        Field::Priority => &[3],
        _ => &[],
    }
}

fn field_semantics(field: Field) -> &'static str {
    match field {
        Field::Importance => "Ordinal salience of the atomic record (1=Minor..3=Essential; wire 0 reserved).",
        Field::Priority => "Ordinal urgency/action priority (0=P0 highest..2=P2; wire 3 reserved; 0 is known zero, distinct from unknown).",
        Field::RelationWeight => "Ordinal strength of graph linkage to neighboring records (0=Incidental..3=Foundational).",
        Field::RelationDepth => "Ordinal graph traversal radius relevant to this record (0=SelfOnly..3=ThreeHops).",
        Field::SourceValue => "Ordinal authority/irreplaceability of the underlying source (0=Incidental..3=Irreplaceable).",
        Field::Confidence => "Ordinal epistemic confidence (0=Unsupported..3=Verified; never default to Verified without empirical evidence).",
        Field::Durability => "Ordinal expected shelf-life (logical 1=Fleeting..4=Enduring; wire 0..3).",
        Field::Sensitivity => "Ordinal disclosure sensitivity (0=PublicSafe..3=Restricted; unknown is handled conservatively, never PublicSafe).",
        Field::NodeKind => "Categorical structural role of the atomic record (16 nominal kinds; no numeric magnitude).",
        Field::SourceKind => "Categorical origin channel of the record (8 nominal kinds; no numeric magnitude).",
        Field::KnowledgeKind => "Categorical epistemic form of the knowledge (8 nominal kinds; no numeric magnitude).",
        Field::TemporalKind => "Categorical temporal orientation (Timeless, Historical, Current, Prospective).",
        Field::DerivationKind => "Categorical provenance derivation (Original, Extracted, Synthesized, Inferred).",
        Field::MaintenanceState => "Categorical lifecycle/freshness state (Current, ReviewNeeded, Stale, Superseded).",
    }
}

/// Complete, versioned, machine-readable schema contract emitted directly from
/// the Rust source of truth for cold agent discovery (`memoria schema` / `memoria discover`).
pub fn schema_contract_json() -> JsonValue {
    let dimensions: Vec<JsonValue> = Field::ALL
        .iter()
        .map(|&f| {
            let values: Vec<JsonValue> = field_variants(f)
                .iter()
                .map(|(name, v)| {
                    json!({
                        "name": name,
                        "wire_code": v.code(),
                        "logical_code": v.logical()
                    })
                })
                .collect();
            json!({
                "id": f as u8,
                "name": f.name(),
                "kind": if field_is_ordinal(f) { "ordinal" } else { "categorical" },
                "bit_offset": f.offset(),
                "bit_width": f.width(),
                "bit_mask_hex": format!("0x{:08x}", f.mask()),
                "presence_bit": f as u8,
                "presence_mask_hex": format!("0x{:04x}", f.presence()),
                "logical_offset": u8::from(f == Field::Durability),
                "reserved_wire_codes": field_reserved_wire_codes(f),
                "unknown_allowed": true,
                "semantics": field_semantics(f),
                "values": values
            })
        })
        .collect();

    let example = ValidatedClassification::from_explicit_known_and_unknown(&[
        Value::Importance(Importance::Useful),
        Value::Priority(Priority::P0),
        Value::Confidence(Confidence::Plausible),
        Value::Durability(Durability::LongTerm),
        Value::Sensitivity(Sensitivity::Internal),
        Value::NodeKind(NodeKind::Fact),
        Value::SourceKind(SourceKind::Document),
        Value::KnowledgeKind(KnowledgeKind::Declarative),
        Value::TemporalKind(TemporalKind::Current),
        Value::DerivationKind(DerivationKind::Extracted),
        Value::MaintenanceState(MaintenanceState::Current),
    ])
    .expect("canonical example must be valid");

    json!({
        "contract": CLASSIFICATION_CONTRACT,
        "schema_version": CLASSIFICATION_SCHEMA_VERSION,
        "wire_format": {
            "header_bytes": 16,
            "max_datagram_bytes": 256,
            "max_payload_bytes": 240,
            "descriptor_bits": 32,
            "presence_mask_bits": 16,
            "presence_mask_hex": format!("0x{:04x}", PRESENCE_MASK),
            "reserved_presence_bits": [14, 15]
        },
        "admission_rules": {
            "all_14_fields_required_in_form": true,
            "explicit_unknown_representation": ["unknown", null],
            "unknown_wire_encoding": { "presence_bit": 0, "wire_slot": 0 },
            "known_zero_distinguishable_from_unknown": true,
            "known_zero_example": {
                "field": "priority",
                "variant": "P0",
                "logical_code": 0,
                "wire_code": 0,
                "presence_bit": 1
            },
            "no_silent_defaults": true,
            "no_clamping": true,
            "no_default_verified": true,
            "duplicate_keys_rejected": true,
            "unknown_sensitivity_policy": "conservative_non_public"
        },
        "dimension_count": Field::ALL.len(),
        "dimensions": dimensions,
        "complete_valid_example": example.to_form_json(),
        "complete_valid_example_wire": {
            "metadata_bits": format!("0x{:08x}", example.metadata.bits()),
            "metadata_present": format!("0x{:04x}", example.metadata.presence()),
            "wire_hex": hex_lower(&example.metadata.encode()),
            "form_sha256": example.form_sha256
        }
    })
}

/// Exact-candidate admission receipt binding transient complete 14-field classification forms
/// to the exact proposed datagrams/tree before commit (zero durable prose stored in `note-data/`).
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct AdmittedRecordBinding {
    pub id: u32,
    pub metadata_bits: u32,
    pub metadata_present: u16,
    pub assessed_mask: u16,
    pub form_sha256: String,
    pub payload_sha256: String,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct AdmissionReceipt {
    pub schema: String,
    pub schema_version: u8,
    pub base: String,
    pub tree: String,
    pub records: Vec<AdmittedRecordBinding>,
}

impl AdmissionReceipt {
    pub fn new(base: String, tree: String, mut records: Vec<AdmittedRecordBinding>) -> Self {
        records.sort_by_key(|r| r.id);
        Self {
            schema: ADMISSION_RECEIPT_SCHEMA.to_owned(),
            schema_version: CLASSIFICATION_SCHEMA_VERSION,
            base,
            tree,
            records,
        }
    }

    pub fn verify_against(
        &self,
        expected_base: &str,
        expected_tree: &str,
        changed_records: &BTreeMap<u32, (Metadata, String)>,
    ) -> Result<(), String> {
        if self.schema != ADMISSION_RECEIPT_SCHEMA || self.schema_version != CLASSIFICATION_SCHEMA_VERSION {
            return Err("unsupported admission receipt schema or version".into());
        }
        if self.base != expected_base || self.tree != expected_tree {
            return Err("admission receipt does not match current base or proposed tree".into());
        }
        if self.records.len() != changed_records.len() {
            return Err("admission receipt record set does not match changed datagrams".into());
        }
        let mut by_id: BTreeMap<u32, &AdmittedRecordBinding> = BTreeMap::new();
        for rec in &self.records {
            if rec.assessed_mask != PRESENCE_MASK {
                return Err("incomplete classification assessment mask in admission receipt".into());
            }
            if rec.form_sha256.len() != 64 || !rec.form_sha256.bytes().all(|b| b.is_ascii_hexdigit()) {
                return Err("malformed classification form digest in admission receipt".into());
            }
            if by_id.insert(rec.id, rec).is_some() {
                return Err("duplicate record binding in admission receipt".into());
            }
        }
        for (&id, (meta, payload_sha)) in changed_records {
            let Some(binding) = by_id.get(&id) else {
                return Err("missing classification admission binding for changed datagram".into());
            };
            // Rebuild the canonical decisions for comparison only. This checks
            // consistency, not whether a writer actually supplied a complete form.
            let values: Vec<_> = Field::ALL.into_iter().filter_map(|f| meta.get(f)).collect();
            let expected = ValidatedClassification::from_explicit_known_and_unknown(&values)
                .map_err(|_| "invalid classification encoding")?;
            if binding.form_sha256 != expected.form_sha256
                || binding.metadata_bits != meta.bits()
                || binding.metadata_present != meta.presence()
                || binding.payload_sha256 != *payload_sha
            {
                return Err("classification admission binding does not match staged datagram".into());
            }
        }
        Ok(())
    }
}

/// JSON predicate specification for multidimensional retrieval/ranking filters (#186):
/// - `{"eq": {"field": "priority", "value": "P0"}}` (or integer logical code)
/// - `{"unknown": "priority"}`
/// - `{"between": {"field": "importance", "lo": 2, "hi": 3}}` (ordinals only)
/// - `{"all": [ ...predicates... ]}`
/// - `{"any": [ ...predicates... ]}`
pub fn parse_predicate_json(raw: &JsonValue) -> Result<Predicate, ClassificationError> {
    let obj = raw.as_object().ok_or(ClassificationError::NotAnObject)?;
    if obj.len() != 1 {
        return Err(ClassificationError::InvalidValueType {
            field: "predicate",
            expected: "single-key object with eq, unknown, between, all, or any",
        });
    }
    let (op, body) = obj.iter().next().unwrap();
    match op.as_str() {
        "unknown" => {
            let fname = body.as_str().ok_or(ClassificationError::InvalidValueType {
                field: "unknown",
                expected: "dimension field name string",
            })?;
            let field = field_from_name(fname)
                .ok_or_else(|| ClassificationError::UnknownField(sanitize_key(fname)))?;
            Ok(Predicate::Unknown(field))
        }
        "eq" | "equal" => {
            let (fname, val) = if let Some(eq_obj) = body.as_object() {
                let fname = eq_obj
                    .get("field")
                    .and_then(JsonValue::as_str)
                    .ok_or(ClassificationError::InvalidValueType {
                        field: "eq.field",
                        expected: "dimension field name string",
                    })?;
                let val = eq_obj
                    .get("value")
                    .ok_or(ClassificationError::InvalidValueType {
                        field: "eq.value",
                        expected: "valid typed value",
                    })?;
                (fname, val)
            } else if let Some(arr) = body.as_array() {
                if arr.len() != 2 {
                    return Err(ClassificationError::InvalidValueType {
                        field: "equal",
                        expected: "2-element array [field, value]",
                    });
                }
                let fname = arr[0].as_str().ok_or(ClassificationError::InvalidValueType {
                    field: "equal[0]",
                    expected: "dimension field name string",
                })?;
                (fname, &arr[1])
            } else {
                return Err(ClassificationError::InvalidValueType {
                    field: "eq",
                    expected: "object {field, value} or array [field, value]",
                });
            };
            let field = field_from_name(fname)
                .ok_or_else(|| ClassificationError::UnknownField(sanitize_key(fname)))?;
            match parse_field_assessment(field, val)? {
                FieldAssessment::Known(v) => Ok(Predicate::Equal(v)),
                FieldAssessment::Unknown(_) => Ok(Predicate::Unknown(field)),
            }
        }
        "between" => {
            let (fname, lo_raw, hi_raw) = if let Some(b_obj) = body.as_object() {
                let fname = b_obj
                    .get("field")
                    .and_then(JsonValue::as_str)
                    .ok_or(ClassificationError::InvalidValueType {
                        field: "between.field",
                        expected: "ordinal dimension field name",
                    })?;
                let lo_raw = b_obj.get("lo").ok_or(ClassificationError::InvalidValueType {
                    field: "between.lo",
                    expected: "valid ordinal lower bound",
                })?;
                let hi_raw = b_obj.get("hi").ok_or(ClassificationError::InvalidValueType {
                    field: "between.hi",
                    expected: "valid ordinal upper bound",
                })?;
                (fname, lo_raw, hi_raw)
            } else if let Some(arr) = body.as_array() {
                if arr.len() != 3 {
                    return Err(ClassificationError::InvalidValueType {
                        field: "between",
                        expected: "3-element array [field, lo, hi]",
                    });
                }
                let fname = arr[0].as_str().ok_or(ClassificationError::InvalidValueType {
                    field: "between[0]",
                    expected: "ordinal dimension field name",
                })?;
                (fname, &arr[1], &arr[2])
            } else {
                return Err(ClassificationError::InvalidValueType {
                    field: "between",
                    expected: "object {field, lo, hi} or array [field, lo, hi]",
                });
            };
            let field = field_from_name(fname)
                .ok_or_else(|| ClassificationError::UnknownField(sanitize_key(fname)))?;
            if !field_is_ordinal(field) {
                return Err(ClassificationError::InvalidValueType {
                    field: field.name(),
                    expected: "ordinal dimension (categorical dimensions do not support range predicates)",
                });
            }
            let FieldAssessment::Known(lo) = parse_field_assessment(field, lo_raw)? else {
                return Err(ClassificationError::InvalidValueType {
                    field: "between.lo",
                    expected: "known ordinal bound (not unknown)",
                });
            };
            let FieldAssessment::Known(hi) = parse_field_assessment(field, hi_raw)? else {
                return Err(ClassificationError::InvalidValueType {
                    field: "between.hi",
                    expected: "known ordinal bound (not unknown)",
                });
            };
            Ok(Predicate::Between(lo, hi))
        }
        "all" => {
            let items = body.as_array().ok_or(ClassificationError::InvalidValueType {
                field: "all",
                expected: "array of predicates",
            })?;
            let mut out = Vec::with_capacity(items.len());
            for item in items {
                out.push(parse_predicate_json(item)?);
            }
            Ok(Predicate::All(out))
        }
        "any" => {
            let items = body.as_array().ok_or(ClassificationError::InvalidValueType {
                field: "any",
                expected: "array of predicates",
            })?;
            let mut out = Vec::with_capacity(items.len());
            for item in items {
                out.push(parse_predicate_json(item)?);
            }
            Ok(Predicate::Any(out))
        }
        other => Err(ClassificationError::UnknownField(sanitize_key(other))),
    }
}

/// Contextual ordinal rank contribution (strictly ordinal dimensions 0..8;
/// categorical dimensions 8..13 never contribute numeric magnitude;
/// unknown fields contribute 0.0 and are never upgraded to Verified or PublicSafe).
pub fn contextual_ordinal_rank_boost(meta: Metadata) -> f64 {
    let mut boost = 0.0f64;
    if let Some(Value::Importance(v)) = meta.get(Field::Importance) {
        // Minor=1 -> +0.02, Useful=2 -> +0.06, Essential=3 -> +0.12
        boost += match v {
            Importance::Minor => 0.02,
            Importance::Useful => 0.06,
            Importance::Essential => 0.12,
        };
    }
    if let Some(Value::Priority(v)) = meta.get(Field::Priority) {
        // P0 is highest priority (known zero!) -> +0.10, P1 -> +0.05, P2 -> +0.01
        boost += match v {
            Priority::P0 => 0.10,
            Priority::P1 => 0.05,
            Priority::P2 => 0.01,
        };
    }
    if let Some(Value::Confidence(v)) = meta.get(Field::Confidence) {
        boost += match v {
            Confidence::Unsupported => -0.02,
            Confidence::Plausible => 0.02,
            Confidence::Strong => 0.05,
            Confidence::Verified => 0.08,
        };
    }
    if let Some(Value::SourceValue(v)) = meta.get(Field::SourceValue) {
        boost += match v {
            SourceValue::Incidental => 0.0,
            SourceValue::Useful => 0.02,
            SourceValue::Significant => 0.04,
            SourceValue::Irreplaceable => 0.07,
        };
    }
    if let Some(Value::Durability(v)) = meta.get(Field::Durability) {
        boost += match v {
            Durability::Fleeting => 0.0,
            Durability::ShortTerm => 0.01,
            Durability::LongTerm => 0.03,
            Durability::Enduring => 0.05,
        };
    }
    if let Some(Value::RelationWeight(v)) = meta.get(Field::RelationWeight) {
        boost += match v {
            RelationWeight::Incidental => 0.0,
            RelationWeight::Related => 0.01,
            RelationWeight::ValuableReference => 0.03,
            RelationWeight::Foundational => 0.05,
        };
    }
    boost
}

pub fn payload_sha256_hex(payload: &[u8]) -> String {
    sha256_hex(payload)
}

/// Build a complete, explicit 14-field classification form from a checked map of
/// empirically grounded logical values; every remaining dimension is explicitly marked
/// `"unknown"` (never defaulted to Verified/Current/etc.).
pub fn explicit_form_from_logical_map(
    known: &BTreeMap<String, u8>,
) -> Result<JsonValue, ClassificationError> {
    let mut values = Vec::with_capacity(known.len());
    for (k, &v) in known {
        let field = field_from_name(k)
            .ok_or_else(|| ClassificationError::UnknownField(sanitize_key(k)))?;
        let typed = field.logical(v).map_err(|err| match err {
            WireError::ReservedCode(_, code) => {
                if is_reserved_logical(field, v) {
                    ClassificationError::ReservedCode {
                        field: field.name(),
                        code,
                    }
                } else {
                    ClassificationError::OutOfRange {
                        field: field.name(),
                        value: i64::from(v),
                    }
                }
            }
            other => ClassificationError::ImpossibleWireState(other),
        })?;
        values.push(typed);
    }
    Ok(ValidatedClassification::from_explicit_known_and_unknown(&values)?.to_form_json())
}

/// Build a complete, explicit 14-field classification form preserving every known
/// dimension from an existing `Metadata` and marking absent dimensions `"unknown"`.
pub fn explicit_form_from_metadata(meta: Metadata) -> JsonValue {
    let values: Vec<Value> = Field::ALL
        .into_iter()
        .filter_map(|f| meta.get(f))
        .collect();
    ValidatedClassification::from_explicit_known_and_unknown(&values)
        .expect("decoded metadata is always valid")
        .to_form_json()
}

fn hex_lower(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}
