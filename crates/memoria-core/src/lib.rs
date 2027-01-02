//! Versioned Memoria node metadata. See SEMANTICS.md for the v2 contract.
#![forbid(unsafe_code)]

pub const VERSION: u8 = 2;
pub const PRESENCE_MASK: u16 = 0x3fff;
pub mod admission;
pub mod archive;
pub mod assertions;
pub mod bitemporal;
pub mod cited_retrieval;
pub mod codec;
pub mod composition;
pub mod config_routing;
pub mod conversation_recall;
pub mod corrections;
#[cfg(feature = "data-handler-supabase")]
pub mod dactyl_transport;
#[cfg(feature = "cloud-dactyl")]
pub mod data_handler {
    //! Unified `<data handler>` layer re-exported from `dactyl-db` so governance kernels
    //! (`<governor> -> <state machine> -> <data handler>`) reach all datastore connectors
    //! strictly through `memoria-core`.
    pub use dactyl_db;
    pub use dactyl_db::*;
}
pub mod decapod_state;
pub mod derived_views;
pub mod edges;
pub mod engine;
pub mod epistemic;
pub mod exchange;
pub mod follow;
pub mod git_object_store;
pub mod git_transport;
pub mod glacier_cli;
pub mod graph_analysis;
pub mod ibc;
pub mod intake_profiles;
pub mod librarian;
pub mod lifecycle;
pub mod lifecycle_delivery;
pub mod lifecycle_preview;
pub mod lineage;
pub mod local_assist;
pub mod local_conversations;
pub mod prism;
pub mod provenance;
pub mod reading_list;
pub mod retrieval;
pub mod review;
pub mod scale_store;
pub mod schema;
pub mod scoped_edits;
pub mod selective_publish;
pub mod share_intake;
pub mod shared_domain;
pub mod shared_origins;
pub mod storage_backend;
pub mod store;
pub mod unified_recall;
pub mod views;

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Error {
    Version(u8),
    ReservedPresence(u16),
    Length,
    Empty,
    Utf8,
    MissingSource,
    MissingTime,
    ReservedCode(Field, u8),
    AbsentWithPayload(Field),
}

// Explicit discriminants are part of the wire contract. Never infer them from order.
macro_rules! dimensions {
    ($($name:ident = $id:literal @ $shift:literal / $width:literal {
        $($variant:ident = $code:literal),+
    })+) => {
        #[derive(Clone, Copy, Debug, Eq, PartialEq)]
        #[repr(u8)]
        pub enum Field { $($name = $id),+ }

        $(
            #[derive(Clone, Copy, Debug, Eq, PartialEq)]
            #[repr(u8)]
            pub enum $name { $($variant = $code),+ }
            impl From<$name> for Value {
                fn from(value: $name) -> Self { Self::$name(value) }
            }
        )+

        #[derive(Clone, Copy, Debug, Eq, PartialEq)]
        pub enum Value { $($name($name)),+ }

        impl Field {
            pub const ALL: [Self; 14] = [$(Self::$name),+];
            pub const fn offset(self) -> u32 { match self { $(Self::$name => $shift),+ } }
            pub const fn width(self) -> u32 { match self { $(Self::$name => $width),+ } }
            pub const fn mask(self) -> u32 { ((1u32 << self.width()) - 1) << self.offset() }
            pub const fn presence(self) -> u16 { 1 << self as u8 }
            pub fn value(self, code: u8) -> Result<Value, Error> {
                match (self, code) {
                    $($( (Self::$name, $code) => Ok(Value::$name($name::$variant)), )+)+
                    _ => Err(Error::ReservedCode(self, code))
                }
            }
        }
        impl Value {
            pub const fn field(self) -> Field { match self { $(Self::$name(_) => Field::$name),+ } }
            pub const fn code(self) -> u8 { match self { $(Self::$name(x) => x as u8),+ } }
        }
    };
}

dimensions! {
    Importance = 0 @ 0 / 2 { Minor = 1, Useful = 2, Essential = 3 }
    Priority = 1 @ 2 / 2 { P0 = 0, P1 = 1, P2 = 2 }
    RelationWeight = 2 @ 4 / 2 { Incidental = 0, Related = 1, ValuableReference = 2, Foundational = 3 }
    RelationDepth = 3 @ 6 / 2 { SelfOnly = 0, OneHop = 1, TwoHops = 2, ThreeHops = 3 }
    SourceValue = 4 @ 8 / 2 { Incidental = 0, Useful = 1, Significant = 2, Irreplaceable = 3 }
    Confidence = 5 @ 10 / 2 { Unsupported = 0, Plausible = 1, Strong = 2, Verified = 3 }
    Durability = 6 @ 12 / 2 { Fleeting = 0, ShortTerm = 1, LongTerm = 2, Enduring = 3 }
    Sensitivity = 7 @ 14 / 2 { PublicSafe = 0, Internal = 1, Confidential = 2, Restricted = 3 }
    NodeKind = 8 @ 16 / 4 { Note = 0, Fact = 1, Idea = 2, Question = 3, Task = 4, Event = 5, Reference = 6, Collection = 7, Decision = 8, Obligation = 9, Instruction = 10, Observation = 11, Hypothesis = 12, Preference = 13, Goal = 14, Principle = 15 }
    SourceKind = 9 @ 20 / 3 { Personal = 0, Conversation = 1, Document = 2, Publication = 3, Media = 4, Observation = 5, System = 6, Other = 7 }
    KnowledgeKind = 10 @ 23 / 3 { Declarative = 0, Procedural = 1, Conceptual = 2, Experiential = 3, Relational = 4, Causal = 5, Conditional = 6, Predictive = 7 }
    TemporalKind = 11 @ 26 / 2 { Timeless = 0, Historical = 1, Current = 2, Prospective = 3 }
    DerivationKind = 12 @ 28 / 2 { Original = 0, Extracted = 1, Synthesized = 2, Inferred = 3 }
    MaintenanceState = 13 @ 30 / 2 { Current = 0, ReviewNeeded = 1, Stale = 2, Superseded = 3 }
}
impl Field {
    pub fn name(self) -> &'static str {
        [
            "importance",
            "priority",
            "relation_weight",
            "relation_depth",
            "source_value",
            "confidence",
            "durability",
            "sensitivity",
            "node_kind",
            "source_kind",
            "knowledge_kind",
            "temporal_kind",
            "derivation_kind",
            "maintenance_state",
        ][self as usize]
    }
    pub fn logical(self, n: u8) -> Result<Value, Error> {
        let code = if self == Self::Durability {
            n.checked_sub(1).ok_or(Error::ReservedCode(self, n))?
        } else {
            n
        };
        self.value(code)
    }
}
impl Value {
    pub fn logical(self) -> u8 {
        self.code() + u8::from(self.field() == Field::Durability)
    }
}

/// Construct through checked decoding or typed setters. Unknown fields have zero payload.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Metadata {
    bits: u32,
    present: u16,
}

impl Metadata {
    pub const fn bits(self) -> u32 {
        self.bits
    }
    pub const fn presence(self) -> u16 {
        self.present
    }

    fn code(self, field: Field) -> u8 {
        ((self.bits & field.mask()) >> field.offset()) as u8
    }

    pub fn get(self, field: Field) -> Option<Value> {
        (self.present & field.presence() != 0).then(|| {
            field
                .value(self.code(field))
                .expect("checked metadata invariant")
        })
    }

    pub fn set(&mut self, value: impl Into<Value>) {
        let value = value.into();
        let field = value.field();
        self.bits = (self.bits & !field.mask()) | (u32::from(value.code()) << field.offset());
        self.present |= field.presence();
    }

    pub fn clear(&mut self, field: Field) {
        self.bits &= !field.mask();
        self.present &= !field.presence();
    }

    pub fn encode(self) -> [u8; 6] {
        let mut b = [0; 6];
        b[..4].copy_from_slice(&self.bits.to_le_bytes());
        b[4..].copy_from_slice(&self.present.to_le_bytes());
        b
    }
    pub fn decode(bytes: [u8; 6]) -> Result<Self, Error> {
        let present = u16::from_le_bytes([bytes[4], bytes[5]]);
        if present & !PRESENCE_MASK != 0 {
            return Err(Error::ReservedPresence(present));
        }
        let record = Self {
            present,
            bits: u32::from_le_bytes(bytes[..4].try_into().unwrap()),
        };
        for field in Field::ALL {
            let code = record.code(field);
            if present & field.presence() != 0 {
                field.value(code)?;
            } else if code != 0 {
                return Err(Error::AbsentWithPayload(field));
            }
        }
        Ok(record)
    }

    /// All-or-nothing three-way merge. An explicit clear is a change too.
    pub fn merge(base: Self, left: Self, right: Self) -> Result<Self, Vec<Field>> {
        let mut merged = left;
        let mut conflicts = Vec::new();
        for f in Field::ALL {
            let (b, l, r) = (base.get(f), left.get(f), right.get(f));
            if l == r || r == b {
                continue;
            }
            if l != b {
                conflicts.push(f);
                continue;
            }
            match r {
                Some(v) => merged.set(v),
                None => merged.clear(f),
            }
        }
        if conflicts.is_empty() {
            Ok(merged)
        } else {
            Err(conflicts)
        }
    }
}

#[derive(Debug)]
pub enum Predicate {
    Equal(Value),
    Unknown(Field),
    /// Inclusive in code order. Different dimensions or reversed endpoints never match.
    Between(Value, Value),
    All(Vec<Self>),
    Any(Vec<Self>),
}

impl Predicate {
    pub fn matches(&self, node: Metadata) -> bool {
        match self {
            Self::Equal(v) => node.get(v.field()) == Some(*v),
            Self::Unknown(f) => node.get(*f).is_none(),
            Self::Between(lo, hi) => {
                (lo.field() as u8) < 8
                    && lo.field() == hi.field()
                    && node
                        .get(lo.field())
                        .is_some_and(|v| (lo.code()..=hi.code()).contains(&v.code()))
            }
            Self::All(terms) => terms.iter().all(|p| p.matches(node)),
            Self::Any(terms) => terms.iter().any(|p| p.matches(node)),
        }
    }
}

pub trait References {
    fn source(&self, id: u32) -> bool;
    fn time(&self, id: u32) -> bool;
}
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Datagram {
    pub metadata: Metadata,
    pub source: u32,
    pub time: u32,
    pub payload: String,
}
impl Datagram {
    fn validate(&self, refs: &impl References) -> Result<(), Error> {
        if self.payload.len() > 240 {
            return Err(Error::Length);
        }
        if self
            .payload
            .chars()
            .all(|c| c.is_whitespace() || c.is_control())
        {
            return Err(Error::Empty);
        }
        if self.source != 0 && !refs.source(self.source) {
            return Err(Error::MissingSource);
        }
        if self.time != 0 && !refs.time(self.time) {
            return Err(Error::MissingTime);
        }
        Ok(())
    }
    pub fn encode(&self, refs: &impl References) -> Result<Vec<u8>, Error> {
        self.validate(refs)?;
        let mut out = Vec::with_capacity(16 + self.payload.len());
        out.extend(self.metadata.encode());
        out.extend(self.source.to_le_bytes());
        out.extend(self.time.to_le_bytes());
        out.extend([VERSION, self.payload.len() as u8]);
        out.extend(self.payload.as_bytes());
        Ok(out)
    }
    pub fn decode(bytes: &[u8], refs: &impl References) -> Result<Self, Error> {
        if !(16..=256).contains(&bytes.len()) || bytes.len() != 16 + usize::from(bytes[15]) {
            return Err(Error::Length);
        }
        if bytes[14] != VERSION {
            return Err(Error::Version(bytes[14]));
        }
        let n = Self {
            metadata: Metadata::decode(bytes[..6].try_into().unwrap())?,
            source: u32::from_le_bytes(bytes[6..10].try_into().unwrap()),
            time: u32::from_le_bytes(bytes[10..14].try_into().unwrap()),
            payload: std::str::from_utf8(&bytes[16..])
                .map_err(|_| Error::Utf8)?
                .to_owned(),
        };
        n.validate(refs)?;
        Ok(n)
    }
}

/// Strict authority-plane discriminator for Glacier v2 and embedded consumers (#179).
///
/// Advisory memory (`AdvisoryMemory`) can NEVER confer authority, mutate control-plane
/// state, or discharge obligations; control-plane records (`ControlPlane`) are isolated.
#[derive(
    Clone,
    Copy,
    Debug,
    Default,
    PartialEq,
    Eq,
    PartialOrd,
    Ord,
    Hash,
    serde::Serialize,
    serde::Deserialize,
)]
#[serde(rename_all = "snake_case")]
pub enum DatagramPlane {
    #[default]
    AdvisoryMemory = 0,
    ControlPlane = 1,
}

impl DatagramPlane {
    pub const fn as_u8(self) -> u8 {
        self as u8
    }

    pub fn from_u8(code: u8) -> Result<Self, String> {
        match code {
            0 => Ok(Self::AdvisoryMemory),
            1 => Ok(Self::ControlPlane),
            other => Err(format!("unknown DatagramPlane discriminant {other}")),
        }
    }
}

/// Collision-free, time-ordered 128-bit record identifier for parallel multi-writer
/// Glacier v2 ingestion (#180).
///
/// Bit layout (big-endian sortable):
/// - bits `127..80` (48 bits): Unix epoch milliseconds
/// - bits `79..48`  (32 bits): deterministic writer tag (FNV-1a32 over writer_id)
/// - bits `47..0`   (48 bits): process-monotonic sequence counter
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct RecordId(pub u128);

static RECORD_ID_SEQ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(1);

impl RecordId {
    /// Generate a collision-free 128-bit ID scoped to `writer_id`.
    pub fn generate(writer_id: &str) -> Self {
        let now_ms = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_millis() as u64)
            .unwrap_or(0)
            & 0x0000_ffff_ffff_ffff;
        let mut h: u32 = 0x811c_9dc5;
        for &b in writer_id.as_bytes() {
            h ^= b as u32;
            h = h.wrapping_mul(0x0100_0193);
        }
        if writer_id.is_empty() {
            h ^= std::process::id();
            h = h.wrapping_mul(0x0100_0193);
        }
        let seq = RECORD_ID_SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
            & 0x0000_ffff_ffff_ffff;
        let raw = ((now_ms as u128) << 80) | ((h as u128) << 48) | (seq as u128);
        Self(raw)
    }

    /// Construct a deterministic `RecordId` from a legacy sequential `u32` ID.
    pub const fn from_u32(legacy_id: u32) -> Self {
        Self(legacy_id as u128)
    }

    pub const fn to_le_bytes(self) -> [u8; 16] {
        self.0.to_le_bytes()
    }

    pub const fn from_le_bytes(bytes: [u8; 16]) -> Self {
        Self(u128::from_le_bytes(bytes))
    }

    pub fn to_hex(self) -> String {
        format!("{:032x}", self.0)
    }

    pub fn from_hex(s: &str) -> Result<Self, String> {
        let trimmed = s.trim();
        if trimmed.len() != 32 {
            return Err(format!("invalid RecordId hex length: {}", trimmed.len()));
        }
        u128::from_str_radix(trimmed, 16)
            .map(Self)
            .map_err(|e| format!("invalid RecordId hex: {e}"))
    }
}

impl std::fmt::Display for RecordId {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{:032x}", self.0)
    }
}

impl serde::Serialize for RecordId {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&self.to_hex())
    }
}

impl<'de> serde::Deserialize<'de> for RecordId {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let s = String::deserialize(deserializer)?;
        Self::from_hex(&s).map_err(serde::de::Error::custom)
    }
}
