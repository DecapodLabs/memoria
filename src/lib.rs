//! Versioned Memoria node metadata. See SEMANTICS.md for the v1 contract.
#![forbid(unsafe_code)]

pub const VERSION: u8 = 1;
pub const WEIGHT_MASK: u64 = (1u64 << 48) - 1;
pub const METACOGNITIVE_MASK: u64 = !WEIGHT_MASK;
pub const PRESENCE_MASK: u32 = (1 << 29) - 1;

#[derive(Debug, PartialEq, Eq)]
pub enum Error {
    Version(u8),
    ReservedPresence(u32),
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
            pub const ALL: [Self; 29] = [$(Self::$name),+];
            pub const fn offset(self) -> u32 { match self { $(Self::$name => $shift),+ } }
            pub const fn width(self) -> u32 { match self { $(Self::$name => $width),+ } }
            pub const fn mask(self) -> u64 { ((1u64 << self.width()) - 1) << self.offset() }
            pub const fn presence(self) -> u32 { 1 << self as u8 }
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
    RelationWeight = 2 @ 4 / 3 { Incidental = 0, Mention = 1, Reference = 2, Recurring = 3, Central = 4, Anchor = 5 }
    RelationDepth = 3 @ 7 / 2 { SelfOnly = 0, OneHop = 1, TwoHops = 2, ThreeHops = 3 }
    SourceValue = 4 @ 9 / 3 { Negligible = 0, Minor = 1, Useful = 2, Significant = 3, Precious = 4, Irreplaceable = 5 }
    SourceReliability = 5 @ 12 / 3 { Untrusted = 0, Dubious = 1, Weak = 2, Plausible = 3, Reliable = 4, Authoritative = 5 }
    Confidence = 6 @ 15 / 3 { Unsupported = 0, Speculative = 1, Weak = 2, Plausible = 3, Strong = 4, Verified = 5 }
    Specificity = 7 @ 18 / 2 { General = 0, Topical = 1, Focused = 2, Exact = 3 }
    Completeness = 8 @ 20 / 2 { Fragment = 0, Partial = 1, Substantial = 2, Complete = 3 }
    Durability = 9 @ 22 / 2 { Fleeting = 0, ShortTerm = 1, LongTerm = 2, Enduring = 3 }
    Novelty = 10 @ 24 / 2 { Familiar = 0, Incremental = 1, New = 2 }
    Actionability = 11 @ 26 / 2 { Informational = 0, Possible = 1, Planned = 2, Ready = 3 }
    Sensitivity = 12 @ 28 / 2 { Public = 0, Internal = 1, Confidential = 2, Restricted = 3 }
    Replaceability = 13 @ 30 / 2 { Unique = 0, Recoverable = 1, Replaceable = 2 }
    Complexity = 14 @ 32 / 2 { Simple = 0, Composite = 1, Complex = 2, Intricate = 3 }
    Dependency = 15 @ 34 / 2 { Independent = 0, Optional = 1, Required = 2, Critical = 3 }
    Influence = 16 @ 36 / 3 { Negligible = 0, Individual = 1, Group = 2, Project = 3, Organization = 4, Broad = 5 }
    Applicability = 17 @ 39 / 2 { Narrow = 0, Local = 1, General = 2, Universal = 3 }
    Maturity = 18 @ 41 / 2 { Draft = 0, Emerging = 1, Established = 2, Proven = 3 }
    Controversy = 19 @ 43 / 2 { Consensus = 0, Debated = 1, Disputed = 2, Polarized = 3 }
    ResurfacingValue = 20 @ 45 / 3 { Negligible = 0, Low = 1, Occasional = 2, Useful = 3, High = 4, Essential = 5 }
    ProcessingState = 21 @ 48 / 2 { Raw = 0, Catalogued = 1, Enriched = 2, Reconciled = 3 }
    EpistemicState = 22 @ 50 / 2 { Observed = 0, Reported = 1, Inferred = 2, Corroborated = 3 }
    RetrievalRole = 23 @ 52 / 2 { Standalone = 0, Supporting = 1, Contextual = 2, Foundational = 3 }
    MaintenanceState = 24 @ 54 / 2 { Current = 0, ReviewNeeded = 1, Stale = 2, Superseded = 3 }
    ConflictState = 25 @ 56 / 2 { NoneKnown = 0, Suspected = 1, Detected = 2, Resolved = 3 }
    ResolutionState = 26 @ 58 / 2 { Unresolved = 0, Partial = 1, Resolved = 2, Reopened = 3 }
    ContextState = 27 @ 60 / 2 { Isolated = 0, Linked = 1, Contextualized = 2, Integrated = 3 }
    AttentionState = 28 @ 62 / 2 { Dormant = 0, Available = 1, Active = 2, Pinned = 3 }
}

/// Construct through checked decoding or typed setters. Unknown fields have zero payload.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Metadata {
    bits: u64,
    present: u32,
}

impl Metadata {
    pub const fn bits(self) -> u64 {
        self.bits
    }
    pub const fn presence(self) -> u32 {
        self.present
    }
    pub const fn metacognitive_word(self) -> u16 {
        (self.bits >> 48) as u16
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
        self.bits = (self.bits & !field.mask()) | (u64::from(value.code()) << field.offset());
        self.present |= field.presence();
    }

    pub fn clear(&mut self, field: Field) {
        self.bits &= !field.mask();
        self.present &= !field.presence();
    }

    pub fn encode(self) -> [u8; 13] {
        let mut bytes = [0; 13];
        bytes[0] = VERSION;
        bytes[1..5].copy_from_slice(&self.present.to_le_bytes());
        bytes[5..].copy_from_slice(&self.bits.to_le_bytes());
        bytes
    }

    pub fn decode(bytes: [u8; 13]) -> Result<Self, Error> {
        if bytes[0] != VERSION {
            return Err(Error::Version(bytes[0]));
        }
        let present = u32::from_le_bytes(bytes[1..5].try_into().unwrap());
        if present & !PRESENCE_MASK != 0 {
            return Err(Error::ReservedPresence(present));
        }
        let record = Self {
            present,
            bits: u64::from_le_bytes(bytes[5..].try_into().unwrap()),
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
                lo.field() == hi.field()
                    && node
                        .get(lo.field())
                        .is_some_and(|v| (lo.code()..=hi.code()).contains(&v.code()))
            }
            Self::All(terms) => terms.iter().all(|p| p.matches(node)),
            Self::Any(terms) => terms.iter().any(|p| p.matches(node)),
        }
    }
}
