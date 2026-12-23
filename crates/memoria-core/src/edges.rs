//! Explicit edge semantics and inventory (#101).
//!
//! Distinguishes authoritative revision/dependency links from citations (`informed_by`)
//! and unverified witness claims (`verified_by`), while preserving legacy and custom
//! edge kinds on round-trip.

use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

/// Canonical classification of directed `source -> target` edges.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EdgeKind {
    /// `source` supersedes/replaces `target` (authoritative revision).
    Supersedes,
    /// `source` contradicts/disputes `target` (active conflict).
    Contradicts,
    /// `source` explicitly depends on `target` remaining sound (propagates in reverse-dependency review).
    DependsOn,
    /// `source` is explicitly derived from `target` (propagates in reverse-dependency review).
    DerivedFrom,
    /// `source` cites `target` as supporting evidence (non-propagating unless explicit dependency).
    SupportedBy,
    /// `source` was informed by / cites `target` without depending on it (never propagates).
    InformedBy,
    /// `source` asserts verification by `target` (unverifiable witness claim remains a claim).
    VerifiedBy,
    /// `source` challenges an assertion, assumption, or proposed resolution (#168).
    Challenges,
    /// `source` proposes a non-authoritative resolution for a dispute (#168).
    ProposesResolution,
    /// `source` records a resolution for a dispute (authoritative only when backed by Decapod kernel verification, #168).
    Resolves,
    /// `source` reopens a previously resolved dispute with new or late evidence (#168).
    Reopens,
    /// `source` establishes a narrower-scope or conditional exception without invalidating `target` (#168).
    PartialException,
    /// `source` explicitly withdraws `target` (assertion, objection, or proposal).
    Withdraws,
    /// Legacy or custom edge kind preserved verbatim (never propagates).
    Unknown(String),
}

impl EdgeKind {
    /// Classify a raw edge kind string into its canonical semantic kind,
    /// normalizing known aliases (`corrects` -> `supersedes`, `disputes` -> `contradicts`,
    /// `requires` -> `depends_on`, `cites` -> `informed_by`).
    pub fn classify(raw: &str) -> Self {
        match raw.trim().to_ascii_lowercase().as_str() {
            "supersedes" | "corrects" => Self::Supersedes,
            "contradicts" | "disputes" => Self::Contradicts,
            "depends_on" | "requires" => Self::DependsOn,
            "derived_from" => Self::DerivedFrom,
            "supported_by" | "submits_evidence" => Self::SupportedBy,
            "informed_by" | "cites" => Self::InformedBy,
            "verified_by" => Self::VerifiedBy,
            "challenges" => Self::Challenges,
            "proposes_resolution" => Self::ProposesResolution,
            "resolves" => Self::Resolves,
            "reopens" => Self::Reopens,
            "partial_exception" | "excepts" => Self::PartialException,
            "withdraws" => Self::Withdraws,
            other => Self::Unknown(other.to_owned()),
        }
    }

    pub fn canonical_name(&self) -> &str {
        match self {
            Self::Supersedes => "supersedes",
            Self::Contradicts => "contradicts",
            Self::DependsOn => "depends_on",
            Self::DerivedFrom => "derived_from",
            Self::SupportedBy => "supported_by",
            Self::InformedBy => "informed_by",
            Self::VerifiedBy => "verified_by",
            Self::Challenges => "challenges",
            Self::ProposesResolution => "proposes_resolution",
            Self::Resolves => "resolves",
            Self::Reopens => "reopens",
            Self::PartialException => "partial_exception",
            Self::Withdraws => "withdraws",
            Self::Unknown(s) => s.as_str(),
        }
    }

    /// Whether this edge represents an explicit dependency that propagates in
    /// reverse-dependency review (#102). Mere citations (`informed_by`),
    /// supporting/verification references, and unknown kinds NEVER propagate.
    pub fn propagates_dependency(&self) -> bool {
        matches!(self, Self::DependsOn | Self::DerivedFrom)
    }

    /// Whether this edge is an authoritative revision or dependency link
    /// requiring explicit source and target node identity.
    pub fn is_authoritative(&self) -> bool {
        matches!(
            self,
            Self::Supersedes | Self::Contradicts | Self::DependsOn | Self::DerivedFrom
        )
    }

    pub fn is_supersession(&self) -> bool {
        matches!(self, Self::Supersedes)
    }

    pub fn is_contradiction(&self) -> bool {
        matches!(self, Self::Contradicts)
    }

    pub fn direction_description(&self) -> &'static str {
        match self {
            Self::Supersedes => "newer_claim -> older_claim",
            Self::Contradicts => "asserting_claim -> conflicting_claim (symmetric in dispute index)",
            Self::DependsOn => "dependent_decision -> required_assumption",
            Self::DerivedFrom => "derived_node -> source_node",
            Self::SupportedBy => "claim -> supporting_evidence",
            Self::InformedBy => "reader_or_decision -> cited_source (non-propagating)",
            Self::VerifiedBy => "claim -> verification_witness_claim (unverified until checked)",
            Self::Challenges => "challenge -> challenged_claim_or_proposal",
            Self::ProposesResolution => "proposal -> disputed_claim (non-authoritative)",
            Self::Resolves => "resolution -> disputed_claim (requires Decapod kernel receipt)",
            Self::Reopens => "reopening_evidence -> resolved_dispute_or_claim",
            Self::PartialException => "scoped_exception -> general_claim",
            Self::Withdraws => "withdrawal -> withdrawn_claim_or_objection",
            Self::Unknown(_) => "source_node -> target_node (custom/legacy, non-propagating)",
        }
    }
}

/// Machine-readable inventory of edge kinds, aliases, direction, and propagation rules (#101).
pub fn edge_inventory() -> Value {
    json!({
        "schema_version": 1,
        "authoritative_identity_rule": "Explicit source and target node IDs required; similarity may suggest links but never silently mutates the graph.",
        "signature_trust_rule": "A signature or verified_by claim does not establish factual truth; unverifiable witness claims remain unverified claims.",
        "kinds": [
            {
                "canonical": "supersedes",
                "aliases": ["corrects"],
                "direction": "newer_claim -> older_claim",
                "authoritative": true,
                "propagates_dependency": false,
                "surfaces": ["src/store.rs", "src/retrieval.rs", "src/lifecycle.rs", "src/review.rs"],
                "semantics": "Authoritative revision replacing an earlier claim; preserves optional correction reason."
            },
            {
                "canonical": "contradicts",
                "aliases": ["disputes"],
                "direction": "asserting_claim -> conflicting_claim (symmetric in dispute index)",
                "authoritative": true,
                "propagates_dependency": false,
                "surfaces": ["src/store.rs", "src/retrieval.rs", "src/lifecycle.rs", "src/review.rs"],
                "semantics": "Explicit unresolved conflict between two claims."
            },
            {
                "canonical": "depends_on",
                "aliases": ["requires"],
                "direction": "dependent_decision -> required_assumption",
                "authoritative": true,
                "propagates_dependency": true,
                "surfaces": ["src/store.rs", "src/edges.rs", "src/review.rs"],
                "semantics": "Explicit dependency: changes, corrections, or disputes on target warrant reviewing source."
            },
            {
                "canonical": "derived_from",
                "aliases": [],
                "direction": "derived_node -> source_node",
                "authoritative": true,
                "propagates_dependency": true,
                "surfaces": ["src/store.rs", "src/edges.rs", "src/review.rs"],
                "semantics": "Explicit logical derivation: changes to target warrant reviewing source."
            },
            {
                "canonical": "supported_by",
                "aliases": [],
                "direction": "claim -> supporting_evidence",
                "authoritative": false,
                "propagates_dependency": false,
                "surfaces": ["src/store.rs", "src/edges.rs", "src/retrieval.rs"],
                "semantics": "Supporting evidence reference; does not automatically trigger dependency propagation unless depends_on/derived_from is declared."
            },
            {
                "canonical": "informed_by",
                "aliases": ["cites"],
                "direction": "reader_or_decision -> cited_source",
                "authoritative": false,
                "propagates_dependency": false,
                "surfaces": ["src/store.rs", "src/edges.rs", "src/review.rs"],
                "semantics": "Citation or background influence; never triggers reverse-dependency propagation."
            },
            {
                "canonical": "verified_by",
                "aliases": [],
                "direction": "claim -> verification_witness",
                "authoritative": false,
                "propagates_dependency": false,
                "surfaces": ["src/store.rs", "src/edges.rs", "src/lineage.rs"],
                "semantics": "Claimed verification reference; remains an unverified claim unless independently verified."
            },
            {
                "canonical": "challenges",
                "aliases": [],
                "direction": "challenge -> challenged_claim_or_proposal",
                "authoritative": false,
                "propagates_dependency": false,
                "surfaces": ["crates/memoria-core/src/epistemic.rs", "crates/memoria-core/src/edges.rs"],
                "semantics": "Challenges an assertion, assumption, or proposed resolution during epistemic investigation."
            },
            {
                "canonical": "proposes_resolution",
                "aliases": [],
                "direction": "proposal -> disputed_claim",
                "authoritative": false,
                "propagates_dependency": false,
                "surfaces": ["crates/memoria-core/src/epistemic.rs", "crates/memoria-core/src/edges.rs"],
                "semantics": "Non-authoritative proposed resolution; never unilaterally settles a dispute."
            },
            {
                "canonical": "resolves",
                "aliases": [],
                "direction": "resolution -> disputed_claim",
                "authoritative": false,
                "propagates_dependency": false,
                "surfaces": ["crates/memoria-core/src/epistemic.rs", "crates/memoria-core/src/review.rs", "src/decapod_kernel.rs"],
                "semantics": "Resolution event; authoritative only when bound to a verified Decapod kernel admission receipt."
            },
            {
                "canonical": "reopens",
                "aliases": [],
                "direction": "reopening_evidence -> resolved_dispute_or_claim",
                "authoritative": false,
                "propagates_dependency": false,
                "surfaces": ["crates/memoria-core/src/epistemic.rs", "crates/memoria-core/src/review.rs", "src/decapod_kernel.rs"],
                "semantics": "Reopens a resolved dispute upon late or newly discovered contradicting evidence."
            },
            {
                "canonical": "partial_exception",
                "aliases": ["excepts"],
                "direction": "scoped_exception -> general_claim",
                "authoritative": false,
                "propagates_dependency": false,
                "surfaces": ["crates/memoria-core/src/epistemic.rs", "crates/memoria-core/src/edges.rs"],
                "semantics": "Scoped or conditional exception to a broader claim that preserves both within their respective applicability scopes."
            },
            {
                "canonical": "withdraws",
                "aliases": [],
                "direction": "withdrawal -> withdrawn_claim_or_objection",
                "authoritative": false,
                "propagates_dependency": false,
                "surfaces": ["crates/memoria-core/src/epistemic.rs", "crates/memoria-core/src/review.rs", "crates/memoria-core/src/retrieval.rs"],
                "semantics": "Explicitly withdraws a claim, objection, or proposal without deleting historical bytes."
            }
        ],
        "unknown_kind_policy": "Preserved verbatim on round-trip; never rejected and never triggers dependency propagation."
    })
}
