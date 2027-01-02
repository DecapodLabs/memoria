//! Exact correlated evidential context worlds and context-local explicit disagreement (#342, #355).
//!
//! Preserves exact joint world assignments (never collapsing correlated sets like diagonal
//! `{(dev,v1),(prod,v2)}` to axis marginals), keeps `Unknown`, `Empty`, `Explicit`, and opt-in
//! `Universal` strictly distinct, enforces schema/version pinning fail-closed, and partitions
//! finite contexts under explicit positive/contrary assertions without global suppression or
//! conflict-ignoring.

use crate::codec::sha256_hex;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};

/// Named discrete axis of a finite versioned context universe (e.g. `env ∈ {dev, prod}`).
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ContextAxis {
    pub name: String,
    pub values: Vec<String>,
}

/// One explicit world assignment in a finite context universe `U`.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ContextWorld {
    pub world_id: u32,
    pub assignments: BTreeMap<String, String>,
}

/// Finite, explicitly declared, versioned evidential context schema (#342).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ContextSchema {
    pub schema_id: String,
    pub schema_version: u32,
    pub axes: Vec<ContextAxis>,
    pub worlds: Vec<ContextWorld>,
}

impl ContextSchema {
    /// Construct a finite Cartesian product context schema over explicit discrete axes.
    pub fn from_axes(
        schema_id: impl Into<String>,
        schema_version: u32,
        axes: Vec<ContextAxis>,
    ) -> Result<Self, String> {
        let schema_id = schema_id.into();
        if schema_id.trim().is_empty() {
            return Err("INVALID_CONTEXT_SCHEMA: schema_id cannot be empty".into());
        }
        if schema_version == 0 {
            return Err("INVALID_CONTEXT_SCHEMA: schema_version must be >= 1".into());
        }
        if axes.is_empty() {
            return Err("INVALID_CONTEXT_SCHEMA: at least one context axis is required".into());
        }
        let mut seen_axes = BTreeSet::new();
        for ax in &axes {
            if ax.name.trim().is_empty() || ax.values.is_empty() {
                return Err(format!(
                    "INVALID_CONTEXT_SCHEMA: axis '{}' must have non-empty name and values",
                    ax.name
                ));
            }
            if !seen_axes.insert(ax.name.clone()) {
                return Err(format!("INVALID_CONTEXT_SCHEMA: duplicate axis '{}'", ax.name));
            }
            let mut seen_vals = BTreeSet::new();
            for v in &ax.values {
                if v.trim().is_empty() || !seen_vals.insert(v.clone()) {
                    return Err(format!(
                        "INVALID_CONTEXT_SCHEMA: duplicate or empty value '{}' in axis '{}'",
                        v, ax.name
                    ));
                }
            }
        }
        let mut tuples: Vec<BTreeMap<String, String>> = vec![BTreeMap::new()];
        for ax in &axes {
            let mut next = Vec::new();
            for base in &tuples {
                for val in &ax.values {
                    let mut m = base.clone();
                    m.insert(ax.name.clone(), val.clone());
                    next.push(m);
                }
            }
            if next.len() > 65_536 {
                return Err("INVALID_CONTEXT_SCHEMA: finite universe exceeds 65536 worlds".into());
            }
            tuples = next;
        }
        let worlds = tuples
            .into_iter()
            .enumerate()
            .map(|(i, assignments)| ContextWorld {
                world_id: i as u32,
                assignments,
            })
            .collect();
        Ok(Self {
            schema_id,
            schema_version,
            axes,
            worlds,
        })
    }

    pub fn validate(&self) -> Result<(), String> {
        if self.schema_id.trim().is_empty() || self.schema_version == 0 || self.worlds.is_empty() {
            return Err("INVALID_CONTEXT_SCHEMA: empty id, version 0, or empty world universe".into());
        }
        let mut seen = BTreeSet::new();
        for (idx, w) in self.worlds.iter().enumerate() {
            if w.world_id as usize != idx || !seen.insert(w.world_id) {
                return Err(format!(
                    "INVALID_CONTEXT_SCHEMA: world_id {} must be contiguous 0..{}",
                    w.world_id,
                    self.worlds.len()
                ));
            }
        }
        Ok(())
    }

    pub fn world_count(&self) -> usize {
        self.worlds.len()
    }

    pub fn schema_sha256(&self) -> String {
        let canonical = serde_json::to_vec(self).unwrap_or_default();
        sha256_hex(&canonical)
    }

    /// Look up the exact `world_id` matching a complete joint axis assignment.
    pub fn world_id_for(&self, assignment: &BTreeMap<String, String>) -> Option<u32> {
        self.worlds
            .iter()
            .find(|w| &w.assignments == assignment)
            .map(|w| w.world_id)
    }

    pub fn all_worlds_set(&self) -> ContextWorldSet {
        ContextWorldSet::from_world_ids(
            self.schema_id.clone(),
            self.schema_version,
            (0..self.worlds.len() as u32).collect(),
        )
    }

    /// Compute the marginal bounding box `B(S) = ∏_j π_j(S)` of an exact world set `S`
    /// (used for rectangularity checks and explicit lossy-control diagnostics — NEVER used to
    /// weaken exact evaluation!).
    pub fn marginal_bounding_box(&self, set: &ContextWorldSet) -> Result<ContextWorldSet, String> {
        if set.schema_id != self.schema_id || set.schema_version != self.schema_version {
            return Err("CONTEXT_SCHEMA_MISMATCH".into());
        }
        if set.world_ids.is_empty() {
            return Ok(ContextWorldSet::empty(
                self.schema_id.clone(),
                self.schema_version,
            ));
        }
        let mut axis_projections: BTreeMap<&str, BTreeSet<&str>> = BTreeMap::new();
        for &wid in &set.world_ids {
            let w = self
                .worlds
                .get(wid as usize)
                .ok_or_else(|| format!("OUT_OF_RANGE_WORLD_ID: {wid}"))?;
            for (k, v) in &w.assignments {
                axis_projections
                    .entry(k.as_str())
                    .or_default()
                    .insert(v.as_str());
            }
        }
        let mut boxed = Vec::new();
        for w in &self.worlds {
            let in_box = w.assignments.iter().all(|(k, v)| {
                axis_projections
                    .get(k.as_str())
                    .is_some_and(|vals| vals.contains(v.as_str()))
            });
            if in_box {
                boxed.push(w.world_id);
            }
        }
        Ok(ContextWorldSet::from_world_ids(
            self.schema_id.clone(),
            self.schema_version,
            boxed,
        ))
    }

    /// Theorem 3 (DL-RES-007): Exact marginal reconstruction criterion — `S` is lossless under
    /// axis marginalization iff `S == B(S)`.
    pub fn is_rectangular(&self, set: &ContextWorldSet) -> Result<bool, String> {
        Ok(self.marginal_bounding_box(set)?.world_ids == set.world_ids)
    }
}

/// Exact sorted set of admissible world IDs within one pinned `(schema_id, schema_version)`.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ContextWorldSet {
    pub schema_id: String,
    pub schema_version: u32,
    /// Canonical strictly sorted, deduplicated world IDs.
    pub world_ids: Vec<u32>,
}

impl ContextWorldSet {
    pub fn empty(schema_id: impl Into<String>, schema_version: u32) -> Self {
        Self {
            schema_id: schema_id.into(),
            schema_version,
            world_ids: Vec::new(),
        }
    }

    pub fn from_world_ids(
        schema_id: impl Into<String>,
        schema_version: u32,
        mut world_ids: Vec<u32>,
    ) -> Self {
        world_ids.sort_unstable();
        world_ids.dedup();
        Self {
            schema_id: schema_id.into(),
            schema_version,
            world_ids,
        }
    }

    pub fn is_empty(&self) -> bool {
        self.world_ids.is_empty()
    }

    pub fn len(&self) -> usize {
        self.world_ids.len()
    }

    pub fn contains(&self, world_id: u32) -> bool {
        self.world_ids.binary_search(&world_id).is_ok()
    }

    pub fn validate_against(&self, schema: &ContextSchema) -> Result<(), String> {
        if self.schema_id != schema.schema_id || self.schema_version != schema.schema_version {
            return Err(format!(
                "CONTEXT_SCHEMA_MISMATCH: expected ({}, v{}), got ({}, v{})",
                schema.schema_id, schema.schema_version, self.schema_id, self.schema_version
            ));
        }
        let max_id = schema.world_count() as u32;
        for w in self.world_ids.windows(2) {
            if w[0] >= w[1] {
                return Err("INVALID_CONTEXT_WORLD_SET: world_ids must be strictly sorted and unique".into());
            }
        }
        if let Some(&last) = self.world_ids.last() {
            if last >= max_id {
                return Err(format!(
                    "INVALID_CONTEXT_WORLD_ID: world_id {last} exceeds universe size {max_id}"
                ));
            }
        }
        Ok(())
    }

    /// Exact bitset representation packed into `ceil(|U|/64)` little-endian `u64` words.
    pub fn to_bitwords(&self, universe_size: usize) -> Vec<u64> {
        let words = universe_size.div_ceil(64).max(1);
        let mut out = vec![0u64; words];
        for &wid in &self.world_ids {
            let idx = (wid as usize) / 64;
            let bit = (wid as usize) % 64;
            if idx < out.len() {
                out[idx] |= 1u64 << bit;
            }
        }
        out
    }

    pub fn from_bitwords(
        schema_id: impl Into<String>,
        schema_version: u32,
        words: &[u64],
        universe_size: usize,
    ) -> Self {
        let mut world_ids = Vec::new();
        for (wi, &word) in words.iter().enumerate() {
            let mut w = word;
            while w != 0 {
                let tz = w.trailing_zeros() as usize;
                let wid = wi * 64 + tz;
                if wid < universe_size {
                    world_ids.push(wid as u32);
                }
                w &= w - 1;
            }
        }
        Self {
            schema_id: schema_id.into(),
            schema_version,
            world_ids,
        }
    }

    pub fn intersect(&self, other: &Self) -> Result<Self, String> {
        if self.schema_id != other.schema_id || self.schema_version != other.schema_version {
            return Err(format!(
                "CONTEXT_SCHEMA_MISMATCH: ({}, v{}) vs ({}, v{})",
                self.schema_id, self.schema_version, other.schema_id, other.schema_version
            ));
        }
        let mut out = Vec::new();
        let (mut i, mut j) = (0usize, 0usize);
        while i < self.world_ids.len() && j < other.world_ids.len() {
            match self.world_ids[i].cmp(&other.world_ids[j]) {
                std::cmp::Ordering::Less => i += 1,
                std::cmp::Ordering::Greater => j += 1,
                std::cmp::Ordering::Equal => {
                    out.push(self.world_ids[i]);
                    i += 1;
                    j += 1;
                }
            }
        }
        Ok(Self {
            schema_id: self.schema_id.clone(),
            schema_version: self.schema_version,
            world_ids: out,
        })
    }

    pub fn union(&self, other: &Self) -> Result<Self, String> {
        if self.schema_id != other.schema_id || self.schema_version != other.schema_version {
            return Err(format!(
                "CONTEXT_SCHEMA_MISMATCH: ({}, v{}) vs ({}, v{})",
                self.schema_id, self.schema_version, other.schema_id, other.schema_version
            ));
        }
        let mut merged = self.world_ids.clone();
        merged.extend_from_slice(&other.world_ids);
        merged.sort_unstable();
        merged.dedup();
        Ok(Self {
            schema_id: self.schema_id.clone(),
            schema_version: self.schema_version,
            world_ids: merged,
        })
    }

    pub fn difference(&self, other: &Self) -> Result<Self, String> {
        if self.schema_id != other.schema_id || self.schema_version != other.schema_version {
            return Err(format!(
                "CONTEXT_SCHEMA_MISMATCH: ({}, v{}) vs ({}, v{})",
                self.schema_id, self.schema_version, other.schema_id, other.schema_version
            ));
        }
        let out = self
            .world_ids
            .iter()
            .copied()
            .filter(|w| !other.contains(*w))
            .collect();
        Ok(Self {
            schema_id: self.schema_id.clone(),
            schema_version: self.schema_version,
            world_ids: out,
        })
    }
}

/// Evidential applicability scope distinguishing `Unknown`, `Empty`, `Explicit`, and opt-in
/// `Universal` (#342). `Unknown` NEVER silently widens to `Universal`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum ContextScope {
    /// Context was omitted or genuinely unknown; never widened to universal.
    Unknown,
    /// Explicitly declared empty applicability within a pinned schema.
    Empty {
        schema_id: String,
        schema_version: u32,
    },
    /// Exact correlated subset of worlds within a pinned schema.
    Explicit(ContextWorldSet),
    /// Explicitly declared universal across all worlds of a named pinned schema (never default).
    Universal {
        schema_id: String,
        schema_version: u32,
    },
}

impl ContextScope {
    /// Resolve into a concrete [`ContextWorldSet`] against `schema`.
    /// Returns `Ok(None)` for `Unknown` (explicitly NOT universal!).
    pub fn resolve_worlds(
        &self,
        schema: &ContextSchema,
    ) -> Result<Option<ContextWorldSet>, String> {
        match self {
            Self::Unknown => Ok(None),
            Self::Empty {
                schema_id,
                schema_version,
            } => {
                if schema_id != &schema.schema_id || *schema_version != schema.schema_version {
                    return Err(format!(
                        "CONTEXT_SCHEMA_MISMATCH: expected ({}, v{}), got ({schema_id}, v{schema_version})",
                        schema.schema_id, schema.schema_version
                    ));
                }
                Ok(Some(ContextWorldSet::empty(
                    schema.schema_id.clone(),
                    schema.schema_version,
                )))
            }
            Self::Explicit(set) => {
                set.validate_against(schema)?;
                Ok(Some(set.clone()))
            }
            Self::Universal {
                schema_id,
                schema_version,
            } => {
                if schema_id != &schema.schema_id || *schema_version != schema.schema_version {
                    return Err(format!(
                        "CONTEXT_SCHEMA_MISMATCH: expected ({}, v{}), got ({schema_id}, v{schema_version})",
                        schema.schema_id, schema.schema_version
                    ));
                }
                Ok(Some(schema.all_worlds_set()))
            }
        }
    }

    pub fn schema_binding(&self) -> Option<(&str, u32)> {
        match self {
            Self::Unknown => None,
            Self::Empty {
                schema_id,
                schema_version,
            }
            | Self::Universal {
                schema_id,
                schema_version,
            } => Some((schema_id.as_str(), *schema_version)),
            Self::Explicit(set) => Some((set.schema_id.as_str(), set.schema_version)),
        }
    }
}

/// Explicit typed assertion polarity for context-local disagreement (#355).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ClaimPolarity {
    #[default]
    Positive,
    Contrary,
}

/// Query-time policy for handling explicit context-local disagreements (#355).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DisagreementProjectionMode {
    /// Return full four-way partition (`positive_only`, `contrary_only`, `joint_conflict`, `neither`).
    #[default]
    Partitioned,
    /// Optional skeptical projection: expose only unopposed `positive_only` contexts as supported,
    /// without globally suppressing positive-only worlds or hiding conflicts.
    SkepticalPositiveOnly,
}

/// Exact four-way partition of finite context universe `U` for a typed `claim_key` (#355).
///
/// Guarantees: `positive_only`, `contrary_only`, `joint_conflict`, and `neither` are pairwise
/// disjoint and their union equals `U`. `neither` is absence of visible support, NOT falsity.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ScopedDisagreementPartition {
    pub claim_key: String,
    pub schema_id: String,
    pub schema_version: u32,
    pub positive_worlds: ContextWorldSet,
    pub contrary_worlds: ContextWorldSet,
    pub positive_only: ContextWorldSet,
    pub contrary_only: ContextWorldSet,
    pub joint_conflict: ContextWorldSet,
    pub neither: ContextWorldSet,
    pub skeptical_supported: ContextWorldSet,
    pub disjoint_nonempty_polarities: bool,
    pub neither_is_not_falsity: bool,
    pub proves_truth: bool,
}

/// Partition finite universe `schema` into exact `positive_only`, `contrary_only`, `joint_conflict`,
/// and `neither` sets for `claim_key` (#355).
pub fn evaluate_scoped_disagreement(
    schema: &ContextSchema,
    claim_key: impl Into<String>,
    positive_worlds: &ContextWorldSet,
    contrary_worlds: &ContextWorldSet,
) -> Result<ScopedDisagreementPartition, String> {
    positive_worlds.validate_against(schema)?;
    contrary_worlds.validate_against(schema)?;
    let all = schema.all_worlds_set();
    let joint_conflict = positive_worlds.intersect(contrary_worlds)?;
    let positive_only = positive_worlds.difference(contrary_worlds)?;
    let contrary_only = contrary_worlds.difference(positive_worlds)?;
    let either = positive_worlds.union(contrary_worlds)?;
    let neither = all.difference(&either)?;
    let disjoint_nonempty_polarities =
        !positive_worlds.is_empty() && !contrary_worlds.is_empty() && joint_conflict.is_empty();
    Ok(ScopedDisagreementPartition {
        claim_key: claim_key.into(),
        schema_id: schema.schema_id.clone(),
        schema_version: schema.schema_version,
        positive_worlds: positive_worlds.clone(),
        contrary_worlds: contrary_worlds.clone(),
        skeptical_supported: positive_only.clone(),
        positive_only,
        contrary_only,
        joint_conflict,
        neither,
        disjoint_nonempty_polarities,
        neither_is_not_falsity: true,
        proves_truth: false,
    })
}
