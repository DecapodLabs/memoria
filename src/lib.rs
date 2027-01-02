//! Memoria CLI and governance-integrated application crate.
//!
//! Pure offline storage, retrieval, lineage, dependency review, and bitemporal
//! recall live in the standalone `memoria-core` library crate (`crates/memoria-core`),
//! which has zero dependency on Decapod and never invokes the `decapod` executable.
#![forbid(unsafe_code)]

pub use memoria_core::{
    admission, archive, assertions, bitemporal, cited_retrieval, codec, composition, config_routing,
    conversation_recall, corrections, decapod_state, derived_views, edges,
    engine, epistemic, exchange, follow, git_object_store, git_transport, glacier_cli,
    graph_analysis, ibc, intake_profiles, librarian, lifecycle, lifecycle_delivery,
    lifecycle_preview, lineage, local_assist,
    local_conversations, prism, provenance, reading_list, retrieval, review, scale_store, schema,
    scoped_edits, selective_publish, share_intake, shared_domain, shared_origins, storage_backend,
    unified_recall,
    views, Confidence, Datagram, DatagramPlane,
    DerivationKind, Durability, Error, Field, Importance, KnowledgeKind, MaintenanceState,
    Metadata, NodeKind, Predicate, Priority, RecordId, References, RelationDepth, RelationWeight,
    Sensitivity, SourceKind, SourceValue, TemporalKind, Value, PRESENCE_MASK, VERSION,
};

#[cfg(feature = "cloud-dactyl")]
pub use memoria_core::{dactyl_transport, data_handler};

pub mod config;
pub mod decapod_kernel;
pub mod ingest;
pub mod mascot;
pub mod mcp;
pub mod ops;
pub mod pr_publish;
pub mod relevance;
pub mod store;
pub mod sync;
pub mod upgrade;
