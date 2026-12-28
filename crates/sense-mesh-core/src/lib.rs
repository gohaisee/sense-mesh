//! `sense-mesh-core`: Coherent 1.58-bit bounded swarm memory for 1..10,000+ AI agents on 1 CPU.
//!
//! Built directly on top of `sense-core` v1.1.0 with zero additional external dependencies,
//! `#![deny(unsafe_code)]`, and zero `.unwrap()` / `.expect()` / `panic!()` in library code.
//!
//! Architecture pillars:
//! - [`scope`]: Fail-closed mathematical privacy rings (`Private` / `Group` / `Public`).
//! - [`gossip`]: Exact 40-byte 1.58-bit ternary `GossipEnvelope` wire codec and deterministic PRNG.
//! - [`coherence`]: CPU-inspired MESI invalidation (`DirectoryPush` and `GossipRetraction`).
//! - [`trust`]: Per-agent online 1.58-bit STE trust classifier for Byzantine immunity.
//! - [`mesh`]: `SenseMesh` orchestrator with bounded L1 caches, lazy payload fetch, and 2-hop recall.

#![deny(unsafe_code)]

pub mod coherence;
mod core_bridge;
pub mod gossip;
pub mod mesh;
pub mod scope;
pub mod snapshot;
pub mod trust;

pub use coherence::{CoherenceMode, DirectoryLine, FactDirectory, MesiState, TombstoneTable};
pub use core_bridge::{fnv1a_32, fnv1a_64};
pub use gossip::{
    BIT_KEY_BYTES, DeterministicRng, ENVELOPE_BYTES, EnvelopeError, FactKey, GossipEnvelope,
    KEY_DIM, encode_bit_key, hash_text_64, prepare_query_64, sanitize_key_vec, score_bit_key,
    score_bit_key_pair,
};
pub use mesh::{
    GcReport, MeshConfig, MeshError, MeshQueryHit, MeshQueryResult, MeshStats, RetractResult,
    SenseMesh, StaleReadNotice, StaleReason, TickReport, WriteResult,
};
pub use scope::{AgentId, AgentIdentity, GroupId, Scope, ScopeAudit, ScopePolicy};
pub use snapshot::{SNAPSHOT_MAGIC, SNAPSHOT_VERSION, SnapshotError};
pub use trust::{
    PeerTrustRecord, TRUST_HIDDEN_DIM, TRUST_IN_DIM, TRUST_KEY_DIM, TRUST_META_DIM, TrustConfig,
    TrustController, TrustVerdict, extract_trust_features,
};
