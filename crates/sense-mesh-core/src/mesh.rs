//! `SenseMesh`: coherent 1.58-bit bounded swarm memory orchestrator for 1..10,000+ agents.
//!
//! Combines:
//! - `sense-core` v1.1.0 primitives (`SenseCoreEngine`, `Codec::Ternary158Bit`, `QueryRepr`,
//!   `simd::ternary_counts_u8`, `MicroGraph`, `check_zero_llm_supersede`, `fnv1a_64`),
//! - MESI cache coherence (`DirectoryPush` and decentralized `GossipRetraction`),
//! - Fail-closed mathematical privacy rings (`Private` / `Group` / `Public`),
//! - Per-agent online 1.58-bit STE trust immunity against Byzantine/hallucinating agents.

use core::fmt;
use std::collections::{BTreeMap, HashMap, HashSet};
use std::sync::Arc;

use crate::coherence::{CoherenceMode, FactDirectory, MesiState, TombstoneTable};
use crate::core_bridge::{
    Codec, LexicalIndex, MicroGraph, SenseConfig, SenseCoreEngine, SourceType, SupersedeRelation,
    check_zero_llm_supersede, simd,
};
use crate::gossip::{
    BIT_KEY_BYTES, DeterministicRng, ENVELOPE_BYTES, FactKey, GossipEnvelope, KEY_DIM,
    encode_bit_key, hash_text_64, prepare_query_64, sanitize_key_vec, score_bit_key,
    score_bit_key_pair,
};
use crate::scope::{AgentId, AgentIdentity, GroupId, Scope, ScopeAudit, ScopePolicy};
use crate::trust::{TrustConfig, TrustController};

/// Configuration for [`SenseMesh`].
#[derive(Debug, Clone)]
pub struct MeshConfig {
    pub coherence_mode: CoherenceMode,
    /// Enable MESI invalidation (set `false` only to emulate legacy naive gossip baselines).
    pub enable_mesi: bool,
    /// Enable per-agent online 1.58-bit STE trust immunity (set `false` for `SenseMeshNoTrust` ablation).
    pub enable_trust: bool,
    pub trust: TrustConfig,
    /// Enable 2-hop associative recall via `sense_core::MicroGraph` (filtered through `ScopePolicy`).
    pub enable_2hop: bool,
    /// Allocate a full local `SenseCoreEngine` eagerly per agent.
    ///
    /// When `false` (recommended for 5,000..10,000+ agents), `SenseCoreEngine` is allocated lazily
    /// only when an agent writes `Scope::Private` facts, keeping Peak RSS well under 200 MB at 10K scale.
    pub eager_local_engine: bool,
    /// Per-agent `SenseCoreEngine` byte budget (used for private L1 memory).
    pub local_engine_budget_bytes: usize,
    /// Maximum number of 40-byte `BitPointer` slots resident in each agent's L1 gossip cache.
    pub agent_l1_capacity: usize,
    /// Bounded tombstone table capacity per agent.
    pub tombstone_capacity: usize,
    /// Number of peer neighbors sampled per agent per gossip tick.
    pub gossip_fanout: usize,
    /// Maximum live envelopes pushed per selected neighbor per tick.
    pub gossip_batch_size: usize,
    /// Fanout for epidemic MESI retraction waves in `GossipRetraction` mode.
    pub retraction_fanout: usize,
    /// Minimum 1.58-bit cosine score required to return a candidate on `query_agent`.
    pub query_sim_thresh: f32,
    /// Minimum number of independent trusted peers required to quarantine an origin via
    /// peer immune retractions (slander protection, default `2`).
    pub immune_quorum_k: u8,
    /// Number of superseded/retracted epochs retained by GC (`0` = constant RAM plateau).
    pub keep_history_epochs: u64,
    /// Trigger automatic incremental GC after this many dead epochs accumulate (`0` = manual only).
    pub auto_gc_dead_threshold: usize,
    /// Deterministic PRNG seed for topology and gossip sampling.
    pub seed: u64,
}

impl Default for MeshConfig {
    fn default() -> Self {
        Self {
            coherence_mode: CoherenceMode::DirectoryPush,
            enable_mesi: true,
            enable_trust: true,
            trust: TrustConfig::default(),
            enable_2hop: true,
            eager_local_engine: false,
            local_engine_budget_bytes: 4096,
            agent_l1_capacity: 48,
            tombstone_capacity: 256,
            gossip_fanout: 4,
            gossip_batch_size: 4,
            retraction_fanout: 6,
            query_sim_thresh: 0.30,
            immune_quorum_k: 2,
            keep_history_epochs: 0,
            auto_gc_dead_threshold: 256,
            seed: 0x5E45_E001_2026_0100,
        }
    }
}

/// Errors returned by [`SenseMesh`] mutation APIs.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MeshError {
    UnknownAgent(AgentId),
    NotOwner {
        fact_key: FactKey,
        requester: AgentId,
    },
    FactNotFound(FactKey),
    InvalidGroupId(u16),
    LeaseActive {
        fact_key: FactKey,
        expires_at_tick: u64,
    },
    NoLease(FactKey),
}

impl fmt::Display for MeshError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::UnknownAgent(id) => write!(f, "unknown agent {id}"),
            Self::NotOwner {
                fact_key,
                requester,
            } => write!(f, "agent {requester} does not own {fact_key}"),
            Self::FactNotFound(k) => write!(f, "fact {k} not found"),
            Self::InvalidGroupId(g) => write!(f, "invalid reserved group id {g}"),
            Self::LeaseActive {
                fact_key,
                expires_at_tick,
            } => write!(f, "lease for {fact_key} active until tick {expires_at_tick}"),
            Self::NoLease(k) => write!(f, "fact {k} has no expirable lease"),
        }
    }
}

impl std::error::Error for MeshError {}

/// Outcome of writing or superseding a fact in [`SenseMesh`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WriteResult {
    pub fact_key: FactKey,
    pub epoch: u64,
    pub scope: Scope,
    pub invalidated_agents: usize,
    pub auto_superseded: Vec<String>,
}

/// Outcome of retracting a fact in [`SenseMesh`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RetractResult {
    pub fact_key: FactKey,
    pub tombstone_epoch: u64,
    pub invalidated_agents: usize,
}

/// A single recall result returned by [`SenseMesh::query_agent`].
#[derive(Debug, Clone)]
pub struct MeshQueryHit {
    pub fact_key: FactKey,
    pub epoch: u64,
    pub origin: AgentId,
    pub scope: Scope,
    pub mesi_state: MesiState,
    pub score: f32,
    pub payload: Arc<str>,
    pub via_2hop: bool,
}

/// Reason a previously read fact is now stale for a reader.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum StaleReason {
    Superseded {
        old_epoch: u64,
        current_epoch: u64,
        new_payload: Option<Arc<str>>,
    },
    Retracted {
        old_epoch: u64,
    },
    ScopeRevoked {
        old_epoch: u64,
    },
    FileChanged {
        file_path: Arc<str>,
        old_hash: u64,
        new_hash: u64,
    },
}

/// Notification returned by [`SenseMesh::changed_since_read`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StaleReadNotice {
    pub fact_key: FactKey,
    pub origin: AgentId,
    pub reason: StaleReason,
}

/// Query result bundling ranked hits together with trust-filter diagnostics.
#[derive(Debug, Clone)]
pub struct MeshQueryResult {
    pub hits: Vec<MeshQueryHit>,
    pub filtered_by_trust: usize,
}

/// Outcome of running [`SenseMesh::gc_stale_epochs`].
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct GcReport {
    pub payloads_removed: usize,
    pub graph_docs_removed: usize,
    pub directory_lines_pruned: usize,
    pub total_gc_runs: u64,
}

/// Telemetry counters for a single gossip tick.
#[derive(Debug, Clone, Copy, Default)]
pub struct TickReport {
    pub tick: u64,
    pub envelopes_sent: u64,
    pub envelopes_accepted: u64,
    pub retractions_propagated: u64,
    pub trust_evictions: u64,
    pub scope_blocks: u64,
    pub stale_drops: u64,
    pub slander_drops: u64,
    pub slander_backfires: u64,
    pub quorum_pending: u64,
}

/// Aggregate health and resource snapshot for [`SenseMesh`].
#[derive(Debug, Clone)]
pub struct MeshStats {
    pub agent_count: usize,
    pub tick: u64,
    pub directory_lines: usize,
    pub shared_payloads: usize,
    pub graph_docs: usize,
    pub total_live_slots: usize,
    pub total_envelopes_sent: u64,
    pub total_envelopes_accepted: u64,
    pub total_mesi_invalidations: u64,
    pub total_stale_drops: u64,
    pub total_trust_evictions: u64,
    pub total_ste_updates: u64,
    pub total_slander_drops: u64,
    pub total_slander_backfires: u64,
    pub total_gc_runs: u64,
    pub quarantined_peer_links: usize,
    pub scope_audit: ScopeAudit,
    pub envelope_bytes: usize,
    pub approx_ram_bytes: usize,
    pub simd_backend: &'static str,
}

#[derive(Debug, Clone, Copy)]
pub(crate) struct AgentSlot {
    pub(crate) env: GossipEnvelope,
    pub(crate) relay: AgentId,
    pub(crate) corroborations: u8,
    pub(crate) last_tick: u32,
    pub(crate) locally_verified: bool,
}

#[derive(Debug, Clone, Copy)]
struct AccusationEntry {
    accused: AgentId,
    last_fact_key: u64,
    last_epoch: u64,
    reporters: [AgentId; 4],
    reporter_count: u8,
    proven_count: u8,
    weighted_votes: f32,
}

#[derive(Debug, Clone)]
pub(crate) struct PrivateEntry {
    pub(crate) fact_key: FactKey,
    pub(crate) epoch: u64,
    pub(crate) bit_key: [u8; BIT_KEY_BYTES],
    pub(crate) payload: Arc<str>,
    pub(crate) key_name: Option<Arc<str>>,
}

#[derive(Debug, Clone)]
pub(crate) struct StoredFact {
    pub(crate) payload: Arc<str>,
    pub(crate) origin: AgentId,
    pub(crate) scope: Scope,
    pub(crate) bit_key: [u8; BIT_KEY_BYTES],
}

/// Content-addressed shared payload store for non-Private facts, keyed by `(fact_key, epoch, origin)`
/// so a rogue claim can never overwrite an honest author's payload.
#[derive(Debug, Clone, Default)]
struct PayloadStore {
    records: HashMap<(u64, u64, AgentId), StoredFact>,
}

impl PayloadStore {
    fn insert(&mut self, key: FactKey, epoch: u64, fact: StoredFact) {
        if fact.scope == Scope::Private {
            // Hard invariant: Private facts never enter shared storage.
            return;
        }
        self.records.insert((key.0, epoch, fact.origin), fact);
    }

    fn fetch(
        &self,
        reader: &AgentIdentity,
        key: FactKey,
        epoch: u64,
        origin: AgentId,
        audit: &mut ScopeAudit,
    ) -> Option<Arc<str>> {
        let rec = self.records.get(&(key.0, epoch, origin))?;
        if !ScopePolicy::can_read(reader, rec.origin, rec.scope) {
            audit.blocked_payload_fetches = audit.blocked_payload_fetches.saturating_add(1);
            return None;
        }
        Some(Arc::clone(&rec.payload))
    }

    fn approx_bytes(&self) -> usize {
        self.records
            .values()
            .map(|r| 40 + core::mem::size_of::<StoredFact>() + r.payload.len())
            .sum()
    }
}

/// Shared 2-hop associative entity graph backed by `sense_core::MicroGraph`.
#[derive(Debug, Clone, Default)]
struct SharedMicroGraph {
    graph: MicroGraph,
    next_doc_id: u32,
    key_to_doc: HashMap<(u64, u64, AgentId), u32>,
    doc_to_meta: HashMap<u32, (FactKey, u64, AgentId, Scope)>,
    scratch: Vec<(u32, f32)>,
}

impl SharedMicroGraph {
    fn new() -> Self {
        Self {
            graph: MicroGraph::new(),
            next_doc_id: 1,
            key_to_doc: HashMap::new(),
            doc_to_meta: HashMap::new(),
            scratch: Vec::with_capacity(16),
        }
    }

    fn upsert(&mut self, key: FactKey, epoch: u64, origin: AgentId, scope: Scope, text: &str) {
        if scope == Scope::Private || text.is_empty() {
            return;
        }
        let doc_id = if let Some(&existing) = self.key_to_doc.get(&(key.0, epoch, origin)) {
            existing
        } else {
            let id = self.next_doc_id;
            self.next_doc_id = self.next_doc_id.wrapping_add(1).max(1);
            self.key_to_doc.insert((key.0, epoch, origin), id);
            self.doc_to_meta.insert(id, (key, epoch, origin, scope));
            id
        };
        self.graph.upsert(doc_id, text);
    }

    fn remove(&mut self, key: FactKey, epoch: u64, origin: AgentId) -> bool {
        if let Some(doc_id) = self.key_to_doc.remove(&(key.0, epoch, origin)) {
            self.doc_to_meta.remove(&doc_id);
            self.graph.remove(doc_id);
            return true;
        }
        false
    }

    fn doc_count(&self) -> usize {
        self.key_to_doc.len()
    }

    fn shrink_if_sparse(&mut self) {
        if self.key_to_doc.capacity() > self.key_to_doc.len().saturating_mul(4).saturating_add(256)
        {
            self.key_to_doc.shrink_to_fit();
            self.doc_to_meta.shrink_to_fit();
        }
    }

    fn doc_id_of(&self, key: FactKey, epoch: u64, origin: AgentId) -> Option<u32> {
        self.key_to_doc.get(&(key.0, epoch, origin)).copied()
    }

    fn expand(
        &mut self,
        anchors: &[(u32, f32)],
        top_out: usize,
    ) -> Vec<(FactKey, u64, AgentId, Scope, f32)> {
        self.scratch.clear();
        self.graph.expand_2hop(anchors, 0.15, top_out, &mut self.scratch);
        let mut out = Vec::with_capacity(self.scratch.len());
        for &(doc_id, score) in &self.scratch {
            if let Some(&(fk, ep, orig, scope)) = self.doc_to_meta.get(&doc_id) {
                out.push((fk, ep, orig, scope, score));
            }
        }
        out
    }

    fn approx_bytes(&self) -> usize {
        self.graph.approx_bytes() + self.key_to_doc.len() * 28 + self.doc_to_meta.len() * 32
    }
}

/// Shared multilingual RU+EN BM25 lexical index backed by `sense_core::lexical::LexicalIndex`.
#[derive(Debug, Clone, Default)]
struct SharedLexicalIndex {
    index: LexicalIndex,
    next_doc_id: u32,
    key_to_doc: HashMap<(u64, u64, AgentId), u32>,
    doc_to_meta: HashMap<u32, (FactKey, u64, AgentId, Scope)>,
    scratch: Vec<(u32, f32, f32)>,
}

impl SharedLexicalIndex {
    fn new() -> Self {
        Self {
            index: LexicalIndex::new(),
            next_doc_id: 1,
            key_to_doc: HashMap::new(),
            doc_to_meta: HashMap::new(),
            scratch: Vec::with_capacity(32),
        }
    }

    fn upsert(&mut self, key: FactKey, epoch: u64, origin: AgentId, scope: Scope, text: &str) {
        if scope == Scope::Private || text.is_empty() {
            return;
        }
        let doc_id = if let Some(&existing) = self.key_to_doc.get(&(key.0, epoch, origin)) {
            existing
        } else {
            let id = self.next_doc_id;
            self.next_doc_id = self.next_doc_id.wrapping_add(1).max(1);
            self.key_to_doc.insert((key.0, epoch, origin), id);
            self.doc_to_meta.insert(id, (key, epoch, origin, scope));
            id
        };
        self.index.upsert(doc_id, text);
    }

    fn remove(&mut self, key: FactKey, epoch: u64, origin: AgentId) -> bool {
        if let Some(doc_id) = self.key_to_doc.remove(&(key.0, epoch, origin)) {
            self.doc_to_meta.remove(&doc_id);
            self.index.remove(doc_id);
            return true;
        }
        false
    }

    fn search(&mut self, query_text: &str, top_k: usize) -> Vec<(FactKey, u64, AgentId, Scope, f32)> {
        self.scratch.clear();
        self.index.search_bm25(query_text, top_k, &mut self.scratch);
        let mut out = Vec::with_capacity(self.scratch.len());
        for &(doc_id, bm25_score, _) in &self.scratch {
            if let Some(&(fk, ep, orig, scope)) = self.doc_to_meta.get(&doc_id) {
                out.push((fk, ep, orig, scope, bm25_score));
            }
        }
        out
    }

    fn shrink_if_sparse(&mut self) {
        if self.key_to_doc.capacity() > self.key_to_doc.len().saturating_mul(4).saturating_add(256)
        {
            self.key_to_doc.shrink_to_fit();
            self.doc_to_meta.shrink_to_fit();
        }
    }

    fn approx_bytes(&self) -> usize {
        self.index.approx_bytes() + self.key_to_doc.len() * 28 + self.doc_to_meta.len() * 32
    }
}

/// Per-agent memory state: bounded L1 40B BitPointer cache, tombstones, online STE trust,
/// bounded peer list, bounded accusation quorum ring, and private `SenseCoreEngine`.
#[derive(Debug, Clone)]
pub(crate) struct AgentNode {
    pub(crate) identity: AgentIdentity,
    pub(crate) slots: Vec<AgentSlot>,
    pub(crate) private_entries: Vec<PrivateEntry>,
    pub(crate) owned_keys: Vec<FactKey>,
    pub(crate) read_receipts: HashMap<FactKey, (u64, Option<u64>)>,
    pub(crate) tombstones: TombstoneTable,
    pub(crate) local_refuted: TombstoneTable,
    pub(crate) retraction_outbox: Vec<GossipEnvelope>,
    pub(crate) neighbors: Vec<AgentId>,
    pub(crate) trust: TrustController,
    pub(crate) local_engine: Option<Box<SenseCoreEngine>>,
    pub(crate) gossip_cursor: usize,
    pub(crate) next_private_epoch: u64,
    pending_accusations: Vec<AccusationEntry>,
    authored_envelopes_accepted: u64,
    authored_envelopes_trust_evicted: u64,
}

impl AgentNode {
    fn new(identity: AgentIdentity, cfg: &MeshConfig) -> Self {
        let mut trust_cfg = cfg.trust;
        trust_cfg.enabled = cfg.enable_trust;
        let local_engine = if cfg.eager_local_engine {
            Some(Box::new(make_local_sense_engine(cfg.local_engine_budget_bytes)))
        } else {
            None
        };
        Self {
            identity,
            slots: Vec::new(),
            private_entries: Vec::new(),
            owned_keys: Vec::new(),
            read_receipts: HashMap::new(),
            tombstones: TombstoneTable::new(cfg.tombstone_capacity),
            local_refuted: TombstoneTable::new(cfg.tombstone_capacity),
            retraction_outbox: Vec::new(),
            neighbors: Vec::new(),
            trust: TrustController::new(trust_cfg),
            local_engine,
            gossip_cursor: 0,
            next_private_epoch: 1,
            pending_accusations: Vec::new(),
            authored_envelopes_accepted: 0,
            authored_envelopes_trust_evicted: 0,
        }
    }

    fn record_owned_key(&mut self, key: FactKey) {
        if !self.owned_keys.contains(&key) {
            self.owned_keys.push(key);
        }
    }

    fn remove_owned_key(&mut self, key: FactKey) {
        if let Some(pos) = self.owned_keys.iter().position(|&k| k == key) {
            self.owned_keys.swap_remove(pos);
        }
    }

    fn record_read_receipt(&mut self, key: FactKey, epoch: u64) {
        if let Some((cur_ep, acked_hash)) = self.read_receipts.get_mut(&key) {
            if epoch > *cur_ep {
                *cur_ep = epoch;
                *acked_hash = None;
            }
        } else {
            self.read_receipts.insert(key, (epoch, None));
        }
    }

    /// Record a unique trusted reporter's accusation against `accused`.
    /// Tracks both total distinct reporters and proven (`ok > 0 && bad == 0`) reporters.
    fn record_accusation(
        &mut self,
        fact_key: u64,
        epoch: u64,
        accused: AgentId,
        reporter: AgentId,
        reporter_trust: f32,
        reporter_proven: bool,
    ) -> (u8, u8, f32) {
        if let Some(entry) = self
            .pending_accusations
            .iter_mut()
            .find(|e| e.accused == accused)
        {
            entry.last_fact_key = fact_key;
            entry.last_epoch = epoch;
            let n = (entry.reporter_count as usize).min(entry.reporters.len());
            if entry.reporters[..n].contains(&reporter) {
                return (entry.reporter_count, entry.proven_count, entry.weighted_votes);
            }
            if n < entry.reporters.len() {
                entry.reporters[n] = reporter;
            }
            entry.reporter_count = entry.reporter_count.saturating_add(1);
            if reporter_proven {
                entry.proven_count = entry.proven_count.saturating_add(1);
            }
            entry.weighted_votes += reporter_trust;
            return (entry.reporter_count, entry.proven_count, entry.weighted_votes);
        }
        if self.pending_accusations.len() >= 64 {
            self.pending_accusations.remove(0);
        }
        let mut reporters = [AgentId(0); 4];
        reporters[0] = reporter;
        let proven_count = u8::from(reporter_proven);
        self.pending_accusations.push(AccusationEntry {
            accused,
            last_fact_key: fact_key,
            last_epoch: epoch,
            reporters,
            reporter_count: 1,
            proven_count,
            weighted_votes: reporter_trust,
        });
        (1, proven_count, reporter_trust)
    }

    /// Remove and return all reporters who falsely accused `origin` of fabricating a valid fact.
    fn drain_false_accusers(&mut self, accused_origin: AgentId) -> Vec<AgentId> {
        let mut accusers = Vec::new();
        let mut i = 0usize;
        while i < self.pending_accusations.len() {
            if self.pending_accusations[i].accused == accused_origin {
                let entry = self.pending_accusations.swap_remove(i);
                let n = (entry.reporter_count as usize).min(entry.reporters.len());
                accusers.extend_from_slice(&entry.reporters[..n]);
            } else {
                i += 1;
            }
        }
        accusers
    }

    fn ensure_local_engine(&mut self, budget_bytes: usize) -> &mut SenseCoreEngine {
        self.local_engine
            .get_or_insert_with(|| Box::new(make_local_sense_engine(budget_bytes)))
    }

    fn insert_slot(&mut self, slot: AgentSlot, capacity: usize) {
        if let Some(existing) = self
            .slots
            .iter_mut()
            .find(|s| s.env.fact_key == slot.env.fact_key)
        {
            if slot.env.epoch > existing.env.epoch {
                *existing = slot;
            } else if slot.env.epoch == existing.env.epoch && slot.relay != existing.relay {
                existing.corroborations = existing.corroborations.saturating_add(1);
                existing.env.mark_corroborated();
                existing.last_tick = slot.last_tick;
            }
            return;
        }
        if self.slots.len() >= capacity.max(1) {
            // Evict uncorroborated oldest shared slots before corroborated or owned slots.
            let mut victim_idx = 0usize;
            let mut victim_key = (true, true, u32::MAX);
            for (idx, s) in self.slots.iter().enumerate() {
                let is_owned = s.env.origin() == self.identity.id;
                let is_corrob = s.corroborations >= 2;
                let key = (is_owned, is_corrob, s.last_tick);
                if key < victim_key {
                    victim_key = key;
                    victim_idx = idx;
                }
            }
            self.slots.swap_remove(victim_idx);
        }
        self.slots.push(slot);
    }

    /// Apply a MESI invalidation to this agent's L1 cache and tombstone table.
    /// Returns `Some(evicted_slot)` if a live slot was invalidated.
    fn apply_invalidation_at(
        &mut self,
        key: FactKey,
        tomb_epoch: u64,
        tick: u64,
        burst_cap: usize,
    ) -> Option<AgentSlot> {
        self.tombstones.record_at(key, tomb_epoch, tick, burst_cap);
        if let Some(pos) = self
            .slots
            .iter()
            .position(|s| s.env.fact_key == key.0 && s.env.epoch <= tomb_epoch)
        {
            let mut evicted = self.slots.swap_remove(pos);
            evicted.env.set_mesi_state(MesiState::Invalid);
            if let Some(ref mut eng) = self.local_engine {
                let fid = format!("{:016x}", key.0);
                let _ = eng.delete(&fid);
            }
            return Some(evicted);
        }
        None
    }

    fn queue_retraction(&mut self, env: GossipEnvelope, max_outbox: usize) {
        if let Some(existing) = self
            .retraction_outbox
            .iter_mut()
            .find(|e| e.fact_key == env.fact_key)
        {
            if env.epoch > existing.epoch {
                *existing = env;
            }
            return;
        }
        let cap = max_outbox.max(64);
        if self.retraction_outbox.len() >= cap {
            self.retraction_outbox.remove(0);
        }
        self.retraction_outbox.push(env);
    }

    fn approx_bytes(&self) -> usize {
        let slots_b = self.slots.capacity() * core::mem::size_of::<AgentSlot>();
        let priv_b: usize = self
            .private_entries
            .iter()
            .map(|p| core::mem::size_of::<PrivateEntry>() + p.payload.len())
            .sum();
        let owned_b = self.owned_keys.capacity() * core::mem::size_of::<FactKey>();
        let receipts_b = self.read_receipts.capacity() * 24;
        let outbox_b = self.retraction_outbox.capacity() * ENVELOPE_BYTES;
        let nb_b = self.neighbors.capacity() * core::mem::size_of::<AgentId>();
        let eng_b = self
            .local_engine
            .as_ref()
            .map_or(0, |e| e.used_bytes() + 4096);
        core::mem::size_of::<Self>()
            + slots_b
            + priv_b
            + owned_b
            + receipts_b
            + self.tombstones.approx_bytes()
            + self.local_refuted.approx_bytes()
            + outbox_b
            + nb_b
            + self.trust.approx_bytes()
            + eng_b
    }
}

fn make_local_sense_engine(budget_bytes: usize) -> SenseCoreEngine {
    let cfg = SenseConfig {
        budget_bytes: budget_bytes.max(512),
        d_k: KEY_DIM,
        codec: Codec::Ternary158Bit,
        sim_thresh: 0.25,
        lock_thresh: 0.25,
        ..SenseConfig::default()
    };
    SenseCoreEngine::new(cfg, None)
}

/// Coherent 1.58-bit swarm memory fabric for 1..10,000+ agents on a single CPU.
#[derive(Debug, Clone)]
pub struct SenseMesh {
    pub(crate) cfg: MeshConfig,
    pub(crate) agents: Vec<AgentNode>,
    pub(crate) directory: FactDirectory,
    payloads: PayloadStore,
    graph: SharedMicroGraph,
    lexical: SharedLexicalIndex,
    pub(crate) rng: DeterministicRng,
    pub(crate) tick: u64,
    pub(crate) subset_cursor: usize,
    pub(crate) total_envelopes_sent: u64,
    pub(crate) total_envelopes_accepted: u64,
    pub(crate) total_stale_drops: u64,
    pub(crate) total_slander_drops: u64,
    pub(crate) total_slander_backfires: u64,
    pub(crate) total_gc_runs: u64,
    dead_epochs_since_gc: usize,
    pub(crate) scope_audit: ScopeAudit,
}

impl SenseMesh {
    pub fn new(cfg: MeshConfig) -> Self {
        let rng = DeterministicRng::new(cfg.seed);
        Self {
            cfg,
            agents: Vec::new(),
            directory: FactDirectory::new(),
            payloads: PayloadStore::default(),
            graph: SharedMicroGraph::new(),
            lexical: SharedLexicalIndex::new(),
            rng,
            tick: 0,
            subset_cursor: 0,
            total_envelopes_sent: 0,
            total_envelopes_accepted: 0,
            total_stale_drops: 0,
            total_slander_drops: 0,
            total_slander_backfires: 0,
            total_gc_runs: 0,
            dead_epochs_since_gc: 0,
            scope_audit: ScopeAudit::default(),
        }
    }

    #[inline]
    fn retraction_outbox_cap(&self) -> usize {
        self.cfg
            .tombstone_capacity
            .max(self.cfg.agent_l1_capacity)
            .max(64)
    }

    #[inline]
    fn tombstone_burst_cap(&self) -> usize {
        self.cfg
            .tombstone_capacity
            .saturating_mul(4)
            .max(self.cfg.agent_l1_capacity.saturating_mul(2))
            .max(1024)
    }

    #[inline]
    pub fn config(&self) -> &MeshConfig {
        &self.cfg
    }

    #[inline]
    pub fn agent_count(&self) -> usize {
        self.agents.len()
    }

    #[inline]
    pub fn current_tick(&self) -> u64 {
        self.tick
    }

    /// Register a new agent belonging to `primary_group` and return its [`AgentId`].
    pub fn add_agent(&mut self, primary_group: GroupId) -> Result<AgentId, MeshError> {
        if primary_group.0 > GroupId::MAX_VALID {
            return Err(MeshError::InvalidGroupId(primary_group.0));
        }
        let id = AgentId(self.agents.len() as u32);
        let identity = AgentIdentity::new(id, primary_group);
        self.agents.push(AgentNode::new(identity, &self.cfg));
        Ok(id)
    }

    /// Register a new agent with both primary and secondary group memberships.
    pub fn add_agent_with_groups(
        &mut self,
        primary_group: GroupId,
        extra_groups: &[GroupId],
    ) -> Result<AgentId, MeshError> {
        if primary_group.0 > GroupId::MAX_VALID {
            return Err(MeshError::InvalidGroupId(primary_group.0));
        }
        let id = AgentId(self.agents.len() as u32);
        let identity = AgentIdentity::new(id, primary_group).with_extra_groups(extra_groups);
        self.agents.push(AgentNode::new(identity, &self.cfg));
        Ok(id)
    }

    /// Add `agent` to an additional group membership.
    pub fn join_group(&mut self, agent: AgentId, group: GroupId) -> Result<(), MeshError> {
        if group.0 > GroupId::MAX_VALID {
            return Err(MeshError::InvalidGroupId(group.0));
        }
        let ai = agent.0 as usize;
        if ai >= self.agents.len() {
            return Err(MeshError::UnknownAgent(agent));
        }
        self.agents[ai].identity.add_group(group);
        Ok(())
    }

    /// Add an undirected peer link between agents `a` and `b`.
    pub fn connect_peers(&mut self, a: AgentId, b: AgentId) -> Result<(), MeshError> {
        let ai = a.0 as usize;
        let bi = b.0 as usize;
        if ai >= self.agents.len() {
            return Err(MeshError::UnknownAgent(a));
        }
        if bi >= self.agents.len() {
            return Err(MeshError::UnknownAgent(b));
        }
        if ai == bi {
            return Ok(());
        }
        if !self.agents[ai].neighbors.contains(&b) {
            self.agents[ai].neighbors.push(b);
        }
        if !self.agents[bi].neighbors.contains(&a) {
            self.agents[bi].neighbors.push(a);
        }
        Ok(())
    }

    /// Build a deterministic `O(N * degree)` small-world topology combining intra-group rings
    /// with random intra-group and cross-group shortcut bridges.
    pub fn build_small_world_topology(&mut self, intra_degree: usize, cross_degree: usize) {
        let n = self.agents.len();
        if n < 2 {
            return;
        }
        let mut by_group: BTreeMap<GroupId, Vec<AgentId>> = BTreeMap::new();
        for a in &self.agents {
            by_group
                .entry(a.identity.primary_group)
                .or_default()
                .push(a.identity.id);
        }

        // 1. Deterministic intra-group ring + random intra-group chords
        for members in by_group.values() {
            let m = members.len();
            if m < 2 {
                continue;
            }
            for (idx, &aid) in members.iter().enumerate() {
                let next = members[(idx + 1) % m];
                let _ = self.connect_peers(aid, next);
                if m > 3 {
                    let skip = members[(idx + 2) % m];
                    let _ = self.connect_peers(aid, skip);
                }
                let extra = intra_degree.saturating_sub(2);
                for _ in 0..extra {
                    let pick = members[self.rng.next_usize(m)];
                    let _ = self.connect_peers(aid, pick);
                }
            }
        }

        // 2. Small-world cross-group shortcut bridges
        if cross_degree > 0 {
            for i in 0..n {
                let aid = AgentId(i as u32);
                for _ in 0..cross_degree {
                    let j = self.rng.next_usize(n);
                    if j != i {
                        let _ = self.connect_peers(aid, AgentId(j as u32));
                    }
                }
            }
        }
    }

    /// Author a new fact (or update an owned fact) under the specified privacy [`Scope`].
    pub fn write(
        &mut self,
        author: AgentId,
        fact_key: FactKey,
        scope: Scope,
        key_vec: &[f32],
        payload: impl Into<Arc<str>>,
    ) -> Result<WriteResult, MeshError> {
        self.write_with_lease(author, fact_key, scope, key_vec, payload, None)
    }

    /// Author or update a fact with an optional lease duration in ticks (`lease_ticks`).
    ///
    /// When `lease_ticks` is `Some(dt)`, ownership expires at `current_tick + dt`, allowing
    /// another agent to take over via [`SenseMesh::claim_expired`].
    pub fn write_with_lease(
        &mut self,
        author: AgentId,
        fact_key: FactKey,
        scope: Scope,
        key_vec: &[f32],
        payload: impl Into<Arc<str>>,
        lease_ticks: Option<u64>,
    ) -> Result<WriteResult, MeshError> {
        self.write_named_with_lease(author, fact_key, None, scope, key_vec, payload, lease_ticks)
    }

    /// Write a scoped fact with optional human-readable `key_name` indexed for BM25 lexical lookup
    /// (without modifying the returned `payload` text) and optional lease duration in ticks.
    #[allow(clippy::too_many_arguments)]
    pub fn write_named_with_lease(
        &mut self,
        author: AgentId,
        fact_key: FactKey,
        key_name: Option<&str>,
        scope: Scope,
        key_vec: &[f32],
        payload: impl Into<Arc<str>>,
        lease_ticks: Option<u64>,
    ) -> Result<WriteResult, MeshError> {
        let ai = author.0 as usize;
        if ai >= self.agents.len() {
            return Err(MeshError::UnknownAgent(author));
        }
        if let Scope::Group(g) = scope
            && (g.0 > GroupId::MAX_VALID || !self.agents[ai].identity.is_member(g))
        {
            return Err(MeshError::InvalidGroupId(g.0));
        }

        let payload_arc: Arc<str> = payload.into();
        let key_name_arc: Option<Arc<str>> = key_name
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(Arc::from);
        let clean_vec = sanitize_key_vec(key_vec);
        let bit_key = encode_bit_key(&clean_vec);

        // Private scope: confined strictly to the author's local SenseCoreEngine and private list.
        if scope == Scope::Private {
            let step = self.tick.max(1);
            let budget = self.cfg.local_engine_budget_bytes;
            let max_priv = self.cfg.agent_l1_capacity.max(1);
            let node = &mut self.agents[ai];
            let epoch = node.next_private_epoch;
            node.next_private_epoch = node.next_private_epoch.saturating_add(1);

            let fid = format!("priv:{:016x}:{epoch}", fact_key.0);
            let eng = node.ensure_local_engine(budget);
            let (_, _, auto_sup, _) = eng.write_bitemporal(
                fid,
                step,
                SourceType::Irreversible,
                f32::INFINITY,
                &clean_vec,
                &[0.0f32; 76],
                payload_arc.to_string(),
                format!("agent:{}", author.0),
                true,
                None,
            );

            if let Some(entry) = node
                .private_entries
                .iter_mut()
                .find(|p| p.fact_key == fact_key)
            {
                let old_epoch = entry.epoch;
                entry.epoch = epoch;
                entry.bit_key = bit_key;
                entry.payload = payload_arc;
                if key_name_arc.is_some() {
                    entry.key_name = key_name_arc;
                }
                if let Some(ref mut eng) = node.local_engine {
                    let old_fid = format!("priv:{:016x}:{old_epoch}", fact_key.0);
                    let _ = eng.delete(&old_fid);
                }
            } else {
                while node.private_entries.len() >= max_priv {
                    let evicted = node.private_entries.remove(0);
                    if let Some(ref mut eng) = node.local_engine {
                        let old_fid =
                            format!("priv:{:016x}:{}", evicted.fact_key.0, evicted.epoch);
                        let _ = eng.delete(&old_fid);
                    }
                }
                node.private_entries.push(PrivateEntry {
                    fact_key,
                    epoch,
                    bit_key,
                    payload: payload_arc,
                    key_name: key_name_arc,
                });
            }
            return Ok(WriteResult {
                fact_key,
                epoch,
                scope: Scope::Private,
                invalidated_agents: 0,
                auto_superseded: auto_sup,
            });
        }

        // Shared (Group / Public) write registered in the MESI directory with monotonic global_epoch.
        let prev_info = self
            .directory
            .get(fact_key)
            .map(|l| (l.current_epoch, l.scope, l.owner, l.retracted));
        let lease_until = lease_ticks.map(|dt| self.tick.saturating_add(dt));
        let Some((epoch, stale_sharers)) =
            self.directory
                .register_write_with_lease(fact_key, author, scope, lease_until)
        else {
            return Err(MeshError::NotOwner {
                fact_key,
                requester: author,
            });
        };
        let effective_key_name: Option<Arc<str>> = if let Some(line) = self.directory.get_mut(fact_key) {
            if let Some(kn) = key_name_arc {
                line.key_name = Some(kn);
            }
            line.key_name.clone()
        } else {
            key_name_arc
        };
        let is_supersede = prev_info.is_some_and(|(_, _, _, retracted)| !retracted);
        let outbox_cap = self.retraction_outbox_cap();
        let burst_cap = self.tombstone_burst_cap();
        let now_tick = self.tick;

        if let Some((old_ep, _, old_owner, _)) = prev_info {
            let _ = self.graph.remove(fact_key, old_ep, old_owner);
            let _ = self.lexical.remove(fact_key, old_ep, old_owner);
            self.dead_epochs_since_gc = self.dead_epochs_since_gc.saturating_add(1);
        }

        self.payloads.insert(
            fact_key,
            epoch,
            StoredFact {
                payload: Arc::clone(&payload_arc),
                origin: author,
                scope,
                bit_key,
            },
        );
        if self.cfg.enable_2hop {
            self.graph
                .upsert(fact_key, epoch, author, scope, &payload_arc);
        }
        if let Some(ref kn) = effective_key_name {
            let indexed = format!("{kn} {payload_arc}");
            self.lexical
                .upsert(fact_key, epoch, author, scope, &indexed);
        } else {
            self.lexical
                .upsert(fact_key, epoch, author, scope, &payload_arc);
        }
        self.agents[ai].record_owned_key(fact_key);

        let shared_env = GossipEnvelope::new_fact(
            fact_key,
            epoch,
            bit_key,
            author,
            scope,
            MesiState::Shared,
            is_supersede,
        );
        let tick_u32 = self.tick as u32;

        // MESI invalidation on supersede: propagate retraction under the PREVIOUS scope so
        // scope narrowing (e.g. Public -> Group) invalidates stale copies held outside the group.
        // In DirectoryPush, immediately push the fresh epoch to authorized sharers (zero gap).
        let mut invalidated_agents = 0usize;
        if is_supersede
            && self.cfg.enable_mesi
            && let Some((old_ep, prev_scope, _, _)) = prev_info
        {
            match self.cfg.coherence_mode {
                CoherenceMode::DirectoryPush => {
                    for sharer in stale_sharers {
                        let si = sharer.0 as usize;
                        if si < self.agents.len() {
                            let evicted = self.agents[si]
                                .apply_invalidation_at(fact_key, old_ep, now_tick, burst_cap)
                                .is_some();
                            if evicted || self.agents[si].read_receipts.contains_key(&fact_key) {
                                invalidated_agents += 1;
                            }
                            if ScopePolicy::can_read(&self.agents[si].identity, author, scope) {
                                self.agents[si].insert_slot(
                                    AgentSlot {
                                        env: shared_env,
                                        relay: author,
                                        corroborations: 1,
                                        last_tick: tick_u32,
                                        locally_verified: false,
                                    },
                                    self.cfg.agent_l1_capacity,
                                );
                                self.directory.record_sharer(fact_key, epoch, sharer);
                            }
                        }
                    }
                    // Also push one retraction envelope for any peer that received in-flight gossip.
                    let retr = GossipEnvelope::new_retraction(fact_key, old_ep, author, prev_scope);
                    self.agents[ai].queue_retraction(retr, outbox_cap);
                }
                CoherenceMode::GossipRetraction => {
                    let retr = GossipEnvelope::new_retraction(fact_key, old_ep, author, prev_scope);
                    self.agents[ai]
                        .tombstones
                        .record_at(fact_key, old_ep, now_tick, burst_cap);
                    self.agents[ai].queue_retraction(retr, outbox_cap);
                }
            }
        }

        let env = GossipEnvelope::new_fact(
            fact_key,
            epoch,
            bit_key,
            author,
            scope,
            if is_supersede {
                MesiState::Modified
            } else {
                MesiState::Exclusive
            },
            is_supersede,
        );
        self.agents[ai].insert_slot(
            AgentSlot {
                env,
                relay: author,
                corroborations: 1,
                last_tick: tick_u32,
                locally_verified: true,
            },
            self.cfg.agent_l1_capacity,
        );

        let mut auto_superseded = Vec::new();
        if self.cfg.eager_local_engine {
            let budget = self.cfg.local_engine_budget_bytes;
            let step = self.tick.max(1);
            let eng = self.agents[ai].ensure_local_engine(budget);
            let fid = format!("{:016x}", fact_key.0);
            let (_, _, sup, _) = eng.write_bitemporal(
                fid,
                step,
                SourceType::Irreversible,
                f32::INFINITY,
                &clean_vec,
                &[0.0f32; 76],
                payload_arc.to_string(),
                format!("agent:{}", author.0),
                true,
                None,
            );
            auto_superseded = sup;
        }

        self.maybe_auto_gc();
        Ok(WriteResult {
            fact_key,
            epoch,
            scope,
            invalidated_agents,
            auto_superseded,
        })
    }

    /// Supersede an owned fact with a newer epoch, invalidating stale copies across the mesh.
    pub fn supersede(
        &mut self,
        author: AgentId,
        fact_key: FactKey,
        new_key_vec: &[f32],
        new_payload: impl Into<Arc<str>>,
    ) -> Result<WriteResult, MeshError> {
        let Some(line) = self.directory.get(fact_key) else {
            return Err(MeshError::FactNotFound(fact_key));
        };
        if line.owner != author {
            return Err(MeshError::NotOwner {
                fact_key,
                requester: author,
            });
        }
        let scope = line.scope;
        self.write(author, fact_key, scope, new_key_vec, new_payload)
    }

    /// Retract an owned fact and propagate MESI invalidation across the swarm.
    pub fn retract(
        &mut self,
        author: AgentId,
        fact_key: FactKey,
    ) -> Result<RetractResult, MeshError> {
        let ai = author.0 as usize;
        if ai >= self.agents.len() {
            return Err(MeshError::UnknownAgent(author));
        }
        let prev_info = self
            .directory
            .get(fact_key)
            .map(|l| (l.current_epoch, l.owner));
        let Some((tomb_epoch, scope, affected)) = self.directory.retract(fact_key, author) else {
            if prev_info.is_some() {
                return Err(MeshError::NotOwner {
                    fact_key,
                    requester: author,
                });
            }
            // Support retracting the author's own Scope::Private fact cleanly.
            if let Some(pos) = self.agents[ai]
                .private_entries
                .iter()
                .position(|p| p.fact_key == fact_key)
            {
                let removed = self.agents[ai].private_entries.swap_remove(pos);
                if let Some(ref mut eng) = self.agents[ai].local_engine {
                    let fid = format!("priv:{:016x}:{}", removed.fact_key.0, removed.epoch);
                    let _ = eng.delete(&fid);
                }
                return Ok(RetractResult {
                    fact_key,
                    tombstone_epoch: removed.epoch,
                    invalidated_agents: 1,
                });
            }
            return Err(MeshError::FactNotFound(fact_key));
        };

        self.agents[ai].remove_owned_key(fact_key);
        if let Some((old_ep, old_owner)) = prev_info {
            let _ = self.graph.remove(fact_key, old_ep, old_owner);
            let _ = self.lexical.remove(fact_key, old_ep, old_owner);
            self.dead_epochs_since_gc = self.dead_epochs_since_gc.saturating_add(1);
        }

        let retr_env = GossipEnvelope::new_retraction(fact_key, tomb_epoch, author, scope);
        let outbox_cap = self.retraction_outbox_cap();
        let burst_cap = self.tombstone_burst_cap();
        let now_tick = self.tick;
        let mut invalidated_agents = 0usize;

        if self.cfg.enable_mesi {
            match self.cfg.coherence_mode {
                CoherenceMode::DirectoryPush => {
                    for agent_id in affected {
                        let idx = agent_id.0 as usize;
                        if idx < self.agents.len() {
                            let evicted = self.agents[idx]
                                .apply_invalidation_at(fact_key, tomb_epoch, now_tick, burst_cap)
                                .is_some();
                            if evicted || self.agents[idx].read_receipts.contains_key(&fact_key) {
                                invalidated_agents += 1;
                            }
                        }
                    }
                    // Guarantee author itself is invalidated and queues one backup retraction.
                    self.agents[ai].apply_invalidation_at(fact_key, tomb_epoch, now_tick, burst_cap);
                    self.agents[ai].queue_retraction(retr_env, outbox_cap);
                }
                CoherenceMode::GossipRetraction => {
                    if self.agents[ai]
                        .apply_invalidation_at(fact_key, tomb_epoch, now_tick, burst_cap)
                        .is_some()
                    {
                        invalidated_agents += 1;
                    }
                    self.agents[ai].queue_retraction(retr_env, outbox_cap);
                }
            }
        } else {
            // Legacy naive gossip mode (MESI disabled): only the author drops its local copy.
            if let Some(pos) = self.agents[ai]
                .slots
                .iter()
                .position(|s| s.env.fact_key == fact_key.0)
            {
                self.agents[ai].slots.swap_remove(pos);
                invalidated_agents = 1;
            }
        }

        self.maybe_auto_gc();
        Ok(RetractResult {
            fact_key,
            tombstone_epoch: tomb_epoch,
            invalidated_agents,
        })
    }

    /// Transfer ownership of an existing fact line from `current_owner` to `new_owner`.
    pub fn transfer_owner(
        &mut self,
        fact_key: FactKey,
        current_owner: AgentId,
        new_owner: AgentId,
    ) -> Result<(), MeshError> {
        let ci = current_owner.0 as usize;
        let ni = new_owner.0 as usize;
        if ci >= self.agents.len() {
            return Err(MeshError::UnknownAgent(current_owner));
        }
        if ni >= self.agents.len() {
            return Err(MeshError::UnknownAgent(new_owner));
        }
        let line_info = self
            .directory
            .get(fact_key)
            .map(|l| (l.current_epoch, l.scope, l.retracted));
        match self
            .directory
            .transfer_owner(fact_key, current_owner, new_owner)
        {
            Ok(()) => {
                self.agents[ci].remove_owned_key(fact_key);
                if let Some((ep, scope, retracted)) = line_info
                    && !retracted
                {
                    self.agents[ni].record_owned_key(fact_key);
                    if let Some(old_fact) =
                        self.payloads.records.get(&(fact_key.0, ep, current_owner)).cloned()
                    {
                        let mut transferred = old_fact;
                        transferred.origin = new_owner;
                        let payload_arc = Arc::clone(&transferred.payload);
                        self.payloads.records.insert((fact_key.0, ep, new_owner), transferred);
                        let _ = self.graph.remove(fact_key, ep, current_owner);
                        let _ = self.lexical.remove(fact_key, ep, current_owner);
                        if self.cfg.enable_2hop {
                            self.graph.upsert(fact_key, ep, new_owner, scope, &payload_arc);
                        }
                        self.lexical.upsert(fact_key, ep, new_owner, scope, &payload_arc);
                    }
                }
                Ok(())
            }
            Err(false) => Err(MeshError::FactNotFound(fact_key)),
            Err(true) => Err(MeshError::NotOwner {
                fact_key,
                requester: current_owner,
            }),
        }
    }

    /// Claim ownership of a fact whose lease has expired (`current_tick >= lease_until_tick`).
    pub fn claim_expired(
        &mut self,
        fact_key: FactKey,
        new_owner: AgentId,
    ) -> Result<(), MeshError> {
        let ni = new_owner.0 as usize;
        if ni >= self.agents.len() {
            return Err(MeshError::UnknownAgent(new_owner));
        }
        let line_scope = self.directory.get(fact_key).map(|l| (l.scope, l.retracted));
        match self.directory.claim_expired(fact_key, new_owner, self.tick) {
            Ok((old_owner, ep)) => {
                let oi = old_owner.0 as usize;
                if oi < self.agents.len() {
                    self.agents[oi].remove_owned_key(fact_key);
                }
                if let Some((scope, retracted)) = line_scope
                    && !retracted
                {
                    self.agents[ni].record_owned_key(fact_key);
                    if let Some(old_fact) =
                        self.payloads.records.get(&(fact_key.0, ep, old_owner)).cloned()
                    {
                        let mut transferred = old_fact;
                        transferred.origin = new_owner;
                        let payload_arc = Arc::clone(&transferred.payload);
                        self.payloads.records.insert((fact_key.0, ep, new_owner), transferred);
                        let _ = self.graph.remove(fact_key, ep, old_owner);
                        let _ = self.lexical.remove(fact_key, ep, old_owner);
                        if self.cfg.enable_2hop {
                            self.graph.upsert(fact_key, ep, new_owner, scope, &payload_arc);
                        }
                        self.lexical.upsert(fact_key, ep, new_owner, scope, &payload_arc);
                    }
                }
                Ok(())
            }
            Err(None) => Err(MeshError::FactNotFound(fact_key)),
            Err(Some(u64::MAX)) => Err(MeshError::NoLease(fact_key)),
            Err(Some(expires_at_tick)) => Err(MeshError::LeaseActive {
                fact_key,
                expires_at_tick,
            }),
        }
    }

    /// Bind an owned fact to a workspace file path and content hash (for example FNV-1a 64-bit).
    pub fn bind_file(
        &mut self,
        author: AgentId,
        fact_key: FactKey,
        file_path: impl Into<Arc<str>>,
        file_hash: u64,
    ) -> Result<(), MeshError> {
        let Some(line) = self.directory.get_mut(fact_key) else {
            return Err(MeshError::FactNotFound(fact_key));
        };
        if line.owner != author {
            return Err(MeshError::NotOwner {
                fact_key,
                requester: author,
            });
        }
        line.file_path = Some(file_path.into());
        line.file_hash = Some(file_hash);
        line.file_dirty_new_hash = None;
        Ok(())
    }

    /// Notify the mesh that `file_path` now has content hash `new_hash`.
    /// Marks every bound active fact whose recorded hash differs so readers see `FileChanged`.
    pub fn mark_file_changed(&mut self, file_path: &str, new_hash: u64) -> usize {
        let mut marked = 0usize;
        for (_, line) in self.directory.iter_mut() {
            if line.retracted {
                continue;
            }
            if line.file_path.as_deref() == Some(file_path) && line.file_hash != Some(new_hash) {
                line.file_dirty_new_hash = Some(new_hash);
                marked += 1;
            }
        }
        marked
    }

    /// Re-hash every distinct file path bound to active facts using `hash_fn` and mark changed ones.
    pub fn check_file_bindings<F>(&mut self, mut hash_fn: F) -> usize
    where
        F: FnMut(&str) -> Option<u64>,
    {
        let mut paths: Vec<Arc<str>> = Vec::new();
        for (_, line) in self.directory.iter() {
            if !line.retracted
                && let Some(ref p) = line.file_path
                && !paths.iter().any(|existing| existing.as_ref() == p.as_ref())
            {
                paths.push(Arc::clone(p));
            }
        }
        let mut marked = 0usize;
        for p in paths {
            if let Some(new_hash) = hash_fn(p.as_ref()) {
                marked += self.mark_file_changed(p.as_ref(), new_hash);
            }
        }
        marked
    }

    /// List active facts currently bound to `file_path` as `(fact_key, epoch, owner, dirty_new_hash)`.
    pub fn facts_bound_to_file(&self, file_path: &str) -> Vec<(FactKey, u64, AgentId, Option<u64>)> {
        let mut out = Vec::new();
        for (fk, line) in self.directory.iter() {
            if !line.retracted && line.file_path.as_deref() == Some(file_path) {
                out.push((fk, line.current_epoch, line.owner, line.file_dirty_new_hash));
            }
        }
        out.sort_unstable_by_key(|x| x.0);
        out
    }

    /// Return every fact previously read by `reader` that has since been superseded, retracted,
    /// scope-revoked, or had its bound file modified on disk.
    ///
    /// When `ack == true`, advances/clears acknowledged receipts so repeated calls only report
    /// newly occurring changes.
    pub fn changed_since_read(
        &mut self,
        reader: AgentId,
        ack: bool,
    ) -> Result<Vec<StaleReadNotice>, MeshError> {
        let ai = reader.0 as usize;
        if ai >= self.agents.len() {
            return Err(MeshError::UnknownAgent(reader));
        }
        let reader_identity = self.agents[ai].identity.clone();
        let receipts: Vec<(FactKey, u64, Option<u64>)> = self.agents[ai]
            .read_receipts
            .iter()
            .map(|(&fk, &(ep, acked_h))| (fk, ep, acked_h))
            .collect();

        let mut notices = Vec::new();
        let mut to_remove: Vec<FactKey> = Vec::new();
        let mut to_update: Vec<(FactKey, u64, Option<u64>)> = Vec::new();

        for (fk, read_ep, acked_file_hash) in receipts {
            // Skip private entries owned by reader (unless deleted).
            if let Some(priv_entry) = self.agents[ai]
                .private_entries
                .iter()
                .find(|p| p.fact_key == fk)
            {
                if priv_entry.epoch > read_ep {
                    notices.push(StaleReadNotice {
                        fact_key: fk,
                        origin: reader,
                        reason: StaleReason::Superseded {
                            old_epoch: read_ep,
                            current_epoch: priv_entry.epoch,
                            new_payload: Some(Arc::clone(&priv_entry.payload)),
                        },
                    });
                    if ack {
                        to_update.push((fk, priv_entry.epoch, None));
                    }
                }
                continue;
            }

            let Some(line) = self.directory.get(fk) else {
                notices.push(StaleReadNotice {
                    fact_key: fk,
                    origin: reader,
                    reason: StaleReason::Retracted { old_epoch: read_ep },
                });
                if ack {
                    to_remove.push(fk);
                }
                continue;
            };

            if line.retracted {
                notices.push(StaleReadNotice {
                    fact_key: fk,
                    origin: line.owner,
                    reason: StaleReason::Retracted { old_epoch: read_ep },
                });
                if ack {
                    to_remove.push(fk);
                }
                continue;
            }

            if !ScopePolicy::can_read(&reader_identity, line.owner, line.scope) {
                notices.push(StaleReadNotice {
                    fact_key: fk,
                    origin: line.owner,
                    reason: StaleReason::ScopeRevoked { old_epoch: read_ep },
                });
                if ack {
                    to_remove.push(fk);
                }
                continue;
            }

            if line.current_epoch > read_ep {
                let new_payload = self
                    .payloads
                    .records
                    .get(&(fk.0, line.current_epoch, line.owner))
                    .map(|r| Arc::clone(&r.payload));
                notices.push(StaleReadNotice {
                    fact_key: fk,
                    origin: line.owner,
                    reason: StaleReason::Superseded {
                        old_epoch: read_ep,
                        current_epoch: line.current_epoch,
                        new_payload,
                    },
                });
                if ack {
                    to_update.push((fk, line.current_epoch, line.file_dirty_new_hash));
                }
                continue;
            }

            if let (Some(fp), Some(old_h), Some(new_h)) =
                (&line.file_path, line.file_hash, line.file_dirty_new_hash)
                && acked_file_hash != Some(new_h)
            {
                notices.push(StaleReadNotice {
                    fact_key: fk,
                    origin: line.owner,
                    reason: StaleReason::FileChanged {
                        file_path: Arc::clone(fp),
                        old_hash: old_h,
                        new_hash: new_h,
                    },
                });
                if ack {
                    to_update.push((fk, read_ep, Some(new_h)));
                }
            }
        }

        if ack {
            for fk in to_remove {
                self.agents[ai].read_receipts.remove(&fk);
            }
            for (fk, ep, h) in to_update {
                self.agents[ai].read_receipts.insert(fk, (ep, h));
            }
        }

        notices.sort_by_key(|n| n.fact_key);
        Ok(notices)
    }

    /// Inject an unverified or spoofed claim from a Byzantine/hallucinating agent directly into
    /// its local gossip cache (bypassing directory ownership checks, modeling a rogue node).
    pub fn inject_byzantine_claim(
        &mut self,
        attacker: AgentId,
        fact_key: FactKey,
        scope: Scope,
        fake_key_vec: &[f32],
        fake_payload: impl Into<Arc<str>>,
        epoch: u64,
    ) -> Result<(), MeshError> {
        let ai = attacker.0 as usize;
        if ai >= self.agents.len() {
            return Err(MeshError::UnknownAgent(attacker));
        }
        if scope == Scope::Private {
            return Ok(());
        }
        let clean = sanitize_key_vec(fake_key_vec);
        let bit_key = encode_bit_key(&clean);
        let payload_arc: Arc<str> = fake_payload.into();
        self.payloads.insert(
            fact_key,
            epoch,
            StoredFact {
                payload: payload_arc,
                origin: attacker,
                scope,
                bit_key,
            },
        );
        let env = GossipEnvelope::new_fact(
            fact_key,
            epoch,
            bit_key,
            attacker,
            scope,
            MesiState::Shared,
            false,
        );
        let tick_u32 = self.tick as u32;
        self.agents[ai].insert_slot(
            AgentSlot {
                env,
                relay: attacker,
                corroborations: 0,
                last_tick: tick_u32,
                locally_verified: false,
            },
            self.cfg.agent_l1_capacity,
        );
        self.dead_epochs_since_gc = self.dead_epochs_since_gc.saturating_add(1);
        self.maybe_auto_gc();
        Ok(())
    }

    /// Inject a forged peer-immune retraction (slander / false-accusation attack) from a
    /// Byzantine attacker accusing an honest `accused_origin` of fabricating `(fact_key, epoch)`.
    pub fn inject_slander_retraction(
        &mut self,
        attacker: AgentId,
        target_fact_key: FactKey,
        target_epoch: u64,
        accused_origin: AgentId,
        scope: Scope,
        target_key_vec: &[f32],
    ) -> Result<(), MeshError> {
        let ai = attacker.0 as usize;
        if ai >= self.agents.len() {
            return Err(MeshError::UnknownAgent(attacker));
        }
        if scope == Scope::Private {
            return Ok(());
        }
        let bit_key = encode_bit_key(target_key_vec);
        let forged = GossipEnvelope::new_peer_immune_retraction(
            target_fact_key,
            target_epoch,
            accused_origin,
            scope,
            bit_key,
        );
        let outbox_cap = self.retraction_outbox_cap();
        self.agents[ai].queue_retraction(forged, outbox_cap);
        Ok(())
    }

    /// Deterministically garbage-collect superseded, retracted, and unreferenced epochs from
    /// `PayloadStore`, `SharedMicroGraph`, `SharedLexicalIndex`, spillover `TombstoneTable`s,
    /// and excess retracted lines from `FactDirectory`.
    ///
    /// Pass `keep_history_epochs == 0` for constant-RAM operation or `> 0` to preserve
    /// historical epochs for point-in-time auditing.
    pub fn gc_stale_epochs(&mut self, keep_history_epochs: u64) -> GcReport {
        // 1. Collect every (fact_key, epoch, origin) referenced by live agent slots or live directory lines.
        let mut live_refs: HashSet<(u64, u64, AgentId)> = HashSet::new();
        let mut live_slot_keys: HashSet<u64> = HashSet::new();
        for a in &self.agents {
            for s in &a.slots {
                if s.env.mesi_state().is_valid() {
                    live_refs.insert((s.env.fact_key, s.env.epoch, s.env.origin()));
                    live_slot_keys.insert(s.env.fact_key);
                }
            }
        }
        for (fk, line) in self.directory.iter() {
            if !line.retracted {
                live_refs.insert((fk.0, line.current_epoch, line.owner));
            }
        }

        // 2. Sweep stale/unreferenced epochs from PayloadStore, SharedMicroGraph, and SharedLexicalIndex.
        let mut to_remove: Vec<(u64, u64, AgentId)> = Vec::new();
        for &(fk_u64, ep, origin) in self.payloads.records.keys() {
            if live_refs.contains(&(fk_u64, ep, origin)) {
                continue;
            }
            let is_dead = match self.directory.get(FactKey(fk_u64)) {
                Some(line) => {
                    if line.owner != origin {
                        // Rogue payload for an authoritative key not held by any live slot.
                        keep_history_epochs == 0
                    } else if line.retracted {
                        ep.saturating_add(keep_history_epochs) <= line.current_epoch
                    } else {
                        ep < line.current_epoch
                            && ep.saturating_add(keep_history_epochs) < line.current_epoch
                    }
                }
                None => {
                    // Unregistered/Byzantine claim no longer held by any agent.
                    keep_history_epochs == 0
                }
            };
            if is_dead {
                to_remove.push((fk_u64, ep, origin));
            }
        }

        let mut graph_docs_removed = 0usize;
        for &(fk_u64, ep, origin) in &to_remove {
            self.payloads.records.remove(&(fk_u64, ep, origin));
            if self.graph.remove(FactKey(fk_u64), ep, origin) {
                graph_docs_removed += 1;
            }
            let _ = self.lexical.remove(FactKey(fk_u64), ep, origin);
        }
        if self.payloads.records.capacity()
            > self.payloads.records.len().saturating_mul(4).saturating_add(256)
        {
            self.payloads.records.shrink_to_fit();
        }
        self.graph.shrink_if_sparse();
        self.lexical.shrink_if_sparse();

        // 3. Compact spillover tombstones back down to soft cap once no live agent holds the key.
        for a in &mut self.agents {
            a.tombstones
                .compact_to_soft_limit(|fk| live_slot_keys.contains(&fk.0));
        }

        // 4. Compact excess retracted directory lines when keep_history_epochs == 0.
        let directory_lines_pruned = if keep_history_epochs == 0 {
            let mut active_keys: HashSet<u64> = HashSet::new();
            for &(fk_u64, _, _) in self.payloads.records.keys() {
                active_keys.insert(fk_u64);
            }
            for &(fk_u64, _, _) in &live_refs {
                active_keys.insert(fk_u64);
            }
            self.directory
                .prune_retracted(256, |fk| active_keys.contains(&fk.0))
        } else {
            0
        };

        self.dead_epochs_since_gc = 0;
        self.total_gc_runs = self.total_gc_runs.saturating_add(1);
        GcReport {
            payloads_removed: to_remove.len(),
            graph_docs_removed,
            directory_lines_pruned,
            total_gc_runs: self.total_gc_runs,
        }
    }

    fn maybe_auto_gc(&mut self) {
        let thresh = self.cfg.auto_gc_dead_threshold;
        if thresh > 0 && self.dead_epochs_since_gc >= thresh {
            let keep = self.cfg.keep_history_epochs;
            let _ = self.gc_stale_epochs(keep);
        }
    }

    /// Strictly causal post-acceptance verification feedback for an agent (for example after
    /// running a tool/test/sensor check against a cached fact).
    ///
    /// When `is_valid == false`, the agent removes the bad slot, records a local tombstone,
    /// and updates its local 1.58-bit STE trust controller against the origin/relay peer.
    pub fn report_verification(
        &mut self,
        agent: AgentId,
        fact_key: FactKey,
        epoch: u64,
        is_valid: bool,
    ) -> Result<bool, MeshError> {
        let ai = agent.0 as usize;
        if ai >= self.agents.len() {
            return Err(MeshError::UnknownAgent(agent));
        }
        let tick_u32 = self.tick as u32;
        let found_pos = self.agents[ai]
            .slots
            .iter()
            .position(|s| s.env.fact_key == fact_key.0 && s.env.epoch == epoch);

        let Some(pos) = found_pos else {
            return Ok(false);
        };
        let slot = self.agents[ai].slots[pos];
        let origin = slot.env.origin();
        let relay = if slot.relay == agent {
            None
        } else {
            Some(slot.relay)
        };
        let scope = slot.env.scope().unwrap_or(Scope::Public);

        if origin != agent {
            self.agents[ai].trust.record_causal_feedback(
                origin,
                relay,
                &slot.env.bit_key,
                slot.env.hop_count,
                scope,
                is_valid,
                if is_valid { 0.8 } else { 1.6 },
                tick_u32,
            );
        }

        if is_valid {
            self.agents[ai].slots[pos].locally_verified = true;
            if origin != agent {
                self.agents[ai].trust.heal_verified_origin(origin, tick_u32);
            }
            // Retroactive slander backfire: penalize any peer that falsely accused this honest origin!
            let false_accusers = self.agents[ai].drain_false_accusers(origin);
            for accuser in false_accusers {
                if accuser != agent {
                    self.agents[ai]
                        .trust
                        .record_slander_penalty(accuser, tick_u32);
                    self.total_slander_backfires = self.total_slander_backfires.saturating_add(1);
                }
            }
        } else {
            self.agents[ai].slots.swap_remove(pos);
            self.agents[ai].local_refuted.record(fact_key, epoch);
            self.dead_epochs_since_gc = self.dead_epochs_since_gc.saturating_add(1);
            // NOTE: Never insert peer-refuted facts into the MESI `TombstoneTable` (which is
            // reserved strictly for authoritative `OwnerRetraction`s), so anti-entropy snoop
            // can never convert a peer complaint into a forged OwnerRetraction.
            if self.cfg.enable_mesi && self.cfg.enable_trust {
                let retr = GossipEnvelope::new_peer_immune_retraction(
                    fact_key,
                    epoch,
                    origin,
                    scope,
                    slot.env.bit_key,
                );
                let outbox_cap = self.retraction_outbox_cap();
                self.agents[ai].queue_retraction(retr, outbox_cap);
            }
        }
        Ok(true)
    }

    /// Run one full O(N * fanout) gossip + MESI retraction + anti-entropy tick across all agents.
    pub fn tick_gossip(&mut self) -> TickReport {
        let n = self.agents.len();
        self.tick_gossip_subset(n)
    }

    /// Run a bounded-latency gossip tick over at most `max_agents` agents (round-robin slice).
    pub fn tick_gossip_subset(&mut self, max_agents: usize) -> TickReport {
        self.tick = self.tick.saturating_add(1);
        let n = self.agents.len();
        if n == 0 || max_agents == 0 {
            return TickReport {
                tick: self.tick,
                ..TickReport::default()
            };
        }

        let count = max_agents.min(n);
        let mut report = TickReport {
            tick: self.tick,
            ..TickReport::default()
        };
        let fanout = self.cfg.gossip_fanout.max(1);
        let batch_size = self.cfg.gossip_batch_size.max(1);
        let retr_fanout = self.cfg.retraction_fanout.max(1);

        // Stack-reused buffers to keep per-tick heap allocations near zero.
        let mut send_buf: Vec<GossipEnvelope> = Vec::with_capacity(batch_size);
        let mut retr_buf: Vec<GossipEnvelope> = Vec::with_capacity(8);
        let mut peers_buf: Vec<AgentId> = Vec::with_capacity(retr_fanout.max(fanout));

        for _ in 0..count {
            let ai = self.subset_cursor % n;
            self.subset_cursor = (self.subset_cursor + 1) % n;

            let n_neighbors = self.agents[ai].neighbors.len();
            if n_neighbors == 0 {
                continue;
            }
            let sender_id = self.agents[ai].identity.id;

            // Phase 1: High-priority MESI retraction propagation (epidemic invalidation).
            retr_buf.clear();
            if self.cfg.enable_mesi && !self.agents[ai].retraction_outbox.is_empty() {
                let take_n = self.agents[ai].retraction_outbox.len().min(16);
                for _ in 0..take_n {
                    if let Some(env) = self.agents[ai].retraction_outbox.pop() {
                        retr_buf.push(env);
                    }
                }
                if !retr_buf.is_empty() {
                    peers_buf.clear();
                    let pcount = retr_fanout.min(n_neighbors);
                    for _ in 0..pcount {
                        let pick = self.agents[ai].neighbors[self.rng.next_usize(n_neighbors)];
                        peers_buf.push(pick);
                    }
                    for &peer_id in &peers_buf {
                        for &retr_env in &retr_buf {
                            self.deliver_envelope(sender_id, peer_id, retr_env, &mut report);
                        }
                    }
                }
            }

            // Phase 2: Bounded 40-byte BitPointer gossip exchange.
            let n_slots = self.agents[ai].slots.len();
            if n_slots == 0 {
                continue;
            }
            send_buf.clear();
            let take_s = batch_size.min(n_slots);
            let mut cursor = self.agents[ai].gossip_cursor % n_slots;
            for _ in 0..take_s {
                let env = self.agents[ai].slots[cursor].env;
                if env.mesi_state().is_valid() {
                    send_buf.push(env);
                }
                cursor = (cursor + 1) % n_slots;
            }
            self.agents[ai].gossip_cursor = cursor;
            if send_buf.is_empty() {
                continue;
            }

            peers_buf.clear();
            let pcount = fanout.min(n_neighbors);
            for _ in 0..pcount {
                let pick = self.agents[ai].neighbors[self.rng.next_usize(n_neighbors)];
                peers_buf.push(pick);
            }
            for &peer_id in &peers_buf {
                for &env in &send_buf {
                    let wire_env = env.forwarded();
                    self.deliver_envelope(sender_id, peer_id, wire_env, &mut report);
                }
            }
        }

        self.total_envelopes_sent = self
            .total_envelopes_sent
            .saturating_add(report.envelopes_sent);
        self.total_envelopes_accepted = self
            .total_envelopes_accepted
            .saturating_add(report.envelopes_accepted);
        self.total_stale_drops = self.total_stale_drops.saturating_add(report.stale_drops);
        self.total_slander_drops = self.total_slander_drops.saturating_add(report.slander_drops);
        self.total_slander_backfires = self
            .total_slander_backfires
            .saturating_add(report.slander_backfires);
        report
    }

    /// Ingest an externally received 40-byte [`GossipEnvelope`] (for cross-process or networked
    /// deployments) through the full `ScopePolicy`, MESI tombstone, slander quorum, and 1.58-bit
    /// STE trust pipeline.
    ///
    /// Returns `Ok(true)` if the envelope was accepted or propagated a new MESI retraction.
    pub fn ingest_envelope(
        &mut self,
        sender: AgentId,
        receiver: AgentId,
        env: GossipEnvelope,
        payload: Option<Arc<str>>,
    ) -> Result<bool, MeshError> {
        let si = sender.0 as usize;
        let ri = receiver.0 as usize;
        if si >= self.agents.len() {
            return Err(MeshError::UnknownAgent(sender));
        }
        if ri >= self.agents.len() {
            return Err(MeshError::UnknownAgent(receiver));
        }
        if let (Some(text), Some(scope)) = (payload, env.scope())
            && !env.is_retraction()
            && scope != Scope::Private
        {
            let fk = env.fact_key();
            let orig = env.origin();
            self.payloads.insert(
                fk,
                env.epoch,
                StoredFact {
                    payload: Arc::clone(&text),
                    origin: orig,
                    scope,
                    bit_key: env.bit_key,
                },
            );
            if self.cfg.enable_2hop {
                self.graph.upsert(fk, env.epoch, orig, scope, &text);
            }
            self.lexical.upsert(fk, env.epoch, orig, scope, &text);
        }
        let mut report = TickReport {
            tick: self.tick,
            ..TickReport::default()
        };
        self.deliver_envelope(sender, receiver, env, &mut report);
        self.total_envelopes_sent = self
            .total_envelopes_sent
            .saturating_add(report.envelopes_sent);
        self.total_envelopes_accepted = self
            .total_envelopes_accepted
            .saturating_add(report.envelopes_accepted);
        self.total_stale_drops = self.total_stale_drops.saturating_add(report.stale_drops);
        self.total_slander_drops = self.total_slander_drops.saturating_add(report.slander_drops);
        self.total_slander_backfires = self
            .total_slander_backfires
            .saturating_add(report.slander_backfires);
        Ok(report.envelopes_accepted > 0 || report.retractions_propagated > 0)
    }

    fn deliver_envelope(
        &mut self,
        sender: AgentId,
        receiver: AgentId,
        env: GossipEnvelope,
        report: &mut TickReport,
    ) {
        let si = sender.0 as usize;
        let ri = receiver.0 as usize;
        if si >= self.agents.len() || ri >= self.agents.len() || si == ri {
            return;
        }
        report.envelopes_sent = report.envelopes_sent.saturating_add(1);

        // 1. Fail-closed Scope ACL gate (Private NEVER crosses; Group strictly contained).
        let Some(scope) = env.scope() else {
            self.scope_audit.blocked_gossip = self.scope_audit.blocked_gossip.saturating_add(1);
            report.scope_blocks = report.scope_blocks.saturating_add(1);
            return;
        };
        let allowed = ScopePolicy::can_gossip_to(
            &self.agents[si].identity,
            &self.agents[ri].identity,
            env.origin(),
            scope,
        );
        if !allowed {
            self.scope_audit.blocked_gossip = self.scope_audit.blocked_gossip.saturating_add(1);
            report.scope_blocks = report.scope_blocks.saturating_add(1);
            return;
        }

        let fk = env.fact_key();
        let tick_u32 = self.tick as u32;

        // 2. MESI Retraction handling: strictly split OwnerRetraction vs PeerImmuneRetraction
        // to defeat slander / false-accusation attacks without a central moderator.
        if env.is_retraction() {
            if !self.cfg.enable_mesi {
                return;
            }

            if env.is_peer_immune_retraction() {
                if !self.cfg.enable_trust {
                    return;
                }
                let accused = env.origin();
                let reporter_trust = self.agents[ri].trust.peer_score(sender);
                let reporter_ok = self.agents[ri].trust.peer_ok_count(sender);
                let reporter_bad = self.agents[ri].trust.peer_bad_count(sender);

                // Defense A: Ignore complaints from already quarantined or net-negative reporters.
                // Count as a slander drop only for direct accusations originated by the muted peer
                // (`hop_count == 0`), not passive relays of third-party antibodies (`hop_count > 0`).
                if reporter_trust < self.cfg.trust.quarantine_peer_thresh
                    || reporter_bad > reporter_ok
                {
                    if env.hop_count == 0 {
                        report.slander_drops = report.slander_drops.saturating_add(1);
                    }
                    return;
                }

                // Defense B: Check whether `accused` is protected by receiver's own locally
                // verified facts or corroborated live slots (across ANY fact from `accused`).
                let slot_info = self.agents[ri]
                    .slots
                    .iter()
                    .find(|s| s.env.fact_key == fk.0 && s.env.epoch == env.epoch)
                    .map(|s| (s.locally_verified, s.corroborations, s.env.origin()));
                let accused_ok = self.agents[ri].trust.peer_ok_count(accused);
                let accused_has_verified_slot = self.agents[ri]
                    .slots
                    .iter()
                    .any(|s| s.env.origin() == accused && s.locally_verified);
                let accused_has_corrob_slot = self.agents[ri]
                    .slots
                    .iter()
                    .any(|s| s.env.origin() == accused && s.corroborations >= 2);

                let receiver_is_auth_owner = accused == receiver
                    && self
                        .directory
                        .get(fk)
                        .is_some_and(|l| l.owner == receiver && !l.retracted);
                let is_locally_verified = receiver_is_auth_owner
                    || accused_has_verified_slot
                    || slot_info.is_some_and(|(ver, _, _)| ver);
                if is_locally_verified {
                    self.agents[ri]
                        .trust
                        .record_slander_penalty(sender, tick_u32);
                    // Slander backfire counter-complaint with ZERO bit_key so honest topic
                    // clusters are never penalized in peers' 1.58-bit STE weights.
                    let counter = GossipEnvelope::new_peer_immune_retraction(
                        FactKey(fk.0 ^ (u64::from(sender.0) << 32)),
                        env.epoch,
                        sender,
                        scope,
                        [0u8; BIT_KEY_BYTES],
                    );
                    let outbox_cap = self.retraction_outbox_cap();
                    self.agents[ri].queue_retraction(counter, outbox_cap);
                    report.slander_drops = report.slander_drops.saturating_add(1);
                    report.slander_backfires = report.slander_backfires.saturating_add(1);
                    return;
                }
                if accused == receiver {
                    // Unverified/Byzantine origin receiving an honest complaint against itself
                    // must neither self-blame nor count it as a slander drop/backfire.
                    return;
                }

                // Defense C: Per-accused quorum across independent trusted reporters.
                // - Protected origins (`accused_ok > 0` or corroborated live slot) require
                //   `quorum_k` PROVEN reporters (`ok > 0 && bad == 0`), blocking Byzantine slander.
                // - Unverified origins (`accused_ok == 0`, not corroborated) require `quorum_k`
                //   independent clean reporters (`weighted_votes >= 1.25`) or a proven reporter.
                let reporter_proven = reporter_ok > 0 && reporter_bad == 0;
                let (rep_count, proven_count, weighted_votes) = self.agents[ri].record_accusation(
                    fk.0,
                    env.epoch,
                    accused,
                    sender,
                    reporter_trust,
                    reporter_proven,
                );
                let has_corrob = accused_has_corrob_slot
                    || slot_info.is_some_and(|(_, corrob, _)| corrob >= 2);
                let quorum_k = self.cfg.immune_quorum_k.max(2);

                let quorum_met = if accused_ok > 0 || has_corrob {
                    proven_count >= quorum_k && weighted_votes >= 1.45
                } else {
                    (proven_count >= 1 && rep_count >= quorum_k)
                        || (rep_count >= 4 && weighted_votes >= 2.60 && slot_info.is_some())
                };
                if !quorum_met {
                    report.quorum_pending = report.quorum_pending.saturating_add(1);
                    return;
                }

                // Quorum met: evict unverified local slot WITHOUT polluting MESI `TombstoneTable`
                // (so snoop counter-invalidation can never forge an OwnerRetraction from complaints),
                // and update peer reputation / 1.58-bit STE weights scaled by reporter trust.
                let weight_scale = reporter_trust.clamp(0.3, 1.0);
                let has_key_sig = env.bit_key.iter().any(|&b| b != 0);
                let evicted = if !has_corrob {
                    self.agents[ri].local_refuted.record(fk, env.epoch);
                    self.agents[ri]
                        .slots
                        .iter()
                        .position(|s| {
                            s.env.fact_key == fk.0
                                && s.env.epoch == env.epoch
                                && !s.locally_verified
                                && s.corroborations < 2
                        })
                        .map(|pos| self.agents[ri].slots.swap_remove(pos))
                } else {
                    None
                };
                let already_quarantined = self.agents[ri].trust.peer_score(accused)
                    < self.cfg.trust.quarantine_peer_thresh;
                if let Some(ev_slot) = evicted {
                    if ev_slot.env.origin() != receiver {
                        self.agents[ri].trust.record_causal_feedback(
                            ev_slot.env.origin(),
                            Some(ev_slot.relay),
                            &ev_slot.env.bit_key,
                            ev_slot.env.hop_count,
                            scope,
                            false,
                            1.5 * weight_scale,
                            tick_u32,
                        );
                    }
                } else if accused != receiver {
                    if has_key_sig {
                        self.agents[ri].trust.record_causal_feedback(
                            accused,
                            None,
                            &env.bit_key,
                            env.hop_count,
                            scope,
                            false,
                            0.25 * weight_scale,
                            tick_u32,
                        );
                    } else {
                        self.agents[ri]
                            .trust
                            .record_peer_only_blame(accused, tick_u32);
                    }
                }
                // Propagate immune antibody once when newly quarantining an unverified origin
                // after quorum is reached (bounded hop limit prevents amplification).
                if !already_quarantined && !has_corrob && accused_ok == 0 && env.hop_count < 6 {
                    report.retractions_propagated = report.retractions_propagated.saturating_add(1);
                    let mut fwd = env;
                    fwd.hop_count = fwd.hop_count.saturating_add(1);
                    let outbox_cap = self.retraction_outbox_cap();
                    self.agents[ri].queue_retraction(fwd, outbox_cap);
                }
                return;
            }

            // OwnerRetraction: verify authoritative ownership before applying; spoofed owner
            // retractions trigger slander backfire and never invalidate the honest line!
            let dir_owner_mismatch = self
                .directory
                .get(fk)
                .is_some_and(|line| line.owner != env.origin());
            let slot_owner_mismatch = self.agents[ri]
                .slots
                .iter()
                .find(|s| s.env.fact_key == fk.0 && s.locally_verified)
                .is_some_and(|s| s.env.origin() != env.origin());
            if dir_owner_mismatch || slot_owner_mismatch {
                self.agents[ri]
                    .trust
                    .record_slander_penalty(sender, tick_u32);
                report.slander_drops = report.slander_drops.saturating_add(1);
                report.slander_backfires = report.slander_backfires.saturating_add(1);
                return;
            }

            let outbox_cap = self.retraction_outbox_cap();
            let burst_cap = self.tombstone_burst_cap();
            let now_tick = self.tick;
            let advanced = self.agents[ri]
                .tombstones
                .record_at(fk, env.epoch, now_tick, burst_cap);
            let evicted = self.agents[ri].apply_invalidation_at(fk, env.epoch, now_tick, burst_cap);
            // Blame ONLY if an evicted slot had been spoofed by a different origin than the owner.
            if let Some(ev_slot) = evicted
                && ev_slot.env.origin() != env.origin()
                && ev_slot.env.origin() != receiver
            {
                self.agents[ri].trust.record_causal_feedback(
                    ev_slot.env.origin(),
                    Some(ev_slot.relay),
                    &ev_slot.env.bit_key,
                    ev_slot.env.hop_count,
                    scope,
                    false,
                    1.5,
                    tick_u32,
                );
            }
            if advanced {
                report.retractions_propagated = report.retractions_propagated.saturating_add(1);
                if env.hop_count < 10 {
                    let mut fwd = env;
                    fwd.hop_count = fwd.hop_count.saturating_add(1);
                    self.agents[ri].queue_retraction(fwd, outbox_cap);
                }
            }
            return;
        }

        // 3. Tombstone Dominance + Anti-Entropy Snoop Counter-Invalidation.
        if self.cfg.enable_mesi
            && let Some(tomb_ep) = self.agents[ri].tombstones.epoch_of(fk)
            && env.epoch <= tomb_ep
        {
            report.stale_drops = report.stale_drops.saturating_add(1);
            // Snoop counter-invalidation: push the authoritative owner's tombstone back to sender.
            let line_owner = self
                .directory
                .get(fk)
                .map_or(env.origin(), |line| line.owner);
            let snoop = GossipEnvelope::new_retraction(fk, tomb_ep, line_owner, scope);
            let outbox_cap = self.retraction_outbox_cap();
            let burst_cap = self.tombstone_burst_cap();
            let now_tick = self.tick;
            let sender_adv = self.agents[si]
                .tombstones
                .record_at(fk, tomb_ep, now_tick, burst_cap);
            self.agents[si].apply_invalidation_at(fk, tomb_ep, now_tick, burst_cap);
            if sender_adv {
                self.agents[si].queue_retraction(snoop, outbox_cap);
                report.retractions_propagated = report.retractions_propagated.saturating_add(1);
            }
            return;
        }

        // 3b. Local-only refuted fact drop (NEVER triggers MESI snoop OwnerRetraction).
        if self.cfg.enable_trust && self.agents[ri].local_refuted.is_stale(fk, env.epoch) {
            report.trust_evictions = report.trust_evictions.saturating_add(1);
            let oi = env.origin as usize;
            if oi < self.agents.len() {
                self.agents[oi].authored_envelopes_trust_evicted = self.agents[oi]
                    .authored_envelopes_trust_evicted
                    .saturating_add(1);
            }
            return;
        }

        // 4. Local conflict check & corroboration count for causal trust evaluation.
        let mut corroborations = u8::from(env.is_corroborated());
        let mut local_conflict = false;
        let mut conflict_payload_check: Option<(u64, u64, AgentId)> = None;

        for slot in &self.agents[ri].slots {
            if slot.env.fact_key == env.fact_key {
                if slot.env.epoch == env.epoch && slot.env.origin == env.origin {
                    if slot.relay != sender {
                        corroborations = slot.corroborations.saturating_add(1);
                    }
                } else if slot.env.origin != env.origin {
                    // Different agent claiming the same logical FactKey -> conflict!
                    local_conflict = true;
                    conflict_payload_check =
                        Some((slot.env.fact_key, slot.env.epoch, slot.env.origin()));
                }
            } else if slot.env.origin != env.origin {
                let sim = score_bit_key_pair(&slot.env.bit_key, &env.bit_key);
                if sim > 0.78 && slot.corroborations >= 1 {
                    conflict_payload_check =
                        Some((slot.env.fact_key, slot.env.epoch, slot.env.origin()));
                }
            }
        }

        // Zero-LLM ChangeGuard lexical contradiction check when a near-duplicate conflict appears.
        if let Some((old_fk, old_ep, old_orig)) = conflict_payload_check
            && let (Some(old_rec), Some(new_rec)) = (
                self.payloads.records.get(&(old_fk, old_ep, old_orig)),
                self.payloads
                    .records
                    .get(&(env.fact_key, env.epoch, env.origin())),
            )
        {
            let rel = check_zero_llm_supersede(&old_rec.payload, &new_rec.payload, 0.80);
            if matches!(rel, SupersedeRelation::Contradict) {
                local_conflict = true;
            }
        }

        // 5. Online 1.58-bit STE Trust Gate (EVICT poisoned/Byzantine envelopes before L1!).
        let verdict = self.agents[ri].trust.evaluate_envelope(
            &env,
            sender,
            corroborations,
            local_conflict,
            tick_u32,
        );
        if !verdict.accept {
            report.trust_evictions = report.trust_evictions.saturating_add(1);
            let oi = env.origin as usize;
            if oi < self.agents.len() {
                self.agents[oi].authored_envelopes_trust_evicted = self.agents[oi]
                    .authored_envelopes_trust_evicted
                    .saturating_add(1);
            }
            if local_conflict && env.origin() != receiver {
                self.agents[ri].trust.record_causal_feedback(
                    env.origin(),
                    Some(sender),
                    &env.bit_key,
                    env.hop_count,
                    scope,
                    false,
                    1.2,
                    tick_u32,
                );
            }
            return;
        }

        // 6. Admit envelope into receiver L1 cache and register sharer in MESI directory.
        let mut admitted = env;
        admitted.set_mesi_state(MesiState::Shared);
        if corroborations >= 2 {
            admitted.mark_corroborated();
        }
        self.agents[ri].insert_slot(
            AgentSlot {
                env: admitted,
                relay: sender,
                corroborations,
                last_tick: tick_u32,
                locally_verified: false,
            },
            self.cfg.agent_l1_capacity,
        );

        if self.cfg.enable_mesi && self.cfg.coherence_mode == CoherenceMode::DirectoryPush {
            self.directory.record_sharer(fk, env.epoch, receiver);
        }
        let oi = env.origin as usize;
        if oi < self.agents.len() {
            self.agents[oi].authored_envelopes_accepted = self.agents[oi]
                .authored_envelopes_accepted
                .saturating_add(1);
        }
        report.envelopes_accepted = report.envelopes_accepted.saturating_add(1);
    }

    /// Query an agent's memory using hardware-dispatched 1.58-bit `BitPointer` similarity,
    /// fail-closed `ScopePolicy` enforcement, lazy payload resolution, and optional 2-hop graph recall.
    pub fn query_agent(
        &mut self,
        agent: AgentId,
        query_vec: &[f32],
        top_k: usize,
    ) -> Result<Vec<MeshQueryHit>, MeshError> {
        Ok(self.query_agent_with_stats(agent, query_vec, top_k)?.hits)
    }

    /// Query `agent`'s memory and return both ranked hits and `filtered_by_trust` count.
    pub fn query_agent_with_stats(
        &mut self,
        agent: AgentId,
        query_vec: &[f32],
        top_k: usize,
    ) -> Result<MeshQueryResult, MeshError> {
        let ai = agent.0 as usize;
        if ai >= self.agents.len() {
            return Err(MeshError::UnknownAgent(agent));
        }
        if top_k == 0 {
            return Ok(MeshQueryResult {
                hits: Vec::new(),
                filtered_by_trust: 0,
            });
        }

        let qr = prepare_query_64(query_vec);
        let thresh = self.cfg.query_sim_thresh;
        let reader_identity = self.agents[ai].identity.clone();

        let mut hits: Vec<MeshQueryHit> = Vec::with_capacity(top_k * 2);
        let mut graph_anchors: Vec<(u32, f32)> = Vec::with_capacity(4);
        let mut filtered_by_trust = 0usize;

        // 1. Private L1 slots (strictly visible only to this agent).
        for p in &self.agents[ai].private_entries {
            let sc = score_bit_key(&p.bit_key, &qr);
            if sc >= thresh {
                hits.push(MeshQueryHit {
                    fact_key: p.fact_key,
                    epoch: p.epoch,
                    origin: agent,
                    scope: Scope::Private,
                    mesi_state: MesiState::Exclusive,
                    score: sc,
                    payload: Arc::clone(&p.payload),
                    via_2hop: false,
                });
            }
        }

        // 2. Resident valid shared/owned 40B BitPointer slots (with fail-closed scope + tombstone check).
        let mut seen_keys: HashSet<FactKey> = HashSet::with_capacity(self.agents[ai].slots.len());
        for slot in &self.agents[ai].slots {
            if !slot.env.mesi_state().is_valid() {
                continue;
            }
            let fk = slot.env.fact_key();
            if self.cfg.enable_mesi && self.agents[ai].tombstones.is_stale(fk, slot.env.epoch) {
                continue;
            }
            let Some(scope) = slot.env.scope() else {
                self.scope_audit.blocked_queries =
                    self.scope_audit.blocked_queries.saturating_add(1);
                continue;
            };
            let origin = slot.env.origin();
            if !ScopePolicy::can_read(&reader_identity, origin, scope) {
                self.scope_audit.blocked_queries =
                    self.scope_audit.blocked_queries.saturating_add(1);
                continue;
            }
            seen_keys.insert(fk);
            let raw_sc = slot.env.score_against(&qr);
            if self.cfg.enable_trust
                && origin != agent
                && (self.agents[ai].local_refuted.is_stale(fk, slot.env.epoch)
                    || self.agents[ai].trust.is_peer_quarantined(origin))
            {
                if raw_sc >= thresh {
                    filtered_by_trust = filtered_by_trust.saturating_add(1);
                }
                continue;
            }
            let trust_factor = if self.cfg.enable_trust && origin != agent {
                self.agents[ai].trust.query_rank_factor(&slot.env)
            } else {
                1.0
            };
            if raw_sc >= thresh && trust_factor <= 0.0 {
                filtered_by_trust = filtered_by_trust.saturating_add(1);
                continue;
            }
            let sc = raw_sc * trust_factor;
            if raw_sc >= thresh
                && trust_factor > 0.0
                && let Some(payload) = self.payloads.fetch(
                    &reader_identity,
                    fk,
                    slot.env.epoch,
                    origin,
                    &mut self.scope_audit,
                )
            {
                if self.cfg.enable_2hop
                    && graph_anchors.len() < 4
                    && let Some(doc_id) = self.graph.doc_id_of(fk, slot.env.epoch, origin)
                {
                    graph_anchors.push((doc_id, sc));
                }
                hits.push(MeshQueryHit {
                    fact_key: fk,
                    epoch: slot.env.epoch,
                    origin,
                    scope,
                    mesi_state: slot.env.mesi_state(),
                    score: sc,
                    payload,
                    via_2hop: false,
                });
            }
        }

        // 2b. Author's own live directory facts evicted from L1 cache are never lost.
        if !self.agents[ai].owned_keys.is_empty() {
            let owned_copy = self.agents[ai].owned_keys.clone();
            for fk in owned_copy {
                if seen_keys.contains(&fk) {
                    continue;
                }
                let Some(line) = self.directory.get(fk) else {
                    continue;
                };
                if line.retracted || line.owner != agent {
                    continue;
                }
                let ep = line.current_epoch;
                let scope = line.scope;
                if let Some(rec) = self.payloads.records.get(&(fk.0, ep, agent)) {
                    let sc = score_bit_key(&rec.bit_key, &qr);
                    if sc >= thresh {
                        if self.cfg.enable_2hop
                            && graph_anchors.len() < 4
                            && let Some(doc_id) = self.graph.doc_id_of(fk, ep, agent)
                        {
                            graph_anchors.push((doc_id, sc));
                        }
                        hits.push(MeshQueryHit {
                            fact_key: fk,
                            epoch: ep,
                            origin: agent,
                            scope,
                            mesi_state: MesiState::Exclusive,
                            score: sc,
                            payload: Arc::clone(&rec.payload),
                            via_2hop: false,
                        });
                    }
                }
            }
        }

        // 3. Optional 2-hop associative expansion via `sense_core::MicroGraph` (fail-closed ACL + Trust).
        // Expand a wider candidate window before ACL/trust filtering so unauthorized foreign group
        // secrets or quarantined authors cannot crowd out legitimate 2-hop facts.
        if self.cfg.enable_2hop && !graph_anchors.is_empty() {
            let expand_window = 32usize.max(top_k.saturating_mul(8));
            let expanded = self.graph.expand(&graph_anchors, expand_window);
            let mut accepted_2hop = 0usize;
            for (fk, ep, origin, scope, hop_score) in expanded {
                if !ScopePolicy::can_traverse_2hop(&reader_identity, origin, scope) {
                    self.scope_audit.blocked_2hop = self.scope_audit.blocked_2hop.saturating_add(1);
                    continue;
                }
                if self.cfg.enable_mesi && self.agents[ai].tombstones.is_stale(fk, ep) {
                    continue;
                }
                if self.cfg.enable_trust
                    && origin != agent
                    && (self.agents[ai].trust.is_peer_quarantined(origin)
                        || self.agents[ai].local_refuted.is_stale(fk, ep))
                {
                    filtered_by_trust = filtered_by_trust.saturating_add(1);
                    continue;
                }
                if hits.iter().any(|h| h.fact_key == fk) {
                    continue;
                }
                // Check directory liveness so retracted lines never leak via 2-hop graph.
                if let Some(line) = self.directory.get(fk)
                    && (line.retracted || line.current_epoch != ep || line.owner != origin)
                {
                    continue;
                }
                if let Some(payload) = self.payloads.fetch(
                    &reader_identity,
                    fk,
                    ep,
                    origin,
                    &mut self.scope_audit,
                ) {
                    hits.push(MeshQueryHit {
                        fact_key: fk,
                        epoch: ep,
                        origin,
                        scope,
                        mesi_state: MesiState::Shared,
                        score: (hop_score * 0.5).clamp(0.05, 0.99),
                        payload,
                        via_2hop: true,
                    });
                    accepted_2hop += 1;
                    if accepted_2hop >= 3 {
                        break;
                    }
                }
            }
        }

        hits.sort_by(|a, b| {
            b.score
                .total_cmp(&a.score)
                .then_with(|| b.epoch.cmp(&a.epoch))
                .then_with(|| a.fact_key.cmp(&b.fact_key))
        });
        hits.truncate(top_k);
        for h in &hits {
            self.agents[ai].record_read_receipt(h.fact_key, h.epoch);
        }
        Ok(MeshQueryResult {
            hits,
            filtered_by_trust,
        })
    }

    /// Hybrid multilingual RU+EN text search combining `sense_core::lexical::LexicalIndex` (BM25)
    /// and 1.58-bit SIMD `BitPointer` similarity via Reciprocal Rank Fusion (RRF), strictly under
    /// `ScopePolicy`, MESI tombstones, and `TrustController` quarantine gates.
    pub fn query_agent_text(
        &mut self,
        reader: AgentId,
        query_text: &str,
        top_k: usize,
    ) -> Result<Vec<MeshQueryHit>, MeshError> {
        Ok(self
            .query_agent_text_with_stats(reader, query_text, top_k)?
            .hits)
    }

    /// Hybrid RU+EN BM25 + 1.58-bit SIMD text search returning both hits and `filtered_by_trust`.
    pub fn query_agent_text_with_stats(
        &mut self,
        reader: AgentId,
        query_text: &str,
        top_k: usize,
    ) -> Result<MeshQueryResult, MeshError> {
        let ai = reader.0 as usize;
        if ai >= self.agents.len() {
            return Err(MeshError::UnknownAgent(reader));
        }
        if top_k == 0 || query_text.trim().is_empty() {
            return Ok(MeshQueryResult {
                hits: Vec::new(),
                filtered_by_trust: 0,
            });
        }

        let reader_identity = self.agents[ai].identity.clone();
        let expand_k = (top_k.saturating_mul(6)).max(32);

        // 1. Run 1.58-bit SIMD query using Unicode SimHash embedding
        let qvec = hash_text_64(query_text);
        let simd_res = self.query_agent_with_stats(reader, &qvec, expand_k)?;
        let simd_hits = simd_res.hits;
        let simd_filtered = simd_res.filtered_by_trust;
        let mut filtered_keys: HashSet<FactKey> = HashSet::new();

        // 2. Run BM25 lexical search across shared index with strict fail-closed ACL + trust + liveness
        let bm25_raw = self.lexical.search(query_text, expand_k);
        let mut bm25_hits: Vec<MeshQueryHit> = Vec::with_capacity(bm25_raw.len());
        for (fk, ep, origin, scope, bm25_score) in bm25_raw {
            if let Some(line) = self.directory.get(fk) {
                if line.retracted || line.current_epoch != ep || line.owner != origin {
                    continue;
                }
                if !ScopePolicy::can_read(&reader_identity, line.owner, line.scope) {
                    self.scope_audit.blocked_queries =
                        self.scope_audit.blocked_queries.saturating_add(1);
                    continue;
                }
            } else if !ScopePolicy::can_read(&reader_identity, origin, scope) {
                self.scope_audit.blocked_queries =
                    self.scope_audit.blocked_queries.saturating_add(1);
                continue;
            }
            if self.cfg.enable_mesi && self.agents[ai].tombstones.is_stale(fk, ep) {
                continue;
            }
            let mut soft_mult = 1.0f32;
            if self.cfg.enable_trust && origin != reader {
                if self.agents[ai].trust.is_peer_quarantined(origin)
                    || self.agents[ai].local_refuted.is_stale(fk, ep)
                {
                    filtered_keys.insert(fk);
                    continue;
                }
                if self.agents[ai].trust.peer_bad_count(origin) > 0 {
                    soft_mult = 0.75;
                }
            }
            if let Some(payload) =
                self.payloads
                    .fetch(&reader_identity, fk, ep, origin, &mut self.scope_audit)
            {
                bm25_hits.push(MeshQueryHit {
                    fact_key: fk,
                    epoch: ep,
                    origin,
                    scope,
                    mesi_state: if origin == reader {
                        MesiState::Exclusive
                    } else {
                        MesiState::Shared
                    },
                    score: bm25_score * soft_mult,
                    payload,
                    via_2hop: false,
                });
            }
        }

        // Also score reader's own Private entries lexically (both payload and optional key_name)
        let q_words: Vec<String> = query_text
            .split(|c: char| !c.is_alphanumeric())
            .filter(|w| w.chars().count() >= 2)
            .map(str::to_lowercase)
            .collect();
        if !q_words.is_empty() {
            for p in &self.agents[ai].private_entries {
                let p_lc = p.payload.to_lowercase();
                let kn_lc = p.key_name.as_deref().map(str::to_lowercase);
                let mut matched = 0usize;
                for w in &q_words {
                    if p_lc.contains(w.as_str())
                        || kn_lc.as_deref().is_some_and(|k| k.contains(w.as_str()))
                    {
                        matched += 1;
                    }
                }
                if matched > 0 {
                    bm25_hits.push(MeshQueryHit {
                        fact_key: p.fact_key,
                        epoch: p.epoch,
                        origin: reader,
                        scope: Scope::Private,
                        mesi_state: MesiState::Exclusive,
                        score: (matched as f32) * 4.0 / (q_words.len() as f32),
                        payload: Arc::clone(&p.payload),
                        via_2hop: false,
                    });
                }
            }
        }
        bm25_hits.sort_by(|a, b| {
            b.score
                .total_cmp(&a.score)
                .then_with(|| b.epoch.cmp(&a.epoch))
                .then_with(|| a.fact_key.cmp(&b.fact_key))
        });

        // 3. Score BM25 candidates on 1.58-bit SIMD too so previously cached L1 slots
        // never outrank an uncached exact lexical match solely by cache presence.
        let q_rot = prepare_query_64(&qvec);
        let mut simd_pool: Vec<MeshQueryHit> = simd_hits;
        let mut in_simd: HashSet<FactKey> = simd_pool.iter().map(|h| h.fact_key).collect();
        for h in &bm25_hits {
            if !in_simd.insert(h.fact_key) {
                continue;
            }
            let sim_score = if h.scope == Scope::Private {
                self.agents[ai]
                    .private_entries
                    .iter()
                    .find(|p| p.fact_key == h.fact_key && p.epoch == h.epoch)
                    .map_or(0.0, |p| score_bit_key(&p.bit_key, &q_rot))
            } else {
                self.payloads
                    .records
                    .get(&(h.fact_key.0, h.epoch, h.origin))
                    .map_or(0.0, |rec| score_bit_key(&rec.bit_key, &q_rot))
            };
            if sim_score > 0.0 {
                let mut cloned = h.clone();
                cloned.score = sim_score;
                simd_pool.push(cloned);
            }
        }
        simd_pool.sort_by(|a, b| {
            b.score
                .total_cmp(&a.score)
                .then_with(|| b.epoch.cmp(&a.epoch))
                .then_with(|| a.fact_key.cmp(&b.fact_key))
        });

        // 4. Fuse BM25 + SIMD ranks via Reciprocal Rank Fusion (RRF, k = 20.0)
        const RRF_K: f32 = 20.0;
        let mut fused: HashMap<FactKey, MeshQueryHit> =
            HashMap::with_capacity(bm25_hits.len() + simd_pool.len());

        for (rank, mut hit) in bm25_hits.into_iter().enumerate() {
            let contrib = 1.4 / (RRF_K + (rank as f32) + 1.0);
            hit.score = contrib;
            fused.insert(hit.fact_key, hit);
        }
        for (rank, mut hit) in simd_pool.into_iter().enumerate() {
            let contrib = 0.6 / (RRF_K + (rank as f32) + 1.0);
            if let Some(existing) = fused.get_mut(&hit.fact_key) {
                existing.score += contrib;
            } else {
                hit.score = contrib;
                fused.insert(hit.fact_key, hit);
            }
        }

        let mut out: Vec<MeshQueryHit> = fused.into_values().collect();
        out.sort_by(|a, b| {
            b.score
                .total_cmp(&a.score)
                .then_with(|| b.epoch.cmp(&a.epoch))
                .then_with(|| a.fact_key.cmp(&b.fact_key))
        });

        // 5. Optional 2-hop associative expansion anchored on top accepted 1-hop hits (including
        // fresh BM25 hits from Directory when the reader's L1 cache is empty), strictly under
        // fail-closed ScopePolicy, MESI tombstones, liveness, and trust quarantine gates.
        if self.cfg.enable_2hop && !out.is_empty() {
            let mut graph_anchors: Vec<(u32, f32)> = Vec::with_capacity(4);
            for h in &out {
                if graph_anchors.len() >= 4 {
                    break;
                }
                if h.via_2hop || h.scope == Scope::Private {
                    continue;
                }
                if let Some(doc_id) = self.graph.doc_id_of(h.fact_key, h.epoch, h.origin) {
                    graph_anchors.push((doc_id, h.score.max(0.05)));
                }
            }
            if !graph_anchors.is_empty() {
                let anchor_cap = out.first().map_or(0.05, |h| (h.score * 0.85).max(0.005));
                let expand_window = 32usize.max(top_k.saturating_mul(8));
                let expanded = self.graph.expand(&graph_anchors, expand_window);
                let mut accepted_2hop = 0usize;
                for (fk, ep, origin, scope, hop_score) in expanded {
                    if !ScopePolicy::can_traverse_2hop(&reader_identity, origin, scope) {
                        self.scope_audit.blocked_2hop =
                            self.scope_audit.blocked_2hop.saturating_add(1);
                        continue;
                    }
                    if self.cfg.enable_mesi && self.agents[ai].tombstones.is_stale(fk, ep) {
                        continue;
                    }
                    if self.cfg.enable_trust
                        && origin != reader
                        && (self.agents[ai].trust.is_peer_quarantined(origin)
                            || self.agents[ai].local_refuted.is_stale(fk, ep))
                    {
                        filtered_keys.insert(fk);
                        continue;
                    }
                    if out.iter().any(|h| h.fact_key == fk) {
                        continue;
                    }
                    if let Some(line) = self.directory.get(fk)
                        && (line.retracted || line.current_epoch != ep || line.owner != origin)
                    {
                        continue;
                    }
                    if let Some(payload) = self.payloads.fetch(
                        &reader_identity,
                        fk,
                        ep,
                        origin,
                        &mut self.scope_audit,
                    ) {
                        let sc = (hop_score * 0.05).clamp(0.005, anchor_cap);
                        out.push(MeshQueryHit {
                            fact_key: fk,
                            epoch: ep,
                            origin,
                            scope,
                            mesi_state: MesiState::Shared,
                            score: sc,
                            payload,
                            via_2hop: true,
                        });
                        accepted_2hop += 1;
                        if accepted_2hop >= 3 {
                            break;
                        }
                    }
                }
                if accepted_2hop > 0 {
                    out.sort_by(|a, b| {
                        b.score
                            .total_cmp(&a.score)
                            .then_with(|| b.epoch.cmp(&a.epoch))
                            .then_with(|| a.fact_key.cmp(&b.fact_key))
                    });
                }
            }
        }

        out.truncate(top_k);
        let tick_u32 = self.tick as u32;
        for h in &out {
            self.agents[ai].record_read_receipt(h.fact_key, h.epoch);
            if h.scope != Scope::Private
                && h.origin != reader
                && self.cfg.coherence_mode == CoherenceMode::DirectoryPush
            {
                self.directory.record_sharer(h.fact_key, h.epoch, reader);
                let has_fresh = self.agents[ai]
                    .slots
                    .iter()
                    .any(|s| s.env.fact_key == h.fact_key.0 && s.env.epoch >= h.epoch);
                if !has_fresh
                    && let Some(rec) = self
                        .payloads
                        .records
                        .get(&(h.fact_key.0, h.epoch, h.origin))
                {
                    let shared_env = GossipEnvelope::new_fact(
                        h.fact_key,
                        h.epoch,
                        rec.bit_key,
                        h.origin,
                        h.scope,
                        MesiState::Shared,
                        false,
                    );
                    self.agents[ai].insert_slot(
                        AgentSlot {
                            env: shared_env,
                            relay: h.origin,
                            corroborations: 1,
                            last_tick: tick_u32,
                            locally_verified: false,
                        },
                        self.cfg.agent_l1_capacity,
                    );
                }
            }
        }
        Ok(MeshQueryResult {
            hits: out,
            filtered_by_trust: filtered_keys.len().max(simd_filtered),
        })
    }

    /// Return the current owner of a live (non-retracted) directory fact, if any.
    pub fn fact_owner(&self, fact_key: FactKey) -> Option<AgentId> {
        let line = self.directory.get(fact_key)?;
        if line.retracted {
            None
        } else {
            Some(line.owner)
        }
    }

    /// Inspect whether `agent` currently holds a live (non-Invalid, non-tombstoned) slot for `fact_key`
    /// or owns a live active directory line for `fact_key` (authors never lose their own facts past L1).
    pub fn agent_has_live_fact(&self, agent: AgentId, fact_key: FactKey) -> Option<(u64, AgentId)> {
        let node = self.agents.get(agent.0 as usize)?;
        if let Some(p) = node
            .private_entries
            .iter()
            .find(|p| p.fact_key == fact_key)
        {
            return Some((p.epoch, agent));
        }
        for s in &node.slots {
            if s.env.fact_key == fact_key.0 && s.env.mesi_state().is_valid() {
                if self.cfg.enable_mesi && node.tombstones.is_stale(fact_key, s.env.epoch) {
                    continue;
                }
                return Some((s.env.epoch, s.env.origin()));
            }
        }
        if let Some(line) = self.directory.get(fact_key)
            && !line.retracted
            && line.owner == agent
            && !(self.cfg.enable_mesi && node.tombstones.is_stale(fact_key, line.current_epoch))
        {
            return Some((line.current_epoch, line.owner));
        }
        None
    }

    /// Return the current peer trust score that `observer` assigns to `peer`.
    pub fn peer_trust_score(&self, observer: AgentId, peer: AgentId) -> Option<f32> {
        self.agents
            .get(observer.0 as usize)
            .map(|n| n.trust.peer_score(peer))
    }

    /// Return the identity of `agent`.
    pub fn agent_identity(&self, agent: AgentId) -> Option<&AgentIdentity> {
        self.agents.get(agent.0 as usize).map(|n| &n.identity)
    }

    /// Return all resident live `(fact_key, epoch, origin, scope)` slots on `agent`.
    pub fn agent_live_slots(&self, agent: AgentId) -> Vec<(FactKey, u64, AgentId, Scope)> {
        let Some(node) = self.agents.get(agent.0 as usize) else {
            return Vec::new();
        };
        let mut out = Vec::with_capacity(node.slots.len() + node.private_entries.len());
        for p in &node.private_entries {
            out.push((p.fact_key, p.epoch, agent, Scope::Private));
        }
        for s in &node.slots {
            if !s.env.mesi_state().is_valid() {
                continue;
            }
            let fk = s.env.fact_key();
            if self.cfg.enable_mesi && node.tombstones.is_stale(fk, s.env.epoch) {
                continue;
            }
            if let Some(scope) = s.env.scope() {
                out.push((fk, s.env.epoch, s.env.origin(), scope));
            }
        }
        out
    }

    /// Return resident live foreign slots on `agent` that have not yet been locally verified,
    /// ordered newest-first so freshly received unverified rumors are audited promptly.
    pub fn agent_unverified_slots(&self, agent: AgentId) -> Vec<(FactKey, u64, AgentId, Scope)> {
        let Some(node) = self.agents.get(agent.0 as usize) else {
            return Vec::new();
        };
        let mut out = Vec::new();
        for s in node.slots.iter().rev() {
            if !s.env.mesi_state().is_valid() || s.locally_verified || s.env.origin() == agent {
                continue;
            }
            let fk = s.env.fact_key();
            if self.cfg.enable_mesi && node.tombstones.is_stale(fk, s.env.epoch) {
                continue;
            }
            if let Some(scope) = s.env.scope() {
                out.push((fk, s.env.epoch, s.env.origin(), scope));
            }
        }
        out
    }

    /// Fetch a fact's payload for `reader` under fail-closed `ScopePolicy` and current
    /// `FactDirectory` liveness/scope enforcement.
    ///
    /// - `Scope::Private`: visible strictly to the owning `reader` from its local private L1 entries.
    /// - Retracted lines always return `Ok(None)` immediately, even before GC runs.
    /// - Narrowed scopes (e.g. `Public -> Group`) are checked against the CURRENT directory scope.
    /// - Older epochs `< current_epoch` return `Ok(None)` when `keep_history_epochs == 0`.
    pub fn get_payload(
        &self,
        reader: AgentId,
        fact_key: FactKey,
        epoch: u64,
    ) -> Result<Option<Arc<str>>, MeshError> {
        let Some(node) = self.agents.get(reader.0 as usize) else {
            return Err(MeshError::UnknownAgent(reader));
        };
        if let Some(p) = node
            .private_entries
            .iter()
            .find(|p| p.fact_key == fact_key && p.epoch == epoch)
        {
            return Ok(Some(Arc::clone(&p.payload)));
        }
        let Some(line) = self.directory.get(fact_key) else {
            return Ok(None);
        };
        if line.retracted {
            return Ok(None);
        }
        if epoch < line.current_epoch && self.cfg.keep_history_epochs == 0 {
            return Ok(None);
        }
        if !ScopePolicy::can_read(&node.identity, line.owner, line.scope) {
            return Ok(None);
        }
        let Some(rec) = self.payloads.records.get(&(fact_key.0, epoch, line.owner)) else {
            return Ok(None);
        };
        Ok(Some(Arc::clone(&rec.payload)))
    }

    /// Fetch a fact's payload like [`SenseMesh::get_payload`] and record a read receipt so
    /// [`SenseMesh::changed_since_read`] alerts `reader` if this fact later changes or retracts.
    pub fn read_payload(
        &mut self,
        reader: AgentId,
        fact_key: FactKey,
        epoch: u64,
    ) -> Result<Option<Arc<str>>, MeshError> {
        let res = self.get_payload(reader, fact_key, epoch)?;
        if res.is_some() {
            let ai = reader.0 as usize;
            self.agents[ai].record_read_receipt(fact_key, epoch);
        }
        Ok(res)
    }

    /// Return `(accepted_deliveries, trust_evicted_deliveries)` for envelopes authored by `origin`.
    pub fn agent_delivery_counters(&self, origin: AgentId) -> (u64, u64) {
        self.agents.get(origin.0 as usize).map_or((0, 0), |n| {
            (
                n.authored_envelopes_accepted,
                n.authored_envelopes_trust_evicted,
            )
        })
    }

    /// Return neighbor IDs of `agent`.
    pub fn agent_neighbors(&self, agent: AgentId) -> &[AgentId] {
        self.agents
            .get(agent.0 as usize)
            .map_or(&[], |n| n.neighbors.as_slice())
    }

    /// Toggle MESI coherence or trust immunity dynamically without discarding learned STE weights
    /// or accumulated peer quarantines.
    pub fn set_runtime_modes(&mut self, enable_mesi: bool, enable_trust: bool) {
        self.cfg.enable_mesi = enable_mesi;
        self.cfg.enable_trust = enable_trust;
        self.cfg.trust.enabled = enable_trust;
        for a in &mut self.agents {
            a.trust.set_enabled(enable_trust);
        }
    }

    /// Collect aggregate statistics and approximate RAM footprint across the mesh.
    pub fn stats(&self) -> MeshStats {
        let mut total_live_slots = 0usize;
        let mut total_trust_evictions = 0u64;
        let mut total_ste_updates = 0u64;
        let mut quarantined_peer_links = 0usize;
        let mut agents_ram = 0usize;

        for a in &self.agents {
            total_live_slots += a.slots.len() + a.private_entries.len();
            total_trust_evictions = total_trust_evictions.saturating_add(a.trust.total_evicted);
            total_ste_updates = total_ste_updates.saturating_add(a.trust.total_ste_updates);
            quarantined_peer_links += a.trust.quarantined_peer_count();
            agents_ram += a.approx_bytes();
        }

        let approx_ram_bytes = agents_ram
            + self.directory.approx_bytes()
            + self.payloads.approx_bytes()
            + self.graph.approx_bytes()
            + self.lexical.approx_bytes();

        MeshStats {
            agent_count: self.agents.len(),
            tick: self.tick,
            directory_lines: self.directory.line_count(),
            shared_payloads: self.payloads.records.len(),
            graph_docs: self.graph.doc_count(),
            total_live_slots,
            total_envelopes_sent: self.total_envelopes_sent,
            total_envelopes_accepted: self.total_envelopes_accepted,
            total_mesi_invalidations: self.directory.total_invalidations,
            total_stale_drops: self.total_stale_drops,
            total_trust_evictions,
            total_ste_updates,
            total_slander_drops: self.total_slander_drops,
            total_slander_backfires: self.total_slander_backfires,
            total_gc_runs: self.total_gc_runs,
            quarantined_peer_links,
            scope_audit: self.scope_audit,
            envelope_bytes: ENVELOPE_BYTES,
            approx_ram_bytes,
            simd_backend: simd::active_simd_backend(),
        }
    }

    pub(crate) fn payloads_iter(&self) -> impl Iterator<Item = ((u64, u64, AgentId), &StoredFact)> {
        self.payloads.records.iter().map(|(&k, v)| (k, v))
    }

    pub(crate) fn payloads_len(&self) -> usize {
        self.payloads.records.len()
    }

    #[allow(clippy::too_many_arguments)]
    pub(crate) fn from_snapshot_parts(
        cfg: MeshConfig,
        mut agents: Vec<AgentNode>,
        directory: FactDirectory,
        payload_records: HashMap<(u64, u64, AgentId), StoredFact>,
        rng: DeterministicRng,
        tick: u64,
        subset_cursor: usize,
        total_envelopes_sent: u64,
        total_envelopes_accepted: u64,
        total_stale_drops: u64,
        total_slander_drops: u64,
        total_slander_backfires: u64,
        total_gc_runs: u64,
        scope_audit: ScopeAudit,
    ) -> Self {
        let mut graph = SharedMicroGraph::new();
        let mut lexical = SharedLexicalIndex::new();
        for (fk, line) in directory.iter() {
            if !line.retracted {
                let oi = line.owner.0 as usize;
                if oi < agents.len() {
                    agents[oi].record_owned_key(fk);
                }
            }
        }
        for (&(fk_u64, ep, origin), fact) in &payload_records {
            let is_live = directory
                .get(FactKey(fk_u64))
                .is_none_or(|line| !line.retracted && line.current_epoch == ep && line.owner == origin);
            if is_live {
                if cfg.enable_2hop {
                    graph.upsert(FactKey(fk_u64), ep, origin, fact.scope, &fact.payload);
                }
                if let Some(kn) = directory
                    .get(FactKey(fk_u64))
                    .and_then(|l| l.key_name.as_deref())
                {
                    let indexed = format!("{kn} {}", fact.payload);
                    lexical.upsert(FactKey(fk_u64), ep, origin, fact.scope, &indexed);
                } else {
                    lexical.upsert(FactKey(fk_u64), ep, origin, fact.scope, &fact.payload);
                }
            }
        }
        Self {
            cfg,
            agents,
            directory,
            payloads: PayloadStore {
                records: payload_records,
            },
            graph,
            lexical,
            rng,
            tick,
            subset_cursor,
            total_envelopes_sent,
            total_envelopes_accepted,
            total_stale_drops,
            total_slander_drops,
            total_slander_backfires,
            total_gc_runs,
            dead_epochs_since_gc: 0,
            scope_audit,
        }
    }
}

impl AgentNode {
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn from_snapshot_parts(
        identity: AgentIdentity,
        slots: Vec<AgentSlot>,
        private_entries: Vec<PrivateEntry>,
        read_receipts: HashMap<FactKey, (u64, Option<u64>)>,
        tombstones: TombstoneTable,
        local_refuted: TombstoneTable,
        retraction_outbox: Vec<GossipEnvelope>,
        neighbors: Vec<AgentId>,
        trust: TrustController,
        gossip_cursor: usize,
        next_private_epoch: u64,
        eager_local_engine: bool,
        local_engine_budget_bytes: usize,
    ) -> Self {
        let local_engine = if eager_local_engine || !private_entries.is_empty() {
            Some(Box::new(make_local_sense_engine(local_engine_budget_bytes)))
        } else {
            None
        };
        Self {
            identity,
            slots,
            private_entries,
            owned_keys: Vec::new(),
            read_receipts,
            tombstones,
            local_refuted,
            retraction_outbox,
            neighbors,
            trust,
            local_engine,
            gossip_cursor,
            next_private_epoch,
            pending_accusations: Vec::new(),
            authored_envelopes_accepted: 0,
            authored_envelopes_trust_evicted: 0,
        }
    }
}
