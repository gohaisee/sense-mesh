//! Binary checksummed snapshot format (`SMSH v3`) for [`SenseMesh`].
//!
//! Preserves full swarm state across restarts without external databases:
//! - Configuration, RNG state, tick counters, and audit counters
//! - Agent identities, multi-group memberships, peer topology, and `read_receipts`
//! - Resident 40-byte `GossipEnvelope` L1 slots, private L1 entries, MESI tombstones,
//!   local-refuted tables, and retraction outboxes
//! - Learned 152-trit 1.58-bit STE key-cluster weights, `key_neg_updates`, and peer reputations
//! - Authoritative `FactDirectory` (with monotonic `global_epoch`, leases, and file bindings)
//!   and `(fact_key, epoch, origin)`-keyed `PayloadStore` (rebuilding `MicroGraph` and `LexicalIndex`)
//!
//! Layout:
//! - Magic: `b"SMSH"` (4 B)
//! - Version: `3u8` (1 B)
//! - Flags: `0u8` (1 B)
//! - Little-endian body with strict OOM count limits and remaining-byte checks
//! - Footer: FNV-1a 32-bit checksum over all preceding bytes (4 B)

use core::fmt;
use std::collections::HashMap;
use std::sync::Arc;

use crate::coherence::{CoherenceMode, DirectoryLine, FactDirectory, TombstoneTable};
use crate::core_bridge::fnv1a_32;
use crate::gossip::{BIT_KEY_BYTES, DeterministicRng, ENVELOPE_BYTES, FactKey, GossipEnvelope};
use crate::mesh::{AgentNode, AgentSlot, MeshConfig, PrivateEntry, SenseMesh, StoredFact};
use crate::scope::{AgentId, AgentIdentity, GroupId, Scope, ScopeAudit};
use crate::trust::{
    PeerTrustRecord, TRUST_HIDDEN_DIM, TRUST_KEY_DIM, TrustConfig, TrustController,
};

pub const SNAPSHOT_MAGIC: [u8; 4] = *b"SMSH";
pub const SNAPSHOT_VERSION: u8 = 4;

// Strict OOM guards against hostile/corrupted length prefixes
const MAX_SNAP_AGENTS: usize = 100_000;
const MAX_SNAP_SLOTS_PER_AGENT: usize = 4_096;
const MAX_SNAP_EXTRA_GROUPS: usize = 64;
const MAX_SNAP_TOMBSTONES: usize = 16_384;
const MAX_SNAP_OUTBOX: usize = 8_192;
const MAX_SNAP_RECEIPTS_PER_AGENT: usize = 65_536;
const MAX_SNAP_NEIGHBORS: usize = 2_048;
const MAX_SNAP_PEERS_PER_AGENT: usize = 2_048;
const MAX_SNAP_DIR_LINES: usize = 500_000;
const MAX_SNAP_PAYLOADS: usize = 500_000;
const MAX_SNAP_STRING_BYTES: usize = 65_536;

/// Errors returned while decoding or reading an `SMSH` snapshot.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SnapshotError {
    TooSmall,
    InvalidMagic,
    UnsupportedVersion(u8),
    ChecksumMismatch { expected: u32, actual: u32 },
    Truncated,
    LimitExceeded(&'static str),
    InvalidData(&'static str),
    TrailingBytes(usize),
    Io(String),
}

impl fmt::Display for SnapshotError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::TooSmall => write!(f, "snapshot buffer too small"),
            Self::InvalidMagic => write!(f, "invalid SMSH magic header"),
            Self::UnsupportedVersion(v) => write!(f, "unsupported SMSH version {v}"),
            Self::ChecksumMismatch { expected, actual } => {
                write!(f, "SMSH checksum mismatch ({actual:#010x} != {expected:#010x})")
            }
            Self::Truncated => write!(f, "unexpected EOF while decoding SMSH snapshot"),
            Self::LimitExceeded(field) => write!(f, "SMSH OOM limit exceeded for {field}"),
            Self::InvalidData(msg) => write!(f, "invalid SMSH snapshot data: {msg}"),
            Self::TrailingBytes(n) => write!(f, "SMSH snapshot has {n} trailing bytes"),
            Self::Io(msg) => write!(f, "SMSH snapshot IO error: {msg}"),
        }
    }
}

impl std::error::Error for SnapshotError {}

struct Writer {
    buf: Vec<u8>,
}

impl Writer {
    fn with_capacity(cap: usize) -> Self {
        Self {
            buf: Vec::with_capacity(cap),
        }
    }

    fn u8(&mut self, v: u8) {
        self.buf.push(v);
    }

    fn bool(&mut self, v: bool) {
        self.buf.push(u8::from(v));
    }

    fn u16(&mut self, v: u16) {
        self.buf.extend_from_slice(&v.to_le_bytes());
    }

    fn u32(&mut self, v: u32) {
        self.buf.extend_from_slice(&v.to_le_bytes());
    }

    fn u64(&mut self, v: u64) {
        self.buf.extend_from_slice(&v.to_le_bytes());
    }

    fn f32(&mut self, v: f32) {
        self.buf.extend_from_slice(&v.to_le_bytes());
    }

    fn bytes(&mut self, b: &[u8]) {
        self.buf.extend_from_slice(b);
    }

    fn str_val(&mut self, s: &str) {
        let mut len = s.len().min(MAX_SNAP_STRING_BYTES);
        while len > 0 && !s.is_char_boundary(len) {
            len -= 1;
        }
        self.u32(len as u32);
        self.bytes(&s.as_bytes()[..len]);
    }

    fn scope(&mut self, scope: Scope) {
        let (tag, raw) = scope.to_wire();
        self.u8(tag);
        self.u16(raw);
    }

    fn finish(mut self) -> Vec<u8> {
        let csum = fnv1a_32(&self.buf);
        self.u32(csum);
        self.buf
    }
}

struct Reader<'a> {
    data: &'a [u8],
    pos: usize,
}

impl<'a> Reader<'a> {
    fn new(data: &'a [u8]) -> Self {
        Self { data, pos: 0 }
    }

    fn remaining(&self) -> usize {
        self.data.len().saturating_sub(self.pos)
    }

    fn take(&mut self, n: usize) -> Result<&'a [u8], SnapshotError> {
        if n > self.remaining() {
            return Err(SnapshotError::Truncated);
        }
        let s = &self.data[self.pos..self.pos + n];
        self.pos += n;
        Ok(s)
    }

    fn u8(&mut self) -> Result<u8, SnapshotError> {
        let b = self.take(1)?;
        Ok(b[0])
    }

    fn bool(&mut self) -> Result<bool, SnapshotError> {
        match self.u8()? {
            0 => Ok(false),
            1 => Ok(true),
            _ => Err(SnapshotError::InvalidData("invalid boolean byte")),
        }
    }

    fn u16(&mut self) -> Result<u16, SnapshotError> {
        let b = self.take(2)?;
        Ok(u16::from_le_bytes([b[0], b[1]]))
    }

    fn u32(&mut self) -> Result<u32, SnapshotError> {
        let b = self.take(4)?;
        Ok(u32::from_le_bytes([b[0], b[1], b[2], b[3]]))
    }

    fn u64(&mut self) -> Result<u64, SnapshotError> {
        let b = self.take(8)?;
        Ok(u64::from_le_bytes([
            b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7],
        ]))
    }

    fn f32_finite(&mut self) -> Result<f32, SnapshotError> {
        let b = self.take(4)?;
        let v = f32::from_le_bytes([b[0], b[1], b[2], b[3]]);
        if !v.is_finite() {
            return Err(SnapshotError::InvalidData("non-finite f32"));
        }
        Ok(v)
    }

    fn checked_count(
        &mut self,
        limit: usize,
        min_bytes_per_item: usize,
        field: &'static str,
    ) -> Result<usize, SnapshotError> {
        let n = self.u32()? as usize;
        if n > limit {
            return Err(SnapshotError::LimitExceeded(field));
        }
        let min_total = n
            .checked_mul(min_bytes_per_item)
            .ok_or(SnapshotError::LimitExceeded(field))?;
        if min_total > self.remaining() {
            return Err(SnapshotError::Truncated);
        }
        Ok(n)
    }

    fn str_val(&mut self) -> Result<String, SnapshotError> {
        let len = self.checked_count(MAX_SNAP_STRING_BYTES, 1, "string")?;
        let raw = self.take(len)?;
        String::from_utf8(raw.to_vec())
            .map_err(|_| SnapshotError::InvalidData("invalid UTF-8 string"))
    }

    fn scope(&mut self) -> Result<Scope, SnapshotError> {
        let tag = self.u8()?;
        let raw = self.u16()?;
        Scope::from_wire(tag, raw).ok_or(SnapshotError::InvalidData("invalid scope wire bits"))
    }

    fn i8_array<const N: usize>(&mut self) -> Result<[i8; N], SnapshotError> {
        let raw = self.take(N)?;
        let mut out = [0i8; N];
        for (dst, &b) in out.iter_mut().zip(raw.iter()) {
            *dst = b as i8;
        }
        Ok(out)
    }

    fn f32_array<const N: usize>(&mut self) -> Result<[f32; N], SnapshotError> {
        let mut out = [0.0f32; N];
        for slot in &mut out {
            *slot = self.f32_finite()?;
        }
        Ok(out)
    }
}

fn write_trust_cfg(w: &mut Writer, tc: TrustConfig) {
    w.bool(tc.enabled);
    w.f32(tc.accept_thresh);
    w.f32(tc.quarantine_peer_thresh);
    w.u32(tc.min_bad_for_quarantine);
    w.f32(tc.lr);
    w.f32(tc.anchor_decay);
    w.f32(tc.grad_clip);
    w.f32(tc.w_max);
    w.u32(tc.max_peers as u32);
}

fn read_trust_cfg(r: &mut Reader<'_>, version: u8) -> Result<TrustConfig, SnapshotError> {
    let enabled = r.bool()?;
    let accept_thresh = r.f32_finite()?;
    let quarantine_peer_thresh = r.f32_finite()?;
    let min_bad_for_quarantine = if version >= 4 { r.u32()?.max(1) } else { 2 };
    let lr = r.f32_finite()?;
    let anchor_decay = r.f32_finite()?;
    let grad_clip = r.f32_finite()?;
    let w_max = r.f32_finite()?;
    let max_peers = (r.u32()? as usize).clamp(1, MAX_SNAP_PEERS_PER_AGENT);
    Ok(TrustConfig {
        enabled,
        accept_thresh,
        quarantine_peer_thresh,
        min_bad_for_quarantine,
        lr,
        anchor_decay,
        grad_clip,
        w_max,
        max_peers,
    })
}

fn write_envelope_raw(w: &mut Writer, env: &GossipEnvelope) {
    w.bytes(&env.to_bytes());
}

fn read_envelope_raw(r: &mut Reader<'_>) -> Result<GossipEnvelope, SnapshotError> {
    let raw = r.take(ENVELOPE_BYTES)?;
    let mut arr = [0u8; ENVELOPE_BYTES];
    arr.copy_from_slice(raw);
    GossipEnvelope::from_bytes(&arr)
        .map_err(|_| SnapshotError::InvalidData("invalid 40-byte envelope"))
}

impl SenseMesh {
    /// Serialize the full mesh (topology, slots, read receipts, tombstones, local refutations,
    /// learned 152-trit 1.58-bit STE weights, directory with leases/file bindings, and payloads)
    /// into a checksummed `SMSH v3` buffer.
    pub fn save_snapshot_bytes(&self) -> Vec<u8> {
        let mut w = Writer::with_capacity(self.agents.len() * 1024 + self.payloads_len() * 96 + 256);

        // Header
        w.bytes(&SNAPSHOT_MAGIC);
        w.u8(SNAPSHOT_VERSION);
        w.u8(0u8);

        // MeshConfig
        w.u8(match self.cfg.coherence_mode {
            CoherenceMode::DirectoryPush => 0,
            CoherenceMode::GossipRetraction => 1,
        });
        w.bool(self.cfg.enable_mesi);
        w.bool(self.cfg.enable_trust);
        write_trust_cfg(&mut w, self.cfg.trust);
        w.bool(self.cfg.enable_2hop);
        w.bool(self.cfg.eager_local_engine);
        w.u32(self.cfg.local_engine_budget_bytes as u32);
        w.u32(self.cfg.agent_l1_capacity as u32);
        w.u32(self.cfg.tombstone_capacity as u32);
        w.u32(self.cfg.gossip_fanout as u32);
        w.u32(self.cfg.gossip_batch_size as u32);
        w.u32(self.cfg.retraction_fanout as u32);
        w.f32(self.cfg.query_sim_thresh);
        w.u8(self.cfg.immune_quorum_k);
        w.u64(self.cfg.keep_history_epochs);
        w.u32(self.cfg.auto_gc_dead_threshold as u32);
        w.u64(self.cfg.seed);

        // Mesh runtime state & telemetry
        w.u64(self.tick);
        w.u64(self.subset_cursor as u64);
        w.u64(self.rng.raw_state());
        w.u64(self.total_envelopes_sent);
        w.u64(self.total_envelopes_accepted);
        w.u64(self.total_stale_drops);
        w.u64(self.total_slander_drops);
        w.u64(self.total_slander_backfires);
        w.u64(self.total_gc_runs);
        w.u64(self.scope_audit.blocked_gossip);
        w.u64(self.scope_audit.blocked_queries);
        w.u64(self.scope_audit.blocked_2hop);
        w.u64(self.scope_audit.blocked_payload_fetches);

        // Agents
        w.u32(self.agents.len() as u32);
        for a in &self.agents {
            w.u32(a.identity.id.0);
            w.u16(a.identity.primary_group.0);
            let extra = a.identity.extra_groups();
            w.u32(extra.len() as u32);
            for &g in extra {
                w.u16(g.0);
            }

            // L1 40B slots
            w.u32(a.slots.len() as u32);
            for s in &a.slots {
                write_envelope_raw(&mut w, &s.env);
                w.u32(s.relay.0);
                w.u8(s.corroborations);
                w.u32(s.last_tick);
                w.bool(s.locally_verified);
            }

            // Private entries
            w.u32(a.private_entries.len() as u32);
            for p in &a.private_entries {
                w.u64(p.fact_key.0);
                w.u64(p.epoch);
                w.bytes(&p.bit_key);
                w.str_val(&p.payload);
                match &p.key_name {
                    Some(kn) => {
                        w.bool(true);
                        w.str_val(kn);
                    }
                    None => w.bool(false),
                }
            }

            // Read receipts (sorted deterministically by FactKey)
            let mut receipts: Vec<(u64, u64, Option<u64>)> = a
                .read_receipts
                .iter()
                .map(|(&fk, &(ep, ack_h))| (fk.0, ep, ack_h))
                .collect();
            receipts.sort_unstable_by_key(|x| x.0);
            w.u32(receipts.len() as u32);
            for (fk, ep, ack_h) in receipts {
                w.u64(fk);
                w.u64(ep);
                match ack_h {
                    Some(h) => {
                        w.bool(true);
                        w.u64(h);
                    }
                    None => w.bool(false),
                }
            }

            // Tombstones (sorted deterministically by key)
            let mut tombs: Vec<(u64, u64)> =
                a.tombstones.iter().map(|(fk, ep)| (fk.0, ep)).collect();
            tombs.sort_unstable();
            w.u32(a.tombstones.max_entries() as u32);
            w.u32(tombs.len() as u32);
            for (fk, ep) in tombs {
                w.u64(fk);
                w.u64(ep);
            }

            // Locally refuted (peer/Byzantine) tombstones (sorted deterministically by key)
            let mut refuted: Vec<(u64, u64)> =
                a.local_refuted.iter().map(|(fk, ep)| (fk.0, ep)).collect();
            refuted.sort_unstable();
            w.u32(a.local_refuted.max_entries() as u32);
            w.u32(refuted.len() as u32);
            for (fk, ep) in refuted {
                w.u64(fk);
                w.u64(ep);
            }

            // Retraction outbox
            w.u32(a.retraction_outbox.len() as u32);
            for env in &a.retraction_outbox {
                write_envelope_raw(&mut w, env);
            }

            // Neighbors
            w.u32(a.neighbors.len() as u32);
            for &nb in &a.neighbors {
                w.u32(nb.0);
            }

            // Cursors
            w.u64(a.gossip_cursor as u64);
            w.u64(a.next_private_epoch);

            // Learned 152-trit 1.58-bit STE TrustController state
            write_trust_cfg(&mut w, a.trust.config());
            let tw = a.trust.raw_weights();
            for &v in tw
                .wk_t
                .iter()
                .chain(tw.w1_t.iter())
                .chain(tw.w2_t.iter())
            {
                w.u8(v as u8);
            }
            for &v in tw
                .scales
                .iter()
                .chain(tw.b1.iter())
                .chain(tw.biases.iter())
                .chain(tw.wk_lat.iter())
                .chain(tw.w1_lat.iter())
                .chain(tw.w2_lat.iter())
            {
                w.f32(v);
            }
            let peers = a.trust.peers_slice();
            w.u32(peers.len() as u32);
            for p in peers {
                w.u32(p.peer.0);
                w.u16(p.ok_count);
                w.u16(p.bad_count);
                w.u16(p.recent_msgs);
                w.u32(p.last_tick);
            }
            w.u32(a.trust.key_neg_updates);
            w.u64(a.trust.total_ste_updates);
            w.u64(a.trust.total_evicted);
            w.u64(a.trust.total_accepted);
        }

        // FactDirectory (sorted deterministically by FactKey)
        w.u64(self.directory.global_epoch);
        w.u64(self.directory.total_invalidations);
        w.u64(self.directory.total_supersedes);
        w.u64(self.directory.total_retractions);
        let mut dir_lines: Vec<(FactKey, &crate::coherence::DirectoryLine)> =
            self.directory.iter().collect();
        dir_lines.sort_unstable_by_key(|(k, _)| k.0);
        w.u32(dir_lines.len() as u32);
        for (fk, line) in dir_lines {
            w.u64(fk.0);
            w.u32(line.owner.0);
            w.scope(line.scope);
            w.u64(line.current_epoch);
            w.bool(line.retracted);
            match line.lease_until_tick {
                Some(t) => {
                    w.bool(true);
                    w.u64(t);
                }
                None => w.bool(false),
            }
            match (&line.file_path, line.file_hash) {
                (Some(fp), Some(fh)) => {
                    w.bool(true);
                    w.str_val(fp);
                    w.u64(fh);
                }
                _ => w.bool(false),
            }
            match line.file_dirty_new_hash {
                Some(dh) => {
                    w.bool(true);
                    w.u64(dh);
                }
                None => w.bool(false),
            }
            match &line.key_name {
                Some(kn) => {
                    w.bool(true);
                    w.str_val(kn);
                }
                None => w.bool(false),
            }
            let sharers = line.sharers();
            w.u32(sharers.len() as u32);
            for &s in sharers {
                w.u32(s.0);
            }
        }

        // PayloadStore (sorted deterministically by (fact_key, epoch, origin))
        let mut payloads: Vec<((u64, u64, AgentId), &StoredFact)> = self.payloads_iter().collect();
        payloads.sort_unstable_by_key(|(k, _)| *k);
        w.u32(payloads.len() as u32);
        for ((fk, ep, orig), fact) in payloads {
            w.u64(fk);
            w.u64(ep);
            w.u32(orig.0);
            w.scope(fact.scope);
            w.bytes(&fact.bit_key);
            w.str_val(&fact.payload);
        }

        w.finish()
    }

    /// Restore a [`SenseMesh`] from an `SMSH v3` binary buffer after verifying magic, version,
    /// FNV-1a 32-bit checksum, and strict OOM bounds.
    pub fn load_snapshot_bytes(data: &[u8]) -> Result<Self, SnapshotError> {
        if data.len() < 10 {
            return Err(SnapshotError::TooSmall);
        }
        if data[0..4] != SNAPSHOT_MAGIC {
            return Err(SnapshotError::InvalidMagic);
        }
        let version = data[4];
        if version != 3 && version != SNAPSHOT_VERSION {
            return Err(SnapshotError::UnsupportedVersion(version));
        }
        let body_len = data.len() - 4;
        let expected = u32::from_le_bytes([
            data[body_len],
            data[body_len + 1],
            data[body_len + 2],
            data[body_len + 3],
        ]);
        let actual = fnv1a_32(&data[..body_len]);
        if actual != expected {
            return Err(SnapshotError::ChecksumMismatch { expected, actual });
        }

        let mut r = Reader::new(&data[..body_len]);
        let _hdr = r.take(6)?; // magic + version + flags

        let coherence_mode = match r.u8()? {
            0 => CoherenceMode::DirectoryPush,
            1 => CoherenceMode::GossipRetraction,
            _ => return Err(SnapshotError::InvalidData("invalid coherence_mode")),
        };
        let enable_mesi = r.bool()?;
        let enable_trust = r.bool()?;
        let trust_cfg = read_trust_cfg(&mut r, version)?;
        let enable_2hop = r.bool()?;
        let eager_local_engine = r.bool()?;
        let local_engine_budget_bytes = r.u32()? as usize;
        let agent_l1_capacity = (r.u32()? as usize).clamp(1, MAX_SNAP_SLOTS_PER_AGENT);
        let tombstone_capacity = (r.u32()? as usize).clamp(8, MAX_SNAP_TOMBSTONES);
        let gossip_fanout = (r.u32()? as usize).max(1);
        let gossip_batch_size = (r.u32()? as usize).max(1);
        let retraction_fanout = (r.u32()? as usize).max(1);
        let query_sim_thresh = r.f32_finite()?;
        let immune_quorum_k = r.u8()?;
        let keep_history_epochs = r.u64()?;
        let auto_gc_dead_threshold = r.u32()? as usize;
        let seed = r.u64()?;

        let cfg = MeshConfig {
            coherence_mode,
            enable_mesi,
            enable_trust,
            trust: trust_cfg,
            enable_2hop,
            eager_local_engine,
            local_engine_budget_bytes,
            agent_l1_capacity,
            tombstone_capacity,
            gossip_fanout,
            gossip_batch_size,
            retraction_fanout,
            query_sim_thresh,
            immune_quorum_k,
            keep_history_epochs,
            auto_gc_dead_threshold,
            seed,
        };

        let tick = r.u64()?;
        let subset_cursor = r.u64()? as usize;
        let rng = DeterministicRng::from_raw_state(r.u64()?);
        let total_envelopes_sent = r.u64()?;
        let total_envelopes_accepted = r.u64()?;
        let total_stale_drops = r.u64()?;
        let total_slander_drops = r.u64()?;
        let total_slander_backfires = r.u64()?;
        let total_gc_runs = r.u64()?;
        let scope_audit = ScopeAudit {
            blocked_gossip: r.u64()?,
            blocked_queries: r.u64()?,
            blocked_2hop: r.u64()?,
            blocked_payload_fetches: r.u64()?,
        };

        // Agents
        let n_agents = r.checked_count(MAX_SNAP_AGENTS, 16, "agents")?;
        let mut agents = Vec::with_capacity(n_agents);
        for expected_idx in 0..n_agents {
            let id = AgentId(r.u32()?);
            if id.0 as usize != expected_idx {
                return Err(SnapshotError::InvalidData("non-sequential agent id"));
            }
            let primary_raw = r.u16()?;
            let primary_group = GroupId::new(primary_raw)
                .ok_or(SnapshotError::InvalidData("reserved primary group id"))?;
            let n_extra = r.checked_count(MAX_SNAP_EXTRA_GROUPS, 2, "extra_groups")?;
            let mut extra = Vec::with_capacity(n_extra);
            for _ in 0..n_extra {
                let g = GroupId::new(r.u16()?)
                    .ok_or(SnapshotError::InvalidData("reserved extra group id"))?;
                extra.push(g);
            }
            let identity = AgentIdentity::new(id, primary_group).with_extra_groups(&extra);

            let n_slots = r.checked_count(MAX_SNAP_SLOTS_PER_AGENT, 50, "slots")?;
            let mut slots = Vec::with_capacity(n_slots);
            for _ in 0..n_slots {
                let env = read_envelope_raw(&mut r)?;
                let relay = AgentId(r.u32()?);
                let corroborations = r.u8()?;
                let last_tick = r.u32()?;
                let locally_verified = r.bool()?;
                slots.push(AgentSlot {
                    env,
                    relay,
                    corroborations,
                    last_tick,
                    locally_verified,
                });
            }

            let n_priv = r.checked_count(MAX_SNAP_SLOTS_PER_AGENT, 36, "private_entries")?;
            let mut private_entries = Vec::with_capacity(n_priv);
            for _ in 0..n_priv {
                let fk = FactKey(r.u64()?);
                let epoch = r.u64()?;
                let bk_slice = r.take(BIT_KEY_BYTES)?;
                let mut bit_key = [0u8; BIT_KEY_BYTES];
                bit_key.copy_from_slice(bk_slice);
                let payload: Arc<str> = r.str_val()?.into();
                let key_name: Option<Arc<str>> = if version >= 4 && r.bool()? {
                    Some(r.str_val()?.into())
                } else {
                    None
                };
                private_entries.push(PrivateEntry {
                    fact_key: fk,
                    epoch,
                    bit_key,
                    payload,
                    key_name,
                });
            }

            let n_receipts = r.checked_count(MAX_SNAP_RECEIPTS_PER_AGENT, 17, "read_receipts")?;
            let mut read_receipts = HashMap::with_capacity(n_receipts);
            for _ in 0..n_receipts {
                let fk = FactKey(r.u64()?);
                let ep = r.u64()?;
                let ack_h = if r.bool()? { Some(r.u64()?) } else { None };
                read_receipts.insert(fk, (ep, ack_h));
            }

            let tomb_cap = (r.u32()? as usize).clamp(8, MAX_SNAP_TOMBSTONES);
            let n_tombs = r.checked_count(MAX_SNAP_TOMBSTONES, 16, "tombstones")?;
            let mut tombstones = TombstoneTable::new(tomb_cap);
            for _ in 0..n_tombs {
                let fk = FactKey(r.u64()?);
                let ep = r.u64()?;
                tombstones.record(fk, ep);
            }

            let refuted_cap = (r.u32()? as usize).clamp(8, MAX_SNAP_TOMBSTONES);
            let n_refuted = r.checked_count(MAX_SNAP_TOMBSTONES, 16, "local_refuted")?;
            let mut local_refuted = TombstoneTable::new(refuted_cap);
            for _ in 0..n_refuted {
                let fk = FactKey(r.u64()?);
                let ep = r.u64()?;
                local_refuted.record(fk, ep);
            }

            let n_outbox = r.checked_count(MAX_SNAP_OUTBOX, ENVELOPE_BYTES, "outbox")?;
            let mut retraction_outbox = Vec::with_capacity(n_outbox);
            for _ in 0..n_outbox {
                retraction_outbox.push(read_envelope_raw(&mut r)?);
            }

            let n_nbs = r.checked_count(MAX_SNAP_NEIGHBORS, 4, "neighbors")?;
            let mut neighbors = Vec::with_capacity(n_nbs);
            for _ in 0..n_nbs {
                let nb = AgentId(r.u32()?);
                if (nb.0 as usize) >= n_agents {
                    return Err(SnapshotError::InvalidData("neighbor id out of range"));
                }
                neighbors.push(nb);
            }

            let gossip_cursor = r.u64()? as usize;
            let next_private_epoch = r.u64()?;

            // Restore learned 152-trit 1.58-bit STE TrustController
            let tc = read_trust_cfg(&mut r, version)?;
            let wk_t = r.i8_array::<TRUST_KEY_DIM>()?;
            let w1_t = r.i8_array::<{ TRUST_HIDDEN_DIM * TRUST_KEY_DIM }>()?;
            let w2_t = r.i8_array::<TRUST_HIDDEN_DIM>()?;
            let scales = r.f32_array::<3>()?;
            let b1 = r.f32_array::<TRUST_HIDDEN_DIM>()?;
            let biases = r.f32_array::<2>()?;
            let wk_lat = r.f32_array::<TRUST_KEY_DIM>()?;
            let w1_lat = r.f32_array::<{ TRUST_HIDDEN_DIM * TRUST_KEY_DIM }>()?;
            let w2_lat = r.f32_array::<TRUST_HIDDEN_DIM>()?;

            let n_peers = r.checked_count(MAX_SNAP_PEERS_PER_AGENT, 14, "peers")?;
            let mut peers = Vec::with_capacity(n_peers);
            for _ in 0..n_peers {
                peers.push(PeerTrustRecord {
                    peer: AgentId(r.u32()?),
                    ok_count: r.u16()?,
                    bad_count: r.u16()?,
                    recent_msgs: r.u16()?,
                    last_tick: r.u32()?,
                });
            }
            let key_neg_updates = r.u32()?;
            let total_ste_updates = r.u64()?;
            let total_evicted = r.u64()?;
            let total_accepted = r.u64()?;

            let trust = TrustController::from_restored(
                tc,
                wk_t,
                w1_t,
                w2_t,
                scales,
                b1,
                biases,
                wk_lat,
                w1_lat,
                w2_lat,
                peers,
                key_neg_updates,
                total_ste_updates,
                total_evicted,
                total_accepted,
            )
            .ok_or(SnapshotError::InvalidData(
                "non-ternary or non-finite trust weights",
            ))?;

            agents.push(AgentNode::from_snapshot_parts(
                identity,
                slots,
                private_entries,
                read_receipts,
                tombstones,
                local_refuted,
                retraction_outbox,
                neighbors,
                trust,
                gossip_cursor,
                next_private_epoch,
                cfg.eager_local_engine,
                cfg.local_engine_budget_bytes,
            ));
        }

        // FactDirectory
        let mut directory = FactDirectory::new();
        directory.global_epoch = r.u64()?;
        directory.total_invalidations = r.u64()?;
        directory.total_supersedes = r.u64()?;
        directory.total_retractions = r.u64()?;
        let n_lines = r.checked_count(MAX_SNAP_DIR_LINES, 31, "directory_lines")?;
        for _ in 0..n_lines {
            let fk = FactKey(r.u64()?);
            let owner = AgentId(r.u32()?);
            let scope = r.scope()?;
            if scope == Scope::Private {
                return Err(SnapshotError::InvalidData("private scope in directory"));
            }
            let current_epoch = r.u64()?;
            let retracted = r.bool()?;
            let lease_until_tick = if r.bool()? { Some(r.u64()?) } else { None };
            let (file_path, file_hash) = if r.bool()? {
                let fp: Arc<str> = r.str_val()?.into();
                let fh = r.u64()?;
                (Some(fp), Some(fh))
            } else {
                (None, None)
            };
            let file_dirty_new_hash = if r.bool()? { Some(r.u64()?) } else { None };
            let key_name: Option<Arc<str>> = if version >= 4 && r.bool()? {
                Some(r.str_val()?.into())
            } else {
                None
            };
            let n_sharers = r.checked_count(MAX_SNAP_AGENTS, 4, "sharers")?;
            let mut sharers = Vec::with_capacity(n_sharers);
            for _ in 0..n_sharers {
                sharers.push(AgentId(r.u32()?));
            }
            directory.insert_restored(
                fk,
                DirectoryLine::from_parts(
                    owner,
                    scope,
                    current_epoch,
                    retracted,
                    lease_until_tick,
                    file_path,
                    file_hash,
                    file_dirty_new_hash,
                    key_name,
                    sharers,
                ),
            );
        }

        // PayloadStore
        let n_payloads = r.checked_count(MAX_SNAP_PAYLOADS, 43, "payloads")?;
        let mut payload_records = HashMap::with_capacity(n_payloads);
        for _ in 0..n_payloads {
            let fk = r.u64()?;
            let ep = r.u64()?;
            let origin = AgentId(r.u32()?);
            let scope = r.scope()?;
            if scope == Scope::Private {
                return Err(SnapshotError::InvalidData("private scope in payload store"));
            }
            let bk_slice = r.take(BIT_KEY_BYTES)?;
            let mut bit_key = [0u8; BIT_KEY_BYTES];
            bit_key.copy_from_slice(bk_slice);
            let payload: Arc<str> = r.str_val()?.into();
            payload_records.insert(
                (fk, ep, origin),
                StoredFact {
                    payload,
                    origin,
                    scope,
                    bit_key,
                },
            );
        }

        if r.remaining() != 0 {
            return Err(SnapshotError::TrailingBytes(r.remaining()));
        }

        Ok(SenseMesh::from_snapshot_parts(
            cfg,
            agents,
            directory,
            payload_records,
            rng,
            tick,
            subset_cursor,
            total_envelopes_sent,
            total_envelopes_accepted,
            total_stale_drops,
            total_slander_drops,
            total_slander_backfires,
            total_gc_runs,
            scope_audit,
        ))
    }

    /// Atomically write an `SMSH v2` snapshot to disk (`write tmp -> rename`).
    #[cfg(not(target_arch = "wasm32"))]
    pub fn save_to_file(&self, path: impl AsRef<std::path::Path>) -> Result<(), SnapshotError> {
        let target = path.as_ref();
        let bytes = self.save_snapshot_bytes();
        let pid = std::process::id();
        let tmp_name = format!(
            "{}.tmp.{pid}",
            target
                .file_name()
                .and_then(|n| n.to_str())
                .unwrap_or("sense_mesh")
        );
        let tmp_path = target.with_file_name(tmp_name);
        std::fs::write(&tmp_path, &bytes).map_err(|e| SnapshotError::Io(e.to_string()))?;
        std::fs::rename(&tmp_path, target).map_err(|e| {
            let _ = std::fs::remove_file(&tmp_path);
            SnapshotError::Io(e.to_string())
        })
    }

    /// Load and verify an `SMSH v2` snapshot from disk.
    #[cfg(not(target_arch = "wasm32"))]
    pub fn load_from_file(path: impl AsRef<std::path::Path>) -> Result<Self, SnapshotError> {
        let bytes = std::fs::read(path.as_ref()).map_err(|e| SnapshotError::Io(e.to_string()))?;
        Self::load_snapshot_bytes(&bytes)
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    use super::*;
    use crate::gossip::DeterministicRng;

    #[test]
    fn smsh_v2_roundtrip_preserves_queries_privacy_and_ste_trust_weights() {
        let mut mesh = SenseMesh::new(MeshConfig {
            seed: 4242,
            ..MeshConfig::default()
        });
        for i in 0..24 {
            mesh.add_agent(GroupId((i % 3) as u16)).unwrap();
        }
        mesh.build_small_world_topology(4, 2);

        let mut rng = DeterministicRng::new(4242);
        let v_pub = rng.next_unit_vec();
        let v_grp = rng.next_unit_vec();
        let v_priv = rng.next_unit_vec();
        let v_bad = rng.next_unit_vec();

        let k_pub = FactKey::from_name("snap:public");
        let k_grp = FactKey::from_name("snap:group0");
        let k_priv = FactKey::from_name("snap:priv0");
        let k_bad = FactKey::from_name("snap:byz");

        mesh.write(AgentId(0), k_pub, Scope::Public, &v_pub, "public payload")
            .unwrap();
        mesh.write(
            AgentId(0),
            k_grp,
            Scope::Group(GroupId(0)),
            &v_grp,
            "group 0 payload",
        )
        .unwrap();
        mesh.write(AgentId(0), k_priv, Scope::Private, &v_priv, "private note")
            .unwrap();
        mesh.inject_byzantine_claim(AgentId(23), k_bad, Scope::Public, &v_bad, "fake claim", 1)
            .unwrap();

        for _ in 0..8 {
            mesh.tick_gossip();
        }
        // Train agent 1's 1.58-bit STE trust model causally against liar 23
        for a in 0..23u32 {
            let _ = mesh.report_verification(AgentId(a), k_bad, 1, false);
            let _ = mesh.report_verification(AgentId(a), k_pub, 1, true);
        }

        let snap = mesh.save_snapshot_bytes();
        assert_eq!(&snap[0..4], b"SMSH");
        assert_eq!(snap[4], SNAPSHOT_VERSION);

        // Legacy SMSH v1 header returns clean UnsupportedVersion(1)
        let mut legacy = snap.clone();
        legacy[4] = 1;
        assert_eq!(
            SenseMesh::load_snapshot_bytes(&legacy).unwrap_err(),
            SnapshotError::UnsupportedVersion(1)
        );

        let mut restored = SenseMesh::load_snapshot_bytes(&snap).unwrap();
        assert_eq!(mesh.agent_count(), restored.agent_count());
        assert_eq!(mesh.current_tick(), restored.current_tick());

        // Queries and trust scores match bit-for-bit after reload
        for i in 0..24u32 {
            let aid = AgentId(i);
            let h1 = mesh.query_agent(aid, &v_pub, 3).unwrap();
            let h2 = restored.query_agent(aid, &v_pub, 3).unwrap();
            assert_eq!(h1.len(), h2.len());
            if !h1.is_empty() {
                assert_eq!(h1[0].fact_key, h2[0].fact_key);
                assert_eq!(h1[0].payload, h2[0].payload);
            }
            assert_eq!(
                mesh.peer_trust_score(aid, AgentId(23)),
                restored.peer_trust_score(aid, AgentId(23))
            );
        }
        // Private fact preserved strictly for AgentId(0)
        assert!(!restored.query_agent(AgentId(0), &v_priv, 3).unwrap().is_empty());
        assert!(restored.query_agent(AgentId(1), &v_priv, 3).unwrap().is_empty());

        // Torture: every truncation must return Err cleanly (0 panics)
        for cut in (0..snap.len()).step_by((snap.len() / 64).max(1)) {
            assert!(SenseMesh::load_snapshot_bytes(&snap[..cut]).is_err());
        }
        assert!(SenseMesh::load_snapshot_bytes(&snap[..snap.len() - 1]).is_err());

        // Torture: bit flips anywhere must trigger ChecksumMismatch
        for pos in (0..snap.len()).step_by((snap.len() / 32).max(1)) {
            let mut bad = snap.clone();
            bad[pos] ^= 0x10;
            let err = SenseMesh::load_snapshot_bytes(&bad).unwrap_err();
            assert!(
                matches!(
                    err,
                    SnapshotError::ChecksumMismatch { .. }
                        | SnapshotError::InvalidMagic
                        | SnapshotError::UnsupportedVersion(_)
                ),
                "unexpected error on bit flip at {pos}: {err:?}"
            );
        }

        // Torture: malicious OOM agent count bomb with valid checksum -> LimitExceeded
        let mut empty_mesh = SenseMesh::new(MeshConfig::default());
        let empty_snap = empty_mesh.save_snapshot_bytes();
        // In an empty SMSH v3 mesh, agents count (0u32) is located right before:
        // dir.global_epoch(8) + dir_counters(24) + n_lines(4) + n_payloads(4) + csum(4)
        let agent_count_offset = empty_snap.len() - 4 - 4 - 4 - 24 - 8 - 4;
        let mut oom_bomb = empty_snap[..empty_snap.len() - 4].to_vec();
        oom_bomb[agent_count_offset..agent_count_offset + 4]
            .copy_from_slice(&u32::MAX.to_le_bytes());
        let bomb_csum = fnv1a_32(&oom_bomb);
        oom_bomb.extend_from_slice(&bomb_csum.to_le_bytes());
        assert_eq!(
            SenseMesh::load_snapshot_bytes(&oom_bomb).unwrap_err(),
            SnapshotError::LimitExceeded("agents")
        );

        // Torture: trailing garbage with valid checksum -> TrailingBytes
        let mut trailing = snap[..snap.len() - 4].to_vec();
        trailing.push(0xAB);
        let c = fnv1a_32(&trailing);
        trailing.extend_from_slice(&c.to_le_bytes());
        assert_eq!(
            SenseMesh::load_snapshot_bytes(&trailing).unwrap_err(),
            SnapshotError::TrailingBytes(1)
        );
        let _ = &mut empty_mesh;
    }

    #[test]
    fn smsh_v2_atomic_file_roundtrip() {
        let mut mesh = SenseMesh::new(MeshConfig::default());
        mesh.add_agent(GroupId(0)).unwrap();
        let mut rng = DeterministicRng::new(9);
        let v = rng.next_unit_vec();
        mesh.write(AgentId(0), FactKey::from_name("file:k"), Scope::Public, &v, "ok")
            .unwrap();

        let path = std::env::temp_dir().join(format!(
            "sense_mesh_snap_test_{}.smsh",
            std::process::id()
        ));
        mesh.save_to_file(&path).unwrap();
        let mut loaded = SenseMesh::load_from_file(&path).unwrap();
        let _ = std::fs::remove_file(&path);

        let hits = loaded.query_agent(AgentId(0), &v, 3).unwrap();
        assert_eq!(hits.len(), 1);
        assert_eq!(hits[0].payload.as_ref(), "ok");
    }

    #[test]
    fn smsh_v2_truncates_oversized_multibyte_utf8_cleanly_and_preserves_local_refuted() {
        let mut mesh = SenseMesh::new(MeshConfig {
            seed: 777,
            ..MeshConfig::default()
        });
        let a0 = mesh.add_agent(GroupId(0)).unwrap();
        let a1 = mesh.add_agent(GroupId(0)).unwrap();
        let liar = mesh.add_agent(GroupId(0)).unwrap();
        mesh.connect_peers(a0, a1).unwrap();
        mesh.connect_peers(liar, a1).unwrap();

        // Build >64 KB multibyte UTF-8 payload (Cyrillic + 4-byte emoji straddling the 65536 boundary)
        let chunk = "проверка_UTF8_границы_🚀_";
        let mut huge = String::with_capacity(MAX_SNAP_STRING_BYTES + 256);
        while huge.len() <= MAX_SNAP_STRING_BYTES + 64 {
            huge.push_str(chunk);
        }
        assert!(huge.len() > MAX_SNAP_STRING_BYTES);

        let mut rng = DeterministicRng::new(777);
        let v_ok = rng.next_unit_vec();
        let v_bad = rng.next_unit_vec();
        let k_utf8 = FactKey::from_name("snap:utf8_64k");
        let k_bad = FactKey::from_name("snap:refuted_fake");

        mesh.write(a0, k_utf8, Scope::Public, &v_ok, huge).unwrap();
        mesh.inject_byzantine_claim(liar, k_bad, Scope::Public, &v_bad, "bad rumor", 1)
            .unwrap();
        for _ in 0..4 {
            mesh.tick_gossip();
        }
        // Agent 1 refutes k_bad -> enters a1.local_refuted
        let _ = mesh.report_verification(a1, k_bad, 1, false);
        assert!(mesh.agent_has_live_fact(a1, k_bad).is_none());

        let bytes = mesh.save_snapshot_bytes();
        let mut restored = SenseMesh::load_snapshot_bytes(&bytes).unwrap();

        // Oversized UTF-8 string decoded cleanly without InvalidData
        let hits = restored.query_agent(a0, &v_ok, 3).unwrap();
        let utf8_hit = hits
            .iter()
            .find(|h| h.fact_key == k_utf8)
            .expect("expected k_utf8 in restored query hits");
        assert!(utf8_hit.payload.len() <= MAX_SNAP_STRING_BYTES);
        assert!(utf8_hit.payload.starts_with("проверка_UTF8"));

        // After restart, re-gossiping the same refuted fake must still be blocked by local_refuted
        for _ in 0..6 {
            restored.tick_gossip();
        }
        assert!(
            restored.agent_has_live_fact(a1, k_bad).is_none(),
            "refuted fake resurrected on agent 1 after snapshot restore"
        );
    }
}
