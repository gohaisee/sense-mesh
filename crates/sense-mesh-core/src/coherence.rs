//! MESI cache coherence protocol, central sharer directory, and per-agent tombstone tables.
//!
//! Supports two coherence protocols over the same 40-byte `GossipEnvelope` format:
//! 1. [`CoherenceMode::DirectoryPush`]: immediate invalidation push to every tracked sharer
//!    (ideal for coordinated agent swarms such as multi-service IDE coding teams).
//! 2. [`CoherenceMode::GossipRetraction`]: decentralized epidemic retraction with bounded
//!    per-agent tombstone tables and anti-entropy snoop counter-invalidations (ideal for
//!    peer-to-peer NPC worlds and disconnected swarms).

use std::collections::HashMap;

use crate::gossip::FactKey;
use crate::scope::{AgentId, Scope};

/// Cache line state modeled after the CPU MESI coherence protocol.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum MesiState {
    /// Line has been invalidated by a newer epoch (`retract` or `supersede`).
    Invalid = 0,
    /// Clean copy replicated across two or more agents.
    Shared = 1,
    /// Clean copy held only by the authoring agent.
    Exclusive = 2,
    /// Authoritative locally updated copy awaiting sharing.
    Modified = 3,
}

impl MesiState {
    #[inline]
    pub const fn from_bits(bits: u8) -> Self {
        match bits & 0x03 {
            1 => Self::Shared,
            2 => Self::Exclusive,
            3 => Self::Modified,
            _ => Self::Invalid,
        }
    }

    #[inline]
    pub const fn is_valid(self) -> bool {
        !matches!(self, Self::Invalid)
    }
}

/// Coherence invalidation delivery strategy.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CoherenceMode {
    /// Directory tracks active sharers and pushes invalidations directly on `retract`/`supersede`.
    DirectoryPush,
    /// Decentralized epidemic retraction using high-fanout 40-byte tombstones and snoop counters.
    GossipRetraction,
}

/// Directory metadata for a single logical fact line.
#[derive(Debug, Clone)]
pub struct DirectoryLine {
    pub owner: AgentId,
    pub scope: Scope,
    pub current_epoch: u64,
    pub retracted: bool,
    sharers: Vec<AgentId>,
}

impl DirectoryLine {
    pub(crate) fn from_parts(
        owner: AgentId,
        scope: Scope,
        current_epoch: u64,
        retracted: bool,
        mut sharers: Vec<AgentId>,
    ) -> Self {
        sharers.sort_unstable();
        sharers.dedup();
        Self {
            owner,
            scope,
            current_epoch,
            retracted,
            sharers,
        }
    }

    /// Register an agent as holding a shared copy of this line (sorted unique list).
    #[inline]
    pub fn add_sharer(&mut self, agent: AgentId) {
        if let Err(pos) = self.sharers.binary_search(&agent) {
            self.sharers.insert(pos, agent);
        }
    }

    #[inline]
    pub fn sharers(&self) -> &[AgentId] {
        &self.sharers
    }
}

/// Authoritative MESI directory mapping `FactKey` -> owner, epoch, scope, and active sharers.
#[derive(Debug, Clone, Default)]
pub struct FactDirectory {
    lines: HashMap<u64, DirectoryLine>,
    pub total_invalidations: u64,
    pub total_supersedes: u64,
    pub total_retractions: u64,
}

impl FactDirectory {
    pub fn new() -> Self {
        Self::default()
    }

    #[inline]
    pub fn get(&self, key: FactKey) -> Option<&DirectoryLine> {
        self.lines.get(&key.0)
    }

    #[inline]
    pub fn line_count(&self) -> usize {
        self.lines.len()
    }

    /// Iterate over all directory lines (used for deterministic snapshotting).
    pub fn iter(&self) -> impl Iterator<Item = (FactKey, &DirectoryLine)> {
        self.lines.iter().map(|(&k, v)| (FactKey(k), v))
    }

    /// Insert a restored directory line during snapshot load.
    pub(crate) fn insert_restored(&mut self, key: FactKey, line: DirectoryLine) {
        self.lines.insert(key.0, line);
    }

    /// Prune excess retracted lines that have no remaining live/payload references so
    /// directory RAM stays bounded across long-running workloads.
    pub fn prune_retracted<F>(&mut self, retain_retracted: usize, has_payload: F) -> usize
    where
        F: Fn(FactKey) -> bool,
    {
        let mut retracted_keys: Vec<(u64, u64)> = self
            .lines
            .iter()
            .filter(|&(&k, l)| l.retracted && l.sharers.is_empty() && !has_payload(FactKey(k)))
            .map(|(&k, l)| (l.current_epoch, k))
            .collect();
        if retracted_keys.len() <= retain_retracted {
            return 0;
        }
        retracted_keys.sort_unstable();
        let remove_n = retracted_keys.len() - retain_retracted;
        let mut removed = 0usize;
        for &(_, k) in retracted_keys.iter().take(remove_n) {
            if self.lines.remove(&k).is_some() {
                removed += 1;
            }
        }
        if self.lines.capacity() > self.lines.len().saturating_mul(4).saturating_add(256) {
            self.lines.shrink_to_fit();
        }
        removed
    }

    /// Register a new write (or owner update) and return `(new_epoch, previous_sharers_to_invalidate)`.
    ///
    /// Non-owners cannot overwrite an existing authoritative line (returns `None`).
    pub fn register_write(
        &mut self,
        key: FactKey,
        author: AgentId,
        scope: Scope,
    ) -> Option<(u64, Vec<AgentId>)> {
        if let Some(line) = self.lines.get_mut(&key.0) {
            if line.owner != author {
                return None;
            }
            line.current_epoch = line.current_epoch.saturating_add(1);
            line.retracted = false;
            line.scope = scope;
            let stale_sharers: Vec<AgentId> = line
                .sharers
                .iter()
                .copied()
                .filter(|&a| a != author)
                .collect();
            line.sharers.clear();
            line.sharers.push(author);
            self.total_supersedes = self.total_supersedes.saturating_add(1);
            self.total_invalidations = self
                .total_invalidations
                .saturating_add(stale_sharers.len() as u64);
            Some((line.current_epoch, stale_sharers))
        } else {
            let line = DirectoryLine {
                owner: author,
                scope,
                current_epoch: 1,
                retracted: false,
                sharers: vec![author],
            };
            self.lines.insert(key.0, line);
            Some((1, Vec::new()))
        }
    }

    /// Record that `agent` now caches `(key, epoch)` in `Shared` state.
    pub fn record_sharer(&mut self, key: FactKey, epoch: u64, agent: AgentId) {
        if let Some(line) = self.lines.get_mut(&key.0)
            && !line.retracted
            && line.current_epoch == epoch
        {
            line.add_sharer(agent);
        }
    }

    /// Retract a fact line owned by `author`, returning `(tombstone_epoch, scope, sharers_to_invalidate)`.
    pub fn retract(
        &mut self,
        key: FactKey,
        author: AgentId,
    ) -> Option<(u64, Scope, Vec<AgentId>)> {
        let line = self.lines.get_mut(&key.0)?;
        if line.owner != author {
            return None;
        }
        line.current_epoch = line.current_epoch.saturating_add(1);
        line.retracted = true;
        let epoch = line.current_epoch;
        let scope = line.scope;
        let affected = core::mem::take(&mut line.sharers);
        self.total_retractions = self.total_retractions.saturating_add(1);
        self.total_invalidations = self
            .total_invalidations
            .saturating_add(affected.len() as u64);
        Some((epoch, scope, affected))
    }

    /// Approximate RAM footprint of the directory in bytes.
    pub fn approx_bytes(&self) -> usize {
        let base = self.lines.len() * (core::mem::size_of::<u64>() + core::mem::size_of::<DirectoryLine>());
        let sharers: usize = self
            .lines
            .values()
            .map(|l| l.sharers.capacity() * core::mem::size_of::<AgentId>())
            .sum();
        base + sharers
    }
}

/// Bounded per-agent tombstone table mapping `FactKey -> highest invalidated epoch`.
///
/// Allocates zero heap memory until the first retraction or supersede is observed.
#[derive(Debug, Clone)]
pub struct TombstoneTable {
    entries: HashMap<u64, u64>,
    max_entries: usize,
}

impl TombstoneTable {
    #[inline]
    pub fn new(max_entries: usize) -> Self {
        Self {
            entries: HashMap::new(),
            max_entries: max_entries.max(8),
        }
    }

    /// Record that all versions of `key` with `epoch <= invalidated_epoch` are invalid.
    /// Returns `true` if this advances the local tombstone watermark.
    pub fn record(&mut self, key: FactKey, invalidated_epoch: u64) -> bool {
        if let Some(cur) = self.entries.get_mut(&key.0) {
            if invalidated_epoch > *cur {
                *cur = invalidated_epoch;
                return true;
            }
            return false;
        }
        if self.entries.len() >= self.max_entries {
            // Evict the entry with the smallest epoch (deterministic tie-break by key).
            if let Some((&evict_k, _)) = self
                .entries
                .iter()
                .min_by(|(ka, ea), (kb, eb)| ea.cmp(eb).then_with(|| ka.cmp(kb)))
            {
                self.entries.remove(&evict_k);
            }
        }
        self.entries.insert(key.0, invalidated_epoch);
        true
    }

    /// Returns `true` if `(key, epoch)` is superseded or retracted by a recorded tombstone.
    #[inline]
    pub fn is_stale(&self, key: FactKey, epoch: u64) -> bool {
        self.entries
            .get(&key.0)
            .is_some_and(|&tomb_epoch| epoch <= tomb_epoch)
    }

    /// Return the highest invalidated epoch for `key`, if any.
    #[inline]
    pub fn epoch_of(&self, key: FactKey) -> Option<u64> {
        self.entries.get(&key.0).copied()
    }

    #[inline]
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    #[inline]
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    pub fn approx_bytes(&self) -> usize {
        self.entries.capacity() * 20
    }

    pub fn iter(&self) -> impl Iterator<Item = (FactKey, u64)> + '_ {
        self.entries.iter().map(|(&k, &e)| (FactKey(k), e))
    }

    #[inline]
    pub fn max_entries(&self) -> usize {
        self.max_entries
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    use super::*;

    #[test]
    fn directory_tracks_sharers_and_invalidates_on_supersede_and_retract() {
        let mut dir = FactDirectory::new();
        let k = FactKey::from_name("contract:orders:v1");
        let (ep1, inv1) = dir.register_write(k, AgentId(1), Scope::Public).unwrap();
        assert_eq!(ep1, 1);
        assert!(inv1.is_empty());

        // Non-owner cannot hijack the line.
        assert!(dir.register_write(k, AgentId(99), Scope::Public).is_none());

        dir.record_sharer(k, 1, AgentId(2));
        dir.record_sharer(k, 1, AgentId(3));
        dir.record_sharer(k, 1, AgentId(2)); // idempotent

        let (ep2, inv2) = dir.register_write(k, AgentId(1), Scope::Public).unwrap();
        assert_eq!(ep2, 2);
        assert_eq!(inv2, vec![AgentId(2), AgentId(3)]);

        dir.record_sharer(k, 2, AgentId(4));
        let (ep3, scope, inv3) = dir.retract(k, AgentId(1)).unwrap();
        assert_eq!(ep3, 3);
        assert_eq!(scope, Scope::Public);
        assert_eq!(inv3, vec![AgentId(1), AgentId(4)]);
    }

    #[test]
    fn tombstone_table_dominates_older_epochs_and_stays_bounded() {
        let mut tb = TombstoneTable::new(8);
        let k = FactKey(7);
        assert!(!tb.is_stale(k, 1));
        assert!(tb.record(k, 3));
        assert!(!tb.record(k, 2)); // lower epoch ignored
        assert!(tb.is_stale(k, 1));
        assert!(tb.is_stale(k, 3));
        assert!(!tb.is_stale(k, 4));

        for i in 10..40u64 {
            tb.record(FactKey(i), i);
        }
        assert!(tb.len() <= 8);
    }
}
