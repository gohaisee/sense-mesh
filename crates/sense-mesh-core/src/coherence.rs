//! MESI cache coherence protocol, central sharer directory, and per-agent tombstone tables.
//!
//! Supports two coherence protocols over the same 40-byte `GossipEnvelope` format:
//! 1. [`CoherenceMode::DirectoryPush`]: immediate invalidation push to every tracked sharer
//!    (ideal for coordinated agent swarms such as multi-service IDE coding teams).
//! 2. [`CoherenceMode::GossipRetraction`]: decentralized epidemic retraction with bounded
//!    per-agent tombstone tables and anti-entropy snoop counter-invalidations (ideal for
//!    peer-to-peer NPC worlds and disconnected swarms).

use std::collections::HashMap;
use std::sync::Arc;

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
    pub lease_until_tick: Option<u64>,
    pub file_path: Option<Arc<str>>,
    pub file_hash: Option<u64>,
    pub file_dirty_new_hash: Option<u64>,
    pub key_name: Option<Arc<str>>,
    sharers: Vec<AgentId>,
}

impl DirectoryLine {
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn from_parts(
        owner: AgentId,
        scope: Scope,
        current_epoch: u64,
        retracted: bool,
        lease_until_tick: Option<u64>,
        file_path: Option<Arc<str>>,
        file_hash: Option<u64>,
        file_dirty_new_hash: Option<u64>,
        key_name: Option<Arc<str>>,
        mut sharers: Vec<AgentId>,
    ) -> Self {
        sharers.sort_unstable();
        sharers.dedup();
        Self {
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

/// Authoritative MESI directory mapping `FactKey` -> owner, monotonic epoch, scope, lease,
/// optional file binding, and active sharers.
#[derive(Debug, Clone, Default)]
pub struct FactDirectory {
    lines: HashMap<u64, DirectoryLine>,
    /// Strictly monotonic global epoch counter across all writes, supersedes, and retractions.
    /// Prevents reused keys after GC (`prune_retracted`) from ever resetting below old tombstones.
    pub global_epoch: u64,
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
    pub(crate) fn get_mut(&mut self, key: FactKey) -> Option<&mut DirectoryLine> {
        self.lines.get_mut(&key.0)
    }

    #[inline]
    pub fn line_count(&self) -> usize {
        self.lines.len()
    }

    /// Iterate over all directory lines (used for deterministic snapshotting).
    pub fn iter(&self) -> impl Iterator<Item = (FactKey, &DirectoryLine)> {
        self.lines.iter().map(|(&k, v)| (FactKey(k), v))
    }

    /// Mutable iteration over all directory lines (for file-hash checks).
    pub(crate) fn iter_mut(&mut self) -> impl Iterator<Item = (FactKey, &mut DirectoryLine)> {
        self.lines.iter_mut().map(|(&k, v)| (FactKey(k), v))
    }

    /// Insert a restored directory line during snapshot load.
    pub(crate) fn insert_restored(&mut self, key: FactKey, line: DirectoryLine) {
        if line.current_epoch > self.global_epoch {
            self.global_epoch = line.current_epoch;
        }
        self.lines.insert(key.0, line);
    }

    #[inline]
    fn next_epoch(&mut self) -> u64 {
        self.global_epoch = self.global_epoch.saturating_add(1);
        self.global_epoch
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
        self.register_write_with_lease(key, author, scope, None)
    }

    /// Register a new write (or owner update) with an optional lease expiry tick.
    pub fn register_write_with_lease(
        &mut self,
        key: FactKey,
        author: AgentId,
        scope: Scope,
        lease_until_tick: Option<u64>,
    ) -> Option<(u64, Vec<AgentId>)> {
        if let Some(existing) = self.lines.get(&key.0)
            && existing.owner != author
        {
            return None;
        }
        let next_ep = self.next_epoch();
        if let Some(line) = self.lines.get_mut(&key.0) {
            line.current_epoch = next_ep;
            line.retracted = false;
            line.scope = scope;
            line.lease_until_tick = lease_until_tick;
            line.file_dirty_new_hash = None;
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
            Some((next_ep, stale_sharers))
        } else {
            let line = DirectoryLine {
                owner: author,
                scope,
                current_epoch: next_ep,
                retracted: false,
                lease_until_tick,
                file_path: None,
                file_hash: None,
                file_dirty_new_hash: None,
                key_name: None,
                sharers: vec![author],
            };
            self.lines.insert(key.0, line);
            Some((next_ep, Vec::new()))
        }
    }

    /// Transfer ownership of an existing line from `current_owner` to `new_owner`.
    pub fn transfer_owner(
        &mut self,
        key: FactKey,
        current_owner: AgentId,
        new_owner: AgentId,
    ) -> Result<(), bool> {
        let Some(line) = self.lines.get_mut(&key.0) else {
            return Err(false); // not found
        };
        if line.owner != current_owner {
            return Err(true); // not owner
        }
        line.owner = new_owner;
        line.add_sharer(new_owner);
        Ok(())
    }

    /// Claim ownership of a line whose lease has expired (`current_tick >= lease_until_tick`).
    /// Returns `Ok((old_owner, current_epoch))` on success.
    pub fn claim_expired(
        &mut self,
        key: FactKey,
        new_owner: AgentId,
        current_tick: u64,
    ) -> Result<(AgentId, u64), Option<u64>> {
        let Some(line) = self.lines.get_mut(&key.0) else {
            return Err(None); // not found
        };
        let Some(expires_at) = line.lease_until_tick else {
            return Err(Some(u64::MAX)); // no lease (owned indefinitely)
        };
        if current_tick < expires_at {
            return Err(Some(expires_at)); // lease still active
        }
        let old_owner = line.owner;
        line.owner = new_owner;
        line.lease_until_tick = None;
        line.add_sharer(new_owner);
        Ok((old_owner, line.current_epoch))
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
        if self.lines.get(&key.0)?.owner != author {
            return None;
        }
        let next_ep = self.next_epoch();
        let line = self.lines.get_mut(&key.0)?;
        line.current_epoch = next_ep;
        line.retracted = true;
        line.file_dirty_new_hash = None;
        let scope = line.scope;
        let affected = core::mem::take(&mut line.sharers);
        self.total_retractions = self.total_retractions.saturating_add(1);
        self.total_invalidations = self
            .total_invalidations
            .saturating_add(affected.len() as u64);
        Some((next_ep, scope, affected))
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

/// Bounded per-agent tombstone table mapping `FactKey -> (highest invalidated epoch, last_tick)`.
///
/// Allocates zero heap memory until the first retraction or supersede is observed.
/// During epidemic retraction bursts (when more than `max_entries` retractions are in flight
/// within the active wave window), `record_at` temporarily retains active-wave tombstones up to
/// a bounded spillover ceiling so retracted facts cannot resurrect before convergence; once the
/// wave cools down or `compact_to_soft_limit` runs during GC, entries shrink back to `max_entries`.
#[derive(Debug, Clone)]
pub struct TombstoneTable {
    entries: HashMap<u64, (u64, u64)>,
    max_entries: usize,
}

impl TombstoneTable {
    const ACTIVE_WAVE_TICKS: u64 = 64;

    #[inline]
    pub fn new(max_entries: usize) -> Self {
        Self {
            entries: HashMap::new(),
            max_entries: max_entries.max(8),
        }
    }

    /// Record that all versions of `key` with `epoch <= invalidated_epoch` are invalid,
    /// enforcing strict `max_entries` cap (used when no active-wave tick context is provided).
    pub fn record(&mut self, key: FactKey, invalidated_epoch: u64) -> bool {
        if let Some((cur_ep, _)) = self.entries.get_mut(&key.0) {
            if invalidated_epoch > *cur_ep {
                *cur_ep = invalidated_epoch;
                return true;
            }
            return false;
        }
        if self.entries.len() >= self.max_entries
            && let Some((&evict_k, _)) = self
                .entries
                .iter()
                .min_by(|(ka, (ea, _)), (kb, (eb, _))| ea.cmp(eb).then_with(|| ka.cmp(kb)))
        {
            self.entries.remove(&evict_k);
        }
        self.entries.insert(key.0, (invalidated_epoch, 0));
        true
    }

    /// Wave-aware tombstone insert used during epidemic `GossipRetraction`.
    ///
    /// Evicts only tombstones whose epidemic wave has cooled down (`age >= ACTIVE_WAVE_TICKS`),
    /// temporarily allowing bounded burst spillover up to `burst_cap` so >`max_entries`
    /// simultaneous retractions finish converging to 0 stale copies.
    pub fn record_at(
        &mut self,
        key: FactKey,
        invalidated_epoch: u64,
        tick: u64,
        burst_cap: usize,
    ) -> bool {
        if let Some((cur_ep, cur_tick)) = self.entries.get_mut(&key.0) {
            if invalidated_epoch > *cur_ep {
                *cur_ep = invalidated_epoch;
                *cur_tick = tick;
                return true;
            }
            return false;
        }
        let hard_cap = burst_cap.max(self.max_entries);
        if self.entries.len() >= self.max_entries {
            // Prefer evicting cooled-down entries (wave older than ACTIVE_WAVE_TICKS).
            let cooled = self
                .entries
                .iter()
                .filter(|&(_, &(_, t))| tick.saturating_sub(t) >= Self::ACTIVE_WAVE_TICKS)
                .min_by(|(ka, (ea, ta)), (kb, (eb, tb))| {
                    ta.cmp(tb).then_with(|| ea.cmp(eb)).then_with(|| ka.cmp(kb))
                })
                .map(|(&k, _)| k);
            if let Some(evict_k) = cooled {
                self.entries.remove(&evict_k);
            } else if self.entries.len() >= hard_cap
                && let Some((&evict_k, _)) = self.entries.iter().min_by(|(ka, (ea, ta)), (kb, (eb, tb))| {
                    ta.cmp(tb).then_with(|| ea.cmp(eb)).then_with(|| ka.cmp(kb))
                })
            {
                self.entries.remove(&evict_k);
            }
        }
        self.entries.insert(key.0, (invalidated_epoch, tick));
        true
    }

    /// Compact spillover entries back down to `max_entries`, never evicting tombstones for keys
    /// where `is_still_live_in_swarm(key)` is true.
    pub fn compact_to_soft_limit<F>(&mut self, is_still_live_in_swarm: F)
    where
        F: Fn(FactKey) -> bool,
    {
        if self.entries.len() <= self.max_entries {
            return;
        }
        let mut removable: Vec<(u64, u64, u64)> = self
            .entries
            .iter()
            .filter(|&(&k, _)| !is_still_live_in_swarm(FactKey(k)))
            .map(|(&k, &(ep, t))| (t, ep, k))
            .collect();
        removable.sort_unstable();
        let excess = self.entries.len().saturating_sub(self.max_entries);
        for &(_, _, k) in removable.iter().take(excess) {
            self.entries.remove(&k);
        }
        if self.entries.capacity() > self.entries.len().saturating_mul(4).saturating_add(64) {
            self.entries.shrink_to_fit();
        }
    }

    /// Returns `true` if `(key, epoch)` is superseded or retracted by a recorded tombstone.
    #[inline]
    pub fn is_stale(&self, key: FactKey, epoch: u64) -> bool {
        self.entries
            .get(&key.0)
            .is_some_and(|&(tomb_epoch, _)| epoch <= tomb_epoch)
    }

    /// Return the highest invalidated epoch for `key`, if any.
    #[inline]
    pub fn epoch_of(&self, key: FactKey) -> Option<u64> {
        self.entries.get(&key.0).map(|&(ep, _)| ep)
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
        self.entries.capacity() * 28
    }

    pub fn iter(&self) -> impl Iterator<Item = (FactKey, u64)> + '_ {
        self.entries.iter().map(|(&k, &(e, _))| (FactKey(k), e))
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
