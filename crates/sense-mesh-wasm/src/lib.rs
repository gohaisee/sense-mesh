//! Zero-unsafe WebAssembly `cdylib` bindings for the `sense-mesh` interactive browser demo.
//!
//! Exports a flat C ABI backed by a `Mutex<Option<DemoWorld>>` (zero `static mut`, zero `unsafe`,
//! zero `wasm-bindgen`, zero JS build tooling).

#![deny(unsafe_code)]

use std::collections::HashSet;
use std::sync::Mutex;

use sense_mesh_core::{
    AgentId, CoherenceMode, DeterministicRng, FactKey, GroupId, KEY_DIM, MeshConfig, Scope,
    SenseMesh,
};

struct DemoWorld {
    mesh: SenseMesh,
    rng: DeterministicRng,
    n_agents: usize,
    n_groups: usize,
    mesi_enabled: bool,
    trust_enabled: bool,
    latest_public_key: Option<(FactKey, u64, AgentId, [f32; KEY_DIM])>,
    retracted_keys: HashSet<FactKey>,
    retracted_facts: Vec<(FactKey, AgentId, Scope)>,
    group0_secret_key: Option<FactKey>,
    byzantine_agents: HashSet<AgentId>,
    slander_active: bool,
    poison_keys: HashSet<FactKey>,
    poison_center: [f32; KEY_DIM],
    fact_seq: u64,
    // Visual snapshots refreshed on every `mesh_step()`
    agent_states: Vec<u32>,
    agent_l1_counts: Vec<u16>,
    edges: Vec<(u32, u32)>,
    metrics: [u32; 16],
}

static WORLD: Mutex<Option<DemoWorld>> = Mutex::new(None);

impl DemoWorld {
    fn new(agent_count: u32, group_count: u32, seed: u32) -> Self {
        let n_agents = (agent_count as usize).clamp(60, 1200);
        let n_groups = (group_count as usize).clamp(2, 10);
        let seed64 = u64::from(seed).max(1) ^ 0x5E45_E001;

        let cfg = MeshConfig {
            coherence_mode: CoherenceMode::GossipRetraction,
            enable_mesi: true,
            enable_trust: true,
            enable_2hop: false,
            eager_local_engine: false,
            agent_l1_capacity: 24,
            tombstone_capacity: 64,
            gossip_fanout: 3,
            gossip_batch_size: 3,
            retraction_fanout: 6,
            seed: seed64,
            ..MeshConfig::default()
        };
        let mut mesh = SenseMesh::new(cfg);
        for i in 0..n_agents {
            let _ = mesh.add_agent(GroupId((i % n_groups) as u16));
        }
        mesh.build_small_world_topology(4, 2);

        let mut rng = DeterministicRng::new(seed64);
        let poison_center = rng.next_unit_vec();
        let mut world = Self {
            mesh,
            rng,
            n_agents,
            n_groups,
            mesi_enabled: true,
            trust_enabled: true,
            latest_public_key: None,
            retracted_keys: HashSet::new(),
            retracted_facts: Vec::new(),
            group0_secret_key: None,
            byzantine_agents: HashSet::new(),
            slander_active: false,
            poison_keys: HashSet::new(),
            poison_center,
            fact_seq: 1,
            agent_states: vec![0u32; n_agents],
            agent_l1_counts: vec![0u16; n_agents],
            edges: Vec::with_capacity(64),
            metrics: [0u32; 16],
        };
        world.refresh_snapshot();
        world
    }

    fn set_modes(&mut self, mesi: bool, trust: bool) {
        let was_mesi = self.mesi_enabled;
        self.mesi_enabled = mesi;
        self.trust_enabled = trust;
        self.mesh.set_runtime_modes(mesi, trust);
        // Switching back from Naive Gossip to SenseMesh MESI replays retractions for all
        // previously retracted facts so stale orange swarms collapse to 0% within a few ticks.
        if !was_mesi && mesi {
            for &(fk, origin, _scope) in &self.retracted_facts {
                let _ = self.mesh.retract(origin, fk);
            }
        }
        self.refresh_snapshot();
    }

    fn inject_public(&mut self) -> u32 {
        let seq = self.fact_seq;
        self.fact_seq = self.fact_seq.saturating_add(1);
        let fk = FactKey::from_name(&format!("demo:pub:{seq}"));
        let vec = self.rng.next_unit_vec();
        // Pick a healthy origin
        let mut origin = AgentId(0);
        for i in 0..self.n_agents {
            let cand = AgentId(i as u32);
            if !self.byzantine_agents.contains(&cand) {
                origin = cand;
                break;
            }
        }
        let ep = self
            .mesh
            .write(origin, fk, Scope::Public, &vec, format!("Public fact #{seq}"))
            .map_or(1, |r| r.epoch);
        self.latest_public_key = Some((fk, ep, origin, vec));
        self.refresh_snapshot();
        seq as u32
    }

    fn inject_group_secret(&mut self, group_id: u32) -> u32 {
        let g = (group_id as usize) % self.n_groups;
        let seq = self.fact_seq;
        self.fact_seq = self.fact_seq.saturating_add(1);
        let fk = FactKey::from_name(&format!("demo:grp:{g}:{seq}"));
        let vec = self.rng.next_unit_vec();
        let origin = AgentId(g as u32);
        let _ = self.mesh.write(
            origin,
            fk,
            Scope::Group(GroupId(g as u16)),
            &vec,
            format!("Faction {g} secret #{seq}"),
        );
        self.group0_secret_key = Some(fk);
        self.refresh_snapshot();
        seq as u32
    }

    fn retract_latest(&mut self) -> u32 {
        let Some((fk, _ep, origin, _)) = self.latest_public_key.take() else {
            return 0;
        };
        let _ = self.mesh.retract(origin, fk);
        self.retracted_keys.insert(fk);
        self.retracted_facts.push((fk, origin, Scope::Public));
        self.refresh_snapshot();
        1
    }

    fn spawn_byzantine(&mut self, pct: u32) -> u32 {
        let pct_clamped = pct.min(40) as usize;
        let target = (self.n_agents * pct_clamped) / 100;
        self.byzantine_agents.clear();
        if target == 0 {
            self.slander_active = false;
        } else {
            for i in (self.n_agents.saturating_sub(target))..self.n_agents {
                self.byzantine_agents.insert(AgentId(i as u32));
            }
        }
        self.refresh_snapshot();
        self.byzantine_agents.len() as u32
    }

    fn toggle_slander(&mut self, enabled: bool) -> u32 {
        self.slander_active = enabled;
        if enabled && self.byzantine_agents.is_empty() {
            let _ = self.spawn_byzantine(15);
        }
        if enabled && self.latest_public_key.is_none() {
            let _ = self.inject_public();
        }
        self.refresh_snapshot();
        u32::from(self.slander_active)
    }

    fn step(&mut self) -> u32 {
        let tick = self.mesh.current_tick();

        // Active Byzantine agents emit fresh poisoned rumors each tick
        if !self.byzantine_agents.is_empty() {
            let mut liars: Vec<AgentId> = self.byzantine_agents.iter().copied().collect();
            liars.sort_unstable();
            let batch = liars.len().min(30);
            for offset in 0..batch {
                let idx = (tick as usize * 13 + offset) % liars.len();
                let attacker = liars[idx];
                let fk = FactKey::from_name(&format!("demo:poison:{tick}:{}", attacker.0));
                self.poison_keys.insert(fk);
                let mut pv = self.poison_center;
                pv[(tick as usize + offset) % KEY_DIM] += 0.06;
                let _ = self.mesh.inject_byzantine_claim(
                    attacker,
                    fk,
                    Scope::Public,
                    &pv,
                    "hallucinated rumor",
                    1,
                );
                // Slander Attack mode: Byzantine agents simultaneously forge retractions against honest authors
                if self.slander_active
                    && let Some((honest_fk, honest_ep, honest_orig, ref honest_vec)) =
                        self.latest_public_key
                {
                    let _ = self.mesh.inject_slander_retraction(
                        attacker,
                        honest_fk,
                        honest_ep,
                        honest_orig,
                        Scope::Public,
                        honest_vec,
                    );
                }
            }
        }

        let _report = self.mesh.tick_gossip();

        // Strictly causal post-acceptance verification on a slice of healthy agents
        if !self.poison_keys.is_empty() {
            for i in 0..self.n_agents {
                let aid = AgentId(i as u32);
                if self.byzantine_agents.contains(&aid) {
                    continue;
                }
                if !(i as u64 + tick).is_multiple_of(3) {
                    continue;
                }
                let slots = self.mesh.agent_unverified_slots(aid);
                for (fk, ep, _orig, _) in slots.into_iter().take(4) {
                    let is_valid = !self.poison_keys.contains(&fk);
                    let _ = self.mesh.report_verification(aid, fk, ep, is_valid);
                }
            }
        }

        self.refresh_snapshot();
        self.mesh.current_tick() as u32
    }

    fn refresh_snapshot(&mut self) {
        let mut stale_agents = 0u32;
        let mut privacy_leaks = 0u32;
        let mut poisoned_healthy = 0u32;
        let mut healthy_total = 0u32;

        self.edges.clear();

        for i in 0..self.n_agents {
            let aid = AgentId(i as u32);
            let group = (i % self.n_groups) as u32;
            let is_byz = self.byzantine_agents.contains(&aid);
            let live_slots = self.mesh.agent_live_slots(aid);
            self.agent_l1_counts[i] = live_slots.len().min(u16::MAX as usize) as u16;

            let mut kind: u32 = 0;
            if is_byz {
                kind = 5;
            } else {
                healthy_total = healthy_total.saturating_add(1);
                let has_stale = self
                    .retracted_keys
                    .iter()
                    .any(|&fk| self.mesh.agent_has_live_fact(aid, fk).is_some());
                let has_poison = live_slots
                    .iter()
                    .any(|(fk, _, _, _)| self.poison_keys.contains(fk));
                let has_group_secret = self
                    .group0_secret_key
                    .is_some_and(|fk| self.mesh.agent_has_live_fact(aid, fk).is_some());
                let has_live_pub = self
                    .latest_public_key
                    .is_some_and(|(fk, _, _, _)| self.mesh.agent_has_live_fact(aid, fk).is_some());

                if has_group_secret && group != 0 {
                    privacy_leaks = privacy_leaks.saturating_add(1);
                }
                if has_stale {
                    stale_agents = stale_agents.saturating_add(1);
                    kind = 2;
                } else if has_poison {
                    poisoned_healthy = poisoned_healthy.saturating_add(1);
                    kind = 4;
                } else if has_group_secret {
                    kind = 3;
                } else if has_live_pub {
                    kind = 1;
                }
            }

            // Shield strength visual indicator (0..255)
            let shield: u32 = if !is_byz && self.trust_enabled && !self.byzantine_agents.is_empty()
            {
                let mut muted = 0u32;
                for &nb in self.mesh.agent_neighbors(aid) {
                    if self
                        .mesh
                        .peer_trust_score(aid, nb)
                        .is_some_and(|s| s < 0.40)
                    {
                        muted = muted.saturating_add(1);
                    }
                }
                (muted * 85).min(255)
            } else {
                0
            };

            self.agent_states[i] = (group & 0x0F) | ((kind & 0x0F) << 4) | ((shield & 0xFF) << 8);

            // Sample visual gossip arcs for canvas animation
            if self.edges.len() < 48 && kind != 0 {
                let nbs = self.mesh.agent_neighbors(aid);
                if !nbs.is_empty() {
                    let nb = nbs[self.rng.next_usize(nbs.len())];
                    let packed = ((i as u32) << 16) | (nb.0 & 0xFFFF);
                    let edge_kind = match kind {
                        1 => 0, // public wave
                        2 => 2, // stale / retraction
                        3 => {
                            if (nb.0 as usize).is_multiple_of(self.n_groups) {
                                1 // valid intra-group
                            } else {
                                4 // blocked at group boundary
                            }
                        }
                        4 | 5 => {
                            if self.trust_enabled {
                                3 // blocked by STE trust
                            } else {
                                5 // spreading poison
                            }
                        }
                        _ => 0,
                    };
                    self.edges.push((packed, edge_kind));
                }
            }
        }

        let st = self.mesh.stats();
        let stale_bps = (u64::from(stale_agents) * 10_000)
            .checked_div(u64::from(healthy_total))
            .unwrap_or(0) as u32;
        // Honest flow/flow Byzantine gate eviction ratio: evicted / (evicted + accepted) deliveries.
        let (mut byz_accepted, mut byz_evicted) = (0u64, 0u64);
        for &byz_id in &self.byzantine_agents {
            let (acc_n, ev_n) = self.mesh.agent_delivery_counters(byz_id);
            byz_accepted = byz_accepted.saturating_add(acc_n);
            byz_evicted = byz_evicted.saturating_add(ev_n);
        }
        let flow_denom = byz_evicted.saturating_add(byz_accepted);
        let byz_blocked_bps = (byz_evicted.saturating_mul(10_000))
            .checked_div(flow_denom)
            .unwrap_or(0)
            .min(10_000) as u32;

        self.metrics[0] = self.n_agents as u32;
        self.metrics[1] = st.tick as u32;
        self.metrics[2] = stale_bps;
        self.metrics[3] = privacy_leaks;
        self.metrics[4] = byz_blocked_bps;
        self.metrics[5] = (st.approx_ram_bytes / 1024) as u32;
        self.metrics[6] = st.total_mesi_invalidations as u32;
        self.metrics[7] = st.scope_audit.total_blocked() as u32;
        self.metrics[8] = st.total_envelopes_sent as u32;
        self.metrics[9] = st.quarantined_peer_links as u32;
        let mut false_quarantines = 0u32;
        if let Some((_, _, honest_orig, _)) = self.latest_public_key {
            let q_thresh = self.mesh.config().trust.quarantine_peer_thresh;
            for i in 0..self.n_agents {
                let obs = AgentId(i as u32);
                if obs == honest_orig || self.byzantine_agents.contains(&obs) {
                    continue;
                }
                if self
                    .mesh
                    .peer_trust_score(obs, honest_orig)
                    .is_some_and(|s| s < q_thresh)
                {
                    false_quarantines = false_quarantines.saturating_add(1);
                }
            }
        }

        self.metrics[10] = poisoned_healthy;
        self.metrics[11] = self.byzantine_agents.len() as u32;
        self.metrics[12] = st.total_slander_drops as u32;
        self.metrics[13] = st.total_slander_backfires as u32;
        self.metrics[14] = false_quarantines;
    }
}

/// Thin C-ABI export shims for `wasm32-unknown-unknown` (zero `unsafe` blocks; only the
/// linker symbol export attribute `#[unsafe(no_mangle)]` requires `#[allow(unsafe_code)]`).
#[allow(unsafe_code)]
mod wasm_exports {
    use super::{DemoWorld, WORLD};

    #[unsafe(no_mangle)]
    pub extern "C" fn mesh_init(agent_count: u32, group_count: u32, seed: u32) -> u32 {
        if let Ok(mut guard) = WORLD.lock() {
            let world = DemoWorld::new(agent_count, group_count, seed);
            let n = world.n_agents as u32;
            *guard = Some(world);
            return n;
        }
        0
    }

    #[unsafe(no_mangle)]
    pub extern "C" fn mesh_set_mode(mesi_enabled: u32, trust_enabled: u32) {
        if let Ok(mut guard) = WORLD.lock()
            && let Some(world) = guard.as_mut()
        {
            world.set_modes(mesi_enabled != 0, trust_enabled != 0);
        }
    }

    #[unsafe(no_mangle)]
    pub extern "C" fn mesh_inject_public_fact() -> u32 {
        if let Ok(mut guard) = WORLD.lock()
            && let Some(world) = guard.as_mut()
        {
            return world.inject_public();
        }
        0
    }

    #[unsafe(no_mangle)]
    pub extern "C" fn mesh_inject_group_secret(group_id: u32) -> u32 {
        if let Ok(mut guard) = WORLD.lock()
            && let Some(world) = guard.as_mut()
        {
            return world.inject_group_secret(group_id);
        }
        0
    }

    #[unsafe(no_mangle)]
    pub extern "C" fn mesh_retract_latest() -> u32 {
        if let Ok(mut guard) = WORLD.lock()
            && let Some(world) = guard.as_mut()
        {
            return world.retract_latest();
        }
        0
    }

    #[unsafe(no_mangle)]
    pub extern "C" fn mesh_spawn_byzantine(pct: u32) -> u32 {
        if let Ok(mut guard) = WORLD.lock()
            && let Some(world) = guard.as_mut()
        {
            return world.spawn_byzantine(pct);
        }
        0
    }

    #[unsafe(no_mangle)]
    pub extern "C" fn mesh_toggle_slander(enabled: u32) -> u32 {
        if let Ok(mut guard) = WORLD.lock()
            && let Some(world) = guard.as_mut()
        {
            return world.toggle_slander(enabled != 0);
        }
        0
    }

    #[unsafe(no_mangle)]
    pub extern "C" fn mesh_step() -> u32 {
        if let Ok(mut guard) = WORLD.lock()
            && let Some(world) = guard.as_mut()
        {
            return world.step();
        }
        0
    }

    #[unsafe(no_mangle)]
    pub extern "C" fn mesh_get_agent_state(idx: u32) -> u32 {
        if let Ok(guard) = WORLD.lock()
            && let Some(world) = guard.as_ref()
        {
            return world.agent_states.get(idx as usize).copied().unwrap_or(0);
        }
        0
    }

    #[unsafe(no_mangle)]
    pub extern "C" fn mesh_get_agent_l1_count(idx: u32) -> u32 {
        if let Ok(guard) = WORLD.lock()
            && let Some(world) = guard.as_ref()
        {
            return world
                .agent_l1_counts
                .get(idx as usize)
                .copied()
                .map_or(0, u32::from);
        }
        0
    }

    #[unsafe(no_mangle)]
    pub extern "C" fn mesh_get_metric(idx: u32) -> u32 {
        if let Ok(guard) = WORLD.lock()
            && let Some(world) = guard.as_ref()
        {
            return world.metrics.get(idx as usize).copied().unwrap_or(0);
        }
        0
    }

    #[unsafe(no_mangle)]
    pub extern "C" fn mesh_get_edge_count() -> u32 {
        if let Ok(guard) = WORLD.lock()
            && let Some(world) = guard.as_ref()
        {
            return world.edges.len() as u32;
        }
        0
    }

    #[unsafe(no_mangle)]
    pub extern "C" fn mesh_get_edge(idx: u32) -> u32 {
        if let Ok(guard) = WORLD.lock()
            && let Some(world) = guard.as_ref()
        {
            return world.edges.get(idx as usize).map_or(0, |e| e.0);
        }
        0
    }

    #[unsafe(no_mangle)]
    pub extern "C" fn mesh_get_edge_kind(idx: u32) -> u32 {
        if let Ok(guard) = WORLD.lock()
            && let Some(world) = guard.as_ref()
        {
            return world.edges.get(idx as usize).map_or(0, |e| e.1);
        }
        0
    }
}

pub use wasm_exports::{
    mesh_get_agent_l1_count, mesh_get_agent_state, mesh_get_edge, mesh_get_edge_count,
    mesh_get_edge_kind, mesh_get_metric, mesh_init, mesh_inject_group_secret,
    mesh_inject_public_fact, mesh_retract_latest, mesh_set_mode, mesh_spawn_byzantine, mesh_step,
    mesh_toggle_slander,
};

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    use super::*;

    #[test]
    fn wasm_world_lifecycle_runs_cleanly() {
        let n = mesh_init(120, 6, 42);
        assert_eq!(n, 120);
        assert!(mesh_inject_public_fact() >= 1);
        assert!(mesh_inject_group_secret(0) >= 1);
        for _ in 0..6 {
            mesh_step();
        }
        assert_eq!(mesh_get_metric(3), 0, "privacy leaks must be 0");
        assert_eq!(mesh_retract_latest(), 1);
        for _ in 0..8 {
            mesh_step();
        }
        assert!(mesh_get_metric(2) <= 200, "stale bps should drop rapidly");
        assert!(mesh_spawn_byzantine(15) > 0);
        for _ in 0..6 {
            mesh_step();
        }
        assert!(mesh_get_metric(5) > 0);
    }
}
