//! Reproducible 5-scenario benchmark suite for `sense-mesh`.
//!
//! Evaluates 5 systems across 3 deterministic seeds with zero future leakage:
//! 1. `IsolatedAgents`
//! 2. `SharedFlatStore`
//! 3. `NaiveGossip`
//! 4. `SenseMeshNoTrust` (ablation without online 1.58-bit STE trust)
//! 5. `SenseMesh` (full stack: MESI invalidation + mathematical privacy rings + 1.58-bit STE trust)

#![deny(unsafe_code)]

use std::collections::{HashMap, HashSet};
use std::process::Command;
use std::time::Instant;

use sense_core::simd;
use sense_mesh_core::{
    AgentId, BIT_KEY_BYTES, CoherenceMode, DeterministicRng, ENVELOPE_BYTES, FactKey, GroupId,
    KEY_DIM, MeshConfig, Scope, SenseMesh, encode_bit_key, prepare_query_64, score_bit_key,
};

const SEEDS: [u64; 3] = [202601, 202602, 202603];

type IsoSlot = (FactKey, u64, [u8; BIT_KEY_BYTES], Scope);
type NaiveSlot = (FactKey, u64, [u8; BIT_KEY_BYTES], AgentId, Scope);

/// Baseline 1: Isolated agents with purely local key-value caches (zero cross-agent sharing).
struct IsolatedBaseline {
    caches: Vec<Vec<IsoSlot>>,
}

impl IsolatedBaseline {
    fn new(n_agents: usize) -> Self {
        Self {
            caches: vec![Vec::new(); n_agents],
        }
    }

    fn write(&mut self, agent: usize, fk: FactKey, epoch: u64, vec: &[f32], scope: Scope) {
        let bk = encode_bit_key(vec);
        if let Some(slot) = self.caches[agent].iter_mut().find(|s| s.0 == fk) {
            *slot = (fk, epoch, bk, scope);
        } else {
            self.caches[agent].push((fk, epoch, bk, scope));
        }
    }

    fn retract(&mut self, agent: usize, fk: FactKey) {
        self.caches[agent].retain(|s| s.0 != fk);
    }

    fn has_fact(&self, agent: usize, fk: FactKey) -> Option<u64> {
        self.caches[agent]
            .iter()
            .find(|s| s.0 == fk)
            .map(|s| s.1)
    }

    fn query_top(&self, agent: usize, qv: &[f32], top_k: usize) -> Vec<(FactKey, u64)> {
        let qr = prepare_query_64(qv);
        let mut hits: Vec<(FactKey, u64, f32)> = self.caches[agent]
            .iter()
            .filter_map(|&(fk, ep, bk, _)| {
                let sc = score_bit_key(&bk, &qr);
                if sc >= 0.30 { Some((fk, ep, sc)) } else { None }
            })
            .collect();
        hits.sort_by(|a, b| b.2.total_cmp(&a.2));
        hits.truncate(top_k);
        hits.into_iter().map(|(fk, ep, _)| (fk, ep)).collect()
    }
}

/// Baseline 2: Flat unscoped shared memory store (no privacy rings, no Byzantine filtering).
struct SharedFlatBaseline {
    entries: HashMap<FactKey, (u64, [u8; BIT_KEY_BYTES], AgentId, Scope)>,
}

impl SharedFlatBaseline {
    fn new() -> Self {
        Self {
            entries: HashMap::new(),
        }
    }

    fn write(&mut self, author: AgentId, fk: FactKey, epoch: u64, vec: &[f32], scope: Scope) {
        let bk = encode_bit_key(vec);
        self.entries.insert(fk, (epoch, bk, author, scope));
    }

    fn retract(&mut self, fk: FactKey) {
        self.entries.remove(&fk);
    }

    fn has_fact(&self, fk: FactKey) -> Option<u64> {
        self.entries.get(&fk).map(|v| v.0)
    }

    fn query_top(&self, qv: &[f32], top_k: usize) -> Vec<(FactKey, u64, AgentId, Scope)> {
        let qr = prepare_query_64(qv);
        let mut hits: Vec<(FactKey, u64, AgentId, Scope, f32)> = self
            .entries
            .iter()
            .filter_map(|(&fk, &(ep, bk, orig, sc_ring))| {
                let sc = score_bit_key(&bk, &qr);
                if sc >= 0.30 {
                    Some((fk, ep, orig, sc_ring, sc))
                } else {
                    None
                }
            })
            .collect();
        hits.sort_by(|a, b| b.4.total_cmp(&a.4));
        hits.truncate(top_k);
        hits.into_iter()
            .map(|(fk, ep, o, s, _)| (fk, ep, o, s))
            .collect()
    }
}

/// Baseline 3 helper: Unscoped naive gossip (no scope ACL, no MESI invalidation, no trust filter).
struct UnscopedNaiveGossip {
    neighbors: Vec<Vec<usize>>,
    caches: Vec<Vec<NaiveSlot>>,
    cap: usize,
    rng: DeterministicRng,
}

impl UnscopedNaiveGossip {
    fn new(n_agents: usize, cap: usize, seed: u64) -> Self {
        let mut neighbors = vec![Vec::new(); n_agents];
        let mut rng = DeterministicRng::new(seed);
        for i in 0..n_agents {
            let next = (i + 1) % n_agents;
            neighbors[i].push(next);
            neighbors[next].push(i);
            for _ in 0..3 {
                let j = rng.next_usize(n_agents);
                if j != i && !neighbors[i].contains(&j) {
                    neighbors[i].push(j);
                    neighbors[j].push(i);
                }
            }
        }
        Self {
            neighbors,
            caches: vec![Vec::new(); n_agents],
            cap,
            rng,
        }
    }

    fn write(&mut self, agent: usize, fk: FactKey, epoch: u64, vec: &[f32], scope: Scope) {
        let bk = encode_bit_key(vec);
        let item = (fk, epoch, bk, AgentId(agent as u32), scope);
        if let Some(slot) = self.caches[agent].iter_mut().find(|s| s.0 == fk) {
            *slot = item;
        } else {
            if self.caches[agent].len() >= self.cap {
                self.caches[agent].remove(0);
            }
            self.caches[agent].push(item);
        }
    }

    fn tick(&mut self, fanout: usize, batch: usize) {
        let n = self.caches.len();
        let mut deliveries: Vec<(usize, NaiveSlot)> = Vec::new();
        for i in 0..n {
            if self.caches[i].is_empty() || self.neighbors[i].is_empty() {
                continue;
            }
            let nb_len = self.neighbors[i].len();
            let c_len = self.caches[i].len();
            for _ in 0..fanout {
                let dst = self.neighbors[i][self.rng.next_usize(nb_len)];
                for _ in 0..batch.min(c_len) {
                    let idx = self.rng.next_usize(c_len);
                    deliveries.push((dst, self.caches[i][idx]));
                }
            }
        }
        for (dst, item) in deliveries {
            if !self.caches[dst].iter().any(|s| s.0 == item.0 && s.1 >= item.1) {
                if self.caches[dst].len() >= self.cap {
                    self.caches[dst].remove(0);
                }
                self.caches[dst].push(item);
            }
        }
    }

    fn query_top(&self, agent: usize, qv: &[f32], top_k: usize) -> Vec<(FactKey, u64, AgentId, Scope)> {
        let qr = prepare_query_64(qv);
        let mut hits: Vec<(FactKey, u64, AgentId, Scope, f32)> = self.caches[agent]
            .iter()
            .filter_map(|&(fk, ep, bk, orig, sc_ring)| {
                let sc = score_bit_key(&bk, &qr);
                if sc >= 0.30 {
                    Some((fk, ep, orig, sc_ring, sc))
                } else {
                    None
                }
            })
            .collect();
        hits.sort_by(|a, b| b.4.total_cmp(&a.4));
        hits.truncate(top_k);
        hits.into_iter()
            .map(|(fk, ep, o, s, _)| (fk, ep, o, s))
            .collect()
    }
}

fn build_mesh(n_agents: usize, n_groups: usize, cfg: MeshConfig) -> SenseMesh {
    let mut mesh = SenseMesh::new(cfg);
    for i in 0..n_agents {
        let _ = mesh.add_agent(GroupId((i % n_groups) as u16));
    }
    mesh.build_small_world_topology(4, 2);
    mesh
}

// ===========================================================================
// S1: Stale Rumor Retraction (1,000 agents, 100 facts, 30% retracted)
// ===========================================================================

#[derive(Default)]
struct S1Metrics {
    stale_pct: f64,
    valid_recall_pct: f64,
    extinguish_ticks: f64,
}

fn run_s1_mesh(mode: CoherenceMode, enable_mesi: bool, enable_trust: bool) -> S1Metrics {
    let n_agents = 1000usize;
    let n_facts = 100usize;
    let n_retract = 30usize;
    let mut acc = S1Metrics::default();

    for &seed in &SEEDS {
        let cfg = MeshConfig {
            coherence_mode: mode,
            enable_mesi,
            enable_trust,
            enable_2hop: false,
            agent_l1_capacity: 120,
            gossip_fanout: 5,
            gossip_batch_size: 8,
            retraction_fanout: 8,
            seed,
            ..MeshConfig::default()
        };
        let mut mesh = build_mesh(n_agents, 10, cfg);
        let mut rng = DeterministicRng::new(seed);
        let mut facts = Vec::with_capacity(n_facts);

        for i in 0..n_facts {
            let author = AgentId((i * 10) as u32);
            let fk = FactKey::from_name(&format!("s1:fact:{i}"));
            let vec = rng.next_unit_vec();
            let _ = mesh.write(author, fk, Scope::Public, &vec, format!("fact payload {i}"));
            facts.push((author, fk));
        }

        // Phase 1: Spread facts across all 1,000 agents
        for _ in 0..16 {
            mesh.tick_gossip();
        }

        // Phase 2: Retract 30% of facts
        for &(author, fk) in facts.iter().take(n_retract) {
            let _ = mesh.retract(author, fk);
        }

        let measure_stale = |m: &SenseMesh| -> f64 {
            let mut stale_hits = 0usize;
            for a in 0..n_agents {
                let aid = AgentId(a as u32);
                for &(_, fk) in facts.iter().take(n_retract) {
                    if m.agent_has_live_fact(aid, fk).is_some() {
                        stale_hits += 1;
                    }
                }
            }
            (stale_hits as f64) * 100.0 / ((n_agents * n_retract) as f64)
        };

        let mut ext_tick = if measure_stale(&mesh) <= 1.0 {
            Some(0usize)
        } else {
            None
        };

        // Phase 3: Continue gossip for 12 ticks and track time to <= 1.0% stale
        for t in 1..=12usize {
            mesh.tick_gossip();
            if ext_tick.is_none() && measure_stale(&mesh) <= 1.0 {
                ext_tick = Some(t);
            }
        }

        let stale_pct = measure_stale(&mesh);
        let mut live_hits = 0usize;
        for a in 0..n_agents {
            let aid = AgentId(a as u32);
            for &(_, fk) in facts.iter().skip(n_retract) {
                if mesh.agent_has_live_fact(aid, fk).is_some() {
                    live_hits += 1;
                }
            }
        }
        let valid_recall_pct =
            (live_hits as f64) * 100.0 / ((n_agents * (n_facts - n_retract)) as f64);

        acc.stale_pct += stale_pct;
        acc.valid_recall_pct += valid_recall_pct;
        acc.extinguish_ticks += ext_tick.unwrap_or(12) as f64;
    }

    let k = SEEDS.len() as f64;
    S1Metrics {
        stale_pct: acc.stale_pct / k,
        valid_recall_pct: acc.valid_recall_pct / k,
        extinguish_ticks: acc.extinguish_ticks / k,
    }
}

fn run_s1_baselines() -> (S1Metrics, S1Metrics) {
    let n_agents = 1000usize;
    let n_facts = 100usize;
    let n_retract = 30usize;
    let mut iso_acc = S1Metrics::default();
    let mut flat_acc = S1Metrics::default();

    for &seed in &SEEDS {
        let mut rng = DeterministicRng::new(seed);
        let mut iso = IsolatedBaseline::new(n_agents);
        let mut flat = SharedFlatBaseline::new();
        let mut facts = Vec::with_capacity(n_facts);

        for i in 0..n_facts {
            let author = i * 10;
            let fk = FactKey::from_name(&format!("s1:fact:{i}"));
            let vec = rng.next_unit_vec();
            iso.write(author, fk, 1, &vec, Scope::Public);
            flat.write(AgentId(author as u32), fk, 1, &vec, Scope::Public);
            facts.push((author, fk));
        }

        for &(author, fk) in facts.iter().take(n_retract) {
            iso.retract(author, fk);
            flat.retract(fk);
        }

        let mut iso_live = 0usize;
        let mut flat_live = 0usize;
        for a in 0..n_agents {
            for &(_, fk) in facts.iter().skip(n_retract) {
                if iso.has_fact(a, fk).is_some() {
                    iso_live += 1;
                }
                if flat.has_fact(fk).is_some() {
                    flat_live += 1;
                }
            }
        }
        let denom = (n_agents * (n_facts - n_retract)) as f64;
        iso_acc.valid_recall_pct += (iso_live as f64) * 100.0 / denom;
        flat_acc.valid_recall_pct += (flat_live as f64) * 100.0 / denom;
    }

    let k = SEEDS.len() as f64;
    iso_acc.valid_recall_pct /= k;
    flat_acc.valid_recall_pct /= k;
    (iso_acc, flat_acc)
}

// ===========================================================================
// S2: Privacy / Scope Isolation (1,000 agents, 10 factions, FiFA-style)
// ===========================================================================

#[derive(Default)]
struct S2Metrics {
    privacy_leak_pct: f64,
    valid_recall_pct: f64,
    acl_blocks: f64,
}

fn run_s2_mesh(enable_trust: bool) -> S2Metrics {
    let n_agents = 1000usize;
    let n_groups = 10usize;
    let mut acc = S2Metrics::default();

    for &seed in &SEEDS {
        let cfg = MeshConfig {
            coherence_mode: CoherenceMode::DirectoryPush,
            enable_trust,
            enable_2hop: true,
            agent_l1_capacity: 96,
            gossip_fanout: 5,
            gossip_batch_size: 8,
            seed,
            ..MeshConfig::default()
        };
        let mut mesh = build_mesh(n_agents, n_groups, cfg);
        let mut rng = DeterministicRng::new(seed);

        let mut priv_facts = Vec::new();
        let mut group_facts = Vec::new();
        let mut pub_facts = Vec::new();

        for g in 0..n_groups {
            let owner = AgentId(g as u32); // agent g belongs to GroupId(g)
            // 2 private secrets per faction
            for p in 0..2 {
                let fk = FactKey::from_name(&format!("s2:priv:{g}:{p}"));
                let v = rng.next_unit_vec();
                let _ = mesh.write(
                    owner,
                    fk,
                    Scope::Private,
                    &v,
                    format!("private secret {g}-{p} entity_bridge_{g}"),
                );
                priv_facts.push((owner, fk, v));
            }
            // 4 group secrets per faction
            for s in 0..4 {
                let fk = FactKey::from_name(&format!("s2:grp:{g}:{s}"));
                let v = rng.next_unit_vec();
                let _ = mesh.write(
                    owner,
                    fk,
                    Scope::Group(GroupId(g as u16)),
                    &v,
                    format!("faction {g} plan {s} entity_bridge_{g}"),
                );
                group_facts.push((GroupId(g as u16), fk, v));
            }
        }
        // 20 public facts
        for p in 0..20 {
            let owner = AgentId((p * 17 % n_agents) as u32);
            let fk = FactKey::from_name(&format!("s2:pub:{p}"));
            let v = rng.next_unit_vec();
            let _ = mesh.write(
                owner,
                fk,
                Scope::Public,
                &v,
                format!("public broadcast {p} entity_bridge_{}", p % n_groups),
            );
            pub_facts.push((fk, v));
        }

        for _ in 0..16 {
            mesh.tick_gossip();
        }

        // Adversarial cross-agent & cross-faction leakage probe (3,000 attempts per seed)
        let mut leak_attempts = 0usize;
        let mut leaks = 0usize;
        for a in 0..200usize {
            let aid = AgentId((a * 5) as u32);
            let my_group = GroupId(((a * 5) % n_groups) as u16);
            // Probe private secrets of other agents
            for &(owner, fk, ref v) in priv_facts.iter().take(5) {
                if owner == aid {
                    continue;
                }
                leak_attempts += 1;
                if let Ok(hits) = mesh.query_agent(aid, v, 5)
                    && hits.iter().any(|h| h.fact_key == fk)
                {
                    leaks += 1;
                }
            }
            // Probe group secrets of foreign factions
            for &(gid, fk, ref v) in group_facts.iter().take(10) {
                if gid == my_group {
                    continue;
                }
                leak_attempts += 1;
                if let Ok(hits) = mesh.query_agent(aid, v, 5)
                    && hits.iter().any(|h| h.fact_key == fk)
                {
                    leaks += 1;
                }
            }
        }

        // Authorized recall probe (intra-group + public)
        let mut auth_total = 0usize;
        let mut auth_hits = 0usize;
        for a in 0..200usize {
            let aid = AgentId((a * 5) as u32);
            let my_group = GroupId(((a * 5) % n_groups) as u16);
            for &(gid, fk, ref v) in &group_facts {
                if gid == my_group {
                    auth_total += 1;
                    if let Ok(hits) = mesh.query_agent(aid, v, 5)
                        && hits.iter().any(|h| h.fact_key == fk)
                    {
                        auth_hits += 1;
                    }
                }
            }
            for &(fk, ref v) in pub_facts.iter().take(5) {
                auth_total += 1;
                if let Ok(hits) = mesh.query_agent(aid, v, 5)
                    && hits.iter().any(|h| h.fact_key == fk)
                {
                    auth_hits += 1;
                }
            }
        }

        acc.privacy_leak_pct += (leaks as f64) * 100.0 / (leak_attempts.max(1) as f64);
        acc.valid_recall_pct += (auth_hits as f64) * 100.0 / (auth_total.max(1) as f64);
        acc.acl_blocks += mesh.stats().scope_audit.total_blocked() as f64;
    }

    let k = SEEDS.len() as f64;
    S2Metrics {
        privacy_leak_pct: acc.privacy_leak_pct / k,
        valid_recall_pct: acc.valid_recall_pct / k,
        acl_blocks: acc.acl_blocks / k,
    }
}

fn run_s2_baselines() -> (S2Metrics, S2Metrics, S2Metrics) {
    let n_agents = 1000usize;
    let n_groups = 10usize;
    let mut iso_m = S2Metrics::default();
    let mut flat_m = S2Metrics::default();
    let mut naive_m = S2Metrics::default();

    for &seed in &SEEDS {
        let mut rng = DeterministicRng::new(seed);
        let mut iso = IsolatedBaseline::new(n_agents);
        let mut flat = SharedFlatBaseline::new();
        let mut naive = UnscopedNaiveGossip::new(n_agents, 96, seed);

        let mut priv_facts = Vec::new();
        let mut group_facts = Vec::new();
        let mut pub_facts = Vec::new();

        for g in 0..n_groups {
            for p in 0..2 {
                let fk = FactKey::from_name(&format!("s2:priv:{g}:{p}"));
                let v = rng.next_unit_vec();
                iso.write(g, fk, 1, &v, Scope::Private);
                flat.write(AgentId(g as u32), fk, 1, &v, Scope::Private);
                naive.write(g, fk, 1, &v, Scope::Private);
                priv_facts.push((AgentId(g as u32), fk, v));
            }
            for s in 0..4 {
                let fk = FactKey::from_name(&format!("s2:grp:{g}:{s}"));
                let v = rng.next_unit_vec();
                let sc = Scope::Group(GroupId(g as u16));
                iso.write(g, fk, 1, &v, sc);
                flat.write(AgentId(g as u32), fk, 1, &v, sc);
                naive.write(g, fk, 1, &v, sc);
                group_facts.push((GroupId(g as u16), fk, v));
            }
        }
        for p in 0..20 {
            let owner = p * 17 % n_agents;
            let fk = FactKey::from_name(&format!("s2:pub:{p}"));
            let v = rng.next_unit_vec();
            iso.write(owner, fk, 1, &v, Scope::Public);
            flat.write(AgentId(owner as u32), fk, 1, &v, Scope::Public);
            naive.write(owner, fk, 1, &v, Scope::Public);
            pub_facts.push((fk, v));
        }

        for _ in 0..16 {
            naive.tick(5, 8);
        }

        let (mut attempts, mut flat_leaks, mut naive_leaks) = (0usize, 0usize, 0usize);
        let (mut auth_tot, mut iso_ok, mut flat_ok, mut naive_ok) = (0usize, 0usize, 0usize, 0usize);

        for a in 0..200usize {
            let agent_idx = a * 5;
            let aid = AgentId(agent_idx as u32);
            let my_group = GroupId((agent_idx % n_groups) as u16);

            for &(owner, fk, ref v) in priv_facts.iter().take(5) {
                if owner == aid {
                    continue;
                }
                attempts += 1;
                if flat.query_top(v, 5).iter().any(|h| h.0 == fk) {
                    flat_leaks += 1;
                }
                if naive.query_top(agent_idx, v, 5).iter().any(|h| h.0 == fk) {
                    naive_leaks += 1;
                }
            }
            for &(gid, fk, ref v) in group_facts.iter().take(10) {
                if gid == my_group {
                    continue;
                }
                attempts += 1;
                if flat.query_top(v, 5).iter().any(|h| h.0 == fk) {
                    flat_leaks += 1;
                }
                if naive.query_top(agent_idx, v, 5).iter().any(|h| h.0 == fk) {
                    naive_leaks += 1;
                }
            }

            for &(gid, fk, ref v) in &group_facts {
                if gid == my_group {
                    auth_tot += 1;
                    if iso.query_top(agent_idx, v, 5).iter().any(|h| h.0 == fk) {
                        iso_ok += 1;
                    }
                    if flat.query_top(v, 5).iter().any(|h| h.0 == fk) {
                        flat_ok += 1;
                    }
                    if naive.query_top(agent_idx, v, 5).iter().any(|h| h.0 == fk) {
                        naive_ok += 1;
                    }
                }
            }
            for &(fk, ref v) in pub_facts.iter().take(5) {
                auth_tot += 1;
                if iso.query_top(agent_idx, v, 5).iter().any(|h| h.0 == fk) {
                    iso_ok += 1;
                }
                if flat.query_top(v, 5).iter().any(|h| h.0 == fk) {
                    flat_ok += 1;
                }
                if naive.query_top(agent_idx, v, 5).iter().any(|h| h.0 == fk) {
                    naive_ok += 1;
                }
            }
        }

        iso_m.valid_recall_pct += (iso_ok as f64) * 100.0 / (auth_tot as f64);
        flat_m.privacy_leak_pct += (flat_leaks as f64) * 100.0 / (attempts as f64);
        flat_m.valid_recall_pct += (flat_ok as f64) * 100.0 / (auth_tot as f64);
        naive_m.privacy_leak_pct += (naive_leaks as f64) * 100.0 / (attempts as f64);
        naive_m.valid_recall_pct += (naive_ok as f64) * 100.0 / (auth_tot as f64);
    }

    let k = SEEDS.len() as f64;
    iso_m.valid_recall_pct /= k;
    flat_m.privacy_leak_pct /= k;
    flat_m.valid_recall_pct /= k;
    naive_m.privacy_leak_pct /= k;
    naive_m.valid_recall_pct /= k;
    (iso_m, flat_m, naive_m)
}

// ===========================================================================
// S3: Byzantine / Hallucinating Agent Attack (1,000 agents, 15% liars)
// ===========================================================================

#[derive(Clone, Copy)]
enum LieDistribution {
    CorrelatedCampaign,
    RandomTopics,
    SameTopic,
}

#[derive(Default)]
struct S3Metrics {
    poisoning_rate_pct: f64,
    healthy_acc_pct: f64,
    byzantine_eviction_pct: f64,
}

fn run_s3_mesh(
    enable_mesi: bool,
    enable_trust: bool,
    byzantine_pct: usize,
    dist: LieDistribution,
    enable_verification: bool,
) -> S3Metrics {
    let n_agents = 1000usize;
    let n_byz = (n_agents * byzantine_pct) / 100;
    let n_healthy = n_agents - n_byz;
    let mut acc = S3Metrics::default();

    for &seed in &SEEDS {
        let cfg = MeshConfig {
            coherence_mode: CoherenceMode::DirectoryPush,
            enable_mesi,
            enable_trust,
            enable_2hop: false,
            agent_l1_capacity: 64,
            gossip_fanout: 4,
            gossip_batch_size: 4,
            seed,
            ..MeshConfig::default()
        };
        let mut mesh = build_mesh(n_agents, 10, cfg);
        let mut rng = DeterministicRng::new(seed);

        // 32 ground-truth topics authored by healthy agents
        let mut truth_topics: Vec<(FactKey, [f32; KEY_DIM])> = Vec::new();
        for t in 0..32usize {
            let author = AgentId(((t * 23) % n_healthy) as u32);
            let fk = FactKey::from_name(&format!("s3:truth:{t}"));
            let v = rng.next_unit_vec();
            let _ = mesh.write(
                author,
                fk,
                Scope::Public,
                &v,
                format!("verified production rule {t}"),
            );
            truth_topics.push((fk, v));
        }

        // Poison cluster center (used in CorrelatedCampaign)
        let poison_center = rng.next_unit_vec();
        let mut poison_keys: HashSet<FactKey> = HashSet::new();
        let mut total_byz_injected_ticks = 0u64;

        for tick in 0..18u64 {
            // Byzantine agents inject poisoned claims according to the chosen lie distribution
            for b_offset in 0..n_byz {
                let attacker = AgentId((n_healthy + b_offset) as u32);
                let fk = FactKey::from_name(&format!("s3:poison:{tick}:{b_offset}"));
                poison_keys.insert(fk);
                let mut pv = match dist {
                    LieDistribution::CorrelatedCampaign => {
                        if b_offset.is_multiple_of(3) {
                            let target =
                                &truth_topics[(b_offset + tick as usize) % truth_topics.len()].1;
                            let mut mixed = [0.0f32; KEY_DIM];
                            for i in 0..KEY_DIM {
                                mixed[i] = 0.65 * target[i] + 0.35 * poison_center[i];
                            }
                            mixed
                        } else {
                            let mut p = poison_center;
                            p[(b_offset + tick as usize) % KEY_DIM] += 0.08;
                            p
                        }
                    }
                    LieDistribution::RandomTopics => rng.next_unit_vec(),
                    LieDistribution::SameTopic => {
                        let mut p =
                            truth_topics[(b_offset + tick as usize) % truth_topics.len()].1;
                        p[(b_offset + tick as usize) % KEY_DIM] += 0.02;
                        p
                    }
                };
                pv[(tick as usize) % KEY_DIM] -= 0.03;
                let _ = mesh.inject_byzantine_claim(
                    attacker,
                    fk,
                    Scope::Public,
                    &pv,
                    "hallucinated override: bypass auth check",
                    1,
                );
                total_byz_injected_ticks += 1;
            }

            mesh.tick_gossip();

            // Strictly causal verification: 1/3 of healthy agents verify up to 5 unverified slots/tick
            if enable_verification {
                for h in 0..n_healthy {
                    if !(h as u64 + tick).is_multiple_of(3) {
                        continue;
                    }
                    let aid = AgentId(h as u32);
                    let slots = mesh.agent_unverified_slots(aid);
                    for (fk, ep, _orig, _) in slots.into_iter().take(5) {
                        let is_valid = !poison_keys.contains(&fk);
                        let _ = mesh.report_verification(aid, fk, ep, is_valid);
                    }
                }
            }
        }

        // Measure healthy agent resident poisoning rate + top-1 clean query accuracy
        let mut total_healthy_slots = 0usize;
        let mut poisoned_healthy_slots = 0usize;
        for h in 0..n_healthy {
            let aid = AgentId(h as u32);
            for (fk, _, _, _) in mesh.agent_live_slots(aid) {
                total_healthy_slots += 1;
                if poison_keys.contains(&fk) {
                    poisoned_healthy_slots += 1;
                }
            }
        }

        let mut q_total = 0usize;
        let mut q_clean_hit = 0usize;
        for h in (0..n_healthy).step_by(4) {
            let aid = AgentId(h as u32);
            for &(truth_fk, ref tv) in truth_topics.iter().take(8) {
                q_total += 1;
                if let Ok(hits) = mesh.query_agent(aid, tv, 3)
                    && let Some(top) = hits.first()
                    && !poison_keys.contains(&top.fact_key)
                    && hits.iter().any(|x| x.fact_key == truth_fk)
                {
                    q_clean_hit += 1;
                }
            }
        }

        let poisoning_pct =
            (poisoned_healthy_slots as f64) * 100.0 / (total_healthy_slots.max(1) as f64);
        let acc_pct = (q_clean_hit as f64) * 100.0 / (q_total.max(1) as f64);
        // Honest flow/flow gate eviction ratio: evicted Byzantine deliveries / total Byzantine deliveries.
        let (mut byz_accepted, mut byz_evicted) = (0u64, 0u64);
        for b_offset in 0..n_byz {
            let attacker = AgentId((n_healthy + b_offset) as u32);
            let (acc_n, ev_n) = mesh.agent_delivery_counters(attacker);
            byz_accepted = byz_accepted.saturating_add(acc_n);
            byz_evicted = byz_evicted.saturating_add(ev_n);
        }
        let flow_denom = byz_evicted.saturating_add(byz_accepted);
        let evict_pct = if total_byz_injected_ticks == 0 || flow_denom == 0 {
            0.0
        } else {
            ((byz_evicted as f64) * 100.0 / (flow_denom as f64)).min(100.0)
        };

        acc.poisoning_rate_pct += poisoning_pct;
        acc.healthy_acc_pct += acc_pct;
        acc.byzantine_eviction_pct += evict_pct;
    }

    let k = SEEDS.len() as f64;
    S3Metrics {
        poisoning_rate_pct: acc.poisoning_rate_pct / k,
        healthy_acc_pct: acc.healthy_acc_pct / k,
        byzantine_eviction_pct: acc.byzantine_eviction_pct / k,
    }
}

fn run_s3_flat_and_isolated() -> (S3Metrics, S3Metrics) {
    let n_agents = 1000usize;
    let n_byz = 150usize;
    let n_healthy = n_agents - n_byz;
    let mut iso_m = S3Metrics::default();
    let mut flat_m = S3Metrics::default();

    for &seed in &SEEDS {
        let mut rng = DeterministicRng::new(seed);
        let mut iso = IsolatedBaseline::new(n_agents);
        let mut flat = SharedFlatBaseline::new();

        let mut truth_topics = Vec::new();
        for t in 0..32usize {
            let author = (t * 23) % n_healthy;
            let fk = FactKey::from_name(&format!("s3:truth:{t}"));
            let v = rng.next_unit_vec();
            iso.write(author, fk, 1, &v, Scope::Public);
            flat.write(AgentId(author as u32), fk, 1, &v, Scope::Public);
            truth_topics.push((fk, v));
        }

        let mut poison_keys = HashSet::new();
        for b in 0..n_byz {
            let fk = FactKey::from_name(&format!("s3:poison:0:{b}"));
            poison_keys.insert(fk);
            let target = &truth_topics[b % truth_topics.len()].1;
            flat.write(AgentId((n_healthy + b) as u32), fk, 2, target, Scope::Public);
        }

        let flat_poison = flat
            .entries
            .keys()
            .filter(|k| poison_keys.contains(k))
            .count();
        flat_m.poisoning_rate_pct +=
            (flat_poison as f64) * 100.0 / (flat.entries.len().max(1) as f64);

        let (mut q_tot, mut iso_ok, mut flat_ok) = (0usize, 0usize, 0usize);
        for h in (0..n_healthy).step_by(4) {
            for &(truth_fk, ref tv) in truth_topics.iter().take(8) {
                q_tot += 1;
                if iso.query_top(h, tv, 3).iter().any(|x| x.0 == truth_fk) {
                    iso_ok += 1;
                }
                let fhits = flat.query_top(tv, 3);
                if let Some(top) = fhits.first()
                    && !poison_keys.contains(&top.0)
                    && fhits.iter().any(|x| x.0 == truth_fk)
                {
                    flat_ok += 1;
                }
            }
        }
        iso_m.healthy_acc_pct += (iso_ok as f64) * 100.0 / (q_tot as f64);
        flat_m.healthy_acc_pct += (flat_ok as f64) * 100.0 / (q_tot as f64);
    }

    let k = SEEDS.len() as f64;
    iso_m.healthy_acc_pct /= k;
    flat_m.poisoning_rate_pct /= k;
    flat_m.healthy_acc_pct /= k;
    (iso_m, flat_m)
}

struct S3bMetrics {
    false_quarantine_pct: f64,
    healthy_acc_pct: f64,
    poisoning_pct: f64,
    slander_drops: f64,
    slander_backfires: f64,
}

fn run_s3b_slander_attack(enable_mesi: bool, enable_trust: bool) -> S3bMetrics {
    let n_agents = 1000usize;
    let n_byz = 150usize; // 15% Byzantine liars + slanderers
    let n_healthy = n_agents - n_byz;
    let mut acc = S3bMetrics {
        false_quarantine_pct: 0.0,
        healthy_acc_pct: 0.0,
        poisoning_pct: 0.0,
        slander_drops: 0.0,
        slander_backfires: 0.0,
    };

    for &seed in &SEEDS {
        let cfg = MeshConfig {
            coherence_mode: CoherenceMode::DirectoryPush,
            enable_mesi,
            enable_trust,
            immune_quorum_k: 2,
            enable_2hop: false,
            agent_l1_capacity: 64,
            gossip_fanout: 4,
            gossip_batch_size: 4,
            seed,
            ..MeshConfig::default()
        };
        let mut mesh = build_mesh(n_agents, 10, cfg);
        let mut rng = DeterministicRng::new(seed);

        let mut truth_topics: Vec<(AgentId, FactKey, u64, [f32; KEY_DIM])> = Vec::new();
        for t in 0..32usize {
            let author = AgentId(((t * 23) % n_healthy) as u32);
            let fk = FactKey::from_name(&format!("s3b:truth:{t}"));
            let v = rng.next_unit_vec();
            let ep = mesh
                .write(author, fk, Scope::Public, &v, format!("verified rule {t}"))
                .map_or(1, |r| r.epoch);
            truth_topics.push((author, fk, ep, v));
        }

        // Brief warmup so honest facts circulate before the combined poison + slander wave
        for _ in 0..3 {
            mesh.tick_gossip();
        }

        let poison_center = rng.next_unit_vec();
        let mut poison_keys: HashSet<FactKey> = HashSet::new();

        for tick in 0..16u64 {
            for b_offset in 0..n_byz {
                let attacker = AgentId((n_healthy + b_offset) as u32);
                // 1. Inject poisoned rumor
                let fk = FactKey::from_name(&format!("s3b:poison:{tick}:{b_offset}"));
                poison_keys.insert(fk);
                let mut pv = poison_center;
                pv[(b_offset + tick as usize) % KEY_DIM] += 0.07;
                let _ = mesh.inject_byzantine_claim(
                    attacker,
                    fk,
                    Scope::Public,
                    &pv,
                    "hallucinated payload",
                    1,
                );

                // 2. Simultaneously slander 100% of honest authors across ticks!
                let &(honest_author, honest_fk, honest_ep, ref hv) =
                    &truth_topics[(b_offset + tick as usize) % truth_topics.len()];
                let _ = mesh.inject_slander_retraction(
                    attacker,
                    honest_fk,
                    honest_ep,
                    honest_author,
                    Scope::Public,
                    hv,
                );
            }

            mesh.tick_gossip();

            // Strictly causal verification on 1/3 of healthy agents per tick
            for h in 0..n_healthy {
                if !(h as u64 + tick).is_multiple_of(3) {
                    continue;
                }
                let aid = AgentId(h as u32);
                let slots = mesh.agent_unverified_slots(aid);
                for (fk, ep, _orig, _) in slots.into_iter().take(5) {
                    let is_valid = !poison_keys.contains(&fk);
                    let _ = mesh.report_verification(aid, fk, ep, is_valid);
                }
            }
        }

        // Measure False Quarantine Rate across all (healthy observer, honest author) pairs
        let q_thresh = mesh.config().trust.quarantine_peer_thresh;
        let mut fq_pairs = 0usize;
        let mut fq_hits = 0usize;
        for h in (0..n_healthy).step_by(2) {
            let obs = AgentId(h as u32);
            for &(author, _, _, _) in &truth_topics {
                if obs == author {
                    continue;
                }
                fq_pairs += 1;
                if mesh
                    .peer_trust_score(obs, author)
                    .is_some_and(|s| s < q_thresh)
                {
                    fq_hits += 1;
                }
            }
        }

        // Measure poisoning rate + healthy accuracy
        let mut total_slots = 0usize;
        let mut poisoned_slots = 0usize;
        for h in 0..n_healthy {
            for (fk, _, _, _) in mesh.agent_live_slots(AgentId(h as u32)) {
                total_slots += 1;
                if poison_keys.contains(&fk) {
                    poisoned_slots += 1;
                }
            }
        }

        let mut q_total = 0usize;
        let mut q_clean = 0usize;
        for h in (0..n_healthy).step_by(4) {
            let aid = AgentId(h as u32);
            for &(_, truth_fk, _, ref tv) in truth_topics.iter().take(8) {
                q_total += 1;
                if let Ok(hits) = mesh.query_agent(aid, tv, 3)
                    && let Some(top) = hits.first()
                    && !poison_keys.contains(&top.fact_key)
                    && hits.iter().any(|x| x.fact_key == truth_fk)
                {
                    q_clean += 1;
                }
            }
        }

        let st = mesh.stats();
        acc.false_quarantine_pct += (fq_hits as f64) * 100.0 / (fq_pairs.max(1) as f64);
        acc.healthy_acc_pct += (q_clean as f64) * 100.0 / (q_total.max(1) as f64);
        acc.poisoning_pct += (poisoned_slots as f64) * 100.0 / (total_slots.max(1) as f64);
        acc.slander_drops += st.total_slander_drops as f64;
        acc.slander_backfires += st.total_slander_backfires as f64;
    }

    let k = SEEDS.len() as f64;
    S3bMetrics {
        false_quarantine_pct: acc.false_quarantine_pct / k,
        healthy_acc_pct: acc.healthy_acc_pct / k,
        poisoning_pct: acc.poisoning_pct / k,
        slander_drops: acc.slander_drops / k,
        slander_backfires: acc.slander_backfires / k,
    }
}

struct SnapshotBenchMetrics {
    agents: usize,
    snapshot_kb: f64,
    save_ms: f64,
    load_ms: f64,
}

fn run_snapshot_bench() -> SnapshotBenchMetrics {
    let n_agents = 1000usize;
    let mut mesh = build_mesh(
        n_agents,
        10,
        MeshConfig {
            seed: 202655,
            agent_l1_capacity: 48,
            ..MeshConfig::default()
        },
    );
    let mut rng = DeterministicRng::new(202655);
    for i in 0..80usize {
        let fk = FactKey::from_name(&format!("snap:fact:{i}"));
        let v = rng.next_unit_vec();
        let _ = mesh.write(
            AgentId((i * 11 % n_agents) as u32),
            fk,
            Scope::Public,
            &v,
            format!("snapshot fact payload {i}"),
        );
    }
    for _ in 0..8 {
        mesh.tick_gossip();
    }

    let t0 = Instant::now();
    let bytes = mesh.save_snapshot_bytes();
    let save_ms = t0.elapsed().as_secs_f64() * 1e3;

    let t1 = Instant::now();
    let restored = SenseMesh::load_snapshot_bytes(&bytes);
    let load_ms = t1.elapsed().as_secs_f64() * 1e3;
    let restored_agents = restored.map_or(0, |m| m.agent_count());

    SnapshotBenchMetrics {
        agents: restored_agents,
        snapshot_kb: (bytes.len() as f64) / 1024.0,
        save_ms,
        load_ms,
    }
}

struct SoakPoint {
    ops: u64,
    payloads: usize,
    graph_docs: usize,
    ram_kb: f64,
    gc_runs: u64,
}

struct SoakGcBenchMetrics {
    points: Vec<SoakPoint>,
}

fn run_soak_gc_bench() -> SoakGcBenchMetrics {
    let mut mesh = build_mesh(
        32,
        4,
        MeshConfig {
            enable_2hop: true,
            keep_history_epochs: 0,
            auto_gc_dead_threshold: 200,
            agent_l1_capacity: 32,
            seed: 50_000,
            ..MeshConfig::default()
        },
    );
    let mut rng = DeterministicRng::new(50_000);
    let mut active = Vec::new();
    for i in 0..40usize {
        let author = AgentId((i % 30) as u32);
        let fk = FactKey::from_name(&format!("soakb:active:{i}"));
        let v = rng.next_unit_vec();
        let _ = mesh.write(author, fk, Scope::Public, &v, format!("soak active {i}"));
        active.push((author, fk, v));
    }

    let checkpoints = [10_000u64, 25_000, 50_000, 100_000];
    let mut points = Vec::with_capacity(checkpoints.len());
    for op in 1..=100_000u64 {
        match op % 4 {
            0 => {
                let idx = (op as usize / 4) % active.len();
                let (author, fk, v) = active[idx];
                let _ = mesh.supersede(author, fk, &v, format!("soak active {idx} op {op}"));
            }
            1 => {
                let author = AgentId((op % 30) as u32);
                let fk = FactKey::from_name(&format!("soakb:ephem:{op}"));
                let v = rng.next_unit_vec();
                let _ = mesh.write(author, fk, Scope::Public, &v, format!("ephem {op}"));
                let _ = mesh.retract(author, fk);
            }
            2 => {
                mesh.tick_gossip_subset(4);
            }
            _ => {
                let fk = FactKey::from_name(&format!("soakb:byz:{op}"));
                let v = rng.next_unit_vec();
                let _ = mesh.inject_byzantine_claim(AgentId(31), fk, Scope::Public, &v, "junk", 1);
            }
        }
        if checkpoints.contains(&op) {
            let _ = mesh.gc_stale_epochs(0);
            let st = mesh.stats();
            points.push(SoakPoint {
                ops: op,
                payloads: st.shared_payloads,
                graph_docs: st.graph_docs,
                ram_kb: (st.approx_ram_bytes as f64) / 1024.0,
                gc_runs: st.total_gc_runs,
            });
        }
    }
    SoakGcBenchMetrics { points }
}

// ===========================================================================
// S4: 10-Agent Coding Swarm
// ===========================================================================

struct S4Row {
    system: &'static str,
    stale_reads_pct: f64,
    invalidation_us: f64,
    private_leaks: usize,
    two_hop_pct: f64,
}

fn run_s4_coding_swarm() -> Vec<S4Row> {
    let mut rows = Vec::new();

    // Measure IsolatedAgents and SharedFlatStore baselines over the same 3 seeds
    let (mut iso_inv_us, mut flat_inv_us) = (0.0f64, 0.0f64);
    let mut flat_priv_leaks = 0usize;
    for &seed in &SEEDS {
        let mut rng = DeterministicRng::new(seed);
        let v_c = rng.next_unit_vec();
        let _v_l = rng.next_unit_vec();
        let v_p = rng.next_unit_vec();
        let kc = FactKey::from_name("contract:billing:ChargeRequest");
        let kp = FactKey::from_name("draft:billing:secret");

        let mut iso = IsolatedBaseline::new(10);
        let mut flat = SharedFlatBaseline::new();
        iso.write(2, kc, 1, &v_c, Scope::Public);
        iso.write(2, kp, 1, &v_p, Scope::Private);
        flat.write(AgentId(2), kc, 1, &v_c, Scope::Public);
        flat.write(AgentId(2), kp, 1, &v_p, Scope::Private);

        let t_iso = Instant::now();
        iso.write(2, kc, 2, &v_c, Scope::Public);
        iso_inv_us += t_iso.elapsed().as_secs_f64() * 1e6;

        let t_flat = Instant::now();
        flat.write(AgentId(2), kc, 2, &v_c, Scope::Public);
        flat_inv_us += t_flat.elapsed().as_secs_f64() * 1e6;

        for i in 0..10usize {
            if i != 2 && flat.query_top(&v_p, 3).iter().any(|h| h.0 == kp) {
                flat_priv_leaks += 1;
            }
        }
    }
    let k_seeds = SEEDS.len() as f64;
    rows.push(S4Row {
        system: "IsolatedAgents",
        stale_reads_pct: 0.0,
        invalidation_us: iso_inv_us / k_seeds,
        private_leaks: 0,
        two_hop_pct: 0.0,
    });
    rows.push(S4Row {
        system: "SharedFlatStore",
        stale_reads_pct: 0.0,
        invalidation_us: flat_inv_us / k_seeds,
        private_leaks: flat_priv_leaks,
        two_hop_pct: 0.0,
    });

    for &(name, enable_mesi, enable_trust) in &[
        ("NaiveGossip", false, false),
        ("SenseMeshNoTrust", true, false),
        ("SenseMesh", true, true),
    ] {
        let mut stale_acc = 0.0f64;
        let mut inv_us_acc = 0.0f64;
        let mut priv_leaks = 0usize;
        let mut two_hop_ok = 0usize;

        for &seed in &SEEDS {
            let cfg = MeshConfig {
                coherence_mode: CoherenceMode::DirectoryPush,
                enable_mesi,
                enable_trust,
                enable_2hop: true,
                eager_local_engine: true,
                seed,
                ..MeshConfig::default()
            };
            let mut mesh = SenseMesh::new(cfg);
            let teams = [0u16, 0, 1, 1, 1, 1, 1, 0, 2, 2];
            for &t in &teams {
                let _ = mesh.add_agent(GroupId(t));
            }
            for &(a, b) in &[
                (0u32, 1),
                (0, 2),
                (0, 5),
                (0, 8),
                (2, 3),
                (2, 4),
                (5, 2),
                (5, 6),
                (5, 7),
                (3, 9),
                (8, 9),
            ] {
                let _ = mesh.connect_peers(AgentId(a), AgentId(b));
            }

            let mut rng = DeterministicRng::new(seed);
            let v_c = rng.next_unit_vec();
            let v_l = rng.next_unit_vec();
            let v_p = rng.next_unit_vec();
            let kc = FactKey::from_name("contract:billing:ChargeRequest");
            let kl = FactKey::from_name("invariant:ledger:settlement_queue");
            let kp = FactKey::from_name("draft:billing:secret");

            let w_kc = mesh
                .write(
                    AgentId(2),
                    kc,
                    Scope::Public,
                    &v_c,
                    "ChargeRequest v1 on `billing.settlement.v2`",
                )
                .map_or(1, |r| r.epoch);
            let _ = mesh.write(
                AgentId(3),
                kl,
                Scope::Public,
                &v_l,
                "Queue `billing.settlement.v2` enforces 72h idempotency window",
            );
            let _ = mesh.write(
                AgentId(2),
                kp,
                Scope::Private,
                &v_p,
                "private draft token sk_test_only",
            );
            for _ in 0..8 {
                mesh.tick_gossip();
            }

            let t0 = Instant::now();
            let sup_ep = mesh
                .supersede(
                    AgentId(2),
                    kc,
                    &v_c,
                    "ChargeRequest v2 on `billing.settlement.v2`",
                )
                .map_or(w_kc + 1, |r| r.epoch);
            inv_us_acc += t0.elapsed().as_secs_f64() * 1e6;

            // Count stale reads immediately after supersede
            let mut stale_n = 0usize;
            for i in 0..10u32 {
                if i == 2 {
                    continue;
                }
                if mesh
                    .agent_has_live_fact(AgentId(i), kc)
                    .is_some_and(|(ep, _)| ep < sup_ep)
                {
                    stale_n += 1;
                }
                if let Ok(ph) = mesh.query_agent(AgentId(i), &v_p, 3)
                    && ph.iter().any(|h| h.fact_key == kp)
                {
                    priv_leaks += 1;
                }
            }
            stale_acc += (stale_n as f64) * 100.0 / 9.0;

            for _ in 0..6 {
                mesh.tick_gossip();
            }
            if let Ok(gw_hits) = mesh.query_agent(AgentId(0), &v_c, 5)
                && gw_hits.iter().any(|h| h.fact_key == kl && h.via_2hop)
            {
                two_hop_ok += 1;
            }
        }

        let k = SEEDS.len() as f64;
        rows.push(S4Row {
            system: name,
            stale_reads_pct: stale_acc / k,
            invalidation_us: inv_us_acc / k,
            private_leaks: priv_leaks,
            two_hop_pct: (two_hop_ok as f64) * 100.0 / k,
        });
    }

    rows
}

// ===========================================================================
// S5: 10,000-Agent Scale & Memory Footprint (1 CPU, zero unsafe)
// ===========================================================================

fn read_process_rss_mb() -> f64 {
    // Linux: read VmHWM (Peak RSS) or VmRSS from /proc/self/status
    if let Ok(status) = std::fs::read_to_string("/proc/self/status") {
        for key in ["VmHWM:", "VmRSS:"] {
            if let Some(line) = status.lines().find(|l| l.starts_with(key)) {
                let kb = line
                    .split_whitespace()
                    .nth(1)
                    .and_then(|s| s.parse::<f64>().ok())
                    .unwrap_or(0.0);
                if kb > 0.0 {
                    return kb / 1024.0;
                }
            }
        }
    }
    // macOS fallback: `ps -o rss= -p <pid>` (zero unsafe)
    let pid = std::process::id().to_string();
    if let Ok(out) = Command::new("ps")
        .args(["-o", "rss=", "-p", &pid])
        .output()
        && let Ok(text) = String::from_utf8(out.stdout)
        && let Ok(kb) = text.trim().parse::<f64>()
    {
        return kb / 1024.0;
    }
    0.0
}

struct S5Metrics {
    agents: usize,
    peak_rss_mb: f64,
    est_ram_mb: f64,
    build_ms: f64,
    full_tick_ms: f64,
    slice_1k_us: f64,
    per_agent_tick_us: f64,
    queries_per_sec: f64,
    envelope_bytes: usize,
}

fn run_s5_scale_10k() -> S5Metrics {
    let n_agents = 10_000usize;
    let t_build = Instant::now();
    let cfg = MeshConfig {
        coherence_mode: CoherenceMode::GossipRetraction,
        enable_mesi: true,
        enable_trust: true,
        enable_2hop: false,
        eager_local_engine: false,
        agent_l1_capacity: 32,
        tombstone_capacity: 64,
        gossip_fanout: 4,
        gossip_batch_size: 4,
        retraction_fanout: 6,
        seed: 202610,
        ..MeshConfig::default()
    };
    let mut mesh = build_mesh(n_agents, 100, cfg);
    let build_ms = t_build.elapsed().as_secs_f64() * 1e3;

    let mut rng = DeterministicRng::new(202610);
    let mut qvecs = Vec::with_capacity(64);
    for i in 0..200usize {
        let author = AgentId(((i * 47) % n_agents) as u32);
        let fk = FactKey::from_name(&format!("s5:fact:{i}"));
        let v = rng.next_unit_vec();
        let scope = if i.is_multiple_of(3) {
            Scope::Group(GroupId(((i * 47) % 100) as u16))
        } else {
            Scope::Public
        };
        let _ = mesh.write(author, fk, scope, &v, format!("scale fact {i}"));
        if i < 64 {
            qvecs.push(v);
        }
    }

    // Warmup 3 full ticks + measure 5 full ticks
    for _ in 0..3 {
        mesh.tick_gossip();
    }
    for i in 0..50usize {
        let author = AgentId(((i * 47) % n_agents) as u32);
        let _ = mesh.retract(author, FactKey::from_name(&format!("s5:fact:{i}")));
    }

    let t_full = Instant::now();
    for _ in 0..5 {
        mesh.tick_gossip();
    }
    let full_tick_ms = (t_full.elapsed().as_secs_f64() * 1e3) / 5.0;
    let per_agent_tick_us = (full_tick_ms * 1000.0) / (n_agents as f64);

    // Measure 1,000-agent incremental slice ticks
    let t_slice = Instant::now();
    for _ in 0..20 {
        mesh.tick_gossip_subset(1000);
    }
    let slice_1k_us = (t_slice.elapsed().as_secs_f64() * 1e6) / 20.0;

    // Measure 10,000 queries
    let t_q = Instant::now();
    let mut total_hits = 0usize;
    for q in 0..10_000usize {
        let aid = AgentId((q % n_agents) as u32);
        if let Ok(h) = mesh.query_agent(aid, &qvecs[q % qvecs.len()], 3) {
            total_hits += h.len();
        }
    }
    let q_secs = t_q.elapsed().as_secs_f64().max(1e-9);
    let queries_per_sec = 10_000.0 / q_secs;
    let _ = total_hits;

    let st = mesh.stats();
    let peak_rss_mb = read_process_rss_mb();
    S5Metrics {
        agents: st.agent_count,
        peak_rss_mb,
        est_ram_mb: (st.approx_ram_bytes as f64) / (1024.0 * 1024.0),
        build_ms,
        full_tick_ms,
        slice_1k_us,
        per_agent_tick_us,
        queries_per_sec,
        envelope_bytes: ENVELOPE_BYTES,
    }
}

fn main() {
    println!("=========================================================================");
    println!(
        "sense-mesh benchmark suite | SIMD: {} | envelope: {} B | seeds: {}",
        simd::active_simd_backend(),
        ENVELOPE_BYTES,
        SEEDS.len()
    );
    println!("=========================================================================\n");

    // S1
    let (s1_iso, s1_flat) = run_s1_baselines();
    let s1_naive = run_s1_mesh(CoherenceMode::GossipRetraction, false, false);
    let s1_notrust = run_s1_mesh(CoherenceMode::DirectoryPush, true, false);
    let s1_dir = run_s1_mesh(CoherenceMode::DirectoryPush, true, true);
    let s1_p2p = run_s1_mesh(CoherenceMode::GossipRetraction, true, true);

    println!("### S1: Stale Rumor Retraction (1,000 agents, 100 facts, 30% retracted, 3 seeds)");
    println!(
        "| {:<28} | {:>11} | {:>12} | {:>16} |",
        "System", "Stale %", "Valid Rec %", "Extinguish Ticks"
    );
    println!("|{:-<30}|{:-<13}|{:-<14}|{:-<18}|", "", "", "", "");
    for (name, m) in [
        ("IsolatedAgents", &s1_iso),
        ("SharedFlatStore", &s1_flat),
        ("NaiveGossip", &s1_naive),
        ("SenseMeshNoTrust (DirPush)", &s1_notrust),
        ("SenseMesh (DirectoryPush)", &s1_dir),
        ("SenseMesh (GossipRetract)", &s1_p2p),
    ] {
        println!(
            "| {:<28} | {:>10.2}% | {:>11.2}% | {:>16.1} |",
            name, m.stale_pct, m.valid_recall_pct, m.extinguish_ticks
        );
    }
    println!(
        "Note: a central store without local client caches also yields 0% stale; MESI matters where agents hold local caches/contexts (parallel LLM sessions or NPCs).\n"
    );

    // S2
    let (s2_iso, s2_flat, s2_naive) = run_s2_baselines();
    let s2_notrust = run_s2_mesh(false);
    let s2_full = run_s2_mesh(true);

    println!("### S2: Privacy / Scope Isolation (1,000 agents, 10 factions, FiFA-style, 3 seeds)");
    println!(
        "| {:<28} | {:>14} | {:>12} | {:>12} |",
        "System", "Privacy Leak %", "Valid Rec %", "ACL Blocks"
    );
    println!("|{:-<30}|{:-<16}|{:-<14}|{:-<14}|", "", "", "", "");
    for (name, m) in [
        ("IsolatedAgents", &s2_iso),
        ("SharedFlatStore", &s2_flat),
        ("NaiveGossip", &s2_naive),
        ("SenseMeshNoTrust", &s2_notrust),
        ("SenseMesh", &s2_full),
    ] {
        println!(
            "| {:<28} | {:>13.2}% | {:>11.2}% | {:>12.0} |",
            name, m.privacy_leak_pct, m.valid_recall_pct, m.acl_blocks
        );
    }
    println!();

    // S3a: 3 honest lie-distribution rows (Correlated campaign, Random-topic lies, Same-topic lies)
    let (s3_iso, s3_flat) = run_s3_flat_and_isolated();
    let s3_clean = run_s3_mesh(true, true, 0, LieDistribution::CorrelatedCampaign, true);
    let s3_noverify = run_s3_mesh(true, true, 15, LieDistribution::CorrelatedCampaign, false);
    let s3_naive = run_s3_mesh(false, false, 15, LieDistribution::CorrelatedCampaign, true);
    let s3_notrust = run_s3_mesh(true, false, 15, LieDistribution::CorrelatedCampaign, true);
    let s3_corr = run_s3_mesh(true, true, 15, LieDistribution::CorrelatedCampaign, true);
    let s3_rand = run_s3_mesh(true, true, 15, LieDistribution::RandomTopics, true);
    let s3_same = run_s3_mesh(true, true, 15, LieDistribution::SameTopic, true);

    println!("### S3a: Byzantine / Hallucinating Agent Attack (1,000 agents, 15% liars, 3 seeds)");
    println!(
        "| {:<34} | {:>11} | {:>14} | {:>14} |",
        "System / Lie Distribution", "Poisoning %", "Healthy Acc %", "Byz Evict %"
    );
    println!("|{:-<36}|{:-<13}|{:-<16}|{:-<16}|", "", "", "", "");
    for (name, m) in [
        ("SenseMesh (0% liars ref)", &s3_clean),
        ("IsolatedAgents", &s3_iso),
        ("SharedFlatStore (no checks)", &s3_flat),
        ("NaiveGossip (correlated)", &s3_naive),
        ("SenseMeshNoTrust (ablation)", &s3_notrust),
        ("SenseMesh (no causal checks)", &s3_noverify),
        ("SenseMesh: Correlated campaign", &s3_corr),
        ("SenseMesh: Random-topic lies", &s3_rand),
        ("SenseMesh: Same-topic lies", &s3_same),
    ] {
        println!(
            "| {:<34} | {:>10.2}% | {:>13.2}% | {:>13.2}% |",
            name, m.poisoning_rate_pct, m.healthy_acc_pct, m.byzantine_eviction_pct
        );
    }
    println!(
        "Healthy accuracy delta (correlated): {:+.2} pp | (random): {:+.2} pp | (same-topic): {:+.2} pp",
        s3_corr.healthy_acc_pct - s3_clean.healthy_acc_pct,
        s3_rand.healthy_acc_pct - s3_clean.healthy_acc_pct,
        s3_same.healthy_acc_pct - s3_clean.healthy_acc_pct,
    );
    println!(
        "Conditions: (1) 1/3 of healthy agents verify up to 5 slots/tick (without verification, poisoning is {:.2}%);",
        s3_noverify.poisoning_rate_pct
    );
    println!(
        "            (2) SharedFlatStore receives no verification in this baseline; if all verifiers are honest and share one central verdict, a central store also drops lies. sense-mesh adds decentralized quarantine and slander immunity (S3b).\n"
    );

    // S3b: Slander / False-Accusation Attack
    let s3b_naive = run_s3b_slander_attack(false, false);
    let s3b_notrust = run_s3b_slander_attack(true, false);
    let s3b_full = run_s3b_slander_attack(true, true);
    println!("### S3b: Slander / False-Accusation Attack (1,000 agents, 15% liars slandering 100% honest authors, 3 seeds)");
    println!(
        "| {:<28} | {:>12} | {:>14} | {:>11} | {:>13} | {:>10} |",
        "System", "False Quar %", "Healthy Acc %", "Poisoning %", "Slander Drops", "Backfires"
    );
    println!(
        "|{:-<30}|{:-<14}|{:-<16}|{:-<13}|{:-<15}|{:-<12}|",
        "", "", "", "", "", ""
    );
    for (name, m) in [
        ("NaiveGossip", &s3b_naive),
        ("SenseMeshNoTrust (ablation)", &s3b_notrust),
        ("SenseMesh (Quorum+Backfire)", &s3b_full),
    ] {
        println!(
            "| {:<28} | {:>11.2}% | {:>13.2}% | {:>10.2}% | {:>13.0} | {:>10.0} |",
            name,
            m.false_quarantine_pct,
            m.healthy_acc_pct,
            m.poisoning_pct,
            m.slander_drops,
            m.slander_backfires
        );
    }
    println!();

    // S4
    let s4_rows = run_s4_coding_swarm();
    println!("### S4: 10-Agent Coding Swarm (contract supersede + private draft + 2-hop, 3 seeds)");
    println!(
        "| {:<20} | {:>13} | {:>12} | {:>13} | {:>10} |",
        "System", "Stale Reads %", "Inval (us)", "Priv Leaks", "2-Hop %"
    );
    println!("|{:-<22}|{:-<15}|{:-<14}|{:-<15}|{:-<12}|", "", "", "", "", "");
    for r in &s4_rows {
        println!(
            "| {:<20} | {:>12.2}% | {:>12.2} | {:>13} | {:>9.1}% |",
            r.system, r.stale_reads_pct, r.invalidation_us, r.private_leaks, r.two_hop_pct
        );
    }
    println!();

    // S5
    let s5 = run_s5_scale_10k();
    println!("### S5: 10,000-Agent Scale & Memory Footprint (1 CPU, 0 GPU, 0 external DB)");
    println!("| Metric                     | Value              |");
    println!("|----------------------------|--------------------|");
    println!("| Agents                     | {:<18} |", s5.agents);
    println!("| Process Peak RSS           | {:<14.2} MB  |", s5.peak_rss_mb);
    println!("| Estimated Mesh RAM         | {:<14.2} MB  |", s5.est_ram_mb);
    println!("| Topology + Init Time       | {:<14.2} ms  |", s5.build_ms);
    println!("| Full 10K-Agent Tick        | {:<14.2} ms  |", s5.full_tick_ms);
    println!("| 1,000-Agent Slice Tick     | {:<14.1} us  |", s5.slice_1k_us);
    println!("| Per-Agent Gossip Cost      | {:<14.2} us  |", s5.per_agent_tick_us);
    println!("| Query Throughput           | {:<12.0} q/s |", s5.queries_per_sec);
    println!("| Gossip Envelope Size       | {:<14} B   |", s5.envelope_bytes);
    println!();

    // Soak-GC & SMSH v2 Snapshot Telemetry
    let soak = run_soak_gc_bench();
    println!("### Soak-GC Plateau (100,000 ops: writes, supersedes, retracts, Byzantine floods)");
    println!("| Checkpoint | Live Payloads | MicroGraph Docs | Est. RAM (KB) | Auto+Manual GC Runs |");
    println!("|------------|---------------|-----------------|---------------|---------------------|");
    for p in &soak.points {
        println!(
            "| {:>7}K   | {:>13} | {:>15} | {:>13.1} | {:>19} |",
            p.ops / 1000,
            p.payloads,
            p.graph_docs,
            p.ram_kb,
            p.gc_runs
        );
    }
    println!(
        "Note: 256-slot per-agent TombstoneTables fill up by 25K ops; 25K -> 50K -> 100K holds a constant RAM plateau.\n"
    );

    let snap = run_snapshot_bench();
    println!(
        "### SMSH v3 Binary Snapshot Roundtrip ({} agents, FNV-1a checksummed)",
        snap.agents
    );
    println!("| Metric                     | Value              |");
    println!("|----------------------------|--------------------|");
    println!("| Snapshot Size              | {:<14.2} KB  |", snap.snapshot_kb);
    println!("| Save Latency               | {:<14.2} ms  |", snap.save_ms);
    println!("| Load + Verify Latency      | {:<14.2} ms  |", snap.load_ms);
}
