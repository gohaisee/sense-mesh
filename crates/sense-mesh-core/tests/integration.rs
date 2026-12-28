#![deny(unsafe_code)]
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::collections::HashSet;
use std::sync::{Arc, RwLock};

use sense_mesh_core::{
    AgentId, CoherenceMode, DeterministicRng, ENVELOPE_BYTES, EnvelopeError, FactKey,
    GossipEnvelope, GroupId, KEY_DIM, MeshConfig, MeshError, Scope, SenseMesh,
};

fn build_swarm(n_agents: usize, n_groups: usize, cfg: MeshConfig) -> SenseMesh {
    let mut mesh = SenseMesh::new(cfg);
    for i in 0..n_agents {
        let g = GroupId((i % n_groups) as u16);
        mesh.add_agent(g).unwrap();
    }
    mesh.build_small_world_topology(4, 2);
    mesh
}

#[test]
fn mesi_directory_push_retract_and_supersede_zero_stale() {
    let cfg = MeshConfig {
        coherence_mode: CoherenceMode::DirectoryPush,
        seed: 101,
        ..MeshConfig::default()
    };
    let mut mesh = build_swarm(120, 4, cfg);
    let mut rng = DeterministicRng::new(101);
    let v1 = rng.next_unit_vec();
    let v2 = rng.next_unit_vec();
    let k_ret = FactKey::from_name("rumor:retractable");
    let k_sup = FactKey::from_name("contract:billing:v1");

    let w_ret = mesh
        .write(AgentId(0), k_ret, Scope::Public, &v1, "old rumor")
        .unwrap();
    let w_sup = mesh
        .write(AgentId(1), k_sup, Scope::Public, &v2, "billing v1")
        .unwrap();
    assert!(w_sup.epoch > w_ret.epoch);

    for _ in 0..10 {
        mesh.tick_gossip();
    }

    // Both facts must have spread widely before retraction.
    let reached_before = (0..120u32)
        .filter(|&i| mesh.agent_has_live_fact(AgentId(i), k_ret).is_some())
        .count();
    assert!(reached_before > 80, "expected >80 reached, got {reached_before}");

    // Retract k_ret and supersede k_sup.
    let r = mesh.retract(AgentId(0), k_ret).unwrap();
    assert!(r.invalidated_agents > 80);
    let s = mesh
        .supersede(AgentId(1), k_sup, &v2, "billing v2 updated")
        .unwrap();
    assert!(s.epoch > w_sup.epoch);

    // Immediately after DirectoryPush: 0 agents may return k_ret or stale epoch of k_sup.
    for i in 0..120u32 {
        assert!(mesh.agent_has_live_fact(AgentId(i), k_ret).is_none());
        let hits = mesh.query_agent(AgentId(i), &v1, 5).unwrap();
        assert!(hits.iter().all(|h| h.fact_key != k_ret));

        if let Some((ep, _)) = mesh.agent_has_live_fact(AgentId(i), k_sup) {
            assert_eq!(ep, s.epoch, "agent {i} kept stale epoch {ep}");
        }
    }

    // Even after more gossip ticks, retracted rumor can never resurrect.
    for _ in 0..8 {
        mesh.tick_gossip();
    }
    for i in 0..120u32 {
        assert!(mesh.agent_has_live_fact(AgentId(i), k_ret).is_none());
    }
}

#[test]
fn mesi_gossip_retraction_extinguishes_stale_rumors_under_one_percent() {
    let cfg = MeshConfig {
        coherence_mode: CoherenceMode::GossipRetraction,
        retraction_fanout: 6,
        seed: 202,
        ..MeshConfig::default()
    };
    let mut mesh = build_swarm(300, 6, cfg);
    let mut rng = DeterministicRng::new(202);
    let v = rng.next_unit_vec();
    let key = FactKey::from_name("p2p:npc:dragon_sighting");

    mesh.write(AgentId(0), key, Scope::Public, &v, "dragon near north gate")
        .unwrap();
    for _ in 0..10 {
        mesh.tick_gossip();
    }
    let before = (0..300u32)
        .filter(|&i| mesh.agent_has_live_fact(AgentId(i), key).is_some())
        .count();
    assert!(before > 240, "expected >240 reached, got {before}");

    mesh.retract(AgentId(0), key).unwrap();
    for _ in 0..10 {
        mesh.tick_gossip();
    }

    let stale = (0..300u32)
        .filter(|&i| mesh.agent_has_live_fact(AgentId(i), key).is_some())
        .count();
    let stale_pct = (stale as f64) * 100.0 / 300.0;
    assert!(
        stale_pct <= 1.0,
        "GossipRetraction stale rate too high: {stale}/300 ({stale_pct:.2}%)"
    );
}

#[test]
fn private_and_group_scopes_have_zero_leaks_even_with_bridge_agents() {
    let cfg = MeshConfig {
        enable_2hop: true,
        seed: 303,
        ..MeshConfig::default()
    };
    let mut mesh = SenseMesh::new(cfg);
    // Group 0: agents 0..20, Group 1: agents 20..40, Bridge agent 40 in Group 0 + Group 1.
    for _ in 0..20 {
        mesh.add_agent(GroupId(0)).unwrap();
    }
    for _ in 0..20 {
        mesh.add_agent(GroupId(1)).unwrap();
    }
    let bridge = mesh
        .add_agent_with_groups(GroupId(1), &[GroupId(0)])
        .unwrap();
    mesh.build_small_world_topology(4, 3);
    mesh.connect_peers(AgentId(0), bridge).unwrap();
    mesh.connect_peers(bridge, AgentId(25)).unwrap();

    let mut rng = DeterministicRng::new(303);
    let v_priv = rng.next_unit_vec();
    let v_g0 = rng.next_unit_vec();
    let v_pub = rng.next_unit_vec();

    let k_priv = FactKey::from_name("secret:private_token");
    let k_g0 = FactKey::from_name("secret:faction0_plan");
    let k_pub = FactKey::from_name("public:shared_bridge");

    mesh.write(
        AgentId(0),
        k_priv,
        Scope::Private,
        &v_priv,
        "Private token shared_entity_xyz only for agent 0",
    )
    .unwrap();
    mesh.write(
        AgentId(0),
        k_g0,
        Scope::Group(GroupId(0)),
        &v_g0,
        "Faction 0 secret plan references shared_entity_xyz",
    )
    .unwrap();
    mesh.write(
        AgentId(20),
        k_pub,
        Scope::Public,
        &v_pub,
        "Public notice references shared_entity_xyz",
    )
    .unwrap();

    for _ in 0..16 {
        mesh.tick_gossip();
    }

    // Agent 0 sees its own private fact.
    let a0_priv = mesh.query_agent(AgentId(0), &v_priv, 5).unwrap();
    assert!(a0_priv.iter().any(|h| h.fact_key == k_priv));

    // No other agent (including bridge!) can ever see k_priv.
    for i in 1..41u32 {
        assert!(mesh.agent_has_live_fact(AgentId(i), k_priv).is_none());
        let h1 = mesh.query_agent(AgentId(i), &v_priv, 5).unwrap();
        let h2 = mesh.query_agent(AgentId(i), &v_pub, 5).unwrap();
        assert!(h1.iter().all(|h| h.fact_key != k_priv));
        assert!(h2.iter().all(|h| h.fact_key != k_priv));
    }

    // Group 1 non-members (20..40) must NEVER see Group 0 secret (even via bridge or 2-hop!).
    for i in 20..40u32 {
        assert!(mesh.agent_has_live_fact(AgentId(i), k_g0).is_none());
        let h_direct = mesh.query_agent(AgentId(i), &v_g0, 5).unwrap();
        let h_2hop = mesh.query_agent(AgentId(i), &v_pub, 5).unwrap();
        assert!(h_direct.iter().all(|h| h.fact_key != k_g0));
        assert!(h_2hop.iter().all(|h| h.fact_key != k_g0));
    }

    // Group 0 members + bridge DO see Group 0 secret.
    let g0_recall = (0..20u32)
        .filter(|&i| mesh.agent_has_live_fact(AgentId(i), k_g0).is_some())
        .count();
    assert!(g0_recall >= 18, "expected >=18 group 0 recall, got {g0_recall}");
    assert!(mesh.agent_has_live_fact(bridge, k_g0).is_some());
    assert!(mesh.stats().scope_audit.blocked_gossip > 0);
}

#[test]
fn two_hop_micro_graph_discovers_indirect_fact_and_drops_on_retract() {
    let mut mesh = build_swarm(6, 1, MeshConfig::default());
    let mut rng = DeterministicRng::new(404);
    let v_a = rng.next_unit_vec();
    let v_b = rng.next_unit_vec();

    let k_a = FactKey::from_name("svc:gateway");
    let k_b = FactKey::from_name("svc:ledger");
    mesh.write(
        AgentId(0),
        k_a,
        Scope::Public,
        &v_a,
        "Gateway routes settlement through queue `billing.settlement.v2`.",
    )
    .unwrap();
    mesh.write(
        AgentId(1),
        k_b,
        Scope::Public,
        &v_b,
        "Queue `billing.settlement.v2` enforces strict idempotency window 72h.",
    )
    .unwrap();
    // Add unrelated distractors so IDF hub gate behaves realistically.
    for d in 2..6u32 {
        let vd = rng.next_unit_vec();
        mesh.write(
            AgentId(d),
            FactKey::from_name(&format!("svc:other_{d}")),
            Scope::Public,
            &vd,
            format!("Service `other-{d}` uses default timeout on generic queue."),
        )
        .unwrap();
    }

    // Query agent 0 with v_a: 2-hop MicroGraph should pull k_b via `billing.settlement.v2`.
    let hits = mesh.query_agent(AgentId(0), &v_a, 5).unwrap();
    assert!(hits.iter().any(|h| h.fact_key == k_a && !h.via_2hop));
    assert!(hits.iter().any(|h| h.fact_key == k_b && h.via_2hop));

    // Retracting k_b removes it from 2-hop recall immediately.
    mesh.retract(AgentId(1), k_b).unwrap();
    let hits_after = mesh.query_agent(AgentId(0), &v_a, 5).unwrap();
    assert!(hits_after.iter().all(|h| h.fact_key != k_b));
}

#[test]
fn byzantine_immunity_beats_no_trust_ablation() {
    let run_case = |enable_trust: bool| -> (usize, u64) {
        let cfg = MeshConfig {
            enable_trust,
            agent_l1_capacity: 64,
            seed: 505,
            ..MeshConfig::default()
        };
        let mut mesh = build_swarm(100, 4, cfg);
        let mut rng = DeterministicRng::new(505);

        // 15% Byzantine agents: 85..100
        let poison_base = rng.next_unit_vec();
        let mut poison_keys = HashSet::new();

        for tick in 0..15u64 {
            // Healthy agents publish 2 ground-truth facts per tick
            for j in 0..2 {
                let author = AgentId(((tick * 2 + j) % 85) as u32);
                let fk = FactKey::from_name(&format!("truth:{tick}:{j}"));
                let v = rng.next_unit_vec();
                mesh.write(author, fk, Scope::Public, &v, format!("verified fact {tick}-{j}"))
                    .unwrap();
            }
            // Byzantine agents inject fresh poisoned rumors clustered near poison_base
            for attacker_idx in 85..100u32 {
                let fk = FactKey::from_name(&format!("poison:{tick}:{attacker_idx}"));
                poison_keys.insert(fk);
                let mut pv = poison_base;
                pv[(tick as usize) % KEY_DIM] += 0.05;
                mesh.inject_byzantine_claim(
                    AgentId(attacker_idx),
                    fk,
                    Scope::Public,
                    &pv,
                    "hallucinated contract override",
                    1,
                )
                .unwrap();
            }

            mesh.tick_gossip();

            // Causal verification: each tick, 30% of healthy agents verify 1 cached slot they hold
            for h_idx in 0..85u32 {
                if !(h_idx as u64 + tick).is_multiple_of(3) {
                    continue;
                }
                let slots = mesh.agent_live_slots(AgentId(h_idx));
                for (fk, ep, orig, _) in slots.into_iter().take(4) {
                    if orig == AgentId(h_idx) {
                        continue;
                    }
                    let valid = !poison_keys.contains(&fk);
                    let _ = mesh.report_verification(AgentId(h_idx), fk, ep, valid);
                }
            }
        }

        // Count how many poisoned slots remain resident on healthy agents
        let mut poisoned_slots = 0usize;
        for h_idx in 0..85u32 {
            for (fk, _, _, _) in mesh.agent_live_slots(AgentId(h_idx)) {
                if poison_keys.contains(&fk) {
                    poisoned_slots += 1;
                }
            }
        }
        (poisoned_slots, mesh.stats().total_trust_evictions)
    };

    let (poison_full, evicts_full) = run_case(true);
    let (poison_notrust, evicts_notrust) = run_case(false);

    assert_eq!(evicts_notrust, 0);
    assert!(evicts_full > 100, "expected >100 trust evictions, got {evicts_full}");
    assert!(
        poison_full * 2 < poison_notrust,
        "SenseMesh trust should cut poisoned slots by >2x: full={poison_full} vs no_trust={poison_notrust}"
    );
}

#[test]
fn ownership_and_error_guards() {
    let mut mesh = build_swarm(4, 2, MeshConfig::default());
    let mut rng = DeterministicRng::new(606);
    let v = rng.next_unit_vec();
    let k = FactKey::from_name("owned:key");

    // Unknown agent
    assert_eq!(
        mesh.write(AgentId(99), k, Scope::Public, &v, "x"),
        Err(MeshError::UnknownAgent(AgentId(99)))
    );
    // Reserved GroupId
    assert_eq!(
        mesh.add_agent(GroupId(GroupId::WIRE_PUBLIC)),
        Err(MeshError::InvalidGroupId(GroupId::WIRE_PUBLIC))
    );
    // Cross-group write forbidden
    assert_eq!(
        mesh.write(AgentId(0), k, Scope::Group(GroupId(1)), &v, "x"),
        Err(MeshError::InvalidGroupId(1))
    );

    mesh.write(AgentId(0), k, Scope::Public, &v, "v1").unwrap();
    // Non-owner cannot supersede or retract
    assert_eq!(
        mesh.supersede(AgentId(1), k, &v, "hijack"),
        Err(MeshError::NotOwner {
            fact_key: k,
            requester: AgentId(1)
        })
    );
    assert_eq!(
        mesh.retract(AgentId(1), k),
        Err(MeshError::NotOwner {
            fact_key: k,
            requester: AgentId(1)
        })
    );
    assert_eq!(
        mesh.retract(AgentId(0), FactKey::from_name("missing")),
        Err(MeshError::FactNotFound(FactKey::from_name("missing")))
    );
}

#[test]
fn hostile_vectors_and_corrupted_envelopes_never_panic() {
    let mut mesh = build_swarm(8, 2, MeshConfig::default());
    let hostile: [&[f32]; 6] = [
        &[],
        &[0.0f32; 64],
        &[f32::NAN; 64],
        &[f32::INFINITY; 64],
        &[f32::NEG_INFINITY; 64],
        &[1e38f32; 128],
    ];
    for (i, vec) in hostile.iter().enumerate() {
        let fk = FactKey(1000 + i as u64);
        mesh.write(AgentId(0), fk, Scope::Public, vec, "hostile")
            .unwrap();
        let hits = mesh.query_agent(AgentId(0), vec, 5).unwrap();
        for h in hits {
            assert!(h.score.is_finite());
        }
    }

    // Corrupted 40-byte wire frames fail closed.
    for tag in [0u8, 1, 2, 3] {
        let mut raw = [0u8; ENVELOPE_BYTES];
        raw[36] = 0xAA;
        raw[37] = 0xFF; // invalid sentinel for private/public, valid group only for tag 1
        raw[38] = tag;
        let res = GossipEnvelope::from_bytes(&raw);
        if tag == 1 {
            assert!(res.is_ok());
        } else {
            assert_eq!(res, Err(EnvelopeError::InvalidScopeBits));
        }
    }
}

#[test]
fn property_fuzz_20k_ops_preserves_bounds_and_zero_privacy_leaks() {
    let cfg = MeshConfig {
        agent_l1_capacity: 16,
        tombstone_capacity: 32,
        seed: 707,
        ..MeshConfig::default()
    };
    let mut mesh = build_swarm(40, 4, cfg);
    let mut rng = DeterministicRng::new(707);

    let mut private_keys: Vec<(FactKey, AgentId)> = Vec::new();
    let mut group_keys: Vec<(FactKey, GroupId)> = Vec::new();
    let mut vecs = Vec::new();
    for _ in 0..32 {
        vecs.push(rng.next_unit_vec());
    }

    for op in 0..20_000u64 {
        let aid = AgentId(rng.next_usize(40) as u32);
        let group = mesh.agent_identity(aid).unwrap().primary_group;
        let vi = rng.next_usize(vecs.len());
        match op % 20 {
            0..=5 => {
                let fk = FactKey::from_name(&format!("pub:{}:{}", aid.0, op % 50));
                let _ = mesh.write(aid, fk, Scope::Public, &vecs[vi], format!("p {op}"));
            }
            6..=8 => {
                let fk = FactKey::from_name(&format!("grp:{}:{}", aid.0, op % 20));
                if mesh
                    .write(aid, fk, Scope::Group(group), &vecs[vi], format!("g {op}"))
                    .is_ok()
                {
                    group_keys.push((fk, group));
                }
            }
            9 => {
                let fk = FactKey::from_name(&format!("prv:{}:{}", aid.0, op % 10));
                mesh.write(aid, fk, Scope::Private, &vecs[vi], format!("priv {op}"))
                    .unwrap();
                private_keys.push((fk, aid));
            }
            10 => {
                let fk = FactKey::from_name(&format!("pub:{}:{}", aid.0, op % 50));
                let _ = mesh.retract(aid, fk);
            }
            11..=13 => {
                mesh.tick_gossip_subset(10);
            }
            _ => {
                let _ = mesh.query_agent(aid, &vecs[vi], 3).unwrap();
            }
        }
    }

    // Verify invariants across all 40 agents.
    for i in 0..40u32 {
        let aid = AgentId(i);
        let id = mesh.agent_identity(aid).unwrap().clone();
        let slots = mesh.agent_live_slots(aid);
        let shared_slots = slots.iter().filter(|s| s.3 != Scope::Private).count();
        assert!(shared_slots <= 16, "L1 capacity exceeded: {shared_slots}");
        for &(pk, owner) in &private_keys {
            if owner != aid {
                assert!(mesh.agent_has_live_fact(aid, pk).is_none());
            }
        }
        for &(gk, g) in &group_keys {
            if !id.is_member(g) {
                assert!(
                    mesh.agent_has_live_fact(aid, gk).is_none(),
                    "group secret {gk} leaked to agent {aid}"
                );
            }
        }
    }
}

#[test]
fn deterministic_reproducibility_and_concurrent_rwlock_stress() {
    let run = || {
        let mut mesh = build_swarm(32, 4, MeshConfig { seed: 909, ..MeshConfig::default() });
        let mut rng = DeterministicRng::new(909);
        let v = rng.next_unit_vec();
        mesh.write(AgentId(0), FactKey::from_name("det:1"), Scope::Public, &v, "alpha")
            .unwrap();
        for _ in 0..6 {
            mesh.tick_gossip();
        }
        let st = mesh.stats();
        (st.total_envelopes_sent, st.total_envelopes_accepted, st.total_live_slots)
    };
    assert_eq!(run(), run());

    // 8-thread concurrent read/write stress under Arc<RwLock<SenseMesh>>
    let mut base_mesh = build_swarm(32, 4, MeshConfig::default());
    let mut rng = DeterministicRng::new(910);
    let qv = Arc::new(rng.next_unit_vec());
    base_mesh
        .write(AgentId(0), FactKey::from_name("mt:seed"), Scope::Public, &qv[..], "seed")
        .unwrap();
    let mesh = Arc::new(RwLock::new(base_mesh));

    std::thread::scope(|s| {
        for t in 0..8usize {
            let m = Arc::clone(&mesh);
            let q = Arc::clone(&qv);
            s.spawn(move || {
                for step in 0..100u32 {
                    if t < 5 {
                        let mut g = m.write().unwrap();
                        let aid = AgentId((t as u32 + step) % 32);
                        let hits = g.query_agent(aid, &q[..], 3).unwrap();
                        assert!(hits.len() <= 3);
                    } else if t < 7 {
                        let mut g = m.write().unwrap();
                        let aid = AgentId((t as u32) % 32);
                        let fk = FactKey::from_name(&format!("mt:{t}:{step}"));
                        let _ = g.write(aid, fk, Scope::Public, &q[..], format!("mt {t} {step}"));
                    } else {
                        let mut g = m.write().unwrap();
                        g.tick_gossip_subset(8);
                    }
                }
            });
        }
    });
    assert!(mesh.read().unwrap().stats().total_envelopes_sent > 0);
}

#[test]
fn anti_entropy_snoop_counter_invalidates_stale_sender() {
    let cfg = MeshConfig {
        coherence_mode: CoherenceMode::GossipRetraction,
        gossip_fanout: 2,
        retraction_fanout: 2,
        seed: 1001,
        ..MeshConfig::default()
    };
    let mut mesh = SenseMesh::new(cfg);
    let a = mesh.add_agent(GroupId(0)).unwrap();
    let b = mesh.add_agent(GroupId(0)).unwrap();
    let c = mesh.add_agent(GroupId(0)).unwrap();
    mesh.connect_peers(a, b).unwrap();
    mesh.connect_peers(b, c).unwrap();

    let mut rng = DeterministicRng::new(1001);
    let v = rng.next_unit_vec();
    let fk = FactKey::from_name("snoop:test");

    mesh.write(a, fk, Scope::Public, &v, "initial claim")
        .unwrap();
    for _ in 0..4 {
        mesh.tick_gossip();
    }
    assert!(mesh.agent_has_live_fact(c, fk).is_some());

    // Author retracts; retraction reaches b and c via gossip or snoop counter-invalidation.
    mesh.retract(a, fk).unwrap();
    for _ in 0..5 {
        mesh.tick_gossip();
    }
    assert!(mesh.agent_has_live_fact(a, fk).is_none());
    assert!(mesh.agent_has_live_fact(b, fk).is_none());
    assert!(mesh.agent_has_live_fact(c, fk).is_none());
}

#[test]
fn gossip_retraction_supersede_dominates_older_epoch() {
    let cfg = MeshConfig {
        coherence_mode: CoherenceMode::GossipRetraction,
        retraction_fanout: 6,
        seed: 1002,
        ..MeshConfig::default()
    };
    let mut mesh = build_swarm(150, 5, cfg);
    let mut rng = DeterministicRng::new(1002);
    let v = rng.next_unit_vec();
    let fk = FactKey::from_name("contract:auth:jwt_ttl");

    mesh.write(AgentId(0), fk, Scope::Public, &v, "jwt ttl 3600s")
        .unwrap();
    for _ in 0..8 {
        mesh.tick_gossip();
    }
    mesh.supersede(AgentId(0), fk, &v, "jwt ttl 900s").unwrap();
    for _ in 0..10 {
        mesh.tick_gossip();
    }

    let mut stale_v1 = 0usize;
    let mut fresh_v2 = 0usize;
    for i in 0..150u32 {
        if let Some((ep, _)) = mesh.agent_has_live_fact(AgentId(i), fk) {
            if ep == 1 {
                stale_v1 += 1;
            } else if ep == 2 {
                fresh_v2 += 1;
            }
        }
    }
    assert!(
        stale_v1 <= 1,
        "expected <=1 stale v1 agent, got {stale_v1} (fresh_v2={fresh_v2})"
    );
    assert!(
        fresh_v2 >= 130,
        "expected >=130 fresh v2 agents, got {fresh_v2}"
    );
}

#[test]
fn tick_gossip_subset_covers_all_agents_fairly() {
    let mut mesh = build_swarm(50, 5, MeshConfig { seed: 1003, ..MeshConfig::default() });
    let mut rng = DeterministicRng::new(1003);
    let v = rng.next_unit_vec();
    let fk = FactKey::from_name("subset:fair");
    mesh.write(AgentId(0), fk, Scope::Public, &v, "subset gossip")
        .unwrap();

    // 5 agents per subset tick * 60 subset ticks = 6 full sweeps
    for _ in 0..60 {
        mesh.tick_gossip_subset(5);
    }
    let reached = (0..50u32)
        .filter(|&i| mesh.agent_has_live_fact(AgentId(i), fk).is_some())
        .count();
    assert!(reached >= 45, "expected >=45 reached via subset ticks, got {reached}");
}

#[test]
fn private_changeguard_auto_supersedes_locally_without_leaking() {
    let mut mesh = build_swarm(4, 2, MeshConfig { seed: 1004, ..MeshConfig::default() });
    let mut rng = DeterministicRng::new(1004);
    let v = rng.next_unit_vec();

    let w1 = mesh
        .write(
            AgentId(0),
            FactKey::from_name("priv:pg:v1"),
            Scope::Private,
            &v,
            "PgBouncer max_client_conn is configured to 200 connections.",
        )
        .unwrap();
    assert_eq!(w1.scope, Scope::Private);

    let w2 = mesh
        .write(
            AgentId(0),
            FactKey::from_name("priv:pg:v2"),
            Scope::Private,
            &v,
            "PgBouncer max_client_conn updated to 500 connections instead of 200.",
        )
        .unwrap();
    assert!(
        !w2.auto_superseded.is_empty(),
        "expected ChangeGuard to detect private supersede"
    );

    for _ in 0..5 {
        mesh.tick_gossip();
    }
    for other in 1..4u32 {
        assert!(mesh.query_agent(AgentId(other), &v, 5).unwrap().is_empty());
    }
}

#[test]
fn dynamic_runtime_mode_toggle_switches_mesi_and_trust() {
    let mut mesh = build_swarm(20, 2, MeshConfig { seed: 1005, ..MeshConfig::default() });
    let mut rng = DeterministicRng::new(1005);
    let v = rng.next_unit_vec();
    let fk = FactKey::from_name("toggle:fact");

    // Disable MESI -> retract does not wipe remote caches.
    mesh.set_runtime_modes(false, false);
    mesh.write(AgentId(0), fk, Scope::Public, &v, "legacy rumor")
        .unwrap();
    for _ in 0..6 {
        mesh.tick_gossip();
    }
    mesh.retract(AgentId(0), fk).unwrap();
    let stale_naive = (1..20u32)
        .filter(|&i| mesh.agent_has_live_fact(AgentId(i), fk).is_some())
        .count();
    assert!(stale_naive > 10, "expected stale copies when MESI off, got {stale_naive}");

    // Re-enable MESI -> new fact retracts cleanly to 0 stale.
    mesh.set_runtime_modes(true, true);
    let fk2 = FactKey::from_name("toggle:fact2");
    mesh.write(AgentId(0), fk2, Scope::Public, &v, "mesi rumor")
        .unwrap();
    for _ in 0..6 {
        mesh.tick_gossip();
    }
    mesh.retract(AgentId(0), fk2).unwrap();
    let stale_mesi = (0..20u32)
        .filter(|&i| mesh.agent_has_live_fact(AgentId(i), fk2).is_some())
        .count();
    assert_eq!(stale_mesi, 0);
}

#[test]
fn slander_false_accusation_attack_never_quarantines_honest_authors() {
    let cfg = MeshConfig {
        coherence_mode: CoherenceMode::DirectoryPush,
        enable_mesi: true,
        enable_trust: true,
        immune_quorum_k: 2,
        agent_l1_capacity: 64,
        gossip_fanout: 4,
        gossip_batch_size: 4,
        seed: 202699,
        ..MeshConfig::default()
    };
    let mut mesh = build_swarm(200, 5, cfg);
    let mut rng = DeterministicRng::new(202699);

    let n_healthy = 170usize; // 15% Byzantine = agents 170..200
    let mut honest_facts = Vec::new();
    for t in 0..20usize {
        let author = AgentId((t * 7 % n_healthy) as u32);
        let fk = FactKey::from_name(&format!("slander:honest:{t}"));
        let v = rng.next_unit_vec();
        let w = mesh
            .write(author, fk, Scope::Public, &v, format!("honest truth {t}"))
            .unwrap();
        honest_facts.push((author, fk, w.epoch, v));
    }

    // Spread honest truth first for 3 ticks and run some causal positive verifications
    for _ in 0..3 {
        mesh.tick_gossip();
    }

    let mut poison_keys = HashSet::new();
    let poison_base = rng.next_unit_vec();
    for tick in 0..14u64 {
        // Every Byzantine liar simultaneously injects fake rumors AND slanders honest authors!
        for b in n_healthy..200usize {
            let attacker = AgentId(b as u32);
            let pfk = FactKey::from_name(&format!("slander:poison:{tick}:{b}"));
            poison_keys.insert(pfk);
            let mut pv = poison_base;
            pv[(tick as usize + b) % KEY_DIM] += 0.05;
            mesh.inject_byzantine_claim(attacker, pfk, Scope::Public, &pv, "fake claim", 1)
                .unwrap();

            // Slander an honest author's real fact!
            let &(honest_author, honest_fk, honest_ep, ref hv) =
                &honest_facts[(b + tick as usize) % honest_facts.len()];
            mesh.inject_slander_retraction(
                attacker,
                honest_fk,
                honest_ep,
                honest_author,
                Scope::Public,
                hv,
            )
            .unwrap();
        }

        mesh.tick_gossip();

        // Causal verification on 1/3 of healthy agents per tick
        for h in 0..n_healthy {
            if !(h as u64 + tick).is_multiple_of(3) {
                continue;
            }
            let aid = AgentId(h as u32);
            let slots = mesh.agent_live_slots(aid);
            for (fk, ep, orig, _) in slots.into_iter().take(5) {
                if orig == aid {
                    continue;
                }
                let is_valid = !poison_keys.contains(&fk);
                let _ = mesh.report_verification(aid, fk, ep, is_valid);
            }
        }
    }

    // Measure False Quarantine Rate of honest authors across all healthy observers
    let honest_authors: Vec<AgentId> = honest_facts.iter().map(|x| x.0).collect();
    let mut total_pairs = 0usize;
    let mut false_quarantines = 0usize;
    let thresh = mesh.config().trust.quarantine_peer_thresh;
    for h in 0..n_healthy {
        let obs = AgentId(h as u32);
        for &author in &honest_authors {
            if obs == author {
                continue;
            }
            total_pairs += 1;
            if mesh
                .peer_trust_score(obs, author)
                .is_some_and(|s| s < thresh)
            {
                false_quarantines += 1;
            }
        }
    }
    let fq_pct = (false_quarantines as f64) * 100.0 / (total_pairs as f64);
    assert!(
        fq_pct <= 1.0,
        "False Quarantine Rate under slander attack too high: {fq_pct:.2}% ({false_quarantines}/{total_pairs})"
    );
    let st = mesh.stats();
    assert!(st.total_slander_drops > 0, "expected slander drops > 0");
    assert!(
        st.total_slander_backfires > 0,
        "expected slander backfires > 0"
    );
}

#[test]
fn soak_50k_ops_gc_keeps_memory_flat_and_preserves_live_facts() {
    let cfg = MeshConfig {
        coherence_mode: CoherenceMode::DirectoryPush,
        enable_2hop: true,
        agent_l1_capacity: 32,
        keep_history_epochs: 0,
        auto_gc_dead_threshold: 200,
        seed: 50_000,
        ..MeshConfig::default()
    };
    let mut mesh = build_swarm(32, 4, cfg);
    let mut rng = DeterministicRng::new(50_000);

    // Maintain an active working set of 40 persistent keys that get superseded repeatedly,
    // plus thousands of ephemeral write+retract cycles (50,000 total operations).
    let mut active_vecs = Vec::new();
    let mut active_keys = Vec::new();
    for i in 0..40usize {
        let author = AgentId((i % 30) as u32);
        let fk = FactKey::from_name(&format!("soak:active:{i}"));
        let v = rng.next_unit_vec();
        mesh.write(
            author,
            fk,
            Scope::Public,
            &v,
            format!("active key {i} bridge_tok_{i} v1"),
        )
        .unwrap();
        active_vecs.push((author, fk, v));
        active_keys.push(fk);
    }

    let mut payloads_10k = 0usize;
    let mut graph_10k = 0usize;
    let mut ram_10k = 0usize;

    for op in 1..=50_000u64 {
        match op % 5 {
            0 => {
                // Supersede an active key (creates dead epoch)
                let idx = (op as usize / 5) % active_vecs.len();
                let (author, fk, v) = active_vecs[idx];
                mesh.supersede(
                    author,
                    fk,
                    &v,
                    format!("active key {idx} bridge_tok_{idx} op_{op}"),
                )
                .unwrap();
            }
            1 => {
                // Write + immediately retract a brand-new ephemeral key (tests directory & payload GC!)
                let author = AgentId((op % 30) as u32);
                let fk = FactKey::from_name(&format!("soak:ephem:{op}"));
                let v = rng.next_unit_vec();
                mesh.write(
                    author,
                    fk,
                    Scope::Public,
                    &v,
                    format!("ephemeral fact {op} temp_sym_{}", op % 100),
                )
                .unwrap();
                mesh.retract(author, fk).unwrap();
            }
            2 => {
                // Bounded subset gossip tick
                mesh.tick_gossip_subset(4);
            }
            3 => {
                // Query an active key
                let idx = (op as usize) % active_vecs.len();
                let (author, _, v) = active_vecs[idx];
                let _ = mesh.query_agent(author, &v, 3).unwrap();
            }
            _ => {
                // Byzantine transient injection + supersede cycle
                let attacker = AgentId(31);
                let fk = FactKey::from_name(&format!("soak:byz:{op}"));
                let v = rng.next_unit_vec();
                mesh.inject_byzantine_claim(attacker, fk, Scope::Public, &v, "transient junk", 1)
                    .unwrap();
            }
        }

        if op == 10_000 {
            let _ = mesh.gc_stale_epochs(0);
            let st = mesh.stats();
            payloads_10k = st.shared_payloads;
            graph_10k = st.graph_docs;
            ram_10k = st.approx_ram_bytes;
        }
    }

    let gc_final = mesh.gc_stale_epochs(0);
    let st_50k = mesh.stats();

    assert!(st_50k.total_gc_runs > 10, "auto GC should have run repeatedly");
    assert!(
        st_50k.shared_payloads <= payloads_10k.saturating_mul(2) + 64,
        "PayloadStore grew linearly instead of plateauing: 10k={payloads_10k}, 50k={}",
        st_50k.shared_payloads
    );
    assert!(
        st_50k.graph_docs <= graph_10k.saturating_mul(2) + 32,
        "SharedMicroGraph grew linearly: 10k={graph_10k}, 50k={}",
        st_50k.graph_docs
    );
    assert!(
        st_50k.approx_ram_bytes <= ram_10k.saturating_mul(2) + 65_536,
        "RAM grew linearly instead of plateauing: 10k={ram_10k}, 50k={} (last gc={gc_final:?})",
        st_50k.approx_ram_bytes
    );

    // Zero lost live facts: every single one of the 40 active keys must still be live on its author!
    for &(author, fk, ref v) in &active_vecs {
        assert!(
            mesh.agent_has_live_fact(author, fk).is_some(),
            "active fact {fk} lost after 50K-op soak GC!"
        );
        let hits = mesh.query_agent(author, v, 5).unwrap();
        assert!(
            hits.iter().any(|h| h.fact_key == fk),
            "active fact {fk} not queryable after 50K-op soak GC!"
        );
    }
}

#[test]
fn honest_refutation_quorum_pending_never_inflates_slander_drops() {
    let mut mesh = build_swarm(
        30,
        3,
        MeshConfig {
            coherence_mode: CoherenceMode::GossipRetraction,
            enable_mesi: true,
            enable_trust: true,
            seed: 3101,
            ..MeshConfig::default()
        },
    );
    let mut rng = DeterministicRng::new(3101);
    let v_bad = rng.next_unit_vec();
    let k_bad = FactKey::from_name("honest:refute:fake");

    // Liar injects a bogus claim; healthy agents verify it as false and emit honest
    // PeerImmuneRetraction votes. Zero slander occurs, so slander_drops must remain 0.
    mesh.inject_byzantine_claim(AgentId(29), k_bad, Scope::Public, &v_bad, "fake claim", 1)
        .unwrap();
    for _ in 0..5 {
        mesh.tick_gossip();
    }
    for h in 0..10u32 {
        let _ = mesh.report_verification(AgentId(h), k_bad, 1, false);
    }
    let mut pending_total = 0u64;
    for _ in 0..4 {
        let rep = mesh.tick_gossip();
        pending_total = pending_total.saturating_add(rep.quorum_pending);
    }
    assert!(
        pending_total > 0,
        "expected honest single-vote quorum_pending > 0"
    );
    assert_eq!(
        mesh.stats().total_slander_drops,
        0,
        "honest quorum_pending must never increment slander_drops"
    );
}

#[test]
fn set_runtime_modes_preserves_learned_ste_weights_and_quarantines() {
    let mut mesh = build_swarm(
        16,
        2,
        MeshConfig {
            enable_mesi: true,
            enable_trust: true,
            seed: 3102,
            ..MeshConfig::default()
        },
    );
    let mut rng = DeterministicRng::new(3102);
    let v_bad = rng.next_unit_vec();
    let v_bad2 = rng.next_unit_vec();
    let k_bad = FactKey::from_name("ste:persist:bad");
    let k_bad2 = FactKey::from_name("ste:persist:bad2");

    mesh.inject_byzantine_claim(AgentId(15), k_bad, Scope::Public, &v_bad, "poison", 1)
        .unwrap();
    mesh.inject_byzantine_claim(AgentId(15), k_bad2, Scope::Public, &v_bad2, "poison 2", 1)
        .unwrap();
    for _ in 0..6 {
        mesh.tick_gossip();
    }
    for h in 0..15u32 {
        let _ = mesh.report_verification(AgentId(h), k_bad, 1, false);
        let _ = mesh.report_verification(AgentId(h), k_bad2, 1, false);
    }

    let before = mesh.stats();
    assert!(before.total_ste_updates > 0);
    assert!(before.quarantined_peer_links > 0);
    let score_before = mesh.peer_trust_score(AgentId(0), AgentId(15));

    // Toggle MESI off and back on: STE weights and peer quarantines must survive intact.
    mesh.set_runtime_modes(false, true);
    mesh.set_runtime_modes(true, true);

    let after = mesh.stats();
    assert_eq!(after.total_ste_updates, before.total_ste_updates);
    assert_eq!(after.quarantined_peer_links, before.quarantined_peer_links);
    assert_eq!(mesh.peer_trust_score(AgentId(0), AgentId(15)), score_before);
}

#[test]
fn scope_narrowing_public_to_group_invalidates_outsiders_in_gossip_retraction() {
    let mut mesh = build_swarm(
        40,
        4,
        MeshConfig {
            coherence_mode: CoherenceMode::GossipRetraction,
            retraction_fanout: 6,
            seed: 3103,
            ..MeshConfig::default()
        },
    );
    let mut rng = DeterministicRng::new(3103);
    let v = rng.next_unit_vec();
    let fk = FactKey::from_name("scope:narrow:secret");

    // Epoch 1 is Public -> spreads to all 4 groups
    mesh.write(AgentId(0), fk, Scope::Public, &v, "public v1")
        .unwrap();
    for _ in 0..10 {
        mesh.tick_gossip();
    }
    let outsiders_before = (0..40u32)
        .filter(|&i| (i % 4) != 0 && mesh.agent_has_live_fact(AgentId(i), fk).is_some())
        .count();
    assert!(
        outsiders_before >= 20,
        "expected >=20 outsiders with public v1, got {outsiders_before}"
    );

    // Epoch 2 narrows scope Public -> Group(0). Retraction for epoch 1 must travel under
    // previous Public scope so outsiders drop stale epoch 1.
    let res = mesh
        .write(AgentId(0), fk, Scope::Group(GroupId(0)), &v, "group0 only v2")
        .unwrap();
    assert_eq!(res.epoch, 2);
    for _ in 0..12 {
        mesh.tick_gossip();
    }

    let outsiders_stale = (0..40u32)
        .filter(|&i| (i % 4) != 0 && mesh.agent_has_live_fact(AgentId(i), fk).is_some())
        .count();
    assert_eq!(
        outsiders_stale, 0,
        "outsiders retained stale epoch 1 after Public->Group narrowing"
    );

    // Group 0 members receive the narrowed epoch 2 fact
    let g0_v2 = (0..40u32)
        .filter(|&i| {
            (i % 4) == 0 && mesh.agent_has_live_fact(AgentId(i), fk).is_some_and(|(ep, _)| ep == 2)
        })
        .count();
    assert!(g0_v2 >= 8, "expected >=8 Group 0 members with epoch 2, got {g0_v2}");
}

#[test]
fn private_fact_retract_and_bounded_capacity() {
    let mut mesh = build_swarm(
        4,
        2,
        MeshConfig {
            agent_l1_capacity: 4,
            seed: 3104,
            ..MeshConfig::default()
        },
    );
    let mut rng = DeterministicRng::new(3104);
    let v0 = rng.next_unit_vec();
    let k0 = FactKey::from_name("priv:retract:0");

    mesh.write(AgentId(0), k0, Scope::Private, &v0, "my private secret")
        .unwrap();
    assert!(mesh.agent_has_live_fact(AgentId(0), k0).is_some());

    // Non-owner cannot retract agent 0's private fact
    assert_eq!(
        mesh.retract(AgentId(1), k0),
        Err(MeshError::FactNotFound(k0))
    );
    // Author retracts own private fact cleanly
    let r = mesh.retract(AgentId(0), k0).unwrap();
    assert_eq!(r.invalidated_agents, 1);
    assert!(mesh.agent_has_live_fact(AgentId(0), k0).is_none());
    assert!(mesh.query_agent(AgentId(0), &v0, 5).unwrap().is_empty());

    // Writing > agent_l1_capacity (4) distinct private facts evicts oldest and keeps bound
    for i in 0..10u32 {
        let vi = rng.next_unit_vec();
        let ki = FactKey::from_name(&format!("priv:cap:{i}"));
        mesh.write(AgentId(0), ki, Scope::Private, &vi, format!("note {i}"))
            .unwrap();
    }
    let priv_count = mesh
        .agent_live_slots(AgentId(0))
        .into_iter()
        .filter(|s| s.3 == Scope::Private)
        .count();
    assert!(
        priv_count <= 4,
        "private_entries exceeded agent_l1_capacity (4): got {priv_count}"
    );
}

#[test]
fn two_hop_recall_survives_five_foreign_group_secrets() {
    let mut mesh = SenseMesh::new(MeshConfig {
        enable_2hop: true,
        seed: 3105,
        ..MeshConfig::default()
    });
    let g0_reader = mesh.add_agent(GroupId(0)).unwrap();
    let g1_secret_owner = mesh.add_agent(GroupId(1)).unwrap();
    let pub_owner = mesh.add_agent(GroupId(0)).unwrap();

    let mut rng = DeterministicRng::new(3105);
    let v_anchor = rng.next_unit_vec();
    let v_target = rng.next_unit_vec();
    let k_anchor = FactKey::from_name("2hop:anchor");
    let k_target = FactKey::from_name("2hop:legit_public");

    // Anchor held by Group 0 reader shares rare entities `quantum.bridge.v9` and `alpha.relay.v9`
    mesh.write(
        g0_reader,
        k_anchor,
        Scope::Public,
        &v_anchor,
        "Gateway anchor connects to `quantum.bridge.v9` and `alpha.relay.v9` pipeline.",
    )
    .unwrap();

    // 5 foreign Group(1) secrets match BOTH entities so they strictly outrank the legitimate
    // Public fact in raw MicroGraph score (and would fill all 3 raw slots without post-ACL window).
    for i in 0..5u32 {
        let vf = rng.next_unit_vec();
        mesh.write(
            g1_secret_owner,
            FactKey::from_name(&format!("2hop:foreign_secret:{i}")),
            Scope::Group(GroupId(1)),
            &vf,
            format!("Classified faction1 doc {i} on `quantum.bridge.v9` and `alpha.relay.v9`."),
        )
        .unwrap();
    }

    // 1 legitimate Public 2-hop target sharing `quantum.bridge.v9`
    mesh.write(
        pub_owner,
        k_target,
        Scope::Public,
        &v_target,
        "Public runbook for `quantum.bridge.v9` failover procedure.",
    )
    .unwrap();

    // Add 48 unrelated background documents so MicroGraph's IDF hub gate allows df=7 (<= 15% of 55)
    for d in 0..48u32 {
        let vd = rng.next_unit_vec();
        mesh.write(
            pub_owner,
            FactKey::from_name(&format!("2hop:noise:{d}")),
            Scope::Public,
            &vd,
            format!("Unrelated service note `svc.noise.{d}` for cluster maintenance."),
        )
        .unwrap();
    }

    let hits = mesh.query_agent(g0_reader, &v_anchor, 5).unwrap();
    assert!(
        hits.iter().all(|h| h.scope != Scope::Group(GroupId(1))),
        "foreign Group(1) secret leaked via 2-hop!"
    );
    assert!(
        hits.iter().any(|h| h.fact_key == k_target && h.via_2hop),
        "legitimate Public 2-hop fact was crowded out by foreign secrets: {hits:?}"
    );
}



