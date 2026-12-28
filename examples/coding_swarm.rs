//! 10-agent microservice coding swarm demonstrating MESI contract invalidation,
//! strict private draft isolation, and 2-hop impact discovery via `sense-core::MicroGraph`.

#![deny(unsafe_code)]

use sense_mesh_core::{
    AgentId, CoherenceMode, FactKey, GroupId, MeshConfig, Scope, SenseMesh, hash_text_64,
};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let cfg = MeshConfig {
        coherence_mode: CoherenceMode::DirectoryPush,
        enable_2hop: true,
        eager_local_engine: true,
        seed: 2026,
        ..MeshConfig::default()
    };
    let mut mesh = SenseMesh::new(cfg);

    let team_platform = GroupId(0);
    let team_commerce = GroupId(1);
    let team_data = GroupId(2);

    let services = [
        ("gateway", team_platform),
        ("auth", team_platform),
        ("billing", team_commerce),
        ("ledger", team_commerce),
        ("payments", team_commerce),
        ("orders", team_commerce),
        ("inventory", team_commerce),
        ("notifications", team_platform),
        ("search", team_data),
        ("analytics", team_data),
    ];

    let mut agents: Vec<(&str, AgentId)> = Vec::with_capacity(services.len());
    for &(name, team) in &services {
        let id = mesh.add_agent(team)?;
        agents.push((name, id));
    }

    // Wire realistic microservice dependency graph
    let edges = [
        (0, 1), // gateway -> auth
        (0, 2), // gateway -> billing
        (0, 5), // gateway -> orders
        (0, 8), // gateway -> search
        (2, 3), // billing -> ledger
        (2, 4), // billing -> payments
        (5, 2), // orders -> billing
        (5, 6), // orders -> inventory
        (5, 7), // orders -> notifications
        (3, 9), // ledger -> analytics
        (8, 9), // search -> analytics
    ];
    for (a, b) in edges {
        mesh.connect_peers(AgentId(a), AgentId(b))?;
    }

    let billing = AgentId(2);
    let ledger = AgentId(3);
    let gateway = AgentId(0);
    let analytics = AgentId(9);

    let k_contract = FactKey::from_name("contract:billing:ChargeRequest");
    let k_ledger_rule = FactKey::from_name("invariant:ledger:settlement_queue");
    let k_commerce_plan = FactKey::from_name("spec:commerce:retry_budget");
    let k_private_draft = FactKey::from_name("draft:billing:local_debug_key");

    let p_contract_v1 = "ChargeRequest v1: amount_cents:i64 published to `billing.settlement.v2`.";
    let p_contract_v2 = "ChargeRequest v2: amount_minor:i64, currency:String, idempotency_key:String on `billing.settlement.v2`.";
    let p_ledger = "Consumer of `billing.settlement.v2` requires strict 72h idempotency key retention.";
    let p_commerce = "Commerce internal: cap payment retries at 3 with exponential backoff.";
    let p_private = "Local scratchpad: staging API test token sk_test_local_only.";

    // 1. Agents publish Public API contracts, Group specs, and Private local drafts
    // using zero-dep deterministic text SimHash embeddings (no shared random vector handle).
    mesh.write(
        billing,
        k_contract,
        Scope::Public,
        &hash_text_64(p_contract_v1),
        p_contract_v1,
    )?;
    mesh.write(
        ledger,
        k_ledger_rule,
        Scope::Public,
        &hash_text_64(p_ledger),
        p_ledger,
    )?;
    mesh.write(
        billing,
        k_commerce_plan,
        Scope::Group(team_commerce),
        &hash_text_64(p_commerce),
        p_commerce,
    )?;
    mesh.write(
        billing,
        k_private_draft,
        Scope::Private,
        &hash_text_64(p_private),
        p_private,
    )?;

    for _ in 0..6 {
        mesh.tick_gossip();
    }

    let q_charge_v1 = hash_text_64("ChargeRequest billing amount_cents");
    println!("=== Before Contract Supersede ===");
    for &(name, id) in &agents {
        let hits = mesh.query_agent(id, &q_charge_v1, 3)?;
        if let Some(top) = hits.first() {
            println!(
                "  {name:14} sees epoch={} (2hop={}): {}",
                top.epoch, top.via_2hop, top.payload
            );
        }
    }

    // 2. Billing supersedes the public contract from v1 to v2 -> MESI DirectoryPush invalidates sharers immediately
    let sup = mesh.supersede(
        billing,
        k_contract,
        &hash_text_64(p_contract_v2),
        p_contract_v2,
    )?;
    println!(
        "\n=== Billing Superseded Contract -> epoch={} (MESI invalidated {} agents instantly) ===",
        sup.epoch, sup.invalidated_agents
    );

    // Check stale reads immediately BEFORE any gossip tick
    let stale_before_gossip = agents
        .iter()
        .filter(|&&(_, id)| {
            mesh.agent_has_live_fact(id, k_contract)
                .is_some_and(|(ep, _)| ep < sup.epoch)
        })
        .count();
    println!("Stale contract reads immediately after supersede: {stale_before_gossip}");

    // Propagate v2 across the swarm
    for _ in 0..6 {
        mesh.tick_gossip();
    }

    // 3. Gateway searches with a natural text query ("ChargeRequest billing idempotency")
    let q_gateway = hash_text_64("ChargeRequest billing idempotency");
    let gw_hits = mesh.query_agent(gateway, &q_gateway, 5)?;
    println!("\n=== Gateway Text Query: \"ChargeRequest billing idempotency\" ===");
    for h in &gw_hits {
        println!(
            "  epoch={} via_2hop={:<5} score={:.3} | {}",
            h.epoch, h.via_2hop, h.score, h.payload
        );
    }

    let analytics_priv = mesh.query_agent(analytics, &hash_text_64("staging API test token"), 3)?;
    let analytics_comm = mesh.query_agent(analytics, &hash_text_64("commerce payment retries backoff"), 3)?;
    let st = mesh.stats();
    println!("\n=== Privacy & Mesh Audit ===");
    println!("  Private draft leaks to analytics:  {}", analytics_priv.len());
    println!("  Commerce secret leaks to data team: {}", analytics_comm.len());
    println!("  Scope ACL blocks enforced:          {}", st.scope_audit.total_blocked());
    println!("  Gossip envelope size:               {} bytes", st.envelope_bytes);
    println!("  Active SIMD backend:                {}", st.simd_backend);
    Ok(())
}
