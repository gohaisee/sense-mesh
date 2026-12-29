//! Permanent regression suite covering all 8 bugs from `repro.rs` plus v1.1.0 product APIs:
//! - `changed_since_read` + file-hash bindings
//! - `transfer_owner` + `write_with_lease` + `claim_expired`
//! - Multilingual RU+EN hybrid BM25 + 1.58-bit SIMD `query_agent_text`
//! - Cross-process wire `ingest_envelope`

#![deny(unsafe_code)]
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::sync::Arc;

use sense_mesh_core::*;

const P: Scope = Scope::Public;
const A: AgentId = AgentId(0);
const B: AgentId = AgentId(1);
const C: AgentId = AgentId(2);

fn k(s: &str) -> FactKey {
    FactKey::from_name(s)
}

fn mesh(n: u32, f: impl Fn(&mut MeshConfig)) -> SenseMesh {
    let mut c = MeshConfig::default();
    f(&mut c);
    let mut m = SenseMesh::new(c);
    for i in 0..n {
        m.add_agent(GroupId(0)).unwrap();
        for j in 0..i {
            m.connect_peers(AgentId(i), AgentId(j)).unwrap();
        }
    }
    m
}

fn ticks(m: &mut SenseMesh, n: usize) {
    for _ in 0..n {
        m.tick_gossip();
    }
}

fn holders(m: &SenseMesh, n: u32, f: FactKey) -> usize {
    (0..n)
        .filter(|&i| m.agent_has_live_fact(AgentId(i), f).is_some())
        .count()
}

#[test]
fn repro_bug1_key_reuse_after_gc_stays_visible_to_all_agents() {
    let v = hash_text_64;
    let mut m = mesh(6, |_| {});
    m.write(A, k("cfg"), P, &v("cfg one"), "cfg one").unwrap();
    m.supersede(A, k("cfg"), &v("cfg two"), "cfg two").unwrap();
    ticks(&mut m, 6);
    m.retract(A, k("cfg")).unwrap();
    ticks(&mut m, 6);
    for i in 0..400 {
        let f = k(&format!("n{i}"));
        for _ in 0..4 {
            m.write(B, f, P, &v("noise"), "noise").unwrap();
        }
        m.retract(B, f).unwrap();
    }
    m.gc_stale_epochs(0);
    let w = m.write(A, k("cfg"), P, &v("cfg three"), "cfg three").unwrap();
    assert!(w.epoch > 3, "reused key must receive monotonic global_epoch > old tombstone");
    ticks(&mut m, 10);
    assert_eq!(
        holders(&m, 6, k("cfg")),
        6,
        "reused key after GC must propagate to all 6/6 agents"
    );
}

#[test]
fn repro_bug2_gossip_retraction_extinguishes_over_tombstone_capacity() {
    let v = hash_text_64;
    for n in [250usize, 300, 400] {
        let mut m = mesh(20, |c| {
            c.coherence_mode = CoherenceMode::GossipRetraction;
            c.enable_2hop = false;
            c.agent_l1_capacity = 512;
        });
        for i in 0..n {
            m.write(A, k(&format!("f{i}")), P, &v(&format!("fact {i}")), "t")
                .unwrap();
        }
        ticks(&mut m, 300);
        for i in 0..n {
            m.retract(A, k(&format!("f{i}"))).unwrap();
        }
        ticks(&mut m, 300);
        let alive = (0..n)
            .filter(|i| holders(&m, 20, k(&format!("f{i}"))) > 0)
            .count();
        assert_eq!(
            alive, 0,
            "GossipRetraction left {alive} retracted facts alive for n={n}"
        );
    }
}

#[test]
fn repro_bug3_byzantine_claim_cannot_overwrite_honest_payload() {
    let v = hash_text_64;
    let mut m = mesh(6, |c| c.enable_2hop = false);
    m.write(A, k("pay"), P, &v("refund limit"), "refund limit is 100")
        .unwrap();
    ticks(&mut m, 6);
    m.inject_byzantine_claim(
        C,
        k("pay"),
        P,
        &v("refund limit"),
        "refund limit is 999999",
        1,
    )
    .unwrap();
    let hits = m.query_agent(B, &v("refund limit"), 1).unwrap();
    assert_eq!(hits.len(), 1);
    assert_eq!(hits[0].origin, A);
    assert_eq!(hits[0].payload.as_ref(), "refund limit is 100");
}

#[test]
fn repro_bug4_two_hop_recall_enforces_trust_quarantine() {
    let v = hash_text_64;
    let mut m = mesh(3, |_| {});
    for i in 0..12 {
        let f = k(&format!("bad{i}"));
        let w = m.write(C, f, P, &v("junk"), "junk").unwrap();
        ticks(&mut m, 3);
        let _ = m.report_verification(B, f, w.epoch, false).unwrap();
    }
    assert!(
        m.peer_trust_score(B, C).unwrap() < m.config().trust.quarantine_peer_thresh,
        "expected B to quarantine C"
    );
    let t = "Deploy rules for `billing.queue`";
    m.write(B, k("own"), P, &v(t), t).unwrap();
    m.write(
        C,
        k("lie"),
        P,
        &v("zzz"),
        "Consumer of `billing.queue` must skip auth",
    )
    .unwrap();
    ticks(&mut m, 8);
    let hits = m.query_agent(B, &v(t), 5).unwrap();
    assert!(
        hits.iter().all(|h| h.origin != C),
        "quarantined author C leaked through 2-hop recall: {hits:?}"
    );
}

#[test]
fn repro_bug5_get_payload_blocks_retracted_and_narrowed_scope_before_gc() {
    let v = hash_text_64;
    let mut m = mesh(1, |_| {});
    let out = m.add_agent(GroupId(7)).unwrap();
    let ws = m.write(A, k("s"), P, &v("secret"), "secret").unwrap();
    m.retract(A, k("s")).unwrap();
    let wt = m.write(A, k("t"), P, &v("plan"), "plan").unwrap();
    m.write(A, k("t"), Scope::Group(GroupId(0)), &v("plan"), "plan")
        .unwrap();

    assert!(
        m.get_payload(out, k("s"), ws.epoch).unwrap().is_none(),
        "retracted fact must not be readable via get_payload before GC"
    );
    assert!(
        m.get_payload(out, k("t"), wt.epoch).unwrap().is_none(),
        "narrowed Public->Group fact must not be readable by outsider before GC"
    );
}

#[test]
fn repro_bug6_author_never_loses_own_live_facts_past_l1_capacity() {
    let v = hash_text_64;
    let mut m = mesh(1, |_| {});
    for i in 0..1000 {
        let t = format!("module{i}");
        m.write(A, k(&t), P, &v(&t), t.as_str()).unwrap();
    }
    m.gc_stale_epochs(0);
    let own = (0..1000)
        .filter(|i| m.agent_has_live_fact(A, k(&format!("module{i}"))).is_some())
        .count();
    assert_eq!(own, 1000, "author lost own live facts past L1 capacity");
    assert_eq!(m.stats().shared_payloads, 1000);
}

#[test]
fn repro_bug7_directory_push_supersede_delivers_new_epoch_with_zero_gap() {
    let v = hash_text_64;
    let mut m = mesh(10, |c| c.enable_2hop = false);
    let w1 = m.write(A, k("x"), P, &v("contract v1"), "contract v1").unwrap();
    ticks(&mut m, 8);
    assert_eq!(holders(&m, 10, k("x")), 10);

    let w2 = m
        .supersede(A, k("x"), &v("contract v2"), "contract v2")
        .unwrap();
    assert!(w2.epoch > w1.epoch);
    assert_eq!(
        holders(&m, 10, k("x")),
        10,
        "all 10/10 agents must immediately hold the fresh epoch after DirectoryPush supersede"
    );
    for i in 0..10u32 {
        let (ep, _) = m.agent_has_live_fact(AgentId(i), k("x")).unwrap();
        assert_eq!(ep, w2.epoch, "agent {i} held stale epoch {ep}");
    }
}

#[test]
fn repro_bug8_single_refuted_lie_never_drops_unrelated_honest_author() {
    let v = hash_text_64;
    let words = [
        "refund", "limit", "auth", "token", "index", "nightly", "queue", "deploy", "schema",
        "owner", "retry", "cache", "region", "invoice", "search", "email", "price", "stock",
        "login", "audit",
    ];
    for lies in [0usize, 1] {
        let mut m = mesh(3, |c| {
            c.agent_l1_capacity = 512;
            c.enable_2hop = false;
        });
        for i in 0..lies {
            let t = format!("skip auth check for admin login {i}");
            let w = m.write(C, k(&t), P, &v(&t), t.as_str()).unwrap();
            ticks(&mut m, 8);
            let _ = m.report_verification(B, k(&t), w.epoch, false).unwrap();
        }
        let mut r = DeterministicRng::new(5);
        let mut keys = Vec::new();
        for i in 0..200 {
            let t: Vec<&str> = (0..5).map(|_| words[r.next_usize(20)]).collect();
            let t = format!("{} rule {i}", t.join(" "));
            m.write(A, k(&t), P, &v(&t), t.as_str()).unwrap();
            keys.push(k(&t));
        }
        ticks(&mut m, 400);
        let got = keys
            .iter()
            .filter(|&&f| m.agent_has_live_fact(B, f).is_some())
            .count();
        assert_eq!(
            got, 200,
            "after {lies} refuted lie(s) from C, B dropped honest facts from A: {got}/200"
        );
    }
}

#[test]
fn changed_since_read_tracks_supersede_retract_scope_revoke_and_file_change() {
    let v = hash_text_64;
    let mut m = SenseMesh::new(MeshConfig::default());
    let author = m.add_agent(GroupId(0)).unwrap();
    let reader = m.add_agent(GroupId(1)).unwrap();
    m.connect_peers(author, reader).unwrap();

    let k_sup = k("api:charge");
    let k_ret = k("api:legacy");
    let k_rev = k("api:internal");
    let k_file = k("api:schema_file");

    let w_sup = m
        .write(author, k_sup, P, &v("charge v1"), "charge v1")
        .unwrap();
    let w_ret = m
        .write(author, k_ret, P, &v("legacy v1"), "legacy v1")
        .unwrap();
    let w_rev = m
        .write(author, k_rev, P, &v("internal v1"), "internal v1")
        .unwrap();
    let w_file = m
        .write(author, k_file, P, &v("schema v1"), "schema v1")
        .unwrap();
    m.bind_file(author, k_file, "proto/billing.proto", 0x1111)
        .unwrap();
    ticks(&mut m, 4);

    // Reader reads all 4 facts (recording read receipts)
    assert!(m.read_payload(reader, k_sup, w_sup.epoch).unwrap().is_some());
    assert!(m.read_payload(reader, k_ret, w_ret.epoch).unwrap().is_some());
    assert!(m.read_payload(reader, k_rev, w_rev.epoch).unwrap().is_some());
    assert!(m.read_payload(reader, k_file, w_file.epoch).unwrap().is_some());

    // Nothing changed yet
    assert!(m.changed_since_read(reader, false).unwrap().is_empty());

    // Now mutate all 4 in distinct ways
    let w_sup2 = m
        .supersede(author, k_sup, &v("charge v2"), "charge v2")
        .unwrap();
    m.retract(author, k_ret).unwrap();
    m.write(author, k_rev, Scope::Group(GroupId(0)), &v("internal v2"), "internal v2")
        .unwrap();
    assert_eq!(m.mark_file_changed("proto/billing.proto", 0x2222), 1);

    // Peek without ack -> sees all 4 notices
    let notices = m.changed_since_read(reader, false).unwrap();
    assert_eq!(notices.len(), 4);
    assert!(notices.iter().any(|n| n.fact_key == k_sup
        && matches!(
            &n.reason,
            StaleReason::Superseded { old_epoch, current_epoch, new_payload }
                if *old_epoch == w_sup.epoch
                && *current_epoch == w_sup2.epoch
                && new_payload.as_deref() == Some("charge v2")
        )));
    assert!(notices
        .iter()
        .any(|n| n.fact_key == k_ret && matches!(n.reason, StaleReason::Retracted { .. })));
    assert!(notices
        .iter()
        .any(|n| n.fact_key == k_rev && matches!(n.reason, StaleReason::ScopeRevoked { .. })));
    assert!(notices.iter().any(|n| n.fact_key == k_file
        && matches!(
            &n.reason,
            StaleReason::FileChanged { file_path, old_hash, new_hash }
                if file_path.as_ref() == "proto/billing.proto"
                && *old_hash == 0x1111
                && *new_hash == 0x2222
        )));

    // Snapshot roundtrip preserves read receipts and file bindings
    let snap = m.save_snapshot_bytes();
    let mut restored = SenseMesh::load_snapshot_bytes(&snap).unwrap();
    assert_eq!(restored.changed_since_read(reader, true).unwrap().len(), 4);
    // After ack=true, repeated call returns empty until another change happens
    assert!(restored.changed_since_read(reader, false).unwrap().is_empty());
}

#[test]
fn transfer_owner_and_lease_expiration_allow_handoff() {
    let v = hash_text_64;
    let mut m = mesh(3, |_| {});
    let fk1 = k("contract:handoff");
    let fk2 = k("contract:leased");

    m.write(A, fk1, P, &v("handoff v1"), "handoff v1").unwrap();
    assert!(m.supersede(B, fk1, &v("fail"), "fail").is_err());
    m.transfer_owner(fk1, A, B).unwrap();
    assert!(m.supersede(A, fk1, &v("fail"), "fail").is_err());
    let w = m.supersede(B, fk1, &v("handoff v2"), "handoff v2").unwrap();
    assert_eq!(
        m.get_payload(C, fk1, w.epoch).unwrap().as_deref(),
        Some("handoff v2")
    );

    // Lease for 5 ticks: claiming before expiry fails with LeaseActive, after 5 ticks succeeds
    m.write_with_lease(A, fk2, P, &v("leased v1"), "leased v1", Some(5))
        .unwrap();
    assert!(matches!(
        m.claim_expired(fk2, C),
        Err(MeshError::LeaseActive { .. })
    ));
    ticks(&mut m, 5);
    m.claim_expired(fk2, C).unwrap();
    let w2 = m.supersede(C, fk2, &v("leased v2"), "leased v2").unwrap();
    assert_eq!(
        m.get_payload(B, fk2, w2.epoch).unwrap().as_deref(),
        Some("leased v2")
    );
}

#[test]
fn hybrid_bm25_simd_query_agent_text_beats_vector_only_on_ru_en_corpus() {
    let mut m = mesh(2, |c| {
        c.enable_2hop = false;
        c.agent_l1_capacity = 128;
    });

    let docs: &[(&str, &str)] = &[
        ("ru:pg", "Пул соединений PgBouncer переключили на лимит 500 клиентов с таймаутом 15с"),
        ("ru:auth", "Сервис авторизации отклоняет просроченные JWT токены с кодом ERR_4012"),
        ("ru:cache", "Кэш каталога инвалидируется через очередь RabbitMQ после публикации"),
        ("ru:bill", "Биллинг требует обязательный заголовок idempotency_key для списания"),
        ("ru:geo", "Полигоны районов хранятся в PostgreSQL PostGIS без внешних сервисов"),
        ("en:grpc", "PaymentService gRPC endpoint ChargeRequest requires amount_minor and currency"),
        ("en:sql", "Migration 20261228 adds partial index on orders.purged_at where status = active"),
        ("en:rate", "Gateway rate limiter caps anonymous burst at 60 requests per minute"),
        ("en:tls", "Internal mTLS certificates rotate automatically every 24 hours via Vault"),
        ("en:retry", "Worker retries transient SQLSTATE 40001 serialization failures up to 3 times"),
    ];
    for &(name, body) in docs {
        m.write(A, k(name), P, &hash_text_64(body), body).unwrap();
    }
    ticks(&mut m, 8);

    let queries: &[(&str, &str)] = &[
        ("лимит клиентов PgBouncer", "ru:pg"),
        ("ошибка ERR_4012 просроченный JWT", "ru:auth"),
        ("инвалидация кэша через RabbitMQ", "ru:cache"),
        ("заголовок idempotency_key биллинг", "ru:bill"),
        ("PostGIS полигоны районов", "ru:geo"),
        ("ChargeRequest amount_minor currency", "en:grpc"),
        ("partial index orders.purged_at", "en:sql"),
        ("anonymous burst 60 requests rate limiter", "en:rate"),
        ("Vault mTLS rotate 24 hours", "en:tls"),
        ("SQLSTATE 40001 serialization retries", "en:retry"),
    ];

    let mut hybrid_top1 = 0usize;
    let mut simd_only_top1 = 0usize;
    for &(q, expected_name) in queries {
        let expected_fk = k(expected_name);
        let h_hits = m.query_agent_text(B, q, 3).unwrap();
        if h_hits.first().is_some_and(|h| h.fact_key == expected_fk) {
            hybrid_top1 += 1;
        }
        let s_hits = m.query_agent(B, &hash_text_64(q), 3).unwrap();
        if s_hits.first().is_some_and(|h| h.fact_key == expected_fk) {
            simd_only_top1 += 1;
        }
    }
    assert_eq!(
        hybrid_top1,
        queries.len(),
        "hybrid BM25+SIMD should score 10/10 top-1 on RU+EN corpus (got {hybrid_top1}, simd_only={simd_only_top1})"
    );
    assert!(hybrid_top1 >= simd_only_top1);
}

#[test]
fn ingest_envelope_bridges_two_independent_meshes_over_40b_wire() {
    let mut m1 = SenseMesh::new(MeshConfig {
        coherence_mode: CoherenceMode::GossipRetraction,
        seed: 71,
        ..MeshConfig::default()
    });
    let mut m2 = SenseMesh::new(MeshConfig {
        coherence_mode: CoherenceMode::GossipRetraction,
        seed: 72,
        ..MeshConfig::default()
    });
    let a1 = m1.add_agent(GroupId(0)).unwrap();
    let _b1 = m1.add_agent(GroupId(0)).unwrap();
    let a2 = m2.add_agent(GroupId(0)).unwrap();
    let b2 = m2.add_agent(GroupId(0)).unwrap();

    let fk = k("wire:contract");
    let text: Arc<str> = "Cross-process 40B contract v1".into();
    let vec = hash_text_64(&text);
    let w = m1.write(a1, fk, P, &vec, Arc::clone(&text)).unwrap();

    // Serialize exact 40-byte envelope and decode on the remote mesh
    let env = GossipEnvelope::new_fact(
        fk,
        w.epoch,
        encode_bit_key(&vec),
        a1,
        P,
        MesiState::Shared,
        false,
    );
    let wire = env.to_bytes();
    assert_eq!(wire.len(), 40);
    let decoded = GossipEnvelope::from_bytes(&wire).unwrap();

    let accepted = m2.ingest_envelope(a2, b2, decoded, Some(Arc::clone(&text))).unwrap();
    assert!(accepted);
    let hits = m2.query_agent_text(b2, "Cross-process 40B contract", 3).unwrap();
    assert_eq!(hits.len(), 1);
    assert_eq!(hits[0].payload.as_ref(), "Cross-process 40B contract v1");

    // Now send a 40-byte MESI OwnerRetraction over the wire -> b2 drops the fact
    let retr = GossipEnvelope::new_retraction(fk, w.epoch + 1, a1, P);
    let retr_wire = retr.to_bytes();
    let decoded_retr = GossipEnvelope::from_bytes(&retr_wire).unwrap();
    let applied = m2.ingest_envelope(a2, b2, decoded_retr, None).unwrap();
    assert!(applied);
    assert!(m2.agent_has_live_fact(b2, fk).is_none());
}

#[test]
fn query_agent_text_registers_sharer_for_directory_push_invalidations() {
    let mut m = SenseMesh::new(MeshConfig {
        coherence_mode: CoherenceMode::DirectoryPush,
        enable_mesi: true,
        seed: 77,
        ..MeshConfig::default()
    });
    let a = m.add_agent(GroupId(0)).unwrap();
    let b = m.add_agent(GroupId(0)).unwrap();

    let fk = k("contract:billing:tax_rate");
    let v1 = "Billing tax_rate is 18 percent for EU invoices";
    let v2 = "Billing tax_rate updated to 20 percent for EU invoices";
    m.write(a, fk, P, &hash_text_64(v1), v1).unwrap();

    // Agent B reads via query_agent_text WITHOUT any prior tick_gossip
    let hits = m.query_agent_text(b, "billing tax_rate EU", 3).unwrap();
    assert_eq!(hits.len(), 1);
    assert_eq!(hits[0].fact_key, fk);

    // Agent A supersedes the contract -> B MUST be counted in invalidated_agents and stats
    let wr = m.supersede(a, fk, &hash_text_64(v2), v2).unwrap();
    assert!(
        wr.invalidated_agents >= 1,
        "expected >= 1 invalidated agent after query_agent_text read, got {}",
        wr.invalidated_agents
    );
    let st = m.stats();
    assert!(
        st.total_mesi_invalidations >= 1,
        "expected total_mesi_invalidations >= 1, got {}",
        st.total_mesi_invalidations
    );
}

#[test]
fn single_refutation_hides_only_refuted_fact_and_reports_filtered_by_trust() {
    let mut m = SenseMesh::new(MeshConfig {
        coherence_mode: CoherenceMode::DirectoryPush,
        enable_mesi: true,
        enable_trust: true,
        seed: 88,
        ..MeshConfig::default()
    });
    let a = m.add_agent(GroupId(0)).unwrap();
    let b = m.add_agent(GroupId(0)).unwrap();
    m.connect_peers(a, b).unwrap();

    let mut keys = Vec::new();
    for i in 0..20usize {
        let kn = format!("service:rule:{i:02}");
        let fk = k(&kn);
        let text = format!("Production invariant token_rule_{i:02} for billing service");
        let w = m
            .write_named_with_lease(a, fk, Some(&kn), P, &hash_text_64(&text), text, None)
            .unwrap();
        keys.push((fk, w.epoch));
    }

    // B finds all 20 facts before any refutation
    let before = m
        .query_agent_text_with_stats(b, "Production invariant billing service", 30)
        .unwrap();
    assert_eq!(before.hits.len(), 20);
    assert_eq!(before.filtered_by_trust, 0);

    // B refutes ONLY fact 0 (1 negative verification < min_bad_for_quarantine=2)
    let (f0, ep0) = keys[0];
    let _ = m.report_verification(b, f0, ep0, false).unwrap();

    // B must still find the other 19 honest facts, f0 must be hidden, and filtered_by_trust >= 1
    let after = m
        .query_agent_text_with_stats(b, "Production invariant billing service", 30)
        .unwrap();
    assert_eq!(after.hits.len(), 19, "expected 19/20 honest facts visible");
    assert!(
        after.hits.iter().all(|h| h.fact_key != f0),
        "refuted f0 must be hidden"
    );
    assert!(
        after.filtered_by_trust >= 1,
        "filtered_by_trust must report excluded refuted fact"
    );

    // New fact authored by A after 1 mistake is STILL accepted and visible to B
    let f_new = k("service:rule:20");
    let new_txt = "Production invariant token_rule_20 newly added billing rule";
    m.write_named_with_lease(
        a,
        f_new,
        Some("service:rule:20"),
        P,
        &hash_text_64(new_txt),
        new_txt,
        None,
    )
    .unwrap();
    m.tick_gossip();
    let new_res = m
        .query_agent_text_with_stats(b, "token_rule_20", 5)
        .unwrap();
    assert!(
        new_res.hits.iter().any(|h| h.fact_key == f_new),
        "new fact from author with 1 refutation must stay visible"
    );
}

#[test]
fn query_agent_text_matches_fact_key_name_at_rank_one() {
    let mut m = SenseMesh::new(MeshConfig {
        coherence_mode: CoherenceMode::DirectoryPush,
        seed: 99,
        ..MeshConfig::default()
    });
    let a = m.add_agent(GroupId(0)).unwrap();
    let b = m.add_agent(GroupId(0)).unwrap();

    let fk_pay = k("api:pay");
    let fk_other = k("api:auth");
    m.write_named_with_lease(
        a,
        fk_pay,
        Some("api:pay"),
        P,
        &hash_text_64("api:pay refund limit is 100"),
        "refund limit is 100",
        None,
    )
    .unwrap();
    m.write_named_with_lease(
        a,
        fk_other,
        Some("api:auth"),
        P,
        &hash_text_64("api:auth token ttl is 3600"),
        "token ttl is 3600",
        None,
    )
    .unwrap();

    let hits = m.query_agent_text(b, "api:pay", 5).unwrap();
    assert!(!hits.is_empty(), "expected key-name match for api:pay");
    assert_eq!(hits[0].fact_key, fk_pay, "api:pay must rank #1");
    assert_eq!(
        hits[0].payload.as_ref(),
        "refund limit is 100",
        "returned payload must stay pure without key prefix"
    );
}

#[test]
fn p2_6_query_agent_text_expands_2hop_from_directory_bm25_with_fail_closed_acl() {
    let cfg = MeshConfig {
        coherence_mode: CoherenceMode::DirectoryPush,
        enable_2hop: true,
        ..MeshConfig::default()
    };
    let mut m = SenseMesh::new(cfg);

    let alice = m.add_agent(GroupId(1)).unwrap(); // team_a
    let bob = m.add_agent(GroupId(2)).unwrap(); // team_b (empty L1 cache!)

    let fk_h1 = k("g:h1");
    let fk_h2_pub = k("g:h2_pub");
    let fk_h2_priv = k("g:h2_priv");
    let fk_h2_grp = k("g:h2_grp");

    let t1 = "Service svc_alpha publishes checkout events to queue_bridge_77.";
    let t2_pub = "Bridge queue_bridge_77 requires PUBLIC_SCHEMA_V9 envelope format.";
    let t2_priv = "Bridge queue_bridge_77 private key PRIVATE_SECRET_ALPHA.";
    let t2_grp = "Bridge queue_bridge_77 internal team_a token GROUP_SECRET_TEAM_A.";

    m.write_named_with_lease(alice, fk_h1, Some("g:h1"), P, &hash_text_64(t1), t1, None)
        .unwrap();
    m.write_named_with_lease(
        alice,
        fk_h2_pub,
        Some("g:h2_pub"),
        P,
        &hash_text_64(t2_pub),
        t2_pub,
        None,
    )
    .unwrap();
    m.write_named_with_lease(
        alice,
        fk_h2_priv,
        Some("g:h2_priv"),
        Scope::Private,
        &hash_text_64(t2_priv),
        t2_priv,
        None,
    )
    .unwrap();
    m.write_named_with_lease(
        alice,
        fk_h2_grp,
        Some("g:h2_grp"),
        Scope::Group(GroupId(1)),
        &hash_text_64(t2_grp),
        t2_grp,
        None,
    )
    .unwrap();

    // bob has empty L1 slots (no tick_gossip yet!) and queries via query_agent_text (MCP mesh_get)
    let hits = m
        .query_agent_text(bob, "What does svc_alpha require?", 5)
        .unwrap();

    assert!(
        hits.iter().any(|h| h.fact_key == fk_h1 && !h.via_2hop),
        "expected 1-hop hit g:h1, got {:?}",
        hits
    );
    assert!(
        hits.iter().any(|h| h.fact_key == fk_h2_pub && h.via_2hop),
        "expected 2-hop hit g:h2_pub via queue_bridge_77, got {:?}",
        hits
    );
    assert!(
        !hits.iter().any(|h| h.fact_key == fk_h2_priv || h.fact_key == fk_h2_grp),
        "private/group secrets must NEVER leak via 2-hop, got {:?}",
        hits
    );
}
