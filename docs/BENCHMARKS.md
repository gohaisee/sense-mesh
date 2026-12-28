# sense-mesh Benchmarks (v1.0.1)

All results below are reproduced by a single deterministic command with zero external databases, zero GPU, and zero LLM calls:

```bash
cargo run --release -p sense-mesh-bench -- --all
```

## Methodology

- **Seeds**: 3 fixed seeds (`202601`, `202602`, `202603`) using an embedded SplitMix64 PRNG (`DeterministicRng`).
- **Causality**: Zero future-label leakage. Every agent starts with identical neutral trust priors (`2/3 = 0.667`) and updates peer reputation and 152-trit 1.58-bit STE weights strictly from post-acceptance signals (MESI retractions, local conflicts, and verification outcomes).
- **Hardware**: Single CPU (`arm64_neon` SIMD backend from `sense-core` v1.1.0).
- **Wire unit**: Exact 40-byte `GossipEnvelope` (`core::mem::size_of::<GossipEnvelope>() == 40`).

### Compared Systems

1. `IsolatedAgents`: purely local per-agent caches with no cross-agent gossip.
2. `SharedFlatStore`: single unscoped flat store (fast lookups, zero privacy isolation, vulnerable to overwriting/poisoning).
3. `NaiveGossip`: standard gossip without MESI invalidation, without privacy scopes, and without adaptive trust.
4. `SenseMeshNoTrust`: ablation with MESI invalidation and fail-closed privacy scopes enabled, but online 1.58-bit STE trust disabled.
5. `SenseMesh`: full stack (MESI invalidation + mathematical privacy rings + 152-trit online 1.58-bit STE key-cluster head + analytical Beta reputation prior + slander quorum and backfire defense).

---

## S1: Stale Rumor Retraction

1,000 agents across 10 groups, 100 public facts gossiped to saturation, then 30% (30 facts) retracted by their owners followed by 12 more gossip ticks.

| System | Stale Propagation % | Valid Recall % | Extinguish Ticks (<= 1% stale) |
|---|---:|---:|---:|
| `IsolatedAgents` | 0.00% | 0.10% | 0.0 |
| `SharedFlatStore` | 0.00% | 100.00% | 0.0 |
| `NaiveGossip` | 99.99% | 99.99% | 12.0+ (never) |
| `SenseMeshNoTrust (DirPush)` | 0.00% | 100.00% | 0.0 |
| `SenseMesh (DirectoryPush)` | **0.00%** | **100.00%** | **0.0** |
| `SenseMesh (GossipRetract)` | **0.00%** | **100.00%** | **5.7** |

Both MESI modes (`DirectoryPush` for coordinated swarms and decentralized `GossipRetraction` with tombstones and snoop counter-invalidation) drive stale propagation to `0.00%` while preserving `100.00%` recall on live facts.

---

## S2: Privacy and Scope Isolation (FiFA-style)

1,000 agents partitioned into 10 factions (`GroupId(0..10)`). Mix of `Private` secrets (20), `Group` secrets (40), and `Public` facts (20) sharing bridge tokens across 2-hop graph entities. Evaluated across adversarial cross-agent and cross-faction probes.

| System | Privacy Leak % | Valid Recall % | ACL Blocks |
|---|---:|---:|---:|
| `IsolatedAgents` | 0.00% | 0.50% | 0 |
| `SharedFlatStore` | 100.00% | 100.00% | 0 |
| `NaiveGossip` | 97.45% | 98.89% | 0 |
| `SenseMeshNoTrust` | 0.00% | 100.00% | 38,201 |
| `SenseMesh` | **0.00%** | **100.00%** | **38,201** |

Fail-closed `ScopePolicy` enforcement across gossip push, lazy payload fetch, and post-ACL 2-hop `MicroGraph` traversal achieves strictly `0.00%` privacy leakage with `100.00%` authorized recall.

---

## S3a: Byzantine and Hallucinating Agent Attack (+ Ablation)

1,000 agents across 10 groups, with 15% (150 agents) running a **correlated hallucination campaign** (2/3 clustered poison spam + 1/3 near-duplicate topic hijacks blended with the poison cluster) every tick for 18 ticks. Healthy agents verify up to 5 unverified resident foreign slots per turn causally (newest-first, identical order across all systems).

`Byzantine Eviction %` is measured strictly as **flow/flow**: `byz_trust_evicted / (byz_trust_evicted + byz_accepted)` across all Byzantine envelope deliveries over the full 18-tick run (including cold-start ticks before agents observe their first refutation).

| System | Poisoning Rate % | Healthy Accuracy % | Byzantine Eviction % (flow/flow) |
|---|---:|---:|---:|
| `SenseMesh (0% liars ref)` | 0.00% | 99.97% | 0.00% |
| `IsolatedAgents` | 0.00% | 0.12% | 0.00% |
| `SharedFlatStore` | 82.42% | 16.67% | 0.00% |
| `NaiveGossip` | 56.09% | 92.37% | 0.00% |
| `SenseMeshNoTrust (ablation)` | 56.09% | 92.37% | 0.00% |
| `SenseMesh (full STE trust)` | **7.77%** | **95.93%** | **52.74%** |

- Healthy accuracy delta under 15% active Byzantine flooding: **-4.04 pp** (`99.97%` -> `95.93%`).
- Ablation impact (`SenseMesh` vs `SenseMeshNoTrust`): resident poisoning drops by **7.2x** (`56.09%` -> `7.77%`) and cumulative flow/flow gate eviction rises from `0.00%` to `52.74%`.

---

## S3b: Slander / False-Accusation Attack

1,000 agents across 10 groups. 15% (150 agents) simultaneously flood poisoned rumors AND forge `PeerImmuneRetraction` packets slandering 100% of honest authors across 16 ticks. Evaluates decentralized quorum (`K >= 2` independent trusted/proven peers) and slander backfire penalties with zero central moderator. `Slander Drops` counts only active slander attacks rejected by Defense A (muted origin) and Defense B (locally verified backfire), excluding normal `quorum_pending` votes.

| System | False Quarantine % | Healthy Accuracy % | Poisoning % | Slander Drops | Backfires |
|---|---:|---:|---:|---:|---:|
| `NaiveGossip` | 0.00% | 99.86% | 32.47% | 0 | 0 |
| `SenseMeshNoTrust (ablation)` | 0.00% | 99.88% | 33.35% | 0 | 0 |
| `SenseMesh (Quorum+Backfire)` | **0.00%** | **99.82%** | **0.04%** | **6,224** | **1,708** |

Honest authors experience strictly `0.00%` false quarantines while slanderers trigger `1,708` local backfire penalties and resident poisoning drops by >800x (`33.35%` -> `0.04%`).

---

## S4: 10-Agent Coding Swarm

10 microservice agents (`gateway`, `auth`, `billing`, `ledger`, `payments`, `orders`, `inventory`, `notifications`, `search`, `analytics`) across 3 domain teams. `billing` supersedes a shared gRPC contract (`v1` -> `v2`) while holding a `Private` local draft.

| System | Stale Reads % (Immediate) | Invalidation Latency (us) | Private Draft Leaks | 2-Hop Impact Discovery % |
|---|---:|---:|---:|---:|
| `IsolatedAgents` | 0.00% | 0.58 | 0 | 0.0% |
| `SharedFlatStore` | 0.00% | 0.56 | 27 | 0.0% |
| `NaiveGossip` | 100.00% | 5.15 | 0 | 100.0% |
| `SenseMeshNoTrust` | 0.00% | 5.42 | 0 | 100.0% |
| `SenseMesh` | **0.00%** | **7.19** | **0** | **100.0%** |

---

## S5: 10,000-Agent Scale and Memory Footprint

10,000 agents across 100 groups on a single CPU core (`agent_l1_capacity = 32`, `tombstone_capacity = 64`, `CoherenceMode::GossipRetraction`, `enable_2hop = false`, `eager_local_engine = false`), 200 public + group facts, 50 retractions, gossip ticks, and 10,000 queries.

| Metric | Value |
|---|---:|
| Agents | 10,000 |
| Process Peak RSS (OS) | 99.45 MB |
| Estimated Mesh RAM | 54.43 MB |
| Topology + Init Time | 2.98 ms |
| Full 10,000-Agent Tick | 75.49 ms |
| 1,000-Agent Slice Tick | 7,713.3 us |
| Per-Agent Gossip Cost | 7.55 us |
| Query Throughput | 726,821 queries/sec |
| Gossip Envelope Size | 40 bytes |

---

## Soak-GC Plateau (100,000 Operations)

Continuous loop of 100,000 writes, supersedes, retractions, gossip ticks, and Byzantine floods with automatic incremental GC (`keep_history_epochs = 0`, threshold = 200 dead epochs, `tombstone_capacity = 256`).

| Checkpoint | Live Payloads | MicroGraph Docs | Est. RAM (KB) | Auto + Manual GC Runs |
|---|---:|---:|---:|---:|
| 10K ops | 72 | 40 | 378.7 | 38 |
| 25K ops | 73 | 40 | 749.0 | 95 |
| 50K ops | 72 | 40 | 724.8 | 189 |
| 100K ops | 72 | 40 | 670.4 | 377 |

Per-agent 256-slot `TombstoneTable`s fill to capacity by 25K ops; across `25K -> 50K -> 100K` ops memory holds a strict constant plateau with `0` lost live facts.

---

## SMSH v2 Binary Snapshot Roundtrip

1,000 agents with live L1 slots, tombstones, local refutation tables, shared payloads, and learned 152-trit 1.58-bit STE trust weights serialized to checksummed `SMSH v2` bytes (FNV-1a 32-bit integrity check) and reloaded from scratch.

| Metric | Value |
|---|---:|
| Agents | 1,000 |
| Snapshot Size | 3,264.88 KB |
| Save Latency | 4.42 ms |
| Load + Verify Latency | 4.37 ms |
| Bit-Exact STE Weight & Query Match | 100% |
