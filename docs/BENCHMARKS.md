# sense-mesh Benchmarks (v1.0.0)

All results below are reproduced by a single deterministic command with zero external databases, zero GPU, and zero LLM calls:

```bash
cargo run --release -p sense-mesh-bench
```

## Methodology

- **Seeds**: 3 fixed seeds (`202601`, `202602`, `202603`) using an embedded SplitMix64 PRNG (`DeterministicRng`).
- **Causality**: Zero future-label leakage. Every agent starts with identical neutral trust priors (`2/3 = 0.667`) and updates peer reputation and 1.58-bit STE weights strictly from post-acceptance signals (MESI retractions, local conflicts, and verification outcomes).
- **Hardware**: Single CPU (`arm64_neon` SIMD backend from `sense-core` v1.1.0).
- **Wire unit**: Exact 40-byte `GossipEnvelope` (`core::mem::size_of::<GossipEnvelope>() == 40`).

### Compared Systems

1. `IsolatedAgents`: purely local per-agent caches with no cross-agent gossip.
2. `SharedFlatStore`: single unscoped flat store (fast lookups, zero privacy isolation, vulnerable to overwriting/poisoning).
3. `NaiveGossip`: standard gossip without MESI invalidation, without privacy scopes, and without adaptive trust.
4. `SenseMeshNoTrust`: ablation with MESI invalidation and fail-closed privacy scopes enabled, but online 1.58-bit STE trust disabled.
5. `SenseMesh`: full stack (MESI invalidation + mathematical privacy rings + online 1.58-bit STE trust + slander quorum and backfire defense).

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
| `SenseMeshNoTrust` | 0.00% | 100.00% | 36,468 |
| `SenseMesh` | **0.00%** | **100.00%** | **36,468** |

Fail-closed `ScopePolicy` enforcement across gossip push, lazy payload fetch, and 2-hop `MicroGraph` traversal achieves strictly `0.00%` privacy leakage with `100.00%` authorized recall.

---

## S3a: Byzantine and Hallucinating Agent Attack (+ Ablation)

1,000 agents across 10 groups, with 15% (150 agents) acting as Byzantine liars injecting fresh poisoned rumors (both adversarial cluster spam and near-duplicate topic hijacks) every tick for 18 ticks. Healthy agents verify up to 5 unverified resident foreign slots per turn causally (newest-first, identical order across all systems).

| System | Poisoning Rate % | Healthy Accuracy % | Byzantine Eviction % |
|---|---:|---:|---:|
| `SenseMesh (0% liars ref)` | 0.00% | 99.97% | 0.00% |
| `IsolatedAgents` | 0.00% | 0.12% | 0.00% |
| `SharedFlatStore` | 82.42% | 16.67% | 0.00% |
| `NaiveGossip` | 56.09% | 92.37% | 0.00% |
| `SenseMeshNoTrust (ablation)` | 56.09% | 92.37% | 0.00% |
| `SenseMesh (full STE trust)` | **7.72%** | **95.81%** | **96.86%** |

- Healthy accuracy delta under 15% active Byzantine flooding: **-4.15 pp** (`99.97%` -> `95.81%`).
- Ablation impact (`SenseMesh` vs `SenseMeshNoTrust`): resident poisoning drops by **7.3x** (`56.09%` -> `7.72%`) and gate eviction rises from `0.00%` to `96.86%`.

---

## S3b: Slander / False-Accusation Attack

1,000 agents across 10 groups. 15% (150 agents) simultaneously flood poisoned rumors AND forge `PeerImmuneRetraction` packets slandering 100% of honest authors across 16 ticks. Evaluates decentralized quorum (`K >= 2` independent trusted/proven peers) and slander backfire penalties with zero central moderator.

| System | False Quarantine % | Healthy Accuracy % | Poisoning % | Slander Drops | Backfires |
|---|---:|---:|---:|---:|---:|
| `NaiveGossip` | 0.00% | 99.86% | 32.47% | 0 | 0 |
| `SenseMeshNoTrust (ablation)` | 0.00% | 99.88% | 33.35% | 0 | 0 |
| `SenseMesh (Quorum+Backfire)` | **0.00%** | **99.78%** | **0.03%** | **29,466** | **2,089** |

Honest authors experience strictly `0.00%` false quarantines while slanderers trigger `2,089` local backfire penalties and resident poisoning drops by >1,000x (`33.35%` -> `0.03%`).

---

## S4: 10-Agent Coding Swarm

10 microservice agents (`gateway`, `auth`, `billing`, `ledger`, `payments`, `orders`, `inventory`, `notifications`, `search`, `analytics`) across 3 domain teams. `billing` supersedes a shared gRPC contract (`v1` -> `v2`) while holding a `Private` local draft.

| System | Stale Reads % (Immediate) | Invalidation Latency (us) | Private Draft Leaks | 2-Hop Impact Discovery % |
|---|---:|---:|---:|---:|
| `IsolatedAgents` | 0.00% | 0.54 | 0 | 0.0% |
| `SharedFlatStore` | 0.00% | 0.56 | 27 | 0.0% |
| `NaiveGossip` | 100.00% | 4.92 | 0 | 100.0% |
| `SenseMeshNoTrust` | 0.00% | 4.97 | 0 | 100.0% |
| `SenseMesh` | **0.00%** | **4.79** | **0** | **100.0%** |

---

## S5: 10,000-Agent Scale and Memory Footprint

10,000 agents across 100 groups on a single CPU core, 200 public + group facts, 50 retractions, gossip ticks, and 10,000 queries.

| Metric | Value |
|---|---:|
| Agents | 10,000 |
| Process Peak RSS (OS) | 99.94 MB |
| Estimated Mesh RAM | 55.04 MB |
| Topology + Init Time | 3.56 ms |
| Full 10,000-Agent Tick | 78.77 ms |
| 1,000-Agent Slice Tick | 7,640.7 us |
| Per-Agent Gossip Cost | 7.88 us |
| Query Throughput | 782,631 queries/sec |
| Gossip Envelope Size | 40 bytes |

---

## Soak-GC Plateau (50,000 Operations)

Continuous loop of 50,000 writes, supersedes, retractions, gossip ticks, and Byzantine floods with automatic incremental GC (`keep_history_epochs = 0`, threshold = 256 dead epochs).

| Metric | Value |
|---|---:|
| Live Payloads @ 10,000 ops | 72 |
| Live Payloads @ 50,000 ops | 72 |
| MicroGraph Docs @ 50,000 ops | 40 |
| Est. Mesh RAM @ 10,000 ops | 390.5 KB |
| Est. Mesh RAM @ 50,000 ops | 727.7 KB |
| Auto + Manual GC Runs | 189 |
| Lost Live Facts | 0 |

---

## SMSH v1 Binary Snapshot Roundtrip

1,000 agents with live L1 slots, tombstones, shared payloads, and learned 1.58-bit STE trust weights serialized to checksummed `SMSH v1` bytes (FNV-1a 32-bit integrity check) and reloaded from scratch.

| Metric | Value |
|---|---:|
| Agents | 1,000 |
| Snapshot Size | 3,300.03 KB |
| Save Latency | 4.51 ms |
| Load + Verify Latency | 4.64 ms |
| Bit-Exact STE Weight & Query Match | 100% |
