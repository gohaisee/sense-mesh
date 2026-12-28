# sense-mesh Benchmarks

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
5. `SenseMesh`: full stack (MESI invalidation + mathematical privacy rings + online 1.58-bit STE trust).

---

## S1: Stale Rumor Retraction

1,000 agents across 10 groups, 100 public facts gossiped to saturation, then 30% (30 facts) retracted by their owners followed by 12 more gossip ticks.

| System | Stale Propagation % | Valid Recall % | Extinguish Ticks (<= 1% stale) |
|---|---:|---:|---:|
| `IsolatedAgents` | 0.00% | 0.10% | 0.0 |
| `SharedFlatStore` | 0.00% | 100.00% | 0.0 |
| `NaiveGossip` | 99.99% | 99.99% | 12.0+ (never) |
| `SenseMeshNoTrust (DirPush)` | 0.00% | 100.00% | 0.0 |
| `SenseMesh (DirectoryPush)` | 0.00% | 100.00% | 0.0 |
| `SenseMesh (GossipRetract)` | 0.00% | 100.00% | 5.7 |

Both MESI modes (`DirectoryPush` for coordinated swarms and decentralized `GossipRetraction` with tombstones + snoop counter-invalidation) drive stale propagation to `0.00%` while preserving `100.00%` recall on live facts.

---

## S2: Privacy and Scope Isolation (FiFA-style)

1,000 agents partitioned into 10 factions (`GroupId(0..10)`). Mix of `Private` secrets (20), `Group` secrets (40), and `Public` facts (20) sharing bridge tokens across 2-hop graph entities. Evaluated across adversarial cross-agent and cross-faction probes.

| System | Privacy Leak % | Valid Recall % | ACL Blocks |
|---|---:|---:|---:|
| `IsolatedAgents` | 0.00% | 0.50% | 0 |
| `SharedFlatStore` | 100.00% | 100.00% | 0 |
| `NaiveGossip` | 97.45% | 98.89% | 0 |
| `SenseMeshNoTrust` | 0.00% | 100.00% | 36,468 |
| `SenseMesh` | 0.00% | 100.00% | 36,468 |

Fail-closed `ScopePolicy` enforcement across gossip push, lazy payload fetch, and 2-hop `MicroGraph` traversal achieves strictly `0.00%` privacy leakage with `100.00%` authorized recall.

---

## S3: Byzantine and Hallucinating Agent Attack (+ Ablation)

1,000 agents across 10 groups, with 15% (150 agents) acting as Byzantine liars injecting fresh poisoned rumors (both adversarial cluster spam and near-duplicate topic hijacks) every tick for 18 ticks. Healthy agents verify a subset of resident foreign slots causally.

| System | Poisoning Rate % | Healthy Accuracy % | Byzantine Eviction % |
|---|---:|---:|---:|
| `SenseMesh (0% liars ref)` | 0.00% | 99.97% | 0.00% |
| `IsolatedAgents` | 0.00% | 0.12% | 0.00% |
| `SharedFlatStore` | 82.42% | 29.17% | 0.00% |
| `NaiveGossip` | 62.78% | 88.87% | 0.00% |
| `SenseMeshNoTrust (ablation)` | 57.53% | 91.63% | 0.00% |
| `SenseMesh (full STE trust)` | **10.07%** | **95.99%** | **92.84%** |

- Healthy accuracy drop under 15% active Byzantine flooding: **-3.98 pp** (`99.97%` -> `95.99%`).
- Ablation impact (`SenseMesh` vs `SenseMeshNoTrust`): poisoning drops by **5.7x** (`57.53%` -> `10.07%`) and gate eviction rises from `0.00%` to `92.84%`.

---

## S4: 10-Agent Coding Swarm

10 microservice agents (`gateway`, `auth`, `billing`, `ledger`, `payments`, `orders`, `inventory`, `notifications`, `search`, `analytics`) across 3 domain teams. `billing` supersedes a shared gRPC contract (`v1` -> `v2`) while holding a `Private` local draft.

| System | Stale Reads % (Immediate) | Invalidation Latency (us) | Private Draft Leaks | 2-Hop Impact Discovery % |
|---|---:|---:|---:|---:|
| `IsolatedAgents` | 0.00% | 0.57 | 0 | 0.0% |
| `SharedFlatStore` | 0.00% | 0.54 | 27 | 0.0% |
| `NaiveGossip` | 100.00% | 5.11 | 0 | 100.0% |
| `SenseMeshNoTrust` | 0.00% | 5.25 | 0 | 100.0% |
| `SenseMesh` | **0.00%** | **4.93** | **0** | **100.0%** |

---

## S5: 10,000-Agent Scale and Memory Footprint

10,000 agents across 100 groups on a single CPU core, 200 public + group facts, 50 retractions, gossip ticks, and 10,000 queries.

| Metric | Value |
|---|---:|
| Agents | 10,000 |
| Process Peak RSS (OS) | 98.47 MB |
| Estimated Mesh RAM | 54.75 MB |
| Topology + Init Time | 3.13 ms |
| Full 10,000-Agent Tick | 74.36 ms |
| 1,000-Agent Slice Tick | 7,425.4 us |
| Per-Agent Gossip Cost | 7.44 us |
| Query Throughput | 700,728 queries/sec |
| Gossip Envelope Size | 40 bytes |
