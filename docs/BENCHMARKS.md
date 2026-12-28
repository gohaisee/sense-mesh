# sense-mesh Benchmarks (v1.2.0)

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
2. `SharedFlatStore`: single unscoped flat store (fast lookups, zero privacy isolation, no verification wired in baseline).
3. `NaiveGossip`: standard gossip without MESI invalidation, without privacy scopes, and without adaptive trust.
4. `SenseMeshNoTrust`: ablation with MESI invalidation and fail-closed privacy scopes enabled, but online 1.58-bit STE trust disabled.
5. `SenseMesh`: full stack (MESI invalidation + mathematical privacy rings + 152-trit online 1.58-bit STE key-cluster head + analytical Beta reputation prior + clean-author gate + slander quorum and backfire defense).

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
| `SenseMesh (GossipRetract)` | **0.00%** | **99.99%** | **2.7** |

Note: a simple central store without local client caches also yields `0%` stale; MESI invalidation matters where each agent holds a local cache or context window (such as parallel LLM coding sessions or NPCs). Both MESI modes (`DirectoryPush` and decentralized `GossipRetraction` with wave-aware tombstones and snoop counter-invalidation) drive stale propagation to `0.00%`.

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

## S3a: Byzantine and Hallucinating Agent Attack (+ Ablation + 3 Lie Distributions)

1,000 agents across 10 groups, with 15% (150 agents) injecting false claims every tick for 18 ticks under three distinct lie distributions:
1. **Correlated campaign**: 2/3 clustered poison spam around an adversarial topic center + 1/3 near-duplicate topic hijacks blended with the poison cluster.
2. **Random-topic lies**: fresh independent random unit vectors per lie (tests per-peer reputation without topic correlation).
3. **Same-topic lies**: false claims placed directly on the same topic vectors as legitimate truth facts (tests defense under clean-author protection where same-topic honest authors must not be dropped).

`Byzantine Eviction %` is measured strictly as **flow/flow**: `byz_trust_evicted / (byz_trust_evicted + byz_accepted)` across all Byzantine envelope deliveries over the full 18-tick run (including cold-start ticks before agents observe their first refutation).

| System / Lie Distribution | Poisoning Rate % | Healthy Accuracy % | Byzantine Eviction % (flow/flow) |
|---|---:|---:|---:|
| `SenseMesh (0% liars ref)` | 0.00% | 99.97% | 0.00% |
| `IsolatedAgents` | 0.00% | 0.12% | 0.00% |
| `SharedFlatStore (no checks)` | 82.42% | 4.17% | 0.00% |
| `NaiveGossip (correlated)` | 56.09% | 92.37% | 0.00% |
| `SenseMeshNoTrust (ablation)` | 56.09% | 92.37% | 0.00% |
| `SenseMesh (no causal checks)` | 65.02% | 87.48% | 0.00% |
| `SenseMesh: Correlated campaign` | **24.37%** | **98.98%** (-0.98 pp) | **45.44%** |
| `SenseMesh: Random-topic lies` | 53.72% | 93.70% (-6.27 pp) | 17.13% |
| `SenseMesh: Same-topic lies` | 53.38% | 88.87% (-11.10 pp) | 20.87% |

Experiment conditions:
1. **Causal verification rate**: 1/3 of healthy agents verify up to 5 unverified resident foreign slots per tick (newest-first, identical order across all mesh configurations). Without causal verification, poisoning reaches `65.02%` (trust learns strictly from post-acceptance verification signals).
2. **`SharedFlatStore` baseline note**: In this baseline `SharedFlatStore` receives no verification reports. If all verifiers are honest and share one central verdict, a central store also removes verified lies; `sense-mesh`'s advantage is decentralized per-agent quarantine without a single moderator and resilience against malicious verifiers/slander (`S3b`).
3. **Why correlated vs random/same-topic differ**: On correlated hallucination campaigns, the 152-trit 1.58-bit STE key-cluster head generalizes from refuted rumors to unseen lies in the same cluster while keeping healthy accuracy at `98.98%` (`-0.98 pp`). On uncorrelated random-topic and same-topic lies, protection comes primarily from per-peer Beta quarantine (`17.13%` and `20.87%` flow/flow gate eviction) while the clean-author gate prevents false eviction of honest authors writing on the same topics.

---

## S3b: Slander / False-Accusation Attack

1,000 agents across 10 groups. 15% (150 agents) simultaneously flood poisoned rumors AND forge `PeerImmuneRetraction` packets slandering 100% of honest authors across 16 ticks. Evaluates decentralized quorum (`K >= 2` independent trusted/proven peers) and slander backfire penalties with zero central moderator. `Slander Drops` counts only active slander attacks rejected by Defense A (muted origin) and Defense B (locally verified backfire), excluding normal `quorum_pending` votes.

| System | False Quarantine % | Healthy Accuracy % | Poisoning % | Slander Drops | Backfires |
|---|---:|---:|---:|---:|---:|
| `NaiveGossip` | 0.00% | 99.86% | 32.47% | 0 | 0 |
| `SenseMeshNoTrust (ablation)` | 0.00% | 99.88% | 33.35% | 0 | 0 |
| `SenseMesh (Quorum+Backfire)` | **0.00%** | **99.94%** | **0.10%** | **6,242** | **1,450** |

Honest authors experience strictly `0.00%` false quarantines while slanderers trigger `1,450` local backfire penalties and resident poisoning drops by >300x (`33.35%` -> `0.10%`).

---

## S4: 10-Agent Coding Swarm

10 microservice agents (`gateway`, `auth`, `billing`, `ledger`, `payments`, `orders`, `inventory`, `notifications`, `search`, `analytics`) across 3 domain teams. `billing` supersedes a shared gRPC contract (`v1` -> `v2`) while holding a `Private` local draft.

| System | Stale Reads % (Immediate) | Invalidation Latency (us) | Private Draft Leaks | 2-Hop Impact Discovery % |
|---|---:|---:|---:|---:|
| `IsolatedAgents` | 0.00% | 0.57 | 0 | 0.0% |
| `SharedFlatStore` | 0.00% | 0.58 | 27 | 0.0% |
| `NaiveGossip` | 100.00% | 6.18 | 0 | 100.0% |
| `SenseMeshNoTrust` | 0.00% | 7.49 | 0 | 100.0% |
| `SenseMesh` | **0.00%** | **5.96** | **0** | **100.0%** |

---

## S5: 10,000-Agent Scale and Memory Footprint

10,000 agents across 100 groups on a single CPU core (`agent_l1_capacity = 32`, `tombstone_capacity = 64`, `CoherenceMode::GossipRetraction`, `enable_2hop = false`, `eager_local_engine = false`), 200 public + group facts, 50 retractions, gossip ticks, and 10,000 queries.

| Metric | Value |
|---|---:|
| Agents | 10,000 |
| Process Peak RSS (OS) | 110.78 MB |
| Estimated Mesh RAM | 61.53 MB |
| Topology + Init Time | 2.95 ms |
| Full 10,000-Agent Tick | 74.45 ms |
| 1,000-Agent Slice Tick | 6,910.5 us |
| Per-Agent Gossip Cost | 7.44 us |
| Query Throughput | 560,604 queries/sec |
| Gossip Envelope Size | 40 bytes |

---

## Soak-GC Plateau (100,000 Operations)

Continuous loop of 100,000 writes, supersedes, retractions, gossip ticks, and Byzantine floods with automatic incremental GC (`keep_history_epochs = 0`, threshold = 200 dead epochs, `tombstone_capacity = 256`).

| Checkpoint | Live Payloads | MicroGraph Docs | Est. RAM (KB) | Auto + Manual GC Runs |
|---|---:|---:|---:|---:|
| 10K ops | 73 | 40 | 971.7 | 38 |
| 25K ops | 72 | 40 | 811.9 | 95 |
| 50K ops | 71 | 40 | 552.7 | 189 |
| 100K ops | 71 | 40 | 604.0 | 377 |

Per-agent 256-slot `TombstoneTable`s fill to capacity by 25K ops; across `25K -> 50K -> 100K` ops memory holds a bounded plateau with `0` lost live facts.

---

## SMSH v4 Binary Snapshot Roundtrip

1,000 agents with live L1 slots, monotonic `global_epoch`, read receipts, leases, file bindings, key names, tombstones, local refutation tables, `(fact_key, epoch, origin)` shared payloads, and learned 152-trit 1.58-bit STE trust weights serialized to checksummed `SMSH v4` bytes (FNV-1a 32-bit integrity check, backward-compatible `v3` reader) and reloaded from scratch.

| Metric | Value |
|---|---:|
| Agents | 1,000 |
| Snapshot Size | 3,272.93 KB |
| Save Latency | 4.37 ms |
| Load + Verify Latency | 4.67 ms |
| Bit-Exact STE Weight & Query Match | 100% |

---

## Live Subagent A/B Evaluation & CLI Hook Latency (v1.2.0)

Evaluated on the release `sense-mesh` binary as isolated subprocesses (no in-memory mocks):

- **3,000-fact `pre-edit` subprocess latency** (`state.smsh = 512 KB`, `<state>.llsc = 427 KB`, 10 files tracked via `post-read` + 5 contracts mirrored, 10 warm subprocess runs): **median `3.04 ms`**, **p95 `3.43 ms`**.
- **Contention fail-open**: With an external process holding `flock` on both `<state>.lock` and `<state>.llsc.lock` for 2 s, `hook pre-edit` returned `{}` in **`152.9 ms`** and `hook post-read` in **`154.1 ms`** (`< 300 ms`).
- **Live Go protocol A/B test (`spec.go` v1 -> v2 breaking upgrade mid-task + whitespace-only edit in `util.go`, zero manual MCP calls in Arm B)**:

| Regime | Arm | External v2 Grader | Stale v1 Bugs Leaked | False Positives on `util.go` | Turns / Failed Cmds |
|---|---|---:|---:|---:|---:|
| Defensive re-read (3 tiny files) | `Arm A` (no mesh) | PASS | 0 | N/A | 10 / 0 |
| Defensive re-read (3 tiny files) | `Arm B` (`LL/SC` hooks) | PASS | 0 | **0** | 16* / 0 |
| Context-reuse (fast-edit from Step 1) | `Arm A` (no mesh) | **FAIL** (missing `PayloadCRC16`, own tests passed) | **2** (`writer.go`, `reader.go`) | N/A | 9 / 0 |
| Context-reuse (fast-edit from Step 1) | `Arm B` (`LL/SC` hooks) | **PASS** (caught `spec.go` shift `27.9%` before edit) | **0** | **0** | 13* / 0 |

*Note: In the subagent test harness, Arm B invoked the hook binary via explicit shell turns; in real Claude Code / Antigravity runtimes hooks execute out-of-band with 0 extra LLM turns when clean. Where an agent works on 2-3 local files and defensively re-reads every file (or checks a shared `NOTES.md`) before every edit, direct re-reading ties. `LL/SC` saves silent v1/v2 drift whenever agents reuse prior turn context (especially when the compiler and self-written unit tests still pass against stale constants) or coordinate across separate service directories.*
