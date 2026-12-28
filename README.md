# sense-mesh

Coherent 1.58-bit bounded swarm memory for 1,000 to 10,000+ AI agents on a single CPU, built in safe Rust on top of [`sense-core`](https://github.com/gohaisee/sense) (`v1.1.0`, DOI [`10.5281/zenodo.25616830`](https://doi.org/10.5281/zenodo.25616830)).

Zero GPU. Zero external databases. Zero LLM calls. Zero extra Cargo dependencies in `sense-mesh-core` beyond `sense-core`.

---

## What It Solves

Multi-agent coding swarms and large NPC/simulation worlds hit four recurring memory failures:

1. **Stale rumor propagation**: Naive gossip keeps retracted or superseded facts circulating in agent caches indefinitely.
2. **Privacy leakage**: Flat shared stores and unscoped gossip leak private scratchpads and team-only secrets across boundaries.
3. **Byzantine / hallucinating peers**: A 10-20% minority of broken tools or hallucinating agents floods bounded agent caches with junk.
4. **Memory explosion at scale**: Duplicating raw text, embeddings, and indexes per agent blows past gigabytes at 1,000+ agents.

`sense-mesh` addresses all four by combining CPU cache coherence (**MESI invalidation**), `sense-core`'s **1.58-bit ternary `BitPointer`** and 2-hop `MicroGraph`, **fail-closed mathematical privacy rings**, and a **local online 1.58-bit STE trust filter**.

---

## Architecture

```
+-----------------------------------------------------------------------------+
|                        40-Byte GossipEnvelope Wire Frame                    |
| [ fact_key: 8B | epoch: 8B | 1.58-bit BitPointer: 16B | origin: 4B |        |
|   group_id: 2B | scope+MESI+flags: 1B | hop_count: 1B ]   (exact 40 B)      |
+-----------------------------------------------------------------------------+
          |                               |                          |
          v                               v                          v
+--------------------+         +--------------------+     +-------------------+
| ScopePolicy (ACL)  |         | MESI Coherence     |     | Online 1.58-Bit   |
| - Private (L1 only)|         | - DirectoryPush    |     | STE Trust Filter  |
| - Group(GroupId)   |         | - GossipRetraction |     | - 16->8->1 trits  |
| - Public           |         | - TombstoneTable   |     | - Beta peer score |
| Fail-closed on all |         | - Snoop invalid.   |     | - Causal only,    |
| read/gossip/2-hop  |         |                    |     |   0 central mod   |
+--------------------+         +--------------------+     +-------------------+
          \                               |                          /
           +------------------------------+-------------------------+
                                          |
                                          v
          +---------------------------------------------------------+
          | sense-core v1.1.0 (NEON / AVX2 SIMD + SenseCoreEngine + |
          | MicroGraph 2-Hop CSR + ChangeGuard + Ternary BitPointer)|
          +---------------------------------------------------------+
```

Payloads are stored once in content-addressed shared storage (except `Scope::Private`, which never leaves the author's local `SenseCoreEngine`) and resolved lazily on `query_agent` after `ScopePolicy` and tombstone validation.

---

## Headline Benchmark Results

Reproducible via `cargo run --release -p sense-mesh-bench` (3 deterministic seeds, 1 CPU, `arm64_neon`). Full tables and setup in [docs/BENCHMARKS.md](docs/BENCHMARKS.md).

### S1: Stale Rumor Retraction (1,000 agents, 30% facts retracted)

| System | Stale % | Valid Recall % | Extinguish Ticks |
|---|---:|---:|---:|
| `NaiveGossip` | 99.99% | 99.99% | 12.0+ |
| `SenseMesh (DirectoryPush)` | **0.00%** | **100.00%** | **0.0** |
| `SenseMesh (GossipRetract)` | **0.00%** | **100.00%** | **5.7** |

### S2: Privacy and Scope Isolation (1,000 agents, 10 factions)

| System | Privacy Leak % | Valid Recall % | ACL Blocks |
|---|---:|---:|---:|
| `SharedFlatStore` | 100.00% | 100.00% | 0 |
| `NaiveGossip` | 97.45% | 98.89% | 0 |
| `SenseMesh` | **0.00%** | **100.00%** | **36,468** |

### S3: Byzantine / Hallucinating Agent Attack (1,000 agents, 15% liars)

| System | Poisoning % | Healthy Accuracy % | Byzantine Eviction % |
|---|---:|---:|---:|
| `SenseMesh (0% liars ref)` | 0.00% | 99.97% | 0.00% |
| `SharedFlatStore` | 82.42% | 29.17% | 0.00% |
| `NaiveGossip` | 62.78% | 88.87% | 0.00% |
| `SenseMeshNoTrust (ablation)` | 57.53% | 91.63% | 0.00% |
| `SenseMesh (full STE trust)` | **10.07%** | **95.99%** (-3.98 pp) | **92.84%** |

### S4: 10-Agent Coding Swarm (Contract Supersede + 2-Hop Impact)

| System | Stale Reads % | Invalidation (us) | Private Leaks | 2-Hop % |
|---|---:|---:|---:|---:|
| `SharedFlatStore` | 0.00% | 0.54 | 27 | 0.0% |
| `NaiveGossip` | 100.00% | 5.11 | 0 | 100.0% |
| `SenseMesh` | **0.00%** | **4.93** | **0** | **100.0%** |

### S5: 10,000-Agent Scale on 1 CPU

| Metric | Value |
|---|---:|
| Agents | 10,000 |
| Process Peak RSS | **98.47 MB** |
| Estimated Mesh RAM | **54.75 MB** (~5.5 KB/agent) |
| Full 10K-Agent Gossip Tick | 74.36 ms (7.44 us/agent) |
| Query Throughput | **700,728 queries/sec** |
| Wire Envelope Size | **40 bytes** |

---

## Quick Start

### 1. Run Tests, Benchmarks, and Coding Swarm Example

```bash
cargo test --release --workspace
cargo run --release --example coding_swarm -p sense-mesh-core
cargo run --release -p sense-mesh-bench
```

### 2. Run the Live 60 FPS WebAssembly Swarm Demo in Browser

Zero npm, zero bundlers, zero external CDNs:

```bash
cargo build --release --target wasm32-unknown-unknown -p sense-mesh-wasm && cp target/wasm32-unknown-unknown/release/sense_mesh_wasm.wasm demo/
python3 -m http.server 8080 --directory demo
```

Open `http://127.0.0.1:8080` in your browser to interact with 600 to 1,000 live agents:
- Inject Public Facts and Faction 0 Secrets (watch secrets stop cleanly at the faction ring)
- Toggle **SenseMesh MESI** vs **Naive Gossip** and retract facts live
- Spawn **15% Byzantine Liars** and watch healthy agents build 1.58-bit STE immune shields in real time

---

## Workspace Layout

- `crates/sense-mesh-core`: Pure-Rust core library (`#![deny(unsafe_code)]`, only `sense-core` v1.1.0 as external dependency).
  - `src/scope.rs`: `Scope`, `AgentId`, `GroupId`, fail-closed `ScopePolicy` and `ScopeAudit`.
  - `src/gossip.rs`: Exact 40-byte `GossipEnvelope` wire codec, 1.58-bit `BitPointer` scoring, deterministic PRNG.
  - `src/coherence.rs`: `MesiState`, `FactDirectory` (`DirectoryPush`), `TombstoneTable` (`GossipRetraction`).
  - `src/trust.rs`: Per-agent two-head online 1.58-bit STE trust classifier and peer quarantine.
  - `src/mesh.rs`: `SenseMesh` orchestrator (`write`, `supersede`, `retract`, `tick_gossip`, `query_agent`, 2-hop recall).
- `crates/sense-mesh-bench`: Reproducible 5-scenario benchmark binary.
- `crates/sense-mesh-wasm`: Minimal `wasm32-unknown-unknown` `cdylib` bindings (0 `unsafe` blocks, 0 npm).
- `demo/index.html`: Standalone HTML5 `<canvas>` 60 FPS swarm visualizer.
- `examples/coding_swarm.rs`: 10-agent microservice contract invalidation and 2-hop discovery example.

---

## License and Commercial Use

- **Open Source**: Licensed under [`AGPL-3.0-only`](LICENSE).
- **Commercial License**: For proprietary closed-source network services that require a non-AGPL license, contact Nikita Bondarev via Telegram `@morethanjun` or email `ohmyroronoa@gmail.com`.
- **Base Core**: Built on [`sense-core`](https://github.com/gohaisee/sense) (`v1.1.0`, DOI [`10.5281/zenodo.25616830`](https://doi.org/10.5281/zenodo.25616830)).
