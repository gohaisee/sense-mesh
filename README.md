# sense-mesh

Coherent 1.58-bit bounded swarm memory for 1,000 to 10,000+ AI agents on a single CPU, built in safe Rust on top of [`sense-core`](https://github.com/gohaisee/sense) (`v1.1.0`, DOI [`10.5281/zenodo.25616830`](https://doi.org/10.5281/zenodo.25616830)).

Zero GPU. Zero external databases. Zero LLM calls. Zero extra Cargo dependencies in `sense-mesh-core` beyond `sense-core`.

- **Live 60 FPS WebAssembly Swarm Demo**: [https://gohaisee.github.io/sense-mesh/](https://gohaisee.github.io/sense-mesh/)
- **Full Benchmark Report**: [docs/BENCHMARKS.md](docs/BENCHMARKS.md)

---

## What It Solves

Multi-agent coding swarms and large NPC/simulation worlds hit five recurring memory failures:

1. **Stale rumor propagation**: Naive gossip keeps retracted or superseded facts circulating in agent caches indefinitely.
2. **Privacy leakage**: Flat shared stores and unscoped gossip leak private scratchpads and team-only secrets across boundaries.
3. **Byzantine / hallucinating peers**: A 10-20% minority of broken tools or hallucinating agents floods bounded agent caches with junk.
4. **Slander / false-accusation attacks**: Malicious peers forge negative reputation reports to quarantine honest authors.
5. **Unbounded memory growth at scale**: Duplicating raw text, embeddings, and dead epochs per agent blows past gigabytes in long-running swarms.

`sense-mesh` addresses all five by combining CPU cache coherence (**MESI invalidation**), `sense-core`'s **1.58-bit ternary `BitPointer`** and 2-hop `MicroGraph`, **fail-closed mathematical privacy rings**, a **152-trit Online 1.58-bit STE Key-Cluster Head (`16->1` + `16->8->1`) + Analytical Beta Reputation Prior** (with quorum + slander backfire), **automatic dead-epoch GC**, **checksummed `SMSH v2` binary snapshots**, and a **panic-safe C-ABI** for game engines and non-Rust hosts.

---

## Threat Model

`sense-mesh` assumes an authenticated in-process or authenticated transport layer where `sender` identity is provided by the host runtime (no cryptographic signatures fit inside the fixed 40-byte wire envelope). Its Byzantine defense targets **semantic adversaries**: hallucinating LLM agents, faulty tool callers, correlated misinformation campaigns, and forged peer-retraction (slander) floods.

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
| ScopePolicy (ACL)  |         | MESI Coherence     |     | Online Trust Gate |
| - Private (L1 only)|         | - DirectoryPush    |     | - 152-trit 1.58b  |
| - Group(GroupId)   |         | - GossipRetraction |     |   STE Key-Cluster |
| - Public           |         | - OwnerRetraction  |     |   (16->1,16->8->1)|
| Fail-closed on all |         | - Snoop invalid.   |     | - Analytical Beta |
| read/gossip/2-hop  |         | - Auto dead-epoch  |     |   reputation prior|
|                    |         |   GC + SMSH v2     |     | - Quorum+Backfire |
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

Payloads are stored once in content-addressed shared storage (except `Scope::Private`, which never leaves the author's local `SenseCoreEngine`), reclaimed automatically by `gc_stale_epochs`, and resolved lazily on `query_agent` after `ScopePolicy` and tombstone validation.

---

## Headline Benchmark Results (v1.0.1)

Reproducible via `cargo run --release -p sense-mesh-bench -- --all` (3 deterministic seeds, 1 CPU, `arm64_neon`). Full tables in [docs/BENCHMARKS.md](docs/BENCHMARKS.md).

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
| `SenseMesh` | **0.00%** | **100.00%** | **38,201** |

### S3a: Byzantine / Hallucinating Agent Attack (1,000 agents, 15% liars, correlated hallucination campaign)

`Byzantine Eviction %` is measured strictly as flow/flow (`evicted / (evicted + accepted)` Byzantine deliveries across all 18 ticks, including cold-start ticks before initial verification).

| System | Poisoning % | Healthy Accuracy % | Byzantine Eviction % (flow/flow) |
|---|---:|---:|---:|
| `SenseMesh (0% liars ref)` | 0.00% | 99.97% | 0.00% |
| `SharedFlatStore` | 82.42% | 16.67% | 0.00% |
| `NaiveGossip` | 56.09% | 92.37% | 0.00% |
| `SenseMeshNoTrust (ablation)` | 56.09% | 92.37% | 0.00% |
| `SenseMesh (full STE trust)` | **7.77%** | **95.93%** (-4.04 pp) | **52.74%** |

### S3b: Slander / False-Accusation Attack (1,000 agents, 15% liars slandering 100% honest authors)

| System | False Quarantine % | Healthy Accuracy % | Poisoning % | Slander Drops | Backfires |
|---|---:|---:|---:|---:|---:|
| `NaiveGossip` | 0.00% | 99.86% | 32.47% | 0 | 0 |
| `SenseMeshNoTrust (ablation)` | 0.00% | 99.88% | 33.35% | 0 | 0 |
| `SenseMesh (Quorum+Backfire)` | **0.00%** | **99.82%** | **0.04%** | **6,224** | **1,708** |

### S4: 10-Agent Coding Swarm (Contract Supersede + 2-Hop Impact)

| System | Stale Reads % | Invalidation (us) | Private Leaks | 2-Hop % |
|---|---:|---:|---:|---:|
| `SharedFlatStore` | 0.00% | 0.56 | 27 | 0.0% |
| `NaiveGossip` | 100.00% | 5.15 | 0 | 100.0% |
| `SenseMesh` | **0.00%** | **7.19** | **0** | **100.0%** |

### S5: 10,000-Agent Scale, Soak-GC Plateau, and `SMSH v2` Snapshot

S5 parameters: `agent_l1_capacity = 32`, `tombstone_capacity = 64`, `CoherenceMode::GossipRetraction`, `enable_2hop = false`, `eager_local_engine = false`.

| Metric | Value |
|---|---:|
| 10,000-Agent Process Peak RSS | **99.45 MB** (54.43 MB est. mesh RAM) |
| Full 10K-Agent Gossip Tick | 75.49 ms (**7.55 us/agent**) |
| Query Throughput | **726,821 queries/sec** |
| Wire Envelope Size | **40 bytes** |
| 100,000-Op Soak-GC Plateau (`10K -> 25K -> 50K -> 100K`) | **72 -> 73 -> 72 -> 72** payloads; RAM **378.7 -> 749.0 -> 724.8 -> 670.4 KB** (377 GC runs) |
| `SMSH v2` Snapshot (1,000 agents, FNV-1a) | **3,265 KB**, **4.42 ms** save / **4.37 ms** load+verify |

---

## Quick Start

### 1. Run Tests, Benchmarks, and Coding Swarm Example

```bash
cargo test --release --workspace
cargo run --release --example coding_swarm -p sense-mesh-core
cargo run --release -p sense-mesh-bench -- --all
```

### 2. Binary Checksummed Snapshots (`SMSH v2`)

Snapshots preserve agents, groups, topology, MESI directory, shared payloads, tombstones, local refutations, live 40-byte L1 slots, and trained 152-trit 1.58-bit STE trust weights:

```rust
use std::path::Path;
use sense_mesh_core::{MeshConfig, SenseMesh};

let bytes = mesh.save_snapshot_bytes();
let restored = SenseMesh::load_snapshot_bytes(&bytes)?;

// Atomic file persistence (.tmp + rename on non-wasm targets)
mesh.save_to_file(Path::new("swarm.smsh"))?;
let loaded = SenseMesh::load_from_file(Path::new("swarm.smsh"))?;
```

### 3. Embed via C-ABI (Unity C#, Unreal C++, Godot, Go)

Build the static and shared library (`libsense_mesh_capi.a` / `.so` / `.dylib` / `.dll`) and include [`crates/sense-mesh-capi/include/sense_mesh.h`](crates/sense-mesh-capi/include/sense_mesh.h):

```bash
cargo build --release -p sense-mesh-capi
```

```c
#include "sense_mesh.h"

SenseMeshHandle *mesh = sense_mesh_create(
    SENSE_MESH_COHERENCE_DIRECTORY_PUSH, 1, 64, 2026);

uint32_t alice = 0, bob = 0;
sense_mesh_add_agent(mesh, 0, &alice);
sense_mesh_add_agent(mesh, 0, &bob);
sense_mesh_connect_peers(mesh, alice, bob);

uint64_t epoch = 0, sent = 0;
sense_mesh_write(mesh, alice, 42, SENSE_MESH_SCOPE_PUBLIC, 0,
    key_vec, 64, (const uint8_t *)"v2 contract", 11, &epoch);
sense_mesh_tick_gossip(mesh, &sent);

uint8_t *payload = NULL;
size_t payload_len = 0;
if (sense_mesh_get_payload(mesh, bob, 42, epoch, &payload, &payload_len) == SENSE_MESH_OK) {
    sense_mesh_free_bytes(payload, payload_len);
}
sense_mesh_destroy(mesh);
```

### 4. Run the Live 60 FPS WebAssembly Swarm Demo Locally

Open the hosted demo at [https://gohaisee.github.io/sense-mesh/](https://gohaisee.github.io/sense-mesh/), or run locally with zero npm, zero bundlers, and zero external CDNs:

```bash
cargo build --release --target wasm32-unknown-unknown -p sense-mesh-wasm && cp target/wasm32-unknown-unknown/release/sense_mesh_wasm.wasm demo/
python3 -m http.server 8080 --directory demo
```

Open `http://127.0.0.1:8080` in your browser to interact with 600 to 1,000 live agents:
- Switch to **Naive Gossip** -> **Retract Latest Fact** (watch stale spread to 100%), then switch back to **SenseMesh MESI** (watch stale collapse to `0.00%` in 5-8 ticks)
- Toggle **Byzantine Liars: 15%** and **Slander Attack** while hovering any agent dot to inspect its faction, L1 slot count, and STE shield state

---

## Workspace Layout

- `crates/sense-mesh-core`: Pure-Rust core library (`#![deny(unsafe_code)]`, only `sense-core` v1.1.0 as external dependency).
  - `src/scope.rs`: `Scope`, `AgentId`, `GroupId`, fail-closed `ScopePolicy` and `ScopeAudit`.
  - `src/gossip.rs`: Exact 40-byte `GossipEnvelope` wire codec (`OwnerRetraction` vs `PeerImmuneRetraction`), 1.58-bit `BitPointer` scoring, `hash_text_64` SimHash embedder, deterministic PRNG.
  - `src/coherence.rs`: `MesiState`, `FactDirectory` (`DirectoryPush`), `TombstoneTable` (`GossipRetraction`), retracted-line pruning.
  - `src/trust.rs`: Per-agent 152-trit online 1.58-bit STE key-cluster classifier + analytical Beta reputation prior, peer quarantine, slander penalty, and verified-origin self-healing.
  - `src/mesh.rs`: `SenseMesh` orchestrator (`write`, `supersede`, `retract`, `tick_gossip`, `query_agent`, `get_payload`, post-ACL 2-hop recall, quorum slander defense, `gc_stale_epochs`).
  - `src/snapshot.rs`: `SMSH v2` binary snapshot serializer/deserializer with FNV-1a checksum, UTF-8 char-boundary truncation, `local_refuted` persistence, and OOM guards.
- `crates/sense-mesh-capi`: Panic-safe C-ABI (`staticlib` + `cdylib`, 18 functions) and `include/sense_mesh.h`.
- `crates/sense-mesh-bench`: Reproducible benchmark suite (`S1..S5`, `S3b` Slander Attack, 100K-op `Soak-GC`, `SMSH v2` Snapshot).
- `crates/sense-mesh-wasm`: Minimal `wasm32-unknown-unknown` `cdylib` bindings (0 `unsafe` blocks, 0 npm).
- `demo/index.html`: Standalone HiDPI HTML5 `<canvas>` 60 FPS swarm visualizer (deployed via GitHub Pages).
- `examples/coding_swarm.rs`: 10-agent microservice contract invalidation and natural-text query example via `hash_text_64`.

---

## License and Commercial Use

- **Open Source**: Licensed under [`AGPL-3.0-only`](LICENSE).
- **Commercial License**: For proprietary closed-source network services that require a non-AGPL license, contact Nikita Bondarev via Telegram `@morethanjun` or email `ohmyroronoa@gmail.com`.
- **Base Core**: Built on [`sense-core`](https://github.com/gohaisee/sense) (`v1.1.0`, DOI [`10.5281/zenodo.25616830`](https://doi.org/10.5281/zenodo.25616830)).
