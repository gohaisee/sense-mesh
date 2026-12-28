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

`sense-mesh` addresses all five by combining CPU cache coherence (**MESI invalidation**), `sense-core`'s **1.58-bit ternary `BitPointer`** and 2-hop `MicroGraph`, **fail-closed mathematical privacy rings**, a **slander-hardened local online 1.58-bit STE trust filter** (quorum + backfire), **automatic dead-epoch GC**, **checksummed `SMSH v1` binary snapshots**, and a **panic-safe C-ABI** for game engines and non-Rust hosts.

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
| - Public           |         | - OwnerRetraction  |     | - Quorum (K >= 2) |
| Fail-closed on all |         | - Snoop invalid.   |     | - Slander backfire|
| read/gossip/2-hop  |         | - Auto dead-epoch  |     | - Causal only,    |
|                    |         |   GC + SMSH v1     |     |   0 central mod   |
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

## Headline Benchmark Results (v1.0.0)

Reproducible via `cargo run --release -p sense-mesh-bench` (3 deterministic seeds, 1 CPU, `arm64_neon`). Full tables in [docs/BENCHMARKS.md](docs/BENCHMARKS.md).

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

### S3a: Byzantine / Hallucinating Agent Attack (1,000 agents, 15% liars)

| System | Poisoning % | Healthy Accuracy % | Byzantine Eviction % |
|---|---:|---:|---:|
| `SenseMesh (0% liars ref)` | 0.00% | 99.97% | 0.00% |
| `SharedFlatStore` | 82.42% | 16.67% | 0.00% |
| `NaiveGossip` | 56.09% | 92.37% | 0.00% |
| `SenseMeshNoTrust (ablation)` | 56.09% | 92.37% | 0.00% |
| `SenseMesh (full STE trust)` | **7.72%** | **95.81%** (-4.15 pp) | **96.86%** |

### S3b: Slander / False-Accusation Attack (1,000 agents, 15% liars slandering 100% honest authors)

| System | False Quarantine % | Healthy Accuracy % | Poisoning % | Slander Drops | Backfires |
|---|---:|---:|---:|---:|---:|
| `NaiveGossip` | 0.00% | 99.86% | 32.47% | 0 | 0 |
| `SenseMeshNoTrust (ablation)` | 0.00% | 99.88% | 33.35% | 0 | 0 |
| `SenseMesh (Quorum+Backfire)` | **0.00%** | **99.78%** | **0.03%** | **29,466** | **2,089** |

### S4: 10-Agent Coding Swarm (Contract Supersede + 2-Hop Impact)

| System | Stale Reads % | Invalidation (us) | Private Leaks | 2-Hop % |
|---|---:|---:|---:|---:|
| `SharedFlatStore` | 0.00% | 0.56 | 27 | 0.0% |
| `NaiveGossip` | 100.00% | 4.92 | 0 | 100.0% |
| `SenseMesh` | **0.00%** | **4.79** | **0** | **100.0%** |

### S5: 10,000-Agent Scale, Soak-GC Plateau, and `SMSH v1` Snapshot

| Metric | Value |
|---|---:|
| 10,000-Agent Process Peak RSS | **99.94 MB** (55.04 MB est. mesh RAM) |
| Full 10K-Agent Gossip Tick | 78.77 ms (**7.88 us/agent**) |
| Query Throughput | **782,631 queries/sec** |
| Wire Envelope Size | **40 bytes** |
| 50,000-Op Soak-GC Payloads (10K -> 50K ops) | **72 -> 72** (flat plateau, 189 GC runs, 727.7 KB RAM) |
| `SMSH v1` Snapshot (1,000 agents, FNV-1a) | **3,300 KB**, **4.51 ms** save / **4.64 ms** load+verify |

---

## Quick Start

### 1. Run Tests, Benchmarks, and Coding Swarm Example

```bash
cargo test --release --workspace
cargo run --release --example coding_swarm -p sense-mesh-core
cargo run --release -p sense-mesh-bench
```

### 2. Binary Checksummed Snapshots (`SMSH v1`)

Snapshots preserve agents, groups, topology, MESI directory, shared payloads, tombstones, live 40-byte L1 slots, and trained 1.58-bit STE trust weights:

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
sense_mesh_build_topology(mesh, 4, 2);

uint64_t epoch = 0, sent = 0;
sense_mesh_write(mesh, alice, 42, SENSE_MESH_SCOPE_PUBLIC, 0,
    key_vec, 64, (const uint8_t *)"v2 contract", 11, &epoch);
sense_mesh_tick_gossip(mesh, &sent);

uint8_t *snap = NULL;
size_t snap_len = 0;
if (sense_mesh_save_snapshot(mesh, &snap, &snap_len) == SENSE_MESH_OK) {
    SenseMeshHandle *reloaded = sense_mesh_load_snapshot(snap, snap_len);
    sense_mesh_free_bytes(snap, snap_len);
    sense_mesh_destroy(reloaded);
}
sense_mesh_destroy(mesh);
```

### 4. Run the Live 60 FPS WebAssembly Swarm Demo Locally

Open the hosted demo at [https://gohaisee.github.io/sense-mesh/](https://gohaisee.github.io/sense-mesh/), or run locally with zero npm, zero bundlers, and zero external CDNs:

```bash
cargo build --release --target wasm32-unknown-unknown -p sense-mesh-wasm && cp target/wasm32-unknown-unknown/release/sense_mesh_wasm.wasm demo/
python3 -m http.server 8080 --directory demo
```

Open `http://127.0.0.1:8080` in your browser to interact with 600 live agents:
- Inject Public Facts and Faction 0 Secrets (secrets stop cleanly at the faction ring)
- Toggle **SenseMesh MESI** vs **Naive Gossip** and retract facts live
- Spawn **15% Byzantine Liars** and watch healthy agents build 1.58-bit STE immune shields
- Toggle **Slander Attack** and watch honest authors stay at `0` false quarantines while slanderers trigger backfire penalties

---

## Workspace Layout

- `crates/sense-mesh-core`: Pure-Rust core library (`#![deny(unsafe_code)]`, only `sense-core` v1.1.0 as external dependency).
  - `src/scope.rs`: `Scope`, `AgentId`, `GroupId`, fail-closed `ScopePolicy` and `ScopeAudit`.
  - `src/gossip.rs`: Exact 40-byte `GossipEnvelope` wire codec (`OwnerRetraction` vs `PeerImmuneRetraction`), 1.58-bit `BitPointer` scoring, deterministic PRNG.
  - `src/coherence.rs`: `MesiState`, `FactDirectory` (`DirectoryPush`), `TombstoneTable` (`GossipRetraction`), retracted-line pruning.
  - `src/trust.rs`: Per-agent two-head online 1.58-bit STE trust classifier, peer quarantine, slander penalty, and verified-origin self-healing.
  - `src/mesh.rs`: `SenseMesh` orchestrator (`write`, `supersede`, `retract`, `tick_gossip`, `query_agent`, 2-hop recall, quorum slander defense, `gc_stale_epochs`).
  - `src/snapshot.rs`: `SMSH v1` binary snapshot serializer/deserializer with FNV-1a checksum and OOM guards.
- `crates/sense-mesh-capi`: Panic-safe C-ABI (`staticlib` + `cdylib`) and `include/sense_mesh.h`.
- `crates/sense-mesh-bench`: Reproducible benchmark suite (`S1..S5`, `S3b` Slander Attack, `Soak-GC`, `SMSH v1` Snapshot).
- `crates/sense-mesh-wasm`: Minimal `wasm32-unknown-unknown` `cdylib` bindings (0 `unsafe` blocks, 0 npm).
- `demo/index.html`: Standalone HTML5 `<canvas>` 60 FPS swarm visualizer (deployed via GitHub Pages).
- `examples/coding_swarm.rs`: 10-agent microservice contract invalidation and 2-hop discovery example.

---

## License and Commercial Use

- **Open Source**: Licensed under [`AGPL-3.0-only`](LICENSE).
- **Commercial License**: For proprietary closed-source network services that require a non-AGPL license, contact Nikita Bondarev via Telegram `@morethanjun` or email `ohmyroronoa@gmail.com`.
- **Base Core**: Built on [`sense-core`](https://github.com/gohaisee/sense) (`v1.1.0`, DOI [`10.5281/zenodo.25616830`](https://doi.org/10.5281/zenodo.25616830)).
