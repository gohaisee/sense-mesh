# sense-mesh

**Agents find out that what they read went stale, before they write code against it.**

When two coding agents work in parallel on the same codebase, Agent A updates an API contract or edits a schema file while Agent B is still writing code against the version it read ten minutes ago. Shared notes and plain vector stores do not tell Agent B that what it already read is now invalid.

`sense-mesh` is a zero-dependency, single-binary Rust memory fabric and MCP server that tracks what each agent read, immediately invalidates stale reads when contracts change or bound files move on disk, enforces fail-closed privacy rings, and scales to 10,000+ agents on 1 CPU with zero GPU and zero external databases. Built on [`sense-core`](https://github.com/gohaisee/sense) (`v1.1.0`, DOI [`10.5281/zenodo.25616830`](https://doi.org/10.5281/zenodo.25616830)).

- **Live 60 FPS WebAssembly Swarm Demo**: [https://gohaisee.github.io/sense-mesh/](https://gohaisee.github.io/sense-mesh/)
- **Full Benchmark Report**: [docs/BENCHMARKS.md](docs/BENCHMARKS.md)

---

## 30-Second Quick Start (MCP + `pre-edit` Hook)

Build the single zero-dependency `sense-mesh` binary (no runtime, no Docker, no external DB):

```bash
cargo install --path crates/sense-mesh-mcp
```

### Zero-Effort LL/SC + MESI + 1.58-Bit Structural Fingerprint

`sense-mesh` applies ARM64 **Load-Linked / Store-Conditional (`LL/SC`)** to coding agents: `hook post-read` records a lightweight reservation (canonical path, `mtime`, size, raw/whitespace-normalized hashes, and a 16-byte 1.58-bit `BitPointer`) in `<state>.llsc`, and `hook pre-edit` checks only the active session's reservations and mirrored contracts under a 150 ms `try_lock`. It catches stale reads automatically on files even when the agent never calls MCP, ignores `touch` and whitespace-only edits (0 false positives), and unifies local file and cross-service MESI contract checks at **~3.0 ms median** even with 3,000 facts in the store.

### 4 Core MCP Commands (+ 3 Service Tools)

Run `sense-mesh mcp --agent gateway --group platform --default-lease-sec 1800` over stdio in Claude Code, Cursor, Antigravity, or any MCP client:

| Tool | What it does |
|---|---|
| `mesh_put` (alias `mesh_publish`) | Publish or update a scoped contract (`public`, `group`, `private`, max `65,536` bytes). Optional `file_path` is canonicalized and verified on disk; optional `lease_sec` (or `--default-lease-sec`) enables wall-clock takeover if a session exits. |
| `mesh_get` (alias `mesh_query`) | Hybrid **RU+EN BM25 + 1.58-bit SIMD** search (matches both payload text and fact key names like `api:pay`) under fail-closed ACL. Records per-session read receipts, resolves readable `origin` names, and reports `filtered_by_trust`. |
| `mesh_changed` | Returns every fact this session previously read that was **superseded**, **retracted**, **scope-revoked**, or whose **bound file changed on disk**. |
| `mesh_verify` | Report causal verification (`is_valid: true/false`, optional `evidence`). One refutation hides only that fact (`min_bad_for_quarantine = 2` prevents accidental single-mistake author bans). |
| `mesh_transfer` / `mesh_retract` / `mesh_stats` | Transfer contract ownership between agents; retract owned facts with MESI invalidation; inspect live contracts, invalidations, and RAM usage. |

### Catch Stale Reads Before Editing Code (Two Config Files for Claude Code)

In Claude Code, MCP servers and lifecycle hooks live in two separate config files:

1. **`.mcp.json`** (project root, MCP server):

```json
{
  "mcpServers": {
    "sense-mesh": {
      "command": "sense-mesh",
      "args": ["mcp", "--agent", "worker-1", "--group", "backend", "--default-lease-sec", "1800"]
    }
  }
}
```

2. **`.claude/settings.json`** (zero-effort `LL/SC` hooks; auto-detects Claude Code `tool_input` and Antigravity `toolCall`, or pass `--format claude|antigravity`; in Antigravity use `PostToolUse` matcher `"read_file|edit_file|write_file"`):

```json
{
  "hooks": {
    "PostToolUse": [
      {
        "matcher": "Read|Edit|Write",
        "hooks": [
          { "type": "command", "command": "sense-mesh hook post-read --agent worker-1" }
        ]
      }
    ],
    "PreToolUse": [
      {
        "matcher": "Edit|Write",
        "hooks": [
          { "type": "command", "command": "sense-mesh hook pre-edit --agent worker-1" }
        ]
      }
    ],
    "SessionStart": [
      {
        "hooks": [
          { "type": "command", "command": "sense-mesh hook session-start --agent worker-1" }
        ]
      }
    ]
  }
}
```

### 1-Time `deny` Semantics & Honest Limitations

- **1-time `deny`, never an infinite loop**: When a read file in the active repository or a mirrored MESI contract changes on disk, `pre-edit` returns a single `deny` (`permissionDecision: "deny"` for Claude Code, `decision: "deny"` for Antigravity) listing the exact stale item and `semantic_shift %`, then marks that exact hash/epoch as shown for the current `session_id`. Re-reading or completing your own edit refreshes the reservation (`post-read` / `post-edit`), and retrying the edit returns `{}`. Raw file reservations are scoped to the target file's git root (0 cross-repo noise), while explicit `mesh_get` MESI contracts remain cross-repo for multi-service API/schema changes.
- **Fail-open under contention**: All hooks (`post-read`, `pre-edit`, `session-start`) use non-blocking `try_lock()` polling with a hard **150 ms** deadline and emit `{}` if another process holds the lock.
- **Identity pinning & bounds**: When `sense-mesh mcp` is started with explicit `--agent` / `--group`, caller arguments cannot spoof another identity unless `--allow-agent-override` is passed. Payloads are strictly capped at `65,536` bytes (`isError: true` above the limit).
- **When it ties with plain re-reading**: On small 2-3 file tasks where an agent defensively re-reads every file before editing, plain re-reading catches local changes too. `LL/SC` pays off in multi-turn / multi-file sessions where agents reuse Step 1 context (where compiler and unit tests still pass against stale v1 constants) and in cross-service MESI contracts. See [docs/BENCHMARKS.md](docs/BENCHMARKS.md) for the live subagent A/B results.

Inspect shared state anytime from the terminal:

```bash
sense-mesh status --agent worker-1
sense-mesh daemon --interval-ms 2000
```

---

## Live 60 FPS WebAssembly Swarm Demo

Open the hosted demo at [https://gohaisee.github.io/sense-mesh/](https://gohaisee.github.io/sense-mesh/), or run locally with zero npm, zero bundlers, and zero external CDNs:

```bash
cargo build --release --target wasm32-unknown-unknown -p sense-mesh-wasm && cp target/wasm32-unknown-unknown/release/sense_mesh_wasm.wasm demo/
python3 -m http.server 8080 --directory demo
```

Open `http://127.0.0.1:8080` to interact with 600 to 1,000 live agents:
- Switch to **Naive Gossip** -> **Retract Latest Fact** (stale rises to 100%), then switch back to **SenseMesh MESI** (stale collapses to `0.00%` in 5-8 ticks)
- Toggle **Byzantine Liars: 15%** and **Slander Attack** while hovering any agent dot to inspect its faction, L1 slot count, and STE shield state

---

## Benchmarks (v1.2.0)

Reproducible via `cargo run --release -p sense-mesh-bench -- --all` (3 deterministic seeds, 1 CPU, `arm64_neon`, zero GPU, zero external DB). Full tables and notes in [docs/BENCHMARKS.md](docs/BENCHMARKS.md).

### S1: Stale Rumor Retraction (1,000 agents, 30% facts retracted)

| System | Stale % | Valid Recall % | Extinguish Ticks |
|---|---:|---:|---:|
| `NaiveGossip` | 99.99% | 99.99% | 12.0+ |
| `SenseMesh (DirectoryPush)` | **0.00%** | **100.00%** | **0.0** |
| `SenseMesh (GossipRetract)` | **0.00%** | **99.99%** | **2.7** |

Note: a central store without local client caches also yields `0%` stale; MESI invalidation matters when agents hold local caches or context windows (parallel LLM sessions or NPCs).

### S2: Privacy and Scope Isolation (1,000 agents, 10 factions)

| System | Privacy Leak % | Valid Recall % | ACL Blocks |
|---|---:|---:|---:|
| `SharedFlatStore` | 100.00% | 100.00% | 0 |
| `NaiveGossip` | 97.45% | 98.89% | 0 |
| `SenseMesh` | **0.00%** | **100.00%** | **38,201** |

### S3a: Byzantine / Hallucinating Agent Attack (1,000 agents, 15% liars, 3 lie distributions)

`Byzantine Eviction %` is measured strictly as flow/flow (`evicted / (evicted + accepted)` Byzantine deliveries across all 18 ticks, including cold-start ticks before initial verification).

| System / Lie Distribution | Poisoning % | Healthy Accuracy % | Byzantine Eviction % (flow/flow) |
|---|---:|---:|---:|
| `SenseMesh (0% liars ref)` | 0.00% | 99.97% | 0.00% |
| `SharedFlatStore (no checks)` | 82.42% | 4.17% | 0.00% |
| `NaiveGossip (correlated)` | 56.09% | 92.37% | 0.00% |
| `SenseMeshNoTrust (ablation)` | 56.09% | 92.37% | 0.00% |
| `SenseMesh (no causal checks)` | 65.02% | 87.48% | 0.00% |
| `SenseMesh: Correlated campaign` | **24.37%** | **98.98%** (-0.98 pp) | **45.44%** |
| `SenseMesh: Random-topic lies` | 53.72% | 93.70% (-6.27 pp) | 17.13% |
| `SenseMesh: Same-topic lies` | 53.38% | 88.87% (-11.10 pp) | 20.87% |

Experiment conditions:
1. Causal verification rate: 1/3 of healthy agents verify up to 5 unverified slots per tick. Without verification, poisoning is `65.02%` (trust learns strictly from post-acceptance verification signals, with zero future labels).
2. `SharedFlatStore` does not receive verification feedback in this baseline; if all verifiers are honest and share one central verdict, a central store also removes lies. `sense-mesh` provides decentralized per-agent quarantine and slander immunity (`S3b`).

### S3b: Slander / False-Accusation Attack (1,000 agents, 15% liars slandering 100% honest authors)

| System | False Quarantine % | Healthy Accuracy % | Poisoning % | Slander Drops | Backfires |
|---|---:|---:|---:|---:|---:|
| `NaiveGossip` | 0.00% | 99.86% | 32.47% | 0 | 0 |
| `SenseMeshNoTrust (ablation)` | 0.00% | 99.88% | 33.35% | 0 | 0 |
| `SenseMesh (Quorum+Backfire)` | **0.00%** | **99.94%** | **0.10%** | **6,242** | **1,450** |

### S4: 10-Agent Coding Swarm (Contract Supersede + 2-Hop Impact)

| System | Stale Reads % | Invalidation (us) | Private Leaks | 2-Hop % |
|---|---:|---:|---:|---:|
| `SharedFlatStore` | 0.00% | 0.58 | 27 | 0.0% |
| `NaiveGossip` | 100.00% | 6.18 | 0 | 100.0% |
| `SenseMesh` | **0.00%** | **5.96** | **0** | **100.0%** |

### S5: 10,000-Agent Scale, Soak-GC Plateau, and `SMSH v3` Snapshot

S5 parameters: `agent_l1_capacity = 32`, `tombstone_capacity = 64`, `CoherenceMode::GossipRetraction`, `enable_2hop = false`, `eager_local_engine = false`.

| Metric | Value |
|---|---|
| 10,000-Agent Process Peak RSS | **110.78 MB** (61.53 MB est. mesh RAM) |
| Full 10K-Agent Gossip Tick | 74.45 ms (**7.44 us/agent**) |
| Query Throughput | **560,604 queries/sec** |
| Wire Envelope Size | **40 bytes** |
| 100,000-Op Soak-GC Plateau (`10K -> 25K -> 50K -> 100K`) | **73 -> 72 -> 71 -> 71** payloads; RAM **971.7 -> 811.9 -> 552.7 -> 604.0 KB** (377 GC runs) |
| `SMSH v3` Snapshot (1,000 agents, FNV-1a) | **3,273 KB**, **4.37 ms** save / **4.67 ms** load+verify |

---

## Architecture & Threat Model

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
| - Public           |         | - Monotonic epoch  |     |   (16->1,16->8->1)|
| Fail-closed on all |         | - Read receipts &  |     | - Analytical Beta |
| read/gossip/2-hop  |         |   file bindings    |     |   reputation prior|
|                    |         | - Auto GC + SMSH v3|     | - Quorum+Backfire |
+--------------------+         +--------------------+     +-------------------+
          \                               |                          /
           +------------------------------+-------------------------+
                                          |
                                          v
          +---------------------------------------------------------+
          | sense-core v1.1.0 (NEON / AVX2 SIMD + SenseCoreEngine + |
          | LexicalIndex BM25 + MicroGraph 2-Hop CSR + ChangeGuard) |
          +---------------------------------------------------------+
```

- **Hybrid RU+EN Search**: `query_agent_text` fuses `sense-core`'s Unicode/CamelCase BM25 `LexicalIndex` with 1.58-bit SIMD ternary scoring via Reciprocal Rank Fusion (RRF), strictly gated by `ScopePolicy`, tombstones, and trust quarantine.
- **Zero-Gap Ownership & Leases**: Monotonic `global_epoch` prevents key-reuse shadowing after GC; `DirectoryPush` delivers fresh epochs to authorized sharers immediately on `supersede`; `transfer_owner`, `write_with_lease`, and `claim_expired` allow clean handoff when an agent exits.
- **External Wire Ingestion**: `ingest_envelope` accepts 40-byte wire frames from external processes or transports and runs full ACL, MESI tombstone, and trust validation.
- **Threat Model**: `sense-mesh` assumes an authenticated in-process or authenticated transport layer where `sender` identity is provided by the host runtime (no cryptographic signatures fit inside the fixed 40-byte wire envelope). Its Byzantine defense targets **semantic adversaries**: hallucinating LLM agents, faulty tool callers, correlated misinformation campaigns, and forged peer-retraction (slander) floods.

---

## Embedding (Rust, Snapshots, and C-ABI)

### Rust Core & `SMSH v3` Snapshots

Snapshots persist agents, groups, topology, monotonic `global_epoch`, read receipts, leases, file bindings, `(fact_key, epoch, origin)` payloads, tombstones, local refutations, live 40-byte L1 slots, and trained 152-trit 1.58-bit STE trust weights:

```rust
use std::path::Path;
use sense_mesh_core::{MeshConfig, SenseMesh};

let bytes = mesh.save_snapshot_bytes();
let restored = SenseMesh::load_snapshot_bytes(&bytes)?;

// Atomic file persistence (.tmp + rename on non-wasm targets)
mesh.save_to_file(Path::new("swarm.smsh"))?;
let loaded = SenseMesh::load_from_file(Path::new("swarm.smsh"))?;
```

### C-ABI (Unity C#, Unreal C++, Godot, Go)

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

### Run Tests, Example, and Benchmarks

```bash
cargo test --release --workspace
cargo run --release --example coding_swarm -p sense-mesh-core
cargo run --release -p sense-mesh-bench -- --all
```

---

## Workspace Layout

- `crates/sense-mesh-core`: Pure-Rust core library (`#![deny(unsafe_code)]`, only `sense-core` v1.1.0 as external dependency).
  - `src/scope.rs`: `Scope`, `AgentId`, `GroupId`, fail-closed `ScopePolicy` and `ScopeAudit`.
  - `src/gossip.rs`: Exact 40-byte `GossipEnvelope` wire codec, 1.58-bit `BitPointer` scoring, Unicode/CamelCase `hash_text_64`, deterministic PRNG.
  - `src/coherence.rs`: `MesiState`, `FactDirectory` with monotonic `global_epoch`, key names, leases, and file bindings, plus wave-aware `TombstoneTable`.
  - `src/trust.rs`: Per-agent 152-trit online 1.58-bit STE key-cluster head + analytical Beta reputation prior (`min_bad_for_quarantine = 2`), clean-author gate, peer quarantine, and slander backfire.
  - `src/mesh.rs`: `SenseMesh` orchestrator (`write_named_with_lease`, `supersede`, `retract`, `transfer_owner`, `claim_expired`, `changed_since_read`, `bind_file`, `query_agent_with_stats`, `query_agent_text_with_stats` BM25+SIMD RRF, `ingest_envelope`, `get_payload`, `gc_stale_epochs`).
  - `src/snapshot.rs`: `SMSH v4` binary snapshot serializer/deserializer (backward-compatible `v3` reader) with FNV-1a checksum, UTF-8 char-boundary truncation, and OOM guards.
- `crates/sense-mesh-mcp`: Zero-dependency Pure-Rust MCP stdio server (`sense-mesh` binary) + compact `<state>.llsc` L1 monitor + `< 3.5 ms` fail-open `post-read`, 1-time `deny` `pre-edit`, and `session-start` hooks + `daemon` and `status` subcommands.
- `crates/sense-mesh-capi`: Panic-safe C-ABI (`staticlib` + `cdylib`, 18 functions) and `include/sense_mesh.h`.
- `crates/sense-mesh-bench`: Reproducible benchmark suite (`S1..S5`, 3-row `S3a`, `S3b` Slander Attack, 100K-op `Soak-GC`, `SMSH v3` Snapshot).
- `crates/sense-mesh-wasm`: Minimal `wasm32-unknown-unknown` `cdylib` bindings (0 `unsafe` blocks, 0 npm).
- `demo/index.html`: Standalone HiDPI HTML5 `<canvas>` 60 FPS swarm visualizer (deployed via GitHub Pages).
- `examples/coding_swarm.rs`: 10-agent microservice contract invalidation and natural-text query example.

---

## License

- **License**: Licensed under the [`MIT`](LICENSE) License.
- **Base Core**: Built on [`sense-core`](https://github.com/gohaisee/sense) (`v1.1.0`, DOI [`10.5281/zenodo.25616830`](https://doi.org/10.5281/zenodo.25616830)).
