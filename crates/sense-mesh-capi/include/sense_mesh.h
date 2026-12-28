/*
 * sense-mesh C-ABI header (v1.0.1)
 * License: AGPL-3.0-only (commercial licensing: Telegram @morethanjun)
 *
 * Embeds coherent 1.58-bit swarm memory into Unity (C# P/Invoke), Unreal (C++),
 * Godot (GDExtension), Go (cgo), and C/C++ engines with zero external dependencies.
 */

#ifndef SENSE_MESH_H
#define SENSE_MESH_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

typedef struct SenseMeshHandle SenseMeshHandle;

/* Status return codes */
#define SENSE_MESH_OK           0
#define SENSE_MESH_ERR_NULL    -1
#define SENSE_MESH_ERR_INVALID -2
#define SENSE_MESH_ERR_OP      -3
#define SENSE_MESH_ERR_PANIC  -99

/* Coherence modes */
#define SENSE_MESH_COHERENCE_DIRECTORY_PUSH    0u
#define SENSE_MESH_COHERENCE_GOSSIP_RETRACTION 1u

/* Privacy scope kinds */
#define SENSE_MESH_SCOPE_PRIVATE 0u
#define SENSE_MESH_SCOPE_GROUP   1u
#define SENSE_MESH_SCOPE_PUBLIC  2u

typedef struct SenseMeshQueryHitC {
    uint64_t fact_key;
    uint64_t epoch;
    uint32_t origin;
    float    score;
    uint8_t  scope_kind;
    uint8_t  via_2hop;
    uint16_t group_id;
} SenseMeshQueryHitC;

typedef struct SenseMeshStatsC {
    uint32_t agent_count;
    uint32_t envelope_bytes;
    uint64_t tick;
    uint64_t directory_lines;
    uint64_t shared_payloads;
    uint64_t graph_docs;
    uint64_t total_live_slots;
    uint64_t total_envelopes_sent;
    uint64_t total_mesi_invalidations;
    uint64_t total_trust_evictions;
    uint64_t total_slander_drops;
    uint64_t total_slander_backfires;
    uint64_t total_gc_runs;
    uint64_t approx_ram_bytes;
} SenseMeshStatsC;

/* Lifecycle */
SenseMeshHandle *sense_mesh_create(
    uint32_t coherence_mode,
    uint32_t enable_trust,
    uint32_t agent_l1_capacity,
    uint64_t seed
);
void sense_mesh_destroy(SenseMeshHandle *handle);

/* Agents & Topology */
int32_t sense_mesh_add_agent(
    SenseMeshHandle *handle,
    uint16_t primary_group,
    uint32_t *out_agent_id
);
int32_t sense_mesh_build_topology(
    SenseMeshHandle *handle,
    uint32_t intra_degree,
    uint32_t cross_degree
);
int32_t sense_mesh_connect_peers(
    SenseMeshHandle *handle,
    uint32_t agent_a,
    uint32_t agent_b
);

/* Mutations & Verification */
int32_t sense_mesh_write(
    SenseMeshHandle *handle,
    uint32_t author,
    uint64_t fact_key,
    uint8_t scope_kind,
    uint16_t group_id,
    const float *key_vec_ptr,
    size_t key_vec_len,
    const uint8_t *payload_ptr,
    size_t payload_len,
    uint64_t *out_epoch
);
int32_t sense_mesh_supersede(
    SenseMeshHandle *handle,
    uint32_t author,
    uint64_t fact_key,
    const float *key_vec_ptr,
    size_t key_vec_len,
    const uint8_t *payload_ptr,
    size_t payload_len,
    uint64_t *out_epoch
);
int32_t sense_mesh_retract(
    SenseMeshHandle *handle,
    uint32_t author,
    uint64_t fact_key,
    uint64_t *out_tombstone_epoch
);
int32_t sense_mesh_report_verification(
    SenseMeshHandle *handle,
    uint32_t agent,
    uint64_t fact_key,
    uint64_t epoch,
    uint32_t is_valid
);

/* Gossip, Query & GC */
int32_t sense_mesh_tick_gossip(
    SenseMeshHandle *handle,
    uint64_t *out_envelopes_sent
);
int32_t sense_mesh_query_agent(
    SenseMeshHandle *handle,
    uint32_t agent,
    const float *query_vec_ptr,
    size_t query_vec_len,
    uint32_t top_k,
    SenseMeshQueryHitC **out_hits_ptr,
    size_t *out_hits_len
);
/*
 * Fetch fact payload bytes for reader_agent under fail-closed ScopePolicy ACL.
 * Returns SENSE_MESH_ERR_OP if access is denied or (fact_key, epoch) does not exist.
 * Free returned buffer with sense_mesh_free_bytes().
 */
int32_t sense_mesh_get_payload(
    const SenseMeshHandle *handle,
    uint32_t reader_agent,
    uint64_t fact_key,
    uint64_t epoch,
    uint8_t **out_buf_ptr,
    size_t *out_buf_len
);
int32_t sense_mesh_gc(
    SenseMeshHandle *handle,
    uint64_t keep_history_epochs,
    uint64_t *out_payloads_removed
);

/* Binary SMSH v1 Snapshot & Telemetry */
int32_t sense_mesh_save_snapshot(
    const SenseMeshHandle *handle,
    uint8_t **out_buf_ptr,
    size_t *out_buf_len
);
SenseMeshHandle *sense_mesh_load_snapshot(
    const uint8_t *buf_ptr,
    size_t buf_len
);
int32_t sense_mesh_stats(
    const SenseMeshHandle *handle,
    SenseMeshStatsC *out_stats
);

/* Memory Freeing Helpers */
void sense_mesh_free_bytes(uint8_t *ptr, size_t len);
void sense_mesh_free_hits(SenseMeshQueryHitC *ptr, size_t len);

#ifdef __cplusplus
}
#endif

#endif /* SENSE_MESH_H */
