//! Thin panic-safe C-ABI bindings for `sense-mesh` (`staticlib` + `cdylib`).
//!
//! Crate root enforces `#![deny(unsafe_code)]`. All raw pointer validation, length bounds,
//! and `catch_unwind` FFI guards are isolated inside `mod ffi`.

#![deny(unsafe_code)]

use sense_mesh_core::{CoherenceMode, GroupId, Scope, SenseMesh};

pub const SENSE_MESH_OK: i32 = 0;
pub const SENSE_MESH_ERR_NULL: i32 = -1;
pub const SENSE_MESH_ERR_INVALID: i32 = -2;
pub const SENSE_MESH_ERR_OP: i32 = -3;
pub const SENSE_MESH_ERR_PANIC: i32 = -99;

const MAX_FFI_VEC_LEN: usize = 4_096;
const MAX_FFI_PAYLOAD_LEN: usize = 65_536;
const MAX_FFI_SNAP_LEN: usize = 256 * 1024 * 1024;

/// Opaque handle exposed across C FFI.
pub struct SenseMeshHandle {
    inner: SenseMesh,
}

#[repr(C)]
#[derive(Debug, Clone, Copy, Default)]
pub struct SenseMeshQueryHitC {
    pub fact_key: u64,
    pub epoch: u64,
    pub origin: u32,
    pub score: f32,
    pub scope_kind: u8,
    pub via_2hop: u8,
    pub group_id: u16,
}

#[repr(C)]
#[derive(Debug, Clone, Copy, Default)]
pub struct SenseMeshStatsC {
    pub agent_count: u32,
    pub envelope_bytes: u32,
    pub tick: u64,
    pub directory_lines: u64,
    pub shared_payloads: u64,
    pub graph_docs: u64,
    pub total_live_slots: u64,
    pub total_envelopes_sent: u64,
    pub total_mesi_invalidations: u64,
    pub total_trust_evictions: u64,
    pub total_slander_drops: u64,
    pub total_slander_backfires: u64,
    pub total_gc_runs: u64,
    pub approx_ram_bytes: u64,
}

fn decode_scope(scope_kind: u8, group_id: u16) -> Option<Scope> {
    match scope_kind {
        0 => Some(Scope::Private),
        1 => GroupId::new(group_id).map(Scope::Group),
        2 => Some(Scope::Public),
        _ => None,
    }
}

fn decode_coherence(mode: u32) -> CoherenceMode {
    if mode == 1 {
        CoherenceMode::GossipRetraction
    } else {
        CoherenceMode::DirectoryPush
    }
}

#[allow(unsafe_code, clippy::too_many_arguments, clippy::missing_safety_doc)]
mod ffi {
    use core::ptr;
    use core::slice;
    use std::panic::{AssertUnwindSafe, catch_unwind};

    use sense_mesh_core::{AgentId, FactKey, GroupId, MeshConfig, Scope, SenseMesh};

    use super::{
        MAX_FFI_PAYLOAD_LEN, MAX_FFI_SNAP_LEN, MAX_FFI_VEC_LEN, SENSE_MESH_ERR_INVALID,
        SENSE_MESH_ERR_NULL, SENSE_MESH_ERR_OP, SENSE_MESH_ERR_PANIC, SENSE_MESH_OK,
        SenseMeshHandle, SenseMeshQueryHitC, SenseMeshStatsC, decode_coherence, decode_scope,
    };

    fn guard_code<F: FnOnce() -> i32>(f: F) -> i32 {
        catch_unwind(AssertUnwindSafe(f)).unwrap_or(SENSE_MESH_ERR_PANIC)
    }

    #[unsafe(no_mangle)]
    pub extern "C" fn sense_mesh_create(
        coherence_mode: u32,
        enable_trust: u32,
        agent_l1_capacity: u32,
        seed: u64,
    ) -> *mut SenseMeshHandle {
        catch_unwind(AssertUnwindSafe(|| {
            let cfg = MeshConfig {
                coherence_mode: decode_coherence(coherence_mode),
                enable_trust: enable_trust != 0,
                agent_l1_capacity: (agent_l1_capacity as usize).clamp(4, 4096),
                seed,
                ..MeshConfig::default()
            };
            Box::into_raw(Box::new(SenseMeshHandle {
                inner: SenseMesh::new(cfg),
            }))
        }))
        .unwrap_or(ptr::null_mut())
    }

    #[unsafe(no_mangle)]
    pub unsafe extern "C" fn sense_mesh_destroy(handle: *mut SenseMeshHandle) {
        if handle.is_null() {
            return;
        }
        let _ = catch_unwind(AssertUnwindSafe(|| {
            // SAFETY: caller passes an owned pointer created by `sense_mesh_create` / `load_snapshot`.
            unsafe {
                drop(Box::from_raw(handle));
            }
        }));
    }

    #[unsafe(no_mangle)]
    pub unsafe extern "C" fn sense_mesh_add_agent(
        handle: *mut SenseMeshHandle,
        primary_group: u16,
        out_agent_id: *mut u32,
    ) -> i32 {
        guard_code(|| {
            if handle.is_null() || out_agent_id.is_null() {
                return SENSE_MESH_ERR_NULL;
            }
            let Some(group) = GroupId::new(primary_group) else {
                return SENSE_MESH_ERR_INVALID;
            };
            // SAFETY: non-null handle and output pointer checked above.
            let mesh = unsafe { &mut (*handle).inner };
            match mesh.add_agent(group) {
                Ok(id) => {
                    // SAFETY: non-null out_agent_id checked above.
                    unsafe {
                        *out_agent_id = id.0;
                    }
                    SENSE_MESH_OK
                }
                Err(_) => SENSE_MESH_ERR_OP,
            }
        })
    }

    #[unsafe(no_mangle)]
    pub unsafe extern "C" fn sense_mesh_build_topology(
        handle: *mut SenseMeshHandle,
        intra_degree: u32,
        cross_degree: u32,
    ) -> i32 {
        guard_code(|| {
            if handle.is_null() {
                return SENSE_MESH_ERR_NULL;
            }
            // SAFETY: non-null handle checked above.
            let mesh = unsafe { &mut (*handle).inner };
            mesh.build_small_world_topology(
                (intra_degree as usize).min(64),
                (cross_degree as usize).min(64),
            );
            SENSE_MESH_OK
        })
    }

    #[unsafe(no_mangle)]
    pub unsafe extern "C" fn sense_mesh_connect_peers(
        handle: *mut SenseMeshHandle,
        agent_a: u32,
        agent_b: u32,
    ) -> i32 {
        guard_code(|| {
            if handle.is_null() {
                return SENSE_MESH_ERR_NULL;
            }
            // SAFETY: non-null handle checked above.
            let mesh = unsafe { &mut (*handle).inner };
            match mesh.connect_peers(AgentId(agent_a), AgentId(agent_b)) {
                Ok(()) => SENSE_MESH_OK,
                Err(_) => SENSE_MESH_ERR_OP,
            }
        })
    }

    #[unsafe(no_mangle)]
    pub unsafe extern "C" fn sense_mesh_write(
        handle: *mut SenseMeshHandle,
        author: u32,
        fact_key: u64,
        scope_kind: u8,
        group_id: u16,
        key_vec_ptr: *const f32,
        key_vec_len: usize,
        payload_ptr: *const u8,
        payload_len: usize,
        out_epoch: *mut u64,
    ) -> i32 {
        guard_code(|| {
            if handle.is_null() || key_vec_ptr.is_null() {
                return SENSE_MESH_ERR_NULL;
            }
            if key_vec_len == 0
                || key_vec_len > MAX_FFI_VEC_LEN
                || payload_len > MAX_FFI_PAYLOAD_LEN
            {
                return SENSE_MESH_ERR_INVALID;
            }
            if payload_len > 0 && payload_ptr.is_null() {
                return SENSE_MESH_ERR_NULL;
            }
            let Some(scope) = decode_scope(scope_kind, group_id) else {
                return SENSE_MESH_ERR_INVALID;
            };
            // SAFETY: pointers and lengths validated above.
            let key_vec = unsafe { slice::from_raw_parts(key_vec_ptr, key_vec_len) };
            let payload = if payload_len == 0 {
                ""
            } else {
                // SAFETY: non-null payload_ptr with validated payload_len.
                let raw = unsafe { slice::from_raw_parts(payload_ptr, payload_len) };
                match core::str::from_utf8(raw) {
                    Ok(s) => s,
                    Err(_) => return SENSE_MESH_ERR_INVALID,
                }
            };
            // SAFETY: non-null handle checked above.
            let mesh = unsafe { &mut (*handle).inner };
            match mesh.write(AgentId(author), FactKey(fact_key), scope, key_vec, payload) {
                Ok(res) => {
                    if !out_epoch.is_null() {
                        // SAFETY: non-null out_epoch checked.
                        unsafe {
                            *out_epoch = res.epoch;
                        }
                    }
                    SENSE_MESH_OK
                }
                Err(_) => SENSE_MESH_ERR_OP,
            }
        })
    }

    #[unsafe(no_mangle)]
    pub unsafe extern "C" fn sense_mesh_supersede(
        handle: *mut SenseMeshHandle,
        author: u32,
        fact_key: u64,
        key_vec_ptr: *const f32,
        key_vec_len: usize,
        payload_ptr: *const u8,
        payload_len: usize,
        out_epoch: *mut u64,
    ) -> i32 {
        guard_code(|| {
            if handle.is_null() || key_vec_ptr.is_null() {
                return SENSE_MESH_ERR_NULL;
            }
            if key_vec_len == 0
                || key_vec_len > MAX_FFI_VEC_LEN
                || payload_len > MAX_FFI_PAYLOAD_LEN
            {
                return SENSE_MESH_ERR_INVALID;
            }
            if payload_len > 0 && payload_ptr.is_null() {
                return SENSE_MESH_ERR_NULL;
            }
            // SAFETY: pointers and lengths validated above.
            let key_vec = unsafe { slice::from_raw_parts(key_vec_ptr, key_vec_len) };
            let payload = if payload_len == 0 {
                ""
            } else {
                // SAFETY: non-null payload_ptr with validated payload_len.
                let raw = unsafe { slice::from_raw_parts(payload_ptr, payload_len) };
                match core::str::from_utf8(raw) {
                    Ok(s) => s,
                    Err(_) => return SENSE_MESH_ERR_INVALID,
                }
            };
            // SAFETY: non-null handle checked above.
            let mesh = unsafe { &mut (*handle).inner };
            match mesh.supersede(AgentId(author), FactKey(fact_key), key_vec, payload) {
                Ok(res) => {
                    if !out_epoch.is_null() {
                        // SAFETY: non-null out_epoch checked.
                        unsafe {
                            *out_epoch = res.epoch;
                        }
                    }
                    SENSE_MESH_OK
                }
                Err(_) => SENSE_MESH_ERR_OP,
            }
        })
    }

    #[unsafe(no_mangle)]
    pub unsafe extern "C" fn sense_mesh_retract(
        handle: *mut SenseMeshHandle,
        author: u32,
        fact_key: u64,
        out_tombstone_epoch: *mut u64,
    ) -> i32 {
        guard_code(|| {
            if handle.is_null() {
                return SENSE_MESH_ERR_NULL;
            }
            // SAFETY: non-null handle checked above.
            let mesh = unsafe { &mut (*handle).inner };
            match mesh.retract(AgentId(author), FactKey(fact_key)) {
                Ok(res) => {
                    if !out_tombstone_epoch.is_null() {
                        // SAFETY: non-null out_tombstone_epoch checked.
                        unsafe {
                            *out_tombstone_epoch = res.tombstone_epoch;
                        }
                    }
                    SENSE_MESH_OK
                }
                Err(_) => SENSE_MESH_ERR_OP,
            }
        })
    }

    #[unsafe(no_mangle)]
    pub unsafe extern "C" fn sense_mesh_report_verification(
        handle: *mut SenseMeshHandle,
        agent: u32,
        fact_key: u64,
        epoch: u64,
        is_valid: u32,
    ) -> i32 {
        guard_code(|| {
            if handle.is_null() {
                return SENSE_MESH_ERR_NULL;
            }
            // SAFETY: non-null handle checked above.
            let mesh = unsafe { &mut (*handle).inner };
            match mesh.report_verification(AgentId(agent), FactKey(fact_key), epoch, is_valid != 0)
            {
                Ok(_) => SENSE_MESH_OK,
                Err(_) => SENSE_MESH_ERR_OP,
            }
        })
    }

    #[unsafe(no_mangle)]
    pub unsafe extern "C" fn sense_mesh_tick_gossip(
        handle: *mut SenseMeshHandle,
        out_envelopes_sent: *mut u64,
    ) -> i32 {
        guard_code(|| {
            if handle.is_null() {
                return SENSE_MESH_ERR_NULL;
            }
            // SAFETY: non-null handle checked above.
            let mesh = unsafe { &mut (*handle).inner };
            let report = mesh.tick_gossip();
            if !out_envelopes_sent.is_null() {
                // SAFETY: non-null out_envelopes_sent checked.
                unsafe {
                    *out_envelopes_sent = report.envelopes_sent;
                }
            }
            SENSE_MESH_OK
        })
    }

    #[unsafe(no_mangle)]
    pub unsafe extern "C" fn sense_mesh_query_agent(
        handle: *mut SenseMeshHandle,
        agent: u32,
        query_vec_ptr: *const f32,
        query_vec_len: usize,
        top_k: u32,
        out_hits_ptr: *mut *mut SenseMeshQueryHitC,
        out_hits_len: *mut usize,
    ) -> i32 {
        guard_code(|| {
            if handle.is_null()
                || query_vec_ptr.is_null()
                || out_hits_ptr.is_null()
                || out_hits_len.is_null()
            {
                return SENSE_MESH_ERR_NULL;
            }
            if query_vec_len == 0 || query_vec_len > MAX_FFI_VEC_LEN {
                return SENSE_MESH_ERR_INVALID;
            }
            // SAFETY: validated non-null query vector pointer and bounded length.
            let qvec = unsafe { slice::from_raw_parts(query_vec_ptr, query_vec_len) };
            // SAFETY: non-null handle checked above.
            let mesh = unsafe { &mut (*handle).inner };
            let hits = match mesh.query_agent(AgentId(agent), qvec, (top_k as usize).min(256)) {
                Ok(h) => h,
                Err(_) => return SENSE_MESH_ERR_OP,
            };

            let mut out: Vec<SenseMeshQueryHitC> = Vec::with_capacity(hits.len());
            for h in hits {
                let (scope_kind, group_id) = match h.scope {
                    Scope::Private => (0u8, GroupId::WIRE_PRIVATE),
                    Scope::Group(g) => (1u8, g.0),
                    Scope::Public => (2u8, GroupId::WIRE_PUBLIC),
                };
                out.push(SenseMeshQueryHitC {
                    fact_key: h.fact_key.0,
                    epoch: h.epoch,
                    origin: h.origin.0,
                    score: h.score,
                    scope_kind,
                    via_2hop: u8::from(h.via_2hop),
                    group_id,
                });
            }
            let mut boxed = out.into_boxed_slice();
            let len = boxed.len();
            let ptr_out = if len == 0 {
                ptr::null_mut()
            } else {
                let p = boxed.as_mut_ptr();
                core::mem::forget(boxed);
                p
            };
            // SAFETY: non-null output pointers validated above.
            unsafe {
                *out_hits_ptr = ptr_out;
                *out_hits_len = len;
            }
            SENSE_MESH_OK
        })
    }

    #[unsafe(no_mangle)]
    pub unsafe extern "C" fn sense_mesh_get_payload(
        handle: *const SenseMeshHandle,
        reader_agent: u32,
        fact_key: u64,
        epoch: u64,
        out_buf_ptr: *mut *mut u8,
        out_buf_len: *mut usize,
    ) -> i32 {
        guard_code(|| {
            if handle.is_null() || out_buf_ptr.is_null() || out_buf_len.is_null() {
                return SENSE_MESH_ERR_NULL;
            }
            // SAFETY: non-null handle checked above.
            let mesh = unsafe { &(*handle).inner };
            let payload = match mesh.get_payload(AgentId(reader_agent), FactKey(fact_key), epoch) {
                Ok(Some(p)) => p,
                Ok(None) | Err(_) => return SENSE_MESH_ERR_OP,
            };
            let mut boxed = payload.as_bytes().to_vec().into_boxed_slice();
            let len = boxed.len();
            let ptr_out = if len == 0 {
                ptr::null_mut()
            } else {
                let p = boxed.as_mut_ptr();
                core::mem::forget(boxed);
                p
            };
            // SAFETY: non-null output pointers validated above.
            unsafe {
                *out_buf_ptr = ptr_out;
                *out_buf_len = len;
            }
            SENSE_MESH_OK
        })
    }

    #[unsafe(no_mangle)]
    pub unsafe extern "C" fn sense_mesh_gc(
        handle: *mut SenseMeshHandle,
        keep_history_epochs: u64,
        out_payloads_removed: *mut u64,
    ) -> i32 {
        guard_code(|| {
            if handle.is_null() {
                return SENSE_MESH_ERR_NULL;
            }
            // SAFETY: non-null handle checked above.
            let mesh = unsafe { &mut (*handle).inner };
            let rep = mesh.gc_stale_epochs(keep_history_epochs);
            if !out_payloads_removed.is_null() {
                // SAFETY: non-null output pointer checked.
                unsafe {
                    *out_payloads_removed = rep.payloads_removed as u64;
                }
            }
            SENSE_MESH_OK
        })
    }

    #[unsafe(no_mangle)]
    pub unsafe extern "C" fn sense_mesh_save_snapshot(
        handle: *const SenseMeshHandle,
        out_buf_ptr: *mut *mut u8,
        out_buf_len: *mut usize,
    ) -> i32 {
        guard_code(|| {
            if handle.is_null() || out_buf_ptr.is_null() || out_buf_len.is_null() {
                return SENSE_MESH_ERR_NULL;
            }
            // SAFETY: non-null handle checked above.
            let mesh = unsafe { &(*handle).inner };
            let mut boxed = mesh.save_snapshot_bytes().into_boxed_slice();
            let len = boxed.len();
            let p = boxed.as_mut_ptr();
            core::mem::forget(boxed);
            // SAFETY: non-null output pointers validated above.
            unsafe {
                *out_buf_ptr = p;
                *out_buf_len = len;
            }
            SENSE_MESH_OK
        })
    }

    #[unsafe(no_mangle)]
    pub unsafe extern "C" fn sense_mesh_load_snapshot(
        buf_ptr: *const u8,
        buf_len: usize,
    ) -> *mut SenseMeshHandle {
        catch_unwind(AssertUnwindSafe(|| {
            if buf_ptr.is_null() || buf_len == 0 || buf_len > MAX_FFI_SNAP_LEN {
                return ptr::null_mut();
            }
            // SAFETY: non-null buf_ptr and bounded buf_len validated above.
            let bytes = unsafe { slice::from_raw_parts(buf_ptr, buf_len) };
            match SenseMesh::load_snapshot_bytes(bytes) {
                Ok(mesh) => Box::into_raw(Box::new(SenseMeshHandle { inner: mesh })),
                Err(_) => ptr::null_mut(),
            }
        }))
        .unwrap_or(ptr::null_mut())
    }

    #[unsafe(no_mangle)]
    pub unsafe extern "C" fn sense_mesh_stats(
        handle: *const SenseMeshHandle,
        out_stats: *mut SenseMeshStatsC,
    ) -> i32 {
        guard_code(|| {
            if handle.is_null() || out_stats.is_null() {
                return SENSE_MESH_ERR_NULL;
            }
            // SAFETY: non-null pointers checked above.
            let mesh = unsafe { &(*handle).inner };
            let st = mesh.stats();
            let c_stats = SenseMeshStatsC {
                agent_count: st.agent_count as u32,
                envelope_bytes: st.envelope_bytes as u32,
                tick: st.tick,
                directory_lines: st.directory_lines as u64,
                shared_payloads: st.shared_payloads as u64,
                graph_docs: st.graph_docs as u64,
                total_live_slots: st.total_live_slots as u64,
                total_envelopes_sent: st.total_envelopes_sent,
                total_mesi_invalidations: st.total_mesi_invalidations,
                total_trust_evictions: st.total_trust_evictions,
                total_slander_drops: st.total_slander_drops,
                total_slander_backfires: st.total_slander_backfires,
                total_gc_runs: st.total_gc_runs,
                approx_ram_bytes: st.approx_ram_bytes as u64,
            };
            // SAFETY: non-null out_stats validated above.
            unsafe {
                *out_stats = c_stats;
            }
            SENSE_MESH_OK
        })
    }

    #[unsafe(no_mangle)]
    pub unsafe extern "C" fn sense_mesh_free_bytes(ptr_buf: *mut u8, len: usize) {
        if ptr_buf.is_null() || len == 0 {
            return;
        }
        let _ = catch_unwind(AssertUnwindSafe(|| {
            // SAFETY: pointer and length came from `sense_mesh_save_snapshot`.
            unsafe {
                let s = ptr::slice_from_raw_parts_mut(ptr_buf, len);
                drop(Box::from_raw(s));
            }
        }));
    }

    #[unsafe(no_mangle)]
    pub unsafe extern "C" fn sense_mesh_free_hits(ptr_hits: *mut SenseMeshQueryHitC, len: usize) {
        if ptr_hits.is_null() || len == 0 {
            return;
        }
        let _ = catch_unwind(AssertUnwindSafe(|| {
            // SAFETY: pointer and length came from `sense_mesh_query_agent`.
            unsafe {
                let s = ptr::slice_from_raw_parts_mut(ptr_hits, len);
                drop(Box::from_raw(s));
            }
        }));
    }
}

pub use ffi::{
    sense_mesh_add_agent, sense_mesh_build_topology, sense_mesh_connect_peers, sense_mesh_create,
    sense_mesh_destroy, sense_mesh_free_bytes, sense_mesh_free_hits, sense_mesh_gc,
    sense_mesh_get_payload, sense_mesh_load_snapshot, sense_mesh_query_agent,
    sense_mesh_report_verification, sense_mesh_retract, sense_mesh_save_snapshot, sense_mesh_stats,
    sense_mesh_supersede, sense_mesh_tick_gossip, sense_mesh_write,
};

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic, unsafe_code)]
mod tests {
    use core::ptr;
    use super::*;

    #[test]
    fn capi_full_lifecycle_snapshot_and_hostile_null_safety() {
        unsafe {
            // Hostile NULL checks must return clean error codes and never crash
            assert_eq!(sense_mesh_add_agent(ptr::null_mut(), 0, ptr::null_mut()), SENSE_MESH_ERR_NULL);
            assert_eq!(sense_mesh_build_topology(ptr::null_mut(), 4, 2), SENSE_MESH_ERR_NULL);
            assert_eq!(sense_mesh_tick_gossip(ptr::null_mut(), ptr::null_mut()), SENSE_MESH_ERR_NULL);
            assert_eq!(sense_mesh_gc(ptr::null_mut(), 0, ptr::null_mut()), SENSE_MESH_ERR_NULL);
            assert_eq!(sense_mesh_stats(ptr::null(), ptr::null_mut()), SENSE_MESH_ERR_NULL);
            assert!(sense_mesh_load_snapshot(ptr::null(), 0).is_null());
            sense_mesh_destroy(ptr::null_mut());
            sense_mesh_free_bytes(ptr::null_mut(), 0);
            sense_mesh_free_hits(ptr::null_mut(), 0);

            let h = sense_mesh_create(0, 1, 32, 2026);
            assert!(!h.is_null());

            let mut a0 = 0u32;
            let mut a1 = 0u32;
            assert_eq!(sense_mesh_add_agent(h, 0, &mut a0), SENSE_MESH_OK);
            assert_eq!(sense_mesh_add_agent(h, 0, &mut a1), SENSE_MESH_OK);
            assert_eq!(sense_mesh_add_agent(h, 0xFFFF, &mut a1), SENSE_MESH_ERR_INVALID);
            assert_eq!(sense_mesh_build_topology(h, 2, 1), SENSE_MESH_OK);

            let mut vec = [0.0f32; 64];
            for (i, x) in vec.iter_mut().enumerate() {
                *x = ((i as f32) * 0.23).sin();
            }
            let payload = b"contract v1 via C-ABI";
            let mut ep = 0u64;
            assert_eq!(
                sense_mesh_write(
                    h,
                    a0,
                    42,
                    2, // Public
                    0,
                    vec.as_ptr(),
                    vec.len(),
                    payload.as_ptr(),
                    payload.len(),
                    &mut ep,
                ),
                SENSE_MESH_OK
            );
            assert_eq!(ep, 1);

            let mut sent = 0u64;
            assert_eq!(sense_mesh_tick_gossip(h, &mut sent), SENSE_MESH_OK);
            assert!(sent > 0);

            // Query agent 1
            let mut hits_ptr: *mut SenseMeshQueryHitC = ptr::null_mut();
            let mut hits_len = 0usize;
            assert_eq!(
                sense_mesh_query_agent(h, a1, vec.as_ptr(), vec.len(), 3, &mut hits_ptr, &mut hits_len),
                SENSE_MESH_OK
            );
            assert_eq!(hits_len, 1);
            let first_hit = *hits_ptr;
            assert_eq!(first_hit.fact_key, 42);
            assert_eq!(first_hit.epoch, 1);
            sense_mesh_free_hits(hits_ptr, hits_len);

            // Supersede -> GC -> Snapshot roundtrip
            let payload_v2 = b"contract v2 via C-ABI";
            assert_eq!(
                sense_mesh_supersede(
                    h,
                    a0,
                    42,
                    vec.as_ptr(),
                    vec.len(),
                    payload_v2.as_ptr(),
                    payload_v2.len(),
                    &mut ep,
                ),
                SENSE_MESH_OK
            );
            assert_eq!(ep, 2);

            let mut removed = 0u64;
            assert_eq!(sense_mesh_gc(h, 0, &mut removed), SENSE_MESH_OK);
            assert!(removed >= 1);

            let mut snap_ptr: *mut u8 = ptr::null_mut();
            let mut snap_len = 0usize;
            assert_eq!(sense_mesh_save_snapshot(h, &mut snap_ptr, &mut snap_len), SENSE_MESH_OK);
            assert!(snap_len > 64);

            let h2 = sense_mesh_load_snapshot(snap_ptr, snap_len);
            assert!(!h2.is_null());

            // Corrupted snapshot byte -> NULL (0 crash)
            *snap_ptr.add(snap_len - 1) ^= 0xFF;
            assert!(sense_mesh_load_snapshot(snap_ptr, snap_len).is_null());
            sense_mesh_free_bytes(snap_ptr, snap_len);

            let mut st = SenseMeshStatsC::default();
            assert_eq!(sense_mesh_stats(h2, &mut st), SENSE_MESH_OK);
            assert_eq!(st.agent_count, 2);
            assert_eq!(st.envelope_bytes, 40);

            let mut tomb = 0u64;
            assert_eq!(sense_mesh_retract(h2, a0, 42, &mut tomb), SENSE_MESH_OK);
            assert_eq!(tomb, 3);
            assert_eq!(sense_mesh_report_verification(h2, a1, 42, 2, 1), SENSE_MESH_OK);

            sense_mesh_destroy(h);
            sense_mesh_destroy(h2);
        }
    }

    #[test]
    fn capi_connect_peers_and_scoped_get_payload_acl() {
        unsafe {
            assert_eq!(sense_mesh_connect_peers(ptr::null_mut(), 0, 1), SENSE_MESH_ERR_NULL);
            assert_eq!(
                sense_mesh_get_payload(ptr::null(), 0, 1, 1, ptr::null_mut(), ptr::null_mut()),
                SENSE_MESH_ERR_NULL
            );

            let h = sense_mesh_create(0, 1, 32, 9001);
            assert!(!h.is_null());

            let (mut g0_a, mut g0_b, mut g1_c) = (0u32, 0u32, 0u32);
            assert_eq!(sense_mesh_add_agent(h, 0, &mut g0_a), SENSE_MESH_OK);
            assert_eq!(sense_mesh_add_agent(h, 0, &mut g0_b), SENSE_MESH_OK);
            assert_eq!(sense_mesh_add_agent(h, 1, &mut g1_c), SENSE_MESH_OK);

            // Connect peers manually without build_small_world_topology
            assert_eq!(sense_mesh_connect_peers(h, g0_a, g0_b), SENSE_MESH_OK);
            assert_eq!(sense_mesh_connect_peers(h, g0_a, g1_c), SENSE_MESH_OK);
            assert_eq!(sense_mesh_connect_peers(h, g0_a, 999), SENSE_MESH_ERR_OP);

            let mut vec = [0.0f32; 64];
            for (i, x) in vec.iter_mut().enumerate() {
                *x = ((i as f32) * 0.17).cos();
            }

            let priv_msg = b"agent0 private note";
            let grp_msg = b"group0 secret plan";
            let pub_msg = b"public announcement";
            let (mut ep_priv, mut ep_grp, mut ep_pub) = (0u64, 0u64, 0u64);

            assert_eq!(
                sense_mesh_write(
                    h, g0_a, 100, 0, 0, vec.as_ptr(), vec.len(), priv_msg.as_ptr(), priv_msg.len(),
                    &mut ep_priv
                ),
                SENSE_MESH_OK
            );
            assert_eq!(
                sense_mesh_write(
                    h, g0_a, 200, 1, 0, vec.as_ptr(), vec.len(), grp_msg.as_ptr(), grp_msg.len(),
                    &mut ep_grp
                ),
                SENSE_MESH_OK
            );
            assert_eq!(
                sense_mesh_write(
                    h, g0_a, 300, 2, 0, vec.as_ptr(), vec.len(), pub_msg.as_ptr(), pub_msg.len(),
                    &mut ep_pub
                ),
                SENSE_MESH_OK
            );

            // Gossip across the manually connected links
            let mut sent = 0u64;
            assert_eq!(sense_mesh_tick_gossip(h, &mut sent), SENSE_MESH_OK);
            assert!(sent > 0);

            let read_payload = |reader: u32, fk: u64, ep: u64| -> Result<Vec<u8>, i32> {
                let mut buf: *mut u8 = ptr::null_mut();
                let mut len = 0usize;
                let rc = sense_mesh_get_payload(h, reader, fk, ep, &mut buf, &mut len);
                if rc != SENSE_MESH_OK {
                    return Err(rc);
                }
                let out = if len == 0 {
                    Vec::new()
                } else {
                    core::slice::from_raw_parts(buf, len).to_vec()
                };
                sense_mesh_free_bytes(buf, len);
                Ok(out)
            };

            // 1. Own Private -> allowed for author, denied for everyone else
            assert_eq!(read_payload(g0_a, 100, ep_priv), Ok(priv_msg.to_vec()));
            assert_eq!(read_payload(g0_b, 100, ep_priv), Err(SENSE_MESH_ERR_OP));
            assert_eq!(read_payload(g1_c, 100, ep_priv), Err(SENSE_MESH_ERR_OP));

            // 2. Group(0) -> allowed for Group 0 members, denied for Group 1 outsider
            assert_eq!(read_payload(g0_a, 200, ep_grp), Ok(grp_msg.to_vec()));
            assert_eq!(read_payload(g0_b, 200, ep_grp), Ok(grp_msg.to_vec()));
            assert_eq!(read_payload(g1_c, 200, ep_grp), Err(SENSE_MESH_ERR_OP));

            // 3. Public -> allowed for all agents
            assert_eq!(read_payload(g1_c, 300, ep_pub), Ok(pub_msg.to_vec()));

            // 4. Missing fact/epoch -> SENSE_MESH_ERR_OP
            assert_eq!(read_payload(g0_a, 999, 1), Err(SENSE_MESH_ERR_OP));

            sense_mesh_destroy(h);
        }
    }
}
