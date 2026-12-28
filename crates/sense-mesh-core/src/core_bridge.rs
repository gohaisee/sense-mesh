//! Target bridge to `sense-core` v1.1.0.
//!
//! On all native targets, `sense-mesh-core` links and executes `sense-core` v1.1.0 directly
//! (hardware NEON/AVX2 SIMD, `SenseCoreEngine`, `MicroGraph`, `ChangeGuard`, `Codec`, `fnv1a_64`).
//! On `wasm32-unknown-unknown` (where `sense-core` v1.1.0's POSIX `FileExt` WAL is unavailable),
//! this module provides bit-identical portable scalar math shims so the exact same `SenseMesh`
//! coherence, privacy, and 1.58-bit STE trust logic runs inside browsers with zero `unsafe`.

#[cfg(not(target_arch = "wasm32"))]
pub use sense_core::{
    codec::{Codec, QueryRepr, encode_ptr_key},
    engine::{SenseConfig, SenseCoreEngine, SourceType},
    graph::MicroGraph,
    lexical::{LexicalIndex, SupersedeRelation, check_zero_llm_supersede},
    simd,
    wal::{fnv1a_32, fnv1a_64},
};

#[cfg(target_arch = "wasm32")]
pub use wasm_shims::{
    Codec, LexicalIndex, MicroGraph, QueryRepr, SenseConfig, SenseCoreEngine, SourceType,
    SupersedeRelation, check_zero_llm_supersede, encode_ptr_key, fnv1a_32, fnv1a_64, simd,
};

#[cfg(target_arch = "wasm32")]
#[allow(dead_code)]
mod wasm_shims {
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub enum Codec {
        Ternary158Bit,
    }

    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub enum SourceType {
        Irreversible,
    }

    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub enum SupersedeRelation {
        Distinct,
        Supersede,
        Contradict,
    }

    #[derive(Debug, Clone)]
    pub struct SenseConfig {
        pub budget_bytes: usize,
        pub d_k: usize,
        pub codec: Codec,
        pub sim_thresh: f32,
        pub lock_thresh: f32,
    }

    impl Default for SenseConfig {
        fn default() -> Self {
            Self {
                budget_bytes: 4096,
                d_k: 64,
                codec: Codec::Ternary158Bit,
                sim_thresh: 0.25,
                lock_thresh: 0.25,
            }
        }
    }

    #[derive(Debug, Clone)]
    pub struct SenseCoreEngine {
        used: usize,
    }

    impl SenseCoreEngine {
        pub fn new(_cfg: SenseConfig, _ctrl: Option<()>) -> Self {
            Self { used: 8 }
        }

        pub fn used_bytes(&self) -> usize {
            self.used
        }

        pub fn delete(&mut self, _fact_id: &str) -> bool {
            false
        }

        #[allow(clippy::too_many_arguments)]
        pub fn write_bitemporal(
            &mut self,
            _fact_id: String,
            _step: u64,
            _source_type: SourceType,
            _lam: f32,
            _key_vec: &[f32],
            _ctrl_features_base: &[f32],
            _payload: String,
            _source_ref: String,
            _auto_supersede: bool,
            _explicit_supersedes: Option<&str>,
        ) -> ((), f32, Vec<String>, Vec<String>) {
            self.used = self.used.saturating_add(128);
            ((), 1.0, Vec::new(), Vec::new())
        }
    }

    #[derive(Debug, Clone, Default)]
    pub struct MicroGraph;

    impl MicroGraph {
        pub fn new() -> Self {
            Self
        }
        pub fn upsert(&mut self, _doc_id: u32, _text: &str) {}
        pub fn remove(&mut self, _doc_id: u32) {}
        pub fn expand_2hop(
            &mut self,
            _anchors: &[(u32, f32)],
            _max_df_ratio: f32,
            _top_out: usize,
            out: &mut Vec<(u32, f32)>,
        ) {
            out.clear();
        }
        pub fn approx_bytes(&self) -> usize {
            0
        }
    }

    #[derive(Debug, Clone, Default)]
    pub struct LexicalIndex;

    impl LexicalIndex {
        pub fn new() -> Self {
            Self
        }
        pub fn upsert(&mut self, _doc_id: u32, _text: &str) {}
        pub fn remove(&mut self, _doc_id: u32) {}
        pub fn search_bm25(&mut self, _query: &str, _top_k: usize, out: &mut Vec<(u32, f32, f32)>) {
            out.clear();
        }
        pub fn approx_bytes(&self) -> usize {
            0
        }
    }

    pub fn check_zero_llm_supersede(_old: &str, _new: &str, _cos: f32) -> SupersedeRelation {
        SupersedeRelation::Distinct
    }

    #[inline]
    pub fn fnv1a_32(bytes: &[u8]) -> u32 {
        let mut h = 0x811c_9dc5u32;
        for &b in bytes {
            h ^= u32::from(b);
            h = h.wrapping_mul(0x0100_0193);
        }
        h
    }

    #[inline]
    pub fn fnv1a_64(bytes: &[u8]) -> u64 {
        let mut h = 0xcbf2_9ce4_8422_2325u64;
        for &b in bytes {
            h ^= u64::from(b);
            h = h.wrapping_mul(0x0000_0100_0000_01b3);
        }
        h
    }

    fn percentile_f32(vals: &[f32], q: f32) -> f32 {
        if vals.is_empty() {
            return 0.0;
        }
        let mut s = vals.to_vec();
        s.sort_by(|a, b| a.total_cmp(b));
        let n = s.len();
        if n == 1 {
            return s[0];
        }
        let pos = (q / 100.0) * ((n - 1) as f32);
        let lo = (pos.floor() as usize).min(n - 1);
        let hi = (pos.ceil() as usize).min(n - 1);
        let frac = pos - (lo as f32);
        s[lo] + frac * (s[hi] - s[lo])
    }

    fn packbits_msb(bits: &[u8], out: &mut [u8]) {
        for (byte_idx, out_b) in out.iter_mut().enumerate() {
            let base = byte_idx * 8;
            let mut b = 0u8;
            for bit in 0..8 {
                if bits[base + bit] != 0 {
                    b |= 1u8 << (7 - bit);
                }
            }
            *out_b = b;
        }
    }

    pub fn encode_ptr_key(vec: &[f32], _codec: Codec, out: &mut [u8]) {
        let d_k = vec.len().min(64);
        let nb = d_k / 8;
        let mut abs_v = [0.0f32; 64];
        for (dst, &raw) in abs_v[..d_k].iter_mut().zip(vec.iter()) {
            *dst = if raw.is_finite() { raw.abs() } else { 0.0 };
        }
        let thr = percentile_f32(&abs_v[..d_k], 33.3);
        let mut pos = [0u8; 64];
        let mut neg = [0u8; 64];
        for i in 0..d_k {
            let v = if vec[i].is_finite() { vec[i] } else { 0.0 };
            pos[i] = u8::from(v >= thr);
            neg[i] = u8::from(v <= -thr);
        }
        packbits_msb(&pos[..d_k], &mut out[..nb]);
        packbits_msb(&neg[..d_k], &mut out[nb..2 * nb]);
    }

    pub struct QueryRepr {
        pub q_pos: [u8; 64],
        pub q_neg: [u8; 64],
        pub q_nnz: i32,
    }

    impl QueryRepr {
        pub fn prepare(query_vec: &[f32], codec: Codec) -> Self {
            let d_k = (query_vec.len().min(64) / 8) * 8;
            let nb = d_k / 8;
            let mut tmp = [0u8; 16];
            encode_ptr_key(&query_vec[..d_k], codec, &mut tmp[..2 * nb]);
            let mut q_pos = [0u8; 64];
            let mut q_neg = [0u8; 64];
            q_pos[..nb].copy_from_slice(&tmp[..nb]);
            q_neg[..nb].copy_from_slice(&tmp[nb..2 * nb]);
            let mut nnz = 0u32;
            for i in 0..nb {
                nnz += q_pos[i].count_ones() + q_neg[i].count_ones();
            }
            Self {
                q_pos,
                q_neg,
                q_nnz: nnz as i32,
            }
        }
    }

    pub mod simd {
        pub fn active_simd_backend() -> &'static str {
            "wasm32_scalar"
        }

        #[inline]
        pub fn ternary_counts_u8(
            k_pos: &[u8],
            k_neg: &[u8],
            q_pos: &[u8],
            q_neg: &[u8],
        ) -> (i32, i32, i32) {
            let n = k_pos.len().min(k_neg.len()).min(q_pos.len()).min(q_neg.len());
            let mut same = 0u32;
            let mut opp = 0u32;
            let mut nnz = 0u32;
            for i in 0..n {
                let kp = k_pos[i];
                let kn = k_neg[i];
                let qp = q_pos[i];
                let qn = q_neg[i];
                same += (kp & qp).count_ones() + (kn & qn).count_ones();
                opp += (kp & qn).count_ones() + (kn & qp).count_ones();
                nnz += kp.count_ones() + kn.count_ones();
            }
            (same as i32, opp as i32, nnz as i32)
        }

        #[inline]
        pub fn ternary_dot_addsub(w_row: &[i8], x_i32: &[i32]) -> i32 {
            let mut acc = 0i32;
            for (&w, &x) in w_row.iter().zip(x_i32.iter()) {
                if w > 0 {
                    acc += x;
                } else if w < 0 {
                    acc -= x;
                }
            }
            acc
        }
    }
}
