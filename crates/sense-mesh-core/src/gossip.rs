//! Fixed 40-byte 1.58-bit `GossipEnvelope` wire format and deterministic PRNG for bounded gossip.
//!
//! Agents exchange compact 40-byte envelopes containing a 64D 1.58-bit ternary `BitPointer`
//! (16 bytes: 8 B positive bitmask + 8 B negative bitmask encoded by `sense-core`), logical
//! `FactKey`, monotonic `epoch`, `origin`, `Scope` ring, MESI state, and hop counter.
//! Full text payloads are stored once and fetched lazily on query.

use core::fmt;
use crate::coherence::MesiState;
use crate::core_bridge::{Codec, QueryRepr, encode_ptr_key, fnv1a_64, simd};
use crate::scope::{AgentId, Scope};

/// Exact wire and in-memory size of a gossip envelope in bytes.
pub const ENVELOPE_BYTES: usize = 40;
/// Semantic vector dimensionality encoded into each 16-byte 1.58-bit ternary `BitPointer`.
pub const KEY_DIM: usize = 64;
/// Byte length of the dual-bitmask 1.58-bit ternary key (`2 * KEY_DIM / 8`).
pub const BIT_KEY_BYTES: usize = 16;

const FLAG_RETRACTION: u8 = 0x10;
const FLAG_SUPERSEDE: u8 = 0x20;
const FLAG_CORROBORATED: u8 = 0x40;
const FLAG_PEER_IMMUNE: u8 = 0x80;

/// Logical 64-bit fact identifier (maps to one cache line in the MESI coherence directory).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Default)]
pub struct FactKey(pub u64);

impl FactKey {
    /// Derive a deterministic 64-bit key from a logical name (for example `billing:grpc:charge`).
    #[inline]
    pub fn from_name(name: &str) -> Self {
        Self(fnv1a_64(name.as_bytes()))
    }
}

impl fmt::Display for FactKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "fact:{:016x}", self.0)
    }
}

/// Errors returned while decoding or validating a 40-byte [`GossipEnvelope`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EnvelopeError {
    InvalidScopeBits,
    PrivateScopeOnWire,
}

impl fmt::Display for EnvelopeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidScopeBits => write!(f, "invalid scope bits in gossip envelope"),
            Self::PrivateScopeOnWire => write!(f, "private-scope envelope rejected on gossip wire"),
        }
    }
}

impl std::error::Error for EnvelopeError {}

/// Exact 40-byte gossip packet (`#[repr(C)]`, zero padding bytes).
///
/// Layout:
/// - `fact_key`  (8 B): logical fact line key
/// - `epoch`     (8 B): monotonic version/invalidation epoch
/// - `bit_key`  (16 B): 64D 1.58-bit ternary dual-bitmask (`pos[8] || neg[8]`)
/// - `origin`    (4 B): authoring `AgentId`
/// - `group_id`  (2 B): group ID or wire sentinel
/// - `meta`      (1 B): scope (bits 0..2), MESI state (bits 2..4), flags (bits 4..7)
/// - `hop_count` (1 B): gossip propagation hop count
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct GossipEnvelope {
    pub fact_key: u64,
    pub epoch: u64,
    pub bit_key: [u8; BIT_KEY_BYTES],
    pub origin: u32,
    pub group_id: u16,
    pub meta: u8,
    pub hop_count: u8,
}

impl GossipEnvelope {
    /// Build a new live fact envelope.
    pub fn new_fact(
        fact_key: FactKey,
        epoch: u64,
        bit_key: [u8; BIT_KEY_BYTES],
        origin: AgentId,
        scope: Scope,
        mesi: MesiState,
        is_supersede: bool,
    ) -> Self {
        let (scope_tag, group_id) = scope.to_wire();
        let mut meta = (scope_tag & 0x03) | (((mesi as u8) & 0x03) << 2);
        if is_supersede {
            meta |= FLAG_SUPERSEDE;
        }
        Self {
            fact_key: fact_key.0,
            epoch,
            bit_key,
            origin: origin.0,
            group_id,
            meta,
            hop_count: 0,
        }
    }

    /// Build a 40-byte authoritative owner MESI retraction envelope.
    pub fn new_retraction(
        fact_key: FactKey,
        epoch: u64,
        origin: AgentId,
        scope: Scope,
    ) -> Self {
        let (scope_tag, group_id) = scope.to_wire();
        let meta = (scope_tag & 0x03)
            | (((MesiState::Invalid as u8) & 0x03) << 2)
            | FLAG_RETRACTION;
        Self {
            fact_key: fact_key.0,
            epoch,
            bit_key: [0u8; BIT_KEY_BYTES],
            origin: origin.0,
            group_id,
            meta,
            hop_count: 0,
        }
    }

    /// Build a 40-byte peer immune retraction complaint against `accused_origin`, carrying the
    /// refuted 16-byte 1.58-bit `BitPointer` signature (zero extra wire bytes).
    ///
    /// Tagged with `FLAG_PEER_IMMUNE` so receivers enforce reporter-trust weighting,
    /// quorum (`K >= 2`), and slander backfire rather than treating it as an owner retraction.
    pub fn new_peer_immune_retraction(
        fact_key: FactKey,
        epoch: u64,
        accused_origin: AgentId,
        scope: Scope,
        bit_key: [u8; BIT_KEY_BYTES],
    ) -> Self {
        let (scope_tag, group_id) = scope.to_wire();
        let meta = (scope_tag & 0x03)
            | (((MesiState::Invalid as u8) & 0x03) << 2)
            | FLAG_RETRACTION
            | FLAG_PEER_IMMUNE;
        Self {
            fact_key: fact_key.0,
            epoch,
            bit_key,
            origin: accused_origin.0,
            group_id,
            meta,
            hop_count: 0,
        }
    }

    #[inline]
    pub const fn fact_key(&self) -> FactKey {
        FactKey(self.fact_key)
    }

    #[inline]
    pub const fn origin(&self) -> AgentId {
        AgentId(self.origin)
    }

    /// Decode the embedded privacy ring. Returns `None` if corrupted (fail-closed).
    #[inline]
    pub const fn scope(&self) -> Option<Scope> {
        Scope::from_wire(self.meta & 0x03, self.group_id)
    }

    #[inline]
    pub const fn mesi_state(&self) -> MesiState {
        MesiState::from_bits((self.meta >> 2) & 0x03)
    }

    #[inline]
    pub fn set_mesi_state(&mut self, state: MesiState) {
        self.meta = (self.meta & !0x0C) | (((state as u8) & 0x03) << 2);
    }

    #[inline]
    pub const fn is_retraction(&self) -> bool {
        (self.meta & FLAG_RETRACTION) != 0
    }

    #[inline]
    pub const fn is_peer_immune_retraction(&self) -> bool {
        (self.meta & (FLAG_RETRACTION | FLAG_PEER_IMMUNE)) == (FLAG_RETRACTION | FLAG_PEER_IMMUNE)
    }

    #[inline]
    pub const fn is_owner_retraction(&self) -> bool {
        self.is_retraction() && !self.is_peer_immune_retraction()
    }

    #[inline]
    pub const fn is_supersede(&self) -> bool {
        (self.meta & FLAG_SUPERSEDE) != 0
    }

    #[inline]
    pub const fn is_corroborated(&self) -> bool {
        (self.meta & FLAG_CORROBORATED) != 0
    }

    #[inline]
    pub fn mark_corroborated(&mut self) {
        self.meta |= FLAG_CORROBORATED;
    }

    /// Return a forwarded copy with `hop_count` incremented (saturating at `255`) and `Shared` state.
    #[inline]
    pub fn forwarded(mut self) -> Self {
        self.hop_count = self.hop_count.saturating_add(1);
        if !self.is_retraction() {
            self.set_mesi_state(MesiState::Shared);
        }
        self
    }

    /// Serialize into an exact 40-byte little-endian wire buffer.
    pub fn to_bytes(&self) -> [u8; ENVELOPE_BYTES] {
        let mut out = [0u8; ENVELOPE_BYTES];
        out[0..8].copy_from_slice(&self.fact_key.to_le_bytes());
        out[8..16].copy_from_slice(&self.epoch.to_le_bytes());
        out[16..32].copy_from_slice(&self.bit_key);
        out[32..36].copy_from_slice(&self.origin.to_le_bytes());
        out[36..38].copy_from_slice(&self.group_id.to_le_bytes());
        out[38] = self.meta;
        out[39] = self.hop_count;
        out
    }

    /// Deserialize from a 40-byte wire buffer with fail-closed scope validation.
    pub fn from_bytes(buf: &[u8; ENVELOPE_BYTES]) -> Result<Self, EnvelopeError> {
        let fact_key = u64::from_le_bytes([
            buf[0], buf[1], buf[2], buf[3], buf[4], buf[5], buf[6], buf[7],
        ]);
        let epoch = u64::from_le_bytes([
            buf[8], buf[9], buf[10], buf[11], buf[12], buf[13], buf[14], buf[15],
        ]);
        let mut bit_key = [0u8; BIT_KEY_BYTES];
        bit_key.copy_from_slice(&buf[16..32]);
        let origin = u32::from_le_bytes([buf[32], buf[33], buf[34], buf[35]]);
        let group_id = u16::from_le_bytes([buf[36], buf[37]]);
        let meta = buf[38];
        let hop_count = buf[39];

        let scope = Scope::from_wire(meta & 0x03, group_id).ok_or(EnvelopeError::InvalidScopeBits)?;
        if scope == Scope::Private {
            return Err(EnvelopeError::PrivateScopeOnWire);
        }

        Ok(Self {
            fact_key,
            epoch,
            bit_key,
            origin,
            group_id,
            meta,
            hop_count,
        })
    }

    /// Score this envelope's 1.58-bit `BitPointer` against a precomputed `sense-core` `QueryRepr`
    /// using hardware-dispatched `sense_core::simd::ternary_counts_u8`.
    #[inline]
    pub fn score_against(&self, qr: &QueryRepr) -> f32 {
        score_bit_key(&self.bit_key, qr)
    }
}

/// Encode any float slice into a normalized 64D `[f32; KEY_DIM]` vector (NaN/Inf sanitized).
#[inline]
pub fn sanitize_key_vec(vec: &[f32]) -> [f32; KEY_DIM] {
    let mut out = [0.0f32; KEY_DIM];
    let n = vec.len().min(KEY_DIM);
    let mut norm_sq = 0.0f32;
    for i in 0..n {
        let v = if vec[i].is_finite() { vec[i] } else { 0.0 };
        out[i] = v;
        norm_sq += v * v;
    }
    if norm_sq > 1e-12 {
        let inv = 1.0 / norm_sq.sqrt();
        for v in &mut out[..n] {
            *v *= inv;
        }
    }
    out
}

/// Encode a semantic vector into a 16-byte 1.58-bit ternary `BitPointer` using `sense-core`.
#[inline]
pub fn encode_bit_key(vec: &[f32]) -> [u8; BIT_KEY_BYTES] {
    let clean = sanitize_key_vec(vec);
    let mut out = [0u8; BIT_KEY_BYTES];
    encode_ptr_key(&clean, Codec::Ternary158Bit, &mut out);
    out
}

/// Prepare a stack-allocated 64D `QueryRepr` for fast repeated 1.58-bit SIMD scoring.
#[inline]
pub fn prepare_query_64(query_vec: &[f32]) -> QueryRepr {
    let clean = sanitize_key_vec(query_vec);
    QueryRepr::prepare(&clean, Codec::Ternary158Bit)
}

/// Score a 16-byte 1.58-bit ternary `BitPointer` against a 64D `QueryRepr`.
#[inline]
pub fn score_bit_key(bit_key: &[u8; BIT_KEY_BYTES], qr: &QueryRepr) -> f32 {
    let (same, opp, k_nnz) = simd::ternary_counts_u8(
        &bit_key[..8],
        &bit_key[8..16],
        &qr.q_pos[..8],
        &qr.q_neg[..8],
    );
    let denom = ((k_nnz.max(1) as f32) * (qr.q_nnz.max(1) as f32)).sqrt();
    ((same - opp) as f32) / denom
}

/// Score cosine similarity between two 16-byte 1.58-bit ternary `BitPointer`s directly.
#[inline]
pub fn score_bit_key_pair(a: &[u8; BIT_KEY_BYTES], b: &[u8; BIT_KEY_BYTES]) -> f32 {
    let (same, opp, a_nnz) = simd::ternary_counts_u8(&a[..8], &a[8..16], &b[..8], &b[8..16]);
    let mut b_nnz = 0u32;
    for &byte in b {
        b_nnz += byte.count_ones();
    }
    let denom = ((a_nnz.max(1) as f32) * ((b_nnz as i32).max(1) as f32)).sqrt();
    ((same - opp) as f32) / denom
}

/// Deterministic zero-dependency Unicode text embedder into a normalized 64D vector (`[f32; KEY_DIM]`).
///
/// Splits Unicode words (`char::is_alphanumeric()`, lowercased for Cyrillic/Latin/etc.),
/// CamelCase sub-tokens, and character 3-grams, projecting each feature via FNV-1a + SplitMix64
/// signed SimHash followed by L2 normalization.
pub fn hash_text_64(text: &str) -> [f32; KEY_DIM] {
    #[inline]
    fn mix_feature(acc: &mut [f32; KEY_DIM], bytes: &[u8], weight: f32) {
        let mut h = fnv1a_64(bytes);
        h = (h ^ (h >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        h = (h ^ (h >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        h ^= h >> 31;
        for (bit, slot) in acc.iter_mut().enumerate() {
            if ((h >> bit) & 1) == 1 {
                *slot += weight;
            } else {
                *slot -= weight;
            }
        }
    }

    fn mix_word_and_trigrams(word_lc: &str, acc: &mut [f32; KEY_DIM], features: &mut usize) {
        let chars: Vec<char> = word_lc.chars().collect();
        if chars.len() < 2 {
            return;
        }
        mix_feature(acc, word_lc.as_bytes(), 2.0);
        *features += 1;
        if chars.len() >= 4 {
            let mut trigram = String::with_capacity(12);
            for w in chars.windows(3) {
                trigram.clear();
                for &ch in w {
                    trigram.push(ch);
                }
                mix_feature(acc, trigram.as_bytes(), 0.5);
                *features += 1;
            }
        }
    }

    let mut acc = [0.0f32; KEY_DIM];
    let mut features = 0usize;
    let mut raw_tok = String::with_capacity(32);
    let mut lc_buf = String::with_capacity(32);
    let mut camel_buf = String::with_capacity(32);

    let flush_raw = |raw: &mut String,
                     lc: &mut String,
                     camel: &mut String,
                     acc: &mut [f32; KEY_DIM],
                     features: &mut usize| {
        if raw.is_empty() {
            return;
        }
        lc.clear();
        for ch in raw.chars() {
            for lch in ch.to_lowercase() {
                lc.push(lch);
            }
        }
        mix_word_and_trigrams(lc, acc, features);

        // Emit CamelCase sub-tokens (e.g. `ChargeRequest` -> `charge`, `request`).
        let mut prev_lower = false;
        let mut has_camel = false;
        for ch in raw.chars() {
            if prev_lower && ch.is_uppercase() {
                has_camel = true;
                break;
            }
            prev_lower = ch.is_lowercase();
        }
        if has_camel {
            camel.clear();
            let mut prev_is_lower = false;
            for ch in raw.chars() {
                if prev_is_lower && ch.is_uppercase() && !camel.is_empty() {
                    mix_word_and_trigrams(camel, acc, features);
                    camel.clear();
                }
                for lch in ch.to_lowercase() {
                    camel.push(lch);
                }
                prev_is_lower = ch.is_lowercase();
            }
            if !camel.is_empty() {
                mix_word_and_trigrams(camel, acc, features);
            }
        }
        raw.clear();
    };

    for ch in text.chars() {
        if ch.is_alphanumeric() {
            raw_tok.push(ch);
        } else if !raw_tok.is_empty() {
            flush_raw(&mut raw_tok, &mut lc_buf, &mut camel_buf, &mut acc, &mut features);
        }
    }
    if !raw_tok.is_empty() {
        flush_raw(&mut raw_tok, &mut lc_buf, &mut camel_buf, &mut acc, &mut features);
    }

    if features == 0 {
        let raw = text.as_bytes();
        if raw.len() >= 3 {
            for w in raw.windows(3) {
                mix_feature(&mut acc, w, 1.0);
            }
        } else if !raw.is_empty() {
            mix_feature(&mut acc, raw, 1.0);
        }
    }

    sanitize_key_vec(&acc)
}

/// Zero-dependency deterministic SplitMix64 PRNG for reproducible gossip and benchmarks.
#[derive(Debug, Clone)]
pub struct DeterministicRng {
    state: u64,
}

impl DeterministicRng {
    #[inline]
    pub const fn new(seed: u64) -> Self {
        Self {
            state: seed ^ 0x9E37_79B9_7F4A_7C15,
        }
    }

    #[inline]
    pub const fn from_raw_state(state: u64) -> Self {
        Self { state }
    }

    #[inline]
    pub const fn raw_state(&self) -> u64 {
        self.state
    }

    #[inline]
    pub fn next_u64(&mut self) -> u64 {
        self.state = self.state.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.state;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }

    #[inline]
    pub fn next_usize(&mut self, upper: usize) -> usize {
        if upper <= 1 {
            return 0;
        }
        (self.next_u64() as usize) % upper
    }

    #[inline]
    pub fn next_f32(&mut self) -> f32 {
        ((self.next_u64() >> 40) as f32) / ((1u32 << 24) as f32)
    }

    /// Generate a deterministic unit vector of length `KEY_DIM`.
    pub fn next_unit_vec(&mut self) -> [f32; KEY_DIM] {
        let mut v = [0.0f32; KEY_DIM];
        let mut norm_sq = 0.0f32;
        for slot in &mut v {
            let r = self.next_f32() * 2.0 - 1.0;
            *slot = r;
            norm_sq += r * r;
        }
        let inv = 1.0 / (norm_sq.sqrt() + 1e-8);
        for slot in &mut v {
            *slot *= inv;
        }
        v
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    use super::*;
    use crate::scope::GroupId;

    #[test]
    fn envelope_is_strictly_40_bytes_and_roundtrips() {
        assert_eq!(core::mem::size_of::<GossipEnvelope>(), ENVELOPE_BYTES);
        assert_eq!(ENVELOPE_BYTES, 40);

        let mut rng = DeterministicRng::new(7);
        let v = rng.next_unit_vec();
        let bk = encode_bit_key(&v);
        let env = GossipEnvelope::new_fact(
            FactKey::from_name("service:billing:charge_v2"),
            19,
            bk,
            AgentId(42),
            Scope::Group(GroupId(3)),
            MesiState::Shared,
            true,
        );
        let wire = env.to_bytes();
        assert_eq!(wire.len(), 40);
        let decoded = GossipEnvelope::from_bytes(&wire).unwrap();
        assert_eq!(decoded, env);
        assert_eq!(decoded.scope(), Some(Scope::Group(GroupId(3))));
        assert_eq!(decoded.mesi_state(), MesiState::Shared);
        assert!(decoded.is_supersede());
        assert!(!decoded.is_retraction());

        // Self-similarity via 1.58-bit SIMD scoring must be high.
        let qr = prepare_query_64(&v);
        let self_score = decoded.score_against(&qr);
        assert!(self_score > 0.95, "expected self_score > 0.95, got {self_score}");
    }

    #[test]
    fn private_envelope_rejected_on_wire_decode() {
        let env = GossipEnvelope::new_fact(
            FactKey(99),
            1,
            [0u8; 16],
            AgentId(1),
            Scope::Private,
            MesiState::Exclusive,
            false,
        );
        let wire = env.to_bytes();
        assert_eq!(GossipEnvelope::from_bytes(&wire), Err(EnvelopeError::PrivateScopeOnWire));
    }

    #[test]
    fn hash_text_64_matches_related_text_and_separates_unrelated() {
        let v_doc = hash_text_64(
            "ChargeRequest v2: amount_minor:i64, currency:String, idempotency_key:String on billing.settlement.v2.",
        );
        let v_query = hash_text_64("ChargeRequest billing idempotency");
        let v_other = hash_text_64("Local scratchpad: staging API debug token");

        let bk_doc = encode_bit_key(&v_doc);
        let bk_other = encode_bit_key(&v_other);
        let qr = prepare_query_64(&v_query);

        let sc_match = score_bit_key(&bk_doc, &qr);
        let sc_other = score_bit_key(&bk_other, &qr);
        assert!(
            sc_match > 0.35 && sc_match > sc_other + 0.25,
            "expected text match > 0.35 and well above unrelated: match={sc_match:.3}, other={sc_other:.3}"
        );
    }
}
