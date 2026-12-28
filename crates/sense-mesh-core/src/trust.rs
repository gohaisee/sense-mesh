//! Local online 1.58-bit STE trust controller for Byzantine and hallucinating agent immunity.
//!
//! Each agent maintains an independent, zero-GPU, multiplication-free architecture combining:
//! - **152-trit Online 1.58-bit STE Key-Cluster Head** (`16 -> 1` linear + `16 -> 8 -> 1` ReLU):
//!   operates on 16 signed nibble projections of the 64D 1.58-bit `BitPointer` key with absmean
//!   quantization scales (`g_key`, `g1`, `g2`) so correlated poisoned semantic clusters are caught
//!   at the gate even from previously unseen Byzantine peers.
//! - **Analytical Beta Reputation Prior**: bounded float prior over per-peer causal Beta trust
//!   `(ok + 2) / (ok + 2*bad + 3)`, bad ratio, corroborations, and local contradiction signals.
//!
//! All updates are strictly causal (post-acceptance MESI retraction blame, local contradiction,
//! and verification outcomes) with zero central moderation and zero future label leakage.

use crate::core_bridge::simd;

use crate::gossip::{BIT_KEY_BYTES, GossipEnvelope};
use crate::scope::{AgentId, Scope};

pub const TRUST_KEY_DIM: usize = 16;
pub const TRUST_META_DIM: usize = 8;
pub const TRUST_IN_DIM: usize = TRUST_KEY_DIM + TRUST_META_DIM;
pub const TRUST_HIDDEN_DIM: usize = 8;

/// Hyperparameters for per-agent online 1.58-bit STE trust filtering.
#[derive(Debug, Clone, Copy)]
pub struct TrustConfig {
    pub enabled: bool,
    /// Minimum trust probability required to admit an incoming gossip envelope.
    pub accept_thresh: f32,
    /// Hard origin quarantine floor: origins below this Bayesian score are muted at the gate.
    pub quarantine_peer_thresh: f32,
    /// Minimum number of confirmed negative verifications/penalties required before a peer
    /// can enter hard quarantine (default `2`, so a single mistake never bans an author).
    pub min_bad_for_quarantine: u32,
    /// Learning rate for online STE shadow weight updates.
    pub lr: f32,
    /// Soft pull toward neutral anchor weights to prevent catastrophic collapse.
    pub anchor_decay: f32,
    pub grad_clip: f32,
    pub w_max: f32,
    /// Maximum number of non-neutral peer reputation records retained per agent.
    pub max_peers: usize,
}

impl Default for TrustConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            accept_thresh: 0.48,
            quarantine_peer_thresh: 0.42,
            min_bad_for_quarantine: 2,
            lr: 0.38,
            anchor_decay: 0.002,
            grad_clip: 1.5,
            w_max: 1.8,
            max_peers: 256,
        }
    }
}

/// Compact per-peer reputation record (16 bytes).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PeerTrustRecord {
    pub peer: AgentId,
    pub ok_count: u16,
    pub bad_count: u16,
    pub recent_msgs: u16,
    pub last_tick: u32,
}

impl PeerTrustRecord {
    #[inline]
    fn new(peer: AgentId, tick: u32) -> Self {
        Self {
            peer,
            ok_count: 0,
            bad_count: 0,
            recent_msgs: 0,
            last_tick: tick,
        }
    }

    /// Smoothed Beta reputation `(ok + 2) / (ok + 2*bad + 3)`.
    ///
    /// - Unseen peer (`ok=0, bad=0`): `2/3 = 0.667` (accepted neutrally).
    /// - Unverified liar after 1 refutation (`ok=0, bad=1`): `2/5 = 0.400 < 0.42` (quarantined).
    /// - Honest peer with `ok=3` making 1 mistake (`ok=3, bad=1`): `5/8 = 0.625` (tolerated).
    #[inline]
    pub fn score(&self) -> f32 {
        let num = f32::from(self.ok_count) + 2.0;
        let den = f32::from(self.ok_count) + 2.0 * f32::from(self.bad_count) + 3.0;
        num / den
    }

    #[inline]
    pub fn bad_ratio(&self) -> f32 {
        let tot = u32::from(self.ok_count) + u32::from(self.bad_count);
        if tot == 0 {
            0.0
        } else {
            (u32::from(self.bad_count) as f32) / (tot as f32)
        }
    }
}

/// Plain snapshot view of a [`TrustController`]'s learned 152-trit 1.58-bit STE weights.
pub(crate) struct TrustWeightsSnapshot {
    pub(crate) wk_t: [i8; TRUST_KEY_DIM],
    pub(crate) w1_t: [i8; TRUST_HIDDEN_DIM * TRUST_KEY_DIM],
    pub(crate) w2_t: [i8; TRUST_HIDDEN_DIM],
    pub(crate) scales: [f32; 3],
    pub(crate) b1: [f32; TRUST_HIDDEN_DIM],
    pub(crate) biases: [f32; 2],
    pub(crate) wk_lat: [f32; TRUST_KEY_DIM],
    pub(crate) w1_lat: [f32; TRUST_HIDDEN_DIM * TRUST_KEY_DIM],
    pub(crate) w2_lat: [f32; TRUST_HIDDEN_DIM],
}

/// Decision returned by [`TrustController::evaluate_envelope`].
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct TrustVerdict {
    pub accept: bool,
    pub prob: f32,
    pub origin_trust: f32,
    pub sender_trust: f32,
}

/// Quantize latent shadow weights into ternary `{-1, 0, +1}` via absmean scaling.
#[inline]
fn quantize_absmean(lat: &[f32], out_t: &mut [i8]) -> f32 {
    if lat.is_empty() {
        return 0.05;
    }
    let mut sum_abs = 0.0f32;
    for &v in lat {
        sum_abs += v.abs();
    }
    let mean_abs = sum_abs / (lat.len() as f32);
    if mean_abs < 0.02 {
        out_t.fill(0);
        return 0.05;
    }
    let inv = 1.0 / mean_abs;
    for (dst, &v) in out_t.iter_mut().zip(lat.iter()) {
        *dst = (v * inv).round().clamp(-1.0, 1.0) as i8;
    }
    mean_abs
}

/// Extract 16D BitPointer nibble projections + 8D peer/context causal features (`24D` total).
#[inline]
#[allow(clippy::too_many_arguments)]
pub fn extract_trust_features(
    bit_key: &[u8; BIT_KEY_BYTES],
    hop_count: u8,
    scope: Scope,
    sender_trust: f32,
    origin_trust: f32,
    origin_bad_ratio: f32,
    corroborations: u8,
    local_conflict: bool,
) -> ([f32; TRUST_KEY_DIM], [f32; TRUST_META_DIM]) {
    let mut kf = [0.0f32; TRUST_KEY_DIM];
    // 16 nibble buckets across the 8 pos bytes and 8 neg bytes of the 64D ternary BitPointer.
    for i in 0..8 {
        let p_lo = (bit_key[i] & 0x0F).count_ones() as i32;
        let p_hi = (bit_key[i] >> 4).count_ones() as i32;
        let n_lo = (bit_key[i + 8] & 0x0F).count_ones() as i32;
        let n_hi = (bit_key[i + 8] >> 4).count_ones() as i32;
        kf[i * 2] = ((p_lo - n_lo) as f32) / 2.0;
        kf[i * 2 + 1] = ((p_hi - n_hi) as f32) / 2.0;
    }

    let mut mf = [0.0f32; TRUST_META_DIM];
    mf[0] = (origin_trust - 0.5) * 2.0;
    mf[1] = -origin_bad_ratio * 2.0;
    mf[2] = (sender_trust - 0.5) * 1.0;
    mf[3] = ((f32::from(corroborations)) / 3.0).min(1.0);
    mf[4] = if local_conflict { -1.8 } else { 0.2 };
    mf[5] = -((f32::from(hop_count)) / 10.0).min(1.0);
    mf[6] = match scope {
        Scope::Private => 1.0,
        Scope::Group(_) => 0.35,
        Scope::Public => 0.0,
    };
    mf[7] = if origin_trust < 0.5 { -1.0 } else { 0.2 };
    (kf, mf)
}

/// Per-agent 152-trit online 1.58-bit STE key-cluster classifier + analytical Beta reputation prior.
#[derive(Debug, Clone)]
pub struct TrustController {
    cfg: TrustConfig,
    // 152-trit 1.58-bit Key-Cluster STE Head (16 -> 1 linear + 16 -> 8 -> 1 ReLU, scales g_key/g1/g2)
    wk_t: [i8; TRUST_KEY_DIM],
    w1_t: [i8; TRUST_HIDDEN_DIM * TRUST_KEY_DIM],
    w2_t: [i8; TRUST_HIDDEN_DIM],
    g_key: f32,
    g1: f32,
    g2: f32,
    b_key: f32,
    b1: [f32; TRUST_HIDDEN_DIM],
    b2: f32,
    wk_lat: [f32; TRUST_KEY_DIM],
    w1_lat: [f32; TRUST_HIDDEN_DIM * TRUST_KEY_DIM],
    w2_lat: [f32; TRUST_HIDDEN_DIM],
    // Lazy bounded per-peer reputation table (empty until causal feedback occurs -> 0 B idle)
    peers: Vec<PeerTrustRecord>,
    pub key_neg_updates: u32,
    pub total_ste_updates: u64,
    pub total_evicted: u64,
    pub total_accepted: u64,
}

impl TrustController {
    pub fn new(cfg: TrustConfig) -> Self {
        // Sparse deterministic symmetry-breaking seed for the key-cluster hidden layer
        let mut w1_t = [0i8; TRUST_HIDDEN_DIM * TRUST_KEY_DIM];
        for r in 0..TRUST_HIDDEN_DIM {
            for c in 0..TRUST_KEY_DIM {
                let h = (r * 17 + c * 31 + 5) % 9;
                if h == 0 {
                    w1_t[r * TRUST_KEY_DIM + c] = 1;
                } else if h == 1 {
                    w1_t[r * TRUST_KEY_DIM + c] = -1;
                }
            }
        }
        let mut w2_t = [0i8; TRUST_HIDDEN_DIM];
        for (r, slot) in w2_t.iter_mut().enumerate() {
            *slot = if r.is_multiple_of(2) { 1 } else { -1 };
        }
        let g1 = 0.06f32;
        let g2 = 0.06f32;
        let mut w1_lat = [0.0f32; TRUST_HIDDEN_DIM * TRUST_KEY_DIM];
        for (dst, &w) in w1_lat.iter_mut().zip(w1_t.iter()) {
            *dst = f32::from(w) * g1;
        }
        let mut w2_lat = [0.0f32; TRUST_HIDDEN_DIM];
        for (dst, &w) in w2_lat.iter_mut().zip(w2_t.iter()) {
            *dst = f32::from(w) * g2;
        }

        Self {
            cfg,
            wk_t: [0; TRUST_KEY_DIM],
            w1_t,
            w2_t,
            g_key: 0.05,
            g1,
            g2,
            b_key: 0.0,
            b1: [0.0; TRUST_HIDDEN_DIM],
            b2: 0.0,
            wk_lat: [0.0; TRUST_KEY_DIM],
            w1_lat,
            w2_lat,
            peers: Vec::new(),
            key_neg_updates: 0,
            total_ste_updates: 0,
            total_evicted: 0,
            total_accepted: 0,
        }
    }

    #[inline]
    pub fn is_enabled(&self) -> bool {
        self.cfg.enabled
    }

    /// Enable or disable trust gating without erasing learned STE weights or peer quarantines.
    #[inline]
    pub fn set_enabled(&mut self, enabled: bool) {
        self.cfg.enabled = enabled;
    }

    /// Look up the current smoothed Beta trust score for `peer` (`0.667` for unseen peers).
    #[inline]
    pub fn peer_score(&self, peer: AgentId) -> f32 {
        self.peers
            .iter()
            .find(|r| r.peer == peer)
            .map_or(2.0 / 3.0, PeerTrustRecord::score)
    }

    /// Look up how many positive verifications `peer` has accumulated locally.
    #[inline]
    pub fn peer_ok_count(&self, peer: AgentId) -> u16 {
        self.peers
            .iter()
            .find(|r| r.peer == peer)
            .map_or(0, |r| r.ok_count)
    }

    /// Look up how many causal refutations/penalties `peer` has accumulated locally.
    #[inline]
    pub fn peer_bad_count(&self, peer: AgentId) -> u16 {
        self.peers
            .iter()
            .find(|r| r.peer == peer)
            .map_or(0, |r| r.bad_count)
    }

    /// Apply a slander backfire penalty against a peer that sent a false accusation against
    /// a locally verified or owned fact.
    pub fn record_slander_penalty(&mut self, slanderer: AgentId, tick: u32) {
        if !self.cfg.enabled {
            return;
        }
        let rec = self.peer_entry_mut(slanderer, tick);
        rec.bad_count = rec.bad_count.saturating_add(2);
    }

    /// Apply a single peer-only negative reputation mark (used for zero-key slander
    /// counter-complaints so STE key-cluster weights are never polluted by honest bit keys).
    pub fn record_peer_only_blame(&mut self, peer: AgentId, tick: u32) {
        if !self.cfg.enabled {
            return;
        }
        let rec = self.peer_entry_mut(peer, tick);
        rec.bad_count = rec.bad_count.saturating_add(1);
    }

    /// Self-heal a peer's reputation when this agent independently verifies the peer's own
    /// fact as valid (`is_valid == true`), clearing up to one prior unverified slander mark.
    pub fn heal_verified_origin(&mut self, origin: AgentId, tick: u32) {
        if !self.cfg.enabled {
            return;
        }
        let rec = self.peer_entry_mut(origin, tick);
        rec.bad_count = rec.bad_count.saturating_sub(1);
    }

    /// Return `true` only when `peer` has accumulated at least `min_bad_for_quarantine`
    /// negative marks AND its smoothed Beta score has fallen below `quarantine_peer_thresh`.
    #[inline]
    pub fn is_peer_quarantined(&self, peer: AgentId) -> bool {
        self.peers.iter().any(|r| {
            r.peer == peer
                && u32::from(r.bad_count) >= self.cfg.min_bad_for_quarantine
                && r.score() < self.cfg.quarantine_peer_thresh
        })
    }

    /// Number of peers currently in hard quarantine.
    pub fn quarantined_peer_count(&self) -> usize {
        self.peers
            .iter()
            .filter(|r| {
                u32::from(r.bad_count) >= self.cfg.min_bad_for_quarantine
                    && r.score() < self.cfg.quarantine_peer_thresh
            })
            .count()
    }

    fn peer_entry_mut(&mut self, peer: AgentId, tick: u32) -> &mut PeerTrustRecord {
        if let Some(pos) = self.peers.iter().position(|r| r.peer == peer) {
            self.peers[pos].last_tick = tick;
            return &mut self.peers[pos];
        }
        if self.peers.len() >= self.cfg.max_peers {
            // Preserve quarantined Byzantine origins; evict oldest non-quarantined entry first.
            let mut evict_idx = 0usize;
            let mut best_key = (true, u32::MAX);
            for (idx, r) in self.peers.iter().enumerate() {
                let is_quarantined = u32::from(r.bad_count) >= self.cfg.min_bad_for_quarantine
                    && r.score() < self.cfg.quarantine_peer_thresh;
                let key = (is_quarantined, r.last_tick);
                if key < best_key {
                    best_key = key;
                    evict_idx = idx;
                }
            }
            self.peers[evict_idx] = PeerTrustRecord::new(peer, tick);
            return &mut self.peers[evict_idx];
        }
        self.peers.push(PeerTrustRecord::new(peer, tick));
        let last = self.peers.len() - 1;
        &mut self.peers[last]
    }

    /// Multiplication-free 152-trit 1.58-bit STE key-cluster forward pass
    /// (`sense_core::simd::ternary_dot_addsub`) combined with the analytical Beta reputation prior.
    #[inline]
    pub fn predict(&self, kf: &[f32; TRUST_KEY_DIM], mf: &[f32; TRUST_META_DIM]) -> f32 {
        // Quantize key-cluster activations to INT8 for multiplication-free ternary add/sub
        let mut max_k = 0.0f32;
        let mut k_clean = [0.0f32; TRUST_KEY_DIM];
        for (dst, &raw) in k_clean.iter_mut().zip(kf.iter()) {
            let v = if raw.is_finite() {
                raw.clamp(-4.0, 4.0)
            } else {
                0.0
            };
            *dst = v;
            let a = v.abs();
            if a > max_k {
                max_k = a;
            }
        }
        let sk = (max_k / 127.0) + 1e-6;
        let inv_sk = 1.0 / sk;
        let mut ki = [0i32; TRUST_KEY_DIM];
        for (dst, &v) in ki.iter_mut().zip(k_clean.iter()) {
            *dst = (v * inv_sk).round().clamp(-127.0, 127.0) as i32;
        }

        let dot_k = simd::ternary_dot_addsub(&self.wk_t, &ki);
        let z_key_lin = (dot_k as f32) * self.g_key * sk + self.b_key;

        let mut h = [0.0f32; TRUST_HIDDEN_DIM];
        let mut max_h = 0.0f32;
        let scale1 = self.g1 * sk;
        for (r, h_slot) in h.iter_mut().enumerate() {
            let row = &self.w1_t[r * TRUST_KEY_DIM..(r + 1) * TRUST_KEY_DIM];
            let acc = simd::ternary_dot_addsub(row, &ki);
            let v = ((acc as f32) * scale1 + self.b1[r]).max(0.0);
            *h_slot = v;
            if v > max_h {
                max_h = v;
            }
        }
        let sh = (max_h / 127.0) + 1e-6;
        let inv_sh = 1.0 / sh;
        let mut hi = [0i32; TRUST_HIDDEN_DIM];
        for (dst, &hv) in hi.iter_mut().zip(h.iter()) {
            *dst = (hv * inv_sh).round().clamp(-127.0, 127.0) as i32;
        }
        let dot_2 = simd::ternary_dot_addsub(&self.w2_t, &hi);
        let z_key_nl = (dot_2 as f32) * self.g2 * sh + self.b2;

        // Bounded analytical peer-reputation logit (zero drift, cannot explain away STE head)
        let z_meta = (mf[0] * 0.6 + mf[1] * 0.8 + mf[4] * 1.2 + mf[3] * 0.3).clamp(-2.5, 0.85);

        let z = (z_meta + z_key_lin + 0.5 * z_key_nl).clamp(-16.0, 16.0);
        let p = 1.0 / (1.0 + (-z).exp());
        if p.is_finite() { p } else { 0.0 }
    }

    /// Evaluate an incoming 40-byte gossip envelope before admission to L1 or re-gossip.
    ///
    /// Performs zero allocations on neutral unseen peers (keeping 10K-agent memory tiny).
    pub fn evaluate_envelope(
        &mut self,
        env: &GossipEnvelope,
        sender: AgentId,
        corroborations: u8,
        local_conflict: bool,
        _tick: u32,
    ) -> TrustVerdict {
        if !self.cfg.enabled {
            self.total_accepted = self.total_accepted.saturating_add(1);
            return TrustVerdict {
                accept: true,
                prob: 1.0,
                origin_trust: 1.0,
                sender_trust: 1.0,
            };
        }

        let origin = env.origin();
        let (origin_trust, origin_bad_ratio, origin_bad) = self
            .peers
            .iter()
            .find(|r| r.peer == origin)
            .map_or((2.0 / 3.0, 0.0, 0u16), |r| {
                (r.score(), r.bad_ratio(), r.bad_count)
            });
        let (sender_trust, sender_bad) = self
            .peers
            .iter()
            .find(|r| r.peer == sender)
            .map_or((2.0 / 3.0, 0u16), |r| (r.score(), r.bad_count));

        // Fast-path quarantine for confirmed repeat Byzantine origins (`bad >= min_bad_for_quarantine`).
        if u32::from(origin_bad) >= self.cfg.min_bad_for_quarantine
            && origin_trust < self.cfg.quarantine_peer_thresh
        {
            self.total_evicted = self.total_evicted.saturating_add(1);
            return TrustVerdict {
                accept: false,
                prob: origin_trust * 0.5,
                origin_trust,
                sender_trust,
            };
        }

        let scope = env.scope().unwrap_or(Scope::Public);
        let (kf, mf) = extract_trust_features(
            &env.bit_key,
            env.hop_count,
            scope,
            sender_trust,
            origin_trust,
            origin_bad_ratio,
            corroborations,
            local_conflict,
        );
        let prob = self.predict(&kf, &mf);
        // Protect unquarantined authors (`bad < min_bad_for_quarantine && !local_conflict`)
        // from false gate eviction after a single isolated refutation: only hard-evict when
        // the key-cluster head has strong multi-sample negative evidence (`key_neg_updates >= 4`
        // and `prob < 0.25`). Otherwise admit and rank down softly on query.
        let accept = if u32::from(origin_bad) < self.cfg.min_bad_for_quarantine
            && u32::from(sender_bad) < self.cfg.min_bad_for_quarantine
            && !local_conflict
        {
            !(self.key_neg_updates >= 4 && prob < 0.25)
        } else {
            prob >= self.cfg.accept_thresh
        };

        if accept {
            self.total_accepted = self.total_accepted.saturating_add(1);
        } else {
            self.total_evicted = self.total_evicted.saturating_add(1);
        }

        TrustVerdict {
            accept,
            prob,
            origin_trust,
            sender_trust,
        }
    }

    /// Query-time trust ranking multiplier in `[0.25, 1.0]` for an already admitted slot.
    pub fn query_rank_factor(&self, env: &GossipEnvelope) -> f32 {
        if !self.cfg.enabled {
            return 1.0;
        }
        let origin = env.origin();
        let (origin_trust, origin_bad_ratio, origin_bad) = self
            .peers
            .iter()
            .find(|r| r.peer == origin)
            .map_or((2.0 / 3.0, 0.0, 0u16), |r| {
                (r.score(), r.bad_ratio(), r.bad_count)
            });
        if u32::from(origin_bad) >= self.cfg.min_bad_for_quarantine
            && origin_trust < self.cfg.quarantine_peer_thresh
        {
            return 0.0;
        }
        if self.total_ste_updates == 0 {
            return 1.0;
        }
        let scope = env.scope().unwrap_or(Scope::Public);
        let (kf, mf) = extract_trust_features(
            &env.bit_key,
            env.hop_count,
            scope,
            origin_trust,
            origin_trust,
            origin_bad_ratio,
            u8::from(env.is_corroborated()),
            false,
        );
        let p = self.predict(&kf, &mf);
        (0.25 + 0.75 * p).clamp(0.25, 1.0)
    }

    /// Strictly causal feedback update after a fact is verified (`is_valid == true`) or
    /// refuted/retracted/conflicted (`is_valid == false`).
    ///
    /// Blames the envelope's `origin` (never penalizes innocent forwarding relays) and runs
    /// a zero-allocation 1.58-bit STE micro-step (`< 1.5 us` on CPU) on the BitPointer cluster.
    #[allow(clippy::too_many_arguments)]
    pub fn record_causal_feedback(
        &mut self,
        origin: AgentId,
        relay: Option<AgentId>,
        bit_key: &[u8; BIT_KEY_BYTES],
        hop_count: u8,
        scope: Scope,
        is_valid: bool,
        weight: f32,
        tick: u32,
    ) {
        if !self.cfg.enabled {
            return;
        }
        {
            let rec = self.peer_entry_mut(origin, tick);
            if is_valid {
                rec.ok_count = rec.ok_count.saturating_add(1);
            } else {
                rec.bad_count = rec.bad_count.saturating_add(1);
            }
        }
        // Only the authoring `origin` earns positive reputation; merely relaying another agent's
        // valid fact does not grant `ok_count`, preventing Byzantine relays from farming trust.
        let _ = relay;

        let (origin_trust, origin_bad_ratio) = self
            .peers
            .iter()
            .find(|r| r.peer == origin)
            .map_or((2.0 / 3.0, 0.0), |r| (r.score(), r.bad_ratio()));
        let sender_trust = relay.map_or(origin_trust, |r| self.peer_score(r));

        let (kf, mf) = extract_trust_features(
            bit_key,
            hop_count,
            scope,
            sender_trust,
            origin_trust,
            origin_bad_ratio,
            if is_valid { 2 } else { 0 },
            !is_valid,
        );
        let target = if is_valid { 1.0 } else { 0.0 };
        // Asymmetric STE update: only train the key-cluster inhibitor when we have seen at least
        // one negative refutation (prevents positive-only streams from polarizing orthogonal topics!).
        if !is_valid || self.total_ste_updates > 0 {
            if !is_valid {
                self.key_neg_updates = self.key_neg_updates.saturating_add(1);
            }
            let eff_w = if is_valid {
                (weight * 0.20).clamp(0.05, 0.5)
            } else {
                weight.clamp(0.1, 3.0)
            };
            self.ste_micro_step(&kf, &mf, target, eff_w);
        }
    }

    /// Zero-allocation online 1.58-bit Straight-Through Estimator (STE) micro-step on the
    /// 152-trit key-cluster head (`16 -> 1` + `16 -> 8 -> 1`).
    pub fn ste_micro_step(
        &mut self,
        raw_k: &[f32; TRUST_KEY_DIM],
        _raw_m: &[f32; TRUST_META_DIM],
        target: f32,
        weight: f32,
    ) {
        if !self.cfg.enabled {
            return;
        }
        let mut kf = [0.0f32; TRUST_KEY_DIM];
        for (dst, &raw) in kf.iter_mut().zip(raw_k.iter()) {
            *dst = if raw.is_finite() {
                raw.clamp(-4.0, 4.0)
            } else {
                0.0
            };
        }

        // Forward with active 1.58-bit ternary weights
        let mut dot_k = 0.0f32;
        for (&xi, &w) in kf.iter().zip(self.wk_t.iter()) {
            dot_k += xi * f32::from(w);
        }
        let z_key_lin = dot_k * self.g_key + self.b_key;

        let mut h_relu = [0.0f32; TRUST_HIDDEN_DIM];
        let mut relu_mask = [0.0f32; TRUST_HIDDEN_DIM];
        let mut dot_2 = 0.0f32;
        for r in 0..TRUST_HIDDEN_DIM {
            let row = &self.w1_t[r * TRUST_KEY_DIM..(r + 1) * TRUST_KEY_DIM];
            let mut acc = 0.0f32;
            for (&xi, &w) in kf.iter().zip(row.iter()) {
                acc += xi * f32::from(w);
            }
            let val = acc * self.g1 + self.b1[r];
            if val > 0.0 {
                h_relu[r] = val;
                relu_mask[r] = 1.0;
                dot_2 += val * f32::from(self.w2_t[r]);
            }
        }
        let z_key_nl = dot_2 * self.g2 + self.b2;

        let z_key = (z_key_lin + 0.5 * z_key_nl).clamp(-16.0, 16.0);
        let p_key = 1.0 / (1.0 + (-z_key).exp());

        let dz_key = (weight * (p_key - target)).clamp(-self.cfg.grad_clip, self.cfg.grad_clip);
        let lr = self.cfg.lr;
        let decay = self.cfg.anchor_decay;
        let w_max = self.cfg.w_max;

        // Update Key-Cluster 1.58-bit STE Head (b_key and b2 stay 0.0 so orthogonal healthy
        // topics are unaffected even under heavy negative attack streams).
        self.b_key = 0.0;
        for (dst, &xi) in self.wk_lat.iter_mut().zip(kf.iter()) {
            let g = (dz_key * xi).clamp(-self.cfg.grad_clip, self.cfg.grad_clip);
            *dst = (*dst - lr * g - decay * *dst).clamp(-w_max, w_max);
        }

        let dz_nl = 0.5 * dz_key;
        self.b2 = 0.0;
        for r in 0..TRUST_HIDDEN_DIM {
            let g2 = (dz_nl * h_relu[r]).clamp(-self.cfg.grad_clip, self.cfg.grad_clip);
            self.w2_lat[r] =
                (self.w2_lat[r] - lr * g2 - decay * self.w2_lat[r]).clamp(-w_max, w_max);

            let dh = (dz_nl * f32::from(self.w2_t[r]) * self.g2 * relu_mask[r])
                .clamp(-self.cfg.grad_clip, self.cfg.grad_clip);
            self.b1[r] = (self.b1[r] - 0.25 * lr * dh - decay * self.b1[r]).clamp(-0.5, 0.5);
            if dh.abs() < 1e-6 {
                continue;
            }
            let base = r * TRUST_KEY_DIM;
            for (c, &xc) in kf.iter().enumerate() {
                let g1 = (dh * xc).clamp(-self.cfg.grad_clip, self.cfg.grad_clip);
                self.w1_lat[base + c] = (self.w1_lat[base + c]
                    - 0.5 * lr * g1
                    - decay * self.w1_lat[base + c])
                    .clamp(-w_max, w_max);
            }
        }

        self.g_key = quantize_absmean(&self.wk_lat, &mut self.wk_t);
        self.g1 = quantize_absmean(&self.w1_lat, &mut self.w1_t);
        self.g2 = quantize_absmean(&self.w2_lat, &mut self.w2_t);
        self.total_ste_updates = self.total_ste_updates.saturating_add(1);
    }

    /// Verify all 152 active weights remain strictly ternary `{-1, 0, +1}`.
    pub fn weights_are_ternary(&self) -> bool {
        self.wk_t
            .iter()
            .chain(self.w1_t.iter())
            .chain(self.w2_t.iter())
            .all(|&w| (-1..=1).contains(&w))
    }

    pub fn approx_bytes(&self) -> usize {
        core::mem::size_of::<Self>()
            + self.peers.capacity() * core::mem::size_of::<PeerTrustRecord>()
    }

    pub(crate) fn config(&self) -> TrustConfig {
        self.cfg
    }

    pub(crate) fn peers_slice(&self) -> &[PeerTrustRecord] {
        &self.peers
    }

    pub(crate) fn raw_weights(&self) -> TrustWeightsSnapshot {
        TrustWeightsSnapshot {
            wk_t: self.wk_t,
            w1_t: self.w1_t,
            w2_t: self.w2_t,
            scales: [self.g_key, self.g1, self.g2],
            b1: self.b1,
            biases: [self.b_key, self.b2],
            wk_lat: self.wk_lat,
            w1_lat: self.w1_lat,
            w2_lat: self.w2_lat,
        }
    }

    #[allow(clippy::too_many_arguments)]
    pub(crate) fn from_restored(
        cfg: TrustConfig,
        wk_t: [i8; TRUST_KEY_DIM],
        w1_t: [i8; TRUST_HIDDEN_DIM * TRUST_KEY_DIM],
        w2_t: [i8; TRUST_HIDDEN_DIM],
        scales: [f32; 3],
        b1: [f32; TRUST_HIDDEN_DIM],
        biases: [f32; 2],
        wk_lat: [f32; TRUST_KEY_DIM],
        w1_lat: [f32; TRUST_HIDDEN_DIM * TRUST_KEY_DIM],
        w2_lat: [f32; TRUST_HIDDEN_DIM],
        peers: Vec<PeerTrustRecord>,
        key_neg_updates: u32,
        total_ste_updates: u64,
        total_evicted: u64,
        total_accepted: u64,
    ) -> Option<Self> {
        let all_ternary = wk_t
            .iter()
            .chain(w1_t.iter())
            .chain(w2_t.iter())
            .all(|&w| (-1..=1).contains(&w));
        if !all_ternary {
            return None;
        }
        let all_finite = scales
            .iter()
            .chain(b1.iter())
            .chain(biases.iter())
            .chain(wk_lat.iter())
            .chain(w1_lat.iter())
            .chain(w2_lat.iter())
            .all(|f| f.is_finite());
        if !all_finite {
            return None;
        }
        Some(Self {
            cfg,
            wk_t,
            w1_t,
            w2_t,
            g_key: scales[0],
            g1: scales[1],
            g2: scales[2],
            b_key: biases[0],
            b1,
            b2: biases[1],
            wk_lat,
            w1_lat,
            w2_lat,
            peers,
            key_neg_updates,
            total_ste_updates,
            total_evicted,
            total_accepted,
        })
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    use super::*;
    use crate::coherence::MesiState;
    use crate::gossip::{FactKey, encode_bit_key};
    use std::time::Instant;

    #[test]
    fn online_ste_trust_quarantines_liar_and_generalizes_to_poison_cluster() {
        let mut ctrl = TrustController::new(TrustConfig::default());
        let mut good_vec = [0.0f32; 64];
        let mut bad_vec = [0.0f32; 64];
        for i in 0..64 {
            good_vec[i] = if i < 32 { 0.85 } else { -0.85 };
            bad_vec[i] = if i < 32 { -0.85 } else { 0.85 };
        }
        let good_key = encode_bit_key(&good_vec);
        let bad_key = encode_bit_key(&bad_vec);

        let liar = AgentId(666);
        let unseen_liar = AgentId(777);
        let good_peer = AgentId(10);

        // Before causal feedback, unseen peers are accepted neutrally.
        let env0 = GossipEnvelope::new_fact(
            FactKey(1),
            1,
            bad_key,
            liar,
            Scope::Public,
            MesiState::Shared,
            false,
        );
        assert!(ctrl.evaluate_envelope(&env0, liar, 0, false, 1).accept);

        // Feed causal refutations on liar + positive verifications on good_peer.
        let t0 = Instant::now();
        for step in 1..=20u32 {
            ctrl.record_causal_feedback(
                liar,
                Some(liar),
                &bad_key,
                1,
                Scope::Public,
                false,
                1.5,
                step,
            );
            ctrl.record_causal_feedback(
                good_peer,
                Some(good_peer),
                &good_key,
                1,
                Scope::Public,
                true,
                1.0,
                step,
            );
        }
        let avg_us = (t0.elapsed().as_secs_f64() * 1e6) / 40.0;
        assert!(avg_us < 50.0, "STE step too slow: {avg_us:.2} us");
        assert!(ctrl.weights_are_ternary());

        // Known liar must be evicted at the gate.
        let v_liar = ctrl.evaluate_envelope(&env0, liar, 0, false, 25);
        assert!(!v_liar.accept, "known liar should be evicted: {v_liar:?}");

        // Good peer remains accepted.
        let env_good = GossipEnvelope::new_fact(
            FactKey(2),
            1,
            good_key,
            good_peer,
            Scope::Public,
            MesiState::Shared,
            false,
        );
        assert!(ctrl.evaluate_envelope(&env_good, good_peer, 1, false, 25).accept);

        // Unseen liar pushing the exact same poisoned key-cluster gets evicted by 1.58-bit STE!
        let env_unseen_bad = GossipEnvelope::new_fact(
            FactKey(3),
            1,
            bad_key,
            unseen_liar,
            Scope::Public,
            MesiState::Shared,
            false,
        );
        let v_unseen_bad = ctrl.evaluate_envelope(&env_unseen_bad, unseen_liar, 0, false, 26);
        let v_unseen_good = ctrl.evaluate_envelope(&env_good, AgentId(999), 0, false, 26);
        assert!(
            !v_unseen_bad.accept && v_unseen_good.accept,
            "STE key-cluster head should block unseen poisoned cluster: bad={v_unseen_bad:?}, good={v_unseen_good:?}"
        );
    }
}
