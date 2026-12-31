//! Compact zero-dependency binary L1 LL/SC monitor (`<state>.llsc`).
//!
//! Combines ARM64-style Load-Linked / Store-Conditional (`post-read` / 1-time `deny` `pre-edit`)
//! with MESI contract read-receipt mirroring and 1.58-bit `BitPointer` structural fingerprinting.
//!
//! Hooks read ONLY `<state>.llsc` under a bounded `try_lock` (150 ms max deadline), avoiding full
//! `state.smsh` deserialization and unrelated file hashing so `pre-edit` stays under 3 ms even
//! with 3,000+ facts in the mesh.

use std::fs::{File, OpenOptions};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use sense_mesh_core::{BIT_KEY_BYTES, encode_bit_key, fnv1a_32, fnv1a_64, hash_text_64};

const LLSC_MAGIC: [u8; 4] = *b"LLSC";
const LLSC_VERSION: u8 = 2;

const MAX_FILE_RESERVATIONS: usize = 512;
const MAX_CONTRACT_MIRRORS: usize = 1_024;
const MAX_BOUND_FILES: usize = 4_096;
const MAX_SESSION_SHOWN: usize = 2_048;
const MAX_CAUSAL_NOTICES: usize = 256;
const MAX_SNIPPET_BYTES: usize = 200;
const MAX_READ_BYTES_FOR_HASH: usize = 2 * 1024 * 1024;

pub const HOOK_LOCK_TIMEOUT: Duration = Duration::from_millis(150);
pub const HOOK_LOCK_POLL: Duration = Duration::from_millis(5);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum MirrorStatus {
    Live = 0,
    Superseded = 1,
    Retracted = 2,
    ScopeRevoked = 3,
}

impl MirrorStatus {
    fn from_u8(v: u8) -> Option<Self> {
        match v {
            0 => Some(Self::Live),
            1 => Some(Self::Superseded),
            2 => Some(Self::Retracted),
            3 => Some(Self::ScopeRevoked),
            _ => None,
        }
    }
}

#[derive(Clone, Debug)]
pub struct FileReservation {
    pub session_id: String,
    pub canonical_path: String,
    pub mtime_ns: u128,
    pub file_size: u64,
    pub content_hash: u64,
    pub norm_code_hash: u64,
    pub bit_key: [u8; BIT_KEY_BYTES],
    pub shown_hash: u64,
    pub last_seq: u64,
}

#[derive(Clone, Debug)]
pub struct ContractMirror {
    pub session_id: String,
    pub agent_id: u32,
    pub fact_key_hash: u64,
    pub fact_key_name: String,
    pub read_epoch: u64,
    pub current_epoch: u64,
    pub status: MirrorStatus,
    pub summary_snippet: String,
    pub bound_canonical_path: String,
    pub bound_mtime_ns: u128,
    pub bound_size: u64,
    pub bound_hash: u64,
    pub bound_norm_hash: u64,
    pub bound_bit_key: [u8; BIT_KEY_BYTES],
    pub shown_epoch: u64,
    pub shown_file_hash: u64,
    pub last_seq: u64,
}

#[derive(Clone, Debug)]
pub struct BoundFileMirror {
    pub bound_canonical_path: String,
    pub fact_key_hash: u64,
    pub fact_key_name: String,
    pub current_epoch: u64,
    pub bound_mtime_ns: u128,
    pub bound_size: u64,
    pub bound_hash: u64,
    pub bound_norm_hash: u64,
    pub bound_bit_key: [u8; BIT_KEY_BYTES],
    pub last_seq: u64,
}

#[derive(Clone, Debug)]
pub struct SessionShownEntry {
    pub session_id: String,
    pub fact_key_hash: u64,
    pub shown_epoch: u64,
    pub shown_file_hash: u64,
    pub last_seq: u64,
}

#[derive(Clone, Debug)]
pub struct CausalNotice {
    pub target_canonical_path: String,
    pub source_canonical_path: String,
    pub source_content_hash: u64,
    pub editor_session_id: String,
    pub symbols_summary: String,
    pub last_seq: u64,
}

#[derive(Clone, Debug, Default)]
pub struct LlscMonitor {
    pub seq: u64,
    pub file_reservations: Vec<FileReservation>,
    pub contract_mirrors: Vec<ContractMirror>,
    pub bound_files: Vec<BoundFileMirror>,
    pub session_shown: Vec<SessionShownEntry>,
    pub causal_notices: Vec<CausalNotice>,
}

#[derive(Clone, Debug)]
pub struct FileFingerprint {
    pub mtime_ns: u128,
    pub file_size: u64,
    pub content_hash: u64,
    pub norm_code_hash: u64,
    pub bit_key: [u8; BIT_KEY_BYTES],
}

pub fn llsc_path_for(state_path: &Path) -> PathBuf {
    let mut os = state_path.as_os_str().to_os_string();
    os.push(".llsc");
    PathBuf::from(os)
}

pub fn llsc_lock_path_for(state_path: &Path) -> PathBuf {
    let mut os = state_path.as_os_str().to_os_string();
    os.push(".llsc.lock");
    PathBuf::from(os)
}

/// Acquire an exclusive OS lock via non-blocking `try_lock()` polling up to `timeout`.
/// Returns `Ok(None)` cleanly if the lock stays busy past the deadline (never hangs hooks).
pub fn try_lock_with_timeout(
    lock_path: &Path,
    timeout: Duration,
    poll: Duration,
) -> Result<Option<File>, String> {
    if let Some(parent) = lock_path.parent()
        && !parent.as_os_str().is_empty()
    {
        std::fs::create_dir_all(parent)
            .map_err(|e| format!("failed to create lock dir: {e}"))?;
    }
    let file = OpenOptions::new()
        .create(true)
        .read(true)
        .write(true)
        .truncate(false)
        .open(lock_path)
        .map_err(|e| format!("failed to open lock {}: {e}", lock_path.display()))?;

    let deadline = Instant::now() + timeout;
    loop {
        match file.try_lock() {
            Ok(()) => return Ok(Some(file)),
            Err(_) => {
                let now = Instant::now();
                if now >= deadline {
                    return Ok(None);
                }
                let rem = deadline.saturating_duration_since(now);
                std::thread::sleep(poll.min(rem));
            }
        }
    }
}

/// Acquire an exclusive lock on `<state>.llsc.lock` with a bounded timeout, load `LlscMonitor`,
/// run `f`, and save atomically if `f` returned `(val, true)`.
pub fn with_try_locked_llsc<T, F>(
    state_path: &Path,
    timeout: Duration,
    f: F,
) -> Result<Option<T>, String>
where
    F: FnOnce(&mut LlscMonitor) -> (T, bool),
{
    let lock_path = llsc_lock_path_for(state_path);
    let Some(lock_file) = try_lock_with_timeout(&lock_path, timeout, HOOK_LOCK_POLL)? else {
        return Ok(None);
    };
    let path = llsc_path_for(state_path);
    let mut mon = LlscMonitor::load_or_default(&path);
    let (val, dirty) = f(&mut mon);
    if dirty {
        let _ = mon.save_atomic(&path);
    }
    let _ = lock_file.unlock();
    Ok(Some(val))
}

/// Acquire a blocking exclusive lock on `<state>.llsc.lock` (used from MCP tool calls while
/// synchronizing contract mirrors after `mesh_put`/`mesh_get`/`mesh_retract`).
pub fn with_locked_llsc<T, F>(state_path: &Path, f: F) -> Result<T, String>
where
    F: FnOnce(&mut LlscMonitor) -> (T, bool),
{
    let lock_path = llsc_lock_path_for(state_path);
    if let Some(parent) = lock_path.parent()
        && !parent.as_os_str().is_empty()
    {
        std::fs::create_dir_all(parent)
            .map_err(|e| format!("failed to create lock dir: {e}"))?;
    }
    let lock_file = OpenOptions::new()
        .create(true)
        .read(true)
        .write(true)
        .truncate(false)
        .open(&lock_path)
        .map_err(|e| format!("failed to open llsc lock {}: {e}", lock_path.display()))?;
    lock_file
        .lock()
        .map_err(|e| format!("failed to lock llsc {}: {e}", lock_path.display()))?;

    let path = llsc_path_for(state_path);
    let mut mon = LlscMonitor::load_or_default(&path);
    let (val, dirty) = f(&mut mon);
    if dirty {
        mon.save_atomic(&path)?;
    }
    let _ = lock_file.unlock();
    Ok(val)
}

/// Hash raw bytes after collapsing all ASCII whitespace runs and trimming empty lines.
///
/// Whitespace-only edits (blank lines, indentation, CRLF vs LF) produce the exact same
/// `norm_code_hash`, yielding 0 false positives in `pre-edit`.
pub fn normalized_code_hash(bytes: &[u8]) -> u64 {
    let mut h: u64 = 0xcbf2_9ce4_8422_2325;
    let mut in_ws = true;
    let mut pending_space = false;
    for &b in bytes {
        if b.is_ascii_whitespace() {
            if !in_ws {
                pending_space = true;
                in_ws = true;
            }
        } else {
            if pending_space {
                h ^= u64::from(b' ');
                h = h.wrapping_mul(0x0000_0100_0000_01b3);
                pending_space = false;
            }
            h ^= u64::from(b);
            h = h.wrapping_mul(0x0000_0100_0000_01b3);
            in_ws = false;
        }
    }
    h
}

/// Fast bit-parallel cosine similarity between two 16-byte 1.58-bit `BitPointer`s in `[-1.0, 1.0]`.
pub fn bit_key_cosine_sim(a: &[u8; BIT_KEY_BYTES], b: &[u8; BIT_KEY_BYTES]) -> f32 {
    let mut dot: i32 = 0;
    let mut na: u32 = 0;
    let mut nb: u32 = 0;
    for i in 0..8 {
        let ap = a[i];
        let an = a[i + 8];
        let bp = b[i];
        let bn = b[i + 8];
        let same = (ap & bp).count_ones() + (an & bn).count_ones();
        let opp = (ap & bn).count_ones() + (an & bp).count_ones();
        dot += same as i32 - opp as i32;
        na += ap.count_ones() + an.count_ones();
        nb += bp.count_ones() + bn.count_ones();
    }
    if na == 0 || nb == 0 {
        return 1.0;
    }
    let denom = ((na as f32) * (nb as f32)).sqrt();
    if denom <= 0.0 {
        1.0
    } else {
        ((dot as f32) / denom).clamp(-1.0, 1.0)
    }
}

/// Structural shift percentage in `[0.0, 100.0]` from two 1.58-bit `BitPointer` fingerprints.
pub fn semantic_shift_pct(old_bk: &[u8; BIT_KEY_BYTES], new_bk: &[u8; BIT_KEY_BYTES]) -> f32 {
    let sim = bit_key_cosine_sim(old_bk, new_bk);
    (1.0 - sim).clamp(0.0, 1.0) * 100.0
}

/// Return `true` if `path` (or one of its ancestors) resides inside a git repository (`.git`).
fn has_git_ancestor(path: &Path) -> bool {
    let mut cur = path.parent();
    while let Some(dir) = cur {
        if dir.join(".git").exists() {
            return true;
        }
        cur = dir.parent();
    }
    false
}

/// Deterministic filter for ephemeral, generated, or machine-written artifact paths that should
/// never trigger stale-read denies from raw `post-read` / `post-edit` LL reservations unless
/// explicitly bound via `mesh_put(..., file_path)`.
pub fn is_ephemeral_or_generated_path(path: &str) -> bool {
    let norm = path.replace('\\', "/");

    // 1. Always-ephemeral or generated directory segments (even inside a git workspace).
    const GENERATED_SEGMENTS: &[&str] = &[
        "/.review-tree/",
        "/.git/",
        "/target/",
        "/node_modules/",
        "/dist/",
        "/build/",
        "/.next/",
        "/.cache/",
        "/.pytest_cache/",
        "/.ruff_cache/",
        "/.gemini/antigravity-cli/brain/",
    ];
    for seg in GENERATED_SEGMENTS {
        if norm.contains(seg) {
            return true;
        }
    }
    for comp in norm.split('/') {
        if comp.starts_with(".basal") || comp.starts_with(".sense") {
            return true;
        }
    }

    // 2. Generated coverage, profile, log, temp, and lock files.
    if let Some(fname) = norm.rsplit('/').next() {
        let lower = fname.to_ascii_lowercase();
        if lower == "coverage.out"
            || lower.ends_with(".cov")
            || lower.ends_with(".prof")
            || lower.ends_with(".log")
            || lower.ends_with(".tmp")
            || lower.ends_with(".lock")
        {
            return true;
        }
    }

    // 3. OS scratch/temp prefixes outside any git workspace.
    const TEMP_PREFIXES: &[&str] = &[
        "/tmp/",
        "/private/tmp/",
        "/var/folders/",
        "/private/var/folders/",
    ];
    TEMP_PREFIXES.iter().any(|p| norm.starts_with(p)) && !has_git_ancestor(Path::new(path))
}

/// Resolve the repository/workspace root for `path` by walking up from its parent directory
/// to the nearest ancestor containing `.git` (file or directory). Falls back to `path.parent()`
/// (or `path` itself if it has no parent).
pub fn workspace_scope_for(path: &Path) -> PathBuf {
    let start = path.parent().unwrap_or(path);
    let mut cur = Some(start);
    while let Some(dir) = cur {
        if dir.join(".git").exists() {
            return dir.to_path_buf();
        }
        cur = dir.parent();
    }
    start.to_path_buf()
}

pub fn file_meta_stat(path: &Path) -> Option<(u128, u64)> {
    let meta = std::fs::metadata(path).ok()?;
    if !meta.is_file() {
        return None;
    }
    let mtime_ns = meta
        .modified()
        .ok()
        .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
        .map_or(0, |d| d.as_nanos());
    Some((mtime_ns, meta.len()))
}

pub fn fingerprint_file(path: &Path) -> Option<FileFingerprint> {
    let (mtime_ns, file_size) = file_meta_stat(path)?;
    if file_size as usize > MAX_READ_BYTES_FOR_HASH {
        return None;
    }
    let bytes = std::fs::read(path).ok()?;
    let content_hash = fnv1a_64(&bytes);
    let norm_code_hash = normalized_code_hash(&bytes);
    let text = String::from_utf8_lossy(&bytes);
    let bit_key = encode_bit_key(&hash_text_64(&text));
    Some(FileFingerprint {
        mtime_ns,
        file_size,
        content_hash,
        norm_code_hash,
        bit_key,
    })
}

pub fn truncate_snippet(s: &str) -> String {
    let trimmed = s.trim();
    if trimmed.len() <= MAX_SNIPPET_BYTES {
        return trimmed.to_string();
    }
    let mut end = MAX_SNIPPET_BYTES;
    while end > 0 && !trimmed.is_char_boundary(end) {
        end -= 1;
    }
    format!("{}...", &trimmed[..end])
}

impl LlscMonitor {
    fn next_seq(&mut self) -> u64 {
        self.seq = self.seq.saturating_add(1);
        self.seq
    }

    fn is_explicitly_bound(&self, canonical_path: &str) -> bool {
        self.bound_files
            .iter()
            .any(|b| b.bound_canonical_path == canonical_path)
            || self
                .contract_mirrors
                .iter()
                .any(|m| m.bound_canonical_path == canonical_path)
    }

    /// Record or refresh a raw LL `FileReservation`. Returns `true` if state changed.
    /// Skips ephemeral/generated artifact paths unless explicitly bound to a contract.
    pub fn record_file_read(
        &mut self,
        session_id: &str,
        canonical_path: &str,
        fp: &FileFingerprint,
    ) -> bool {
        if is_ephemeral_or_generated_path(canonical_path)
            && !self.is_explicitly_bound(canonical_path)
        {
            return false;
        }
        let seq = self.next_seq();
        if let Some(existing) = self
            .file_reservations
            .iter_mut()
            .find(|r| r.session_id == session_id && r.canonical_path == canonical_path)
        {
            existing.mtime_ns = fp.mtime_ns;
            existing.file_size = fp.file_size;
            existing.content_hash = fp.content_hash;
            existing.norm_code_hash = fp.norm_code_hash;
            existing.bit_key = fp.bit_key;
            existing.shown_hash = 0;
            existing.last_seq = seq;
            return true;
        }
        if self.file_reservations.len() >= MAX_FILE_RESERVATIONS
            && let Some((evict_idx, _)) = self
                .file_reservations
                .iter()
                .enumerate()
                .min_by_key(|(_, r)| r.last_seq)
        {
            self.file_reservations.swap_remove(evict_idx);
        }
        self.file_reservations.push(FileReservation {
            session_id: session_id.to_string(),
            canonical_path: canonical_path.to_string(),
            mtime_ns: fp.mtime_ns,
            file_size: fp.file_size,
            content_hash: fp.content_hash,
            norm_code_hash: fp.norm_code_hash,
            bit_key: fp.bit_key,
            shown_hash: 0,
            last_seq: seq,
        });
        true
    }

    /// Record 1-hop cross-file caller notices emitted after `editor_session_id` modified
    /// `source_canonical_path` (at `source_content_hash`), so sibling sessions editing any
    /// downstream `caller_path` receive a 1-time contract-verification alert in `< 3 ms`.
    pub fn record_causal_impacts(
        &mut self,
        editor_session_id: &str,
        source_canonical_path: &str,
        source_content_hash: u64,
        callers: &[(String, String)],
    ) -> bool {
        if callers.is_empty() || is_ephemeral_or_generated_path(source_canonical_path) {
            return false;
        }
        let mut changed = false;
        for (caller_path, syms) in callers {
            if caller_path == source_canonical_path || is_ephemeral_or_generated_path(caller_path) {
                continue;
            }
            let seq = self.next_seq();
            let summary = truncate_snippet(syms);
            if let Some(existing) = self.causal_notices.iter_mut().find(|n| {
                n.target_canonical_path == *caller_path
                    && n.source_canonical_path == source_canonical_path
            }) {
                existing.source_content_hash = source_content_hash;
                existing.editor_session_id = editor_session_id.to_string();
                existing.symbols_summary = summary;
                existing.last_seq = seq;
                changed = true;
                continue;
            }
            if self.causal_notices.len() >= MAX_CAUSAL_NOTICES
                && let Some((evict_idx, _)) = self
                    .causal_notices
                    .iter()
                    .enumerate()
                    .min_by_key(|(_, n)| n.last_seq)
            {
                self.causal_notices.swap_remove(evict_idx);
            }
            self.causal_notices.push(CausalNotice {
                target_canonical_path: caller_path.clone(),
                source_canonical_path: source_canonical_path.to_string(),
                source_content_hash,
                editor_session_id: editor_session_id.to_string(),
                symbols_summary: summary,
                last_seq: seq,
            });
            changed = true;
        }
        changed
    }

    #[allow(clippy::too_many_arguments)]
    pub fn record_contract_read(
        &mut self,
        session_id: &str,
        agent_id: u32,
        fact_key_hash: u64,
        fact_key_name: &str,
        epoch: u64,
        summary_snippet: &str,
        bound_path: Option<&str>,
        bound_fp: Option<&FileFingerprint>,
    ) {
        let seq = self.next_seq();
        let bp = bound_path.unwrap_or("");
        let (bm, bs, bh, bn, bbk) = match bound_fp {
            Some(fp) => (
                fp.mtime_ns,
                fp.file_size,
                fp.content_hash,
                fp.norm_code_hash,
                fp.bit_key,
            ),
            None => (0, 0, 0, 0, [0u8; BIT_KEY_BYTES]),
        };

        if let Some(existing) = self
            .contract_mirrors
            .iter_mut()
            .find(|m| m.session_id == session_id && m.fact_key_hash == fact_key_hash)
        {
            existing.agent_id = agent_id;
            existing.fact_key_name = fact_key_name.to_string();
            existing.read_epoch = epoch;
            existing.current_epoch = epoch;
            existing.status = MirrorStatus::Live;
            existing.summary_snippet = truncate_snippet(summary_snippet);
            existing.bound_canonical_path = bp.to_string();
            existing.bound_mtime_ns = bm;
            existing.bound_size = bs;
            existing.bound_hash = bh;
            existing.bound_norm_hash = bn;
            existing.bound_bit_key = bbk;
            existing.shown_epoch = 0;
            existing.shown_file_hash = 0;
            existing.last_seq = seq;
            return;
        }
        if self.contract_mirrors.len() >= MAX_CONTRACT_MIRRORS
            && let Some((evict_idx, _)) = self
                .contract_mirrors
                .iter()
                .enumerate()
                .min_by_key(|(_, m)| m.last_seq)
        {
            self.contract_mirrors.swap_remove(evict_idx);
        }
        self.contract_mirrors.push(ContractMirror {
            session_id: session_id.to_string(),
            agent_id,
            fact_key_hash,
            fact_key_name: fact_key_name.to_string(),
            read_epoch: epoch,
            current_epoch: epoch,
            status: MirrorStatus::Live,
            summary_snippet: truncate_snippet(summary_snippet),
            bound_canonical_path: bp.to_string(),
            bound_mtime_ns: bm,
            bound_size: bs,
            bound_hash: bh,
            bound_norm_hash: bn,
            bound_bit_key: bbk,
            shown_epoch: 0,
            shown_file_hash: 0,
            last_seq: seq,
        });
    }

    /// Propagate a `mesh_put` supersede/scope update into all mirrored contract receipts
    /// and update the optional bound-file index.
    #[allow(clippy::too_many_arguments)]
    pub fn on_contract_put<F>(
        &mut self,
        fact_key_hash: u64,
        fact_key_name: &str,
        new_epoch: u64,
        new_text: &str,
        bound_path: Option<&str>,
        bound_fp: Option<&FileFingerprint>,
        can_agent_read: F,
    ) where
        F: Fn(u32) -> bool,
    {
        let snippet = truncate_snippet(new_text);
        let seq = self.next_seq();
        for m in &mut self.contract_mirrors {
            if m.fact_key_hash != fact_key_hash {
                continue;
            }
            if m.read_epoch < new_epoch {
                m.current_epoch = new_epoch;
                if can_agent_read(m.agent_id) {
                    m.status = MirrorStatus::Superseded;
                    m.summary_snippet = snippet.clone();
                } else {
                    m.status = MirrorStatus::ScopeRevoked;
                    m.summary_snippet.clear();
                }
            }
            if let (Some(bp), Some(fp)) = (bound_path, bound_fp) {
                m.bound_canonical_path = bp.to_string();
                m.bound_mtime_ns = fp.mtime_ns;
                m.bound_size = fp.file_size;
                m.bound_hash = fp.content_hash;
                m.bound_norm_hash = fp.norm_code_hash;
                m.bound_bit_key = fp.bit_key;
            }
            m.last_seq = seq;
        }

        if let (Some(bp), Some(fp)) = (bound_path, bound_fp) {
            if let Some(existing) = self
                .bound_files
                .iter_mut()
                .find(|b| b.fact_key_hash == fact_key_hash)
            {
                existing.bound_canonical_path = bp.to_string();
                existing.fact_key_name = fact_key_name.to_string();
                existing.current_epoch = new_epoch;
                existing.bound_mtime_ns = fp.mtime_ns;
                existing.bound_size = fp.file_size;
                existing.bound_hash = fp.content_hash;
                existing.bound_norm_hash = fp.norm_code_hash;
                existing.bound_bit_key = fp.bit_key;
                existing.last_seq = seq;
            } else {
                if self.bound_files.len() >= MAX_BOUND_FILES
                    && let Some((evict_idx, _)) = self
                        .bound_files
                        .iter()
                        .enumerate()
                        .min_by_key(|(_, b)| b.last_seq)
                {
                    self.bound_files.swap_remove(evict_idx);
                }
                self.bound_files.push(BoundFileMirror {
                    bound_canonical_path: bp.to_string(),
                    fact_key_hash,
                    fact_key_name: fact_key_name.to_string(),
                    current_epoch: new_epoch,
                    bound_mtime_ns: fp.mtime_ns,
                    bound_size: fp.file_size,
                    bound_hash: fp.content_hash,
                    bound_norm_hash: fp.norm_code_hash,
                    bound_bit_key: fp.bit_key,
                    last_seq: seq,
                });
            }
        }
    }

    /// Propagate a `mesh_retract` into all mirrored contract receipts and remove bound-file entries.
    pub fn on_contract_retract(&mut self, fact_key_hash: u64, tomb_epoch: u64) {
        let seq = self.next_seq();
        for m in &mut self.contract_mirrors {
            if m.fact_key_hash == fact_key_hash {
                m.current_epoch = tomb_epoch;
                m.status = MirrorStatus::Retracted;
                m.summary_snippet.clear();
                m.last_seq = seq;
            }
        }
        self.bound_files.retain(|b| b.fact_key_hash != fact_key_hash);
    }

    fn has_fresh_reservation(
        reservations: &[FileReservation],
        session_id: &str,
        canonical_path: &str,
        fp: &FileFingerprint,
    ) -> bool {
        reservations.iter().any(|r| {
            r.session_id == session_id
                && r.canonical_path == canonical_path
                && (r.content_hash == fp.content_hash || r.norm_code_hash == fp.norm_code_hash)
        })
    }

    fn get_session_shown(&self, session_id: &str, fact_key_hash: u64) -> (u64, u64) {
        self.session_shown
            .iter()
            .find(|e| e.session_id == session_id && e.fact_key_hash == fact_key_hash)
            .map_or((0, 0), |e| (e.shown_epoch, e.shown_file_hash))
    }

    fn set_session_shown(
        &mut self,
        session_id: &str,
        fact_key_hash: u64,
        shown_epoch: Option<u64>,
        shown_file_hash: Option<u64>,
    ) {
        let seq = self.next_seq();
        if let Some(existing) = self
            .session_shown
            .iter_mut()
            .find(|e| e.session_id == session_id && e.fact_key_hash == fact_key_hash)
        {
            if let Some(ep) = shown_epoch {
                existing.shown_epoch = ep;
            }
            if let Some(fh) = shown_file_hash {
                existing.shown_file_hash = fh;
            }
            existing.last_seq = seq;
            return;
        }
        if self.session_shown.len() >= MAX_SESSION_SHOWN
            && let Some((evict_idx, _)) = self
                .session_shown
                .iter()
                .enumerate()
                .min_by_key(|(_, e)| e.last_seq)
        {
            self.session_shown.swap_remove(evict_idx);
        }
        self.session_shown.push(SessionShownEntry {
            session_id: session_id.to_string(),
            fact_key_hash,
            shown_epoch: shown_epoch.unwrap_or(0),
            shown_file_hash: shown_file_hash.unwrap_or(0),
            last_seq: seq,
        });
    }

    /// Store-Conditional (`pre-edit`) check for a single `session_id` + `agent_name` + optional `target_file`.
    ///
    /// Inspects ONLY this session's `file_reservations` (scoped to `target_file`'s workspace),
    /// matching `contract_mirrors` (by `session_id` OR agent-level `agent_name` from MCP), and any
    /// `bound_files` matching `target_file`. Tracks per-session shown state so multiple windows
    /// sharing one `--agent` never silence each other's 1-time `deny`.
    pub fn check_pre_edit(
        &mut self,
        session_id: &str,
        agent_name: &str,
        target_canonical_file: Option<&str>,
    ) -> (Vec<String>, bool) {
        let mut warnings = Vec::new();
        let mut dirty = false;
        let target_scope = target_canonical_file.map(|tf| workspace_scope_for(Path::new(tf)));

        // Auto-prune any stale ephemeral/generated raw file reservations (e.g. `.review-tree/`)
        // loaded from older `.llsc` files, preserving any explicitly contract-bound paths.
        let before_res = self.file_reservations.len();
        let bound_paths: Vec<String> = self
            .bound_files
            .iter()
            .map(|b| b.bound_canonical_path.clone())
            .chain(
                self.contract_mirrors
                    .iter()
                    .filter(|m| !m.bound_canonical_path.is_empty())
                    .map(|m| m.bound_canonical_path.clone()),
            )
            .collect();
        self.file_reservations.retain(|r| {
            !is_ephemeral_or_generated_path(&r.canonical_path)
                || bound_paths.iter().any(|bp| bp == &r.canonical_path)
        });
        if self.file_reservations.len() != before_res {
            dirty = true;
        }

        // 1. File LL Reservations for this session (zero-effort auto-tracking via post-read/post-edit).
        // When `target_canonical_file` is known, scope raw file reservations to the same workspace
        // (plus exact target match) so edits in repo B never trigger false denies or consume
        // `shown_hash` for changed files in repo A.
        for res in &mut self.file_reservations {
            if res.session_id != session_id {
                continue;
            }
            let p = Path::new(&res.canonical_path);
            if let (Some(tf), Some(t_scope)) = (target_canonical_file, target_scope.as_deref())
                && res.canonical_path != tf
                && (!p.starts_with(t_scope) || workspace_scope_for(p) != t_scope)
            {
                continue;
            }
            let Some((mtime_ns, file_size)) = file_meta_stat(p) else {
                continue;
            };
            if mtime_ns == res.mtime_ns && file_size == res.file_size {
                // Fast path: 0 bytes of file I/O
                continue;
            }
            let Some(fp) = fingerprint_file(p) else {
                continue;
            };
            if fp.content_hash == res.content_hash {
                // `touch` or identical checkout: silently refresh mtime, 0 false positives
                res.mtime_ns = fp.mtime_ns;
                res.file_size = fp.file_size;
                dirty = true;
                continue;
            }
            if fp.norm_code_hash == res.norm_code_hash {
                // Whitespace / blank-line / formatting-only change: silently refresh, 0 false positives
                res.mtime_ns = fp.mtime_ns;
                res.file_size = fp.file_size;
                res.content_hash = fp.content_hash;
                dirty = true;
                continue;
            }
            // Real code change detected!
            let shift = semantic_shift_pct(&res.bit_key, &fp.bit_key);
            if fp.content_hash != res.shown_hash {
                res.shown_hash = fp.content_hash;
                dirty = true;
                warnings.push(format!(
                    "[FILE CHANGED] {} changed since you read it (semantic_shift: {:.1}%). Re-read before editing.",
                    res.canonical_path, shift
                ));
            }
        }

        // 2. Contract Read-Receipt Mirrors for this session (or agent-level MCP mirror when IDE
        // passes a conversation UUID to pre-edit while MCP recorded receipts under `agent_name`).
        // Prefer exact session match over agent-level fallback for the same `fact_key_hash`.
        let mut matched_indices: Vec<usize> = Vec::new();
        let mut seen_fk_hashes: Vec<u64> = Vec::new();
        for (idx, m) in self.contract_mirrors.iter().enumerate() {
            if m.session_id == session_id {
                matched_indices.push(idx);
                seen_fk_hashes.push(m.fact_key_hash);
            }
        }
        if !agent_name.is_empty() && agent_name != session_id {
            for (idx, m) in self.contract_mirrors.iter().enumerate() {
                if m.session_id == agent_name && !seen_fk_hashes.contains(&m.fact_key_hash) {
                    matched_indices.push(idx);
                    seen_fk_hashes.push(m.fact_key_hash);
                }
            }
        }

        let mut shown_updates: Vec<(u64, Option<u64>, Option<u64>)> = Vec::new();
        for idx in matched_indices {
            let fk_hash = self.contract_mirrors[idx].fact_key_hash;
            let is_exact_session = self.contract_mirrors[idx].session_id == session_id;
            let (sess_ep, sess_fh) = self.get_session_shown(session_id, fk_hash);
            let m = &mut self.contract_mirrors[idx];
            let effective_shown_epoch = if is_exact_session {
                m.shown_epoch.max(sess_ep)
            } else {
                sess_ep
            };
            let effective_shown_file_hash = if is_exact_session {
                if sess_fh != 0 { sess_fh } else { m.shown_file_hash }
            } else {
                sess_fh
            };

            match m.status {
                MirrorStatus::Superseded => {
                    if m.current_epoch > m.read_epoch && m.current_epoch != effective_shown_epoch {
                        if is_exact_session {
                            m.shown_epoch = m.current_epoch;
                        }
                        shown_updates.push((fk_hash, Some(m.current_epoch), None));
                        dirty = true;
                        warnings.push(format!(
                            "[STALE] {} updated ep {} -> {}: {}",
                            m.fact_key_name, m.read_epoch, m.current_epoch, m.summary_snippet
                        ));
                    }
                }
                MirrorStatus::Retracted => {
                    if m.current_epoch != effective_shown_epoch {
                        if is_exact_session {
                            m.shown_epoch = m.current_epoch;
                        }
                        shown_updates.push((fk_hash, Some(m.current_epoch), None));
                        dirty = true;
                        warnings.push(format!(
                            "[RETRACTED] {} (you read ep {}) was retracted",
                            m.fact_key_name, m.read_epoch
                        ));
                    }
                }
                MirrorStatus::ScopeRevoked => {
                    if m.current_epoch != effective_shown_epoch {
                        if is_exact_session {
                            m.shown_epoch = m.current_epoch;
                        }
                        shown_updates.push((fk_hash, Some(m.current_epoch), None));
                        dirty = true;
                        warnings.push(format!(
                            "[SCOPE REVOKED] {} (you read ep {}) is no longer readable",
                            m.fact_key_name, m.read_epoch
                        ));
                    }
                }
                MirrorStatus::Live => {}
            }

            // Check bound file on disk ONLY for matched mirrored contracts
            if !m.bound_canonical_path.is_empty() && m.status == MirrorStatus::Live {
                let bp = Path::new(&m.bound_canonical_path);
                if let Some((mtime_ns, file_size)) = file_meta_stat(bp)
                    && (mtime_ns != m.bound_mtime_ns || file_size != m.bound_size)
                    && let Some(fp) = fingerprint_file(bp)
                {
                    if fp.content_hash == m.bound_hash {
                        m.bound_mtime_ns = fp.mtime_ns;
                        m.bound_size = fp.file_size;
                        dirty = true;
                    } else if fp.norm_code_hash == m.bound_norm_hash {
                        m.bound_mtime_ns = fp.mtime_ns;
                        m.bound_size = fp.file_size;
                        m.bound_hash = fp.content_hash;
                        dirty = true;
                    } else if !Self::has_fresh_reservation(
                        &self.file_reservations,
                        session_id,
                        &m.bound_canonical_path,
                        &fp,
                    ) && fp.content_hash != effective_shown_file_hash
                    {
                        let shift = semantic_shift_pct(&m.bound_bit_key, &fp.bit_key);
                        if is_exact_session {
                            m.shown_file_hash = fp.content_hash;
                        }
                        shown_updates.push((fk_hash, None, Some(fp.content_hash)));
                        dirty = true;
                        warnings.push(format!(
                            "[FILE CHANGED] {} bound file changed on disk: {} (semantic_shift: {:.1}%)",
                            m.fact_key_name, m.bound_canonical_path, shift
                        ));
                    }
                }
            }
        }
        for (fk_hash, ep, fh) in shown_updates {
            self.set_session_shown(session_id, fk_hash, ep, fh);
        }

        // 3. If target_file is being edited directly and is bound to a contract, check only that file.
        // Skip if this session's own FileReservation already matches the file on disk (owner self-edit
        // or re-read), and track 1-time denies per session without clobbering global `b.bound_hash`.
        if let Some(tf) = target_canonical_file {
            let mut bound_shown_updates: Vec<(u64, u64)> = Vec::new();
            for b_idx in 0..self.bound_files.len() {
                if self.bound_files[b_idx].bound_canonical_path != tf {
                    continue;
                }
                let fk_hash = self.bound_files[b_idx].fact_key_hash;
                let already_mirrored = self.contract_mirrors.iter().any(|m| {
                    (m.session_id == session_id
                        || (!agent_name.is_empty() && m.session_id == agent_name))
                        && m.fact_key_hash == fk_hash
                });
                if already_mirrored {
                    continue;
                }
                let bp = Path::new(&self.bound_files[b_idx].bound_canonical_path);
                let Some((mtime_ns, file_size)) = file_meta_stat(bp) else {
                    continue;
                };
                if mtime_ns == self.bound_files[b_idx].bound_mtime_ns
                    && file_size == self.bound_files[b_idx].bound_size
                {
                    continue;
                }
                let Some(fp) = fingerprint_file(bp) else {
                    continue;
                };
                if fp.content_hash == self.bound_files[b_idx].bound_hash {
                    self.bound_files[b_idx].bound_mtime_ns = fp.mtime_ns;
                    self.bound_files[b_idx].bound_size = fp.file_size;
                    dirty = true;
                    continue;
                }
                if fp.norm_code_hash == self.bound_files[b_idx].bound_norm_hash {
                    self.bound_files[b_idx].bound_mtime_ns = fp.mtime_ns;
                    self.bound_files[b_idx].bound_size = fp.file_size;
                    self.bound_files[b_idx].bound_hash = fp.content_hash;
                    dirty = true;
                    continue;
                }
                // If this session already has an up-to-date LL FileReservation for `tf`
                // (e.g. owner just edited via post-edit or freshly re-read via post-read),
                // do NOT emit `[BOUND FILE DIRTY]` and do NOT touch global `b.bound_hash`.
                if Self::has_fresh_reservation(&self.file_reservations, session_id, tf, &fp) {
                    continue;
                }
                let (_, prev_shown_fh) = self.get_session_shown(session_id, fk_hash);
                if fp.content_hash != prev_shown_fh {
                    let b = &self.bound_files[b_idx];
                    let shift = semantic_shift_pct(&b.bound_bit_key, &fp.bit_key);
                    bound_shown_updates.push((fk_hash, fp.content_hash));
                    dirty = true;
                    warnings.push(format!(
                        "[BOUND FILE DIRTY] {} (ep {}) bound to {} changed on disk (semantic_shift: {:.1}%)",
                        b.fact_key_name, b.current_epoch, b.bound_canonical_path, shift
                    ));
                }
            }
            for (fk_hash, fh) in bound_shown_updates {
                self.set_session_shown(session_id, fk_hash, None, Some(fh));
            }
        }

        // 4. Cross-File Causal Upstream Notices (scalpel x sense-mesh integration):
        // Warn once when another session modified an upstream file whose public symbols are
        // called/referenced by `target_canonical_file`, unless this session already read the
        // latest version of that upstream file.
        if let Some(tf) = target_canonical_file {
            let mut causal_shown_updates: Vec<(u64, u64)> = Vec::new();
            for idx in 0..self.causal_notices.len() {
                if self.causal_notices[idx].target_canonical_path != tf {
                    continue;
                }
                if self.causal_notices[idx].editor_session_id == session_id {
                    continue;
                }
                let src_path = &self.causal_notices[idx].source_canonical_path;
                let src_hash = self.causal_notices[idx].source_content_hash;
                let already_read_fresh = self.file_reservations.iter().any(|r| {
                    r.session_id == session_id
                        && r.canonical_path == *src_path
                        && r.content_hash == src_hash
                });
                if already_read_fresh {
                    continue;
                }
                let key_str = format!("causal:{src_path}:{tf}");
                let causal_key = fnv1a_64(key_str.as_bytes());
                let (_, prev_shown_fh) = self.get_session_shown(session_id, causal_key);
                if src_hash != prev_shown_fh {
                    let syms = &self.causal_notices[idx].symbols_summary;
                    let sym_label = if syms.is_empty() { "contract" } else { syms.as_str() };
                    causal_shown_updates.push((causal_key, src_hash));
                    dirty = true;
                    warnings.push(format!(
                        "[CAUSAL UPSTREAM CHANGED] {src_path} (symbols: {sym_label}) was modified by another session and is referenced by {tf}. Re-read {src_path} to verify contract compatibility before editing."
                    ));
                }
            }
            for (ck, fh) in causal_shown_updates {
                self.set_session_shown(session_id, ck, None, Some(fh));
            }
        }

        (warnings, dirty)
    }

    /// Count active stale contract/file items for `session_id` (and agent-level MCP mirrors)
    /// without marking them shown.
    pub fn peek_session_stale_count(&self, session_id: &str, agent_name: &str) -> usize {
        let mut count = 0usize;
        let mut seen_fk: Vec<u64> = Vec::new();
        for m in &self.contract_mirrors {
            if m.session_id != session_id
                && (agent_name.is_empty() || m.session_id != agent_name)
            {
                continue;
            }
            if seen_fk.contains(&m.fact_key_hash) {
                continue;
            }
            seen_fk.push(m.fact_key_hash);
            if m.status != MirrorStatus::Live {
                count = count.saturating_add(1);
            }
        }
        for r in &self.file_reservations {
            if r.session_id != session_id {
                continue;
            }
            if is_ephemeral_or_generated_path(&r.canonical_path)
                && !self.is_explicitly_bound(&r.canonical_path)
            {
                continue;
            }
            if let Some((mtime_ns, file_size)) = file_meta_stat(Path::new(&r.canonical_path))
                && (mtime_ns != r.mtime_ns || file_size != r.file_size)
            {
                count = count.saturating_add(1);
            }
        }
        count
    }

    pub fn load_or_default(path: &Path) -> Self {
        let Ok(bytes) = std::fs::read(path) else {
            return Self::default();
        };
        Self::from_bytes(&bytes).unwrap_or_default()
    }

    pub fn save_atomic(&self, path: &Path) -> Result<(), String> {
        if let Some(parent) = path.parent()
            && !parent.as_os_str().is_empty()
        {
            std::fs::create_dir_all(parent)
                .map_err(|e| format!("failed to create llsc dir: {e}"))?;
        }
        let bytes = self.to_bytes();
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |d| d.subsec_nanos());
        let mut tmp_os = path.as_os_str().to_os_string();
        tmp_os.push(format!(".tmp.{}.{nanos}", std::process::id()));
        let tmp = PathBuf::from(tmp_os);
        std::fs::write(&tmp, &bytes).map_err(|e| format!("failed to write llsc tmp: {e}"))?;
        std::fs::rename(&tmp, path).map_err(|e| format!("failed to rename llsc file: {e}"))?;
        Ok(())
    }

    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(
            64 + self.file_reservations.len() * 128
                + self.contract_mirrors.len() * 192
                + self.bound_files.len() * 128,
        );
        out.extend_from_slice(&LLSC_MAGIC);
        out.push(LLSC_VERSION);
        out.push(0u8);
        put_u64(&mut out, self.seq);

        put_u32(&mut out, self.file_reservations.len() as u32);
        for r in &self.file_reservations {
            put_str(&mut out, &r.session_id);
            put_str(&mut out, &r.canonical_path);
            put_u128(&mut out, r.mtime_ns);
            put_u64(&mut out, r.file_size);
            put_u64(&mut out, r.content_hash);
            put_u64(&mut out, r.norm_code_hash);
            out.extend_from_slice(&r.bit_key);
            put_u64(&mut out, r.shown_hash);
            put_u64(&mut out, r.last_seq);
        }

        put_u32(&mut out, self.contract_mirrors.len() as u32);
        for m in &self.contract_mirrors {
            put_str(&mut out, &m.session_id);
            put_u32(&mut out, m.agent_id);
            put_u64(&mut out, m.fact_key_hash);
            put_str(&mut out, &m.fact_key_name);
            put_u64(&mut out, m.read_epoch);
            put_u64(&mut out, m.current_epoch);
            out.push(m.status as u8);
            put_str(&mut out, &m.summary_snippet);
            put_str(&mut out, &m.bound_canonical_path);
            put_u128(&mut out, m.bound_mtime_ns);
            put_u64(&mut out, m.bound_size);
            put_u64(&mut out, m.bound_hash);
            put_u64(&mut out, m.bound_norm_hash);
            out.extend_from_slice(&m.bound_bit_key);
            put_u64(&mut out, m.shown_epoch);
            put_u64(&mut out, m.shown_file_hash);
            put_u64(&mut out, m.last_seq);
        }

        put_u32(&mut out, self.bound_files.len() as u32);
        for b in &self.bound_files {
            put_str(&mut out, &b.bound_canonical_path);
            put_u64(&mut out, b.fact_key_hash);
            put_str(&mut out, &b.fact_key_name);
            put_u64(&mut out, b.current_epoch);
            put_u128(&mut out, b.bound_mtime_ns);
            put_u64(&mut out, b.bound_size);
            put_u64(&mut out, b.bound_hash);
            put_u64(&mut out, b.bound_norm_hash);
            out.extend_from_slice(&b.bound_bit_key);
            put_u64(&mut out, b.last_seq);
        }

        put_u32(&mut out, self.session_shown.len() as u32);
        for s in &self.session_shown {
            put_str(&mut out, &s.session_id);
            put_u64(&mut out, s.fact_key_hash);
            put_u64(&mut out, s.shown_epoch);
            put_u64(&mut out, s.shown_file_hash);
            put_u64(&mut out, s.last_seq);
        }

        put_u32(&mut out, self.causal_notices.len() as u32);
        for c in &self.causal_notices {
            put_str(&mut out, &c.target_canonical_path);
            put_str(&mut out, &c.source_canonical_path);
            put_u64(&mut out, c.source_content_hash);
            put_str(&mut out, &c.editor_session_id);
            put_str(&mut out, &c.symbols_summary);
            put_u64(&mut out, c.last_seq);
        }

        let csum = fnv1a_32(&out);
        out.extend_from_slice(&csum.to_le_bytes());
        out
    }

    pub fn from_bytes(data: &[u8]) -> Option<Self> {
        if data.len() < 14 || data[0..4] != LLSC_MAGIC {
            return None;
        }
        let ver = data[4];
        if ver != 1 && ver != LLSC_VERSION {
            return None;
        }
        let body_len = data.len() - 4;
        let expected = u32::from_le_bytes([
            data[body_len],
            data[body_len + 1],
            data[body_len + 2],
            data[body_len + 3],
        ]);
        if fnv1a_32(&data[..body_len]) != expected {
            return None;
        }

        let mut cur = Cursor {
            buf: &data[..body_len],
            pos: 6,
        };
        let seq = cur.u64()?;

        let n_res = (cur.u32()? as usize).min(MAX_FILE_RESERVATIONS);
        let mut file_reservations = Vec::with_capacity(n_res);
        for _ in 0..n_res {
            let session_id = cur.str_val()?;
            let canonical_path = cur.str_val()?;
            let mtime_ns = cur.u128()?;
            let file_size = cur.u64()?;
            let content_hash = cur.u64()?;
            let norm_code_hash = cur.u64()?;
            let bit_key = cur.bit_key()?;
            let shown_hash = cur.u64()?;
            let last_seq = cur.u64()?;
            file_reservations.push(FileReservation {
                session_id,
                canonical_path,
                mtime_ns,
                file_size,
                content_hash,
                norm_code_hash,
                bit_key,
                shown_hash,
                last_seq,
            });
        }

        let n_mir = (cur.u32()? as usize).min(MAX_CONTRACT_MIRRORS);
        let mut contract_mirrors = Vec::with_capacity(n_mir);
        for _ in 0..n_mir {
            let session_id = cur.str_val()?;
            let agent_id = cur.u32()?;
            let fact_key_hash = cur.u64()?;
            let fact_key_name = cur.str_val()?;
            let read_epoch = cur.u64()?;
            let current_epoch = cur.u64()?;
            let status = MirrorStatus::from_u8(cur.u8()?)?;
            let summary_snippet = cur.str_val()?;
            let bound_canonical_path = cur.str_val()?;
            let bound_mtime_ns = cur.u128()?;
            let bound_size = cur.u64()?;
            let bound_hash = cur.u64()?;
            let bound_norm_hash = cur.u64()?;
            let bound_bit_key = cur.bit_key()?;
            let shown_epoch = cur.u64()?;
            let shown_file_hash = cur.u64()?;
            let last_seq = cur.u64()?;
            contract_mirrors.push(ContractMirror {
                session_id,
                agent_id,
                fact_key_hash,
                fact_key_name,
                read_epoch,
                current_epoch,
                status,
                summary_snippet,
                bound_canonical_path,
                bound_mtime_ns,
                bound_size,
                bound_hash,
                bound_norm_hash,
                bound_bit_key,
                shown_epoch,
                shown_file_hash,
                last_seq,
            });
        }

        let n_bnd = (cur.u32()? as usize).min(MAX_BOUND_FILES);
        let mut bound_files = Vec::with_capacity(n_bnd);
        for _ in 0..n_bnd {
            let bound_canonical_path = cur.str_val()?;
            let fact_key_hash = cur.u64()?;
            let fact_key_name = cur.str_val()?;
            let current_epoch = cur.u64()?;
            let bound_mtime_ns = cur.u128()?;
            let bound_size = cur.u64()?;
            let bound_hash = cur.u64()?;
            let bound_norm_hash = cur.u64()?;
            let bound_bit_key = cur.bit_key()?;
            let last_seq = cur.u64()?;
            bound_files.push(BoundFileMirror {
                bound_canonical_path,
                fact_key_hash,
                fact_key_name,
                current_epoch,
                bound_mtime_ns,
                bound_size,
                bound_hash,
                bound_norm_hash,
                bound_bit_key,
                last_seq,
            });
        }

        let mut session_shown = Vec::new();
        if ver >= 2 && cur.pos < cur.buf.len() {
            let n_sh = (cur.u32()? as usize).min(MAX_SESSION_SHOWN);
            session_shown.reserve(n_sh);
            for _ in 0..n_sh {
                let session_id = cur.str_val()?;
                let fact_key_hash = cur.u64()?;
                let shown_epoch = cur.u64()?;
                let shown_file_hash = cur.u64()?;
                let last_seq = cur.u64()?;
                session_shown.push(SessionShownEntry {
                    session_id,
                    fact_key_hash,
                    shown_epoch,
                    shown_file_hash,
                    last_seq,
                });
            }
        }

        let mut causal_notices = Vec::new();
        if ver >= 2 && cur.pos < cur.buf.len() {
            let n_cn = (cur.u32()? as usize).min(MAX_CAUSAL_NOTICES);
            causal_notices.reserve(n_cn);
            for _ in 0..n_cn {
                let target_canonical_path = cur.str_val()?;
                let source_canonical_path = cur.str_val()?;
                let source_content_hash = cur.u64()?;
                let editor_session_id = cur.str_val()?;
                let symbols_summary = cur.str_val()?;
                let last_seq = cur.u64()?;
                causal_notices.push(CausalNotice {
                    target_canonical_path,
                    source_canonical_path,
                    source_content_hash,
                    editor_session_id,
                    symbols_summary,
                    last_seq,
                });
            }
        }

        // Drop any previously saved ephemeral/generated raw file reservations unless explicitly bound.
        let mut mon = Self {
            seq,
            file_reservations,
            contract_mirrors,
            bound_files,
            session_shown,
            causal_notices,
        };
        let bound_paths: Vec<String> = mon
            .bound_files
            .iter()
            .map(|b| b.bound_canonical_path.clone())
            .chain(
                mon.contract_mirrors
                    .iter()
                    .filter(|m| !m.bound_canonical_path.is_empty())
                    .map(|m| m.bound_canonical_path.clone()),
            )
            .collect();
        mon.file_reservations.retain(|r| {
            !is_ephemeral_or_generated_path(&r.canonical_path)
                || bound_paths.iter().any(|bp| bp == &r.canonical_path)
        });
        Some(mon)
    }
}

fn put_u32(out: &mut Vec<u8>, v: u32) {
    out.extend_from_slice(&v.to_le_bytes());
}

fn put_u64(out: &mut Vec<u8>, v: u64) {
    out.extend_from_slice(&v.to_le_bytes());
}

fn put_u128(out: &mut Vec<u8>, v: u128) {
    out.extend_from_slice(&v.to_le_bytes());
}

fn put_str(out: &mut Vec<u8>, s: &str) {
    let mut len = s.len().min(4096);
    while len > 0 && !s.is_char_boundary(len) {
        len -= 1;
    }
    put_u32(out, len as u32);
    out.extend_from_slice(&s.as_bytes()[..len]);
}

struct Cursor<'a> {
    buf: &'a [u8],
    pos: usize,
}

impl<'a> Cursor<'a> {
    fn take(&mut self, n: usize) -> Option<&'a [u8]> {
        let end = self.pos.checked_add(n)?;
        let slice = self.buf.get(self.pos..end)?;
        self.pos = end;
        Some(slice)
    }

    fn u8(&mut self) -> Option<u8> {
        Some(self.take(1)?[0])
    }

    fn u32(&mut self) -> Option<u32> {
        let b = self.take(4)?;
        Some(u32::from_le_bytes([b[0], b[1], b[2], b[3]]))
    }

    fn u64(&mut self) -> Option<u64> {
        let b = self.take(8)?;
        Some(u64::from_le_bytes([
            b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7],
        ]))
    }

    fn u128(&mut self) -> Option<u128> {
        let b = self.take(16)?;
        Some(u128::from_le_bytes([
            b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7], b[8], b[9], b[10], b[11], b[12], b[13],
            b[14], b[15],
        ]))
    }

    fn bit_key(&mut self) -> Option<[u8; BIT_KEY_BYTES]> {
        let b = self.take(BIT_KEY_BYTES)?;
        let mut arr = [0u8; BIT_KEY_BYTES];
        arr.copy_from_slice(b);
        Some(arr)
    }

    fn str_val(&mut self) -> Option<String> {
        let len = (self.u32()? as usize).min(4096);
        let b = self.take(len)?;
        std::str::from_utf8(b).ok().map(str::to_string)
    }
}
