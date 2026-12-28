//! Persistent `SMSH v4` + atomic JSON metadata registry with exclusive `File::lock()`
//! concurrency protection for `sense-mesh-mcp`.
//!
//! Multiple IDE windows, CLI calls, and hooks share the same state file cleanly without
//! an external database and without lost updates.

use std::collections::BTreeMap;
use std::fs::OpenOptions;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use sense_mesh_core::{
    AgentId, CoherenceMode, FactKey, GroupId, MeshConfig, Scope, SenseMesh, fnv1a_64, hash_text_64,
};

use crate::json::{JsonValue, parse_json};
use crate::llsc::{FileFingerprint, fingerprint_file};

pub const MAX_FACT_TEXT_BYTES: usize = 65_536;

pub fn now_unix_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

#[derive(Clone, Debug, Default)]
pub struct RegistryMeta {
    pub agents: BTreeMap<String, (u32, u16)>,
    pub groups: BTreeMap<String, u16>,
    pub fact_names: BTreeMap<u64, String>,
    pub leases_expires_unix: BTreeMap<u64, u64>,
    pub bound_files: BTreeMap<u64, String>,
    pub next_group_id: u16,
}

impl RegistryMeta {
    pub fn to_json(&self) -> JsonValue {
        let mut agents_map = BTreeMap::new();
        for (name, &(aid, gid)) in &self.agents {
            agents_map.insert(
                name.clone(),
                JsonValue::obj(vec![
                    ("id", JsonValue::Int(i64::from(aid))),
                    ("group", JsonValue::Int(i64::from(gid))),
                ]),
            );
        }
        let mut groups_map = BTreeMap::new();
        for (name, &gid) in &self.groups {
            groups_map.insert(name.clone(), JsonValue::Int(i64::from(gid)));
        }
        let mut facts_map = BTreeMap::new();
        for (&fk, name) in &self.fact_names {
            facts_map.insert(fk.to_string(), JsonValue::Str(name.clone()));
        }
        let mut leases_map = BTreeMap::new();
        for (&fk, &exp) in &self.leases_expires_unix {
            leases_map.insert(fk.to_string(), JsonValue::Int(exp as i64));
        }
        let mut bound_map = BTreeMap::new();
        for (&fk, path) in &self.bound_files {
            bound_map.insert(fk.to_string(), JsonValue::Str(path.clone()));
        }
        JsonValue::obj(vec![
            ("version", JsonValue::Int(3)),
            ("next_group_id", JsonValue::Int(i64::from(self.next_group_id))),
            ("agents", JsonValue::Object(agents_map)),
            ("groups", JsonValue::Object(groups_map)),
            ("fact_names", JsonValue::Object(facts_map)),
            ("leases_expires_unix", JsonValue::Object(leases_map)),
            ("bound_files", JsonValue::Object(bound_map)),
        ])
    }

    pub fn from_json(v: &JsonValue) -> Self {
        let mut meta = Self::default();
        if let Some(n) = v.get("next_group_id").and_then(JsonValue::as_u64) {
            meta.next_group_id = (n.min(u64::from(u16::MAX))) as u16;
        }
        if let Some(agents) = v.get("agents").and_then(JsonValue::as_object) {
            for (name, entry) in agents {
                let id = entry
                    .get("id")
                    .and_then(JsonValue::as_u64)
                    .unwrap_or(0) as u32;
                let group = entry
                    .get("group")
                    .and_then(JsonValue::as_u64)
                    .unwrap_or(0) as u16;
                meta.agents.insert(name.clone(), (id, group));
            }
        }
        if let Some(groups) = v.get("groups").and_then(JsonValue::as_object) {
            for (name, gid_v) in groups {
                if let Some(gid) = gid_v.as_u64() {
                    let g = (gid.min(u64::from(u16::MAX))) as u16;
                    meta.groups.insert(name.clone(), g);
                    if g >= meta.next_group_id {
                        meta.next_group_id = g.saturating_add(1);
                    }
                }
            }
        }
        if let Some(facts) = v.get("fact_names").and_then(JsonValue::as_object) {
            for (k_str, name_v) in facts {
                if let Ok(fk) = k_str.parse::<u64>()
                    && let Some(name) = name_v.as_str()
                {
                    meta.fact_names.insert(fk, name.to_string());
                }
            }
        }
        if let Some(leases) = v.get("leases_expires_unix").and_then(JsonValue::as_object) {
            for (k_str, exp_v) in leases {
                if let Ok(fk) = k_str.parse::<u64>()
                    && let Some(exp) = exp_v.as_u64()
                {
                    meta.leases_expires_unix.insert(fk, exp);
                }
            }
        }
        if let Some(bound) = v.get("bound_files").and_then(JsonValue::as_object) {
            for (k_str, path_v) in bound {
                if let Ok(fk) = k_str.parse::<u64>()
                    && let Some(p) = path_v.as_str()
                {
                    meta.bound_files.insert(fk, p.to_string());
                }
            }
        }
        meta
    }
}

pub struct MeshStore {
    pub state_path: PathBuf,
    pub meta_path: PathBuf,
    pub mesh: SenseMesh,
    pub meta: RegistryMeta,
}

pub fn default_state_path() -> PathBuf {
    if let Ok(p) = std::env::var("SENSE_MESH_STATE")
        && !p.trim().is_empty()
    {
        return PathBuf::from(p);
    }
    if let Ok(home) = std::env::var("HOME")
        && !home.trim().is_empty()
    {
        return PathBuf::from(home).join(".sense-mesh").join("state.smsh");
    }
    PathBuf::from(".sense-mesh/state.smsh")
}

pub fn hash_file_fnv1a(path: &Path) -> Option<u64> {
    let bytes = std::fs::read(path).ok()?;
    Some(fnv1a_64(&bytes))
}

fn meta_path_for(state_path: &Path) -> PathBuf {
    let mut os = state_path.as_os_str().to_os_string();
    os.push(".meta.json");
    PathBuf::from(os)
}

pub fn lock_path_for(state_path: &Path) -> PathBuf {
    let mut os = state_path.as_os_str().to_os_string();
    os.push(".lock");
    PathBuf::from(os)
}

fn default_mesh_config() -> MeshConfig {
    MeshConfig {
        coherence_mode: CoherenceMode::DirectoryPush,
        enable_mesi: true,
        enable_trust: true,
        enable_2hop: true,
        eager_local_engine: false,
        agent_l1_capacity: 128,
        tombstone_capacity: 512,
        gossip_fanout: 4,
        gossip_batch_size: 8,
        keep_history_epochs: 0,
        auto_gc_dead_threshold: 512,
        seed: 2_026_110,
        ..MeshConfig::default()
    }
}

/// Execute `f` while holding an exclusive OS file lock on `<state_path>.lock`.
///
/// Guarantees atomic `open/reload -> mutate -> save` across concurrent MCP windows
/// and daemon ticks with zero lost updates.
pub fn with_locked_store<T, F>(state_path: &Path, f: F) -> Result<T, String>
where
    F: FnOnce(&mut MeshStore) -> Result<T, String>,
{
    if let Some(parent) = state_path.parent()
        && !parent.as_os_str().is_empty()
    {
        std::fs::create_dir_all(parent)
            .map_err(|e| format!("failed to create state dir: {e}"))?;
    }
    let lock_path = lock_path_for(state_path);
    let lock_file = OpenOptions::new()
        .create(true)
        .read(true)
        .write(true)
        .truncate(false)
        .open(&lock_path)
        .map_err(|e| format!("failed to open lock file {}: {e}", lock_path.display()))?;
    lock_file
        .lock()
        .map_err(|e| format!("failed to acquire lock {}: {e}", lock_path.display()))?;

    let mut store = MeshStore::open(state_path.to_path_buf())?;
    let res = f(&mut store);
    let _ = lock_file.unlock();
    res
}

impl MeshStore {
    pub fn open(state_path: PathBuf) -> Result<Self, String> {
        let meta_path = meta_path_for(&state_path);
        let mesh = if state_path.exists() {
            SenseMesh::load_from_file(&state_path)
                .map_err(|e| format!("failed to load state {}: {e}", state_path.display()))?
        } else {
            SenseMesh::new(default_mesh_config())
        };
        let meta = if meta_path.exists() {
            match std::fs::read_to_string(&meta_path)
                .ok()
                .and_then(|s| parse_json(&s).ok())
            {
                Some(v) => RegistryMeta::from_json(&v),
                None => RegistryMeta::default(),
            }
        } else {
            RegistryMeta::default()
        };
        Ok(Self {
            state_path,
            meta_path,
            mesh,
            meta,
        })
    }

    pub fn save(&self) -> Result<(), String> {
        if let Some(parent) = self.state_path.parent()
            && !parent.as_os_str().is_empty()
        {
            std::fs::create_dir_all(parent)
                .map_err(|e| format!("failed to create state dir: {e}"))?;
        }
        self.mesh
            .save_to_file(&self.state_path)
            .map_err(|e| format!("failed to save snapshot: {e}"))?;

        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |d| d.subsec_nanos());
        let mut tmp_os = self.meta_path.as_os_str().to_os_string();
        tmp_os.push(format!(".tmp.{}.{nanos}", std::process::id()));
        let tmp = PathBuf::from(tmp_os);
        let payload = self.meta.to_json().to_json_string();
        std::fs::write(&tmp, payload.as_bytes())
            .map_err(|e| format!("failed to write meta tmp: {e}"))?;
        std::fs::rename(&tmp, &self.meta_path)
            .map_err(|e| format!("failed to rename meta file: {e}"))?;
        Ok(())
    }

    pub fn resolve_group(&mut self, group_name: &str) -> GroupId {
        let key = if group_name.trim().is_empty() {
            "default"
        } else {
            group_name.trim()
        };
        if let Some(&gid) = self.meta.groups.get(key) {
            return GroupId(gid);
        }
        let gid = self.meta.next_group_id;
        self.meta.next_group_id = self.meta.next_group_id.saturating_add(1);
        self.meta.groups.insert(key.to_string(), gid);
        GroupId(gid)
    }

    pub fn ensure_agent(&mut self, agent_name: &str, group_name: &str) -> Result<AgentId, String> {
        let name = if agent_name.trim().is_empty() {
            "default"
        } else {
            agent_name.trim()
        };
        let gid = self.resolve_group(group_name);
        if let Some(&(aid, _old_g)) = self.meta.agents.get(name) {
            let id = AgentId(aid);
            if (aid as usize) < self.mesh.agent_count() {
                let _ = self.mesh.join_group(id, gid);
                return Ok(id);
            }
        }
        let id = self
            .mesh
            .add_agent(gid)
            .map_err(|e| format!("add_agent failed: {e}"))?;
        // Connect the new agent to existing peers so gossip and 2-hop work immediately.
        for other in 0..id.0 {
            let _ = self.mesh.connect_peers(id, AgentId(other));
        }
        self.meta.agents.insert(name.to_string(), (id.0, gid.0));
        Ok(id)
    }

    pub fn agent_name(&self, id: AgentId) -> String {
        for (name, &(aid, _)) in &self.meta.agents {
            if aid == id.0 {
                return name.clone();
            }
        }
        format!("agent:{}", id.0)
    }

    pub fn fact_name(&self, key: FactKey) -> String {
        self.meta
            .fact_names
            .get(&key.0)
            .cloned()
            .unwrap_or_else(|| format!("0x{:016x}", key.0))
    }

    pub fn parse_scope(&mut self, scope_str: &str, group_name: &str) -> Scope {
        match scope_str.trim().to_ascii_lowercase().as_str() {
            "private" => Scope::Private,
            "group" => Scope::Group(self.resolve_group(group_name)),
            _ => Scope::Public,
        }
    }
}

pub struct PutFactParams<'a> {
    pub agent_name: &'a str,
    pub group_name: &'a str,
    pub fact_key_name: &'a str,
    pub text: &'a str,
    pub scope_str: &'a str,
    pub file_path: Option<&'a str>,
    pub lease_sec: Option<u64>,
    pub lease_ticks: Option<u64>,
}

pub struct PutFactOutcome {
    pub fact_key: FactKey,
    pub epoch: u64,
    pub canonical_file_path: Option<String>,
    pub file_fingerprint: Option<FileFingerprint>,
    pub lease_expires_unix: Option<u64>,
    pub took_over_expired_lease: bool,
}

impl MeshStore {
    pub fn put_fact(&mut self, params: &PutFactParams<'_>) -> Result<PutFactOutcome, String> {
        if params.text.len() > MAX_FACT_TEXT_BYTES {
            return Err(format!(
                "text exceeds {} bytes limit (got {} bytes)",
                MAX_FACT_TEXT_BYTES,
                params.text.len()
            ));
        }

        // Validate and canonicalize `file_path` BEFORE mutating mesh state.
        let (canonical_file_path, file_fingerprint) = if let Some(fp) = params.file_path {
            let trimmed = fp.trim();
            if trimmed.is_empty() {
                (None, None)
            } else {
                let canon = std::fs::canonicalize(trimmed).map_err(|e| {
                    format!("file_path '{trimmed}' does not exist or cannot be resolved: {e}")
                })?;
                let finger = fingerprint_file(&canon).ok_or_else(|| {
                    format!("file_path '{}' is not a readable regular file", canon.display())
                })?;
                (Some(canon.to_string_lossy().to_string()), Some(finger))
            }
        } else {
            (None, None)
        };

        let author = self.ensure_agent(params.agent_name, params.group_name)?;
        let scope = self.parse_scope(params.scope_str, params.group_name);
        let fk = FactKey::from_name(params.fact_key_name);
        // Embed both fact key tokens and payload text for 1.58-bit SIMD while keeping stored payload pure.
        let embed_input = format!("{} {}", params.fact_key_name, params.text);
        let vec = hash_text_64(&embed_input);
        let now = now_unix_secs();
        let mut took_over = false;

        let res = match self.mesh.write_named_with_lease(
            author,
            fk,
            Some(params.fact_key_name),
            scope,
            &vec,
            params.text.to_string(),
            params.lease_ticks,
        ) {
            Ok(r) => r,
            Err(sense_mesh_core::MeshError::NotOwner { .. }) => {
                // Check wall-clock lease expiration first, then fallback to tick-based lease expiry.
                let wall_expired = self
                    .meta
                    .leases_expires_unix
                    .get(&fk.0)
                    .is_some_and(|&exp| now >= exp);
                let claimed = if wall_expired {
                    if let Some(cur_owner) = self.mesh.fact_owner(fk) {
                        self.mesh.transfer_owner(fk, cur_owner, author).is_ok()
                    } else {
                        false
                    }
                } else {
                    self.mesh.claim_expired(fk, author).is_ok()
                };
                if claimed {
                    took_over = true;
                    self.mesh
                        .write_named_with_lease(
                            author,
                            fk,
                            Some(params.fact_key_name),
                            scope,
                            &vec,
                            params.text.to_string(),
                            params.lease_ticks,
                        )
                        .map_err(|e| format!("write after lease takeover failed: {e}"))?
                } else {
                    return Err("fact is currently owned by another agent".to_string());
                }
            }
            Err(e) => return Err(format!("write failed: {e}")),
        };
        self.meta
            .fact_names
            .insert(fk.0, params.fact_key_name.to_string());

        let lease_expires_unix = if let Some(sec) = params.lease_sec {
            let exp = now.saturating_add(sec);
            self.meta.leases_expires_unix.insert(fk.0, exp);
            Some(exp)
        } else {
            self.meta.leases_expires_unix.remove(&fk.0);
            None
        };

        if let (Some(cpath), Some(fp)) = (&canonical_file_path, &file_fingerprint) {
            let _ = self.mesh.bind_file(author, fk, cpath.clone(), fp.content_hash);
            self.meta.bound_files.insert(fk.0, cpath.clone());
        }

        // Propagate to peers right away so other windows see the update on next query.
        self.mesh.tick_gossip();
        Ok(PutFactOutcome {
            fact_key: fk,
            epoch: res.epoch,
            canonical_file_path,
            file_fingerprint,
            lease_expires_unix,
            took_over_expired_lease: took_over,
        })
    }

    pub fn transfer_fact(
        &mut self,
        from_agent: &str,
        from_group: &str,
        to_agent: &str,
        to_group: &str,
        fact_key_name: &str,
    ) -> Result<FactKey, String> {
        let cur_owner = self.ensure_agent(from_agent, from_group)?;
        let new_owner = self.ensure_agent(to_agent, to_group)?;
        let fk = FactKey::from_name(fact_key_name);
        self.mesh
            .transfer_owner(fk, cur_owner, new_owner)
            .map_err(|e| format!("transfer_owner failed: {e}"))?;
        Ok(fk)
    }

    /// Re-hash all bound files on disk and mark any changed files in the mesh.
    pub fn refresh_file_bindings_from_disk(&mut self) -> usize {
        self.mesh
            .check_file_bindings(|p| hash_file_fnv1a(Path::new(p)))
    }
}
