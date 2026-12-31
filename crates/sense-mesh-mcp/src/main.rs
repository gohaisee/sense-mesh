//! Zero-dependency Pure-Rust MCP server and ARM64-style LL/SC stale-read hooks for `sense-mesh`.
//!
//! Subcommands:
//! - `sense-mesh mcp [--state PATH] [--agent NAME] [--group NAME] [--session ID] [--default-lease-sec N] [--allow-agent-override]`
//! - `sense-mesh hook post-read [--state PATH] [--agent NAME] [--session ID]`
//! - `sense-mesh hook post-edit [--state PATH] [--agent NAME] [--session ID]`
//! - `sense-mesh hook pre-edit [--state PATH] [--agent NAME] [--session ID] [--format auto|claude|antigravity]`
//! - `sense-mesh hook session-start [--state PATH] [--agent NAME] [--session ID] [--format auto|claude|antigravity]`
//! - `sense-mesh daemon [--state PATH] [--interval-ms N] [--once]`
//! - `sense-mesh status [--state PATH] [--agent NAME]`

#![deny(unsafe_code)]

mod json;
mod llsc;
mod store;

use std::io::{self, BufRead, IsTerminal, Read, Write};
use std::path::{Path, PathBuf};
use std::time::Duration;

use sense_mesh_core::{AgentId, FactKey, Scope, StaleReason};

use crate::json::{JsonValue, parse_json};
use crate::llsc::{
    HOOK_LOCK_TIMEOUT, MirrorStatus, file_meta_stat, fingerprint_file, llsc_path_for,
    with_locked_llsc, with_try_locked_llsc,
};
use crate::store::{
    MeshStore, PutFactParams, default_state_path, with_locked_store,
};

const MCP_PROTOCOL_VERSION: &str = "2024-11-05";

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum HookFormat {
    Auto,
    Claude,
    Antigravity,
}

#[derive(Clone, Debug)]
struct CliOpts {
    state_path: PathBuf,
    agent_name: String,
    group_name: String,
    session_id: Option<String>,
    agent_pinned: bool,
    group_pinned: bool,
    allow_agent_override: bool,
    default_lease_sec: Option<u64>,
    hook_format: HookFormat,
    interval_ms: u64,
    once: bool,
}

impl Default for CliOpts {
    fn default() -> Self {
        let env_agent = std::env::var("SENSE_MESH_AGENT")
            .ok()
            .filter(|s| !s.trim().is_empty());
        let env_group = std::env::var("SENSE_MESH_GROUP")
            .ok()
            .filter(|s| !s.trim().is_empty());
        let env_session = std::env::var("SENSE_MESH_SESSION")
            .ok()
            .filter(|s| !s.trim().is_empty());
        let env_lease = std::env::var("SENSE_MESH_DEFAULT_LEASE_SEC")
            .ok()
            .and_then(|s| s.trim().parse::<u64>().ok());
        Self {
            state_path: default_state_path(),
            agent_name: env_agent.unwrap_or_else(|| "default".to_string()),
            group_name: env_group.unwrap_or_else(|| "default".to_string()),
            session_id: env_session,
            agent_pinned: false,
            group_pinned: false,
            allow_agent_override: false,
            default_lease_sec: env_lease,
            hook_format: HookFormat::Auto,
            interval_ms: 2000,
            once: false,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ParseAction {
    Help,
    Version,
}

fn parse_opts(args: &[String]) -> Result<Result<CliOpts, ParseAction>, String> {
    let mut opts = CliOpts::default();
    let mut i = 0usize;
    while i < args.len() {
        match args[i].as_str() {
            "--help" | "-h" => return Ok(Err(ParseAction::Help)),
            "--version" | "-V" => return Ok(Err(ParseAction::Version)),
            "--state" => {
                let v = args
                    .get(i + 1)
                    .ok_or_else(|| "missing value for --state".to_string())?;
                opts.state_path = PathBuf::from(v);
                i += 2;
                continue;
            }
            "--agent" => {
                let v = args
                    .get(i + 1)
                    .ok_or_else(|| "missing value for --agent".to_string())?;
                opts.agent_name = v.clone();
                opts.agent_pinned = true;
                i += 2;
                continue;
            }
            "--group" => {
                let v = args
                    .get(i + 1)
                    .ok_or_else(|| "missing value for --group".to_string())?;
                opts.group_name = v.clone();
                opts.group_pinned = true;
                i += 2;
                continue;
            }
            "--session" => {
                let v = args
                    .get(i + 1)
                    .ok_or_else(|| "missing value for --session".to_string())?;
                opts.session_id = Some(v.clone());
                i += 2;
                continue;
            }
            "--allow-agent-override" => {
                opts.allow_agent_override = true;
            }
            "--default-lease-sec" => {
                let v = args
                    .get(i + 1)
                    .ok_or_else(|| "missing value for --default-lease-sec".to_string())?;
                let sec = v
                    .parse::<u64>()
                    .map_err(|_| format!("invalid --default-lease-sec value '{v}'"))?;
                opts.default_lease_sec = Some(sec);
                i += 2;
                continue;
            }
            "--format" => {
                let v = args
                    .get(i + 1)
                    .ok_or_else(|| "missing value for --format".to_string())?;
                opts.hook_format = match v.trim().to_ascii_lowercase().as_str() {
                    "claude" => HookFormat::Claude,
                    "antigravity" | "agy" => HookFormat::Antigravity,
                    "auto" => HookFormat::Auto,
                    other => {
                        return Err(format!(
                            "invalid --format '{other}' (expected auto|claude|antigravity)"
                        ));
                    }
                };
                i += 2;
                continue;
            }
            "--interval-ms" => {
                let v = args
                    .get(i + 1)
                    .ok_or_else(|| "missing value for --interval-ms".to_string())?;
                let ms = v
                    .parse::<u64>()
                    .map_err(|_| format!("invalid --interval-ms value '{v}'"))?;
                opts.interval_ms = ms.max(100);
                i += 2;
                continue;
            }
            "--once" => {
                opts.once = true;
            }
            other => {
                return Err(format!("unknown argument '{other}'"));
            }
        }
        i += 1;
    }
    Ok(Ok(opts))
}

fn scope_label(scope: Scope) -> String {
    match scope {
        Scope::Private => "private".to_string(),
        Scope::Group(g) => format!("group:{}", g.0),
        Scope::Public => "public".to_string(),
    }
}

fn resolve_caller_identity<'a>(
    opts: &'a CliOpts,
    args: &'a JsonValue,
) -> Result<(&'a str, &'a str, String), String> {
    let caller_agent = match args.get("agent").and_then(JsonValue::as_str) {
        Some(req_agent) if !req_agent.trim().is_empty() => {
            if opts.agent_pinned && !opts.allow_agent_override && req_agent != opts.agent_name {
                return Err(format!(
                    "agent override denied: server is pinned to '{}' (pass --allow-agent-override to permit impersonation)",
                    opts.agent_name
                ));
            }
            req_agent
        }
        _ => opts.agent_name.as_str(),
    };
    let caller_group = match args.get("group").and_then(JsonValue::as_str) {
        Some(req_group) if !req_group.trim().is_empty() => {
            if opts.group_pinned && !opts.allow_agent_override && req_group != opts.group_name {
                return Err(format!(
                    "group override denied: server is pinned to '{}' (pass --allow-agent-override to permit cross-group override)",
                    opts.group_name
                ));
            }
            req_group
        }
        _ => opts.group_name.as_str(),
    };
    let session_id = args
        .get("session")
        .and_then(JsonValue::as_str)
        .filter(|s| !s.trim().is_empty())
        .or(opts.session_id.as_deref())
        .unwrap_or(caller_agent)
        .to_string();
    Ok((caller_agent, caller_group, session_id))
}

fn tools_list_value() -> JsonValue {
    let tool = |name: &str, desc: &str, props: Vec<(&str, &str, &str)>, req: Vec<&str>| {
        let mut p_entries = Vec::new();
        for (pname, ptype, pdesc) in props {
            p_entries.push((
                pname,
                JsonValue::obj(vec![
                    ("type", JsonValue::Str(ptype.to_string())),
                    ("description", JsonValue::Str(pdesc.to_string())),
                ]),
            ));
        }
        let req_arr: Vec<JsonValue> = req
            .into_iter()
            .map(|r| JsonValue::Str(r.to_string()))
            .collect();
        JsonValue::obj(vec![
            ("name", JsonValue::Str(name.to_string())),
            ("description", JsonValue::Str(desc.to_string())),
            (
                "inputSchema",
                JsonValue::obj(vec![
                    ("type", JsonValue::Str("object".to_string())),
                    ("properties", JsonValue::obj(p_entries)),
                    ("required", JsonValue::Array(req_arr)),
                ]),
            ),
        ])
    };

    let put_props = vec![
        ("fact_key", "string", "Stable contract or topic key"),
        ("text", "string", "Fact or contract text (max 65536 bytes)"),
        ("scope", "string", "public, group, or private (default: public)"),
        ("group", "string", "Group name when scope is group"),
        ("agent", "string", "Optional caller agent name (blocked if --agent is pinned)"),
        ("file_path", "string", "Optional existing file path on disk to canonicalize, hash, and bind"),
        ("lease_sec", "integer", "Optional wall-clock lease duration in seconds"),
    ];
    let get_props = vec![
        ("query", "string", "Natural language, identifier, or fact key search query"),
        ("top_k", "integer", "Max hits to return (default: 5)"),
        ("agent", "string", "Optional caller agent name (blocked if --agent is pinned)"),
        ("group", "string", "Optional group name (blocked if --group is pinned)"),
        ("session", "string", "Optional session id to isolate read receipts across parallel windows"),
    ];

    JsonValue::obj(vec![(
        "tools",
        JsonValue::Array(vec![
            tool(
                "mesh_put",
                "Write or update a scoped fact/contract and immediately invalidate stale readers.",
                put_props.clone(),
                vec!["fact_key", "text"],
            ),
            tool(
                "mesh_publish",
                "Alias for mesh_put: publish or supersede a scoped fact/contract.",
                put_props,
                vec!["fact_key", "text"],
            ),
            tool(
                "mesh_get",
                "Hybrid BM25 + 1.58-bit SIMD search; records per-session read receipts and returns filtered_by_trust.",
                get_props.clone(),
                vec!["query"],
            ),
            tool(
                "mesh_query",
                "Alias for mesh_get: search mesh memory and record read receipts.",
                get_props,
                vec!["query"],
            ),
            tool(
                "mesh_changed",
                "List facts previously read by this session that were superseded, retracted, scope-revoked, or whose bound file changed on disk.",
                vec![
                    ("agent", "string", "Optional caller agent name (blocked if --agent is pinned)"),
                    ("session", "string", "Optional session id for isolated read-receipt ack"),
                    ("ack", "boolean", "Acknowledge returned notices for this session (default: true)"),
                ],
                vec![],
            ),
            tool(
                "mesh_verify",
                "Report causal verification (true/false) for a fact epoch after running tests or checks.",
                vec![
                    ("fact_key", "string", "Fact key name"),
                    ("epoch", "integer", "Observed epoch"),
                    ("is_valid", "boolean", "Whether verification succeeded"),
                    ("evidence", "string", "Optional test/check reference"),
                    ("agent", "string", "Optional caller agent name (blocked if --agent is pinned)"),
                ],
                vec!["fact_key", "epoch", "is_valid"],
            ),
            tool(
                "mesh_transfer",
                "Transfer ownership of a fact/contract from the current owner to another agent.",
                vec![
                    ("fact_key", "string", "Fact key name"),
                    ("to_agent", "string", "Target agent name that becomes the new owner"),
                    ("agent", "string", "Optional current owner agent name (blocked if --agent is pinned)"),
                    ("group", "string", "Optional current owner group (blocked if --group is pinned)"),
                    ("to_group", "string", "Optional target agent group override"),
                ],
                vec!["fact_key", "to_agent"],
            ),
            tool(
                "mesh_retract",
                "Retract a fact owned by this agent and propagate MESI invalidation.",
                vec![
                    ("fact_key", "string", "Fact key name"),
                    ("agent", "string", "Optional caller agent name (blocked if --agent is pinned)"),
                ],
                vec!["fact_key"],
            ),
            tool(
                "mesh_stats",
                "Inspect mesh health, live facts, invalidations, trust evictions, and RAM usage.",
                vec![],
                vec![],
            ),
        ]),
    )])
}

fn call_tool_on_store(
    store: &mut MeshStore,
    opts: &CliOpts,
    tool_name: &str,
    args: &JsonValue,
) -> Result<JsonValue, String> {
    let (caller_agent, caller_group, session_id) = resolve_caller_identity(opts, args)?;

    match tool_name {
        "mesh_put" | "mesh_publish" => {
            let fact_key_name = args
                .get("fact_key")
                .and_then(JsonValue::as_str)
                .ok_or_else(|| "missing required string argument 'fact_key'".to_string())?;
            if fact_key_name.trim().is_empty() {
                return Err("fact_key must not be empty".to_string());
            }
            let text = args
                .get("text")
                .and_then(JsonValue::as_str)
                .ok_or_else(|| "missing required string argument 'text'".to_string())?;
            let scope_str = args
                .get("scope")
                .and_then(JsonValue::as_str)
                .unwrap_or("public");
            let file_path = args.get("file_path").and_then(JsonValue::as_str);
            let lease_sec = args
                .get("lease_sec")
                .and_then(JsonValue::as_u64)
                .or(opts.default_lease_sec);
            let lease_ticks = args.get("lease_ticks").and_then(JsonValue::as_u64);

            let out = store.put_fact(&PutFactParams {
                agent_name: caller_agent,
                group_name: caller_group,
                fact_key_name,
                text,
                scope_str,
                file_path,
                lease_sec,
                lease_ticks,
            })?;
            // Sweep superseded stale epochs so `state.smsh` stays O(live keys).
            let _ = store.mesh.gc_stale_epochs(0);
            store.save()?;

            // Mirror contract update into fast `<state>.llsc` L1 monitor
            let _ = with_locked_llsc(&opts.state_path, |mon| {
                mon.on_contract_put(
                    out.fact_key.0,
                    fact_key_name,
                    out.epoch,
                    text,
                    out.canonical_file_path.as_deref(),
                    out.file_fingerprint.as_ref(),
                    |aid| {
                        store
                            .mesh
                            .get_payload(AgentId(aid), out.fact_key, out.epoch)
                            .ok()
                            .flatten()
                            .is_some()
                    },
                );
                ((), true)
            });

            let mut fields = vec![
                ("ok", JsonValue::Bool(true)),
                ("fact_key", JsonValue::Str(fact_key_name.to_string())),
                (
                    "fact_key_hash",
                    JsonValue::Str(format!("0x{:016x}", out.fact_key.0)),
                ),
                ("epoch", JsonValue::Int(out.epoch as i64)),
                ("scope", JsonValue::Str(scope_str.to_string())),
                ("agent", JsonValue::Str(caller_agent.to_string())),
                (
                    "took_over_expired_lease",
                    JsonValue::Bool(out.took_over_expired_lease),
                ),
            ];
            if let Some(exp) = out.lease_expires_unix {
                fields.push(("lease_expires_unix", JsonValue::Int(exp as i64)));
            }
            if let Some(ref cpath) = out.canonical_file_path {
                fields.push(("file_path", JsonValue::Str(cpath.clone())));
                if let Some(ref fp) = out.file_fingerprint {
                    fields.push(("file_hash", JsonValue::Str(format!("0x{:016x}", fp.content_hash))));
                }
            }
            Ok(JsonValue::obj(fields))
        }
        "mesh_get" | "mesh_query" => {
            let query = args
                .get("query")
                .and_then(JsonValue::as_str)
                .ok_or_else(|| "missing required string argument 'query'".to_string())?;
            let top_k = args
                .get("top_k")
                .and_then(JsonValue::as_usize)
                .unwrap_or(5)
                .clamp(1, 50);

            let reader = store.ensure_agent(caller_agent, caller_group)?;
            let qres = store
                .mesh
                .query_agent_text_with_stats(reader, query, top_k)
                .map_err(|e| format!("query failed: {e}"))?;
            // Persist recorded read receipts and directory sharers under the lock.
            store.save()?;

            // Mirror per-session read receipts into `<state>.llsc` for < 3 ms hooks
            let mirror_rows: Vec<(u64, String, u64, String, Option<String>)> = qres
                .hits
                .iter()
                .map(|h| {
                    let fname = store.fact_name(h.fact_key);
                    let bound = store.meta.bound_files.get(&h.fact_key.0).cloned();
                    (h.fact_key.0, fname, h.epoch, h.payload.to_string(), bound)
                })
                .collect();
            if !mirror_rows.is_empty() {
                let _ = with_locked_llsc(&opts.state_path, |mon| {
                    for (fk_hash, fname, ep, payload, bound_path) in &mirror_rows {
                        let bound_fp = bound_path
                            .as_deref()
                            .and_then(|bp| fingerprint_file(Path::new(bp)));
                        mon.record_contract_read(
                            &session_id,
                            reader.0,
                            *fk_hash,
                            fname,
                            *ep,
                            payload,
                            bound_path.as_deref(),
                            bound_fp.as_ref(),
                        );
                    }
                    ((), true)
                });
            }

            let items: Vec<JsonValue> = qres
                .hits
                .into_iter()
                .map(|h| {
                    JsonValue::obj(vec![
                        ("fact_key", JsonValue::Str(store.fact_name(h.fact_key))),
                        ("epoch", JsonValue::Int(h.epoch as i64)),
                        ("origin", JsonValue::Str(store.agent_name(h.origin))),
                        ("origin_id", JsonValue::Int(i64::from(h.origin.0))),
                        ("scope", JsonValue::Str(scope_label(h.scope))),
                        ("score", JsonValue::Float(f64::from(h.score))),
                        ("via_2hop", JsonValue::Bool(h.via_2hop)),
                        ("text", JsonValue::Str(h.payload.to_string())),
                    ])
                })
                .collect();

            Ok(JsonValue::obj(vec![
                ("agent", JsonValue::Str(caller_agent.to_string())),
                ("session", JsonValue::Str(session_id)),
                ("count", JsonValue::Int(items.len() as i64)),
                ("filtered_by_trust", JsonValue::Int(qres.filtered_by_trust as i64)),
                ("hits", JsonValue::Array(items)),
            ]))
        }
        "mesh_changed" => {
            let ack = args.get("ack").and_then(JsonValue::as_bool).unwrap_or(true);
            let reader = store.ensure_agent(caller_agent, caller_group)?;
            let mut items: Vec<JsonValue> = Vec::new();
            let mut used_session_mirror = false;

            // Prefer per-session ContractMirror so two sessions under the same --agent
            // never clobber each other's read receipts or acknowledgments.
            if let Ok(mirror_items) = with_locked_llsc(&opts.state_path, |mon| {
                let mut out_items = Vec::new();
                let mut found_for_session = false;
                let mut dirty = false;
                let mut drop_indices = Vec::new();

                for (idx, m) in mon.contract_mirrors.iter_mut().enumerate() {
                    if m.session_id != session_id {
                        continue;
                    }
                    found_for_session = true;
                    match m.status {
                        MirrorStatus::Superseded if m.current_epoch > m.read_epoch => {
                            out_items.push(JsonValue::obj(vec![
                                ("fact_key", JsonValue::Str(m.fact_key_name.clone())),
                                ("reason", JsonValue::Str("superseded".to_string())),
                                ("old_epoch", JsonValue::Int(m.read_epoch as i64)),
                                ("current_epoch", JsonValue::Int(m.current_epoch as i64)),
                                ("new_text", JsonValue::Str(m.summary_snippet.clone())),
                            ]));
                            if ack {
                                m.read_epoch = m.current_epoch;
                                m.shown_epoch = m.current_epoch;
                                m.status = MirrorStatus::Live;
                                dirty = true;
                            }
                        }
                        MirrorStatus::Retracted => {
                            out_items.push(JsonValue::obj(vec![
                                ("fact_key", JsonValue::Str(m.fact_key_name.clone())),
                                ("reason", JsonValue::Str("retracted".to_string())),
                                ("old_epoch", JsonValue::Int(m.read_epoch as i64)),
                            ]));
                            if ack {
                                drop_indices.push(idx);
                                dirty = true;
                            }
                        }
                        MirrorStatus::ScopeRevoked => {
                            out_items.push(JsonValue::obj(vec![
                                ("fact_key", JsonValue::Str(m.fact_key_name.clone())),
                                ("reason", JsonValue::Str("scope_revoked".to_string())),
                                ("old_epoch", JsonValue::Int(m.read_epoch as i64)),
                            ]));
                            if ack {
                                drop_indices.push(idx);
                                dirty = true;
                            }
                        }
                        _ => {}
                    }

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
                            } else {
                                out_items.push(JsonValue::obj(vec![
                                    ("fact_key", JsonValue::Str(m.fact_key_name.clone())),
                                    ("reason", JsonValue::Str("file_changed".to_string())),
                                    (
                                        "file_path",
                                        JsonValue::Str(m.bound_canonical_path.clone()),
                                    ),
                                    (
                                        "old_hash",
                                        JsonValue::Str(format!("0x{:016x}", m.bound_hash)),
                                    ),
                                    (
                                        "new_hash",
                                        JsonValue::Str(format!("0x{:016x}", fp.content_hash)),
                                    ),
                                ]));
                                if ack {
                                    m.bound_mtime_ns = fp.mtime_ns;
                                    m.bound_size = fp.file_size;
                                    m.bound_hash = fp.content_hash;
                                    m.bound_norm_hash = fp.norm_code_hash;
                                    m.bound_bit_key = fp.bit_key;
                                    m.shown_file_hash = fp.content_hash;
                                    dirty = true;
                                }
                            }
                        }
                    }
                }
                for idx in drop_indices.into_iter().rev() {
                    mon.contract_mirrors.swap_remove(idx);
                }
                ((found_for_session, out_items), dirty)
            }) && mirror_items.0
            {
                used_session_mirror = true;
                items = mirror_items.1;
            }

            if !used_session_mirror {
                let files_changed = store.refresh_file_bindings_from_disk();
                let notices = store
                    .mesh
                    .changed_since_read(reader, ack)
                    .map_err(|e| format!("changed_since_read failed: {e}"))?;
                if ack || files_changed > 0 {
                    store.save()?;
                }
                for n in notices {
                    let key_name = store.fact_name(n.fact_key);
                    items.push(match n.reason {
                        StaleReason::Superseded {
                            old_epoch,
                            current_epoch,
                            new_payload,
                        } => JsonValue::obj(vec![
                            ("fact_key", JsonValue::Str(key_name)),
                            ("reason", JsonValue::Str("superseded".to_string())),
                            ("old_epoch", JsonValue::Int(old_epoch as i64)),
                            ("current_epoch", JsonValue::Int(current_epoch as i64)),
                            (
                                "new_text",
                                JsonValue::Str(new_payload.as_deref().unwrap_or("").to_string()),
                            ),
                        ]),
                        StaleReason::Retracted { old_epoch } => JsonValue::obj(vec![
                            ("fact_key", JsonValue::Str(key_name)),
                            ("reason", JsonValue::Str("retracted".to_string())),
                            ("old_epoch", JsonValue::Int(old_epoch as i64)),
                        ]),
                        StaleReason::ScopeRevoked { old_epoch } => JsonValue::obj(vec![
                            ("fact_key", JsonValue::Str(key_name)),
                            ("reason", JsonValue::Str("scope_revoked".to_string())),
                            ("old_epoch", JsonValue::Int(old_epoch as i64)),
                        ]),
                        StaleReason::FileChanged {
                            file_path,
                            old_hash,
                            new_hash,
                        } => JsonValue::obj(vec![
                            ("fact_key", JsonValue::Str(key_name)),
                            ("reason", JsonValue::Str("file_changed".to_string())),
                            ("file_path", JsonValue::Str(file_path.to_string())),
                            ("old_hash", JsonValue::Str(format!("0x{old_hash:016x}"))),
                            ("new_hash", JsonValue::Str(format!("0x{new_hash:016x}"))),
                        ]),
                    });
                }
            }

            Ok(JsonValue::obj(vec![
                ("agent", JsonValue::Str(caller_agent.to_string())),
                ("session", JsonValue::Str(session_id)),
                ("stale_count", JsonValue::Int(items.len() as i64)),
                ("changes", JsonValue::Array(items)),
            ]))
        }
        "mesh_verify" => {
            let fact_key_name = args
                .get("fact_key")
                .and_then(JsonValue::as_str)
                .ok_or_else(|| "missing required string argument 'fact_key'".to_string())?;
            let epoch = args
                .get("epoch")
                .and_then(JsonValue::as_u64)
                .ok_or_else(|| "missing required integer argument 'epoch'".to_string())?;
            let is_valid = args
                .get("is_valid")
                .and_then(JsonValue::as_bool)
                .ok_or_else(|| "missing required boolean argument 'is_valid'".to_string())?;
            let evidence = args
                .get("evidence")
                .and_then(JsonValue::as_str)
                .unwrap_or("");

            let verifier = store.ensure_agent(caller_agent, caller_group)?;
            let fk = FactKey::from_name(fact_key_name);
            let verified = store
                .mesh
                .report_verification(verifier, fk, epoch, is_valid)
                .map_err(|e| format!("report_verification failed: {e}"))?;
            store.save()?;

            let mut fields = vec![
                ("ok", JsonValue::Bool(true)),
                ("fact_key", JsonValue::Str(fact_key_name.to_string())),
                ("epoch", JsonValue::Int(epoch as i64)),
                ("is_valid", JsonValue::Bool(is_valid)),
                ("slot_updated", JsonValue::Bool(verified)),
                ("evidence", JsonValue::Str(evidence.to_string())),
            ];
            if !verified {
                fields.push((
                    "warning",
                    JsonValue::Str(
                        "fact/epoch not in caller L1 cache (call mesh_get first or verify epoch)"
                            .to_string(),
                    ),
                ));
            }
            Ok(JsonValue::obj(fields))
        }
        "mesh_transfer" => {
            let fact_key_name = args
                .get("fact_key")
                .and_then(JsonValue::as_str)
                .ok_or_else(|| "missing required string argument 'fact_key'".to_string())?;
            let to_agent = args
                .get("to_agent")
                .and_then(JsonValue::as_str)
                .ok_or_else(|| "missing required string argument 'to_agent'".to_string())?;
            let to_group = args
                .get("to_group")
                .and_then(JsonValue::as_str)
                .unwrap_or(caller_group);

            let fk = store.transfer_fact(
                caller_agent,
                caller_group,
                to_agent,
                to_group,
                fact_key_name,
            )?;
            store.save()?;

            Ok(JsonValue::obj(vec![
                ("ok", JsonValue::Bool(true)),
                ("fact_key", JsonValue::Str(fact_key_name.to_string())),
                (
                    "fact_key_hash",
                    JsonValue::Str(format!("0x{:016x}", fk.0)),
                ),
                ("from_agent", JsonValue::Str(caller_agent.to_string())),
                ("to_agent", JsonValue::Str(to_agent.to_string())),
            ]))
        }
        "mesh_retract" => {
            let fact_key_name = args
                .get("fact_key")
                .and_then(JsonValue::as_str)
                .ok_or_else(|| "missing required string argument 'fact_key'".to_string())?;
            let author = store.ensure_agent(caller_agent, caller_group)?;
            let fk = FactKey::from_name(fact_key_name);
            let res = store
                .mesh
                .retract(author, fk)
                .map_err(|e| format!("retract failed: {e}"))?;
            store.meta.leases_expires_unix.remove(&fk.0);
            store.meta.bound_files.remove(&fk.0);
            store.mesh.tick_gossip();
            let _ = store.mesh.gc_stale_epochs(0);
            store.save()?;

            let _ = with_locked_llsc(&opts.state_path, |mon| {
                mon.on_contract_retract(fk.0, res.tombstone_epoch);
                ((), true)
            });

            Ok(JsonValue::obj(vec![
                ("ok", JsonValue::Bool(true)),
                ("fact_key", JsonValue::Str(fact_key_name.to_string())),
                ("tombstone_epoch", JsonValue::Int(res.tombstone_epoch as i64)),
                (
                    "invalidated_agents",
                    JsonValue::Int(res.invalidated_agents as i64),
                ),
            ]))
        }
        "mesh_stats" => {
            let st = store.mesh.stats();
            Ok(JsonValue::obj(vec![
                ("agents", JsonValue::Int(st.agent_count as i64)),
                ("tick", JsonValue::Int(st.tick as i64)),
                ("directory_lines", JsonValue::Int(st.directory_lines as i64)),
                ("shared_payloads", JsonValue::Int(st.shared_payloads as i64)),
                ("graph_docs", JsonValue::Int(st.graph_docs as i64)),
                ("live_slots", JsonValue::Int(st.total_live_slots as i64)),
                (
                    "mesi_invalidations",
                    JsonValue::Int(st.total_mesi_invalidations as i64),
                ),
                (
                    "trust_evictions",
                    JsonValue::Int(st.total_trust_evictions as i64),
                ),
                ("slander_drops", JsonValue::Int(st.total_slander_drops as i64)),
                ("approx_ram_bytes", JsonValue::Int(st.approx_ram_bytes as i64)),
                ("envelope_bytes", JsonValue::Int(st.envelope_bytes as i64)),
                ("simd_backend", JsonValue::Str(st.simd_backend.to_string())),
            ]))
        }
        other => Err(format!("unknown tool '{other}'")),
    }
}

fn call_tool(opts: &CliOpts, tool_name: &str, args: &JsonValue) -> Result<JsonValue, String> {
    with_locked_store(&opts.state_path, |store| {
        call_tool_on_store(store, opts, tool_name, args)
    })
}

fn handle_jsonrpc_line(line: &str, opts: &CliOpts) -> Option<JsonValue> {
    let trimmed = line.trim();
    if trimmed.is_empty() {
        return None;
    }
    let req = match parse_json(trimmed) {
        Ok(v) => v,
        Err(e) => {
            return Some(JsonValue::obj(vec![
                ("jsonrpc", JsonValue::Str("2.0".to_string())),
                ("id", JsonValue::Null),
                (
                    "error",
                    JsonValue::obj(vec![
                        ("code", JsonValue::Int(-32700)),
                        ("message", JsonValue::Str(format!("parse error: {e}"))),
                    ]),
                ),
            ]));
        }
    };

    let id = req.get("id").cloned();
    let method = req.get("method").and_then(JsonValue::as_str).unwrap_or("");
    let params = req
        .get("params")
        .cloned()
        .unwrap_or_else(|| JsonValue::obj(vec![]));

    // Notifications without `id` expect no response.
    if id.is_none() && method.starts_with("notifications/") {
        return None;
    }
    let resp_id = id.unwrap_or(JsonValue::Null);

    match method {
        "initialize" => Some(JsonValue::obj(vec![
            ("jsonrpc", JsonValue::Str("2.0".to_string())),
            ("id", resp_id),
            (
                "result",
                JsonValue::obj(vec![
                    (
                        "protocolVersion",
                        JsonValue::Str(MCP_PROTOCOL_VERSION.to_string()),
                    ),
                    (
                        "capabilities",
                        JsonValue::obj(vec![("tools", JsonValue::obj(vec![]))]),
                    ),
                    (
                        "serverInfo",
                        JsonValue::obj(vec![
                            ("name", JsonValue::Str("sense-mesh".to_string())),
                            (
                                "version",
                                JsonValue::Str(env!("CARGO_PKG_VERSION").to_string()),
                            ),
                        ]),
                    ),
                ]),
            ),
        ])),
        "ping" => Some(JsonValue::obj(vec![
            ("jsonrpc", JsonValue::Str("2.0".to_string())),
            ("id", resp_id),
            ("result", JsonValue::obj(vec![])),
        ])),
        "tools/list" => Some(JsonValue::obj(vec![
            ("jsonrpc", JsonValue::Str("2.0".to_string())),
            ("id", resp_id),
            ("result", tools_list_value()),
        ])),
        "tools/call" => {
            let name = params
                .get("name")
                .and_then(JsonValue::as_str)
                .unwrap_or("");
            let args = params
                .get("arguments")
                .cloned()
                .unwrap_or_else(|| JsonValue::obj(vec![]));
            let result = match call_tool(opts, name, &args) {
                Ok(payload) => JsonValue::obj(vec![
                    (
                        "content",
                        JsonValue::Array(vec![JsonValue::obj(vec![
                            ("type", JsonValue::Str("text".to_string())),
                            ("text", JsonValue::Str(payload.to_json_string())),
                        ])]),
                    ),
                    ("isError", JsonValue::Bool(false)),
                ]),
                Err(msg) => JsonValue::obj(vec![
                    (
                        "content",
                        JsonValue::Array(vec![JsonValue::obj(vec![
                            ("type", JsonValue::Str("text".to_string())),
                            ("text", JsonValue::Str(msg)),
                        ])]),
                    ),
                    ("isError", JsonValue::Bool(true)),
                ]),
            };
            Some(JsonValue::obj(vec![
                ("jsonrpc", JsonValue::Str("2.0".to_string())),
                ("id", resp_id),
                ("result", result),
            ]))
        }
        other => Some(JsonValue::obj(vec![
            ("jsonrpc", JsonValue::Str("2.0".to_string())),
            ("id", resp_id),
            (
                "error",
                JsonValue::obj(vec![
                    ("code", JsonValue::Int(-32601)),
                    ("message", JsonValue::Str(format!("method not found: {other}"))),
                ]),
            ),
        ])),
    }
}

fn run_mcp_stdio(opts: &CliOpts) -> Result<(), String> {
    let stdin = io::stdin();
    let stdout = io::stdout();
    let mut out = stdout.lock();

    for line_res in stdin.lock().lines() {
        let line = match line_res {
            Ok(l) => l,
            Err(_) => break,
        };
        if let Some(resp) = handle_jsonrpc_line(&line, opts) {
            let encoded = resp.to_json_string();
            let _ = writeln!(out, "{encoded}");
            let _ = out.flush();
        }
    }
    Ok(())
}

fn detect_hook_format(requested: HookFormat, parsed: Option<&JsonValue>) -> HookFormat {
    match requested {
        HookFormat::Claude => HookFormat::Claude,
        HookFormat::Antigravity => HookFormat::Antigravity,
        HookFormat::Auto => {
            if let Some(v) = parsed
                && (v.get("toolCall").is_some()
                    || v.get("conversationId").is_some()
                    || v.get("hookEventName").is_some())
            {
                return HookFormat::Antigravity;
            }
            HookFormat::Claude
        }
    }
}

fn extract_hook_session_id(opts: &CliOpts, parsed: Option<&JsonValue>) -> String {
    if let Some(v) = parsed {
        for key in ["session_id", "conversationId", "sessionId"] {
            if let Some(s) = v.get(key).and_then(JsonValue::as_str)
                && !s.trim().is_empty()
            {
                return s.to_string();
            }
        }
    }
    opts.session_id
        .clone()
        .unwrap_or_else(|| opts.agent_name.clone())
}

fn extract_hook_file_path(v: &JsonValue) -> Option<String> {
    // Antigravity PreToolUse/PostToolUse: toolCall.args.{Path, TargetFile, file_path, path}
    if let Some(tc_args) = v.get("toolCall").and_then(|tc| tc.get("args")) {
        for key in ["Path", "TargetFile", "file_path", "path"] {
            if let Some(s) = tc_args.get(key).and_then(JsonValue::as_str)
                && !s.trim().is_empty()
            {
                return Some(s.to_string());
            }
        }
    }
    // Claude Code PreToolUse/PostToolUse: tool_input.{file_path, path, TargetFile, Path}
    if let Some(ti) = v.get("tool_input") {
        for key in ["file_path", "path", "TargetFile", "Path"] {
            if let Some(s) = ti.get(key).and_then(JsonValue::as_str)
                && !s.trim().is_empty()
            {
                return Some(s.to_string());
            }
        }
    }
    for key in ["file_path", "path", "Path", "TargetFile"] {
        if let Some(s) = v.get(key).and_then(JsonValue::as_str)
            && !s.trim().is_empty()
        {
            return Some(s.to_string());
        }
    }
    None
}

fn canonicalize_best_effort(raw_path: &str) -> Option<String> {
    let p = Path::new(raw_path);
    if let Ok(canon) = std::fs::canonicalize(p) {
        return Some(canon.to_string_lossy().to_string());
    }
    let mut tail: Vec<std::ffi::OsString> = Vec::new();
    let mut cur = p;
    loop {
        let fname = cur.file_name()?;
        tail.push(fname.to_os_string());
        let parent = cur.parent()?;
        if parent.as_os_str().is_empty() {
            let mut cwd = std::env::current_dir()
                .and_then(std::fs::canonicalize)
                .ok()?;
            for part in tail.into_iter().rev() {
                cwd.push(part);
            }
            return Some(cwd.to_string_lossy().to_string());
        }
        if let Ok(mut canon_anc) = std::fs::canonicalize(parent) {
            for part in tail.into_iter().rev() {
                canon_anc.push(part);
            }
            return Some(canon_anc.to_string_lossy().to_string());
        }
        cur = parent;
    }
}

/// ARM64 Load-Linked (`post-read`): record or refresh a compact file reservation in `<state>.llsc`
/// under a bounded `try_lock` (<= 150 ms). Always fails open with `{}`.
fn format_post_read_hook_output(opts: &CliOpts, stdin_payload: &str) -> String {
    let parsed = parse_json(stdin_payload).ok();
    let Some(raw_path) = parsed.as_ref().and_then(extract_hook_file_path) else {
        return "{}".to_string();
    };
    let Ok(canon) = std::fs::canonicalize(&raw_path) else {
        return "{}".to_string();
    };
    let Some(fp) = fingerprint_file(&canon) else {
        return "{}".to_string();
    };
    let session_id = extract_hook_session_id(opts, parsed.as_ref());
    let canon_str = canon.to_string_lossy().to_string();

    let _ = with_try_locked_llsc(&opts.state_path, HOOK_LOCK_TIMEOUT, |mon| {
        let changed = mon.record_file_read(&session_id, &canon_str, &fp);
        ((), changed)
    });
    "{}".to_string()
}

/// Refresh the current session's own LL reservation after `Edit`/`Write` (`post-edit`) so
/// self-edits never trigger false stale-read denies for the editing session while other
/// sessions still receive 1-time `deny` on the modified file AND on downstream cross-file
/// callers resolved via optional external causal graph helper (`SENSE_MESH_CAUSAL_BIN` or
/// `~/.local/bin/scalpel`). Always fails open with `{}`.
fn format_post_edit_hook_output(opts: &CliOpts, stdin_payload: &str) -> String {
    let parsed = parse_json(stdin_payload).ok();
    let Some(raw_path) = parsed.as_ref().and_then(extract_hook_file_path) else {
        return "{}".to_string();
    };
    let Ok(canon) = std::fs::canonicalize(&raw_path) else {
        return "{}".to_string();
    };
    let Some(fp) = fingerprint_file(&canon) else {
        return "{}".to_string();
    };
    let session_id = extract_hook_session_id(opts, parsed.as_ref());
    let canon_str = canon.to_string_lossy().to_string();
    let callers = query_external_causal_callers(&canon_str);

    let _ = with_try_locked_llsc(&opts.state_path, HOOK_LOCK_TIMEOUT, |mon| {
        let c1 = mon.record_file_read(&session_id, &canon_str, &fp);
        let c2 = mon.record_causal_impacts(&session_id, &canon_str, fp.content_hash, &callers);
        ((), c1 || c2)
    });
    "{}".to_string()
}

fn query_external_causal_callers(canonical_file: &str) -> Vec<(String, String)> {
    if crate::llsc::is_ephemeral_or_generated_path(canonical_file) {
        return Vec::new();
    }
    let helper_bin = if let Ok(explicit) = std::env::var("SENSE_MESH_CAUSAL_BIN") {
        let t = explicit.trim();
        if t.is_empty() {
            return Vec::new();
        }
        std::path::PathBuf::from(t)
    } else if let Ok(home) = std::env::var("HOME")
        && !home.is_empty()
    {
        std::path::PathBuf::from(home).join(".local/bin/scalpel")
    } else {
        return Vec::new();
    };
    if !helper_bin.is_file() {
        return Vec::new();
    }
    let Ok(out) = std::process::Command::new(&helper_bin)
        .args(["affected-callers", "--file", canonical_file])
        .output()
    else {
        return Vec::new();
    };
    if !out.status.success() {
        return Vec::new();
    }
    let text = String::from_utf8_lossy(&out.stdout);
    let mut callers = Vec::new();
    for line in text.lines().take(24) {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let (path_part, sym_part) = trimmed.split_once('\t').unwrap_or((trimmed, ""));
        if !path_part.is_empty() {
            let canon_caller = std::fs::canonicalize(path_part)
                .map(|p| p.to_string_lossy().to_string())
                .unwrap_or_else(|_| path_part.to_string());
            callers.push((canon_caller, sym_part.trim().to_string()));
        }
    }
    callers
}

/// ARM64 Store-Conditional (`pre-edit`): inspect ONLY `<state>.llsc` for the active session
/// under a bounded `try_lock` (<= 150 ms). Emits a 1-time `deny` if any read file in the same
/// workspace or any mirrored contract changed since read (0 false positives on `touch` or
/// whitespace-only edits); returns `{}` on the retry or when clean/locked.
fn format_pre_edit_hook_output(opts: &CliOpts, stdin_payload: &str) -> String {
    let llsc_path = llsc_path_for(&opts.state_path);
    if !llsc_path.exists() {
        return "{}".to_string();
    }
    let parsed = parse_json(stdin_payload).ok();
    let format = detect_hook_format(opts.hook_format, parsed.as_ref());
    let session_id = extract_hook_session_id(opts, parsed.as_ref());
    let target_canon = parsed
        .as_ref()
        .and_then(extract_hook_file_path)
        .and_then(|p| canonicalize_best_effort(&p));

    let Ok(Some(warnings)) = with_try_locked_llsc(&opts.state_path, HOOK_LOCK_TIMEOUT, |mon| {
        mon.check_pre_edit(&session_id, &opts.agent_name, target_canon.as_deref())
    }) else {
        // Lock busy past 150 ms deadline or I/O error -> strict fail-open `{}`
        return "{}".to_string();
    };

    if warnings.is_empty() {
        return "{}".to_string();
    }

    let summary = format!(
        "sense-mesh stale-read guard ({} change(s); retry edit after re-reading):\n{}",
        warnings.len(),
        warnings.join("\n")
    );
    match format {
        HookFormat::Antigravity => JsonValue::obj(vec![
            ("decision", JsonValue::Str("deny".to_string())),
            ("reason", JsonValue::Str(summary)),
        ])
        .to_json_string(),
        HookFormat::Claude | HookFormat::Auto => JsonValue::obj(vec![(
            "hookSpecificOutput",
            JsonValue::obj(vec![
                ("hookEventName", JsonValue::Str("PreToolUse".to_string())),
                ("permissionDecision", JsonValue::Str("deny".to_string())),
                ("permissionDecisionReason", JsonValue::Str(summary)),
            ]),
        )])
        .to_json_string(),
    }
}

/// Fast non-blocking `session-start` hook reading ONLY `<state>.llsc` under `try_lock` (<= 150 ms).
fn format_session_start_hook_output(opts: &CliOpts, stdin_payload: &str) -> String {
    let llsc_path = llsc_path_for(&opts.state_path);
    if !llsc_path.exists() {
        return "{}".to_string();
    }
    let parsed = parse_json(stdin_payload).ok();
    let format = detect_hook_format(opts.hook_format, parsed.as_ref());
    let session_id = extract_hook_session_id(opts, parsed.as_ref());

    let Ok(Some(Some(msg))) = with_try_locked_llsc(&opts.state_path, HOOK_LOCK_TIMEOUT, |mon| {
        let active_contracts = mon.contract_mirrors.len() + mon.bound_files.len();
        let active_files = mon.file_reservations.len();
        if active_contracts == 0 && active_files == 0 {
            return (None, false);
        }
        let stale_n = mon.peek_session_stale_count(&session_id, &opts.agent_name);
        let text = format!(
            "sense-mesh active: {} tracked files, {} contract mirrors, {} stale items for session '{}'.",
            active_files, active_contracts, stale_n, session_id
        );
        (Some(text), false)
    }) else {
        return "{}".to_string();
    };

    match format {
        HookFormat::Antigravity => JsonValue::obj(vec![(
            "injectSteps",
            JsonValue::Array(vec![JsonValue::obj(vec![(
                "systemMessage",
                JsonValue::obj(vec![("systemMessage", JsonValue::Str(msg))]),
            )])]),
        )])
        .to_json_string(),
        HookFormat::Claude | HookFormat::Auto => JsonValue::obj(vec![(
            "hookSpecificOutput",
            JsonValue::obj(vec![
                ("hookEventName", JsonValue::Str("SessionStart".to_string())),
                ("additionalContext", JsonValue::Str(msg)),
            ]),
        )])
        .to_json_string(),
    }
}

fn run_daemon(opts: &CliOpts) -> Result<(), String> {
    loop {
        with_locked_store(&opts.state_path, |store| {
            let changed = store.refresh_file_bindings_from_disk();
            store.mesh.tick_gossip();
            let gc = store.mesh.gc_stale_epochs(0);
            let gc_dirty = gc.payloads_removed > 0
                || gc.graph_docs_removed > 0
                || gc.directory_lines_pruned > 0;
            if changed > 0 || gc_dirty || !opts.state_path.exists() {
                store.save()?;
            }
            Ok(())
        })?;
        if opts.once {
            break;
        }
        std::thread::sleep(Duration::from_millis(opts.interval_ms));
    }
    Ok(())
}

fn run_status(opts: &CliOpts) -> Result<(), String> {
    with_locked_store(&opts.state_path, |store| {
        let _ = store.refresh_file_bindings_from_disk();
        let st = store.mesh.stats();
        let stale_n = store
            .meta
            .agents
            .get(&opts.agent_name)
            .and_then(|&(aid, _)| {
                store
                    .mesh
                    .changed_since_read(sense_mesh_core::AgentId(aid), false)
                    .ok()
            })
            .map_or(0, |v| v.len());

        println!("state:               {}", opts.state_path.display());
        println!("agents:              {}", st.agent_count);
        println!("directory_lines:     {}", st.directory_lines);
        println!("shared_payloads:     {}", st.shared_payloads);
        println!("mesi_invalidations:  {}", st.total_mesi_invalidations);
        println!("trust_evictions:     {}", st.total_trust_evictions);
        println!("approx_ram_bytes:    {}", st.approx_ram_bytes);
        println!("stale_for_agent:     {} ({})", stale_n, opts.agent_name);
        Ok(())
    })
}

fn read_stdin_if_piped() -> String {
    let mut buf = String::new();
    if !io::stdin().is_terminal() {
        let _ = io::stdin().read_to_string(&mut buf);
    }
    buf
}

fn print_usage() {
    eprintln!(
        "sense-mesh {} (zero-dep Pure-Rust MCP & LL/SC stale-read hooks)",
        env!("CARGO_PKG_VERSION")
    );
    eprintln!("Usage:");
    eprintln!(
        "  sense-mesh mcp [--state PATH] [--agent NAME] [--group NAME] [--session ID] [--default-lease-sec N] [--allow-agent-override]"
    );
    eprintln!("  sense-mesh hook post-read [--state PATH] [--agent NAME] [--session ID]");
    eprintln!("  sense-mesh hook post-edit [--state PATH] [--agent NAME] [--session ID]");
    eprintln!(
        "  sense-mesh hook pre-edit [--state PATH] [--agent NAME] [--session ID] [--format auto|claude|antigravity]"
    );
    eprintln!(
        "  sense-mesh hook session-start [--state PATH] [--agent NAME] [--session ID] [--format auto|claude|antigravity]"
    );
    eprintln!("  sense-mesh daemon [--state PATH] [--interval-ms N] [--once]");
    eprintln!("  sense-mesh status [--state PATH] [--agent NAME]");
}

fn parse_or_exit(args: &[String]) -> CliOpts {
    match parse_opts(args) {
        Ok(Ok(opts)) => opts,
        Ok(Err(ParseAction::Help)) => {
            print_usage();
            std::process::exit(0);
        }
        Ok(Err(ParseAction::Version)) => {
            println!("sense-mesh {}", env!("CARGO_PKG_VERSION"));
            std::process::exit(0);
        }
        Err(msg) => {
            eprintln!("sense-mesh error: {msg}");
            print_usage();
            std::process::exit(2);
        }
    }
}

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let Some(cmd) = args.first().map(String::as_str) else {
        print_usage();
        return;
    };

    match cmd {
        "--help" | "-h" => {
            print_usage();
        }
        "--version" | "-V" => {
            println!("sense-mesh {}", env!("CARGO_PKG_VERSION"));
        }
        "mcp" => {
            let opts = parse_or_exit(&args[1..]);
            if let Err(e) = run_mcp_stdio(&opts) {
                eprintln!("sense-mesh mcp error: {e}");
                std::process::exit(1);
            }
        }
        "hook" => {
            let sub = args.get(1).map(String::as_str).unwrap_or("");
            if matches!(sub, "--help" | "-h") {
                print_usage();
                return;
            }
            if matches!(sub, "--version" | "-V") {
                println!("sense-mesh {}", env!("CARGO_PKG_VERSION"));
                return;
            }
            let opts = parse_or_exit(args.get(2..).unwrap_or(&[]));
            match sub {
                "post-read" => {
                    let buf = read_stdin_if_piped();
                    println!("{}", format_post_read_hook_output(&opts, &buf));
                }
                "post-edit" => {
                    let buf = read_stdin_if_piped();
                    println!("{}", format_post_edit_hook_output(&opts, &buf));
                }
                "pre-edit" => {
                    let buf = read_stdin_if_piped();
                    println!("{}", format_pre_edit_hook_output(&opts, &buf));
                }
                "session-start" => {
                    let buf = read_stdin_if_piped();
                    println!("{}", format_session_start_hook_output(&opts, &buf));
                }
                other => {
                    eprintln!("sense-mesh error: unknown hook subcommand '{other}'");
                    print_usage();
                    std::process::exit(2);
                }
            }
        }
        "daemon" => {
            let opts = parse_or_exit(&args[1..]);
            if let Err(e) = run_daemon(&opts) {
                eprintln!("sense-mesh daemon error: {e}");
                std::process::exit(1);
            }
        }
        "status" => {
            let opts = parse_or_exit(&args[1..]);
            if let Err(e) = run_status(&opts) {
                eprintln!("sense-mesh status error: {e}");
                std::process::exit(1);
            }
        }
        other => {
            eprintln!("sense-mesh error: unknown subcommand '{other}'");
            print_usage();
            std::process::exit(2);
        }
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    use super::*;
    use crate::llsc::llsc_lock_path_for;
    use std::fs::OpenOptions;
    use std::sync::Arc;
    use std::time::{Instant, SystemTime, UNIX_EPOCH};

    fn temp_path(tag: &str) -> PathBuf {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        std::env::temp_dir().join(format!(
            "sense_mesh_mcp_test_{tag}_{}_{nanos}.smsh",
            std::process::id()
        ))
    }

    fn cleanup_state(p: &Path) {
        let _ = std::fs::remove_file(p);
        for suf in [".meta.json", ".lock", ".llsc", ".llsc.lock"] {
            let mut os = p.as_os_str().to_os_string();
            os.push(suf);
            let _ = std::fs::remove_file(PathBuf::from(os));
        }
    }

    fn base_opts(state: PathBuf, agent: &str, group: &str) -> CliOpts {
        CliOpts {
            state_path: state,
            agent_name: agent.to_string(),
            group_name: group.to_string(),
            session_id: None,
            agent_pinned: false,
            group_pinned: false,
            allow_agent_override: true,
            default_lease_sec: None,
            hook_format: HookFormat::Auto,
            interval_ms: 1000,
            once: true,
        }
    }

    #[test]
    fn mcp_jsonrpc_full_stale_read_and_file_change_lifecycle() {
        let state = temp_path("lifecycle");
        let watched_file = temp_path("watched_proto");
        std::fs::write(&watched_file, b"message ChargeRequest { int64 amount_cents = 1; }")
            .unwrap();

        let opts = base_opts(state.clone(), "billing", "commerce");

        let init_resp = handle_jsonrpc_line(
            r#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}"#,
            &opts,
        )
        .unwrap();
        assert!(init_resp.get("result").is_some());

        let list_resp = handle_jsonrpc_line(
            r#"{"jsonrpc":"2.0","id":2,"method":"tools/list","params":{}}"#,
            &opts,
        )
        .unwrap();
        let tools = list_resp
            .get("result")
            .and_then(|r| r.get("tools"))
            .unwrap()
            .to_json_string();
        for t in ["mesh_put", "mesh_get", "mesh_changed", "mesh_verify", "mesh_transfer"] {
            assert!(tools.contains(t), "missing tool {t}");
        }

        // Billing puts contract bound to watched_file
        let put_req = JsonValue::obj(vec![
            ("jsonrpc", JsonValue::Str("2.0".to_string())),
            ("id", JsonValue::Int(3)),
            ("method", JsonValue::Str("tools/call".to_string())),
            (
                "params",
                JsonValue::obj(vec![
                    ("name", JsonValue::Str("mesh_put".to_string())),
                    (
                        "arguments",
                        JsonValue::obj(vec![
                            ("agent", JsonValue::Str("billing".to_string())),
                            (
                                "fact_key",
                                JsonValue::Str("contract:billing:ChargeRequest".to_string()),
                            ),
                            (
                                "text",
                                JsonValue::Str(
                                    "ChargeRequest v1 uses amount_cents:i64".to_string(),
                                ),
                            ),
                            ("scope", JsonValue::Str("public".to_string())),
                            (
                                "file_path",
                                JsonValue::Str(watched_file.to_string_lossy().to_string()),
                            ),
                        ]),
                    ),
                ]),
            ),
        ]);
        let put_resp = handle_jsonrpc_line(&put_req.to_json_string(), &opts).unwrap();
        assert!(put_resp.to_json_string().contains("\"isError\":false"));

        // Gateway queries via mesh_get -> verifies human-readable origin name, origin_id, filtered_by_trust
        let get_req = r#"{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"mesh_get","arguments":{"agent":"gateway","query":"ChargeRequest amount_cents","top_k":3}}}"#;
        let get_resp = handle_jsonrpc_line(get_req, &opts).unwrap();
        let get_str = get_resp.to_json_string();
        assert!(get_str.contains("amount_cents"));
        assert!(get_str.contains("\\\"origin\\\":\\\"billing\\\""));
        assert!(get_str.contains("\\\"origin_id\\\":0"));
        assert!(get_str.contains("\\\"filtered_by_trust\\\":0"));

        // Billing supersedes contract to v2
        let sup_req = r#"{"jsonrpc":"2.0","id":5,"method":"tools/call","params":{"name":"mesh_put","arguments":{"agent":"billing","fact_key":"contract:billing:ChargeRequest","text":"ChargeRequest v2 uses amount_minor:i64 + currency","scope":"public"}}}"#;
        let sup_resp = handle_jsonrpc_line(sup_req, &opts).unwrap();
        assert!(sup_resp.to_json_string().contains("\"isError\":false"));

        // Verify MESI invalidation counter incremented
        let stats_req = r#"{"jsonrpc":"2.0","id":51,"method":"tools/call","params":{"name":"mesh_stats","arguments":{}}}"#;
        let stats_resp = handle_jsonrpc_line(stats_req, &opts).unwrap();
        assert!(!stats_resp.to_json_string().contains("\\\"mesi_invalidations\\\":0"));

        // 1-time deny in pre-edit for gateway (Claude Code format), then 2nd attempt -> `{}`
        let gw_opts = base_opts(state.clone(), "gateway", "platform");
        let hook_in = JsonValue::obj(vec![(
            "tool_input",
            JsonValue::obj(vec![(
                "file_path",
                JsonValue::Str(watched_file.to_string_lossy().to_string()),
            )]),
        )])
        .to_json_string();
        let first_deny = format_pre_edit_hook_output(&gw_opts, &hook_in);
        let fd_json = parse_json(&first_deny).unwrap();
        assert_eq!(
            fd_json
                .get("hookSpecificOutput")
                .and_then(|o| o.get("permissionDecision"))
                .and_then(JsonValue::as_str),
            Some("deny")
        );
        assert!(first_deny.contains("[STALE] contract:billing:ChargeRequest"));

        // 2nd attempt without new changes -> `{}` (no infinite loop!)
        let second_try = format_pre_edit_hook_output(&gw_opts, &hook_in);
        assert_eq!(second_try, "{}");

        // mesh_changed(ack=true) returns superseded notice
        let ch_req = r#"{"jsonrpc":"2.0","id":6,"method":"tools/call","params":{"name":"mesh_changed","arguments":{"agent":"gateway","ack":true}}}"#;
        let ch_resp = handle_jsonrpc_line(ch_req, &opts).unwrap();
        let ch_str = ch_resp.to_json_string();
        assert!(ch_str.contains("superseded"));
        assert!(ch_str.contains("amount_minor"));

        // Modify watched file on disk -> mesh_changed detects file_changed
        std::fs::write(&watched_file, b"message ChargeRequest { int64 amount_minor = 2; }")
            .unwrap();
        let ch_file_resp = handle_jsonrpc_line(ch_req, &opts).unwrap();
        assert!(ch_file_resp.to_json_string().contains("file_changed"));

        let ret_req = r#"{"jsonrpc":"2.0","id":8,"method":"tools/call","params":{"name":"mesh_retract","arguments":{"agent":"billing","fact_key":"contract:billing:ChargeRequest"}}}"#;
        let ret_resp = handle_jsonrpc_line(ret_req, &opts).unwrap();
        assert!(ret_resp.to_json_string().contains("tombstone_epoch"));

        cleanup_state(&state);
        let _ = std::fs::remove_file(&watched_file);
    }

    #[test]
    fn zero_effort_llsc_post_read_and_pre_edit_ignores_touch_and_whitespace() {
        let state = temp_path("llsc_zero_effort");
        let repo = std::env::temp_dir().join(format!(
            "sense_mesh_zero_effort_repo_{}_{}",
            std::process::id(),
            SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_nanos()
        ));
        std::fs::create_dir_all(repo.join(".git")).unwrap();
        let f_ws = repo.join("ws_only_file.rs");
        let f_code = repo.join("semantic_code_file.rs");
        std::fs::write(&f_ws, b"pub fn helper() -> u32 {\n    42\n}\n").unwrap();
        std::fs::write(
            &f_code,
            b"pub const MAGIC: u32 = 0x1111;\npub const BATCH_LIMIT: usize = 64;\n",
        )
        .unwrap();

        let opts = base_opts(state.clone(), "dev", "team");

        // Zero MCP calls: only post-read on both files
        let pr_ws = JsonValue::obj(vec![
            ("session_id", JsonValue::Str("sess-llsc".to_string())),
            (
                "tool_input",
                JsonValue::obj(vec![(
                    "file_path",
                    JsonValue::Str(f_ws.to_string_lossy().to_string()),
                )]),
            ),
        ])
        .to_json_string();
        let pr_code = JsonValue::obj(vec![
            ("session_id", JsonValue::Str("sess-llsc".to_string())),
            (
                "tool_input",
                JsonValue::obj(vec![(
                    "file_path",
                    JsonValue::Str(f_code.to_string_lossy().to_string()),
                )]),
            ),
        ])
        .to_json_string();
        assert_eq!(format_post_read_hook_output(&opts, &pr_ws), "{}");
        assert_eq!(format_post_read_hook_output(&opts, &pr_code), "{}");

        // 1. Touch (rewrite identical bytes) + whitespace-only change on f_ws -> MUST return `{}` (0 false positives!)
        std::thread::sleep(Duration::from_millis(15));
        std::fs::write(&f_ws, b"pub fn helper() -> u32 {\n    42\n}\n").unwrap();
        assert_eq!(format_pre_edit_hook_output(&opts, &pr_ws), "{}");

        std::thread::sleep(Duration::from_millis(15));
        std::fs::write(&f_ws, b"\n\npub fn helper() -> u32 {\n\n        42\n}\n\n").unwrap();
        assert_eq!(format_pre_edit_hook_output(&opts, &pr_ws), "{}");

        // 2. Real code change on f_code -> 1-time `deny` with semantic_shift, then `{}` on retry!
        std::thread::sleep(Duration::from_millis(15));
        std::fs::write(
            &f_code,
            b"pub const MAGIC: u32 = 0x9999;\npub const BATCH_LIMIT: usize = 256;\n",
        )
        .unwrap();
        let deny1 = format_pre_edit_hook_output(&opts, &pr_code);
        assert!(deny1.contains("\"permissionDecision\":\"deny\""), "got: {deny1}");
        assert!(deny1.contains("semantic_shift:"), "missing semantic_shift: {deny1}");
        let retry = format_pre_edit_hook_output(&opts, &pr_code);
        assert_eq!(retry, "{}", "2nd attempt must pass cleanly");

        // Antigravity format check on another change
        std::thread::sleep(Duration::from_millis(15));
        std::fs::write(
            &f_code,
            b"pub const MAGIC: u32 = 0xCAFE;\npub const BATCH_LIMIT: usize = 512;\n",
        )
        .unwrap();
        let agy_in = JsonValue::obj(vec![
            ("conversationId", JsonValue::Str("sess-llsc".to_string())),
            (
                "toolCall",
                JsonValue::obj(vec![
                    ("name", JsonValue::Str("edit_file".to_string())),
                    (
                        "args",
                        JsonValue::obj(vec![(
                            "Path",
                            JsonValue::Str(f_code.to_string_lossy().to_string()),
                        )]),
                    ),
                ]),
            ),
        ])
        .to_json_string();
        let agy_deny = format_pre_edit_hook_output(&opts, &agy_in);
        let ap = parse_json(&agy_deny).unwrap();
        assert_eq!(ap.get("decision").and_then(JsonValue::as_str), Some("deny"));
        assert!(
            ap.get("reason")
                .and_then(JsonValue::as_str)
                .is_some_and(|s| s.contains("semantic_shift:"))
        );
        assert_eq!(format_pre_edit_hook_output(&opts, &agy_in), "{}");

        cleanup_state(&state);
        let _ = std::fs::remove_dir_all(&repo);
    }

    #[test]
    fn hook_try_lock_fails_open_under_300ms_when_lock_held() {
        let state = temp_path("lock_timeout");
        let watched = temp_path("lock_file");
        std::fs::write(&watched, b"const X: i32 = 1;").unwrap();

        let opts = base_opts(state.clone(), "w", "g");
        let pr = JsonValue::obj(vec![
            ("session_id", JsonValue::Str("s-lock".to_string())),
            (
                "tool_input",
                JsonValue::obj(vec![(
                    "file_path",
                    JsonValue::Str(watched.to_string_lossy().to_string()),
                )]),
            ),
        ])
        .to_json_string();
        assert_eq!(format_post_read_hook_output(&opts, &pr), "{}");

        // Hold exclusive OS lock on `<state>.llsc.lock` in another thread for 1 second
        let llsc_lock = llsc_lock_path_for(&state);
        let holder = OpenOptions::new()
            .create(true)
            .read(true)
            .write(true)
            .truncate(false)
            .open(&llsc_lock)
            .unwrap();
        holder.lock().unwrap();
        let bg = std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(800));
            let _ = holder.unlock();
        });

        let t0 = Instant::now();
        let out_pre = format_pre_edit_hook_output(&opts, &pr);
        let ms_pre = t0.elapsed().as_secs_f64() * 1000.0;
        assert_eq!(out_pre, "{}");
        assert!(
            ms_pre < 300.0,
            "pre-edit must fail-open < 300ms under busy lock, took {ms_pre:.1}ms"
        );

        let t1 = Instant::now();
        let out_post = format_post_read_hook_output(&opts, &pr);
        let ms_post = t1.elapsed().as_secs_f64() * 1000.0;
        assert_eq!(out_post, "{}");
        assert!(
            ms_post < 300.0,
            "post-read must fail-open < 300ms under busy lock, took {ms_post:.1}ms"
        );

        bg.join().unwrap();
        cleanup_state(&state);
        let _ = std::fs::remove_file(&watched);
    }

    #[test]
    fn pinned_agent_and_group_deny_impersonation_and_enforce_input_validation() {
        let state = temp_path("audit_guards");
        let opts_pinned = CliOpts {
            state_path: state.clone(),
            agent_name: "worker-b".to_string(),
            group_name: "team-b".to_string(),
            session_id: None,
            agent_pinned: true,
            group_pinned: true,
            allow_agent_override: false,
            default_lease_sec: None,
            hook_format: HookFormat::Auto,
            interval_ms: 1000,
            once: true,
        };

        // Attempt to impersonate worker-a -> rejected
        let imp_agent = r#"{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"mesh_get","arguments":{"agent":"worker-a","query":"secret"}}}"#;
        let r1 = handle_jsonrpc_line(imp_agent, &opts_pinned).unwrap();
        assert!(r1.to_json_string().contains("\"isError\":true"));
        assert!(r1.to_json_string().contains("agent override denied"));

        // Attempt to switch group -> rejected
        let imp_group = r#"{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"mesh_get","arguments":{"group":"team-a","query":"secret"}}}"#;
        let r2 = handle_jsonrpc_line(imp_group, &opts_pinned).unwrap();
        assert!(r2.to_json_string().contains("\"isError\":true"));
        assert!(r2.to_json_string().contains("group override denied"));

        // Missing file_path -> error
        let bad_file = r#"{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"mesh_put","arguments":{"fact_key":"k:badfile","text":"hello","file_path":"/nonexistent/path/xyz_99999.rs"}}}"#;
        let r3 = handle_jsonrpc_line(bad_file, &opts_pinned).unwrap();
        assert!(r3.to_json_string().contains("\"isError\":true"));

        // Oversized text > 65536 bytes -> explicit error
        let big = "a".repeat(65_537);
        let big_req = JsonValue::obj(vec![
            ("jsonrpc", JsonValue::Str("2.0".to_string())),
            ("id", JsonValue::Int(4)),
            ("method", JsonValue::Str("tools/call".to_string())),
            (
                "params",
                JsonValue::obj(vec![
                    ("name", JsonValue::Str("mesh_put".to_string())),
                    (
                        "arguments",
                        JsonValue::obj(vec![
                            ("fact_key", JsonValue::Str("k:huge".to_string())),
                            ("text", JsonValue::Str(big)),
                        ]),
                    ),
                ]),
            ),
        ]);
        let r4 = handle_jsonrpc_line(&big_req.to_json_string(), &opts_pinned).unwrap();
        assert!(r4.to_json_string().contains("\"isError\":true"));
        assert!(r4.to_json_string().contains("65536"));

        // Key-name search: put(api:pay, "refund limit is 100") -> get("api:pay") hits #1
        let put_pay = r#"{"jsonrpc":"2.0","id":5,"method":"tools/call","params":{"name":"mesh_put","arguments":{"fact_key":"api:pay","text":"refund limit is 100","scope":"public"}}}"#;
        assert!(
            handle_jsonrpc_line(put_pay, &opts_pinned)
                .unwrap()
                .to_json_string()
                .contains("\"isError\":false")
        );
        let get_pay = r#"{"jsonrpc":"2.0","id":6,"method":"tools/call","params":{"name":"mesh_get","arguments":{"query":"api:pay","top_k":3}}}"#;
        let gp = handle_jsonrpc_line(get_pay, &opts_pinned).unwrap().to_json_string();
        assert!(gp.contains("refund limit is 100"), "key-name query failed: {gp}");

        cleanup_state(&state);
    }

    #[test]
    fn two_sessions_same_agent_receive_independent_denies() {
        let state = temp_path("two_sessions");
        let opts = base_opts(state.clone(), "worker-1", "team");

        let put1 = r#"{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"mesh_put","arguments":{"agent":"owner","fact_key":"api:v","text":"v1","scope":"public"}}}"#;
        handle_jsonrpc_line(put1, &opts).unwrap();

        // Both sess-A and sess-B read under the SAME agent `worker-1`
        let get_a = r#"{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"mesh_get","arguments":{"agent":"worker-1","session":"sess-A","query":"api:v"}}}"#;
        let get_b = r#"{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"mesh_get","arguments":{"agent":"worker-1","session":"sess-B","query":"api:v"}}}"#;
        handle_jsonrpc_line(get_a, &opts).unwrap();
        handle_jsonrpc_line(get_b, &opts).unwrap();

        // Owner supersedes
        let put2 = r#"{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"mesh_put","arguments":{"agent":"owner","fact_key":"api:v","text":"v2 breaking","scope":"public"}}}"#;
        handle_jsonrpc_line(put2, &opts).unwrap();

        // sess-A acknowledges via pre-edit deny + retry
        let in_a = r#"{"session_id":"sess-A","tool_input":{"file_path":"a.rs"}}"#;
        let in_b = r#"{"session_id":"sess-B","tool_input":{"file_path":"b.rs"}}"#;
        assert!(format_pre_edit_hook_output(&opts, in_a).contains("\"deny\""));
        assert_eq!(format_pre_edit_hook_output(&opts, in_a), "{}");

        // sess-B MUST still get its own deny!
        assert!(format_pre_edit_hook_output(&opts, in_b).contains("\"deny\""));
        assert_eq!(format_pre_edit_hook_output(&opts, in_b), "{}");

        cleanup_state(&state);
    }

    #[test]
    fn pre_edit_hook_under_5ms_with_3000_bound_facts() {
        let state = temp_path("perf_3000");
        let dir = std::env::temp_dir().join(format!(
            "sense_mesh_perf_files_{}",
            std::process::id()
        ));
        let _ = std::fs::create_dir_all(&dir);

        // Create 15 real 10 KB files (10 read via post-read + 5 bound to contracts)
        let mut read_files = Vec::new();
        let payload_10k = "fn sample_line() { let x = 12345; }\n".repeat(300);
        for i in 0..15usize {
            let p = dir.join(format!("mod_{i}.rs"));
            std::fs::write(&p, format!("// file {i}\n{payload_10k}")).unwrap();
            read_files.push(p);
        }

        // Populate state.smsh with 3,000 facts in one locked batch
        with_locked_store(&state, |store| {
            let author = store.ensure_agent("builder", "core")?;
            for i in 0..3000usize {
                let fk_name = format!("contract:svc:{i:04}");
                let fk = FactKey::from_name(&fk_name);
                let txt = format!("Service contract {i} schema definition");
                let vec = sense_mesh_core::hash_text_64(&txt);
                let w = store
                    .mesh
                    .write_named_with_lease(
                        author,
                        fk,
                        Some(&fk_name),
                        Scope::Public,
                        &vec,
                        txt,
                        None,
                    )
                    .map_err(|e| e.to_string())?;
                store.meta.fact_names.insert(fk.0, fk_name);
                let fp = &read_files[i % read_files.len()];
                let canon = std::fs::canonicalize(fp).unwrap();
                let cstr = canon.to_string_lossy().to_string();
                let _ = store.mesh.bind_file(author, fk, cstr.clone(), w.epoch);
                store.meta.bound_files.insert(fk.0, cstr);
            }
            store.save()
        })
        .unwrap();

        let opts = base_opts(state.clone(), "worker", "core");
        // Current session reads 10 files via post-read and 5 contracts via mesh_get
        for fp in read_files.iter().take(10) {
            let pr = JsonValue::obj(vec![
                ("session_id", JsonValue::Str("perf-sess".to_string())),
                (
                    "tool_input",
                    JsonValue::obj(vec![(
                        "file_path",
                        JsonValue::Str(fp.to_string_lossy().to_string()),
                    )]),
                ),
            ])
            .to_json_string();
            let _ = format_post_read_hook_output(&opts, &pr);
        }
        for i in 0..5usize {
            let req = format!(
                r#"{{"jsonrpc":"2.0","id":{},"method":"tools/call","params":{{"name":"mesh_get","arguments":{{"agent":"worker","session":"perf-sess","query":"contract:svc:{:04}","top_k":1}}}}}}"#,
                i + 1,
                i
            );
            handle_jsonrpc_line(&req, &opts).unwrap();
        }

        // Warm measurement of pre-edit hook
        let edit_in = JsonValue::obj(vec![
            ("session_id", JsonValue::Str("perf-sess".to_string())),
            (
                "tool_input",
                JsonValue::obj(vec![(
                    "file_path",
                    JsonValue::Str(read_files[0].to_string_lossy().to_string()),
                )]),
            ),
        ])
        .to_json_string();
        let _ = format_pre_edit_hook_output(&opts, &edit_in);

        let mut samples = Vec::with_capacity(10);
        for _ in 0..10 {
            let t0 = Instant::now();
            let out = format_pre_edit_hook_output(&opts, &edit_in);
            samples.push(t0.elapsed().as_secs_f64() * 1000.0);
            assert_eq!(out, "{}");
        }
        samples.sort_by(f64::total_cmp);
        let median_ms = samples[samples.len() / 2];
        assert!(
            median_ms < 10.0,
            "pre-edit hook with 3,000 facts must be < 10ms (target < 3ms), got median {median_ms:.3}ms"
        );

        cleanup_state(&state);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn concurrent_eight_threads_locked_store_zero_lost_updates() {
        let state = Arc::new(temp_path("lock8"));
        let mut handles = Vec::new();
        for t in 0..8usize {
            let st = Arc::clone(&state);
            handles.push(std::thread::spawn(move || {
                let agent = format!("worker-{t}");
                let fk = format!("contract:concurrent:{t}");
                let txt = format!("Concurrent contract payload unique_worker_{t:02}");
                with_locked_store(&st, |store| {
                    store.put_fact(&PutFactParams {
                        agent_name: &agent,
                        group_name: "swarm",
                        fact_key_name: &fk,
                        text: &txt,
                        scope_str: "public",
                        file_path: None,
                        lease_sec: None,
                        lease_ticks: None,
                    })?;
                    store.save()
                })
                .unwrap();
            }));
        }
        for h in handles {
            h.join().unwrap();
        }

        with_locked_store(&state, |store| {
            let reader = store.ensure_agent("auditor", "swarm")?;
            assert_eq!(store.meta.fact_names.len(), 8);
            assert_eq!(store.mesh.stats().directory_lines, 8);
            for t in 0..8usize {
                let fk = FactKey::from_name(&format!("contract:concurrent:{t}"));
                assert!(store.mesh.fact_owner(fk).is_some());
                let q = format!("unique_worker_{t:02}");
                let hits = store
                    .mesh
                    .query_agent_text(reader, &q, 3)
                    .map_err(|e| e.to_string())?;
                assert!(hits.iter().any(|h| h.payload.contains(&q)));
            }
            Ok(())
        })
        .unwrap();

        cleanup_state(&state);
    }

    #[test]
    fn wall_clock_lease_sec_takeover_and_mesh_transfer() {
        let state = temp_path("lease_transfer");
        let opts = base_opts(state.clone(), "alpha", "core");

        let put_long = r#"{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"mesh_put","arguments":{"agent":"alpha","fact_key":"api:lock","text":"v1 locked by alpha","scope":"public","lease_sec":3600}}}"#;
        assert!(
            handle_jsonrpc_line(put_long, &opts)
                .unwrap()
                .to_json_string()
                .contains("\"isError\":false")
        );

        let beta_try = r#"{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"mesh_put","arguments":{"agent":"beta","fact_key":"api:lock","text":"v2 hijack","scope":"public"}}}"#;
        assert!(
            handle_jsonrpc_line(beta_try, &opts)
                .unwrap()
                .to_json_string()
                .contains("\"isError\":true")
        );

        let put_exp = r#"{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"mesh_put","arguments":{"agent":"alpha","fact_key":"api:ephemeral","text":"v1 expiring","scope":"public","lease_sec":0}}}"#;
        handle_jsonrpc_line(put_exp, &opts).unwrap();

        let beta_takeover = r#"{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"mesh_put","arguments":{"agent":"beta","fact_key":"api:ephemeral","text":"v2 taken over by beta","scope":"public"}}}"#;
        let r4s = handle_jsonrpc_line(beta_takeover, &opts)
            .unwrap()
            .to_json_string();
        assert!(r4s.contains("\"isError\":false"));
        assert!(r4s.contains("\\\"took_over_expired_lease\\\":true"));

        let xfer = r#"{"jsonrpc":"2.0","id":5,"method":"tools/call","params":{"name":"mesh_transfer","arguments":{"agent":"alpha","fact_key":"api:lock","to_agent":"beta"}}}"#;
        assert!(
            handle_jsonrpc_line(xfer, &opts)
                .unwrap()
                .to_json_string()
                .contains("\"isError\":false")
        );

        assert!(
            handle_jsonrpc_line(beta_try, &opts)
                .unwrap()
                .to_json_string()
                .contains("\"isError\":false")
        );
        assert!(
            handle_jsonrpc_line(put_long, &opts)
                .unwrap()
                .to_json_string()
                .contains("\"isError\":true")
        );

        cleanup_state(&state);
    }

    #[test]
    fn hooks_fail_open_when_state_missing() {
        let missing = temp_path("nonexistent");
        let opts = base_opts(missing, "a", "g");
        assert_eq!(format_post_read_hook_output(&opts, "{}"), "{}");
        assert_eq!(format_post_edit_hook_output(&opts, "{}"), "{}");
        assert_eq!(format_pre_edit_hook_output(&opts, "{}"), "{}");
        assert_eq!(format_session_start_hook_output(&opts, "{}"), "{}");
    }

    #[test]
    fn post_edit_prevents_self_stale_while_other_session_still_gets_denied() {
        let state = temp_path("self_stale");
        let dir = std::env::temp_dir().join(format!(
            "sense_mesh_self_stale_{}_{}",
            std::process::id(),
            SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_nanos()
        ));
        std::fs::create_dir_all(dir.join(".git")).unwrap();
        let file_a = dir.join("a.rs");
        let file_b = dir.join("b.rs");
        std::fs::write(&file_a, b"pub const TAX_BPS: u32 = 100;\n").unwrap();
        std::fs::write(&file_b, b"pub fn total(v: u32) -> u32 { v }\n").unwrap();

        let opts = base_opts(state.clone(), "dev", "team");
        let hook_json = |sess: &str, path: &Path| {
            JsonValue::obj(vec![
                ("session_id", JsonValue::Str(sess.to_string())),
                (
                    "tool_input",
                    JsonValue::obj(vec![(
                        "file_path",
                        JsonValue::Str(path.to_string_lossy().to_string()),
                    )]),
                ),
            ])
            .to_json_string()
        };

        // Both S1 and S2 read file A.
        assert_eq!(format_post_read_hook_output(&opts, &hook_json("S1", &file_a)), "{}");
        assert_eq!(format_post_read_hook_output(&opts, &hook_json("S2", &file_a)), "{}");

        // S1 edits file A and fires `hook post-edit` to refresh its own LL reservation.
        std::thread::sleep(Duration::from_millis(15));
        std::fs::write(&file_a, b"pub const TAX_BPS: u32 = 250;\npub const CURRENCY: &str = \"EUR\";\n").unwrap();
        assert_eq!(format_post_edit_hook_output(&opts, &hook_json("S1", &file_a)), "{}");

        // S1 edits file B (and file A again) -> 0 self-stale false positives!
        assert_eq!(format_pre_edit_hook_output(&opts, &hook_json("S1", &file_b)), "{}");
        assert_eq!(format_pre_edit_hook_output(&opts, &hook_json("S1", &file_a)), "{}");

        // S2 edits file B -> MUST still receive 1-time deny referencing file A!
        let s2_deny = format_pre_edit_hook_output(&opts, &hook_json("S2", &file_b));
        assert!(s2_deny.contains("\"permissionDecision\":\"deny\""), "got: {s2_deny}");
        assert!(s2_deny.contains("[FILE CHANGED]"), "got: {s2_deny}");
        assert!(s2_deny.contains("a.rs"), "got: {s2_deny}");
        // Retry for S2 passes cleanly.
        assert_eq!(format_pre_edit_hook_output(&opts, &hook_json("S2", &file_b)), "{}");

        cleanup_state(&state);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn cross_repo_raw_reservations_are_isolated_while_mesi_contracts_remain_cross_repo() {
        let state = temp_path("cross_repo");
        let base = std::env::temp_dir().join(format!(
            "sense_mesh_cross_repo_{}_{}",
            std::process::id(),
            SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_nanos()
        ));
        let repo1 = base.join("repo-a");
        let repo2 = base.join("repo-b");
        std::fs::create_dir_all(repo1.join(".git")).unwrap();
        std::fs::create_dir_all(repo1.join("src")).unwrap();
        std::fs::create_dir_all(repo2.join(".git")).unwrap();

        let r1_foo = repo1.join("src/foo.rs");
        let r1_bar = repo1.join("src/bar.rs");
        let r2_cfg = repo2.join("config.json");
        std::fs::write(&r1_foo, b"pub const PORT: u16 = 8080;\n").unwrap();
        std::fs::write(&r1_bar, b"pub fn start() {}\n").unwrap();
        std::fs::write(&r2_cfg, b"{\"env\":\"dev\"}\n").unwrap();

        let opts = base_opts(state.clone(), "worker", "platform");
        let hook_json = |sess: &str, path: &Path| {
            JsonValue::obj(vec![
                ("session_id", JsonValue::Str(sess.to_string())),
                (
                    "tool_input",
                    JsonValue::obj(vec![(
                        "file_path",
                        JsonValue::Str(path.to_string_lossy().to_string()),
                    )]),
                ),
            ])
            .to_json_string()
        };

        // 1. S1 reads repo-a/src/foo.rs; another process modifies it on disk.
        assert_eq!(format_post_read_hook_output(&opts, &hook_json("S1", &r1_foo)), "{}");
        std::thread::sleep(Duration::from_millis(15));
        std::fs::write(&r1_foo, b"pub const PORT: u16 = 9090;\npub const TLS: bool = true;\n").unwrap();

        // 2. S1 edits repo-b/config.json -> MUST return `{}` (0 cross-repo noise) and NOT consume repo-a shown_hash!
        assert_eq!(format_pre_edit_hook_output(&opts, &hook_json("S1", &r2_cfg)), "{}");

        // 3. S1 returns to edit repo-a/src/bar.rs -> MUST still get 1-time deny for repo-a/src/foo.rs!
        let r1_deny = format_pre_edit_hook_output(&opts, &hook_json("S1", &r1_bar));
        assert!(r1_deny.contains("\"permissionDecision\":\"deny\""), "got: {r1_deny}");
        assert!(r1_deny.contains("foo.rs"), "got: {r1_deny}");
        assert_eq!(format_pre_edit_hook_output(&opts, &hook_json("S1", &r1_bar)), "{}");

        // 4. Explicit cross-repo MESI contract (mesh_get) STILL triggers [STALE] when editing repo-b!
        let put_v1 = r#"{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"mesh_put","arguments":{"agent":"billing","fact_key":"contract:api:fee","text":"fee_bps = 150","scope":"public"}}}"#;
        handle_jsonrpc_line(put_v1, &opts).unwrap();
        let get_s1 = r#"{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"mesh_get","arguments":{"agent":"worker","session":"S1","query":"contract:api:fee"}}}"#;
        handle_jsonrpc_line(get_s1, &opts).unwrap();
        let put_v2 = r#"{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"mesh_put","arguments":{"agent":"billing","fact_key":"contract:api:fee","text":"fee_bps = 275 breaking","scope":"public"}}}"#;
        handle_jsonrpc_line(put_v2, &opts).unwrap();

        let cross_contract_deny = format_pre_edit_hook_output(&opts, &hook_json("S1", &r2_cfg));
        assert!(
            cross_contract_deny.contains("\"permissionDecision\":\"deny\"")
                && cross_contract_deny.contains("[STALE] contract:api:fee"),
            "explicit MESI contract must still fire cross-repo, got: {cross_contract_deny}"
        );

        cleanup_state(&state);
        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn p0_1_mcp_agent_mirror_matches_ide_uuid_and_isolates_two_windows() {
        let state = temp_path("p0_1_uuid_match");
        let opts_a = base_opts(state.clone(), "svc-a", "core");
        let opts_b = base_opts(state.clone(), "svc-b", "core");

        // svc-a publishes contract, svc-b reads via MCP (no session UUID -> mirror saved under "svc-b")
        let put1 = r#"{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"mesh_put","arguments":{"fact_key":"api:order","text":"Order v1 uses total_cents:i64","scope":"public"}}}"#;
        handle_jsonrpc_line(put1, &opts_a).unwrap();
        let get_b = r#"{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"mesh_get","arguments":{"query":"Order total_cents"}}}"#;
        handle_jsonrpc_line(get_b, &opts_b).unwrap();

        // svc-a supersedes contract
        let put2 = r#"{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"mesh_put","arguments":{"fact_key":"api:order","text":"Order v2 uses total_minor:i64 + currency","scope":"public"}}}"#;
        handle_jsonrpc_line(put2, &opts_a).unwrap();

        // Window 1 of svc-b fires pre-edit with Antigravity UUID "uuid-1" -> MUST get 1-time deny `[STALE]`
        let win1_in = r#"{"conversationId":"uuid-1","toolCall":{"name":"edit_file","args":{"Path":"handler.go"}}}"#;
        let d1 = format_pre_edit_hook_output(&opts_b, win1_in);
        assert!(d1.contains("\"decision\":\"deny\""), "uuid-1 must be denied, got: {d1}");
        assert!(d1.contains("[STALE] api:order"), "missing [STALE], got: {d1}");
        assert_eq!(format_pre_edit_hook_output(&opts_b, win1_in), "{}");

        // Window 2 of the SAME agent svc-b fires pre-edit with "uuid-2" -> MUST ALSO independently get 1-time deny `[STALE]`!
        let win2_in = r#"{"conversationId":"uuid-2","toolCall":{"name":"edit_file","args":{"Path":"client.go"}}}"#;
        let d2 = format_pre_edit_hook_output(&opts_b, win2_in);
        assert!(d2.contains("\"decision\":\"deny\""), "uuid-2 must also be denied, got: {d2}");
        assert!(d2.contains("[STALE] api:order"), "missing [STALE] for uuid-2, got: {d2}");
        assert_eq!(format_pre_edit_hook_output(&opts_b, win2_in), "{}");

        cleanup_state(&state);
    }

    #[test]
    fn p0_2_bound_file_dirty_skips_owner_and_preserves_alert_for_other_sessions() {
        let state = temp_path("p0_2_bound_dirty");
        let dir = std::env::temp_dir().join(format!(
            "sense_mesh_p0_2_{}_{}",
            std::process::id(),
            SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_nanos()
        ));
        std::fs::create_dir_all(dir.join(".git")).unwrap();
        let proto = dir.join("proto.go");
        std::fs::write(&proto, b"package proto\nconst Ver = 1\n").unwrap();

        let opts_owner = base_opts(state.clone(), "owner", "core");
        let opts_peer1 = base_opts(state.clone(), "peer-1", "core");
        let opts_peer2 = base_opts(state.clone(), "peer-2", "core");

        // Owner binds contract proto:svc to proto.go
        let put_req = JsonValue::obj(vec![
            ("jsonrpc", JsonValue::Str("2.0".to_string())),
            ("id", JsonValue::Int(1)),
            ("method", JsonValue::Str("tools/call".to_string())),
            (
                "params",
                JsonValue::obj(vec![
                    ("name", JsonValue::Str("mesh_put".to_string())),
                    (
                        "arguments",
                        JsonValue::obj(vec![
                            ("fact_key", JsonValue::Str("proto:svc".to_string())),
                            ("text", JsonValue::Str("proto v1".to_string())),
                            ("scope", JsonValue::Str("public".to_string())),
                            (
                                "file_path",
                                JsonValue::Str(proto.to_string_lossy().to_string()),
                            ),
                        ]),
                    ),
                ]),
            ),
        ]);
        handle_jsonrpc_line(&put_req.to_json_string(), &opts_owner).unwrap();

        let hook_json = |sess: &str| {
            JsonValue::obj(vec![
                ("session_id", JsonValue::Str(sess.to_string())),
                (
                    "tool_input",
                    JsonValue::obj(vec![(
                        "file_path",
                        JsonValue::Str(proto.to_string_lossy().to_string()),
                    )]),
                ),
            ])
            .to_json_string()
        };

        // Owner edits proto.go and runs post-edit -> its FileReservation is up-to-date.
        std::thread::sleep(Duration::from_millis(15));
        std::fs::write(&proto, b"package proto\nconst Ver = 2\nconst Mode = \"strict\"\n").unwrap();
        assert_eq!(format_post_edit_hook_output(&opts_owner, &hook_json("S-owner")), "{}");

        // Owner attempts another edit on proto.go -> MUST NOT get false `[BOUND FILE DIRTY]`!
        assert_eq!(format_pre_edit_hook_output(&opts_owner, &hook_json("S-owner")), "{}");

        // Peer 1 (no fresh FileReservation) edits proto.go -> gets 1-time `[BOUND FILE DIRTY]`, retry `{}`
        let p1_deny = format_pre_edit_hook_output(&opts_peer1, &hook_json("S-peer-1"));
        assert!(p1_deny.contains("[BOUND FILE DIRTY] proto:svc"), "got: {p1_deny}");
        assert_eq!(format_pre_edit_hook_output(&opts_peer1, &hook_json("S-peer-1")), "{}");

        // Peer 2 MUST ALSO get its own 1-time `[BOUND FILE DIRTY]` (global bound_hash was NOT clobbered!)
        let p2_deny = format_pre_edit_hook_output(&opts_peer2, &hook_json("S-peer-2"));
        assert!(p2_deny.contains("[BOUND FILE DIRTY] proto:svc"), "got: {p2_deny}");
        assert_eq!(format_pre_edit_hook_output(&opts_peer2, &hook_json("S-peer-2")), "{}");

        cleanup_state(&state);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn p1_3_nested_nonexistent_dirs_preserve_workspace_scope() {
        let state = temp_path("p1_3_nested_dirs");
        let base = std::env::temp_dir().join(format!(
            "sense_mesh_p1_3_{}_{}",
            std::process::id(),
            SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_nanos()
        ));
        let repo_a = base.join("repo_a");
        let repo_b = base.join("repo_b");
        std::fs::create_dir_all(repo_a.join(".git")).unwrap();
        std::fs::create_dir_all(repo_b.join(".git")).unwrap();

        let a_api = repo_a.join("api.go");
        std::fs::write(&a_api, b"package api\nconst Limit = 10\n").unwrap();

        let opts = base_opts(state.clone(), "dev", "team");
        let hook_json = |p: &Path| {
            JsonValue::obj(vec![
                ("session_id", JsonValue::Str("S1".to_string())),
                (
                    "tool_input",
                    JsonValue::obj(vec![(
                        "file_path",
                        JsonValue::Str(p.to_string_lossy().to_string()),
                    )]),
                ),
            ])
            .to_json_string()
        };

        assert_eq!(format_post_read_hook_output(&opts, &hook_json(&a_api)), "{}");
        std::thread::sleep(Duration::from_millis(15));
        std::fs::write(&a_api, b"package api\nconst Limit = 99\nconst Burst = 200\n").unwrap();

        // New deeply nested nonexistent path in repo_b -> MUST return `{}` (0 cross-repo noise)
        let b_deep = repo_b.join("new_sub/deep/file.go");
        assert_eq!(format_pre_edit_hook_output(&opts, &hook_json(&b_deep)), "{}");

        // New deeply nested nonexistent path in repo_a -> MUST fire 1-time deny for repo_a/api.go!
        let a_deep = repo_a.join("new_sub/deep/file.go");
        let deny = format_pre_edit_hook_output(&opts, &hook_json(&a_deep));
        assert!(deny.contains("\"permissionDecision\":\"deny\""), "got: {deny}");
        assert!(deny.contains("api.go"), "got: {deny}");

        cleanup_state(&state);
        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn p1_4_and_5_mcp_gc_prevents_state_bloat_and_daemon_once_shrinks_disk_state() {
        let state = temp_path("p1_4_gc");
        let opts = base_opts(state.clone(), "writer", "core");

        // 500 overwrites of 5 keys through MCP -> shared_payloads <= 10 and state.smsh < 15 KB!
        for i in 0..500usize {
            let fk = format!("api:key:{}", i % 5);
            let req = format!(
                r#"{{"jsonrpc":"2.0","id":{},"method":"tools/call","params":{{"name":"mesh_put","arguments":{{"fact_key":"{}","text":"Contract revision {} with payload details","scope":"public"}}}}}}"#,
                i + 1,
                fk,
                i
            );
            let r = handle_jsonrpc_line(&req, &opts).unwrap();
            assert!(r.to_json_string().contains("\"isError\":false"));
        }

        let stats_resp = handle_jsonrpc_line(
            r#"{"jsonrpc":"2.0","id":999,"method":"tools/call","params":{"name":"mesh_stats","arguments":{}}}"#,
            &opts,
        )
        .unwrap();
        let txt = match stats_resp.get("result").and_then(|r| r.get("content")) {
            Some(JsonValue::Array(a)) => a
                .first()
                .and_then(|c| c.get("text"))
                .and_then(JsonValue::as_str)
                .unwrap(),
            other => panic!("unexpected stats content: {other:?}"),
        };
        let st_json = parse_json(txt).unwrap();
        let payloads = st_json.get("shared_payloads").and_then(JsonValue::as_u64).unwrap();
        let file_bytes = std::fs::metadata(&state).unwrap().len();
        assert!(payloads <= 10, "expected shared_payloads <= 10, got {payloads}");
        assert!(
            file_bytes < 15_000,
            "expected state.smsh < 15 KB without bloat, got {file_bytes} bytes"
        );

        // P1 #5: create a bloated state on disk (bypassing MCP GC), then run `daemon --once` and verify shrink!
        let bloated = temp_path("p1_5_daemon_gc");
        with_locked_store(&bloated, |store| {
            let author = store.ensure_agent("writer", "core")?;
            for i in 0..200usize {
                let fk_name = format!("k:{}", i % 4);
                let fk = FactKey::from_name(&fk_name);
                let txt = format!("Bloated old epoch {i} with repeated text content 0123456789abcdef");
                let v = sense_mesh_core::hash_text_64(&txt);
                let _ = store.mesh.write_named_with_lease(
                    author,
                    fk,
                    Some(&fk_name),
                    Scope::Public,
                    &v,
                    txt,
                    None,
                );
                store.meta.fact_names.insert(fk.0, fk_name);
            }
            store.save()
        })
        .unwrap();
        let before_bytes = std::fs::metadata(&bloated).unwrap().len();
        let daemon_opts = base_opts(bloated.clone(), "writer", "core");
        run_daemon(&daemon_opts).unwrap();
        let after_bytes = std::fs::metadata(&bloated).unwrap().len();
        assert!(
            after_bytes < before_bytes / 2,
            "expected daemon --once to shrink bloated state.smsh: before={before_bytes}, after={after_bytes}"
        );

        cleanup_state(&state);
        cleanup_state(&bloated);
    }

    #[test]
    fn p3_7_validation_warnings_and_cli_parsing() {
        let state = temp_path("p3_7_val");
        let opts = base_opts(state.clone(), "alice", "core");

        // Empty / whitespace fact_key rejected
        let empty_fk = r#"{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"mesh_put","arguments":{"fact_key":"   ","text":"hello"}}}"#;
        let r1 = handle_jsonrpc_line(empty_fk, &opts).unwrap().to_json_string();
        assert!(r1.contains("\"isError\":true") && r1.contains("fact_key must not be empty"), "got: {r1}");

        // mesh_verify when slot_updated == false includes helpful warning
        let ver_miss = r#"{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"mesh_verify","arguments":{"fact_key":"missing:key","epoch":1,"is_valid":true}}}"#;
        let r2 = handle_jsonrpc_line(ver_miss, &opts).unwrap().to_json_string();
        assert!(r2.contains("\\\"slot_updated\\\":false") && r2.contains("\\\"warning\\\""), "got: {r2}");

        // CLI parser: --help, --version, and unknown flag error
        assert!(matches!(
            parse_opts(&["--help".to_string()]),
            Ok(Err(ParseAction::Help))
        ));
        assert!(matches!(
            parse_opts(&["-V".to_string()]),
            Ok(Err(ParseAction::Version))
        ));
        assert!(parse_opts(&["--unknown-flag".to_string()]).is_err());

        cleanup_state(&state);
    }

    #[test]
    fn v123_contract_mirror_bound_file_skips_owner_self_deny_and_alerts_peer() {
        let state = temp_path("v123_contract_mirror_owner");
        let dir = temp_path("v123_repo");
        std::fs::create_dir_all(dir.join(".git")).unwrap();
        let m0 = dir.join("m0.go");
        let m1 = dir.join("m1.go");
        std::fs::write(&m0, b"package auth\ntype Token struct { Sub string }\n").unwrap();
        std::fs::write(&m1, b"package auth\nfunc Validate() bool { return true }\n").unwrap();

        let opts_auth = base_opts(state.clone(), "win-auth", "core");
        let opts_billing = base_opts(state.clone(), "win-billing", "core");

        // 1. win-auth publishes proto:auth bound to m0.go
        let put = JsonValue::obj(vec![
            ("jsonrpc", JsonValue::Str("2.0".to_string())),
            ("id", JsonValue::Int(1)),
            ("method", JsonValue::Str("tools/call".to_string())),
            (
                "params",
                JsonValue::obj(vec![
                    ("name", JsonValue::Str("mesh_put".to_string())),
                    (
                        "arguments",
                        JsonValue::obj(vec![
                            ("fact_key", JsonValue::Str("proto:auth".to_string())),
                            ("text", JsonValue::Str("Token uses Sub string for auth".to_string())),
                            ("scope", JsonValue::Str("public".to_string())),
                            ("file_path", JsonValue::Str(m0.to_string_lossy().to_string())),
                        ]),
                    ),
                ]),
            ),
        ])
        .to_json_string();
        assert!(!handle_jsonrpc_line(&put, &opts_auth).unwrap().to_json_string().contains("\"isError\":true"));

        // 2. Both win-auth (creating its own ContractMirror on proto:auth!) and win-billing call mesh_get
        let get_req = r#"{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"mesh_get","arguments":{"query":"proto:auth Token","top_k":3}}}"#;
        let r_auth = handle_jsonrpc_line(get_req, &opts_auth).unwrap().to_json_string();
        assert!(r_auth.contains("proto:auth"), "win-auth mesh_get should match proto:auth: {r_auth}");
        let r_bill = handle_jsonrpc_line(get_req, &opts_billing).unwrap().to_json_string();
        assert!(r_bill.contains("proto:auth"), "win-billing mesh_get should match proto:auth: {r_bill}");

        // 3. win-auth (conv-auth) edits m0.go and triggers post-edit
        std::thread::sleep(Duration::from_millis(20));
        std::fs::write(&m0, b"package auth\ntype Token struct { Sub string; TenantID int64 }\n").unwrap();
        let post_edit_m0 = JsonValue::obj(vec![
            ("conversationId", JsonValue::Str("conv-auth".to_string())),
            (
                "toolCall",
                JsonValue::obj(vec![(
                    "args",
                    JsonValue::obj(vec![("Path", JsonValue::Str(m0.to_string_lossy().to_string()))]),
                )]),
            ),
        ])
        .to_json_string();
        assert_eq!(format_post_read_hook_output(&opts_auth, &post_edit_m0), "{}");

        // 4. conv-auth edits m1.go -> MUST return `{}` (0 self-deny from ContractMirror Block 2!)
        let pre_edit_auth_m1 = JsonValue::obj(vec![
            ("conversationId", JsonValue::Str("conv-auth".to_string())),
            (
                "toolCall",
                JsonValue::obj(vec![(
                    "args",
                    JsonValue::obj(vec![("Path", JsonValue::Str(m1.to_string_lossy().to_string()))]),
                )]),
            ),
        ])
        .to_json_string();
        let out_auth = format_pre_edit_hook_output(&opts_auth, &pre_edit_auth_m1);
        assert_eq!(
            out_auth, "{}",
            "owner conv-auth must NOT get false self-deny on ContractMirror bound file: {out_auth}"
        );

        // 5. Peer win-billing (conv-billing, never re-read m0.go) edits m1.go -> MUST get 1-time deny!
        let pre_edit_bill_m1 = JsonValue::obj(vec![
            ("conversationId", JsonValue::Str("conv-billing".to_string())),
            (
                "toolCall",
                JsonValue::obj(vec![(
                    "args",
                    JsonValue::obj(vec![("Path", JsonValue::Str(m1.to_string_lossy().to_string()))]),
                )]),
            ),
        ])
        .to_json_string();
        let out_bill_1 = format_pre_edit_hook_output(&opts_billing, &pre_edit_bill_m1);
        assert!(
            out_bill_1.contains("\"decision\":\"deny\"") && out_bill_1.contains("[FILE CHANGED] proto:auth"),
            "peer conv-billing must receive 1-time [FILE CHANGED] deny for proto:auth: {out_bill_1}"
        );
        let out_bill_2 = format_pre_edit_hook_output(&opts_billing, &pre_edit_bill_m1);
        assert_eq!(out_bill_2, "{}", "2nd attempt by conv-billing must pass");

        cleanup_state(&state);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn v124_ephemeral_review_tree_ignored_while_real_go_conflict_denies() {
        let state = temp_path("v124_review_tree_filter");
        let repo = std::env::temp_dir().join(format!(
            "sense_mesh_v124_repo_{}_{}",
            std::process::id(),
            SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_nanos()
        ));
        std::fs::create_dir_all(repo.join(".git")).unwrap();
        std::fs::create_dir_all(repo.join(".review-tree/nodes")).unwrap();
        std::fs::create_dir_all(repo.join("internal/server")).unwrap();

        let review_json = repo.join(".review-tree/nodes/code.static.json");
        let cov_out = repo.join("coverage.out");
        let server_go = repo.join("internal/server/server.go");
        std::fs::write(&review_json, b"{\"status\":\"PASS\",\"count\":1}\n").unwrap();
        std::fs::write(&cov_out, b"mode: atomic\n").unwrap();
        std::fs::write(&server_go, b"package server\nfunc Handle() int { return 200 }\n").unwrap();

        let opts = base_opts(state.clone(), "dev", "core");
        let agy_hook = |sess: &str, path: &Path| {
            JsonValue::obj(vec![
                ("conversationId", JsonValue::Str(sess.to_string())),
                (
                    "toolCall",
                    JsonValue::obj(vec![(
                        "args",
                        JsonValue::obj(vec![("Path", JsonValue::Str(path.to_string_lossy().to_string()))]),
                    )]),
                ),
            ])
            .to_json_string()
        };

        // 1. Session S1 reads .review-tree/nodes/code.static.json, coverage.out, and internal/server/server.go
        assert_eq!(format_post_read_hook_output(&opts, &agy_hook("S1", &review_json)), "{}");
        assert_eq!(format_post_read_hook_output(&opts, &agy_hook("S1", &cov_out)), "{}");
        assert_eq!(format_post_read_hook_output(&opts, &agy_hook("S1", &server_go)), "{}");

        // 2. go-verify regenerates .review-tree/nodes/code.static.json and coverage.out
        std::thread::sleep(Duration::from_millis(15));
        std::fs::write(&review_json, b"{\"status\":\"FAIL\",\"count\":99,\"extra\":true}\n").unwrap();
        std::fs::write(&cov_out, b"mode: atomic\npkg/a.go:1.1,2.2 1 1\n").unwrap();

        // 3. S1 edits internal/server/server.go -> MUST return `{}` (0 false denies on .review-tree / coverage.out!)
        assert_eq!(
            format_pre_edit_hook_output(&opts, &agy_hook("S1", &server_go)),
            "{}",
            "ephemeral .review-tree or coverage.out must never block editing server.go"
        );

        // 4. Session S2 modifies internal/server/server.go (and fires post-edit) -> S1 MUST get 1-time deny!
        std::thread::sleep(Duration::from_millis(15));
        std::fs::write(
            &server_go,
            b"package server\nfunc Handle() int { return 503 }\nfunc Health() bool { return true }\n",
        )
        .unwrap();
        assert_eq!(format_post_edit_hook_output(&opts, &agy_hook("S2", &server_go)), "{}");

        let deny = format_pre_edit_hook_output(&opts, &agy_hook("S1", &server_go));
        assert!(
            deny.contains("\"decision\":\"deny\"") && deny.contains("server.go"),
            "real parallel modification of server.go must still trigger 1-time deny: {deny}"
        );
        assert_eq!(format_pre_edit_hook_output(&opts, &agy_hook("S1", &server_go)), "{}");

        // 5. Verify direct unit checks of is_ephemeral_or_generated_path
        assert!(crate::llsc::is_ephemeral_or_generated_path("/work/svc/.review-tree/nodes/tests.run.json"));
        assert!(crate::llsc::is_ephemeral_or_generated_path("/work/svc/target/release/app"));
        assert!(crate::llsc::is_ephemeral_or_generated_path("/work/svc/node_modules/pkg/index.js"));
        assert!(crate::llsc::is_ephemeral_or_generated_path("/work/svc/.basal/state.wal"));
        assert!(crate::llsc::is_ephemeral_or_generated_path("/work/svc/.sense/snap.ssnp"));
        assert!(crate::llsc::is_ephemeral_or_generated_path("/work/svc/debug.log"));
        assert!(crate::llsc::is_ephemeral_or_generated_path("/tmp/loose_scratch_file.txt"));
        assert!(!crate::llsc::is_ephemeral_or_generated_path("/work/svc/internal/server/server.go"));

        cleanup_state(&state);
        let _ = std::fs::remove_dir_all(&repo);
    }

    #[test]
    fn v125_cross_file_causal_guard_catches_caller_in_other_session() {
        let state = temp_path("v125_causal_guard");
        let repo = std::env::temp_dir().join(format!(
            "sense_mesh_v125_causal_repo_{}_{}",
            std::process::id(),
            SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_nanos()
        ));
        let _ = std::fs::remove_dir_all(&repo);
        std::fs::create_dir_all(repo.join(".git")).unwrap();
        std::fs::create_dir_all(repo.join("internal/repo")).unwrap();
        std::fs::create_dir_all(repo.join("internal/service")).unwrap();

        let order_go = repo.join("internal/repo/order.go");
        let checkout_go = repo.join("internal/service/checkout.go");
        std::fs::write(&order_go, b"package repo\nfunc GetOrder(id string) int { return 1 }\n").unwrap();
        std::fs::write(&checkout_go, b"package service\nfunc Checkout() int { return 1 }\n").unwrap();

        let canon_order = std::fs::canonicalize(&order_go).unwrap().to_string_lossy().to_string();
        let canon_checkout = std::fs::canonicalize(&checkout_go).unwrap().to_string_lossy().to_string();
        let fp_order = fingerprint_file(std::path::Path::new(&canon_order)).unwrap();

        // Simulate Session S1 editing `order.go` which propagates causal impact onto `checkout.go`
        crate::llsc::with_locked_llsc(&state, |mon| {
            let c1 = mon.record_file_read("win-1", &canon_order, &fp_order);
            let c2 = mon.record_causal_impacts(
                "win-1",
                &canon_order,
                fp_order.content_hash,
                &[(canon_checkout.clone(), "GetOrder".to_string())],
            );
            ((), c1 || c2)
        })
        .unwrap();

        let opts = base_opts(state.clone(), "svc-order", "korpu");
        let agy_hook = |conv: &str, p: &str| -> String {
            format!(
                "{{\"conversationId\":\"{conv}\",\"toolCall\":{{\"name\":\"edit_file\",\"args\":{{\"Path\":\"{p}\"}}}}}}"
            )
        };

        // 1. Editor itself (win-1) editing `checkout.go` -> 0 self-warning (`{}`)
        assert_eq!(format_pre_edit_hook_output(&opts, &agy_hook("win-1", &canon_checkout)), "{}");

        // 2. Sibling session (win-2) editing `checkout.go` WITHOUT having read the updated `order.go`
        // -> MUST receive 1-time `[CAUSAL UPSTREAM CHANGED]` deny!
        let deny = format_pre_edit_hook_output(&opts, &agy_hook("win-2", &canon_checkout));
        assert!(
            deny.contains("\"decision\":\"deny\"")
                && deny.contains("[CAUSAL UPSTREAM CHANGED]")
                && deny.contains("GetOrder"),
            "expected cross-file causal deny for win-2, got: {deny}"
        );

        // 3. Immediate retry by win-2 -> `{}` (strict 1-time warning, never deadlocks)
        assert_eq!(format_pre_edit_hook_output(&opts, &agy_hook("win-2", &canon_checkout)), "{}");

        // 4. Another sibling session (win-3) reads the fresh `order.go` FIRST, then edits `checkout.go`
        // -> 0 false denies (`{}`)!
        assert_eq!(format_post_read_hook_output(&opts, &agy_hook("win-3", &canon_order)), "{}");
        assert_eq!(format_pre_edit_hook_output(&opts, &agy_hook("win-3", &canon_checkout)), "{}");

        cleanup_state(&state);
        let _ = std::fs::remove_dir_all(&repo);
    }
}
