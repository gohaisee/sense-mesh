//! Zero-dependency Pure-Rust MCP server and `PreToolUse` stale-read hooks for `sense-mesh`.
//!
//! Subcommands:
//! - `sense-mesh mcp [--state PATH] [--agent NAME] [--group NAME]`
//! - `sense-mesh hook pre-edit [--state PATH] [--agent NAME] [--format auto|claude|antigravity]`
//! - `sense-mesh hook session-start [--state PATH] [--agent NAME] [--format auto|claude|antigravity]`
//! - `sense-mesh daemon [--state PATH] [--interval-ms N] [--once]`
//! - `sense-mesh status [--state PATH] [--agent NAME]`

#![deny(unsafe_code)]

mod json;
mod store;

use std::io::{self, BufRead, IsTerminal, Read, Write};
use std::path::{Path, PathBuf};
use std::time::Duration;

use sense_mesh_core::{FactKey, Scope, StaleReason};

use crate::json::{JsonValue, parse_json};
use crate::store::{
    MeshStore, PutFactParams, default_state_path, hash_file_fnv1a, with_locked_store,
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
    hook_format: HookFormat,
    interval_ms: u64,
    once: bool,
}

impl Default for CliOpts {
    fn default() -> Self {
        let agent_name = std::env::var("SENSE_MESH_AGENT")
            .ok()
            .filter(|s| !s.trim().is_empty())
            .unwrap_or_else(|| "default".to_string());
        let group_name = std::env::var("SENSE_MESH_GROUP")
            .ok()
            .filter(|s| !s.trim().is_empty())
            .unwrap_or_else(|| "default".to_string());
        Self {
            state_path: default_state_path(),
            agent_name,
            group_name,
            hook_format: HookFormat::Auto,
            interval_ms: 2000,
            once: false,
        }
    }
}

fn parse_opts(args: &[String]) -> CliOpts {
    let mut opts = CliOpts::default();
    let mut i = 0usize;
    while i < args.len() {
        match args[i].as_str() {
            "--state" => {
                if let Some(v) = args.get(i + 1) {
                    opts.state_path = PathBuf::from(v);
                    i += 2;
                    continue;
                }
            }
            "--agent" => {
                if let Some(v) = args.get(i + 1) {
                    opts.agent_name = v.clone();
                    i += 2;
                    continue;
                }
            }
            "--group" => {
                if let Some(v) = args.get(i + 1) {
                    opts.group_name = v.clone();
                    i += 2;
                    continue;
                }
            }
            "--format" => {
                if let Some(v) = args.get(i + 1) {
                    opts.hook_format = match v.trim().to_ascii_lowercase().as_str() {
                        "claude" => HookFormat::Claude,
                        "antigravity" | "agy" => HookFormat::Antigravity,
                        _ => HookFormat::Auto,
                    };
                    i += 2;
                    continue;
                }
            }
            "--interval-ms" => {
                if let Some(v) = args.get(i + 1)
                    && let Ok(ms) = v.parse::<u64>()
                {
                    opts.interval_ms = ms.max(100);
                    i += 2;
                    continue;
                }
            }
            "--once" => {
                opts.once = true;
            }
            _ => {}
        }
        i += 1;
    }
    opts
}

fn scope_label(scope: Scope) -> String {
    match scope {
        Scope::Private => "private".to_string(),
        Scope::Group(g) => format!("group:{}", g.0),
        Scope::Public => "public".to_string(),
    }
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
        ("text", "string", "Fact or contract text"),
        ("scope", "string", "public, group, or private (default: public)"),
        ("group", "string", "Group name when scope is group"),
        ("agent", "string", "Optional caller agent name override"),
        ("file_path", "string", "Optional file path on disk to hash and bind"),
        ("lease_sec", "integer", "Optional wall-clock lease duration in seconds"),
    ];
    let get_props = vec![
        ("query", "string", "Natural language or identifier search query"),
        ("top_k", "integer", "Max hits to return (default: 5)"),
        ("agent", "string", "Optional caller agent name override"),
        ("group", "string", "Optional group name override"),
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
                "Hybrid BM25 + 1.58-bit SIMD search; records read receipts for stale detection.",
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
                "List facts previously read by this agent that were superseded, retracted, scope-revoked, or whose bound file changed on disk.",
                vec![
                    ("agent", "string", "Optional caller agent name override"),
                    ("ack", "boolean", "Acknowledge returned notices (default: true)"),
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
                    ("agent", "string", "Optional caller agent name override"),
                ],
                vec!["fact_key", "epoch", "is_valid"],
            ),
            tool(
                "mesh_transfer",
                "Transfer ownership of a fact/contract from the current owner to another agent.",
                vec![
                    ("fact_key", "string", "Fact key name"),
                    ("to_agent", "string", "Target agent name that becomes the new owner"),
                    ("agent", "string", "Optional current owner agent name override"),
                    ("group", "string", "Optional current owner group override"),
                    ("to_group", "string", "Optional target agent group override"),
                ],
                vec!["fact_key", "to_agent"],
            ),
            tool(
                "mesh_retract",
                "Retract a fact owned by this agent and propagate MESI invalidation.",
                vec![
                    ("fact_key", "string", "Fact key name"),
                    ("agent", "string", "Optional caller agent name override"),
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
    let caller_agent = args
        .get("agent")
        .and_then(JsonValue::as_str)
        .unwrap_or(&opts.agent_name);
    let caller_group = args
        .get("group")
        .and_then(JsonValue::as_str)
        .unwrap_or(&opts.group_name);

    match tool_name {
        "mesh_put" | "mesh_publish" => {
            let fact_key_name = args
                .get("fact_key")
                .and_then(JsonValue::as_str)
                .ok_or_else(|| "missing required string argument 'fact_key'".to_string())?;
            let text = args
                .get("text")
                .and_then(JsonValue::as_str)
                .ok_or_else(|| "missing required string argument 'text'".to_string())?;
            let scope_str = args
                .get("scope")
                .and_then(JsonValue::as_str)
                .unwrap_or("public");
            let file_path = args.get("file_path").and_then(JsonValue::as_str);
            let lease_sec = args.get("lease_sec").and_then(JsonValue::as_u64);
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
            store.save()?;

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
            if let Some(fp) = file_path {
                fields.push(("file_path", JsonValue::Str(fp.to_string())));
                if let Some(h) = out.file_hash {
                    fields.push(("file_hash", JsonValue::Str(format!("0x{h:016x}"))));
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
            let hits = store
                .mesh
                .query_agent_text(reader, query, top_k)
                .map_err(|e| format!("query failed: {e}"))?;
            // Persist recorded read receipts and directory sharers under the lock.
            store.save()?;

            let items: Vec<JsonValue> = hits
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
                ("count", JsonValue::Int(items.len() as i64)),
                ("hits", JsonValue::Array(items)),
            ]))
        }
        "mesh_changed" => {
            let ack = args.get("ack").and_then(JsonValue::as_bool).unwrap_or(true);
            let reader = store.ensure_agent(caller_agent, caller_group)?;
            let files_changed = store.refresh_file_bindings_from_disk();
            let notices = store
                .mesh
                .changed_since_read(reader, ack)
                .map_err(|e| format!("changed_since_read failed: {e}"))?;
            if ack || files_changed > 0 {
                store.save()?;
            }

            let items: Vec<JsonValue> = notices
                .into_iter()
                .map(|n| {
                    let key_name = store.fact_name(n.fact_key);
                    match n.reason {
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
                    }
                })
                .collect();

            Ok(JsonValue::obj(vec![
                ("agent", JsonValue::Str(caller_agent.to_string())),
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

            Ok(JsonValue::obj(vec![
                ("ok", JsonValue::Bool(true)),
                ("fact_key", JsonValue::Str(fact_key_name.to_string())),
                ("epoch", JsonValue::Int(epoch as i64)),
                ("is_valid", JsonValue::Bool(is_valid)),
                ("slot_updated", JsonValue::Bool(verified)),
                ("evidence", JsonValue::Str(evidence.to_string())),
            ]))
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
            store.mesh.tick_gossip();
            store.save()?;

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

fn extract_hook_file_path(v: &JsonValue) -> Option<String> {
    // Antigravity PreToolUse: toolCall.args.{Path, TargetFile, file_path, path}
    if let Some(tc_args) = v.get("toolCall").and_then(|tc| tc.get("args")) {
        for key in ["Path", "TargetFile", "file_path", "path"] {
            if let Some(s) = tc_args.get(key).and_then(JsonValue::as_str)
                && !s.trim().is_empty()
            {
                return Some(s.to_string());
            }
        }
    }
    // Claude Code PreToolUse: tool_input.{file_path, path, TargetFile, Path}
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

fn format_pre_edit_hook_output(opts: &CliOpts, stdin_payload: &str) -> String {
    // Fail-open guarantee: if state does not exist or cannot be locked/opened, emit `{}`.
    if !opts.state_path.exists() {
        return "{}".to_string();
    }
    let parsed = parse_json(stdin_payload).ok();
    let format = detect_hook_format(opts.hook_format, parsed.as_ref());
    let target_file = parsed.as_ref().and_then(extract_hook_file_path);

    let warnings_res = with_locked_store(&opts.state_path, |store| {
        let changed_files = store.refresh_file_bindings_from_disk();
        let mut target_changed = 0usize;
        if let Some(ref tf) = target_file
            && let Some(new_hash) = hash_file_fnv1a(Path::new(tf))
        {
            target_changed = store.mesh.mark_file_changed(tf, new_hash);
        }

        let mut warnings: Vec<String> = Vec::new();
        if let Some(&(aid, _)) = store.meta.agents.get(&opts.agent_name) {
            let agent = sense_mesh_core::AgentId(aid);
            if let Ok(notices) = store.mesh.changed_since_read(agent, false) {
                for n in notices {
                    let kname = store.fact_name(n.fact_key);
                    match n.reason {
                        StaleReason::Superseded {
                            old_epoch,
                            current_epoch,
                            new_payload,
                        } => warnings.push(format!(
                            "[STALE] {kname} updated ep {old_epoch} -> {current_epoch}: {}",
                            new_payload.as_deref().unwrap_or("")
                        )),
                        StaleReason::Retracted { old_epoch } => warnings.push(format!(
                            "[RETRACTED] {kname} (you read ep {old_epoch}) was retracted"
                        )),
                        StaleReason::ScopeRevoked { old_epoch } => warnings.push(format!(
                            "[SCOPE REVOKED] {kname} (you read ep {old_epoch}) is no longer readable"
                        )),
                        StaleReason::FileChanged { file_path, .. } => warnings.push(format!(
                            "[FILE CHANGED] {kname} bound file changed on disk: {file_path}"
                        )),
                    }
                }
            }
        }

        if let Some(ref tf) = target_file {
            for (fk, ep, _owner, dirty) in store.mesh.facts_bound_to_file(tf) {
                let kname = store.fact_name(fk);
                if dirty.is_some() {
                    warnings.push(format!(
                        "[BOUND FILE DIRTY] {kname} (ep {ep}) bound to {tf} changed on disk"
                    ));
                }
            }
        }

        if changed_files > 0 || target_changed > 0 {
            let _ = store.save();
        }
        Ok(warnings)
    });

    let Ok(warnings) = warnings_res else {
        return "{}".to_string();
    };
    if warnings.is_empty() {
        return "{}".to_string();
    }

    let summary = format!(
        "sense-mesh warning before edit ({} item(s)):\n{}",
        warnings.len(),
        warnings.join("\n")
    );
    match format {
        HookFormat::Antigravity => JsonValue::obj(vec![
            ("decision", JsonValue::Str("allow".to_string())),
            ("reason", JsonValue::Str(summary)),
        ])
        .to_json_string(),
        HookFormat::Claude | HookFormat::Auto => JsonValue::obj(vec![(
            "hookSpecificOutput",
            JsonValue::obj(vec![
                ("hookEventName", JsonValue::Str("PreToolUse".to_string())),
                ("additionalContext", JsonValue::Str(summary)),
            ]),
        )])
        .to_json_string(),
    }
}

fn format_session_start_hook_output(opts: &CliOpts, stdin_payload: &str) -> String {
    if !opts.state_path.exists() {
        return "{}".to_string();
    }
    let parsed = parse_json(stdin_payload).ok();
    let format = detect_hook_format(opts.hook_format, parsed.as_ref());

    let msg_res = with_locked_store(&opts.state_path, |store| {
        let changed = store.refresh_file_bindings_from_disk();
        let st = store.mesh.stats();
        if st.directory_lines == 0 {
            return Ok(None);
        }
        let mut stale_n = 0usize;
        if let Some(&(aid, _)) = store.meta.agents.get(&opts.agent_name)
            && let Ok(notices) = store
                .mesh
                .changed_since_read(sense_mesh_core::AgentId(aid), false)
        {
            stale_n = notices.len();
        }
        if changed > 0 {
            let _ = store.save();
        }
        Ok(Some(format!(
            "sense-mesh active: {} agents, {} live contracts, {} stale reads for '{}'. Call mesh_changed before editing shared contracts.",
            st.agent_count, st.directory_lines, stale_n, opts.agent_name
        )))
    });

    let Ok(Some(msg)) = msg_res else {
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
            let _ = store.mesh.gc_stale_epochs(0);
            if changed > 0 || !opts.state_path.exists() {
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
        "sense-mesh {} (zero-dep Pure-Rust MCP & stale-read hooks)",
        env!("CARGO_PKG_VERSION")
    );
    eprintln!("Usage:");
    eprintln!("  sense-mesh mcp [--state PATH] [--agent NAME] [--group NAME]");
    eprintln!(
        "  sense-mesh hook pre-edit [--state PATH] [--agent NAME] [--format auto|claude|antigravity]"
    );
    eprintln!(
        "  sense-mesh hook session-start [--state PATH] [--agent NAME] [--format auto|claude|antigravity]"
    );
    eprintln!("  sense-mesh daemon [--state PATH] [--interval-ms N] [--once]");
    eprintln!("  sense-mesh status [--state PATH] [--agent NAME]");
}

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let Some(cmd) = args.first().map(String::as_str) else {
        print_usage();
        return;
    };

    match cmd {
        "mcp" => {
            let opts = parse_opts(&args[1..]);
            if let Err(e) = run_mcp_stdio(&opts) {
                eprintln!("sense-mesh mcp error: {e}");
                std::process::exit(1);
            }
        }
        "hook" => {
            let sub = args.get(1).map(String::as_str).unwrap_or("");
            let opts = parse_opts(args.get(2..).unwrap_or(&[]));
            match sub {
                "pre-edit" => {
                    let buf = read_stdin_if_piped();
                    println!("{}", format_pre_edit_hook_output(&opts, &buf));
                }
                "session-start" => {
                    let buf = read_stdin_if_piped();
                    println!("{}", format_session_start_hook_output(&opts, &buf));
                }
                _ => {
                    // Fail-open on unknown hook subcommand.
                    println!("{{}}");
                }
            }
        }
        "daemon" => {
            let opts = parse_opts(&args[1..]);
            if let Err(e) = run_daemon(&opts) {
                eprintln!("sense-mesh daemon error: {e}");
                std::process::exit(1);
            }
        }
        "status" => {
            let opts = parse_opts(&args[1..]);
            if let Err(e) = run_status(&opts) {
                eprintln!("sense-mesh status error: {e}");
                std::process::exit(1);
            }
        }
        _ => print_usage(),
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    use super::*;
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
        let mut meta = p.as_os_str().to_os_string();
        meta.push(".meta.json");
        let _ = std::fs::remove_file(PathBuf::from(meta));
        let mut lock = p.as_os_str().to_os_string();
        lock.push(".lock");
        let _ = std::fs::remove_file(PathBuf::from(lock));
    }

    #[test]
    fn mcp_jsonrpc_full_stale_read_and_file_change_lifecycle() {
        let state = temp_path("lifecycle");
        let watched_file = temp_path("watched_proto");
        std::fs::write(&watched_file, b"message ChargeRequest { int64 amount_cents = 1; }")
            .unwrap();

        let opts = CliOpts {
            state_path: state.clone(),
            agent_name: "billing".to_string(),
            group_name: "commerce".to_string(),
            hook_format: HookFormat::Auto,
            interval_ms: 1000,
            once: true,
        };

        // 1. initialize + tools/list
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
        assert!(tools.contains("mesh_put"));
        assert!(tools.contains("mesh_get"));
        assert!(tools.contains("mesh_changed"));
        assert!(tools.contains("mesh_verify"));
        assert!(tools.contains("mesh_transfer"));

        // 2. Agent `billing` puts contract bound to watched_file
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

        // 3. Agent `gateway` queries via mesh_get -> verifies human-readable origin name AND origin_id!
        let get_req = r#"{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"mesh_get","arguments":{"agent":"gateway","query":"ChargeRequest amount_cents","top_k":3}}}"#;
        let get_resp = handle_jsonrpc_line(get_req, &opts).unwrap();
        let get_str = get_resp.to_json_string();
        assert!(get_str.contains("amount_cents"), "missing payload: {get_str}");
        assert!(
            get_str.contains("\\\"origin\\\":\\\"billing\\\""),
            "expected human-readable origin name 'billing': {get_str}"
        );
        assert!(
            get_str.contains("\\\"origin_id\\\":0"),
            "expected numeric origin_id 0: {get_str}"
        );

        // 4. Agent `billing` supersedes contract to v2
        let sup_req = r#"{"jsonrpc":"2.0","id":5,"method":"tools/call","params":{"name":"mesh_put","arguments":{"agent":"billing","fact_key":"contract:billing:ChargeRequest","text":"ChargeRequest v2 uses amount_minor:i64 + currency","scope":"public"}}}"#;
        let sup_resp = handle_jsonrpc_line(sup_req, &opts).unwrap();
        assert!(sup_resp.to_json_string().contains("\"isError\":false"));

        // Verify MESI invalidation counter incremented from gateway's query_agent_text read!
        let stats_req = r#"{"jsonrpc":"2.0","id":51,"method":"tools/call","params":{"name":"mesh_stats","arguments":{}}}"#;
        let stats_resp = handle_jsonrpc_line(stats_req, &opts).unwrap();
        assert!(
            !stats_resp
                .to_json_string()
                .contains("\\\"mesi_invalidations\\\":0"),
            "expected mesi_invalidations >= 1 after supersede: {}",
            stats_resp.to_json_string()
        );

        // 5. `pre-edit` hook for `gateway` warns before editing code and finishes fast!
        let gw_opts = CliOpts {
            state_path: state.clone(),
            agent_name: "gateway".to_string(),
            group_name: "platform".to_string(),
            hook_format: HookFormat::Auto,
            interval_ms: 1000,
            once: true,
        };
        let hook_in = JsonValue::obj(vec![(
            "tool_input",
            JsonValue::obj(vec![(
                "file_path",
                JsonValue::Str(watched_file.to_string_lossy().to_string()),
            )]),
        )])
        .to_json_string();
        let t0 = Instant::now();
        let hook_out = format_pre_edit_hook_output(&gw_opts, &hook_in);
        let elapsed_ms = t0.elapsed().as_secs_f64() * 1000.0;
        assert!(
            hook_out.contains("[STALE] contract:billing:ChargeRequest"),
            "pre-edit hook missed stale contract: {hook_out}"
        );
        assert!(
            elapsed_ms < 50.0,
            "pre-edit hook should be fast, took {elapsed_ms:.2} ms"
        );

        // 6. Agent `gateway` calls mesh_changed(ack=true) -> gets superseded notice
        let ch_req = r#"{"jsonrpc":"2.0","id":6,"method":"tools/call","params":{"name":"mesh_changed","arguments":{"agent":"gateway","ack":true}}}"#;
        let ch_resp = handle_jsonrpc_line(ch_req, &opts).unwrap();
        let ch_str = ch_resp.to_json_string();
        assert!(ch_str.contains("superseded"), "expected superseded notice: {ch_str}");
        assert!(ch_str.contains("amount_minor"), "expected new text: {ch_str}");

        // 7. Modify the watched file on disk -> mesh_changed must detect file_changed!
        std::fs::write(&watched_file, b"message ChargeRequest { int64 amount_minor = 2; }")
            .unwrap();
        let ch_file_resp = handle_jsonrpc_line(ch_req, &opts).unwrap();
        assert!(
            ch_file_resp.to_json_string().contains("file_changed"),
            "expected file_changed notice: {}",
            ch_file_resp.to_json_string()
        );

        // 8. mesh_retract + session-start
        let ret_req = r#"{"jsonrpc":"2.0","id":8,"method":"tools/call","params":{"name":"mesh_retract","arguments":{"agent":"billing","fact_key":"contract:billing:ChargeRequest"}}}"#;
        let ret_resp = handle_jsonrpc_line(ret_req, &opts).unwrap();
        assert!(ret_resp.to_json_string().contains("tombstone_epoch"));

        let sess_out = format_session_start_hook_output(&gw_opts, "{}");
        assert!(sess_out.contains("sense-mesh active") || sess_out == "{}");

        cleanup_state(&state);
        let _ = std::fs::remove_file(&watched_file);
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

        // Verify all 8 distinct keys survived with zero lost updates
        with_locked_store(&state, |store| {
            let reader = store.ensure_agent("auditor", "swarm")?;
            assert_eq!(store.meta.fact_names.len(), 8);
            assert_eq!(store.mesh.stats().directory_lines, 8);
            for t in 0..8usize {
                let fk = FactKey::from_name(&format!("contract:concurrent:{t}"));
                assert!(
                    store.mesh.fact_owner(fk).is_some(),
                    "missing directory line for worker {t}"
                );
                let q = format!("unique_worker_{t:02}");
                let hits = store
                    .mesh
                    .query_agent_text(reader, &q, 3)
                    .map_err(|e| e.to_string())?;
                assert!(
                    hits.iter()
                        .any(|h| h.payload.contains(&format!("unique_worker_{t:02}"))),
                    "missing concurrent write from worker {t}"
                );
            }
            Ok(())
        })
        .unwrap();

        cleanup_state(&state);
    }

    #[test]
    fn wall_clock_lease_sec_takeover_and_mesh_transfer() {
        let state = temp_path("lease_transfer");
        let opts = CliOpts {
            state_path: state.clone(),
            agent_name: "alpha".to_string(),
            group_name: "core".to_string(),
            hook_format: HookFormat::Auto,
            interval_ms: 1000,
            once: true,
        };

        // 1. Alpha writes contract with long active lease (3600s) -> Beta is blocked
        let put_long = r#"{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"mesh_put","arguments":{"agent":"alpha","fact_key":"api:lock","text":"v1 locked by alpha","scope":"public","lease_sec":3600}}}"#;
        let r1 = handle_jsonrpc_line(put_long, &opts).unwrap();
        assert!(r1.to_json_string().contains("\"isError\":false"));

        let beta_try = r#"{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"mesh_put","arguments":{"agent":"beta","fact_key":"api:lock","text":"v2 hijack","scope":"public"}}}"#;
        let r2 = handle_jsonrpc_line(beta_try, &opts).unwrap();
        assert!(
            r2.to_json_string().contains("\"isError\":true"),
            "beta must be rejected while wall-clock lease is active: {}",
            r2.to_json_string()
        );

        // 2. Alpha writes another contract with lease_sec=0 (already expired by wall clock) -> Beta takes over automatically!
        let put_exp = r#"{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"mesh_put","arguments":{"agent":"alpha","fact_key":"api:ephemeral","text":"v1 expiring","scope":"public","lease_sec":0}}}"#;
        let r3 = handle_jsonrpc_line(put_exp, &opts).unwrap();
        assert!(r3.to_json_string().contains("\"isError\":false"));

        let beta_takeover = r#"{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"mesh_put","arguments":{"agent":"beta","fact_key":"api:ephemeral","text":"v2 taken over by beta","scope":"public"}}}"#;
        let r4 = handle_jsonrpc_line(beta_takeover, &opts).unwrap();
        let r4s = r4.to_json_string();
        assert!(r4s.contains("\"isError\":false"), "takeover failed: {r4s}");
        assert!(
            r4s.contains("\\\"took_over_expired_lease\\\":true"),
            "expected took_over_expired_lease=true: {r4s}"
        );

        // 3. Explicit mesh_transfer of `api:lock` from alpha -> beta
        let xfer = r#"{"jsonrpc":"2.0","id":5,"method":"tools/call","params":{"name":"mesh_transfer","arguments":{"agent":"alpha","fact_key":"api:lock","to_agent":"beta"}}}"#;
        let r5 = handle_jsonrpc_line(xfer, &opts).unwrap();
        assert!(
            r5.to_json_string().contains("\"isError\":false"),
            "transfer failed: {}",
            r5.to_json_string()
        );

        // Now beta can update `api:lock`, and alpha is rejected!
        let beta_ok = handle_jsonrpc_line(beta_try, &opts).unwrap();
        assert!(
            beta_ok.to_json_string().contains("\"isError\":false"),
            "beta should own api:lock after transfer: {}",
            beta_ok.to_json_string()
        );
        let alpha_denied = handle_jsonrpc_line(put_long, &opts).unwrap();
        assert!(
            alpha_denied.to_json_string().contains("\"isError\":true"),
            "alpha must lose ownership after transfer"
        );

        cleanup_state(&state);
    }

    #[test]
    fn hooks_support_both_claude_and_antigravity_formats() {
        let state = temp_path("hook_formats");
        let watched = temp_path("hook_target");
        std::fs::write(&watched, b"pub const VERSION: u32 = 1;").unwrap();

        // Seed contract, let `worker` read it, then supersede so `worker` has a stale read
        with_locked_store(&state, |store| {
            store.put_fact(&PutFactParams {
                agent_name: "owner",
                group_name: "g",
                fact_key_name: "contract:ver",
                text: "VERSION is 1",
                scope_str: "public",
                file_path: Some(&watched.to_string_lossy()),
                lease_sec: None,
                lease_ticks: None,
            })?;
            let worker = store.ensure_agent("worker", "g")?;
            let _ = store
                .mesh
                .query_agent_text(worker, "VERSION", 3)
                .map_err(|e| e.to_string())?;
            store.put_fact(&PutFactParams {
                agent_name: "owner",
                group_name: "g",
                fact_key_name: "contract:ver",
                text: "VERSION bumped to 2",
                scope_str: "public",
                file_path: Some(&watched.to_string_lossy()),
                lease_sec: None,
                lease_ticks: None,
            })?;
            store.save()
        })
        .unwrap();

        let opts = CliOpts {
            state_path: state.clone(),
            agent_name: "worker".to_string(),
            group_name: "g".to_string(),
            hook_format: HookFormat::Auto,
            interval_ms: 1000,
            once: true,
        };

        // 1. Claude Code input (`tool_input.file_path`) -> hookSpecificOutput format
        let claude_in = JsonValue::obj(vec![(
            "tool_input",
            JsonValue::obj(vec![(
                "file_path",
                JsonValue::Str(watched.to_string_lossy().to_string()),
            )]),
        )])
        .to_json_string();
        let claude_pre = format_pre_edit_hook_output(&opts, &claude_in);
        let cp = parse_json(&claude_pre).unwrap();
        assert_eq!(
            cp.get("hookSpecificOutput")
                .and_then(|o| o.get("hookEventName"))
                .and_then(JsonValue::as_str),
            Some("PreToolUse")
        );
        assert!(
            cp.get("hookSpecificOutput")
                .and_then(|o| o.get("additionalContext"))
                .and_then(JsonValue::as_str)
                .is_some_and(|s| s.contains("[STALE] contract:ver"))
        );

        // 2. Antigravity input (`toolCall.args.Path`) -> auto-detects Antigravity PreToolUse format
        let agy_in = JsonValue::obj(vec![
            ("conversationId", JsonValue::Str("conv-1".to_string())),
            (
                "toolCall",
                JsonValue::obj(vec![
                    ("name", JsonValue::Str("edit_file".to_string())),
                    (
                        "args",
                        JsonValue::obj(vec![(
                            "Path",
                            JsonValue::Str(watched.to_string_lossy().to_string()),
                        )]),
                    ),
                ]),
            ),
        ])
        .to_json_string();
        assert_eq!(
            extract_hook_file_path(&parse_json(&agy_in).unwrap()).as_deref(),
            Some(watched.to_string_lossy().as_ref())
        );
        let agy_pre = format_pre_edit_hook_output(&opts, &agy_in);
        let ap = parse_json(&agy_pre).unwrap();
        assert_eq!(ap.get("decision").and_then(JsonValue::as_str), Some("allow"));
        assert!(
            ap.get("reason")
                .and_then(JsonValue::as_str)
                .is_some_and(|s| s.contains("[STALE] contract:ver")),
            "unexpected Antigravity pre-edit output: {agy_pre}"
        );

        // 3. SessionStart for both Claude Code and Antigravity
        let claude_ss = format_session_start_hook_output(&opts, "{}");
        assert!(claude_ss.contains("hookSpecificOutput"));

        let agy_ss = format_session_start_hook_output(
            &opts,
            r#"{"conversationId":"conv-1","hookEventName":"SessionStart"}"#,
        );
        let as_json = parse_json(&agy_ss).unwrap();
        assert!(
            as_json
                .get("injectSteps")
                .and_then(|v| match v {
                    JsonValue::Array(a) => a.first(),
                    _ => None,
                })
                .and_then(|s| s.get("systemMessage"))
                .and_then(|sm| sm.get("systemMessage"))
                .and_then(JsonValue::as_str)
                .is_some_and(|s| s.contains("sense-mesh active")),
            "unexpected Antigravity session-start output: {agy_ss}"
        );

        cleanup_state(&state);
        let _ = std::fs::remove_file(&watched);
    }

    #[test]
    fn hooks_fail_open_when_state_missing() {
        let missing = temp_path("nonexistent");
        let opts = CliOpts {
            state_path: missing,
            agent_name: "a".to_string(),
            group_name: "g".to_string(),
            hook_format: HookFormat::Auto,
            interval_ms: 1000,
            once: true,
        };
        assert_eq!(format_pre_edit_hook_output(&opts, "{}"), "{}");
        assert_eq!(format_session_start_hook_output(&opts, "{}"), "{}");
    }
}
