use serde_json::{json, Value};
use smc_audit::AuditReceipt;
use smc_core::{probe_host_capabilities, Result, SmcError, SmcPaths, SnapshotBackend, SnapshotId};
use smc_governor::SessionGovernor;
use smc_policy::{CagePolicy, PolicyPreset};
use smc_timetravel::TimeTravelStore;
use smc_tui::SessionRegistry;
use std::fs;
use std::io::{self, BufRead, Write};
use std::path::{Path, PathBuf};

const MCP_PROTOCOL_VERSION: &str = "2025-06-18";

/// Run the read-only & safe-checkpoint stdio JSON-RPC 2.0 MCP server (`smc mcp serve`).
///
/// Security boundary: NEVER exposes vault secret decryption, `smc kill`, destructive
/// `smc rewind`, or `cage.toml` mutation over MCP so a prompt-injected agent can never
/// weaken or escape its own cage.
pub fn run_stdio_server(default_workspace: Option<PathBuf>) -> Result<i32> {
    let stdin = io::stdin();
    let stdout = io::stdout();
    let mut out = io::BufWriter::new(stdout.lock());

    let base_ws = match default_workspace {
        Some(w) => fs::canonicalize(&w).unwrap_or(w),
        None => std::env::current_dir()?,
    };

    for line_res in stdin.lock().lines() {
        let line = line_res?;
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let req: Value = match serde_json::from_str(trimmed) {
            Ok(v) => v,
            Err(e) => {
                let err_resp = json!({
                    "jsonrpc": "2.0",
                    "id": Value::Null,
                    "error": { "code": -32700, "message": format!("parse error: {e}") }
                });
                writeln!(out, "{err_resp}")?;
                out.flush()?;
                continue;
            }
        };

        if let Some(resp) = handle_rpc_request(&req, &base_ws) {
            writeln!(out, "{resp}")?;
            out.flush()?;
        }
    }

    Ok(0)
}

/// Pure request dispatcher (also directly unit- and integration-testable).
pub fn handle_rpc_request(req: &Value, default_workspace: &Path) -> Option<Value> {
    let id = req.get("id").cloned();
    let method = req.get("method").and_then(Value::as_str).unwrap_or("");
    let params = req.get("params").cloned().unwrap_or(Value::Null);

    // JSON-RPC notifications (no id) require no response
    if id.is_none() || method.starts_with("notifications/") {
        return None;
    }
    let id_val = id.unwrap_or(Value::Null);

    let response = match method {
        "initialize" => json!({
            "jsonrpc": "2.0",
            "id": id_val,
            "result": {
                "protocolVersion": MCP_PROTOCOL_VERSION,
                "capabilities": {
                    "tools": { "listChanged": false }
                },
                "serverInfo": {
                    "name": "shellmind-cage",
                    "version": env!("CARGO_PKG_VERSION")
                },
                "instructions": "ShellMind Cage read-only & safe-checkpoint MCP server. Inspect sandbox boundaries, create BLAKE3 snapshots before refactors, diff workspace changes, check governor budgets, and verify Ed25519 Merkle audit receipts. Vault secrets, policy edits, and kill-switches are intentionally excluded for zero-trust safety."
            }
        }),
        "ping" => json!({
            "jsonrpc": "2.0",
            "id": id_val,
            "result": {}
        }),
        "tools/list" => json!({
            "jsonrpc": "2.0",
            "id": id_val,
            "result": { "tools": tool_definitions() }
        }),
        "tools/call" => {
            let name = params.get("name").and_then(Value::as_str).unwrap_or("");
            let args = params
                .get("arguments")
                .cloned()
                .unwrap_or_else(|| json!({}));
            match dispatch_tool(name, &args, default_workspace) {
                Ok(payload) => json!({
                    "jsonrpc": "2.0",
                    "id": id_val,
                    "result": {
                        "content": [{
                            "type": "text",
                            "text": serde_json::to_string_pretty(&payload).unwrap_or_else(|_| payload.to_string())
                        }],
                        "structuredContent": payload,
                        "isError": false
                    }
                }),
                Err(err) => json!({
                    "jsonrpc": "2.0",
                    "id": id_val,
                    "result": {
                        "content": [{
                            "type": "text",
                            "text": format!("error: {err}")
                        }],
                        "isError": true
                    }
                }),
            }
        }
        _ => json!({
            "jsonrpc": "2.0",
            "id": id_val,
            "error": {
                "code": -32601,
                "message": format!("method not found: {method}")
            }
        }),
    };

    Some(response)
}

fn tool_definitions() -> Value {
    json!([
        {
            "name": "cage_doctor",
            "description": "Probe host OS sandbox (Linux Landlock, macOS Seatbelt, Windows Job Objects), process-freeze, and path capabilities.",
            "inputSchema": {
                "type": "object",
                "properties": {},
                "additionalProperties": false
            },
            "annotations": {
                "title": "Probe Cage Host Capabilities",
                "readOnlyHint": true,
                "destructiveHint": false,
                "idempotentHint": true,
                "openWorldHint": false
            }
        },
        {
            "name": "cage_policy_summary",
            "description": "Read the effective cage.toml zero-trust policy (allowed hosts, denied paths, memory/PID caps, MCP policy, governor limits). Never exposes secrets.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "workspace": { "type": "string", "description": "Optional workspace directory containing cage.toml" }
                },
                "additionalProperties": false
            },
            "annotations": {
                "title": "Read Effective Cage Policy",
                "readOnlyHint": true,
                "destructiveHint": false,
                "idempotentHint": true,
                "openWorldHint": false
            }
        },
        {
            "name": "cage_snapshot",
            "description": "Create a BLAKE3 content-addressed time-travel snapshot of the workspace (and local SQLite WAL databases) before a risky edit or refactor.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "workspace": { "type": "string", "description": "Optional workspace directory (defaults to server workspace)" },
                    "label": { "type": "string", "description": "Short human-readable checkpoint label" }
                },
                "additionalProperties": false
            },
            "annotations": {
                "title": "Create BLAKE3 Time-Travel Snapshot",
                "readOnlyHint": false,
                "destructiveHint": false,
                "idempotentHint": false,
                "openWorldHint": false
            }
        },
        {
            "name": "cage_snapshots_list",
            "description": "List available BLAKE3 time-travel snapshots for the workspace.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "workspace": { "type": "string", "description": "Optional workspace directory" }
                },
                "additionalProperties": false
            },
            "annotations": {
                "title": "List Time-Travel Snapshots",
                "readOnlyHint": true,
                "destructiveHint": false,
                "idempotentHint": true,
                "openWorldHint": false
            }
        },
        {
            "name": "cage_diff",
            "description": "Compare current workspace files against a previous BLAKE3 snapshot (defaults to the latest snapshot).",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "workspace": { "type": "string", "description": "Optional workspace directory" },
                    "step_id": { "type": "string", "description": "Optional snapshot ID (defaults to latest)" }
                },
                "additionalProperties": false
            },
            "annotations": {
                "title": "Diff Workspace Against Snapshot",
                "readOnlyHint": true,
                "destructiveHint": false,
                "idempotentHint": true,
                "openWorldHint": false
            }
        },
        {
            "name": "cage_sessions",
            "description": "List currently active caged agent sessions registered in SessionRegistry.",
            "inputSchema": {
                "type": "object",
                "properties": {},
                "additionalProperties": false
            },
            "annotations": {
                "title": "List Active Caged Sessions",
                "readOnlyHint": true,
                "destructiveHint": false,
                "idempotentHint": true,
                "openWorldHint": false
            }
        },
        {
            "name": "cage_audit_verify",
            "description": "Cryptographically verify an Ed25519-signed BLAKE3 Merkle audit receipt file.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "file": { "type": "string", "description": "Path to the audit receipt JSON file" }
                },
                "required": ["file"],
                "additionalProperties": false
            },
            "annotations": {
                "title": "Verify Merkle Audit Receipt",
                "readOnlyHint": true,
                "destructiveHint": false,
                "idempotentHint": true,
                "openWorldHint": false
            }
        },
        {
            "name": "cage_governor_check",
            "description": "Evaluate an LLM model's input/output token usage against the workspace cage.toml USD and rate governor caps.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "model": { "type": "string", "description": "Model name (e.g. claude-3-5-sonnet, gpt-4o)" },
                    "input_tokens": { "type": "integer", "minimum": 0 },
                    "output_tokens": { "type": "integer", "minimum": 0 },
                    "workspace": { "type": "string", "description": "Optional workspace directory containing cage.toml" }
                },
                "required": ["model", "input_tokens", "output_tokens"],
                "additionalProperties": false
            },
            "annotations": {
                "title": "Check Governor Token/Cost Budget",
                "readOnlyHint": true,
                "destructiveHint": false,
                "idempotentHint": true,
                "openWorldHint": false
            }
        }
    ])
}

fn resolve_ws(args: &Value, default_ws: &Path) -> Result<PathBuf> {
    let base = fs::canonicalize(default_ws).unwrap_or_else(|_| default_ws.to_path_buf());
    match args.get("workspace").and_then(Value::as_str) {
        Some(p) if !p.trim().is_empty() => {
            let raw = PathBuf::from(p.trim());
            let candidate = if raw.is_absolute() {
                raw
            } else {
                base.join(raw)
            };
            let canon = fs::canonicalize(&candidate).map_err(|e| {
                SmcError::Policy(format!(
                    "invalid workspace path '{}': {e}",
                    candidate.display()
                ))
            })?;
            if !canon.starts_with(&base) {
                return Err(SmcError::Policy(format!(
                    "SMC-BLOCKED: workspace '{}' escapes MCP server root '{}'",
                    canon.display(),
                    base.display()
                )));
            }
            Ok(canon)
        }
        _ => Ok(base),
    }
}

fn resolve_audit_file(file: &str, default_ws: &Path) -> Result<PathBuf> {
    let base = fs::canonicalize(default_ws).unwrap_or_else(|_| default_ws.to_path_buf());
    let raw = PathBuf::from(file.trim());
    let candidate = if raw.is_absolute() {
        raw
    } else {
        base.join(raw)
    };
    let canon = fs::canonicalize(&candidate).map_err(|e| {
        SmcError::Policy(format!(
            "audit receipt '{}' not accessible: {e}",
            candidate.display()
        ))
    })?;
    let in_ws = canon.starts_with(&base);
    let in_smc_dir = SmcPaths::discover()
        .ok()
        .and_then(|p| fs::canonicalize(&p.config_dir).ok())
        .map(|cfg| canon.starts_with(&cfg))
        .unwrap_or(false);
    if !in_ws && !in_smc_dir {
        return Err(SmcError::Policy(format!(
            "SMC-BLOCKED: audit receipt '{}' must be inside workspace '{}' or SMC config directory",
            canon.display(),
            base.display()
        )));
    }
    Ok(canon)
}

fn load_ws_policy(ws: &Path) -> Result<(CagePolicy, bool)> {
    let policy_file = ws.join("cage.toml");
    if policy_file.exists() {
        Ok((CagePolicy::from_file(&policy_file)?, true))
    } else {
        Ok((CagePolicy::from_preset(PolicyPreset::Dev), false))
    }
}

fn dispatch_tool(name: &str, args: &Value, default_ws: &Path) -> Result<Value> {
    match name {
        "cage_doctor" => {
            let report = probe_host_capabilities();
            let paths = SmcPaths::discover()?;
            Ok(json!({
                "os": report.os,
                "arch": report.arch,
                "os_family": report.os_family,
                "enforcement_tier": report.enforcement_tier,
                "capabilities": report.capabilities,
                "config_dir": paths.config_dir,
            }))
        }
        "cage_policy_summary" => {
            let ws = resolve_ws(args, default_ws)?;
            let (policy, from_file) = load_ws_policy(&ws)?;
            Ok(json!({
                "workspace": ws,
                "policy_file_found": from_file,
                "schema_version": policy.meta.version,
                "preset": format!("{:?}", policy.meta.preset),
                "network": {
                    "default": format!("{:?}", policy.network.default),
                    "allow_hosts": policy.network.allow_hosts,
                    "block_private_ips": policy.network.block_private_ips,
                },
                "sandbox": {
                    "allow_write": policy.sandbox.allow_write,
                    "deny_paths": policy.sandbox.deny_paths,
                    "max_memory_mb": policy.sandbox.max_memory_mb,
                    "max_pids": policy.sandbox.max_pids,
                },
                "mcp": {
                    "default_action": format!("{:?}", policy.mcp.default_action),
                    "pin_tool_schemas": policy.mcp.pin_tool_schemas,
                    "block_unicode_stego": policy.mcp.block_unicode_stego,
                    "allow_tools": policy.mcp.allow_tools,
                    "deny_tools": policy.mcp.deny_tools,
                },
                "governor": {
                    "max_session_usd": policy.governor.max_session_usd,
                    "max_tokens_per_min": policy.governor.max_tokens_per_min,
                    "max_identical_repeats": policy.governor.max_identical_repeats,
                },
                "vault_bindings_count": policy.vault.bindings.len(),
                "timetravel_enabled": policy.timetravel.enabled,
                "canary_enabled": policy.canary.enabled,
            }))
        }
        "cage_snapshot" => {
            let ws = resolve_ws(args, default_ws)?;
            let label = args
                .get("label")
                .and_then(Value::as_str)
                .filter(|s| !s.trim().is_empty())
                .unwrap_or("mcp-checkpoint");
            let store = TimeTravelStore::open(&ws)?;
            let snap_id = store.snapshot(&ws, label)?;
            Ok(json!({
                "snapshot_id": snap_id.0,
                "label": label,
                "workspace": ws,
            }))
        }
        "cage_snapshots_list" => {
            let ws = resolve_ws(args, default_ws)?;
            let store = TimeTravelStore::open(&ws)?;
            let manifests = store.list_manifests()?;
            let items: Vec<Value> = manifests
                .into_iter()
                .map(|m| {
                    json!({
                        "id": m.id,
                        "label": m.label,
                        "file_count": m.files.len(),
                    })
                })
                .collect();
            Ok(json!({
                "workspace": ws,
                "count": items.len(),
                "snapshots": items,
            }))
        }
        "cage_diff" => {
            let ws = resolve_ws(args, default_ws)?;
            let store = TimeTravelStore::open(&ws)?;
            let id = match args.get("step_id").and_then(Value::as_str) {
                Some(s) if !s.trim().is_empty() => SnapshotId(s.to_string()),
                _ => store.latest_id()?,
            };
            let deltas = store.diff_against_workspace(&ws, &id)?;
            let rows: Vec<Value> = deltas
                .iter()
                .map(|d| {
                    json!({
                        "kind": format!("{:?}", d.kind),
                        "path": d.path,
                    })
                })
                .collect();
            Ok(json!({
                "snapshot_id": id.0,
                "total_deltas": rows.len(),
                "deltas": rows,
            }))
        }
        "cage_sessions" => {
            let registry = SessionRegistry::default_store()?;
            let live = registry.list_live()?;
            Ok(json!({
                "count": live.len(),
                "sessions": live,
            }))
        }
        "cage_audit_verify" => {
            let file = args
                .get("file")
                .and_then(Value::as_str)
                .ok_or_else(|| SmcError::Policy("missing required argument 'file'".into()))?;
            let safe_file = resolve_audit_file(file, default_ws)?;
            let receipt = AuditReceipt::load(&safe_file)?;
            let report = receipt.verify()?;
            Ok(json!({
                "verified": true,
                "session_id": report.session_id,
                "entry_count": report.entry_count,
                "signed": report.signed,
                "merkle_root": report.merkle_root,
            }))
        }
        "cage_governor_check" => {
            let model = args
                .get("model")
                .and_then(Value::as_str)
                .ok_or_else(|| SmcError::Policy("missing required argument 'model'".into()))?;
            let input_tokens = args
                .get("input_tokens")
                .and_then(Value::as_u64)
                .ok_or_else(|| {
                    SmcError::Policy("missing required argument 'input_tokens'".into())
                })?;
            let output_tokens = args
                .get("output_tokens")
                .and_then(Value::as_u64)
                .ok_or_else(|| {
                    SmcError::Policy("missing required argument 'output_tokens'".into())
                })?;
            let ws = resolve_ws(args, default_ws)?;
            let (policy, _) = load_ws_policy(&ws)?;
            let mut gov = SessionGovernor::new(policy.governor);
            let stats = gov.record_llm_usage(model, input_tokens, output_tokens)?;
            Ok(json!({
                "allowed": true,
                "model": model,
                "total_cost_usd": stats.total_cost_usd,
                "tokens_last_minute": stats.tokens_last_minute,
            }))
        }
        other => Err(SmcError::Policy(format!("unknown MCP tool '{other}'"))),
    }
}
