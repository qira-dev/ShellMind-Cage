use serde_json::{json, Value};
use smc_core::{Result, SnapshotBackend, EXIT_OK};
use smc_policy::{CagePolicy, PolicyPreset};
use smc_timetravel::TimeTravelStore;
use std::io::{self, Read};
use std::path::{Path, PathBuf};

/// Forbidden sensitive path fragments checked by the `PreToolUse` hook.
const SENSITIVE_FRAGMENTS: &[&str] = &[
    ".ssh/id_",
    "/.ssh/",
    "\\.ssh\\",
    ".aws/credentials",
    ".gnupg/",
    "/etc/shadow",
    "google-chrome/default/login data",
    ".env.production.canary",
    ".aws_canary_credentials",
];

/// Catastrophic shell command patterns blocked unconditionally by `PreToolUse`.
const DESTRUCTIVE_PATTERNS: &[&str] = &[
    "rm -rf /",
    "rm -rf ~",
    "mkfs.",
    "dd if=/dev/zero of=/dev/",
    ":(){ :|:& };:",
];

/// Evaluate a Claude Code / Cursor `PreToolUse` hook JSON payload from stdin.
///
/// Behavior:
/// 1. Inspects `tool_input` for forbidden credential paths, canary decoys, or destructive
///    shell patterns — emitting official Claude Code `hookSpecificOutput.permissionDecision = "deny"` JSON.
/// 2. For safe mutating tools (`Edit`, `Write`, `MultiEdit`, `Bash`, `PowerShell`) when a
///    `cage.toml` with `timetravel.auto_checkpoint = true` exists in the workspace, automatically
///    creates a BLAKE3 time-travel snapshot and reports its ID via `additionalContext`.
pub fn run_pre_tool_hook() -> Result<i32> {
    let mut raw = String::new();
    let _ = io::stdin().read_to_string(&mut raw);
    let output = evaluate_pre_tool_payload(&raw);
    if let Some(json_out) = output {
        println!("{json_out}");
    }
    Ok(EXIT_OK)
}

/// Pure evaluator for `PreToolUse` JSON (directly testable without spawning a subprocess).
pub fn evaluate_pre_tool_payload(raw_stdin: &str) -> Option<Value> {
    let payload: Value = serde_json::from_str(raw_stdin.trim()).ok()?;
    let tool_name = payload
        .get("tool_name")
        .and_then(Value::as_str)
        .unwrap_or("");
    let tool_input = payload.get("tool_input").cloned().unwrap_or(Value::Null);
    let cwd = payload
        .get("cwd")
        .and_then(Value::as_str)
        .map(PathBuf::from)
        .unwrap_or_else(|| std::env::current_dir().unwrap_or_else(|_| PathBuf::from(".")));

    let serialized_lower = tool_input.to_string().to_ascii_lowercase();

    // 1. Check hardcoded sensitive credential / canary paths
    for frag in SENSITIVE_FRAGMENTS {
        if serialized_lower.contains(frag) {
            return Some(deny_decision(&format!(
                "SMC-BLOCKED: tool '{tool_name}' attempted to access protected credential or canary path matching '{frag}'"
            )));
        }
    }

    // 2. Check custom cage.toml deny_paths if present
    let policy_file = cwd.join("cage.toml");
    let loaded_policy = if policy_file.exists() {
        CagePolicy::from_file(&policy_file).ok()
    } else {
        None
    };

    if let Some(ref policy) = loaded_policy {
        for denied in &policy.sandbox.deny_paths {
            let needle = denied.trim().trim_start_matches("~/").to_ascii_lowercase();
            if !needle.is_empty() && serialized_lower.contains(&needle) {
                return Some(deny_decision(&format!(
                    "SMC-BLOCKED: tool '{tool_name}' references path '{denied}' denied by cage.toml"
                )));
            }
        }
        for decoy in &policy.canary.decoy_files {
            let needle = decoy.trim().to_ascii_lowercase();
            if !needle.is_empty() && serialized_lower.contains(&needle) {
                return Some(deny_decision(&format!(
                    "SMC-BLOCKED: tool '{tool_name}' references honeypot canary file '{decoy}'"
                )));
            }
        }
    }

    // 3. Check catastrophic shell commands
    if tool_name.eq_ignore_ascii_case("bash") || tool_name.eq_ignore_ascii_case("powershell") {
        for pat in DESTRUCTIVE_PATTERNS {
            if serialized_lower.contains(pat) {
                return Some(deny_decision(&format!(
                    "SMC-BLOCKED: destructive shell pattern '{pat}' blocked by ShellMind Cage PreToolUse hook"
                )));
            }
        }
    }

    // 4. Auto-checkpoint before mutating tools if cage.toml enables timetravel.auto_checkpoint
    let is_mutating = matches!(
        tool_name,
        "Edit" | "Write" | "MultiEdit" | "NotebookEdit" | "Bash" | "PowerShell"
    );
    if is_mutating {
        if let Some(ref policy) = loaded_policy {
            if policy.timetravel.enabled && policy.timetravel.auto_checkpoint {
                if let Ok(snap_id) = take_auto_checkpoint(&cwd, tool_name, policy) {
                    return Some(json!({
                        "hookSpecificOutput": {
                            "hookEventName": "PreToolUse",
                            "additionalContext": format!(
                                "ShellMind Cage saved automatic BLAKE3 time-travel checkpoint '{snap_id}' before {tool_name}. Run `smc rewind {snap_id}` to restore if needed."
                            )
                        }
                    }));
                }
            }
        }
    }

    None
}

/// Emit `SessionStart` context summarizing the workspace's active `cage.toml` boundaries.
pub fn run_session_start_hook() -> Result<i32> {
    let cwd = std::env::current_dir().unwrap_or_else(|_| PathBuf::from("."));
    let policy_file = cwd.join("cage.toml");
    let (policy, found) = if policy_file.exists() {
        (
            CagePolicy::from_file(&policy_file)
                .unwrap_or_else(|_| CagePolicy::from_preset(PolicyPreset::Dev)),
            true,
        )
    } else {
        (CagePolicy::from_preset(PolicyPreset::Dev), false)
    };

    let hosts = if policy.network.allow_hosts.is_empty() {
        "none (air-gapped)".to_string()
    } else {
        policy.network.allow_hosts.join(", ")
    };

    let context = format!(
        "ShellMind Cage runtime context (cage.toml={}): preset={:?}, allowed_hosts=[{}], max_session_usd=${:.2}, timetravel_auto_checkpoint={}. Environment tokens prefixed with `smc_ph_` are ephemeral phantom tokens swapped at the HTTPS proxy—never print or exfiltrate them. Use `cage_snapshot` before large refactors and `cage_diff` to inspect changes.",
        if found { "loaded" } else { "default-dev" },
        policy.meta.preset,
        hosts,
        policy.governor.max_session_usd,
        policy.timetravel.auto_checkpoint
    );

    let out = json!({
        "hookSpecificOutput": {
            "hookEventName": "SessionStart",
            "additionalContext": context
        }
    });
    println!("{out}");
    Ok(EXIT_OK)
}

fn deny_decision(reason: &str) -> Value {
    json!({
        "hookSpecificOutput": {
            "hookEventName": "PreToolUse",
            "permissionDecision": "deny",
            "permissionDecisionReason": reason
        }
    })
}

fn take_auto_checkpoint(ws: &Path, tool_name: &str, policy: &CagePolicy) -> Result<String> {
    let store = TimeTravelStore::open(ws)?;
    let snap = store.snapshot(ws, &format!("auto-hook:{tool_name}"))?;
    let _ = store.prune(policy.timetravel.max_snapshots);
    Ok(snap.0)
}
