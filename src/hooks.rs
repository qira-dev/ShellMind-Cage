use serde_json::{json, Value};
use smc_core::{Result, SnapshotBackend, EXIT_OK};
use smc_policy::{CagePolicy, PolicyPreset};
use smc_timetravel::TimeTravelStore;
use std::io::{self, Read};
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

/// Minimum interval (in milliseconds) between automatic `PreToolUse` checkpoints.
const AUTO_CHECKPOINT_DEBOUNCE_MS: u128 = 5_000;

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

/// Catastrophic shell command patterns blocked unconditionally by `PreToolUse` (matched against whitespace-normalized command).
const DESTRUCTIVE_PATTERNS: &[&str] = &[
    "rm -rf /",
    "rm -fr /",
    "rm -r -f /",
    "rm -f -r /",
    "rm --recursive --force /",
    "rm --force --recursive /",
    "rm -rf ~",
    "rm -fr ~",
    "rm -rf $home",
    "mkfs.",
    "dd if=/dev/zero of=/dev/",
    ":(){ :|:& };:",
];

/// Evaluate a Claude Code / Cursor `PreToolUse` hook JSON payload from stdin.
///
/// Behavior:
/// 1. **Field-aware inspection:** For `Edit`/`Write`/`MultiEdit`/`NotebookEdit`, inspects ONLY
///    `tool_input.file_path` (or `path`) so editing docs/tests mentioning `~/.ssh` is never falsely
///    blocked. For `Bash`/`PowerShell`, inspects `tool_input.command` for sensitive paths, canary
///    decoys, and catastrophic shell commands.
/// 2. For safe mutating tools when `cage.toml` enables `timetravel.auto_checkpoint = true`,
///    creates a debounced (5s) BLAKE3 time-travel snapshot and returns its ID via `additionalContext`.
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
    let proc_cwd = std::env::current_dir().unwrap_or_else(|_| PathBuf::from("."));
    let cwd = match payload.get("cwd").and_then(Value::as_str) {
        Some(raw_cwd) if !raw_cwd.trim().is_empty() => {
            let candidate = PathBuf::from(raw_cwd.trim());
            // Only accept payload `cwd` if it exists and stays inside `proc_cwd`, or if `proc_cwd` has no `cage.toml`
            let proc_has_policy = proc_cwd.join("cage.toml").exists();
            if proc_has_policy {
                let canon_proc =
                    std::fs::canonicalize(&proc_cwd).unwrap_or_else(|_| proc_cwd.clone());
                match std::fs::canonicalize(&candidate) {
                    Ok(canon_cand) if canon_cand.starts_with(&canon_proc) => canon_cand,
                    _ => proc_cwd.clone(),
                }
            } else {
                candidate
            }
        }
        _ => proc_cwd,
    };

    let is_shell =
        tool_name.eq_ignore_ascii_case("bash") || tool_name.eq_ignore_ascii_case("powershell");
    let is_file_edit = matches!(
        tool_name,
        "Edit" | "Write" | "MultiEdit" | "NotebookEdit" | "Read"
    );

    // Extract ONLY the relevant security-sensitive fields (including notebook_path & MultiEdit edits[*])
    let target_text_lower = if is_file_edit {
        let mut paths = Vec::new();
        for key in ["file_path", "path", "notebook_path", "target_file"] {
            if let Some(s) = tool_input.get(key).and_then(Value::as_str) {
                paths.push(s.to_ascii_lowercase());
            }
        }
        if let Some(edits) = tool_input.get("edits").and_then(Value::as_array) {
            for item in edits {
                for key in ["file_path", "path", "notebook_path"] {
                    if let Some(s) = item.get(key).and_then(Value::as_str) {
                        paths.push(s.to_ascii_lowercase());
                    }
                }
            }
        }
        paths.join("\n")
    } else if is_shell {
        let raw_cmd = tool_input
            .get("command")
            .or_else(|| tool_input.get("cmd"))
            .and_then(Value::as_str)
            .map(str::to_ascii_lowercase)
            .unwrap_or_else(|| tool_input.to_string().to_ascii_lowercase());
        raw_cmd.split_whitespace().collect::<Vec<_>>().join(" ")
    } else {
        String::new()
    };

    // 1. Check hardcoded sensitive credential / canary paths
    if !target_text_lower.is_empty() {
        for frag in SENSITIVE_FRAGMENTS {
            if target_text_lower.contains(frag) {
                return Some(deny_decision(&format!(
                    "SMC-BLOCKED: tool '{tool_name}' attempted to access protected credential or canary path matching '{frag}'"
                )));
            }
        }
    }

    // 2. Check custom cage.toml deny_paths & decoy_files if present
    let policy_file = cwd.join("cage.toml");
    let loaded_policy = if policy_file.exists() {
        CagePolicy::from_file(&policy_file).ok()
    } else {
        None
    };

    if !target_text_lower.is_empty() {
        if let Some(ref policy) = loaded_policy {
            for denied in &policy.sandbox.deny_paths {
                let needle = denied.trim().trim_start_matches("~/").to_ascii_lowercase();
                if !needle.is_empty() && target_text_lower.contains(&needle) {
                    return Some(deny_decision(&format!(
                        "SMC-BLOCKED: tool '{tool_name}' references path '{denied}' denied by cage.toml"
                    )));
                }
            }
            for decoy in &policy.canary.decoy_files {
                let needle = decoy.trim().to_ascii_lowercase();
                if !needle.is_empty() && target_text_lower.contains(&needle) {
                    return Some(deny_decision(&format!(
                        "SMC-BLOCKED: tool '{tool_name}' references honeypot canary file '{decoy}'"
                    )));
                }
            }
        }
    }

    // 3. Check catastrophic shell commands
    if is_shell {
        for pat in DESTRUCTIVE_PATTERNS {
            if target_text_lower.contains(pat) {
                return Some(deny_decision(&format!(
                    "SMC-BLOCKED: destructive shell pattern '{pat}' blocked by ShellMind Cage PreToolUse hook"
                )));
            }
        }
    }

    // 4. Debounced auto-checkpoint before mutating tools if cage.toml enables timetravel.auto_checkpoint
    let is_mutating = matches!(
        tool_name,
        "Edit" | "Write" | "MultiEdit" | "NotebookEdit" | "Bash" | "PowerShell"
    );
    if is_mutating {
        if let Some(ref policy) = loaded_policy {
            if policy.timetravel.enabled && policy.timetravel.auto_checkpoint {
                if let Ok((snap_id, reused)) = take_debounced_checkpoint(&cwd, tool_name, policy) {
                    let msg = if reused {
                        format!(
                            "ShellMind Cage recent BLAKE3 checkpoint '{snap_id}' is active (debounced <5s). Run `smc rewind {snap_id}` to restore if needed."
                        )
                    } else {
                        format!(
                            "ShellMind Cage saved automatic BLAKE3 time-travel checkpoint '{snap_id}' before {tool_name}. Run `smc rewind {snap_id}` to restore if needed."
                        )
                    };
                    return Some(json!({
                        "hookSpecificOutput": {
                            "hookEventName": "PreToolUse",
                            "additionalContext": msg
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

fn unix_ms_now() -> u128 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis())
        .unwrap_or(0)
}

fn take_debounced_checkpoint(
    ws: &Path,
    tool_name: &str,
    policy: &CagePolicy,
) -> Result<(String, bool)> {
    let store = TimeTravelStore::open(ws)?;
    if let Ok(manifests) = store.list_manifests() {
        if let Some(latest) = manifests.last() {
            let now = unix_ms_now();
            if latest.label.starts_with("auto-hook:")
                && now.saturating_sub(latest.created_unix_ms) < AUTO_CHECKPOINT_DEBOUNCE_MS
            {
                return Ok((latest.id.clone(), true));
            }
        }
    }
    let snap = store.snapshot(ws, &format!("auto-hook:{tool_name}"))?;
    let _ = store.prune(policy.timetravel.max_snapshots);
    Ok((snap.0, false))
}
