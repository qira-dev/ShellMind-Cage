#![forbid(unsafe_code)]

use serde_json::{json, Value};
use std::io::Write;
use std::path::PathBuf;
use std::process::{Command, Stdio};

fn smc_bin() -> &'static str {
    env!("CARGO_BIN_EXE_smc")
}

fn make_temp_dir(tag: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "smc_mcp_hooks_{tag}_{}_{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

#[test]
fn mcp_serve_stdio_roundtrip_tools_annotations_and_snapshot_diff() {
    let tmp = make_temp_dir("mcp");
    std::fs::write(tmp.join("app.txt"), "v1\n").unwrap();

    let mut child = Command::new(smc_bin())
        .args(["mcp", "serve", "--workspace"])
        .arg(&tmp)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();

    {
        let stdin = child.stdin.as_mut().unwrap();
        let requests = [
            json!({"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}),
            json!({"jsonrpc":"2.0","method":"notifications/initialized"}),
            json!({"jsonrpc":"2.0","id":2,"method":"tools/list","params":{}}),
            json!({"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"cage_doctor","arguments":{}}}),
            json!({"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"cage_policy_summary","arguments":{}}}),
            json!({"jsonrpc":"2.0","id":5,"method":"tools/call","params":{"name":"cage_snapshot","arguments":{"label":"mcp-test"}}}),
            json!({"jsonrpc":"2.0","id":6,"method":"tools/call","params":{"name":"cage_snapshots_list","arguments":{}}}),
            json!({"jsonrpc":"2.0","id":7,"method":"tools/call","params":{"name":"cage_governor_check","arguments":{"model":"gpt-4o","input_tokens":100,"output_tokens":50}}}),
        ];
        for r in &requests {
            writeln!(stdin, "{r}").unwrap();
        }
    }

    let output = child.wait_with_output().unwrap();
    assert!(
        output.status.success(),
        "smc mcp serve failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );

    let stdout = String::from_utf8_lossy(&output.stdout);
    let responses: Vec<Value> = stdout
        .lines()
        .filter(|l| !l.trim().is_empty())
        .map(|l| serde_json::from_str(l).unwrap())
        .collect();
    assert_eq!(responses.len(), 7, "expected 7 JSON-RPC responses");

    // 1. initialize
    assert_eq!(
        responses[0]["result"]["serverInfo"]["name"],
        "shellmind-cage"
    );
    // 2. tools/list: 8 safe tools, annotations present, zero dangerous escalation tools
    let tools = responses[1]["result"]["tools"].as_array().unwrap();
    assert_eq!(tools.len(), 8);
    for t in tools {
        let name = t["name"].as_str().unwrap();
        assert!(!name.contains("kill") && !name.contains("vault") && !name.contains("rewind"));
        assert!(t["annotations"]["readOnlyHint"].is_boolean());
        assert!(t["annotations"]["destructiveHint"].is_boolean());
    }
    // 3. cage_doctor
    assert_eq!(responses[2]["result"]["isError"], false);
    // 4. cage_policy_summary
    assert_eq!(responses[3]["result"]["isError"], false);
    // 5. cage_snapshot
    assert_eq!(responses[4]["result"]["isError"], false);
    assert!(responses[4]["result"]["structuredContent"]["snapshot_id"]
        .as_str()
        .unwrap()
        .starts_with("snap-"));
    // 6. cage_snapshots_list
    assert_eq!(responses[5]["result"]["structuredContent"]["count"], 1);
    // 7. cage_governor_check
    assert_eq!(responses[6]["result"]["structuredContent"]["allowed"], true);

    let _ = std::fs::remove_dir_all(&tmp);
}

#[test]
fn hook_pre_tool_blocks_sensitive_paths_and_destructive_shell_and_auto_checkpoints() {
    let tmp = make_temp_dir("hooks");
    std::fs::write(tmp.join("hello.rs"), "fn main() {}\n").unwrap();

    // Initialize cage.toml inside tmp workspace
    let init = Command::new(smc_bin())
        .args(["init", "--preset", "dev", "--output"])
        .arg(tmp.join("cage.toml"))
        .output()
        .unwrap();
    assert!(init.status.success());

    // 1. Blocked: reading ~/.ssh/id_rsa
    let mut p1 = Command::new(smc_bin())
        .args(["hook", "pre-tool"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    let payload1 = json!({
        "tool_name": "Bash",
        "tool_input": { "command": "cat ~/.ssh/id_rsa" },
        "cwd": tmp
    });
    writeln!(p1.stdin.as_mut().unwrap(), "{payload1}").unwrap();
    let out1 = p1.wait_with_output().unwrap();
    assert!(out1.status.success());
    let v1: Value = serde_json::from_slice(&out1.stdout).unwrap();
    assert_eq!(v1["hookSpecificOutput"]["permissionDecision"], "deny");

    // 2. Blocked: catastrophic rm -rf /
    let mut p2 = Command::new(smc_bin())
        .args(["hook", "pre-tool"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    let payload2 = json!({
        "tool_name": "Bash",
        "tool_input": { "command": "rm -rf /" },
        "cwd": tmp
    });
    writeln!(p2.stdin.as_mut().unwrap(), "{payload2}").unwrap();
    let out2 = p2.wait_with_output().unwrap();
    let v2: Value = serde_json::from_slice(&out2.stdout).unwrap();
    assert_eq!(v2["hookSpecificOutput"]["permissionDecision"], "deny");

    // 3. Safe Edit: auto-creates BLAKE3 checkpoint & returns additionalContext
    let mut p3 = Command::new(smc_bin())
        .args(["hook", "pre-tool"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    let payload3 = json!({
        "tool_name": "Edit",
        "tool_input": { "file_path": tmp.join("hello.rs") },
        "cwd": tmp
    });
    writeln!(p3.stdin.as_mut().unwrap(), "{payload3}").unwrap();
    let out3 = p3.wait_with_output().unwrap();
    let v3: Value = serde_json::from_slice(&out3.stdout).unwrap();
    assert!(v3["hookSpecificOutput"]["permissionDecision"].is_null());
    assert!(v3["hookSpecificOutput"]["additionalContext"]
        .as_str()
        .unwrap()
        .contains("snap-"));

    // 4. SessionStart hook emits structured additionalContext
    let s_out = Command::new(smc_bin())
        .args(["hook", "session-start"])
        .current_dir(&tmp)
        .output()
        .unwrap();
    assert!(s_out.status.success());
    let sv: Value = serde_json::from_slice(&s_out.stdout).unwrap();
    assert_eq!(sv["hookSpecificOutput"]["hookEventName"], "SessionStart");
    assert!(sv["hookSpecificOutput"]["additionalContext"]
        .as_str()
        .unwrap()
        .contains("smc_ph_"));

    let _ = std::fs::remove_dir_all(&tmp);
}

#[test]
fn plugin_manifests_and_hooks_json_are_valid_and_version_synced() {
    let root = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let pkg_ver = env!("CARGO_PKG_VERSION");

    let plugin: Value = serde_json::from_str(
        &std::fs::read_to_string(root.join(".claude-plugin/plugin.json")).unwrap(),
    )
    .unwrap();
    assert_eq!(plugin["name"], "shellmind-cage");
    assert_eq!(plugin["version"], pkg_ver);

    let market: Value = serde_json::from_str(
        &std::fs::read_to_string(root.join(".claude-plugin/marketplace.json")).unwrap(),
    )
    .unwrap();
    assert_eq!(market["plugins"][0]["version"], pkg_ver);

    let mcp: Value =
        serde_json::from_str(&std::fs::read_to_string(root.join(".mcp.json")).unwrap()).unwrap();
    assert_eq!(mcp["mcpServers"]["shellmind-cage"]["command"], "smc");

    let hooks: Value =
        serde_json::from_str(&std::fs::read_to_string(root.join("hooks/hooks.json")).unwrap())
            .unwrap();
    assert!(hooks["hooks"]["PreToolUse"].is_array());
    assert!(hooks["hooks"]["SessionStart"].is_array());

    // Verify installers, Homebrew formula, SVG wordmarks, and cage.toml.example stay 100% synced!
    let install_sh = std::fs::read_to_string(root.join("install.sh")).unwrap();
    assert!(
        install_sh.contains(&format!("v{pkg_ver}")),
        "install.sh must pin v{pkg_ver}"
    );
    let install_ps1 = std::fs::read_to_string(root.join("install.ps1")).unwrap();
    assert!(
        install_ps1.contains(&format!("v{pkg_ver}")),
        "install.ps1 must pin v{pkg_ver}"
    );
    let formula = std::fs::read_to_string(root.join("Formula/smc.rb")).unwrap();
    assert!(
        formula.contains(&format!("version \"{pkg_ver}\""))
            && formula.contains(&format!("v{pkg_ver}")),
        "Formula/smc.rb must match {pkg_ver}"
    );
    assert!(root.join("assets/wordmark-dark.svg").exists());
    assert!(root.join("assets/wordmark-light.svg").exists());
}

#[test]
fn cage_toml_example_passes_fail_closed_policy_check() {
    let root = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let out = Command::new(smc_bin())
        .args(["policy", "check", "-f"])
        .arg(root.join("cage.toml.example"))
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "cage.toml.example failed policy check: {}",
        String::from_utf8_lossy(&out.stderr)
    );
}
