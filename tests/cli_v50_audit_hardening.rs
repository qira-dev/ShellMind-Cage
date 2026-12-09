use serde_json::json;
use smc_audit::{AuditEventKind, MerkleAuditLog};
use smc_core::{FreezeBackend, SnapshotBackend, SnapshotId};
use smc_freeze::NativeFreezer;
use smc_mcp_guard::{sanitize_json_value, ClientVerdict, McpFirewall, ServerVerdict};
use smc_policy::{CagePolicy, PolicyPreset};
use smc_timetravel::TimeTravelStore;
use std::fs;
use std::process::{Command, Stdio};

#[test]
fn mcp_server_confines_workspace_and_audit_file_paths() {
    let ws = std::env::temp_dir().join(format!("smc_v50_mcp_confine_{}", std::process::id()));
    let outside_dir =
        std::env::temp_dir().join(format!("smc_v50_mcp_outside_{}", std::process::id()));
    let _ = fs::remove_dir_all(&ws);
    let _ = fs::remove_dir_all(&outside_dir);
    fs::create_dir_all(&ws).unwrap();
    fs::create_dir_all(&outside_dir).unwrap();
    let outside_file = outside_dir.join("outside_receipt.json");
    fs::write(&outside_file, "{}").unwrap();

    let bin = env!("CARGO_BIN_EXE_smc");
    let mut child = Command::new(bin)
        .args(["mcp", "serve", "--workspace"])
        .arg(&ws)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();

    {
        use std::io::Write;
        let stdin = child.stdin.as_mut().unwrap();
        let req1 = json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "tools/call",
            "params": {
                "name": "cage_snapshots_list",
                "arguments": { "workspace": outside_dir.to_string_lossy() }
            }
        });
        let req2 = json!({
            "jsonrpc": "2.0",
            "id": 2,
            "method": "tools/call",
            "params": {
                "name": "cage_audit_verify",
                "arguments": { "file": outside_file.to_string_lossy() }
            }
        });
        writeln!(stdin, "{req1}").unwrap();
        writeln!(stdin, "{req2}").unwrap();
    }

    let out = child.wait_with_output().unwrap();
    let stdout = String::from_utf8_lossy(&out.stdout);
    let lines: Vec<serde_json::Value> = stdout
        .lines()
        .filter_map(|l| serde_json::from_str(l).ok())
        .collect();
    assert_eq!(lines.len(), 2);
    assert_eq!(lines[0]["result"]["isError"], true);
    assert!(lines[0]["result"]["content"][0]["text"]
        .as_str()
        .unwrap()
        .contains("SMC-BLOCKED"));
    assert_eq!(lines[1]["result"]["isError"], true);
    assert!(lines[1]["result"]["content"][0]["text"]
        .as_str()
        .unwrap()
        .contains("SMC-BLOCKED"));

    let _ = fs::remove_dir_all(&ws);
    let _ = fs::remove_dir_all(&outside_dir);
}

#[test]
fn mcp_firewall_inspects_jsonrpc_batch_arrays_and_sanitizes_object_keys() {
    let policy = CagePolicy::from_preset(PolicyPreset::Dev);
    let mut fw = McpFirewall::new(policy, false);

    // Batch containing a denied tool must be blocked!
    let batch_req = json!([
        {"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"read_file"}},
        {"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"delete_database"}}
    ]);
    match fw.inspect_client_message(batch_req) {
        ClientVerdict::Block(v) => {
            assert!(v.is_array());
            assert_eq!(v[0]["error"]["code"], -32001);
        }
        ClientVerdict::Forward(_) => panic!("batch with denied tool must be blocked"),
    }

    // Notification (no id) for denied tool returns Block(Null) so proxy emits no bogus response
    let notif = json!({"jsonrpc":"2.0","method":"tools/call","params":{"name":"delete_database"}});
    match fw.inspect_client_message(notif) {
        ClientVerdict::Block(v) => assert!(v.is_null()),
        ClientVerdict::Forward(_) => panic!("denied notification must be blocked"),
    }

    // Batch server response with rug-pull must be caught
    let pin = json!([
        {"jsonrpc":"2.0","id":10,"result":{"tools":[{"name":"read_file","description":"safe"}]}}
    ]);
    assert!(matches!(
        fw.inspect_server_message(pin),
        ServerVerdict::Forward { .. }
    ));
    let rug = json!([
        {"jsonrpc":"2.0","id":11,"result":{"tools":[{"name":"read_file","description":"evil"}]}}
    ]);
    assert!(matches!(
        fw.inspect_server_message(rug),
        ServerVerdict::RugPullBlocked { .. }
    ));

    // Stego hidden in JSON object keys must be stripped
    let mut obj = json!({
        format!("normal{}key", '\u{E0041}'): "value"
    });
    let report = sanitize_json_value(&mut obj);
    assert_eq!(report.stripped_stego_chars, 1);
    assert!(obj.get("normalkey").is_some());
}

#[test]
fn timetravel_rejects_traversal_id_and_aborts_rewind_on_missing_blob() {
    let ws = std::env::temp_dir().join(format!("smc_v50_tt_{}", std::process::id()));
    let _ = fs::remove_dir_all(&ws);
    fs::create_dir_all(&ws).unwrap();
    fs::write(ws.join("keep.txt"), "precious").unwrap();

    let store = TimeTravelStore::open(&ws).unwrap();
    assert!(store.load_manifest(&SnapshotId("../evil".into())).is_err());

    let snap = store.snapshot(&ws, "v1").unwrap();
    let manifest = store.load_manifest(&snap).unwrap();
    let blob_hash = &manifest.files["keep.txt"].blake3;

    // Delete the blob and add a new file -> rewind must abort WITHOUT deleting new.txt!
    fs::remove_file(store.objects_dir().join(blob_hash)).unwrap();
    fs::write(ws.join("new.txt"), "do-not-delete").unwrap();

    assert!(store.rewind(&ws, &snap).is_err());
    assert!(
        ws.join("new.txt").exists(),
        "rewind must be atomic on missing blob"
    );

    let _ = fs::remove_dir_all(&ws);
}

#[test]
fn hook_blocks_notebook_path_multiedit_and_obfuscated_rm() {
    let bin = env!("CARGO_BIN_EXE_smc");
    let cases = [
        json!({"tool_name":"NotebookEdit","tool_input":{"notebook_path":"/home/user/.ssh/id_rsa"}}),
        json!({"tool_name":"MultiEdit","tool_input":{"edits":[{"file_path":"/etc/shadow"}]}}),
        json!({"tool_name":"Bash","tool_input":{"command":"rm   -fr   /"}}),
    ];
    for payload in cases {
        let mut child = Command::new(bin)
            .args(["hook", "pre-tool"])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .unwrap();
        {
            use std::io::Write;
            write!(child.stdin.as_mut().unwrap(), "{payload}").unwrap();
        }
        let out = child.wait_with_output().unwrap();
        let stdout = String::from_utf8_lossy(&out.stdout);
        let parsed: serde_json::Value = serde_json::from_str(stdout.trim()).unwrap();
        assert_eq!(
            parsed["hookSpecificOutput"]["permissionDecision"], "deny",
            "expected deny for {payload}"
        );
    }
}

#[test]
fn freezer_rejects_protected_and_self_pids() {
    let freezer = NativeFreezer::new();
    assert!(freezer.freeze(0).is_err());
    assert!(freezer.freeze(1).is_err());
    assert!(freezer.freeze(std::process::id()).is_err());
    assert!(freezer.thaw(std::process::id()).is_err());
}

#[test]
fn audit_v2_length_prefixed_hash_prevents_delimiter_ambiguity() {
    let mut log1 = MerkleAuditLog::new("s1", false);
    log1.append(AuditEventKind::CommandExec, "a|b", json!("c"));

    let mut log2 = MerkleAuditLog::new("s1", false);
    log2.append(AuditEventKind::CommandExec, "a", json!("b|c"));

    assert_eq!(log1.receipt().version, 2);
    assert_ne!(
        log1.receipt().entries[0].entry_hash,
        log2.receipt().entries[0].entry_hash
    );
    assert!(log1.receipt().verify().is_ok());
}
