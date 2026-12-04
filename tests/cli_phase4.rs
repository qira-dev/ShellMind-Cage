use serde_json::json;
use smc_timetravel::{EventKind, SessionRecorder};
use std::fs;
use std::process::Command;

fn smc_bin() -> &'static str {
    env!("CARGO_BIN_EXE_smc")
}

#[test]
fn cli_snapshot_diff_rewind_and_replay_roundtrip() {
    let ws = std::env::temp_dir().join(format!("smc_p4_cli_{}", std::process::id()));
    let _ = fs::remove_dir_all(&ws);
    fs::create_dir_all(&ws).unwrap();
    fs::write(ws.join("main.rs"), "fn main() { println!(\"v1\"); }\n").unwrap();

    // 1. Take snapshot via CLI
    let snap_out = Command::new(smc_bin())
        .args(["snapshot", "--workspace"])
        .arg(&ws)
        .args(["--label", "clean-v1"])
        .output()
        .expect("smc snapshot");
    assert!(
        snap_out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&snap_out.stderr)
    );
    let snap_id = String::from_utf8_lossy(&snap_out.stdout).trim().to_string();
    assert!(snap_id.starts_with("snap-"));

    // 2. Mutate workspace & add rogue file
    fs::write(ws.join("main.rs"), "BROKEN\n").unwrap();
    fs::write(ws.join("extra.txt"), "junk").unwrap();

    // 3. Diff preview
    let diff_out = Command::new(smc_bin())
        .args(["rewind", &snap_id, "--workspace"])
        .arg(&ws)
        .arg("--diff")
        .output()
        .expect("smc rewind --diff");
    assert!(diff_out.status.success());
    let diff_txt = String::from_utf8_lossy(&diff_out.stdout);
    assert!(diff_txt.contains("total_deltas=2"), "diff_txt={diff_txt}");

    // 4. Rewind
    let rew_out = Command::new(smc_bin())
        .args(["rewind", &snap_id, "--workspace"])
        .arg(&ws)
        .output()
        .expect("smc rewind");
    assert!(rew_out.status.success());
    assert_eq!(
        fs::read_to_string(ws.join("main.rs")).unwrap(),
        "fn main() { println!(\"v1\"); }\n"
    );
    assert!(!ws.join("extra.txt").exists());

    // 5. Record session and replay via CLI
    let mut rec = SessionRecorder::open(&ws, "sess-cli-4").unwrap();
    rec.record(EventKind::SnapshotTaken, json!({"id": snap_id}))
        .unwrap();
    rec.record(EventKind::CommandStart, json!({"cmd": "cargo test"}))
        .unwrap();
    rec.record(EventKind::CommandExit, json!({"code": 0}))
        .unwrap();

    let rep_out = Command::new(smc_bin())
        .args(["replay", "sess-cli-4", "--workspace"])
        .arg(&ws)
        .args(["--until", "2", "--json"])
        .output()
        .expect("smc replay");
    assert!(rep_out.status.success());
    let val: serde_json::Value = serde_json::from_slice(&rep_out.stdout).unwrap();
    assert_eq!(val["total_events"], 3);
    assert_eq!(val["replayed_events"], 2);

    let _ = fs::remove_dir_all(&ws);
}
