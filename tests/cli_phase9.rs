use smc_core::{SandboxBackend, SpawnSpec};
use smc_policy::{CagePolicy, PolicyPreset};
use smc_sandbox::NativeSandbox;
use smc_tui::{ActiveSession, KillSwitch, SessionRegistry};
use std::collections::BTreeMap;
use std::fs;
use std::path::PathBuf;
use std::process::Command;

fn smc_bin() -> &'static str {
    env!("CARGO_BIN_EXE_smc")
}

#[test]
fn cli_sentinel_once_and_agent_wrappers_dry_run() {
    let sent = Command::new(smc_bin())
        .args(["sentinel", "--once"])
        .output()
        .expect("smc sentinel --once");
    assert!(
        sent.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&sent.stderr)
    );
    assert!(String::from_utf8_lossy(&sent.stdout).contains("ShellMind Cage Sentinel"));

    for agent in ["claude", "codex", "cursor", "openclaw"] {
        let out = Command::new(smc_bin())
            .args(["wrap", agent, "--dry-run"])
            .output()
            .expect("smc wrap dry-run");
        assert!(out.status.success());
        let val: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
        assert_eq!(val["agent"], agent);
        assert!(val["allow_hosts"].as_array().is_some_and(|a| !a.is_empty()));
    }
}

#[test]
fn kill_switch_terminates_registered_caged_session_and_clears_ledger() {
    let tmp = std::env::temp_dir().join(format!("smc_p9_kill_{}", std::process::id()));
    let _ = fs::remove_dir_all(&tmp);
    fs::create_dir_all(&tmp).unwrap();

    let policy = CagePolicy::from_preset(PolicyPreset::Dev);
    let sandbox = NativeSandbox::from_policy(&policy, Some(&tmp));

    #[cfg(windows)]
    let spec = SpawnSpec {
        program: PathBuf::from("cmd"),
        args: vec![
            "/C".into(),
            "ping".into(),
            "-n".into(),
            "30".into(),
            "127.0.0.1".into(),
        ],
        workspace: tmp.clone(),
        env: BTreeMap::new(),
        remove_env: Vec::new(),
        max_memory_mb: Some(512),
        max_pids: Some(16),
    };

    #[cfg(not(windows))]
    let spec = SpawnSpec {
        program: PathBuf::from("sleep"),
        args: vec!["30".into()],
        workspace: tmp.clone(),
        env: BTreeMap::new(),
        remove_env: Vec::new(),
        max_memory_mb: Some(512),
        max_pids: Some(16),
    };

    let child = sandbox.spawn_caged(&spec).expect("spawn caged");
    let reg = SessionRegistry::at_path(tmp.join("active.json"));
    reg.register(ActiveSession {
        session_id: child.session_id.clone(),
        agent_name: "claude".into(),
        pid: child.pid,
        workspace: tmp.clone(),
        preset: "dev".into(),
        started_unix_ms: 0,
        proc_start_ticks: None,
    })
    .unwrap();

    let ks = KillSwitch::new(reg.clone());
    let report = ks.kill_all().expect("kill_all");
    assert_eq!(report.killed_sessions, vec![child.session_id]);
    assert!(reg.load_all().unwrap().is_empty());

    let _ = fs::remove_dir_all(&tmp);
}
