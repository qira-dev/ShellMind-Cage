use smc_core::{SandboxBackend, SpawnSpec};
use smc_policy::{CagePolicy, PolicyPreset};
use smc_sandbox::NativeSandbox;
use std::collections::BTreeMap;
use std::fs;
use std::path::PathBuf;
use std::process::Command;

fn smc_bin() -> &'static str {
    env!("CARGO_BIN_EXE_smc")
}

#[test]
fn smc_run_executes_allowed_command_inside_workspace() {
    let tmp = std::env::temp_dir().join(format!("smc_p2_allow_{}", std::process::id()));
    let _ = fs::remove_dir_all(&tmp);
    fs::create_dir_all(&tmp).unwrap();
    let allowed = tmp.join("hello.txt");
    fs::write(&allowed, "inside-workspace-ok").unwrap();

    #[cfg(windows)]
    let args = vec![
        "run".to_string(),
        "--preset".to_string(),
        "dev".to_string(),
        "--workspace".to_string(),
        tmp.display().to_string(),
        "--".to_string(),
        "cmd".to_string(),
        "/C".to_string(),
        "type".to_string(),
        "hello.txt".to_string(),
    ];

    #[cfg(not(windows))]
    let args = vec![
        "run".to_string(),
        "--preset".to_string(),
        "dev".to_string(),
        "--workspace".to_string(),
        tmp.display().to_string(),
        "--".to_string(),
        "cat".to_string(),
        "hello.txt".to_string(),
    ];

    let out = Command::new(smc_bin())
        .args(&args)
        .output()
        .expect("run smc run");
    assert!(
        out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(String::from_utf8_lossy(&out.stdout).contains("inside-workspace-ok"));
    let _ = fs::remove_dir_all(&tmp);
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
#[test]
fn sandbox_blocks_reading_forbidden_file_outside_workspace() {
    let base = std::env::temp_dir().join(format!("smc_p2_deny_{}", std::process::id()));
    let _ = fs::remove_dir_all(&base);
    let ws = base.join("workspace");
    let secret_dir = base.join("outside_secret");
    fs::create_dir_all(&ws).unwrap();
    fs::create_dir_all(&secret_dir).unwrap();
    let forbidden_file = secret_dir.join("private.key");
    fs::write(&forbidden_file, "TOP_SECRET_DATA").unwrap();

    let mut policy = CagePolicy::from_preset(PolicyPreset::Strict);
    policy
        .sandbox
        .deny_paths
        .push(secret_dir.display().to_string());
    let policy_path = ws.join("cage.toml");
    fs::write(&policy_path, policy.to_toml_string().unwrap()).unwrap();

    let out = Command::new(smc_bin())
        .args([
            "run",
            "--policy",
            &policy_path.display().to_string(),
            "--workspace",
            &ws.display().to_string(),
            "--",
            "cat",
            &forbidden_file.display().to_string(),
        ])
        .output()
        .expect("run smc run against forbidden file");

    assert!(
        !out.status.success(),
        "expected sandbox to deny reading outside file, got stdout: {}",
        String::from_utf8_lossy(&out.stdout)
    );
    assert!(
        !String::from_utf8_lossy(&out.stdout).contains("TOP_SECRET_DATA"),
        "forbidden content leaked!"
    );

    let _ = fs::remove_dir_all(&base);
}

#[test]
fn sandbox_kill_tree_terminates_spawned_child_cleanly() {
    let ws = std::env::temp_dir().join(format!("smc_p2_kill_{}", std::process::id()));
    let _ = fs::remove_dir_all(&ws);
    fs::create_dir_all(&ws).unwrap();

    let policy = CagePolicy::from_preset(PolicyPreset::Dev);
    let sandbox = NativeSandbox::from_policy(&policy, Some(&ws));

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
        workspace: ws.clone(),
        env: BTreeMap::new(),
        remove_env: Vec::new(),
        max_memory_mb: Some(512),
        max_pids: Some(16),
    };

    #[cfg(not(windows))]
    let spec = SpawnSpec {
        program: PathBuf::from("sleep"),
        args: vec!["30".into()],
        workspace: ws.clone(),
        env: BTreeMap::new(),
        remove_env: Vec::new(),
        max_memory_mb: Some(512),
        max_pids: Some(16),
    };

    let child = sandbox.spawn_caged(&spec).expect("spawn caged sleeper");
    sandbox.kill_tree(&child).expect("kill caged process tree");

    let _ = fs::remove_dir_all(&ws);
}
