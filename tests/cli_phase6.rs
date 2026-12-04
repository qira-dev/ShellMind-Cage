use std::fs;
use std::process::Command;

fn smc_bin() -> &'static str {
    env!("CARGO_BIN_EXE_smc")
}

#[test]
fn cli_governor_allows_within_budget_and_trips_exit_12_on_overspend() {
    let ok = Command::new(smc_bin())
        .args([
            "governor",
            "check",
            "--preset",
            "strict",
            "--model",
            "claude-sonnet-4",
            "--input-tokens",
            "10000",
            "--output-tokens",
            "1000",
        ])
        .output()
        .expect("smc governor check ok");
    assert!(
        ok.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&ok.stderr)
    );

    // Paranoid preset max_session_usd = $0.50 -> 200k opus tokens must trip exit code 12
    let tripped = Command::new(smc_bin())
        .args([
            "governor",
            "check",
            "--preset",
            "paranoid",
            "--model",
            "claude-opus-4",
            "--input-tokens",
            "200000",
            "--output-tokens",
            "50000",
        ])
        .output()
        .expect("smc governor check trip");
    assert_eq!(tripped.status.code(), Some(12));
}

#[test]
fn cli_run_with_canary_detects_decoy_tampering_with_exit_11() {
    let ws = std::env::temp_dir().join(format!("smc_p6_canary_cli_{}", std::process::id()));
    let _ = fs::remove_dir_all(&ws);
    fs::create_dir_all(&ws).unwrap();

    // Tamper with the planted canary file inside the caged command -> must exit 11!
    #[cfg(windows)]
    let args = vec![
        "run".to_string(),
        "--preset".to_string(),
        "dev".to_string(),
        "--workspace".to_string(),
        ws.display().to_string(),
        "--canary".to_string(),
        "--".to_string(),
        "cmd".to_string(),
        "/C".to_string(),
        "del .env.production.canary".to_string(),
    ];

    #[cfg(not(windows))]
    let args = vec![
        "run".to_string(),
        "--preset".to_string(),
        "dev".to_string(),
        "--workspace".to_string(),
        ws.display().to_string(),
        "--canary".to_string(),
        "--".to_string(),
        "rm".to_string(),
        ".env.production.canary".to_string(),
    ];

    let out = Command::new(smc_bin())
        .args(&args)
        .output()
        .expect("run smc --canary");
    assert_eq!(
        out.status.code(),
        Some(11),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );

    let _ = fs::remove_dir_all(&ws);
}
