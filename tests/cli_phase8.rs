use std::fs;
use std::process::Command;

fn smc_bin() -> &'static str {
    env!("CARGO_BIN_EXE_smc")
}

#[test]
fn cli_run_emits_signed_merkle_audit_verifies_exports_and_catches_tamper() {
    let tmp = std::env::temp_dir().join(format!("smc_p8_audit_cli_{}", std::process::id()));
    let _ = fs::remove_dir_all(&tmp);
    fs::create_dir_all(&tmp).unwrap();
    let receipt_path = tmp.join("session.smc-audit");

    #[cfg(windows)]
    let run_args = vec![
        "run".to_string(),
        "--preset".to_string(),
        "dev".to_string(),
        "--workspace".to_string(),
        tmp.display().to_string(),
        "--audit".to_string(),
        receipt_path.display().to_string(),
        "--".to_string(),
        "cmd".to_string(),
        "/C".to_string(),
        "echo audited".to_string(),
    ];

    #[cfg(not(windows))]
    let run_args = vec![
        "run".to_string(),
        "--preset".to_string(),
        "dev".to_string(),
        "--workspace".to_string(),
        tmp.display().to_string(),
        "--audit".to_string(),
        receipt_path.display().to_string(),
        "--".to_string(),
        "echo".to_string(),
        "audited".to_string(),
    ];

    let run_out = Command::new(smc_bin())
        .args(&run_args)
        .output()
        .expect("smc run --audit");
    assert!(
        run_out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&run_out.stderr)
    );
    assert!(receipt_path.exists());

    // 1. Verify valid signed receipt
    let ver_out = Command::new(smc_bin())
        .args(["audit", "verify"])
        .arg(&receipt_path)
        .output()
        .expect("smc audit verify");
    assert!(ver_out.status.success());
    let ver_txt = String::from_utf8_lossy(&ver_out.stdout);
    assert!(ver_txt.contains("VERIFIED:"), "ver_txt={ver_txt}");
    assert!(ver_txt.contains("signed=true"), "ver_txt={ver_txt}");

    // 2. Export SARIF 2.1.0 & Markdown
    let sarif_out = Command::new(smc_bin())
        .args(["audit", "export"])
        .arg(&receipt_path)
        .args(["--format", "sarif"])
        .output()
        .expect("smc audit export sarif");
    assert!(sarif_out.status.success());
    let sarif: serde_json::Value = serde_json::from_slice(&sarif_out.stdout).unwrap();
    assert_eq!(sarif["version"], "2.1.0");

    let md_out = Command::new(smc_bin())
        .args(["audit", "export"])
        .arg(&receipt_path)
        .args(["--format", "markdown"])
        .output()
        .expect("smc audit export md");
    assert!(md_out.status.success());
    assert!(String::from_utf8_lossy(&md_out.stdout).contains("# ShellMind Cage Audit Receipt"));

    // 3. Tamper 1 byte in historical entry -> verify MUST fail!
    let raw = fs::read_to_string(&receipt_path).unwrap();
    let tampered = raw.replacen("Caged run finished", "Caged run finisheX", 1);
    assert_ne!(raw, tampered);
    fs::write(&receipt_path, tampered).unwrap();

    let bad_out = Command::new(smc_bin())
        .args(["audit", "verify"])
        .arg(&receipt_path)
        .output()
        .expect("smc audit verify tampered");
    assert!(!bad_out.status.success());
    assert!(String::from_utf8_lossy(&bad_out.stderr).contains("seq 3"));

    let _ = fs::remove_dir_all(&tmp);
}
