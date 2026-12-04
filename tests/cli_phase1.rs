use std::fs;
use std::process::Command;

fn smc_bin() -> &'static str {
    env!("CARGO_BIN_EXE_smc")
}

#[test]
fn doctor_json_succeeds_on_host_os() {
    let out = Command::new(smc_bin())
        .args(["doctor", "--json"])
        .output()
        .expect("run smc doctor --json");
    assert!(
        out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let val: serde_json::Value =
        serde_json::from_slice(&out.stdout).expect("valid JSON from smc doctor --json");
    assert!(val["os"].is_string());
    assert!(val["capabilities"]
        .as_array()
        .is_some_and(|a| !a.is_empty()));
}

#[test]
fn init_and_policy_check_roundtrip_and_fail_closed() {
    let tmp = std::env::temp_dir().join(format!("smc_phase1_test_{}", std::process::id()));
    let _ = fs::remove_dir_all(&tmp);
    fs::create_dir_all(&tmp).unwrap();
    let cfg = tmp.join("cage.toml");

    let init_out = Command::new(smc_bin())
        .args(["init", "--preset", "strict", "--output"])
        .arg(&cfg)
        .output()
        .expect("run smc init");
    assert!(init_out.status.success());

    let check_out = Command::new(smc_bin())
        .args(["policy", "check", "--file"])
        .arg(&cfg)
        .output()
        .expect("run smc policy check");
    assert!(check_out.status.success());

    // Corrupt policy -> must fail closed with exit code 2
    fs::write(&cfg, "[meta]\nversion = 999\npreset = \"dev\"\n").unwrap();
    let bad_out = Command::new(smc_bin())
        .args(["policy", "check", "--file"])
        .arg(&cfg)
        .output()
        .expect("run smc policy check on bad file");
    assert_eq!(bad_out.status.code(), Some(2));

    let _ = fs::remove_dir_all(&tmp);
}
