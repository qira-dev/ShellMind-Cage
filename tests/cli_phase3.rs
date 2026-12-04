use smc_egress::{EgressProxy, PhantomRegistry, ProxyConfig, REDACTED_MARKER};
use smc_policy::{CagePolicy, PolicyPreset};
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::process::Command;
use std::sync::{Arc, Mutex};
use std::thread;

fn smc_bin() -> &'static str {
    env!("CARGO_BIN_EXE_smc")
}

fn spawn_echo_auth_server() -> (SocketAddr, Arc<Mutex<Vec<String>>>) {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind mock upstream");
    let addr = listener.local_addr().unwrap();
    let seen = Arc::new(Mutex::new(Vec::new()));
    let seen_clone = Arc::clone(&seen);

    thread::spawn(move || {
        for stream in listener.incoming().flatten() {
            let mut s = stream;
            let mut buf = [0u8; 4096];
            if let Ok(n) = s.read(&mut buf) {
                let req = String::from_utf8_lossy(&buf[..n]).to_string();
                let auth_line = req
                    .lines()
                    .find(|l| l.to_ascii_lowercase().starts_with("authorization:"))
                    .unwrap_or("")
                    .to_string();
                if let Ok(mut guard) = seen_clone.lock() {
                    guard.push(auth_line.clone());
                }
                // Intentionally echo the received auth header back to prove LeakRedactor strips it!
                let body = format!("echoed:{auth_line}");
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = s.write_all(resp.as_bytes());
                let _ = s.flush();
            }
        }
    });

    (addr, seen)
}

#[test]
fn egress_proxy_swaps_phantom_on_allowed_host_redacts_echo_and_blocks_rogue() {
    let (allowed_addr, seen_allowed) = spawn_echo_auth_server();
    let (rogue_addr, seen_rogue) = spawn_echo_auth_server();

    let mut policy = CagePolicy::from_preset(PolicyPreset::Dev);
    policy.network.allow_hosts = vec!["127.0.0.1".into(), "localhost".into()];

    let registry = PhantomRegistry::new();
    let real_secret = "sk-live-top-secret-token-778899";
    let phantom = registry.register(
        "DEMO_API_KEY",
        "demo_secret",
        real_secret,
        "127.0.0.1",
        "/v1/",
        vec!["GET".into()],
    );

    let cfg = ProxyConfig {
        listen_addr: SocketAddr::from(([127, 0, 0, 1], 0)),
        allow_loopback_upstream: true,
        redact_responses: true,
        ..ProxyConfig::default()
    };
    let mut proxy = EgressProxy::start(cfg, policy, registry.clone()).expect("start proxy");

    // 1. Authorized target (127.0.0.1 + /v1/ + GET): upstream gets real secret, client response is REDACTED
    let mut c1 = TcpStream::connect(proxy.local_addr()).unwrap();
    let req1 = format!(
        "GET http://{}/v1/data HTTP/1.1\r\nHost: {}\r\nAuthorization: Bearer {phantom}\r\nConnection: close\r\n\r\n",
        allowed_addr, allowed_addr
    );
    c1.write_all(req1.as_bytes()).unwrap();
    let mut resp1 = String::new();
    c1.read_to_string(&mut resp1).unwrap();

    assert!(resp1.starts_with("HTTP/1.1 200"), "resp1={resp1}");
    assert!(
        !resp1.contains(real_secret),
        "real secret leaked back in response: {resp1}"
    );
    assert!(
        resp1.contains(REDACTED_MARKER),
        "expected redaction marker in response: {resp1}"
    );
    {
        let guard = seen_allowed.lock().unwrap();
        assert!(
            guard.iter().any(|h| h.contains(real_secret)),
            "upstream did not receive swapped real secret: {:?}",
            *guard
        );
    }

    // 2. Rogue target ("localhost" != bound "127.0.0.1" OR wrong path "/evil"): proxy MUST block 403!
    let mut c2 = TcpStream::connect(proxy.local_addr()).unwrap();
    let req2 = format!(
        "GET http://localhost:{}/v1/data HTTP/1.1\r\nHost: localhost:{}\r\nAuthorization: Bearer {phantom}\r\nConnection: close\r\n\r\n",
        rogue_addr.port(),
        rogue_addr.port()
    );
    c2.write_all(req2.as_bytes()).unwrap();
    let mut resp2 = String::new();
    c2.read_to_string(&mut resp2).unwrap();

    assert!(
        resp2.starts_with("HTTP/1.1 403"),
        "expected 403, got: {resp2}"
    );
    assert!(
        seen_rogue.lock().unwrap().is_empty(),
        "rogue upstream should never have been contacted!"
    );

    proxy.stop();
}

#[test]
fn cli_vault_set_list_rm_roundtrip() {
    let tmp = std::env::temp_dir().join(format!("smc_p3_vault_cli_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&tmp);
    let vault_file = tmp.join("cli.smc-egress");

    let set_out = Command::new(smc_bin())
        .env("SMC_VAULT_PASSPHRASE", "test-pass-xyz")
        .env("SMC_SECRET_VALUE", "my-super-secret-42")
        .args(["vault", "set", "stripe_key", "--vault"])
        .arg(&vault_file)
        .output()
        .expect("smc vault set");
    assert!(
        set_out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&set_out.stderr)
    );

    let list_out = Command::new(smc_bin())
        .env("SMC_VAULT_PASSPHRASE", "test-pass-xyz")
        .args(["vault", "list", "--vault"])
        .arg(&vault_file)
        .output()
        .expect("smc vault list");
    assert!(list_out.status.success());
    let stdout = String::from_utf8_lossy(&list_out.stdout);
    assert!(stdout.contains("stripe_key"));
    assert!(!stdout.contains("my-super-secret-42"));

    let rm_out = Command::new(smc_bin())
        .env("SMC_VAULT_PASSPHRASE", "test-pass-xyz")
        .args(["vault", "rm", "stripe_key", "--vault"])
        .arg(&vault_file)
        .output()
        .expect("smc vault rm");
    assert!(rm_out.status.success());

    let _ = std::fs::remove_dir_all(&tmp);
}
