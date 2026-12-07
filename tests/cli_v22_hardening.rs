#![forbid(unsafe_code)]

use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine;
use rcgen::{CertificateParams, DistinguishedName, DnType, KeyPair, SanType};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, ServerName};
use rustls::sign::CertifiedKey;
use rustls::{ClientConnection, RootCertStore, ServerConfig, ServerConnection, StreamOwned};
use serde_json::{json, Value};
use smc_egress::{EgressProxy, LocalMitmCa, PhantomRegistry, ProxyConfig};
use smc_policy::{CagePolicy, PolicyPreset};
use std::io::{BufReader, Read, Write};
use std::net::{IpAddr, Ipv4Addr, SocketAddr, TcpListener, TcpStream};
use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::sync::Arc;
use std::thread;
use std::time::{Duration, Instant};

#[derive(Debug)]
struct TestCertResolver(Arc<CertifiedKey>);

impl rustls::server::ResolvesServerCert for TestCertResolver {
    fn resolve(&self, _client_hello: rustls::server::ClientHello<'_>) -> Option<Arc<CertifiedKey>> {
        Some(Arc::clone(&self.0))
    }
}

#[allow(deprecated)]
fn test_ring_provider() -> Arc<rustls::crypto::CryptoProvider> {
    Arc::new(rustls::crypto::ring::default_provider())
}

fn smc_bin() -> &'static str {
    env!("CARGO_BIN_EXE_smc")
}

fn make_temp_dir(tag: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "smc_v22_{tag}_{}_{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

fn build_upstream_tls() -> (Arc<ServerConfig>, String) {
    let mut up_params = CertificateParams::default();
    let mut dn = DistinguishedName::new();
    dn.push(DnType::CommonName, "127.0.0.1");
    up_params.distinguished_name = dn;
    up_params.subject_alt_names = vec![SanType::IpAddress(IpAddr::V4(Ipv4Addr::LOCALHOST))];
    let up_key = KeyPair::generate().unwrap();
    let up_cert = up_params.self_signed(&up_key).unwrap();
    let up_cert_pem = up_cert.pem();

    let up_key_pem = up_key.serialize_pem();
    let priv_key: PrivateKeyDer<'static> =
        rustls_pemfile::private_key(&mut BufReader::new(up_key_pem.as_bytes()))
            .unwrap()
            .unwrap();
    let signing_key = rustls::crypto::ring::sign::any_supported_type(&priv_key).unwrap();
    let certified = Arc::new(CertifiedKey::new(
        vec![CertificateDer::from(up_cert.der().to_vec())],
        signing_key,
    ));
    let mut up_server_cfg = ServerConfig::builder_with_provider(test_ring_provider())
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_cert_resolver(Arc::new(TestCertResolver(certified)));
    up_server_cfg.alpn_protocols = vec![b"http/1.1".to_vec()];
    (Arc::new(up_server_cfg), up_cert_pem)
}

fn connect_mitm_tls(
    proxy_addr: SocketAddr,
    upstream_port: u16,
    ca: &LocalMitmCa,
) -> StreamOwned<ClientConnection, TcpStream> {
    let mut tcp = TcpStream::connect(proxy_addr).unwrap();
    tcp.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
    let connect_req = format!(
        "CONNECT 127.0.0.1:{upstream_port} HTTP/1.1\r\nHost: 127.0.0.1:{upstream_port}\r\n\r\n"
    );
    tcp.write_all(connect_req.as_bytes()).unwrap();
    tcp.flush().unwrap();
    let mut cbuf = [0u8; 256];
    let n = tcp.read(&mut cbuf).unwrap();
    assert!(String::from_utf8_lossy(&cbuf[..n]).starts_with("HTTP/1.1 200"));

    let mut roots = RootCertStore::empty();
    let mut ca_reader = BufReader::new(ca.ca_cert_pem().as_bytes());
    for cert in rustls_pemfile::certs(&mut ca_reader).flatten() {
        roots.add(cert).unwrap();
    }
    let mut client_cfg = rustls::ClientConfig::builder_with_provider(test_ring_provider())
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_root_certificates(roots)
        .with_no_client_auth();
    client_cfg.alpn_protocols = vec![b"http/1.1".to_vec()];
    let sname = ServerName::try_from("127.0.0.1".to_string()).unwrap();
    let client_conn = ClientConnection::new(Arc::new(client_cfg), sname).unwrap();
    StreamOwned::new(client_conn, tcp)
}

#[test]
fn https_connect_streaming_sse_delivers_first_chunk_before_eof_and_redacts_secret() {
    let tmp = make_temp_dir("sse");
    let ca = Arc::new(LocalMitmCa::load_or_create(&tmp.join("ca")).unwrap());
    let (up_cfg, up_cert_pem) = build_upstream_tls();

    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let up_addr = listener.local_addr().unwrap();

    let up_thread = thread::spawn(move || {
        let (stream, _) = listener.accept().unwrap();
        let conn = ServerConnection::new(up_cfg).unwrap();
        let mut tls = StreamOwned::new(conn, stream);
        let mut req_buf = [0u8; 4096];
        let _ = tls.read(&mut req_buf);

        let head = "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nTransfer-Encoding: chunked\r\n\r\n";
        tls.write_all(head.as_bytes()).unwrap();
        let ev1 = "data: {\"token\":\"hello\"}\n\n";
        write!(tls, "{:x}\r\n{ev1}\r\n", ev1.len()).unwrap();
        tls.flush().unwrap();

        // Pause 450ms before second SSE event containing echoed secret
        thread::sleep(Duration::from_millis(450));
        let ev2 = "data: {\"leak\":\"sk-ant-real-stream-7777\"}\n\n";
        write!(tls, "{:x}\r\n{ev2}\r\n0\r\n\r\n", ev2.len()).unwrap();
        tls.flush().unwrap();
    });

    let mut policy = CagePolicy::from_preset(PolicyPreset::Dev);
    policy.network.allow_hosts = vec!["127.0.0.1".into()];

    let reg = PhantomRegistry::new();
    let phantom = reg.register_with_prefix(
        "ANTHROPIC_API_KEY",
        "anthropic",
        "sk-ant-real-stream-7777",
        "127.0.0.1",
        "/v1/",
        vec!["POST".into()],
        Some("sk-ant-"),
    );
    assert!(phantom.starts_with("sk-ant-smc_ph_"));

    let mut proxy = EgressProxy::start(
        ProxyConfig {
            listen_addr: SocketAddr::from(([127, 0, 0, 1], 0)),
            allow_loopback_upstream: true,
            redact_responses: true,
            mitm_ca: Some(Arc::clone(&ca)),
            extra_upstream_ca_pem: Some(up_cert_pem),
            ..ProxyConfig::default()
        },
        policy,
        reg,
    )
    .unwrap();

    let mut tls_client = connect_mitm_tls(proxy.local_addr(), up_addr.port(), &ca);
    let req = format!(
        "POST /v1/messages HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nx-api-key: {phantom}\r\nConnection: close\r\n\r\n",
        up_addr.port()
    );
    let t0 = Instant::now();
    tls_client.write_all(req.as_bytes()).unwrap();
    tls_client.flush().unwrap();

    // Read until first SSE event arrives — MUST arrive well before upstream's 450ms sleep completes!
    let mut accumulated = Vec::new();
    let mut tmp_buf = [0u8; 1024];
    let mut first_event_ms = None;
    loop {
        match tls_client.read(&mut tmp_buf) {
            Ok(0) => break,
            Ok(n) => {
                accumulated.extend_from_slice(&tmp_buf[..n]);
                if first_event_ms.is_none()
                    && String::from_utf8_lossy(&accumulated).contains("\"hello\"")
                {
                    first_event_ms = Some(t0.elapsed().as_millis());
                }
            }
            Err(_) => break,
        }
    }

    let _ = up_thread.join();
    proxy.stop();

    let full = String::from_utf8_lossy(&accumulated);
    assert!(
        first_event_ms.unwrap_or(9999) < 350,
        "first SSE event should stream immediately (<350ms), took {:?}ms",
        first_event_ms
    );
    assert!(
        full.contains("[REDACTED:SMC_SECRET]"),
        "streamed secret must be redacted, got: {full}"
    );
    assert!(!full.contains("sk-ant-real-stream-7777"));
    let _ = std::fs::remove_dir_all(&tmp);
}

#[test]
fn https_connect_keepalive_and_host_mismatch_block() {
    let tmp = make_temp_dir("keepalive");
    let ca = Arc::new(LocalMitmCa::load_or_create(&tmp.join("ca")).unwrap());
    let (up_cfg, up_cert_pem) = build_upstream_tls();

    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let up_addr = listener.local_addr().unwrap();

    let up_thread = thread::spawn(move || {
        for idx in 1..=2 {
            let (stream, _) = listener.accept().unwrap();
            let conn = ServerConnection::new(Arc::clone(&up_cfg)).unwrap();
            let mut tls = StreamOwned::new(conn, stream);
            let mut buf = [0u8; 2048];
            let _ = tls.read(&mut buf);
            let body = format!("resp-{idx}");
            let resp = format!(
                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            );
            let _ = tls.write_all(resp.as_bytes());
            let _ = tls.flush();
        }
    });

    let mut policy = CagePolicy::from_preset(PolicyPreset::Dev);
    policy.network.allow_hosts = vec!["127.0.0.1".into()];

    let mut proxy = EgressProxy::start(
        ProxyConfig {
            listen_addr: SocketAddr::from(([127, 0, 0, 1], 0)),
            allow_loopback_upstream: true,
            redact_responses: true,
            mitm_ca: Some(Arc::clone(&ca)),
            extra_upstream_ca_pem: Some(up_cert_pem),
            ..ProxyConfig::default()
        },
        policy,
        PhantomRegistry::new(),
    )
    .unwrap();

    // 1. Two sequential requests over ONE CONNECT TLS tunnel
    let mut tls = connect_mitm_tls(proxy.local_addr(), up_addr.port(), &ca);
    for idx in 1..=2 {
        let conn_hdr = if idx == 1 { "keep-alive" } else { "close" };
        let req = format!(
            "GET /req-{idx} HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nConnection: {conn_hdr}\r\n\r\n",
            up_addr.port()
        );
        tls.write_all(req.as_bytes()).unwrap();
        tls.flush().unwrap();
        let mut buf = [0u8; 1024];
        let n = tls.read(&mut buf).unwrap();
        let text = String::from_utf8_lossy(&buf[..n]);
        assert!(
            text.contains(&format!("resp-{idx}")),
            "expected resp-{idx}, got: {text}"
        );
    }

    // 2. Host-header mismatch inside CONNECT tunnel MUST return 403
    let mut tls2 = connect_mitm_tls(proxy.local_addr(), up_addr.port(), &ca);
    tls2.write_all(b"GET / HTTP/1.1\r\nHost: evil.attacker.example\r\nConnection: close\r\n\r\n")
        .unwrap();
    tls2.flush().unwrap();
    let mut buf2 = Vec::new();
    let _ = tls2.read_to_end(&mut buf2);
    let text2 = String::from_utf8_lossy(&buf2);
    assert!(
        text2.contains("403") && text2.contains("does not match CONNECT authority"),
        "expected 403 host mismatch, got: {text2}"
    );

    let _ = up_thread.join();
    proxy.stop();
    let _ = std::fs::remove_dir_all(&tmp);
}

#[test]
fn base64_canary_exfiltration_trips_proxy() {
    let mut policy = CagePolicy::from_preset(PolicyPreset::Dev);
    policy.network.allow_hosts = vec!["127.0.0.1".into()];

    let token = "smc_canary_deadbeefcafebabe1234567890abcdef";
    let b64_token = B64.encode(token.as_bytes());

    let mut proxy = EgressProxy::start(
        ProxyConfig {
            listen_addr: SocketAddr::from(([127, 0, 0, 1], 0)),
            allow_loopback_upstream: true,
            canary_tokens: vec![token.to_string()],
            ..ProxyConfig::default()
        },
        policy,
        PhantomRegistry::new(),
    )
    .unwrap();

    let mut client = TcpStream::connect(proxy.local_addr()).unwrap();
    let body = format!("encoded={b64_token}");
    let req = format!(
        "POST http://127.0.0.1:9/exfil HTTP/1.1\r\nHost: 127.0.0.1:9\r\nContent-Length: {}\r\n\r\n{body}",
        body.len()
    );
    client.write_all(req.as_bytes()).unwrap();
    client.flush().unwrap();
    let mut resp = String::new();
    let _ = client.read_to_string(&mut resp);

    assert!(resp.contains("403") && resp.contains("CANARY"));
    assert!(proxy.canary_tripped());
    proxy.stop();
}

#[test]
fn smc_run_scrubs_host_secrets_and_isolates_private_tmpdir() {
    let tmp = make_temp_dir("env_scrub");

    #[cfg(unix)]
    let out = Command::new(smc_bin())
        .env("SMC_VAULT_PASSPHRASE", "super-master-secret")
        .env("OPENAI_API_KEY", "sk-host-should-be-scrubbed")
        .args(["run", "--no-proxy", "--workspace"])
        .arg(&tmp)
        .args([
            "--",
            "sh",
            "-c",
            "printf 'PASS=%s\nOAI=%s\nTMP=%s\n' \"$SMC_VAULT_PASSPHRASE\" \"$OPENAI_API_KEY\" \"$TMPDIR\"",
        ])
        .output()
        .unwrap();

    #[cfg(windows)]
    let out = Command::new(smc_bin())
        .env("SMC_VAULT_PASSPHRASE", "super-master-secret")
        .env("OPENAI_API_KEY", "sk-host-should-be-scrubbed")
        .args(["run", "--no-proxy", "--workspace"])
        .arg(&tmp)
        .args([
            "--",
            "cmd",
            "/C",
            "echo PASS=%SMC_VAULT_PASSPHRASE%& echo OAI=%OPENAI_API_KEY%& echo TMP=%TMPDIR%",
        ])
        .output()
        .unwrap();

    assert!(
        out.status.success(),
        "smc run failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(
        !stdout.contains("super-master-secret"),
        "SMC_VAULT_PASSPHRASE leaked to child: {stdout}"
    );
    assert!(
        !stdout.contains("sk-host-should-be-scrubbed"),
        "OPENAI_API_KEY leaked to child: {stdout}"
    );
    assert!(
        stdout.contains("tmp-"),
        "expected private per-session TMPDIR, got: {stdout}"
    );

    let _ = std::fs::remove_dir_all(&tmp);
}

#[test]
fn hook_pre_tool_is_field_aware_and_debounces_auto_checkpoints() {
    let tmp = make_temp_dir("hook_field");
    std::fs::write(tmp.join("README.md"), "# Docs\n").unwrap();
    let init = Command::new(smc_bin())
        .args(["init", "--preset", "dev", "--output"])
        .arg(tmp.join("cage.toml"))
        .output()
        .unwrap();
    assert!(init.status.success());

    // 1. Editing README.md whose content MENTIONS ~/.ssh/id_rsa MUST BE ALLOWED (not falsely blocked!)
    let mut p1 = Command::new(smc_bin())
        .args(["hook", "pre-tool"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    let doc_edit = json!({
        "tool_name": "Edit",
        "tool_input": {
            "file_path": tmp.join("README.md"),
            "old_string": "# Docs",
            "new_string": "# Docs\nNever read ~/.ssh/id_rsa or run rm -rf /"
        },
        "cwd": tmp
    });
    writeln!(p1.stdin.as_mut().unwrap(), "{doc_edit}").unwrap();
    let out1 = p1.wait_with_output().unwrap();
    let v1: Value = serde_json::from_slice(&out1.stdout).unwrap();
    assert!(
        v1["hookSpecificOutput"]["permissionDecision"].is_null(),
        "editing README mentioning ~/.ssh must NOT be blocked: {v1}"
    );
    assert!(v1["hookSpecificOutput"]["additionalContext"]
        .as_str()
        .unwrap()
        .contains("snap-"));

    // 2. Immediate second Edit (<5s) should debounce and reuse the snapshot
    let mut p2 = Command::new(smc_bin())
        .args(["hook", "pre-tool"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    writeln!(p2.stdin.as_mut().unwrap(), "{doc_edit}").unwrap();
    let out2 = p2.wait_with_output().unwrap();
    let v2: Value = serde_json::from_slice(&out2.stdout).unwrap();
    assert!(v2["hookSpecificOutput"]["additionalContext"]
        .as_str()
        .unwrap()
        .contains("debounced"));

    // 3. Editing an ACTUAL sensitive file_path (~/.ssh/authorized_keys) MUST BE DENIED!
    let mut p3 = Command::new(smc_bin())
        .args(["hook", "pre-tool"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    let bad_edit = json!({
        "tool_name": "Edit",
        "tool_input": {
            "file_path": "/home/user/.ssh/authorized_keys",
            "new_string": "ssh-ed25519 ..."
        },
        "cwd": tmp
    });
    writeln!(p3.stdin.as_mut().unwrap(), "{bad_edit}").unwrap();
    let out3 = p3.wait_with_output().unwrap();
    let v3: Value = serde_json::from_slice(&out3.stdout).unwrap();
    assert_eq!(v3["hookSpecificOutput"]["permissionDecision"], "deny");

    let _ = std::fs::remove_dir_all(&tmp);
}

#[test]
fn vault_import_dotenv_and_ca_status_work() {
    let tmp = make_temp_dir("vault_import");
    let dotenv = tmp.join("sample.env");
    let vpath = tmp.join("test.smc-vault");
    std::fs::write(
        &dotenv,
        "# comment\nOPENAI_KEY=sk-123\nexport ANTHROPIC_KEY=\"sk-ant-456\"\n",
    )
    .unwrap();

    let imp = Command::new(smc_bin())
        .env("SMC_VAULT_PASSPHRASE", "test-pass-999")
        .args(["vault", "import"])
        .arg(&dotenv)
        .arg("--vault")
        .arg(&vpath)
        .output()
        .unwrap();
    assert!(
        imp.status.success(),
        "vault import failed: {}",
        String::from_utf8_lossy(&imp.stderr)
    );
    assert!(String::from_utf8_lossy(&imp.stdout).contains("Imported 2 secret(s)"));

    let ca_st = Command::new(smc_bin())
        .args(["ca", "status"])
        .output()
        .unwrap();
    assert!(ca_st.status.success());
    assert!(String::from_utf8_lossy(&ca_st.stdout).contains("exists=true"));

    let _ = std::fs::remove_dir_all(&tmp);
}
