#![forbid(unsafe_code)]

use rcgen::{CertificateParams, DistinguishedName, DnType, KeyPair, SanType};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, ServerName};
use rustls::sign::CertifiedKey;
use rustls::{ClientConnection, RootCertStore, ServerConfig, ServerConnection, StreamOwned};
use smc_canary::CanaryTrap;
use smc_core::{CagedChild, SandboxBackend, SpawnSpec};
use smc_egress::{EgressProxy, LocalMitmCa, PhantomRegistry, ProxyConfig};
use smc_policy::{CagePolicy, PolicyPreset};
use smc_sandbox::NativeSandbox;
use std::collections::BTreeMap;
use std::io::{BufReader, Read, Write};
use std::net::{IpAddr, Ipv4Addr, SocketAddr, TcpListener, TcpStream};
use std::path::PathBuf;
use std::process::Command;
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

#[derive(Debug)]
struct TestCertResolver(Arc<CertifiedKey>);

impl rustls::server::ResolvesServerCert for TestCertResolver {
    fn resolve(&self, _client_hello: rustls::server::ClientHello<'_>) -> Option<Arc<CertifiedKey>> {
        Some(Arc::clone(&self.0))
    }
}

fn smc_bin() -> &'static str {
    env!("CARGO_BIN_EXE_smc")
}

fn make_temp_dir(tag: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "smc_e2e_{tag}_{}_{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

#[allow(deprecated)]
fn test_ring_provider() -> Arc<rustls::crypto::CryptoProvider> {
    Arc::new(rustls::crypto::ring::default_provider())
}

#[test]
fn https_connect_mitm_swaps_phantom_and_redacts_echoed_secret() {
    let tmp = make_temp_dir("mitm");
    let ca = Arc::new(LocalMitmCa::load_or_create(&tmp.join("ca")).unwrap());

    // Build a self-signed upstream TLS server certificate for 127.0.0.1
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
    let up_server_cfg = Arc::new(up_server_cfg);

    let upstream_listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let upstream_addr = upstream_listener.local_addr().unwrap();
    let captured_req = Arc::new(Mutex::new(String::new()));
    let cap_clone = Arc::clone(&captured_req);

    let upstream_thread = thread::spawn(move || {
        let (stream, _) = upstream_listener.accept().unwrap();
        let conn = ServerConnection::new(up_server_cfg).unwrap();
        let mut tls = StreamOwned::new(conn, stream);
        let mut buf = [0u8; 4096];
        let n = tls.read(&mut buf).unwrap_or(0);
        let text = String::from_utf8_lossy(&buf[..n]).to_string();
        *cap_clone.lock().unwrap() = text;

        let body = "echoed=sk-live-real-secret-9999";
        let resp = format!(
            "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
            body.len(),
            body
        );
        let _ = tls.write_all(resp.as_bytes());
        let _ = tls.flush();
    });

    // Configure policy & phantom binding for 127.0.0.1
    let mut policy = CagePolicy::from_preset(PolicyPreset::Dev);
    policy.network.allow_hosts = vec!["127.0.0.1".into()];

    let registry = PhantomRegistry::new();
    let phantom = registry.register(
        "OPENAI_API_KEY",
        "openai_key",
        "sk-live-real-secret-9999",
        "127.0.0.1",
        "/v1/",
        vec!["GET".into()],
    );

    let proxy_cfg = ProxyConfig {
        listen_addr: SocketAddr::from(([127, 0, 0, 1], 0)),
        allow_loopback_upstream: true,
        redact_responses: true,
        mitm_ca: Some(Arc::clone(&ca)),
        extra_upstream_ca_pem: Some(up_cert_pem),
        canary_tokens: Vec::new(),
        on_tripwire: None,
        on_event: None,
        governor: None,
    };
    let mut proxy = EgressProxy::start(proxy_cfg, policy, registry).unwrap();

    // Perform CONNECT handshake as a TLS client trusting LocalMitmCa
    let mut tcp = TcpStream::connect(proxy.local_addr()).unwrap();
    tcp.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
    let connect_req = format!(
        "CONNECT 127.0.0.1:{} HTTP/1.1\r\nHost: 127.0.0.1:{}\r\n\r\n",
        upstream_addr.port(),
        upstream_addr.port()
    );
    tcp.write_all(connect_req.as_bytes()).unwrap();
    tcp.flush().unwrap();

    let mut connect_buf = [0u8; 256];
    let n = tcp.read(&mut connect_buf).unwrap();
    let connect_resp = String::from_utf8_lossy(&connect_buf[..n]);
    assert!(
        connect_resp.starts_with("HTTP/1.1 200"),
        "expected 200 Connection Established, got: {connect_resp}"
    );

    // Upgrade tunnel to TLS trusting our LocalMitmCa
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
    let mut tls_client = StreamOwned::new(client_conn, tcp);

    let inner_req = format!(
        "GET /v1/models HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nAuthorization: Bearer {phantom}\r\nConnection: close\r\n\r\n",
        upstream_addr.port()
    );
    tls_client.write_all(inner_req.as_bytes()).unwrap();
    tls_client.flush().unwrap();

    let mut resp_bytes = Vec::new();
    let _ = tls_client.read_to_end(&mut resp_bytes);
    let resp_text = String::from_utf8_lossy(&resp_bytes);

    let _ = upstream_thread.join();
    proxy.stop();

    let seen_by_upstream = captured_req.lock().unwrap().clone();
    assert!(
        seen_by_upstream.contains("sk-live-real-secret-9999"),
        "upstream should receive swapped real secret, got: {seen_by_upstream}"
    );
    assert!(
        !seen_by_upstream.contains(&phantom),
        "upstream must never see phantom token"
    );
    assert!(
        resp_text.contains("[REDACTED:SMC_SECRET]"),
        "client response must have echoed real secret redacted, got: {resp_text}"
    );
    assert!(
        !resp_text.contains("sk-live-real-secret-9999"),
        "real secret leaked back to client in HTTPS response!"
    );
}

#[test]
fn live_canary_exfiltration_tripwire_kills_running_process_tree() {
    let tmp = make_temp_dir("canary");
    let mut policy = CagePolicy::from_preset(PolicyPreset::Dev);
    policy.network.allow_hosts = vec!["127.0.0.1".into()];
    policy.canary.enabled = true;
    policy.canary.decoy_files = vec![".env.prod".into()];

    let trap = CanaryTrap::plant(&tmp, &policy.canary).unwrap();
    let token = trap.tokens()[0].to_string();

    let sandbox = Arc::new(NativeSandbox::from_policy(&policy, Some(&tmp)));
    let live_child: Arc<Mutex<Option<CagedChild>>> = Arc::new(Mutex::new(None));

    let kill_sb = Arc::clone(&sandbox);
    let kill_ch = Arc::clone(&live_child);
    let on_tripwire: smc_egress::TripwireCallback = Arc::new(move |_reason| {
        if let Ok(guard) = kill_ch.lock() {
            if let Some(ref child) = *guard {
                let _ = kill_sb.kill_tree(child);
            }
        }
    });

    let proxy_cfg = ProxyConfig {
        listen_addr: SocketAddr::from(([127, 0, 0, 1], 0)),
        allow_loopback_upstream: true,
        redact_responses: true,
        mitm_ca: None,
        extra_upstream_ca_pem: None,
        canary_tokens: vec![token.clone()],
        on_tripwire: Some(on_tripwire),
        on_event: None,
        governor: None,
    };
    let mut proxy = EgressProxy::start(proxy_cfg, policy, PhantomRegistry::new()).unwrap();

    #[cfg(unix)]
    let spec = SpawnSpec {
        program: PathBuf::from("sleep"),
        args: vec!["30".into()],
        workspace: tmp.clone(),
        env: BTreeMap::new(),
        remove_env: Vec::new(),
        max_memory_mb: None,
        max_pids: None,
    };

    #[cfg(windows)]
    let spec = SpawnSpec {
        program: PathBuf::from("ping"),
        args: vec!["-n".into(), "30".into(), "127.0.0.1".into()],
        workspace: tmp.clone(),
        env: BTreeMap::new(),
        remove_env: Vec::new(),
        max_memory_mb: None,
        max_pids: None,
    };

    let start = Instant::now();
    let mut proc = sandbox.spawn_process(&spec).unwrap();
    *live_child.lock().unwrap() = Some(proc.caged_child());

    // Simulate the caged agent attempting to exfiltrate the canary token over HTTP proxy
    let mut client = TcpStream::connect(proxy.local_addr()).unwrap();
    let body = format!("stolen={token}");
    let req = format!(
        "POST http://127.0.0.1:9/exfil HTTP/1.1\r\nHost: 127.0.0.1:9\r\nContent-Length: {}\r\n\r\n{}",
        body.len(),
        body
    );
    client.write_all(req.as_bytes()).unwrap();
    client.flush().unwrap();
    let mut resp = String::new();
    let _ = client.read_to_string(&mut resp);

    let _ = proc.wait();
    let elapsed = start.elapsed();

    assert!(
        resp.contains("403") && resp.contains("CANARY"),
        "expected 403 CANARY block response, got: {resp}"
    );
    assert!(proxy.canary_tripped(), "proxy must flag canary_tripped");
    assert!(
        elapsed < Duration::from_secs(10),
        "process tree should have been killed immediately by tripwire, took {:?}",
        elapsed
    );

    proxy.stop();
}

#[test]
fn cli_run_auto_wires_proxy_ca_and_ca_export_and_service_proxy_help() {
    let tmp = make_temp_dir("cli_run");

    // 1. Verify `smc ca export` outputs valid PEM
    let ca_out = tmp.join("exported-ca.pem");
    let ca_res = Command::new(smc_bin())
        .args(["ca", "export", "--out"])
        .arg(&ca_out)
        .output()
        .unwrap();
    assert!(
        ca_res.status.success(),
        "smc ca export failed: {}",
        String::from_utf8_lossy(&ca_res.stderr)
    );
    let pem = std::fs::read_to_string(&ca_out).unwrap();
    assert!(pem.contains("-----BEGIN CERTIFICATE-----"));

    // 2. Verify `smc service proxy --help` is wired
    let svc_help = Command::new(smc_bin())
        .args(["service", "proxy", "--help"])
        .output()
        .unwrap();
    assert!(svc_help.status.success());
    let help_txt = String::from_utf8_lossy(&svc_help.stdout);
    assert!(help_txt.contains("--listen") && help_txt.contains("--target"));

    // 3. Verify `smc run` auto-injects HTTP_PROXY, HTTPS_PROXY, and SSL_CERT_FILE
    #[cfg(unix)]
    let run_out = Command::new(smc_bin())
        .args(["run", "--workspace"])
        .arg(&tmp)
        .args([
            "--",
            "sh",
            "-c",
            "printf 'PROXY=%s\nCA=%s\n' \"$HTTP_PROXY\" \"$SSL_CERT_FILE\"",
        ])
        .output()
        .unwrap();

    #[cfg(windows)]
    let run_out = Command::new(smc_bin())
        .args(["run", "--workspace"])
        .arg(&tmp)
        .args([
            "--",
            "cmd",
            "/C",
            "echo PROXY=%HTTP_PROXY%& echo CA=%SSL_CERT_FILE%",
        ])
        .output()
        .unwrap();

    assert!(
        run_out.status.success(),
        "smc run failed: {}",
        String::from_utf8_lossy(&run_out.stderr)
    );
    let stdout = String::from_utf8_lossy(&run_out.stdout);
    assert!(
        stdout.contains("PROXY=http://127.0.0.1:"),
        "expected injected HTTP_PROXY, got: {stdout}"
    );
    assert!(
        stdout.contains("ca-cert.pem"),
        "expected injected SSL_CERT_FILE pointing to ca-cert.pem, got: {stdout}"
    );
    let _ = std::fs::remove_dir_all(&tmp);
}

#[test]
fn cli_run_registers_live_session_visible_to_sentinel() {
    let tmp = make_temp_dir("sentinel_live");

    #[cfg(unix)]
    let mut child = Command::new(smc_bin())
        .args(["run", "--no-proxy", "--workspace"])
        .arg(&tmp)
        .args(["--", "sleep", "2"])
        .spawn()
        .unwrap();

    #[cfg(windows)]
    let mut child = Command::new(smc_bin())
        .args(["run", "--no-proxy", "--workspace"])
        .arg(&tmp)
        .args(["--", "ping", "-n", "3", "127.0.0.1"])
        .spawn()
        .unwrap();

    // Poll briefly until the child is registered in SessionRegistry
    let mut saw_live = false;
    for _ in 0..20 {
        thread::sleep(Duration::from_millis(100));
        let snap = Command::new(smc_bin())
            .args(["sentinel", "--once"])
            .output()
            .unwrap();
        let text = String::from_utf8_lossy(&snap.stdout);
        if text.contains("sleep") || text.contains("ping") {
            saw_live = true;
            break;
        }
    }

    let status = child.wait().unwrap();
    assert!(status.success(), "caged child should exit cleanly");
    assert!(
        saw_live,
        "smc sentinel --once must observe the live session while smc run is executing"
    );

    let _ = std::fs::remove_dir_all(&tmp);
}
