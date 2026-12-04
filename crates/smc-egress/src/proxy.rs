use crate::{LeakRedactor, LocalMitmCa, PhantomRegistry, SwapOutcome};
use rustls::{ClientConnection, ServerConnection, StreamOwned};
use smc_core::{Result, SmcError};
use smc_policy::CagePolicy;
use std::io::{Read, Write};
use std::net::{IpAddr, SocketAddr, TcpListener, TcpStream, ToSocketAddrs};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::thread;
use std::time::Duration;

pub type TripwireCallback = Arc<dyn Fn(String) + Send + Sync>;

#[derive(Clone)]
pub struct ProxyConfig {
    pub listen_addr: SocketAddr,
    pub allow_loopback_upstream: bool,
    pub redact_responses: bool,
    pub mitm_ca: Option<Arc<LocalMitmCa>>,
    pub extra_upstream_ca_pem: Option<String>,
    pub canary_tokens: Vec<String>,
    pub on_tripwire: Option<TripwireCallback>,
}

impl Default for ProxyConfig {
    fn default() -> Self {
        Self {
            listen_addr: SocketAddr::from(([127, 0, 0, 1], 0)),
            allow_loopback_upstream: false,
            redact_responses: true,
            mitm_ca: None,
            extra_upstream_ca_pem: None,
            canary_tokens: Vec::new(),
            on_tripwire: None,
        }
    }
}

pub struct ProxyHandle {
    addr: SocketAddr,
    shutdown: Arc<AtomicBool>,
    canary_tripped: Arc<AtomicBool>,
    join: Option<thread::JoinHandle<()>>,
}

impl ProxyHandle {
    #[must_use]
    pub fn local_addr(&self) -> SocketAddr {
        self.addr
    }

    #[must_use]
    pub fn canary_tripped(&self) -> bool {
        self.canary_tripped.load(Ordering::SeqCst)
    }

    pub fn stop(&mut self) {
        self.shutdown.store(true, Ordering::SeqCst);
        let _ = TcpStream::connect_timeout(&self.addr, Duration::from_millis(100));
        if let Some(j) = self.join.take() {
            let _ = j.join();
        }
    }
}

impl Drop for ProxyHandle {
    fn drop(&mut self) {
        self.stop();
    }
}

pub struct EgressProxy;

impl EgressProxy {
    pub fn start(
        config: ProxyConfig,
        policy: CagePolicy,
        registry: PhantomRegistry,
    ) -> Result<ProxyHandle> {
        let listener = TcpListener::bind(config.listen_addr)?;
        listener.set_nonblocking(true)?;
        let addr = listener.local_addr()?;
        let shutdown = Arc::new(AtomicBool::new(false));
        let canary_tripped = Arc::new(AtomicBool::new(false));
        let stop_flag = Arc::clone(&shutdown);
        let trip_flag = Arc::clone(&canary_tripped);

        let join = thread::spawn(move || {
            let policy = Arc::new(policy);
            while !stop_flag.load(Ordering::SeqCst) {
                match listener.accept() {
                    Ok((stream, _peer)) => {
                        let p = Arc::clone(&policy);
                        let reg = registry.clone();
                        let cfg = config.clone();
                        let tf = Arc::clone(&trip_flag);
                        thread::spawn(move || {
                            let _ = handle_client(stream, &cfg, &p, &reg, &tf);
                        });
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                        thread::sleep(Duration::from_millis(10));
                    }
                    Err(_) => break,
                }
            }
        });

        Ok(ProxyHandle {
            addr,
            shutdown,
            canary_tripped,
            join: Some(join),
        })
    }
}

fn handle_client(
    mut client: TcpStream,
    cfg: &ProxyConfig,
    policy: &CagePolicy,
    registry: &PhantomRegistry,
    canary_tripped: &Arc<AtomicBool>,
) -> Result<()> {
    client.set_nonblocking(false)?;
    client.set_read_timeout(Some(Duration::from_secs(10)))?;
    client.set_write_timeout(Some(Duration::from_secs(10)))?;

    let raw_req = read_http_message(&mut client)?;
    if raw_req.is_empty() {
        return Ok(());
    }
    let req_str = String::from_utf8_lossy(&raw_req);
    let Some((head, body)) = req_str.split_once("\r\n\r\n") else {
        write_error(&mut client, 400, "malformed HTTP request")?;
        return Ok(());
    };

    let mut lines = head.lines();
    let Some(req_line) = lines.next() else {
        write_error(&mut client, 400, "missing request line")?;
        return Ok(());
    };
    let parts: Vec<&str> = req_line.split_whitespace().collect();
    if parts.len() < 3 {
        write_error(&mut client, 400, "invalid request line")?;
        return Ok(());
    }
    let method = parts[0];
    let target = parts[1];
    let version = parts[2];

    if method.eq_ignore_ascii_case("CONNECT") {
        return handle_https_connect(client, target, cfg, policy, registry, canary_tripped);
    }

    let headers: Vec<String> = lines.map(ToString::to_string).collect();
    let (host, port, path) = match parse_target(target, &headers) {
        Ok(v) => v,
        Err(msg) => {
            write_error(&mut client, 400, &msg)?;
            return Ok(());
        }
    };

    if !check_host_and_ip(&mut client, &host, port, cfg, policy)? {
        return Ok(());
    }

    let outbound = match prepare_outbound(
        &mut client,
        method,
        &host,
        &path,
        version,
        &headers,
        body,
        cfg,
        registry,
        canary_tripped,
    )? {
        Some(s) => s,
        None => return Ok(()),
    };

    let upstream_addr = resolve_upstream(&host, port)?;
    let mut upstream = TcpStream::connect_timeout(&upstream_addr, Duration::from_secs(10))?;
    upstream.set_read_timeout(Some(Duration::from_secs(15)))?;
    upstream.set_write_timeout(Some(Duration::from_secs(10)))?;

    forward_and_redact(&mut client, &mut upstream, &outbound, cfg, policy, registry)
}

fn handle_https_connect(
    mut client: TcpStream,
    authority: &str,
    cfg: &ProxyConfig,
    policy: &CagePolicy,
    registry: &PhantomRegistry,
    canary_tripped: &Arc<AtomicBool>,
) -> Result<()> {
    let (host, port) = match split_host_port(authority, 443) {
        Ok(v) => v,
        Err(msg) => {
            write_error(&mut client, 400, &msg)?;
            return Ok(());
        }
    };

    if !check_host_and_ip(&mut client, &host, port, cfg, policy)? {
        return Ok(());
    }

    let Some(ca) = &cfg.mitm_ca else {
        write_error(
            &mut client,
            501,
            "SMC-BLOCKED: HTTPS CONNECT requires local MITM CA",
        )?;
        return Ok(());
    };

    let server_cfg = ca.server_config_for_host(&host)?;
    let client_cfg = LocalMitmCa::upstream_client_config(cfg.extra_upstream_ca_pem.as_deref())?;
    let server_name = LocalMitmCa::parse_server_name(&host)?;

    // Signal tunnel established before TLS handshake with client
    client.write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")?;
    client.flush()?;

    let server_conn = ServerConnection::new(server_cfg)
        .map_err(|e| SmcError::Runtime(format!("TLS server init failed: {e}")))?;
    let mut tls_client = StreamOwned::new(server_conn, client);

    let raw_req = read_http_message(&mut tls_client)?;
    if raw_req.is_empty() {
        return Ok(());
    }
    let req_str = String::from_utf8_lossy(&raw_req);
    let Some((head, body)) = req_str.split_once("\r\n\r\n") else {
        write_error(&mut tls_client, 400, "malformed HTTPS request")?;
        return Ok(());
    };
    let mut lines = head.lines();
    let Some(req_line) = lines.next() else {
        write_error(&mut tls_client, 400, "missing HTTPS request line")?;
        return Ok(());
    };
    let parts: Vec<&str> = req_line.split_whitespace().collect();
    if parts.len() < 3 {
        write_error(&mut tls_client, 400, "invalid HTTPS request line")?;
        return Ok(());
    }
    let method = parts[0];
    let path = parts[1];
    let version = parts[2];
    let headers: Vec<String> = lines.map(ToString::to_string).collect();

    let outbound = match prepare_outbound(
        &mut tls_client,
        method,
        &host,
        path,
        version,
        &headers,
        body,
        cfg,
        registry,
        canary_tripped,
    )? {
        Some(s) => s,
        None => return Ok(()),
    };

    let upstream_addr = resolve_upstream(&host, port)?;
    let raw_upstream = TcpStream::connect_timeout(&upstream_addr, Duration::from_secs(10))?;
    raw_upstream.set_read_timeout(Some(Duration::from_secs(15)))?;
    raw_upstream.set_write_timeout(Some(Duration::from_secs(10)))?;

    let client_conn = ClientConnection::new(client_cfg, server_name)
        .map_err(|e| SmcError::Runtime(format!("TLS upstream init failed: {e}")))?;
    let mut tls_upstream = StreamOwned::new(client_conn, raw_upstream);

    forward_and_redact(
        &mut tls_client,
        &mut tls_upstream,
        &outbound,
        cfg,
        policy,
        registry,
    )
}

fn check_host_and_ip<W: Write>(
    client: &mut W,
    host: &str,
    port: u16,
    cfg: &ProxyConfig,
    policy: &CagePolicy,
) -> Result<bool> {
    if !policy.is_host_allowed(host) {
        write_error(
            client,
            403,
            &format!("SMC-BLOCKED: host '{host}' is not in network.allow_hosts"),
        )?;
        return Ok(false);
    }
    if policy.network.block_private_ips && is_blocked_ip(host, port, cfg.allow_loopback_upstream) {
        write_error(
            client,
            403,
            &format!("SMC-BLOCKED: private/loopback IP access denied for '{host}'"),
        )?;
        return Ok(false);
    }
    Ok(true)
}

#[allow(clippy::too_many_arguments)]
fn prepare_outbound<W: Write>(
    client: &mut W,
    method: &str,
    host: &str,
    path: &str,
    version: &str,
    headers: &[String],
    body: &str,
    cfg: &ProxyConfig,
    registry: &PhantomRegistry,
    canary_tripped: &Arc<AtomicBool>,
) -> Result<Option<String>> {
    let mut rebuilt = format!("{method} {path} {version}\r\n");
    for h in headers {
        let lower = h.to_ascii_lowercase();
        if !lower.starts_with("proxy-connection:") && !lower.starts_with("connection:") {
            rebuilt.push_str(h);
            rebuilt.push_str("\r\n");
        }
    }
    rebuilt.push_str("Connection: close\r\n\r\n");
    rebuilt.push_str(body);

    // Real-time canary token exfiltration check!
    for tok in &cfg.canary_tokens {
        if !tok.is_empty() && rebuilt.contains(tok.as_str()) {
            canary_tripped.store(true, Ordering::SeqCst);
            let reason =
                format!("SMC-CANARY-TRIPPED: canary token exfiltration attempt to '{host}{path}'");
            let _ = write_error(client, 403, &reason);
            if let Some(cb) = &cfg.on_tripwire {
                cb(reason);
            }
            return Ok(None);
        }
    }

    match registry.swap_for_request(host, path, method, &rebuilt) {
        SwapOutcome::Replaced { text, .. } => Ok(Some(text)),
        SwapOutcome::BlockedExfiltration {
            secret_name,
            attempted_host,
            ..
        } => {
            write_error(
                client,
                403,
                &format!(
                    "SMC-BLOCKED: phantom token for '{secret_name}' cannot be sent to '{attempted_host}'"
                ),
            )?;
            Ok(None)
        }
    }
}

fn forward_and_redact<C: Write, U: Read + Write>(
    client: &mut C,
    upstream: &mut U,
    outbound: &str,
    cfg: &ProxyConfig,
    policy: &CagePolicy,
    registry: &PhantomRegistry,
) -> Result<()> {
    upstream.write_all(outbound.as_bytes())?;
    upstream.flush()?;

    let mut resp_bytes = Vec::new();
    let _ = upstream.read_to_end(&mut resp_bytes);

    if cfg.redact_responses && policy.vault.redact_responses {
        let redactor = LeakRedactor::from_secrets(registry.all_real_secrets());
        let (redacted, hits) = redactor.redact_bytes(&resp_bytes);
        if hits > 0 {
            let fixed = fix_content_length(&redacted);
            client.write_all(&fixed)?;
            client.flush()?;
            return Ok(());
        }
    }

    client.write_all(&resp_bytes)?;
    client.flush()?;
    Ok(())
}

fn resolve_upstream(host: &str, port: u16) -> Result<SocketAddr> {
    format!("{host}:{port}")
        .to_socket_addrs()
        .map_err(|e| SmcError::Runtime(format!("DNS resolve failed for {host}:{port}: {e}")))?
        .next()
        .ok_or_else(|| SmcError::Runtime(format!("no address resolved for {host}:{port}")))
}

fn parse_target(
    target: &str,
    headers: &[String],
) -> std::result::Result<(String, u16, String), String> {
    if let Some(rest) = target.strip_prefix("http://") {
        let (authority, path) = match rest.find('/') {
            Some(idx) => (&rest[..idx], rest[idx..].to_string()),
            None => (rest, "/".to_string()),
        };
        let (host, port) = split_host_port(authority, 80)?;
        return Ok((host, port, path));
    }
    let host_hdr = headers
        .iter()
        .find_map(|h| {
            let (k, v) = h.split_once(':')?;
            if k.trim().eq_ignore_ascii_case("host") {
                Some(v.trim())
            } else {
                None
            }
        })
        .ok_or_else(|| "missing Host header".to_string())?;
    let (host, port) = split_host_port(host_hdr, 80)?;
    Ok((host, port, target.to_string()))
}

fn split_host_port(
    authority: &str,
    default_port: u16,
) -> std::result::Result<(String, u16), String> {
    if let Some((h, p)) = authority.rsplit_once(':') {
        let port = p
            .parse::<u16>()
            .map_err(|_| format!("invalid port in '{authority}'"))?;
        Ok((h.to_string(), port))
    } else {
        Ok((authority.to_string(), default_port))
    }
}

fn is_blocked_ip(host: &str, port: u16, allow_loopback: bool) -> bool {
    let Ok(addrs) = format!("{host}:{port}").to_socket_addrs() else {
        return false;
    };
    for sa in addrs {
        let ip = sa.ip();
        if allow_loopback && ip.is_loopback() {
            continue;
        }
        let private = match ip {
            IpAddr::V4(v4) => {
                v4.is_private() || v4.is_loopback() || v4.is_link_local() || v4.is_unspecified()
            }
            IpAddr::V6(v6) => v6.is_loopback() || v6.is_unspecified(),
        };
        if private {
            return true;
        }
    }
    false
}

fn read_http_message<R: Read>(stream: &mut R) -> Result<Vec<u8>> {
    let mut buf = Vec::new();
    let mut chunk = [0u8; 4096];
    let mut header_end = None;
    let mut content_length = 0usize;

    loop {
        let n = match stream.read(&mut chunk) {
            Ok(0) => break,
            Ok(n) => n,
            Err(e)
                if matches!(
                    e.kind(),
                    std::io::ErrorKind::WouldBlock
                        | std::io::ErrorKind::TimedOut
                        | std::io::ErrorKind::UnexpectedEof
                ) =>
            {
                break;
            }
            Err(e) => return Err(SmcError::Io(e)),
        };
        buf.extend_from_slice(&chunk[..n]);
        if header_end.is_none() {
            if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                header_end = Some(pos + 4);
                let head = String::from_utf8_lossy(&buf[..pos]);
                for line in head.lines() {
                    if let Some((k, v)) = line.split_once(':') {
                        if k.trim().eq_ignore_ascii_case("content-length") {
                            content_length = v.trim().parse().unwrap_or(0);
                        }
                    }
                }
            }
        }
        if let Some(end) = header_end {
            if buf.len() >= end + content_length {
                break;
            }
        }
        if buf.len() > 4 * 1024 * 1024 {
            break;
        }
    }
    Ok(buf)
}

fn fix_content_length(resp: &[u8]) -> Vec<u8> {
    let Some(pos) = resp.windows(4).position(|w| w == b"\r\n\r\n") else {
        return resp.to_vec();
    };
    let head = String::from_utf8_lossy(&resp[..pos]);
    let body = &resp[pos + 4..];
    let mut out = String::new();
    let mut saw_cl = false;
    for (idx, line) in head.lines().enumerate() {
        if idx > 0 {
            out.push_str("\r\n");
        }
        if let Some((k, _)) = line.split_once(':') {
            if k.trim().eq_ignore_ascii_case("content-length") {
                out.push_str(&format!("Content-Length: {}", body.len()));
                saw_cl = true;
                continue;
            }
        }
        out.push_str(line);
    }
    if !saw_cl {
        out.push_str(&format!("\r\nContent-Length: {}", body.len()));
    }
    out.push_str("\r\n\r\n");
    let mut final_bytes = out.into_bytes();
    final_bytes.extend_from_slice(body);
    final_bytes
}

fn write_error<W: Write>(client: &mut W, code: u16, msg: &str) -> Result<()> {
    let reason = match code {
        400 => "Bad Request",
        403 => "Forbidden",
        501 => "Not Implemented",
        _ => "Error",
    };
    let resp = format!(
        "HTTP/1.1 {code} {reason}\r\nContent-Type: text/plain\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{msg}",
        msg.len()
    );
    client.write_all(resp.as_bytes())?;
    client.flush()?;
    Ok(())
}
