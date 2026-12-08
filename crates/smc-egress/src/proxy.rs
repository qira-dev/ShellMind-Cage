use crate::{LeakRedactor, LocalMitmCa, PhantomRegistry, SwapOutcome};
use base64::engine::general_purpose::{STANDARD as B64_STD, URL_SAFE_NO_PAD as B64_URL};
use base64::Engine;
use rustls::{ClientConnection, ServerConnection, StreamOwned};
use smc_core::{Result, SmcError};
use smc_governor::{extract_usage_from_payload, SessionGovernor};
use smc_policy::CagePolicy;
use std::io::{Read, Write};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, TcpListener, TcpStream, ToSocketAddrs};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::Duration;

const MAX_CONCURRENT_CONNS: usize = 256;
const MAX_HEADER_BYTES: usize = 64 * 1024;
const MAX_BUFFERED_RESPONSE: usize = 16 * 1024 * 1024;

pub type TripwireCallback = Arc<dyn Fn(String) + Send + Sync>;

#[derive(Debug, Clone)]
pub struct EgressAuditEvent {
    pub action: String,
    pub host: String,
    pub path: String,
    pub detail: String,
}

pub type EgressEventCallback = Arc<dyn Fn(EgressAuditEvent) + Send + Sync>;

#[derive(Clone)]
pub struct ProxyConfig {
    pub listen_addr: SocketAddr,
    pub allow_loopback_upstream: bool,
    pub redact_responses: bool,
    pub mitm_ca: Option<Arc<LocalMitmCa>>,
    pub extra_upstream_ca_pem: Option<String>,
    pub canary_tokens: Vec<String>,
    pub on_tripwire: Option<TripwireCallback>,
    pub on_event: Option<EgressEventCallback>,
    pub governor: Option<Arc<Mutex<SessionGovernor>>>,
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
            on_event: None,
            governor: None,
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

struct ConnGuard(Arc<AtomicUsize>);
impl Drop for ConnGuard {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::SeqCst);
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
        let active_conns = Arc::new(AtomicUsize::new(0));
        let stop_flag = Arc::clone(&shutdown);
        let trip_flag = Arc::clone(&canary_tripped);

        let canary_variants = Arc::new(expand_canary_variants(&config.canary_tokens));

        let join = thread::spawn(move || {
            let policy = Arc::new(policy);
            while !stop_flag.load(Ordering::SeqCst) {
                match listener.accept() {
                    Ok((mut stream, _peer)) => {
                        let prev = active_conns.fetch_add(1, Ordering::SeqCst);
                        if prev >= MAX_CONCURRENT_CONNS {
                            active_conns.fetch_sub(1, Ordering::SeqCst);
                            let _ = stream.set_nonblocking(false);
                            let _ = write_error(&mut stream, 503, "SMC proxy busy (limit)");
                            continue;
                        }
                        let guard = ConnGuard(Arc::clone(&active_conns));
                        let p = Arc::clone(&policy);
                        let reg = registry.clone();
                        let cfg = config.clone();
                        let tf = Arc::clone(&trip_flag);
                        let cv = Arc::clone(&canary_variants);
                        thread::spawn(move || {
                            let _guard = guard;
                            let _ = handle_client(stream, &cfg, &p, &reg, &tf, &cv);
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

/// Comprehensive IPv4 + IPv6 private/special-range check (including IPv4-mapped IPv6 `::ffff:127.0.0.1`).
#[must_use]
pub fn is_private_or_special_ip(ip: IpAddr, allow_loopback: bool) -> bool {
    match ip {
        IpAddr::V4(v4) => is_private_or_special_v4(v4, allow_loopback),
        IpAddr::V6(v6) => {
            if let Some(mapped) = v6.to_ipv4_mapped() {
                return is_private_or_special_v4(mapped, allow_loopback);
            }
            if allow_loopback && v6.is_loopback() {
                return false;
            }
            is_private_or_special_v6(v6)
        }
    }
}

fn is_private_or_special_v4(v4: Ipv4Addr, allow_loopback: bool) -> bool {
    if allow_loopback && v4.is_loopback() {
        return false;
    }
    let o = v4.octets();
    let is_cgnat = o[0] == 100 && (o[1] & 0b1100_0000) == 64; // 100.64.0.0/10
    let is_this_net = o[0] == 0; // 0.0.0.0/8
    v4.is_private()
        || v4.is_loopback()
        || v4.is_link_local()
        || v4.is_unspecified()
        || v4.is_broadcast()
        || v4.is_multicast()
        || v4.is_documentation()
        || is_cgnat
        || is_this_net
}

fn is_private_or_special_v6(v6: Ipv6Addr) -> bool {
    let seg0 = v6.segments()[0];
    let is_unique_local = (seg0 & 0xfe00) == 0xfc00; // fc00::/7
    let is_link_local = (seg0 & 0xffc0) == 0xfe80; // fe80::/10
    v6.is_loopback() || v6.is_unspecified() || v6.is_multicast() || is_unique_local || is_link_local
}

/// Resolve DNS ONCE, validate ALL returned IPs against private/special CIDR ranges,
/// and return the pinned `SocketAddr` to eliminate DNS rebinding TOCTOU.
fn resolve_and_validate_upstream(
    host: &str,
    port: u16,
    block_private_ips: bool,
    allow_loopback: bool,
) -> std::result::Result<SocketAddr, (u16, String)> {
    let addrs: Vec<SocketAddr> = format!("{host}:{port}")
        .to_socket_addrs()
        .map_err(|e| (502, format!("DNS resolve failed for {host}:{port}: {e}")))?
        .collect();
    if addrs.is_empty() {
        return Err((502, format!("no address resolved for {host}:{port}")));
    }
    if block_private_ips {
        for sa in &addrs {
            if is_private_or_special_ip(sa.ip(), allow_loopback) {
                return Err((
                    403,
                    format!(
                        "SMC-BLOCKED: private/special IP {} denied for '{host}'",
                        sa.ip()
                    ),
                ));
            }
        }
    }
    Ok(addrs[0])
}

fn emit_event(cfg: &ProxyConfig, action: &str, host: &str, path: &str, detail: impl Into<String>) {
    if let Some(cb) = &cfg.on_event {
        cb(EgressAuditEvent {
            action: action.to_string(),
            host: host.to_string(),
            path: path.to_string(),
            detail: detail.into(),
        });
    }
}

fn handle_client(
    mut client: TcpStream,
    cfg: &ProxyConfig,
    policy: &CagePolicy,
    registry: &PhantomRegistry,
    canary_tripped: &Arc<AtomicBool>,
    canary_variants: &[String],
) -> Result<()> {
    client.set_nonblocking(false)?;
    client.set_read_timeout(Some(Duration::from_secs(30)))?;
    client.set_write_timeout(Some(Duration::from_secs(30)))?;

    let raw_req = read_http_request(&mut client)?;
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
        return handle_https_connect(
            client,
            target,
            cfg,
            policy,
            registry,
            canary_tripped,
            canary_variants,
        );
    }

    let headers: Vec<String> = lines.map(ToString::to_string).collect();
    let (host, port, path) = match parse_target(target, &headers) {
        Ok(v) => v,
        Err(msg) => {
            write_error(&mut client, 400, &msg)?;
            return Ok(());
        }
    };

    if !policy.is_host_allowed(&host) {
        let msg = format!("SMC-BLOCKED: host '{host}' is not in network.allow_hosts");
        emit_event(cfg, "blocked_host", &host, &path, &msg);
        write_error(&mut client, 403, &msg)?;
        return Ok(());
    }

    let pinned_addr = match resolve_and_validate_upstream(
        &host,
        port,
        policy.network.block_private_ips,
        cfg.allow_loopback_upstream,
    ) {
        Ok(addr) => addr,
        Err((code, msg)) => {
            emit_event(cfg, "blocked_ip", &host, &path, &msg);
            write_error(&mut client, code, &msg)?;
            return Ok(());
        }
    };

    let outbound = match prepare_outbound(
        &mut client,
        method,
        &host,
        &path,
        version,
        &headers,
        body,
        false,
        cfg,
        registry,
        canary_tripped,
        canary_variants,
    )? {
        Some(s) => s,
        None => return Ok(()),
    };

    let mut upstream = TcpStream::connect_timeout(&pinned_addr, Duration::from_secs(15))?;
    upstream.set_read_timeout(Some(Duration::from_secs(60)))?;
    upstream.set_write_timeout(Some(Duration::from_secs(30)))?;

    forward_streaming(
        &mut client,
        &mut upstream,
        &outbound,
        &host,
        &path,
        cfg,
        policy,
        registry,
    )?;
    Ok(())
}

fn handle_https_connect(
    mut client: TcpStream,
    authority: &str,
    cfg: &ProxyConfig,
    policy: &CagePolicy,
    registry: &PhantomRegistry,
    canary_tripped: &Arc<AtomicBool>,
    canary_variants: &[String],
) -> Result<()> {
    let (host, port) = match split_host_port(authority, 443) {
        Ok(v) => v,
        Err(msg) => {
            write_error(&mut client, 400, &msg)?;
            return Ok(());
        }
    };

    if !policy.is_host_allowed(&host) {
        let msg = format!("SMC-BLOCKED: host '{host}' is not in network.allow_hosts");
        emit_event(cfg, "blocked_host", &host, "/", &msg);
        write_error(&mut client, 403, &msg)?;
        return Ok(());
    }

    let pinned_addr = match resolve_and_validate_upstream(
        &host,
        port,
        policy.network.block_private_ips,
        cfg.allow_loopback_upstream,
    ) {
        Ok(addr) => addr,
        Err((code, msg)) => {
            emit_event(cfg, "blocked_ip", &host, "/", &msg);
            write_error(&mut client, code, &msg)?;
            return Ok(());
        }
    };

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

    client.write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")?;
    client.flush()?;

    let server_conn = ServerConnection::new(server_cfg)
        .map_err(|e| SmcError::Runtime(format!("TLS server init failed: {e}")))?;
    let mut tls_client = StreamOwned::new(server_conn, client);

    // HTTP/1.1 keep-alive loop inside the CONNECT tunnel
    loop {
        let raw_req = match read_http_request(&mut tls_client) {
            Ok(b) if b.is_empty() => break,
            Ok(b) => b,
            Err(_) => break,
        };
        let req_str = String::from_utf8_lossy(&raw_req);
        let Some((head, body)) = req_str.split_once("\r\n\r\n") else {
            let _ = write_error(&mut tls_client, 400, "malformed HTTPS request");
            break;
        };
        let mut lines = head.lines();
        let Some(req_line) = lines.next() else {
            let _ = write_error(&mut tls_client, 400, "missing HTTPS request line");
            break;
        };
        let parts: Vec<&str> = req_line.split_whitespace().collect();
        if parts.len() < 3 {
            let _ = write_error(&mut tls_client, 400, "invalid HTTPS request line");
            break;
        }
        let method = parts[0];
        let path = parts[1];
        let version = parts[2];
        let headers: Vec<String> = lines.map(ToString::to_string).collect();

        // Prevent host-header confusion / domain fronting inside CONNECT tunnel
        if let Some(hdr_host) = extract_header(&headers, "host") {
            let bare_hdr = strip_port_from_host(&hdr_host);
            if !bare_hdr.eq_ignore_ascii_case(&host) {
                let msg = format!(
                    "SMC-BLOCKED: Host header '{bare_hdr}' does not match CONNECT authority '{host}'"
                );
                emit_event(cfg, "blocked_host_mismatch", &host, path, &msg);
                let _ = write_error(&mut tls_client, 403, &msg);
                break;
            }
        }

        let client_wants_close = extract_header(&headers, "connection")
            .map(|v| v.to_ascii_lowercase().contains("close"))
            .unwrap_or_else(|| version.eq_ignore_ascii_case("HTTP/1.0"));

        let outbound = match prepare_outbound(
            &mut tls_client,
            method,
            &host,
            path,
            version,
            &headers,
            body,
            !client_wants_close,
            cfg,
            registry,
            canary_tripped,
            canary_variants,
        )? {
            Some(s) => s,
            None => break,
        };

        let server_name = LocalMitmCa::parse_server_name(&host)?;
        let raw_upstream = TcpStream::connect_timeout(&pinned_addr, Duration::from_secs(15))?;
        raw_upstream.set_read_timeout(Some(Duration::from_secs(60)))?;
        raw_upstream.set_write_timeout(Some(Duration::from_secs(30)))?;

        let client_conn = ClientConnection::new(Arc::clone(&client_cfg), server_name)
            .map_err(|e| SmcError::Runtime(format!("TLS upstream init failed: {e}")))?;
        let mut tls_upstream = StreamOwned::new(client_conn, raw_upstream);

        let keep_open = forward_streaming(
            &mut tls_client,
            &mut tls_upstream,
            &outbound,
            &host,
            path,
            cfg,
            policy,
            registry,
        )?;

        if client_wants_close || !keep_open {
            break;
        }
    }

    Ok(())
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
    _keep_alive: bool,
    cfg: &ProxyConfig,
    registry: &PhantomRegistry,
    canary_tripped: &Arc<AtomicBool>,
    canary_variants: &[String],
) -> Result<Option<String>> {
    let has_secret_binding = registry.has_binding_for_target(host, path, method);

    let mut head_rebuilt = format!("{method} {path} {version}\r\n");
    for h in headers {
        let lower = h.to_ascii_lowercase();
        if lower.starts_with("proxy-connection:") || lower.starts_with("connection:") {
            continue;
        }
        // Strip compressed encodings on secret-bound routes so upstream never hides echoed secrets inside gzip/br
        if has_secret_binding && lower.starts_with("accept-encoding:") {
            continue;
        }
        head_rebuilt.push_str(h);
        head_rebuilt.push_str("\r\n");
    }
    if has_secret_binding {
        head_rebuilt.push_str("Accept-Encoding: identity\r\n");
    }
    head_rebuilt.push_str("Connection: close\r\n\r\n");

    let full_raw = format!("{head_rebuilt}{body}");

    // Live Governor pre-flight budget check (returns HTTP 429 so agent exits cleanly without data loss)
    if let Some(ref gov_arc) = cfg.governor {
        if let Ok(gov) = gov_arc.lock() {
            if let Err(err) = gov.check_budget_ok() {
                let detail = err.to_string();
                emit_event(cfg, "governor_trip", host, path, &detail);
                let json_body = serde_json::json!({
                    "error": "SMC-GOVERNOR-BUDGET-EXCEEDED",
                    "detail": detail,
                })
                .to_string();
                let _ = write_error(client, 429, &json_body);
                return Ok(None);
            }
        }
    }

    // Real-time canary token exfiltration check (raw + Base64 + URL-safe Base64 + percent-encoded)
    for variant in canary_variants {
        if !variant.is_empty() && full_raw.contains(variant.as_str()) {
            canary_tripped.store(true, Ordering::SeqCst);
            let reason =
                format!("SMC-CANARY-TRIPPED: canary token exfiltration attempt to '{host}{path}'");
            emit_event(cfg, "canary_trip", host, path, &reason);
            let _ = write_error(client, 403, &reason);
            if let Some(cb) = &cfg.on_tripwire {
                cb(reason);
            }
            return Ok(None);
        }
    }

    match registry.swap_for_request(host, path, method, &full_raw) {
        SwapOutcome::Replaced {
            text,
            swapped_count,
        } => {
            if swapped_count > 0 {
                emit_event(
                    cfg,
                    "phantom_swap",
                    host,
                    path,
                    format!("swapped {swapped_count} phantom token(s) for {method} {host}{path}"),
                );
            } else {
                emit_event(cfg, "allow", host, path, format!("{method} {host}{path}"));
            }
            // Recalculate Content-Length if body byte length changed after phantom->real swap
            let fixed = if body.is_empty() {
                text
            } else {
                String::from_utf8_lossy(&fix_content_length(text.as_bytes())).into_owned()
            };
            Ok(Some(fixed))
        }
        SwapOutcome::BlockedExfiltration {
            secret_name,
            attempted_host,
            ..
        } => {
            let msg = format!(
                "SMC-BLOCKED: phantom token for '{secret_name}' cannot be sent to '{attempted_host}'"
            );
            emit_event(cfg, "blocked_phantom_exfil", host, path, &msg);
            write_error(client, 403, &msg)?;
            Ok(None)
        }
    }
}

/// Forward request upstream and stream response back to client with sliding-window redaction.
/// Returns `Ok(true)` if the client connection can safely remain open for HTTP/1.1 keep-alive.
#[allow(clippy::too_many_arguments)]
fn forward_streaming<C: Write, U: Read + Write>(
    client: &mut C,
    upstream: &mut U,
    outbound: &str,
    host: &str,
    path: &str,
    cfg: &ProxyConfig,
    policy: &CagePolicy,
    registry: &PhantomRegistry,
) -> Result<bool> {
    upstream.write_all(outbound.as_bytes())?;
    upstream.flush()?;

    // 1. Read upstream response header block first (capped at MAX_HEADER_BYTES)
    let (head_bytes, initial_body) = read_http_headers(upstream)?;
    if head_bytes.is_empty() {
        return Ok(false);
    }

    let head_str = String::from_utf8_lossy(&head_bytes);
    let mut lines = head_str.lines();
    let status_line = lines.next().unwrap_or("HTTP/1.1 200 OK").to_string();
    let resp_headers: Vec<String> = lines.map(ToString::to_string).collect();

    let is_chunked = extract_header(&resp_headers, "transfer-encoding")
        .map(|v| v.to_ascii_lowercase().contains("chunked"))
        .unwrap_or(false);
    let is_sse = extract_header(&resp_headers, "content-type")
        .map(|v| v.to_ascii_lowercase().contains("text/event-stream"))
        .unwrap_or(false);
    let content_length: Option<usize> =
        extract_header(&resp_headers, "content-length").and_then(|v| v.trim().parse().ok());

    let should_redact = cfg.redact_responses && policy.vault.redact_responses;
    let secrets = if should_redact {
        registry.all_real_secrets()
    } else {
        Vec::new()
    };
    let redactor = LeakRedactor::from_secrets(secrets);
    let overlap_window = registry.max_secret_len().max(64);

    // 2. Fixed Content-Length <= 16 MiB and non-SSE: exact bounded body read (preserves keep-alive cleanly)
    if !is_chunked && !is_sse {
        if let Some(cl) = content_length {
            if cl <= MAX_BUFFERED_RESPONSE {
                let mut body = initial_body;
                while body.len() < cl {
                    let mut tmp = [0u8; 8192];
                    let need = (cl - body.len()).min(tmp.len());
                    match upstream.read(&mut tmp[..need]) {
                        Ok(0) => break,
                        Ok(n) => body.extend_from_slice(&tmp[..n]),
                        Err(_) => break,
                    }
                }
                let (final_body, hits) = if should_redact {
                    redactor.redact_bytes(&body)
                } else {
                    (body, 0)
                };
                if hits > 0 {
                    emit_event(
                        cfg,
                        "redacted_response",
                        host,
                        path,
                        format!("redacted {hits} secret occurrence(s) in response"),
                    );
                }
                record_governor_usage(cfg, host, path, &final_body);
                let mut out_head = format!("{status_line}\r\n");
                for h in &resp_headers {
                    let lower = h.to_ascii_lowercase();
                    if lower.starts_with("content-length:") || lower.starts_with("connection:") {
                        continue;
                    }
                    out_head.push_str(h);
                    out_head.push_str("\r\n");
                }
                out_head.push_str(&format!(
                    "Content-Length: {}\r\nConnection: keep-alive\r\n\r\n",
                    final_body.len()
                ));
                let mut combined = out_head.into_bytes();
                combined.extend_from_slice(&final_body);
                client.write_all(&combined)?;
                client.flush()?;
                return Ok(true);
            }
        }
    }

    // 3. Streaming path (SSE, chunked, unknown length, or > 16 MiB):
    // Emit chunked framing to client & stream with sliding-window secret redaction!
    let mut out_head = format!("{status_line}\r\n");
    for h in &resp_headers {
        let lower = h.to_ascii_lowercase();
        if lower.starts_with("content-length:")
            || lower.starts_with("transfer-encoding:")
            || lower.starts_with("connection:")
        {
            continue;
        }
        out_head.push_str(h);
        out_head.push_str("\r\n");
    }
    out_head.push_str("Transfer-Encoding: chunked\r\nConnection: keep-alive\r\n\r\n");
    client.write_all(out_head.as_bytes())?;
    client.flush()?;

    let mut total_hits = 0usize;
    let mut pending = Vec::new();

    if is_chunked {
        let mut decoder = ChunkedReader::new(initial_body);
        let mut buf = [0u8; 8192];
        loop {
            let decoded = decoder.next_data(upstream, &mut buf)?;
            if decoded.is_empty() {
                break;
            }
            record_governor_usage(cfg, host, path, &decoded);
            pending.extend_from_slice(&decoded);
            flush_sliding_window(
                client,
                &mut pending,
                overlap_window,
                should_redact,
                &redactor,
                &mut total_hits,
                is_sse,
            )?;
        }
    } else {
        if !initial_body.is_empty() {
            pending.extend_from_slice(&initial_body);
            flush_sliding_window(
                client,
                &mut pending,
                overlap_window,
                should_redact,
                &redactor,
                &mut total_hits,
                is_sse,
            )?;
        }
        let mut buf = [0u8; 8192];
        loop {
            match upstream.read(&mut buf) {
                Ok(0) => break,
                Ok(n) => {
                    pending.extend_from_slice(&buf[..n]);
                    flush_sliding_window(
                        client,
                        &mut pending,
                        overlap_window,
                        should_redact,
                        &redactor,
                        &mut total_hits,
                        is_sse,
                    )?;
                }
                Err(_) => break,
            }
        }
    }

    // Flush final tail bytes
    if !pending.is_empty() {
        let (final_bytes, hits) = if should_redact {
            redactor.redact_bytes(&pending)
        } else {
            (pending, 0)
        };
        total_hits += hits;
        if !final_bytes.is_empty() {
            write_http_chunk(client, &final_bytes)?;
        }
    }
    client.write_all(b"0\r\n\r\n")?;
    client.flush()?;

    if total_hits > 0 {
        emit_event(
            cfg,
            "redacted_response",
            host,
            path,
            format!("redacted {total_hits} secret occurrence(s) in streamed response"),
        );
    }

    Ok(true)
}

fn flush_sliding_window<C: Write>(
    client: &mut C,
    pending: &mut Vec<u8>,
    overlap_window: usize,
    should_redact: bool,
    redactor: &LeakRedactor,
    total_hits: &mut usize,
    is_sse: bool,
) -> Result<()> {
    // For SSE streams, flush immediately at every `\n\n` event boundary so tokens stream with zero stall!
    if is_sse {
        if let Some(pos) = pending.windows(2).rposition(|w| w == b"\n\n") {
            let cut = pos + 2;
            let to_send = pending.drain(..cut).collect::<Vec<u8>>();
            let (out, hits) = if should_redact {
                redactor.redact_bytes(&to_send)
            } else {
                (to_send, 0)
            };
            *total_hits += hits;
            if !out.is_empty() {
                write_http_chunk(client, &out)?;
                client.flush()?;
            }
            return Ok(());
        }
    }

    if pending.len() > overlap_window {
        let (redacted, hits) = if should_redact {
            redactor.redact_bytes(pending)
        } else {
            (pending.clone(), 0)
        };
        *total_hits += hits;
        if redacted.len() > overlap_window {
            let emit_len = redacted.len() - overlap_window;
            write_http_chunk(client, &redacted[..emit_len])?;
            client.flush()?;
            *pending = redacted[emit_len..].to_vec();
        } else {
            *pending = redacted;
        }
    }
    Ok(())
}

fn write_http_chunk<W: Write>(w: &mut W, data: &[u8]) -> Result<()> {
    write!(w, "{:x}\r\n", data.len())?;
    w.write_all(data)?;
    w.write_all(b"\r\n")?;
    Ok(())
}

/// Minimal incremental HTTP/1.1 `Transfer-Encoding: chunked` decoder.
struct ChunkedReader {
    buf: Vec<u8>,
    done: bool,
}

impl ChunkedReader {
    fn new(initial: Vec<u8>) -> Self {
        Self {
            buf: initial,
            done: false,
        }
    }

    fn next_data<R: Read>(&mut self, reader: &mut R, tmp: &mut [u8]) -> Result<Vec<u8>> {
        if self.done {
            return Ok(Vec::new());
        }
        loop {
            if let Some(pos) = self.buf.windows(2).position(|w| w == b"\r\n") {
                let size_str = String::from_utf8_lossy(&self.buf[..pos]);
                let hex = size_str.split(';').next().unwrap_or("").trim();
                let chunk_len = usize::from_str_radix(hex, 16).unwrap_or(0);
                if chunk_len == 0 {
                    self.done = true;
                    return Ok(Vec::new());
                }
                let needed = pos + 2 + chunk_len + 2;
                while self.buf.len() < needed {
                    match reader.read(tmp) {
                        Ok(0) => {
                            self.done = true;
                            return Ok(Vec::new());
                        }
                        Ok(n) => self.buf.extend_from_slice(&tmp[..n]),
                        Err(_) => {
                            self.done = true;
                            return Ok(Vec::new());
                        }
                    }
                }
                let data = self.buf[pos + 2..pos + 2 + chunk_len].to_vec();
                self.buf.drain(..needed);
                return Ok(data);
            }
            match reader.read(tmp) {
                Ok(0) => {
                    self.done = true;
                    return Ok(Vec::new());
                }
                Ok(n) => self.buf.extend_from_slice(&tmp[..n]),
                Err(_) => {
                    self.done = true;
                    return Ok(Vec::new());
                }
            }
        }
    }
}

fn expand_canary_variants(tokens: &[String]) -> Vec<String> {
    let mut out = Vec::new();
    for t in tokens {
        if t.is_empty() {
            continue;
        }
        out.push(t.clone());
        out.push(B64_STD.encode(t.as_bytes()));
        out.push(B64_URL.encode(t.as_bytes()));
        let url_enc = percent_encode_ascii(t);
        if url_enc != *t {
            out.push(url_enc);
        }
    }
    out
}

fn percent_encode_ascii(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for b in s.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~') {
            out.push(b as char);
        } else {
            use std::fmt::Write;
            let _ = write!(&mut out, "%{b:02X}");
        }
    }
    out
}

fn extract_header(headers: &[String], name: &str) -> Option<String> {
    headers.iter().find_map(|h| {
        let (k, v) = h.split_once(':')?;
        if k.trim().eq_ignore_ascii_case(name) {
            Some(v.trim().to_string())
        } else {
            None
        }
    })
}

fn strip_port_from_host(host_hdr: &str) -> &str {
    if host_hdr.starts_with('[') {
        host_hdr
            .split(']')
            .next()
            .unwrap_or(host_hdr)
            .trim_start_matches('[')
    } else if let Some((h, p)) = host_hdr.rsplit_once(':') {
        if p.chars().all(|c| c.is_ascii_digit()) {
            h
        } else {
            host_hdr
        }
    } else {
        host_hdr
    }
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
    let host_hdr =
        extract_header(headers, "host").ok_or_else(|| "missing Host header".to_string())?;
    let (host, port) = split_host_port(&host_hdr, 80)?;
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
        Ok((h.trim_matches(['[', ']']).to_string(), port))
    } else {
        Ok((authority.trim_matches(['[', ']']).to_string(), default_port))
    }
}

fn read_http_headers<R: Read>(stream: &mut R) -> Result<(Vec<u8>, Vec<u8>)> {
    let mut buf = Vec::new();
    let mut chunk = [0u8; 4096];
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
        if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            let head = buf[..pos].to_vec();
            let rest = buf[pos + 4..].to_vec();
            return Ok((head, rest));
        }
        if buf.len() > MAX_HEADER_BYTES {
            return Err(SmcError::Runtime(
                "HTTP response headers exceeded 64 KiB".into(),
            ));
        }
    }
    Ok((buf, Vec::new()))
}

fn read_http_request<R: Read>(stream: &mut R) -> Result<Vec<u8>> {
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

fn record_governor_usage(cfg: &ProxyConfig, host: &str, path: &str, chunk: &[u8]) {
    let Some(ref gov_arc) = cfg.governor else {
        return;
    };
    if let Some((model, in_tok, out_tok)) = extract_usage_from_payload(chunk) {
        if let Ok(mut gov) = gov_arc.lock() {
            match gov.record_llm_usage(&model, in_tok, out_tok) {
                Ok(stats) => {
                    emit_event(
                        cfg,
                        "llm_usage",
                        host,
                        path,
                        format!(
                            "model={model} in={in_tok} out={out_tok} total=${:.4}",
                            stats.total_cost_usd
                        ),
                    );
                }
                Err(err) => {
                    emit_event(cfg, "governor_trip", host, path, err.to_string());
                }
            }
        }
    }
}

fn write_error<W: Write>(client: &mut W, code: u16, msg: &str) -> Result<()> {
    let reason = match code {
        400 => "Bad Request",
        403 => "Forbidden",
        429 => "Too Many Requests",
        501 => "Not Implemented",
        502 => "Bad Gateway",
        503 => "Service Unavailable",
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ipv4_and_ipv6_ssrf_ranges_are_blocked() {
        assert!(is_private_or_special_ip(
            "127.0.0.1".parse().unwrap(),
            false
        ));
        assert!(!is_private_or_special_ip(
            "127.0.0.1".parse().unwrap(),
            true
        ));
        assert!(is_private_or_special_ip(
            "100.64.0.1".parse().unwrap(),
            false
        ));
        assert!(is_private_or_special_ip(
            "169.254.169.254".parse().unwrap(),
            false
        ));
        assert!(is_private_or_special_ip("::1".parse().unwrap(), false));
        assert!(is_private_or_special_ip("fc00::1".parse().unwrap(), false));
        assert!(is_private_or_special_ip("fe80::1".parse().unwrap(), false));
        assert!(is_private_or_special_ip(
            "::ffff:127.0.0.1".parse().unwrap(),
            false
        ));
        assert!(is_private_or_special_ip(
            "::ffff:169.254.169.254".parse().unwrap(),
            false
        ));
        assert!(!is_private_or_special_ip("1.1.1.1".parse().unwrap(), false));
    }
}
