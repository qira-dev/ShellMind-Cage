use crate::{LeakRedactor, PhantomRegistry, SwapOutcome};
use smc_core::{Result, SmcError};
use smc_policy::CagePolicy;
use std::io::{Read, Write};
use std::net::{IpAddr, SocketAddr, TcpListener, TcpStream, ToSocketAddrs};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::thread;
use std::time::Duration;

#[derive(Debug, Clone)]
pub struct ProxyConfig {
    pub listen_addr: SocketAddr,
    pub allow_loopback_upstream: bool,
    pub redact_responses: bool,
}

impl Default for ProxyConfig {
    fn default() -> Self {
        Self {
            listen_addr: SocketAddr::from(([127, 0, 0, 1], 0)),
            allow_loopback_upstream: false,
            redact_responses: true,
        }
    }
}

pub struct ProxyHandle {
    addr: SocketAddr,
    shutdown: Arc<AtomicBool>,
    join: Option<thread::JoinHandle<()>>,
}

impl ProxyHandle {
    #[must_use]
    pub fn local_addr(&self) -> SocketAddr {
        self.addr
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
        let stop_flag = Arc::clone(&shutdown);

        let join = thread::spawn(move || {
            let policy = Arc::new(policy);
            while !stop_flag.load(Ordering::SeqCst) {
                match listener.accept() {
                    Ok((stream, _peer)) => {
                        let p = Arc::clone(&policy);
                        let reg = registry.clone();
                        let cfg = config.clone();
                        thread::spawn(move || {
                            let _ = handle_client(stream, &cfg, &p, &reg);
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
            join: Some(join),
        })
    }
}

fn handle_client(
    mut client: TcpStream,
    cfg: &ProxyConfig,
    policy: &CagePolicy,
    registry: &PhantomRegistry,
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

    let headers: Vec<String> = lines.map(ToString::to_string).collect();
    let (host, port, path) = match parse_target(target, &headers) {
        Ok(v) => v,
        Err(msg) => {
            write_error(&mut client, 400, &msg)?;
            return Ok(());
        }
    };

    if !policy.is_host_allowed(&host) {
        write_error(
            &mut client,
            403,
            &format!("SMC-BLOCKED: host '{host}' is not in network.allow_hosts"),
        )?;
        return Ok(());
    }

    if policy.network.block_private_ips && is_blocked_ip(&host, port, cfg.allow_loopback_upstream) {
        write_error(
            &mut client,
            403,
            &format!("SMC-BLOCKED: private/loopback IP access denied for '{host}'"),
        )?;
        return Ok(());
    }

    let mut rebuilt = format!("{method} {path} {version}\r\n");
    for h in &headers {
        let lower = h.to_ascii_lowercase();
        if !lower.starts_with("proxy-connection:") && !lower.starts_with("connection:") {
            rebuilt.push_str(h);
            rebuilt.push_str("\r\n");
        }
    }
    rebuilt.push_str("Connection: close\r\n\r\n");
    rebuilt.push_str(body);

    let outbound = match registry.swap_for_request(&host, &path, method, &rebuilt) {
        SwapOutcome::Replaced { text, .. } => text,
        SwapOutcome::BlockedExfiltration {
            secret_name,
            attempted_host,
            ..
        } => {
            write_error(
                &mut client,
                403,
                &format!(
                    "SMC-BLOCKED: phantom token for '{secret_name}' cannot be sent to '{attempted_host}'"
                ),
            )?;
            return Ok(());
        }
    };

    let upstream_addr = format!("{host}:{port}")
        .to_socket_addrs()
        .map_err(|e| SmcError::Runtime(format!("DNS resolve failed for {host}:{port}: {e}")))?
        .next()
        .ok_or_else(|| SmcError::Runtime(format!("no address resolved for {host}:{port}")))?;

    let mut upstream = TcpStream::connect_timeout(&upstream_addr, Duration::from_secs(10))?;
    upstream.set_read_timeout(Some(Duration::from_secs(15)))?;
    upstream.set_write_timeout(Some(Duration::from_secs(10)))?;
    upstream.write_all(outbound.as_bytes())?;
    upstream.flush()?;

    let mut resp_bytes = Vec::new();
    upstream.read_to_end(&mut resp_bytes)?;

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

fn read_http_message(stream: &mut TcpStream) -> Result<Vec<u8>> {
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
                    std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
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

fn write_error(client: &mut TcpStream, code: u16, msg: &str) -> Result<()> {
    let reason = match code {
        400 => "Bad Request",
        403 => "Forbidden",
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
