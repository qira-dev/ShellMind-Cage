use smc_core::{FreezeBackend, Result};
use smc_freeze::{NativeFreezer, WakeProxy, WakeProxyConfig};
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::process::Command;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::thread;
use std::time::Duration;

#[test]
fn native_freezer_freezes_and_thaws_real_os_process() {
    #[cfg(windows)]
    let mut child = Command::new("cmd")
        .args(["/C", "ping", "-n", "30", "127.0.0.1"])
        .spawn()
        .expect("spawn sleeper");

    #[cfg(not(windows))]
    let mut child = Command::new("sleep")
        .arg("30")
        .spawn()
        .expect("spawn sleeper");

    let pid = child.id();
    let freezer = NativeFreezer::new();
    thread::sleep(Duration::from_millis(50));

    freezer.freeze(pid).expect("freeze child");
    thread::sleep(Duration::from_millis(50));
    assert!(freezer.is_frozen(pid).expect("check frozen"));

    freezer.thaw(pid).expect("thaw child");
    thread::sleep(Duration::from_millis(50));
    assert!(!freezer.is_frozen(pid).expect("check thawed"));

    let _ = child.kill();
    let _ = child.wait();
}

struct MockFreezeBackend {
    frozen: AtomicBool,
}

impl FreezeBackend for MockFreezeBackend {
    fn freeze(&self, _pid: u32) -> Result<()> {
        self.frozen.store(true, Ordering::SeqCst);
        Ok(())
    }
    fn thaw(&self, _pid: u32) -> Result<()> {
        self.frozen.store(false, Ordering::SeqCst);
        Ok(())
    }
    fn is_frozen(&self, _pid: u32) -> Result<bool> {
        Ok(self.frozen.load(Ordering::SeqCst))
    }
}

#[test]
fn wake_proxy_thaws_frozen_service_and_returns_http_200() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let upstream_addr = listener.local_addr().unwrap();

    thread::spawn(move || {
        if let Ok((mut s, _)) = listener.accept() {
            let mut buf = [0u8; 1024];
            let _ = s.read(&mut buf);
            let body = "WOKEN_OK";
            let resp = format!(
                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            );
            let _ = s.write_all(resp.as_bytes());
            let _ = s.flush();
        }
    });

    let backend = Arc::new(MockFreezeBackend {
        frozen: AtomicBool::new(true),
    });
    let cfg = WakeProxyConfig {
        listen_addr: SocketAddr::from(([127, 0, 0, 1], 0)),
        target_addr: upstream_addr,
        target_pid: 99999,
        idle_after: Duration::from_secs(60),
        wake_timeout: Duration::from_secs(3),
    };
    let mut proxy = WakeProxy::start(cfg, backend).expect("start wake proxy");
    assert!(proxy.is_frozen().unwrap());

    let mut client = TcpStream::connect(proxy.local_addr()).unwrap();
    client
        .write_all(b"GET /health HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
        .unwrap();
    let mut resp = String::new();
    client.read_to_string(&mut resp).unwrap();

    assert!(resp.starts_with("HTTP/1.1 200 OK"), "resp={resp}");
    assert!(resp.contains("WOKEN_OK"), "resp={resp}");
    assert!(!proxy.is_frozen().unwrap());
    proxy.stop();
}
