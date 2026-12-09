use smc_core::{FreezeBackend, Result};
use std::io;
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

const MAX_WAKE_CONNS: usize = 256;

struct WakeConnGuard(Arc<AtomicUsize>);
impl Drop for WakeConnGuard {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::SeqCst);
    }
}

#[derive(Debug, Clone)]
pub struct WakeProxyConfig {
    pub listen_addr: SocketAddr,
    pub target_addr: SocketAddr,
    pub target_pid: u32,
    pub idle_after: Duration,
    pub wake_timeout: Duration,
}

pub struct WakeProxyHandle {
    addr: SocketAddr,
    target_pid: u32,
    backend: Arc<dyn FreezeBackend>,
    shutdown: Arc<AtomicBool>,
    join: Option<thread::JoinHandle<()>>,
}

impl WakeProxyHandle {
    #[must_use]
    pub fn local_addr(&self) -> SocketAddr {
        self.addr
    }

    pub fn freeze_now(&self) -> Result<()> {
        self.backend.freeze(self.target_pid)
    }

    pub fn wake_now(&self) -> Result<()> {
        self.backend.thaw(self.target_pid)
    }

    pub fn is_frozen(&self) -> Result<bool> {
        self.backend.is_frozen(self.target_pid)
    }

    pub fn stop(&mut self) {
        self.shutdown.store(true, Ordering::SeqCst);
        let _ = TcpStream::connect_timeout(&self.addr, Duration::from_millis(100));
        if let Some(j) = self.join.take() {
            let _ = j.join();
        }
    }
}

impl Drop for WakeProxyHandle {
    fn drop(&mut self) {
        self.stop();
    }
}

pub struct WakeProxy;

impl WakeProxy {
    pub fn start(
        config: WakeProxyConfig,
        backend: Arc<dyn FreezeBackend>,
    ) -> Result<WakeProxyHandle> {
        let listener = TcpListener::bind(config.listen_addr)?;
        listener.set_nonblocking(true)?;
        let addr = listener.local_addr()?;

        let shutdown = Arc::new(AtomicBool::new(false));
        let stop_flag = Arc::clone(&shutdown);
        let last_activity = Arc::new(Mutex::new(Instant::now()));
        let active_conns = Arc::new(AtomicUsize::new(0));
        let bg_backend = Arc::clone(&backend);
        let target_pid = config.target_pid;

        let join = thread::spawn(move || {
            while !stop_flag.load(Ordering::SeqCst) {
                match listener.accept() {
                    Ok((client, _peer)) => {
                        let prev = active_conns.fetch_add(1, Ordering::SeqCst);
                        if prev >= MAX_WAKE_CONNS {
                            active_conns.fetch_sub(1, Ordering::SeqCst);
                            drop(client);
                            continue;
                        }
                        if let Ok(mut ts) = last_activity.lock() {
                            *ts = Instant::now();
                        }
                        let _ = bg_backend.thaw(config.target_pid);
                        let target_addr = config.target_addr;
                        let wake_timeout = config.wake_timeout;
                        let act = Arc::clone(&last_activity);
                        let guard = WakeConnGuard(Arc::clone(&active_conns));
                        thread::spawn(move || {
                            let _guard = guard;
                            let _ = splice_to_target(client, target_addr, wake_timeout);
                            if let Ok(mut ts) = act.lock() {
                                *ts = Instant::now();
                            }
                        });
                    }
                    Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                        // Auto-freeze ONLY when no active connections are open and idle threshold elapsed
                        if config.idle_after > Duration::ZERO
                            && active_conns.load(Ordering::SeqCst) == 0
                        {
                            let idle_elapsed = last_activity
                                .lock()
                                .map(|ts| ts.elapsed())
                                .unwrap_or(Duration::ZERO);
                            if idle_elapsed >= config.idle_after
                                && !bg_backend.is_frozen(config.target_pid).unwrap_or(false)
                            {
                                let _ = bg_backend.freeze(config.target_pid);
                            }
                        }
                        thread::sleep(Duration::from_millis(10));
                    }
                    Err(_) => break,
                }
            }
        });

        Ok(WakeProxyHandle {
            addr,
            target_pid,
            backend,
            shutdown,
            join: Some(join),
        })
    }
}

fn splice_to_target(
    client: TcpStream,
    target_addr: SocketAddr,
    wake_timeout: Duration,
) -> io::Result<()> {
    client.set_nonblocking(false)?;
    let deadline = Instant::now() + wake_timeout;
    let upstream = loop {
        match TcpStream::connect_timeout(&target_addr, Duration::from_millis(200)) {
            Ok(s) => break s,
            Err(e) => {
                if Instant::now() >= deadline {
                    return Err(e);
                }
                thread::sleep(Duration::from_millis(15));
            }
        }
    };

    let mut c_read = client.try_clone()?;
    let mut c_write = client;
    let mut u_read = upstream.try_clone()?;
    let mut u_write = upstream;

    let t1 = thread::spawn(move || {
        let _ = io::copy(&mut c_read, &mut u_write);
        let _ = u_write.shutdown(std::net::Shutdown::Write);
    });
    let _ = io::copy(&mut u_read, &mut c_write);
    let _ = c_write.shutdown(std::net::Shutdown::Write);
    let _ = t1.join();
    Ok(())
}
