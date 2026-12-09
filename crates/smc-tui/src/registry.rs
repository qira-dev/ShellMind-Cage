use serde::{Deserialize, Serialize};
use smc_core::{Result, SmcError, SmcPaths};
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::thread;
use std::time::{Duration, SystemTime};
use sysinfo::{Pid, ProcessesToUpdate, System};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ActiveSession {
    pub session_id: String,
    pub agent_name: String,
    pub pid: u32,
    pub workspace: PathBuf,
    pub preset: String,
    pub started_unix_ms: u128,
    /// Linux `/proc/<pid>/stat` field 22 start ticks (prevents killing an unrelated reused PID).
    #[serde(default)]
    pub proc_start_ticks: Option<u64>,
}

/// Read the OS process start-time identifier for `pid` (Linux `/proc/<pid>/stat` field 22,
/// or `sysinfo::Process::start_time()` on macOS/Windows) to prevent killing a reused PID.
#[must_use]
pub fn read_proc_start_ticks(pid: u32) -> Option<u64> {
    #[cfg(target_os = "linux")]
    {
        let stat = fs::read_to_string(format!("/proc/{pid}/stat")).ok()?;
        let rparen = stat.rfind(')')?;
        let after = stat.get(rparen + 2..)?;
        // Field 3 is index 0 in `after`; field 22 (starttime) is index 19.
        after.split_whitespace().nth(19)?.parse::<u64>().ok()
    }
    #[cfg(not(target_os = "linux"))]
    {
        let mut sys = System::new();
        let target = [Pid::from_u32(pid)];
        sys.refresh_processes(ProcessesToUpdate::Some(&target), true);
        sys.process(target[0]).map(|p| p.start_time())
    }
}

struct LockGuard(PathBuf);
impl Drop for LockGuard {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.0);
    }
}

#[derive(Debug, Clone)]
pub struct SessionRegistry {
    path: PathBuf,
}

impl SessionRegistry {
    pub fn default_store() -> Result<Self> {
        let paths = SmcPaths::discover()?;
        Ok(Self::at_path(paths.data_dir.join("sessions_active.json")))
    }

    #[must_use]
    pub fn at_path(path: PathBuf) -> Self {
        Self { path }
    }

    fn lock(&self) -> Result<LockGuard> {
        if let Some(parent) = self.path.parent() {
            if !parent.as_os_str().is_empty() {
                fs::create_dir_all(parent)?;
            }
        }
        let lock_path = self.path.with_extension("lock");
        for _ in 0..100 {
            match OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(&lock_path)
            {
                Ok(mut f) => {
                    let _ = write!(f, "{}", std::process::id());
                    return Ok(LockGuard(lock_path));
                }
                Err(_) => {
                    // Break stale lock older than 5 seconds
                    if let Ok(meta) = fs::metadata(&lock_path) {
                        if let Ok(modified) = meta.modified() {
                            if SystemTime::now()
                                .duration_since(modified)
                                .unwrap_or_default()
                                > Duration::from_secs(5)
                            {
                                let _ = fs::remove_file(&lock_path);
                                continue;
                            }
                        }
                    }
                    thread::sleep(Duration::from_millis(10));
                }
            }
        }
        Err(SmcError::Runtime(format!(
            "timed out acquiring session registry lock '{}'",
            lock_path.display()
        )))
    }

    /// Execute an atomic read-modify-write update on the session list under a single lock.
    pub fn update_locked<F, R>(&self, f: F) -> Result<R>
    where
        F: FnOnce(&mut Vec<ActiveSession>) -> R,
    {
        let _guard = self.lock()?;
        let mut sessions = self.load_all().unwrap_or_default();
        let result = f(&mut sessions);
        self.save_all_unlocked(&sessions)?;
        Ok(result)
    }

    pub fn load_all(&self) -> Result<Vec<ActiveSession>> {
        if !self.path.exists() {
            return Ok(Vec::new());
        }
        let raw = fs::read_to_string(&self.path)?;
        let list: Vec<ActiveSession> = serde_json::from_str(&raw)
            .map_err(|e| SmcError::Runtime(format!("corrupt session registry: {e}")))?;
        Ok(list)
    }

    pub fn save_all(&self, sessions: &[ActiveSession]) -> Result<()> {
        let _guard = self.lock()?;
        self.save_all_unlocked(sessions)
    }

    fn save_all_unlocked(&self, sessions: &[ActiveSession]) -> Result<()> {
        if let Some(parent) = self.path.parent() {
            if !parent.as_os_str().is_empty() {
                fs::create_dir_all(parent)?;
            }
        }
        let encoded = serde_json::to_string_pretty(sessions)
            .map_err(|e| SmcError::Runtime(format!("session registry encode failed: {e}")))?;
        let tmp = self.path.with_extension(format!(
            "tmp.{}.{:x}",
            std::process::id(),
            SystemTime::now()
                .duration_since(SystemTime::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0)
        ));
        {
            let mut file = fs::File::create(&tmp)?;
            file.write_all(encoded.as_bytes())?;
            file.sync_all()?;
        }
        set_mode_0600(&tmp);
        fs::rename(&tmp, &self.path)?;
        set_mode_0600(&self.path);
        Ok(())
    }

    pub fn register(&self, mut session: ActiveSession) -> Result<()> {
        if session.proc_start_ticks.is_none() {
            session.proc_start_ticks = read_proc_start_ticks(session.pid);
        }
        let _guard = self.lock()?;
        let mut sessions = self.load_all().unwrap_or_default();
        sessions.retain(|s| s.session_id != session.session_id);
        sessions.push(session);
        self.save_all_unlocked(&sessions)
    }

    pub fn unregister(&self, session_id: &str) -> Result<()> {
        let _guard = self.lock()?;
        let mut sessions = self.load_all().unwrap_or_default();
        sessions.retain(|s| s.session_id != session_id);
        self.save_all_unlocked(&sessions)
    }

    /// Returns only sessions whose OS PID is currently alive (and matches start ticks if known), pruning stale entries.
    pub fn list_live(&self) -> Result<Vec<ActiveSession>> {
        let _guard = self.lock()?;
        let all = self.load_all()?;
        if all.is_empty() {
            return Ok(Vec::new());
        }
        let mut sys = System::new();
        let pids: Vec<Pid> = all.iter().map(|s| Pid::from_u32(s.pid)).collect();
        sys.refresh_processes(ProcessesToUpdate::Some(&pids), true);
        let live: Vec<ActiveSession> = all
            .into_iter()
            .filter(|s| {
                if sys.process(Pid::from_u32(s.pid)).is_none() {
                    return false;
                }
                if let (Some(expected), Some(actual)) =
                    (s.proc_start_ticks, read_proc_start_ticks(s.pid))
                {
                    return expected == actual;
                }
                true
            })
            .collect();
        let _ = self.save_all_unlocked(&live);
        Ok(live)
    }
}

#[cfg(unix)]
fn set_mode_0600(path: &Path) {
    use std::os::unix::fs::PermissionsExt;
    let _ = fs::set_permissions(path, fs::Permissions::from_mode(0o600));
}

#[cfg(not(unix))]
fn set_mode_0600(_path: &Path) {}
