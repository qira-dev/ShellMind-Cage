use serde::{Deserialize, Serialize};
use smc_core::{Result, SmcError, SmcPaths};
use std::fs;
use std::path::{Path, PathBuf};
use sysinfo::{Pid, ProcessesToUpdate, System};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ActiveSession {
    pub session_id: String,
    pub agent_name: String,
    pub pid: u32,
    pub workspace: PathBuf,
    pub preset: String,
    pub started_unix_ms: u128,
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
        if let Some(parent) = self.path.parent() {
            if !parent.as_os_str().is_empty() {
                fs::create_dir_all(parent)?;
            }
        }
        let encoded = serde_json::to_string_pretty(sessions)
            .map_err(|e| SmcError::Runtime(format!("session registry encode failed: {e}")))?;
        fs::write(&self.path, encoded)?;
        set_mode_0600(&self.path);
        Ok(())
    }

    pub fn register(&self, session: ActiveSession) -> Result<()> {
        let mut sessions = self.load_all().unwrap_or_default();
        sessions.retain(|s| s.session_id != session.session_id);
        sessions.push(session);
        self.save_all(&sessions)
    }

    pub fn unregister(&self, session_id: &str) -> Result<()> {
        let mut sessions = self.load_all().unwrap_or_default();
        sessions.retain(|s| s.session_id != session_id);
        self.save_all(&sessions)
    }

    /// Returns only sessions whose OS PID is currently alive, pruning stale entries.
    pub fn list_live(&self) -> Result<Vec<ActiveSession>> {
        let all = self.load_all()?;
        if all.is_empty() {
            return Ok(Vec::new());
        }
        let mut sys = System::new();
        let pids: Vec<Pid> = all.iter().map(|s| Pid::from_u32(s.pid)).collect();
        sys.refresh_processes(ProcessesToUpdate::Some(&pids), true);
        let live: Vec<ActiveSession> = all
            .into_iter()
            .filter(|s| sys.process(Pid::from_u32(s.pid)).is_some())
            .collect();
        let _ = self.save_all(&live);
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
