mod os;

use smc_core::{CagedChild, Result, SandboxBackend, SandboxCapabilities, SpawnSpec};
use smc_policy::CagePolicy;
use std::path::{Path, PathBuf};
use std::process::{Child, ExitStatus};

/// Live handle to a spawned caged OS child process so callers can inspect its PID,
/// register it in `SessionRegistry`, attach live tripwire kill hooks, and wait for exit.
pub struct CagedProcess {
    pub info: CagedChild,
    child: Child,
}

impl CagedProcess {
    pub(crate) fn new(info: CagedChild, child: Child) -> Self {
        Self { info, child }
    }

    #[must_use]
    pub fn pid(&self) -> u32 {
        self.info.pid
    }

    #[must_use]
    pub fn session_id(&self) -> &str {
        &self.info.session_id
    }

    #[must_use]
    pub fn caged_child(&self) -> CagedChild {
        self.info.clone()
    }

    pub fn kill_tree(&self) -> Result<()> {
        os::kill_tree(&self.info)
    }

    pub fn wait(&mut self) -> Result<ExitStatus> {
        let res = self.child.wait().map_err(smc_core::SmcError::Io);
        os::cleanup_child(&self.info);
        res
    }
}

#[derive(Debug, Clone)]
pub struct SandboxRuntimeConfig {
    pub workspace: PathBuf,
    pub allow_read: Vec<PathBuf>,
    pub allow_write: Vec<PathBuf>,
    pub deny_paths: Vec<PathBuf>,
    pub deny_network_outbound: bool,
    pub max_memory_mb: Option<u64>,
    pub max_pids: Option<u32>,
    pub enforce_rlimit_as: bool,
    pub allow_degraded: bool,
    pub proxy_port: Option<u16>,
}

impl SandboxRuntimeConfig {
    #[must_use]
    pub fn from_policy(policy: &CagePolicy, workspace_override: Option<&Path>) -> Self {
        let raw_ws = workspace_override
            .map(Path::to_path_buf)
            .unwrap_or_else(|| expand_tilde(&policy.sandbox.workspace));
        let workspace = std::fs::canonicalize(&raw_ws).unwrap_or(raw_ws);

        let allow_read = policy
            .sandbox
            .allow_read
            .iter()
            .map(|p| resolve_path(p, &workspace))
            .collect();
        let allow_write = policy
            .sandbox
            .allow_write
            .iter()
            .map(|p| resolve_path(p, &workspace))
            .collect();
        let deny_paths = policy
            .sandbox
            .deny_paths
            .iter()
            .map(|p| resolve_path(p, &workspace))
            .collect();

        let deny_network_outbound = policy.network.default == smc_policy::NetworkDefault::Deny
            && policy.network.allow_hosts.is_empty();

        Self {
            workspace,
            allow_read,
            allow_write,
            deny_paths,
            deny_network_outbound,
            max_memory_mb: Some(policy.sandbox.max_memory_mb),
            max_pids: Some(policy.sandbox.max_pids),
            enforce_rlimit_as: policy.sandbox.enforce_rlimit_as,
            allow_degraded: false,
            proxy_port: None,
        }
    }
}

pub fn kill_tree_direct(child: &CagedChild) -> Result<()> {
    os::kill_tree(child)
}

pub struct NativeSandbox {
    config: SandboxRuntimeConfig,
}

impl NativeSandbox {
    #[must_use]
    pub fn new(config: SandboxRuntimeConfig) -> Self {
        Self { config }
    }

    #[must_use]
    pub fn from_policy(policy: &CagePolicy, workspace_override: Option<&Path>) -> Self {
        Self::new(SandboxRuntimeConfig::from_policy(
            policy,
            workspace_override,
        ))
    }

    #[must_use]
    pub fn with_allow_degraded(mut self, allow: bool) -> Self {
        self.config.allow_degraded = allow;
        self
    }

    #[must_use]
    pub fn with_proxy_port(mut self, port: u16) -> Self {
        self.config.proxy_port = Some(port);
        self
    }

    #[must_use]
    pub fn with_extra_read(mut self, path: PathBuf) -> Self {
        let canon = std::fs::canonicalize(&path).unwrap_or(path);
        if !self.config.allow_read.contains(&canon) {
            self.config.allow_read.push(canon);
        }
        self
    }

    #[must_use]
    pub fn with_extra_write(mut self, path: PathBuf) -> Self {
        let canon = std::fs::canonicalize(&path).unwrap_or(path);
        if !self.config.allow_write.contains(&canon) {
            self.config.allow_write.push(canon.clone());
        }
        if !self.config.allow_read.contains(&canon) {
            self.config.allow_read.push(canon);
        }
        self
    }

    /// Spawn a live caged child handle without blocking on exit.
    pub fn spawn_process(&self, spec: &SpawnSpec) -> Result<CagedProcess> {
        os::spawn_process(&self.config, spec)
    }

    /// Spawn a caged child and block until it exits, returning its `ExitStatus`.
    pub fn run_and_wait(&self, spec: &SpawnSpec) -> Result<ExitStatus> {
        let mut proc = self.spawn_process(spec)?;
        proc.wait()
    }
}

impl SandboxBackend for NativeSandbox {
    fn probe_capabilities(&self) -> SandboxCapabilities {
        os::probe_capabilities()
    }

    fn spawn_caged(&self, spec: &SpawnSpec) -> Result<CagedChild> {
        let proc = self.spawn_process(spec)?;
        Ok(proc.info)
    }

    fn kill_tree(&self, child: &CagedChild) -> Result<()> {
        os::kill_tree(child)
    }
}

pub(crate) fn expand_tilde(raw: &str) -> PathBuf {
    if let Some(rest) = raw.strip_prefix("~/") {
        if let Ok(home) = std::env::var("HOME").or_else(|_| std::env::var("USERPROFILE")) {
            return PathBuf::from(home).join(rest);
        }
    }
    PathBuf::from(raw)
}

fn resolve_path(raw: &str, workspace: &Path) -> PathBuf {
    let expanded = expand_tilde(raw);
    let candidate = if expanded.is_absolute() {
        expanded
    } else {
        workspace.join(expanded)
    };
    std::fs::canonicalize(&candidate).unwrap_or(candidate)
}

pub(crate) fn new_session_id() -> String {
    use std::time::{SystemTime, UNIX_EPOCH};
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    format!("smc-{}-{:x}", std::process::id(), nanos)
}
