mod os;

use smc_core::{CagedChild, Result, SandboxBackend, SandboxCapabilities, SpawnSpec};
use smc_policy::CagePolicy;
use std::path::{Path, PathBuf};
use std::process::ExitStatus;

#[derive(Debug, Clone)]
pub struct SandboxRuntimeConfig {
    pub workspace: PathBuf,
    pub allow_read: Vec<PathBuf>,
    pub allow_write: Vec<PathBuf>,
    pub deny_paths: Vec<PathBuf>,
    pub deny_network_outbound: bool,
    pub max_memory_mb: Option<u64>,
    pub max_pids: Option<u32>,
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
        }
    }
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

    /// Spawn a caged child and block until it exits, returning its `ExitStatus`.
    pub fn run_and_wait(&self, spec: &SpawnSpec) -> Result<ExitStatus> {
        os::run_and_wait(&self.config, spec)
    }
}

impl SandboxBackend for NativeSandbox {
    fn probe_capabilities(&self) -> SandboxCapabilities {
        os::probe_capabilities()
    }

    fn spawn_caged(&self, spec: &SpawnSpec) -> Result<CagedChild> {
        os::spawn_caged(&self.config, spec)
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
