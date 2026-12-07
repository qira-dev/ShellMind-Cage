use crate::Result;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum EnforcementTier {
    HardKernel,
    OsProfile,
    ProxyGuarded,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SandboxCapabilities {
    pub os: String,
    pub arch: String,
    pub tier: EnforcementTier,
    pub filesystem_isolation: bool,
    pub syscall_filtering: bool,
    pub process_group_kill: bool,
    pub notes: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SpawnSpec {
    pub program: PathBuf,
    pub args: Vec<String>,
    pub workspace: PathBuf,
    pub env: BTreeMap<String, String>,
    #[serde(default)]
    pub remove_env: Vec<String>,
    pub max_memory_mb: Option<u64>,
    pub max_pids: Option<u32>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CagedChild {
    pub pid: u32,
    pub session_id: String,
    pub tier: EnforcementTier,
}

#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct SnapshotId(pub String);

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum DeltaKind {
    Added,
    Modified,
    Deleted,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FileDelta {
    pub path: PathBuf,
    pub kind: DeltaKind,
    pub blake3_before: Option<String>,
    pub blake3_after: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RewindReport {
    pub snapshot_id: SnapshotId,
    pub restored_files: usize,
    pub removed_files: usize,
    pub elapsed_ms: u64,
}

pub trait SandboxBackend: Send + Sync {
    fn probe_capabilities(&self) -> SandboxCapabilities;
    fn spawn_caged(&self, spec: &SpawnSpec) -> Result<CagedChild>;
    fn kill_tree(&self, child: &CagedChild) -> Result<()>;
}

pub trait SnapshotBackend: Send + Sync {
    fn snapshot(&self, workspace: &Path, label: &str) -> Result<SnapshotId>;
    fn rewind(&self, workspace: &Path, id: &SnapshotId) -> Result<RewindReport>;
    fn diff(&self, from: &SnapshotId, to: &SnapshotId) -> Result<Vec<FileDelta>>;
}

pub trait FreezeBackend: Send + Sync {
    fn freeze(&self, pid: u32) -> Result<()>;
    fn thaw(&self, pid: u32) -> Result<()>;
    fn is_frozen(&self, pid: u32) -> Result<bool>;
}
