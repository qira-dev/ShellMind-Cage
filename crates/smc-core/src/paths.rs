use crate::{Result, SmcError};
use directories::ProjectDirs;
use std::path::{Path, PathBuf};

#[derive(Debug, Clone)]
pub struct SmcPaths {
    pub config_dir: PathBuf,
    pub data_dir: PathBuf,
    pub vault_file: PathBuf,
    pub audit_dir: PathBuf,
    pub ipc_endpoint: String,
}

impl SmcPaths {
    pub fn discover() -> Result<Self> {
        let proj = ProjectDirs::from("dev", "qira", "smc").ok_or_else(|| {
            SmcError::Runtime("could not resolve OS config/data directories".into())
        })?;

        let config_dir = proj.config_dir().to_path_buf();
        let data_dir = proj.data_local_dir().to_path_buf();
        let vault_file = config_dir.join("vault.smc-vault");
        let audit_dir = data_dir.join("audit");
        let ipc_endpoint = default_ipc_endpoint(&data_dir);

        Ok(Self {
            config_dir,
            data_dir,
            vault_file,
            audit_dir,
            ipc_endpoint,
        })
    }

    #[must_use]
    pub fn workspace_smc_dir(workspace: &Path) -> PathBuf {
        workspace.join(".smc")
    }

    #[must_use]
    pub fn workspace_snapshots_dir(workspace: &Path) -> PathBuf {
        Self::workspace_smc_dir(workspace).join("snapshots")
    }
}

fn default_ipc_endpoint(data_dir: &Path) -> String {
    #[cfg(windows)]
    {
        let _ = data_dir;
        let user = std::env::var("USERNAME").unwrap_or_else(|_| "default".to_string());
        format!(r"\\.\pipe\shellmind-cage-{user}")
    }
    #[cfg(not(windows))]
    {
        if let Ok(runtime_dir) = std::env::var("XDG_RUNTIME_DIR") {
            if !runtime_dir.trim().is_empty() {
                return PathBuf::from(runtime_dir)
                    .join("smc")
                    .join("daemon.sock")
                    .display()
                    .to_string();
            }
        }
        data_dir.join("daemon.sock").display().to_string()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn discovers_cross_platform_paths() {
        let paths = SmcPaths::discover().expect("should resolve OS paths");
        assert!(paths.vault_file.ends_with("vault.smc-vault"));
        assert!(!paths.ipc_endpoint.is_empty());
        let snap = SmcPaths::workspace_snapshots_dir(Path::new("/tmp/demo"));
        assert!(snap.ends_with(".smc/snapshots") || snap.ends_with(r".smc\snapshots"));
    }
}
