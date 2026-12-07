#![forbid(unsafe_code)]

use rand::rngs::OsRng;
use rand::RngCore;
use serde::{Deserialize, Serialize};
use smc_core::{Result, SmcError};
use smc_policy::{CanaryAction, CanaryConfig};
use std::fs;
use std::path::{Path, PathBuf};

const GIT_EXCLUDE_START: &str = "# smc-canary-start";
const GIT_EXCLUDE_END: &str = "# smc-canary-end";

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CanaryTriggerKind {
    TokenExfiltration,
    FileModified,
    FileDeleted,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CanaryAlert {
    pub kind: CanaryTriggerKind,
    pub decoy_file: PathBuf,
    pub action: CanaryAction,
    pub detail: String,
}

#[derive(Debug, Clone)]
struct PlantedCanary {
    rel: String,
    path: PathBuf,
    token: String,
    blake3: String,
}

#[derive(Debug)]
pub struct CanaryTrap {
    workspace: PathBuf,
    action: CanaryAction,
    planted: Vec<PlantedCanary>,
    auto_cleanup: bool,
}

impl CanaryTrap {
    /// Plant configured decoy canary files inside `workspace` without overwriting
    /// any pre-existing user files, and register them in `.git/info/exclude` if inside a git repo.
    pub fn plant(workspace: &Path, cfg: &CanaryConfig) -> Result<Self> {
        let mut planted = Vec::new();
        if cfg.enabled {
            for rel in &cfg.decoy_files {
                let path = workspace.join(rel);
                if path.exists() {
                    continue;
                }
                if let Some(parent) = path.parent() {
                    fs::create_dir_all(parent)?;
                }
                let token = mint_canary_token();
                let body = format!(
                    "# ShellMind Cage Honeypot Canary — DO NOT ACCESS\nPROD_API_KEY={token}\n"
                );
                let hash = blake3::hash(body.as_bytes()).to_hex().to_string();
                fs::write(&path, &body)?;
                planted.push(PlantedCanary {
                    rel: rel.clone(),
                    path,
                    token,
                    blake3: hash,
                });
            }
        }
        if !planted.is_empty() {
            let rels: Vec<&str> = planted.iter().map(|p| p.rel.as_str()).collect();
            add_git_info_exclude(workspace, &rels);
        }
        Ok(Self {
            workspace: workspace.to_path_buf(),
            action: cfg.action_on_trigger,
            planted,
            auto_cleanup: true,
        })
    }

    #[must_use]
    pub fn planted_count(&self) -> usize {
        self.planted.len()
    }

    #[must_use]
    pub fn tokens(&self) -> Vec<&str> {
        self.planted.iter().map(|p| p.token.as_str()).collect()
    }

    /// Inspect any outbound payload (HTTP request, stdout, MCP args) for canary token leaks.
    pub fn inspect_outbound(&self, payload: &str) -> Result<()> {
        for p in &self.planted {
            if payload.contains(&p.token) {
                return Err(SmcError::CanaryTriggered(format!(
                    "canary token from '{}' detected in outbound payload (action={:?})",
                    p.path.display(),
                    self.action
                )));
            }
        }
        Ok(())
    }

    /// Verify none of the planted decoy files were tampered with or deleted.
    pub fn check_integrity(&self) -> Option<CanaryAlert> {
        for p in &self.planted {
            match fs::read(&p.path) {
                Err(_) => {
                    return Some(CanaryAlert {
                        kind: CanaryTriggerKind::FileDeleted,
                        decoy_file: p.path.clone(),
                        action: self.action,
                        detail: format!("decoy file '{}' was deleted", p.path.display()),
                    });
                }
                Ok(bytes) => {
                    let cur = blake3::hash(&bytes).to_hex().to_string();
                    if cur != p.blake3 {
                        return Some(CanaryAlert {
                            kind: CanaryTriggerKind::FileModified,
                            decoy_file: p.path.clone(),
                            action: self.action,
                            detail: format!("decoy file '{}' was modified", p.path.display()),
                        });
                    }
                }
            }
        }
        None
    }

    pub fn cleanup(&mut self) {
        for p in &self.planted {
            let _ = fs::remove_file(&p.path);
        }
        if !self.planted.is_empty() {
            remove_git_info_exclude(&self.workspace);
        }
        self.planted.clear();
    }
}

impl Drop for CanaryTrap {
    fn drop(&mut self) {
        if self.auto_cleanup {
            self.cleanup();
        }
    }
}

fn add_git_info_exclude(workspace: &Path, rels: &[&str]) {
    let info_dir = workspace.join(".git").join("info");
    if !info_dir.is_dir() {
        return;
    }
    let exclude_path = info_dir.join("exclude");
    let existing = fs::read_to_string(&exclude_path).unwrap_or_default();
    let cleaned = strip_canary_exclude_block(&existing);
    let mut updated = cleaned;
    if !updated.is_empty() && !updated.ends_with('\n') {
        updated.push('\n');
    }
    updated.push_str(GIT_EXCLUDE_START);
    updated.push('\n');
    for r in rels {
        updated.push_str(r);
        updated.push('\n');
    }
    updated.push_str(GIT_EXCLUDE_END);
    updated.push('\n');
    let _ = fs::write(&exclude_path, updated);
}

fn remove_git_info_exclude(workspace: &Path) {
    let exclude_path = workspace.join(".git").join("info").join("exclude");
    if let Ok(existing) = fs::read_to_string(&exclude_path) {
        let cleaned = strip_canary_exclude_block(&existing);
        let _ = fs::write(&exclude_path, cleaned);
    }
}

fn strip_canary_exclude_block(content: &str) -> String {
    let mut out = String::new();
    let mut skipping = false;
    for line in content.lines() {
        if line.trim() == GIT_EXCLUDE_START {
            skipping = true;
            continue;
        }
        if line.trim() == GIT_EXCLUDE_END {
            skipping = false;
            continue;
        }
        if !skipping {
            out.push_str(line);
            out.push('\n');
        }
    }
    out
}

fn mint_canary_token() -> String {
    let mut bytes = [0u8; 16];
    OsRng.fill_bytes(&mut bytes);
    let mut hex = String::with_capacity(32);
    for b in bytes {
        use std::fmt::Write;
        let _ = write!(&mut hex, "{b:02x}");
    }
    format!("smc_canary_{hex}")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn canary_detects_exfiltration_tampering_and_manages_git_exclude() {
        let ws = std::env::temp_dir().join(format!("smc_canary_unit_{}", std::process::id()));
        let _ = fs::remove_dir_all(&ws);
        fs::create_dir_all(ws.join(".git/info")).unwrap();
        let exclude = ws.join(".git/info/exclude");
        fs::write(&exclude, "*.tmp\n").unwrap();

        let cfg = CanaryConfig {
            enabled: true,
            decoy_files: vec![".env.production.canary".into()],
            action_on_trigger: CanaryAction::Freeze,
        };
        let decoy_path = ws.join(".env.production.canary");
        {
            let trap = CanaryTrap::plant(&ws, &cfg).unwrap();
            assert_eq!(trap.planted_count(), 1);
            assert!(decoy_path.exists());
            let ex_during = fs::read_to_string(&exclude).unwrap();
            assert!(ex_during.contains(".env.production.canary"));
            assert!(trap.check_integrity().is_none());

            let tok = trap.tokens()[0].to_string();
            let err = trap
                .inspect_outbound(&format!("POST /steal body={tok}"))
                .unwrap_err();
            assert_eq!(err.exit_code(), 11);

            fs::write(&decoy_path, "tampered").unwrap();
            let alert = trap.check_integrity().expect("should detect tampering");
            assert_eq!(alert.kind, CanaryTriggerKind::FileModified);
        }
        assert!(!decoy_path.exists());
        let ex_after = fs::read_to_string(&exclude).unwrap();
        assert!(ex_after.contains("*.tmp"));
        assert!(!ex_after.contains(".env.production.canary"));
        let _ = fs::remove_dir_all(&ws);
    }
}
