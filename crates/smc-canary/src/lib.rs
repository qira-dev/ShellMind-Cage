#![forbid(unsafe_code)]

use rand::rngs::OsRng;
use rand::RngCore;
use serde::{Deserialize, Serialize};
use smc_core::{Result, SmcError};
use smc_policy::{CanaryAction, CanaryConfig};
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};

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
    session_tag: String,
    action: CanaryAction,
    planted: Vec<PlantedCanary>,
    auto_cleanup: bool,
}

impl CanaryTrap {
    /// Plant configured decoy canary files inside `workspace` without overwriting
    /// any pre-existing user files or following symlinks (including dangling symlinks),
    /// and register them in `.git/info/exclude` scoped to this session tag.
    pub fn plant(workspace: &Path, cfg: &CanaryConfig) -> Result<Self> {
        let session_tag = mint_session_tag();
        let mut planted = Vec::new();
        if cfg.enabled {
            for rel in &cfg.decoy_files {
                let path = workspace.join(rel);
                // Use symlink_metadata (NOT exists()) so dangling symlinks are detected and never followed!
                if fs::symlink_metadata(&path).is_ok() {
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
                // create_new(true) uses O_CREAT | O_EXCL atomically, refusing to follow symlinks or clobber races.
                match OpenOptions::new().write(true).create_new(true).open(&path) {
                    Ok(mut file) => {
                        file.write_all(body.as_bytes())?;
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
                    Err(e) => return Err(SmcError::Io(e)),
                }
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
            add_git_info_exclude(workspace, &session_tag, &rels);
        }
        Ok(Self {
            workspace: workspace.to_path_buf(),
            session_tag,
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
            remove_git_info_exclude(&self.workspace, &self.session_tag);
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

fn markers(session_tag: &str) -> (String, String) {
    (
        format!("# smc-canary-start:{session_tag}"),
        format!("# smc-canary-end:{session_tag}"),
    )
}

fn add_git_info_exclude(workspace: &Path, session_tag: &str, rels: &[&str]) {
    let info_dir = workspace.join(".git").join("info");
    if !info_dir.is_dir() {
        return;
    }
    let exclude_path = info_dir.join("exclude");
    let existing = fs::read_to_string(&exclude_path).unwrap_or_default();
    let (start_m, end_m) = markers(session_tag);
    let mut updated = strip_canary_exclude_block(&existing, &start_m, &end_m);
    if !updated.is_empty() && !updated.ends_with('\n') {
        updated.push('\n');
    }
    updated.push_str(&start_m);
    updated.push('\n');
    for r in rels {
        updated.push_str(r);
        updated.push('\n');
    }
    updated.push_str(&end_m);
    updated.push('\n');
    let _ = fs::write(&exclude_path, updated);
}

fn remove_git_info_exclude(workspace: &Path, session_tag: &str) {
    let exclude_path = workspace.join(".git").join("info").join("exclude");
    if let Ok(existing) = fs::read_to_string(&exclude_path) {
        let (start_m, end_m) = markers(session_tag);
        let cleaned = strip_canary_exclude_block(&existing, &start_m, &end_m);
        let _ = fs::write(&exclude_path, cleaned);
    }
}

fn strip_canary_exclude_block(content: &str, start_m: &str, end_m: &str) -> String {
    let mut out = String::new();
    let mut skipping = false;
    for line in content.lines() {
        if line.trim() == start_m {
            skipping = true;
            continue;
        }
        if line.trim() == end_m {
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

fn mint_session_tag() -> String {
    let mut bytes = [0u8; 6];
    OsRng.fill_bytes(&mut bytes);
    let mut hex = String::with_capacity(12);
    for b in bytes {
        use std::fmt::Write;
        let _ = write!(&mut hex, "{b:02x}");
    }
    hex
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
