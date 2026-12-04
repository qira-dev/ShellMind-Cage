use crate::SessionRegistry;
use serde::{Deserialize, Serialize};
use smc_core::{CagedChild, EnforcementTier, Result, SandboxBackend};
use smc_policy::{CagePolicy, PolicyPreset};
use smc_sandbox::NativeSandbox;
use std::time::Instant;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct KillReport {
    pub killed_sessions: Vec<String>,
    pub elapsed_ms: u64,
}

pub struct KillSwitch {
    registry: SessionRegistry,
}

impl KillSwitch {
    #[must_use]
    pub fn new(registry: SessionRegistry) -> Self {
        Self { registry }
    }

    pub fn kill_session(&self, session_id: &str) -> Result<KillReport> {
        let started = Instant::now();
        let sessions = self.registry.load_all()?;
        let policy = CagePolicy::from_preset(PolicyPreset::Dev);
        let sandbox = NativeSandbox::from_policy(&policy, None);

        let mut killed = Vec::new();
        let mut remaining = Vec::new();

        for s in sessions {
            if s.session_id == session_id {
                let child = CagedChild {
                    pid: s.pid,
                    session_id: s.session_id.clone(),
                    tier: EnforcementTier::OsProfile,
                };
                let _ = sandbox.kill_tree(&child);
                killed.push(s.session_id);
            } else {
                remaining.push(s);
            }
        }
        self.registry.save_all(&remaining)?;

        Ok(KillReport {
            killed_sessions: killed,
            elapsed_ms: u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX),
        })
    }

    pub fn kill_all(&self) -> Result<KillReport> {
        let started = Instant::now();
        let sessions = self.registry.load_all()?;
        let policy = CagePolicy::from_preset(PolicyPreset::Dev);
        let sandbox = NativeSandbox::from_policy(&policy, None);

        let mut killed = Vec::new();
        for s in sessions {
            let child = CagedChild {
                pid: s.pid,
                session_id: s.session_id.clone(),
                tier: EnforcementTier::OsProfile,
            };
            let _ = sandbox.kill_tree(&child);
            killed.push(s.session_id);
        }
        self.registry.save_all(&[])?;

        Ok(KillReport {
            killed_sessions: killed,
            elapsed_ms: u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX),
        })
    }
}
