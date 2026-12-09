use crate::registry::read_proc_start_ticks;
use crate::{ActiveSession, SessionRegistry};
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
        let policy = CagePolicy::from_preset(PolicyPreset::Dev);
        let sandbox = NativeSandbox::from_policy(&policy, None);

        let killed = self.registry.update_locked(|sessions| {
            let mut killed = Vec::new();
            let mut remaining = Vec::new();
            for s in std::mem::take(sessions) {
                if s.session_id == session_id {
                    if pid_matches_session(&s) {
                        let child = CagedChild {
                            pid: s.pid,
                            session_id: s.session_id.clone(),
                            tier: EnforcementTier::OsProfile,
                        };
                        let _ = sandbox.kill_tree(&child);
                        killed.push(s.session_id);
                    }
                } else {
                    remaining.push(s);
                }
            }
            *sessions = remaining;
            killed
        })?;

        Ok(KillReport {
            killed_sessions: killed,
            elapsed_ms: u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX),
        })
    }

    pub fn kill_all(&self) -> Result<KillReport> {
        let started = Instant::now();
        let policy = CagePolicy::from_preset(PolicyPreset::Dev);
        let sandbox = NativeSandbox::from_policy(&policy, None);

        let killed = self.registry.update_locked(|sessions| {
            let mut killed = Vec::new();
            for s in std::mem::take(sessions) {
                if pid_matches_session(&s) {
                    let child = CagedChild {
                        pid: s.pid,
                        session_id: s.session_id.clone(),
                        tier: EnforcementTier::OsProfile,
                    };
                    let _ = sandbox.kill_tree(&child);
                    killed.push(s.session_id);
                }
            }
            killed
        })?;

        Ok(KillReport {
            killed_sessions: killed,
            elapsed_ms: u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX),
        })
    }
}

fn pid_matches_session(s: &ActiveSession) -> bool {
    if let (Some(expected), Some(actual)) = (s.proc_start_ticks, read_proc_start_ticks(s.pid)) {
        return expected == actual;
    }
    true
}
