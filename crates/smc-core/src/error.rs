use crate::exit_codes;
use thiserror::Error;

pub type Result<T> = std::result::Result<T, SmcError>;

#[derive(Debug, Error)]
pub enum SmcError {
    #[error("policy error: {0}")]
    Policy(String),

    #[error("sandbox violation: {0}")]
    SandboxViolation(String),

    #[error("canary tripwire triggered: {0}")]
    CanaryTriggered(String),

    #[error("governor circuit breaker tripped: {0}")]
    GovernorTripped(String),

    #[error("kill-switch triggered: {0}")]
    KillSwitch(String),

    #[error("unsupported on this platform: {0}")]
    Unsupported(String),

    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),

    #[error("runtime error: {0}")]
    Runtime(String),
}

impl SmcError {
    #[must_use]
    pub fn exit_code(&self) -> i32 {
        match self {
            Self::Policy(_) => exit_codes::EXIT_POLICY_ERR,
            Self::SandboxViolation(_) => exit_codes::EXIT_SANDBOX_VIOLATION,
            Self::CanaryTriggered(_) => exit_codes::EXIT_CANARY_TRIPPED,
            Self::GovernorTripped(_) => exit_codes::EXIT_GOVERNOR_TRIPPED,
            Self::KillSwitch(_) => exit_codes::EXIT_KILL_SWITCH,
            Self::Unsupported(_) | Self::Io(_) | Self::Runtime(_) => exit_codes::EXIT_RUNTIME_ERR,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn exit_codes_match_blueprint_contract() {
        assert_eq!(SmcError::Policy("bad".into()).exit_code(), 2);
        assert_eq!(SmcError::SandboxViolation("denied".into()).exit_code(), 10);
        assert_eq!(SmcError::CanaryTriggered("canary".into()).exit_code(), 11);
        assert_eq!(SmcError::GovernorTripped("budget".into()).exit_code(), 12);
        assert_eq!(SmcError::KillSwitch("manual".into()).exit_code(), 13);
        assert_eq!(SmcError::Runtime("err".into()).exit_code(), 1);
    }
}
