#![forbid(unsafe_code)]

pub mod doctor;
pub mod error;
pub mod exit_codes;
pub mod paths;
pub mod traits;

pub use doctor::{probe_host_capabilities, CapabilityStatus, DoctorReport};
pub use error::{Result, SmcError};
pub use exit_codes::*;
pub use paths::SmcPaths;
pub use traits::{
    CagedChild, EnforcementTier, FileDelta, FreezeBackend, RewindReport, SandboxBackend,
    SandboxCapabilities, SnapshotBackend, SnapshotId, SpawnSpec,
};
