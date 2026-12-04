#![forbid(unsafe_code)]

pub mod dashboard;
pub mod kill;
pub mod registry;

pub use dashboard::{render_snapshot_text, run_sentinel_tui};
pub use kill::{KillReport, KillSwitch};
pub use registry::{ActiveSession, SessionRegistry};
