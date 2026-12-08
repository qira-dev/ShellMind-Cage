#![forbid(unsafe_code)]

pub mod dashboard;
pub mod events;
pub mod kill;
pub mod registry;

pub use dashboard::{render_snapshot_text, run_sentinel_tui};
pub use events::{SentinelEvent, SentinelEventFeed};
pub use kill::{KillReport, KillSwitch};
pub use registry::{read_proc_start_ticks, ActiveSession, SessionRegistry};
