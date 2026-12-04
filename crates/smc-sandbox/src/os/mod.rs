#[cfg(target_os = "linux")]
mod linux;
#[cfg(target_os = "macos")]
mod macos;
#[cfg(target_os = "windows")]
mod windows;

#[cfg(target_os = "linux")]
pub(crate) use linux::{kill_tree, probe_capabilities, run_and_wait, spawn_caged};
#[cfg(target_os = "macos")]
pub(crate) use macos::{kill_tree, probe_capabilities, run_and_wait, spawn_caged};
#[cfg(target_os = "windows")]
pub(crate) use windows::{kill_tree, probe_capabilities, run_and_wait, spawn_caged};
