#[cfg(target_os = "linux")]
mod linux;
#[cfg(target_os = "macos")]
mod macos;
#[cfg(target_os = "windows")]
mod windows;

#[cfg(target_os = "linux")]
pub(crate) use linux::{cleanup_child, kill_tree, probe_capabilities, spawn_process};
#[cfg(target_os = "macos")]
pub(crate) use macos::{cleanup_child, kill_tree, probe_capabilities, spawn_process};
#[cfg(target_os = "windows")]
pub(crate) use windows::{cleanup_child, kill_tree, probe_capabilities, spawn_process};
