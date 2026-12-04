#[cfg(target_os = "linux")]
mod linux;
#[cfg(target_os = "macos")]
mod macos;
#[cfg(target_os = "windows")]
mod windows;

#[cfg(target_os = "linux")]
pub(crate) use linux::{freeze, is_frozen, thaw};
#[cfg(target_os = "macos")]
pub(crate) use macos::{freeze, is_frozen, thaw};
#[cfg(target_os = "windows")]
pub(crate) use windows::{freeze, is_frozen, thaw};
