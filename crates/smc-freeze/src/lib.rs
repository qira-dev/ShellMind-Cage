mod os;
pub mod wake_proxy;

use smc_core::{FreezeBackend, Result};

pub use wake_proxy::{WakeProxy, WakeProxyConfig, WakeProxyHandle};

#[derive(Debug, Default, Clone, Copy)]
pub struct NativeFreezer;

impl NativeFreezer {
    #[must_use]
    pub fn new() -> Self {
        Self
    }
}

impl FreezeBackend for NativeFreezer {
    fn freeze(&self, pid: u32) -> Result<()> {
        os::freeze(pid)
    }

    fn thaw(&self, pid: u32) -> Result<()> {
        os::thaw(pid)
    }

    fn is_frozen(&self, pid: u32) -> Result<bool> {
        os::is_frozen(pid)
    }
}
