use smc_core::{Result, SmcError};
use std::collections::HashSet;
use std::sync::{Mutex, OnceLock};

fn frozen_set() -> &'static Mutex<HashSet<u32>> {
    static SET: OnceLock<Mutex<HashSet<u32>>> = OnceLock::new();
    SET.get_or_init(|| Mutex::new(HashSet::new()))
}

pub(crate) fn freeze(pid: u32) -> Result<()> {
    let raw_pid =
        i32::try_from(pid).map_err(|_| SmcError::Runtime(format!("invalid pid {pid}")))?;
    // SAFETY: Sending SIGSTOP pauses the target process cleanly.
    let rc = unsafe { libc::kill(raw_pid, libc::SIGSTOP) };
    if rc != 0 {
        return Err(SmcError::Io(std::io::Error::last_os_error()));
    }
    if let Ok(mut guard) = frozen_set().lock() {
        guard.insert(pid);
    }
    Ok(())
}

pub(crate) fn thaw(pid: u32) -> Result<()> {
    let raw_pid =
        i32::try_from(pid).map_err(|_| SmcError::Runtime(format!("invalid pid {pid}")))?;
    // SAFETY: Sending SIGCONT resumes the target process cleanly.
    let rc = unsafe { libc::kill(raw_pid, libc::SIGCONT) };
    if rc != 0 {
        return Err(SmcError::Io(std::io::Error::last_os_error()));
    }
    if let Ok(mut guard) = frozen_set().lock() {
        guard.remove(&pid);
    }
    Ok(())
}

pub(crate) fn is_frozen(pid: u32) -> Result<bool> {
    let raw_pid =
        i32::try_from(pid).map_err(|_| SmcError::Runtime(format!("invalid pid {pid}")))?;
    // SAFETY: Signal 0 checks whether the PID exists and is signalable.
    let alive = unsafe { libc::kill(raw_pid, 0) } == 0;
    if !alive {
        if let Ok(mut guard) = frozen_set().lock() {
            guard.remove(&pid);
        }
        return Ok(false);
    }
    Ok(frozen_set().lock().is_ok_and(|g| g.contains(&pid)))
}
