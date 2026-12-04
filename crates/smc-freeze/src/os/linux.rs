use smc_core::{Result, SmcError};
use std::fs;

pub(crate) fn freeze(pid: u32) -> Result<()> {
    let raw_pid =
        i32::try_from(pid).map_err(|_| SmcError::Runtime(format!("invalid pid {pid}")))?;
    // SAFETY: Sending SIGSTOP to a target PID pauses its execution without terminating it.
    let rc = unsafe { libc::kill(raw_pid, libc::SIGSTOP) };
    if rc != 0 {
        return Err(SmcError::Io(std::io::Error::last_os_error()));
    }
    Ok(())
}

pub(crate) fn thaw(pid: u32) -> Result<()> {
    let raw_pid =
        i32::try_from(pid).map_err(|_| SmcError::Runtime(format!("invalid pid {pid}")))?;
    // SAFETY: Sending SIGCONT resumes a previously stopped process.
    let rc = unsafe { libc::kill(raw_pid, libc::SIGCONT) };
    if rc != 0 {
        return Err(SmcError::Io(std::io::Error::last_os_error()));
    }
    Ok(())
}

pub(crate) fn is_frozen(pid: u32) -> Result<bool> {
    let stat = fs::read_to_string(format!("/proc/{pid}/stat"))
        .map_err(|e| SmcError::Runtime(format!("cannot read /proc/{pid}/stat: {e}")))?;
    // Field 3 (after the last ')') is the single-character process state; 'T' = stopped.
    let state = stat
        .rsplit_once(')')
        .and_then(|(_, rest)| rest.split_whitespace().next())
        .unwrap_or("");
    Ok(state == "T" || state == "t")
}
