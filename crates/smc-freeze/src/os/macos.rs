use smc_core::{Result, SmcError};
use std::process::Command;

fn validate_target_pid(pid: u32) -> Result<i32> {
    if pid <= 1 || pid == std::process::id() {
        return Err(SmcError::Policy(format!(
            "refusing to signal protected or self PID {pid}"
        )));
    }
    i32::try_from(pid).map_err(|_| SmcError::Runtime(format!("invalid pid {pid}")))
}

pub(crate) fn freeze(pid: u32) -> Result<()> {
    let raw_pid = validate_target_pid(pid)?;
    // SAFETY: Sending SIGSTOP to a validated non-system target PID pauses its execution.
    let rc = unsafe { libc::kill(raw_pid, libc::SIGSTOP) };
    if rc != 0 {
        return Err(SmcError::Io(std::io::Error::last_os_error()));
    }
    Ok(())
}

pub(crate) fn thaw(pid: u32) -> Result<()> {
    let raw_pid = validate_target_pid(pid)?;
    // SAFETY: Sending SIGCONT to a validated non-system target PID resumes execution.
    let rc = unsafe { libc::kill(raw_pid, libc::SIGCONT) };
    if rc != 0 {
        return Err(SmcError::Io(std::io::Error::last_os_error()));
    }
    Ok(())
}

pub(crate) fn is_frozen(pid: u32) -> Result<bool> {
    let raw_pid = validate_target_pid(pid)?;
    // SAFETY: Signal 0 checks whether the PID exists and is signalable.
    let alive = unsafe { libc::kill(raw_pid, 0) } == 0;
    if !alive {
        return Ok(false);
    }
    // Query real OS process state via `ps -o state= -p <pid>` ('T' = stopped) so cross-process CLI works accurately.
    let out = Command::new("/bin/ps")
        .args(["-o", "state=", "-p", &pid.to_string()])
        .output()
        .map_err(|e| SmcError::Runtime(format!("failed to query process state via ps: {e}")))?;
    if !out.status.success() {
        return Ok(false);
    }
    let state = String::from_utf8_lossy(&out.stdout);
    Ok(state.trim().starts_with('T'))
}
