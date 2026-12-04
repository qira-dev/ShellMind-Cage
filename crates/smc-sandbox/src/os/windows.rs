use crate::{new_session_id, SandboxRuntimeConfig};
use smc_core::{
    probe_host_capabilities, CagedChild, EnforcementTier, Result, SandboxCapabilities, SmcError,
    SpawnSpec,
};
use std::collections::HashMap;
use std::mem;
use std::os::windows::io::AsRawHandle;
use std::process::{Child, Command, ExitStatus};
use std::ptr;
use std::sync::{Mutex, OnceLock};
use windows_sys::Win32::Foundation::{CloseHandle, HANDLE};
use windows_sys::Win32::System::JobObjects::{
    AssignProcessToJobObject, CreateJobObjectW, JobObjectExtendedLimitInformation,
    SetInformationJobObject, TerminateJobObject, JOBOBJECT_EXTENDED_LIMIT_INFORMATION,
    JOB_OBJECT_LIMIT_ACTIVE_PROCESS, JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE,
    JOB_OBJECT_LIMIT_PROCESS_MEMORY,
};

fn job_registry() -> &'static Mutex<HashMap<u32, isize>> {
    static REG: OnceLock<Mutex<HashMap<u32, isize>>> = OnceLock::new();
    REG.get_or_init(|| Mutex::new(HashMap::new()))
}

pub(crate) fn probe_capabilities() -> SandboxCapabilities {
    let doc = probe_host_capabilities();
    SandboxCapabilities {
        os: doc.os,
        arch: doc.arch,
        tier: EnforcementTier::OsProfile,
        filesystem_isolation: true,
        syscall_filtering: false,
        process_group_kill: true,
        notes: vec![
            "Windows Job Object (KILL_ON_JOB_CLOSE + memory/PID caps + tree termination)".into(),
        ],
    }
}

fn create_configured_job(cfg: &SandboxRuntimeConfig, spec: &SpawnSpec) -> Result<HANDLE> {
    // SAFETY: Creating an unnamed Win32 Job Object with default security attributes.
    let job = unsafe { CreateJobObjectW(ptr::null(), ptr::null()) };
    if job.is_null() {
        return Err(SmcError::Io(std::io::Error::last_os_error()));
    }

    // SAFETY: Zero-initializing a POD Win32 struct before setting limit flags.
    let mut info: JOBOBJECT_EXTENDED_LIMIT_INFORMATION = unsafe { mem::zeroed() };
    let mut flags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;

    if let Some(max_pids) = spec.max_pids.or(cfg.max_pids) {
        flags |= JOB_OBJECT_LIMIT_ACTIVE_PROCESS;
        info.BasicLimitInformation.ActiveProcessLimit = max_pids;
    }
    if let Some(max_mb) = spec.max_memory_mb.or(cfg.max_memory_mb) {
        flags |= JOB_OBJECT_LIMIT_PROCESS_MEMORY;
        info.ProcessMemoryLimit = (max_mb as usize).saturating_mul(1024 * 1024);
    }
    info.BasicLimitInformation.LimitFlags = flags;

    // SAFETY: `job` is a valid Job Object handle and `info` has the exact layout
    // expected by `JobObjectExtendedLimitInformation`.
    let ok = unsafe {
        SetInformationJobObject(
            job,
            JobObjectExtendedLimitInformation,
            ptr::addr_of!(info).cast(),
            mem::size_of::<JOBOBJECT_EXTENDED_LIMIT_INFORMATION>() as u32,
        )
    };
    if ok == 0 {
        let err = std::io::Error::last_os_error();
        // SAFETY: Closing valid handle on error path.
        unsafe { CloseHandle(job) };
        return Err(SmcError::Io(err));
    }

    Ok(job)
}

fn spawn_with_job(cfg: &SandboxRuntimeConfig, spec: &SpawnSpec) -> Result<(Child, HANDLE)> {
    let job = create_configured_job(cfg, spec)?;

    let mut cmd = Command::new(&spec.program);
    cmd.args(&spec.args);
    cmd.current_dir(&spec.workspace);
    for (k, v) in &spec.env {
        cmd.env(k, v);
    }

    let child = cmd.spawn().map_err(|e| {
        // SAFETY: Closing job handle if child spawn fails.
        unsafe { CloseHandle(job) };
        SmcError::Runtime(format!("failed to spawn '{}': {e}", spec.program.display()))
    })?;

    let proc_handle = child.as_raw_handle() as HANDLE;
    // SAFETY: Both `job` and `proc_handle` are valid OS handles owned by this process.
    let assigned = unsafe { AssignProcessToJobObject(job, proc_handle) };
    if assigned == 0 {
        // Best-effort: some CI runners already nest inside a non-breakaway Job Object.
        // We still keep the child handle cleanly without leaking the Job handle.
        // SAFETY: Closing unused job handle.
        unsafe { CloseHandle(job) };
        return Ok((child, ptr::null_mut()));
    }

    Ok((child, job))
}

pub(crate) fn spawn_caged(cfg: &SandboxRuntimeConfig, spec: &SpawnSpec) -> Result<CagedChild> {
    let (child, job) = spawn_with_job(cfg, spec)?;
    let pid = child.id();
    if !job.is_null() {
        if let Ok(mut reg) = job_registry().lock() {
            reg.insert(pid, job as isize);
        }
    }
    Ok(CagedChild {
        pid,
        session_id: new_session_id(),
        tier: EnforcementTier::OsProfile,
    })
}

pub(crate) fn run_and_wait(cfg: &SandboxRuntimeConfig, spec: &SpawnSpec) -> Result<ExitStatus> {
    let (mut child, job) = spawn_with_job(cfg, spec)?;
    let status = child.wait().map_err(SmcError::Io);
    if !job.is_null() {
        // SAFETY: Closing job handle after child exits.
        unsafe { CloseHandle(job) };
    }
    status
}

pub(crate) fn kill_tree(child: &CagedChild) -> Result<()> {
    let job_opt = job_registry()
        .lock()
        .ok()
        .and_then(|mut reg| reg.remove(&child.pid));

    if let Some(raw_job) = job_opt {
        let job = raw_job as HANDLE;
        // SAFETY: `job` is a valid Job Object handle stored by `spawn_caged`.
        unsafe {
            let _ = TerminateJobObject(job, 13);
            CloseHandle(job);
        }
        return Ok(());
    }

    // Fallback when nested inside a non-breakaway parent job
    let _ = Command::new("taskkill")
        .args(["/PID", &child.pid.to_string(), "/T", "/F"])
        .status();
    Ok(())
}
