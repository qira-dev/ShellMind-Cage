use crate::{new_session_id, CagedProcess, SandboxRuntimeConfig};
use smc_core::{
    probe_host_capabilities, CagedChild, EnforcementTier, Result, SandboxCapabilities, SmcError,
    SpawnSpec,
};
use std::collections::HashMap;
use std::mem;
use std::os::windows::io::AsRawHandle;
use std::os::windows::process::CommandExt;
use std::process::{Child, Command};
use std::ptr;
use std::sync::{Mutex, OnceLock};
use windows_sys::Win32::Foundation::{CloseHandle, FreeLibrary, HANDLE};
use windows_sys::Win32::System::JobObjects::{
    AssignProcessToJobObject, CreateJobObjectW, JobObjectBasicUIRestrictions,
    JobObjectExtendedLimitInformation, SetInformationJobObject, TerminateJobObject,
    JOBOBJECT_BASIC_UI_RESTRICTIONS, JOBOBJECT_EXTENDED_LIMIT_INFORMATION,
    JOB_OBJECT_LIMIT_ACTIVE_PROCESS, JOB_OBJECT_LIMIT_DIE_ON_UNHANDLED_EXCEPTION,
    JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE, JOB_OBJECT_LIMIT_PROCESS_MEMORY,
    JOB_OBJECT_UILIMIT_GLOBALATOMS, JOB_OBJECT_UILIMIT_READCLIPBOARD,
    JOB_OBJECT_UILIMIT_WRITECLIPBOARD,
};
use windows_sys::Win32::System::LibraryLoader::{GetModuleHandleA, GetProcAddress, LoadLibraryA};

const CREATE_SUSPENDED: u32 = 0x0000_0004;
type NtResumeProcessFn = unsafe extern "system" fn(HANDLE) -> i32;

fn appcontainer_api_available() -> bool {
    // SAFETY: Probing whether `userenv.dll` exports `DeriveAppContainerSidFromAppContainerName`
    // and releasing the module refcount with `FreeLibrary`.
    unsafe {
        let module = LoadLibraryA(c"userenv.dll".as_ptr().cast());
        if module.is_null() {
            return false;
        }
        let found = GetProcAddress(
            module,
            c"DeriveAppContainerSidFromAppContainerName".as_ptr().cast(),
        )
        .is_some();
        let _ = FreeLibrary(module);
        found
    }
}

fn resolve_nt_resume() -> Option<NtResumeProcessFn> {
    // SAFETY: `ntdll.dll` is always loaded in every Win32 process.
    unsafe {
        let hmod = GetModuleHandleA(c"ntdll.dll".as_ptr().cast::<u8>());
        if hmod.is_null() {
            return None;
        }
        let proc = GetProcAddress(hmod, c"NtResumeProcess".as_ptr().cast::<u8>())?;
        Some(std::mem::transmute::<
            unsafe extern "system" fn() -> isize,
            NtResumeProcessFn,
        >(proc))
    }
}

fn job_registry() -> &'static Mutex<HashMap<u32, isize>> {
    static REG: OnceLock<Mutex<HashMap<u32, isize>>> = OnceLock::new();
    REG.get_or_init(|| Mutex::new(HashMap::new()))
}

pub(crate) fn probe_capabilities() -> SandboxCapabilities {
    let doc = probe_host_capabilities();
    let appcontainer = appcontainer_api_available();
    SandboxCapabilities {
        os: doc.os,
        arch: doc.arch,
        tier: EnforcementTier::OsProfile,
        filesystem_isolation: false,
        syscall_filtering: false,
        process_group_kill: true,
        notes: vec![format!(
            "Windows Job Object (KILL_ON_JOB_CLOSE + UI/Clipboard isolation + memory/PID caps; FS AppContainer not yet enforced, OS API present={appcontainer})"
        )],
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
    let mut flags =
        JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE | JOB_OBJECT_LIMIT_DIE_ON_UNHANDLED_EXCEPTION;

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

    // Best-effort UI isolation: block clipboard snooping & global atom leakage from caged children
    let ui_info = JOBOBJECT_BASIC_UI_RESTRICTIONS {
        UIRestrictionsClass: JOB_OBJECT_UILIMIT_READCLIPBOARD
            | JOB_OBJECT_UILIMIT_WRITECLIPBOARD
            | JOB_OBJECT_UILIMIT_GLOBALATOMS,
    };
    // SAFETY: `job` is a valid Job Object handle and `ui_info` matches `JobObjectBasicUIRestrictions`.
    unsafe {
        let _ = SetInformationJobObject(
            job,
            JobObjectBasicUIRestrictions,
            ptr::addr_of!(ui_info).cast(),
            mem::size_of::<JOBOBJECT_BASIC_UI_RESTRICTIONS>() as u32,
        );
    }

    Ok(job)
}

fn spawn_with_job(cfg: &SandboxRuntimeConfig, spec: &SpawnSpec) -> Result<(Child, HANDLE)> {
    let job = create_configured_job(cfg, spec)?;
    let nt_resume = resolve_nt_resume();

    let mut cmd = Command::new(&spec.program);
    cmd.args(&spec.args);
    cmd.current_dir(&spec.workspace);
    for k in &spec.remove_env {
        cmd.env_remove(k);
    }
    for (k, v) in &spec.env {
        cmd.env(k, v);
    }
    // Spawn suspended when NtResumeProcess is available so AssignProcessToJobObject
    // executes before the child runs a single instruction (closes post-spawn escape race).
    if nt_resume.is_some() {
        cmd.creation_flags(CREATE_SUSPENDED);
    }

    let mut child = cmd.spawn().map_err(|e| {
        // SAFETY: Closing job handle if child spawn fails.
        unsafe { CloseHandle(job) };
        SmcError::Runtime(format!("failed to spawn '{}': {e}", spec.program.display()))
    })?;

    let proc_handle = child.as_raw_handle() as HANDLE;
    // SAFETY: Both `job` and `proc_handle` are valid OS handles owned by this process.
    let assigned = unsafe { AssignProcessToJobObject(job, proc_handle) };

    if let Some(resume_fn) = nt_resume {
        // SAFETY: Resumes the child process created with `CREATE_SUSPENDED`.
        let status = unsafe { resume_fn(proc_handle) };
        if status != 0 {
            let _ = child.kill();
            unsafe { CloseHandle(job) };
            return Err(SmcError::Runtime(format!(
                "NtResumeProcess failed with NTSTATUS 0x{status:08x}"
            )));
        }
    }

    if assigned == 0 {
        // SAFETY: Closing unused job handle.
        unsafe { CloseHandle(job) };
        return Ok((child, ptr::null_mut()));
    }

    Ok((child, job))
}

pub(crate) fn spawn_process(cfg: &SandboxRuntimeConfig, spec: &SpawnSpec) -> Result<CagedProcess> {
    let (child, job) = spawn_with_job(cfg, spec)?;
    let pid = child.id();
    let job_attached = !job.is_null();
    if job_attached {
        if let Ok(mut reg) = job_registry().lock() {
            reg.insert(pid, job as isize);
        }
    }
    let info = CagedChild {
        pid,
        session_id: new_session_id(),
        tier: if job_attached {
            EnforcementTier::OsProfile
        } else {
            EnforcementTier::ProxyGuarded
        },
    };
    Ok(CagedProcess::new(info, child))
}

/// Release the Job Object handle cleanly on normal process exit (prevents kernel handle leaks
/// and stale-PID reuse collisions).
pub(crate) fn cleanup_child(child: &CagedChild) {
    let job_opt = job_registry()
        .lock()
        .ok()
        .and_then(|mut reg| reg.remove(&child.pid));
    if let Some(raw_job) = job_opt {
        let job = raw_job as HANDLE;
        // SAFETY: `job` is a valid Job Object handle stored by `spawn_process`.
        unsafe {
            CloseHandle(job);
        }
    }
}

pub(crate) fn kill_tree(child: &CagedChild) -> Result<()> {
    let job_opt = job_registry()
        .lock()
        .ok()
        .and_then(|mut reg| reg.remove(&child.pid));

    if let Some(raw_job) = job_opt {
        let job = raw_job as HANDLE;
        // SAFETY: `job` is a valid Job Object handle stored by `spawn_process`.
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
