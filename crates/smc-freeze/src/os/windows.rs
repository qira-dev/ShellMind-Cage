use smc_core::{Result, SmcError};
use std::collections::HashSet;
use std::ffi::CStr;
use std::sync::{Mutex, OnceLock};
use windows_sys::Win32::Foundation::{CloseHandle, HANDLE};
use windows_sys::Win32::System::LibraryLoader::{GetModuleHandleA, GetProcAddress};
use windows_sys::Win32::System::Threading::{
    OpenProcess, SetProcessWorkingSetSize, PROCESS_SET_QUOTA, PROCESS_SUSPEND_RESUME,
};

type NtSuspendOrResumeFn = unsafe extern "system" fn(HANDLE) -> i32;

fn frozen_set() -> &'static Mutex<HashSet<u32>> {
    static SET: OnceLock<Mutex<HashSet<u32>>> = OnceLock::new();
    SET.get_or_init(|| Mutex::new(HashSet::new()))
}

fn resolve_ntdll_fn(name: &CStr) -> Result<NtSuspendOrResumeFn> {
    // SAFETY: `ntdll.dll` is loaded in every Win32 process and `name` is a valid C string.
    unsafe {
        let hmod = GetModuleHandleA(c"ntdll.dll".as_ptr().cast::<u8>());
        if hmod.is_null() {
            return Err(SmcError::Runtime("failed to locate ntdll.dll".into()));
        }
        let proc = GetProcAddress(hmod, name.as_ptr().cast::<u8>()).ok_or_else(|| {
            SmcError::Unsupported(format!(
                "ntdll export {:?} unavailable",
                name.to_string_lossy()
            ))
        })?;
        Ok(std::mem::transmute::<
            unsafe extern "system" fn() -> isize,
            NtSuspendOrResumeFn,
        >(proc))
    }
}

fn validate_target_pid(pid: u32) -> Result<()> {
    if pid <= 4 || pid == std::process::id() {
        return Err(SmcError::Policy(format!(
            "refusing to suspend/resume protected system or self PID {pid}"
        )));
    }
    Ok(())
}

pub(crate) fn freeze(pid: u32) -> Result<()> {
    validate_target_pid(pid)?;
    let nt_suspend = resolve_ntdll_fn(c"NtSuspendProcess")?;
    // SAFETY: Opens target process with suspend + quota rights, suspends it, trims working set, and closes handle.
    unsafe {
        let h = OpenProcess(PROCESS_SUSPEND_RESUME | PROCESS_SET_QUOTA, 0, pid);
        if h.is_null() {
            return Err(SmcError::Io(std::io::Error::last_os_error()));
        }
        let status = nt_suspend(h);
        let _ = SetProcessWorkingSetSize(h, usize::MAX, usize::MAX);
        CloseHandle(h);
        if status != 0 {
            return Err(SmcError::Runtime(format!(
                "NtSuspendProcess failed with NTSTATUS 0x{status:08x}"
            )));
        }
    }
    if let Ok(mut guard) = frozen_set().lock() {
        guard.insert(pid);
    }
    Ok(())
}

pub(crate) fn thaw(pid: u32) -> Result<()> {
    validate_target_pid(pid)?;
    let nt_resume = resolve_ntdll_fn(c"NtResumeProcess")?;
    // SAFETY: Opens target process with suspend/resume rights, resumes it, and closes handle.
    unsafe {
        let h = OpenProcess(PROCESS_SUSPEND_RESUME, 0, pid);
        if h.is_null() {
            return Err(SmcError::Io(std::io::Error::last_os_error()));
        }
        let status = nt_resume(h);
        CloseHandle(h);
        if status != 0 {
            return Err(SmcError::Runtime(format!(
                "NtResumeProcess failed with NTSTATUS 0x{status:08x}"
            )));
        }
    }
    if let Ok(mut guard) = frozen_set().lock() {
        guard.remove(&pid);
    }
    Ok(())
}

pub(crate) fn is_frozen(pid: u32) -> Result<bool> {
    Ok(frozen_set().lock().is_ok_and(|g| g.contains(&pid)))
}
