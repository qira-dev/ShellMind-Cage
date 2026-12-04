use smc_core::{Result, SmcError};
use std::collections::HashSet;
use std::sync::{Mutex, OnceLock};
use windows_sys::Win32::Foundation::{CloseHandle, HANDLE};
use windows_sys::Win32::System::LibraryLoader::{GetModuleHandleA, GetProcAddress};
use windows_sys::Win32::System::Threading::{
    OpenProcess, SetProcessWorkingSetSizeEx, PROCESS_SET_QUOTA, PROCESS_SUSPEND_RESUME,
};

type NtSuspendOrResumeFn = unsafe extern "system" fn(HANDLE) -> i32;

fn frozen_set() -> &'static Mutex<HashSet<u32>> {
    static SET: OnceLock<Mutex<HashSet<u32>>> = OnceLock::new();
    SET.get_or_init(|| Mutex::new(HashSet::new()))
}

fn resolve_ntdll_fn(name: &[u8]) -> Result<NtSuspendOrResumeFn> {
    // SAFETY: `ntdll.dll` is always loaded in every Win32 process; `name` is NUL-terminated.
    unsafe {
        let hmod = GetModuleHandleA(b"ntdll.dll\0".as_ptr());
        if hmod.is_null() {
            return Err(SmcError::Runtime("failed to locate ntdll.dll".into()));
        }
        let proc = GetProcAddress(hmod, name.as_ptr()).ok_or_else(|| {
            SmcError::Unsupported(format!(
                "ntdll export {:?} unavailable",
                String::from_utf8_lossy(name)
            ))
        })?;
        Ok(std::mem::transmute::<
            unsafe extern "system" fn() -> isize,
            NtSuspendOrResumeFn,
        >(proc))
    }
}

pub(crate) fn freeze(pid: u32) -> Result<()> {
    let nt_suspend = resolve_ntdll_fn(b"NtSuspendProcess\0")?;
    // SAFETY: Opens target process with suspend + quota rights, suspends it, trims working set, and closes handle.
    unsafe {
        let h = OpenProcess(PROCESS_SUSPEND_RESUME | PROCESS_SET_QUOTA, 0, pid);
        if h.is_null() {
            return Err(SmcError::Io(std::io::Error::last_os_error()));
        }
        let status = nt_suspend(h);
        // Best-effort working-set memory trim while frozen
        let _ = SetProcessWorkingSetSizeEx(h, usize::MAX, usize::MAX, 0);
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
    let nt_resume = resolve_ntdll_fn(b"NtResumeProcess\0")?;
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
