use crate::traits::EnforcementTier;
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CapabilityStatus {
    pub name: String,
    pub available: bool,
    pub detail: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DoctorReport {
    pub os: String,
    pub arch: String,
    pub os_family: String,
    pub enforcement_tier: EnforcementTier,
    pub capabilities: Vec<CapabilityStatus>,
}

#[must_use]
pub fn probe_host_capabilities() -> DoctorReport {
    #[cfg(target_os = "linux")]
    {
        probe_linux()
    }
    #[cfg(target_os = "macos")]
    {
        probe_macos()
    }
    #[cfg(target_os = "windows")]
    {
        probe_windows()
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos", target_os = "windows")))]
    {
        DoctorReport {
            os: std::env::consts::OS.to_string(),
            arch: std::env::consts::ARCH.to_string(),
            os_family: std::env::consts::FAMILY.to_string(),
            enforcement_tier: EnforcementTier::ProxyGuarded,
            capabilities: vec![CapabilityStatus {
                name: "os_sandbox".into(),
                available: false,
                detail: "Unsupported OS; proxy-guarded mode only".into(),
            }],
        }
    }
}

#[cfg(target_os = "linux")]
fn probe_linux() -> DoctorReport {
    use std::fs;
    use std::path::Path;

    let lsm = fs::read_to_string("/sys/kernel/security/lsm").unwrap_or_default();
    let landlock_ok = lsm.split(',').any(|s| s.trim() == "landlock");

    let proc_status = fs::read_to_string("/proc/self/status").unwrap_or_default();
    let seccomp_ok = proc_status.lines().any(|l| l.starts_with("Seccomp:"));

    let userns_ok = match fs::read_to_string("/proc/sys/kernel/unprivileged_userns_clone") {
        Ok(v) => v.trim() == "1",
        Err(_) => Path::new("/proc/self/ns/user").exists(),
    };

    let cgroups_v2_ok = Path::new("/sys/fs/cgroup/cgroup.controllers").exists();

    let mounts = fs::read_to_string("/proc/self/mounts").unwrap_or_default();
    let cow_reflink_fs = mounts.lines().any(|l| {
        let mut parts = l.split_whitespace();
        let _dev = parts.next();
        let _mnt = parts.next();
        matches!(parts.next(), Some("btrfs" | "xfs" | "bcachefs"))
    });

    let tier = if landlock_ok && seccomp_ok {
        EnforcementTier::HardKernel
    } else if landlock_ok || seccomp_ok || userns_ok {
        EnforcementTier::OsProfile
    } else {
        EnforcementTier::ProxyGuarded
    };

    let capabilities = vec![
        CapabilityStatus {
            name: "linux_landlock".into(),
            available: landlock_ok,
            detail: if landlock_ok {
                "Landlock LSM active in /sys/kernel/security/lsm".into()
            } else {
                "Landlock LSM not listed in /sys/kernel/security/lsm".into()
            },
        },
        CapabilityStatus {
            name: "linux_seccomp".into(),
            available: seccomp_ok,
            detail: if seccomp_ok {
                "seccomp-bpf supported by kernel".into()
            } else {
                "seccomp not detected in /proc/self/status".into()
            },
        },
        CapabilityStatus {
            name: "linux_userns".into(),
            available: userns_ok,
            detail: if userns_ok {
                "Rootless user namespaces available".into()
            } else {
                "Unprivileged user namespaces disabled by sysctl".into()
            },
        },
        CapabilityStatus {
            name: "linux_cgroups_v2".into(),
            available: cgroups_v2_ok,
            detail: if cgroups_v2_ok {
                "Unified cgroups v2 hierarchy mounted (freeze supported)".into()
            } else {
                "cgroups v2 not mounted; will use rootless SIGSTOP freeze".into()
            },
        },
        CapabilityStatus {
            name: "cow_snapshots".into(),
            available: true,
            detail: if cow_reflink_fs {
                "Zero-copy FICLONE reflink filesystem detected (plus BLAKE3 hardlink fallback)"
                    .into()
            } else {
                "Portable BLAKE3 content-addressed hardlink CoW snapshots ready".into()
            },
        },
    ];

    DoctorReport {
        os: "linux".into(),
        arch: std::env::consts::ARCH.into(),
        os_family: std::env::consts::FAMILY.into(),
        enforcement_tier: tier,
        capabilities,
    }
}

#[cfg(target_os = "macos")]
fn probe_macos() -> DoctorReport {
    use std::path::Path;

    let seatbelt_ok = Path::new("/usr/bin/sandbox-exec").exists();
    let keychain_ok = Path::new("/usr/bin/security").exists();

    let tier = if seatbelt_ok {
        EnforcementTier::OsProfile
    } else {
        EnforcementTier::ProxyGuarded
    };

    DoctorReport {
        os: "macos".into(),
        arch: std::env::consts::ARCH.into(),
        os_family: std::env::consts::FAMILY.into(),
        enforcement_tier: tier,
        capabilities: vec![
            CapabilityStatus {
                name: "macos_seatbelt".into(),
                available: seatbelt_ok,
                detail: if seatbelt_ok {
                    "Apple Seatbelt (/usr/bin/sandbox-exec) available".into()
                } else {
                    "sandbox-exec not found".into()
                },
            },
            CapabilityStatus {
                name: "macos_apfs_clonefile".into(),
                available: true,
                detail: "APFS zero-copy clonefile + BLAKE3 fallback ready".into(),
            },
            CapabilityStatus {
                name: "macos_process_freeze".into(),
                available: true,
                detail: "POSIX SIGSTOP/SIGCONT process-group freeze ready".into(),
            },
            CapabilityStatus {
                name: "macos_keychain".into(),
                available: keychain_ok,
                detail: if keychain_ok {
                    "macOS Keychain CLI/API available".into()
                } else {
                    "Keychain binary not found; Argon2id local vault available".into()
                },
            },
        ],
    }
}

#[cfg(target_os = "windows")]
fn probe_windows() -> DoctorReport {
    DoctorReport {
        os: "windows".into(),
        arch: std::env::consts::ARCH.into(),
        os_family: std::env::consts::FAMILY.into(),
        enforcement_tier: EnforcementTier::OsProfile,
        capabilities: vec![
            CapabilityStatus {
                name: "windows_job_objects".into(),
                available: true,
                detail: "Win32 Job Objects (KILL_ON_JOB_CLOSE + resource caps) available".into(),
            },
            CapabilityStatus {
                name: "windows_appcontainer".into(),
                available: true,
                detail: "Windows AppContainer / Restricted Token API available".into(),
            },
            CapabilityStatus {
                name: "windows_dpapi".into(),
                available: true,
                detail: "Windows DPAPI user-scoped vault sealing available".into(),
            },
            CapabilityStatus {
                name: "windows_cow_snapshots".into(),
                available: true,
                detail: "NTFS BLAKE3 content-addressed hardlink snapshots ready".into(),
            },
            CapabilityStatus {
                name: "windows_process_freeze".into(),
                available: true,
                detail: "NtSuspendProcess + WorkingSet trim freeze ready".into(),
            },
        ],
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn host_probe_returns_non_empty_capabilities() {
        let report = probe_host_capabilities();
        assert!(!report.os.is_empty());
        assert!(!report.arch.is_empty());
        assert!(!report.capabilities.is_empty());
    }
}
