use crate::{new_session_id, CagedProcess, SandboxRuntimeConfig};
use landlock::{
    path_beneath_rules, Access, AccessFs, AccessNet, NetPort, Ruleset, RulesetAttr, RulesetCreated,
    RulesetCreatedAttr, ABI,
};
use smc_core::{
    probe_host_capabilities, CagedChild, EnforcementTier, Result, SandboxCapabilities, SmcError,
    SpawnSpec,
};
use std::os::fd::{AsRawFd, OwnedFd};
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Command};

pub(crate) fn probe_capabilities() -> SandboxCapabilities {
    let doc = probe_host_capabilities();
    let landlock = doc
        .capabilities
        .iter()
        .any(|c| c.name == "linux_landlock" && c.available);

    SandboxCapabilities {
        os: doc.os,
        arch: doc.arch,
        tier: doc.enforcement_tier,
        filesystem_isolation: landlock,
        // Honest reporting: smc currently enforces Landlock LSM + PR_SET_NO_NEW_PRIVS (not seccomp-bpf).
        syscall_filtering: false,
        process_group_kill: true,
        notes: vec![
            "Linux rootless Landlock LSM (pre-fork ruleset FD, async-signal-safe pre_exec) + PR_SET_NO_NEW_PRIVS + process-group isolation".into(),
        ],
    }
}

fn collect_read_paths(cfg: &SandboxRuntimeConfig) -> Vec<PathBuf> {
    let mut paths = vec![
        PathBuf::from("/usr"),
        PathBuf::from("/lib"),
        PathBuf::from("/lib64"),
        PathBuf::from("/bin"),
        PathBuf::from("/sbin"),
        PathBuf::from("/etc/ld.so.cache"),
        PathBuf::from("/etc/ld.so.conf"),
        PathBuf::from("/etc/ld.so.conf.d"),
        PathBuf::from("/etc/alternatives"),
        PathBuf::from("/etc/ssl/certs"),
        PathBuf::from("/etc/nsswitch.conf"),
        PathBuf::from("/etc/resolv.conf"),
        PathBuf::from("/etc/hosts"),
        PathBuf::from("/proc/self"),
        PathBuf::from("/dev/null"),
        PathBuf::from("/dev/urandom"),
        PathBuf::from("/dev/zero"),
        cfg.workspace.clone(),
    ];
    for p in &cfg.allow_read {
        if !paths.contains(p) {
            paths.push(p.clone());
        }
    }
    paths
        .into_iter()
        .filter(|p| p.exists() && !is_denied(p, &cfg.deny_paths))
        .collect()
}

fn collect_write_paths(cfg: &SandboxRuntimeConfig) -> Vec<PathBuf> {
    let mut paths = vec![PathBuf::from("/dev/null"), cfg.workspace.clone()];
    for p in &cfg.allow_write {
        if !paths.contains(p) {
            paths.push(p.clone());
        }
    }
    paths
        .into_iter()
        .filter(|p| p.exists() && !is_denied(p, &cfg.deny_paths))
        .collect()
}

fn is_denied(candidate: &Path, deny_paths: &[PathBuf]) -> bool {
    deny_paths.iter().any(|d| candidate.starts_with(d))
}

fn warn_on_nested_deny_paths(cfg: &SandboxRuntimeConfig) {
    for d in &cfg.deny_paths {
        if d.starts_with(&cfg.workspace) {
            eprintln!(
                "[smc] warning: deny_path '{}' is inside allowed workspace '{}'; Linux Landlock is allowlist-only and cannot subtract subpaths inside an allowed parent directory",
                d.display(),
                cfg.workspace.display()
            );
        }
    }
}

/// Build the Landlock ruleset in the parent process BEFORE `fork()` so `pre_exec`
/// performs zero heap allocations and zero file opens (100% async-signal-safe).
fn build_landlock_ruleset(cfg: &SandboxRuntimeConfig) -> Result<Option<RulesetCreated>> {
    let read_paths = collect_read_paths(cfg);
    let write_paths = collect_write_paths(cfg);
    let abi = ABI::V5;

    let base = Ruleset::default().handle_access(AccessFs::from_all(abi));
    let base = if cfg.proxy_port.is_some() {
        base.and_then(|r| r.handle_access(AccessNet::ConnectTcp))
    } else {
        base
    };

    let created = match base.and_then(|r| r.create()) {
        Ok(r) => r,
        Err(e) => {
            if cfg.allow_degraded {
                return Ok(None);
            }
            return Err(SmcError::SandboxViolation(format!(
                "failed to create Linux Landlock ruleset (pass --allow-degraded to bypass): {e}"
            )));
        }
    };

    let mut ruleset = created
        .add_rules(path_beneath_rules(&read_paths, AccessFs::from_read(abi)))
        .and_then(|r| r.add_rules(path_beneath_rules(&write_paths, AccessFs::from_all(abi))));

    if let Some(port) = cfg.proxy_port {
        ruleset = ruleset.and_then(|r| r.add_rule(NetPort::new(port, AccessNet::ConnectTcp)));
    }

    match ruleset {
        Ok(r) => Ok(Some(r)),
        Err(e) => {
            if cfg.allow_degraded {
                Ok(None)
            } else {
                Err(SmcError::SandboxViolation(format!(
                    "failed to populate Linux Landlock rules (pass --allow-degraded to bypass): {e}"
                )))
            }
        }
    }
}

fn spawn_child(cfg: &SandboxRuntimeConfig, spec: &SpawnSpec) -> Result<(Child, bool)> {
    warn_on_nested_deny_paths(cfg);

    // Pre-build Landlock ruleset FD in parent before fork()!
    // Keep `ruleset_fd_guard` alive until after `cmd.spawn()` returns so the FD stays open in `pre_exec`.
    let ruleset_fd_guard: Option<OwnedFd> =
        build_landlock_ruleset(cfg)?.and_then(Option::<OwnedFd>::from);
    let ruleset_fd: libc::c_int = ruleset_fd_guard
        .as_ref()
        .map(|fd| fd.as_raw_fd())
        .unwrap_or(-1);
    let landlock_active = ruleset_fd >= 0;
    let allow_degraded = cfg.allow_degraded;

    // Apply RLIMIT_AS only when explicitly opted in (prevents crashing V8/Node/Go/JVM virtual memory reservations)
    let max_mem_bytes = if cfg.enforce_rlimit_as {
        spec.max_memory_mb
            .or(cfg.max_memory_mb)
            .map(|mb| mb.saturating_mul(1024 * 1024))
    } else {
        None
    };

    let mut cmd = Command::new(&spec.program);
    cmd.args(&spec.args);
    cmd.current_dir(&spec.workspace);
    for k in &spec.remove_env {
        cmd.env_remove(k);
    }
    for (k, v) in &spec.env {
        cmd.env(k, v);
    }

    // SAFETY: `pre_exec` runs in the forked child before `execve`. Every call below
    // (`setpgid`, `setrlimit`, `prctl`, `syscall(SYS_landlock_restrict_self, ...)`) is
    // strictly async-signal-safe with ZERO heap allocations, ZERO mutexes, and ZERO file opens.
    unsafe {
        cmd.pre_exec(move || {
            // 1. Place child in its own process group so kill_tree terminates descendants.
            if libc::setpgid(0, 0) != 0 {
                return Err(std::io::Error::last_os_error());
            }

            // 2. Apply virtual address space limit if configured.
            if let Some(limit) = max_mem_bytes {
                let rlim = libc::rlimit {
                    rlim_cur: limit,
                    rlim_max: limit,
                };
                let _ = libc::setrlimit(libc::RLIMIT_AS, &rlim);
            }

            // 3. Enforce PR_SET_NO_NEW_PRIVS (required for unprivileged Landlock).
            if libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0 {
                return Err(std::io::Error::last_os_error());
            }

            // 4. Enforce pre-built Landlock LSM ruleset FD via raw syscall (fail-closed unless allow_degraded).
            if ruleset_fd >= 0 {
                let rc = libc::syscall(libc::SYS_landlock_restrict_self, ruleset_fd, 0usize);
                if rc != 0 && !allow_degraded {
                    return Err(std::io::Error::last_os_error());
                }
            }

            Ok(())
        });
    }

    let child = cmd.spawn().map_err(|e| {
        SmcError::Runtime(format!("failed to spawn '{}': {e}", spec.program.display()))
    })?;
    drop(ruleset_fd_guard);
    Ok((child, landlock_active))
}

pub(crate) fn spawn_process(cfg: &SandboxRuntimeConfig, spec: &SpawnSpec) -> Result<CagedProcess> {
    let caps = probe_capabilities();
    if !caps.filesystem_isolation && !cfg.allow_degraded {
        return Err(SmcError::SandboxViolation(
            "Linux Landlock LSM is unavailable on this kernel; pass --allow-degraded to run without filesystem isolation".into(),
        ));
    }
    let (child, landlock_active) = spawn_child(cfg, spec)?;
    let info = CagedChild {
        pid: child.id(),
        session_id: new_session_id(),
        tier: if landlock_active {
            EnforcementTier::HardKernel
        } else {
            EnforcementTier::ProxyGuarded
        },
    };
    Ok(CagedProcess::new(info, child))
}

pub(crate) fn cleanup_child(_child: &CagedChild) {}

pub(crate) fn kill_tree(child: &CagedChild) -> Result<()> {
    let pgid = i32::try_from(child.pid)
        .map_err(|_| SmcError::Runtime(format!("invalid pid {}", child.pid)))?;
    // SAFETY: Sending SIGKILL to the child's dedicated process group (`-pgid`)
    // created via `setpgid(0, 0)` terminates the child and all its process-group descendants.
    let rc = unsafe { libc::kill(-pgid, libc::SIGKILL) };
    if rc != 0 {
        let err = std::io::Error::last_os_error();
        if err.raw_os_error() != Some(libc::ESRCH) {
            return Err(SmcError::Io(err));
        }
    }
    Ok(())
}
