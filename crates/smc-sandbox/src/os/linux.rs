use crate::{new_session_id, CagedProcess, SandboxRuntimeConfig};
use landlock::{
    path_beneath_rules, Access, AccessFs, AccessNet, NetPort, Ruleset, RulesetAttr,
    RulesetCreatedAttr, ABI,
};
use smc_core::{
    probe_host_capabilities, CagedChild, EnforcementTier, Result, SandboxCapabilities, SmcError,
    SpawnSpec,
};
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Command};

pub(crate) fn probe_capabilities() -> SandboxCapabilities {
    let doc = probe_host_capabilities();
    let landlock = doc
        .capabilities
        .iter()
        .any(|c| c.name == "linux_landlock" && c.available);
    let seccomp = doc
        .capabilities
        .iter()
        .any(|c| c.name == "linux_seccomp" && c.available);

    SandboxCapabilities {
        os: doc.os,
        arch: doc.arch,
        tier: doc.enforcement_tier,
        filesystem_isolation: landlock,
        syscall_filtering: seccomp,
        process_group_kill: true,
        notes: vec![
            "Linux rootless Landlock LSM + PR_SET_NO_NEW_PRIVS + process-group isolation".into(),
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

fn build_caged_command(cfg: &SandboxRuntimeConfig, spec: &SpawnSpec) -> Command {
    let read_paths = collect_read_paths(cfg);
    let write_paths = collect_write_paths(cfg);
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

    let proxy_port = cfg.proxy_port;

    // SAFETY: `pre_exec` runs in the forked child before `execve`. We invoke only
    // async-signal-safe / Linux kernel syscalls (`setpgid`, `setrlimit`, `prctl`,
    // and Landlock `landlock_create_ruleset`/`add_rule`/`restrict_self`) using
    // pre-collected paths owned by the closure.
    unsafe {
        cmd.pre_exec(move || {
            // 1. Place child in its own process group so kill_tree terminates all descendants.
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

            // 3. Enforce PR_SET_NO_NEW_PRIVS (required for unprivileged Landlock/seccomp).
            if libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0 {
                return Err(std::io::Error::last_os_error());
            }

            // 4. Enforce Landlock LSM filesystem allowlist + V4+ TCP proxy-port confinement.
            let abi = ABI::V5;
            let base = Ruleset::default().handle_access(AccessFs::from_all(abi));
            let base = if proxy_port.is_some() {
                base.and_then(|r| r.handle_access(AccessNet::ConnectTcp))
            } else {
                base
            };
            if let Ok(ruleset) = base.and_then(|r| r.create()) {
                let mut ruleset = ruleset
                    .add_rules(path_beneath_rules(&read_paths, AccessFs::from_read(abi)))
                    .and_then(|r| {
                        r.add_rules(path_beneath_rules(&write_paths, AccessFs::from_all(abi)))
                    });
                if let Some(port) = proxy_port {
                    ruleset =
                        ruleset.and_then(|r| r.add_rule(NetPort::new(port, AccessNet::ConnectTcp)));
                }
                if let Ok(r) = ruleset {
                    let _ = r.restrict_self();
                }
            }

            Ok(())
        });
    }

    cmd
}

fn spawn_child(cfg: &SandboxRuntimeConfig, spec: &SpawnSpec) -> Result<Child> {
    let mut cmd = build_caged_command(cfg, spec);
    cmd.spawn().map_err(|e| {
        SmcError::Runtime(format!("failed to spawn '{}': {e}", spec.program.display()))
    })
}

pub(crate) fn spawn_process(cfg: &SandboxRuntimeConfig, spec: &SpawnSpec) -> Result<CagedProcess> {
    let caps = probe_capabilities();
    if !caps.filesystem_isolation && !cfg.allow_degraded {
        return Err(SmcError::SandboxViolation(
            "Linux Landlock LSM is unavailable on this kernel; pass --allow-degraded to run without filesystem isolation".into(),
        ));
    }
    let child = spawn_child(cfg, spec)?;
    let info = CagedChild {
        pid: child.id(),
        session_id: new_session_id(),
        tier: if caps.filesystem_isolation {
            EnforcementTier::HardKernel
        } else {
            EnforcementTier::ProxyGuarded
        },
    };
    Ok(CagedProcess::new(info, child))
}

pub(crate) fn kill_tree(child: &CagedChild) -> Result<()> {
    let pgid = i32::try_from(child.pid)
        .map_err(|_| SmcError::Runtime(format!("invalid pid {}", child.pid)))?;
    // SAFETY: Sending SIGKILL to the child's dedicated process group (`-pgid`)
    // created via `setpgid(0, 0)` terminates the child and all its descendants.
    let rc = unsafe { libc::kill(-pgid, libc::SIGKILL) };
    if rc != 0 {
        let err = std::io::Error::last_os_error();
        if err.raw_os_error() != Some(libc::ESRCH) {
            return Err(SmcError::Io(err));
        }
    }
    Ok(())
}
