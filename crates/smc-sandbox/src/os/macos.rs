use crate::{new_session_id, CagedProcess, SandboxRuntimeConfig};
use smc_core::{
    probe_host_capabilities, CagedChild, EnforcementTier, Result, SandboxCapabilities, SmcError,
    SpawnSpec,
};
use std::os::unix::process::CommandExt;
use std::path::Path;
use std::process::{Child, Command};

pub(crate) fn probe_capabilities() -> SandboxCapabilities {
    let doc = probe_host_capabilities();
    let seatbelt = doc
        .capabilities
        .iter()
        .any(|c| c.name == "macos_seatbelt" && c.available);

    SandboxCapabilities {
        os: doc.os,
        arch: doc.arch,
        tier: if seatbelt {
            EnforcementTier::OsProfile
        } else {
            EnforcementTier::ProxyGuarded
        },
        filesystem_isolation: seatbelt,
        syscall_filtering: seatbelt,
        process_group_kill: true,
        notes: vec!["macOS Apple Seatbelt (SBPL) profile + process-group isolation".into()],
    }
}

fn escape_sbpl_path(p: &Path) -> String {
    let canonical = std::fs::canonicalize(p).unwrap_or_else(|_| p.to_path_buf());
    canonical
        .to_string_lossy()
        .replace('\\', "\\\\")
        .replace('"', "\\\"")
}

pub(crate) fn generate_sbpl_profile(cfg: &SandboxRuntimeConfig) -> String {
    let mut sbpl = String::from("(version 1)\n(allow default)\n(deny file-write*)\n");
    sbpl.push_str("(allow file-write* (literal \"/dev/null\"))\n");
    sbpl.push_str(&format!(
        "(allow file-write* (subpath \"{}\"))\n",
        escape_sbpl_path(&cfg.workspace)
    ));
    for w in &cfg.allow_write {
        sbpl.push_str(&format!(
            "(allow file-write* (subpath \"{}\"))\n",
            escape_sbpl_path(w)
        ));
    }
    for d in &cfg.deny_paths {
        let escaped = escape_sbpl_path(d);
        sbpl.push_str(&format!(
            "(deny file-read* (subpath \"{escaped}\"))\n(deny file-write* (subpath \"{escaped}\"))\n"
        ));
    }
    if let Ok(home) = std::env::var("HOME") {
        let keychains = Path::new(&home).join("Library/Keychains");
        let kc_esc = escape_sbpl_path(&keychains);
        sbpl.push_str(&format!(
            "(deny file-read* (subpath \"{kc_esc}\"))\n(deny file-write* (subpath \"{kc_esc}\"))\n"
        ));
    }
    if let Some(port) = cfg.proxy_port {
        sbpl.push_str(&format!(
            "(deny network-outbound)\n(allow network-outbound (remote tcp \"localhost:{port}\"))\n"
        ));
    } else if cfg.deny_network_outbound {
        sbpl.push_str(
            "(deny network-outbound)\n(allow network-outbound (local ip \"localhost:*\"))\n",
        );
    }
    sbpl
}

fn spawn_child(cfg: &SandboxRuntimeConfig, spec: &SpawnSpec) -> Result<Child> {
    let use_seatbelt = Path::new("/usr/bin/sandbox-exec").exists();
    let mut cmd = if use_seatbelt {
        let profile = generate_sbpl_profile(cfg);
        let mut c = Command::new("/usr/bin/sandbox-exec");
        c.arg("-p").arg(profile).arg(&spec.program).args(&spec.args);
        c
    } else {
        let mut c = Command::new(&spec.program);
        c.args(&spec.args);
        c
    };

    cmd.current_dir(&spec.workspace);
    for k in &spec.remove_env {
        cmd.env_remove(k);
    }
    for (k, v) in &spec.env {
        cmd.env(k, v);
    }

    // SAFETY: `setpgid(0, 0)` is async-signal-safe and places the child in a
    // dedicated process group so `kill_tree` cleanly terminates all descendants.
    unsafe {
        cmd.pre_exec(|| {
            if libc::setpgid(0, 0) != 0 {
                return Err(std::io::Error::last_os_error());
            }
            Ok(())
        });
    }

    cmd.spawn().map_err(|e| {
        SmcError::Runtime(format!("failed to spawn '{}': {e}", spec.program.display()))
    })
}

pub(crate) fn spawn_process(cfg: &SandboxRuntimeConfig, spec: &SpawnSpec) -> Result<CagedProcess> {
    let child = spawn_child(cfg, spec)?;
    let info = CagedChild {
        pid: child.id(),
        session_id: new_session_id(),
        tier: probe_capabilities().tier,
    };
    Ok(CagedProcess::new(info, child))
}

pub(crate) fn kill_tree(child: &CagedChild) -> Result<()> {
    let pgid = i32::try_from(child.pid)
        .map_err(|_| SmcError::Runtime(format!("invalid pid {}", child.pid)))?;
    // SAFETY: Sends SIGKILL to the dedicated child process group (`-pgid`).
    let rc = unsafe { libc::kill(-pgid, libc::SIGKILL) };
    if rc != 0 {
        let err = std::io::Error::last_os_error();
        if err.raw_os_error() != Some(libc::ESRCH) {
            return Err(SmcError::Io(err));
        }
    }
    Ok(())
}
