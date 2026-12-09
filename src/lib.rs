#![forbid(unsafe_code)]

mod hooks;
mod mcp_server;

use clap::{Parser, Subcommand, ValueEnum};
use serde_json::json;
use smc_audit::{AuditEventKind, AuditKeyStore, AuditReceipt, MerkleAuditLog};
use smc_canary::CanaryTrap;
use smc_core::{
    probe_host_capabilities, CagedChild, FreezeBackend, Result, SmcError, SmcPaths,
    SnapshotBackend, SnapshotId, SpawnSpec, EXIT_OK,
};
use smc_egress::{EgressProxy, EncryptedVault, LocalMitmCa, PhantomRegistry, ProxyConfig};
use smc_freeze::{NativeFreezer, WakeProxy, WakeProxyConfig};
use smc_governor::SessionGovernor;
use smc_mcp_guard::McpFirewall;
use smc_policy::{CagePolicy, PolicyPreset};
use smc_sandbox::{kill_tree_direct, NativeSandbox};
use smc_timetravel::{SessionPlayer, TimeTravelStore};
use smc_tui::{
    render_snapshot_text, run_sentinel_tui, ActiveSession, KillSwitch, SentinelEventFeed,
    SessionRegistry,
};
use std::collections::BTreeMap;
use std::fs;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::process;
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

#[derive(Debug, Parser)]
#[command(
    name = "smc",
    version,
    about = "ShellMind Cage — Cross-platform Zero-Trust AI Agent Sandbox, Secret Proxy, MCP Firewall, Time-Travel & Idle-Freeze Runtime"
)]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Debug, Clone, Copy, ValueEnum)]
enum PresetArg {
    Dev,
    Strict,
    Ci,
    Paranoid,
}

impl From<PresetArg> for PolicyPreset {
    fn from(value: PresetArg) -> Self {
        match value {
            PresetArg::Dev => Self::Dev,
            PresetArg::Strict => Self::Strict,
            PresetArg::Ci => Self::Ci,
            PresetArg::Paranoid => Self::Paranoid,
        }
    }
}

#[derive(Debug, Clone, Copy, ValueEnum)]
enum ExportFormat {
    Json,
    Markdown,
    Sarif,
}

#[derive(Debug, Clone, Copy, ValueEnum)]
enum WrapAgent {
    Claude,
    Codex,
    Cursor,
    Openclaw,
}

impl WrapAgent {
    fn binary_name(self) -> &'static str {
        match self {
            Self::Claude => "claude",
            Self::Codex => "codex",
            Self::Cursor => "cursor",
            Self::Openclaw => "openclaw",
        }
    }

    fn allowed_hosts(self) -> Vec<String> {
        match self {
            Self::Claude => vec!["api.anthropic.com".into(), "github.com".into()],
            Self::Codex => vec!["api.openai.com".into(), "github.com".into()],
            Self::Cursor => vec![
                "api2.cursor.sh".into(),
                "api.anthropic.com".into(),
                "api.openai.com".into(),
                "github.com".into(),
            ],
            Self::Openclaw => vec![
                "api.anthropic.com".into(),
                "api.openai.com".into(),
                "generativelanguage.googleapis.com".into(),
                "github.com".into(),
            ],
        }
    }
}

#[derive(Debug, Subcommand)]
enum Commands {
    /// Generate a canonical cage.toml policy file for this workspace
    Init {
        #[arg(long, value_enum, default_value_t = PresetArg::Dev)]
        preset: PresetArg,
        #[arg(short, long, default_value = "cage.toml")]
        output: PathBuf,
        #[arg(long)]
        force: bool,
    },

    /// Probe OS sandbox, CoW snapshot, process-freeze, and vault capabilities
    Doctor {
        #[arg(long)]
        json: bool,
    },

    /// Validate a cage.toml policy file (fail-closed)
    Policy {
        #[command(subcommand)]
        action: PolicyAction,
    },

    /// Execute a command or AI agent inside the OS-native zero-root sandbox
    Run {
        #[arg(short, long)]
        policy: Option<PathBuf>,
        #[arg(long, value_enum, default_value_t = PresetArg::Dev)]
        preset: PresetArg,
        #[arg(short, long)]
        workspace: Option<PathBuf>,
        #[arg(long)]
        checkpoint: bool,
        #[arg(long)]
        canary: bool,
        #[arg(long)]
        audit: Option<PathBuf>,
        /// Custom encrypted vault file path for phantom-token injection
        #[arg(long)]
        vault: Option<PathBuf>,
        /// Disable the auto-started local EgressProxy & MITM CA injection
        #[arg(long)]
        no_proxy: bool,
        /// Permit the local EgressProxy to forward to loopback (127.0.0.1 / ::1) upstreams
        #[arg(long)]
        allow_loopback_proxy: bool,
        /// Permit running in degraded mode on Linux kernels lacking Landlock LSM
        #[arg(long)]
        allow_degraded: bool,
        #[arg(required = true, trailing_var_arg = true, allow_hyphen_values = true)]
        cmd: Vec<String>,
    },

    /// Zero-config hardened wrapper for popular AI coding agents
    Wrap {
        #[arg(value_enum)]
        agent: WrapAgent,
        #[arg(long, value_enum, default_value_t = PresetArg::Dev)]
        preset: PresetArg,
        #[arg(short, long)]
        workspace: Option<PathBuf>,
        #[arg(long)]
        checkpoint: bool,
        #[arg(long)]
        canary: bool,
        #[arg(long)]
        audit: Option<PathBuf>,
        #[arg(long)]
        vault: Option<PathBuf>,
        #[arg(long)]
        no_proxy: bool,
        #[arg(long)]
        allow_loopback_proxy: bool,
        /// Permit running in degraded mode on Linux kernels lacking Landlock LSM
        #[arg(long)]
        allow_degraded: bool,
        /// Print resolved wrapper plan without executing the agent binary
        #[arg(long)]
        dry_run: bool,
        #[arg(trailing_var_arg = true, allow_hyphen_values = true)]
        args: Vec<String>,
    },

    /// Launch the live ratatui Sentinel control room (or print snapshot with --once)
    Sentinel {
        /// Print a single non-interactive snapshot and exit
        #[arg(long)]
        once: bool,
    },

    /// Instant sub-5ms Kill-Switch terminating caged process trees
    Kill {
        #[arg(long)]
        session: Option<String>,
        #[arg(long)]
        all: bool,
    },

    /// Manage the local ECDSA P-256 Root CA used for HTTPS phantom-token MITM
    Ca {
        #[command(subcommand)]
        action: CaAction,
    },

    /// Manage the Argon2id + XChaCha20-Poly1305 encrypted credential vault
    Vault {
        #[command(subcommand)]
        action: VaultAction,
    },

    /// Wrap any stdio MCP server with the semantic MCP protocol firewall, or run the read-only Cage MCP server
    Mcp {
        #[command(subcommand)]
        action: McpAction,
    },

    /// Native Claude Code / Cursor lifecycle hooks (PreToolUse & SessionStart)
    Hook {
        #[command(subcommand)]
        action: HookAction,
    },

    /// Evaluate LLM token/cost budgets against cage.toml governor limits
    Governor {
        #[command(subcommand)]
        action: GovernorAction,
    },

    /// Freeze, wake, proxy, or inspect idle local services and background agents
    Service {
        #[command(subcommand)]
        action: ServiceAction,
    },

    /// Verify or export cryptographic BLAKE3 Merkle audit receipts
    Audit {
        #[command(subcommand)]
        action: AuditAction,
    },

    /// Create or list BLAKE3 content-addressed time-travel snapshots
    Snapshot {
        #[arg(short, long)]
        workspace: Option<PathBuf>,
        #[arg(short, long, default_value = "manual")]
        label: String,
        #[arg(long)]
        list: bool,
    },

    /// Rewind workspace files & local SQLite DBs to a previous snapshot
    Rewind {
        step_id: Option<String>,
        #[arg(short, long)]
        workspace: Option<PathBuf>,
        #[arg(long)]
        diff: bool,
    },

    /// Deterministically replay a recorded agent session offline
    Replay {
        session_id: String,
        #[arg(short, long)]
        workspace: Option<PathBuf>,
        #[arg(long)]
        until: Option<u64>,
        #[arg(long)]
        json: bool,
    },
}

#[derive(Debug, Subcommand)]
enum PolicyAction {
    Check {
        #[arg(short, long, default_value = "cage.toml")]
        file: PathBuf,
    },
}

#[derive(Debug, Subcommand)]
enum CaAction {
    /// Export the local ShellMind Cage Root CA PEM certificate
    Export {
        #[arg(short, long)]
        out: Option<PathBuf>,
    },
    /// Show status and path of the local ECDSA P-256 Root CA
    Status,
    /// Rotate (regenerate) the local ECDSA P-256 Root CA certificate and private key
    Rotate,
}

#[derive(Debug, Subcommand)]
enum VaultAction {
    Set {
        name: String,
        #[arg(long)]
        value: Option<String>,
        #[arg(long)]
        vault: Option<PathBuf>,
    },
    List {
        #[arg(long)]
        vault: Option<PathBuf>,
    },
    Rm {
        name: String,
        #[arg(long)]
        vault: Option<PathBuf>,
    },
    /// Import KEY=VALUE secrets from a local .env file into the encrypted vault
    Import {
        file: PathBuf,
        #[arg(long)]
        vault: Option<PathBuf>,
    },
}

#[derive(Debug, Subcommand)]
enum McpAction {
    /// Wrap an external stdio MCP server with BLAKE3 schema pinning & Unicode stego filtering
    Proxy {
        #[arg(short, long)]
        policy: Option<PathBuf>,
        #[arg(long, value_enum, default_value_t = PresetArg::Dev)]
        preset: PresetArg,
        #[arg(long)]
        auto_approve: bool,
        /// Optional path to persistent .smc-mcp.lock schema lockfile (defaults to <cwd>/.smc-mcp.lock)
        #[arg(long)]
        lockfile: Option<PathBuf>,
        #[arg(required = true, trailing_var_arg = true, allow_hyphen_values = true)]
        server_cmd: Vec<String>,
    },
    /// Run ShellMind Cage's own read-only & safe-checkpoint stdio JSON-RPC 2.0 MCP server
    Serve {
        #[arg(short, long)]
        workspace: Option<PathBuf>,
    },
    /// Clear the persistent .smc-mcp.lock schema lockfile to re-pin upgraded MCP servers
    Trust {
        #[arg(long)]
        lockfile: Option<PathBuf>,
    },
}

#[derive(Debug, Subcommand)]
enum HookAction {
    /// Claude Code / Cursor PreToolUse hook: blocks sensitive paths/destructive ops & auto-checkpoints
    PreTool,
    /// Claude Code SessionStart hook: injects active cage.toml boundaries & phantom-token context
    SessionStart,
}

#[derive(Debug, Subcommand)]
enum GovernorAction {
    Check {
        #[arg(long)]
        model: String,
        #[arg(long)]
        input_tokens: u64,
        #[arg(long)]
        output_tokens: u64,
        #[arg(short, long)]
        policy: Option<PathBuf>,
        #[arg(long, value_enum, default_value_t = PresetArg::Dev)]
        preset: PresetArg,
    },
}

#[derive(Debug, Subcommand)]
enum ServiceAction {
    Freeze {
        pid: u32,
    },
    Wake {
        pid: u32,
    },
    Status {
        pid: u32,
    },
    /// Run an auto-freeze & instant wake-on-traffic TCP proxy in front of a local service
    Proxy {
        #[arg(long, default_value = "127.0.0.1:0")]
        listen: SocketAddr,
        #[arg(long)]
        target: SocketAddr,
        #[arg(long)]
        pid: u32,
        #[arg(long, default_value_t = 300)]
        idle_after: u64,
        #[arg(long, default_value_t = 2000)]
        wake_timeout_ms: u64,
    },
}

#[derive(Debug, Subcommand)]
enum AuditAction {
    /// Verify receipt integrity (and optionally pin an exact base64 Ed25519 public key)
    Verify {
        file: PathBuf,
        #[arg(long)]
        pubkey: Option<String>,
    },
    /// Print this machine's persistent Ed25519 audit signing public key (base64)
    Pubkey,
    Export {
        file: PathBuf,
        #[arg(short, long, value_enum, default_value_t = ExportFormat::Markdown)]
        format: ExportFormat,
        #[arg(short, long)]
        output: Option<PathBuf>,
    },
}

struct CagedRunOpts {
    agent_label: String,
    program: PathBuf,
    args: Vec<String>,
    workspace: PathBuf,
    policy: CagePolicy,
    checkpoint: bool,
    canary: bool,
    audit: Option<PathBuf>,
    vault_path: Option<PathBuf>,
    no_proxy: bool,
    allow_loopback_proxy: bool,
    allow_degraded: bool,
}

const ALWAYS_SCRUB_ENV_KEYS: &[&str] = &["SMC_VAULT_PASSPHRASE", "SMC_SECRET_VALUE"];

const DEFAULT_HOST_SECRET_ENV_KEYS: &[&str] = &[
    "OPENAI_API_KEY",
    "ANTHROPIC_API_KEY",
    "GEMINI_API_KEY",
    "GOOGLE_API_KEY",
    "AWS_SECRET_ACCESS_KEY",
    "AWS_SESSION_TOKEN",
    "GITHUB_TOKEN",
    "GH_TOKEN",
    "STRIPE_SECRET_KEY",
    "SLACK_BOT_TOKEN",
];

fn load_effective_policy(policy_path: Option<&PathBuf>, preset: PresetArg) -> Result<CagePolicy> {
    if let Some(p) = policy_path {
        return CagePolicy::from_file(p);
    }
    let default_file = PathBuf::from("cage.toml");
    if default_file.exists() {
        return CagePolicy::from_file(&default_file);
    }
    Ok(CagePolicy::from_preset(preset.into()))
}

fn resolve_workspace(ws: Option<PathBuf>) -> Result<PathBuf> {
    match ws {
        Some(w) => Ok(fs::canonicalize(&w).unwrap_or(w)),
        None => Ok(std::env::current_dir()?),
    }
}

fn resolve_vault_path(custom: Option<PathBuf>) -> Result<PathBuf> {
    match custom {
        Some(p) => Ok(p),
        None => Ok(SmcPaths::discover()?.vault_file),
    }
}

fn vault_passphrase() -> Result<String> {
    std::env::var("SMC_VAULT_PASSPHRASE").map_err(|_| {
        SmcError::Policy("SMC_VAULT_PASSPHRASE environment variable must be set".into())
    })
}

fn unix_ms_now() -> u128 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis())
        .unwrap_or(0)
}

fn execute_caged_session(opts: CagedRunOpts) -> Result<i32> {
    let paths = SmcPaths::discover()?;
    let run_label = format!("run-{}", std::process::id());
    let audit_log: Arc<Mutex<Option<MerkleAuditLog>>> =
        Arc::new(Mutex::new(if opts.audit.is_some() {
            let sk = if opts.policy.audit.sign_ed25519 {
                Some(AuditKeyStore::load_or_create(&paths.config_dir)?)
            } else {
                None
            };
            let mut l = MerkleAuditLog::with_signing_key(&run_label, sk);
            l.append(
                AuditEventKind::SessionStart,
                format!("Caged run started in {}", opts.workspace.display()),
                json!({
                    "agent": opts.agent_label,
                    "preset": format!("{:?}", opts.policy.meta.preset),
                }),
            );
            Some(l)
        } else {
            None
        }));

    if opts.checkpoint {
        let store = TimeTravelStore::open(&opts.workspace)?;
        let snap = store.snapshot(
            &opts.workspace,
            &format!("pre-run:{}", opts.program.display()),
        )?;
        let _ = store.prune(opts.policy.timetravel.max_snapshots);
        eprintln!("[smc] checkpoint saved: {}", snap.0);
    }

    let trap = if opts.canary {
        Some(CanaryTrap::plant(&opts.workspace, &opts.policy.canary)?)
    } else {
        None
    };
    let canary_tokens: Vec<String> = trap
        .as_ref()
        .map(|t| t.tokens().into_iter().map(ToString::to_string).collect())
        .unwrap_or_default();

    // Load encrypted vault bindings into PhantomRegistry when enabled and passphrase is present
    let phantom_registry = PhantomRegistry::new();
    if opts.policy.vault.enabled && !opts.policy.vault.bindings.is_empty() {
        if let Ok(pass) = std::env::var("SMC_VAULT_PASSPHRASE") {
            let vpath = resolve_vault_path(opts.vault_path)?;
            if vpath.exists() {
                let vault = EncryptedVault::load(&vpath, &pass)?;
                for b in &opts.policy.vault.bindings {
                    if let Some(real) = vault.get(&b.secret) {
                        phantom_registry.register_with_prefix(
                            &b.env,
                            &b.secret,
                            real,
                            &b.allow_host,
                            &b.path_prefix,
                            b.methods.clone(),
                            b.phantom_prefix.as_deref(),
                        );
                    }
                }
            }
        }
    }

    // Create private per-session TMPDIR (mode 0700 on Unix) so child never shares host /tmp
    let session_tmp =
        paths
            .data_dir
            .join("tmp")
            .join(format!("tmp-{}-{}", std::process::id(), unix_ms_now()));
    fs::create_dir_all(&session_tmp)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(&session_tmp, fs::Permissions::from_mode(0o700));
    }

    let live_child: Arc<Mutex<Option<CagedChild>>> = Arc::new(Mutex::new(None));
    let tripwire_reason: Arc<Mutex<Option<String>>> = Arc::new(Mutex::new(None));
    let live_governor = Arc::new(Mutex::new(SessionGovernor::new(
        opts.policy.governor.clone(),
    )));
    let sentinel_feed = SentinelEventFeed::default_feed().ok().map(Arc::new);

    let mut child_env: BTreeMap<String, String> = phantom_registry.child_env_map();
    let tmp_str = session_tmp.to_string_lossy().into_owned();
    child_env.insert("TMPDIR".into(), tmp_str.clone());
    child_env.insert("TEMP".into(), tmp_str.clone());
    child_env.insert("TMP".into(), tmp_str);

    // Build child env scrub list (ALWAYS remove master vault passphrase + secret value)
    let mut remove_env: Vec<String> = ALWAYS_SCRUB_ENV_KEYS
        .iter()
        .map(|s| (*s).to_string())
        .collect();
    if opts.policy.sandbox.scrub_host_secrets {
        for key in DEFAULT_HOST_SECRET_ENV_KEYS {
            if !opts
                .policy
                .sandbox
                .pass_env
                .iter()
                .any(|allowed| allowed.eq_ignore_ascii_case(key))
            {
                remove_env.push((*key).to_string());
            }
        }
    }

    let mut proxy_handle = None;
    let mut proxy_port_opt = None;
    let mut ca_cert_read_path: Option<PathBuf> = None;

    if !opts.no_proxy {
        let ca_dir = paths.config_dir.join("ca");
        let mitm_ca = Arc::new(LocalMitmCa::load_or_create(&ca_dir)?);

        let kill_child = Arc::clone(&live_child);
        let kill_reason = Arc::clone(&tripwire_reason);
        let on_tripwire: smc_egress::TripwireCallback = Arc::new(move |reason: String| {
            eprintln!("[smc] CANARY TRIPWIRE TRIGGERED: {reason} — terminating process tree");
            if let Ok(mut guard) = kill_reason.lock() {
                if guard.is_none() {
                    *guard = Some(reason);
                }
            }
            if let Ok(guard) = kill_child.lock() {
                if let Some(ref child) = *guard {
                    let _ = kill_tree_direct(child);
                }
            }
        });

        let ev_audit = Arc::clone(&audit_log);
        let ev_feed = sentinel_feed.clone();
        let ev_session = run_label.clone();
        let on_event: smc_egress::EgressEventCallback = Arc::new(move |ev| {
            if let Ok(mut guard) = ev_audit.lock() {
                if let Some(ref mut log) = *guard {
                    let kind = match ev.action.as_str() {
                        "governor_trip" => AuditEventKind::GovernorTrip,
                        "canary_trip" => AuditEventKind::CanaryTrigger,
                        _ => AuditEventKind::NetworkEgress,
                    };
                    log.append(
                        kind,
                        ev.detail.clone(),
                        json!({"action": ev.action, "host": ev.host, "path": ev.path}),
                    );
                }
            }
            if let Some(ref feed) = ev_feed {
                let _ = feed.append(&ev_session, &ev.action, ev.detail);
            }
        });

        let proxy_cfg = ProxyConfig {
            listen_addr: SocketAddr::from(([127, 0, 0, 1], 0)),
            allow_loopback_upstream: opts.allow_loopback_proxy,
            redact_responses: opts.policy.vault.redact_responses,
            mitm_ca: Some(Arc::clone(&mitm_ca)),
            extra_upstream_ca_pem: None,
            canary_tokens,
            on_tripwire: Some(on_tripwire),
            on_event: Some(on_event),
            governor: Some(Arc::clone(&live_governor)),
        };
        let handle = EgressProxy::start(proxy_cfg, opts.policy.clone(), phantom_registry.clone())?;
        proxy_port_opt = Some(handle.local_addr().port());
        let proxy_url = format!("http://{}", handle.local_addr());
        child_env.insert("HTTP_PROXY".into(), proxy_url.clone());
        child_env.insert("HTTPS_PROXY".into(), proxy_url.clone());
        child_env.insert("ALL_PROXY".into(), proxy_url.clone());
        child_env.insert("http_proxy".into(), proxy_url.clone());
        child_env.insert("https_proxy".into(), proxy_url);

        if let Some(ca_path) = mitm_ca.ca_cert_path() {
            ca_cert_read_path = Some(ca_path.to_path_buf());
            let ca_str = ca_path.to_string_lossy().into_owned();
            child_env.insert("SSL_CERT_FILE".into(), ca_str.clone());
            child_env.insert("NODE_EXTRA_CA_CERTS".into(), ca_str.clone());
            child_env.insert("REQUESTS_CA_BUNDLE".into(), ca_str.clone());
            child_env.insert("CURL_CA_BUNDLE".into(), ca_str);
        }
        proxy_handle = Some(handle);
    }

    let mut sandbox_builder = NativeSandbox::from_policy(&opts.policy, Some(&opts.workspace))
        .with_allow_degraded(opts.allow_degraded)
        .with_extra_write(session_tmp.clone());
    if let Some(ca_path) = ca_cert_read_path {
        sandbox_builder = sandbox_builder.with_extra_read(ca_path);
    }
    if let Some(port) = proxy_port_opt {
        sandbox_builder = sandbox_builder.with_proxy_port(port);
    }
    let sandbox = Arc::new(sandbox_builder);

    let spec = SpawnSpec {
        program: opts.program.clone(),
        args: opts.args.clone(),
        workspace: opts.workspace.clone(),
        env: child_env,
        remove_env,
        max_memory_mb: Some(opts.policy.sandbox.max_memory_mb),
        max_pids: Some(opts.policy.sandbox.max_pids),
    };

    let mut proc = sandbox.spawn_process(&spec)?;
    let session_id = proc.session_id().to_string();
    let child_pid = proc.pid();
    if let Ok(mut guard) = live_child.lock() {
        *guard = Some(proc.caged_child());
    }

    // Close the microsecond race window if canary already tripped during startup
    if proxy_handle
        .as_ref()
        .map(|h| h.canary_tripped())
        .unwrap_or(false)
    {
        let _ = proc.kill_tree();
    }

    let session_registry = SessionRegistry::default_store().ok();
    if let Some(ref reg) = session_registry {
        let _ = reg.register(ActiveSession {
            session_id: session_id.clone(),
            agent_name: opts.agent_label.clone(),
            pid: child_pid,
            workspace: opts.workspace.clone(),
            preset: format!("{:?}", opts.policy.meta.preset),
            started_unix_ms: unix_ms_now(),
            proc_start_ticks: None,
        });
    }

    let status_res = proc.wait();

    if let Some(ref reg) = session_registry {
        let _ = reg.unregister(&session_id);
    }

    let proxy_tripped = proxy_handle
        .as_ref()
        .map(|h| h.canary_tripped())
        .unwrap_or(false);
    if let Some(mut handle) = proxy_handle {
        handle.stop();
    }
    phantom_registry.revoke_all();
    let _ = fs::remove_dir_all(&session_tmp);

    let status = status_res?;
    let exit_code = status.code().unwrap_or(1);

    if let Ok(mut guard) = audit_log.lock() {
        if let Some(ref mut l) = *guard {
            l.append(
                AuditEventKind::CommandExec,
                format!("Executed {}", opts.program.display()),
                json!({"args": &opts.args, "exit_code": exit_code, "pid": child_pid}),
            );
        }
    }

    let mut canary_err = None;
    if proxy_tripped {
        let detail = tripwire_reason
            .lock()
            .ok()
            .and_then(|g| g.clone())
            .unwrap_or_else(|| "canary token detected in live outbound egress".into());
        if let Ok(mut guard) = audit_log.lock() {
            if let Some(ref mut l) = *guard {
                l.append(
                    AuditEventKind::CanaryTrigger,
                    detail.clone(),
                    json!({"source": "egress_proxy"}),
                );
            }
        }
        canary_err = Some(SmcError::CanaryTriggered(detail));
    } else if let Some(t) = &trap {
        if let Some(alert) = t.check_integrity() {
            if let Ok(mut guard) = audit_log.lock() {
                if let Some(ref mut l) = *guard {
                    l.append(
                        AuditEventKind::CanaryTrigger,
                        alert.detail.clone(),
                        json!({"decoy": alert.decoy_file}),
                    );
                }
            }
            canary_err = Some(SmcError::CanaryTriggered(alert.detail));
        }
    }

    if let Some(path) = opts.audit {
        if let Ok(mut guard) = audit_log.lock() {
            if let Some(ref mut l) = *guard {
                l.append(
                    AuditEventKind::SessionEnd,
                    "Caged run finished",
                    json!({"exit_code": exit_code}),
                );
                l.save(&path)?;
            }
        }
    }

    if let Some(err) = canary_err {
        return Err(err);
    }
    Ok(exit_code)
}

fn run(cli: Cli) -> Result<i32> {
    match cli.command {
        Commands::Init {
            preset,
            output,
            force,
        } => {
            if output.exists() && !force {
                return Err(SmcError::Policy(format!(
                    "'{}' already exists (pass --force to overwrite)",
                    output.display()
                )));
            }
            let policy = CagePolicy::from_preset(preset.into());
            let content = policy.to_toml_string()?;
            fs::write(&output, content)?;
            println!(
                "Initialized {} (preset={:?}, schema=v{})",
                output.display(),
                policy.meta.preset,
                policy.meta.version
            );
            Ok(EXIT_OK)
        }
        Commands::Doctor { json } => {
            let report = probe_host_capabilities();
            let paths = SmcPaths::discover()?;
            if json {
                let payload = json!({
                    "os": report.os,
                    "arch": report.arch,
                    "os_family": report.os_family,
                    "enforcement_tier": report.enforcement_tier,
                    "capabilities": report.capabilities,
                    "config_dir": paths.config_dir,
                    "ipc_endpoint": paths.ipc_endpoint,
                });
                println!(
                    "{}",
                    serde_json::to_string_pretty(&payload)
                        .map_err(|e| SmcError::Runtime(e.to_string()))?
                );
            } else {
                println!(
                    "ShellMind Cage Doctor — {} ({}) | Tier: {:?}",
                    report.os, report.arch, report.enforcement_tier
                );
                println!("Config dir : {}", paths.config_dir.display());
                println!("IPC socket : {}", paths.ipc_endpoint);
                for cap in &report.capabilities {
                    let badge = if cap.available { "OK" } else { "NO" };
                    println!("  [{badge}] {:<24} {}", cap.name, cap.detail);
                }
            }
            Ok(EXIT_OK)
        }
        Commands::Policy { action } => match action {
            PolicyAction::Check { file } => {
                let policy = CagePolicy::from_file(&file)?;
                println!(
                    "OK: '{}' valid (preset={:?}, schema=v{}, allow_hosts={}, mcp_default={:?})",
                    file.display(),
                    policy.meta.preset,
                    policy.meta.version,
                    policy.network.allow_hosts.len(),
                    policy.mcp.default_action
                );
                Ok(EXIT_OK)
            }
        },
        Commands::Run {
            policy,
            preset,
            workspace,
            checkpoint,
            canary,
            audit,
            vault,
            no_proxy,
            allow_loopback_proxy,
            allow_degraded,
            cmd,
        } => {
            let effective = load_effective_policy(policy.as_ref(), preset)?;
            let ws = resolve_workspace(workspace)?;
            execute_caged_session(CagedRunOpts {
                agent_label: cmd[0].clone(),
                program: PathBuf::from(&cmd[0]),
                args: cmd[1..].to_vec(),
                workspace: ws,
                policy: effective,
                checkpoint,
                canary,
                audit,
                vault_path: vault,
                no_proxy,
                allow_loopback_proxy,
                allow_degraded,
            })
        }
        Commands::Wrap {
            agent,
            preset,
            workspace,
            checkpoint,
            canary,
            audit,
            vault,
            no_proxy,
            allow_loopback_proxy,
            allow_degraded,
            dry_run,
            args,
        } => {
            let ws = resolve_workspace(workspace)?;
            let mut effective = CagePolicy::from_preset(preset.into());
            effective.network.allow_hosts = agent.allowed_hosts();
            let bin = agent.binary_name();
            if dry_run {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&json!({
                        "agent": bin,
                        "preset": format!("{:?}", effective.meta.preset),
                        "workspace": ws,
                        "allow_hosts": effective.network.allow_hosts,
                        "proxy_enabled": !no_proxy,
                        "canary_enabled": canary,
                        "args": args,
                    }))
                    .map_err(|e| SmcError::Runtime(e.to_string()))?
                );
                return Ok(EXIT_OK);
            }
            execute_caged_session(CagedRunOpts {
                agent_label: bin.to_string(),
                program: PathBuf::from(bin),
                args,
                workspace: ws,
                policy: effective,
                checkpoint,
                canary,
                audit,
                vault_path: vault,
                no_proxy,
                allow_loopback_proxy,
                allow_degraded,
            })
        }
        Commands::Sentinel { once } => {
            let registry = SessionRegistry::default_store()?;
            if once {
                print!("{}", render_snapshot_text(&registry));
                Ok(EXIT_OK)
            } else {
                run_sentinel_tui(registry)?;
                Ok(EXIT_OK)
            }
        }
        Commands::Kill { session, all } => {
            let registry = SessionRegistry::default_store()?;
            let ks = KillSwitch::new(registry);
            let report = if all || session.is_none() {
                ks.kill_all()?
            } else {
                ks.kill_session(session.as_deref().unwrap_or_default())?
            };
            println!(
                "KILL-SWITCH: terminated {} session(s) in {}ms",
                report.killed_sessions.len(),
                report.elapsed_ms
            );
            Ok(EXIT_OK)
        }
        Commands::Ca { action } => match action {
            CaAction::Export { out } => {
                let paths = SmcPaths::discover()?;
                let ca = LocalMitmCa::load_or_create(&paths.config_dir.join("ca"))?;
                if let Some(out_path) = out {
                    if let Some(parent) = out_path.parent() {
                        if !parent.as_os_str().is_empty() {
                            fs::create_dir_all(parent)?;
                        }
                    }
                    fs::write(&out_path, ca.ca_cert_pem())?;
                    println!("Exported ShellMind Cage Root CA to {}", out_path.display());
                } else {
                    print!("{}", ca.ca_cert_pem());
                }
                Ok(EXIT_OK)
            }
            CaAction::Status => {
                let paths = SmcPaths::discover()?;
                let ca = LocalMitmCa::load_or_create(&paths.config_dir.join("ca"))?;
                let info = ca.cert_info();
                println!(
                    "CA status: exists={} path={} pem_bytes={}",
                    info.exists,
                    info.cert_path
                        .as_ref()
                        .map(|p| p.display().to_string())
                        .unwrap_or_else(|| "<in-memory>".into()),
                    info.pem_len
                );
                Ok(EXIT_OK)
            }
            CaAction::Rotate => {
                let paths = SmcPaths::discover()?;
                let ca = LocalMitmCa::rotate_in_dir(&paths.config_dir.join("ca"))?;
                let info = ca.cert_info();
                println!(
                    "Rotated ShellMind Cage Root CA at {}",
                    info.cert_path
                        .as_ref()
                        .map(|p| p.display().to_string())
                        .unwrap_or_else(|| "<in-memory>".into())
                );
                Ok(EXIT_OK)
            }
        },
        Commands::Vault { action } => {
            let pass = vault_passphrase()?;
            match action {
                VaultAction::Set { name, value, vault } => {
                    let path = resolve_vault_path(vault)?;
                    let secret_val = value
                        .or_else(|| std::env::var("SMC_SECRET_VALUE").ok())
                        .ok_or_else(|| {
                            SmcError::Policy("provide --value or SMC_SECRET_VALUE".into())
                        })?;
                    let mut v = EncryptedVault::load(&path, &pass)?;
                    v.set(&name, secret_val);
                    v.save(&path, &pass)?;
                    println!("Stored encrypted secret '{name}' in {}", path.display());
                    Ok(EXIT_OK)
                }
                VaultAction::List { vault } => {
                    let path = resolve_vault_path(vault)?;
                    let v = EncryptedVault::load(&path, &pass)?;
                    for name in v.list_names() {
                        println!("{name}");
                    }
                    Ok(EXIT_OK)
                }
                VaultAction::Rm { name, vault } => {
                    let path = resolve_vault_path(vault)?;
                    let mut v = EncryptedVault::load(&path, &pass)?;
                    if v.remove(&name) {
                        v.save(&path, &pass)?;
                        println!("Removed '{name}' from {}", path.display());
                    } else {
                        println!("Secret '{name}' not found");
                    }
                    Ok(EXIT_OK)
                }
                VaultAction::Import { file, vault } => {
                    let path = resolve_vault_path(vault)?;
                    let raw = fs::read_to_string(&file)?;
                    let mut v = EncryptedVault::load(&path, &pass)?;
                    let mut imported = 0usize;
                    for line in raw.lines() {
                        let trimmed = line.trim();
                        if trimmed.is_empty() || trimmed.starts_with('#') {
                            continue;
                        }
                        let stripped = trimmed.strip_prefix("export ").unwrap_or(trimmed).trim();
                        if let Some((k, val)) = stripped.split_once('=') {
                            let key = k.trim();
                            let val = val.trim().trim_matches(['"', '\'']);
                            if !key.is_empty() {
                                v.set(key, val);
                                imported += 1;
                            }
                        }
                    }
                    v.save(&path, &pass)?;
                    println!(
                        "Imported {imported} secret(s) from '{}' into {}",
                        file.display(),
                        path.display()
                    );
                    Ok(EXIT_OK)
                }
            }
        }
        Commands::Mcp { action } => match action {
            McpAction::Proxy {
                policy,
                preset,
                auto_approve,
                lockfile,
                server_cmd,
            } => {
                let effective = load_effective_policy(policy.as_ref(), preset)?;
                let lock_path = lockfile.unwrap_or_else(|| PathBuf::from(".smc-mcp.lock"));
                let fw = McpFirewall::new(effective, auto_approve).with_lockfile(lock_path);
                fw.run_stdio_proxy(&server_cmd)
            }
            McpAction::Serve { workspace } => mcp_server::run_stdio_server(workspace),
            McpAction::Trust { lockfile } => {
                let lock_path = lockfile.unwrap_or_else(|| PathBuf::from(".smc-mcp.lock"));
                if lock_path.exists() {
                    fs::remove_file(&lock_path)?;
                    println!(
                        "Cleared MCP schema lockfile '{}' (next session will re-pin schemas)",
                        lock_path.display()
                    );
                } else {
                    println!("No MCP schema lockfile found at '{}'", lock_path.display());
                }
                Ok(EXIT_OK)
            }
        },
        Commands::Hook { action } => match action {
            HookAction::PreTool => hooks::run_pre_tool_hook(),
            HookAction::SessionStart => hooks::run_session_start_hook(),
        },
        Commands::Governor { action } => match action {
            GovernorAction::Check {
                model,
                input_tokens,
                output_tokens,
                policy,
                preset,
            } => {
                let effective = load_effective_policy(policy.as_ref(), preset)?;
                let mut gov = SessionGovernor::new(effective.governor);
                let stats = gov.record_llm_usage(&model, input_tokens, output_tokens)?;
                println!(
                    "OK: model={model} cost=${:.4} tokens_1m={}",
                    stats.total_cost_usd, stats.tokens_last_minute
                );
                Ok(EXIT_OK)
            }
        },
        Commands::Service { action } => {
            let freezer = NativeFreezer::new();
            match action {
                ServiceAction::Freeze { pid } => {
                    freezer.freeze(pid)?;
                    println!("Frozen pid {pid}");
                    Ok(EXIT_OK)
                }
                ServiceAction::Wake { pid } => {
                    freezer.thaw(pid)?;
                    println!("Woke pid {pid}");
                    Ok(EXIT_OK)
                }
                ServiceAction::Status { pid } => {
                    let frozen = freezer.is_frozen(pid)?;
                    println!(
                        "pid={pid} state={}",
                        if frozen { "frozen" } else { "running" }
                    );
                    Ok(EXIT_OK)
                }
                ServiceAction::Proxy {
                    listen,
                    target,
                    pid,
                    idle_after,
                    wake_timeout_ms,
                } => {
                    let cfg = WakeProxyConfig {
                        listen_addr: listen,
                        target_addr: target,
                        target_pid: pid,
                        idle_after: Duration::from_secs(idle_after),
                        wake_timeout: Duration::from_millis(wake_timeout_ms),
                    };
                    let handle = WakeProxy::start(cfg, Arc::new(NativeFreezer::new()))?;
                    println!(
                        "WakeProxy listening on {} -> {} (pid={}, idle_after={}s)",
                        handle.local_addr(),
                        target,
                        pid,
                        idle_after
                    );
                    loop {
                        std::thread::sleep(Duration::from_secs(1));
                    }
                }
            }
        }
        Commands::Audit { action } => match action {
            AuditAction::Verify { file, pubkey } => {
                let receipt = AuditReceipt::load(&file)?;
                let report = match pubkey {
                    Some(pk) => receipt.verify_with_pinned_pubkey(&pk)?,
                    None => receipt.verify()?,
                };
                println!(
                    "VERIFIED: session={} entries={} signed={} merkle_root={}",
                    report.session_id, report.entry_count, report.signed, report.merkle_root
                );
                Ok(EXIT_OK)
            }
            AuditAction::Pubkey => {
                let paths = SmcPaths::discover()?;
                let sk = AuditKeyStore::load_or_create(&paths.config_dir)?;
                println!("{}", AuditKeyStore::public_key_b64(&sk));
                Ok(EXIT_OK)
            }
            AuditAction::Export {
                file,
                format,
                output,
            } => {
                let receipt = AuditReceipt::load(&file)?;
                receipt.verify()?;
                let rendered = match format {
                    ExportFormat::Json => serde_json::to_string_pretty(&receipt)
                        .map_err(|e| SmcError::Runtime(e.to_string()))?,
                    ExportFormat::Markdown => receipt.export_markdown(),
                    ExportFormat::Sarif => serde_json::to_string_pretty(&receipt.export_sarif())
                        .map_err(|e| SmcError::Runtime(e.to_string()))?,
                };
                if let Some(out_path) = output {
                    fs::write(&out_path, rendered)?;
                    println!("Exported audit receipt to {}", out_path.display());
                } else {
                    println!("{rendered}");
                }
                Ok(EXIT_OK)
            }
        },
        Commands::Snapshot {
            workspace,
            label,
            list,
        } => {
            let ws = resolve_workspace(workspace)?;
            let store = TimeTravelStore::open(&ws)?;
            if list {
                for m in store.list_manifests()? {
                    println!("{}  files={}  label={}", m.id, m.files.len(), m.label);
                }
            } else {
                let id = store.snapshot(&ws, &label)?;
                println!("{}", id.0);
            }
            Ok(EXIT_OK)
        }
        Commands::Rewind {
            step_id,
            workspace,
            diff,
        } => {
            let ws = resolve_workspace(workspace)?;
            let store = TimeTravelStore::open(&ws)?;
            let id = match step_id {
                Some(s) => SnapshotId(s),
                None => store.latest_id()?,
            };
            if diff {
                let deltas = store.diff_against_workspace(&ws, &id)?;
                for d in &deltas {
                    println!("{:?} {}", d.kind, d.path.display());
                }
                println!("total_deltas={}", deltas.len());
            } else {
                let report = store.rewind(&ws, &id)?;
                println!(
                    "Rewound to {} (restored={}, removed={}, elapsed={}ms)",
                    report.snapshot_id.0,
                    report.restored_files,
                    report.removed_files,
                    report.elapsed_ms
                );
            }
            Ok(EXIT_OK)
        }
        Commands::Replay {
            session_id,
            workspace,
            until,
            json,
        } => {
            let ws = resolve_workspace(workspace)?;
            let player = SessionPlayer::load(&ws, &session_id)?;
            let summary = player.replay(until);
            if json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&summary)
                        .map_err(|e| SmcError::Runtime(e.to_string()))?
                );
            } else {
                println!(
                    "Session {} — replayed {}/{} events",
                    summary.session_id, summary.replayed_events, summary.total_events
                );
                for ev in &summary.events {
                    println!("  [step {:>3}] {:?} {}", ev.step, ev.kind, ev.payload);
                }
            }
            Ok(EXIT_OK)
        }
    }
}

pub fn run_cli() {
    let cli = Cli::parse();
    match run(cli) {
        Ok(code) => process::exit(code),
        Err(err) => {
            eprintln!("error: {err}");
            process::exit(err.exit_code());
        }
    }
}
