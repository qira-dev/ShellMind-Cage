#![forbid(unsafe_code)]

use clap::{Parser, Subcommand, ValueEnum};
use serde_json::json;
use smc_audit::{AuditEventKind, AuditReceipt, MerkleAuditLog};
use smc_canary::CanaryTrap;
use smc_core::{
    probe_host_capabilities, FreezeBackend, Result, SmcError, SmcPaths, SnapshotBackend,
    SnapshotId, SpawnSpec, EXIT_OK,
};
use smc_egress::EncryptedVault;
use smc_freeze::NativeFreezer;
use smc_governor::SessionGovernor;
use smc_mcp_guard::McpFirewall;
use smc_policy::{CagePolicy, PolicyPreset};
use smc_sandbox::NativeSandbox;
use smc_timetravel::{SessionPlayer, TimeTravelStore};
use smc_tui::{render_snapshot_text, run_sentinel_tui, KillSwitch, SessionRegistry};
use std::collections::BTreeMap;
use std::fs;
use std::path::PathBuf;
use std::process;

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

    /// Manage the Argon2id + XChaCha20-Poly1305 encrypted credential vault
    Vault {
        #[command(subcommand)]
        action: VaultAction,
    },

    /// Wrap any stdio MCP server with the semantic MCP protocol firewall
    Mcp {
        #[command(subcommand)]
        action: McpAction,
    },

    /// Evaluate LLM token/cost budgets against cage.toml governor limits
    Governor {
        #[command(subcommand)]
        action: GovernorAction,
    },

    /// Freeze, wake, or inspect idle local services and background agents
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
}

#[derive(Debug, Subcommand)]
enum McpAction {
    Proxy {
        #[arg(short, long)]
        policy: Option<PathBuf>,
        #[arg(long, value_enum, default_value_t = PresetArg::Dev)]
        preset: PresetArg,
        #[arg(long)]
        auto_approve: bool,
        #[arg(required = true, trailing_var_arg = true, allow_hyphen_values = true)]
        server_cmd: Vec<String>,
    },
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
    Freeze { pid: u32 },
    Wake { pid: u32 },
    Status { pid: u32 },
}

#[derive(Debug, Subcommand)]
enum AuditAction {
    Verify {
        file: PathBuf,
    },
    Export {
        file: PathBuf,
        #[arg(short, long, value_enum, default_value_t = ExportFormat::Markdown)]
        format: ExportFormat,
        #[arg(short, long)]
        output: Option<PathBuf>,
    },
}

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
            cmd,
        } => {
            let effective = load_effective_policy(policy.as_ref(), preset)?;
            let ws = resolve_workspace(workspace)?;
            let mut audit_log = audit.as_ref().map(|_| {
                let mut l = MerkleAuditLog::new(
                    format!("run-{}", std::process::id()),
                    effective.audit.sign_ed25519,
                );
                l.append(
                    AuditEventKind::SessionStart,
                    format!("Caged run started in {}", ws.display()),
                    json!({"preset": format!("{:?}", effective.meta.preset)}),
                );
                l
            });
            if checkpoint {
                let store = TimeTravelStore::open(&ws)?;
                let snap = store.snapshot(&ws, &format!("pre-run:{}", cmd[0]))?;
                let _ = store.prune(effective.timetravel.max_snapshots);
                eprintln!("[smc] checkpoint saved: {}", snap.0);
            }
            let trap = if canary {
                Some(CanaryTrap::plant(&ws, &effective.canary)?)
            } else {
                None
            };
            let sandbox = NativeSandbox::from_policy(&effective, Some(&ws));
            let spec = SpawnSpec {
                program: PathBuf::from(&cmd[0]),
                args: cmd[1..].to_vec(),
                workspace: ws,
                env: BTreeMap::new(),
                max_memory_mb: Some(effective.sandbox.max_memory_mb),
                max_pids: Some(effective.sandbox.max_pids),
            };
            let status = sandbox.run_and_wait(&spec)?;
            let exit_code = status.code().unwrap_or(1);

            if let Some(ref mut l) = audit_log {
                l.append(
                    AuditEventKind::CommandExec,
                    format!("Executed {}", cmd[0]),
                    json!({"args": &cmd[1..], "exit_code": exit_code}),
                );
            }

            let mut canary_err = None;
            if let Some(t) = &trap {
                if let Some(alert) = t.check_integrity() {
                    if let Some(ref mut l) = audit_log {
                        l.append(
                            AuditEventKind::CanaryTrigger,
                            alert.detail.clone(),
                            json!({"decoy": alert.decoy_file}),
                        );
                    }
                    canary_err = Some(SmcError::CanaryTriggered(alert.detail));
                }
            }

            if let (Some(path), Some(mut l)) = (audit, audit_log) {
                l.append(
                    AuditEventKind::SessionEnd,
                    "Caged run finished",
                    json!({"exit_code": exit_code}),
                );
                l.save(&path)?;
            }

            if let Some(err) = canary_err {
                return Err(err);
            }
            Ok(exit_code)
        }
        Commands::Wrap {
            agent,
            preset,
            workspace,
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
                        "args": args,
                    }))
                    .map_err(|e| SmcError::Runtime(e.to_string()))?
                );
                return Ok(EXIT_OK);
            }
            let sandbox = NativeSandbox::from_policy(&effective, Some(&ws));
            let spec = SpawnSpec {
                program: PathBuf::from(bin),
                args,
                workspace: ws,
                env: BTreeMap::new(),
                max_memory_mb: Some(effective.sandbox.max_memory_mb),
                max_pids: Some(effective.sandbox.max_pids),
            };
            let status = sandbox.run_and_wait(&spec)?;
            Ok(status.code().unwrap_or(1))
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
            }
        }
        Commands::Mcp { action } => match action {
            McpAction::Proxy {
                policy,
                preset,
                auto_approve,
                server_cmd,
            } => {
                let effective = load_effective_policy(policy.as_ref(), preset)?;
                let fw = McpFirewall::new(effective, auto_approve);
                fw.run_stdio_proxy(&server_cmd)
            }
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
            }
        }
        Commands::Audit { action } => match action {
            AuditAction::Verify { file } => {
                let receipt = AuditReceipt::load(&file)?;
                let report = receipt.verify()?;
                println!(
                    "VERIFIED: session={} entries={} signed={} merkle_root={}",
                    report.session_id, report.entry_count, report.signed, report.merkle_root
                );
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

fn main() {
    let cli = Cli::parse();
    match run(cli) {
        Ok(code) => process::exit(code),
        Err(err) => {
            eprintln!("error: {err}");
            process::exit(err.exit_code());
        }
    }
}
