#![forbid(unsafe_code)]

use clap::{Parser, Subcommand, ValueEnum};
use smc_core::{probe_host_capabilities, Result, SmcError, SmcPaths, SpawnSpec, EXIT_OK};
use smc_policy::{CagePolicy, PolicyPreset};
use smc_sandbox::NativeSandbox;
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

#[derive(Debug, Subcommand)]
enum Commands {
    /// Generate a canonical cage.toml policy file for this workspace
    Init {
        /// Hardened policy preset to generate
        #[arg(long, value_enum, default_value_t = PresetArg::Dev)]
        preset: PresetArg,

        /// Destination file path
        #[arg(short, long, default_value = "cage.toml")]
        output: PathBuf,

        /// Overwrite existing file if present
        #[arg(long)]
        force: bool,
    },

    /// Probe OS sandbox, CoW snapshot, process-freeze, and vault capabilities
    Doctor {
        /// Output diagnostics as JSON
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
        /// Optional path to cage.toml (falls back to ./cage.toml or --preset)
        #[arg(short, long)]
        policy: Option<PathBuf>,

        /// Preset to use when no cage.toml is provided
        #[arg(long, value_enum, default_value_t = PresetArg::Dev)]
        preset: PresetArg,

        /// Workspace root directory allowed for read/write
        #[arg(short, long)]
        workspace: Option<PathBuf>,

        /// Command and arguments to execute inside the cage
        #[arg(required = true, trailing_var_arg = true, allow_hyphen_values = true)]
        cmd: Vec<String>,
    },
}

#[derive(Debug, Subcommand)]
enum PolicyAction {
    /// Validate policy syntax, schema version, limits, and globs
    Check {
        /// Path to cage.toml
        #[arg(short, long, default_value = "cage.toml")]
        file: PathBuf,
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
                let payload = serde_json::json!({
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
            cmd,
        } => {
            let effective = load_effective_policy(policy.as_ref(), preset)?;
            let ws = match workspace {
                Some(w) => fs::canonicalize(&w).unwrap_or(w),
                None => std::env::current_dir()?,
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
            Ok(status.code().unwrap_or(1))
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
