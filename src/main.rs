#![forbid(unsafe_code)]

use clap::{Parser, Subcommand, ValueEnum};
use smc_core::{probe_host_capabilities, Result, SmcError, SmcPaths, EXIT_OK};
use smc_policy::{CagePolicy, PolicyPreset};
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

fn run(cli: Cli) -> Result<()> {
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
            Ok(())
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
            Ok(())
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
                Ok(())
            }
        },
    }
}

fn main() {
    let cli = Cli::parse();
    match run(cli) {
        Ok(()) => process::exit(EXIT_OK),
        Err(err) => {
            eprintln!("error: {err}");
            process::exit(err.exit_code());
        }
    }
}
