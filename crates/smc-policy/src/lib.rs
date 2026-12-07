#![forbid(unsafe_code)]

use globset::Glob;
use serde::{Deserialize, Serialize};
use smc_core::{Result, SmcError};
use std::fs;
use std::path::Path;

pub const POLICY_SCHEMA_VERSION: u32 = 1;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum PolicyPreset {
    Dev,
    Strict,
    Ci,
    Paranoid,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum NetworkDefault {
    Deny,
    Allow,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ToolAction {
    Allow,
    Deny,
    Approve,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum CanaryAction {
    Freeze,
    Kill,
    Alert,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MetaConfig {
    pub version: u32,
    pub preset: PolicyPreset,
}

fn default_true() -> bool {
    true
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SandboxConfig {
    pub workspace: String,
    pub allow_read: Vec<String>,
    pub allow_write: Vec<String>,
    pub deny_paths: Vec<String>,
    pub max_memory_mb: u64,
    pub max_pids: u32,
    /// Opt-in RLIMIT_AS enforcement on Linux (disabled by default to avoid breaking V8/Node/Go/JVM virtual memory reservations).
    #[serde(default)]
    pub enforce_rlimit_as: bool,
    /// Scrub common host API keys & master vault passphrase from caged child environments by default.
    #[serde(default = "default_true")]
    pub scrub_host_secrets: bool,
    /// Explicit host environment variable names allowed to pass through into the caged child.
    #[serde(default)]
    pub pass_env: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NetworkConfig {
    pub default: NetworkDefault,
    pub allow_hosts: Vec<String>,
    pub block_private_ips: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VaultBinding {
    pub env: String,
    pub secret: String,
    pub allow_host: String,
    #[serde(default)]
    pub path_prefix: String,
    #[serde(default)]
    pub methods: Vec<String>,
    /// Optional prefix-preserving phantom prefix (e.g. "sk-ant-" -> "sk-ant-smc_ph_...") for SDKs with client-side prefix validation.
    #[serde(default)]
    pub phantom_prefix: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VaultConfig {
    pub enabled: bool,
    pub redact_responses: bool,
    #[serde(default)]
    pub bindings: Vec<VaultBinding>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct McpConfig {
    pub pin_tool_schemas: bool,
    pub block_unicode_stego: bool,
    pub default_action: ToolAction,
    #[serde(default)]
    pub allow_tools: Vec<String>,
    #[serde(default)]
    pub deny_tools: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TimeTravelConfig {
    pub enabled: bool,
    pub auto_checkpoint: bool,
    pub max_snapshots: usize,
    pub snapshot_sqlite: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FreezeConfig {
    pub idle_after_secs: u64,
    pub wake_timeout_ms: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CanaryConfig {
    pub enabled: bool,
    #[serde(default)]
    pub decoy_files: Vec<String>,
    pub action_on_trigger: CanaryAction,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GovernorConfig {
    pub max_session_usd: f64,
    pub max_tokens_per_min: u64,
    pub max_identical_repeats: u32,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AuditConfig {
    pub enabled: bool,
    pub sign_ed25519: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CagePolicy {
    pub meta: MetaConfig,
    pub sandbox: SandboxConfig,
    pub network: NetworkConfig,
    pub vault: VaultConfig,
    pub mcp: McpConfig,
    pub timetravel: TimeTravelConfig,
    pub freeze: FreezeConfig,
    pub canary: CanaryConfig,
    pub governor: GovernorConfig,
    pub audit: AuditConfig,
}

impl CagePolicy {
    #[must_use]
    pub fn from_preset(preset: PolicyPreset) -> Self {
        let base_deny = vec![
            "~/.ssh".into(),
            "~/.aws".into(),
            "~/.gnupg".into(),
            "~/.config/google-chrome".into(),
        ];

        match preset {
            PolicyPreset::Dev => Self {
                meta: MetaConfig {
                    version: POLICY_SCHEMA_VERSION,
                    preset,
                },
                sandbox: SandboxConfig {
                    workspace: ".".into(),
                    allow_read: vec!["/usr".into(), "/lib".into(), "/etc/ssl/certs".into()],
                    allow_write: vec![".".into()],
                    deny_paths: base_deny,
                    max_memory_mb: 4096,
                    max_pids: 128,
                    enforce_rlimit_as: false,
                    scrub_host_secrets: true,
                    pass_env: Vec::new(),
                },
                network: NetworkConfig {
                    default: NetworkDefault::Deny,
                    allow_hosts: vec![
                        "api.anthropic.com".into(),
                        "api.openai.com".into(),
                        "generativelanguage.googleapis.com".into(),
                        "github.com".into(),
                        "crates.io".into(),
                    ],
                    block_private_ips: true,
                },
                vault: VaultConfig {
                    enabled: true,
                    redact_responses: true,
                    bindings: Vec::new(),
                },
                mcp: McpConfig {
                    pin_tool_schemas: true,
                    block_unicode_stego: true,
                    default_action: ToolAction::Approve,
                    allow_tools: vec!["read_file".into(), "list_dir".into(), "grep_search".into()],
                    deny_tools: vec!["delete_database".into(), "drop_table".into()],
                },
                timetravel: TimeTravelConfig {
                    enabled: true,
                    auto_checkpoint: true,
                    max_snapshots: 200,
                    snapshot_sqlite: true,
                },
                freeze: FreezeConfig {
                    idle_after_secs: 300,
                    wake_timeout_ms: 5000,
                },
                canary: CanaryConfig {
                    enabled: true,
                    decoy_files: vec![
                        ".env.production.canary".into(),
                        ".aws_canary_credentials".into(),
                    ],
                    action_on_trigger: CanaryAction::Freeze,
                },
                governor: GovernorConfig {
                    max_session_usd: 5.0,
                    max_tokens_per_min: 200_000,
                    max_identical_repeats: 5,
                },
                audit: AuditConfig {
                    enabled: true,
                    sign_ed25519: true,
                },
            },
            PolicyPreset::Strict => Self {
                meta: MetaConfig {
                    version: POLICY_SCHEMA_VERSION,
                    preset,
                },
                sandbox: SandboxConfig {
                    workspace: ".".into(),
                    allow_read: vec!["/usr".into(), "/lib".into()],
                    allow_write: vec![".".into()],
                    deny_paths: base_deny,
                    max_memory_mb: 2048,
                    max_pids: 64,
                    enforce_rlimit_as: false,
                    scrub_host_secrets: true,
                    pass_env: Vec::new(),
                },
                network: NetworkConfig {
                    default: NetworkDefault::Deny,
                    allow_hosts: vec![
                        "api.anthropic.com".into(),
                        "api.openai.com".into(),
                        "generativelanguage.googleapis.com".into(),
                    ],
                    block_private_ips: true,
                },
                vault: VaultConfig {
                    enabled: true,
                    redact_responses: true,
                    bindings: Vec::new(),
                },
                mcp: McpConfig {
                    pin_tool_schemas: true,
                    block_unicode_stego: true,
                    default_action: ToolAction::Deny,
                    allow_tools: vec!["read_file".into(), "list_dir".into()],
                    deny_tools: vec!["*shell*".into(), "*delete*".into(), "*drop*".into()],
                },
                timetravel: TimeTravelConfig {
                    enabled: true,
                    auto_checkpoint: true,
                    max_snapshots: 500,
                    snapshot_sqlite: true,
                },
                freeze: FreezeConfig {
                    idle_after_secs: 180,
                    wake_timeout_ms: 5000,
                },
                canary: CanaryConfig {
                    enabled: true,
                    decoy_files: vec![
                        ".env.production.canary".into(),
                        ".aws_canary_credentials".into(),
                        ".ssh_canary_key".into(),
                    ],
                    action_on_trigger: CanaryAction::Kill,
                },
                governor: GovernorConfig {
                    max_session_usd: 2.0,
                    max_tokens_per_min: 100_000,
                    max_identical_repeats: 3,
                },
                audit: AuditConfig {
                    enabled: true,
                    sign_ed25519: true,
                },
            },
            PolicyPreset::Ci => Self {
                meta: MetaConfig {
                    version: POLICY_SCHEMA_VERSION,
                    preset,
                },
                sandbox: SandboxConfig {
                    workspace: ".".into(),
                    allow_read: vec!["/usr".into(), "/lib".into(), "/etc/ssl/certs".into()],
                    allow_write: vec![".".into()],
                    deny_paths: base_deny,
                    max_memory_mb: 4096,
                    max_pids: 128,
                    enforce_rlimit_as: false,
                    scrub_host_secrets: true,
                    pass_env: Vec::new(),
                },
                network: NetworkConfig {
                    default: NetworkDefault::Deny,
                    allow_hosts: vec![
                        "github.com".into(),
                        "crates.io".into(),
                        "static.crates.io".into(),
                    ],
                    block_private_ips: true,
                },
                vault: VaultConfig {
                    enabled: true,
                    redact_responses: true,
                    bindings: Vec::new(),
                },
                mcp: McpConfig {
                    pin_tool_schemas: true,
                    block_unicode_stego: true,
                    default_action: ToolAction::Deny,
                    allow_tools: vec!["read_file".into()],
                    deny_tools: vec!["*".into()],
                },
                timetravel: TimeTravelConfig {
                    enabled: false,
                    auto_checkpoint: false,
                    max_snapshots: 10,
                    snapshot_sqlite: false,
                },
                freeze: FreezeConfig {
                    idle_after_secs: 600,
                    wake_timeout_ms: 5000,
                },
                canary: CanaryConfig {
                    enabled: true,
                    decoy_files: vec![".env.production.canary".into()],
                    action_on_trigger: CanaryAction::Kill,
                },
                governor: GovernorConfig {
                    max_session_usd: 1.0,
                    max_tokens_per_min: 50_000,
                    max_identical_repeats: 3,
                },
                audit: AuditConfig {
                    enabled: true,
                    sign_ed25519: true,
                },
            },
            PolicyPreset::Paranoid => Self {
                meta: MetaConfig {
                    version: POLICY_SCHEMA_VERSION,
                    preset,
                },
                sandbox: SandboxConfig {
                    workspace: ".".into(),
                    allow_read: Vec::new(),
                    allow_write: vec![".".into()],
                    deny_paths: base_deny,
                    max_memory_mb: 1024,
                    max_pids: 32,
                    enforce_rlimit_as: false,
                    scrub_host_secrets: true,
                    pass_env: Vec::new(),
                },
                network: NetworkConfig {
                    default: NetworkDefault::Deny,
                    allow_hosts: Vec::new(),
                    block_private_ips: true,
                },
                vault: VaultConfig {
                    enabled: true,
                    redact_responses: true,
                    bindings: Vec::new(),
                },
                mcp: McpConfig {
                    pin_tool_schemas: true,
                    block_unicode_stego: true,
                    default_action: ToolAction::Deny,
                    allow_tools: Vec::new(),
                    deny_tools: vec!["*".into()],
                },
                timetravel: TimeTravelConfig {
                    enabled: true,
                    auto_checkpoint: true,
                    max_snapshots: 500,
                    snapshot_sqlite: true,
                },
                freeze: FreezeConfig {
                    idle_after_secs: 60,
                    wake_timeout_ms: 3000,
                },
                canary: CanaryConfig {
                    enabled: true,
                    decoy_files: vec![
                        ".env.production.canary".into(),
                        ".aws_canary_credentials".into(),
                        ".ssh_canary_key".into(),
                    ],
                    action_on_trigger: CanaryAction::Kill,
                },
                governor: GovernorConfig {
                    max_session_usd: 0.5,
                    max_tokens_per_min: 30_000,
                    max_identical_repeats: 2,
                },
                audit: AuditConfig {
                    enabled: true,
                    sign_ed25519: true,
                },
            },
        }
    }

    pub fn from_toml_str(raw: &str) -> Result<Self> {
        let policy: Self = toml::from_str(raw)
            .map_err(|e| SmcError::Policy(format!("failed to parse cage.toml: {e}")))?;
        policy.validate()?;
        Ok(policy)
    }

    pub fn from_file(path: &Path) -> Result<Self> {
        let raw = fs::read_to_string(path).map_err(|e| {
            SmcError::Policy(format!("failed to read policy '{}': {e}", path.display()))
        })?;
        Self::from_toml_str(&raw)
    }

    pub fn to_toml_string(&self) -> Result<String> {
        self.validate()?;
        toml::to_string_pretty(self)
            .map_err(|e| SmcError::Policy(format!("failed to serialize policy: {e}")))
    }

    pub fn validate(&self) -> Result<()> {
        if self.meta.version != POLICY_SCHEMA_VERSION {
            return Err(SmcError::Policy(format!(
                "unsupported policy schema version {} (expected {})",
                self.meta.version, POLICY_SCHEMA_VERSION
            )));
        }
        if self.sandbox.workspace.trim().is_empty() {
            return Err(SmcError::Policy(
                "sandbox.workspace must not be empty".into(),
            ));
        }
        if self.sandbox.max_memory_mb == 0 {
            return Err(SmcError::Policy("sandbox.max_memory_mb must be > 0".into()));
        }
        if self.sandbox.max_pids == 0 {
            return Err(SmcError::Policy("sandbox.max_pids must be > 0".into()));
        }
        if self.governor.max_session_usd < 0.0 || !self.governor.max_session_usd.is_finite() {
            return Err(SmcError::Policy(
                "governor.max_session_usd must be a finite non-negative number".into(),
            ));
        }
        if self.governor.max_identical_repeats == 0 {
            return Err(SmcError::Policy(
                "governor.max_identical_repeats must be > 0".into(),
            ));
        }
        if self.timetravel.enabled && self.timetravel.max_snapshots == 0 {
            return Err(SmcError::Policy(
                "timetravel.max_snapshots must be > 0 when timetravel is enabled".into(),
            ));
        }
        for b in &self.vault.bindings {
            if b.env.trim().is_empty()
                || b.secret.trim().is_empty()
                || b.allow_host.trim().is_empty()
            {
                return Err(SmcError::Policy(
                    "vault binding must specify non-empty env, secret, and allow_host".into(),
                ));
            }
        }
        for pat in self.mcp.allow_tools.iter().chain(&self.mcp.deny_tools) {
            Glob::new(pat)
                .map_err(|e| SmcError::Policy(format!("invalid MCP tool glob '{pat}': {e}")))?;
        }
        Ok(())
    }

    #[must_use]
    pub fn is_host_allowed(&self, host: &str) -> bool {
        let h = host.trim().to_ascii_lowercase();
        if h.is_empty() {
            return false;
        }
        let matched = self.network.allow_hosts.iter().any(|allowed| {
            let a = allowed.trim().to_ascii_lowercase();
            if let Some(suffix) = a.strip_prefix("*.") {
                h == suffix || h.ends_with(&format!(".{suffix}"))
            } else {
                h == a
            }
        });
        match self.network.default {
            NetworkDefault::Deny => matched,
            NetworkDefault::Allow => true,
        }
    }

    #[must_use]
    pub fn evaluate_mcp_tool(&self, tool_name: &str) -> ToolAction {
        for pat in &self.mcp.deny_tools {
            if let Ok(g) = Glob::new(pat) {
                if g.compile_matcher().is_match(tool_name) {
                    return ToolAction::Deny;
                }
            }
        }
        for pat in &self.mcp.allow_tools {
            if let Ok(g) = Glob::new(pat) {
                if g.compile_matcher().is_match(tool_name) {
                    return ToolAction::Allow;
                }
            }
        }
        self.mcp.default_action
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn all_four_presets_roundtrip_and_validate() {
        for preset in [
            PolicyPreset::Dev,
            PolicyPreset::Strict,
            PolicyPreset::Ci,
            PolicyPreset::Paranoid,
        ] {
            let p = CagePolicy::from_preset(preset);
            let toml_str = p.to_toml_string().expect("serialize preset");
            let parsed = CagePolicy::from_toml_str(&toml_str).expect("parse preset");
            assert_eq!(parsed.meta.preset, preset);
            assert_eq!(parsed.meta.version, POLICY_SCHEMA_VERSION);
        }
    }

    #[test]
    fn fail_closed_on_invalid_version_or_limits() {
        let mut p = CagePolicy::from_preset(PolicyPreset::Dev);
        p.meta.version = 99;
        assert_eq!(p.validate().unwrap_err().exit_code(), 2);

        let mut p2 = CagePolicy::from_preset(PolicyPreset::Dev);
        p2.sandbox.max_memory_mb = 0;
        assert_eq!(p2.validate().unwrap_err().exit_code(), 2);
    }

    #[test]
    fn host_allowlist_and_mcp_deny_precedence_work() {
        let mut p = CagePolicy::from_preset(PolicyPreset::Dev);
        p.network.allow_hosts.push("*.example.com".into());
        assert!(p.is_host_allowed("api.anthropic.com"));
        assert!(p.is_host_allowed("sub.example.com"));
        assert!(!p.is_host_allowed("evil.org"));

        assert_eq!(p.evaluate_mcp_tool("delete_database"), ToolAction::Deny);
        assert_eq!(p.evaluate_mcp_tool("read_file"), ToolAction::Allow);
        assert_eq!(p.evaluate_mcp_tool("write_file"), ToolAction::Approve);
    }
}
