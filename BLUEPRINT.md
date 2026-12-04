# ShellMind Cage (`smc`) — Master Architectural Blueprint

**Version:** 0.2.0-spec (Multi-Agent Execution Ready)  
**Stack:** 100% Pure Rust (`rustc` stable 1.85+, zero Python, zero Node.js, zero Docker daemon; minimal OS-native C/Win32/Darwin FFI strictly isolated inside `smc-sandbox` and `smc-freeze`)  
**Targets:** Cross-Platform Single Static Binary — **Linux** (Ubuntu, Debian, AlmaLinux, RHEL, Fedora, Arch — rootless, distro-independent), **macOS** (Apple Silicon `arm64` & `x86_64`), **Windows** (10/11 `x86_64` & `arm64`)  
**Binary Name:** `smc` (`shellmind-cage`)  
**Repository:** `https://github.com/qira-dev/ShellMind-Cage`

## 1. Mission & Category Definition

**ShellMind Cage (`smc`)** is an all-in-one **Zero-Trust AI Agent Runtime, Phantom-Token Credential Proxy, MCP Protocol Firewall, Time-Travel Rollback Engine, Canary Tripwire, Cost Circuit Breaker, and Idle-Freeze Micro-Runtime** delivered as a single ultra-fast Rust binary.

It consolidates 12+ fragmented tools (`Docker`/`Bubblewrap`/`Firejail`, `Vault`/`Doppler`, `mitmproxy`, `MCP proxies`, `CoW snapshots`, `auditd`, `htop`, `rate limiters`, `canary tripwires`, `idle process freezers`) into one cohesive cross-platform runtime with zero external runtime dependencies.

### Non-Negotiable Engineering Principles
1. **Zero Runtime Bloat:** Single native binary. Zero Python, zero Node.js, zero Docker daemon, zero kernel modules, zero root privileges required for core operation.
2. **True Cross-Platform Parity:** Every pillar compiles and runs natively on Linux (all distros), macOS, and Windows via strict Rust trait abstractions (`SandboxBackend`, `SnapshotBackend`, `FreezeBackend`, `KeyringBackend`, `IpcTransport`).
3. **Zero-Trust & Fail-Closed:** Default-deny network egress, default-deny filesystem writes outside the workspace, zero plaintext secret exposure to child processes. If a security policy cannot be parsed or enforced, fail closed unless `--allow-degraded` is explicitly passed.
4. **Strict Code Hygiene:** `overflow-checks = true` in release, `cargo clippy --workspace --all-targets -- -D warnings` (`0` warnings), `cargo fmt --all -- --check`, `smg scan . --deep-audit` (`0` findings in `src/` and `crates/`), and `unsafe` permitted ONLY in `smc-sandbox/src/os/` and `smc-freeze/src/os/` with mandatory `// SAFETY:` comments.

## 2. The 10 Core Pillars

### Pillar 1 — Cross-Platform OS-Native Zero-Root Sandbox (`smc-sandbox`)
- **Linux (All Distros, Rootless):** Auto-negotiated `Landlock LSM` (ABI v1–v5) + `seccomp-bpf` dangerous syscall blocklist + Rootless User/Mount/PID Namespaces + `PR_SET_NO_NEW_PRIVS` + `RLIMIT` caps.
- **macOS (ARM64/x86_64):** Dynamically generated Apple **Seatbelt** (SBPL) profiles enforcing filesystem, network, and mach allowlists + process group containment (`setpgid`).
- **Windows (10/11):** Native Win32 **Job Objects** (`JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE`, CPU/RAM/process caps) + **AppContainer** / Restricted Token execution.
- **Capability Negotiation (`smc doctor`):** Reports exact enforcement tier (`HARD_KERNEL`, `OS_PROFILE`, `PROXY_GUARDED`) per OS without silent fallback.

### Pillar 2 — Zero-Trust Credential Vault & Phantom-Token Proxy (`smc-egress`)
- **Encrypted Local Vault:** `Argon2id` KDF + `XChaCha20-Poly1305` authenticated encryption, sealed via OS Keychain when available (Linux Secret Service, macOS Keychain, Windows DPAPI) or master passphrase.
- **Phantom Tokens:** Child processes receive non-functional phantom tokens (`smc_ph_<24-char-base62>`) via env vars or virtual `.env`.
- **Domain-Bound Egress Swap:** Local Rust HTTP/HTTPS egress proxy swaps phantom → real secret **only** on exact TLS-verified `(host, path_prefix, method)` matches.
- **Bidirectional Leak Redactor:** Scans outbound requests (to non-allowlisted hosts) and inbound responses/stdout/stderr for raw, base64, and URL-encoded real secret bytes; blocks/redacts immediately.

### Pillar 3 — MCP Protocol Firewall & Rug-Pull Guard (`smc-mcp-guard`)
- **Transparent Proxy:** Wraps any `stdio` or `Streamable HTTP/SSE` MCP server (`smc mcp proxy`).
- **Per-Tool Policy:** Fine-grained `allow` / `deny` / `approve` rules per server, tool name, and argument globs/regexes.
- **Rug-Pull Detection:** Pins BLAKE3 hashes of every MCP tool name, JSON schema, and description at `tools/list`; halts and alerts immediately if modified mid-session.
- **Indirect Prompt-Injection & Stego Filter:** Strips/flags hidden Unicode Bidi controls, Unicode Tag blocks (`U+E0000..U+E007F`), zero-width smuggling, and injection directives in tool responses.

### Pillar 4 — Time-Travel CoW Snapshots, DB Checkpoints & Replay (`smc-timetravel`)
- **BLAKE3 Content-Addressed Store:** Uses zero-copy OS primitives where available (Linux `FICLONE`/reflink, macOS APFS `clonefile`, Windows NTFS hardlinks) with portable fallback across `ext4`, `xfs`, `btrfs`, `APFS`, and `NTFS`.
- **Pre-Mutation Checkpoints:** Automatic snapshots of workspace files and local SQLite DBs (`VACUUM INTO` / WAL-safe copy) before mutating commands or tool calls.
- **Sub-Second Rewind:** `smc rewind <step_id> [--diff]` restores exact file tree (including untracked files) in `< 100 ms`.
- **Deterministic Offline Replay:** Records stdin/stdout, MCP JSON-RPC frames, and HTTP exchanges so `smc replay <session_id> --until <step>` reproduces sessions offline at $0 API cost.

### Pillar 5 — Idle-First Freeze & Wake-on-Request Micro-Runtime (`smc-freeze`)
- **OS-Native Freeze/Thaw:** Linux `cgroups v2` freezer (with rootless `SIGSTOP`/`SIGCONT` fallback), macOS `SIGSTOP`/`SIGCONT`, Windows `NtSuspendProcess`/`NtResumeProcess` + `SetProcessWorkingSetSizeEx` memory trim.
- **Wake-on-Request Proxy:** Holds configured local TCP/HTTP ports open while the target service is frozen; buffers initial client bytes, wakes the process in `< 50 ms`, and splices traffic transparently.
- **Auto-Idle Policy:** Configurable idle timers (`idle_after = "5m"`) keeping unused local services at 0% CPU.

### Pillar 6 — Honeypot / Canary-File Tripwire (`smc-canary`)
- **Virtual Decoy Assets:** Places realistic canary files (decoy `.env.prod`, decoy cloud credentials, decoy SSH key) containing unique tracked canary tokens inside the sandbox view.
- **Instant Tripwire:** On any filesystem read (`inotify`/`FSEvents`/`ReadDirectoryChangesW` or access hook) or outbound exfiltration attempt of a canary token, `smc` freezes the entire process tree in `< 10 ms`, snapshots state, and logs a forensic alert.

### Pillar 7 — Token, Cost & Runaway-Loop Circuit Breaker (`smc-governor`)
- **Provider-Aware Accounting:** Inspects outbound LLM API usage (Anthropic, OpenAI, Google Gemini, OpenRouter, OpenAI-compatible) at the egress proxy layer.
- **Hard Caps:** Enforces `max_session_usd`, `max_tokens_per_min`, and `max_requests_per_min`.
- **Loop Breaker:** Detects identical repeated tool/command/API cycles (configurable `max_identical_repeats`) and automatically pauses the session for human approval.

### Pillar 8 — Live Sentinel TUI & Instant Kill-Switch (`smc-tui`)
- **Real-Time Mission Control:** `ratatui` + `sysinfo` dashboard (`smc sentinel`) connected to active sessions via local IPC, showing active agents, managed services, ports, file mutations, egress hosts, CPU/RAM, token spend, and interactive approval prompts.
- **Sub-5ms Kill-Switch (`K` / `smc kill --all`):** Atomically kills full process trees (Linux `killpg`/cgroup kill, macOS `killpg`, Windows `TerminateJobObject`) and revokes all phantom tokens.

### Pillar 9 — Cryptographic Merkle Audit Log & Compliance Receipts (`smc-audit`)
- **Ed25519-Signed BLAKE3 Merkle Chain:** Append-only hash-chained log of every command, file hash delta, MCP call, egress host, canary event, and policy decision.
- **Verification & Export:** `smc audit verify <session>` validates full chain integrity; exports to `JSON`, `Markdown`, and `SARIF`.

### Pillar 10 — Policy-as-Code & Zero-Config Agent Wrappers (`smc-policy` + `smc-cli`)
- **Declarative `cage.toml`:** 4 hardened presets (`dev`, `strict`, `ci`, `paranoid`).
- **One-Command Wrappers:** `smc wrap claude`, `smc wrap codex`, `smc wrap cursor`, `smc wrap openclaw`, `smc wrap -- <any-cmd>`.

## 3. Workspace Crate Dependency Graph (Strict DAG — No Cycles)

```text
smc-core          (0 internal deps: shared types, error enums, cross-platform traits, paths, exit codes)
  ├── smc-policy      -> smc-core
  ├── smc-audit       -> smc-core
  ├── smc-sandbox     -> smc-core, smc-policy
  ├── smc-egress       -> smc-core, smc-policy, smc-audit
  ├── smc-timetravel  -> smc-core, smc-audit
  ├── smc-freeze      -> smc-core, smc-policy
  ├── smc-canary      -> smc-core, smc-audit
  ├── smc-governor    -> smc-core, smc-policy, smc-audit
  ├── smc-mcp-guard   -> smc-core, smc-policy, smc-audit
  └── smc-tui         -> smc-core, smc-audit  (talks to daemons over IPC only; never pulled by worker crates)

src/main.rs (smc) -> wires all 11 crates + clap CLI
```

## 4. Core Cross-Platform Rust Trait Contracts (`smc-core`)

Every OS-specific engine MUST implement these traits cleanly so higher layers stay 100% platform-agnostic:

```rust
pub trait SandboxBackend: Send + Sync {
    fn probe_capabilities(&self) -> SandboxCapabilities;
    fn spawn_caged(&self, spec: &SpawnSpec) -> Result<CagedChild, SmcError>;
    fn kill_tree(&self, child: &CagedChild) -> Result<(), SmcError>;
}

pub trait SnapshotBackend: Send + Sync {
    fn snapshot(&self, workspace: &Path, label: &str) -> Result<SnapshotId, SmcError>;
    fn rewind(&self, workspace: &Path, id: &SnapshotId) -> Result<RewindReport, SmcError>;
    fn diff(&self, from: &SnapshotId, to: &SnapshotId) -> Result<Vec<FileDelta>, SmcError>;
}

pub trait FreezeBackend: Send + Sync {
    fn freeze(&self, pid: u32) -> Result<(), SmcError>;
    fn thaw(&self, pid: u32) -> Result<(), SmcError>;
    fn is_frozen(&self, pid: u32) -> Result<bool, SmcError>;
}
```

## 5. Canonical `cage.toml` Schema

```toml
[meta]
version = 1
preset = "dev" # dev | strict | ci | paranoid

[sandbox]
workspace = "."
allow_read = ["/usr", "/lib", "/etc/ssl/certs"]
allow_write = ["."]
deny_paths = ["~/.ssh", "~/.aws", "~/.gnupg", "~/.config/google-chrome"]
max_memory_mb = 4096
max_pids = 128

[network]
default = "deny"
allow_hosts = ["api.anthropic.com", "api.openai.com", "generativelanguage.googleapis.com", "github.com", "crates.io"]
block_private_ips = true

[vault]
enabled = true
redact_responses = true
bindings = [
  { env = "ANTHROPIC_API_KEY", secret = "anthropic_prod", allow_host = "api.anthropic.com", path_prefix = "/v1/" }
]

[mcp]
pin_tool_schemas = true
block_unicode_stego = true
default_action = "approve" # allow | deny | approve
allow_tools = ["read_file", "list_dir", "grep_search"]
deny_tools = ["delete_database", "drop_table"]

[timetravel]
enabled = true
auto_checkpoint = true
max_snapshots = 200
snapshot_sqlite = true

[freeze]
idle_after_secs = 300
wake_timeout_ms = 5000

[canary]
enabled = true
decoy_files = [".env.production.canary", ".aws_canary_credentials"]
action_on_trigger = "freeze" # freeze | kill | alert

[governor]
max_session_usd = 5.0
max_tokens_per_min = 200000
max_identical_repeats = 5

[audit]
enabled = true
sign_ed25519 = true
```

## 6. Runtime Architecture, IPC, Paths & Exit Codes

- **Async/Sync Split:** Use `tokio` (lean `rt-multi-thread`, `net`, `io-util`, `time`, `signal`, `sync` features) strictly for network proxies (`smc-egress`, `smc-mcp-guard`, `smc-freeze`, `smc-governor`) and IPC; keep OS syscalls, hashing, and CLI commands direct and synchronous where possible.
- **Local Daemon IPC (`smc sentinel` ↔ `smc run`/`smc service`):** JSON-RPC 2.0 over Unix Domain Socket (`$XDG_RUNTIME_DIR/smc/daemon.sock`, mode `0600`) on Linux/macOS and Named Pipe (`\\.\pipe\shellmind-cage-<user>`) on Windows.
- **OS Storage Paths (via `directories` crate):**
  - Config/Vault: Linux `~/.config/smc/`, macOS `~/Library/Application Support/smc/`, Windows `%APPDATA%\smc\` (dir `0700`, vault/key files `0600` on Unix).
  - Workspace Snapshots: `<workspace>/.smc/snapshots/` (auto-ignored in `.gitignore`).
- **Standardized Exit Codes:**
  - `0` — Success
  - `1` — General runtime error
  - `2` — Invalid CLI args or `cage.toml` policy error
  - `10` — Sandbox violation / policy deny
  - `11` — Canary tripwire triggered
  - `12` — Cost / token / infinite-loop circuit breaker tripped
  - `13` — Manual Kill-Switch (`smc kill`) triggered

## 7. Vetted Core Rust Crates (Workspace Dependencies)

`clap` (derive), `serde` + `serde_json` + `toml`, `thiserror`, `tracing`, `tokio` (lean), `blake3`, `ed25519-dalek`, `argon2`, `chacha20poly1305`, `rand`, `rustls` + `rustls-native-certs` + `rcgen` + `rustls-pemfile`, `ratatui` + `crossterm`, `sysinfo`, `directories`, `globset`, `landlock` (Linux target-cfg), `libc` (Unix target-cfg), `windows-sys` (Windows target-cfg).

## 8. Security Threat Model & Explicit Non-Goals

- **Defends Against:** Prompt-injected AI agents, accidental destructive shell commands (`rm -rf`), secret exfiltration from `.env`/env vars, compromised npm/cargo/pip postinstall scripts, MCP rug-pull tool tampering, runaway token/API cost loops, and runaway background dev resource consumption.
- **Explicit Non-Goals:** Not a hardware hypervisor (does not defend against unpatched OS kernel zero-day privilege escalation exploits—for untrusted nation-state malware, run inside a hardware VM).

## 9. Release & CI Quality Bar

- **CI Matrix (`.github/workflows/ci.yml`):** Every push/PR must pass on `ubuntu-latest`, `macos-latest`, and `windows-latest`.
- **Binary Size Target:** `< 20 MB` stripped release binary (`opt-level = 3`, `lto = true`, `strip = true`, `overflow-checks = true`).
- **Performance Targets:** `< 15 ms` spawn overhead, `< 100 ms` CoW snapshot on 10k-file repo, `< 50 ms` idle-service wake, `< 5 ms` kill-switch termination.
- **Security Self-Scan:** `smg scan . --deep-audit` = `0` findings in `src/` and `crates/`.
