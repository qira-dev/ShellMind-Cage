<div align="center">

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="assets/wordmark-dark.svg">
  <source media="(prefers-color-scheme: light)" srcset="assets/wordmark-light.svg">
  <img alt="ShellMind Cage" src="assets/wordmark-light.svg" width="460">
</picture>

**Cross-Platform Pure-Rust Zero-Trust AI Agent Sandbox, Phantom-Token HTTPS Proxy, MCP Firewall, Time-Travel Rollback & Idle-Freeze Runtime**

*Confines AI coding agents (`claude`, `codex`, `cursor`, `openclaw`) and arbitrary CLI workloads inside OS-native rootless sandboxes (`Linux Landlock LSM`, `macOS Seatbelt SBPL`, `Windows Win32 Job Objects`)—swapping ephemeral phantom tokens over live `HTTPS CONNECT` MITM, pinning MCP tool schemas against rug-pulls, tripping live honeypot kill-switches, rewinding broken edits + SQLite DBs via BLAKE3 snapshots, freezing idle services to ~0% CPU, and signing every session in an Ed25519 BLAKE3 Merkle audit log—in one single native binary with zero Docker, zero Python, and zero Node.js.*

[![CI](https://github.com/qira-dev/ShellMind-Cage/actions/workflows/ci.yml/badge.svg)](https://github.com/qira-dev/ShellMind-Cage/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/qira-dev/ShellMind-Cage?label=Release&color=0284C7)](https://github.com/qira-dev/ShellMind-Cage/releases)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)
[![Rust](https://img.shields.io/badge/Rust-1.85%2B_(2021_Edition)-orange.svg)](Cargo.toml)
[![Sandbox](https://img.shields.io/badge/Sandbox-Linux_Landlock_%7C_macOS_Seatbelt_%7C_Windows_Job-informational.svg)](#cross-platform-sandbox--freeze-matrix)
[![Egress MITM](https://img.shields.io/badge/Egress-HTTPS_CONNECT_MITM_%7C_Phantom_Vault-teal.svg)](#system-architecture)
[![MCP Firewall](https://img.shields.io/badge/MCP-JSON--RPC_2.0_Schema_Pinning-purple.svg)](#the-10-pillar-zero-trust-runtime)
[![Audit](https://img.shields.io/badge/Audit-Ed25519_%2B_BLAKE3_Merkle_%7C_SARIF_2.1.0-informational.svg)](#the-10-pillar-zero-trust-runtime)

[**Architecture**](#system-architecture) · [**10-Pillar Runtime**](#the-10-pillar-zero-trust-runtime) · [**AI Plugin, MCP, Hooks & Subagents**](#ai-agent-ecosystem-claude-code-plugin-mcp-hooks-subagents--skills) · [**OS Sandbox Matrix**](#cross-platform-sandbox--freeze-matrix) · [**Quickstart**](#quickstart) · [**CLI Reference (17 Commands)**](#cli-command-reference) · [**Policy & Exit Codes**](#policy-schema-cagetoml--deterministic-exit-codes)

</div>

---

## Why ShellMind Cage?

Autonomous AI coding agents execute shell commands, edit files, query local databases, call external MCP tools, and consume live API credentials at machine speed. Running them directly on a developer workstation or CI runner exposes every secret in `~/.ssh`, `~/.aws`, `~/.env`, and browser profiles to prompt injection, hallucinated `rm -rf`, or poisoned MCP servers.

Existing containment approaches break down in practice:

1. **Docker / Heavy VMs** require root daemons, slow image builds, broken bind-mount permissions, and still hand real API keys straight into container environment variables where prompt injection can exfiltrate them.
2. **Wrapper Scripts & Approval Prompts** fatigue developers into clicking "Allow All" while offering zero defense against mid-session MCP tool rug-pulls, Unicode steganography, runaway LLM token spend, or broken multi-file edits.

**ShellMind Cage (`smc`)** eliminates both failure modes with a deterministic, zero-dependency Rust runtime:

- **Zero-Root OS-Native Sandboxing (`smc-sandbox`):** Enforces workspace confinement, deny-lists (`~/.ssh`, `~/.aws`, `~/.gnupg`, Chrome profiles), memory/PID caps, and atomic process-group termination directly via **Linux Landlock LSM + `PR_SET_NO_NEW_PRIVS`**, **macOS Seatbelt SBPL**, and **Windows Win32 Job Objects**—starting in milliseconds with no Docker daemon.
- **Zero-Exposure Phantom-Token `HTTPS CONNECT` MITM Proxy (`smc-egress`):** Real secrets stay encrypted on disk (**Argon2id + XChaCha20-Poly1305**) and zeroized in RAM. Every `smc run` / `smc wrap` auto-starts a local `EgressProxy` + ECDSA P-256 `LocalMitmCa`, injecting ephemeral `smc_ph_*` phantom tokens and `HTTP_PROXY`/`HTTPS_PROXY`/`SSL_CERT_FILE` into the agent. Real keys are swapped **only** for matching `(host, path_prefix, method)` bindings and any echoed secret (raw, Base64, URL-encoded) is redacted to `[REDACTED:SMC_SECRET]`.
- **Live Canary Honeypot Tripwire (`smc-canary`):** Plants decoy credential files inside the workspace and wires their tokens directly into the live `EgressProxy`. If a compromised agent attempts to exfiltrate a decoy token—or tampers with a decoy file—the tripwire fires `kill_tree()` immediately and exits with deterministic code **`11`**.
- **Semantic MCP Protocol Firewall (`smc-mcp-guard`):** Sits transparently on `stdio` JSON-RPC 2.0 in front of any MCP server, pinning every tool's schema hash with **BLAKE3** to block mid-session rug-pull mutations (`-32010`), stripping Unicode Tag/Bidi steganography (`U+E0000..U+E007F`, `U+202A..U+202E`), and enforcing `allow`/`deny`/`approve` tool policies.
- **BLAKE3 Time-Travel Rollback & Idle-Freeze (`smc-timetravel` · `smc-freeze`):** Content-addressed snapshots rewind broken agent edits and local **SQLite + WAL** databases in milliseconds, while `WakeProxy` freezes idle local services to ~0% CPU and wakes them transparently on incoming TCP traffic.
- **Live Sentinel Control Room & Cryptographic Receipts (`smc-tui` · `smc-audit`):** Every `smc run` and `smc wrap` auto-registers in `SessionRegistry` for live monitoring in `smc sentinel` and sub-5ms `smc kill`, while `--audit` seals every session into an **Ed25519-signed BLAKE3 Merkle receipt** exportable to JSON, Markdown, and **SARIF 2.1.0**.

| Capability | Raw Agent on Host | Docker Container | **ShellMind Cage (`smc`)** |
| :--- | :---: | :---: | :---: |
| Rootless / Zero Daemon Startup | Yes | No (root daemon / VM) | **Yes (OS-native, ms startup)** |
| Agent Never Sees Real API Keys | No | No (env vars readable) | **Yes (Phantom-Token HTTPS MITM)** |
| Blocks Echoed Secret Leaks in Responses | No | No | **Yes (Raw / Base64 / URL-encoded)** |
| Live Canary Exfiltration Auto-Kill | No | No | **Yes (Real-time `kill_tree`, exit `11`)** |
| MCP Schema Rug-Pull & Stego Firewall | No | No | **Yes (BLAKE3 pinning + Bidi/Tag filter)** |
| Instant File + SQLite WAL Time-Travel | No | No | **Yes (`smc snapshot` / `smc rewind`)** |
| Idle Service Freeze + Wake-on-Traffic | No | No | **Yes (`smc service freeze` / `proxy`)** |
| Tamper-Evident Signed Audit Receipt | No | No | **Yes (Ed25519 + BLAKE3 Merkle + SARIF)** |

---

## System Architecture

```mermaid
flowchart TD
    subgraph Surfaces["User & Agent Surfaces (smc / shellmind-cage — 16 Subcommands)"]
        S1["Zero-Config Wrappers & Runner\nsmc wrap claude|codex|cursor|openclaw · smc run"]
        S2["Live Control Room & Kill-Switch\nsmc sentinel (ratatui) · smc kill"]
        S3["MCP & Service Proxies\nsmc mcp proxy · smc service proxy"]
    end

    subgraph Runtime["ShellMind Cage Core Runtime (11 Pure-Rust Crates · #![forbid(unsafe_code)] Core)"]
        P_POL["Policy Engine (smc-policy)\ncage.toml v1 · Fail-Closed · 4 Presets"]
        P_SB["OS-Native Sandbox (smc-sandbox)\nLinux Landlock · macOS Seatbelt · Windows Job"]
        P_EG["Egress MITM & Vault (smc-egress)\nArgon2id/XChaCha20 · LocalMitmCa · Phantom Swap"]
        P_MCP["MCP Firewall (smc-mcp-guard)\nBLAKE3 Schema Pinning · Unicode Stego Filter"]
        P_CAN["Canary & Governor (smc-canary · smc-governor)\nLive Honeypot Tripwire (11) · USD/Loop Breaker (12)"]
        P_TT["Time-Travel & Freeze (smc-timetravel · smc-freeze)\nBLAKE3 CoW + SQLite WAL · SIGSTOP/NtSuspend + WakeProxy"]
    end

    subgraph Ledger["Observability, State & Cryptographic Proof"]
        L_REG[("Live SessionRegistry\nsessions_active.json (0600)")]
        L_AUD["Merkle Audit Log (smc-audit)\nEd25519 · BLAKE3 Chain · JSON/MD/SARIF"]
    end

    S1 --> P_POL --> P_SB
    S1 --> P_EG
    S1 --> P_CAN
    S1 --> P_TT
    S3 --> P_MCP
    S3 --> P_TT
    P_SB <-->|"Register / Unregister / Kill-Tree"| L_REG
    S2 <--> L_REG
    P_CAN -->|"on_tripwire -> kill_tree()"| P_SB
    P_SB & P_EG & P_CAN --> L_AUD
```

### Live HTTPS CONNECT MITM Phantom-Token Swap & Canary Tripwire Flow

Every `smc run` and `smc wrap` session automatically wires the local `EgressProxy`, `LocalMitmCa`, `PhantomRegistry`, `CanaryTrap`, and `SessionRegistry` together before spawning the caged process:

```mermaid
sequenceDiagram
    participant SMC as smc run / smc wrap
    participant REG as SessionRegistry & Sentinel
    participant PRX as Local EgressProxy + LocalMitmCa
    participant AGT as Caged Agent (Landlock / Seatbelt / Job)
    participant API as Upstream HTTPS API (e.g. api.openai.com)

    SMC->>PRX: Start on 127.0.0.1:0 with LocalMitmCa + PhantomRegistry + CanaryTokens
    SMC->>AGT: Spawn with HTTP_PROXY, HTTPS_PROXY, SSL_CERT_FILE & smc_ph_* tokens
    SMC->>REG: Register ActiveSession (PID, workspace, preset)
    AGT->>PRX: CONNECT api.openai.com:443 + Authorization: Bearer smc_ph_...
    PRX->>PRX: Verify allow_hosts, block private IPs, scan for canary tokens
    alt Canary Token Detected in Outbound Payload
        PRX-->>AGT: 403 Forbidden (SMC-BLOCKED: CANARY TRIPWIRE)
        PRX->>SMC: on_tripwire() -> sandbox.kill_tree() immediately (exit 11)
    else Authorized Binding Matches (host + path_prefix + method)
        PRX->>API: TLS Upstream Request with real secret swapped in RAM
        API-->>PRX: HTTPS 200 Response (even if secret echoed back)
        PRX->>PRX: Redact raw / Base64 / URL-encoded secrets -> [REDACTED:SMC_SECRET]
        PRX-->>AGT: Clean HTTPS 200 Response
    end
    AGT-->>SMC: Process exits
    SMC->>REG: Unregister ActiveSession
    SMC->>PRX: Stop proxy & revoke_all() phantom tokens (zeroized)
```

---

## The 10-Pillar Zero-Trust Runtime

ShellMind Cage is architected as **11 focused, independently tested Rust crates** linked into a single native binary (`smc` / `shellmind-cage`):

| # | Pillar | Crate | Core Mechanism | CLI Entrypoints |
| :-: | :--- | :--- | :--- | :--- |
| **1** | **Host Core & Fail-Closed Policy** | `smc-core`, `smc-policy` | Cross-OS capability probe, deterministic exit codes, schema-v1 `cage.toml` validator & 4 presets (`dev`, `strict`, `ci`, `paranoid`) | `smc init`, `smc doctor`, `smc policy check` |
| **2** | **OS-Native Rootless Sandbox** | `smc-sandbox` | Linux Landlock LSM + `RLIMIT_AS` + `setpgid`/`killpg`, macOS Seatbelt SBPL, Windows Win32 Job Objects | `smc run`, `smc wrap` |
| **3** | **Zero-Exposure Egress & Vault** | `smc-egress` | Argon2id + XChaCha20-Poly1305 encrypted vault, `smc_ph_*` phantom registry, local ECDSA P-256 `LocalMitmCa`, `HTTPS CONNECT` MITM swap & bidirectional leak redactor | `smc vault set\|list\|rm`, `smc ca export`, auto-wired in `smc run` / `wrap` |
| **4** | **BLAKE3 Time-Travel & Replay** | `smc-timetravel` | Content-addressed BLAKE3 workspace snapshots, atomic SQLite + WAL checkpoint/rewind, deterministic offline JSONL session replay | `smc snapshot`, `smc rewind`, `smc replay`, `--checkpoint` |
| **5** | **Semantic MCP Firewall** | `smc-mcp-guard` | Transparent `stdio` JSON-RPC 2.0 proxy, BLAKE3 tool schema rug-pull pinner (`-32010`), Unicode Tag/Bidi steganography & injection filter | `smc mcp proxy` |
| **6** | **Live Canary Honeypot** | `smc-canary` | Workspace decoy credential files + live `EgressProxy` exfiltration tripwire (`on_tripwire` -> instant `kill_tree()`, exit `11`) | `smc run --canary`, `smc wrap --canary` |
| **7** | **Cost & Loop Governor** | `smc-governor` | Deterministic LLM USD spend cap, sliding 1-minute token rate limiter, and identical-call loop circuit breaker (exit `12`) | `smc governor check` |
| **8** | **Idle Process Freeze & WakeProxy** | `smc-freeze` | Cross-OS process suspend/resume (`SIGSTOP`/`SIGCONT`, Windows `NtSuspendProcess` + working-set trim) & transparent TCP wake-on-traffic proxy | `smc service freeze\|wake\|status\|proxy` |
| **9** | **Signed Merkle Audit Receipts** | `smc-audit` | Append-only BLAKE3 Merkle hash chain with Ed25519 signatures, single-byte tamper detection & JSON / Markdown / **SARIF 2.1.0** export | `smc run --audit`, `smc audit verify\|export` |
| **10** | **Live Sentinel TUI & Kill-Switch** | `smc-tui` | 60fps `ratatui` live control room, `SessionRegistry` (`0600` ledger), zero-config agent wrappers & sub-5ms process-tree Kill-Switch | `smc sentinel`, `smc kill`, `smc wrap` |

---

## AI Agent Ecosystem: Claude Code Plugin, MCP, Hooks, Subagents & Skills

ShellMind Cage enforces a strict **zero-trust split**: the human operator controls the cage from the outside (`smc wrap`, `smc vault`, `smc kill`, `smc rewind`), while the AI agent receives a **read-only + safe-checkpoint plugin** so it understands its boundaries, takes automatic backups before risky edits, and never attempts to touch forbidden credentials or bypass `403 SMC-BLOCKED` egress rules.

### Install as a Claude Code Plugin (One Command)

```bash
# Inside Claude Code (v2.1+):
/plugin marketplace add qira-dev/ShellMind-Cage
/plugin install shellmind-cage@shellmind-cage
```

Or connect any MCP-compatible client (**Cursor, Windsurf, Codex, OpenClaw, AntiGravity**) using [`.mcp.json`](.mcp.json):

```json
{
  "mcpServers": {
    "shellmind-cage": {
      "command": "smc",
      "args": ["mcp", "serve"]
    }
  }
}
```

### Bundled Plugin Components

| Component | Location | What It Provides |
| :--- | :--- | :--- |
| **Read-Only + Safe-Checkpoint MCP Server** | `smc mcp serve` ([`.mcp.json`](.mcp.json)) | 8 annotated JSON-RPC 2.0 tools (`cage_doctor`, `cage_policy_summary`, `cage_snapshot`, `cage_snapshots_list`, `cage_diff`, `cage_sessions`, `cage_audit_verify`, `cage_governor_check`). Intentionally excludes `vault`, `kill`, `rewind`, and policy writes. |
| **Native Pure-Rust Lifecycle Hooks** | [`hooks/hooks.json`](hooks/hooks.json) | `SessionStart` (`smc hook session-start`) injects active `cage.toml` & `smc_ph_*` context; `PreToolUse` (`smc hook pre-tool`) blocks `~/.ssh`, `~/.aws`, canary decoys, and `rm -rf /` via `permissionDecision: "deny"` and auto-creates BLAKE3 checkpoints before mutating edits. |
| **Specialized Subagents** | [`agents/`](agents/) | `cage-auditor` (read-only sandbox, policy & Ed25519 Merkle receipt auditor) and `cage-timetravel` (snapshot delta investigator & rollback guide). |
| **Slash Commands** | [`commands/`](commands/) | `/shellmind-cage:cage-status`, `/shellmind-cage:cage-snapshot`, `/shellmind-cage:cage-diff`, `/shellmind-cage:cage-audit`. |
| **Agent Skills** | [`skills/`](skills/) | [`shellmind-cage`](skills/shellmind-cage/SKILL.md) (phantom-token & egress operating manual) and [`cage-checkpoint`](skills/cage-checkpoint/SKILL.md) (safe multi-file refactor workflow). |

---

## Cross-Platform Sandbox & Freeze Matrix

| Subsystem | Linux (All Distros, Rootless) | macOS (Apple Silicon & Intel) | Windows (10 / 11) |
| :--- | :--- | :--- | :--- |
| **Filesystem Isolation** | Landlock LSM (`V1`–`V5` ABI + V4+ TCP proxy-port confinement) + `PR_SET_NO_NEW_PRIVS` | Seatbelt SBPL (`sandbox-exec`) workspace, `~/Library/Keychains` deny & `localhost:<port>` network lock | Win32 Job Object (`KILL_ON_JOB_CLOSE`, UI/clipboard isolation, memory/PID caps; AppContainer API probed) |
| **Memory & Process Limits** | Opt-in `RLIMIT_AS` (V8/Node/Go safe) + private `TMPDIR` + child env scrubbing + `setpgid`/`killpg` | Private `TMPDIR` + child env scrubbing + process group (`setpgid` / `killpg`) | Win32 Job Object + private `TMPDIR` + child env scrubbing |
| **Egress & HTTPS MITM** | Streaming SSE/chunked `EgressProxy` + `LocalMitmCa` + IPv4/IPv6 SSRF & live `HTTP 429` Governor | Streaming SSE/chunked `EgressProxy` + `LocalMitmCa` + IPv4/IPv6 SSRF & live `HTTP 429` Governor | Streaming SSE/chunked `EgressProxy` + `LocalMitmCa` + IPv4/IPv6 SSRF & live `HTTP 429` Governor |
| **Idle Freeze / Thaw** | `SIGSTOP` / `SIGCONT` + `/proc/<pid>/stat` state & start-time guard | `SIGSTOP` / `SIGCONT` | `NtSuspendProcess` / `NtResumeProcess` + `SetProcessWorkingSetSize` |
| **CI Verification** | `ubuntu-latest` (`fmt`, `clippy -D warnings`, `54/54` tests) | `macos-latest` (`fmt`, `clippy -D warnings`, `54/54` tests) | `windows-latest` (`fmt`, `clippy -D warnings`, `54/54` tests) |

---

## Quickstart

### 1. One-Command Install (Tag-Pinned + SHA256-Verified)

**Linux (`x86_64`) & macOS (`arm64`):**

```bash
curl -fsSL https://raw.githubusercontent.com/qira-dev/ShellMind-Cage/main/install.sh | bash
```

**Windows (`x86_64` PowerShell):**

```powershell
irm https://raw.githubusercontent.com/qira-dev/ShellMind-Cage/main/install.ps1 | iex
```

### 2. Build & Install from Source (Rust 1.85+)

```bash
git clone https://github.com/qira-dev/ShellMind-Cage.git
cd ShellMind-Cage
cargo install --path . --locked
```

This installs both `smc` (short CLI) and `shellmind-cage` into `~/.cargo/bin`.

### 3. Verify Host Capabilities & Initialize a Workspace

```bash
# Probe OS sandbox, CoW snapshot, process-freeze & vault readiness
smc doctor

# Generate a fail-closed cage.toml policy (dev | strict | ci | paranoid)
smc init --preset dev
smc policy check -f cage.toml
```

### 4. Wrap an AI Agent or Run Any Command Inside the Cage

```bash
# Zero-config hardened wrappers (auto-starts EgressProxy, MITM CA & SessionRegistry)
smc wrap claude --checkpoint --canary --audit session.audit.json
smc wrap codex --preset strict
smc wrap cursor --dry-run
smc wrap openclaw

# Execute any command with pre-run checkpoint, live canary tripwire & signed audit receipt
smc run --checkpoint --canary --audit run.audit.json -- cargo test

# Export the local ECDSA P-256 Root CA PEM (if configuring external tools manually)
smc ca export --out ./smc-ca.pem
```

### 5. Store Encrypted Secrets (Zero-Exposure Phantom Vault)

```bash
export SMC_VAULT_PASSPHRASE="your-strong-master-passphrase"
smc vault set openai_key --value "sk-live-..."
smc vault list
```

Bind `openai_key` in `cage.toml` under `[[vault.bindings]]` (see [`cage.toml.example`](cage.toml.example)): the caged agent receives only an ephemeral `smc_ph_*` token, while `EgressProxy` swaps the real key solely for authorized `(host, path_prefix, method)` requests and redacts any echoed secret from responses.

### 6. Monitor Live Sessions, Time-Travel, MCP Firewall & Idle-Freeze

```bash
# Live ratatui Sentinel control room (or single non-interactive snapshot)
smc sentinel
smc sentinel --once

# Instant sub-5ms Kill-Switch for one session or all caged process trees
smc kill --all

# Wrap any stdio MCP server with BLAKE3 schema pinning & Unicode stego filtering
smc mcp proxy -- npx -y @modelcontextprotocol/server-filesystem .

# Snapshot, diff & rewind workspace files + local SQLite WAL databases
smc snapshot --label before-refactor
smc rewind --diff
smc rewind

# Freeze/wake a local PID or front it with an auto-freeze TCP WakeProxy
smc service freeze 12345
smc service wake 12345
smc service proxy --listen 127.0.0.1:8080 --target 127.0.0.1:11434 --pid 12345 --idle-after 300

# Verify & export cryptographic Ed25519 + BLAKE3 Merkle audit receipts
smc audit verify run.audit.json
smc audit export run.audit.json --format sarif --output audit.sarif
```

---

## CLI Command Reference

| Command | Purpose | Key Flags |
| :--- | :--- | :--- |
| `smc init` | Generate canonical `cage.toml` policy | `--preset <dev\|strict\|ci\|paranoid>`, `-o/--output`, `--force` |
| `smc doctor` | Probe OS sandbox, freeze & path readiness | `--json` |
| `smc policy check` | Fail-closed `cage.toml` schema validation | `-f/--file <cage.toml>` |
| `smc run -- <CMD>` | Run command in OS sandbox + streaming `EgressProxy` + live `SessionGovernor` + `SessionRegistry` | `-p/--policy`, `--preset`, `-w/--workspace`, `--checkpoint`, `--canary`, `--audit`, `--vault`, `--no-proxy`, `--allow-loopback-proxy`, `--allow-degraded` |
| `smc wrap <AGENT>` | Hardened zero-config wrapper (`claude`, `codex`, `cursor`, `openclaw`) | `--preset`, `-w/--workspace`, `--checkpoint`, `--canary`, `--audit`, `--vault`, `--no-proxy`, `--allow-loopback-proxy`, `--allow-degraded`, `--dry-run` |
| `smc sentinel` | Launch live `ratatui` Sentinel control room + Live Event Stream (`k` kill confirms `y`) | `--once` (non-interactive snapshot) |
| `smc kill` | Sub-5ms Kill-Switch terminating caged process trees (with PID start-time guard) | `--session <ID>`, `--all` |
| `smc ca <export\|status\|rotate>` | Export, inspect, or rotate the local ECDSA P-256 Root CA PEM certificate | `-o/--out <FILE>` |
| `smc vault <set\|list\|rm\|import>` | Manage Argon2id + XChaCha20-Poly1305 credential vault or import `.env` files | `--value`, `--vault <PATH>` (uses `SMC_VAULT_PASSPHRASE`) |
| `smc mcp <proxy\|serve\|trust>` | Stdio MCP firewall + `.smc-mcp.lock` (`proxy`), read-only MCP server (`serve`), or reset lockfile (`trust`) | `-p/--policy`, `--preset`, `--auto-approve`, `--lockfile`, `-w/--workspace` |
| `smc hook <pre-tool\|session-start>` | Pure-Rust field-aware Claude Code / Cursor lifecycle hooks (with 5s checkpoint debounce) | Reads hook JSON from stdin, emits `hookSpecificOutput` JSON |
| `smc governor check` | Evaluate LLM USD spend, token rate & loop caps | `--model`, `--input-tokens`, `--output-tokens`, `-p/--policy`, `--preset` |
| `smc service <freeze\|wake\|status\|proxy>` | Suspend/resume idle PIDs or run auto-freeze TCP `WakeProxy` | `--listen`, `--target`, `--pid`, `--idle-after`, `--wake-timeout-ms` |
| `smc audit <verify\|pubkey\|export>` | Print pinned Ed25519 pubkey, verify Merkle chain (`--pubkey`), or export receipt | `--pubkey <B64>`, `--format <json\|markdown\|sarif>`, `-o/--output` |
| `smc snapshot` | Create or list BLAKE3 content-addressed snapshots | `-w/--workspace`, `-l/--label`, `--list` |
| `smc rewind [STEP_ID]` | Diff or rewind workspace files & SQLite WAL DBs | `-w/--workspace`, `--diff` |
| `smc replay <SESSION_ID>` | Deterministically replay recorded session offline | `-w/--workspace`, `--until <STEP>`, `--json` |

---

## Policy Schema (`cage.toml`) & Deterministic Exit Codes

See [`cage.toml.example`](cage.toml.example) for a complete annotated configuration. Built-in presets scale containment cleanly from local development to air-gapped CI:

| Preset | Network Default | Default Hosts | Memory / PID Cap | MCP Default |
| :--- | :--- | :--- | :---: | :---: |
| `dev` | `deny` | Anthropic, OpenAI, Gemini, GitHub, crates.io | `4096 MB` / `128` | `approve` |
| `strict` | `deny` | Explicit allowlist only | Hardened | `approve` |
| `ci` | `deny` | Non-interactive CI allowlist | Hardened | `deny` |
| `paranoid` | `deny` | Zero outbound hosts | Minimal | `deny` |

Every failure class maps to a **deterministic, scriptable exit code** (verified in [`crates/smc-core/src/error.rs`](crates/smc-core/src/error.rs)):

| Exit Code | Constant | Meaning |
| :---: | :--- | :--- |
| **`0`** | `EXIT_OK` | Command completed cleanly with zero violations |
| **`1`** | `EXIT_RUNTIME_ERR` | General runtime, I/O, or unsupported platform error |
| **`2`** | `EXIT_POLICY_ERR` | Invalid, missing, or fail-closed `cage.toml` policy error |
| **`10`** | `EXIT_SANDBOX_VIOLATION` | OS sandbox boundary violation |
| **`11`** | `EXIT_CANARY_TRIPPED` | Live canary token exfiltration or decoy file tampering detected |
| **`12`** | `EXIT_GOVERNOR_TRIPPED` | LLM USD budget, token-rate, or identical-loop circuit breaker tripped |
| **`13`** | `EXIT_KILL_SWITCH` | Session terminated by manual Kill-Switch |

---

## Security & License

- **Security Model & Disclosures:** See [`SECURITY.md`](SECURITY.md).
- **Contributing & Engineering Standards:** See [`CONTRIBUTING.md`](CONTRIBUTING.md), [`BLUEPRINT.md`](BLUEPRINT.md), and [`ROADMAP.md`](ROADMAP.md).
- **License:** Released under the [MIT License](LICENSE).
