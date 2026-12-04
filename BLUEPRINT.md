# ShellMind Cage (`smc`) — Master Architectural Blueprint

**Version:** 0.1.0-draft  
**Stack:** 100% Pure Rust (`rustc` stable, zero Python/Node/VM runtime dependencies; minimal OS-native C/Win32/Darwin FFI only where kernel APIs require it)  
**Targets:** Cross-Platform Single Static Binary — Linux (Ubuntu, Debian, AlmaLinux, RHEL, Fedora, Arch — rootless, distro-independent), macOS (Apple Silicon `arm64` & `x86_64`), Windows 10/11 (`x86_64` & `arm64`)  
**Binary Name:** `smc` (`shellmind-cage`)

## 1. Mission & Category Definition

**ShellMind Cage (`smc`)** is an all-in-one **Zero-Trust AI Agent Runtime, Credential Proxy, MCP Firewall, Time-Travel Rollback Engine, and Idle-Freeze Micro-Runtime** delivered as a single ultra-fast Rust binary.

Just as `ShellMind Guard` consolidates 13+ security scanners into one engine for **code security**, `ShellMind Cage` consolidates 12+ fragmented runtime/isolation/ops tools (`Docker`/`Bubblewrap`/`Firejail`, `Vault`/`Doppler`, `mitmproxy`, `auditd`, `MCP proxies`, `CoW snapshots`, `htop`, `rate limiters`, `canary tripwires`, `idle process freezers`) into one cohesive engine for **AI agent & local workload execution safety**.

### Non-Negotiable Engineering Principles
1. **Zero Runtime Bloat:** Single native binary, zero Python, zero Node.js, zero Docker daemon required, zero kernel modules or root privileges required for core operation.
2. **True Cross-Platform Parity:** Every pillar compiles and runs natively on Linux (all major distros), macOS, and Windows via strict Rust trait abstractions (`SandboxBackend`, `SnapshotBackend`, `FreezeBackend`, `KeyringBackend`).
3. **Zero-Trust by Default:** Default-deny egress, default-deny filesystem outside the workspace, zero plaintext secret exposure to child processes, fail-closed policy enforcement.
4. **Sub-Millisecond Hot Path:** Sync-first / lean async Rust architecture, `overflow-checks = true`, `cargo clippy --workspace --all-targets -- -D warnings` (0 warnings), `0` self-scan findings.

## 2. The 10 Core Pillars (No Single-Tool Alternative)

### Pillar 1 — Cross-Platform OS-Native Zero-Root Sandbox (`smc-sandbox`)
Enforces kernel-level filesystem, process, and network boundaries without requiring `sudo` or Docker:
- **Linux (All Distros):** Auto-negotiated `Landlock LSM` (ABI v1–v5) + `seccomp-bpf` syscall filter + Rootless User/Mount/PID Namespaces + `PR_SET_NO_NEW_PRIVS` + `RLIMIT` caps.
- **macOS (ARM64/x86_64):** Dynamically generated Apple **Seatbelt** (`sandbox_init` / SBPL) profiles enforcing read/write/network/mach allowlists + process group containment.
- **Windows (10/11):** Native Win32 **AppContainer** + **Restricted Tokens** + **Job Objects** (`JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE`, memory/CPU/active-process limits).
- **Capability Negotiation (`smc doctor`):** Detects kernel/OS feature support at startup and reports exact enforcement level (`HARD_KERNEL`, `OS_PROFILE`, `PROXY_GUARDED`) without silently degrading.

### Pillar 2 — Zero-Trust Credential Vault & Phantom-Token Proxy (`smc-vault`)
Eliminates secret leakage to AI agents, subprocesses, and third-party dependencies:
- **Encrypted Local Vault:** `Argon2id` KDF + `XChaCha20-Poly1305` authenticated encryption with optional OS Keychain sealing (Linux Secret Service, macOS Keychain, Windows DPAPI).
- **Phantom Token Injection:** Child agents receive non-functional phantom tokens (`smc_ph_<24-byte-base62>`) in environment variables or virtual `.env` views.
- **Domain-Bound Egress Swap:** The local Rust TLS/HTTP egress proxy replaces phantom tokens with real credentials **only** when the destination matches an exact allowlisted `(host, path_prefix, method)` rule and passes strict TLS certificate validation.
- **Bidirectional Leak Redactor:** Scans both outbound requests (to non-allowlisted hosts) and inbound responses/stdout/stderr for real secret bytes (raw, base64, URL-encoded) and redacts or blocks immediately.

### Pillar 3 — MCP Protocol Firewall & Semantic Tool-Call Guard (`smc-mcp-guard`)
Sits transparently in front of any `stdio` or `Streamable HTTP/SSE` MCP server:
- **Per-Tool Policy Engine:** Fine-grained allow / deny / ask-human rules per MCP server, tool name, and argument constraints (e.g., path glob allowlists, blocked command AST/regex patterns).
- **Tool Rug-Pull Detection:** Computes BLAKE3 hashes of every MCP tool schema and description at session start; blocks and alerts immediately if a remote MCP server mutates tool definitions mid-session.
- **Indirect Prompt-Injection & Stego Filter:** Scans tool outputs for hidden Unicode Bidi/Tag characters, zero-width payload smuggling, and suspicious instruction overrides before forwarding to the LLM.

### Pillar 4 — Time-Travel Filesystem, DB & Session Replay (`smc-timetravel`)
Instant undo and deterministic debugging for autonomous agent sessions:
- **Content-Addressed CoW Snapshots:** BLAKE3 object store using native zero-copy primitives where available (Linux `FICLONE`/reflink, macOS APFS `clonefile`, Windows NTFS hardlink/content-store) with automatic portable fallback—works on `ext4`, `xfs`, `btrfs`, `APFS`, and `NTFS` with zero kernel drivers.
- **Pre-Mutation Checkpoints:** Automatically snapshots workspace files and local SQLite/embedded DBs before every destructive shell command or mutating MCP tool call.
- **1-Second Rewind:** `smc rewind <step_id>` restores workspace state cleanly (including untracked files) and shows a compact diff.
- **Deterministic Offline Replay:** Records every stdin/stdout, MCP JSON-RPC frame, and HTTP interaction so `smc replay <session_id> --until <step>` replays exact agent runs without spending API tokens.

### Pillar 5 — Idle-First Freeze & Wake-on-Request Micro-Runtime (`smc-freeze`)
Stops background dev stacks, containers, and paused agents from draining RAM and CPU:
- **OS-Native Process Freeze:** Linux `cgroups v2` freezer (with `SIGSTOP` rootless fallback), macOS `SIGSTOP`/`SIGCONT`, Windows `NtSuspendProcess`/`NtResumeProcess` + `SetProcessWorkingSetSizeEx` working-set memory trim.
- **Built-In Wake-on-Request TCP/HTTP Proxy:** Holds configured local ports open while the target service is frozen; on incoming connection, buffers the initial bytes, unfreezes the service in milliseconds, and splices the stream seamlessly.
- **Auto-Idle Policy:** Configurable idle timeout per service (e.g., `idle_after = "5m"`) so 20+ local dev services stay at 0% CPU until actually hit.

### Pillar 6 — Honeypot / Canary-File Tripwire (`smc-canary`)
Active trap detection for compromised packages, supply-chain scripts, and prompt-injected agents:
- **Virtual Decoy Assets:** Places realistic canary files (e.g., decoy `.env.production`, decoy cloud credential files, decoy SSH key) containing unique tracked canary tokens inside the sandbox view.
- **Instant Tripwire Response:** The moment any process reads a canary file or attempts to exfiltrate a canary token over HTTP/DNS, `smc` freezes the entire process tree, captures a forensic snapshot, and triggers an immediate alert.

### Pillar 7 — Token, Cost & Runaway-Loop Circuit Breaker (`smc-governor`)
Protects developers from overnight API bill burn and infinite agent loops:
- **Provider-Aware Proxy Accounting:** Tracks token usage and estimated USD spend across Anthropic, OpenAI, Google Gemini, OpenRouter, and custom OpenAI-compatible endpoints at the egress proxy layer.
- **Hard Budget Caps:** Enforces `max_session_usd`, `max_tokens_per_min`, and `max_requests_per_min`.
- **Loop Detection:** Detects repetitive identical tool/command/API cycles (e.g., same failing test/edit loop repeated N times) and automatically pauses the agent for human review.

### Pillar 8 — Live Sentinel TUI & Instant Kill-Switch (`smc-tui`)
Unified real-time mission control inside the terminal (`ratatui` + `sysinfo`):
- **Live Fleet Dashboard:** Displays all caged agents and managed local services, open ports, live file mutations, outbound domains, CPU/RAM, token spend, and interactive approval queue.
- **Sub-5ms Instant Kill-Switch (`K` / `smc kill --all`):** Atomically kills the entire process tree (`killpg`/cgroup kill on Linux, `killpg` on macOS, `TerminateJobObject` on Windows) and revokes all active phantom tokens immediately.

### Pillar 9 — Cryptographic Merkle Audit Log & Compliance Receipts (`smc-audit`)
Tamper-evident proof of everything an agent did and did not touch:
- **Ed25519-Signed BLAKE3 Merkle Chain:** Every command, file hash delta, MCP call, network egress, canary event, and policy decision is chained into an append-only local log.
- **Verification & Export:** `smc audit verify <session>` validates cryptographic integrity; exports to JSON, Markdown summary, and SARIF.

### Pillar 10 — Policy-as-Code & Zero-Config Agent Wrappers (`smc-policy` + `smc-cli`)
Zero-friction adoption for daily developer workflows:
- **Declarative `cage.toml`:** Human-readable policy file with built-in profiles (`strict`, `dev`, `ci`, `paranoid`).
- **One-Command Wrappers:** `smc wrap claude`, `smc wrap codex`, `smc wrap cursor`, `smc wrap openclaw`, `smc wrap -- <any-cmd>`.
- **Built-In `smc doctor` & `smc init`:** Automatically detects OS capabilities and generates a tailored `cage.toml`.

## 3. Workspace Crate Architecture

```text
ShellMind-Cage/
├── Cargo.toml                  # Workspace root (overflow-checks = true, LTO, strip)
├── BLUEPRINT.md                # This master architecture specification
├── ROADMAP.md                  # Phased implementation & verification roadmap
├── crates/
│   ├── smc-core/               # Shared types, config, session IDs, cross-platform traits
│   ├── smc-policy/             # cage.toml parser, presets, glob/domain/tool rule evaluator
│   ├── smc-sandbox/            # OS-native sandbox backends (linux.rs, macos.rs, windows.rs)
│   ├── smc-vault/              # Argon2id+XChaCha20 vault, phantom tokens, egress swap & redactor
│   ├── smc-mcp-guard/          # Transparent stdio/HTTP MCP firewall, rug-pull & stego detector
│   ├── smc-timetravel/         # BLAKE3 CoW snapshot store, DB checkpoints, rewind & replay
│   ├── smc-freeze/             # Idle-first process freeze + wake-on-request TCP/HTTP proxy
│   ├── smc-canary/             # Decoy canary files, token tripwires, forensic freeze triggers
│   ├── smc-governor/           # LLM token/cost accounting, rate limits, runaway-loop breaker
│   ├── smc-audit/              # Ed25519 + BLAKE3 Merkle audit log, verifier, JSON/SARIF export
│   └── smc-tui/                # ratatui live sentinel dashboard, approvals, instant kill-switch
└── src/
    └── main.rs                 # Thin CLI binary (`smc`) wiring all 11 crates
```

## 4. Target CLI Surface (`smc`)

| Command | Purpose |
|---|---|
| `smc init [--preset dev\|strict\|ci\|paranoid]` | Generate `cage.toml` for the current project |
| `smc doctor` | Verify OS sandbox, CoW snapshot, freeze, and keychain capabilities |
| `smc run [--policy cage.toml] -- <cmd...>` | Run any command/agent inside the full 10-pillar cage |
| `smc wrap <claude\|codex\|cursor\|openclaw>` | Zero-config preset wrapper for popular AI coding agents |
| `smc vault set\|list\|rm\|bind <KEY> --host <DOMAIN>` | Manage encrypted secrets & domain-bound phantom tokens |
| `smc mcp proxy -- <server-cmd...>` | Wrap any MCP server with the semantic MCP firewall |
| `smc rewind [step_id] [--diff]` | Time-travel rollback workspace & DB to any checkpoint |
| `smc replay <session_id> [--until N]` | Deterministic offline replay of a recorded agent session |
| `smc service add\|freeze\|wake\|ls` | Register local dev services with idle-freeze & wake-on-request |
| `smc sentinel` | Launch the live `ratatui` dashboard & interactive approval/kill-switch UI |
| `smc kill [--session ID \| --all]` | Instant sub-5ms process-tree kill & phantom token revocation |
| `smc audit verify\|export <session_id>` | Verify BLAKE3 Merkle integrity & export compliance receipts |

## 5. Quality, Performance & Release Bar

- **Binary Size Target:** `< 20 MB` stripped release binary (`opt-level = 3`, `lto = true`).
- **Startup Overhead:** `< 15 ms` from `smc run` to child process spawn.
- **Snapshot Speed:** `< 100 ms` on a 10,000-file repository via CoW/content-addressing.
- **CI Matrix:** Automated GitHub Actions tests on `ubuntu-latest`, `macos-latest`, and `windows-latest` on every push.
- **Security Hygiene:** `cargo clippy --workspace --all-targets -- -D warnings` (0 warnings), `smg scan . --deep-audit` (0 findings in `src/` and `crates/`), zero `unsafe` outside strictly audited OS-FFI wrappers in `smc-sandbox` and `smc-freeze`.
