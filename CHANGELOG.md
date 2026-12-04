# Changelog

## v2.1.0 — 2026-12-04

Full AI-agent ecosystem release + end-to-end runtime integration hardening for **ShellMind Cage (`smc`)**.

### Added
- **Read-Only & Safe-Checkpoint MCP Server (`smc mcp serve` + `.mcp.json`):** Full stdio JSON-RPC 2.0 MCP server (`protocolVersion: 2025-06-18`) exposing 8 annotated tools (`cage_doctor`, `cage_policy_summary`, `cage_snapshot`, `cage_snapshots_list`, `cage_diff`, `cage_sessions`, `cage_audit_verify`, `cage_governor_check`) with zero privilege escalation (`vault`, `kill`, `rewind`, and policy writes intentionally excluded).
- **Native Pure-Rust Lifecycle Hooks (`smc hook pre-tool` & `smc hook session-start` + `hooks/hooks.json`):** Cross-OS Claude Code & Cursor hooks that block sensitive credential/canary paths and catastrophic shell commands via official `hookSpecificOutput.permissionDecision = "deny"` JSON, auto-create BLAKE3 time-travel checkpoints before mutating tools, and inject active `cage.toml` & phantom-token context at session start.
- **Claude Code Plugin & Marketplace Package (`.claude-plugin/plugin.json`, `.claude-plugin/marketplace.json`):** One-command plugin bundling the MCP server, hooks, 2 specialized subagents (`agents/cage-auditor.md`, `agents/cage-timetravel.md`), 4 slash commands (`commands/cage-status.md`, `cage-snapshot.md`, `cage-diff.md`, `cage-audit.md`), and 2 agent skills (`skills/shellmind-cage/SKILL.md`, `skills/cage-checkpoint/SKILL.md`).
- **Live End-to-End Runtime Wiring:** Auto-started `EgressProxy` + ECDSA P-256 `LocalMitmCa` (`HTTPS CONNECT` MITM phantom-token swap & echoed secret redaction), `smc ca export`, live `SessionRegistry` auto-registration in `smc run`/`smc wrap`, real-time canary exfiltration tripwire (`on_tripwire` -> `kill_tree()`, exit `11`), and `smc service proxy` (`WakeProxy` CLI).
- **Installers & Repository Polish:** Dark/light SVG wordmarks, tag-pinned SHA256-verified `install.sh` & `install.ps1`, `cage.toml.example`, `SECURITY.md`, and `CONTRIBUTING.md`.

## v1.0.0 — 2026-12-04

Initial cross-platform production release of **ShellMind Cage (`smc`)** — a single pure-Rust binary consolidating 10 core runtime security and local-ops pillars across **Linux** (all major distros, rootless), **macOS** (Apple Silicon & Intel), and **Windows** (10/11).

### Highlights (11 Crates, 10 Pillars)
- **Workspace & Policy Engine (`smc-core`, `smc-policy`):** Canonical `cage.toml` schema v1, 4 hardened presets (`dev`, `strict`, `ci`, `paranoid`), fail-closed validation (exit code `2`), host/MCP evaluators, and `smc doctor` capability probing.
- **OS-Native Zero-Root Sandbox (`smc-sandbox`):** Linux rootless `Landlock LSM` + `PR_SET_NO_NEW_PRIVS` + `RLIMIT_AS` + `setpgid`/`killpg`; macOS dynamic Apple `Seatbelt` SBPL; Windows Win32 `Job Objects` (`KILL_ON_JOB_CLOSE`, memory/PID caps, `TerminateJobObject`); wired to `smc run`.
- **Zero-Trust Credential Vault & Egress Proxy (`smc-egress`):** `Argon2id` + `XChaCha20-Poly1305` encrypted vault (`0700`/`0600` perms, `zeroize`), `smc_ph_*` phantom tokens, domain/path/method-bound egress swap, bidirectional leak redaction (raw, Base64, URL-encoded), and `smc vault set|list|rm`.
- **Time-Travel CoW Snapshots & Replay (`smc-timetravel`):** BLAKE3 content-addressed snapshots, WAL-safe SQLite checkpointing, sub-100ms `smc rewind [--diff]`, and deterministic offline JSONL `smc replay`.
- **MCP Protocol Firewall & Rug-Pull Guard (`smc-mcp-guard`):** Transparent `stdio` JSON-RPC 2.0 MCP proxy (`smc mcp proxy`), per-tool policy enforcement, BLAKE3 schema rug-pull detection (`-32010`), and Unicode Tag/Bidi/zero-width stego + indirect prompt-injection filtering.
- **Canary-File Tripwires & Cost/Loop Governor (`smc-canary`, `smc-governor`):** Virtual honeypot decoys (exit code `11`), provider-aware LLM USD/token budgets, 60s rolling rate caps, and consecutive infinite-loop circuit breaker (exit code `12`).
- **Idle-First Freeze & Wake-on-Request (`smc-freeze`):** Cross-platform process freeze/thaw (Linux/macOS `SIGSTOP`/`SIGCONT`, Windows `NtSuspendProcess` + working-set trim), TCP/HTTP `WakeProxy`, and `smc service freeze|wake|status`.
- **Cryptographic Merkle Audit Log (`smc-audit`):** Ed25519-signed BLAKE3 Merkle audit receipts (`smc run --audit`, `smc audit verify`, `smc audit export --format json|markdown|sarif`).
- **Live Sentinel TUI, Instant Kill-Switch & Wrappers (`smc-tui`, `smc`):** `ratatui` live control room (`smc sentinel`), instant tree termination (`smc kill`), and zero-config wrappers (`smc wrap claude|codex|cursor|openclaw`).
- **3-OS CI & Release Automation:** Verified green on `ubuntu-latest`, `macos-latest`, and `windows-latest` with automated release builds and `SHA256SUMS.txt`.
