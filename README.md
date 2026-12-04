# ShellMind Cage (`smc`)

[![CI](https://github.com/qira-dev/ShellMind-Cage/actions/workflows/ci.yml/badge.svg)](https://github.com/qira-dev/ShellMind-Cage/actions/workflows/ci.yml)

**Zero-Trust AI Agent Runtime, Phantom-Token Credential Proxy, MCP Firewall, Time-Travel Rollback Engine, Canary Tripwire, Cost Circuit Breaker, and Idle-Freeze Micro-Runtime — in a single pure-Rust cross-platform binary.**

> Runs natively on **Linux** (Ubuntu, Debian, AlmaLinux, RHEL, Fedora, Arch — rootless), **macOS** (Apple Silicon & Intel), and **Windows** (10/11). Zero Docker daemon, zero Python, zero Node.js required.

## Core Pillars (10-in-1)

1. **OS-Native Zero-Root Sandbox (`smc-sandbox`)** — Linux `Landlock LSM` + `PR_SET_NO_NEW_PRIVS`, macOS `Seatbelt` SBPL, Windows `Job Objects` (`KILL_ON_JOB_CLOSE`).
2. **Zero-Trust Credential Vault & Phantom-Token Proxy (`smc-egress`)** — `Argon2id` + `XChaCha20-Poly1305` vault; agents only see `smc_ph_*` phantom tokens swapped only on allowlisted `(host, path, method)` with bidirectional leak redaction.
3. **MCP Protocol Firewall & Rug-Pull Guard (`smc-mcp-guard`)** — Transparent `stdio` MCP proxy with per-tool policies, BLAKE3 schema pinning, and Unicode Tag/Bidi stego + prompt-injection filtering.
4. **Time-Travel CoW Snapshots & Deterministic Replay (`smc-timetravel`)** — Sub-100ms workspace & SQLite rollback (`smc rewind`) and offline session replay (`smc replay`).
5. **Idle-First Freeze & Wake-on-Request Runtime (`smc-freeze`)** — Freeze idle local services/agents to 0% CPU and wake them transparently on incoming TCP/HTTP requests.
6. **Canary-File Tripwires (`smc-canary`)** — Virtual decoy honeypot files triggering exit code `11` on tampering or token exfiltration.
7. **Token, Cost & Runaway-Loop Circuit Breaker (`smc-governor`)** — Provider-aware LLM USD/token budgets and infinite-loop detection triggering exit code `12`.
8. **Live Sentinel TUI & Instant Kill-Switch (`smc-tui`)** — Real-time `ratatui` control room (`smc sentinel`) with full process-tree termination (`smc kill`).
9. **Cryptographic BLAKE3 Merkle Audit Log (`smc-audit`)** — Ed25519-signed tamper-evident session receipts exportable as `JSON`, `Markdown`, and `SARIF 2.1.0`.
10. **Policy-as-Code & Zero-Config Wrappers (`smc-policy` + `smc`)** — `cage.toml` presets (`dev`, `strict`, `ci`, `paranoid`) and drop-in `smc wrap claude|codex|cursor|openclaw`.

## Quick Start

```bash
# Build & install from source (Rust 1.85+)
cargo build --release --bin smc
cp target/release/smc ~/.cargo/bin/smc

# 1. Inspect host OS sandbox capabilities
smc doctor

# 2. Generate a hardened cage.toml policy
smc init --preset strict

# 3. Run any command or AI agent inside the cage with checkpoint, canary, and signed audit receipt
smc run --checkpoint --canary --audit session.smc-audit -- <your-command>

# 4. Zero-config AI agent wrapper
smc wrap claude --preset dev

# 5. Rewind workspace to last checkpoint in milliseconds
smc rewind

# 6. Verify signed BLAKE3 Merkle audit receipt & export SARIF 2.1.0
smc audit verify session.smc-audit
smc audit export session.smc-audit --format sarif

# 7. Launch live Sentinel TUI mission control
smc sentinel
```

## Documentation

- [Master Architectural Blueprint](BLUEPRINT.md)
- [10-Phase Engineering Roadmap](ROADMAP.md)
- [Multi-Agent Engineering Constitution](AGENTS.md)
- [Changelog](CHANGELOG.md)
