# ShellMind Cage (`smc`)

[![CI](https://github.com/qira-dev/ShellMind-Cage/actions/workflows/ci.yml/badge.svg)](https://github.com/qira-dev/ShellMind-Cage/actions/workflows/ci.yml)

**Zero-Trust AI Agent Runtime, Phantom-Token Credential Proxy, MCP Firewall, Time-Travel Rollback Engine, Canary Tripwire, Cost Circuit Breaker, and Idle-Freeze Micro-Runtime — in a single pure-Rust cross-platform binary.**

> Runs natively on **Linux** (Ubuntu, Debian, AlmaLinux, RHEL, Fedora, Arch — rootless), **macOS** (Apple Silicon & Intel), and **Windows** (10/11). Zero Docker daemon, zero Python, zero Node.js required.

## Core Pillars

1. **OS-Native Zero-Root Sandbox** — Linux `Landlock` + `seccomp-bpf`, macOS `Seatbelt`, Windows `AppContainer` + `Job Objects`.
2. **Zero-Trust Credential Vault & Phantom-Token Proxy** — Agents only see phantom tokens; real credentials are swapped only on TLS-verified allowlisted `(host, path, method)` requests with bidirectional leak redaction.
3. **MCP Protocol Firewall & Rug-Pull Guard** — Transparent `stdio`/HTTP MCP proxy with per-tool policies, BLAKE3 schema pinning, and Unicode stego / indirect prompt-injection filtering.
4. **Time-Travel CoW Snapshots & Deterministic Replay** — Sub-second workspace & SQLite rollback (`smc rewind`) and offline session replay (`smc replay`).
5. **Idle-First Freeze & Wake-on-Request Runtime** — Freeze idle local services/agents to 0% CPU and wake them transparently on incoming TCP/HTTP requests.
6. **Canary-File Tripwires** — Virtual decoy files that freeze the entire process tree in `<10 ms` if read or exfiltrated.
7. **Token, Cost & Runaway-Loop Circuit Breaker** — Hard USD/token budgets and infinite-loop detection at the egress proxy layer.
8. **Live Sentinel TUI & Instant Kill-Switch** — Real-time `ratatui` control room with sub-5ms full process-tree kill and phantom token revocation.
9. **Cryptographic BLAKE3 Merkle Audit Log** — Ed25519-signed tamper-evident session receipts (`JSON` / `SARIF` / `Markdown`).
10. **Policy-as-Code & Zero-Config Wrappers** — `cage.toml` presets (`dev`, `strict`, `ci`, `paranoid`) and drop-in `smc wrap claude|codex|cursor|openclaw`.

## Documentation

- [Master Architectural Blueprint](BLUEPRINT.md)
- [10-Phase Engineering Roadmap](ROADMAP.md)
- [Multi-Agent Engineering Constitution](AGENTS.md)

## Status

Phase 0 (Governance, Spec & 3-OS CI) completed. Implementation begins at **Phase 1**.
