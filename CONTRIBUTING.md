# Contributing to ShellMind Cage

Thank you for your interest in contributing to **ShellMind Cage (`smc`)**.

## Engineering Standards

1. **100% Pure Rust Single Binary:** Zero Python, zero Node.js, zero Docker daemon, and zero external runtime sidecars.
2. **Cross-Platform Parity:** All features and tests must build and pass cleanly on **Linux**, **macOS**, and **Windows**. Platform-specific syscalls belong strictly under `crates/smc-sandbox/src/os/` and `crates/smc-freeze/src/os/`.
3. **Strict Safety & Hygiene:**
   - Preserve `#![forbid(unsafe_code)]` in all non-FFI crates and `src/main.rs`.
   - Never commit secrets, real API keys, or private key material.
   - Maintain deterministic exit codes (`0`, `1`, `2`, `10`, `11`, `12`, `13`) as defined in `crates/smc-core/src/error.rs`.
4. **End-to-End Integration:** New security controls must be wired into `smc run` / `smc wrap` (or their dedicated CLI subcommand) with automated regression tests in `tests/`.

## Local Verification Checklist

Before opening a pull request, run the full workspace check suite:

```bash
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace --all-targets
```

## Project Layout

- `src/main.rs` — Unified `smc` / `shellmind-cage` CLI entrypoint
- `crates/smc-core` — Shared types, cross-OS paths, exit codes, host capability probe
- `crates/smc-policy` — `cage.toml` schema v1 parser, validator & 4 presets
- `crates/smc-sandbox` — OS-native process isolation (`Linux` Landlock, `macOS` Seatbelt, `Windows` Job Objects)
- `crates/smc-egress` — Argon2id/XChaCha20 vault, phantom registry, HTTP/HTTPS CONNECT MITM proxy & leak redactor
- `crates/smc-timetravel` — BLAKE3 CoW snapshots, SQLite+WAL rewind & JSONL replay
- `crates/smc-mcp-guard` — Stdio MCP JSON-RPC 2.0 firewall, schema rug-pull pinner & Unicode stego filter
- `crates/smc-canary` — Honeypot decoy files & real-time exfiltration tripwire
- `crates/smc-governor` — LLM USD/token-rate/loop circuit breaker
- `crates/smc-freeze` — Idle OS process freeze/thaw & TCP `WakeProxy`
- `crates/smc-audit` — Ed25519-signed BLAKE3 Merkle audit receipts (JSON / Markdown / SARIF 2.1.0)
- `crates/smc-tui` — `ratatui` Sentinel dashboard, live `SessionRegistry` & sub-5ms `KillSwitch`

See [`BLUEPRINT.md`](BLUEPRINT.md) and [`ROADMAP.md`](ROADMAP.md) for the complete architecture specification.
