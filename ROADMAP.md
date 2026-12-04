# ShellMind Cage (`smc`) — Phased Engineering Roadmap

**Target:** Cross-Platform Single Rust Binary (`Linux` all distros, `macOS` ARM64/x86_64, `Windows` 10/11)  
**CI Gate (Mandatory on Every Push & PR):** `.github/workflows/ci.yml` must pass green across **`ubuntu-latest`**, **`macos-latest`**, and **`windows-latest`** (`cargo fmt --all -- --check`, `cargo clippy --workspace --all-targets -- -D warnings`, `cargo test --workspace`).

## Phase 0 — Governance, Blueprint, Multi-Agent Rules & Cross-Platform CI *(Completed)*

* Finalized 10-pillar cross-platform `BLUEPRINT.md`, `ROADMAP.md`, and multi-agent `AGENTS.md`.
* Published public repository `qira-dev/ShellMind-Cage` with MIT `LICENSE` and `.gitignore`.
* Wired 3-OS GitHub Actions CI (`.github/workflows/ci.yml`) running on every push and PR.

## Phase 1 — Workspace Foundation, Policy Engine & `smc doctor`

**Crates:** `smc-core`, `smc-policy`, `src/main.rs` (`smc`)  
**Goal:** Establish the Rust workspace, cross-platform trait contracts, canonical `cage.toml` engine, and OS capability diagnostics.

* Initialize root `Cargo.toml` workspace with `overflow-checks = true`, `lto = true`, `strip = true`, and shared `[workspace.dependencies]`.
* Implement `smc-core` shared types, exit codes (`0, 1, 2, 10–13`), OS storage paths (`directories`), and core traits (`SandboxBackend`, `SnapshotBackend`, `FreezeBackend`).
* Implement `smc-policy` canonical `cage.toml` parser, schema validator, and 4 built-in presets (`dev`, `strict`, `ci`, `paranoid`).
* Implement `smc init [--preset ...]` and `smc doctor` probing Linux (`Landlock` ABI, `seccomp`, userns, `cgroups v2`, `FICLONE`), macOS (`Seatbelt`, APFS `clonefile`), and Windows (`AppContainer`, `Job Objects`, DPAPI).
* **CI & Acceptance Gate:** All 3 OS CI runners pass `fmt`, `clippy -D warnings`, policy unit tests, and live `smc doctor` + `smc init` smoke tests.

## Phase 2 — Cross-Platform OS-Native Sandbox (`smc-sandbox`)

**Crates:** `smc-sandbox` (`src/os/linux.rs`, `src/os/macos.rs`, `src/os/windows.rs`)  
**Goal:** Enforce real OS-level filesystem, process, and resource isolation without root or Docker.

* **Linux:** Rootless `Landlock` filesystem allowlist/denylist + `seccomp-bpf` dangerous syscall filter + `PR_SET_NO_NEW_PRIVS` + `setpgid` process group isolation.
* **macOS:** Dynamic SBPL profile generator + `Seatbelt` execution wrapper + `setpgid` isolation.
* **Windows:** Win32 `Job Object` (`JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE`, memory/CPU/process caps) + `AppContainer`/Restricted Token launch.
* Wire `smc run [--policy cage.toml] -- <cmd...>`.
* **CI & Acceptance Gate:** OS-specific integration tests on Linux, macOS, and Windows prove a caged child **cannot** read denied paths outside workspace and all grandchildren die cleanly on `kill_tree`.

## Phase 3 — Zero-Trust Credential Vault & Phantom-Token Proxy (`smc-egress`)

**Crates:** `smc-egress`  
**Goal:** Ensure no caged agent ever sees a plaintext secret.

* Implement `Argon2id` + `XChaCha20-Poly1305` local encrypted vault (`0700`/`0600` perms on Unix) + OS Keychain integration (`smc vault set|list|rm|bind`).
* Implement phantom token generator (`smc_ph_*`) and env injector.
* Build pure-Rust HTTP/HTTPS egress proxy enforcing `network.allow_hosts`, private-IP blocking, strict TLS validation, domain-bound `(host, path_prefix, method)` phantom→real secret swap, and bidirectional leak redaction (raw, base64, URL-encoded).
* **CI & Acceptance Gate:** Loopback mock-server tests across all 3 OSes verify real secrets are injected ONLY to allowlisted targets, blocked on rogue hosts, and stripped if echoed back.

## Phase 4 — Time-Travel CoW Snapshots, DB Checkpoints & Replay (`smc-timetravel`)

**Crates:** `smc-timetravel`  
**Goal:** Sub-second workspace/DB rollback and deterministic offline replay.

* Build BLAKE3 content-addressed snapshot store with OS-native zero-copy (`FICLONE` on Linux, APFS `clonefile` on macOS, NTFS hardlinks on Windows) and portable fallback.
* Add automatic pre-mutation workspace + WAL-safe SQLite checkpointing and `smc rewind [step_id] [--diff]`.
* Add session recorder (stdin/stdout/HTTP/MCP frames) and offline `smc replay <session_id> --until <step>`.
* **CI & Acceptance Gate:** Mutate/delete 100+ files + SQLite rows inside a caged run → `smc rewind` restores byte-for-byte identical state in `< 100 ms` on all 3 OSes.

## Phase 5 — MCP Protocol Firewall & Rug-Pull Guard (`smc-mcp-guard`)

**Crates:** `smc-mcp-guard`  
**Goal:** Intercept, govern, and protect every MCP tool call across all AI IDEs and agents.

* Implement transparent `stdio` and `Streamable HTTP/SSE` MCP proxy (`smc mcp proxy -- <server-cmd...>`).
* Enforce per-server, per-tool, and argument-level `allow`/`deny`/`approve` policies from `cage.toml`.
* Implement BLAKE3 tool-schema pinning (mid-session rug-pull detection) and Unicode Bidi/Tag stego + indirect prompt-injection filter on tool outputs.
* **CI & Acceptance Gate:** Mock MCP server tests prove unauthorized tool calls are blocked, mid-session schema tampering triggers immediate halt, and hidden stego payloads are stripped/flagged.

## Phase 6 — Canary-File Tripwires & Token/Cost Circuit Breaker (`smc-canary` + `smc-governor`)

**Crates:** `smc-canary`, `smc-governor`  
**Goal:** Active intrusion trapping and overnight API bill protection.

* Implement virtual decoy canary files + unique tracked canary tokens monitored across filesystem access and egress proxy; automatic process-tree freeze + exit code `11` on trigger.
* Implement provider-aware LLM token/USD accounting (Anthropic, OpenAI, Gemini, OpenRouter) with hard session caps (`max_session_usd`, `max_tokens_per_min`) and repetitive-loop circuit breaker (exit code `12`).
* **CI & Acceptance Gate:** Reading/exfiltrating a canary freezes the child in `< 10 ms`; exceeding mock budget or repeating identical calls trips the breaker deterministically.

## Phase 7 — Idle-First Freeze & Wake-on-Request Micro-Runtime (`smc-freeze`)

**Crates:** `smc-freeze` (`src/os/linux.rs`, `src/os/macos.rs`, `src/os/windows.rs`)  
**Goal:** Freeze idle dev services and paused agents to 0% CPU and wake them transparently on demand.

* Implement OS-native freeze/thaw backends (Linux `cgroups v2`/SIGSTOP, macOS `SIGSTOP`/`SIGCONT`, Windows `NtSuspendProcess` + WorkingSet trim).
* Build TCP/HTTP Wake-on-Request proxy with connection buffering, `< 50 ms` thaw, and auto-idle timers (`smc service add|freeze|wake|ls`).
* **CI & Acceptance Gate:** Freeze a mock HTTP server → verify frozen state → send HTTP request to proxy port → server wakes and returns `HTTP 200` with zero dropped bytes across all 3 OSes.

## Phase 8 — Cryptographic Merkle Audit Log & Compliance Receipts (`smc-audit`)

**Crates:** `smc-audit`  
**Goal:** Tamper-evident forensic proof of every caged session.

* Implement append-only Ed25519-signed BLAKE3 Merkle chain recording commands, file hash deltas, MCP calls, egress hosts, canary events, and policy decisions.
* Implement `smc audit verify <session>` and `JSON` / `Markdown` / `SARIF` exporters.
* **CI & Acceptance Gate:** Flipping any single byte in a historical entry causes `smc audit verify` to fail deterministically with the exact corrupted sequence index.

## Phase 9 — Live Sentinel TUI, Instant Kill-Switch & Agent Wrappers (`smc-tui` + `smc-cli`)

**Crates:** `smc-tui`, `src/main.rs`  
**Goal:** Frictionless daily developer UX and real-time control room.

* Implement local daemon IPC (Unix Domain Socket `0600` on Linux/macOS, Named Pipe on Windows) streaming live events to `smc sentinel`.
* Build `ratatui` live dashboard showing active caged agents, managed services, ports, file mutations, egress traffic, token spend, and interactive approval queue.
* Wire sub-5ms `smc kill [--session ID | --all]` (`K` hotkey) revoking phantom tokens and terminating full process trees across all 3 OSes.
* Ship zero-config wrappers: `smc wrap claude`, `smc wrap codex`, `smc wrap cursor`, `smc wrap openclaw`.
* **CI & Acceptance Gate:** IPC + kill-switch integration tests verify `< 5 ms` multi-level tree termination and token revocation on all 3 OSes.

## Phase 10 — Release Automation, Security Self-Audit & `v1.0.0`

**Goal:** Production hardening and multi-OS public release.

* Add GitHub Actions release workflow (`.github/workflows/release.yml`) building signed static binaries + SHA256SUMS for `linux-x86_64`, `linux-aarch64`, `macos-aarch64`, `macos-x86_64`, and `windows-x86_64`.
* Run `ShellMind Guard` (`smg scan . --deep-audit`) against the entire `ShellMind Cage` repository and verify `0` findings in `src/` and `crates/`.
* Verify stripped binary size `< 20 MB`, complete full documentation audit, and tag `v1.0.0`.
