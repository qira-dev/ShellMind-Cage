# ShellMind Cage (`smc`) — Phased Engineering Roadmap

**Target:** Cross-Platform Single Rust Binary (`Linux` all distros, `macOS` ARM64/x86_64, `Windows` 10/11)

**Rule:** Every phase must pass `cargo clippy --workspace --all-targets -- -D warnings`, full unit + integration tests, and clean `git commit` + `git push` before advancing.

## Phase 1 — Workspace Foundation, Policy Engine & `smc doctor`

**Goal:** Establish the 11-crate Rust workspace, cross-platform trait contracts, `cage.toml` policy engine, and OS capability diagnostics.

* Initialize Cargo workspace (`smc-core`, `smc-policy`, thin `smc` CLI) with `overflow-checks = true`.
* Implement `cage.toml` parser, validator, and 4 built-in presets (`dev`, `strict`, `ci`, `paranoid`).
* Implement `smc init` and `smc doctor` detecting Linux (`Landlock` ABI, `seccomp`, userns, `cgroups v2`, `FICLONE`), macOS (`Seatbelt`, APFS `clonefile`), and Windows (`AppContainer`, `Job Objects`, DPAPI).
* **Acceptance:** `smc doctor` runs cleanly and reports accurate capability matrix; 100% policy unit test pass.

## Phase 2 — Cross-Platform OS-Native Sandbox (`smc-sandbox`)

**Goal:** Enforce real OS-level filesystem, process, and network isolation without root or Docker.

* **Linux backend (`linux.rs`):** Rootless `Landlock` filesystem allowlist + `seccomp-bpf` dangerous syscall blocklist + `PR_SET_NO_NEW_PRIVS` + process group isolation.
* **macOS backend (`macos.rs`):** Dynamic SBPL profile generator + `Seatbelt` execution wrapper.
* **Windows backend (`windows.rs`):** `Job Object` creation (`KILL_ON_JOB_CLOSE`, CPU/RAM/process caps) + `AppContainer`/Restricted Token process launch.
* **Acceptance:** Integration tests prove a caged child process **cannot** read files outside workspace (e.g., `~/.ssh`) and terminates cleanly with all grandchildren on kill.

## Phase 3 — Zero-Trust Credential Vault & Phantom-Token Proxy (`smc-vault`)

**Goal:** Ensure no caged agent ever sees a plaintext secret.

* Implement `Argon2id` + `XChaCha20-Poly1305` local encrypted vault with OS Keychain integration (`smc vault set/list/rm/bind`).
* Implement phantom-token generator (`smc_ph_*`) and environment injector.
* Build pure-Rust HTTP/HTTPS egress proxy enforcing domain allowlists, strict TLS validation, domain-bound phantom→real secret swap, and bidirectional leak redaction (raw + base64 + URL-encoded).
* **Acceptance:** Mock-server integration tests verify real secret is injected **only** to allowlisted `(host, path, method)`, blocked/redacted on rogue hosts, and stripped if echoed in responses.

## Phase 4 — Time-Travel CoW Snapshots, DB Checkpoints & Replay (`smc-timetravel`)

**Goal:** 1-second rollback and offline deterministic replay.

* Build BLAKE3 content-addressed snapshot store using Linux `FICLONE`/hardlinks, macOS APFS `clonefile`, and Windows NTFS hardlinks.
* Add automatic pre-mutation workspace + local SQLite checkpointing and `smc rewind <step> [--diff]`.
* Add session recorder (stdin/stdout/HTTP/MCP frames) and offline `smc replay <session> --until <step>`.
* **Acceptance:** Mutate/delete 100+ files + SQLite rows inside a caged run → `smc rewind` restores byte-for-byte identical state in `< 100 ms`.

## Phase 5 — MCP Protocol Firewall & Rug-Pull Guard (`smc-mcp-guard`)

**Goal:** Intercept, govern, and protect every MCP tool call across all AI IDEs/agents.

* Implement transparent `stdio` and `Streamable HTTP/SSE` MCP proxy (`smc mcp proxy`).
* Enforce per-server, per-tool, and argument-level allow/deny/approve policies from `cage.toml`.
* Implement BLAKE3 tool-schema pinning (rug-pull detection) and Unicode Bidi/Tag stego + indirect prompt-injection scanner on tool outputs.
* **Acceptance:** Live mock MCP server tests prove unauthorized tool calls are blocked, mid-session schema tampering trips an immediate halt, and stego payloads are flagged/stripped.

## Phase 6 — Canary-File Tripwires & Token/Cost Circuit Breaker (`smc-canary` + `smc-governor`)

**Goal:** Active intrusion trapping and runaway API bill protection.

* Implement virtual decoy canary files + unique canary tokens monitored across filesystem access and egress proxy; automatic process-tree freeze on tripwire.
* Implement provider-aware LLM token/cost accounting (Anthropic, OpenAI, Gemini, OpenRouter) with hard USD/token caps and repetitive-loop circuit breaker.
* **Acceptance:** Reading/exfiltrating a canary file freezes the child in `< 10 ms`; exceeding mock session budget or repeating identical calls trips the breaker cleanly.

## Phase 7 — Idle-First Freeze & Wake-on-Request Micro-Runtime (`smc-freeze`)

**Goal:** Freeze idle dev services and paused agents to 0% CPU and wake them transparently on demand.

* Implement OS-native freeze/thaw backends (Linux `cgroups v2`/SIGSTOP, macOS `SIGSTOP`/`SIGCONT`, Windows `NtSuspendProcess` + WorkingSet trim).
* Build TCP/HTTP Wake-on-Request proxy with connection buffering, sub-50ms thaw, and auto-idle timers (`smc service add/freeze/wake/ls`).
* **Acceptance:** Freeze a mock HTTP server → verify 0% CPU → send HTTP request to proxy port → server wakes and returns `HTTP 200` with zero dropped bytes.

## Phase 8 — Cryptographic Merkle Audit Log & Compliance Receipts (`smc-audit`)

**Goal:** Tamper-proof forensic record for every caged session.

* Implement append-only Ed25519-signed BLAKE3 Merkle chain recording all commands, file diff hashes, MCP calls, egress hosts, canary triggers, and policy decisions.
* Implement `smc audit verify <session>` and JSON/Markdown/SARIF exporters.
* **Acceptance:** Modifying even 1 byte of a historical log entry causes `smc audit verify` to fail deterministically with exact broken-link index.

## Phase 9 — Live Sentinel TUI, Instant Kill-Switch & Agent Wrappers (`smc-tui` + `smc-cli`)

**Goal:** Frictionless daily developer UX and real-time control room.

* Build `ratatui` live dashboard (`smc sentinel`) showing active caged agents, managed services, ports, file mutations, egress traffic, token spend, and interactive approval prompts.
* Wire sub-5ms `smc kill` (`K` hotkey) revoking phantom tokens and killing full process trees across all 3 OSes.
* Ship zero-config wrappers (`smc wrap claude`, `smc wrap codex`, `smc wrap cursor`, `smc wrap openclaw`).
* **Acceptance:** Live TUI renders cleanly without flicker; `K` kills multi-level child trees and revokes tokens in `< 5 ms`.

## Phase 10 — Cross-Platform CI, Security Self-Audit & `v1.0.0` Release

**Goal:** Production hardening and multi-OS public release.

* Configure GitHub Actions matrix (`ubuntu-latest`, `macos-latest`, `windows-latest`) running `clippy -D warnings`, full test suite, and static release binary packaging.
* Run `ShellMind Guard` (`smg scan . --deep-audit`) against the entire `ShellMind Cage` repository and verify `0` findings in `src/` and `crates/`.
* Stress-test with real AI agents and multi-service local stacks across Linux, macOS, and Windows, then tag and publish `v1.0.0`.
