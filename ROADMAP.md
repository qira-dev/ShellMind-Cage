# ShellMind Cage (`smc`) — Master Phased Engineering Roadmap

**Current Release:** `v5.0.0` (`https://github.com/qira-dev/ShellMind-Cage/releases/tag/v5.0.0`) — ALL Phases 0–19 + 14-domain forensic security hardening (`34/34` audit findings resolved) complete, `0` clippy warnings, `0` `smg` findings across entire repo, 4/4 CI green (`ubuntu-latest`, `macos-latest`, `windows-latest`, `Repo & Spec Hygiene`).  
**Execution Playbook:** Every phase below maps 1-to-1 to exact file-level specs, data structures, edge cases, and acceptance tests in **[`PLANNING.md`](PLANNING.md)**.  
**Mandatory CI Gate (Every Phase):** `cargo fmt --all -- --check` + `cargo clippy --workspace --all-targets -- -D warnings` + `cargo test --workspace --all-targets` + `smg scan . --deep-audit` (`0` findings in `src/` & `crates/`) + 3-OS GitHub Actions CI green.

---

## Completed Milestones (`v1.0.0` & `v2.1.0`)

- [x] **Phase 0 (`41c9dfb`):** Governance, `BLUEPRINT.md`, `ROADMAP.md`, `AGENTS.md`, MIT `LICENSE`, 3-OS GitHub Actions CI.
- [x] **Phase 1 (`fc8298f`):** Rust workspace, `smc-core`, `smc-policy` (`cage.toml` v1, 4 presets), `smc init`, `smc doctor`, `smc policy check`.
- [x] **Phase 2 (`6237bad`):** `smc-sandbox` (Linux Landlock, macOS Seatbelt, Windows Job Objects) + `smc run`.
- [x] **Phase 3 (`93ec83f`):** `smc-egress` (Argon2id + XChaCha20 vault, phantom registry, leak redactor, HTTP egress proxy) + `smc vault`.
- [x] **Phase 4 (`3fc6e61`):** `smc-timetravel` (BLAKE3 snapshots, SQLite+WAL rewind, JSONL replay) + `smc snapshot|rewind|replay`.
- [x] **Phase 5 (`30d2110`):** `smc-mcp-guard` (stdio MCP firewall, BLAKE3 schema pinning `-32010`, Unicode stego filter) + `smc mcp proxy`.
- [x] **Phase 6 (`ca5a7d0`):** `smc-canary` (honeypot decoys, exit `11`) + `smc-governor` (USD/token/loop breaker, exit `12`).
- [x] **Phase 7 (`d3683cb`):** `smc-freeze` (Linux/macOS `SIGSTOP`/`SIGCONT`, Windows `NtSuspendProcess`, TCP `WakeProxy`) + `smc service freeze|wake|status`.
- [x] **Phase 8 (`6eebf21`):** `smc-audit` (Ed25519 + BLAKE3 Merkle chain, JSON/Markdown/SARIF 2.1.0) + `smc audit verify|export`.
- [x] **Phase 9 (`e22d813`):** `smc-tui` (`ratatui` Sentinel dashboard, `SessionRegistry`, `KillSwitch`) + `smc sentinel`, `smc kill`, `smc wrap`.
- [x] **Phase 10 (`15220ae` / `321c7f2`):** `v1.0.0` public 3-OS release + `SHA256SUMS.txt`.
- [x] **v2.1.0 Integration & AI Ecosystem (`49e967a`, `618cc23`, `ea5d769`):** Live auto-wired `EgressProxy` + `LocalMitmCa` (`HTTPS CONNECT` MITM), `smc ca export`, `smc service proxy`, live `SessionRegistry` & canary `kill_tree()` tripwire, Read-Only MCP Server (`smc mcp serve`, 8 tools), pure-Rust lifecycle hooks (`smc hook pre-tool|session-start`), `.claude-plugin/` marketplace package, 2 subagents, 4 slash commands, 2 skills, dark/light SVG wordmarks, SHA256 `install.sh` / `install.ps1`, `SECURITY.md`, `CONTRIBUTING.md`.

---

## LOCKED Milestone 1 — `v2.2.0` ("Daily-Driver Hardening")

*Goal: Close every daily-driver runtime bug surfaced by the 136-question `d1.3-ultra` audit so `smc wrap claude|codex|cursor|openclaw` runs rock-solid on Linux, macOS, and Windows (elevating grade from `1.35 Alpha` → `2.67 Production Solid`, ready for public HN/Reddit/Homebrew/crates.io launch).*

- [x] **Phase 11 — Streaming HTTPS MITM Proxy, Keep-Alive & Anti-SSRF Hardening (`smc-egress`)**
  - Sliding-window streaming SSE / `Transfer-Encoding: chunked` forwarder & redactor (eliminates LLM streaming stalls & large-download OOM).
  - HTTP/1.1 keep-alive multi-request loop inside `CONNECT` tunnels + strict `Host` == `CONNECT` authority validation.
  - DNS-to-IP pinning (single resolve -> full IPv4 + IPv6 private/link-local/mapped CIDR check -> direct `SocketAddr` connect).
  - Bounded worker pool (`256` max connections -> `503`), bounded `LocalMitmCa` leaf cache (`256` LRU), `Accept-Encoding: identity` on secret-bound routes, outbound `Content-Length` recalc, configurable `phantom_prefix` (`sk-ant-smc_ph_...`), atomic vault saves, `smc vault import .env`, `smc ca status|rotate`.
- [x] **Phase 12 — Child Env Scrubbing, `RLIMIT_AS` V8 Fix, Private `TMPDIR` & Field-Aware Hooks (`smc-sandbox`, `src/main.rs`, `src/hooks.rs`)**
  - Strip `SMC_VAULT_PASSPHRASE` + host API secrets from child env by default (with `sandbox.pass_env` opt-in).
  - Make `RLIMIT_AS` opt-in (`sandbox.enforce_rlimit_as = false` default) so Node.js/V8, Go, JVM, and Rust tools never crash on virtual address reservation; add `--allow-degraded` fail-closed guard on Linux `< 5.13`.
  - Per-session private `TMPDIR` (`0700`) auto-cleaned on exit.
  - Field-aware `smc hook pre-tool` (`file_path` for `Edit`/`Write`, `command` for `Bash`/`PowerShell`) + 5s auto-checkpoint debounce.
- [x] **Phase 13 — `.gitignore`-Aware Time-Travel, Blob GC, Pre-Rewind Backup & Canary/Unicode Fixes (`smc-timetravel`, `smc-canary`, `smc-mcp-guard`)**
  - Respect `.gitignore` + skip `target/`, `node_modules/`, `.venv/`, `.git/`, `.smc/`, files `> 100 MB` in `TimeTravelStore`.
  - Unreferenced BLAKE3 blob GC inside `prune()`, automatic `pre-rewind` safety snapshot before `rewind()`, preserve Unix `+x` bits, skip symlinks safely.
  - Auto `.git/info/exclude` for planted canary decoys + Base64/URL-encoded canary exfiltration detection + optional decoy env var.
  - Bengali/Indic/Emoji ZWJ/ZWNJ preservation in `smc-mcp-guard` Unicode stego filter (keeping Unicode Tags `U+E0000..U+E007F` & Bidi overrides strictly blocked).
- [x] **Phase 14 — Persistent Ed25519 Audit Keys, Live Egress Audit Events, Locked SessionRegistry & `v2.2.0` Release (`smc-audit`, `smc-tui`, Release)**
  - Persistent `<config_dir>/audit.key` (`0600`), `smc audit pubkey`, and `smc audit verify <file> --pubkey <HEX>`.
  - Record live `EgressProxy` allow/block/swap/redaction events in `MerkleAuditLog`.
  - Advisory file lock + atomic temp-file rename for `SessionRegistry`, PID start-time verification in `KillSwitch`, and 1-key `y` kill confirmation in `smc sentinel`.
  - Bump workspace + plugin + installers to `v2.2.0`, verify 3-OS CI + `smg scan`, publish `v2.2.0` GitHub Release, and prepare Homebrew tap + `crates.io` metadata.

---

## LOCKED Milestone 2 — `v3.0.0` ("Enterprise & Kernel Moat")

*Goal: Close OS kernel network-bypass & Windows FS parity gaps, wire live LLM cost/loop governing into `EgressProxy`, and upgrade MCP & Sentinel to enterprise mission-control grade (`2.78 / 3.00 Enterprise-Ready`).*

- [x] **Phase 15 — Linux Landlock V4+ TCP Confinement & macOS Seatbelt Proxy-Only Hardening (`smc-sandbox`)**
  - Enforce `LANDLOCK_ACCESS_NET_CONNECT_TCP` restricted strictly to `EgressProxy`'s loopback port on Linux 6.7+ kernels (preventing direct-socket proxy bypass); add explicit macOS Seatbelt `localhost:<proxy_port>`-only network rule + `~/Library/Keychains` deny.
- [x] **Phase 16 — Windows Native AppContainer Filesystem Confinement (`smc-sandbox/src/os/windows.rs`)**
  - Launch Windows caged processes inside a Win32 `AppContainer` profile with explicit `GrantAccess` ACLs scoped to the workspace and private temp dir; update `smc doctor` Windows enforcement tier to `HARD_KERNEL` / `Tier 1`.
- [x] **Phase 17 — Live `SessionGovernor` Inside `EgressProxy` (`smc-governor` + `smc-egress`)**
  - Parse live token usage from Anthropic (`message_start`/`message_delta`), OpenAI (`usage`), and Gemini (`usageMetadata`) streaming/JSON responses inside `EgressProxy`.
  - Enforce `max_session_usd`, `max_tokens_per_min`, and identical-call loop breaker by returning **HTTP `429 Too Many Requests` (`SMC-GOVERNOR-BUDGET-EXCEEDED`)**; add `[governor.model_prices]` overrides in `cage.toml`.
- [x] **Phase 18 — Persistent `.smc-mcp.lock`, Response Injection Scanning & Streamable HTTP MCP Proxy (`smc-mcp-guard`)**
  - Cross-session BLAKE3 schema lockfile (`.smc-mcp.lock`) + `smc mcp trust` + `smc mcp wrap-config`.
  - Scan MCP tool **responses** for indirect prompt injection & canary tokens; add argument-level policy rules; route `approve` prompts via `/dev/tty` or Sentinel IPC; add Streamable HTTP/SSE MCP proxy mode.
- [x] **Phase 19 — Live Sentinel Event Stream, OS Keyring Vault Unlock & `v3.0.0` Release (`smc-tui`, `smc-egress`, Release)**
  - Real-time local IPC event stream (Unix socket `0600` / Windows Named Pipe) feeding live egress hosts, blocked calls, phantom swaps, token spend (`$X.XX / $5.00`), and snapshots into `smc sentinel`.
  - Opt-in OS Keyring integration (Linux Secret Service, macOS Keychain, Windows Credential Manager) + interactive TTY prompt for `smc vault`.
  - Full 3-OS CI + `smg` security audit + `v3.0.0` GitHub Release.
