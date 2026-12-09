# ShellMind Cage (`smc`) — Master Architectural Blueprint

**Current Shipped Release:** `v5.0.0` (`https://github.com/qira-dev/ShellMind-Cage/releases/tag/v5.0.0`) — all Phases 0–19 + full 14-domain forensic audit hardening (`34/34` findings resolved) implemented, verified (`0` clippy warnings, `0` `smg` findings across entire repo), and shipped across Linux, macOS, and Windows.  
**Audit Grounding:** Hardened against the 136-question `Liquid AI System One (d1.3-ultra)` architectural & red-team audit.  
**Stack:** 100% Pure Rust (`rustc` stable 1.85+, zero Python, zero Node.js, zero Docker daemon; minimal OS-native C/Win32/Darwin FFI strictly isolated inside `smc-sandbox/src/os/` and `smc-freeze/src/os/`).  
**Targets:** Cross-Platform Single Static Binary — **Linux** (all distros, rootless), **macOS** (`arm64` & `x86_64`), **Windows** (10/11 `x86_64`).  
**Binary Names:** `smc` and `shellmind-cage`  
**Repository:** `https://github.com/qira-dev/ShellMind-Cage` (`MIT` License)

---

## 1. Mission, Product Split & Non-Negotiable Rules

**ShellMind Cage (`smc`)** is a single-binary, cross-platform **Zero-Trust AI Agent Runtime** combining OS-native sandboxing, phantom-token `HTTPS CONNECT` MITM egress proxying, semantic MCP protocol firewalling, BLAKE3 time-travel rollback, live canary honeypot kill-switches, LLM cost/loop governing, idle service freeze/wake, Ed25519 Merkle audit receipts, and a live `ratatui` Sentinel control room.

### Strict Zero-Trust Boundary Split (Never Violate)
1. **The Outer Cage (Human-Controlled Only):** OS sandbox (`smc run` / `smc wrap`), encrypted credential vault (`smc vault`), policy writes (`cage.toml`), destructive rollback (`smc rewind`), and Kill-Switch (`smc kill`) are **exclusively controlled by the human operator**. They MUST NEVER be exposed as writable MCP tools to an AI agent.
2. **The Inner Agent Plugin (Read-Only + Safe-Checkpoint):** The bundled Claude Code / Cursor / multi-agent plugin (`.claude-plugin/`, `.mcp.json`, `hooks/hooks.json`, `agents/`, `commands/`, `skills/`) exposes **only** read-only inspection (`cage_doctor`, `cage_policy_summary`, `cage_sessions`, `cage_snapshots_list`, `cage_diff`, `cage_audit_verify`, `cage_governor_check`) and non-destructive checkpoint creation (`cage_snapshot`).

### Non-Negotiable Engineering Rules
- `#![forbid(unsafe_code)]` in `src/main.rs` and every non-FFI crate; `unsafe` allowed **only** in `crates/smc-sandbox/src/os/*` and `crates/smc-freeze/src/os/*` with mandatory `// SAFETY:` comments.
- Release profile keeps `overflow-checks = true`, `lto = true`, `strip = true`.
- Every commit/PR must pass `cargo fmt --all -- --check`, `cargo clippy --workspace --all-targets -- -D warnings`, `cargo test --workspace --all-targets`, and `smg scan . --deep-audit` (`0` findings in `src/` & `crates/`) across **Linux, macOS, and Windows**.
- **Honest Capability Reporting:** `smc doctor` and docs MUST report exact OS enforcement tiers (`Tier 1: Kernel FS + Process`, `Tier 2: Process/Job Only`, `Degraded`) — never silently fall back without explicit opt-in (`--allow-degraded`).

---

## 2. Workspace Crate Graph (11 Crates + Unified CLI Binary)

```text
smc-core          (0 internal deps: types, error/exit codes 0,1,2,10-13, OS paths, traits, doctor)
  ├── smc-policy      -> smc-core (cage.toml v1 schema, fail-closed validator, 4 presets)
  ├── smc-audit       -> smc-core (Ed25519 + BLAKE3 Merkle chain, JSON/Markdown/SARIF 2.1.0)
  ├── smc-sandbox     -> smc-core, smc-policy (Linux Landlock, macOS Seatbelt, Windows Job/AppContainer)
  ├── smc-egress      -> smc-core, smc-policy, smc-audit (Argon2id/XChaCha20 vault, LocalMitmCa, HTTP/HTTPS proxy, redactor)
  ├── smc-timetravel  -> smc-core, smc-audit (BLAKE3 snapshots, .gitignore walk, SQLite WAL, diff/rewind/replay)
  ├── smc-freeze      -> smc-core, smc-policy (Linux/macOS SIGSTOP, Windows NtSuspendProcess, TCP WakeProxy)
  ├── smc-canary      -> smc-core, smc-audit (decoy files, .git/info/exclude, live egress tripwire)
  ├── smc-governor    -> smc-core, smc-policy, smc-audit (LLM USD/token-rate/loop circuit breaker)
  ├── smc-mcp-guard   -> smc-core, smc-policy, smc-audit (stdio/HTTP MCP firewall, .smc-mcp.lock, Unicode stego filter)
  └── smc-tui         -> smc-core, smc-audit (ratatui Sentinel TUI, locked SessionRegistry, KillSwitch)

src/main.rs (+ src/mcp_server.rs, src/hooks.rs) -> wires all 11 crates into `smc` / `shellmind-cage`
```

---

## 3. Architectural Specifications for Locked `v2.2.0` & `v3.0.0` Upgrades

### 3.1 Streaming HTTPS MITM Egress Proxy (`crates/smc-egress`) — `v2.2.0`
- **Streaming SSE & Chunked Pass-Through:** Replace full-response RAM buffering with a streaming forwarder using a sliding overlap buffer (`window = max_secret_len.max(128)`) so `Transfer-Encoding: chunked` and `text/event-stream` (Anthropic, OpenAI, Gemini) stream tokens in real time with zero stalls and bounded memory (`O(window)`, eliminating 500MB download OOM).
- **HTTP/1.1 Keep-Alive Loop:** Inside `handle_https_connect`, loop over requests on the TLS tunnel while `Connection: keep-alive` (default in HTTP/1.1) holds, enforcing `Host` header == `CONNECT` authority host on every request (preventing host-header confusion/domain fronting).
- **Anti-SSRF & DNS Rebinding Pinning:** Resolve target hostname **once**, validate **every** returned `IpAddr` against full IPv4 (`0.0.0.0/8`, `10.0.0.0/8`, `100.64.0.0/10`, `127.0.0.0/8`, `169.254.0.0/16`, `172.16.0.0/12`, `192.168.0.0/16`) AND IPv6 (`::`, `::1`, `fc00::/7`, `fe80::/10`, IPv4-mapped `::ffff:0:0/96`), and connect directly to the validated `SocketAddr` (never re-resolving DNS).
- **Bounded Concurrency & Cache:** Cap active proxy worker threads (`Semaphore`/atomic counter, e.g., `256` max concurrent connections -> `503 Service Unavailable`) and cap `LocalMitmCa` leaf cert cache to `256` entries.
- **Compression-Safe Redaction & Prefix-Preserving Phantoms:** Strip/normalize `Accept-Encoding: identity` on routes with active phantom bindings so echoed secrets cannot hide inside `gzip`/`br` bodies; recalculate outbound `Content-Length` after phantom→real swap; support optional `phantom_prefix` in `[[vault.bindings]]` (e.g., `sk-ant-smc_ph_...`) for SDKs with client-side prefix checks.

### 3.2 Process Environment Scrubbing, `RLIMIT_AS` Fix & Private `TMPDIR` (`crates/smc-sandbox`, `src/main.rs`) — `v2.2.0`
- **Mandatory Child Env Scrubbing:** Before spawning any caged child, explicitly remove `SMC_VAULT_PASSPHRASE` and (unless bound via `vault.bindings` or explicitly allowed via `sandbox.pass_env`) scrub common host secret env vars (`OPENAI_API_KEY`, `ANTHROPIC_API_KEY`, `GEMINI_API_KEY`, `GOOGLE_API_KEY`, `AWS_SECRET_ACCESS_KEY`, `AWS_SESSION_TOKEN`, `GITHUB_TOKEN`, `GH_TOKEN`, `STRIPE_SECRET_KEY`).
- **`RLIMIT_AS` Fix (Linux):** Do **not** blindly set `RLIMIT_AS` to 4GB on Linux (V8/Node.js/Claude Code, Go, JVM, and Rust/LLVM reserve multi-GB virtual address space and crash immediately under `RLIMIT_AS=4GB`). Use `sandbox.enforce_rlimit_as = false` by default (relying on cgroups v2 `memory.max` RSS when available, and enabling `RLIMIT_AS` only when explicitly opted in).
- **Per-Session Private `TMPDIR`:** Create an isolated per-session temporary directory (`<runtime_dir>/tmp-<session_id>`, mode `0700`), allow RW to it in Landlock/Seatbelt, inject `TMPDIR`/`TEMP`/`TMP`, and delete it on session exit.
- **Fail-Closed Degraded Mode:** On Linux kernels `< 5.13` lacking Landlock, abort with `SmcError::Sandbox` (`exit 10`) unless `--allow-degraded` is explicitly passed.

### 3.3 `.gitignore`-Aware Time-Travel, Blob GC & Pre-Rewind Safety (`crates/smc-timetravel`) — `v2.2.0`
- **Smart Directory Filtering:** Respect `.gitignore` rules and unconditionally skip heavy build/cache trees (`target/`, `node_modules/`, `.venv/`, `venv/`, `.git/`, `.smc/`, `dist/`, `__pycache__/`) plus files `> 100 MB` (configurable `max_file_mb`) during snapshots.
- **Unreferenced Blob Garbage Collection:** `store.prune(max_snapshots)` must sweep `.smc/timetravel/objects/` and delete any BLAKE3 blob not referenced by any remaining manifest.
- **Pre-Rewind Safety Snapshot & Executable Bit Preservation:** `store.rewind()` automatically snapshots the current workspace as `pre-rewind:<timestamp>` before mutating files, and preserves Unix `+x` file modes (`0o755` vs `0o644`) in `SnapshotManifest`.
- **Hook Debouncing:** `smc hook pre-tool` skips redundant auto-checkpoints if the latest `auto-hook:*` snapshot is `< 5 seconds` old or has an identical root tree hash.

### 3.4 Cryptographic Persistent Audit Keys & Live Event Coverage (`crates/smc-audit`, `src/main.rs`) — `v2.2.0`
- **Persistent Host Signing Key:** Store a single persistent Ed25519 keypair in `<config_dir>/audit.key` (`0600` Unix perms) loaded/created via `AuditKeyStore::load_or_create()`, rather than generating an ephemeral keypair per receipt.
- **Pinned Verification & CLI:** Add `smc audit pubkey` (prints hex Ed25519 public key) and `smc audit verify <file> [--pubkey <HEX>]` (rejecting any receipt signed by an untrusted key!).
- **Live Egress Event Logging:** Wire an `Arc<Mutex<Option<MerkleAuditLog>>>` event sink into `EgressProxy` so every blocked host, phantom swap, secret redaction, and canary trip is recorded in the Merkle chain.

### 3.5 Field-Aware Hooks, Locked SessionRegistry, Canary & Unicode Safety (`src/hooks.rs`, `crates/smc-tui`, `crates/smc-canary`, `crates/smc-mcp-guard`) — `v2.2.0`
- **Field-Aware `smc hook pre-tool`:** For `Edit`/`Write`/`MultiEdit`/`NotebookEdit`, inspect **only** `tool_input.file_path` (or `path`) — never the file content string — so editing `README.md` or `SECURITY.md` mentioning `~/.ssh` is never falsely blocked. For `Bash`/`PowerShell`, inspect `tool_input.command`.
- **Atomic & Locked `SessionRegistry` + PID Start-Time Guard:** Use advisory file lock + atomic temp-file write + rename for `sessions_active.json`, and store `proc_start_time` (on Linux from `/proc/<pid>/stat` field 22) so `KillSwitch` never kills an unrelated reused PID.
- **Canary `.git/info/exclude` + Multi-Encoding:** Automatically register planted decoy filenames in `.git/info/exclude` (cleaned up on Drop) and detect raw, Base64, and URL-encoded canary tokens in `EgressProxy`.
- **Bengali / Indic ZWJ-Safe Unicode Stego Filter:** Preserve legitimate `U+200D` (ZWJ) and `U+200C` (ZWNJ) inside Indic/Bengali/Arabic/Emoji runs while strictly stripping/blocking Unicode Tags (`U+E0000..U+E007F`), Trojan-Source Bidi overrides (`U+202A..U+202E`, `U+2066..U+2069`), and isolated invisible smuggling sequences.

### 3.6 Kernel Network Enforcement, Windows AppContainer, Live Governor & MCP Lockfile — `v3.0.0`
- **Linux Landlock V4+ TCP Confinement:** Restrict `LANDLOCK_ACCESS_NET_CONNECT_TCP` to ONLY the local `EgressProxy` port (eliminating direct-socket proxy bypass on Linux 6.7+ kernels).
- **Windows AppContainer FS Confinement:** Launch caged Windows children inside a Win32 **AppContainer** SID with explicit `GrantAccess` ACLs limited to the workspace + private temp dir (closing the Windows `~/.ssh` & DPAPI gap).
- **Live `SessionGovernor` in `EgressProxy`:** Parse streaming/JSON token usage from Anthropic (`message_start`/`message_delta`), OpenAI (`usage`), and Gemini (`usageMetadata`) inside `EgressProxy`, enforcing `max_session_usd`, `max_tokens_per_min`, and identical-call loop detection by returning **HTTP `429 Too Many Requests` (`SMC-GOVERNOR-BUDGET-EXCEEDED`)** so agents exit cleanly without data loss; support custom `[governor.model_prices]` overrides in `cage.toml`.
- **Persistent MCP Schema Lockfile (`.smc-mcp.lock`) & Streamable HTTP Proxy:** Persist BLAKE3 tool schema hashes across sessions (`smc mcp trust`), scan MCP tool **responses** for indirect prompt injection & canary tokens, route `approve` prompts via `/dev/tty` or Sentinel IPC (never corrupting stdio JSON-RPC), and add Streamable HTTP MCP proxy support.
- **Live Sentinel Event Stream & Distribution:** Stream real-time egress/cost/snapshot/canary events into `smc sentinel` (`k` kill requires `y` confirmation), plus Homebrew tap, `crates.io`, and `winget` packaging.
