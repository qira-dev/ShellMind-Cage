# Changelog

## v5.0.0 — 2026-12-09

Comprehensive 14-domain forensic security, concurrency, cryptography, and cross-platform OS sandbox hardening release (`34/34` audit findings resolved with dedicated regression tests).

### Security & Runtime Hardening
- **OS Sandboxes (`smc-sandbox`):**
  - **Linux:** Pre-built Landlock ruleset FD in parent before `fork()` so `pre_exec` executes strictly async-signal-safe syscalls (`setpgid`, `setrlimit`, `prctl`, `SYS_landlock_restrict_self`); fail-closed on Landlock failure unless `--allow-degraded`; CA cert-only read (`ca-cert.pem`, never `ca-key.pem`); warning when `deny_paths` are nested inside writable `workspace`.
  - **macOS:** Fail-closed when `/usr/bin/sandbox-exec` is unavailable (unless `--allow-degraded`), fixed Seatbelt localhost outbound rule `(remote ip "localhost:*")`, and added best-effort canonicalization + newline sanitization for non-existent paths under `/var` or `/tmp`.
  - **Windows:** Eliminated `LoadLibraryA` handle leak (`FreeLibrary`), eliminated process-creation TOCTOU via `CREATE_SUSPENDED` → `AssignProcessToJobObject` → `NtResumeProcess`, and closed Job Object handles cleanly on normal child exit (`cleanup_child`).
- **Egress MITM Proxy, Vault & Redactor (`smc-egress`):**
  - Hardened RFC 9112 HTTP framing: rejects conflicting `Content-Length` + `Transfer-Encoding` and duplicate mismatched `Content-Length`, decodes client `Transfer-Encoding: chunked` requests safely, isolates pipelined keep-alive requests via leftover buffering, handles `HEAD`/`1xx`/`204`/`304` bodyless responses, and processes request bodies as raw binary `Vec<u8>`.
  - Expanded IPv6 SSRF blocking to cover NAT64 (`64:ff9b::/96`, `64:ff9b:1::/48`), 6to4 (`2002::/16`), Teredo (`2001:0000::/32`), IPv4-compatible (`::a.b.c.d`), and IPv4-translated (`::ffff:0:0:0/96`), plus bracketed IPv6 `split_host_port`.
  - Expanded sliding-window overlap to `3×` max secret length with checked `ChunkedReader` bounds; added 3-offset shifted-Base64 + hex + percent-encoded secret & canary detection; implemented `Drop` + `Zeroize` on `VaultPayload` and `LeakRedactor`; validated 24-byte nonce & `>=16`-byte salt on vault load; preserved exact on-disk CA cert DER on reload and created `ca-key.pem` atomically with `0o600`.
- **MCP Server, MCP Firewall & Lifecycle Hooks (`src/mcp_server.rs`, `smc-mcp-guard`, `src/hooks.rs`):**
  - Strictly confined `workspace` and `cage_audit_verify` `file` paths inside the MCP server root / SMC config directory.
  - Added full JSON-RPC 2.0 batch-array inspection and notification error suppression in `McpFirewall`, per-server namespaced atomic `.smc-mcp.lock` writes, and JSON object-key Unicode steganography sanitization.
  - Hardened `smc hook pre-tool` to inspect `notebook_path` and `MultiEdit` `edits[*]`, anchor `cwd`, and normalize shell whitespace before destructive-command checks.
- **Governor, Canary, Time-Travel, Freeze, Audit & TUI (`smc-governor`, `smc-canary`, `smc-timetravel`, `smc-freeze`, `smc-audit`, `smc-tui`):**
  - Enforced sliding 60s token-rate caps + `record_action` loop detection in live `EgressProxy`, and added stateful `SseUsageAccumulator` across split Anthropic/OpenAI/Gemini SSE chunks (both chunked and non-chunked).
  - Protected canary creation against dangling symlinks (`symlink_metadata` + `create_new(true)`) and scoped `.git/info/exclude` blocks per session.
  - Validated `SnapshotId` against path traversal, added monotonic snapshot IDs, pre-verified all blobs before mutating workspace in `rewind()`, and preserved `.gitignore`d empty directories.
  - Upgraded `AuditReceipt` to format `v2` (length-prefixed entry hashing + domain-separated `0x00`/`0x01` Merkle tree with `v1` verify compatibility) and atomic `0o600` `audit.key` creation.
  - Added `active_conns` + `256`-connection cap in `WakeProxy`, rejected protected/self PIDs in `smc-freeze`, implemented real macOS `ps` state check in `is_frozen`, removed active-lock deletion fallback in `SessionRegistry`, made `KillSwitch` single-lock atomic (`update_locked`) with cross-OS `sysinfo` start-time guards, and added atomic locked trimming in `SentinelEventFeed`.
- **Supply-Chain CI & Packaging:** SHA-pinned `actions/checkout`, `actions/upload-artifact`, and `actions/download-artifact` in `.github/workflows/{ci,release}.yml`, added dual `shellmind-cage` `[[bin]]` alias in `Cargo.toml`, and aligned `smc doctor` capability reporting.

## v4.0.0 — 2026-12-08

Full repository-wide consistency audit, zero-finding supply-chain CI hardening, and unified `v4.0.0` release across all manifests, installers, Homebrew formula, docs, and tests.

### Added & Hardened
- **Zero-Finding Supply-Chain CI:** Pinned third-party GitHub Actions (`dtolnay/rust-toolchain` and `Swatinem/rust-cache`) to immutable commit SHAs in `.github/workflows/ci.yml` and `.github/workflows/release.yml` — achieving `0` `smg scan . --deep-audit` findings across the entire repository.
- **Repo-Wide Consistency & Sync Enforcement:** Added automated regression test verifying synchronized versions and valid schemas across `Cargo.toml`, `.claude-plugin/plugin.json`, `.claude-plugin/marketplace.json`, `Formula/smc.rb`, `install.sh`, `install.ps1`, `cage.toml.example`, and `assets/*.svg`.
- **Complete Documentation & Config Parity:** Synced `README.md`, `BLUEPRINT.md`, `ROADMAP.md`, `SECURITY.md`, and `cage.toml.example` with all `v3.0.0`/`v4.0.0` CLI commands (`smc audit pubkey`, `smc audit verify --pubkey`, `smc mcp trust`, `smc vault import`, `smc ca status|rotate`, `--allow-degraded`) and schema fields (`enforce_rlimit_as`, `scrub_host_secrets`, `pass_env`, `phantom_prefix`).

## v3.0.0 — 2026-12-08

Complete **Daily-Driver Hardening (`Phases 11–14`)** + **Enterprise & Kernel Moat (`Phases 15–19`)** milestone release for **ShellMind Cage (`smc`)**.

### Added & Hardened
- **Streaming HTTPS MITM Proxy (`smc-egress`):** Sliding-window streaming SSE & `Transfer-Encoding: chunked` secret redaction (zero LLM streaming stalls, zero large-download OOM), HTTP/1.1 keep-alive tunnels, `Host`-header vs `CONNECT` authority enforcement, single-resolve DNS-to-IP pinning, full IPv4 + IPv6 (`::ffff:127.0.0.1`, `fc00::/7`, `fe80::/10`) SSRF blocking, `256` max concurrent worker cap (`503`), `256`-entry CA leaf cache cap, `Accept-Encoding: identity` on secret-bound routes, prefix-preserving phantoms (`phantom_prefix`), crash-atomic `sync_all()` vault saves, `smc vault import <dotenv>`, `smc ca status`, `smc ca rotate`.
- **Kernel & Process Hardening (`smc-sandbox`):** Linux Landlock V4+ `LANDLOCK_ACCESS_NET_CONNECT_TCP` proxy-port confinement, macOS Seatbelt `localhost:<proxy_port>`-only network & `~/Library/Keychains` deny, Windows Job Object UI/clipboard isolation + AppContainer API probe, opt-in `RLIMIT_AS` (fixes V8/Node/Go/JVM crashes), `--allow-degraded` fail-closed Linux guard, mandatory child env scrubbing (`SMC_VAULT_PASSPHRASE` + host API keys), and per-session private `TMPDIR` (`0700`).
- **Live `SessionGovernor` Inside `EgressProxy` (`smc-governor`):** Live token usage extraction from Anthropic, OpenAI, and Gemini JSON/SSE responses with pre-flight **HTTP `429 Too Many Requests` (`SMC-GOVERNOR-BUDGET-EXCEEDED`)** enforcement so agents shut down cleanly without losing edits.
- **Persistent Cryptographic Audit Keys & Live Events (`smc-audit` + `smc-tui`):** Persistent `<config_dir>/audit.key` (`0600`), `smc audit pubkey`, `smc audit verify --pubkey <B64>`, live EgressProxy event recording into `MerkleAuditLog` & `SentinelEventFeed` (live event panel in `smc sentinel`), locked atomic `SessionRegistry`, PID start-time guard in `KillSwitch`, and 1-key `y` kill confirmation in `smc sentinel`.
- **Smart Time-Travel, Canary, MCP Lockfile & Field-Aware Hooks (`smc-timetravel`, `smc-canary`, `smc-mcp-guard`, `src/hooks.rs`):** `.gitignore`-aware snapshots + unreferenced BLAKE3 blob GC + automatic `pre-rewind` safety backups, `.git/info/exclude` + Base64/URL-encoded canary exfiltration detection, Bengali/Indic ZWJ-safe Unicode stego filter, persistent `.smc-mcp.lock` cross-session rug-pull pinning (`smc mcp trust`) + MCP canary arg blocking (`-32011`), field-aware `smc hook pre-tool` + 5s debounce, and Homebrew `Formula/smc.rb`.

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
