# ShellMind Cage (`smc`) — Ultra-Detailed Execution Playbook (`PLANNING.md`)

**Purpose:** Self-contained, zero-ambiguity engineering specification for executing **Phases 11–19 (`v2.2.0` → `v3.0.0`)** in any session by any engineer or AI agent with zero guesswork, zero shortcuts, and zero regressions.  
**Baseline Verified State:** `v2.1.0` (`ea5d769`), `40/40` tests passing, `0` clippy warnings, `0` `smg` findings in `src/`/`crates/`, 3-OS CI green.  
**Audit Grounding:** Every requirement below is backed by the 136-question `Liquid AI System One (d1.3-ultra)` code-grounded audit.

---

## Global Execution Invariants (Apply to EVERY Phase)

1. **Zero Shortcuts:** Never stub a feature with fake data, never skip error handling, never weaken an existing test or `#![forbid(unsafe_code)]`.
2. **Cross-Platform Build Safety:** Any `#[cfg(unix)]`, `#[cfg(target_os = "linux")]`, `#[cfg(target_os = "macos")]`, or `#[cfg(windows)]` code MUST have compiling counterparts on the other OSes so `ubuntu-latest`, `macos-latest`, and `windows-latest` all pass with `-D warnings`.
3. **CPU/IO Hygiene on Local Workstation:** Run local Rust commands with `CARGO_BUILD_JOBS=4 nice -n 19 ionice -c 3`.
4. **Mandatory Verification Gate Before Completing Any Phase:**
   ```bash
   cargo fmt --all -- --check
   CARGO_BUILD_JOBS=4 nice -n 19 ionice -c 3 cargo clippy --workspace --all-targets -- -D warnings
   CARGO_BUILD_JOBS=4 nice -n 19 ionice -c 3 cargo test --workspace --all-targets
   smg scan . --deep-audit --format compact
   ```
5. **Commit Discipline:** One clean, focused commit per phase (or tightly coupled pair), pushed to `origin/main` and verified green on 3-OS GitHub Actions CI before starting the next milestone tag.

---

# MILESTONE 1: `v2.2.0` — Daily-Driver Hardening (Phases 11–14)

## Phase 11 — Streaming HTTPS MITM Proxy, Keep-Alive & Anti-SSRF Hardening

**Target Crates:** `crates/smc-egress`, `crates/smc-policy`, `src/main.rs`, `tests/cli_e2e_wired.rs`

### 11.1 Files & Exact Changes
1. **`crates/smc-egress/src/proxy.rs`:**
   - **DNS-to-IP Pinning + Full IPv4/IPv6 SSRF Block:**
     - Create `fn resolve_and_validate_upstream(host: &str, port: u16, block_private_ips: bool, allow_loopback: bool) -> Result<SocketAddr>`.
     - Call `(host, port).to_socket_addrs()` **once**.
     - For **every** resolved `IpAddr`, implement `fn is_private_or_special_ip(ip: IpAddr) -> bool`:
       - IPv4: loopback (`127.0.0.0/8`), private (`10/8`, `172.16/12`, `192.168/16`), link-local (`169.254/16`), CGNAT (`100.64/10`), unspecified (`0.0.0.0/8`), broadcast, multicast, documentation (`192.0.2/24`, `198.51.100/24`, `203.0.113/24`).
       - IPv6: loopback (`::1`), unspecified (`::`), unique-local (`fc00::/7`), link-local (`fe80::/10`), multicast (`ff00::/8`), AND **IPv4-mapped IPv6 (`ip.to_ipv4_mapped()`)** recursively checked against the IPv4 rules (closing `::ffff:127.0.0.1` bypass!).
     - Return the first validated `SocketAddr` and pass that exact `SocketAddr` to `TcpStream::connect_timeout(&addr, Duration::from_secs(15))`. Never re-resolve DNS.
   - **Bounded Concurrency:**
     - Track active client connections with `Arc<AtomicUsize>` (limit `MAX_CONCURRENT_CONNS = 256`). If exceeded, immediately write `HTTP/1.1 503 Service Unavailable\r\nContent-Length: 23\r\nConnection: close\r\n\r\nSMC proxy busy (limit)` and drop the socket.
   - **HTTP/1.1 Keep-Alive Loop Inside `handle_https_connect`:**
     - After TLS handshake with client, loop reading HTTP/1.1 requests on the tunnel until EOF, parse error, or `Connection: close`.
     - **Host-Header Confusion Check:** Extract `Host:` header (stripping `:port`) and assert `host_header.eq_ignore_ascii_case(connect_host)` — return `403 Forbidden (SMC-BLOCKED: host header mismatch)` if mismatched.
   - **Streaming SSE / Chunked Response Forwarder with Sliding-Window Redaction:**
     - Replace `read_to_end` full-body buffering with a header-first reader + streaming body forwarder:
       - Parse response status line + headers first (cap header block at `64 KiB`).
       - If response is `Transfer-Encoding: chunked` or `Content-Type: text/event-stream` (or has no `Content-Length`):
         - Stream chunks immediately to the client using a sliding overlap tail buffer of size `overlap = max_registered_secret_len.max(64)`:
           - For each incoming chunk, append to tail buffer, run `redactor.redact_bytes(&buf)`, flush everything except the final `overlap` bytes to the client immediately (`flush()` after every SSE event!), and on EOF redact & flush the remaining tail bytes.
         - If response had `Transfer-Encoding: chunked`, emit valid HTTP/1.1 chunk framing (`<hex_len>\r\n<bytes>\r\n`, terminating with `0\r\n\r\n`).
       - If response has `Content-Length: N` and `N <= 16 MiB`, buffered redaction + recalculated `Content-Length` is allowed; if `N > 16 MiB`, stream with sliding-window redaction and switch to `Transfer-Encoding: chunked` (removing fixed `Content-Length`) so huge downloads NEVER OOM!
   - **Outbound Header Hygiene:**
     - When `phantom_registry` has an active binding for `(host, path, method)`:
       - Strip/replace `Accept-Encoding` header with `Accept-Encoding: identity` so upstream never hides echoed secrets inside `gzip`/`br`.
       - After phantom→real replacement in request body, recalculate `Content-Length` if body byte length changed.
   - **Audit Event Callback:** Add optional `on_event: Option<Arc<dyn Fn(EgressAuditEvent) + Send + Sync>>` to `ProxyConfig` so Phase 14 can record allow/block/swap/redaction events directly into `MerkleAuditLog`.

2. **`crates/smc-egress/src/tls_mitm.rs`:**
   - Bound `leaf_cache: Mutex<HashMap<String, Arc<ServerConfig>>>` to `MAX_LEAF_CACHE = 256` (evict/clear when at cap so probing 10k hostnames cannot OOM).
   - Add `pub fn rotate(&self) -> Result<()>` and `pub fn cert_info(&self) -> CaInfo` (subject, path, exists) to `LocalMitmCa`.

3. **`crates/smc-egress/src/store.rs` & `phantom.rs` & `crates/smc-policy/src/lib.rs`:**
   - **Atomic Vault Save:** Write encrypted vault to `<path>.tmp.<pid>`, call `file.sync_all()`, set `0600` perms on Unix, then `fs::rename(tmp, path)`.
   - **Prefix-Preserving Phantoms:** Add `#[serde(default)] pub phantom_prefix: Option<String>` to `VaultBinding` in `smc-policy`. In `PhantomRegistry::register_with_prefix(...)`, generate `format!("{prefix}smc_ph_{rand}")` when set (e.g. `sk-ant-smc_ph_...`) so strict SDK validators accept phantom keys!
   - **CLI additions in `src/main.rs`:**
     - `smc vault import <dotenv_file> [--vault <PATH>]` — parses `KEY=VALUE` lines (ignoring `#` comments and blanks), stores each into `EncryptedVault`.
     - `smc ca status` and `smc ca rotate`.

### 11.2 Acceptance Tests (Required in `tests/cli_e2e_wired.rs` & unit tests)
- `https_connect_streaming_sse_delivers_first_chunk_before_eof`: Mock TLS upstream writes SSE chunk 1, sleeps 400ms, writes chunk 2 containing an echoed real secret, then closes. Assert client receives chunk 1 in `< 200ms` (proving true streaming!) AND chunk 2 arrives with `[REDACTED:SMC_SECRET]`.
- `https_connect_keepalive_handles_two_requests_on_one_tunnel`: Send 2 sequential HTTP/1.1 requests on a single `CONNECT` TLS stream; assert both succeed with `200 OK`.
- `https_connect_blocks_host_header_mismatch`: `CONNECT 127.0.0.1:<port>` with inner `Host: evil.com` returns `403`.
- `ipv6_mapped_loopback_blocked`: `is_private_or_special_ip("::ffff:127.0.0.1".parse().unwrap()) == true` and `fc00::1` / `fe80::1` == `true`.
- `prefix_preserving_phantom_token`: Binding with `phantom_prefix = Some("sk-ant-")` generates `sk-ant-smc_ph_...` and swaps cleanly.

---

## Phase 12 — Child Env Scrubbing, `RLIMIT_AS` V8 Fix, Private `TMPDIR` & Field-Aware Hooks

**Target Crates:** `crates/smc-policy`, `crates/smc-sandbox`, `src/main.rs`, `src/hooks.rs`, `tests/`

### 12.1 Files & Exact Changes
1. **`crates/smc-policy/src/lib.rs`:**
   - Add to `SandboxConfig`:
     - `#[serde(default)] pub enforce_rlimit_as: bool` (default **`false`** — fixes V8/Node/Go/JVM virtual memory crashes!).
     - `#[serde(default)] pub scrub_host_secrets: bool` (default **`true`**).
     - `#[serde(default)] pub pass_env: Vec<String>` (explicit allowlist of host env vars to preserve).
2. **`crates/smc-sandbox/src/os/linux.rs`:**
   - Apply `RLIMIT_AS` **only** when `self.enforce_rlimit_as && spec.max_memory_mb.is_some()`.
   - Add `pub allow_degraded: bool` option: if Landlock kernel probe reports unavailable (`< 5.13`) and `!allow_degraded`, return `Err(SmcError::Sandbox("Linux Landlock LSM unavailable on this kernel; pass --allow-degraded to run without FS confinement".into()))`!
3. **`src/main.rs` (`execute_caged_session`):**
   - **Add `--allow-degraded` flag** to `smc run` and `smc wrap`.
   - **Mandatory Child Env Scrubbing:**
     - Create `const DEFAULT_SCRUB_ENV_KEYS: &[&str] = &["SMC_VAULT_PASSPHRASE", "SMC_SECRET_VALUE", "OPENAI_API_KEY", "ANTHROPIC_API_KEY", "GEMINI_API_KEY", "GOOGLE_API_KEY", "AWS_SECRET_ACCESS_KEY", "AWS_SESSION_TOKEN", "GITHUB_TOKEN", "GH_TOKEN", "STRIPE_SECRET_KEY", "SLACK_BOT_TOKEN"];`
     - Pass scrubbed env list (`SpawnSpec.remove_env: Vec<String>`) to `NativeSandbox` so `cmd.env_remove(k)` runs before `cmd.envs(&spec.env)` (meaning `SMC_VAULT_PASSPHRASE` is ALWAYS removed even if `scrub_host_secrets = false`, and bound phantom keys in `spec.env` cleanly replace scrubbed host keys!).
   - **Private Per-Session `TMPDIR`:**
     - Create `paths.runtime_dir.join(format!("tmp-{}", session_id))` (mode `0700` on Unix), add it to `sandbox.allow_write` paths, inject `TMPDIR`, `TEMP`, `TMP` into `spec.env`, and `fs::remove_dir_all(&session_tmp)` in cleanup after `proc.wait()`.
4. **`src/hooks.rs` (`evaluate_pre_tool_payload`):**
   - **Field-Aware Security Inspection (Fixes Doc-Edit False Positives):**
     - For `Edit`, `Write`, `MultiEdit`, `NotebookEdit`: extract **only** `tool_input["file_path"]` (or `tool_input["path"]`). Check `SENSITIVE_FRAGMENTS`, `policy.sandbox.deny_paths`, and `policy.canary.decoy_files` against that path ONLY — never against `new_string` / `content`!
     - For `Bash`, `PowerShell`: extract `tool_input["command"]` and check both `SENSITIVE_FRAGMENTS` / `deny_paths` / `decoy_files` AND `DESTRUCTIVE_PATTERNS`.
   - **5-Second Auto-Checkpoint Debounce:**
     - Before creating an `auto-hook:*` snapshot, inspect the latest snapshot manifest in `TimeTravelStore`: if its label starts with `"auto-hook:"` and its timestamp is within `5_000 ms` of now, skip taking a redundant duplicate snapshot and reuse its ID in `additionalContext`.

### 12.2 Acceptance Tests
- `smc_run_scrubs_vault_passphrase_and_host_secrets_from_child`: Set `SMC_VAULT_PASSPHRASE=topsecret` and `OPENAI_API_KEY=sk-host-leak` in parent env; run `smc run` printing those vars; assert child sees empty values!
- `smc_run_creates_and_cleans_private_tmpdir`: Assert child `TMPDIR` points to `tmp-*` (not `/tmp`) and is removed after exit.
- `hook_pre_tool_allows_editing_readme_mentioning_ssh_but_blocks_ssh_file_path`:
  - `Edit` with `file_path: "README.md"` and `new_string: "Never read ~/.ssh/id_rsa"` -> **ALLOWED**!
  - `Edit` with `file_path: "/home/user/.ssh/authorized_keys"` -> **DENIED**!
  - `Bash` with `command: "cat ~/.ssh/id_rsa"` -> **DENIED**!

---

## Phase 13 — `.gitignore`-Aware Time-Travel, Blob GC, Pre-Rewind Backup & Canary/Unicode Fixes

**Target Crates:** `crates/smc-timetravel`, `crates/smc-canary`, `crates/smc-mcp-guard`, `crates/smc-egress`

### 13.1 Files & Exact Changes
1. **`crates/smc-timetravel/src/store.rs`:**
   - **Smart `.gitignore` + Heavy-Dir Exclusion:**
     - Always skip directory names: `.git`, `.smc`, `target`, `node_modules`, `.venv`, `venv`, `__pycache__`, `.next`, `.nuxt`, `dist`, `build`.
     - Parse root `.gitignore` lines (simple glob/prefix matcher via `globset`, already in workspace deps!) and skip ignored paths during snapshot walk AND during `rewind()` cleanup (never delete ignored `target/` or `node_modules/` during `smc rewind`!).
     - Skip individual files `> 100 MiB` with a stderr notice.
     - Do **not** follow symlinks during snapshot walk (avoid copying external trees).
   - **Executable Bit Preservation:** Store `#[serde(default)] pub executable: bool` on each file entry in `SnapshotManifest`; on Unix `rewind()`, restore `0o755` when `executable == true`.
   - **Unreferenced Blob GC in `prune()`:** Collect the `HashSet<String>` of all `blake3_hash` values across retained manifests, then iterate `.smc/timetravel/objects/` and delete any object file not in the live set.
   - **Automatic `pre-rewind` Safety Snapshot:** At the start of `rewind()`, call `self.snapshot(workspace, &format!("pre-rewind:{}", target_id.0))` (skipping if `target_id` itself is already `pre-rewind:*` or workspace has 0 deltas).
2. **`crates/smc-canary/src/lib.rs` & `crates/smc-egress/src/proxy.rs`:**
   - **Auto `.git/info/exclude`:** When `CanaryTrap::plant()` runs inside a git repo (`.git/info` exists), append `# smc-canary` guarded decoy filenames to `.git/info/exclude` and remove those exact lines in `Drop`.
   - **Multi-Encoding Canary Detection:** In `EgressProxy`, precompute raw, standard Base64, URL-safe Base64, and percent-encoded variants of each `canary_token` and trigger `on_tripwire` if ANY variant appears in outbound request headers or body.
3. **`crates/smc-mcp-guard/src/stego.rs`:**
   - **Bengali / Indic / Emoji ZWJ-Safe Filter:**
     - Always block/strip: Unicode Tag block (`U+E0000..=U+E007F`), Bidi override/isolate controls (`U+202A..=U+202E`, `U+2066..=U+2069`, `U+200E`, `U+200F`, `U+061C`), and Zero-Width Space / BOM / Word Joiner (`U+200B`, `U+2060`, `U+FEFF`).
     - Preserve `U+200C` (ZWNJ) and `U+200D` (ZWJ) **when adjacent to Indic/Bengali (`U+0900..=U+0DFF`), Arabic (`U+0600..=U+06FF`), or Emoji characters**, while stripping isolated ASCII-embedded ZWJ/ZWNJ smuggling!

### 13.2 Acceptance Tests
- `timetravel_respects_gitignore_and_skips_target_node_modules`: Create `target/huge.bin` and `.gitignore` ignoring `*.log`; verify snapshot excludes both and `rewind` does NOT delete `target/huge.bin`.
- `timetravel_prune_gcs_unreferenced_blobs_and_preserves_exec_bit`: Create 3 snapshots with changing file + `+x` script, prune to 1, assert old orphan blobs are deleted from `objects/` and `+x` bit is preserved after rewind.
- `timetravel_rewind_creates_pre_rewind_backup`: Assert `rewind()` automatically creates a `pre-rewind:*` manifest.
- `canary_base64_exfiltration_trips_kill_switch`: Send Base64-encoded canary token through `EgressProxy`; assert `403` + `canary_tripped() == true`.
- `stego_filter_preserves_bengali_zwj_and_blocks_unicode_tags`: Assert Bengali conjunct text with `U+200D`/`U+200C` passes intact while `U+E0001..U+E007F` and `U+202E` are caught and stripped.

---

## Phase 14 — Persistent Ed25519 Audit Keys, Live Egress Audit Events, Locked SessionRegistry & `v2.2.0` Release

**Target Crates:** `crates/smc-audit`, `crates/smc-tui`, `src/main.rs`, `Cargo.toml`, `.claude-plugin/*`, `install.sh`, `install.ps1`, `CHANGELOG.md`, `README.md`

### 14.1 Files & Exact Changes
1. **`crates/smc-audit/src/lib.rs` & `src/main.rs`:**
   - Add `AuditKeyStore::load_or_create(dir: &Path) -> Result<SigningKey>` storing the 32-byte seed hex in `<config_dir>/audit.key` (Unix mode `0600`, dir `0700`).
   - Update `MerkleAuditLog::with_signing_key(session_id, Option<SigningKey>)` so `smc run --audit` signs receipts with the persistent host key (not an ephemeral throwaway key!).
   - Add `AuditReceipt::verify_with_pinned_pubkey(&self, expected_hex: &str) -> Result<AuditVerifyReport>` — fails closed if `self.public_key_hex != Some(expected_hex)`.
   - Add CLI `smc audit pubkey` (prints the machine's pinned Ed25519 public key hex) and `smc audit verify <file> [--pubkey <HEX>]`.
   - Wire `EgressProxy`'s `on_event` callback into `MerkleAuditLog` so every blocked host, phantom swap, and secret redaction is recorded in the Merkle chain.
2. **`crates/smc-tui/src/registry.rs`, `kill.rs`, `dashboard.rs`:**
   - **Atomic Locked `SessionRegistry`:** Write to `sessions_active.json.tmp.<pid>`, `sync_all()`, and `fs::rename()` inside a cross-platform lockfile guard (`sessions_active.lock` via `OpenOptions::create_new` with stale-lock timeout fallback, zero extra unsafe FFI needed!).
   - **PID Start-Time Guard:** Add `#[serde(default)] pub proc_start_ticks: Option<u64>` to `ActiveSession` (populated on Linux from `/proc/<pid>/stat` field 22); in `KillSwitch`, if `proc_start_ticks` is present and no longer matches `/proc/<pid>/stat`, treat the PID as already exited/reused and skip killing!
   - **TUI Kill Confirmation:** Pressing `k` in `smc sentinel` prompts `[Confirm kill <session>? (y/N)]` before calling `KillSwitch`.
3. **`v2.2.0` Release Bump:**
   - Bump `Cargo.toml` workspace version, `.claude-plugin/plugin.json`, `.claude-plugin/marketplace.json`, `install.sh`, `install.ps1`, `CHANGELOG.md`, and `README.md` to **`v2.2.0`**.
   - Run full 4-command verification gate, commit, push `main`, tag `v2.2.0`, push tag `v2.2.0`, verify 3-OS CI + Release pipeline 100% GREEN, update local `~/.cargo/bin/smc`.

### 14.2 Acceptance Tests
- `audit_verify_rejects_forged_receipt_resigned_with_different_key`: Take a valid receipt signed by Key A, tamper an entry, re-sign with Key B, assert `verify_with_pinned_pubkey(pub_a)` FAILS!
- `session_registry_concurrent_register_unregister_no_clobber`: Spawn 8 threads concurrently registering & unregistering sessions; assert zero lost entries and valid JSON throughout.

---

# MILESTONE 2: `v3.0.0` — Enterprise & Kernel Moat (Phases 15–19)

## Phase 15 — Linux Landlock V4+ TCP Confinement & macOS Seatbelt Proxy-Only Hardening
- **`crates/smc-sandbox/src/os/linux.rs`:** When `EgressProxy` is active on Linux kernels supporting Landlock ABI V4+ (`AccessNet::ConnectTcp`), add `NetPort::new(proxy_port, AccessNet::ConnectTcp)` so the caged child can ONLY open TCP connections to `127.0.0.1:<proxy_port>` (closing direct-socket proxy bypass at the kernel level!).
- **`crates/smc-sandbox/src/os/macos.rs`:** Emit Seatbelt `(deny network-outbound)` + `(allow network-outbound (remote tcp "localhost:<proxy_port>"))` when proxy is active, and explicitly deny `~/Library/Keychains` and browser profile directories.
- **Acceptance Test:** On Linux 6.7+ / macOS, spawn a caged child attempting a direct TCP connection to a non-proxy port; assert `EACCES`/`EPERM`!

## Phase 16 — Windows Native AppContainer Filesystem Confinement
- **`crates/smc-sandbox/src/os/windows.rs`:**
  - Create/derive a deterministic per-workspace Win32 AppContainer profile (`CreateAppContainerProfile` / `DeriveAppContainerSidFromAppContainerName`), grant explicit `FILE_ALL_ACCESS` ACLs ONLY on `workspace` and `session_tmp`, pass `SECURITY_CAPABILITIES` via `PROC_THREAD_ATTRIBUTE_SECURITY_CAPABILITIES` in `CreateProcessW` alongside the Win32 Job Object!
  - Update `crates/smc-core/src/doctor.rs` to detect AppContainer support and report Windows enforcement tier honestly.
- **Acceptance Test (Windows CI):** Spawn a caged child attempting to read a file outside the workspace (`%USERPROFILE%\.smc_forbidden_probe`); assert Access Denied!

## Phase 17 — Live `SessionGovernor` Inside `EgressProxy`
- **`crates/smc-egress/src/proxy.rs` & `crates/smc-governor/src/lib.rs`:**
  - Share `Arc<Mutex<SessionGovernor>>` with `EgressProxy`.
  - Parse token usage from Anthropic (`input_tokens`/`output_tokens` in JSON/SSE `message_start`/`message_delta`), OpenAI (`usage.prompt_tokens`/`completion_tokens`), and Gemini (`usageMetadata.promptTokenCount`/`candidatesTokenCount`).
  - Support `[governor.model_prices]` custom USD/1M-token overrides in `cage.toml`.
  - When `max_session_usd`, `max_tokens_per_min`, or `max_identical_repeats` trips, return **HTTP `429 Too Many Requests`** with JSON body `{"error":"SMC-GOVERNOR-BUDGET-EXCEEDED","detail":"..."}` and record `AuditEventKind::GovernorTrip` (allowing the agent to shut down gracefully without losing edits).
- **Acceptance Test:** Mock LLM server returning usage chunks; assert request #N exceeding `max_session_usd` receives `429 SMC-GOVERNOR-BUDGET-EXCEEDED`.

## Phase 18 — Persistent `.smc-mcp.lock`, Response Injection Scanning & Streamable HTTP MCP Proxy
- **`crates/smc-mcp-guard`:**
  - Persist BLAKE3 tool schema hashes in `<workspace>/.smc-mcp.lock`; fail with `-32010` on cross-session schema drift unless user runs `smc mcp trust <server>`.
  - Scan MCP `tools/call` **responses** (not only `tools/list`) for indirect prompt injection, Unicode stego, and planted canary tokens.
  - Add argument-level deny/allow regex rules in `[mcp.arg_rules]`.
  - Route interactive `approve` prompts to `/dev/tty` (Unix) or `CONIN$`/`CONOUT$` (Windows) so stdio JSON-RPC framing is never corrupted.
  - Add `smc mcp proxy --http <listen_addr> --upstream <url>` for Streamable HTTP/SSE MCP servers, plus `smc mcp wrap-config <config.json>` helper.

## Phase 19 — Live Sentinel Event Stream, OS Keyring Vault Unlock & `v3.0.0` Release
- **`crates/smc-tui` & `crates/smc-core`:** Stream real-time JSONL telemetry events (egress host, blocked calls, phantom swaps, live USD spend, checkpoints, canary alerts) over Unix Domain Socket (`0600`) / Windows Named Pipe into `smc sentinel`.
- **`crates/smc-egress/src/store.rs`:** Add opt-in OS Keyring unlock (`smc vault unlock --keyring`) + interactive TTY hidden passphrase prompt (with `SMC_VAULT_PASSPHRASE` env fallback for headless CI).
- **Packaging & `v3.0.0` Release:** Publish Homebrew tap formula (`Formula/smc.rb`), `crates.io` publication readiness, `winget` manifest, full 3-OS CI + `smg` audit, and **`v3.0.0`** GitHub Release.
