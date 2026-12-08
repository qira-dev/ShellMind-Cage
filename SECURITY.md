# Security Policy

## Threat Model & Core Guarantees

ShellMind Cage (`smc`) is engineered under a **fail-closed, zero-trust** runtime model for executing untrusted or semi-trusted AI coding agents and MCP tool servers:

1. **OS-Native Kernel & Process Isolation (`smc-sandbox`):**
   - **Linux:** Rootless Landlock LSM (`V1`–`V5` ABI auto-negotiation), `PR_SET_NO_NEW_PRIVS`, `RLIMIT_AS` memory caps, and dedicated process groups (`setpgid`/`killpg`) for atomic tree termination.
   - **macOS:** Seatbelt SBPL (`sandbox-exec`) workspace & network confinement + process-group termination.
   - **Windows:** Win32 Job Objects (`JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE`, active process & memory caps) + `NtSuspendProcess` freeze/thaw.
2. **Zero-Exposure Phantom-Token Egress (`smc-egress`):**
   - Real credentials are encrypted at rest with **Argon2id + XChaCha20-Poly1305** (`0600` Unix permissions) and zeroized in RAM via `zeroize`.
   - Caged agents receive only ephemeral `smc_ph_*` phantom tokens; the local `EgressProxy` (supporting both HTTP and `HTTPS CONNECT` MITM via a local ECDSA P-256 `LocalMitmCa`) swaps phantom tokens for real secrets **only** when destination host, path prefix, and HTTP method match `cage.toml` bindings, and redacts any echoed secret (raw, Base64, URL-encoded) back to `[REDACTED:SMC_SECRET]`.
3. **Strict Memory Safety:**
   - Every pure-Rust crate in the workspace enforces `#![forbid(unsafe_code)]` (OS syscall FFI is strictly isolated to platform modules inside `smc-sandbox` and `smc-freeze`).
   - Release builds retain `overflow-checks = true`.
4. **Fail-Closed Policy & Audit Integrity:**
   - Malformed or unknown-schema `cage.toml` files immediately abort with exit code `2`.
   - Audit receipts use an append-only **BLAKE3 Merkle hash chain** with optional **Ed25519** signatures; single-byte tampering is detected by `smc audit verify`.

## Supported Versions

| Version | Supported |
| :--- | :---: |
| `main` / `4.x` | Yes |
| `3.x` | Security fixes only |

## Reporting a Vulnerability

Please **do not** open public GitHub issues for suspected security vulnerabilities (sandbox escapes, egress proxy bypasses, vault crypto flaws, or MCP firewall bypasses).

Instead, report privately via **GitHub Security Advisories**:
- https://github.com/qira-dev/ShellMind-Cage/security/advisories/new

Include:
- Affected OS, kernel/version, and `smc doctor --json` output
- Minimal reproduction steps or `cage.toml`
- Expected vs. actual behavior

We aim to acknowledge reports within 48 hours and publish a verified fix with regression tests across Linux, macOS, and Windows CI.
