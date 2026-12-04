# AGENTS.md — Multi-Agent Engineering Constitution for ShellMind Cage (`smc`)

Every AI agent or human engineer contributing to `ShellMind Cage` MUST strictly follow these rules so all work across sessions and agents stays 100% consistent, cross-platform, and zero-defect.

## 1. Source of Truth
- Read `BLUEPRINT.md` and `ROADMAP.md` before writing or modifying code.
- Never invent new crate names, CLI flags, exit codes, or `cage.toml` keys that contradict `BLUEPRINT.md`. If an architectural change is required, update `BLUEPRINT.md` in the same commit.

## 2. Non-Negotiable Stack & Platform Rules
- **100% Pure Rust** (`edition = "2021"`, `rustc` stable). Strictly **ZERO Python**, **ZERO Node.js**, **ZERO Docker daemon** dependencies.
- **Cross-Platform First:** Every feature MUST compile and pass tests on **Linux** (Ubuntu, Debian, AlmaLinux, RHEL, Fedora, Arch), **macOS** (ARM64/x86_64), and **Windows** (10/11).
- Isolate all OS-specific code under `src/os/{linux,macos,windows}.rs` gated by `#[cfg(target_os = "...")]`.
- **`unsafe` Discipline:** `#![forbid(unsafe_code)]` in every crate EXCEPT `smc-sandbox` and `smc-freeze`, where `unsafe` is allowed ONLY inside `src/os/` FFI wrappers with a mandatory `// SAFETY:` justification comment on every `unsafe` block.

## 3. Workspace Hygiene & Dependency DAG
- Strictly respect the acyclic crate dependency graph in `BLUEPRINT.md` Section 3 (`smc-core` has zero internal crate deps; `smc-tui` is never depended on by worker crates).
- Declare all external dependencies once in root `Cargo.toml` under `[workspace.dependencies]` and reference them via `.workspace = true`.
- Never add heavy redundant dependencies (e.g., no `openssl-sys` when `rustls` is already used; no `chromiumoxide` or GUI frameworks).
- Release profile MUST keep `overflow-checks = true`, `lto = true`, and `strip = true`.

## 4. Security & File Permission Standards
- Fail closed: if a policy file (`cage.toml`) is malformed or an allowlist cannot be parsed, return exit code `2` and refuse to spawn.
- Never log plaintext secrets, vault passphrases, or real API keys in stdout, stderr, tracing logs, or audit logs.
- Enforce `0700` on vault/config/IPC directories and `0600` on secret/key/socket files on Unix.
- Never commit `.env`, vault files, or temporary test artifacts.

## 5. Mandatory Verification Before Every Commit & Push
Run all checks locally (using `CARGO_BUILD_JOBS=4 nice -n 19 ionice -c 3` on dev workstations to keep CPU/IO light):
1. `cargo fmt --all -- --check`
2. `cargo clippy --workspace --all-targets -- -D warnings` (must be **0 warnings**)
3. `cargo test --workspace` (must be **100% pass**, including loopback mock-server & OS integration tests)
4. `smg scan . --deep-audit` (when installed: must be **0 findings** in `src/` and `crates/`)
5. Push to `origin/main` and verify GitHub Actions **CI (`.github/workflows/ci.yml`) passes green on Linux, macOS, and Windows**. Never move to the next phase while CI is red.

## 6. Commit & Privacy Hygiene
- Use conventional commits (`feat(sandbox): ...`, `fix(vault): ...`, `chore(ci): ...`).
- Keep repo-local `git config user.email` set to the GitHub `noreply` address so pushes never expose private email addresses.
