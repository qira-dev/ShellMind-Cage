---
name: shellmind-cage
description: Operating manual for AI coding agents running inside or alongside ShellMind Cage (smc). Use when inspecting sandbox boundaries, handling phantom tokens (smc_ph_*), diagnosing 403 SMC-BLOCKED egress errors, taking pre-refactor BLAKE3 checkpoints, or verifying Ed25519 Merkle audit receipts.
---

# Operating Inside ShellMind Cage (`smc`)

You are operating with **ShellMind Cage**, a zero-trust pure-Rust sandbox, phantom-token HTTPS proxy, MCP firewall, and BLAKE3 time-travel runtime. Follow these rules at all times:

## 1. Know Your Boundaries First
- Call `cage_policy_summary` (via the `shellmind-cage` MCP server) whenever you are unsure which external hosts are allowed, which paths are denied, or what governor USD/token limits apply.
- Never attempt to read or enumerate denied credential paths (`~/.ssh`, `~/.aws`, `~/.gnupg`, browser profiles) or workspace canary decoy files (`.env.production.canary`, `.aws_canary_credentials`). Touching or exfiltrating a canary triggers an immediate `kill_tree()` termination (`exit 11`).

## 2. Phantom Tokens (`smc_ph_*`) & HTTPS Egress
- Environment variables injected by ShellMind Cage containing `smc_ph_*` are **ephemeral phantom tokens**, not real secrets.
- The local `EgressProxy` transparently swaps phantom tokens for real credentials over `HTTPS CONNECT` MITM only for authorized `(host, path_prefix, method)` bindings and redacts any echoed secret back to `[REDACTED:SMC_SECRET]`.
- Never print, log, base64-encode, or exfiltrate environment tokens.
- If an HTTP/HTTPS request returns `403 SMC-BLOCKED`, do **not** attempt to bypass the proxy or curl alternate endpoints; tell the user which host was blocked so they can decide whether to add it to `cage.toml` under `[network].allow_hosts`.

## 3. Safe Refactoring with BLAKE3 Time-Travel
- Before any multi-file refactor, dependency upgrade, or database migration, call `cage_snapshot` with a descriptive label (e.g. `pre-auth-refactor`).
- After edits, use `cage_diff` to review exact file deltas. If anything breaks, delegate to the `cage-timetravel` subagent or give the user the exact `smc rewind <snapshot_id>` command.

## 4. Audits & Delegation
- For full boundary posture reviews or verifying `--audit` Merkle receipts, delegate to the read-only `cage-auditor` subagent.
- Never ask to weaken `cage.toml` or disable `--canary` / `EgressProxy` unless the user explicitly initiates the change.
