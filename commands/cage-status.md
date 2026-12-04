---
description: Inspect ShellMind Cage host sandbox tier, active cage.toml boundaries, and live caged sessions
---

Check the current ShellMind Cage zero-trust environment:
1. Call `cage_doctor` to report the OS enforcement tier and capabilities.
2. Call `cage_policy_summary` to summarize the active `cage.toml` preset, allowed network hosts, denied paths, MCP firewall mode, and governor limits.
3. Call `cage_sessions` to list any currently active caged sessions.

Present a concise, scannable status summary.
