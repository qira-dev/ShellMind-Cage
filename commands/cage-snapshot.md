---
description: Create a labeled BLAKE3 time-travel snapshot of the workspace and local SQLite WAL databases
argument-hint: "[label]"
---

Create a BLAKE3 time-travel checkpoint before making changes:
1. Call `cage_snapshot` using `$ARGUMENTS` as the `label` (or `"manual-checkpoint"` if empty).
2. Report the returned `snapshot_id` and remind the user they can restore instantly with `smc rewind <snapshot_id>`.
