---
description: Diff current workspace files against the latest (or specified) ShellMind Cage BLAKE3 snapshot
argument-hint: "[snapshot_id]"
---

Inspect workspace changes against a ShellMind Cage BLAKE3 time-travel snapshot:
1. Call `cage_diff` with `step_id: "$ARGUMENTS"` (or omit `step_id` if no argument was provided to diff against the latest snapshot).
2. List added, modified, and deleted files cleanly, and provide the exact `smc rewind <snapshot_id>` command if the user wants to revert.
