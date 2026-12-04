---
name: cage-checkpoint
description: Safe multi-file refactor workflow using ShellMind Cage BLAKE3 time-travel snapshots and workspace diffs. Use before risky code edits, automated migrations, or SQLite schema changes.
---

# Safe Refactor Workflow (`cage-checkpoint`)

Follow this 3-step loop whenever executing a risky multi-file change:

1. **Checkpoint First:** Call `cage_snapshot` with a concise label describing the upcoming change (for example, `before-api-v2-migration`). Note the returned `snapshot_id`.
2. **Apply & Verify Changes:** Perform the code edits and run tests inside the workspace.
3. **Inspect Deltas:** Call `cage_diff` against `snapshot_id` to confirm only intended files changed. If tests fail or unintended files were modified, give the user the exact recovery command:
   ```bash
   smc rewind <snapshot_id>
   ```
