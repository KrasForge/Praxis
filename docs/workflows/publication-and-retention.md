---
type: Workflow
title: Workspaces, publication and retention
description: From a private workspace over a content-addressed snapshot to an atomic change of the canonical directory, and what the retention sweep may delete.
tags: [workspace, snapshot, commit, retention]
verified:
  - by: openwiki/0.11.0
    at: 2026-12-23T21:37:35.345Z
sources:
  - id: openwiki-source-0a4eb0f78eb64bd39f0763f5
    resource: repo://src/praxis/kernel/runtime.py
  - id: openwiki-source-2b4b04c52449729b46e4cbb6
    resource: repo://src/praxis/workspaces/local.py
  - id: openwiki-source-b4b96d48539df7d3096e2460
    resource: repo://src/praxis/workspaces/retention.py
  - id: openwiki-source-ff15941e0ecb6f0c0ea9cc6c
    resource: repo://src/praxis/workspaces/transaction.py
generated: { by: "claude-code", at: "2026-12-23T21:37:35.345Z" }
---

# Workspaces, publication and retention

## Workspace and snapshot

`LocalWorkspaces` gives each run a private directory (mode 0700) and a record of its owner. A handle works only for the process that owns it.

A snapshot stores each file as a blob named by the SHA-256 of its mode and content. The snapshot ID is the digest of the sorted list. Symlinks and special files are refused, and so is a file that changes while it is read. Blobs and names are synced to disk before the snapshot is returned.

## Canonical directory

```
canonical/
  current -> versions/<revision>/tree
  versions/<revision>/tree/
  versions/<revision>/commit.json
  lock
```

Readers follow `current`. A process that publishes starts with a copy of the current tree.

## Commit

`WorkspaceTransaction.commit` runs under the lock of the directory:

1. The workspace must still have the snapshot that was approved.
2. The canonical revision and its content must still be the baseline. Otherwise it stops with `canonical_conflict`.
3. The tree is copied to a new version, without `.praxis/`, and compared with the approved digest.
4. `commit.json`, the files and the directories are synced.
5. A new symlink replaces `current` in one step.

A crash before step 5 leaves the old revision in place. A crash after it leaves a published revision whose event may be missing; at recovery the kernel reads `commit.json` and adds the event to the journal. That event also blocks a retry, so the task is not published twice.

Before a commit a transaction can be rolled back, which restores the workspace to the baseline. A published revision is never rolled back implicitly.

## Retention

`sweep` deletes old data by policy: `workspace_days` for workspaces, quarantine and snapshots, and `canonical_revisions` for the number of superseded revisions to keep. An unset value keeps everything. The function is a dry run by default.

It keeps:

- workspaces of active processes, of staged transactions and of effects still marked as applying;
- snapshots needed by staged transactions, checkpoints, artifact effects that may still run, and verified plans that have not been materialized;
- all snapshots while an old process is still running;
- the current revision and the baseline of a staged transaction.

Before a real deletion the owner is loaded again from the store. The journal is never pruned; it only receives a `retention.removed` event. Each sweep also writes a report to `retention/` in the workspace root.
