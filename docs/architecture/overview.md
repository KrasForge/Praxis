---
type: Architecture
title: Architecture overview
description: Who owns what in Praxis, the invariant every component protects, and the path of one task from submission to a published result.
tags: [architecture, kernel, invariants]
verified:
  - by: openwiki/0.11.0
    at: 2026-12-23T21:37:35.345Z
sources:
  - id: openwiki-source-05ccef8d4cf1698187f20464
    resource: repo://pyproject.toml
  - id: openwiki-source-0a4eb0f78eb64bd39f0763f5
    resource: repo://src/praxis/kernel/runtime.py
generated: { by: "claude-code", at: "2026-12-23T21:37:35.345Z" }
---

# Architecture overview

Praxis runs work and decides whether it counts. An executor reports an **outcome** (what the program did). The kernel concludes a **state** (what that is worth). A process becomes `completed` only when its outcome is `completed` *and* its output passed verification. Everything else in the code base protects that difference.

## Components

| Package | Owns |
| --- | --- |
| `kernel/` | Processes, attempts, authority, budgets, contracts, effects, graphs. It knows no model and no web framework. |
| `executors/`, `remote/` | Running the work: a sandbox on this machine, an agent adapter, or a worker elsewhere. |
| `validators/` | The answers to the checks of a contract. |
| `workspaces/` | Private working directories, content-addressed snapshots, and the canonical directories they are published to. |
| `storage/` | One SQLite file with processes, the event journal, effects and generations. |
| `api/`, `client/` | The ASGI control plane and its typed clients. |
| `host/` | The deployable service: configuration, authentication, TLS, effect policy, publication. |
| `knowledge/` | Context from Noesis and publication back to it. |
| `observability/` | Metrics, traces, redaction, health. |

The kernel takes its collaborators as constructor arguments: a store, workspaces, a map of executors, and optionally authority, validators, context providers and a sink for effect proposals. The host is the place that wires real ones in.

## The path of a task

```mermaid
flowchart LR
  A[submit spec] --> B[authority and preflight]
  B --> C[private workspace]
  C --> D[executor]
  D --> E[snapshot]
  E --> F{contract approved?}
  F -- no --> Q[quarantine]
  F -- yes --> G{still the current generation?}
  G -- no --> X[result refused]
  G -- yes --> H[atomic commit]
  H --> I[effects proposed]
```

1. `Kernel.create` checks the spec, reserves budget and writes the process with its first event.
2. `Kernel._run` requires authority, resolves context, creates a workspace and calls the executor.
3. The output is snapshotted and judged against the contract. See [verification](../concepts/verification.md).
4. An approved output is committed only if nobody else was given the process in the meantime. See [remote workers](../execution/remote-workers.md).
5. Only a completed process releases its proposals for [external effects](../concepts/effects-and-approvals.md).

Errors on this path end in a terminal state, not in a hang: the final transition sits in a `finally` block.

## Rules that cross components

- **Nothing unverified leaves.** A contract that could not fail any output cannot be used to publish.
- **Authority is issued, not claimed.** A spec that carries capabilities is refused; see [authority](../concepts/authority.md).
- **One owner at a time.** Every attempt has a numbered generation, and only the newest may hand in a result.
- **Uncertain is not failed.** An external effect whose answer was lost stays in flight until it is reconciled.
- **The journal explains the state.** After a restart the kernel is rebuilt from stored processes and events; see [storage](storage-and-journal.md).

## Dependencies

The package has no runtime dependencies. ASGI servers and model SDKs belong to the deployment.
