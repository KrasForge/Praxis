---
type: Concept
title: Process lifecycle
description: States and transitions of a process, how a run settles, and how signals, cancellation, retry, budgets and recovery after a restart work.
tags: [process, state, retry, recovery, budget]
verified:
  - by: openwiki/0.11.0
    at: 2026-12-24T00:22:25.940Z
sources:
  - id: openwiki-source-7ca5b1c5a094b2aa789abd77
    resource: repo://src/praxis/kernel/allocation.py
  - id: openwiki-source-82fd8cb69250800362e72ac5
    resource: repo://src/praxis/kernel/lifecycle.py
  - id: openwiki-source-1f4d6d68193999477568bc39
    resource: repo://src/praxis/kernel/process.py
  - id: openwiki-source-f591156662954d0e84b373a1
    resource: repo://src/praxis/kernel/retry.py
  - id: openwiki-source-0a4eb0f78eb64bd39f0763f5
    resource: repo://src/praxis/kernel/runtime.py
generated: { by: "claude-code", at: "2026-12-24T00:22:25.940Z" }
---

# Process lifecycle

A process is a spec plus a history of state entries. Each entry names the **attempt** it belongs to.

| From | Allowed next states |
| --- | --- |
| `pending` | `running`, `failed`, `cancelled` |
| `running` | `suspended`, `completed`, `failed`, `cancelled` |
| `suspended` | `running`, `failed`, `cancelled` |
| `completed`, `failed`, `cancelled` | none |

A retry does not reopen a terminal state. It starts a new attempt, which begins at `pending`, and an attempt ID is never used twice. A stored history that breaks these rules is rejected as corrupt when it is loaded.

## One run

`Kernel._run` does the following in order:

1. Requires `executor:execute` and `workspace:create` authority.
2. Resolves the context the spec asks for. Missing *required* context ends the run as `unavailable`.
3. Runs a preflight: the executor exists, wall time is left, and the executor can enforce the budget. An executor without `cancel` is refused when a wall limit is set, and one without `resource_reporting` when any other limit is set.
4. Creates a workspace. If the process publishes to a canonical directory, the current revision is copied into it.
5. Starts the executor and waits for the result, bounded by the remaining wall time.
6. Records usage, verifies, and commits or rolls back.
7. Writes `process.outcome`, the final state and `process.result`, then releases proposals and cleans up.

Failures map to fixed reasons, such as `capability_denied`, `executor_error`, `required_context_unavailable`, `wall_budget_exhausted` and `verification_or_commit_error`. Raw exception text is not recorded.

## Control

`signal` accepts `suspend`, `resume`, `terminate` and `interrupt`. `cancel` works on one process or on its whole tree, children first. Both need `executor:control` authority, and both record what happened, including a refusal. A control result separates *supported* from *applied*.

## Retry

A retry needs all of these:

- the process is `failed`;
- the outcome is marked retryable, or its reason is in the policy;
- attempts are left (three by default);
- repeating cannot duplicate something outside.

The last check reads the journal of the process and its descendants. A commit or an effect that is not replay-safe blocks with `unsafe_effect_replay`. A remote dispatch that never settled blocks with `unsafe_remote_replay`.

## Budgets

A budget can limit tokens, cost, wall time, CPU time and tool calls. A child needs a limit wherever its parent has one, and it reserves that amount from the parent. What it does not use returns when it ends.

## After a restart

`recover_records` loads all processes and replays the journal: capabilities, revocations, usage, outcomes and grants. It refuses to run while work is active. A canonical directory that has disappeared is marked as lost and not created again, because a new empty one would hide the loss. Staged transactions are resumed only if the approval, the baseline revision and the snapshot still match; otherwise they are abandoned with a reason.

`settle_interrupted` then fails the processes whose executor ran inside the old kernel, with the reason `host_restarted`. An outcome that was already in the journal is kept, except `completed`, because its verdict was lost. The host calls this at each start; `praxis run` does not.
