---
type: Component
title: Remote workers
description: Two ways to run work on other machines, dispatched and leased, and how generations, heartbeats and fencing keep a late result out.
tags: [remote, worker, lease, generation, fencing, recovery]
verified:
  - by: openwiki/0.11.0
    at: 2026-12-23T21:37:35.345Z
sources:
  - id: openwiki-source-ecdbff141cb4aa5ff1de553a
    resource: repo://src/praxis/executors/remote.py
  - id: openwiki-source-a461f372c46b23106625df90
    resource: repo://src/praxis/host/app.py
  - id: openwiki-source-24ec7cc6172f20bf62eb22da
    resource: repo://src/praxis/host/remote.py
  - id: openwiki-source-cc81dc68864c9979daffe531
    resource: repo://src/praxis/remote/bundle.py
  - id: openwiki-source-5adf20eb0a2527c1b9e6a543
    resource: repo://src/praxis/remote/delegation.py
  - id: openwiki-source-b6b2d0c375527eeb69b3c8c4
    resource: repo://src/praxis/remote/heartbeat.py
  - id: openwiki-source-df88d24e358f192c00b166a2
    resource: repo://src/praxis/remote/lease_worker.py
  - id: openwiki-source-5c052f5757777bac7d14a23f
    resource: repo://src/praxis/remote/leases.py
  - id: openwiki-source-30d3dfb2995d0fb5db8e7586
    resource: repo://src/praxis/remote/recovery.py
  - id: openwiki-source-901cd4e35c95bf7f157f3c7c
    resource: repo://src/praxis/remote/workers.py
generated: { by: "claude-code", at: "2026-12-23T21:37:35.345Z" }
---

# Remote workers

The kernel, the journal and publication stay on the host. A worker receives a spec and a copy of the workspace and returns an outcome and files. The host verifies them like local output.

## Two kinds of workers

| | Dispatched | Leased |
| --- | --- | --- |
| Who starts | The host calls the worker | The worker asks the host |
| Open port on the worker | Yes, with TLS | None |
| Setting on the host | `remote.executors` | `remote.leased_executors` |
| Setting on the worker | `[server]` and `dispatch_token_sha256` | `lease = true` |
| Lost worker | An operator confirms that it stopped, then the task moves | The lease runs out, and the next claim gets the work |

An executor name is either dispatched or leased. Prefer leases for new installations: a worker needs only a way to the host.

## Identity

A worker registers with its own token and gets a **worker generation**. Restarting it replaces the old generation, and the old process is then refused. Heartbeats carry a sequence number that must increase, so a recorded one cannot be replayed. A worker without a recent heartbeat is not available.

## Leases

```mermaid
sequenceDiagram
  participant W as Worker
  participant H as Host
  W->>H: claim(executors)
  H-->>W: work, generation 7, ttl 30 s
  W->>H: renew(7)
  Note over W: pause longer than the ttl
  H-->>H: another worker claims, generation 8
  W->>H: complete(7)
  H-->>W: 409 stale_generation
```

- The check of the generation, the settlement and the event belong together. Of two workers, only the holder of the newest generation can hand in a result.
- The worker measures the lease on its own clock and stops the work when it can no longer renew.
- Handing in the same result again gives `duplicate`, in case the first answer was lost.
- After five claims without a result, the process ends with `lease_attempts_exhausted`. Work that loses that many workers is probably the cause.
- When the host restarts, open leases end as `lease_host_restarted` and can be retried.

The kernel checks the generation once more right before it publishes. See [storage and journal](../architecture/storage-and-journal.md) for the ledger.

## Dispatch

`WorkerPlacement.reserve` chooses a worker by executor, features, free capacity, preference and locality. If none is free, the process waits for up to `queue_seconds`, first in, first out. With the default of 0 it fails at once with `no_compatible_worker`.

The host then polls the worker for events and the result. It checks identity, generation, lineage, trace and cursor of each event. A lost connection gives `partial`, not `failed`, because the work may still be running.

A dispatched worker can also ask the kernel for a child process (`spawn`). The child's capabilities must fit in the parent's, it receives at most half of the remaining budget, and depth and number of children are bounded.

## When a dispatched worker disappears

`OrphanRecovery.detect` marks its work as orphaned. `relocate` moves it only after a callback has confirmed that the old worker has stopped, and only if nothing was published or sent. The host does not do this by itself.

## Limits to know

- A workspace that travels to a worker may have 4096 entries and 8 MiB. Requests may have 16 MiB.
- `fs_read`, `cpu_sec` and `mem_mb` of a grant are not enforced remotely, so [graph admission](../concepts/graphs-and-planning.md) refuses them there.
- A worker is trusted to run what it was given and to report its connections honestly. It is not trusted to be well-formed or on time.
- Workers reach secrets through their own provider and only for names in the dispatched authority.

## Running a worker

```sh
python -m praxis.host worker --config worker.toml
```

`[worker_server]` in `host.toml` gives workers a port of their own. The client port then answers `/v1/worker` with 421.
