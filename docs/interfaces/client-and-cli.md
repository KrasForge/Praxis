---
type: Interface
title: Clients and command line
description: The typed asynchronous and synchronous clients, how they resume event streams, and the praxis commands for running, submitting, watching and checking work.
tags: [client, sdk, cli]
verified:
  - by: openwiki/0.11.0
    at: 2026-12-24T00:06:19.553Z
sources:
  - id: openwiki-source-73b3b837a19ccf5b22c0c600
    resource: repo://src/praxis/cli.py
  - id: openwiki-source-19cae33c5bc8d8ab91bfc053
    resource: repo://src/praxis/client/__init__.py
  - id: openwiki-source-5034ad671ed217c041d69d18
    resource: repo://src/praxis/client/http.py
  - id: openwiki-source-5dacd726f1ffb0e5c2e763d5
    resource: repo://src/praxis/client/sync.py
  - id: openwiki-source-44fd1618ce4fde543535df83
    resource: repo://src/praxis/commands.py
  - id: openwiki-source-09f2bb51cc3a0fd0e0dd46c1
    resource: repo://src/praxis/transport/http.py
generated: { by: "claude-code", at: "2026-12-23T21:37:35.345Z" }
---

# Clients and command line

## Clients

`Client` is asynchronous and `SyncClient` offers the same calls without an event loop. Both use only the standard library.

```python
from praxis.client.sync import SyncClient
from praxis.kernel.spec import ProcessSpec

client = SyncClient("https://praxis.example", headers={"Authorization": f"Bearer {token}"})
task = client.submit(ProcessSpec("Write a report", "local", inputs={"argv": ["true"]}), idempotency_key="report-7")
for entry in client.events(task.process_id):
    print(entry.cursor, entry.event.type)
print(client.inspect(task.process_id).state)
```

There are calls for graphs, control, receipts, approvals, effect operations, plans and leases. The [API page](control-plane-api.md) explains what each does.

Answers are checked before you get them: the process and attempt must be the ones you asked for, and types must match.

| Exception | Meaning |
| --- | --- |
| `ClientAPIError` | The host refused. `status` and `code` say why. |
| `TransportError` | No usable answer: connection, size, redirect or format. |

After a `TransportError` on a submission you do not know whether it arrived. Submit again with the **same** idempotency key.

The clients never follow redirects, because a redirect could carry the token elsewhere. Pass an `ssl_context` for a private CA or a client certificate.

### Resuming events

Keep the last `cursor` you processed and pass it as `after`. A stream that breaks off in the middle of an event raises an error, so half an event is never delivered.

## Commands

| Command | Purpose |
| --- | --- |
| `praxis init [DIR]` | Write `praxis.toml` and a token for a host on this machine |
| `praxis run SPEC` | Run one spec here, without a host |
| `praxis submit DOC [--key K]` | Submit a spec or a version 2 graph |
| `praxis events [ID] [--after N] [--tree]` | Print events as JSON lines |
| `praxis inspect ID [--receipt]` | Print a process or its receipt |
| `praxis doctor [--data-dir DIR]` | Check sandbox, tools and, if given, a database |
| `praxis retention …` | Remove expired data; reports only, unless `--apply` is given |

`submit`, `events` and `inspect` take `--url` or `PRAXIS_URL`, `--token-file` or `PRAXIS_TOKEN`, and `--ca-file`. A `-` reads the document from standard input.

`praxis run` returns 0 if the process completed and 1 if it did not. Refusals and errors return 2. `--canonical DIR` publishes the approved output there. Without `--data-dir`, journal and workspaces are temporary, and so is the quarantined output.

`praxis init` never overwrites files and writes the token with mode 0600. `praxis doctor` opens the database read-only, so it does not upgrade it.

The host has its own commands: see [operating the host](../operations/host.md).
