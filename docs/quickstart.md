---
type: Guide
title: Quickstart
description: What Praxis is, how to run a first verified task and a host, and which page answers which question.
tags: [quickstart, overview, getting-started]
verified:
  - by: openwiki/0.11.0
    at: 2026-12-24T00:06:19.553Z
sources:
  - id: openwiki-source-05ccef8d4cf1698187f20464
    resource: repo://pyproject.toml
  - id: openwiki-source-44fd1618ce4fde543535df83
    resource: repo://src/praxis/commands.py
  - id: openwiki-source-a461f372c46b23106625df90
    resource: repo://src/praxis/host/app.py
  - id: openwiki-source-ae0d5eeaf622a8b5330d4047
    resource: repo://src/praxis/workspaces/quarantine.py
generated: { by: "claude-code", at: "2026-12-23T23:56:39.993Z" }
---

# Quickstart

Praxis runs tasks for people and agents and checks the result before it counts. A task gets a private workspace and only the authority it was given. Its output is published only if it passes the checks in its contract.

Praxis needs Python 3.11 or newer and has no Python dependencies. The sandbox needs Linux with `bwrap` and `prlimit`.

## Run a task

```sh
uv sync --locked
uv run praxis doctor
```

Save this as `task.json`:

```json
{
  "objective": "Write a report",
  "executor": "local",
  "inputs": {"argv": ["sh", "-c", "echo 42 > report.txt"]},
  "contract": {
    "required_outputs": ["report.txt"],
    "invariants": [
      {"check_id": "content", "validator": "command", "parameters": {"argv": ["grep", "-qx", "42", "report.txt"]}}
    ]
  }
}
```

```sh
uv run praxis run task.json --data-dir ./data --canonical ./out
cat out/current/report.txt
```

Now write `41` instead of `42` and run it again. The command still succeeds, but the process ends as `failed`, `out/` keeps the old report, and the rejected file is in `data/workspaces/quarantine/`. That is the main idea of Praxis.

## Run a host

```sh
uv run praxis init ./host
uv run --with uvicorn python -m praxis.host serve --config ./host/praxis.toml
```

In a second terminal:

```sh
export PRAXIS_URL=http://127.0.0.1:8443
uv run praxis submit task.json --token-file ./host/praxis.token --key first
uv run praxis events --token-file ./host/praxis.token
```

The `command` validator is available in `praxis run` but not in the host. On the host, use `plan`, `noesis-bundle`, `logos-proof`, `laplace-replay` or a configured remote validator; a check with an unknown validator does not pass. For this example, remove `invariants`.

## Where to read on

| Question | Page |
| --- | --- |
| How do the parts fit together? | [Architecture overview](architecture/overview.md) |
| Why is my process in this state? May I retry it? | [Process lifecycle](concepts/process-lifecycle.md) |
| Why was my output rejected, and where is it? | [Verification and quarantine](concepts/verification.md) |
| Why was something denied? | [Authority and grants](concepts/authority.md) |
| How do messages, commits and uploads get approved? | [Effects, approvals and receipts](concepts/effects-and-approvals.md) |
| How do I run several dependent tasks or candidates? | [Graphs, plans and candidates](concepts/graphs-and-planning.md) |
| How is output published, and when is data deleted? | [Publication and retention](workflows/publication-and-retention.md) |
| What is in the database, and how do upgrades work? | [Storage and journal](architecture/storage-and-journal.md) |
| What can a program in the sandbox do? | [Executors and isolation](execution/executors-and-isolation.md) |
| How do I use more machines? | [Remote workers](execution/remote-workers.md) |
| Which HTTP routes and commands exist? | [API](interfaces/control-plane-api.md), [clients and command line](interfaces/client-and-cli.md) |
| How do I operate it? | [Host](operations/host.md), [observability](operations/observability.md) |
| How does it work with Noesis, Logos and Laplace? | [Integrations](integrations/noesis-and-logos.md) |
| What is protected, and what is not? | [Threat model](security/threat-model.md) |
| How is it tested? | [Tests and qualification](testing/qualification.md) |

## Change the code

Read the page of the area first, then the code it cites. `mise run check` must pass. A change to a rule in the [threat model](security/threat-model.md) needs a test that attacks it, and a change to stored or sent documents needs a [new version](architecture/storage-and-journal.md).
