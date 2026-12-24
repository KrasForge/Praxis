---
type: Testing
title: Tests and qualification
description: The gate that every change passes, the qualification of the built wheel, live acceptance with real providers, and fault simulation under Laplace.
tags: [testing, ci, qualification, acceptance, simulation]
verified:
  - by: openwiki/0.11.0
    at: 2026-12-24T00:06:19.553Z
sources:
  - id: openwiki-source-5aee6f3767daa4c0d2909e5f
    resource: repo://.github/workflows/acceptance.yml
  - id: openwiki-source-164e2da859b5277df81c7d94
    resource: repo://.github/workflows/ci.yml
  - id: openwiki-source-9c06bd9d7d25770709e07c7c
    resource: repo://.mise.toml
  - id: openwiki-source-c3fef1a7aeabb84b7274f042
    resource: repo://acceptance/conftest.py
  - id: openwiki-source-b57b1affea33187f5891b463
    resource: repo://laplace/README.md
  - id: openwiki-source-c44354448e9465c77aa8fa61
    resource: repo://scripts/qualify.py
generated: { by: "claude-code", at: "2026-12-23T21:37:35.345Z" }
---

# Tests and qualification

| Level | Command | Needs |
| --- | --- | --- |
| Gate | `mise run check` | `uv`; `bwrap` for the sandbox tests |
| Wheel | `mise run qualify` | `uv` |
| Live acceptance | `uv run pytest acceptance -rs` | Credentials and a disposable machine |
| Simulation | `python3 laplace/sweep.py --seeds 1-40` | A Laplace tree and QEMU |

## Gate

`mise run check` runs pytest, ruff, mypy in strict mode, `examples/demo.py` and `praxis --version`. CI does the same on Python 3.11 to 3.14 for each pull request, and on 3.12 it also qualifies the wheel.

`mise run qualify` builds the wheel, installs it in a new environment with locked dependencies and runs the gate against the installed package. It finds files that are missing in the package.

Groups of tests worth knowing:

- `test_fault_schedules.py`, `test_durable_ordering.py`: crashes between steps
- `test_leases.py`, `test_logos_generation_fencing.py`: generations and late results
- `test_v2_schemas.py`, `test_versions.py`, `test_compatibility_conformance.py`: wire formats
- the tests named in the [threat model](../security/threat-model.md)

Run one file with `uv run --frozen pytest tests/test_leases.py`.

## Live acceptance

`acceptance/` uses real services: the agent adapters, a Noesis, and a deployed host. Every check is skipped unless its environment variables are set, so a green run may have checked nothing. Read the record.

| Variables | Checks |
| --- | --- |
| `PRAXIS_ACCEPTANCE_ISOLATED_WORKER=1` and a provider key | Codex, Claude, DeepSeek |
| `PRAXIS_ACCEPTANCE_NOESIS_URL`, `_TOKEN`, `_DOMAIN` | Context; publication with `_PUBLISH` |
| `PRAXIS_ACCEPTANCE_HOST_URL`, `_TOKEN` | A deployed host |

`PRAXIS_ACCEPTANCE_ISOLATED_WORKER` asserts that the machine is disposable. Do not set it on a workstation.

Each run writes a dated record of results and versions. Before that, the record and all databases and workspaces of the run are searched for the secret values; a finding fails the run.

The workflow `acceptance.yml` runs weekly and on demand, never on pull requests, because it spends real credentials.

## Simulation

Under [Laplace](https://github.com/KrasForge/Laplace) the real host, two real lease workers and a client run on a simulated clock, network and disk. A seed determines the whole run, so a failure can be repeated. Faults are lost, late and doubled messages, partitions, slow and killed programs, and power loss.

It checks that a task is published at most once, only the newest generation is accepted, the reader sees each event once and in order, and SQLite stays intact.

`--bug fence`, `--bug names` and `--bug sync` plant a known error. Such a sweep must find something; otherwise the simulation is not testing what it claims.

Not covered there: Bubblewrap, TLS and Uvicorn.
