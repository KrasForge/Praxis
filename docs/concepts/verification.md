---
type: Concept
title: Verification and quarantine
description: How a contract judges the exact snapshot of an output, which validators exist, when a failure may be retried, and where rejected output goes.
tags: [verification, contract, validator, quarantine]
verified:
  - by: openwiki/0.11.0
    at: 2026-12-24T00:06:19.553Z
sources:
  - id: openwiki-source-b90d7a52da78d337c7f6b6ad
    resource: repo://src/praxis/kernel/contracts.py
  - id: openwiki-source-0a4eb0f78eb64bd39f0763f5
    resource: repo://src/praxis/kernel/runtime.py
  - id: openwiki-source-b45e9ce9a3e74d16b4521af9
    resource: repo://src/praxis/validators/command.py
  - id: openwiki-source-5876cf0cd4f7a89ec7cd670e
    resource: repo://src/praxis/validators/policy.py
  - id: openwiki-source-849b1385d46ad12f405f9a50
    resource: repo://src/praxis/validators/protocol.py
  - id: openwiki-source-6872030fb0a877f76b9619b1
    resource: repo://src/praxis/validators/remote.py
  - id: openwiki-source-ae0d5eeaf622a8b5330d4047
    resource: repo://src/praxis/workspaces/quarantine.py
generated: { by: "claude-code", at: "2026-12-23T23:56:39.993Z" }
---

# Verification and quarantine

After a successful outcome the kernel takes a snapshot of the workspace. Validators see those bytes, and the commit checks that the workspace still has the same snapshot ID.

## Contracts

| Field | Effect |
| --- | --- |
| `required_outputs` | Relative paths that must exist |
| `invariants` | Checks that must always pass |
| `validators` | Checks that must pass unless `required` is false |
| `acceptance_checks` | Makes the named checks required |
| `quorum`, `quorum_checks` | At least this many of these checks must pass |

A contract *decides* if some output could fail it. An empty or purely advisory contract decides nothing. A process with such a contract cannot be given a canonical directory, and its proposals for effects or memory are refused with `contract_required`.

The output is approved when no required check failed, no required output is missing and the quorum is met. Anything other than `pass` counts as a failure of a required check, including a validator that does not exist.

## Results

A check ends in `pass`, `fail`, `error` or `unavailable`. Only `unavailable` can be worth another try, and not if the validator is unknown or the authority is missing. If nothing but such answers stands between the output and an approval, the outcome becomes `unavailable` with the reason `retryable_failed`.

An exception in a validator becomes `error`. It never becomes a pass.

## Validators

| Validator | What it does |
| --- | --- |
| `CommandValidator` | Runs a command in the local sandbox on a fresh copy of the files. Exit code 0 passes. |
| `RemoteValidator` | Sends the snapshot to a service. The answer must repeat the exact process, attempt, snapshot and check IDs. |
| `LogosValidator`, `NoesisBundleValidator` | See [Noesis, Logos and Laplace](../integrations/noesis-and-logos.md). |
| `LaplaceReplayValidator` | Tries a native program under chosen schedules; see [Laplace](../integrations/noesis-and-logos.md#repairs-tried-in-laplace). |
| `PlanValidator` | Checks a plan document; see [graphs and plans](graphs-and-planning.md). |

A validator implements `validate(source, check)` and returns a `CheckResult` with the same check ID. A different ID counts as an error. Validators are trusted: one that lies can approve bad output.

### Simulations checked by Chora

[Chora](https://github.com/KrasForge/Chora) answers as a `RemoteValidator` when its server has trusted keys. Name it in `[[validators]]`, then a contract can ask for a simulation:

```json
{"check_id": "workers", "kind": "chora", "parameters": {
  "kind": "workers", "subject": "deploy/workers.json", "run": "deploy/run",
  "limits": {"oom_kills": 2, "retry_share": 0.5, "stall_seconds": 600}}}
```

| `kind` | What the change holds | The contract states |
| --- | --- | --- |
| `model` | a model and the folder of its sweep | `limits` for its invariants, and `least_runs` |
| `workers` | a worker pool and the folder from `chora check-workers` | `limits` |
| `market` | a lending market and the folder from `chora hunt-econ` | nothing more |
| `board` | a board with its STEP file | `limits` for the temperature of its parts |

Chora checks the signature and runs the sweep again before it answers. The limits belong in the contract because the author of a change also writes the limits in the file: a genuine receipt for looser limits does not pass.

## Quarantine

Rejected output is kept as evidence. The judged snapshot is written to `quarantine/<attempt>/tree` in the workspace root, with `report.json` beside it. Files lose their execute permission. The directory is built under a temporary name and then renamed, so a half-written entry is never visible under its final name.

Quarantine entries expire together with workspaces; see [publication and retention](../workflows/publication-and-retention.md).
