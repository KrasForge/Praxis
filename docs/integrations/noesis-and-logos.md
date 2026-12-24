---
type: Integration
title: Noesis, Logos and Laplace
description: Reading context from Noesis, publishing results and memory to it, checking evidence bundles, letting Logos proofs decide about output and effects, and trying native repairs in Laplace.
tags: [noesis, logos, laplace, context, publication, proof]
verified:
  - by: openwiki/0.11.0
    at: 2026-12-24T00:06:19.553Z
sources:
  - id: openwiki-source-a461f372c46b23106625df90
    resource: repo://src/praxis/host/app.py
  - id: openwiki-source-e76ce6df956c0606f5d47953
    resource: repo://src/praxis/host/config.py
  - id: openwiki-source-76f25e63960e16ee28da4af0
    resource: repo://src/praxis/host/publisher.py
  - id: openwiki-source-0a4eb0f78eb64bd39f0763f5
    resource: repo://src/praxis/kernel/runtime.py
  - id: openwiki-source-c0b046403b23abea766c7190
    resource: repo://src/praxis/knowledge/context.py
  - id: openwiki-source-4853137b762f611e7f5c8e8d
    resource: repo://src/praxis/knowledge/memory.py
  - id: openwiki-source-6fb2d73caccdca3a0e237bba
    resource: repo://src/praxis/knowledge/noesis.py
  - id: openwiki-source-4ac03c3569b1cfd5dcad99c0
    resource: repo://src/praxis/knowledge/publication.py
  - id: openwiki-source-67bc65098412134f60ffacc1
    resource: repo://src/praxis/validators/laplace.py
  - id: openwiki-source-d0ae8dee6b87146eeb09ac91
    resource: repo://src/praxis/validators/logos.py
  - id: openwiki-source-12a1bd2be41198e41a541c78
    resource: repo://src/praxis/validators/noesis.py
generated: { by: "claude-code", at: "2026-12-23T23:56:39.993Z" }
---

# Noesis, Logos and Laplace

Noesis holds knowledge, Logos holds proofs, and Laplace runs programs under chosen schedules. Praxis works without any of them.

## Context from Noesis

A spec can list context dependencies: a provider, a query with a `domain` filter, and whether it is required. The kernel resolves them before the executor starts and passes the result as `praxis.context`.

`context_domains` in `host.toml` limits the domains; other domains are refused without a call to Noesis. Results have bounds on number, size and age, and a cut result is marked `partial`. If required context is unavailable, the process fails before it starts.

Text from Noesis is data. It gives the task no authority.

## Publishing results

| `noesis.publication` | Behavior |
| --- | --- |
| `off` | Never |
| `manual` | `POST /v1/processes/{id}/publication`, needs the `publish` role |
| `auto` | Also by a background worker, if the submission has `metadata.praxis_host.publish = true` and the client the role |

The document contains the result as it was recorded when the process settled, with its events. Its ID is derived from process and attempt, so a repetition does not create a second document.

If Noesis is unavailable, the worker tries again with growing delays. After eight attempts the entry goes to a dead-letter table and is journaled as `knowledge.publication_dead_lettered`. A refusal (4xx except 408 and 429) is final. `publication_in_progress` means that an earlier attempt has an unknown result, and an operator must check it.

## Memory proposals

A task can write `.praxis/memory/*.json` with a namespace and assertions. Like effects, they count only after verification with a contract that decides something. The host sends them with a receipt signed with the key in `receipt_key_env` (HMAC-SHA-256), which binds process, attempt, namespace, contract, snapshot and assertions. Without that key, no memory is sent.

## Evidence bundles

The `noesis-bundle` validator checks `*.bundle.json` files in the output: digests, manifest, references and completeness. It also checks that statements are cited or marked as unverifiable and that contradicted ones are not presented as supported. With `verify_argv` it runs an additional verifier in the sandbox.

It proves that the bundle is consistent. It does not ask Noesis whether the content is true.

## Proofs from Logos

The `logos-proof` validator sends the digests of the snapshot's files to Logos (`check_contract_drift`) and names the proofs. A check passes only if every proof is `FRESH`, has a passing status and a receipt. A stale or missing proof fails, and an unreachable Logos is `unavailable`.

Bounded proofs count only if the check allows them. A proof that was checked for a subdirectory (`root`) can support verification, but it cannot justify an automatic effect, because the task might have written elsewhere.

An [effect rule](../concepts/effects-and-approvals.md) with `policy = "auto"` and `proofs` applies an effect without a person only if this verification established those proofs. Otherwise the people in `escalate_to` decide.

## Repairs tried in Laplace

A passing test says little about a repaired race, because the next schedule may break it. [Laplace](https://github.com/KrasForge/Laplace) runs a native x86-64 Linux program in a virtual machine, records it and replays the recording. The `laplace-replay` validator asks it whether a program of the verified snapshot still fails.

```toml
[laplace]
command = ["/usr/bin/env", "QEMU_ACCEL=kvm", "/opt/laplace/tools/laplace-check"]
allow_build = true        # default false
timeout_seconds = 900     # for all runs of one check
```

```json
{"check_id": "repair", "validator": "laplace-replay",
 "parameters": {"build": ["/bin/sh", "-c", "export PATH; gcc -O1 -g -pthread server.c -o server"],
                "target": "server", "args": ["/in/crash.bin"], "files": {"crash.bin": "/in/crash.bin"},
                "seeds": [1, 16]}}
```

| Parameter | Meaning |
| --- | --- |
| `target` | The program, a path in the workspace. Required |
| `args`, `files` | Its arguments, and its files: path in the workspace to path in the machine |
| `seeds` | First and last schedule seed, at most 64 seeds; default `[1, 4]` |
| `stop_after` | For a program that never ends: it is good if it still runs after that many keyframes |
| `beside` | Laplace programs that run at the same time |
| `run_seconds`, `build_seconds` | Default 60 per run, and 120 |
| `build` | Command that makes `target`. Needs `allow_build` |

The program itself never runs on the host, and its machine has no network. The build runs in the [local sandbox](../execution/executors-and-isolation.md), which sets no `PATH` and has no `/etc`. Where `/usr/bin/ld` is a link into `/etc/alternatives`, add `-fuse-ld=bfd`. Laplace gets only `PATH`, `LANG` and `TMPDIR` from the environment. Checks take turns, because each machine needs its memory.

| Reason | Status |
| --- | --- |
| `laplace_replay_clean` | `pass`: every run is good and every recording replayed exactly |
| `laplace_program_failed`, `laplace_replay_diverged`, `laplace_build_failed`, `laplace_target_missing` | `fail` |
| `laplace_could_not_try`, `invalid_laplace_parameters` | `error` |
| `laplace_unavailable`, `laplace_deadline_exceeded`, `laplace_answer_invalid`, `laplace_build_not_allowed` | `unavailable` |

Laplace's receipt is the `stdout` of the check. It counts only for this program's digest, these arguments and these seeds. A pass does not say that no schedule breaks the program. Choose the seeds that broke it before the repair, and more.

## Tests

`tests/test_noesis.py`, `test_noesis_validator.py`, `test_logos_validator.py`, `test_laplace_validator.py`, `test_publication.py` and `test_verified_memory_publication.py`. Checks against a real Noesis are in [live acceptance](../testing/qualification.md).
