---
type: Integration
title: Noesis and Logos
description: Reading context from Noesis, publishing results and memory to it, checking evidence bundles, and letting Logos proofs decide about output and effects.
tags: [noesis, logos, context, publication, proof]
verified:
  - by: openwiki/0.11.0
    at: 2026-12-23T21:37:35.345Z
sources:
  - id: openwiki-source-a461f372c46b23106625df90
    resource: repo://src/praxis/host/app.py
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
  - id: openwiki-source-d0ae8dee6b87146eeb09ac91
    resource: repo://src/praxis/validators/logos.py
  - id: openwiki-source-12a1bd2be41198e41a541c78
    resource: repo://src/praxis/validators/noesis.py
generated: { by: "claude-code", at: "2026-12-23T21:37:35.345Z" }
---

# Noesis and Logos

Noesis holds knowledge; Logos holds proofs. Praxis works without either.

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

## Tests

`tests/test_noesis.py`, `test_noesis_validator.py`, `test_logos_validator.py`, `test_publication.py` and `test_verified_memory_publication.py`. Checks against a real Noesis are in [live acceptance](../testing/qualification.md).
