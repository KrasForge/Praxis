---
type: Concept
title: Effects, approvals and receipts
description: How writes to the outside world are proposed, decided by policy or by a signed human decision, applied at most once, reconciled, undone, and documented in signed receipts.
tags: [effects, approval, idempotency, receipt, compensation]
verified:
  - by: openwiki/0.11.0
    at: 2026-12-24T00:06:19.553Z
sources:
  - id: openwiki-source-a90c8f13345394cb2ddd890e
    resource: repo://src/praxis/effects/__init__.py
  - id: openwiki-source-f4d23d71360e830cdcffdb6a
    resource: repo://src/praxis/host/decisions.py
  - id: openwiki-source-5deb591e86f8f8840114ca6a
    resource: repo://src/praxis/host/effects.py
  - id: openwiki-source-113e164d93466a60c533ec4e
    resource: repo://src/praxis/kernel/effect_service.py
  - id: openwiki-source-7eda8fe994f921988bcfa492
    resource: repo://src/praxis/kernel/proposals.py
  - id: openwiki-source-b3e5b35f01fd27b94a685fdb
    resource: repo://src/praxis/kernel/receipts.py
generated: { by: "claude-code", at: "2026-12-23T21:37:35.345Z" }
---

# Effects, approvals and receipts

A program in the sandbox cannot act on the outside world. It writes a proposal to `.praxis/effects/*.json`. After verification the kernel turns proposals into effects, and the host decides about them.

## Life of an effect

```mermaid
stateDiagram-v2
  [*] --> proposed
  proposed --> approved
  proposed --> rejected
  approved --> applying
  approved --> rejected
  applying --> applied
  applying --> failed
  applied --> compensating
  compensating --> compensated
  compensating --> applied
```

Every transition updates the row only if the version is the expected one, and writes its event in the same transaction. Two concurrent decisions cannot both win.

The kinds are `file_write`, `git_commit`, `message_send`, `artifact_publish` and `external`. The typed kinds have a fixed payload and a fixed authority derived from the target. Messages and published artifacts cannot be marked reversible.

## Policy

The host looks for the rule in `host.toml` that matches kind and target:

| Rule | Result |
| --- | --- |
| none, or `deny` | rejected |
| `auto` | approved, if the proofs named in the rule were established by this verification |
| `auto` without those proofs | waits for a person |
| `human` | waits for a person |

A rule names its approvers. With `separate_submitter`, whoever submitted the task cannot approve its effects.

## Signed decisions

A reviewer's client can send a signed Ed25519 statement (`modulo.approval.decision.v1`). It is accepted only if the key is configured and the statement names this effect, its version, its process and attempt, and the digest of its exact content. A decision about one version cannot be replayed on another. The recorded actor is `client/user`.

## Applying once

`apply` checks approval, expiry and authority again. It stores `applying` *before* it calls the adapter. If the adapter raises, the effect stays `applying` and the answer is `application_uncertain`. The way forward is `reconcile`, which asks the adapter what happened for the idempotency key. It never sends a second time.

Therefore adapters for irreversible kinds must implement `lookup`; the host refuses to start without it. Idempotency keys come from process, attempt and proposal path, so staging the same proposal again returns the existing effect.

## Undoing

`compensate` undoes an applied, reversible effect if its adapter can. It needs a person who may decide about the effect, and a reason. It is recorded before the adapter runs. If the answer is lost, `reconcile` settles it as well.

## Receipts

A settled process has a `praxis.receipt` version 2: digests of the spec and contract, state, outcome, verification, artifact digests, canonical revision and generation, signed with the host's Ed25519 key. It is derived from the journal, so asking twice gives the same bytes. `receipts.verify` rejects unknown fields, versions and keys.

The key is a 32-byte seed file, created on first use and readable by its owner only. Keep it with the backups: with a new key, old receipts need the old public key.
