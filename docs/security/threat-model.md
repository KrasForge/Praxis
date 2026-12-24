---
type: Security
title: Threat model
description: What Praxis protects, the nine boundaries TM-1 to TM-9 that code and tests refer to, and the risks that remain with the operator.
tags: [security, threat-model, trust, isolation]
verified:
  - by: openwiki/0.11.0
    at: 2026-12-24T00:06:19.553Z
sources:
  - id: openwiki-source-8d9363a84970cc3598dfba61
    resource: repo://src/praxis/api/auth.py
  - id: openwiki-source-93b289184ccf6de40af09546
    resource: repo://src/praxis/executors/codex.py
  - id: openwiki-source-290280fa773d6d674cafe805
    resource: repo://src/praxis/executors/limits.py
  - id: openwiki-source-a461f372c46b23106625df90
    resource: repo://src/praxis/host/app.py
  - id: openwiki-source-b3e5b35f01fd27b94a685fdb
    resource: repo://src/praxis/kernel/receipts.py
  - id: openwiki-source-d60c50fa76b0256460c56069
    resource: repo://src/praxis/remote/egress.py
  - id: openwiki-source-67bc65098412134f60ffacc1
    resource: repo://src/praxis/validators/laplace.py
  - id: openwiki-source-b492a050e3df110c31580b6d
    resource: repo://tests/test_adversarial_authority.py
  - id: openwiki-source-b4232985cead345ef0cf0c4f
    resource: repo://tests/test_isolation.py
  - id: openwiki-source-aff8267aef7f23f290b26e7b
    resource: repo://tests/test_parser_fuzz.py
  - id: openwiki-source-a7798eb7e681d63c03bcde96
    resource: repo://tests/test_remote_adversarial.py
  - id: openwiki-source-09608c8fec7af03241ba5c6c
    resource: repo://tests/test_secrets.py
generated: { by: "claude-code", at: "2026-12-23T23:56:39.993Z" }
---

# Threat model

## Who is trusted

| Party | Trust |
| --- | --- |
| Kernel, host, their configuration and the data directory | Trusted |
| Validators and effect adapters | Trusted: a lying validator approves bad output |
| Operator | Trusted, also with the assertion that an agent worker is isolated |
| Client | Authenticated; may do what its roles allow, for its own processes |
| Worker | Authenticated; trusted to run its work, not to be current, unique or well-formed |
| Task, model, agent output, context text | Not trusted |

## Boundaries

The identifiers are used in tests. Keep them stable.

| ID | Boundary | Protection |
| --- | --- | --- |
| TM-1 | Data to authority | Only the kernel's registry grants authority. A spec, event or output that claims some is refused. |
| TM-2 | Client to API | Authentication and authorization with denial as the default, closed schemas, ownership per process. |
| TM-3 | Task to machine | Private workspace, and Bubblewrap without network, capabilities or host files. |
| TM-4 | Output to canonical state | Only the approved snapshot, on the unchanged baseline, with commit authority and the newest generation. |
| TM-5 | Task to the outside world | Effects are proposed, decided, applied at most once and reconciled. |
| TM-6 | Worker to host | Own credential, worker generation, lease generation, checked lineage. |
| TM-7 | Secrets | Resolved after authorization, passed privately, registered for redaction. |
| TM-8 | Journal and diagnostics | State and event in one transaction, redacted answers and logs, fixed reasons instead of exception text. |
| TM-9 | Parsers | Strict JSON, bounded sizes and depth, negotiated versions. |

Details: [authority](../concepts/authority.md), [API](../interfaces/control-plane-api.md), [isolation](../execution/executors-and-isolation.md), [publication](../workflows/publication-and-retention.md), [effects](../concepts/effects-and-approvals.md), [workers](../execution/remote-workers.md), [observability](../operations/observability.md).

## Remaining risks

- **The kernel of the machine is shared.** Bubblewrap is no virtual machine. For hostile code, use a disposable machine.
- **Agent adapters have no sandbox of their own.** `isolated_worker=True` is a statement by the operator that Praxis cannot check.
- **Limits hold per process.** A task that forks can use more in total than one limit. Set a limit for the service as well, for example with a cgroup.
- **A granted host is a way out for data.** The proxy decides where, not what.
- **Whoever can write to the data directory controls Praxis.** The journal is not signed. Receipts are, but the key is in the same directory.
- **A receipt proves what Praxis recorded.** It does not prove that a validator was right.
- **A clean Laplace check covers the seeds that were tried.** Other schedules can still break the program. With `allow_build`, the host also runs build commands from contracts, in the sandbox.
- **Unregistered secrets are not redacted.**
- **Workers report their own connections.** A compromised worker can leave some out.

## Tests

| ID | Tests |
| --- | --- |
| TM-1, TM-4 | `tests/test_adversarial_authority.py` |
| TM-2 | `tests/test_api.py`, `tests/test_wire_schema_hardening.py` |
| TM-3 | `tests/test_isolation.py`, `tests/test_sandbox_limits_egress.py` |
| TM-5 | `tests/test_effect_replay.py`, `tests/test_crypto_effects_hardening.py` |
| TM-6, TM-9 | `tests/test_remote_adversarial.py`, `tests/test_leases.py` |
| TM-7 | `tests/test_secrets.py`, `tests/test_remote_secrets.py` |
| TM-8 | `tests/test_redaction.py`, `tests/test_storage_transactions.py` |
| TM-9 | `tests/test_parser_fuzz.py` |

A change to a boundary needs a test that attacks it.
