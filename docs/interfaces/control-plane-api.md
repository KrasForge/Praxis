---
type: Interface
title: Control-plane API
description: HTTP routes of the control plane with the role each needs, plus idempotency, event streams, ownership and the error format.
tags: [api, http, sse, idempotency, errors]
verified:
  - by: openwiki/0.11.0
    at: 2026-12-24T00:06:19.553Z
sources:
  - id: openwiki-source-c20d08c0b3fb41140b2f9f8f
    resource: repo://src/praxis/api/asgi.py
  - id: openwiki-source-8d9363a84970cc3598dfba61
    resource: repo://src/praxis/api/auth.py
  - id: openwiki-source-a8bd89ad84c5b3b3b5b91cd4
    resource: repo://src/praxis/api/service.py
  - id: openwiki-source-8ec211f928f2a9795e41adb3
    resource: repo://src/praxis/host/auth.py
generated: { by: "claude-code", at: "2026-12-23T21:37:35.345Z" }
---

# Control-plane API

`Application` is an ASGI application without a framework. On its own it denies everything: authentication and authorization are hooks, and the defaults refuse. The [host](../operations/host.md) supplies them from `host.toml`.

## Routes

| Method and path | Role on the host | Purpose |
| --- | --- | --- |
| `GET /v1/health` | `health` | Health snapshot |
| `GET /metrics` | `health` | Prometheus text (host only) |
| `POST /v1/processes` | `submit` | Submit a spec |
| `GET /v1/processes/{id}` | `read` | State, result, verification, effects, usage |
| `GET /v1/processes/{id}/tree` | `read` | The process and its descendants |
| `GET /v1/processes/{id}/events` | `read` | Event stream; `?tree=true`, `?after=` |
| `GET /v1/processes/{id}/receipt` | `read` | Signed receipt of a settled process |
| `GET /v1/receipt-key` | `read` | Public key of the receipts |
| `GET /v1/events` | `read` | Stream of every event you may see |
| `POST /v1/graphs` | `submit` | Submit a version 2 graph |
| `GET /v1/graphs/{id}` | `read` | Nodes and their states |
| `POST /v1/processes/{id}/control` | `control` | `suspend`, `resume`, `signal`, `cancel`, `retry` |
| `POST /v1/processes/{id}/interventions` | `control` | Record an instruction or send a signal |
| `GET`, `POST /v1/processes/{id}/approvals` | `approve` | Pending effects; decide one |
| `GET /v1/effects/pending`, `/v1/effects/events` | `approve` | Inbox and its stream |
| `POST /v1/effects/{id}/decision` | `approve` | Signed decision, then apply |
| `POST /v1/processes/{id}/effects/{id}/{op}` | `publish` | `apply`, `reconcile`, `compensate` |
| `POST /v1/processes/{id}/plan/materialize` | `approve` | Create the nodes of a verified plan |
| `POST /v1/processes/{id}/publication` | `publish` | Send the result to Noesis (host only) |

`admin` includes every role and sees every process. Others see what they submitted. A missing graph and somebody else's graph give the same 404.

## Requests

- Bodies are strict JSON objects of at most 1 MiB. Duplicate keys and `NaN` are errors.
- Action routes reject unknown fields with `unknown_request_field`.
- Actions name the `attempt_id` they mean, and effect actions also the `version`. An outdated value gives 409 and changes nothing.
- An `actor` in the body must equal the authenticated one.

`Idempotency-Key` on a submission makes repeating it safe. The key is scoped to the caller. The same key with the same document returns the first process with status 200 and `"duplicate": true`; another document gives 409. A new submission gives 202.

## Event streams

Streams are server-sent events. The `id` of each is the journal cursor. Continue with `?after=<cursor>` or `Last-Event-ID`. A cursor beyond the journal gives 409 `event_cursor_ahead`, which tells a client that the store was replaced.

The stream of one process ends after its final events. `/v1/events` and `/v1/effects/events` do not end.

## Errors

```json
{"error": {"code": "stale_process_attempt", "details": {}}}
```

| Status | Meaning |
| --- | --- |
| 401, 403 | Not authenticated; not allowed |
| 409 | Conflict with the current state |
| 413, 422 | Too large; invalid |
| 429 | Limit of the host, with `Retry-After` |
| 503 | A needed service is missing, or an effect is uncertain |

An effect operation that did not settle returns the effect *and* an error code. With `application_uncertain`, call `reconcile` and not `apply`. See [effects](../concepts/effects-and-approvals.md).

All JSON passes the [redaction policy](../operations/observability.md), including events.

## Adding a route

Add it to `Application.route`, give it an action in `_classify` and, if it takes a body, a closed field set in `_ROUTE_FIELDS`. On the host the action needs a role in `ACTION_ROLES`; without one it is denied. Its path words belong in `ROUTE_WORDS`, or traces show them as `{id}`.
