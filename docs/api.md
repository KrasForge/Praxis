# Control-plane API

Host `praxis.api.asgi.Application(ControlPlane(kernel), SecurityHooks(...))` on
an ASGI server. By default, Praxis denies anonymous access. Authentication
returns an Actor. Authorization receives the actor, the action and the identity
of the process. The host owns the rules for the ownership of a tenant and a
process. A value for the actor in a body cannot replace the identity that Praxis
authenticated. The sample server has one operator and a fake executor, on
purpose.

| Method/path | Operation |
| --- | --- |
| POST /v1/processes | Submit a ProcessSpec. The scope of Idempotency-Key is the actor |
| GET /v1/processes/{id} | Read the state, result, verification, usage, effects, last event and reason for a block |
| GET /v1/processes/{id}/tree | Inspect the subtree, read-only |
| GET /v1/processes/{id}/events | SSE, with an after cursor or a Last-Event-ID cursor, and an optional tree=true |
| POST /v1/processes/{id}/control | Give an operation and the current attempt_id: cancel, suspend, resume, signal or retry |
| GET/POST /v1/processes/{id}/approvals | Read the pending effects, or give a decision that is bound to an attempt and a version |
| GET /v1/effects/pending | Read the pending effects the caller may see, across processes (role `approve`) |
| GET /v1/effects/events | Stream `effect.*` events as SSE; resume with `after` or `Last-Event-ID` (role `approve`) |
| POST /v1/effects/{effect_id}/decision | Give a signed reviewer decision and apply an approved effect once ([host](host.md#signed-decisions), ADR 0007) |
| POST /v1/processes/{id}/interventions | Give an audited instruction or signal intervention that has a type |
| POST /v1/processes/{id}/plan/materialize | Turn the verified plan of a completed planning process into processes and a graph, once |
| POST /v1/processes/{id}/effects/{effect_id}/apply | Apply an approved effect. The body has `attempt_id` and `version` |
| POST /v1/processes/{id}/effects/{effect_id}/reconcile | Resolve an uncertain effect through its adapter lookup. The body has `attempt_id` |
| POST /v1/processes/{id}/effects/{effect_id}/compensate | Undo an applied, reversible effect once. The body has `attempt_id`, `version` and `reason` ([ADR 0015](adr/0015-compensation.md)) |
| GET /v1/processes/{id}/receipt | Read the signed receipt of a finished process ([ADR 0016](adr/0016-signed-receipts.md)) |
| GET /v1/receipt-key | Read the public key that checks the receipts |
| GET /v1/events | Stream the events of every process the caller may see as SSE; resume with `after` or `Last-Event-ID` |
| POST /v1/graphs | Submit a version 2 graph. The scope of Idempotency-Key is the actor ([ADR 0012](adr/0012-authority-grants-and-graph-documents.md)) |
| GET /v1/graphs/{id} | Read the nodes of a graph, their states and what they wait for |
| GET /v1/gates | The gates that wait for a decision of the caller |
| POST /v1/graphs/{id}/gates/{node} | Decide a gate: `approved`, `digest`, `reason` |
| GET, POST /v1/triggers | List or make triggers ([Triggers](host.md#triggers)) |
| GET, DELETE /v1/triggers/{id} | Read a trigger with its history, or remove it |
| POST /v1/triggers/{id}/enabled | Switch a trigger on or off |
| POST /v1/events | Hand in a signed event |
| POST /v1/hooks/{id} | Hand in a webhook. Needs no token, but the secret or signature of the trigger |
| GET, POST /v1/workflows | List the workflows of the caller, or install one from `source` |
| GET, DELETE /v1/workflows/{name}/{version} | Read or remove one. Runs that exist go on |
| POST /v1/workflows/{name}/{version}/runs | Run it with `digest` and `inputs`. Answers like `POST /v1/graphs` |
| GET /metrics | Prometheus text of the [metrics](metrics.md). Only `praxis.host` serves it |
| GET /v1/health | Read a snapshot of the queue, executors, workers, blocks and budget pressure |

A submission returns 202, or 200 for a duplicate. Validation returns 422. A
missing identity returns 404. A mutation that is stale or that conflicts returns
409. Authentication returns 401. A denial of authority returns 403. An error
uses an error object that has a code and details.

Praxis can accept an executor control and still report `supported=false` or
`applied=false`. A JSON body is bounded to 1 MiB.

An SSE cursor is a durable global position. A gap in a stream that is filtered to
one process is normal. Persist the cursor only after you process each event, and
then reconnect with it.

An approval body contains `effect_id`, `version`, `attempt_id`, `approved` (a
boolean) and `reason`. Request bodies are strict JSON (no duplicate keys, no
`NaN`/`Infinity`) and closed: an unknown field on a control, approval,
intervention, plan or effect route is `422 unknown_request_field`, and a
malformed `reason` is `422 invalid_reason`, both before anything runs. The validation of the service controls the decisions that
it accepts. No API credential gives executor authority or effect authority
automatically. The internal methods of ControlPlane are trusted APIs for a host,
and they go around the security hooks of HTTP.

An apply or reconcile response contains the effect and the receipt: `applied`,
`reason` and `external_id`. It returns 200 when the effect reached `applied` or
`failed`. It returns 409 for a stale version or attempt and for
`application_uncertain`, and 503 when no adapter or lookup serves the kind. Praxis
never applies an uncertain effect again: reconcile it instead. See
[ADR 0001](adr/0001-effect-adapters.md).

Modulo should use the [typed client](client.md) for these contracts. It should
also do all of these:

- Keep the IDs of the process and the attempt
- Show the verification apart from the execution
- Show an unsupported control explicitly
- Use the audit identities of the API

No database of Modulo and no interface of Modulo is coupled to Praxis. Noesis
publication stays a separate service of the host.

A direct submission starts on the kernel immediately. A deployment that needs a
queue or distributed placement has two options. It can send the submission
through the scheduler integration of its host. It can also configure remote
executors explicitly.

A refused graph answers 422 with a stable code, such as `authority_escalation`,
`contract_required`, `dependency_cycle` or `unknown_field`, and `details.path` names the
field. Nothing of a refused graph is stored.

Attach `RuntimeHealth(kernel, scheduler, heartbeats)` to ControlPlane to include
the true state of the queue and the workers. Without those dependencies, the
snapshot reports only the registry of the kernel. The presence of a registry
entry does not probe an SDK installation, and it does not probe the availability
of a provider. A health read never renews a lease and never starts work.
