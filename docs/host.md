# Host: Praxis between Modulo and Noesis

`praxis.host` is the deployment host the kernel deliberately leaves out. It assembles
the kernel, executor registry, Noesis context provider and publication service from
one TOML file. It then serves the control plane with client authentication and TLS.

```
Modulo backend ──mTLS + bearer token──▶ Praxis host ──mTLS + nn_ API key──▶ Noesis
  (acts for users)                          │  GET  /api/v1/kb/{domain}/search   (context in)
                                            │  POST /documents/ingest           (verified results out)
```

It adds no dependencies. `serve` uses uvicorn, which remains a host dependency like
any ASGI server.

## Run it

```sh
python -m praxis.host token --client modulo     # prints a [[clients]] block; the token goes to stderr once
python -m praxis.host check --config host.toml  # validates the schema and that referenced files exist
PRAXIS_NOESIS_TOKEN=nn_... uv run --with uvicorn python -m praxis.host serve --config host.toml
```

`praxis.host.app:create_app` is also an ASGI factory, reading `PRAXIS_HOST_CONFIG`.
Embedders can call `build_host(config, executors={...})` to register agent adapters
running inside isolated workers alongside the configured `fake`/`local` executors.
The host recovers persisted records on start (`Kernel.recover_records`).

## Configuration

A complete example lives in [`examples/host.toml`](../examples/host.toml). The schema
is closed: unknown keys and unsafe combinations are rejected at load time.

| Key | Meaning |
| --- | --- |
| `data_dir` | SQLite store and workspaces (created `0700`) |
| `executors` | Built-ins to register: `fake`, `local` (Bubblewrap sandbox) |
| `server.host`, `server.port` | Bind address; default `127.0.0.1:8443` |
| `server.tls_certfile`, `server.tls_keyfile` | Serve HTTPS |
| `server.tls_client_ca` | Require client certificates signed by this CA (mutual TLS) |
| `server.tls_terminated_upstream` | TLS ends at a trusted proxy; enables proxy headers |
| `[[clients]]` | `id`, `token_sha256` (one digest, or a list of up to four during rotation), `roles`, optional `delegate` |
| `noesis.base_url` | Noesis origin; must be `https` unless loopback |
| `noesis.token_env` / `noesis.token_file` | Where the Noesis API key comes from (exactly one) |
| `noesis.ca_file`, `noesis.client_certfile`, `noesis.client_keyfile` | Private CA and client certificate for Noesis |
| `noesis.ingest_path` | Default `/documents/ingest` (Noesis `document-ingest-v1`) |
| `noesis.publication` | `off`, `manual` (default) or `auto` |
| `noesis.context_domains` | Optional allowlist of Noesis domains specs may request context from |
| `logos.base_url`, `logos.token_env` / `logos.token_file` | Logos origin and its bearer token; `https` unless loopback. See [Proofs from Logos](#proofs-from-logos) |
| `logos.ca_file`, `logos.client_certfile`, `logos.client_keyfile` | Private CA and client certificate for Logos |
| `logos.path`, `logos.timeout_seconds` | Default `/mcp` and 120; a proof that is not cached yet has to run first |
| `[limits]` | Optional admission limits; see [Limits and deadlines](#limits-and-deadlines) |
| `[[effects]]` | Effect adapters, one per kind; see [Effects and approvals](#effects-and-approvals) |
| `[[effect_policy]]` | Approval rules for proposed effects; deny by default |
| `[[validators]]` | Services that judge snapshots; see [Remote validators](#remote-validators) |
| `[worker_server]` | A second listener for workers, with the keys of `[server]`; see [Leases](#leases) |
| `remote.leased_executors`, `remote.lease_seconds` | Executors whose workers fetch their work; see [Leases](#leases) |
| `[sandbox]` | `cpu_seconds`, `memory_mb`, `open_files` of each local process; see [Isolation](isolation.md#limits) |
| `[authority]` | The most a submitted graph may ask for; see [Graphs](#graphs) |
| `planning.grant_allowlist` | The most a plan may request for a node: `resource`, `actions`, `scope`. Never `*` |

A non-loopback bind without local TLS is refused unless
`tls_terminated_upstream = true` says a proxy owns TLS. Secrets are never
configuration values. Client tokens appear only as SHA-256 digests. The Noesis key is
read from the environment or a file and registered with the response redaction policy.

## Authentication and authorization

Clients send `Authorization: Bearer <token>`. The host hashes the token and compares
the digest against every configured client, so timing does not reveal which client
matched. A client with `delegate = true` may add `X-Praxis-On-Behalf-Of: <user>`.
The acting identity then becomes `<client>/<user>`, for example `modulo/alice@example.com`.
Submissions, approvals, interventions and publication requests are audited under that
identity. Other clients sending the header are rejected.

| Role | Allows |
| --- | --- |
| `submit` | `POST /v1/processes`, `POST /v1/graphs`, installing, running and removing workflows |
| `read` | inspect, `tree`, `events` (also across processes), graphs, workflows, receipts and the receipt key |
| `control` | `control`, `interventions` |
| `approve` | `approvals` (list and decide), and `plan/materialize` |
| `publish` | `POST /v1/processes/{id}/publication`, effect `apply`, `reconcile` and `compensate`, and auto-publication opt-in |
| `health` | `GET /v1/health` and `GET /metrics` |
| `admin` | every role, on every process |

Process-scoped routes also check ownership. The owner is the actor who submitted the
root of the process tree:
- A request naming a user reaches only that user's processes.
- The client acting as itself reaches all processes it or its users submitted.
- `admin` reaches everything.
- Processes created outside the API have no submitting actor and are admin-only.

A person named as an approver in an `[[effect_policy]]` rule, and whose client
has the `approve` role, can use the approvals routes on process trees they do not
own. Which effects they may decide is checked per effect.

## Effects and approvals

A process proposes effects by writing files under `.praxis/effects/` (see
[concepts](concepts.md#to-reach-outside-effects)). When it completes verified, the
host finds the most specific `[[effect_policy]]` rule for each effect: an exact
target wins over `prefix*`, and a longer prefix over a shorter one.

| Policy | What happens |
| --- | --- |
| no rule, or `deny` | The effect is staged without authority and recorded as `rejected` |
| `auto` | The host grants the process exactly the authority of the effect, and approves it. Not allowed for `message_send` or `artifact_publish` |
| `human` | The host grants the authority and queues the effect for the rule's `approvers` |

```toml
[[effect_policy]]
kind = "message_send"
target = "releases"
policy = "human"
approvers = ["modulo/*", "ops"]    # client, client/user or client/*
separate_submitter = true          # the submitter cannot approve their own effect
expires_seconds = 3600             # an approval not applied in time lapses

[[effects]]
kind = "message_send"
adapter = "webhook"
base_url = "https://hooks.internal"
token_env = "PRAXIS_WEBHOOK_TOKEN"
```

People are not processes, so approver authority comes from this configuration,
never from a kernel capability; a reload changes it at once, and a restart keeps
it (ADR 0002). Each decision is recorded with its actor. Approved effects are
applied with `POST /v1/processes/{id}/effects/{effect_id}/apply` (role
`publish`).

| Adapter | Kind | Settings |
| --- | --- | --- |
| `git` | `git_commit` | `repositories` (name to absolute path), `author_name`, `author_email`. Targets name a repository; `HEAD` must equal `expected_head`; hooks and signing are disabled; it never pushes |
| `webhook` | `message_send` | `base_url`, `send_path`, `status_path`, credential. The receiver deduplicates by `idempotency_key` and answers `GET <status_path>/<key>` |
| `http_put` | `artifact_publish` | `base_url`, `prefix`, credential. Uploads verified snapshot bytes to `<prefix>/<idempotency_key>` |

Credentials are `token_env` or `token_file` and are sent as bearer tokens; TLS
uses `ca_file`, `client_certfile` and `client_keyfile`. An adapter for an
irreversible kind must support lookup, or the host refuses to start. Adapters
and their settings change only with a restart; the policy reloads on `SIGHUP`.

At startup, the host stages again any proposals journaled before a crash; the
idempotency keys make this safe. An effect left in `applying` is reported as
`effect_uncertain` in `GET /v1/health` and on its process, and it is never
applied again. Reconcile it with
`POST /v1/processes/{id}/effects/{effect_id}/reconcile`.

To undo an applied git commit, use `POST /v1/processes/{id}/effects/{effect_id}/compensate`
with a `reason`. The caller needs the role `publish` and must be an approver of the rule;
under an `auto` rule the role is enough, unless its `proofs` were missing and people decided. See [ADR 0015](adr/0015-compensation.md).

### Signed decisions

A reviewer can also decide in Modulo, which signs the decision
(`modulo.approval.decision.v1`, Ed25519). List the signer's public key in
`host.toml`; the key in an envelope is never trusted (ADR 0007):

```toml
[[decision_signers]]
id = "modulo-server"
client = "review"                  # the signed actor becomes review/<actor>
public_key = "MCowBQYDK2VwAyEA..." # base64 SubjectPublicKeyInfo
```

| Route | Role | What it does |
| --- | --- | --- |
| `GET /v1/effects/pending` | `approve` | Pending effects the caller may see, across processes |
| `GET /v1/effects/events` | `approve` | SSE of `effect.*` events; resume with `after` or `Last-Event-ID` |
| `POST /v1/effects/{effect_id}/decision` | `approve` | `{"envelope": ...}`: verify, decide, and apply an approved effect once |

The statement must name the effect's id, current version, process, attempt and
`evidenceDigest` (SHA-256 of the effect's id, process, attempt, kind, target and
payload as sorted compact JSON). The signed person must be an approver under
`[[effect_policy]]`. Replaying a settled decision returns the stored response
without executing again; a different statement under the same `idempotencyKey`
answers 409.

## Proofs from Logos

Logos keeps formal proofs of rules in this system and the digests of the files each proof
speaks about. When `[logos]` is configured, the validator `logos-proof` is registered:

```json
{"check_id": "fencing", "validator": "logos-proof",
 "parameters": {"proofs": ["GenerationFencing"], "repository": "Praxis", "root": "", "allow_bounded": true}}
```

It sends the digests of the files in the verified snapshot (below `root`, never their
content) and passes only if Logos calls every proof `FRESH` for them and its receipt says
`PROVEN_UNBOUNDED` or, unless `allow_bounded` is false, `VERIFIED_BOUNDED`.

| Reason | Status | Meaning |
| --- | --- | --- |
| `logos_proofs_fresh` | pass | |
| `logos_proof_stale` | fail | A file changed since the proof, or is not in the snapshot |
| `logos_proof_not_passing` | fail | Refuted, unknown or timed out |
| `logos_unavailable`, `logos_answer_invalid` | unavailable | |

The proofs, statuses and receipt digests are the check's `stdout`, for a reviewer.
A task chooses its own contract, so the check alone does not bind it. An operator can:

```toml
[[effect_policy]]
kind = "git_commit"
target = "praxis"
policy = "auto"
proofs = ["GenerationFencing"]     # needed for the automatic approval
escalate_to = ["modulo/*"]         # who decides when they are missing
```

The effect is approved automatically only if a `logos-proof` check of the whole workspace
passed for these proofs. Otherwise it waits for `escalate_to`, like an effect of a `human`
rule, with the reason `policy:proof_not_fresh:...`. A required check that fails stops the
result altogether; to let people decide, make it advisory (`"required": false`).

## Remote workers

A host can run processes on separate worker machines. Each worker runs
`python -m praxis.host worker --config worker.toml`: it registers at the host's
`POST /v1/worker` with its registration token, renews a lease with heartbeats that
advertise its executors and capacity, and serves `POST /v1/worker` itself for
dispatch, events and results. A process whose `executor` is listed under
`[remote] executors` is placed on a live worker that advertises that name; its
workspace is sent as a bundle and the results come back for verification on the
host. If no live worker can take it, the process fails with `no_compatible_worker`
(retryable) instead of waiting, unless `queue_seconds` is set.

With `queue_seconds` the process stays `pending` until a worker has room for it, first in
first out per executor, at most that long. This is what lets workers scale from zero: the
queue is what an autoscaler looks at (see [Metrics](#metrics)). The wait is journaled as
`scheduler.queued`, then `scheduler.placed` or `scheduler.blocked`. A process that was
still waiting when the host stopped is queued again on the next start, with a fresh wait.

```toml
[remote]
executors = ["remote"]                     # must not repeat a local executor name
dispatch_token_env = "PRAXIS_DISPATCH_TOKEN"   # >= 32 characters; the host's bearer to workers
heartbeat_ttl_seconds = 30
queue_seconds = 900                        # wait for a free worker; default 0, at most 86400

[[remote.workers]]
id = "worker-1"
url = "https://worker-1.internal:9443"     # http only on loopback
token_sha256 = "..."                       # digest of the worker's registration token
ca_file = "/etc/praxis/internal-ca.pem"    # optional, with client_certfile/client_keyfile
```

```toml
# worker.toml
worker_id = "worker-1"
data_dir = "/var/lib/praxis-worker"
registry_url = "https://praxis.internal:8443"
registration_token_env = "PRAXIS_WORKER_TOKEN"
dispatch_token_sha256 = "..."              # digest of the host's dispatch token
executors = { remote = "local" }           # advertised name -> built-in executor (local or fake)
capacity = 2
heartbeat_seconds = 10

[server]
host = "127.0.0.1"                         # TLS (tls_certfile, tls_keyfile, tls_client_ca) off loopback
port = 9443
```

A worker that restarts registers a new generation; dispatches of the old generation
are refused, so a result is never accepted twice. Workers keep their own journal in
`data_dir/worker.db`.

### Leases

A worker that the host cannot reach fetches its work instead
([ADR 0013](adr/0013-generations-and-worker-leases.md)):

```toml
[remote]
leased_executors = ["pool"]
lease_seconds = 30             # a worker that is silent this long loses the work

[[remote.workers]]
id = "worker-2"                # no url: the host never calls it
token_sha256 = "..."

[worker_server]                # optional: workers get their own port, certificate and client CA
host = "0.0.0.0"
port = 9444
tls_certfile = "/etc/praxis/tls/workers.pem"
tls_keyfile = "/etc/praxis/tls/workers.key"
tls_client_ca = "/etc/praxis/tls/workers-ca.pem"
```

In `worker.toml`, set `lease = true` and leave out `[server]` and `dispatch_token_sha256`; the
worker opens no port. When a lease runs out, the next worker gets the process under a higher
generation, and a late result of the first is refused with 409 `stale_generation`. Work can
therefore run twice, but only one result is accepted.

With `[worker_server]`, `/v1/worker` is no longer on the first listener. Point the
`registry_url` of every worker, dispatched ones included, to the new port. Until then the
first listener answers 421 `worker_api_moved` with the port. Without `[worker_server]`
nothing moves.

### Limits and egress on a worker

`[sandbox]` in `worker.toml` has the same keys as [on the host](isolation.md#limits) and
limits the `local` executor of that worker. A process with a `network:connect` grant gets
[the way out](isolation.md#the-way-out) there as well, if the host's `/v1/worker` lists the
feature `egress`; an older host cannot journal the connections, so the sandbox stays closed.
The grants are those of the dispatch: a revocation on the host reaches a running worker only
as a cancellation. The host trusts the worker to report every connection.

## Remote validators

A contract can name a validator that runs in another service, for example Morphe,
which checks that fabrication files have a signed receipt:

```toml
[[validators]]
name = "morphe"                            # what a contract's check names as `validator`
base_url = "https://morphe.example:8250"
path = "/v1/validate"
token_file = "/run/secrets/morphe-token"   # or token_env
ca_file = "/etc/praxis/ca.pem"
client_certfile = "/etc/praxis/tls.crt"
client_keyfile = "/etc/praxis/tls.key"
timeout_seconds = 30
```

Beyond the loopback interface `https`, `ca_file` and a client certificate are
required. The token and the certificates are read for every call, so renewed files
count without a reload.

The host sends `POST <path>` with `praxis.validation-request` v1: `process_id`,
`attempt_id`, `snapshot_id`, `check` (`check_id`, `parameters`) and `files` (`path`,
`sha256`, `content_base64`; at most 32 MiB in all). The answer is
`praxis.validation-result` v1. It repeats the three identities and `check_id`, and has
`status` (`pass` or `fail`), `reason` and optionally `stdout`.

| What happens | Status of the check |
| --- | --- |
| `pass` or `fail`, and the answer fits the request | the same |
| No connection, timeout, HTTP 5xx or 429 | `unavailable`: a later attempt may succeed |
| Any other HTTP status, a redirect, an answer that does not fit, a snapshot that is too large | `error` |

Only `pass` is a pass. Praxis does not ask again by itself.

## Plans

The host registers the `plan` validator (see
[concepts](concepts.md#to-plan-a-plan-is-verified-output)). A grant that a plan
requests is admitted when an allowlist entry has the same resource, a superset of
its actions, and a scope that contains it:

```toml
[planning]
grant_allowlist = [
  {resource = "filesystem", actions = ["read"], scope = "/srv/data"},
  {resource = "network", actions = ["connect"], scope = "*.internal.example"},
]
```

Requestable resources are `filesystem` (read, write), `network` (connect),
`secret` (read) and `effect` (stage, apply). Materialization checks the
allowlist again, so a grant removed by a reload is refused and recorded in the
`plan.materialized` event. The allowlist reloads on `SIGHUP`.

## Graphs

`POST /v1/graphs` starts several processes with their dependencies at once
([ADR 0012](adr/0012-authority-grants-and-graph-documents.md); the
[schema](../schemas/praxis.process-graph-v2.json)):

```json
{
  "schema": "praxis.process-graph", "schema_version": 2,
  "nodes": [
    {"node_id": "build", "authority": {"fs_stage_write": ["out"], "cpu_sec": 60},
     "spec": {"objective": "build", "executor": "local", "inputs": {"argv": ["/usr/bin/make"]},
              "contract": {"required_outputs": ["out/app"]}}},
    {"node_id": "test", "authority": {},
     "spec": {"objective": "test", "executor": "local", "inputs": {"argv": ["/usr/bin/make", "test"]},
              "contract": {"required_outputs": ["report"]}}}
  ],
  "dependencies": [{"prerequisite": "build", "dependent": "test"}]
}
```

No node may ask for more than the `[authority]` table grants. Without the table that is
writing output anywhere in the workspace, and nothing else:

```toml
[authority]
fs_stage_write = ["."]
fs_read = ["/srv/data"]
net_egress_fqdns = ["*.internal.example"]
cpu_sec = 600
```

Approved output is published to `data_dir/canonical/<graph_id>/<node_id>`. A dependent starts
only after its prerequisite was approved.

Three optional fields of a node say more about its start
([ADR 0018](adr/0018-workflow-files-and-gates.md)):

| Field | Meaning |
| --- | --- |
| `receives` | `[{"from": "build", "path": "out/app", "as": "in/app"}]`: files of direct prerequisites that lie in the workspace at the start. The contract of the prerequisite must require them. They are also part of what the node publishes |
| `when` | `{"from": "check", "path": "result.json", "field": "a.b", "equals": true}`: start only if this value is in the JSON output. Otherwise, and if it cannot be read, the node is cancelled |
| `hold` | `{"delay_seconds": 60}`, or `{"approval": {"prompt": "…", "approvers": ["modulo/alice"], "expires_seconds": 3600}}` |

A wait starts when everything else allows the node to run, and it outlives a restart.
`GET /v1/gates` lists the gates that the caller may decide. `POST
/v1/graphs/{id}/gates/{node}` with `approved`, `reason` and the `digest` from that list
decides one, once. Without `approvers`, whoever may read the run and has the role `approve`
decides. A gate that is refused or lapses cancels its node. A skipped node cannot be retried,
because that would go past its condition or gate.

## Workflows

A `workflow.toml` ([schema](../schemas/praxis.workflow-v1.json),
[examples](../examples/workflows)) is a graph for people to write, with inputs that change
from run to run. It compiles to a version 2 graph; the same file and inputs always give the
same document. `praxis workflow lint` and `compile` need no host. With `--config`, `lint`
also compares the authority with the ceiling of that host.

An input reaches a node that lists it in `inputs`: as one JSON object on standard input, or
under its name for an executor without `argv`. That is data and never a command. To put an
input into `argv` or `authority`, write `{ input = "name" }` there and declare
`use = ["argument"]` or `use = ["authority"]`. Such a string needs `choices` or a `pattern`.
It is always one whole argument, never the program, and never starts with `-`.

A pattern is a row of characters and classes with counts, without groups, and with at most
three open counts, so that no value can keep the host busy.

`POST /v1/workflows` installs a file for the caller. An owner, a name and a version stand
for one content for ever; another content needs another version. A run names the digest, too.

What a workflow can express:

| Need | How |
| --- | --- |
| Branch, filter | A script that writes JSON, then `when` ([triage.toml](../examples/workflows/triage.toml)) |
| Join after a branch | `needs` with `requirement = "terminal"`, and `receives` from both branches |
| Wait for a time | `delay_seconds` |
| Wait for a person | `approval` ([note-change.toml](../examples/workflows/note-change.toml)) |
| Script | `argv` in the sandbox, with its data on standard input |
| WebAssembly | `wasmtime` in the sandbox ([wasm.toml](../examples/workflows/wasm.toml)). The host must have it below `/usr`; Praxis brings no runtime of its own |
| Change a note | An effect proposal of kind `artifact_publish`, decided by the policy for effects |
| Loop over items | Not supported in the file. A script loops, or a [plan](#plans) makes the nodes |

## Triggers

A trigger starts an installed workflow for its owner
([ADR 0019](adr/0019-triggers.md)). `POST /v1/triggers`:

```json
{
  "name": "file-new-notes", "kind": "event", "event": {"type": "modulo.capture.created"},
  "workflow": {"name": "file-note", "version": "1.0.0", "digest": "<sha256 of the file>"},
  "filter": [{"field": "data.kind", "equals": "note"}],
  "inputs": {"note_id": {"event": "data.note_id"}, "level": {"value": 3}},
  "authority": {"fs_stage_write": ["."]}
}
```

`authority` is the most that a run may have. Without it, a run may write its own output and
nothing else. It cannot exceed `[authority]`, neither when the trigger is made nor when it runs.
`GET /v1/triggers/{id}` shows the last runs and what was refused. `POST
/v1/triggers/{id}/enabled` with `{"enabled": false}` switches a trigger off.

**Events.** A configured signer sends `POST /v1/events` with `{"envelope": …}`, signed with
Ed25519 like a [reviewer decision](adr/0007-signed-reviewer-decisions.md). The statement is a
JSON object with exactly `format` (`praxis.event.v1`), `event_id`, `type`, `owner` (the user, as in
`X-Praxis-On-Behalf-Of`), `occurred_at`, `cause` and `data`. `cause` is the graph that
led to the event, or `null`.

```toml
[[event_signers]]
id = "modulo-outbox"
client = "modulo"
public_key = "<base64 SubjectPublicKeyInfo>"
types = ["modulo.capture.created", "modulo.ledger.imported", "modulo.gate.resolved"]

[triggers]            # the defaults
runs_per_minute = 30  # per owner
max_active = 20       # processes at work per owner
max_depth = 8         # events caused by runs caused by events
max_triggers = 100    # per owner
```

| Answer | Meaning |
| --- | --- |
| 202 | Stored with its runs, in one transaction |
| 200 | Seen before with the same content; the same runs |
| 409 `event_conflict` | Seen before with other content |
| 409 `trigger_chain_too_deep` | The chain of causes is as long as `max_depth` |
| 429 | Over a limit of the owner. Nothing is stored: send it again later |

**Schedules.** `"cron": {"schedule": "0 3 * * *", "time_zone": "Europe/Berlin", "missed": "once"}`
has the five fields of cron. When the clocks change:

- A time that summer time leaves out runs as much later as the clocks jumped: 02:30 at 03:30.
- A time that comes twice runs the first time only.
- With `*` as the hour, a schedule follows real time through both changes.

`missed` says what happens after an outage: `skip` nothing, `once` the latest run, `all` up to
the 24 latest. The host looks back at most seven days. A run within 60 seconds of its time was not missed.

**Webhooks.** `"webhook": {"auth": "secret"}` or `"signature"`. The answer to the creation holds
the path, the header and the value, once. With `secret`, the sender sends the value in
`X-Praxis-Hook-Secret`. With `signature`, it is the key for the HMAC-SHA-256 of the body in
`X-Hub-Signature-256`. A new value needs a new trigger. An event identity comes from
`X-Event-Id`, `X-GitHub-Delivery` or `Idempotency-Key`; without one, every delivery is new. A
wrong address and a wrong secret give the same 404. Senders outside need a proxy
in front if the host asks for client certificates.

Praxis has no runtime dependencies, so there is no NATS adapter. A bridge that reads a
stream and sends the signed envelopes to `/v1/events` gets the same guarantees.

## Transport security

**Inbound.** With `tls_client_ca` set, uvicorn requires a client certificate from the
internal CA before any HTTP is read. The bearer token then identifies the client.
Both are needed, so a leaked token is useless without a certificate, and a
certificate alone grants no roles. If a proxy terminates TLS instead, keep the
Praxis port reachable only from that proxy.

**Outbound to Noesis.** `HTTPTransport` accepts an `ssl.SSLContext`. The host builds
one from `noesis.ca_file` (the default trust store when omitted) with TLS ≥ 1.2, and
loads `client_certfile`/`client_keyfile` when Noesis requires mutual TLS. Noesis
authenticates API keys sent as `Authorization: Bearer nn_...`. Redirects are still
rejected, response size stays bounded, and TLS failures surface as
`transport_unavailable`.

## Context from Noesis

When `[noesis]` is configured, the provider named `noesis` is registered. Specs
request context and receive it in `inputs["praxis.context"]` with provenance:

```json
{"context": [{"context_id": "policy", "provider": "noesis",
              "request": {"query": "refund", "filters": [["domain", "support"]], "max_results": 5}}]}
```

A required dependency that Noesis cannot answer fails the process before execution.

Noesis does not yet scope API keys per domain (Ikey168/Noesis#1784), so any domain the
host's key can read is reachable from any spec. Set `noesis.context_domains` to the
domains Modulo users may read. A request for any other domain is answered locally as
`unavailable` with reason `noesis_domain_not_allowed`, without contacting Noesis, and
a required dependency then fails the process. Keep the allowlist even after Noesis
enforces key scopes; it is the host's own statement of what tasks may read.

## Publishing results to Noesis

Every path goes through `PublicationService`. Only `completed` processes whose
verification approved are published, and only with an `effect/apply` grant on
`noesis`. Losing speculative candidates are refused. Replays return `duplicate`
instead of writing twice. The document carries the full result, its lineage up to
`process.result`, and `metadata.praxis.verified`.

| Mode | Trigger |
| --- | --- |
| `off` | None; the publication route returns 404 |
| `manual` | `POST /v1/processes/{id}/publication` by a client with `publish` (a "publish" button in Modulo) |
| `auto` | Also: a submission from a `publish` client with `"metadata": {"praxis_host": {"publish": true}}` is published when it finishes |

In `auto` mode the metadata only states intent. The grant is issued because the
authenticated client holds `publish`, so a client without that role cannot opt in.
A background worker tails the durable event journal from a persisted cursor. It
queues and advances the cursor in one transaction, retries `unavailable` with
exponential backoff (capped at five minutes), and survives restarts. Results that
finished while the host was down are published on the next start, which gives you
the batch catch-up.

The manual route answers `200` for `accepted`/`duplicate`, `409` for `rejected`
(`publication_ineligible`, `contract_required`, `publication_stale_result`, ...) or a non-terminal
process, and `503` for `unavailable`. A publication left in progress by a crash is
never retried automatically. Reconcile it with its deterministic `document_id` as
described in [operations](operations.md#recovery).

Every published document carries its provenance in `metadata.praxis.provenance`:
`process_id`, `attempt_id`, `contract_hash` (SHA-256 of the canonical contract),
`snapshot_digest` (the snapshot that verification approved) and
`evidence_locators`. Each `unavailable` retry is journaled as
`knowledge.publication_retry`; after 8 attempts the publication moves to the
`host_publication_dead_letter` table and is journaled as
`knowledge.publication_dead_lettered` for an operator. Local canonical state never
depends on publication.

**Memory.** A workload proposes memory by writing `praxis.memory-proposal` v1
documents (`{schema, schema_version: 1, namespace, assertions}`, with
noesis-memory-v2 assertions) under `.praxis/memory/`. The kernel reads them from the
verified snapshot only when verification approved the work, and journals
`memory.proposed` only when the process completed. With `[noesis].receipt_key_env`
naming a variable that holds the key shared with Noesis (`NOESIS_PRAXIS_RECEIPT_KEY`
there), publication also sends each proposal to `memory_path` (default
`/memory/assertions`) with a receipt: HMAC-SHA256 over `process_id`, `attempt_id`,
`namespace`, `contract_hash`, `snapshot_digest`, the digest of exactly the submitted
`assertions`, and `issued_at_ms`. Signing the namespace stops a receipt from being
replayed into another namespace; the Noesis verifier must include it too. Noesis commits the batch into the owner's
namespace only if the receipt verifies. A failed, partial, timed-out or cancelled
process publishes nothing, even when its executor exited 0.

## Limits and deadlines

```toml
[limits]
requests_per_minute = 120         # per acting identity: <client> or <client>/<user>
client_requests_per_minute = 1200 # per client, all of its users together
submit_per_minute = 20            # POST /v1/processes, per acting identity
max_streams = 4                   # concurrent SSE streams per acting identity
client_submit_per_minute = 200    # POST /v1/processes, per client, all of its users together
client_max_streams = 40           # concurrent SSE streams per client, all of its users together
request_timeout_seconds = 30      # non-streaming requests
exempt_admin = true               # the default
```

Both process event streams and `GET /v1/effects/events` count as streams; neither is
subject to `request_timeout_seconds`. The per-client limits stop a delegating client
from resetting its budget by rotating `X-Praxis-On-Behalf-Of`.

Every key is optional. Rates are token buckets that start full, so a rate of *N* per
minute also allows a burst of *N*. A request over a limit gets `429` with
`rate_limited` or `stream_limited` and a `Retry-After` header. A stream slot is
released when its client disconnects or the process finishes. Unauthenticated requests
are answered `401` without consuming anything. Limits live in memory; the host is a
single controller.

A request that exceeds `request_timeout_seconds` gets `503 request_timeout`, but the
operation keeps running. Cancelling a submission, control or approval midway could
leave kernel state half-applied, so only the response is abandoned. Clients re-inspect
the process to learn the result. Counts of each rejection kind are kept in
`HostApplication.limiter.rejections` and logged with the acting identity.

## Retention

```toml
[retention]
workspace_days = 14                 # terminal workspaces and unreferenced snapshots
canonical_revisions = 5             # superseded revisions kept besides the current one
canonical_roots = ["/srv/canonical"]  # needs canonical_revisions
interval_hours = 6                  # optional: sweep in the background
```

Every key is optional. Without `interval_hours` the host never sweeps by itself.
`python -m praxis.host retention --config host.toml` prints what the policy would
remove, and `--apply` removes it. The command opens only the database and the
workspaces, so the report is safe beside a running host. Use `--apply` only
while the host is stopped. A running host applies the policy through
`interval_hours`, inside its own controller. The rules are in
[operations](operations.md#retention). A change to `[retention]` needs a restart.

## Metrics

`GET /metrics` returns the [metrics catalog](metrics.md) as Prometheus text. It needs a
client with the `health` role, and a client certificate like every other route. Two gauges
describe the remote dispatch and are what an autoscaler needs:

- `praxis_dispatch_queue_pending`: processes waiting for a worker (`queue_seconds`).
- `praxis_dispatch_running`: processes placed on a worker, whose result is not back yet.

Scale on the sum of both. Scaling on the queue alone removes workers while they run.

## Traces

The host continues a W3C `traceparent` header and sends one on: a server span for each
request, and a client span for each call to a worker, to Noesis or to a webhook that the
request causes, including a dispatch that happens later. A header that is not exactly one
valid version 00 `traceparent` is ignored, and a new trace starts. Health checks, metrics
and heartbeats get a span only when their caller is tracing, and result polls never do.

Spans are exported when `OTEL_EXPORTER_OTLP_ENDPOINT` is set, for example to
`http://collector:4318` (OTLP/HTTP with JSON; `OTEL_SERVICE_NAME` defaults to `praxis`).
When the collector is down, spans are lost and nothing else happens. A span holds the
method, the route pattern, the peer and the status code, and no identifiers or content.

This context never reaches the journal, a spec, a dispatch or an idempotency key. It is
separate from the trace IDs in the journal, which are derived from process IDs. Work that
is queued again after a restart therefore starts without its caller's trace. Uploads of the
`http_put` effect adapter have no span yet.

## Reloading without a restart

`SIGHUP` re-reads the config file given to `serve`, or `PRAXIS_HOST_CONFIG` under
another ASGI server. It applies:

- client tokens, roles and delegation;
- the server certificate and key, and the trusted client CAs, including removals
  (`serve` only);
- the Noesis credential (from `token_file`; environment variables cannot change in a
  running process), CA and client certificate, swapped as one transport;
- `noesis.context_domains`;
- the Logos credential and certificates;
- `[[effect_policy]]`, the `[planning]` allowlist and the `[authority]` ceiling;
- the certificate and client CAs of `[worker_server]`.

Everything is read and validated before anything changes, so an invalid file, an
unreadable certificate or an empty credential leaves the running configuration in
place. The result is logged either way. Changes to `data_dir`, `executors`, the bind
address, the TLS mode, `[limits]`, `[retention]`, `[sandbox]`, `[remote]`, `[[effects]]`, `[[validators]]` or the Noesis
origin and publication mode are refused and need a restart.

To rotate a client token without an outage:
1. List both digests (`token_sha256 = ["<new>", "<old>"]`) and send `SIGHUP`.
2. Move the client to the new token.
3. Remove the old digest and send `SIGHUP` again. The old token is rejected from then on.

A reload builds a new server TLS context from the current files. OpenSSL cannot
remove a trusted CA from a live context, so every new handshake switches to the new
context instead. A client certificate from a CA that was removed is refused from
the next connection on. Under `serve`, open connections whose client certificate
was issued by a CA that is no longer trusted are closed; the match is on the
issuer name, so list intermediate CAs in `tls_client_ca` too. Other open
connections keep the certificate they negotiated.

## What Modulo calls

Modulo's backend is one delegating client. For a signed-in user it sends the mTLS
client certificate, its bearer token and the user's identity:

```sh
curl --cert modulo.pem --key modulo.key --cacert internal-ca.pem \
  -H "Authorization: Bearer $PRAXIS_MODULO_TOKEN" \
  -H "X-Praxis-On-Behalf-Of: alice@example.com" \
  -H "Idempotency-Key: ticket-42" \
  -d @spec.json https://praxis.internal:8443/v1/processes
```

It then streams `GET /v1/processes/{id}/events` (SSE, resume with `Last-Event-ID`),
shows `state` and `verification` separately, lists and decides approvals, and offers
publication through `POST /v1/processes/{id}/publication`. The routes and status
codes are in [API](api.md). Do not forward end-user identities Modulo has not
authenticated itself: Praxis trusts the delegating client for that assertion.

## Not covered

- Distributed rate limiting: limits are per host process.
- Multi-controller placement: one controller owns one store
  ([ADR 0004](adr/0004-single-controller-ownership.md)). The host holds
  `controller.lock` in `data_dir`, so a second host on the same directory refuses
  to start.
- Journal compaction: retention removes files, never process records or events.
