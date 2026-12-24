---
type: Operations
title: Operating the host
description: Commands, configuration tables, client roles, TLS, limits, reload, backup and restart behavior of the deployable Praxis host.
tags: [host, configuration, tls, roles, operations]
verified:
  - by: openwiki/0.11.0
    at: 2026-12-24T00:06:19.553Z
sources:
  - id: openwiki-source-6bc105d0782b9852615ca577
    resource: repo://deploy/oci/Dockerfile
  - id: openwiki-source-9006b27d88454e678fa9cf6b
    resource: repo://src/praxis/executors/local.py
  - id: openwiki-source-a461f372c46b23106625df90
    resource: repo://src/praxis/host/app.py
  - id: openwiki-source-8ec211f928f2a9795e41adb3
    resource: repo://src/praxis/host/auth.py
  - id: openwiki-source-e76ce6df956c0606f5d47953
    resource: repo://src/praxis/host/config.py
  - id: openwiki-source-0a4eb0f78eb64bd39f0763f5
    resource: repo://src/praxis/kernel/runtime.py
generated: { by: "claude-code", at: "2026-12-23T23:56:39.993Z" }
---

# Operating the host

`praxis.host` turns the kernel into a service with clients, roles, TLS and policy. `examples/host.toml` is a commented configuration.

```sh
python -m praxis.host token --client modulo          # token to stderr, digest for the config to stdout
python -m praxis.host check --config host.toml       # validate, look for missing files
uv run --with uvicorn python -m praxis.host serve --config host.toml
python -m praxis.host retention --config host.toml   # report; --apply removes
python -m praxis.host worker --config worker.toml    # on a worker machine
```

## Configuration

Unknown keys are errors.

| Table | Purpose |
| --- | --- |
| `data_dir`, `executors` | State directory; `local` and `fake` |
| `[server]`, `[worker_server]` | Address and TLS for clients and for workers |
| `[[clients]]` | `id`, `token_sha256`, `roles`, `delegate` |
| `[limits]` | Rates, streams and a time limit for requests |
| `[sandbox]`, `[authority]` | Hard limits of local processes; the most a graph node may ask for |
| `[[effects]]`, `[[effect_policy]]`, `[[decision_signers]]` | [Effects](../concepts/effects-and-approvals.md) |
| `[planning]` | What a verified plan may request |
| `[remote]` | [Workers](../execution/remote-workers.md) |
| `[noesis]`, `[logos]`, `[laplace]`, `[[validators]]` | [Integrations](../integrations/noesis-and-logos.md) and remote validators |
| `[retention]` | [Cleanup](../workflows/publication-and-retention.md) |

Without `[authority]`, graph nodes may write their own output and nothing else.

## Clients and roles

Roles are `submit`, `read`, `control`, `approve`, `publish`, `health` and `admin`. A client is known by the SHA-256 digest of its token; the token itself is not stored. Up to four digests allow a rotation without interruption.

A client with `delegate = true` can act for its users with `X-Praxis-On-Behalf-Of`. The user then sees only their own processes, and the client sees those of all its users.

## TLS

An address other than loopback needs TLS, or `tls_terminated_upstream = true` if a proxy in front does it. `tls_client_ca` makes client certificates mandatory. Praxis accepts TLS 1.2 and newer.

## One controller

The host holds an exclusive lock on `controller.lock` in the data directory. A second one stops with `controller_locked`. `retention --apply` takes the same lock, so it needs a stopped host. Do not put the directory on a file system without working locks.

## Reload

`SIGHUP` reads the file again. These change without a restart: clients, effect policy, planning allowlist, authority ceiling, context domains, credentials of Noesis and Logos, and certificates. Connections whose client CA was removed are closed.

Everything else needs a restart. A reload that is invalid or contains such a change is rejected as a whole, and the running configuration stays.

## Limits

Rates are token buckets per acting identity or, with the `client_` prefix, per client. Admins are exempt by default. A request over `request_timeout_seconds` is answered with 503 `request_timeout`, but its work goes on: repeat a submission only with the same idempotency key.

`client_submit_per_minute` and `client_max_streams` take effect only if at least one other rate, stream or timeout limit is set.

## Restart

At start the host recovers processes, resubmits proposals of completed processes, and logs effects that are uncertain. It never sends those again; use `reconcile`. Then it continues queued work, plans and graphs.

**Known gap:** a local process that was running when the host was killed keeps the state `running` after the restart, although its program is gone. `cancel` answers `attempt_not_found`, and `retry` is refused because the process did not fail. Submit the task again under a new idempotency key. Before a planned stop, wait for local work to end or cancel it. Leased work does not have this gap; see [remote workers](../execution/remote-workers.md).

## Backup

Everything is in `data_dir`: `runtime.db`, `workspaces/`, `canonical/` and `receipt.key`. Stop the host and copy the whole directory. If you copy only `runtime.db`, include its `-wal` file. Protect the copy: it contains the receipt key and all output.

## Container

`deploy/oci/Dockerfile` starts the single-user example API with the fake executor by default. For the host, run `python -m praxis.host serve --config FILE` in the same image. The image has no Bubblewrap, so the `local` executor does not work in it.
