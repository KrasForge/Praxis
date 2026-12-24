---
type: Concept
title: Authority and grants
description: How Praxis issues, narrows, checks and revokes authority with capabilities, and how a grant computes what a graph node may touch.
tags: [authority, capability, grant, security, secrets]
verified:
  - by: openwiki/0.11.0
    at: 2026-12-24T00:06:19.553Z
sources:
  - id: openwiki-source-ef9a34070025ce9b204ed25e
    resource: repo://src/praxis/kernel/authority.py
  - id: openwiki-source-71241b12953f67c0f8090924
    resource: repo://src/praxis/kernel/grants.py
  - id: openwiki-source-0a4eb0f78eb64bd39f0763f5
    resource: repo://src/praxis/kernel/runtime.py
  - id: openwiki-source-aa05126721ffffae7db98622
    resource: repo://src/praxis/kernel/secrets.py
generated: { by: "claude-code", at: "2026-12-23T21:37:35.345Z" }
---

# Authority and grants

Authority exists only in the kernel's registry. A spec, an event or a program's output cannot create it: `Kernel.create` refuses a spec that lists capabilities.

## Capabilities

A capability allows actions on a resource within a scope.

| Resource | Actions |
| --- | --- |
| `filesystem` | read, write |
| `network` | connect, listen |
| `executor` | execute, shell, control |
| `workspace` | create, inspect, snapshot, commit, destroy |
| `secret` | read |
| `effect` | stage, apply, approve |
| `mcp` | call |

Filesystem scopes are absolute, resolved paths and cover what lies below. Network scopes are host names, with `*.example.org` for subdomains. MCP scopes may end in `/*`. Other partial wildcards are invalid.

`Authority.authorize` walks the whole chain of a capability on each decision. It denies if any link is revoked, expired, wider than its parent, or not rooted in the kernel. Each decision goes to the journal as `capability.decision`. Revoking a parent therefore also stops everything delegated from it.

`delegate` works only towards a direct child process and only downwards: actions, scope, byte limit and expiry must fit inside the parent's.

With `execution_defaults`, new processes may execute and control the named executors and use their own workspace. Committing is never part of the defaults.

## Grants

`AuthorityGrant` describes in one value what a [graph node](graphs-and-planning.md) may touch:

| Field | Meaning |
| --- | --- |
| `fs_read` | Absolute host paths |
| `fs_stage_write` | Paths in the workspace it may change |
| `net_egress_fqdns` | Hosts it may reach |
| `mcp_scopes` | `server/tool`, `server/*` or `*` |
| `secret_handles` | Names of secrets |
| `cpu_sec`, `mem_mb` | Sandbox limits |

Two grants combine with `meet`, which keeps only what both allow. An empty grant holds nothing. A limit of `None` adds no bound of its own.

Asking for more than the delegator holds is an error (`authority_escalation` with the field name). It is not silently reduced, so a mistake is visible at admission.

A write outside `fs_stage_write` is found by comparing the approved snapshot with the baseline. The process then fails with `stage_write_denied`, and the output is quarantined.

## Secrets

`SecretAccess` checks authority for *all* requested names before it asks the provider for any. Each value is registered with the [redactor](../operations/observability.md) before it is used.

## Extending

A new resource needs an entry in `Resource` and `ACTIONS`, a rule in `normalize_scope` and `scope_contains`, and a place that enforces it. A grant field that an executor cannot enforce must be refused at admission, as the graph service does for remote executors.
