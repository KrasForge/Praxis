# 0012. Graphs are submitted as version 2 documents with bounded authority

- **Status:** Accepted
- **Date:** 2026-12-23
- **Supersedes:** none

## Context

A graph could only be built in process or by a plan. A capability names one resource, and
nothing said what a whole node may do or proved that a child gets no more than its parent.

## Decision

1. `AuthorityGrant` has `fs_read`, `fs_stage_write`, `net_egress_fqdns`, `mcp_scopes`,
   `secret_handles`, `cpu_sec` and `mem_mb`. The meet `a & b` permits what both permit. It
   is commutative, associative and idempotent. An empty set permits nothing; an unset
   limit is no limit of its own.
2. Delegation refuses a request that exceeds the parent, and names the field. It does not
   cut the request down silently.
3. `POST /v1/graphs` takes `praxis.process-graph` version 2. Every node has a deciding
   contract and an authority. The host's `[authority]` table is the ceiling; a node with
   `delegated_by` is bounded by that node too.
4. A document is checked completely and then stored in one transaction. A refusal has a
   stable code and the path of the field, and leaves no process, event or grant behind.
5. `mcp` becomes a capability resource. Its scope is `server/tool` or `server/*`.
6. `schemas/` holds the JSON Schemas of the graph, the receipt and the effect. A script
   writes them from the code, and a test fails when they differ.

## Consequences

`fs_read`, `cpu_sec` and `mem_mb` work through the sandbox of the host. A node on a remote
executor that asks for one is refused with `authority_unenforceable`, because the worker
would not apply it.

## Compatibility

Version 1 graphs in process and plans do not change. There is no reader for a version 1
graph document, since none was ever accepted on the wire.

## Verification

`tests/test_authority_grant.py` checks the laws in 10,000 generated cases,
`tests/test_host_v2.py` the refusals, `tests/test_v2_schemas.py` the schemas.
