---
type: Concept
title: Graphs, plans and candidates
description: Admission of version 2 process graphs, plans written by a verified process, joins over child processes, and competing candidates of which one is published.
tags: [graph, planning, speculation, join, orchestration]
verified:
  - by: openwiki/0.11.0
    at: 2026-12-24T00:06:19.553Z
sources:
  - id: openwiki-source-113e164d93466a60c533ec4e
    resource: repo://src/praxis/kernel/effect_service.py
  - id: openwiki-source-98b41abc2032a65c2d8ab1ec
    resource: repo://src/praxis/kernel/graph_document.py
  - id: openwiki-source-39a9f44b67f269d06bc958a2
    resource: repo://src/praxis/kernel/graph_service.py
  - id: openwiki-source-08c378fb217a137b195e92eb
    resource: repo://src/praxis/kernel/graph.py
  - id: openwiki-source-c0b5595f4be9a24c4b824e3e
    resource: repo://src/praxis/kernel/planning.py
  - id: openwiki-source-7b484a1493a20c94f27a8b5e
    resource: repo://src/praxis/kernel/speculation.py
generated: { by: "claude-code", at: "2026-12-23T21:37:35.345Z" }
---

# Graphs, plans and candidates

## Graph documents

A client submits a `praxis.process-graph` version 2 with up to 256 nodes. Each node has an ID, a [spec](process-lifecycle.md), an [authority grant](authority.md) and optionally `delegated_by`. The schema is closed, and a refusal names a stable code and the exact path.

Admission in `GraphService.admit` checks:

- every contract decides something, and no spec carries capabilities;
- the dependencies form no cycle, and neither do the delegations;
- every grant fits below the node that delegated it, and below the host's ceiling;
- every executor exists;
- a node for a remote executor asks for no `fs_read`, `cpu_sec` or `mem_mb`, because a remote worker would not enforce them.

All nodes, their capabilities and the graph are stored in one transaction. If anything fails, the kernel forgets the nodes again. The same submission key with the same document returns the first result; with a different document it is a conflict (409).

## Dependencies

| Field | Values |
| --- | --- |
| `requirement` | `success` (default): the prerequisite must complete. `terminal`: it must only end. |
| `on_failure` | `block` (default): the dependent waits. `fail`: it is cancelled. `continue`: it runs anyway. |

Whenever a node ends, `advance` looks for nodes that can run now. After a restart `recover` does the same for each stored graph.

Every node publishes to a canonical directory of its own.

## Plans

A process may also *write* a graph: a plan file in its output. A plan counts only if the process completed, its contract requires the plan file and it names the `plan` validator as a required check. Materializing it creates the nodes once. Grants the plan asks for are issued only if the host's allowlist covers them. Refused ones are listed in the result and do not stop the plan.

The difference to a submitted graph: a graph that asks for too much is refused as a whole, while a plan loses the single grant.

## Joins

`join_children` waits for direct children with the policy `all`, `any` or `quorum`. Failed children can be ignored, end the join at once, be retried, or be escalated.

## Candidates

`Speculation.fork` starts several candidates for one objective. Their commits are deferred and their effects cannot be applied. After evaluation, `commit_selected` publishes the winner and only if it was verified. `run_tournament` wraps this for several executors: it splits the parent's remaining budget evenly, lets evaluators score, commits the winner and cancels the rest.

Isolation is stored in the journal, so it also holds after a restart.
