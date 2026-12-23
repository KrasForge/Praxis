# ADR 0018: Workflow files compile to graphs, and a node can wait for a value, a time or a person

- Status: Accepted
- Issue: KrasForge/Praxis#359

## Context

Modulo retires its own workflow engine. What people built there branches, waits, asks a
person and passes data from step to step. A version 2 graph could only order processes: a
node saw nothing of the output of the one before it, and nothing could hold it back. There was
also no form of a graph that a person can write, review and run again with other inputs.

## Decision

1. `workflow.toml` with `workflow_api = "v1"` is a closed format. A pure function compiles it
   and its inputs to a `praxis.process-graph` version 2 document. The kernel knows graphs only.
2. Inputs are data. They arrive on standard input as JSON. An input becomes an argument or
   part of the authority only where the file declares it and closes its values with choices or
   a pattern. Patterns have no groups and few open counts, because the file comes from a user
   and the match runs in the host.
3. A graph node has three new optional fields: `receives`, `when` and `hold`. The host
   evaluates them before it starts the process. A process that waits is `pending`, holds no
   workspace and no executor, and needs no new state.
4. The end of a wait and the decision of a person are events of the node with fixed
   identities, so each happens once and survives a restart.
5. A decision names the digest of the gate, which binds the prompt, the approvers, the
   process and the graph. A person cannot approve something other than what they saw.
6. An installed workflow belongs to one owner. Name and version never change their content.

## Consequences

- A received file is copied into the canonical directory of the node before it starts. It is
  part of the baseline, so the node needs no authority to have it, and changing it does.
- What cannot be read counts as "no". A condition never fails open.
- A skipped node is `cancelled`. In a compiled workflow its dependents are cancelled too,
  unless they ask for `terminal`, so that a run comes to an end.
- Loops stay out of the format. A verified plan can make nodes from data.

## Compatibility

Graphs without the new fields behave as before. An older host refuses the new fields.
No stored layout changes; the table `workflows` belongs to its service.

## Verification

`tests/test_workflows.py` runs the examples through the host, restarts it during a wait and
during a gate, and checks codes, field paths and digests.
