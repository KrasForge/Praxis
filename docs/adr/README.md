# Architecture decision records

Use `NNNN-short-title.md` for decisions that establish or reverse a durable
kernel boundary, authority rule, execution invariant, wire/storage contract, or
operational ownership rule. Each ADR records status, context, decision,
consequences, compatibility, verification, and superseded decisions. Accepted
records are historical evidence: supersede them instead of silently rewriting
the decision.

## Index

| ADR | Title | Status |
| --- | --- | --- |
| [0001](0001-effect-adapters.md) | Effect adapters and the host effect pipeline | Accepted |
| [0002](0002-effect-approval-policy.md) | Effect approval policy and approver authority | Accepted |
| [0003](0003-planning-as-a-verified-workload.md) | Planning runs as a verified workload | Accepted |
| [0004](0004-single-controller-ownership.md) | A single controller owns each store | Accepted |
| [0005](0005-recover-staged-candidate-transactions.md) | Recover staged candidate transactions from the journal | Accepted |
| [0006](0006-retention-excludes-the-journal.md) | Retention removes files, never the journal | Accepted |
| [0007](0007-signed-reviewer-decisions.md) | Reviewers decide effects with signed statements | Accepted |
| [0008](0008-fail-closed-hardening-for-1.3.md) | Fail-closed hardening at the environment, wire and visibility boundaries | Accepted |
| [0009](0009-tell-a-worker-the-verdict.md) | Tell a worker the verdict on its result | Accepted |
| [0010](0010-automatic-approval-needs-fresh-proofs.md) | An automatic approval can depend on proofs from Logos | Proposed |
| [0011](0011-a-deciding-contract-and-quarantine.md) | Only a deciding contract publishes, and refused output is quarantined | Accepted |
| [0012](0012-authority-grants-and-graph-documents.md) | Graphs are submitted as version 2 documents with bounded authority | Accepted |
| [0013](0013-generations-and-worker-leases.md) | A generation decides who may hand in a result, and a worker may fetch its work | Accepted |
| [0014](0014-sandbox-limits-and-brokered-egress.md) | The sandbox has hard limits, and one checked way out | Accepted |
| [0015](0015-compensation.md) | An applied effect can be taken back once | Accepted |
| [0016](0016-signed-receipts.md) | A finished process has a signed receipt | Accepted |
| [0018](0018-workflow-files-and-gates.md) | Workflow files compile to graphs, and a node can wait for a value, a time or a person | Accepted |
| [0019](0019-triggers.md) | Events, schedules and webhooks start workflows, once each | Accepted |
