# 0011. Only a deciding contract publishes, and refused output is quarantined

- **Status:** Accepted
- **Date:** 2026-12-23
- **Supersedes:** none

## Context

A process with an empty contract and exit code 0 was approved and published: nothing
had judged the output. Output that a contract rejected stayed in the workspace without
its report. A validator that did not answer was as final as a rejection.

## Decision

1. A contract *decides* when it has a required output, a required check or a quorum.
   A process with a canonical target needs one; `Kernel.create` refuses it otherwise with
   `contract_required`. Without one, effect and memory proposals and the publication
   to Noesis are refused too.
2. Output that is not approved, or that lies outside the granted staging paths, is copied
   to `<workspaces>/quarantine/<attempt_id>/`: `tree/` without execute permission, and
   `report.json`. The event is `workspace.quarantined`. Retention removes an entry after
   `workspace_days`.
3. If only validators without an answer stand between output and approval, the outcome is
   `unavailable` with the reason `retryable_failed`, and a retry is allowed. It is never an
   approval. One rejection, or one missing output, makes the failure final.
4. A crash between the publication and its event is repaired at recovery: the event is
   written from the receipt in the canonical directory, so a retry cannot publish again. A
   process whose canonical directory is gone fails with `canonical_unavailable`; Praxis
   does not make a new one in its place.
5. What the journal names is on the disk first: a new canonical directory, the files of a
   version with the directories that lead to them, and the blobs and manifest of a snapshot
   are synced. Before, a power loss could take a published version whose process was
   `completed`, and a half-written blob kept a valid name.

## Consequences

Quarantine holds untrusted bytes. Nothing in Praxis reads them back. A failure to
quarantine is journaled as `workspace.quarantine_failed` and changes no verdict. The syncs
cost time for each new file of a snapshot.

## Compatibility

**This breaks a caller that published, or proposed effects or memory, with an empty
contract.** That was unverified publication, so it is a security fix in the sense of
[versions](../versions.md). A process without a canonical target and without proposals may
still have an empty contract.

## Verification

`tests/test_quarantine_and_contracts.py`, `tests/test_retention.py`, and the power losses of
[the Laplace runs](../../laplace/README.md).
