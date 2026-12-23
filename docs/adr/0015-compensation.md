# 0015. An applied effect can be taken back once

- **Status:** Accepted
- **Date:** 2026-12-23
- **Supersedes:** none

## Context

A reversible effect that was applied could not be undone through Praxis. An operator did it
by hand, and the journal still called the effect applied.

## Decision

1. The effect states get `compensating` and `compensated`:
   `applied → compensating → compensated`, and back to `applied` when the adapter did
   nothing.
2. `POST /v1/processes/{id}/effects/{effect_id}/compensate` needs `attempt_id`, `version`
   and `reason`. The actor needs the role `publish` and must be one whom the approval rule
   lets decide this effect. Under an `auto` rule the role is
   enough, unless the proofs were missing (ADR 0010): then the people in `escalate_to`
   decided, and only they may.
3. The state is written before the adapter is called. After a crash the effect is
   uncertain, is never compensated again blindly, and is settled by `reconcile`.
4. Only a reversible effect whose adapter supports it can be compensated. The git adapter
   makes a new commit that reverts the first and names it in `Praxis-Compensates`. It
   refuses a worktree with changes and a revert that conflicts, and it rewrites no history.

## Consequences

The first receipt stays: what was applied is still on record. A sent message or an uploaded
artifact cannot be compensated.

## Compatibility

An effect that enters one of the new states becomes effect schema version 2. Version 1
effects are still read, and an effect that was never compensated is still written as
version 1. A version 1 reader refuses the new documents instead of misreading them.

## Verification

`tests/test_effect_compensation.py`, `tests/test_host_v2.py`.
