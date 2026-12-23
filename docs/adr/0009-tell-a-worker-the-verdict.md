# 0009. Tell a worker the verdict on its result

- **Status:** Accepted
- **Date:** 2026-12-23
- **Supersedes:** none

## Context

Verification runs after the worker has handed over its result, so a worker never
learned whether the result was approved. An agent harness needs that to report
its cost per verified commit.

## Decision

1. `/v1/worker` gets the operation `verdict` with `execution_id`, `attempt_id`,
   `generation` and `approved`. `approved` is true only when the process ended as
   `completed`, which needs an approved verification and an allowed commit.
2. The scheduler sends it only to a worker that advertises the feature `verdict`,
   after the process is settled and its place on the worker is free.
3. It is information, not control. It is sent once, waits five seconds at most,
   and a failure changes neither the outcome nor the journal. A worker must
   accept the same verdict twice, and must not wait for one.
4. The worker checks the attempt and the generation as for a cancellation, and
   refuses a verdict for an attempt without a result.
5. The registry gets the operation `features`, which lists the features the host
   knows, so that a newer worker does not advertise one that an older host
   rejects. The answer to a registration stays as it is, because an older worker
   may refuse a field it does not know. The list is the same for every caller and
   is no secret, so any bearer token gets it.

## Consequences

A worker that restarts or leaves before the verdict does not get it. Its counts
are a lower bound. The journal stays the only record of verification.

## Compatibility

The worker protocol stays at version 1. An older worker never receives the
operation. An older host answers `features` with
`unsupported_registry_operation`, and a worker then offers only the features from
before.

## Verification

`tests/test_worker_verdict.py`.
