# 0017. A native repair is tried in Laplace before it is published

- **Status:** Accepted
- **Date:** 2026-12-23
- **Supersedes:** none

## Context

A passing test says little about a repaired race: the next schedule may break it. Laplace
runs a program under chosen schedules, records it, and proves the recording by replaying it.

## Decision

1. The validator `laplace-replay` runs a configured command, Laplace's `laplace-check`.
   Praxis gets no dependency, and Laplace no credentials: its environment is `PATH`,
   `LANG` and `TMPDIR`.
2. The program never runs on the host. Laplace only reads it, and runs it in a virtual
   machine without a network. A link that a build made is not followed.
3. A build command from the contract runs in the local sandbox, and only if the operator
   sets `allow_build`.
4. The verdict comes from the receipt, and the exit status must agree. A receipt for
   another digest, other arguments or other seeds is no answer. A diverged replay fails.
5. The receipt is the check's `stdout` in the verification report, and not part of
   `ProcessResult.evidence`: that field is what the worker claims.

## Consequences

A pass covers the seeds that were tried. A check can take minutes, and checks take turns.
Whoever can replace the configured command can approve repairs, as with any validator.

## Compatibility

A new optional table and validator name. `laplace-replay` can no longer name a remote
validator.

## Verification

`tests/test_laplace_validator.py`; with `LAPLACE_CHECK` set, also against a real machine.
