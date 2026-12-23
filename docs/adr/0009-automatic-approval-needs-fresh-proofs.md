# 0009. An automatic approval can depend on proofs from Logos

- **Status:** Proposed
- **Date:** 2026-12-22
- **Supersedes:** none (extends ADR 0002)
- **Issues:** KrasForge/Logos#10 (LOGOS-009)

## Context

Logos proves rules such as generation fencing for the code as it was at some point. An
`auto` effect rule approves changes to that code without looking whether the proof still
speaks about it.

## Decision

- The validator `logos-proof` asks Logos about the digests of the verified snapshot. Only
  `FRESH` with a passing receipt passes. No answer, a timeout and an unseen file do not.
- An `auto` rule may name `proofs`. They count only from a passed `logos-proof` check of the
  whole workspace, because the task writes its own contract and could check a copy.
- Without them the effect is not refused but waits for the people in `escalate_to`. The
  process gets no authority to approve it.

## Consequences

Praxis stores nothing about proofs besides the check result; Logos decides freshness each
time. When Logos is down, automatic approvals that need proofs stop, and nothing else does.

## Compatibility

`[logos]`, `proofs` and `escalate_to` are optional. Without them nothing changes. The wire
format of effects, approvals and check results is the same.

## Verification

`tests/test_logos_validator.py` covers the check, the rule and the ways around it.
`tests/test_logos_generation_fencing.py` replays Logos' counterexample against the controller.
