# 0008. Fail-closed hardening at the environment, wire and visibility boundaries

- **Status:** Accepted
- **Date:** 2026-12-18
- **Supersedes:** none (narrows ADR 0007 item 5)
- **Issues:** #319, #320, #321, #322, #323, #324, #325, #326, #327

## Context

An audit of the kernel, the host and the remote workers found boundaries that
accepted more than they validated: untrusted workload environments reached the
host dynamic loader and provider clients, request bodies ignored unknown fields
and accepted duplicate keys and non-finite numbers, effect visibility defaulted
to open, and a signed decision answered `200` while its effect was still
uncertain. These are durable rules, not one-off fixes, so they are recorded here.

## Decision

1. **Workload environments are data, never host configuration.** Every executor
   refuses `ProcessSpec.environment` keys that a loader, runtime or HTTP stack
   reads before the workload runs (`LD_*`, `GLIBC_*`, `DYLD_*`, `GCONV_PATH`,
   `LOCPATH`, `NODE_OPTIONS`, `NODE_PATH`, `PYTHON*`, `*_PROXY`, `*_BASE_URL`,
   and a few resolver/malloc knobs) with `unsafe_environment`. Bubblewrap is
   started with an empty environment and rebuilds the workload environment inside
   the sandbox with `--clearenv`/`--setenv`, read through `--args` from a private
   memfd so values never reach `/proc/<pid>/cmdline`.
2. **Wire bodies are strict and closed.** HTTP and worker RPC bodies parse with
   `kernel.parsing.load_value`: unique keys, finite numbers, bounded size and
   depth. Each control-plane POST route and `/v1/worker` operation has a closed
   field list, and `reason` is validated before any handler runs, so a rejected
   request never mutates state or drops its audit event.
3. **Visibility fails closed.** An anonymous caller sees no effects. An effect
   whose process has no recorded owner is visible only to administrators and
   configured approvers.
4. **A signed decision reports the effect's real state.** `decide_effect`
   serialises with `effect_operation` on the effect's process, stores only
   settled outcomes (applied, rejected, failed), replays a settled rejection or
   failure for the decision on record, and answers `409`/`503` while an apply is
   uncertain or unavailable. This narrows ADR 0007 item 5, which returned the
   uncertain body with `200`.
5. **Memory receipts bind the namespace.** The HMAC covers `namespace` as well as
   the process, attempt, contract, snapshot and assertions, so a receipt cannot be
   replayed into another namespace.
6. **Authority never widens to record a refusal.** A policy denial is written by
   `EffectService.reject_by_policy` without an `effect/approve` grant. Worker
   secrets honour capability recipient and expiry; Ed25519 refuses small-order
   keys and nonces.
7. **Nested store transactions use savepoints.** Only the outermost
   `SQLiteStore._transaction()` commits or rolls back.

## Consequences

- Clients that sent extra fields to control routes, or relied on lenient JSON,
  now get `422`. Workloads that set loader or proxy variables must have the host
  configure them instead.
- The Noesis memory verifier must include `namespace` in its recomputation; until
  it does, memory batches published by 1.3.0 fail verification there.
- Operators of delegating clients can bound a whole client with
  `client_submit_per_minute` and `client_max_streams`.

## Compatibility

Wire schema versions, worker protocol version and SQLite layout are unchanged.
The changes are stricter validation of malformed or unsafe input, which the
[version policy](../versions.md) permits for security fixes with release notes
([qualification](../qualification.md)). The receipt field change is coordinated
with Noesis rather than negotiated.

## Verification

`test_environment_hardening`, `test_wire_schema_hardening`, `test_host_hardening`,
`test_crypto_effects_hardening`, `test_storage_transactions`,
`test_teardown_and_publication`, `test_remote_retry_routing`,
`test_persistence_performance` and `test_leaks_and_recovery` cover each rule, and
fail against 1.2.0.
