# 0013. A generation decides who may hand in a result, and a worker may fetch its work

- **Status:** Accepted
- **Date:** 2026-12-23
- **Supersedes:** none

## Context

A dispatch from the host was fenced by the worker's generation. Nothing in the store said
which holder of a *process* is the current one, and a worker behind a firewall could not
work, because the host has to reach it.

## Decision

1. SQLite layout 3 has `process_generations`. A generation is issued in a transaction, is
   higher than every earlier one and tombstones it. An index permits one current entry for
   each process.
2. An executor in `remote.leased_executors` is served by lease. A worker sends `claim`,
   `renew` and `complete` to `/v1/worker`; the host never calls it. The token is process,
   generation and holder.
3. A lease that ran out is offered again under the next generation. A completion or a
   renewal with an older token answers 409 `stale_generation` and changes nothing. The same
   completion sent twice by the holder is a duplicate, not an error.
4. After five claims without a result the process ends with `lease_attempts_exhausted`,
   which a caller may retry.
5. A restart of the host fences every open lease. The process ends with
   `lease_host_restarted`, which a caller may retry.
6. `[worker_server]` opens a second listener with its own TLS and client CA. The worker
   routes then exist only there, and the other routes only on the first one. A reload
   renews both.

## Consequences

Work under a lease can run twice, so it must have no effect outside its workspace; it
proposes effects instead. Only one result is accepted. The clock of the host alone decides
when a lease ends.

## Compatibility

Host dispatch does not change and stays the default. Its fence on the worker's generation
now has the process generation beside it. **When `[worker_server]` is set, workers must
change `registry_url` to it.** SQLiteStore upgrades layouts 1 and 2 to 3; an older binary
refuses layout 3.

## Verification

`tests/test_leases.py` stops a real worker process with SIGSTOP and lets it finish too
late. `tests/test_fault_schedules.py` runs 1,000 seeded schedules of partitions, crashes
and torn writes. `tests/test_host_v2.py` tests both listeners and their reload.
