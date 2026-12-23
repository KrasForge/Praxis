# 0014. The sandbox has hard limits, and one checked way out

- **Status:** Accepted
- **Date:** 2026-12-23
- **Supersedes:** none

## Context

The local sandbox limited no resource, and it had no network at all. Work that needs one
host had to run outside it.

## Decision

1. Every local process starts under `prlimit`: CPU seconds, address space, open files and
   no core dump, as soft and hard limits. `[sandbox]` sets them. A grant can only lower
   them. Without `prlimit` the executor starts nothing.
2. The sandbox keeps its empty network namespace. Only a process with a `network:connect`
   grant gets the UNIX socket `/run/praxis-egress/proxy.sock` and a relay on
   `127.0.0.1:3128` inside the sandbox.
3. The proxy on the host speaks `CONNECT` only, to port 443, and asks the authority
   registry at each connection, so a revocation counts at once for new connections.
4. The proxy resolves the name and connects to the address it checked. A name that leads
   to a loopback, link-local or similar address is refused.
5. Each attempt is journaled as `egress.opened` or `egress.refused`. The refusal carries
   its reason in `X-Praxis-Egress`.
6. A remote worker has its own `[sandbox]` and runs the same proxy, by the grants of the
   dispatch. It reports each connection to the host, as an event of a dispatch or with the
   renewal of a lease, and the host journals it as `worker.egress`. Unless the host lists the
   feature `egress`, the worker opens no way out.
7. The mount point, the variables and the header are those of Techne, so its tools work
   under both.

## Consequences

The proxy sees names and byte streams, not content: TLS stays end to end. A granted host
can receive anything the process can read. A private address is reachable if its *name* is
granted. The limits hold for each process, not for the tree; cgroups are still needed for
a total.

## Compatibility

A deployment needs `prlimit` from util-linux. Work that used more than 3,600 CPU seconds,
16 GiB of address space or 4,096 files in one process needs a higher `[sandbox]` limit.

## Verification

`tests/test_sandbox_limits_egress.py`, `tests/test_remote_sandbox.py`.
