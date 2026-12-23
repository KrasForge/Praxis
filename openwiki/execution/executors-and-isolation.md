---
type: Component
title: Executors and isolation
description: The protocol every executor implements, how the local sandbox confines a command, its limits and brokered network access, and what the agent adapters expect.
tags: [executor, sandbox, bubblewrap, egress, agents]
verified:
  - by: openwiki/0.11.0
    at: 2026-12-23T21:37:35.345Z
sources:
  - id: openwiki-source-54c942a042c4759d77177b14
    resource: repo://src/praxis/executors/claude.py
  - id: openwiki-source-93b289184ccf6de40af09546
    resource: repo://src/praxis/executors/codex.py
  - id: openwiki-source-0668f0bc752535ce81f92d63
    resource: repo://src/praxis/executors/deepseek.py
  - id: openwiki-source-fadede9707e7f6bb500dbe43
    resource: repo://src/praxis/executors/egress.py
  - id: openwiki-source-f62bd2c102e4761e3c4a90f9
    resource: repo://src/praxis/executors/environment.py
  - id: openwiki-source-f17d825b5adfef695fad5f78
    resource: repo://src/praxis/executors/isolation.py
  - id: openwiki-source-290280fa773d6d674cafe805
    resource: repo://src/praxis/executors/limits.py
  - id: openwiki-source-9006b27d88454e678fa9cf6b
    resource: repo://src/praxis/executors/local.py
  - id: openwiki-source-d03d643cb01d7c7fa8550401
    resource: repo://src/praxis/executors/outcomes.py
  - id: openwiki-source-fa43813666cc8149699f737e
    resource: repo://src/praxis/executors/protocol.py
generated: { by: "claude-code", at: "2026-12-23T21:37:35.345Z" }
---

# Executors and isolation

An executor starts an attempt, controls it and returns an outcome. It never decides whether the output is good; that is [verification](../concepts/verification.md).

## Protocol

`start`, `signal`, `checkpoint`, `restore`, `cancel` and `collect_result` form the protocol, plus a `descriptor` with the features the executor really has. A control answers with `supported` and `applied`. An executor that cannot do something must say so instead of pretending.

An outcome is `completed`, `failed`, `unavailable`, `cancelled`, `timed_out`, `partial` or `budget_exhausted`, with a machine-readable reason. `completed` with a nonzero exit code is invalid.

Starting the same attempt twice with the same request is a `duplicate`; with another request it is an `identity_conflict`.

## The local sandbox

`LocalProcessExecutor` runs `inputs.argv` in Bubblewrap:

- All namespaces are new, all capabilities are dropped, and the sandbox dies with its parent. There is no network.
- `/usr`, `/bin`, `/lib`, `/lib64` and the Python installation are read-only. Only the workspace is writable, apart from a private `/tmp`.
- Paths from `fs_read` of a [grant](../concepts/authority.md) are mounted read-only. They must be real paths, not links.
- The environment is passed through a private file descriptor. Values, including secrets, do not appear in the command line of any host process.
- Variables that change how programs load code or route traffic, such as `LD_*`, `PYTHON*` and `*_PROXY`, are refused.

If `bwrap` is missing, the task does not run (`executor_unavailable`). It never falls back to running without a sandbox. A program outside the mounted directories gives `executable_not_in_sandbox`, and the host log names the path. `praxis doctor` checks that a sandbox really starts.

## Limits

`prlimit` sets CPU time, address space and open files before Bubblewrap starts, as hard limits. The host sets the maximum, and a grant can only lower it. These limits hold **per process**: a command that forks gets them again for each child. Total time is bounded by `inputs.timeout` and the wall budget. Output above 1 MiB per stream ends the command.

## Brokered egress

A process with a `network:connect` capability gets one way out. The network namespace stays empty. A UNIX socket leads to a proxy on the host, and a small relay inside offers it as `127.0.0.1:3128` through the usual proxy variables.

The proxy accepts only `CONNECT` to port 443 of a granted host. It reads the grants again for each connection, so a revocation stops new ones. It resolves the name itself, refuses loopback and link-local results, and connects to the address it checked. Each connection is journaled as `egress.opened` or `egress.refused`.

The proxy does not look into TLS. A granted host can receive any data the sandbox can read.

## Agent adapters

| Adapter | Runs | Default |
| --- | --- | --- |
| `CodexExecutor` | The `codex` command | Read-only, unless the process may write to its workspace |
| `ClaudeExecutor` | `claude_agent_sdk` | No tools |
| `DeepSeekExecutor` | `deepseek_harness` | Own temporary home directory |
| `ShellExecutor` | `/bin/sh -c` in the local sandbox | Needs the extra `shell` action |

The three agent adapters do **not** use the Bubblewrap sandbox. They refuse to start with `isolation_required` until the operator passes `isolated_worker=True`, which asserts that the machine or container is disposable. Only Codex can be cancelled.

The host's `executors` setting offers `local` and `fake`. Agent adapters are passed to `build_host` in code.

## Adding an executor

Implement the protocol, advertise only features you tested, and register it by name. `tests/test_all_executors.py` runs common expectations over all executors.
