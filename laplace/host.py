"""Node 1: the real host on a disk that can lose what was not synced. It submits work, retries it and checks itself."""

import asyncio
import os
from pathlib import Path
import sys
import traceback

sys.path.insert(0, "/praxis")
from common import CLIENT, PORT, TASKS, TOKEN, WORKERS, digest, say  # noqa: E402  (first: see there)
from asgi_server import serving  # noqa: E402

from praxis.host.app import build_host  # noqa: E402
from praxis.host.config import parse_host_config  # noqa: E402
from praxis.kernel.retry import RetryError, RetryPolicy  # noqa: E402

DATA = "/data/praxis"


def config():
    return parse_host_config({
        "data_dir": DATA, "executors": ["fake"],
        "clients": [{"id": "ops", "token_sha256": digest(CLIENT), "roles": ["admin"]}],
        "remote": {"leased_executors": ["pool"], "lease_seconds": 2, "heartbeat_ttl_seconds": 5, "workers": [
            {"id": name, "token_sha256": digest(TOKEN + name)} for name in WORKERS]}})


def published(host):
    """Reads the canonical directories themselves, not what the journal says about them."""
    for number in range(TASKS):
        known = host.control.graphs._prior(host.control._scoped_key(f"task-{number}", "ops"), graph_digest(number))
        if known is None:
            continue
        pid = known["nodes"]["n"]
        root = Path(DATA, "canonical", known["graph_id"], "n")
        # Published is what `current` leads to. A version beside it is left of a power loss before the switch.
        current = (root / "current").resolve().parent
        out = (current / "commit.json").exists()
        committed = [e for e in host.store.read_events(pid) if e.event.type == "workspace.committed"]
        accepted = [e.event.payload["generation"] for e in host.store.read_events(pid) if e.event.type == "lease.completed"]
        newest = 0
        for entry in host.store.read_events(pid):
            generation = entry.event.payload.get("generation")
            if entry.event.type == "lease.claimed":
                if generation <= newest:
                    say(f"VIOLATION generation: task {number} claimed gen {generation} after gen {newest}")
                newest = generation
            elif entry.event.type == "lease.completed" and generation != newest:
                say(f"VIOLATION fence: task {number} accepted gen {generation} while gen {newest} held the lease")
        if len(committed) > 1 or [e.event.payload["revision"] for e in committed] != [current.name] * out:
            # The commit itself is the switch and then its event, in one step of this loop.
            say(f"VIOLATION split-brain: task {number} has out={out} {current.name} and {len(committed)} commits")
        if out:
            owner, generation = (current / "tree" / "output").read_text().split()
            if owner != pid or not accepted or int(generation) != accepted[-1]:
                say(f"VIOLATION zombie: task {number} published gen {generation} and accepted {accepted}")
        yield number, pid, out, committed


def graph(number):
    return {"schema": "praxis.process-graph", "schema_version": 2, "nodes": [{
        "node_id": "n", "authority": {"fs_stage_write": ["."]},
        "spec": {"objective": f"task {number}", "executor": "pool", "contract": {"required_outputs": ["output"]}}}]}


def graph_digest(number):
    from praxis._shared import canonical_bytes, sha256_hex
    return sha256_hex(canonical_bytes(graph(number)))


async def main():
    host = build_host(config(), environ={})
    for recover in host.app.recovery:
        result = recover()
        if asyncio.iscoroutine(result):
            await result
    say(f"up cursor={host.store.max_cursor()} integrity={host.store.connection.execute('PRAGMA integrity_check').fetchone()[0]}")
    list(published(host))
    async with serving(host.app, host="0.0.0.0", port=PORT):
        for number in range(TASKS):
            await host.control.submit_graph(graph(number), f"task-{number}", "ops")
        told = set()
        finished = False
        while True:
            await asyncio.sleep(0.25)
            done = 0
            for number, pid, out, committed in published(host):
                proc = host.kernel.processes[pid]
                if proc.state.value == "completed":
                    done += 1
                    if number not in told:
                        told.add(number)
                        say(f"published task={number}")
                        if not out:
                            say(f"VIOLATION lost: task {number} is completed without its output")
                elif proc.state.value == "failed" and not out:
                    try:
                        await host.kernel.retry(pid, RetryPolicy(1000))
                        say(f"retried task={number}")
                    except RetryError as exc:
                        if number not in told:
                            say(f"not retried task={number} {exc} {host.kernel.results.get(pid)}")
                        told.add(number)
                elif proc.state.value == "failed" and number not in told:
                    # The output is out and the process ended in the crash after it: done, and never run again.
                    told.add(number)
                    say(f"published-before-crash task={number}")
                    done += 1
                elif proc.state.value == "failed":
                    done += 1
            if done == TASKS and not finished:
                finished = True
                say("checked: every task is published once")


async def guarded():
    try:
        await main()
    except BaseException:
        for line in traceback.format_exc().splitlines():
            say("TRACE " + line)
        os._exit(1)  # at once: an orderly end could wait for work that is still on lease


if __name__ == "__main__":
    os.umask(0o077)
    asyncio.run(guarded())
