"""PRAXIS-INV-02: only the holder of the newest generation of a process can hand in its result."""

import asyncio
import hashlib
import json
import os
import signal
import sys

import pytest

from asgi_server import serving
from praxis.client import Client, ClientAPIError
from praxis.client.http import ClientHTTPTransport
from praxis.host.app import build_host
from praxis.host.auth import token_digest
from praxis.host.config import HostConfigError, parse_host_config
from praxis.host.remote import HostWorker, RemoteConfigError, parse_worker_config
from praxis.remote.bundle import WorkspaceBundle
from praxis.storage.generations import GenerationLedger, StaleGeneration
from praxis.transport.http import TransportError
from praxis.workspaces.local import LocalWorkspaces
from test_host_effects import MODULO, call
from test_host_remote import ASGIJSON

TOKENS = {"w1": "1" * 48, "w2": "2" * 48}


def config(tmp_path, lease_seconds=1, **remote):
    return parse_host_config({
        "data_dir": str(tmp_path / "host"), "executors": ["fake"],
        "clients": [{"id": "modulo", "token_sha256": token_digest(MODULO), "delegate": True, "roles": ["submit", "read", "control", "health"]}],
        "remote": {"leased_executors": ["pool"], "lease_seconds": lease_seconds, "workers": [
            {"id": name, "token_sha256": hashlib.sha256(token.encode()).hexdigest()} for name, token in TOKENS.items()], **remote}})


def spec(code, **extra):
    return {"objective": "t", "executor": "pool", "inputs": {"argv": [sys.executable, "-c", code]},
            "contract": {"required_outputs": ["output"]}, **extra}


WRITE = "from pathlib import Path; Path('output').write_text('done')"


class Hand:
    """A worker by hand, to send exactly the calls a test needs."""

    def __init__(self, host, name, tmp_path):
        self.rpc, self.name = ASGIJSON(host.app, TOKENS[name]), name
        self.workspaces = LocalWorkspaces(tmp_path / f"hand-{name}")

    async def call(self, operation, **fields):
        return await self.rpc.request("POST", "/v1/worker", {"operation": operation, "worker_id": self.name, "worker_generation": 1, **fields})

    async def register(self):
        await self.rpc.request("POST", "/v1/worker", {"operation": "register", "worker_id": self.name, "incarnation": self.name, "protocol_version": 1})
        return self

    async def claim(self, executors=("pool",)):
        return (await self.call("claim", executors=list(executors)))["lease"]

    def result(self, lease, text):
        handle = self.workspaces.create(lease["process_id"])
        WorkspaceBundle.from_json(lease["dispatch"]["workspace_json"]).restore(self.workspaces, handle)
        (self.workspaces.path_for(handle, lease["process_id"]) / "output").write_text(text)
        return {"outcome": {"status": "completed", "reason": "ok"}, "workspace": json.loads(WorkspaceBundle.capture(self.workspaces, handle).to_json())}

    async def complete(self, lease, text, result=None):
        return await self.call("complete", process_id=lease["process_id"], generation=lease["generation"], result=result or self.result(lease, text))


async def submitted(host, code=WRITE):
    status, body = await call(host.app, "POST", "/v1/processes", MODULO, spec(code), user="alice")
    assert status == 202, body
    while not host.remote.leases.offers.get(body["process_id"]):
        await asyncio.sleep(0.005)
    return body["process_id"]


def stale(host):
    return sum(float(line.split()[-1]) for line in host.kernel.metrics.refresh().render().splitlines()
               if line.startswith("praxis_stale_generation_rejections_total"))


def test_claim_renew_expire_and_a_late_completion(tmp_path):
    async def run():
        host = build_host(config(tmp_path), environ={})
        clock = [1000.0]
        host.remote.leases.clock = lambda: clock[0]
        one, two = await Hand(host, "w1", tmp_path).register(), await Hand(host, "w2", tmp_path).register()
        assert await one.claim() is None
        pid = await submitted(host)
        assert await one.claim(["other"]) is None
        first = await one.claim()
        assert (first["process_id"], first["generation"]) == (pid, 1) and await two.claim() is None
        clock[0] += 0.9
        await one.call("renew", process_id=pid, generation=1)
        clock[0] += 0.9
        assert await two.claim() is None
        clock[0] += 0.2
        second = await two.claim()
        assert (second["generation"], second["attempt_id"]) == (2, first["attempt_id"])
        for attempt in (one.complete(first, "late"), one.call("renew", process_id=pid, generation=1),
                        one.complete({**first, "generation": 2}, "stolen"), two.complete({**second, "generation": 3}, "future")):
            with pytest.raises(TransportError) as caught:
                await attempt
            assert (caught.value.status, caught.value.code) == (409, "stale_generation")
        assert host.kernel.processes[pid].state.value == "running" and stale(host) == 4
        result = two.result(second, "right")
        assert await two.complete(second, "", result) == {"accepted": True, "duplicate": False}
        assert (await two.complete(second, "", result))["duplicate"] is True  # its answer was lost, it asks again
        with pytest.raises(TransportError):
            await two.complete(second, "", two.result(second, "changed mind"))
        await host.kernel.tasks[pid]
        assert host.kernel.processes[pid].state.value == "completed"
        host.close()
    asyncio.run(run())


def test_work_that_loses_every_worker_ends(tmp_path):
    async def run():
        host = build_host(config(tmp_path), environ={})
        clock = [0.0]
        host.remote.leases.clock = lambda: clock[0]
        one = await Hand(host, "w1", tmp_path).register()
        pid = await submitted(host)
        generations = []
        while (lease := await one.claim()) is not None:
            generations.append(lease["generation"])
            clock[0] += 5
        assert generations == [1, 2, 3, 4, 5]
        outcome = await host.kernel.tasks[pid]
        assert (outcome.reason, outcome.retryable) == ("lease_attempts_exhausted", True)
        host.close()
    asyncio.run(run())


def test_cancel_and_restart_fence_the_holder(tmp_path):
    async def run():
        host = build_host(config(tmp_path, 60), environ={})
        one = await Hand(host, "w1", tmp_path).register()
        gone = await submitted(host)
        lease = await one.claim()
        await host.kernel.cancel(gone)
        with pytest.raises(TransportError, match="stale_generation"):
            await one.complete(lease, "x")
        pid = await submitted(host)
        lease = await one.claim()
        host.kernel.tasks[pid].cancel()
        host.close()

        host = build_host(config(tmp_path, 60), environ={})
        one.rpc = ASGIJSON(host.app, TOKENS["w1"])
        await host.remote.resume()
        assert host.kernel.results[pid].reason == "lease_host_restarted"
        with pytest.raises(TransportError, match="stale_generation"):
            await one.complete(lease, "x")
        proc = host.kernel.processes[pid]
        status, _ = await call(host.app, "POST", f"/v1/processes/{pid}/control", MODULO,
                               {"operation": "retry", "attempt_id": proc.attempt_id}, user="alice")
        assert status == 200
        while not host.remote.leases.offers.get(pid):
            await asyncio.sleep(0.005)
        again = await one.claim()
        assert again["generation"] == 2 and again["attempt_id"] != lease["attempt_id"]
        await one.complete(again, "y")
        await host.kernel.tasks[pid]
        assert proc.state.value == "completed"
        host.close()
    asyncio.run(run())


def test_only_a_registered_worker_with_its_own_token(tmp_path):
    async def run():
        host = build_host(config(tmp_path), environ={})
        one = await Hand(host, "w1", tmp_path).register()
        await submitted(host)
        one.rpc.token = TOKENS["w2"]
        with pytest.raises(TransportError) as caught:
            await one.claim()
        assert caught.value.status == 403
        one.rpc.token = TOKENS["w1"]
        for bad in ({"executors": []}, {"executors": ["pool"], "protocol_version": 9}, {"executors": ["pool"], "extra": 1}):
            with pytest.raises(TransportError) as caught:
                await one.call("claim", **bad)
            assert caught.value.status == 422
        for name, pending in host.kernel.tasks.items():
            pending.cancel()
        host.close()
    asyncio.run(run())


def worker_file(tmp_path, name, port):
    path = tmp_path / f"{name}.toml"
    path.write_text(f'worker_id = "{name}"\ndata_dir = "{tmp_path / name}"\nregistry_url = "http://127.0.0.1:{port}"\n'
                    'registration_token_env = "WORKER_TOKEN"\nheartbeat_seconds = 0.2\nlease = true\ncapacity = 1\n[executors]\npool = "local"\n')
    return path


def test_a_worker_paused_by_sigstop_cannot_hand_in_its_result(tmp_path):
    """Two real worker processes over HTTP. The first is stopped in mid-work and wakes up too late."""
    async def run():
        host = build_host(config(tmp_path), environ={})

        async def start(name):
            return await asyncio.create_subprocess_exec(
                sys.executable, "-m", "praxis.host", "worker", "--config", str(worker_file(tmp_path, name, port)),
                env={**os.environ, "WORKER_TOKEN": TOKENS[name]})

        async def until(kind, count=1):
            while len(found := [e for e in host.kernel.events if e.type == kind]) < count:
                await asyncio.sleep(0.02)
            return found
        workers = []
        try:
            async with serving(host.app) as port, asyncio.timeout(40):
                workers.append(await start("w1"))
                pid = await submitted(host, "import time; time.sleep(0.6); " + WRITE)
                claimed = await until("lease.claimed")
                assert claimed[0].payload["worker_id"] == "w1"
                workers[0].send_signal(signal.SIGSTOP)
                workers.append(await start("w2"))
                claimed = await until("lease.claimed", 2)
                assert [(e.payload["worker_id"], e.payload["generation"]) for e in claimed] == [("w1", 1), ("w2", 2)]
                await host.kernel.tasks[pid]
                assert host.kernel.processes[pid].state.value == "completed"
                before, count = stale(host), host.store.max_cursor()
                workers[0].send_signal(signal.SIGCONT)
                while stale(host) == before:
                    await asyncio.sleep(0.02)
                assert host.store.max_cursor() == count
                assert [e.payload["generation"] for e in host.kernel.events if e.type == "lease.completed"] == [2]
                # The late worker is not lost: it goes on with other work.
                workers[1].send_signal(signal.SIGSTOP)
                other = await submitted(host)
                await host.kernel.tasks[other]
                assert [e for e in host.kernel.events if e.type == "lease.completed"][-1].payload["worker_id"] == "w1"
        finally:
            for proc in workers:
                proc.kill()
                await proc.wait()
            host.close()
    asyncio.run(run())


def test_the_client_can_hold_a_lease(tmp_path):
    async def run():
        host = build_host(config(tmp_path, 30), environ={})
        hand = await Hand(host, "w1", tmp_path).register()
        async with serving(host.app) as port:
            client = Client(ClientHTTPTransport(f"http://127.0.0.1:{port}", headers={"Authorization": f"Bearer {TOKENS['w1']}"}))
            assert await client.claim_lease("w1", 1, ["pool"]) is None
            pid = await submitted(host)
            lease = await client.claim_lease("w1", 1, ["pool"])
            assert lease["process_id"] == pid and await client.renew_lease("w1", 1, pid, 1) > 0
            with pytest.raises(ClientAPIError, match="stale_generation"):
                await client.complete_lease("w1", 1, pid, 2, hand.result(lease, "x"))
            assert await client.complete_lease("w1", 1, pid, 1, hand.result(lease, "x")) is True
            await host.kernel.tasks[pid]
        host.close()
    asyncio.run(run())


def test_a_leasing_worker_in_process(tmp_path):
    async def run():
        host = build_host(config(tmp_path, 30), environ={})
        worker = HostWorker(parse_worker_config({
            "worker_id": "w1", "data_dir": str(tmp_path / "w1"), "registry_url": "http://127.0.0.1:1", "registration_token_env": "T",
            "executors": {"pool": "local"}, "lease": True}), {"T": TOKENS["w1"]}, registry=ASGIJSON(host.app, TOKENS["w1"]))
        await worker.register()
        loop = asyncio.create_task(worker.run_leases())
        good, bad = await submitted(host), await submitted(host, "raise SystemExit(3)")
        await asyncio.wait_for(asyncio.gather(host.kernel.tasks[good], host.kernel.tasks[bad]), 20)
        assert [host.kernel.processes[p].state.value for p in (good, bad)] == ["completed", "failed"]
        loop.cancel()
        await asyncio.gather(loop, return_exceptions=True)
        host.close()
    asyncio.run(run())


def test_the_ledger_is_monotonic_and_has_one_current_entry(tmp_path):
    from praxis.kernel.process import Process
    from praxis.kernel.spec import ProcessSpec
    from praxis.storage.sqlite import SQLiteStore
    store = SQLiteStore(tmp_path / "db")
    proc = Process(ProcessSpec("t", "fake"))
    store.save(proc, ())
    ledger = GenerationLedger(store)
    assert [ledger.issue(proc.process_id, "a", "w") for _ in range(3)] == [1, 2, 3]
    ledger.tombstone(proc.process_id)
    assert ledger.current(proc.process_id) is None and ledger.issue(proc.process_id, "b", "w") == 4
    with pytest.raises(StaleGeneration):
        ledger.settle(proc.process_id, 3)
    import sqlite3
    with pytest.raises(sqlite3.IntegrityError):
        store.connection.execute("UPDATE process_generations SET state='active'")
    store.connection.rollback()
    store.close()


@pytest.mark.parametrize("remote", [
    {"lease_seconds": 0}, {"lease_seconds": True}, {"executors": ["pool"]}, {"leased_executors": ["fake"]}, {"leased_executors": []},
])
def test_configuration_is_checked(tmp_path, remote):
    with pytest.raises(HostConfigError):
        config(tmp_path, **remote)


def test_a_leasing_worker_opens_no_port():
    with pytest.raises(RemoteConfigError, match="opens no port"):
        parse_worker_config({"worker_id": "w", "data_dir": "/x", "registry_url": "http://127.0.0.1:1", "registration_token_env": "T",
                             "executors": {"pool": "local"}, "lease": True, "dispatch_token_sha256": "0" * 64})
