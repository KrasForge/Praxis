"""Issue #297: praxis.host places processes on registered remote workers."""

import asyncio
from dataclasses import replace
import hashlib
import json
import sys

import pytest

from praxis.host.app import build_host
from praxis.host.auth import token_digest
from praxis.host.config import HostConfigError, parse_host_config
from praxis.host.remote import HostWorker, RemoteConfigError, parse_worker_config
from praxis.transport.http import TransportError

from test_host_effects import MODULO, call
from test_remote_delegation import Delegating

REGISTRATION = "r" * 48
DISPATCH = "d" * 48


class ASGIJSON:
    """JSONTransport over an ASGI app, with HTTPTransport's error behaviour."""

    def __init__(self, app, token):
        self.app = app
        self.token = token

    async def request(self, method, path, body=None):
        sent = []

        async def receive():
            return {"type": "http.request", "body": json.dumps(body or {}).encode()}

        async def send(message):
            sent.append(message)
        await self.app({"type": "http", "method": method, "path": path, "query_string": b"",
                        "headers": [(b"authorization", f"Bearer {self.token}".encode())]}, receive, send)
        status = sent[0]["status"]
        data = json.loads(sent[1]["body"])
        if status >= 400:
            raise TransportError(data.get("error", {}).get("code", "http_error"), status)
        return data


def host_config(tmp_path, **remote):
    return parse_host_config({
        "data_dir": str(tmp_path / "host"), "executors": ["fake"],
        "clients": [{"id": "modulo", "token_sha256": token_digest(MODULO), "delegate": True,
                     "roles": ["submit", "read", "control"]}],
        "remote": {"executors": ["remote"], "dispatch_token_env": "PRAXIS_DISPATCH_TOKEN",
                   "workers": [{"id": "worker-1", "url": "http://127.0.0.1:9443",
                                "token_sha256": hashlib.sha256(REGISTRATION.encode()).hexdigest()}], **remote}})


def worker_config(tmp_path, **extra):
    return parse_worker_config({
        "worker_id": "worker-1", "data_dir": str(tmp_path / "worker"), "registry_url": "http://127.0.0.1:8443",
        "registration_token_env": "PRAXIS_WORKER_TOKEN",
        "dispatch_token_sha256": hashlib.sha256(DISPATCH.encode()).hexdigest(),
        "executors": {"remote": "local"}, "capacity": 2, "heartbeat_seconds": 0.05, **extra})


SPEC = {"objective": "write remotely", "executor": "remote",
        "inputs": {"argv": [sys.executable, "-c", "from pathlib import Path; Path('output').write_text('from the worker')"]},
        "contract": {"required_outputs": ["output"]}}


def test_a_process_runs_on_a_registered_worker_and_its_output_comes_back(tmp_path):
    async def go():
        holder = {}
        worker_transport = type("Lazy", (), {"request": lambda self, *a: holder["node"].request(*a)})()
        host = build_host(host_config(tmp_path), environ={"PRAXIS_DISPATCH_TOKEN": DISPATCH},
                          remote_transports={"worker-1": worker_transport})
        worker = HostWorker(worker_config(tmp_path), {"PRAXIS_WORKER_TOKEN": REGISTRATION},
                            registry=ASGIJSON(host.app, REGISTRATION))
        await worker.register()
        holder["node"] = ASGIJSON(worker.app(), DISPATCH)
        assert await worker.heartbeat()
        status, body = await call(host.app, "POST", "/v1/processes", MODULO, SPEC, user="alice")
        assert status == 202, body
        outcome = await asyncio.wait_for(host.remote.tasks[body["process_id"]], 30)
        assert outcome.status.value == "completed", outcome
        status, view = await call(host.app, "GET", f"/v1/processes/{body['process_id']}", MODULO, user="alice")
        assert view["state"] == "completed"
        events = [e.event.type for e in host.store.read_events(body["process_id"])]
        assert "worker.placed" in events
        # The required output was produced on the worker and verified here from the returned bundle.
        assert view["verification"]["approved"] is True and view["verification"]["missing_outputs"] == []
        await worker.stop()
        host.close()
    asyncio.run(go())


def test_without_a_live_worker_the_process_fails_visibly(tmp_path):
    async def go():
        host = build_host(host_config(tmp_path), environ={"PRAXIS_DISPATCH_TOKEN": DISPATCH})
        status, body = await call(host.app, "POST", "/v1/processes", MODULO, SPEC, user="alice")
        outcome = await asyncio.wait_for(host.remote.tasks[body["process_id"]], 10)
        assert (outcome.status.value, outcome.reason) == ("unavailable", "no_compatible_worker")
        assert host.kernel.processes[body["process_id"]].state.value == "failed"
        host.close()
    asyncio.run(go())


def test_a_wrong_registration_token_or_unknown_worker_is_refused(tmp_path):
    async def go():
        host = build_host(host_config(tmp_path), environ={"PRAXIS_DISPATCH_TOKEN": DISPATCH})
        for token, worker_id in ((REGISTRATION[:-1] + "x", "worker-1"), (REGISTRATION, "worker-2")):
            with pytest.raises(TransportError) as raised:
                await ASGIJSON(host.app, token).request("POST", "/v1/worker", {
                    "operation": "register", "worker_id": worker_id, "incarnation": "i", "protocol_version": 1})
            assert raised.value.status == 403
        # The worker rejects dispatch that does not carry the host's dispatch token.
        worker = HostWorker(worker_config(tmp_path), {"PRAXIS_WORKER_TOKEN": REGISTRATION},
                            registry=ASGIJSON(host.app, REGISTRATION))
        await worker.register()
        with pytest.raises(TransportError) as raised:
            await ASGIJSON(worker.app(), "wrong" * 10).request("POST", "/v1/worker", {"operation": "poll"})
        assert raised.value.status == 403
        host.close()
    asyncio.run(go())


def test_remote_configuration_is_validated(tmp_path):
    with pytest.raises(HostConfigError):
        host_config(tmp_path, executors=["fake"])                      # collides with a local executor
    with pytest.raises(HostConfigError):
        host_config(tmp_path, workers=[{"id": "w", "url": "http://10.0.0.5:9443", "token_sha256": "0" * 64}])
    with pytest.raises(HostConfigError):
        host_config(tmp_path, queue_seconds=-1)
    with pytest.raises(RemoteConfigError):
        worker_config(tmp_path, executors={"remote": "shell"})
    with pytest.raises(RemoteConfigError):
        worker_config(tmp_path, server={"host": "0.0.0.0"})             # non-loopback without TLS
    with pytest.raises(RemoteConfigError):
        HostWorker(worker_config(tmp_path), {"PRAXIS_WORKER_TOKEN": "short"})
    with pytest.raises(RemoteConfigError):
        build_host(host_config(tmp_path), environ={})                   # no dispatch token


OPS = "ops-token-for-monitoring"


async def scrape(app, token):
    sent = []

    async def send(message):
        sent.append(message)
    await app({"type": "http", "method": "GET", "path": "/metrics",
               "headers": [(b"authorization", b"Bearer " + token.encode())]}, None, send)
    lines = sent[1]["body"].decode().splitlines()
    return sent[0]["status"], {line.rpartition(" ")[0]: float(line.rpartition(" ")[2])
                               for line in lines if sent[0]["status"] == 200 and not line.startswith("#")}


def queue_config(tmp_path, seconds):
    base = host_config(tmp_path, queue_seconds=seconds)
    ops = replace(base.clients[0], id="ops", token_sha256=(token_digest(OPS),), roles=frozenset({"health"}), delegate=False)
    return replace(base, clients=(*base.clients, ops))


def types(host, pid):
    return [e.event.type for e in host.store.read_events(pid)]


async def until(condition):
    for _ in range(400):
        if condition():
            return
        await asyncio.sleep(0.025)
    raise AssertionError("condition not reached")


def test_a_process_waits_for_a_worker_and_the_gauges_show_it(tmp_path):
    async def go():
        holder = {}
        lazy = type("Lazy", (), {"request": lambda self, *a: holder["node"].request(*a)})()
        host = build_host(queue_config(tmp_path, 30), environ={"PRAXIS_DISPATCH_TOKEN": DISPATCH},
                          remote_transports={"worker-1": lazy})
        _, body = await call(host.app, "POST", "/v1/processes", MODULO, SPEC, user="alice")
        pid = body["process_id"]
        await until(lambda: host.remote.waiting)
        assert (await scrape(host.app, MODULO))[0] == 403          # no health role
        assert (await scrape(host.app, "unknown"))[0] == 401
        status, metrics = await scrape(host.app, OPS)
        assert status == 200
        assert (metrics["praxis_dispatch_queue_pending"], metrics["praxis_dispatch_running"]) == (1, 0)
        assert metrics["praxis_queue_depth"] == 1

        worker = HostWorker(worker_config(tmp_path), {"PRAXIS_WORKER_TOKEN": REGISTRATION},
                            registry=ASGIJSON(host.app, REGISTRATION))
        await worker.register()
        holder["node"] = ASGIJSON(worker.app(), DISPATCH)
        await worker.heartbeat()
        outcome = await asyncio.wait_for(host.remote.tasks[pid], 30)
        assert outcome.status.value == "completed", outcome
        metrics = (await scrape(host.app, OPS))[1]
        assert (metrics["praxis_dispatch_queue_pending"], metrics["praxis_queue_depth"]) == (0, 0)
        assert metrics['praxis_queue_wait_seconds_count{executor="remote"}'] == 1
        await worker.stop()
        host.close()
    asyncio.run(go())


def test_waiting_ends_after_queue_seconds_or_with_a_cancel(tmp_path, monkeypatch):
    monkeypatch.setattr("praxis.host.remote.QUEUE_POLL_SECONDS", 0.01)

    async def go(seconds, cancel):
        host = build_host(queue_config(tmp_path / str(seconds), seconds), environ={"PRAXIS_DISPATCH_TOKEN": DISPATCH})
        _, body = await call(host.app, "POST", "/v1/processes", MODULO, SPEC, user="alice")
        pid, task = body["process_id"], host.remote.tasks[body["process_id"]]
        await until(lambda: host.remote.waiting)
        if cancel:
            await host.kernel.cancel(pid)
        outcome = await asyncio.wait_for(task, 10)
        assert "scheduler.blocked" in types(host, pid) and not host.remote.waiting
        host.close()
        return outcome.status.value, outcome.reason
    assert asyncio.run(go(0.05, False)) == ("unavailable", "no_compatible_worker")
    assert asyncio.run(go(30, True)) == ("cancelled", "cancelled")


def test_a_queued_process_is_queued_again_after_a_restart(tmp_path):
    async def go():
        host = build_host(queue_config(tmp_path, 30), environ={"PRAXIS_DISPATCH_TOKEN": DISPATCH})
        _, body = await call(host.app, "POST", "/v1/processes", MODULO, SPEC, user="alice")
        pid, task = body["process_id"], host.remote.tasks[body["process_id"]]
        await until(lambda: host.remote.waiting)
        task.cancel()
        await asyncio.gather(task, return_exceptions=True)
        host.close()

        again = build_host(queue_config(tmp_path, 30), environ={"PRAXIS_DISPATCH_TOKEN": DISPATCH})
        await again.remote.resume()
        await until(lambda: pid in again.remote.waiting)
        assert again.remote.start(pid, "remote") is again.remote.tasks[pid]     # never runs twice
        assert (await scrape(again.app, OPS))[1]["praxis_dispatch_queue_pending"] == 1
        await again.kernel.cancel(pid)
        await again.remote.tasks[pid]
        again.close()
    asyncio.run(go())


def test_the_queue_is_first_in_first_out(tmp_path):
    async def go():
        host = build_host(queue_config(tmp_path, 30), environ={"PRAXIS_DISPATCH_TOKEN": DISPATCH})
        pids = [(await call(host.app, "POST", "/v1/processes", MODULO, SPEC, user="alice"))[1]["process_id"] for _ in range(3)]
        await until(lambda: len(host.remote.waiting) == 3)
        assert list(host.remote.waiting) == pids
        for pid in pids:
            await host.kernel.cancel(pid)
        host.close()
    asyncio.run(go())


def test_the_endpoint_survives_the_cache_counters_techne_reports(tmp_path):
    async def go():
        host = build_host(queue_config(tmp_path, 30), environ={"PRAXIS_DISPATCH_TOKEN": DISPATCH})
        _, body = await call(host.app, "POST", "/v1/processes", MODULO, SPEC, user="alice")
        host.kernel.usage.record(body["process_id"], "attempt", "turn-1", {
            "tokens": 10, "tool_calls": 1, "cache_read_input_tokens": 4000, "cache_creation_input_tokens": 20})
        for _ in range(2):
            status, metrics = await scrape(host.app, OPS)
            assert status == 200
            assert metrics["praxis_usage_cache_read_input_tokens_total"] == 4000
            assert metrics["praxis_usage_cache_creation_input_tokens_total"] == 20
            assert "praxis_dispatch_queue_pending" in metrics
        await until(lambda: host.remote.waiting)
        await host.kernel.cancel(body["process_id"])
        host.close()
    asyncio.run(go())


class Gated(Delegating):
    """Also holds a run back until the test opens its gate."""

    def __init__(self):
        super().__init__()
        self.gates, self.order = {}, []

    async def _run(self, request):
        name = request.spec.inputs["name"]
        self.order.append(name)
        if name in self.gates:
            await self.gates[name].wait()
        return await super()._run(request)


def test_a_running_process_gets_the_child_it_asks_for_and_the_child_goes_first(tmp_path):
    async def go():
        holder = {}
        lazy = type("Lazy", (), {"request": lambda self, *a: holder["node"].request(*a)})()
        host = build_host(queue_config(tmp_path, 30), environ={"PRAXIS_DISPATCH_TOKEN": DISPATCH},
                          remote_transports={"worker-1": lazy})
        worker = HostWorker(worker_config(tmp_path), {"PRAXIS_WORKER_TOKEN": REGISTRATION},
                            registry=ASGIJSON(host.app, REGISTRATION))
        gated = Gated()
        gated.gates = {"parent": asyncio.Event(), "other": asyncio.Event()}
        worker.executors = {"remote": gated}
        await worker.register()
        holder["node"] = ASGIJSON(worker.app(), DISPATCH)
        await worker.heartbeat()

        async def submit(name, **inputs):
            spec = {"objective": name, "executor": "remote", "inputs": {"name": name, **inputs}}
            status, body = await call(host.app, "POST", "/v1/processes", MODULO, spec, user="alice")
            assert status == 202, body
            return body["process_id"]

        parent = await submit("parent", child={"objective": "look at it", "inputs": {"name": "child"}})
        await submit("other")
        await until(lambda: len(gated.order) == 2)                 # both places of the worker are taken
        later = await submit("later")
        await until(lambda: later in host.remote.waiting)
        gated.gates["parent"].set()
        await until(lambda: len(host.remote.waiting) == 2)         # the child waits as well
        gated.gates["other"].set()
        outcome = await asyncio.wait_for(host.remote.tasks[parent], 30)
        reply = json.loads(outcome.stdout)
        assert (reply["state"], reply["approved"]) == ("completed", True), reply
        await until(lambda: "later" in gated.order)
        assert gated.order[2:] == ["child", "later"]
        assert not host.remote.children
        status, view = await call(host.app, "GET", f"/v1/processes/{parent}", MODULO, user="alice")
        assert view["children"] == [reply["child_id"]]
        status, view = await call(host.app, "GET", f"/v1/processes/{reply['child_id']}", MODULO, user="alice")
        assert (status, view["state"], view["parent_id"]) == (200, "completed", parent)
        await asyncio.gather(*host.remote.tasks.values())
        await worker.stop()
        host.close()
    asyncio.run(go())
