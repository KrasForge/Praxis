"""Issue #297: praxis.host places processes on registered remote workers."""

import asyncio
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
    with pytest.raises(RemoteConfigError):
        worker_config(tmp_path, executors={"remote": "shell"})
    with pytest.raises(RemoteConfigError):
        worker_config(tmp_path, server={"host": "0.0.0.0"})             # non-loopback without TLS
    with pytest.raises(RemoteConfigError):
        HostWorker(worker_config(tmp_path), {"PRAXIS_WORKER_TOKEN": "short"})
    with pytest.raises(RemoteConfigError):
        build_host(host_config(tmp_path), environ={})                   # no dispatch token
