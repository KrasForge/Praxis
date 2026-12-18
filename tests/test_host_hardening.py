"""Issue #320: worker auth before buffering, stream/client limits, fail-closed visibility, redaction, revocation and reload."""

import asyncio
import dataclasses
import logging

import pytest

from praxis.host.app import build_host, restart_key
from praxis.host.config import HostConfigError, parse_host_config
from praxis.host.remote import HostWorker
from praxis.observability.redaction import RedactingLogFilter, RedactionPolicy
from praxis.remote.asgi import WorkerApplication

from test_host import MODULO, OPS, as_user, call
from test_host_operations import limited_host
from test_host_remote import DISPATCH, REGISTRATION, host_config, worker_config


def test_worker_application_refuses_before_reading_the_body():
    reads = []

    class Never:
        async def rpc(self, data, credential):
            raise AssertionError("rpc must not run")

    async def go():
        async def receive():
            reads.append(1)
            return {"type": "http.request", "body": b"{" * 1024}

        sent = []

        async def send(message):
            sent.append(message)

        for headers in ([], [(b"authorization", b"Basic abc")], [(b"authorization", b"Bearer ")], [(b"authorization", b"\xff")]):
            sent.clear()
            await WorkerApplication(Never())({"type": "http", "method": "POST", "path": "/v1/worker", "headers": headers}, receive, send)
            assert sent[0]["status"] == 403
        assert reads == []
    asyncio.run(go())


def test_effect_event_streams_count_against_max_streams_and_skip_the_deadline(tmp_path):
    async def go():
        host, _ = limited_host(tmp_path, {"max_streams": 1, "request_timeout_seconds": 0.05, "exempt_admin": False})

        async def stream(stop):
            sent = []

            async def receive():
                await stop.wait()
                return {"type": "http.disconnect"}

            async def send(message):
                sent.append(message)
            await host.app({"type": "http", "method": "GET", "path": "/v1/effects/events", "query_string": b"",
                            "headers": [(b"authorization", b"Bearer " + OPS.encode())]}, receive, send)
            return sent[0]["status"]

        first_stop = asyncio.Event()
        first = asyncio.create_task(stream(first_stop))
        await asyncio.sleep(0.15)  # longer than the request deadline: a stream is not cut off with 503
        assert not first.done() and host.app.limiter.streams["ops"] == 1
        done = asyncio.Event()
        done.set()
        assert await stream(done) == 429
        first_stop.set()
        assert await first == 200
        assert host.app.limiter.streams == {} and host.app.limiter.client_streams == {}
        host.close()
    asyncio.run(go())


def test_delegating_clients_cannot_rotate_users_past_client_limits(tmp_path):
    async def go():
        host, _ = limited_host(tmp_path, {"submit_per_minute": 5, "client_submit_per_minute": 2, "client_max_streams": 1})
        spec = {"objective": "t", "executor": "fake"}
        assert (await call(host.app, "POST", "/v1/processes", MODULO, spec, as_user("alice")))[0] == 202
        assert (await call(host.app, "POST", "/v1/processes", MODULO, spec, as_user("bob")))[0] == 202
        status, body = await call(host.app, "POST", "/v1/processes", MODULO, spec, as_user("carol"))
        assert status == 429 and body["error"]["code"] == "rate_limited"
        limiter = host.app.limiter
        assert limiter.open_stream("modulo/alice", "modulo") is None
        assert limiter.open_stream("modulo/bob", "modulo").code == "stream_limited"
        limiter.close_stream("modulo/alice", "modulo")
        assert limiter.open_stream("modulo/bob", "modulo") is None
        await asyncio.gather(*host.kernel.tasks.values(), return_exceptions=True)
        host.close()
    asyncio.run(go())


def test_non_utf8_headers_are_unauthenticated_not_a_crash(tmp_path):
    async def go():
        host, _ = limited_host(tmp_path, {"requests_per_minute": 10})
        assert host.app.actor({"headers": [(b"authorization", b"Bearer \xff\xfe")]}) is None
        sent = []

        async def receive():
            return {"type": "http.request", "body": b""}

        async def send(message):
            sent.append(message)
        await host.app({"type": "http", "method": "GET", "path": "/v1/health",
                        "headers": [(b"x-praxis-on-behalf-of", b"\xff")]}, receive, send)
        assert sent[0]["status"] == 401
        host.close()
    asyncio.run(go())


def test_remote_dispatch_token_is_redacted_and_logs_pass_through_the_filter(tmp_path):
    redaction = RedactionPolicy()
    host = build_host(host_config(tmp_path), environ={"PRAXIS_DISPATCH_TOKEN": DISPATCH}, redaction=redaction)
    assert host.redaction is redaction
    assert redaction.clean(f"token={DISPATCH}") == "token=[REDACTED]"
    record = logging.LogRecord("praxis.host", logging.INFO, __file__, 1, "dispatching with %s", (DISPATCH,), None)
    RedactingLogFilter(redaction).filter(record)
    assert DISPATCH not in record.getMessage()
    host.close()


def test_revoked_worker_rejects_dispatches(tmp_path):
    worker = HostWorker(worker_config(tmp_path), {"PRAXIS_WORKER_TOKEN": REGISTRATION}, registry=object())
    assert worker._authenticate("Bearer " + DISPATCH)
    assert worker.redaction.clean(REGISTRATION) == "[REDACTED]"
    worker.revoked = True
    assert not worker._authenticate("Bearer " + DISPATCH)


@pytest.mark.parametrize("change", ["remote", "memory_path", "receipt_key_env"])
def test_reload_refuses_changes_to_remote_workers_and_noesis_memory(tmp_path, change):
    base = host_config(tmp_path)
    noesis = {"base_url": "https://noesis.example", "token_env": "NOESIS_TOKEN", "receipt_key_env": "RK"}
    raw = {
        "data_dir": base.data_dir, "executors": ["fake"],
        "clients": [{"id": "modulo", "token_sha256": "0" * 64, "roles": ["read"]}],
        "noesis": noesis,
    }
    config = parse_host_config(raw)
    if change == "remote":
        changed = dataclasses.replace(config, remote=base.remote)
    elif change == "memory_path":
        changed = parse_host_config({**raw, "noesis": {**noesis, "memory_path": "/memory/other"}})
    else:
        changed = parse_host_config({**raw, "noesis": {**noesis, "receipt_key_env": "OTHER_KEY"}})
    assert restart_key(changed) != restart_key(config)
    from test_host import Noesis
    host = build_host(config, noesis_transport=Noesis(), environ={"RK": "k" * 32})
    with pytest.raises(HostConfigError, match="require a restart"):
        host.reload(changed)
    host.close()
