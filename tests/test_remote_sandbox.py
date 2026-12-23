"""The sandbox of a remote worker: its own limits, and a way out whose connections the host journals."""

import asyncio
import hashlib

import pytest

from praxis.executors import egress as egress_module
from praxis.executors.egress import EgressProxy
from praxis.host.app import build_host
from praxis.host.remote import HostWorker, RemoteConfigError, parse_worker_config
from praxis.remote import heartbeat
from praxis.remote.egress import check_report
from praxis.transport.http import TransportError
from test_host_effects import MODULO, call, host_config
from test_host_remote import ASGIJSON
from test_host_v2 import graph, node, settle
from test_sandbox_limits_egress import CLIENT, LIMITS

REGISTRATION, DISPATCH = "r" * 48, "d" * 48
PROBE = CLIENT + "\nfrom pathlib import Path\nPath('output').write_text('x')\n"


async def start(tmp_path, lease):
    entry = {"id": "w", "token_sha256": hashlib.sha256(REGISTRATION.encode()).hexdigest()}
    remote = {"leased_executors": ["pool"], "lease_seconds": 5, "workers": [entry]} if lease else {
        "executors": ["pool"], "dispatch_token_env": "D", "workers": [{**entry, "url": "http://127.0.0.1:9443"}]}
    holder = {}
    lazy = type("Lazy", (), {"request": lambda self, *a: holder["node"].request(*a)})()
    host = build_host(host_config(tmp_path, remote=remote, authority={"fs_stage_write": ["."], "net_egress_fqdns": ["api.test"]}),
                      environ={"D": DISPATCH}, remote_transports={"w": lazy})
    worker = HostWorker(parse_worker_config({
        "worker_id": "w", "data_dir": str(tmp_path / "w"), "registry_url": "http://127.0.0.1:1", "registration_token_env": "R",
        "executors": {"pool": "local"}, "sandbox": {"cpu_seconds": 7, "memory_mb": 2048, "open_files": 99}, "heartbeat_seconds": 0.1,
        **({"lease": True} if lease else {"dispatch_token_sha256": hashlib.sha256(DISPATCH.encode()).hexdigest()}),
    }), {"R": REGISTRATION}, registry=ASGIJSON(host.app, REGISTRATION))
    await worker.register()
    worker.start_heartbeats()
    await asyncio.sleep(0.05)
    task = None
    if lease:
        task = asyncio.create_task(worker.run_leases())
    else:
        holder["node"] = ASGIJSON(worker.app(), DISPATCH)

    async def stop():
        if task is not None:
            task.cancel()
            await asyncio.gather(task, return_exceptions=True)
        await worker.stop()
        host.close()
    return host, stop


async def run_node(host, code, authority, env=None):
    item = node("a", code, {"fs_stage_write": ["."], **authority})
    item["spec"].update(executor="pool", environment=env or {})
    status, body = await call(host.app, "POST", "/v1/graphs", MODULO, graph(item))
    assert status == 202, body
    pid = body["nodes"]["a"]
    async with asyncio.timeout(30):
        await settle(host, [pid])
        while pid in host.remote.tasks and not host.remote.tasks[pid].done():
            await asyncio.sleep(0.01)
    return pid, host.kernel.results[pid]


@pytest.mark.parametrize("lease", [False, True])
def test_a_granted_host_is_reachable_from_a_worker_and_the_host_journals_it(tmp_path, monkeypatch, lease):
    async def run():
        async def echo(reader, writer):
            writer.write(b"pong:" + await reader.read(100))
            await writer.drain()
            writer.close()
        upstream = await asyncio.start_server(echo, "127.0.0.1", 0)
        port = upstream.sockets[0].getsockname()[1]
        original = EgressProxy.__init__
        monkeypatch.setattr(EgressProxy, "__init__", lambda self, allows, record: original(self, allows, record, frozenset({port})))
        monkeypatch.setattr(egress_module, "_reachable", lambda host, address: True)

        async def names(host, port_, **kwargs):
            return [(2, 1, 6, "", ("127.0.0.1", port_))]
        monkeypatch.setattr(asyncio.get_running_loop(), "getaddrinfo", names)
        host, stop = await start(tmp_path, lease)
        env = {"TARGETS": f"api.test:{port} evil.test:{port}"}
        pid, result = await run_node(host, PROBE, {"net_egress_fqdns": ["api.test"]}, env)
        lines = result.stdout.splitlines()
        assert lines[:2] == ["tcp closed udp closed", "dns closed"], result
        assert lines[2].endswith("pong:ping") and "egress_not_granted" in lines[3]
        reports = [e.payload for e in host.kernel.events if e.process_id == pid and e.type == "worker.egress"]
        assert [(p["egress"]["connection"], p["egress"]["target"]) for p in reports] == [
            ("egress.opened", f"api.test:{port}"), ("egress.refused", f"evil.test:{port}")]
        assert {(p["worker_id"], p["generation"]) for p in reports} == {("w", 1)}
        _, result = await run_node(host, PROBE, {}, env)
        assert result.stdout.splitlines()[-1] == "no proxy"
        upstream.close()
        await stop()
    asyncio.run(run())


@pytest.mark.parametrize("lease", [False, True])
def test_the_worker_sets_the_limits_of_its_sandbox(tmp_path, lease):
    async def run():
        host, stop = await start(tmp_path, lease)
        _, result = await run_node(host, LIMITS + "\nopen('output', 'w').write('x')", {})
        size = 2048 * 1024 * 1024
        assert result.stdout.strip() == f"(7, 7) ({size}, {size}) (99, 99) (0, 0)"
        await stop()
    asyncio.run(run())


def test_with_a_host_that_cannot_journal_connections_there_is_no_way_out(tmp_path, monkeypatch):
    monkeypatch.setattr(heartbeat, "_FEATURES", heartbeat._FEATURES - {"egress"})

    async def run():
        host, stop = await start(tmp_path, False)
        _, result = await run_node(host, PROBE, {"net_egress_fqdns": ["api.test"]}, {"TARGETS": "api.test:443"})
        assert result.stdout.splitlines()[-1] == "no proxy"
        await stop()
    asyncio.run(run())


def test_a_repeated_report_is_journaled_once(tmp_path):
    async def run():
        from test_leases import Hand, config, submitted
        host = build_host(config(tmp_path, 30), environ={})
        hand = await Hand(host, "w1", tmp_path).register()
        pid = await submitted(host)
        lease = await hand.claim()
        seen = [{"connection": "egress.opened", "target": f"h{n}:443", "address": "1.2.3.4"} for n in range(3)]
        for egress in (seen[:1], seen[:1], seen[:2], [], seen[:2]):
            await hand.call("renew", process_id=pid, generation=1, egress=egress)
        for bad in ("x", [{"connection": "process.result"}], [{**seen[0], "more": "x"}], seen * 1000):
            with pytest.raises(TransportError) as caught:
                await hand.call("renew", process_id=pid, generation=1, egress=bad)
            assert caught.value.status == 422
        await hand.call("complete", process_id=pid, generation=1, result=hand.result(lease, "x"), egress=seen)
        await host.kernel.tasks[pid]
        found = [e.payload["egress"]["target"] for e in host.kernel.events if e.type == "worker.egress"]
        assert found == ["h0:443", "h1:443", "h2:443"]
        host.close()
    asyncio.run(run())


def test_reports_and_configuration_are_checked(tmp_path):
    for bad in (None, {}, {"connection": "egress.opened", "target": 3}, {"connection": "egress.opened", "target": "x" * 301}):
        with pytest.raises(ValueError):
            check_report(bad)
    base = {"worker_id": "w", "data_dir": "/x", "registry_url": "http://127.0.0.1:1", "registration_token_env": "T",
            "executors": {"pool": "local"}, "lease": True}
    for sandbox in ({"memory_mb": 1}, {"disk": 1}, 3):
        with pytest.raises(RemoteConfigError):
            parse_worker_config({**base, "sandbox": sandbox})
