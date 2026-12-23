"""Graphs, receipts, global events, compensation and the worker listener through the host."""

import asyncio
import base64
import importlib.util
import json
import os
from pathlib import Path
import shutil
import signal
import socket
import ssl
import subprocess
import sys
import threading
import time

import pytest

from asgi_server import serving
from praxis.client import Client, ClientAPIError
from praxis.client.http import ClientHTTPTransport
from praxis.client.sync import SyncClient
from praxis.host.app import Listener, build_host, listener_ssl_context
from praxis.host.config import HostConfigError
from praxis.kernel import receipts
from praxis.kernel.spec import ProcessSpec
from test_effect_compensation import git
from test_host_controller import mint
from test_host_effects import by_kind, MODULO, REVIEW, call, host_config, proposal

needs_openssl = pytest.mark.skipif(shutil.which("openssl") is None, reason="needs openssl")


def node(name, code="from pathlib import Path; Path('output').write_text('x')", authority=None, **extra):
    return {"node_id": name, "authority": {"fs_stage_write": ["."]} if authority is None else authority, "spec": {
        "objective": name, "executor": "local", "inputs": {"argv": [sys.executable, "-c", code]},
        "contract": {"required_outputs": ["output"]}}, **extra}


def graph(*nodes, edges=()):
    return {"schema": "praxis.process-graph", "schema_version": 2, "nodes": list(nodes),
            "dependencies": [{"prerequisite": a, "dependent": b} for a, b in edges]}


async def settle(host, pids):
    while any(host.kernel.processes[p].state.value in ("pending", "running") for p in pids):
        await asyncio.sleep(0.01)
    await asyncio.gather(*(host.kernel.tasks[p] for p in pids if p in host.kernel.tasks))


def test_a_graph_runs_in_order_publishes_and_yields_receipts(tmp_path):
    async def run():
        host = build_host(host_config(tmp_path))
        document = graph(node("a"), node("b"), edges=[("a", "b")])
        status, body = await call(host.app, "POST", "/v1/graphs", MODULO, document, user="alice")
        assert status == 202 and set(body["nodes"]) == {"a", "b"} and body["started"] == [body["nodes"]["a"]]
        await settle(host, body["nodes"].values())
        status, view = await call(host.app, "GET", f"/v1/graphs/{body['graph_id']}", MODULO, user="alice")
        assert status == 200 and {n["state"] for n in view["nodes"].values()} == {"completed"}
        assert (tmp_path / "data/canonical" / body["graph_id"] / "b").is_dir()
        assert (await call(host.app, "GET", f"/v1/graphs/{body['graph_id']}", MODULO, user="bob"))[0] == 404
        pid = body["nodes"]["b"]
        status, receipt = await call(host.app, "GET", f"/v1/processes/{pid}/receipt", MODULO, user="alice")
        assert status == 200 and receipt == (await call(host.app, "GET", f"/v1/processes/{pid}/receipt", MODULO, user="alice"))[1]
        key = base64.b64decode((await call(host.app, "GET", "/v1/receipt-key", MODULO))[1]["public_key"])
        assert receipts.verify(receipt, key)
        assert receipt["generation"] == 1 and receipt["canonical_revision"] and receipt["verification"]["approved"] is True
        import hashlib
        assert receipt["artifacts"] == [{"path": "output", "sha256": hashlib.sha256(b"x").hexdigest(), "bytes": 1}]
        for change in ({"state": "failed"}, {"artifacts": []}, {"extra": 1}, {"schema_version": 1}, {"process_id": "other"}):
            assert not receipts.verify({**receipt, **change}, key)
        assert not receipts.verify(receipt, receipts.ReceiptSigner(b"x" * 32).public_key)
        assert (await call(host.app, "GET", f"/v1/processes/{pid}/receipt", MODULO, user="bob"))[0] == 403
        assert (tmp_path / "data/receipt.key").stat().st_mode & 0o777 == 0o600
        host.close()
        host = build_host(host_config(tmp_path))  # the journal alone gives the same receipt
        assert (await call(host.app, "GET", f"/v1/processes/{pid}/receipt", MODULO, user="alice"))[1] == receipt
        host.close()
    asyncio.run(run())


def test_a_rejected_node_never_starts_its_dependent(tmp_path):
    async def run():
        host = build_host(host_config(tmp_path))
        _, body = await call(host.app, "POST", "/v1/graphs", MODULO, graph(node("a", "pass"), node("b"), edges=[("a", "b")]))
        a, b = body["nodes"]["a"], body["nodes"]["b"]
        await settle(host, [a])
        await asyncio.sleep(0.1)
        assert host.kernel.processes[a].state.value == "failed" and b not in host.kernel.tasks
        assert not any(e.type == "executor.invoked" for e in host.kernel.events if e.process_id == b)
        assert (tmp_path / "data/workspaces/quarantine" / host.kernel.processes[a].attempt_id / "report.json").exists()
        host.close()
    asyncio.run(run())


def test_a_graph_is_admitted_once_whole_or_not_at_all(tmp_path, monkeypatch):
    async def run():
        host = build_host(host_config(tmp_path))
        document = graph(node("a"), node("b"))
        first = await host.control.submit_graph(document, "k", "modulo")
        again = await host.control.submit_graph(document, "k", "modulo")
        assert again["duplicate"] and again["nodes"] == first["nodes"]
        await settle(host, first["nodes"].values())
        before, cursor = set(host.kernel.processes), host.store.max_cursor()
        create = host.control.graphs.graphs.create
        monkeypatch.setattr(host.control.graphs.graphs, "create", lambda *a: (_ for _ in ()).throw(RuntimeError("disk")))
        with pytest.raises(RuntimeError):
            await host.control.submit_graph(document, None, "modulo")
        assert set(host.kernel.processes) == before == set(host.store.list_processes()) and host.store.max_cursor() == cursor
        assert {c.recipient for c in host.authority.grants.values()} <= before
        monkeypatch.setattr(host.control.graphs.graphs, "create", create)
        assert (await host.control.submit_graph(document, None, "modulo"))["duplicate"] is False
        await settle(host, set(host.kernel.processes))
        host.close()
    asyncio.run(run())


BASE = node("a")


@pytest.mark.parametrize("document,code,path", [
    ({**graph(BASE), "extra": 1}, "unknown_field", "graph.extra"),
    (graph({**BASE, "priority": 1}), "unknown_field", "nodes[0].priority"),
    ({**graph(BASE), "schema_version": 3}, "unsupported_version", "graph.schema_version"),
    ({**graph(BASE), "schema": "other"}, "unknown_schema", "graph.schema"),
    (graph(BASE, BASE), "duplicate_node", "graph.nodes"),
    (graph({**BASE, "spec": {**BASE["spec"], "contract": {}}}), "contract_required", "nodes[0].spec.contract"),
    (graph({**BASE, "spec": {**BASE["spec"], "nope": 1}}), "invalid_spec", "nodes[0].spec.schema"),
    (graph({**BASE, "spec": {**BASE["spec"], "executor": "gpu"}}), "unknown_executor", "nodes.a.spec.executor"),
    (graph(node("a"), node("b"), edges=[("a", "b"), ("b", "a")]), "dependency_cycle", "graph.dependencies"),
    (graph(node("a"), edges=[("a", "zz")]), "unknown_node", "dependencies[0]"),
    (graph(node("a", delegated_by="b"), node("b", delegated_by="a")), "delegation_cycle", "nodes.a.delegated_by"),
    (graph(node("a", authority={"net_egress_fqdns": ["evil.org"]})), "authority_escalation", "nodes.a.authority.net_egress_fqdns"),
    (graph(node("a", authority={"fs_stage_write": ["out"]}), node("b", delegated_by="a")), "authority_escalation", "nodes.b.authority.fs_stage_write"),
    (graph(node("a", authority={"root": True})), "unknown_field", "nodes[0].authority.root"),
])
def test_a_bad_graph_is_refused_with_a_stable_code_and_leaves_nothing(tmp_path, document, code, path):
    async def run():
        host = build_host(host_config(tmp_path))
        status, body = await call(host.app, "POST", "/v1/graphs", MODULO, document)
        assert (status, body["error"]["code"], body["error"]["details"]) == (422, code, {"path": path})
        assert host.kernel.processes == {} and host.store.max_cursor() == 0
        host.close()
    asyncio.run(run())


def test_the_ceiling_of_the_host_can_be_raised_and_reloaded(tmp_path):
    async def run():
        host = build_host(host_config(tmp_path))
        document = graph(node("a", authority={"fs_stage_write": ["output"], "cpu_sec": 5, "net_egress_fqdns": ["api.example.com"]}))
        assert (await call(host.app, "POST", "/v1/graphs", MODULO, document))[0] == 422
        wider = {"fs_stage_write": ["."], "net_egress_fqdns": ["*.example.com"], "cpu_sec": 60}
        assert host.reload(host_config(tmp_path, authority=wider)) == ["authority ceiling"]
        status, body = await call(host.app, "POST", "/v1/graphs", MODULO, document)
        assert status == 202
        await settle(host, body["nodes"].values())
        assert host.kernel.processes[body["nodes"]["a"]].state.value == "completed"
        host.close()
        with pytest.raises(HostConfigError):
            host_config(tmp_path, authority={"fs_read": ["relative"]})
        with pytest.raises(HostConfigError):
            host_config(tmp_path, sandbox={"memory_mb": 1})
    asyncio.run(run())


def test_global_events_show_only_what_the_caller_may_see_and_resume(tmp_path):
    async def run():
        host = build_host(host_config(tmp_path))
        pids = {}
        async with serving(host.app) as port:
            def client(user):
                return Client(ClientHTTPTransport(f"http://127.0.0.1:{port}", headers={
                    "Authorization": f"Bearer {MODULO}", "X-Praxis-On-Behalf-Of": user}))
            for user in ("alice", "bob", "alice"):
                done = await client(user).submit(ProcessSpec.from_json(json.dumps(node("x")["spec"])))
                pids.setdefault(user, []).append(done.process_id)
                await host.kernel.tasks[done.process_id]
            expected = [(e.cursor, e.event.event_id) for e in host.store.read_events() if e.event.process_id in pids["alice"]]
            seen, cursor = [], 0
            while len(seen) < len(expected):  # the connection breaks after every third event
                stream = client("alice").all_events(after=cursor)
                for _ in range(min(3, len(expected) - len(seen))):
                    entry = await anext(stream)
                    seen.append((entry.cursor, entry.event.event_id))
                    cursor = entry.cursor
                host_task = asyncio.create_task(stream.aclose())
                await host_task
            assert seen == expected
            with pytest.raises(ClientAPIError) as caught:
                await anext(client("alice").all_events(after=10**9))
            assert caught.value.status == 409
        host.close()
    asyncio.run(run())


def test_compensation_through_the_host_follows_the_approval_policy(tmp_path):
    async def run():
        repo = tmp_path / "repo"
        repo.mkdir()
        git(repo, "init", "-q")
        (repo / "base").write_text("1")
        git(repo, "add", "-A")
        git(repo, "commit", "-qm", "base")
        rules = [{"kind": "git_commit", "target": "main", "policy": "human", "approvers": ["review/bob"]}]
        effects = [{"kind": "git_commit", "adapter": "git", "repositories": {"main": str(repo)}}]
        host = build_host(host_config(tmp_path, rules, effects=effects))
        raw = proposal("git_commit", "main", {"message": "add", "expected_head": git(repo, "rev-parse", "HEAD")})
        code = f"from pathlib import Path; Path('.praxis/effects').mkdir(parents=True); Path('.praxis/effects/1.json').write_text({raw!r}); Path('output').write_text('x')"
        _, body = await call(host.app, "POST", "/v1/processes", MODULO, node("a", code)["spec"], user="alice")
        pid = body["process_id"]
        await host.kernel.tasks[pid]
        attempt = host.kernel.processes[pid].attempt_id
        effect = host.control.effects.pending()[0]
        (repo / "new").write_text("2")
        async with serving(host.app) as port:
            def client(token, user):
                return Client(ClientHTTPTransport(f"http://127.0.0.1:{port}", headers={
                    "Authorization": f"Bearer {token}", "X-Praxis-On-Behalf-Of": user}))
            approved = await client(REVIEW, "bob").approve_effect(pid, attempt, effect.effect_id, effect.version, reason="fine")
            assert approved["status"] == "approved"
            alice = client(MODULO, "alice")
            assert (await alice.apply_effect(pid, attempt, effect.effect_id, approved["version"])).applied
            version = approved["version"] + 2
            with pytest.raises(ClientAPIError) as caught:
                await alice.compensate_effect(pid, attempt, effect.effect_id, version, reason="oops")
            assert (caught.value.status, caught.value.code) == (403, "approver_not_authorized")
        status, body = await call(host.app, "POST", f"/v1/processes/{pid}/effects/{effect.effect_id}/compensate", MODULO,
                                  {"attempt_id": attempt, "version": version}, user="alice")
        assert (status, body["error"]["code"]) == (422, "reason_required")
        receipt = await host.control.effects.compensate(effect.effect_id, version, actor="review/bob", reason="wrong file")
        assert receipt.applied and not (repo / "new").exists()
        host.close()
    asyncio.run(run())


@pytest.mark.parametrize("escalated", [False, True])
def test_who_undoes_what_an_auto_rule_let_through(tmp_path, escalated):
    """With its proofs there, a publisher may. Without them people decided, and only they may."""
    async def run():
        repo = tmp_path / "repo"
        repo.mkdir()
        git(repo, "init", "-q")
        (repo / "base").write_text("1")
        git(repo, "add", "-A")
        git(repo, "commit", "-qm", "base")
        rule = {"kind": "git_commit", "target": "main", "policy": "auto"}
        extra = {"effects": [{"kind": "git_commit", "adapter": "git", "repositories": {"main": str(repo)}}]}
        if escalated:
            rule |= {"proofs": ["Fencing"], "escalate_to": ["modulo/alice"]}
            extra["logos"] = {"base_url": "http://127.0.0.1:8300", "token_env": "PRAXIS_LOGOS_TOKEN"}
        host = build_host(host_config(tmp_path, [rule], **extra), environ={"PRAXIS_LOGOS_TOKEN": "t" * 40})
        raw = proposal("git_commit", "main", {"message": "add", "expected_head": git(repo, "rev-parse", "HEAD")})
        code = f"from pathlib import Path; Path('.praxis/effects').mkdir(parents=True); Path('.praxis/effects/1.json').write_text({raw!r}); Path('output').write_text('x')"
        _, body = await call(host.app, "POST", "/v1/processes", MODULO, node("a", code)["spec"], user="alice")
        pid = body["process_id"]
        await host.kernel.tasks[pid]
        attempt = host.kernel.processes[pid].attempt_id
        effect = host.control.effects.pending()[0] if escalated else by_kind(host, pid)["git_commit"]
        effect = effect if escalated else host.control.effects.load(effect["effect_id"])
        (repo / "new").write_text("2")
        base = f"/v1/processes/{pid}"
        if escalated:
            assert effect.status.value == "proposed"
            status, _ = await call(host.app, "POST", f"{base}/approvals", MODULO, {
                "effect_id": effect.effect_id, "version": effect.version, "attempt_id": attempt, "approved": True, "reason": "read it"}, user="alice")
            assert status == 200
        approved = host.control.effects.load(effect.effect_id)
        assert (await host.control.effects.apply(effect.effect_id, approved.version)).applied
        undo = {"attempt_id": attempt, "version": host.control.effects.load(effect.effect_id).version, "reason": "wrong"}
        if escalated:
            assert host.control.compensation_actor(approved, "modulo/carol") == "modulo/carol"
            with pytest.raises(PermissionError):
                await host.control.effects.compensate(effect.effect_id, undo["version"], actor="modulo/carol", reason="x")
        status, body = await call(host.app, "POST", f"{base}/effects/{effect.effect_id}/compensate", MODULO, undo, user="alice")
        assert (status, body.get("error")) == (200, None) and not (repo / "new").exists()
        host.close()
    asyncio.run(run())


def workers(**extra):
    return {"remote": {"leased_executors": ["pool"], "workers": [{"id": "w1", "token_sha256": "0" * 64}]}, **extra}


def test_with_a_worker_listener_clients_find_only_a_pointer_to_the_worker_api(tmp_path):
    async def run():
        host = build_host(host_config(tmp_path, **workers(worker_server={"port": 9444})), environ={})
        assert host.worker_app is not None and host.app.workers is None
        status, body = await call(host.app, "POST", "/v1/worker", MODULO, {})
        assert (status, body["error"]) == (421, {"code": "worker_api_moved", "details": {"port": 9444}})
        status, body = await call(host.worker_app, "GET", "/v1/health", MODULO)
        assert (status, body["error"]["code"]) == (409, "worker_route_not_found")
        host.close()
    asyncio.run(run())


@pytest.mark.parametrize("extra,field", [
    ({"worker_server": {"port": 9444}}, "worker_server"),
    (workers(worker_server={"port": 8443}), "worker_server.port"),
    (workers(worker_server={"host": "0.0.0.0", "port": 9444}), "worker_server.host"),
    (workers(worker_server={"port": 9444, "tls_client_ca": "/x"}), "worker_server.tls_client_ca"),
])
def test_the_worker_listener_has_the_same_rules_as_the_first(tmp_path, extra, field):
    with pytest.raises(HostConfigError) as caught:
        host_config(tmp_path, **extra)
    assert caught.value.field == field


def tls(tmp_path, port, name, ca):
    return {"host": "127.0.0.1", "port": port, "tls_certfile": str(tmp_path / f"{name}.pem"),
            "tls_keyfile": str(tmp_path / f"{name}.key"), "tls_client_ca": str(tmp_path / ca)}


@needs_openssl
def test_a_reload_renews_both_listeners_and_keeps_trusted_streams(tmp_path):
    mint(tmp_path)

    def config(name, ca):
        return host_config(tmp_path, **workers(server=tls(tmp_path, 8443, name, ca), worker_server=tls(tmp_path, 9444, name, ca)))

    async def run():
        host = build_host(config("server", "both.pem"), environ={})
        contexts = [listener_ssl_context(s) for s in (host.config.server, host.config.worker_server)]
        host.server_ssl = contexts[0]
        open_streams = [[], []]
        host.connections = lambda: open_streams[0]
        host.worker_listener = Listener(contexts[1], lambda: open_streams[1])

        async def hold(kept, reader, writer):
            kept.append(writer.transport)
            while data := await reader.read(10):
                writer.write(data)
        servers = [await asyncio.start_server(lambda r, w, k=kept: hold(k, r, w), "127.0.0.1", 0, ssl=ctx)
                   for kept, ctx in zip(open_streams, contexts)]

        async def connect(server, who):
            ctx = ssl.create_default_context(cafile=str(tmp_path / "ca1.pem"))
            ctx.load_cert_chain(tmp_path / f"{who}.pem", tmp_path / f"{who}.key")
            return await asyncio.open_connection(*server.sockets[0].getsockname(), ssl=ctx)

        async def echoes(stream):
            stream[1].write(b"hi")
            return await stream[0].read(2) == b"hi"

        def subject(stream):
            return dict(i[0] for i in stream[1].get_extra_info("peercert")["subject"])["commonName"]
        before = [(await connect(s, "alice"), await connect(s, "bob")) for s in servers]
        for alice, bob in before:
            assert await echoes(alice) and await echoes(bob) and subject(alice) == "server"
        shutil.copy(tmp_path / "alice.pem", tmp_path / "next.pem")
        shutil.copy(tmp_path / "alice.key", tmp_path / "next.key")
        changes = host.reload(config("next", "ca1.pem"))
        assert "server certificate" in changes and "worker server certificate" in changes
        for server, (alice, bob) in zip(servers, before):
            assert await echoes(alice)
            assert await bob[0].read(1) == b""
            fresh = await connect(server, "alice")
            assert await echoes(fresh) and subject(fresh) == "alice"
        for server in servers:
            server.close()
        for alice, bob in before:
            alice[1].close()
        host.close()
    asyncio.run(run())


@needs_openssl
@pytest.mark.skipif(importlib.util.find_spec("uvicorn") is None, reason="needs uvicorn")
def test_serve_opens_both_listeners_and_reloads_on_sighup(tmp_path):
    mint(tmp_path)
    ports = []
    for _ in range(2):
        with socket.create_server(("127.0.0.1", 0)) as probe:
            ports.append(probe.getsockname()[1])

    def write(name):
        from praxis.host.auth import token_digest
        text = f'data_dir = "{tmp_path / "data"}"\nexecutors = ["fake"]\n[[clients]]\nid = "ops"\ntoken_sha256 = "{token_digest(MODULO)}"\nroles = ["admin"]\n'
        for table, port in zip(("server", "worker_server"), ports):
            text += f"[{table}]\n" + "".join(f"{k} = {json.dumps(v)}\n" for k, v in tls(tmp_path, port, name, "ca1.pem").items())
        text += '[remote]\nleased_executors = ["pool"]\n[[remote.workers]]\nid = "w1"\ntoken_sha256 = "' + "0" * 64 + '"\n'
        (tmp_path / "host.toml").write_text(text)

    def name_at(port):
        ctx = ssl.create_default_context(cafile=str(tmp_path / "ca1.pem"))
        ctx.load_cert_chain(tmp_path / "alice.pem", tmp_path / "alice.key")
        with socket.create_connection(("127.0.0.1", port), 5) as raw, ctx.wrap_socket(raw, server_hostname="127.0.0.1") as wrapped:
            return dict(i[0] for i in wrapped.getpeercert()["subject"])["commonName"]

    def until(expected):
        deadline = time.monotonic() + 20
        while time.monotonic() < deadline:
            try:
                if [name_at(p) for p in ports] == [expected] * 2:
                    return True
            except OSError:
                pass
            time.sleep(0.05)
        return False
    write("server")
    proc = subprocess.Popen([sys.executable, "-m", "praxis.host", "serve", "--config", str(tmp_path / "host.toml")], env=dict(os.environ))
    try:
        assert until("server")
        ctx = ssl.create_default_context(cafile=str(tmp_path / "ca1.pem"))
        ctx.load_cert_chain(tmp_path / "alice.pem", tmp_path / "alice.key")
        client = SyncClient(f"https://127.0.0.1:{ports[0]}", headers={"Authorization": f"Bearer {MODULO}"}, ssl_context=ctx)
        stream = client.all_events()
        got = []
        reader = threading.Thread(target=lambda: got.append(next(stream)))
        reader.start()
        time.sleep(0.3)
        write("alice")
        proc.send_signal(signal.SIGHUP)
        assert until("alice")
        client.submit(ProcessSpec("t", "fake"))
        reader.join(10)
        assert got and got[0].event.type == "process.created"  # the stream opened before the reload still delivers
        stream.close()  # the server waits for open streams before it exits
        proc.send_signal(signal.SIGTERM)
        assert proc.wait(20) in (0, -signal.SIGTERM)
    finally:
        proc.kill()
        proc.wait()


def test_the_sync_client_and_the_command_line(tmp_path, capsys, monkeypatch):
    from praxis.cli import main
    home = tmp_path / "home"
    assert main(["init", str(home)]) == 0
    assert (home / "praxis.token").stat().st_mode & 0o777 == 0o600
    assert main(["init", str(home)]) == 2 and "not changed" in capsys.readouterr().err
    from praxis.host.config import load_host_config
    host = build_host(load_host_config(home / "praxis.toml"))
    ready = threading.Event()
    where = {}

    def serve():
        async def body():
            where["stop"] = asyncio.Event()
            where["loop"] = asyncio.get_running_loop()
            async with serving(host.app) as port:
                where["port"] = port
                ready.set()
                await where["stop"].wait()
        asyncio.run(body())
    thread = threading.Thread(target=serve)
    thread.start()
    try:
        assert ready.wait(10)
        monkeypatch.setenv("PRAXIS_URL", f"http://127.0.0.1:{where['port']}")
        token = ["--token-file", str(home / "praxis.token")]
        (tmp_path / "one.json").write_text(json.dumps(node("a")["spec"]))
        (tmp_path / "graph.json").write_text(json.dumps(graph(node("a"))))

        def out(*args):
            code = main([*args])
            return code, capsys.readouterr()
        code, text = out("submit", str(tmp_path / "one.json"), "--key", "k", *token)
        pid = json.loads(text.out)["process_id"]
        assert code == 0 and json.loads(out("submit", str(tmp_path / "one.json"), "--key", "k", *token)[1].out)["duplicate"] is True
        lines = [json.loads(line) for line in out("events", pid, *token)[1].out.splitlines()]  # ends with the process
        assert "process.result" in [line["event"]["type"] for line in lines]
        assert json.loads(out("inspect", pid, *token)[1].out)["state"] == "completed"
        client = SyncClient(os.environ["PRAXIS_URL"], headers={"Authorization": "Bearer " + (home / "praxis.token").read_text().strip()})
        receipt = json.loads(out("inspect", pid, "--receipt", *token)[1].out)
        assert receipts.verify(receipt, base64.b64decode(client.receipt_key()["public_key"])) and client.receipt(pid) == receipt
        made = json.loads(out("submit", str(tmp_path / "graph.json"), *token)[1].out)
        assert client.graph(made["graph_id"])["graph_id"] == made["graph_id"]
        assert [e.cursor for e, _ in zip(client.all_events(), range(3))] == [1, 2, 3]
        assert list(client.events(pid, after=lines[-2]["cursor"]))[0].cursor == lines[-1]["cursor"]
        code, text = out("inspect", "missing", *token)
        assert code == 2 and "process_not_found" in text.err
        monkeypatch.delenv("PRAXIS_URL")
        assert out("inspect", pid, *token)[0] == 2
        while any(p.state.value in ("pending", "running") for p in host.kernel.processes.values()):
            time.sleep(0.01)
    finally:
        where["loop"].call_soon_threadsafe(where["stop"].set)
        thread.join(20)
        host.close()


def test_run_and_doctor(tmp_path, capsys):
    from praxis.cli import main
    path = tmp_path / "spec.json"
    path.write_text(json.dumps(node("a")["spec"]))
    assert main(["run", str(path), "--data-dir", str(tmp_path / "d"), "--canonical", str(tmp_path / "c")]) == 0
    assert json.loads(capsys.readouterr().out)["verification"]["approved"] is True
    from praxis.workspaces.transaction import CanonicalDirectory
    assert (CanonicalDirectory.open(tmp_path / "c").path / "output").read_text() == "x"
    path.write_text(json.dumps(node("a", "pass")["spec"]))
    assert main(["run", str(path)]) == 1
    path.write_text("[]")
    assert main(["run", str(path)]) == 2
    capsys.readouterr()
    assert main(["doctor", "--data-dir", str(tmp_path / "d")]) == 0
    assert "intact, layout 3" in capsys.readouterr().out
    assert main(["doctor", "--data-dir", str(tmp_path)]) == 1
    assert Path(tmp_path / "runtime.db").exists() is False
