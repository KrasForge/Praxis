"""Issue #327: no per-attempt leaks, OrphanRecovery releases finished work, health/timeout/retention/TLS/delegation fixes."""

import asyncio
import hashlib
import subprocess
import threading

import pytest

from praxis.executors.codex import CodexExecutor
from praxis.executors.features import ExecutorFeatures
from praxis.executors.outcomes import OutcomeStatus
from praxis.executors.protocol import ExecutionRequest
from praxis.host.app import HostApplication, build_host, close_untrusted
from praxis.host.remote import HostWorker
from praxis.kernel.authority import Authority
from praxis.kernel.capabilities import Resource
from praxis.kernel.lifecycle import State
from praxis.kernel.runtime import Kernel
from praxis.kernel.spec import ProcessSpec
from praxis.remote.delegation import ChildDelegation, DelegationError
from praxis.remote.heartbeat import Heartbeats, WorkerCapabilities
from praxis.remote.placement import DistributedScheduler, WorkerPlacement, WorkerPlacementPolicy
from praxis.remote.recovery import OrphanRecovery
from praxis.remote.workers import WorkerRegistry
from praxis.storage.sqlite import SQLiteStore
from praxis.workspaces.local import LocalWorkspaces

from test_host_effects import MODULO, call
from test_host_remote import ASGIJSON, DISPATCH, REGISTRATION, SPEC, host_config, worker_config


def test_a_finished_remote_attempt_leaves_no_executor_task_or_open_database(tmp_path):
    async def go():
        holder = {}
        lazy = type("Lazy", (), {"request": lambda self, *a: holder["node"].request(*a)})()
        host = build_host(host_config(tmp_path), environ={"PRAXIS_DISPATCH_TOKEN": DISPATCH},
                          remote_transports={"worker-1": lazy})
        assert host.control.health.workers is host.remote.heartbeats
        worker = HostWorker(worker_config(tmp_path), {"PRAXIS_WORKER_TOKEN": REGISTRATION},
                            registry=ASGIJSON(host.app, REGISTRATION))
        await worker.register()
        holder["node"] = ASGIJSON(worker.app(), DISPATCH)
        assert await worker.heartbeat()
        status, body = await call(host.app, "POST", "/v1/processes", MODULO, SPEC, user="alice")
        task = host.remote.tasks[body["process_id"]]
        outcome = await asyncio.wait_for(task, 30)
        await asyncio.sleep(0)
        assert outcome.status is OutcomeStatus.COMPLETED
        assert not any(name.startswith("remote:") for name in host.kernel.executors)
        assert host.remote.scheduler.assignments == {}
        assert body["process_id"] not in host.remote.tasks
        assert worker.node.tasks == {} and worker.node.started == {}
        health = host.control.health.snapshot()
        assert health["workers"]["worker-1"]["status"] in ("healthy", "saturated")
        await worker.stop()
        assert worker.node.store.closed
        host.close()
    asyncio.run(go())


def test_shutdown_cancels_abandoned_background_requests(tmp_path):
    async def go():
        host = build_host(host_config(tmp_path), environ={"PRAXIS_DISPATCH_TOKEN": DISPATCH})
        app: HostApplication = host.app
        started = asyncio.Event()

        async def hang():
            started.set()
            await asyncio.sleep(3600)

        task = asyncio.create_task(hang())
        app.background.add(task)
        await started.wait()
        await app.shutdown()
        assert task.cancelled() and app.background == set()
        host.close()
    asyncio.run(go())


def test_periodic_retention_runs_off_the_event_loop():
    loop_thread = threading.get_ident()
    seen = []

    async def go():
        sweeper = asyncio.create_task(HostApplication.sweep_periodically(lambda: seen.append(threading.get_ident()), 0.01))
        while not seen:
            await asyncio.sleep(0.01)
        sweeper.cancel()
        await asyncio.gather(sweeper, return_exceptions=True)

    asyncio.run(go())
    assert seen and seen[0] != loop_thread


def _recovery_rig(tmp_path):
    store = SQLiteStore(tmp_path / "db")
    registry = WorkerRegistry(store, lambda token, worker: "owner")
    heartbeats = Heartbeats(registry, ttl_seconds=10, clock=lambda: 100.0)
    caps = WorkerCapabilities((ExecutorFeatures("fake"),), frozenset({"local"}), 1)
    registry.register("a", "boot", 1, "credential")
    heartbeats.heartbeat("a", 1, 1, caps, "credential")
    kernel = Kernel(store, LocalWorkspaces(tmp_path / "ws"), {}, authority=Authority(execution_defaults=frozenset({"fake"})))
    placement = WorkerPlacement(heartbeats)
    scheduler = DistributedScheduler(kernel, placement, lambda worker: None)
    return store, kernel, placement, scheduler


def test_detect_releases_finished_but_unfinalized_assignments(tmp_path):
    store, kernel, placement, scheduler = _recovery_rig(tmp_path)
    process = kernel.create(ProcessSpec("task", "fake"))
    placement.reserve(process, WorkerPlacementPolicy("fake"))
    kernel._move(process, State.RUNNING)
    kernel._move(process, State.COMPLETED)
    recovery = OrphanRecovery(scheduler)
    assert recovery.detect() == ()
    with store._transaction() as conn:
        assert conn.execute("SELECT state FROM worker_assignments").fetchall() == [("released",)]
    # Capacity is available again for the next process.
    nxt = kernel.create(ProcessSpec("next", "fake"))
    assert placement.reserve(nxt, WorkerPlacementPolicy("fake")).worker_id == "a"
    store.close()


def test_child_delegation_bounds_depth_and_fanout(tmp_path):
    async def go():
        store, kernel, placement, scheduler = _recovery_rig(tmp_path)
        delegation = ChildDelegation(scheduler, lambda pid: WorkerPlacementPolicy("fake"), max_depth=2, max_children=2)
        root = kernel.create(ProcessSpec("root", "fake"))
        child = kernel.create(ProcessSpec("child", "fake"), root.process_id)
        grandchild = kernel.create(ProcessSpec("grandchild", "fake"), child.process_id)
        kernel._move(grandchild, State.RUNNING)
        with pytest.raises(DelegationError, match="delegation_depth_exceeded"):
            await delegation.handle(grandchild.process_id, grandchild.attempt_id, "spawn", {"objective": "deeper"})
        kernel.create(ProcessSpec("sibling", "fake"), root.process_id)
        kernel._move(root, State.RUNNING)
        with pytest.raises(DelegationError, match="delegation_fanout_exceeded"):
            await delegation.handle(root.process_id, root.attempt_id, "spawn", {"objective": "third"})
        store.close()
    asyncio.run(go())


def test_codex_honours_the_request_timeout(tmp_path):
    async def go():
        provider = LocalWorkspaces(tmp_path / "ws")
        authority = Authority()
        authority.issue("p", Resource.EXECUTOR, frozenset({"execute"}), "codex")
        script = tmp_path / "slow-codex"
        script.write_text("#!/bin/sh\ncat >/dev/null\nsleep 30\n")
        script.chmod(0o755)
        executor = CodexExecutor(provider, authority, str(script), isolated_worker=True)
        handle = provider.create("p")
        request = ExecutionRequest("p", "a", ProcessSpec("t", "codex", inputs={"timeout": 0.2}),
                                   handle.workspace_id, provider.path_for(handle, "p"))
        assert (await executor.start(request)).applied
        outcome = await asyncio.wait_for(executor.collect_result("a"), 10)
        assert (outcome.status, outcome.reason) == (OutcomeStatus.TIMED_OUT, "deadline_exceeded")
    asyncio.run(go())


def _make_ca(directory, name):
    directory.mkdir()
    subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "1", "-subj", "/CN=shared-ca",
                    "-keyout", str(directory / "key.pem"), "-out", str(directory / "ca.pem")], check=True, capture_output=True)
    der = subprocess.run(["openssl", "x509", "-in", str(directory / "ca.pem"), "-outform", "DER"],
                         check=True, capture_output=True).stdout
    return directory / "ca.pem", der


def test_close_untrusted_compares_ca_fingerprints_not_subject_names(tmp_path):
    import ssl

    trusted_pem, trusted_der = _make_ca(tmp_path / "kept", "kept")
    _, impostor_der = _make_ca(tmp_path / "removed", "removed")  # same subject DN, different key
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_verify_locations(cafile=str(trusted_pem))

    class Conn:
        def __init__(self, anchor):
            self.anchor = anchor

        def get_verified_chain(self):
            return [b"leaf", self.anchor]

        def getpeercert(self):
            return {"issuer": ((("commonName", "shared-ca"),),)}

    class Transport:
        def __init__(self, anchor):
            self.conn, self.closed = Conn(anchor), False

        def get_extra_info(self, key):
            return self.conn

        def close(self):
            self.closed = True

    good, bad = Transport(trusted_der), Transport(impostor_der)
    assert hashlib.sha256(trusted_der).digest() != hashlib.sha256(impostor_der).digest()
    assert close_untrusted([good, bad], context) == 1
    assert bad.closed and not good.closed
