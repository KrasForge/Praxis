"""Native heavy_solver.flock slot semaphore tests (PRAXIS-102)."""

import asyncio
import json
import os
import subprocess
import sys
import time
from typing import Any

import pytest

from praxis.executors.fake import FakeExecutor
from praxis.executors.features import ExecutorFeatures
from praxis.executors.outcomes import Outcome, OutcomeStatus
from praxis.executors.protocol import ControlResult
from praxis.host.app import build_host
from praxis.host.config import HostConfigError
from praxis.host.heavy_lock import (
    DEFAULT_HEAVY_SERVICES,
    DEFAULT_LOCK_FILENAME,
    HeavyLock,
    HeavyLockedValidator,
    slot_files,
)
from praxis.kernel.contracts import Check
from praxis.kernel.effects import EffectKind
from praxis.kernel.lifecycle import State
from praxis.kernel.runtime import ProcessSignal
from praxis.kernel.spec import ProcessSpec
from praxis.remote.heartbeat import WorkerCapabilities
from praxis.remote.node import WorkerNode
from praxis.storage.sqlite import SQLiteStore
from praxis.validators.protocol import CheckResult, CheckStatus, ValidationInput
from praxis.workspaces.local import LocalWorkspaces
from test_host_effects import MODULO, Sender, call, host_config, proposal, spec as effect_spec
from test_host_v2 import graph, node, settle


def test_slot_file_naming_matches_oikos_layout(tmp_path):
    lock_file = tmp_path / DEFAULT_LOCK_FILENAME
    assert slot_files(lock_file, 1) == (tmp_path / "heavy_solver.flock",)
    assert slot_files(lock_file, 3) == (
        tmp_path / "heavy_solver.flock",
        tmp_path / "heavy_solver.flock.1",
        tmp_path / "heavy_solver.flock.2",
    )


def test_heavy_lock_config_table_and_top_level_shorthand(tmp_path):
    cfg_file = host_config(
        tmp_path,
        heavy_lock={
            "lock_file": str(tmp_path / "locks" / "heavy_solver.flock"),
            "slots": 2,
            "wait_seconds": 12.5,
            "services": ["chora", "morphe", "logos"],
        },
    )
    assert cfg_file.heavy_lock is not None
    assert cfg_file.heavy_lock.lock_file == str(tmp_path / "locks" / "heavy_solver.flock")
    assert cfg_file.heavy_lock.slots == 2
    assert cfg_file.heavy_lock.wait_seconds == 12.5
    assert cfg_file.heavy_lock.services == frozenset({"CHORA", "MORPHE", "LOGOS"})

    cfg_dir = host_config(tmp_path, heavy_lock={"lock_dir": str(tmp_path / "locks")})
    assert cfg_dir.heavy_lock is not None
    assert cfg_dir.heavy_lock.lock_file == str(tmp_path / "locks" / "heavy_solver.flock")
    assert cfg_dir.heavy_lock.slots == 1
    assert cfg_dir.heavy_lock.services == DEFAULT_HEAVY_SERVICES

    cfg_top = host_config(
        tmp_path,
        heavy_lock_file=str(tmp_path / "locks" / "heavy_solver.flock"),
        heavy_slots=3,
        heavy_services=["metron", "laplace"],
    )
    assert cfg_top.heavy_lock is not None
    assert cfg_top.heavy_lock.slots == 3
    assert cfg_top.heavy_lock.services == frozenset({"METRON", "LAPLACE"})

    cfg_top_dir = host_config(tmp_path, heavy_lock_dir=str(tmp_path / "locks"))
    assert cfg_top_dir.heavy_lock is not None
    assert cfg_top_dir.heavy_lock.lock_file == str(tmp_path / "locks" / "heavy_solver.flock")


@pytest.mark.parametrize(
    "extra,field",
    [
        ({"heavy_lock": {}}, "heavy_lock.lock_file"),
        ({"heavy_lock": {"lock_file": "/a", "lock_dir": "/b"}}, "heavy_lock.lock_file"),
        ({"heavy_lock": {"lock_file": "/a", "slots": 0}}, "heavy_lock.slots"),
        ({"heavy_lock": {"lock_file": "/a", "slots": 65}}, "heavy_lock.slots"),
        ({"heavy_lock": {"lock_file": "/a", "wait_seconds": -1}}, "heavy_lock.wait_seconds"),
        ({"heavy_lock": {"lock_file": "/a", "services": []}}, "heavy_lock.services"),
        ({"heavy_lock": {"lock_file": "/a", "services": ["chora", "CHORA"]}}, "heavy_lock.services"),
        ({"heavy_lock": {"lock_file": "/a", "unknown": 1}}, "heavy_lock"),
        ({"heavy_lock": {"lock_file": "/a"}, "heavy_lock_file": "/b"}, "heavy_lock"),
        ({"heavy_slots": 2}, "heavy_lock.lock_file"),
    ],
)
def test_invalid_heavy_lock_config_rejected(tmp_path, extra, field):
    with pytest.raises(HostConfigError) as caught:
        host_config(tmp_path, **extra)
    assert caught.value.field == field


def test_heavy_lock_change_requires_restart(tmp_path):
    cfg1 = host_config(tmp_path, heavy_lock={"lock_file": str(tmp_path / "heavy_solver.flock"), "slots": 1})
    cfg2 = host_config(tmp_path, heavy_lock={"lock_file": str(tmp_path / "heavy_solver.flock"), "slots": 2})
    host = build_host(cfg1)
    try:
        with pytest.raises(HostConfigError):
            host.reload(cfg2)
    finally:
        host.close()


def test_two_simultaneous_heavy_dispatches_serialize_with_slots_1(tmp_path):
    """Two simultaneous heavy validator dispatches with slots=1 must never overlap."""
    lock_file = tmp_path / "locks" / "heavy_solver.flock"
    lock = HeavyLock(lock_file, slots=1, wait_seconds=5.0, poll_seconds=0.01)

    active = 0
    max_active = 0
    intervals: list[tuple[str, float, float]] = []
    seen_payloads: list[dict[str, Any]] = []

    class SlowValidator:
        protocol_version = 1

        def __init__(self, name: str):
            self.name = name

        async def validate(self, source: ValidationInput, check: Check) -> CheckResult:
            nonlocal active, max_active
            start = time.monotonic()
            active += 1
            max_active = max(max_active, active)
            seen_payloads.append(json.loads(lock_file.read_text(encoding="utf-8")))
            try:
                await asyncio.sleep(0.12)
            finally:
                active -= 1
                intervals.append((self.name, start, time.monotonic()))
            return CheckResult(check.check_id, CheckStatus.PASS, "ok")

    async def exercise():
        v_chora = HeavyLockedValidator(SlowValidator("chora"), lock, "chora")
        v_morphe = HeavyLockedValidator(SlowValidator("morphe"), lock, "morphe")
        src = ValidationInput("p1", "a1", "s1", ())
        r1, r2 = await asyncio.gather(
            v_chora.validate(src, Check("c1", "chora")),
            v_morphe.validate(src, Check("c2", "morphe")),
        )
        assert r1.status is CheckStatus.PASS and r2.status is CheckStatus.PASS

    asyncio.run(exercise())
    assert max_active == 1
    assert len(intervals) == 2
    first, second = sorted(intervals, key=lambda item: item[1])
    assert first[2] <= second[1] + 1e-6
    assert all(p["pid"] == os.getpid() and p["task"].startswith("praxis:") for p in seen_payloads)


def test_slots_2_allows_two_concurrent_and_serializes_third(tmp_path):
    lock_file = tmp_path / "locks" / "heavy_solver.flock"
    lock = HeavyLock(lock_file, slots=2, wait_seconds=5.0, poll_seconds=0.01)

    active = 0
    max_active = 0
    entered_two = asyncio.Event()

    class BarrierValidator:
        protocol_version = 1

        async def validate(self, source: ValidationInput, check: Check) -> CheckResult:
            nonlocal active, max_active
            active += 1
            max_active = max(max_active, active)
            if active == 2:
                entered_two.set()
            try:
                await asyncio.sleep(0.1)
            finally:
                active -= 1
            return CheckResult(check.check_id, CheckStatus.PASS, "ok")

    async def exercise():
        guarded = HeavyLockedValidator(BarrierValidator(), lock, "metron")
        src = ValidationInput("p1", "a1", "s1", ())
        results = await asyncio.gather(
            guarded.validate(src, Check("c1", "metron")),
            guarded.validate(src, Check("c2", "metron")),
            guarded.validate(src, Check("c3", "metron")),
        )
        assert all(r.status is CheckStatus.PASS for r in results)

    asyncio.run(exercise())
    assert max_active == 2
    assert (tmp_path / "locks" / "heavy_solver.flock").exists()
    assert (tmp_path / "locks" / "heavy_solver.flock.1").exists()


def test_heavy_lock_releases_immediately_on_error_and_cancellation(tmp_path):
    lock_file = tmp_path / "locks" / "heavy_solver.flock"
    lock = HeavyLock(lock_file, slots=1, wait_seconds=1.0, poll_seconds=0.01)

    class FailingValidator:
        protocol_version = 1

        async def validate(self, source: ValidationInput, check: Check) -> CheckResult:
            raise RuntimeError("solver crashed")

    class HangingValidator:
        protocol_version = 1

        def __init__(self) -> None:
            self.started = asyncio.Event()

        async def validate(self, source: ValidationInput, check: Check) -> CheckResult:
            self.started.set()
            await asyncio.sleep(60)
            return CheckResult(check.check_id, CheckStatus.PASS, "ok")

    async def exercise():
        src = ValidationInput("p1", "a1", "s1", ())
        with pytest.raises(RuntimeError, match="solver crashed"):
            await HeavyLockedValidator(FailingValidator(), lock, "logos").validate(src, Check("c1", "logos"))
        # Slot must be immediately free after exception.
        got = lock.acquire_nowait("probe")
        assert got is not None
        lock.release(got[1])

        hanging = HangingValidator()
        task = asyncio.create_task(
            HeavyLockedValidator(hanging, lock, "laplace").validate(src, Check("c2", "laplace"))
        )
        await hanging.started.wait()
        assert lock.acquire_nowait("busy") is None
        task.cancel()
        with pytest.raises(asyncio.CancelledError):
            await task
        # Slot must be immediately free after cancellation.
        got = lock.acquire_nowait("after-cancel")
        assert got is not None
        lock.release(got[1])

    asyncio.run(exercise())


def test_heavy_lock_busy_returns_unavailable_when_held_externally(tmp_path):
    lock_file = tmp_path / "locks" / "heavy_solver.flock"
    lock = HeavyLock(lock_file, slots=1, wait_seconds=0.1, poll_seconds=0.02)

    class PassValidator:
        protocol_version = 1

        async def validate(self, source: ValidationInput, check: Check) -> CheckResult:
            return CheckResult(check.check_id, CheckStatus.PASS, "ok")

    held = lock.acquire_nowait("external-oikos-heavy")
    assert held is not None
    try:
        res = asyncio.run(
            HeavyLockedValidator(PassValidator(), lock, "chora").validate(
                ValidationInput("p1", "a1", "s1", ()),
                Check("c1", "chora"),
            )
        )
        assert res.status is CheckStatus.UNAVAILABLE
        assert res.reason == "heavy_slot_busy"
    finally:
        lock.release(held[1])


def test_cross_process_oikos_flock_coordination(tmp_path):
    """A real child process holding heavy_solver.flock blocks Praxis until released."""
    lock_file = tmp_path / "locks" / "heavy_solver.flock"
    lock_file.parent.mkdir(parents=True, exist_ok=True)
    holder_script = (
        "import fcntl, json, os, sys, time\n"
        "fd = os.open(sys.argv[1], os.O_RDWR | os.O_CREAT | os.O_CLOEXEC, 0o664)\n"
        "fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)\n"
        "os.write(fd, json.dumps({'pid': os.getpid(), 'task': 'oikos-child', 'since': int(time.time())}).encode())\n"
        "print('locked', flush=True)\n"
        "time.sleep(0.25)\n"
        "fcntl.flock(fd, fcntl.LOCK_UN)\n"
        "os.close(fd)\n"
    )
    proc = subprocess.Popen(
        [sys.executable, "-c", holder_script, str(lock_file)],
        stdout=subprocess.PIPE,
        text=True,
    )
    try:
        assert proc.stdout is not None and proc.stdout.readline().strip() == "locked"
        lock = HeavyLock(lock_file, slots=1, wait_seconds=5.0, poll_seconds=0.02)
        t0 = time.monotonic()

        async def acquire_and_release():
            async with lock.slot("praxis:chora") as slot_idx:
                assert slot_idx == 0

        asyncio.run(acquire_and_release())
        elapsed = time.monotonic() - t0
        assert elapsed >= 0.15
    finally:
        proc.wait(timeout=10)


def test_host_wires_heavy_lock_onto_all_five_heavy_services_and_skips_light_validators(tmp_path):
    """build_host wraps Metron, Logos, Morphe, Chora, and Laplace validators, leaving non-heavy validators unblocked."""
    lock_file = tmp_path / "locks" / "heavy_solver.flock"
    cfg = host_config(
        tmp_path,
        heavy_lock={"lock_file": str(lock_file), "slots": 1, "wait_seconds": 0.1},
        validators=[
            {"name": "metron", "base_url": "http://127.0.0.1:8150", "path": "/v1/validate", "token_env": "T_METRON"},
            {"name": "morphe", "base_url": "http://127.0.0.1:8250", "path": "/v1/validate", "token_env": "T_MORPHE"},
            {"name": "chora", "base_url": "http://127.0.0.1:8200", "path": "/v1/validate", "token_env": "T_CHORA"},
            {"name": "lint", "base_url": "http://127.0.0.1:8999", "path": "/v1/validate", "token_env": "T_LINT"},
        ],
        logos={"base_url": "http://127.0.0.1:8300", "token_env": "T_LOGOS"},
        laplace={"command": ["/bin/true"]},
    )
    env = {k: "x" * 40 for k in ("T_METRON", "T_MORPHE", "T_CHORA", "T_LINT", "T_LOGOS")}
    host = build_host(cfg, environ=env)
    try:
        for heavy_name in ("metron", "morphe", "chora", "logos-proof", "laplace-replay"):
            assert isinstance(host.kernel.validators[heavy_name], HeavyLockedValidator), heavy_name
        assert not isinstance(host.kernel.validators["lint"], HeavyLockedValidator)
        assert not isinstance(host.kernel.validators["plan"], HeavyLockedValidator)
    finally:
        host.close()


def test_host_remote_heavy_executor_dispatches_serialize_with_slots_1(tmp_path):
    """Two simultaneous remote dispatches to a heavy executor serialize cleanly when slots=1."""
    lock_file = tmp_path / "locks" / "heavy_solver.flock"
    worker_token = "w" * 40
    dispatch_token = "d" * 40
    from praxis.host.auth import token_digest

    cfg = host_config(
        tmp_path,
        heavy_lock={"lock_file": str(lock_file), "slots": 1, "wait_seconds": 5.0},
        remote={
            "executors": ["chora"],
            "dispatch_token_env": "PRAXIS_DISPATCH_TOKEN",
            "workers": [{"id": "w1", "url": "http://127.0.0.1:9443", "token_sha256": token_digest(worker_token)}],
        },
    )

    active = 0
    max_active = 0
    intervals: list[tuple[float, float]] = []

    class SlowExecutor(FakeExecutor):
        async def start(self, request):
            return await super().start(request)

        async def collect_result(self, attempt_id: str):
            nonlocal active, max_active
            start = time.monotonic()
            active += 1
            max_active = max(max_active, active)
            try:
                await asyncio.sleep(0.12)
                return await super().collect_result(attempt_id)
            finally:
                active -= 1
                intervals.append((start, time.monotonic()))

    async def exercise():
        node_box: dict[str, WorkerNode] = {}

        class InProcessTransport:
            async def request(self, method: str, path: str, body: dict[str, Any] | None = None) -> dict[str, Any]:
                assert body is not None
                return await node_box["node"].rpc(body, f"Bearer {dispatch_token}")

        host = build_host(
            cfg,
            environ={"PRAXIS_DISPATCH_TOKEN": dispatch_token},
            remote_transports={"w1": InProcessTransport()},
        )
        try:
            assert host.remote is not None
            worker = host.remote.registry.register("w1", "inc-1", 1, f"Bearer {worker_token}")
            ws = LocalWorkspaces(tmp_path / "worker-ws")
            node_box["node"] = WorkerNode(
                worker,
                SQLiteStore(tmp_path / "worker.db"),
                ws,
                {"chora": SlowExecutor()},
                lambda cred: cred == f"Bearer {dispatch_token}",
            )
            caps = WorkerCapabilities((ExecutorFeatures("chora"),), frozenset({"local"}), capacity=4)
            host.remote.heartbeats.heartbeat("w1", worker.generation, 1, caps, f"Bearer {worker_token}")

            p1 = host.kernel.create(ProcessSpec("sweep-1", "chora"))
            p2 = host.kernel.create(ProcessSpec("sweep-2", "chora"))
            o1, o2 = await asyncio.gather(
                host.control.start_process(p1.process_id),
                host.control.start_process(p2.process_id),
            )
            assert o1.status is OutcomeStatus.COMPLETED and o2.status is OutcomeStatus.COMPLETED
            assert host.kernel.processes[p1.process_id].state is State.COMPLETED
            assert host.kernel.processes[p2.process_id].state is State.COMPLETED
            node_box["node"].store.close()
        finally:
            host.close()

    asyncio.run(exercise())
    assert max_active == 1
    assert len(intervals) == 2
    first, second = sorted(intervals, key=lambda pair: pair[0])
    assert first[1] <= second[0] + 1e-6


def test_heavy_slot_reclaimed_under_2s_when_run_suspends_and_reacquired_on_resume(tmp_path):
    """Pausing a heavy run immediately frees heavy_solver.flock (<2s) for another heavy workflow."""
    lock_file = tmp_path / "locks" / "heavy_solver.flock"

    class PausableExecutor(FakeExecutor):
        def __init__(self) -> None:
            super().__init__()
            self.running_events: dict[str, asyncio.Event] = {}
            self.finish_events: dict[str, asyncio.Event] = {}
            self.resumed_at: dict[str, float] = {}
            self.started_at: dict[str, float] = {}
            self.finished_at: dict[str, float] = {}

        @property
        def descriptor(self) -> ExecutorFeatures:
            return ExecutorFeatures("chora", frozenset({"cancel", "signal"}))

        async def start(self, request):
            await super().start(request)
            self.running_events[request.attempt_id] = asyncio.Event()
            self.finish_events[request.attempt_id] = asyncio.Event()
            self.started_at[request.process_id] = time.monotonic()
            self.running_events[request.attempt_id].set()
            return ControlResult(True, True, "started")

        async def signal(self, attempt_id: str, signal: str) -> ControlResult:
            if signal in ("suspend", "resume"):
                if signal == "resume":
                    self.resumed_at[attempt_id] = time.monotonic()
                return ControlResult(True, True, signal)
            return ControlResult(False, False, "unsupported")

        async def collect_result(self, attempt_id: str) -> Outcome:
            await self.finish_events[attempt_id].wait()
            req = self.requests[attempt_id]
            self.finished_at[req.process_id] = time.monotonic()
            return Outcome(OutcomeStatus.COMPLETED, "done")

    cfg = host_config(
        tmp_path,
        heavy_lock={"lock_file": str(lock_file), "slots": 1, "wait_seconds": 5.0},
    )

    async def exercise():
        ex = PausableExecutor()
        host = build_host(cfg, executors={"chora": ex})
        try:
            assert host.heavy_lock is not None
            p1 = host.kernel.create(ProcessSpec("heavy-1", "chora"))
            p2 = host.kernel.create(ProcessSpec("heavy-2", "chora"))

            t1 = host.control.start_process(p1.process_id)
            await host.kernel.started[p1.process_id].wait()
            assert host.heavy_lock.is_held_by(p1.process_id)

            # Start heavy workflow 2; it must wait because slot 0 is held by p1.
            t2 = host.control.start_process(p2.process_id)
            await asyncio.sleep(0.08)
            assert host.kernel.processes[p2.process_id].state is State.PENDING

            # Pause p1 (simulating human gate / park / suspend).
            t_paused = time.monotonic()
            ctrl = await host.kernel.signal(p1.process_id, ProcessSignal.SUSPEND)
            assert ctrl.applied and host.kernel.processes[p1.process_id].state is State.SUSPENDED
            assert not host.heavy_lock.is_held_by(p1.process_id)

            # p2 MUST acquire slot 0 and start running within < 2.0s!
            await asyncio.wait_for(host.kernel.started[p2.process_id].wait(), timeout=2.0)
            reclaim_seconds = ex.started_at[p2.process_id] - t_paused
            assert reclaim_seconds < 2.0, f"slot reclamation took {reclaim_seconds:.3f}s (>= 2.0s)"
            assert host.heavy_lock.is_held_by(p2.process_id)

            # Attempting to resume p1 while p2 still holds slot 0 waits until p2 finishes.
            resume_task = asyncio.create_task(host.kernel.signal(p1.process_id, ProcessSignal.RESUME))
            await asyncio.sleep(0.08)
            assert not resume_task.done()
            assert host.kernel.processes[p1.process_id].state is State.SUSPENDED

            # Finish p2 -> p1 re-acquires slot 0 and resumes!
            ex.finish_events[p2.attempt_id].set()
            o2 = await t2
            assert o2.status is OutcomeStatus.COMPLETED

            resume_ctrl = await asyncio.wait_for(resume_task, timeout=2.0)
            assert resume_ctrl.applied
            assert host.kernel.processes[p1.process_id].state is State.RUNNING
            assert host.heavy_lock.is_held_by(p1.process_id)
            assert ex.resumed_at[p1.attempt_id] >= ex.finished_at[p2.process_id] - 1e-6

            # Finish p1 and verify slot is completely released.
            ex.finish_events[p1.attempt_id].set()
            o1 = await t1
            assert o1.status is OutcomeStatus.COMPLETED
            assert host.heavy_lock.held_processes() == frozenset()
            events = [ev.type for ev in host.kernel.events if ev.process_id == p1.process_id]
            assert "heavy_lock.released" in events
            assert "heavy_lock.reacquired" in events
        finally:
            host.close()

    asyncio.run(exercise())


def test_heavy_slot_reclaimed_under_2s_at_modulo_gate_in_process_graph(tmp_path):
    """When Workflow 1 pauses at a modulo_gate approval hold, Workflow 2 acquires slot 0 in <2s."""
    lock_file = tmp_path / "locks" / "heavy_solver.flock"
    cfg = host_config(
        tmp_path,
        heavy_lock={"lock_file": str(lock_file), "slots": 1, "wait_seconds": 5.0},
    )

    def heavy_node(name: str, **extra: Any) -> dict[str, Any]:
        entry = node(name, **extra)
        entry["spec"]["metadata"] = {"praxis_trigger": {"id": "heavy_wf", "event_id": name, "heavy": True}}
        return entry

    async def exercise():
        host = build_host(cfg)
        try:
            assert host.heavy_lock is not None
            doc1 = graph(
                heavy_node("prepare"),
                heavy_node(
                    "finalize",
                    hold={"approval": {"prompt": "Approve Modulo gate", "approvers": ["modulo/*"]}},
                ),
                edges=[("prepare", "finalize")],
            )
            status, g1 = await call(host.app, "POST", "/v1/graphs", MODULO, doc1, user="alice")
            assert status == 202
            await settle(host, [g1["nodes"]["prepare"]])

            # Wait until finalize enters modulo_gate (graph.held).
            t_gate = time.monotonic()
            gates = []
            while time.monotonic() - t_gate < 2.0:
                _, resp = await call(host.app, "GET", "/v1/gates", MODULO, user="alice")
                gates = resp["gates"]
                if gates:
                    break
                await asyncio.sleep(0.01)
            assert len(gates) == 1 and gates[0]["node"] == "finalize"
            assert host.heavy_lock.held_processes() == frozenset()

            # Second heavy workflow MUST acquire slot 0 in < 2s while g1 sits at the Modulo gate!
            t_start_g2 = time.monotonic()
            doc2 = graph(heavy_node("second_heavy"))
            status, g2 = await call(host.app, "POST", "/v1/graphs", MODULO, doc2, user="alice")
            assert status == 202
            await asyncio.wait_for(settle(host, [g2["nodes"]["second_heavy"]]), timeout=2.0)
            elapsed = time.monotonic() - t_start_g2
            assert elapsed < 2.0
            assert host.kernel.processes[g2["nodes"]["second_heavy"]].state is State.COMPLETED

            # Approve g1's Modulo gate -> finalize acquires slot 0 and completes.
            status, decided = await call(
                host.app,
                "POST",
                f"/v1/graphs/{g1['graph_id']}/gates/finalize",
                MODULO,
                {"approved": True, "digest": gates[0]["digest"], "reason": "approved in inbox"},
                user="alice",
            )
            assert status == 200 and decided["approved"] is True
            await asyncio.wait_for(settle(host, [g1["nodes"]["finalize"]]), timeout=5.0)
            assert host.kernel.processes[g1["nodes"]["finalize"]].state is State.COMPLETED
            assert host.heavy_lock.held_processes() == frozenset()
        finally:
            host.close()

    asyncio.run(exercise())


def test_heavy_slot_reclaimed_under_2s_at_effect_release_and_harness_paused(tmp_path):
    """Human-gated effect_release and harness_paused events immediately free heavy_solver.flock (<2s)."""
    lock_file = tmp_path / "locks" / "heavy_solver.flock"
    cfg = host_config(
        tmp_path,
        heavy_lock={"lock_file": str(lock_file), "slots": 1, "wait_seconds": 5.0},
    )

    async def exercise():
        host = build_host(cfg, effect_adapters={EffectKind.MESSAGE_SEND: Sender()})
        try:
            assert host.heavy_lock is not None
            # 1. Submit a heavy process that stages a human-gated message_send (effect_release).
            body1 = effect_spec({"1.json": proposal("message_send", "ops", {"text": "release?"})})
            body1["metadata"] = {"praxis_trigger": {"id": "heavy_eff", "event_id": "e1", "heavy": True}}
            status, r1 = await call(host.app, "POST", "/v1/processes", MODULO, body1, user="alice")
            assert status == 202
            pid1 = r1["process_id"]
            await settle(host, [pid1])

            # Effect sits pending human approval in Inbox; slot 0 MUST be free (<2s) for heavy run 2!
            _, pending = await call(host.app, "GET", "/v1/effects/pending", MODULO, user="alice")
            assert len(pending["effects"]) == 1
            assert pending["effects"][0]["status"] == "proposed"
            assert host.heavy_lock.held_processes() == frozenset()

            t0 = time.monotonic()
            body2 = effect_spec({"1.json": proposal("file_write", "/tmp/praxis-out", {"content_base64": "eA=="})})
            body2["metadata"] = {"praxis_trigger": {"id": "heavy_eff2", "event_id": "e2", "heavy": True}}
            status, r2 = await call(host.app, "POST", "/v1/processes", MODULO, body2, user="alice")
            assert status == 202
            await asyncio.wait_for(settle(host, [r2["process_id"]]), timeout=2.0)
            assert time.monotonic() - t0 < 2.0
            assert host.kernel.processes[r2["process_id"]].state is State.COMPLETED

            # 2. Direct harness_paused / effect_release event during active slot immediately reclaims flock!
            p3 = host.kernel.create(ProcessSpec("harness-run", "local"))
            slot_idx = await host.heavy_lock.acquire_for(p3.process_id, note="praxis:harness")
            assert slot_idx == 0 and host.heavy_lock.is_held_by(p3.process_id)
            assert host.heavy_lock.acquire_nowait("probe") is None

            t_emit = time.monotonic()
            host.kernel._emit(p3, "harness.paused", {"reason": "effect_release"})
            got = host.heavy_lock.acquire_nowait("second-workflow")
            assert got is not None
            assert time.monotonic() - t_emit < 2.0
            host.heavy_lock.release(got[1])
            assert not host.heavy_lock.is_held_by(p3.process_id)
            assert host.heavy_lock.was_reclaimed(p3.process_id)
        finally:
            host.close()

    asyncio.run(exercise())
