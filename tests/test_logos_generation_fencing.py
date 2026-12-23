"""Replays the schedule Logos finds when results are not fenced by generation, against the real controller.

fixtures/logos/zombie_commit.json comes from Logos' models/praxis/GenerationFencing.tla with Fenced = FALSE: a worker
is declared lost, the task is placed again, and then the result of the first worker arrives and is committed.
"""

import asyncio
import json
from pathlib import Path

import pytest

from praxis.executors.fake import FakeExecutor
from praxis.executors.features import ExecutorFeatures
from praxis.executors.remote import RemoteExecutor
from praxis.kernel.authority import Authority
from praxis.kernel.capabilities import Resource
from praxis.kernel.runtime import Kernel
from praxis.kernel.spec import ProcessSpec
from praxis.remote.heartbeat import Heartbeats, WorkerCapabilities
from praxis.remote.node import WorkerNode
from praxis.remote.placement import DistributedScheduler, WorkerPlacement, WorkerPlacementPolicy
from praxis.remote.recovery import OrphanRecovery
from praxis.remote.workers import WorkerError, WorkerRegistry
from praxis.storage.sqlite import SQLiteStore
from praxis.workspaces.local import LocalWorkspaces
from praxis.workspaces.transaction import CanonicalDirectory

RUN = json.loads((Path(__file__).parent / "fixtures/logos/zombie_commit.json").read_text())
SCHEDULE = [step["action"] for step in RUN["steps"][1:]]


class Held(FakeExecutor):
    """Writes who it is, and finishes only when the schedule delivers its result."""

    def __init__(self, name):
        super().__init__()
        self.name, self.started, self.deliver = name, asyncio.Event(), asyncio.Event()

    async def start(self, request):
        (request.workspace_path / "result").write_text(self.name)
        self.started.set()
        return await super().start(request)

    async def collect_result(self, attempt_id):
        await self.deliver.wait()
        return await super().collect_result(attempt_id)


async def replay(tmp_path, schedule):
    """Performs the schedule and returns what the canonical directory holds at the end."""
    clock, sequence, alive = [100.0], {"w1": 0, "w2": 0}, {"w1", "w2"}
    store = SQLiteStore(tmp_path / "db")
    registry = WorkerRegistry(store, lambda token, worker: "owner")
    heartbeats = Heartbeats(registry, ttl_seconds=10, clock=lambda: clock[0])
    capabilities = WorkerCapabilities((ExecutorFeatures("fake"),), frozenset({"local"}), 1)

    def beat():
        for worker in alive:
            sequence[worker] += 1
            heartbeats.heartbeat(worker, 1, sequence[worker], capabilities, "credential")

    for worker in sequence:
        registry.register(worker, "boot", 1, "credential")
    beat()
    workers = {name: Held(name) for name in sequence}
    nodes = {name: WorkerNode(registry.load(name), SQLiteStore(tmp_path / f"{name}.db"), LocalWorkspaces(tmp_path / name), {"fake": workers[name]}, lambda _: True)
             for name in sequence}

    class Transport:
        def __init__(self, worker):
            self.node = nodes[worker.worker_id]

        async def request(self, method, path, body=None):
            return await self.node.rpc(body, "credential")

    canonical = CanonicalDirectory(tmp_path / "canonical")
    authority = Authority(execution_defaults=frozenset({"fake"}))
    kernel = Kernel(store, LocalWorkspaces(tmp_path / "controller"), {}, authority=authority)
    process = kernel.create(ProcessSpec("task", "fake", contract={"required_outputs": ["result"]}), canonical=canonical)
    authority.issue(process.process_id, Resource.WORKSPACE, frozenset({"commit"}), process.process_id)
    authority.issue(process.process_id, Resource.FILESYSTEM, frozenset({"read", "write"}), str(canonical.root))
    scheduler = DistributedScheduler(kernel, WorkerPlacement(heartbeats), Transport)
    recovery = OrphanRecovery(scheduler)
    tasks, order = [], ["w1", "w2"]

    async def stopped(_):
        return True

    async def place():
        worker = order.pop(0)
        policy = WorkerPlacementPolicy("fake", allowed_workers=frozenset({worker}))
        if not tasks:
            tasks.append(asyncio.create_task(scheduler.run(process.process_id, policy)))
        else:
            tasks.append(asyncio.create_task(recovery.relocate(process.process_id, policy, stopped)))
        waiting = asyncio.create_task(workers[worker].started.wait())
        await asyncio.wait({waiting, tasks[-1]}, timeout=5, return_when=asyncio.FIRST_COMPLETED)
        waiting.cancel()

    async def declare_lost():
        alive.discard("w1")
        clock[0] += 11
        beat()
        assert [r.worker_id for r in recovery.detect()] == ["w1"]
        await asyncio.wait({tasks[0]}, timeout=0.3)  # a fenced controller lets go of the attempt here

    async def deliver():
        workers["w1"].deliver.set()

    async def commit():
        await asyncio.wait({tasks[0]}, timeout=5)

    actions = {"Place": place, "DeclareLost": declare_lost, "Deliver": deliver, "Commit": commit}
    for action in schedule:
        await actions[action]()

    def committed():
        result = canonical.path / "result"
        return result.read_text() if result.exists() else None

    first = committed()
    workers["w2"].deliver.set()
    done = await asyncio.gather(*tasks, return_exceptions=True)
    assert all(not isinstance(d, BaseException) or isinstance(d, WorkerError) for d in done), done
    return first, committed()


def test_the_schedule_is_the_one_logos_found():
    assert (RUN["property"], SCHEDULE) == ("NoZombieCommit", ["Place", "DeclareLost", "Place", "Deliver", "Commit"])


def test_a_late_result_of_a_lost_worker_is_not_committed(tmp_path):
    after_schedule, at_the_end = asyncio.run(replay(tmp_path, SCHEDULE))
    assert after_schedule is None
    assert at_the_end == "w2"


def test_the_replay_would_notice(tmp_path, monkeypatch):
    """Without the generation check the same schedule commits the zombie's result."""
    monkeypatch.setattr(RemoteExecutor, "generation_current", property(lambda self: lambda: True, lambda self, value: None), raising=False)
    after_schedule, _ = asyncio.run(replay(tmp_path, SCHEDULE))
    assert after_schedule == "w1"


@pytest.mark.parametrize("schedule", [["Place", "Deliver", "Commit"]])
def test_a_worker_that_is_not_lost_does_commit(tmp_path, schedule):
    assert asyncio.run(replay(tmp_path, schedule))[0] == "w1"
