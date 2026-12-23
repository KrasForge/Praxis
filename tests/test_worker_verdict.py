"""A worker that advertises ``verdict`` learns whether the kernel approved its result (ADR 0009)."""

import asyncio
import json
import time

import pytest

from praxis.executors.fake import FakeExecutor
from praxis.executors.features import ExecutorFeatures
from praxis.executors.outcomes import OutcomeStatus
from praxis.kernel.authority import Authority
from praxis.kernel.lifecycle import State
from praxis.kernel.runtime import Kernel
from praxis.kernel.spec import ProcessSpec
from praxis.remote import placement as placement_module
from praxis.remote.heartbeat import Heartbeats, RegistryRPC, WorkerCapabilities
from praxis.remote.node import WorkerNode
from praxis.remote.placement import DistributedScheduler, WorkerPlacement, WorkerPlacementPolicy
from praxis.remote.workers import Worker, WorkerError, WorkerRegistry
from praxis.storage.sqlite import SQLiteStore
from praxis.transport.http import TransportError
from praxis.workspaces.local import LocalWorkspaces

BASE = frozenset({"dispatch", "events", "results"})
MISSING = {"required_outputs": ["never-written"]}


class Counting(FakeExecutor):
    def __init__(self):
        super().__init__()
        self.verdicts = []

    def record_verdict(self, process_id, attempt_id, approved):
        self.verdicts.append((process_id, attempt_id, approved))


def run(tmp_path, *, features=BASE | {"verdict"}, contract=None, answer=None, executor=None):
    """One process through the scheduler. ``answer`` replaces the worker's answer to a verdict."""
    store = SQLiteStore(tmp_path / "db")
    registry = WorkerRegistry(store, lambda credential, identity: "owner")
    heartbeats = Heartbeats(registry, ttl_seconds=60)
    registry.register("w", "boot", 1, "credential")
    heartbeats.heartbeat("w", 1, 1, WorkerCapabilities(
        (ExecutorFeatures("fake", frozenset({"cancel"})),), frozenset({"local"}), 1, features=features), "credential")
    kernel = Kernel(store, LocalWorkspaces(tmp_path / "controller"), {},
                    authority=Authority(execution_defaults=frozenset({"fake"})))
    executor = executor or Counting()
    node = WorkerNode(Worker("w", "owner", "boot"), SQLiteStore(tmp_path / "w.db"), LocalWorkspaces(tmp_path / "w"),
                      {"fake": executor}, lambda credential: True)
    sent = []

    class Transport:
        def __init__(self, worker):
            pass

        async def request(self, method, path, body=None):
            if body["operation"] == "verdict":
                sent.append(body)
                assert kernel.processes[proc.process_id].state in (State.COMPLETED, State.FAILED)
                if answer is not None:
                    return await answer()
            return await node.rpc(body, "credential")

    scheduler = DistributedScheduler(kernel, WorkerPlacement(heartbeats), Transport)
    proc = kernel.create(ProcessSpec("work", "fake", contract=contract or {}))
    outcome = asyncio.run(scheduler.run(proc.process_id, WorkerPlacementPolicy("fake")))
    return node, executor, proc, outcome, sent


@pytest.mark.parametrize("contract, approved", [(None, True), (MISSING, False)])
def test_the_worker_learns_the_verdict(tmp_path, contract, approved):
    _, executor, proc, outcome, sent = run(tmp_path, contract=contract)
    assert outcome.status is OutcomeStatus.COMPLETED      # the worker's own view is the same both times
    assert (proc.state is State.COMPLETED) is approved
    assert executor.verdicts == [(proc.process_id, proc.attempt_id, approved)] and len(sent) == 1


def test_a_worker_without_the_feature_gets_no_unknown_operation(tmp_path):
    _, executor, proc, _, sent = run(tmp_path, features=BASE)
    assert proc.state is State.COMPLETED and sent == [] and executor.verdicts == []


def test_a_lost_or_slow_verdict_changes_nothing(tmp_path, monkeypatch):
    monkeypatch.setattr(placement_module, "_VERDICT_TIMEOUT_S", 0.05)

    async def refused():
        raise TransportError("transport_unavailable")

    async def silent():
        await asyncio.sleep(60)
    for name, answer in (("refused", refused), ("silent", silent)):
        (tmp_path / name).mkdir()
        begin = time.monotonic()
        _, _, proc, outcome, sent = run(tmp_path / name, answer=answer)
        assert proc.state is State.COMPLETED and outcome.status is OutcomeStatus.COMPLETED and len(sent) == 1
        assert time.monotonic() - begin < 30


def test_the_worker_checks_a_verdict(tmp_path):
    node, executor, proc, _, (body,) = run(tmp_path)

    def send(**changes):
        return asyncio.run(node.rpc({**body, **changes}, "credential"))
    assert send() == {"accepted": True} and len(executor.verdicts) == 2      # the same one twice is no error
    for changes, code in (({"generation": 2}, "stale_remote_control"), ({"attempt_id": "other"}, "stale_remote_control"),
                          ({"execution_id": "other"}, "remote_execution_not_found"), ({"approved": 1}, "invalid_verdict")):
        with pytest.raises(WorkerError, match=code):
            send(**changes)
    with pytest.raises(ValueError, match="unknown_worker_field"):
        send(reason="x")
    with node.store._transaction() as conn:
        conn.execute("UPDATE remote_jobs SET result=NULL")
    with pytest.raises(WorkerError, match="remote_result_pending"):
        send()
    assert len(executor.verdicts) == 2


def test_an_executor_that_does_not_care_is_left_alone(tmp_path):
    node, _, proc, _, (body,) = run(tmp_path, executor=FakeExecutor())
    assert proc.state is State.COMPLETED
    assert asyncio.run(node.rpc(body, "credential")) == {"accepted": False, "reason": "verdict_unsupported"}


def test_a_worker_can_ask_what_it_may_advertise(tmp_path):
    rpc = RegistryRPC(Heartbeats(WorkerRegistry(SQLiteStore(tmp_path / "db"), lambda credential, identity: "owner")))

    async def exercise():
        await rpc.rpc({"operation": "register", "worker_id": "w", "incarnation": "boot", "protocol_version": 1}, "c")
        known = (await rpc.rpc({"operation": "features"}, "c"))["features"]
        capabilities = WorkerCapabilities((ExecutorFeatures("fake", frozenset()),), frozenset({"local"}), 1,
                                          features=frozenset(known))
        return known, await rpc.rpc({"operation": "heartbeat", "worker_id": "w", "generation": 1, "sequence": 1,
                                     "capabilities": json.loads(capabilities.to_json())}, "c")
    known, accepted = asyncio.run(exercise())
    assert "verdict" in known and accepted == {"accepted": True}
