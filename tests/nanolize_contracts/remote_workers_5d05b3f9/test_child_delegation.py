import asyncio
import json

import pytest

from praxis.executors.fake import FakeExecutor
from praxis.executors.features import ExecutorFeatures
from praxis.executors.outcomes import Outcome, OutcomeStatus
from praxis.executors.protocol import ControlResult, ExecutionRequest
from praxis.kernel.authority import Authority, AuthorizationError
from praxis.kernel.capabilities import Resource
from praxis.kernel.lifecycle import State
from praxis.kernel.runtime import Kernel
from praxis.kernel.spec import ProcessSpec
from praxis.remote.delegation import ChildDelegation, DelegationError
from praxis.remote.heartbeat import Heartbeats, WorkerCapabilities
from praxis.remote.node import WorkerNode
from praxis.remote.placement import DistributedScheduler, WorkerPlacement, WorkerPlacementPolicy
from praxis.remote.workers import WorkerRegistry
from praxis.storage.sqlite import SQLiteStore
from praxis.workspaces.local import LocalWorkspaces


FEATURES = frozenset({"cancel", "resource_reporting"})


class RoleExecutor(FakeExecutor):
    def __init__(self):
        super().__init__()
        self.parent_started = asyncio.Event()
        self.parent_release = asyncio.Event()
        self.child_started = asyncio.Event()
        self.tasks: dict[str, asyncio.Task[Outcome]] = {}

    @property
    def descriptor(self) -> ExecutorFeatures:
        return ExecutorFeatures("worker", FEATURES)

    async def start(self, request: ExecutionRequest) -> ControlResult:
        self.requests[request.attempt_id] = request
        self.tasks[request.attempt_id] = asyncio.create_task(self.run_request(request))
        return ControlResult(True, True, "started")

    async def run_request(self, request: ExecutionRequest) -> Outcome:
        inputs = request.spec.inputs
        if inputs.get("role") == "parent":
            self.parent_started.set()
            await self.parent_release.wait()
            return Outcome(OutcomeStatus.COMPLETED, "parent_done")
        if inputs.get("hang"):
            self.child_started.set()
            try:
                await asyncio.Future()
            except asyncio.CancelledError:
                return Outcome(OutcomeStatus.CANCELLED, "child_cancelled")
        if inputs.get("fail"):
            return Outcome(OutcomeStatus.FAILED, "child_failed", stdout="private partial output", exit_code=1)
        words = " ".join(f"w{index}" for index in range(450))
        return Outcome(OutcomeStatus.COMPLETED, "child_done", stdout=words)

    async def collect_result(self, attempt_id: str) -> Outcome:
        return await asyncio.shield(self.tasks[attempt_id])

    async def cancel(self, attempt_id: str) -> ControlResult:
        self.tasks[attempt_id].cancel()
        await self.tasks[attempt_id]
        return ControlResult(True, True, "cancelled")


def build_stack(tmp_path):
    store = SQLiteStore(tmp_path / "delegation.db")
    node_store = SQLiteStore(tmp_path / "worker.db")
    registry = WorkerRegistry(store, lambda cred, wid: "owner")
    heartbeats = Heartbeats(registry, ttl_seconds=60)
    registry.register("w1", "boot", 1, "cred")
    executor = RoleExecutor()
    heartbeats.heartbeat(
        "w1",
        1,
        1,
        WorkerCapabilities((executor.descriptor,), frozenset({"local"}), capacity=4),
        "cred",
    )
    kernel = Kernel(
        store,
        LocalWorkspaces(tmp_path / "controller"),
        {},
        authority=Authority(execution_defaults=frozenset({"worker"})),
    )
    node = WorkerNode(
        registry.load("w1"),
        node_store,
        LocalWorkspaces(tmp_path / "worker"),
        {"worker": executor},
        lambda cred: cred == "cred",
    )

    class Transport:
        async def request(self, method, path, body=None):
            return await node.rpc(body, "cred")

    policy = WorkerPlacementPolicy("worker", required_features=frozenset({"cancel"}))
    scheduler = DistributedScheduler(kernel, WorkerPlacement(heartbeats), lambda worker: Transport())
    delegation = ChildDelegation(scheduler, lambda child_id: policy)
    return store, node_store, kernel, scheduler, delegation, policy, executor


def test_delegation_error_and_handle_validation_edges(tmp_path):
    error = DelegationError("custom_code")
    assert isinstance(error, ValueError)
    assert error.code == "custom_code"
    assert str(error) == "custom_code"

    async def exercise():
        store, node_store, kernel, scheduler, delegation, policy, executor = build_stack(tmp_path)
        try:
            parent = kernel.create(ProcessSpec("parent", "worker", inputs={"role": "parent"}, budget={"tokens": 100}))
            net_grant = kernel.authority.issue(parent.process_id, Resource.NETWORK, frozenset({"connect"}), "*.example.com")
            revoked_grant = kernel.authority.issue(parent.process_id, Resource.SECRET, frozenset({"read"}), "svc/revoked")
            kernel.authority.revoke(revoked_grant.capability_id, actor="kernel", reason="test")
            assert net_grant.recipient == parent.process_id

            # PENDING parent rejected as requester_not_running.
            with pytest.raises(DelegationError) as caught:
                await delegation.handle(parent.process_id, parent.attempt_id, "spawn", {"objective": "child"})
            assert caught.value.code == "requester_not_running"

            parent_task = asyncio.create_task(scheduler.run(parent.process_id, policy))
            await asyncio.wait_for(executor.parent_started.wait(), 5)

            # Unsupported kind.
            for bad_kind in ("fork", ""):
                with pytest.raises(DelegationError) as caught:
                    await delegation.handle(parent.process_id, parent.attempt_id, bad_kind, {"objective": "child"})
                assert caught.value.code == "unsupported_request"

            # Unknown process or stale attempt_id.
            for pid, aid in (("missing", parent.attempt_id), (parent.process_id, "wrong-attempt")):
                with pytest.raises(DelegationError) as caught:
                    await delegation.handle(pid, aid, "spawn", {"objective": "child"})
                assert caught.value.code == "requester_not_running"

            # Invalid child specs.
            for bad_body in (
                {},
                {"objective": "   "},
                {"objective": 123},
                {"objective": "ok", "inputs": []},
                {"objective": "ok", "inputs": "bad"},
            ):
                with pytest.raises(DelegationError) as caught:
                    await delegation.handle(parent.process_id, parent.attempt_id, "spawn", bad_body)
                assert caught.value.code == "invalid_child_spec"

            # Invalid budget_fraction boundaries.
            for bad_fraction in (0, -0.1, 0.5001, 1.0, True, False, "0.25", float("nan"), float("inf")):
                with pytest.raises(DelegationError) as caught:
                    await delegation.handle(
                        parent.process_id,
                        parent.attempt_id,
                        "spawn",
                        {"objective": "ok", "budget_fraction": bad_fraction},
                    )
                assert caught.value.code == "invalid_budget_fraction"

            # Invalid capabilities shapes and 33-entry overflow.
            thirty_three = [{"resource": "network", "actions": ["connect"], "scope": "a.example.com"}] * 33
            for bad_caps in (
                "not-a-list",
                thirty_three,
                ["not-a-dict"],
                [{"resource": "bogus", "actions": ["read"], "scope": "*"}],
                [{"resource": "network", "actions": [], "scope": "a.example.com"}],
                [{"resource": "network", "actions": 123, "scope": "a.example.com"}],
                [{"resource": "network", "actions": ["connect"], "scope": 42}],
            ):
                with pytest.raises(DelegationError) as caught:
                    await delegation.handle(
                        parent.process_id,
                        parent.attempt_id,
                        "spawn",
                        {"objective": "ok", "capabilities": bad_caps},
                    )
                assert caught.value.code == "invalid_capabilities"

            # Privilege widening fails closed with AuthorizationError and creates no child.
            for widening in (
                [{"resource": "secret", "actions": ["read"], "scope": "svc/other"}],
                [{"resource": "secret", "actions": ["read"], "scope": "svc/revoked"}],
                [{"resource": "network", "actions": ["listen"], "scope": "api.example.com"}],
                [{"resource": "network", "actions": ["connect"], "scope": "*"}],
            ):
                with pytest.raises(AuthorizationError, match="delegation_widens_authority"):
                    await delegation.handle(
                        parent.process_id,
                        parent.attempt_id,
                        "spawn",
                        {"objective": "escalate", "capabilities": widening},
                    )

            assert [p for p in kernel.processes.values() if p.parent_id == parent.process_id] == []

            # After parent completes, handle rejects as requester_not_running.
            executor.parent_release.set()
            assert (await parent_task).status == OutcomeStatus.COMPLETED
            with pytest.raises(DelegationError) as caught:
                await delegation.handle(parent.process_id, parent.attempt_id, "spawn", {"objective": "late"})
            assert caught.value.code == "requester_not_running"
        finally:
            store.close()
            node_store.close()

    asyncio.run(exercise())


def test_child_delegation_budget_flooring_narrowing_metadata_and_summary_rules(tmp_path):
    async def exercise():
        store, node_store, kernel, scheduler, delegation, policy, executor = build_stack(tmp_path)
        try:
            parent = kernel.create(
                ProcessSpec(
                    "parent",
                    "worker",
                    inputs={"role": "parent"},
                    budget={"tokens": 101},
                    metadata={"team": "alpha"},
                )
            )
            kernel.authority.issue(parent.process_id, Resource.NETWORK, frozenset({"connect", "listen"}), "*.example.com")

            parent_task = asyncio.create_task(scheduler.run(parent.process_id, policy))
            await asyncio.wait_for(executor.parent_started.wait(), 5)

            # Child 1: explicit max budget_fraction=0.5 floors 101 * 0.5 -> 50, narrows grant, caps summary at 400 words.
            reply_1 = await delegation.handle(
                parent.process_id,
                parent.attempt_id,
                "spawn",
                {
                    "objective": "narrowed child",
                    "budget_fraction": 0.5,
                    "capabilities": [{"resource": "network", "actions": ["connect"], "scope": "api.example.com"}],
                },
            )
            assert reply_1["state"] == "completed"
            assert reply_1["approved"] is True
            assert reply_1["reason"] == "child_done"
            assert reply_1["artifacts"] == []
            summary_words = reply_1["summary"].split()
            assert len(summary_words) == 400
            assert summary_words[0] == "w0"
            assert summary_words[-1] == "w399"

            child_1 = kernel.processes[reply_1["child_id"]]
            assert child_1.parent_id == parent.process_id
            assert child_1.spec.budget == {"tokens": 50}
            assert child_1.spec.metadata == {"team": "alpha"}
            child_net = [c for c in kernel.authority.view(child_1.process_id) if c.resource == Resource.NETWORK]
            assert [(sorted(c.actions), c.scope, c.issuer) for c in child_net] == [
                (["connect"], "api.example.com", parent.process_id)
            ]

            # Child 2: default budget_fraction=0.25 floors 101 * 0.25 -> 25.
            reply_2 = await delegation.handle(
                parent.process_id,
                parent.attempt_id,
                "spawn",
                {"objective": "default fraction"},
            )
            child_2 = kernel.processes[reply_2["child_id"]]
            assert child_2.spec.budget == {"tokens": 25}
            assert reply_2["approved"] is True

            # Child 3: failed child returns no summary, no artifacts, and leaks no stdout.
            reply_3 = await delegation.handle(
                parent.process_id,
                parent.attempt_id,
                "spawn",
                {"objective": "failing child", "inputs": {"fail": True}},
            )
            assert reply_3["state"] == "failed"
            assert reply_3["approved"] is False
            assert reply_3["reason"] == "child_failed"
            assert "summary" not in reply_3
            assert "artifacts" not in reply_3
            assert "private partial output" not in json.dumps(reply_3)

            executor.parent_release.set()
            assert (await parent_task).status == OutcomeStatus.COMPLETED
        finally:
            store.close()
            node_store.close()

    asyncio.run(exercise())


def test_child_delegation_cancellation_propagates_to_child_tree(tmp_path):
    async def exercise():
        store, node_store, kernel, scheduler, delegation, policy, executor = build_stack(tmp_path)
        try:
            parent = kernel.create(ProcessSpec("parent", "worker", inputs={"role": "parent"}, budget={"tokens": 100}))
            parent_task = asyncio.create_task(scheduler.run(parent.process_id, policy))
            await asyncio.wait_for(executor.parent_started.wait(), 5)

            delegate_task = asyncio.create_task(
                delegation.handle(
                    parent.process_id,
                    parent.attempt_id,
                    "spawn",
                    {"objective": "hanging child", "inputs": {"hang": True}},
                )
            )
            await asyncio.wait_for(executor.child_started.wait(), 5)

            children = [p for p in kernel.processes.values() if p.parent_id == parent.process_id]
            assert len(children) == 1
            child_id = children[0].process_id

            delegate_task.cancel()
            with pytest.raises(asyncio.CancelledError):
                await delegate_task
            assert kernel.processes[child_id].state == State.CANCELLED

            executor.parent_release.set()
            assert (await parent_task).status == OutcomeStatus.COMPLETED
        finally:
            store.close()
            node_store.close()

    asyncio.run(exercise())
