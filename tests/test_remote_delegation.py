"""A remote worker asks the kernel for a child process: narrowed, budgeted, verified."""

import asyncio
import json

from praxis.executors.fake import FakeExecutor
from praxis.executors.features import ExecutorFeatures
from praxis.executors.outcomes import Outcome, OutcomeStatus
from praxis.executors.protocol import ControlResult, ExecutionRequest
from praxis.kernel.authority import Authority
from praxis.kernel.capabilities import Resource
from praxis.kernel.runtime import Kernel
from praxis.kernel.spec import ProcessSpec
from praxis.remote.delegation import ChildDelegation
from praxis.remote.heartbeat import Heartbeats, WorkerCapabilities
from praxis.remote.node import WorkerNode
from praxis.remote.placement import DistributedScheduler, WorkerPlacement, WorkerPlacementPolicy
from praxis.remote.workers import WorkerRegistry
from praxis.storage.sqlite import SQLiteStore
from praxis.workspaces.local import LocalWorkspaces

FEATURES = frozenset({"cancel", "resource_reporting"})


class Delegating(FakeExecutor):
    """Parents ask for one child (the request comes from ``inputs.child``) and print the reply."""

    def __init__(self):
        super().__init__()
        self.requester = None
        self.tasks = {}

    @property
    def descriptor(self):
        return ExecutorFeatures("delegating", FEATURES)

    def bind_kernel_requests(self, requester):
        self.requester = requester

    async def start(self, request: ExecutionRequest) -> ControlResult:
        self.requests[request.attempt_id] = request
        self.tasks[request.attempt_id] = asyncio.create_task(self._run(request))
        return ControlResult(True, True, "started")

    async def _run(self, request):
        inputs = request.spec.inputs
        if "child" in inputs:
            reply = await self.requester(request.attempt_id, "spawn", inputs["child"])
            return Outcome(OutcomeStatus.COMPLETED, "parent_done", stdout=json.dumps(reply))
        if inputs.get("fail"):
            return Outcome(OutcomeStatus.FAILED, "child_failed", stdout="secret partial notes", exit_code=1)
        return Outcome(OutcomeStatus.COMPLETED, "child_done", stdout="found three relevant papers " * 200)

    async def collect_result(self, attempt_id):
        return await asyncio.shield(self.tasks[attempt_id])

    async def cancel(self, attempt_id):
        self.tasks[attempt_id].cancel()
        return ControlResult(True, True, "cancelled")


def stack(tmp_path, *, handler=True):
    store = SQLiteStore(tmp_path / "db")
    registry = WorkerRegistry(store, lambda credential, identity: "owner")
    heartbeats = Heartbeats(registry, ttl_seconds=60)
    registry.register("w", "boot", 1, "credential")
    heartbeats.heartbeat("w", 1, 1, WorkerCapabilities((ExecutorFeatures("delegating", FEATURES),),
                                                       frozenset({"local"}), 4), "credential")
    kernel = Kernel(store, LocalWorkspaces(tmp_path / "controller"), {},
                    authority=Authority(execution_defaults=frozenset({"delegating"})))
    executor = Delegating()
    nodes = {}

    class Transport:
        def __init__(self, worker):
            if worker.worker_id not in nodes:
                nodes[worker.worker_id] = WorkerNode(worker, SQLiteStore(tmp_path / "w.db"),
                                                     LocalWorkspaces(tmp_path / "w"), {"delegating": executor},
                                                     lambda credential: True)
            self.node = nodes[worker.worker_id]

        async def request(self, method, path, body=None):
            return await self.node.rpc(body, "credential")

    scheduler = DistributedScheduler(kernel, WorkerPlacement(heartbeats), Transport)
    policy = WorkerPlacementPolicy("delegating", required_features=frozenset({"cancel"}))
    if handler:
        scheduler.request_handler = ChildDelegation(scheduler, lambda child_id: policy).handle
    return kernel, scheduler, policy


def run_parent(tmp_path, child_request, *, handler=True, grants=()):
    kernel, scheduler, policy = stack(tmp_path, handler=handler)
    parent = kernel.create(ProcessSpec("parent", "delegating", inputs={"child": child_request},
                                       budget={"tokens": 1000}))
    for resource, actions, scope in grants:
        kernel.authority.issue(parent.process_id, resource, frozenset(actions), scope)

    async def go():
        return await scheduler.run(parent.process_id, policy)
    outcome = asyncio.run(go())
    return kernel, parent, outcome, json.loads(outcome.stdout) if outcome.stdout else None


def test_a_child_gets_narrowed_grants_half_the_budget_and_returns_a_verified_summary(tmp_path):
    kernel, parent, outcome, reply = run_parent(
        tmp_path, {"objective": "read papers", "capabilities": [
            {"resource": "network", "actions": ["connect"], "scope": "api.openalex.org"}], "budget_fraction": 0.5},
        grants=[(Resource.NETWORK, ["connect", "listen"], "*.openalex.org")])
    assert outcome.status == OutcomeStatus.COMPLETED
    child = kernel.processes[reply["child_id"]]
    assert child.parent_id == parent.process_id
    assert reply["approved"] is True and reply["state"] == "completed"
    assert len(reply["summary"].split()) == 400                      # bounded summary
    network = [c for c in kernel.authority.view(child.process_id) if c.resource == Resource.NETWORK]
    assert [(sorted(c.actions), c.scope, c.issuer) for c in network] == [(["connect"], "api.openalex.org",
                                                                          parent.process_id)]
    assert child.spec.budget == {"tokens": 500}


def test_privilege_escalation_fails_closed_and_creates_no_child(tmp_path):
    kernel, parent, outcome, reply = run_parent(
        tmp_path, {"objective": "exfiltrate", "capabilities": [
            {"resource": "secret", "actions": ["read"], "scope": "prod-db-password"}]},
        grants=[(Resource.NETWORK, ["connect"], "*")])
    assert reply == {"error": "delegation_widens_authority"}
    assert [p for p in kernel.processes.values() if p.parent_id == parent.process_id] == []


def test_an_unverified_child_returns_no_content(tmp_path):
    kernel, parent, outcome, reply = run_parent(
        tmp_path, {"objective": "fails", "inputs": {"fail": True}})
    assert reply["approved"] is False and reply["state"] == "failed"
    assert "summary" not in reply and "secret partial notes" not in json.dumps(reply)


def test_without_a_handler_the_kernel_refuses_requests(tmp_path):
    _, _, _, reply = run_parent(tmp_path, {"objective": "x"}, handler=False)
    assert reply == {"error": "unsupported_request"}


def test_a_budget_fraction_above_half_is_refused(tmp_path):
    _, _, _, reply = run_parent(tmp_path, {"objective": "x", "budget_fraction": 0.9})
    assert reply == {"error": "invalid_budget_fraction"}


def test_replies_from_a_stale_generation_or_for_unknown_requests_are_refused(tmp_path):
    from praxis.kernel.lineage import Lineage
    from praxis.remote.bundle import WorkspaceBundle
    from praxis.remote.dispatch import Dispatch
    from praxis.remote.workers import Worker, WorkerError
    from praxis.workspaces.protocol import WorkspaceHandle

    worker = Worker("w", "owner", "boot")
    executor = Delegating()
    node = WorkerNode(worker, SQLiteStore(tmp_path / "w.db"), LocalWorkspaces(tmp_path / "w"),
                      {"delegating": executor}, lambda credential: True)
    controller = LocalWorkspaces(tmp_path / "c")
    handle = controller.create("p")
    dispatch = Dispatch("w", 1, "p", "a", "delegating", ProcessSpec("t", "delegating").to_json(),
                        WorkspaceBundle.capture(controller, WorkspaceHandle(handle.workspace_id, "p", "local")).to_json(),
                        Lineage("p", "a").to_json())

    async def go():
        await node.rpc({"operation": "dispatch", "dispatch": json.loads(dispatch.to_json())}, "c")
        base = {"operation": "reply", "execution_id": dispatch.execution_id, "attempt_id": "a",
                "request_id": "nope", "reply": {}}
        unknown = await node.rpc({**base, "generation": 1}, "c")
        try:
            await node.rpc({**base, "generation": 2}, "c")
        except WorkerError as exc:
            return unknown, exc.code
    unknown, stale = asyncio.run(go())
    assert unknown == {"accepted": False, "reason": "request_not_pending"}
    assert stale == "stale_remote_control"
