"""Kernel-attached authority view and worker usage reports over the remote dispatch channel."""

import asyncio
import json
import time
from datetime import datetime, timedelta, timezone

import pytest

from praxis.executors.fake import FakeExecutor
from praxis.executors.outcomes import Outcome, OutcomeStatus
from praxis.executors.protocol import ControlResult, ExecutionRequest
from praxis.executors.remote import RemoteExecutor
from praxis.kernel.allocation import BudgetExceeded, BudgetManager
from praxis.kernel.authority import Authority
from praxis.kernel.budgets import ResourceBudget
from praxis.kernel.capabilities import Resource
from praxis.kernel.lineage import Lineage
from praxis.kernel.spec import ProcessSpec
from praxis.kernel.usage import UsageLedger
from praxis.remote.asgi import WorkerApplication
from praxis.remote.bundle import WorkspaceBundle
from praxis.remote.dispatch import Dispatch
from praxis.remote.node import WorkerNode
from praxis.remote.workers import Worker
from praxis.storage.sqlite import SQLiteStore
from praxis.transport.http import TransportError
from praxis.workspaces.local import LocalWorkspaces
from praxis.workspaces.protocol import WorkspaceHandle


class Transport:
    def __init__(self, app):
        self.app = app
        self.requests = []

    async def request(self, method, path, body=None):
        self.requests.append(body)
        sent = []

        async def receive():
            return {"type": "http.request", "body": json.dumps(body).encode()}

        async def send(message):
            sent.append(message)
        await self.app({"type": "http", "method": method, "path": path,
                        "headers": [(b"authorization", b"Bearer kernel")]}, receive, send)
        if sent[0]["status"] != 200:
            raise TransportError("http_error", sent[0]["status"])
        return json.loads(sent[1]["body"])


class MeteredExecutor(FakeExecutor):
    """Records the request it was given and reports usage while running."""

    def __init__(self, reports):
        super().__init__()
        self.reports = reports
        self.reporter = None
        self.seen = []
        self.release = asyncio.Event()

    def bind_usage_reporter(self, reporter):
        self.reporter = reporter

    async def start(self, request: ExecutionRequest) -> ControlResult:
        self.seen.append(request)
        self.requests[request.attempt_id] = request
        for usage_id, values in self.reports:
            self.reporter(request.attempt_id, usage_id, values)
        return ControlResult(True, True, "started")

    async def collect_result(self, attempt_id: str) -> Outcome:
        await self.release.wait()
        return Outcome(OutcomeStatus.COMPLETED, "metered")

    async def cancel(self, attempt_id: str) -> ControlResult:
        self.release.set()
        return ControlResult(True, True, "cancelled")


def setup(tmp_path, executor):
    worker = Worker("w", "operator", "boot")
    worker_ws = LocalWorkspaces(tmp_path / "worker")
    node = WorkerNode(worker, SQLiteStore(tmp_path / "worker.db"), worker_ws, {"metered": executor},
                      lambda token: token == "Bearer kernel")
    transport = Transport(WorkerApplication(node))
    controller = LocalWorkspaces(tmp_path / "controller")
    adapter = RemoteExecutor(worker, "metered", controller, transport, features=frozenset({"cancel"}))
    handle = controller.create("p")
    request = ExecutionRequest("p", "a", ProcessSpec("task", "remote"), handle.workspace_id,
                               controller.path_for(handle, "p"))
    return node, adapter, request, transport


def test_view_lists_only_currently_valid_grants():
    authority = Authority()
    authority.configure_process("p")
    live = authority.issue("p", Resource.NETWORK, frozenset({"connect"}), "api.example.com")
    gone = authority.issue("p", Resource.SECRET, frozenset({"read"}), "token")
    expired = authority.issue("p", Resource.FILESYSTEM, frozenset({"read"}), "/data",
                              expires_at=(datetime.now(timezone.utc) + timedelta(milliseconds=50)).isoformat())
    authority.issue("other", Resource.NETWORK, frozenset({"connect"}), "*")
    authority.revoke(gone.capability_id, actor="kernel", reason="test")
    time.sleep(0.1)
    assert [c.capability_id for c in authority.view("p")] == [live.capability_id]
    assert expired.capability_id not in {c.capability_id for c in authority.view("p")}


def test_dispatch_authority_must_name_the_dispatched_process(tmp_path):
    authority = Authority()
    authority.configure_process("p")
    authority.configure_process("q")
    other = authority.issue("q", Resource.NETWORK, frozenset({"connect"}), "*")
    workspaces = LocalWorkspaces(tmp_path)
    handle = workspaces.create("p")
    base = dict(worker_id="w", generation=1, process_id="p", attempt_id="a", executor="x",
                spec_json=ProcessSpec("t", "x").to_json(),
                workspace_json=WorkspaceBundle.capture(workspaces, WorkspaceHandle(handle.workspace_id, "p", "local")).to_json(),
                lineage_json=Lineage("p", "a").to_json())
    Dispatch(**base, authority_json="[]")
    with pytest.raises(ValueError, match="recipient_mismatch"):
        Dispatch(**base, authority_json=json.dumps([json.loads(other.to_json())]))
    with pytest.raises(ValueError):
        Dispatch(**base, authority_json='{"not": "a list"}')


def test_worker_receives_the_kernel_view_and_reports_usage_with_cache_counters(tmp_path):
    authority = Authority()
    authority.configure_process("p")
    grant = authority.issue("p", Resource.NETWORK, frozenset({"connect"}), "api.example.com")
    executor = MeteredExecutor([("turn-1", {"tokens": 120, "tool_calls": 1, "cache_read_input_tokens": 900,
                                            "cache_creation_input_tokens": 40})])
    node, adapter, request, _ = setup(tmp_path, executor)
    adapter.authority_view = authority.view
    usage = UsageLedger([])
    usage.register("p")
    adapter.usage_sink = lambda process_id, attempt_id, usage_id, values: usage.record(process_id, attempt_id, usage_id, values)

    async def go():
        assert (await adapter.start(request)).applied
        while not executor.seen:
            await asyncio.sleep(0.01)
        executor.release.set()
        return await adapter.collect_result("a")
    outcome = asyncio.run(go())
    assert outcome.status == OutcomeStatus.COMPLETED
    view = json.loads(executor.seen[0].authority_json)
    assert [g["capability_id"] for g in view] == [grant.capability_id]
    assert usage.total("p") == {"tokens": 120, "tool_calls": 1, "cache_read_input_tokens": 900,
                                "cache_creation_input_tokens": 40}
    usage_ids = list(usage.entries)
    assert usage_ids == [f"{adapter.dispatches['a'].execution_id}:turn-1"]
    assert "worker.usage" in [e.type for e in adapter.events]


def test_cache_counters_are_measured_but_never_budgeted():
    usage = UsageLedger([])
    budgets = BudgetManager(usage)
    usage.register("p")
    budgets.allocate("p", ResourceBudget(tokens=10))
    usage.record("p", "a", "u", {"cache_read_input_tokens": 10_000})
    with pytest.raises(ValueError):
        budgets.check("p", {"cache_read_input_tokens": 1})


def test_a_usage_report_over_budget_cancels_the_remote_run(tmp_path):
    executor = MeteredExecutor([("turn-1", {"tokens": 500})])
    node, adapter, request, transport = setup(tmp_path, executor)

    def sink(process_id, attempt_id, usage_id, values):
        raise BudgetExceeded("tokens")
    adapter.usage_sink = sink

    async def go():
        await adapter.start(request)
        return await adapter.collect_result("a")
    outcome = asyncio.run(go())
    assert outcome.status == OutcomeStatus.BUDGET_EXHAUSTED and outcome.reason == "remote_budget_exhausted"
    assert any(body and body.get("operation") == "cancel" for body in transport.requests)


def test_usage_with_forged_provenance_is_a_protocol_error(tmp_path):
    executor = MeteredExecutor([])
    node, adapter, request, _ = setup(tmp_path, executor)

    async def go():
        await adapter.start(request)
        while not executor.seen:
            await asyncio.sleep(0.01)
        dispatch = adapter.dispatches["a"]
        forged = node._event(dispatch, "worker.usage", {"usage_id": "x", "values": {"tokens": 1}})
        body = json.loads(forged.to_json())
        body["payload"]["generation"] = 99
        with node.store._transaction() as connection:
            connection.execute("INSERT INTO remote_events(execution_id,body) VALUES(?,?)",
                               (dispatch.execution_id, json.dumps(body)))
        return await adapter.collect_result("a")
    outcome = asyncio.run(go())
    assert outcome.status == OutcomeStatus.FAILED and outcome.reason == "remote_protocol_error"


def test_reports_for_unknown_attempts_or_unknown_measures_are_refused(tmp_path):
    executor = MeteredExecutor([])
    node, *_ = setup(tmp_path, executor)
    from praxis.remote.workers import WorkerError
    with pytest.raises(WorkerError, match="not_running"):
        node.report_usage("nope", "u", {"tokens": 1})
    node.running["a"] = object()
    with pytest.raises(WorkerError, match="invalid_usage_values"):
        node.report_usage("a", "u", {"gpu_hours": 1})


def test_a_result_carries_cache_counters_in_its_usage(tmp_path):
    from praxis.executors.outcomes import Outcome
    from praxis.kernel.lifecycle import State
    from praxis.kernel.results import ProcessResult

    usage = {"tokens": 10, "cache_read_input_tokens": 900, "cache_creation_input_tokens": 5}
    result = ProcessResult("p", "a", State.FAILED, Outcome(OutcomeStatus.FAILED, "stopped", exit_code=1), usage=usage)
    assert ProcessResult.from_json(result.to_json()).usage == usage
