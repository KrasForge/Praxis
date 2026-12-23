import asyncio
from collections.abc import Awaitable, Callable
import json
from typing import Any

from praxis.executors.fake import FakeExecutor
from praxis.executors.features import ExecutorFeatures
from praxis.executors.outcomes import Outcome, OutcomeStatus
from praxis.executors.protocol import ControlResult, ExecutionRequest
from praxis.kernel.allocation import BudgetExceeded
from praxis.kernel.capabilities import Capability
from praxis.kernel.events import Event
from praxis.kernel.lineage import Lineage
from praxis.observability.spans import untraced
from praxis.observability.tracing import TraceContext, process_context
from praxis.remote.bundle import WorkspaceBundle
from praxis.remote.dispatch import Dispatch
from praxis.remote.egress import check_report
from praxis.remote.workers import Worker
from praxis.transport.http import JSONTransport, TransportError
from praxis.workspaces.local import LocalWorkspaces
from praxis.workspaces.protocol import WorkspaceHandle

_EVENT_TYPES = frozenset({"worker.execution_started", "worker.execution_completed", "worker.usage", "worker.request", "worker.egress"})


class RemoteExecutor(FakeExecutor):
    def __init__(
        self,
        worker: Worker,
        executor: str,
        workspaces: LocalWorkspaces,
        transport: JSONTransport,
        event_sink: Callable[[Event], None] | None = None,
        features: frozenset[str] = frozenset(),
    ):
        super().__init__()
        self.generation_current: Callable[[], bool] = lambda: True
        self.control_features = features & {"cancel"}
        self.reporting_features = features & {"resource_reporting"}
        self.worker = worker
        self.executor = executor
        self.workspaces = workspaces
        self.transport = transport
        self.event_sink = event_sink
        self.dispatches: dict[str, Dispatch] = {}
        self.cursors: dict[str, int] = {}
        self.events: list[Event] = []
        self.result_locks: dict[str, asyncio.Lock] = {}
        self.authority_view: Callable[[str], tuple[Capability, ...]] | None = None
        self.usage_sink: Callable[[str, str, str, dict[str, int]], None] | None = None
        self.request_handler: Callable[[str, str, str, dict[str, Any]], Awaitable[dict[str, Any]]] | None = None
        self.request_tasks: dict[str, dict[str, asyncio.Task[None]]] = {}

    @property
    def descriptor(self) -> ExecutorFeatures:
        return ExecutorFeatures("remote", frozenset({"streaming"}) | self.control_features | self.reporting_features)

    async def _rpc(self, **payload: Any) -> dict[str, Any]:
        return await self.transport.request("POST", "/v1/worker", payload)

    def _emit(self, event: Event) -> None:
        self.events.append(event)
        if self.event_sink:
            self.event_sink(event)

    async def start(self, request: ExecutionRequest) -> ControlResult:
        if request.attempt_id in self.requests:
            if self.requests[request.attempt_id] != request:
                return ControlResult(True, False, "identity_conflict")
            return await self.reconnect(request.attempt_id)
        handle = WorkspaceHandle(request.workspace_id, request.process_id, "local")
        if self.workspaces.path_for(handle, request.process_id) != request.workspace_path.resolve():
            return ControlResult(True, False, "workspace_mismatch")
        authority = None if self.authority_view is None else json.dumps(
            [json.loads(c.to_json()) for c in self.authority_view(request.process_id)], sort_keys=True
        )
        trace = request.trace_json or process_context(request.process_id, lambda _: None).child("attempt", request.attempt_id).to_json()
        disp = Dispatch(
            self.worker.worker_id,
            self.worker.generation,
            request.process_id,
            request.attempt_id,
            self.executor,
            request.spec.to_json(),
            WorkspaceBundle.capture(self.workspaces, handle).to_json(),
            request.lineage_json or Lineage(request.process_id, request.attempt_id).to_json(),
            request.parent_id,
            trace_json=trace,
            authority_json=authority,
        )
        self.requests[request.attempt_id] = request
        self.dispatches[request.attempt_id] = disp
        self._emit(
            Event(
                request.process_id,
                "worker.dispatch_pending",
                {"attempt_id": request.attempt_id, "worker_id": self.worker.worker_id, "execution_id": disp.execution_id, "lineage": disp.lineage_json},
                parent_id=request.parent_id,
            )
        )
        return await self.reconnect(request.attempt_id)

    async def reconnect(self, attempt_id: str) -> ControlResult:
        disp = self.dispatches.get(attempt_id)
        if disp is None:
            return ControlResult(True, False, "attempt_not_found")
        try:
            reply = await self._rpc(operation="dispatch", dispatch=json.loads(disp.to_json()))
            if reply.get("accepted") is not True or reply.get("execution_id") != disp.execution_id:
                return ControlResult(True, False, "remote_dispatch_rejected")
        except TransportError:
            return ControlResult(True, True, "remote_dispatch_uncertain")
        return ControlResult(True, True, "duplicate" if reply.get("duplicate") else "started")

    async def collect_result(self, attempt_id: str) -> Outcome:
        async with self.result_locks.setdefault(attempt_id, asyncio.Lock()):
            try:
                return await self._collect_result(attempt_id)
            finally:
                if attempt_id in self.results:
                    self._stop_requests(attempt_id)

    def _validate_event(self, disp: Dispatch, attempt_id: str, entry: dict[str, Any], expected_trace: Any) -> Event:
        ev = Event.from_json(json.dumps(entry["event"]))
        p = ev.payload
        if ev.process_id != disp.process_id or ev.parent_id != disp.parent_id or p.get("attempt_id") != attempt_id:
            raise ValueError("remote_event_identity_mismatch")
        if (
            ev.type not in _EVENT_TYPES
            or p.get("worker_id") != self.worker.worker_id
            or p.get("generation") != self.worker.generation
            or p.get("lineage") != disp.lineage_json
        ):
            raise ValueError("remote_event_provenance_mismatch")
        if p.get("trace") != expected_trace:
            raise ValueError("remote_trace_mismatch")
        if type(entry["cursor"]) is not int or entry["cursor"] <= self.cursors.get(attempt_id, 0):
            raise ValueError("remote_event_cursor_replay")
        return ev

    async def _collect_result(self, attempt_id: str) -> Outcome:
        if attempt_id in self.results:
            return self.results[attempt_id]
        disp = self.dispatches.get(attempt_id)
        if disp is None:
            return Outcome(OutcomeStatus.UNAVAILABLE, "attempt_not_found")
        expected_trace = None if disp.trace_json is None else json.loads(
            TraceContext.from_json(disp.trace_json).child("worker", disp.execution_id).to_json()
        )
        try:
            while True:
                if not self.generation_current():
                    return Outcome(OutcomeStatus.PARTIAL, "remote_generation_fenced")
                with untraced():  # twenty times a second
                    reply = await self._rpc(operation="poll", execution_id=disp.execution_id, after=self.cursors.get(attempt_id, 0))
                if (reply.get("execution_id"), reply.get("process_id"), reply.get("attempt_id"), reply.get("generation")) != (
                    disp.execution_id, disp.process_id, attempt_id, self.worker.generation
                ):
                    raise ValueError("remote_result_identity_mismatch")
                for entry in reply["events"]:
                    ev = self._validate_event(disp, attempt_id, entry, expected_trace)
                    if ev.type == "worker.request":
                        req_id, kind, body = ev.payload.get("request_id"), ev.payload.get("kind"), ev.payload.get("body")
                        if not isinstance(req_id, str) or not req_id or not isinstance(kind, str) or not isinstance(body, dict):
                            raise ValueError("remote_request_invalid")
                        tasks = self.request_tasks.setdefault(attempt_id, {})
                        if req_id not in tasks:
                            tasks[req_id] = asyncio.create_task(self._answer(disp, attempt_id, req_id, kind, body))
                    elif ev.type == "worker.egress":
                        check_report(ev.payload.get("egress"))
                    elif ev.type == "worker.usage":
                        usage_id, values = ev.payload.get("usage_id"), ev.payload.get("values")
                        if not isinstance(usage_id, str) or not usage_id or not isinstance(values, dict):
                            raise ValueError("remote_usage_invalid")
                        if self.usage_sink is not None:
                            try:
                                self.usage_sink(disp.process_id, attempt_id, f"{disp.execution_id}:{usage_id}", values)
                            except BudgetExceeded:
                                self.cursors[attempt_id] = entry["cursor"]
                                await self._cancel_remote(disp, attempt_id)
                                outcome = Outcome(OutcomeStatus.BUDGET_EXHAUSTED, "remote_budget_exhausted")
                                self.results[attempt_id] = outcome
                                return outcome
                    self._emit(ev)
                    self.cursors[attempt_id] = entry["cursor"]
                if reply.get("orphaned") is True:
                    self._stop_requests(attempt_id)
                    return Outcome(OutcomeStatus.PARTIAL, "remote_execution_orphaned")
                if reply["result"] is not None:
                    if not self.generation_current():
                        return Outcome(OutcomeStatus.PARTIAL, "remote_generation_fenced")
                    result = reply["result"]
                    outcome = Outcome.from_json(json.dumps(result["outcome"]))
                    if result["workspace"] is not None:
                        req = self.requests[attempt_id]
                        WorkspaceBundle.from_json(json.dumps(result["workspace"])).restore(
                            self.workspaces, WorkspaceHandle(req.workspace_id, req.process_id, "local")
                        )
                    self.results[attempt_id] = outcome
                    self._stop_requests(attempt_id)
                    return outcome
                await asyncio.sleep(0.05)
        except TransportError:
            return Outcome(OutcomeStatus.PARTIAL, "remote_transport_unavailable")
        except (ValueError, TypeError, KeyError, AttributeError, RecursionError):
            return Outcome(OutcomeStatus.FAILED, "remote_protocol_error")

    async def _answer(self, dispatch: Dispatch, attempt_id: str, request_id: str, kind: str, body: dict[str, Any]) -> None:
        if self.request_handler is None:
            answer: dict[str, Any] = {"error": "unsupported_request"}
        else:
            try:
                answer = await self.request_handler(dispatch.process_id, attempt_id, kind, body)
            except asyncio.CancelledError:
                raise
            except Exception as exc:
                answer = {"error": str(exc) or getattr(exc, "code", None) or "request_failed"}
        if not self.generation_current():
            return
        try:
            await self._rpc(
                operation="reply",
                execution_id=dispatch.execution_id,
                attempt_id=attempt_id,
                generation=self.worker.generation,
                request_id=request_id,
                reply=answer,
            )
        except TransportError:
            pass

    def _stop_requests(self, attempt_id: str) -> None:
        for task in self.request_tasks.pop(attempt_id, {}).values():
            if not task.done():
                task.cancel()

    async def _cancel_remote(self, dispatch: Dispatch, attempt_id: str) -> None:
        try:
            await self._rpc(operation="cancel", execution_id=dispatch.execution_id, attempt_id=attempt_id, generation=self.worker.generation)
        except TransportError:
            pass

    async def report_verdict(self, attempt_id: str, approved: bool) -> None:
        """Tell the worker whether the kernel approved its result. Only for a worker with the ``verdict`` feature."""
        disp = self.dispatches[attempt_id]
        with untraced():
            await self._rpc(
                operation="verdict", execution_id=disp.execution_id, attempt_id=attempt_id,
                generation=self.worker.generation, approved=approved,
            )

    async def cancel(self, attempt_id: str) -> ControlResult:
        if "cancel" not in self.control_features:
            return ControlResult(False, False, "cancel_unavailable")
        disp = self.dispatches.get(attempt_id)
        if disp is None:
            return ControlResult(True, False, "attempt_not_found")
        try:
            reply = await self._rpc(operation="cancel", execution_id=disp.execution_id, attempt_id=attempt_id, generation=self.worker.generation)
            if any(type(reply.get(k)) is not bool for k in ("supported", "applied")):
                raise ValueError("invalid remote control")
            ctrl = ControlResult(**reply)
            if ctrl.applied:
                await self.collect_result(attempt_id)
            return ctrl
        except TransportError:
            return ControlResult(True, False, "remote_transport_unavailable")
        except (ValueError, TypeError):
            return ControlResult(True, False, "remote_protocol_error")

    def commit_allowed(self, attempt_id: str) -> bool:
        return self.generation_current() and attempt_id in self.results
