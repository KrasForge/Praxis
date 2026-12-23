import asyncio
import functools
from collections.abc import Awaitable, Callable
from dataclasses import asdict, replace
import json
from typing import Any, Protocol, runtime_checkable
import uuid

from praxis._shared import check_nonneg_metrics, sha256_hex
from praxis.executors.outcomes import Outcome, OutcomeStatus
from praxis.executors.protocol import ExecutionRequest, Executor
from praxis.kernel.events import Event
from praxis.kernel.spec import ProcessSpec
from praxis.kernel.usage import MEASURES
from praxis.observability.redaction import RedactionPolicy
from praxis.observability.tracing import TraceContext
from praxis.remote.bundle import WorkspaceBundle
from praxis.remote.dispatch import Dispatch
from praxis.remote.secrets import SecretConsumer, WorkerSecrets
from praxis.remote.workers import Worker, WorkerError
from praxis.storage.sqlite import SQLiteStore
from praxis.workspaces.local import LocalWorkspaces

UsageReporter = Callable[[str, str, dict[str, int]], None]
KernelRequester = Callable[[str, str, dict[str, Any]], Awaitable[dict[str, Any]]]
REQUEST_KINDS = frozenset({"spawn"})
_CONTROL_FIELDS = frozenset({"operation", "execution_id", "attempt_id", "generation"})
_WORKER_FIELDS: dict[str, frozenset[str]] = {
    "dispatch": frozenset({"operation", "dispatch"}),
    "poll": frozenset({"operation", "execution_id", "after"}),
    "reply": _CONTROL_FIELDS | {"request_id", "reply"},
    "cancel": _CONTROL_FIELDS,
    "verdict": _CONTROL_FIELDS | {"approved"},
}


@runtime_checkable
class UsageReporting(Protocol):
    def bind_usage_reporter(self, reporter: UsageReporter) -> None: ...


@runtime_checkable
class KernelRequests(Protocol):
    def bind_kernel_requests(self, requester: KernelRequester) -> None: ...


@runtime_checkable
class VerdictReceiving(Protocol):
    def record_verdict(self, process_id: str, attempt_id: str, approved: bool) -> None:
        """What the kernel made of a finished attempt. The same verdict can arrive more than once."""
        ...


class WorkerNode:
    def __init__(
        self,
        worker: Worker,
        store: SQLiteStore,
        workspaces: LocalWorkspaces,
        executors: dict[str, Executor],
        authenticate: Callable[[str], bool],
        *,
        secrets: WorkerSecrets | None = None,
        redaction: RedactionPolicy | None = None,
    ):
        self.worker = worker
        self.store = store
        self.workspaces = workspaces
        self.executors = dict(executors)
        self.authenticate = authenticate
        self.tasks: dict[str, asyncio.Task[None]] = {}
        self.started: dict[str, asyncio.Event] = {}
        self.running: dict[str, Dispatch] = {}
        self.redaction = redaction or (secrets.redaction if secrets is not None else RedactionPolicy())
        self.pending: dict[str, tuple[str, asyncio.Future[dict[str, Any]]]] = {}
        for executor in self.executors.values():
            if isinstance(executor, UsageReporting):
                executor.bind_usage_reporter(self.report_usage)
            if isinstance(executor, KernelRequests):
                executor.bind_kernel_requests(self.request)
            if secrets is not None and isinstance(executor, SecretConsumer):
                executor.bind_secrets(secrets.environment)
        with store._transaction() as conn:
            conn.execute("CREATE TABLE IF NOT EXISTS remote_jobs (id TEXT PRIMARY KEY, digest TEXT, dispatch TEXT, result TEXT)")
            conn.execute(
                "CREATE TABLE IF NOT EXISTS remote_events (cursor INTEGER PRIMARY KEY AUTOINCREMENT, execution_id TEXT, body TEXT)"
            )
            conn.execute("CREATE INDEX IF NOT EXISTS remote_events_execution_cursor ON remote_events(execution_id, cursor)")

    def _append_event(self, exec_id: str, event: Event) -> None:
        with self.store._transaction() as conn:
            conn.execute("INSERT INTO remote_events(execution_id,body) VALUES(?,?)", (exec_id, event.to_json()))

    def _load_control(self, data: dict[str, Any]) -> tuple[str, Dispatch, str | None]:
        identity = data.get("execution_id")
        with self.store._transaction() as conn:
            row = conn.execute("SELECT dispatch,result FROM remote_jobs WHERE id=?", (identity,)).fetchone()
        if row is None:
            raise WorkerError("remote_execution_not_found")
        disp = Dispatch.from_json(row[0])
        if (
            data.get("attempt_id") != disp.attempt_id
            or data.get("generation") != self.worker.generation
            or disp.generation != self.worker.generation
        ):
            raise WorkerError("stale_remote_control")
        return str(identity), disp, row[1]

    async def rpc(self, data: dict[str, Any], credential: str) -> dict[str, Any]:
        try:
            authorized = self.authenticate(credential) is True
        except Exception:
            authorized = False
        if not authorized:
            raise WorkerError("dispatch_unauthorized")
        op = data.get("operation")
        allowed = _WORKER_FIELDS.get(op) if isinstance(op, str) else None
        if allowed is not None and set(data) - allowed:
            raise ValueError("unknown_worker_field")
        if op == "dispatch":
            disp = Dispatch.from_json(json.dumps(data["dispatch"]))
            if (disp.worker_id, disp.generation) != (self.worker.worker_id, self.worker.generation):
                raise WorkerError("stale_worker_generation")
            raw = disp.to_json()
            digest = sha256_hex(raw.encode())
            with self.store._transaction() as conn:
                prev = conn.execute("SELECT digest FROM remote_jobs WHERE id=?", (disp.execution_id,)).fetchone()
                if prev is not None:
                    if prev[0] != digest:
                        raise WorkerError("dispatch_identity_conflict")
                    return {"accepted": True, "duplicate": True, "execution_id": disp.execution_id}
                if disp.executor not in self.executors:
                    raise WorkerError("remote_executor_unavailable")
                conn.execute("INSERT INTO remote_jobs VALUES(?,?,?,NULL)", (disp.execution_id, digest, raw))
            self.started[disp.execution_id] = asyncio.Event()
            task = asyncio.create_task(self._run(disp))
            self.tasks[disp.execution_id] = task
            task.add_done_callback(functools.partial(self._forget, disp.execution_id))
            return {"accepted": True, "duplicate": False, "execution_id": disp.execution_id}
        if op == "poll":
            identity, after = data.get("execution_id"), data.get("after", 0)
            if type(after) is not int or after < 0:
                raise WorkerError("invalid_remote_cursor")
            with self.store._transaction() as conn:
                row = conn.execute("SELECT dispatch,result FROM remote_jobs WHERE id=?", (identity,)).fetchone()
                if row is None:
                    raise WorkerError("remote_execution_not_found")
                disp = Dispatch.from_json(row[0])
                events = [
                    {"cursor": c, "event": json.loads(raw)}
                    for c, raw in conn.execute(
                        "SELECT cursor,body FROM remote_events WHERE execution_id=? AND cursor>? ORDER BY cursor",
                        (identity, after),
                    )
                ]
            return {
                "execution_id": identity,
                "process_id": disp.process_id,
                "attempt_id": disp.attempt_id,
                "generation": disp.generation,
                "events": events,
                "orphaned": row[1] is None and identity not in self.tasks,
                "result": None if row[1] is None else json.loads(row[1]),
            }
        if op == "reply":
            identity, _, _ = self._load_control(data)
            req_id, reply = data.get("request_id"), data.get("reply")
            if not isinstance(req_id, str) or not isinstance(reply, dict):
                raise WorkerError("invalid_kernel_reply")
            waiting = self.pending.get(req_id)
            if waiting is None or waiting[0] != identity:
                return {"accepted": False, "reason": "request_not_pending"}
            if not waiting[1].done():
                waiting[1].set_result(reply)
            return {"accepted": True}
        if op == "cancel":
            identity, disp, res = self._load_control(data)
            if res is not None:
                return {"supported": True, "applied": False, "reason": "already_terminal"}
            if identity not in self.tasks:
                return {"supported": True, "applied": False, "reason": "remote_execution_orphaned"}
            await self.started[identity].wait()
            ctrl = await self.executors[disp.executor].cancel(disp.attempt_id)
            running = self.tasks.get(identity)
            if ctrl.applied and running is not None:
                await running
            return asdict(ctrl)
        if op == "verdict":
            _, disp, res = self._load_control(data)
            approved = data.get("approved")
            if type(approved) is not bool:
                raise WorkerError("invalid_verdict")
            if res is None:
                raise WorkerError("remote_result_pending")
            executor = self.executors.get(disp.executor)
            if not isinstance(executor, VerdictReceiving):
                return {"accepted": False, "reason": "verdict_unsupported"}
            executor.record_verdict(disp.process_id, disp.attempt_id, approved)
            return {"accepted": True}
        raise WorkerError("unsupported_worker_operation")

    def _forget(self, identity: str, task: "asyncio.Task[None]") -> None:
        # The durable result row now answers polls; the in-memory task is no longer needed.
        if self.tasks.get(identity) is task:
            del self.tasks[identity]
            self.started.pop(identity, None)

    def report_usage(self, attempt_id: str, usage_id: str, values: dict[str, int]) -> None:
        disp = self.running.get(attempt_id)
        if disp is None:
            raise WorkerError("remote_attempt_not_running")
        if not isinstance(usage_id, str) or not usage_id or len(usage_id) > 200:
            raise WorkerError("invalid_usage_identity")
        try:
            check_nonneg_metrics(values, MEASURES, "invalid_usage_values")
        except ValueError:
            raise WorkerError("invalid_usage_values") from None
        self._append_event(disp.execution_id, self._event(disp, "worker.usage", {"usage_id": usage_id, "values": dict(sorted(values.items()))}))

    def report_egress(self, attempt_id: str, entry: dict[str, Any]) -> None:
        disp = self.running.get(attempt_id)
        if disp is not None:
            self._append_event(disp.execution_id, self._event(disp, "worker.egress", {"egress": entry}))

    async def request(self, attempt_id: str, kind: str, body: dict[str, Any]) -> dict[str, Any]:
        disp = self.running.get(attempt_id)
        if disp is None:
            raise WorkerError("remote_attempt_not_running")
        if kind not in REQUEST_KINDS or not isinstance(body, dict):
            raise WorkerError("invalid_kernel_request")
        req_id = uuid.uuid4().hex
        fut: asyncio.Future[dict[str, Any]] = asyncio.get_running_loop().create_future()
        self.pending[req_id] = (disp.execution_id, fut)
        try:
            self._append_event(disp.execution_id, self._event(disp, "worker.request", {"request_id": req_id, "kind": kind, "body": body}))
            return await fut
        finally:
            self.pending.pop(req_id, None)

    def _event(self, dispatch: Dispatch, kind: str, extra: dict[str, Any] | None = None) -> Event:
        trace = None if dispatch.trace_json is None else json.loads(
            TraceContext.from_json(dispatch.trace_json).child("worker", dispatch.execution_id).to_json()
        )
        payload = {
            **self.redaction.scrub(extra or {}),
            "attempt_id": dispatch.attempt_id,
            "worker_id": self.worker.worker_id,
            "generation": self.worker.generation,
            "lineage": dispatch.lineage_json,
            "trace": trace,
        }
        return Event(dispatch.process_id, kind, payload, parent_id=dispatch.parent_id)

    async def _run(self, dispatch: Dispatch) -> None:
        handle = None
        bundle = None
        try:
            handle = self.workspaces.create(dispatch.process_id)
            WorkspaceBundle.from_json(dispatch.workspace_json).restore(self.workspaces, handle)
            spec = replace(ProcessSpec.from_json(dispatch.spec_json), executor=dispatch.executor)
            req = ExecutionRequest(
                dispatch.process_id,
                dispatch.attempt_id,
                spec,
                handle.workspace_id,
                self.workspaces.path_for(handle, dispatch.process_id),
                parent_id=dispatch.parent_id,
                lineage_json=dispatch.lineage_json,
                trace_json=dispatch.trace_json,
                authority_json=dispatch.authority_json,
            )
            self.running[dispatch.attempt_id] = dispatch
            self._append_event(dispatch.execution_id, self._event(dispatch, "worker.execution_started"))
            executor = self.executors[dispatch.executor]
            ctrl = await executor.start(req)
            self.started[dispatch.execution_id].set()
            outcome = await executor.collect_result(dispatch.attempt_id) if ctrl.applied else Outcome(OutcomeStatus.UNAVAILABLE, ctrl.reason)
            bundle = json.loads(WorkspaceBundle.capture(self.workspaces, handle).to_json())
        except Exception:
            outcome = Outcome(OutcomeStatus.FAILED, "remote_executor_error")
        self.started[dispatch.execution_id].set()
        self.running.pop(dispatch.attempt_id, None)
        ev = self._event(dispatch, "worker.execution_completed")
        result = {"outcome": self.redaction.scrub(json.loads(outcome.to_json())), "workspace": bundle}
        with self.store._transaction() as conn:
            conn.execute("UPDATE remote_jobs SET result=? WHERE id=?", (json.dumps(result), dispatch.execution_id))
            conn.execute("INSERT INTO remote_events(execution_id,body) VALUES(?,?)", (dispatch.execution_id, ev.to_json()))
        if handle is not None:
            self.workspaces.cleanup(handle)
