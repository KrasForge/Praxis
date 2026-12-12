"""Worker-side durable dispatch and result polling over a JSON RPC boundary."""

import asyncio
import hashlib
import json
import uuid
from collections.abc import Awaitable, Callable
from dataclasses import asdict, replace
from typing import Any, Protocol, runtime_checkable

from praxis.executors.outcomes import Outcome, OutcomeStatus
from praxis.executors.protocol import ExecutionRequest, Executor
from praxis.kernel.events import Event
from praxis.kernel.spec import ProcessSpec
from praxis.kernel.usage import MEASURES
from praxis.observability.tracing import TraceContext
from praxis.remote.bundle import WorkspaceBundle
from praxis.remote.dispatch import Dispatch
from praxis.observability.redaction import RedactionPolicy
from praxis.remote.secrets import SecretConsumer, WorkerSecrets
from praxis.remote.workers import Worker, WorkerError
from praxis.storage.sqlite import SQLiteStore
from praxis.workspaces.local import LocalWorkspaces


UsageReporter = Callable[[str, str, dict[str, int]], None]
KernelRequester = Callable[[str, str, dict[str, Any]], Awaitable[dict[str, Any]]]
REQUEST_KINDS = frozenset({"spawn"})


@runtime_checkable
class UsageReporting(Protocol):
    """An executor that measures usage (tokens, cache counters, tool calls) and reports it per attempt."""

    def bind_usage_reporter(self, reporter: UsageReporter) -> None: ...


@runtime_checkable
class KernelRequests(Protocol):
    """An executor that asks the kernel for something mid-run (e.g. a child process) and awaits the reply."""

    def bind_kernel_requests(self, requester: KernelRequester) -> None: ...


class WorkerNode:
    def __init__(self, worker: Worker, store: SQLiteStore, workspaces: LocalWorkspaces,
                 executors: dict[str, Executor], authenticate: Callable[[str], bool],
                 *, secrets: WorkerSecrets | None = None, redaction: RedactionPolicy | None = None):
        self.worker = worker
        self.store = store
        self.workspaces = workspaces
        self.executors = dict(executors)
        self.authenticate = authenticate
        self.tasks: dict[str, asyncio.Task[None]] = {}
        self.started: dict[str, asyncio.Event] = {}
        self.running: dict[str, Dispatch] = {}
        # Egress boundary: values a run received are scrubbed before anything is journaled or sent.
        self.redaction = redaction or (secrets.redaction if secrets is not None else RedactionPolicy())
        self.pending: dict[str, tuple[str, asyncio.Future[dict[str, Any]]]] = {}
        for executor in self.executors.values():
            if isinstance(executor, UsageReporting):
                executor.bind_usage_reporter(self.report_usage)
            if isinstance(executor, KernelRequests):
                executor.bind_kernel_requests(self.request)
            if secrets is not None and isinstance(executor, SecretConsumer):
                executor.bind_secrets(secrets.environment)
        with store._transaction() as connection:
            connection.execute("CREATE TABLE IF NOT EXISTS remote_jobs (id TEXT PRIMARY KEY, digest TEXT, dispatch TEXT, result TEXT)")
            connection.execute("CREATE TABLE IF NOT EXISTS remote_events (cursor INTEGER PRIMARY KEY AUTOINCREMENT, execution_id TEXT, body TEXT)")

    async def rpc(self, data: dict[str, Any], credential: str) -> dict[str, Any]:
        try:
            authorized = self.authenticate(credential) is True
        except Exception:
            authorized = False
        if not authorized:
            raise WorkerError("dispatch_unauthorized")
        operation = data.get("operation")
        if operation == "dispatch":
            dispatch = Dispatch.from_json(json.dumps(data["dispatch"]))
            if (dispatch.worker_id, dispatch.generation) != (self.worker.worker_id, self.worker.generation):
                raise WorkerError("stale_worker_generation")
            raw = dispatch.to_json()
            digest = hashlib.sha256(raw.encode()).hexdigest()
            with self.store._transaction() as connection:
                previous = connection.execute("SELECT digest FROM remote_jobs WHERE id=?", (dispatch.execution_id,)).fetchone()
                if previous is not None:
                    if previous[0] != digest:
                        raise WorkerError("dispatch_identity_conflict")
                    return {"accepted": True, "duplicate": True, "execution_id": dispatch.execution_id}
                if dispatch.executor not in self.executors:
                    raise WorkerError("remote_executor_unavailable")
                connection.execute("INSERT INTO remote_jobs VALUES(?,?,?,NULL)", (dispatch.execution_id, digest, raw))
            self.started[dispatch.execution_id] = asyncio.Event()
            self.tasks[dispatch.execution_id] = asyncio.create_task(self._run(dispatch))
            return {"accepted": True, "duplicate": False, "execution_id": dispatch.execution_id}
        if operation == "poll":
            identity = data.get("execution_id")
            after = data.get("after", 0)
            if type(after) is not int or after < 0:
                raise WorkerError("invalid_remote_cursor")
            with self.store._transaction() as connection:
                row = connection.execute("SELECT dispatch,result FROM remote_jobs WHERE id=?", (identity,)).fetchone()
                if row is None:
                    raise WorkerError("remote_execution_not_found")
                dispatch = Dispatch.from_json(row[0])
                events = [{"cursor": cursor, "event": json.loads(raw)} for cursor, raw in connection.execute(
                    "SELECT cursor,body FROM remote_events WHERE execution_id=? AND cursor>? ORDER BY cursor", (identity, after))]
            return {"execution_id": identity, "process_id": dispatch.process_id, "attempt_id": dispatch.attempt_id,
                    "generation": dispatch.generation, "events": events,
                    "orphaned": row[1] is None and identity not in self.tasks,
                    "result": None if row[1] is None else json.loads(row[1])}
        if operation == "reply":
            identity, request_id = data.get("execution_id"), data.get("request_id")
            with self.store._transaction() as connection:
                row = connection.execute("SELECT dispatch FROM remote_jobs WHERE id=?", (identity,)).fetchone()
            if row is None:
                raise WorkerError("remote_execution_not_found")
            dispatch = Dispatch.from_json(row[0])
            if data.get("attempt_id") != dispatch.attempt_id or data.get("generation") != self.worker.generation \
                    or dispatch.generation != self.worker.generation:
                raise WorkerError("stale_remote_control")
            reply = data.get("reply")
            if not isinstance(request_id, str) or not isinstance(reply, dict):
                raise WorkerError("invalid_kernel_reply")
            waiting = self.pending.get(request_id)
            if waiting is None or waiting[0] != identity:
                return {"accepted": False, "reason": "request_not_pending"}
            if not waiting[1].done():
                waiting[1].set_result(reply)
            return {"accepted": True}
        if operation == "cancel":
            identity = data.get("execution_id")
            with self.store._transaction() as connection:
                row = connection.execute("SELECT dispatch,result FROM remote_jobs WHERE id=?", (identity,)).fetchone()
            if row is None:
                raise WorkerError("remote_execution_not_found")
            dispatch = Dispatch.from_json(row[0])
            if data.get("attempt_id") != dispatch.attempt_id or data.get("generation") != self.worker.generation or dispatch.generation != self.worker.generation:
                raise WorkerError("stale_remote_control")
            if row[1] is not None:
                return {"supported": True, "applied": False, "reason": "already_terminal"}
            if identity not in self.tasks:
                return {"supported": True, "applied": False, "reason": "remote_execution_orphaned"}
            await self.started[identity].wait()
            control = await self.executors[dispatch.executor].cancel(dispatch.attempt_id)
            if control.applied:
                await self.tasks[identity]
            return asdict(control)
        raise WorkerError("unsupported_worker_operation")

    def report_usage(self, attempt_id: str, usage_id: str, values: dict[str, int]) -> None:
        """Journal a usage report for a running attempt; the kernel receives it on its next poll."""
        dispatch = self.running.get(attempt_id)
        if dispatch is None:
            raise WorkerError("remote_attempt_not_running")
        if not isinstance(usage_id, str) or not usage_id or len(usage_id) > 200:
            raise WorkerError("invalid_usage_identity")
        if not isinstance(values, dict) or not values.keys() <= MEASURES or any(
                type(v) is not int or v < 0 for v in values.values()):
            raise WorkerError("invalid_usage_values")
        event = self._event(dispatch, "worker.usage", {"usage_id": usage_id, "values": dict(sorted(values.items()))})
        with self.store._transaction() as connection:
            connection.execute("INSERT INTO remote_events(execution_id,body) VALUES(?,?)", (dispatch.execution_id, event.to_json()))

    async def request(self, attempt_id: str, kind: str, body: dict[str, Any]) -> dict[str, Any]:
        """Journal a ``worker.request`` for a running attempt and wait for the kernel's reply."""
        dispatch = self.running.get(attempt_id)
        if dispatch is None:
            raise WorkerError("remote_attempt_not_running")
        if kind not in REQUEST_KINDS or not isinstance(body, dict):
            raise WorkerError("invalid_kernel_request")
        request_id = uuid.uuid4().hex
        future: asyncio.Future[dict[str, Any]] = asyncio.get_running_loop().create_future()
        self.pending[request_id] = (dispatch.execution_id, future)
        event = self._event(dispatch, "worker.request", {"request_id": request_id, "kind": kind, "body": body})
        try:
            with self.store._transaction() as connection:
                connection.execute("INSERT INTO remote_events(execution_id,body) VALUES(?,?)", (dispatch.execution_id, event.to_json()))
            return await future
        finally:
            self.pending.pop(request_id, None)

    def _event(self, dispatch: Dispatch, kind: str, extra: dict[str, Any] | None = None) -> Event:
        return Event(dispatch.process_id, kind, {**(self.redaction.scrub(extra or {})), "attempt_id": dispatch.attempt_id,
                     "worker_id": self.worker.worker_id, "generation": self.worker.generation,
                     "lineage": dispatch.lineage_json, "trace": None if dispatch.trace_json is None else
                     json.loads(TraceContext.from_json(dispatch.trace_json).child("worker", dispatch.execution_id).to_json())}, parent_id=dispatch.parent_id)

    async def _run(self, dispatch: Dispatch) -> None:
        handle = None
        bundle = None
        try:
            handle = self.workspaces.create(dispatch.process_id)
            WorkspaceBundle.from_json(dispatch.workspace_json).restore(self.workspaces, handle)
            spec = replace(ProcessSpec.from_json(dispatch.spec_json), executor=dispatch.executor)
            request = ExecutionRequest(dispatch.process_id, dispatch.attempt_id, spec, handle.workspace_id,
                                       self.workspaces.path_for(handle, dispatch.process_id),
                                       parent_id=dispatch.parent_id, lineage_json=dispatch.lineage_json, trace_json=dispatch.trace_json,
                                       authority_json=dispatch.authority_json)
            self.running[dispatch.attempt_id] = dispatch
            event = self._event(dispatch, "worker.execution_started")
            with self.store._transaction() as connection:
                connection.execute("INSERT INTO remote_events(execution_id,body) VALUES(?,?)", (dispatch.execution_id, event.to_json()))
            executor = self.executors[dispatch.executor]
            control = await executor.start(request)
            self.started[dispatch.execution_id].set()
            outcome = await executor.collect_result(dispatch.attempt_id) if control.applied else Outcome(OutcomeStatus.UNAVAILABLE, control.reason)
            bundle = json.loads(WorkspaceBundle.capture(self.workspaces, handle).to_json())
        except Exception:
            outcome = Outcome(OutcomeStatus.FAILED, "remote_executor_error")
        self.started[dispatch.execution_id].set()
        self.running.pop(dispatch.attempt_id, None)
        event = self._event(dispatch, "worker.execution_completed")
        result = {"outcome": self.redaction.scrub(json.loads(outcome.to_json())), "workspace": bundle}
        with self.store._transaction() as connection:
            connection.execute("UPDATE remote_jobs SET result=? WHERE id=?", (json.dumps(result), dispatch.execution_id))
            connection.execute("INSERT INTO remote_events(execution_id,body) VALUES(?,?)", (dispatch.execution_id, event.to_json()))
        if handle is not None:
            self.workspaces.cleanup(handle)
