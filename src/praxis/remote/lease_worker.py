"""The worker's side of a lease: claim, run, renew, hand in. It opens no port."""

import asyncio
from dataclasses import replace
import json
import time
from typing import Any

from praxis.executors.outcomes import Outcome, OutcomeStatus
from praxis.executors.protocol import ExecutionRequest, Executor
from praxis.kernel.spec import ProcessSpec
from praxis.remote.bundle import WorkspaceBundle
from praxis.remote.dispatch import Dispatch
from praxis.remote.workers import Worker
from praxis.transport.http import JSONTransport, TransportError
from praxis.workspaces.local import LocalWorkspaces

_RETRY_SECONDS = 0.5


class LeaseWorker:
    def __init__(self, worker: Worker, host: JSONTransport, workspaces: LocalWorkspaces, executors: dict[str, Executor]):
        self.worker, self.host, self.workspaces, self.executors = worker, host, workspaces, executors
        self.egress: dict[str, list[dict[str, Any]]] = {}  # attempt -> its connections so far

    def report_egress(self, attempt_id: str, entry: dict[str, Any]) -> None:
        if attempt_id in self.egress:
            self.egress[attempt_id].append(entry)

    async def _call(self, operation: str, **fields: Any) -> dict[str, Any]:
        return await self.host.request("POST", "/v1/worker", {
            "operation": operation, "worker_id": self.worker.worker_id, "worker_generation": self.worker.generation, **fields,
        })

    async def run_once(self) -> str | None:
        """Work on one lease: ``completed``, ``fenced`` or ``lost``, or ``None`` when there was nothing to do."""
        lease = (await self._call("claim", executors=sorted(self.executors), protocol_version=1))["lease"]
        return None if lease is None else await self.work(lease)

    async def work(self, lease: dict[str, Any]) -> str:
        dispatch = Dispatch.from_json(json.dumps(lease["dispatch"]))
        holder = {"process_id": lease["process_id"], "generation": lease["generation"]}
        ttl = float(lease["ttl_seconds"])
        # Counted from the claim's answer on this machine's own clock, which need not agree with the host's.
        deadline = time.monotonic() + ttl
        executor = self.executors[dispatch.executor]
        handle = self.workspaces.create(dispatch.process_id)
        running: asyncio.Task[Outcome] | None = None
        connections = self.egress[dispatch.attempt_id] = []

        def report() -> dict[str, Any]:
            return {"egress": list(connections)} if connections else {}
        try:
            WorkspaceBundle.from_json(dispatch.workspace_json).restore(self.workspaces, handle)
            running = asyncio.create_task(self._execute(executor, dispatch, handle.workspace_id, self.workspaces.path_for(handle, dispatch.process_id)))
            while not (await asyncio.wait({running}, timeout=ttl / 3))[0]:
                try:
                    await self._call("renew", **holder, **report())
                    deadline = time.monotonic() + ttl
                except TransportError as exc:
                    if exc.status == 409:
                        return "fenced"
                    if time.monotonic() >= deadline:
                        return "lost"
            outcome = running.result()
            captured = json.loads(WorkspaceBundle.capture(self.workspaces, handle).to_json())
            result = {"outcome": json.loads(outcome.to_json()), "workspace": captured}
            while True:
                try:
                    await self._call("complete", **holder, **report(), result=result)
                    return "completed"
                except TransportError as exc:
                    if exc.status == 409:
                        return "fenced"
                    if exc.status is not None and exc.status < 500 or time.monotonic() >= deadline:
                        return "lost"
                    await asyncio.sleep(_RETRY_SECONDS)
        finally:
            if running is not None and not running.done():
                await executor.cancel(dispatch.attempt_id)  # nobody will take this result any more
                await asyncio.gather(running, return_exceptions=True)
            self.egress.pop(dispatch.attempt_id, None)
            self.workspaces.cleanup(handle)

    @staticmethod
    async def _execute(executor: Executor, dispatch: Dispatch, workspace_id: str, path: Any) -> Outcome:
        try:
            started = await executor.start(ExecutionRequest(
                dispatch.process_id, dispatch.attempt_id,
                replace(ProcessSpec.from_json(dispatch.spec_json), executor=dispatch.executor), workspace_id, path,
                parent_id=dispatch.parent_id, lineage_json=dispatch.lineage_json, trace_json=dispatch.trace_json,
                authority_json=dispatch.authority_json,
            ))
            if not started.applied:
                return Outcome(OutcomeStatus.UNAVAILABLE, started.reason)
            return await executor.collect_result(dispatch.attempt_id)
        except Exception:
            return Outcome(OutcomeStatus.FAILED, "remote_executor_error")
