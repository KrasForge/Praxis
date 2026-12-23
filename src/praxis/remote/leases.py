"""Work that a worker fetches for itself, under a lease with a generation per process (PRAXIS-INV-02).

The kernel sees an ordinary executor. ``start`` puts the attempt on offer; a worker claims it, renews the lease
and hands in the result. A lease that is not renewed runs out, and the next claim gets a higher generation. Only
the holder of the current one can complete: the check, the result and the settlement are one step.
"""

import asyncio
from collections.abc import Callable
from dataclasses import dataclass
import json
import time
from typing import Any

from praxis._shared import canonical_bytes, sha256_hex
from praxis.compatibility import negotiate
from praxis.executors.features import ExecutorFeatures
from praxis.executors.outcomes import Outcome, OutcomeStatus
from praxis.executors.protocol import Checkpoint, CheckpointResult, ControlResult, ExecutionRequest
from praxis.kernel.events import Event
from praxis.kernel.lifecycle import State
from praxis.kernel.lineage import Lineage
from praxis.kernel.runtime import Kernel
from praxis.observability.tracing import process_context
from praxis.remote.bundle import WorkspaceBundle
from praxis.remote.dispatch import Dispatch
from praxis.remote.egress import check_report
from praxis.remote.heartbeat import Heartbeats
from praxis.remote.workers import Worker, WorkerError
from praxis.storage.generations import GenerationLedger, StaleGeneration
from praxis.workspaces.protocol import WorkspaceHandle

MAX_CLAIMS = 5  # work that lost this many workers is more likely to be the cause than the victim
_MAX_REPORTS = 1100  # more than one attempt's proxy ever records
_IDENTITY = frozenset({"operation", "worker_id", "worker_generation"})
_HOLDER = _IDENTITY | {"process_id", "generation"}
LEASE_FIELDS: dict[str, frozenset[str]] = {
    "claim": _IDENTITY | {"executors", "protocol_version"},
    "renew": _HOLDER | {"egress"},
    "complete": _HOLDER | {"result", "egress"},
}


@dataclass
class Offer:
    executor: str
    request: ExecutionRequest
    workspace_json: str
    done: "asyncio.Future[Outcome]"
    claims: int = 0
    generation: int | None = None
    digest: str | None = None
    reported: int = 0  # connections of the current generation that are in the journal


class LeaseService:
    def __init__(self, kernel: Kernel, heartbeats: Heartbeats, ttl_seconds: float, clock: Callable[[], float] = time.time):
        if kernel.generations is None:
            raise ValueError("leases need a durable store")
        self.kernel, self.heartbeats, self.ttl, self.clock = kernel, heartbeats, ttl_seconds, clock
        self.ledger: GenerationLedger = kernel.generations
        self.offers: dict[str, Offer] = {}  # process id -> its one current attempt, oldest first

    def recover(self) -> None:
        """After a restart nobody waits for the old results: refuse them, and let their owners retry."""
        for pid, proc in self.kernel.processes.items():
            if proc.state not in (State.RUNNING, State.SUSPENDED) or not isinstance(
                self.kernel.executors.get(proc.spec.executor), LeaseExecutor
            ):
                continue
            self.ledger.tombstone(pid)
            outcome = Outcome(OutcomeStatus.UNAVAILABLE, "lease_host_restarted", retryable=True)
            self.kernel.results[pid] = outcome
            self.kernel.events.append(Event(pid, "process.outcome", json.loads(outcome.to_json()), parent_id=proc.parent_id))
            self.kernel._move(proc, State.FAILED)
            self.kernel.budgets.release(pid)

    def _worker(self, data: dict[str, Any], credential: str) -> Worker:
        registry = self.heartbeats.registry
        worker = registry.load(data["worker_id"])
        try:
            authorized = registry.authenticate(credential, worker.worker_id) == worker.principal
        except Exception:
            authorized = False
        if not authorized:
            raise WorkerError("worker_unauthorized")
        if type(data["worker_generation"]) is not int or data["worker_generation"] != worker.generation:
            raise WorkerError("stale_worker_generation")
        return worker

    @staticmethod
    def _holder(worker: Worker) -> str:
        return f"{worker.worker_id}:{worker.generation}"

    def _event(self, pid: str, kind: str, payload: dict[str, Any]) -> None:
        self.kernel.events.append(Event(pid, kind, payload))

    async def rpc(self, data: dict[str, Any], credential: str) -> dict[str, Any]:
        worker = self._worker(data, credential)
        if data["operation"] == "claim":
            return {"lease": self.claim(worker, data["executors"], data.get("protocol_version", 1))}
        pid, generation = data["process_id"], data["generation"]
        egress = self._reports(data.get("egress", []))
        try:
            if data["operation"] == "renew":
                expires = self.clock() + self.ttl
                self.ledger.renew(pid, generation, self._holder(worker), self.clock(), expires)
                self._journal(worker, pid, generation, egress)
                return {"expires_at": expires, "ttl_seconds": self.ttl}
            return self.complete(worker, pid, generation, data["result"], egress)
        except StaleGeneration:
            self.kernel.metrics.collector.emit("praxis_stale_generation_rejections_total", 1)
            raise WorkerError("stale_generation") from None

    @staticmethod
    def _reports(raw: Any) -> list[dict[str, Any]]:
        if not isinstance(raw, list) or len(raw) > _MAX_REPORTS:
            raise ValueError("invalid_egress_report")
        return [check_report(entry) for entry in raw]

    def _journal(self, worker: Worker, pid: str, generation: int, egress: list[dict[str, Any]]) -> None:
        """The worker sends all connections so far each time, so a lost answer neither drops nor doubles one."""
        offer = self.offers.get(pid)
        if offer is None or offer.generation != generation:
            return
        for entry in egress[offer.reported:]:
            self._event(pid, "worker.egress", {
                "attempt_id": offer.request.attempt_id, "generation": generation, "worker_id": worker.worker_id, "egress": entry,
            })
        offer.reported = max(offer.reported, len(egress))

    def _claimable(self, pid: str) -> bool:
        current = self.ledger.current(pid)
        offer = self.offers[pid]
        if current is None or current.attempt_id != offer.request.attempt_id:
            return True
        return current.state == "active" and current.expires_at is not None and current.expires_at <= self.clock()

    def claim(self, worker: Worker, executors: Any, protocol_version: Any = 1) -> dict[str, Any] | None:
        if not isinstance(executors, list) or not executors or any(not isinstance(e, str) for e in executors):
            raise ValueError("executors required")
        negotiate("worker", [protocol_version])
        for pid, offer in list(self.offers.items()):
            if offer.done.done() or offer.executor not in executors or not self._claimable(pid):
                continue
            if offer.claims >= MAX_CLAIMS:
                self.ledger.tombstone(pid)
                offer.done.set_result(Outcome(OutcomeStatus.UNAVAILABLE, "lease_attempts_exhausted", retryable=True))
                continue
            dispatch = self._dispatch(worker, offer).to_json()
            expires = self.clock() + self.ttl
            store = self.ledger.store
            with store._transaction() as conn:
                conn.execute("BEGIN IMMEDIATE")
                generation = self.ledger.issue(pid, offer.request.attempt_id, self._holder(worker), expires)
                self._event(pid, "lease.claimed", {
                    "attempt_id": offer.request.attempt_id, "generation": generation, "worker_id": worker.worker_id,
                    "worker_generation": worker.generation, "expires_at": expires,
                })
            offer.claims, offer.generation, offer.reported = offer.claims + 1, generation, 0
            return {
                "process_id": pid, "generation": generation, "attempt_id": offer.request.attempt_id,
                "expires_at": expires, "ttl_seconds": self.ttl, "dispatch": json.loads(dispatch),
            }
        return None

    def _dispatch(self, worker: Worker, offer: Offer) -> Dispatch:
        req = offer.request
        return Dispatch(
            worker.worker_id, worker.generation, req.process_id, req.attempt_id, offer.executor, req.spec.to_json(),
            offer.workspace_json, req.lineage_json or Lineage(req.process_id, req.attempt_id).to_json(), req.parent_id,
            trace_json=req.trace_json or process_context(req.process_id, lambda _: None).child("attempt", req.attempt_id).to_json(),
            authority_json=json.dumps(
                [json.loads(c.to_json()) for c in self.kernel.authority.view(req.process_id)], sort_keys=True
            ),
        )

    def complete(self, worker: Worker, pid: str, generation: int, result: Any, egress: list[dict[str, Any]]) -> dict[str, Any]:
        if not isinstance(result, dict) or set(result) != {"outcome", "workspace"}:
            raise ValueError("outcome and workspace required")
        outcome = Outcome.from_json(json.dumps(result["outcome"]))
        bundle = None if result["workspace"] is None else WorkspaceBundle.from_json(json.dumps(result["workspace"]))
        if bundle is None and outcome.status is OutcomeStatus.COMPLETED:
            raise ValueError("a completed result needs its workspace")
        digest = sha256_hex(canonical_bytes(result))
        offer = self.offers.get(pid)
        if offer is not None and offer.digest == digest and offer.generation == generation:
            current = self.ledger.current(pid)
            if current is not None and (current.generation, current.holder) == (generation, self._holder(worker)):
                return {"accepted": True, "duplicate": True}  # the answer to the first one was lost
        lease = self.ledger.require(pid, generation, self._holder(worker), self.clock())
        if offer is None or offer.done.done() or lease.attempt_id != offer.request.attempt_id:
            raise StaleGeneration("stale_generation")
        if bundle is not None:
            req = offer.request
            bundle.restore(self.kernel.workspaces, WorkspaceHandle(req.workspace_id, req.process_id, "local"))
        with self.ledger.store._transaction() as conn:
            conn.execute("BEGIN IMMEDIATE")
            self.ledger.settle(pid, generation)
            self._journal(worker, pid, generation, egress)
            self._event(pid, "lease.completed", {
                "attempt_id": lease.attempt_id, "generation": generation, "worker_id": worker.worker_id,
            })
        offer.digest = digest
        offer.done.set_result(outcome)
        return {"accepted": True, "duplicate": False}


class LeaseExecutor:
    """The kernel's side of a lease. It holds no work itself, so nothing here can outlive a fence."""

    def __init__(self, name: str, service: LeaseService):
        self.name, self.service = name, service

    @property
    def descriptor(self) -> ExecutorFeatures:
        return ExecutorFeatures(self.name, frozenset({"cancel"}))

    def _offer(self, attempt_id: str) -> Offer | None:
        return next((o for o in self.service.offers.values() if o.request.attempt_id == attempt_id), None)

    def generation_of(self, attempt_id: str) -> int | None:
        offer = self._offer(attempt_id)
        return None if offer is None else offer.generation

    async def start(self, request: ExecutionRequest) -> ControlResult:
        known = self.service.offers.get(request.process_id)
        if known is not None and known.request.attempt_id == request.attempt_id:
            same = known.request == request
            return ControlResult(True, same, "duplicate" if same else "identity_conflict")
        handle = WorkspaceHandle(request.workspace_id, request.process_id, "local")
        bundle = WorkspaceBundle.capture(self.service.kernel.workspaces, handle).to_json()
        self.service.ledger.tombstone(request.process_id)  # an earlier attempt can no longer hand anything in
        self.service.offers.pop(request.process_id, None)
        self.service.offers[request.process_id] = Offer(
            self.name, request, bundle, asyncio.get_running_loop().create_future()
        )
        return ControlResult(True, True, "started")

    async def collect_result(self, attempt_id: str) -> Outcome:
        offer = self._offer(attempt_id)
        if offer is None:
            return Outcome(OutcomeStatus.UNAVAILABLE, "attempt_not_found")
        return await asyncio.shield(offer.done)

    async def cancel(self, attempt_id: str) -> ControlResult:
        offer = self._offer(attempt_id)
        if offer is None:
            return ControlResult(True, False, "attempt_not_found")
        if offer.done.done():
            return ControlResult(True, False, "already_terminal")
        self.service.ledger.tombstone(offer.request.process_id)
        offer.done.set_result(Outcome(OutcomeStatus.CANCELLED, "cancelled"))
        return ControlResult(True, True, "cancelled")

    async def signal(self, attempt_id: str, signal: str) -> ControlResult:
        return ControlResult(False, False, "signal_unavailable")

    async def checkpoint(self, attempt_id: str) -> CheckpointResult:
        return CheckpointResult(ControlResult(False, False, "checkpoint_unavailable"))

    async def restore(self, request: ExecutionRequest, checkpoint: Checkpoint) -> ControlResult:
        return ControlResult(False, False, "restore_unavailable")
