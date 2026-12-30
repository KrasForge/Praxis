import asyncio
import contextlib
from collections.abc import Awaitable, Callable
from dataclasses import asdict, dataclass
import json
import sqlite3
from typing import Any

from praxis.executors.outcomes import Outcome, OutcomeStatus
from praxis.executors.remote import RemoteExecutor
from praxis.kernel.capabilities import Resource
from praxis.kernel.events import Event
from praxis.kernel.lifecycle import TERMINAL, State
from praxis.kernel.process import Process
from praxis.kernel.runtime import Kernel
from praxis.remote.heartbeat import Heartbeats
from praxis.remote.workers import Worker, WorkerError
from praxis.transport.http import JSONTransport

_VERDICT_TIMEOUT_S = 5.0


@dataclass(frozen=True)
class WorkerPlacementPolicy:
    executor: str
    workspace: str = "local"
    required_features: frozenset[str] = frozenset()
    locality: str = ""
    preferred_workers: tuple[str, ...] = ()
    allowed_workers: frozenset[str] | None = None


@dataclass(frozen=True)
class Placement:
    process_id: str
    attempt_id: str
    worker_id: str
    generation: int
    executor: str


class WorkerPlacement:
    def __init__(self, heartbeats: Heartbeats):
        self.heartbeats = heartbeats
        self.store = heartbeats.registry.store
        with self.store._transaction() as conn:
            conn.execute(
                "CREATE TABLE IF NOT EXISTS worker_assignments "
                "(process_id TEXT, attempt_id TEXT, worker_id TEXT, generation INTEGER, state TEXT, body TEXT, PRIMARY KEY(process_id,attempt_id))"
            )

    def _candidates(
        self, conn: sqlite3.Connection, policy: WorkerPlacementPolicy
    ) -> tuple[list[tuple[tuple[int, bool, int, str], Worker]], dict[str, str]]:
        eligible: list[tuple[tuple[int, bool, int, str], Worker]] = []
        rejected: dict[str, str] = {}
        for wid, caps in self.heartbeats.available().items():
            if policy.allowed_workers is not None and wid not in policy.allowed_workers:
                rejected[wid] = "policy_excluded"
                continue
            if policy.workspace not in caps.workspaces or not any(
                e.name == policy.executor and e.matches(policy.required_features) for e in caps.executors
            ):
                rejected[wid] = "incompatible_capabilities"
                continue
            worker = self.heartbeats.registry.load(wid)
            active = conn.execute(
                "SELECT COUNT(*) FROM worker_assignments WHERE worker_id=? AND generation=? AND state IN ('reserved','orphaned')",
                (wid, worker.generation),
            ).fetchone()[0]
            if active >= caps.capacity:
                rejected[wid] = "capacity_exhausted"
                continue
            pref = policy.preferred_workers.index(wid) if wid in policy.preferred_workers else len(policy.preferred_workers)
            eligible.append(((pref, caps.locality != policy.locality, active, wid), worker))
        return eligible, rejected

    def placeable(self, policy: WorkerPlacementPolicy) -> bool:
        """Whether ``reserve`` would find a worker now. Reserves and records nothing."""
        with self.store._transaction() as conn:
            return bool(self._candidates(conn, policy)[0])

    def reserve(self, process: Process, policy: WorkerPlacementPolicy) -> Placement:
        if process.state != State.PENDING:
            raise WorkerError("placement_requires_pending_process")
        with self.store._transaction() as conn:
            conn.execute("BEGIN IMMEDIATE")
            if conn.execute(
                "SELECT 1 FROM worker_assignments WHERE process_id=? AND attempt_id=?",
                (process.process_id, process.attempt_id),
            ).fetchone():
                raise WorkerError("attempt_already_placed")
            eligible, rejected = self._candidates(conn, policy)
            if not eligible:
                raise WorkerError("no_compatible_worker")
            worker = min(eligible, key=lambda item: item[0])[1]
            placement = Placement(process.process_id, process.attempt_id, worker.worker_id, worker.generation, policy.executor)
            conn.execute(
                "INSERT INTO worker_assignments VALUES(?,?,?,?,?,?)",
                (process.process_id, process.attempt_id, worker.worker_id, worker.generation, "reserved", json.dumps(asdict(placement))),
            )
            ev = Event(
                process.process_id,
                "worker.placed",
                {"placement": asdict(placement), "locality": policy.locality, "rejected": rejected},
                parent_id=process.parent_id,
            )
            conn.execute("INSERT INTO events(event_id,process_id,body) VALUES(?,?,?)", (ev.event_id, ev.process_id, ev.to_json()))
            return placement

    def finish(self, placement: Placement, *, uncertain: bool = False) -> None:
        with self.store._transaction() as conn:
            conn.execute(
                "UPDATE worker_assignments SET state=? WHERE process_id=? AND attempt_id=? AND worker_id=? AND generation=? AND state!='released'",
                ("orphaned" if uncertain else "released", placement.process_id, placement.attempt_id, placement.worker_id, placement.generation),
            )


class DistributedScheduler:
    def __init__(self, kernel: Kernel, placement: WorkerPlacement, transports: Callable[[Worker], JSONTransport]):
        if kernel.records is not placement.store:
            raise ValueError("kernel and placement must share a durable store")
        self.kernel = kernel
        self.placement = placement
        self.transports = transports
        self.assignments: dict[str, Placement] = {}
        self.request_handler: Callable[[str, str, str, dict[str, Any]], Awaitable[dict[str, Any]]] | None = None

    async def run(self, process_id: str, policy: WorkerPlacementPolicy) -> Outcome:
        proc = self.kernel.processes[process_id]
        self.kernel.authority.require(process_id, Resource.EXECUTOR, "execute", policy.executor)
        placement = self.placement.reserve(proc, policy)
        self.assignments[process_id] = placement
        try:
            hb = self.placement.heartbeats
            worker = hb.registry.load(placement.worker_id)
            caps = hb.available()[worker.worker_id]
            features = next(e.features for e in caps.executors if e.name == policy.executor)
            executor = RemoteExecutor(worker, policy.executor, self.kernel.workspaces, self.transports(worker), self.kernel.events.append, features)
            executor.authority_view = self.kernel.authority.view
            executor.usage_sink = self.kernel.report_usage
            executor.request_handler = self.request_handler
            executor.generation_current = lambda: (
                hb.registry.load(worker.worker_id).generation == worker.generation
                and worker.worker_id in hb.available(include_saturated=True)
            )
            name = f"remote:{worker.worker_id}:{worker.generation}:{proc.attempt_id}"
            self.kernel.executors[name] = executor
            self.kernel.authority.issue(process_id, Resource.EXECUTOR, frozenset({"execute", "control"}), name)
            self.kernel.assignments[process_id] = name
        except Exception:
            self.placement.finish(placement)
            if proc.state in TERMINAL:
                return self.kernel.results.get(process_id, Outcome(OutcomeStatus.CANCELLED, "cancelled"))
            outcome = Outcome(OutcomeStatus.UNAVAILABLE, "remote_placement_setup_failed", retryable=True)
            self.kernel.results[process_id] = outcome
            self.kernel._move(proc, State.FAILED)
            self.kernel.budgets.release(process_id)
            self.kernel.events.append(Event(process_id, "process.outcome", json.loads(outcome.to_json()), parent_id=proc.parent_id))
            return outcome
        if proc.state is not State.PENDING:
            self.placement.finish(placement)
            return self.kernel.results.get(process_id, Outcome(OutcomeStatus.CANCELLED, "cancelled"))
        self.kernel.start(process_id)
        try:
            outcome = await asyncio.shield(self.kernel.tasks[process_id])
        finally:
            self.placement.finish(placement, uncertain=proc.attempt_id not in executor.results)
            task = self.kernel.tasks.get(process_id)
            if task is None or task.done():
                # Per-attempt executors hold the attempt's workspace bundle: drop them once settled.
                self.kernel.executors.pop(name, None)
                if self.assignments.get(process_id) is placement:
                    del self.assignments[process_id]
        if "verdict" in caps.features and process_id not in self.kernel.parked and placement.attempt_id in executor.results:
            approved = self.kernel.processes[process_id].state is State.COMPLETED
            # For the worker's own statistics: a lost verdict changes nothing here.
            with contextlib.suppress(Exception):
                await asyncio.wait_for(executor.report_verdict(placement.attempt_id, approved), _VERDICT_TIMEOUT_S)
        return outcome
