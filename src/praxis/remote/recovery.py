import asyncio
from collections.abc import Awaitable, Callable
from dataclasses import asdict, dataclass, replace
from datetime import datetime
import json

from praxis._shared import utc_now
from praxis.executors.outcomes import Outcome, OutcomeStatus
from praxis.executors.remote import RemoteExecutor
from praxis.kernel.events import Event
from praxis.kernel.lifecycle import TERMINAL, State
from praxis.kernel.retry import RetryPolicy
from praxis.remote.placement import DistributedScheduler, Placement, WorkerPlacementPolicy
from praxis.remote.workers import WorkerError


@dataclass(frozen=True)
class RecoveryRecord:
    process_id: str
    attempt_id: str
    worker_id: str
    generation: int
    state: str = "orphaned"
    reason: str = "worker_unavailable"
    replacement_attempt: str | None = None


class OrphanRecovery:
    def __init__(self, scheduler: DistributedScheduler):
        self.locks: dict[str, asyncio.Lock] = {}
        self.scheduler = scheduler
        self.kernel = scheduler.kernel
        self.store = scheduler.placement.store
        with self.store._transaction() as conn:
            conn.execute(
                "CREATE TABLE IF NOT EXISTS orphan_recovery "
                "(process_id TEXT, attempt_id TEXT, body TEXT, PRIMARY KEY(process_id,attempt_id))"
            )

    def detect(self) -> tuple[RecoveryRecord, ...]:
        hb = self.scheduler.placement.heartbeats
        alive = hb.available(include_saturated=True)
        records: list[RecoveryRecord] = []
        with self.store._transaction() as conn:
            rows = conn.execute("SELECT body,state FROM worker_assignments WHERE state IN ('reserved','orphaned')").fetchall()
        for raw, state in rows:
            pl = Placement(**json.loads(raw))
            proc = self.kernel.processes[pl.process_id]
            if proc.attempt_id != pl.attempt_id:
                continue
            task = self.kernel.tasks.get(proc.process_id)
            if state == "reserved" and proc.state in TERMINAL and (task is None or task.done()):
                # Finished but never finalized: release the capacity instead of orphaning it.
                self.scheduler.placement.finish(pl)
                continue
            if state != "orphaned" and pl.worker_id in alive and hb.registry.load(pl.worker_id).generation == pl.generation:
                continue
            rec = self.load(pl.process_id, pl.attempt_id)
            if rec is None:
                rec = RecoveryRecord(pl.process_id, pl.attempt_id, pl.worker_id, pl.generation)
                self._record(rec)
            executor = self.kernel.executors.get(self.kernel.executor_name(proc))
            if isinstance(executor, RemoteExecutor):
                executor.generation_current = lambda: False
            if proc.state not in TERMINAL and (task is None or task.done()):
                self._fail_orphan(proc.process_id)
            self.scheduler.placement.finish(pl, uncertain=True)
            records.append(rec)
        return tuple(records)

    def _fail_orphan(self, process_id: str) -> None:
        proc = self.kernel.processes[process_id]
        outcome = Outcome(OutcomeStatus.PARTIAL, "worker_orphaned")
        self.kernel.results[process_id] = outcome
        self.kernel._move(proc, State.FAILED)
        self.kernel.budgets.release(process_id)
        self.kernel.events.append(Event(process_id, "process.outcome", json.loads(outcome.to_json()), parent_id=proc.parent_id))

    def load(self, process_id: str, attempt_id: str) -> RecoveryRecord | None:
        with self.store._transaction() as conn:
            row = conn.execute("SELECT body FROM orphan_recovery WHERE process_id=? AND attempt_id=?", (process_id, attempt_id)).fetchone()
        return None if row is None else RecoveryRecord(**json.loads(row[0]))

    def _record(self, record: RecoveryRecord) -> None:
        proc = self.kernel.processes[record.process_id]
        ev = Event(record.process_id, "process.recovery", asdict(record), parent_id=proc.parent_id)
        with self.store._transaction() as conn:
            conn.execute(
                "INSERT INTO orphan_recovery VALUES(?,?,?) ON CONFLICT(process_id,attempt_id) DO UPDATE SET body=excluded.body",
                (record.process_id, record.attempt_id, json.dumps(asdict(record))),
            )
            conn.execute("INSERT INTO events(event_id,process_id,body) VALUES(?,?,?)", (ev.event_id, ev.process_id, ev.to_json()))

    async def relocate(
        self,
        process_id: str,
        policy: WorkerPlacementPolicy,
        confirm_stopped: Callable[[RecoveryRecord], Awaitable[bool]],
        *,
        max_attempts: int = 3,
    ) -> Outcome:
        async with self.locks.setdefault(process_id, asyncio.Lock()):
            return await self._relocate(process_id, policy, confirm_stopped, max_attempts=max_attempts)

    async def _relocate(
        self,
        process_id: str,
        policy: WorkerPlacementPolicy,
        confirm_stopped: Callable[[RecoveryRecord], Awaitable[bool]],
        *,
        max_attempts: int,
    ) -> Outcome:
        proc = self.kernel.processes[process_id]
        rec = self.load(process_id, proc.attempt_id)
        if rec is None or rec.state != "orphaned":
            raise WorkerError("process_not_orphaned")
        family = {process_id}
        while (expanded := family | {p.process_id for p in self.kernel.processes.values() if p.parent_id in family}) != family:
            family = expanded
        history = tuple(entry.event for entry in self.store.read_events())
        if any(
            e.process_id in family
            and (e.type == "workspace.committed" or (e.type in {"effect.applying", "effect.applied"} and e.payload.get("replay_safe") is not True))
            for e in history
        ):
            raise WorkerError("unsafe_effect_relocation")
        if await asyncio.wait_for(confirm_stopped(rec), 30) is not True:
            raise WorkerError("worker_fencing_required")
        task = self.kernel.tasks.get(process_id)
        if task is not None and not task.done():
            await asyncio.wait_for(asyncio.shield(task), 30)
        if proc.state not in TERMINAL:
            self._fail_orphan(process_id)
        if proc.state != State.FAILED:
            raise WorkerError("orphan_no_longer_recoverable")
        started = next(
            (e.timestamp for e in history if e.process_id == process_id and e.type == "worker.dispatch_pending" and e.payload.get("attempt_id") == proc.attempt_id),
            None,
        )
        if started is not None:
            elapsed = max(0, int((datetime.fromisoformat(utc_now()) - datetime.fromisoformat(started)).total_seconds() * 1000))
            measured = self.kernel.usage.total(process_id, attempt_id=proc.attempt_id).get("wall_milliseconds", 0)
            self.kernel.usage.record(process_id, proc.attempt_id, f"{proc.attempt_id}:fenced-wall", {"wall_milliseconds": max(0, elapsed - measured)})
        self.kernel.events.append(
            Event(
                process_id,
                "worker.execution_fenced",
                {"attempt_id": proc.attempt_id, "worker_id": rec.worker_id, "generation": rec.generation},
                parent_id=proc.parent_id,
            )
        )
        old_attempt = proc.attempt_id
        with self.store._transaction() as conn:
            conn.execute("UPDATE worker_assignments SET state='released' WHERE process_id=? AND attempt_id=?", (process_id, old_attempt))
        outcome = self.kernel.results[process_id]
        await self.kernel.retry(process_id, RetryPolicy(max_attempts=max_attempts, retryable_reasons=frozenset({outcome.reason})), start=False)
        self._record(replace(rec, state="relocated", reason="worker_fenced", replacement_attempt=proc.attempt_id))
        return await self.scheduler.run(process_id, policy)
