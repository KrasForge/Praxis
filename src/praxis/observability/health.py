from __future__ import annotations

from typing import TYPE_CHECKING, Any

from praxis.kernel.budgets import RESOURCES
from praxis.kernel.effect_service import EffectService
from praxis.kernel.lifecycle import TERMINAL, State
from praxis.kernel.runtime import Kernel
from praxis.kernel.scheduler import Scheduler
from praxis.storage.protocol import ProcessStore

if TYPE_CHECKING:
    from praxis.remote.heartbeat import Heartbeats

_BLOCK_EVENTS = frozenset({"scheduler.blocked", "process.recovery"})
_RESUME_EVENTS = frozenset({"executor.invoked", "process.retry"})
_ORDERED_RESOURCES = tuple(sorted(RESOURCES))


class RuntimeHealth:
    def __init__(
        self,
        kernel: Kernel,
        scheduler: Scheduler | None = None,
        workers: Heartbeats | None = None,
        effects: EffectService | None = None,
    ):
        self.kernel, self.scheduler, self.workers, self.effects = kernel, scheduler, workers, effects

    def uncertain_effects(self) -> set[str]:
        return set() if self.effects is None else {e.process_id for e in self.effects.in_flight()}

    def blocking_reason(self, process_id: str, uncertain: set[str] | None = None) -> str | None:
        proc = self.kernel.processes[process_id]
        if process_id in (self.uncertain_effects() if uncertain is None else uncertain):
            return "effect_uncertain"
        if proc.state in TERMINAL:
            return None
        if process_id in self.kernel.parked:
            return "quota_parked"
        if proc.state is State.SUSPENDED:
            return "suspended"
        events = (
            tuple(item.event for item in self.kernel.records.read_events(process_id))
            if isinstance(self.kernel.records, ProcessStore)
            else tuple(ev for ev in self.kernel.events if ev.process_id == process_id)
        )
        for ev in reversed(events):
            if ev.type in _BLOCK_EVENTS:
                return str(ev.payload.get("reason", ev.type))
            if ev.type in _RESUME_EVENTS:
                break
        if proc.state is State.PENDING:
            return "queued" if self.scheduler and process_id in self.scheduler.queue.entries else "awaiting_dispatch"
        return None

    def snapshot(self) -> dict[str, Any]:
        in_flight = self.uncertain_effects()
        blocked: list[dict[str, str]] = []
        pressure: list[dict[str, Any]] = []
        for pid, proc in self.kernel.processes.items():
            if reason := self.blocking_reason(pid, in_flight):
                blocked.append({"process_id": pid, "reason": reason})
            if proc.state not in TERMINAL:
                usage = self.kernel.usage.total(pid)
                for res in _ORDERED_RESOURCES:
                    cap, spent = proc.spec.budget.get(res), usage.get(res, 0)
                    if cap is not None and (cap == 0 or spent >= cap * 0.9):
                        pressure.append({"process_id": pid, "resource": res, "used": spent, "limit": cap})
        executors = {n: {"status": "healthy", "active": 0} for n in self.kernel.executors}
        queue: dict[str, Any] = {"depth": 0, "status": "healthy"}
        if self.scheduler:
            queue["depth"] = len(self.scheduler.queue.entries)
            for n, count in self.scheduler.active.items():
                if n in executors:
                    executors[n] = {"active": count, "status": "saturated" if self.scheduler.slots[n].locked() else "healthy"}
            if self.scheduler.global_slots.locked():
                queue["status"] = "saturated"
        workers: dict[str, dict[str, str]] = {}
        if self.workers:
            live = self.workers.available(include_saturated=True)
            with self.workers.registry.store._transaction() as conn:
                wids = [row[0] for row in conn.execute("SELECT id FROM workers")]
            for wid in wids:
                cap = live.get(wid)
                workers[wid] = {"status": "unavailable" if cap is None else ("saturated" if cap.capacity == 0 else "healthy")}
        states = [e["status"] for e in executors.values()] + [w["status"] for w in workers.values()]
        if not executors and not any(w["status"] != "unavailable" for w in workers.values()):
            status = "unavailable"
        elif "unavailable" in states or any(b["reason"] != "quota_parked" for b in blocked) or pressure:
            status = "degraded"
        elif queue["status"] == "saturated" or (states and all(s == "saturated" for s in states)):
            status = "saturated"
        else:
            status = "healthy"
        return {
            "status": status, "queue": queue, "executors": executors,
            "workers": workers, "blocked_processes": blocked, "budget_pressure": pressure,
        }
