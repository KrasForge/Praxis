import asyncio
from dataclasses import dataclass
from datetime import datetime, timezone

from praxis._shared import ensure_int
from praxis.executors.outcomes import Outcome, OutcomeStatus
from praxis.kernel.events import Event
from praxis.kernel.lifecycle import State
from praxis.kernel.queue import QueueDecision, SchedulerQueue
from praxis.kernel.retry import RetryPolicy
from praxis.kernel.runtime import Kernel


@dataclass(frozen=True)
class PlacementPolicy:
    candidates: tuple[str, ...]
    required_features: frozenset[str] = frozenset()

    def __post_init__(self) -> None:
        if not self.candidates or len(set(self.candidates)) != len(self.candidates):
            raise ValueError("explicit unique executor candidates required")


class Scheduler:
    def __init__(
        self,
        kernel: Kernel,
        *,
        concurrency: int = 4,
        executor_limits: dict[str, int] | None = None,
    ):
        limits = executor_limits or {}
        ensure_int(concurrency, "positive concurrency limits required", minimum=1)
        for cap in limits.values():
            ensure_int(cap, "positive concurrency limits required", minimum=1)
        self.kernel = kernel
        self.queue = SchedulerQueue()
        self.policies: dict[str, PlacementPolicy] = {}
        self.global_slots = asyncio.Semaphore(concurrency)
        self.slots = {name: asyncio.Semaphore(limits.get(name, concurrency)) for name in kernel.executors}
        self.active: dict[str, int] = {name: 0 for name in kernel.executors}

    def enqueue(self, process_id: str, policy: PlacementPolicy | None = None) -> None:
        proc = self.kernel.processes[process_id]
        self.queue.enqueue(proc)
        self.policies[process_id] = policy or PlacementPolicy((proc.spec.executor,))
        self.kernel.events.append(Event(process_id, "scheduler.queued", parent_id=proc.parent_id))

    async def drain(self) -> tuple[Outcome, ...]:
        batch: list[QueueDecision] = []
        while (decision := self.queue.pop()) is not None:
            batch.append(decision)
        return tuple(await asyncio.gather(*(self._execute_decision(item) for item in batch)))

    def _reject(self, process_id: str, reason: str) -> Outcome:
        proc = self.kernel.processes[process_id]
        outcome = Outcome(OutcomeStatus.UNAVAILABLE, reason)
        self.kernel.results[process_id] = outcome
        if proc.state is State.PENDING:
            self.kernel._move(proc, State.FAILED)
            self.kernel.budgets.release(process_id)
        self.kernel.events.append(Event(process_id, "scheduler.blocked", {"reason": reason}, parent_id=proc.parent_id))
        return outcome

    def _compatible_executors(self, policy: PlacementPolicy) -> list[str]:
        return [
            name
            for name in policy.candidates
            if name in self.kernel.executors
            and self.kernel.executors[name].descriptor.matches(policy.required_features)
        ]

    async def _attempt_on(
        self,
        process_id: str,
        executor_name: str,
        decision: QueueDecision,
        max_attempts: int,
        last_reason: str,
    ) -> tuple[Outcome, bool]:
        proc = self.kernel.processes[process_id]
        async with self.slots[executor_name]:
            if proc.spec.deadline is not None and datetime.fromisoformat(proc.spec.deadline) <= datetime.now(timezone.utc):
                return self._reject(process_id, "deadline_expired"), True
            self.active[executor_name] += 1
            self.kernel.assignments[process_id] = executor_name
            self.kernel.events.append(
                Event(
                    process_id,
                    "scheduler.placed",
                    {
                        "executor": executor_name,
                        "wait_seconds": decision.wait_seconds,
                        "attempt_id": proc.attempt_id,
                    },
                    parent_id=proc.parent_id,
                )
            )
            try:
                if proc.state is State.PENDING:
                    self.kernel.start(process_id)
                else:
                    retry_cfg = RetryPolicy(max_attempts=max_attempts, retryable_reasons=frozenset({last_reason}))
                    await self.kernel.retry(process_id, retry_cfg, start=False)
                    self.kernel.assignments[process_id] = executor_name
                    self.kernel.start(process_id)
                return await asyncio.shield(self.kernel.tasks[process_id]), False
            finally:
                self.active[executor_name] -= 1

    async def _execute_decision(self, decision: QueueDecision) -> Outcome:
        pid = decision.entry.process_id
        proc = self.kernel.processes[pid]
        if proc.attempt_id != decision.entry.attempt_id or proc.state is not State.PENDING:
            return Outcome(OutcomeStatus.UNAVAILABLE, "stale_queue_entry")
        if decision.expired:
            return self._reject(pid, "deadline_expired")

        eligible = self._compatible_executors(self.policies[pid])
        if not eligible:
            return self._reject(pid, "no_compatible_executor")

        async with self.global_slots:
            outcome = Outcome(OutcomeStatus.UNAVAILABLE, "executor_unavailable")
            for exec_name in eligible:
                outcome, expired = await self._attempt_on(pid, exec_name, decision, len(eligible), outcome.reason)
                if expired or (outcome.status is not OutcomeStatus.UNAVAILABLE and not outcome.retryable):
                    break
            return outcome
