from collections.abc import Callable
from dataclasses import dataclass
from datetime import datetime, timezone

from praxis.kernel.lifecycle import State
from praxis.kernel.process import Process

_NO_DEADLINE_SENTINEL = datetime.max.replace(tzinfo=timezone.utc)


@dataclass(frozen=True)
class QueueEntry:
    process_id: str
    attempt_id: str
    priority: int
    deadline: datetime | None
    queued_at: datetime
    sequence: int


@dataclass(frozen=True)
class QueueDecision:
    entry: QueueEntry
    expired: bool
    wait_seconds: float


class SchedulerQueue:
    def __init__(self, clock: Callable[[], datetime] | None = None):
        self.clock = clock or (lambda: datetime.now(timezone.utc))
        self.entries: dict[str, QueueEntry] = {}
        self.sequence = 0

    def enqueue(self, process: Process) -> QueueEntry:
        if process.state is not State.PENDING or process.process_id in self.entries:
            raise ValueError("process is not newly runnable")
        now = self.clock()
        if now.utcoffset() is None:
            raise ValueError("queue clock requires timezone")
        deadline = None if process.spec.deadline is None else datetime.fromisoformat(process.spec.deadline)
        entry = QueueEntry(
            process.process_id,
            process.attempt_id,
            process.spec.priority,
            deadline,
            now,
            self.sequence,
        )
        self.sequence += 1
        self.entries[process.process_id] = entry
        return entry

    def pop(self) -> QueueDecision | None:
        if not self.entries:
            return None
        now = self.clock()
        overdue = [e for e in self.entries.values() if e.deadline is not None and e.deadline <= now]
        if overdue:
            chosen = min(overdue, key=lambda e: (e.deadline, e.sequence))
            is_expired = True
        else:
            chosen = min(
                self.entries.values(),
                key=lambda e: (-e.priority, e.deadline or _NO_DEADLINE_SENTINEL, e.sequence),
            )
            is_expired = False
        del self.entries[chosen.process_id]
        wait = max(0.0, (now - chosen.queued_at).total_seconds())
        return QueueDecision(chosen, is_expired, wait)

    def remove(self, process_id: str) -> QueueEntry:
        return self.entries.pop(process_id)

    def starved(self, *, after_seconds: float = 60) -> tuple[str, ...]:
        if after_seconds < 0:
            raise ValueError("invalid starvation threshold")
        now = self.clock()
        waiting = sorted(self.entries.values(), key=lambda e: e.sequence)
        return tuple(e.process_id for e in waiting if (now - e.queued_at).total_seconds() >= after_seconds)
