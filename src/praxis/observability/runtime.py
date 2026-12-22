from collections import Counter
from collections.abc import Callable
from datetime import datetime
import json
import logging
from typing import Any

from praxis.kernel.events import Event
from praxis.observability.metrics import LABEL_VALUES, METRICS_VERSION, Metrics
from praxis.storage.protocol import StoredEvent


logger = logging.getLogger("praxis.metrics")


def _failure_bucket(outcome: dict[str, Any]) -> str:
    reason = outcome.get("reason", "")
    if outcome.get("status") == "completed" or "verification" in reason:
        return "contract"
    if "budget" in reason:
        return "budget"
    if "capability" in reason:
        return "policy"
    if any(tok in reason for tok in ("transport", "unavailable", "orphan")):
        return "transport"
    return "executor" if outcome else "unknown"


class RuntimeMetrics:
    def __init__(self, events: Callable[[int], tuple[StoredEvent, ...]], executor_for: Callable[[str], str]):
        self.events = events
        self.executor_for = executor_for
        self.collector = Metrics()
        self.cursor = 0
        self.states: dict[str, str] = {}
        self.executors: dict[str, str] = {}
        self.started: dict[str, str] = {}
        self.queued: set[str] = set()
        self.outcomes: dict[str, dict[str, Any]] = {}
        self.collector.emit("praxis_queue_depth", 0)

    @staticmethod
    def executor(name: str) -> str:
        normalized = "remote" if name.startswith("remote:") else name
        return normalized if normalized in LABEL_VALUES["executor"] else "unknown"

    def refresh(self) -> Metrics:
        for record in self.events(self.cursor):
            if record.cursor <= self.cursor:
                continue
            # Move on first: an event that cannot be projected now never can be, and must not
            # hide every event after it from every later scrape.
            self.cursor = record.cursor
            try:
                self._project(record.event)
            except Exception as exc:
                self.collector.emit("praxis_metrics_events_skipped_total", 1)
                logger.warning("metrics skipped event %d (%s): %s", record.cursor, record.event.type, type(exc).__name__)
        return self.collector

    def _executor_label(self, pid: str) -> str:
        cached = self.executors.get(pid)
        return cached if cached is not None else self.executor(self.executor_for(pid))

    def _update_state(self, pid: str, new_state: str) -> None:
        self.states[pid] = new_state
        counts = Counter(self.states.values())
        for label in LABEL_VALUES["state"]:
            self.collector.emit("praxis_processes_current", counts.get(label, 0), state=label)

    def _project(self, event: Event) -> None:
        pid = event.process_id
        payload = event.payload
        kind = event.type
        metrics = self.collector

        if kind == "process.created":
            if pid not in self.states:
                metrics.emit("praxis_processes_created_total", 1, executor=self._executor_label(pid))
                self._update_state(pid, "pending")
            return
        if kind == "process.state":
            state = payload["state"]
            if state == "failed" and self.states.get(pid) != "failed":
                metrics.emit("praxis_failures_total", 1, failure_class=_failure_bucket(self.outcomes.get(pid, {})))
            self._update_state(pid, state)
            return
        if kind == "process.retry":
            metrics.emit("praxis_retries_total", 1, executor=self._executor_label(pid))
            self.outcomes.pop(pid, None)
            self._update_state(pid, "pending")
            return
        if kind == "scheduler.queued":
            self.queued.add(pid)
            metrics.emit("praxis_queue_depth", len(self.queued))
            return
        if kind == "scheduler.placed":
            ex = self.executor(payload["executor"])
            self.executors[pid] = ex
            if pid in self.queued:
                self.queued.remove(pid)
                metrics.emit("praxis_queue_wait_seconds", payload.get("wait_seconds", 0), executor=ex)
            metrics.emit("praxis_queue_depth", len(self.queued))
            return
        if kind == "scheduler.blocked":
            self.queued.discard(pid)
            metrics.emit("praxis_queue_depth", len(self.queued))
            return
        if kind == "executor.invoked":
            ex = self.executor(payload["executor"])
            self.executors[pid] = ex
            self.started[pid] = event.timestamp
            metrics.emit("praxis_attempts_total", 1, executor=ex)
            return
        if kind == "process.outcome":
            ex = self._executor_label(pid)
            self.outcomes[pid] = payload
            metrics.emit("praxis_executor_outcomes_total", 1, executor=ex, outcome=payload["status"])
            begin_ts = self.started.pop(pid, None)
            if begin_ts is not None:
                elapsed = (datetime.fromisoformat(event.timestamp) - datetime.fromisoformat(begin_ts)).total_seconds()
                metrics.emit("praxis_execution_seconds", max(0.0, elapsed), executor=ex)
            return
        if kind == "usage.recorded":
            for resource, amount in payload["values"].items():
                metrics.emit(f"praxis_usage_{resource}_total", amount)
            return
        if kind.startswith("effect.") and "effect" in payload:
            eff = json.loads(payload["effect"])
            metrics.emit("praxis_effects_total", 1, effect_kind=eff["kind"], effect_status=eff["status"])

    def snapshot(self) -> dict[str, Any]:
        collector = self.refresh()
        entries = [
            {
                "name": name,
                "labels": dict(label_pairs),
                "count": agg.count,
                "value": agg.total,
                "min": agg.minimum,
                "max": agg.maximum,
            }
            for (name, label_pairs), agg in sorted(collector.series.items())
        ]
        return {"contract_version": METRICS_VERSION, "cursor": self.cursor, "series": entries}
