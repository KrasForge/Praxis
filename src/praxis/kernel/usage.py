from dataclasses import dataclass

from praxis._shared import check_nonneg_metrics
from praxis.kernel.budgets import RESOURCES
from praxis.kernel.events import Event

# Prompt-cache counters are measured and reported, never budgeted.
MEASURES = RESOURCES | frozenset({"cache_read_input_tokens", "cache_creation_input_tokens"})


@dataclass(frozen=True)
class UsageEntry:
    process_id: str
    attempt_id: str
    usage_id: str
    values: tuple[tuple[str, int], ...]


class UsageLedger:
    def __init__(self, events: list[Event]):
        self.events = events
        self.parents: dict[str, str | None] = {}
        self.entries: dict[str, UsageEntry] = {}
        self.attempt_owners: dict[str, str] = {}
        self._children: dict[str, list[str]] = {}

    def register(self, process_id: str, parent_id: str | None = None) -> None:
        if process_id in self.parents:
            raise ValueError("invalid usage lineage")
        if parent_id is not None and parent_id not in self.parents:
            raise ValueError("invalid usage lineage")
        self.parents[process_id] = parent_id
        self._children[process_id] = []
        if parent_id is not None:
            self._children[parent_id].append(process_id)

    def record(
        self,
        process_id: str,
        attempt_id: str,
        usage_id: str,
        values: dict[str, int],
        *,
        emit: bool = True,
    ) -> None:
        if not (process_id in self.parents and attempt_id and usage_id):
            raise ValueError("usage identity required")
        check_nonneg_metrics(values, MEASURES, "invalid resource usage")
        owner = self.attempt_owners.get(attempt_id)
        if owner is not None and owner != process_id:
            raise ValueError("attempt ownership conflict")
        items = tuple(sorted(values.items()))
        record = UsageEntry(process_id, attempt_id, usage_id, items)
        prior = self.entries.get(usage_id)
        if prior is not None:
            if prior != record:
                raise ValueError("usage identity conflict")
            return
        if emit:
            payload = {"attempt_id": attempt_id, "usage_id": usage_id, "values": dict(items)}
            ev = Event(
                process_id,
                "usage.recorded",
                payload,
                parent_id=self.parents[process_id],
                event_id=f"usage:{usage_id}",
            )
            self.events.append(ev)
        self.attempt_owners[attempt_id] = process_id
        self.entries[usage_id] = record

    def _subtree(self, root_id: str) -> set[str]:
        visited = {root_id}
        frontier = [root_id]
        while frontier:
            curr = frontier.pop()
            for child in self._children.get(curr, ()):
                if child not in visited:
                    visited.add(child)
                    frontier.append(child)
        return visited

    def total(self, process_id: str, *, tree: bool = False, attempt_id: str | None = None) -> dict[str, int]:
        if process_id not in self.parents:
            raise ValueError("unknown process")
        targets = self._subtree(process_id) if tree else {process_id}
        totals: dict[str, int] = {}
        for rec in self.entries.values():
            if rec.process_id not in targets:
                continue
            if attempt_id is not None and rec.attempt_id != attempt_id:
                continue
            for dim, amount in rec.values:
                totals[dim] = totals.get(dim, 0) + amount
        return totals
