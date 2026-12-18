from collections import deque

from praxis.kernel.lineage import Lineage
from praxis.storage.protocol import ProcessStore, StoredEvent

_LINEAGE_REQUIRED_EVENTS = frozenset({"executor.invoked", "contract.checked"})


class ProvenanceError(ValueError):
    code = "provenance_integrity_error"


class ProvenanceQueries:
    def __init__(self, store: ProcessStore):
        self.store = store

    def ancestors(self, process_id: str) -> tuple[str, ...]:
        known = set(self.store.list_processes())
        if process_id not in known:
            raise ProvenanceError("process_not_found")
        seen = {process_id}
        chain: list[str] = []
        parent = self.store.load(process_id).parent_id
        while parent is not None:
            if parent not in known or parent in seen:
                raise ProvenanceError("broken_parent_lineage")
            seen.add(parent)
            chain.append(parent)
            parent = self.store.load(parent).parent_id
        return tuple(reversed(chain))

    def descendants(self, process_id: str) -> tuple[str, ...]:
        self.ancestors(process_id)
        children_of: dict[str, list[str]] = {}
        for pid in self.store.list_processes():
            parent = self.store.load(pid).parent_id
            if parent is not None:
                children_of.setdefault(parent, []).append(pid)
        for kids in children_of.values():
            kids.sort()

        ordered: list[str] = []
        seen = {process_id}
        queue = deque([process_id])
        while queue:
            current = queue.popleft()
            for child in children_of.get(current, ()):
                if child in seen:
                    raise ProvenanceError("process_lineage_cycle")
                seen.add(child)
                ordered.append(child)
                queue.append(child)
        return tuple(ordered)

    def causal_sequence(self, process_id: str, *, tree: bool = True) -> tuple[StoredEvent, ...]:
        members = {process_id}
        if tree:
            members.update(self.descendants(process_id))
        else:
            self.ancestors(process_id)

        all_entries = self.store.read_events()
        all_events = tuple(item.event for item in all_entries)
        cursor_for = {item.event.event_id: item.cursor for item in all_entries}
        selected = tuple(item for item in all_entries if item.event.process_id in members)

        created_ids = {item.event.process_id for item in selected if item.event.type == "process.created"}
        if not members <= created_ids:
            raise ProvenanceError("missing_process_creation")

        loaded = {pid: self.store.load(pid) for pid in members}
        for entry in selected:
            ev = entry.event
            proc = loaded[ev.process_id]
            if ev.parent_id != proc.parent_id:
                raise ProvenanceError("event_parent_mismatch")

            raw_lineage = ev.payload.get("lineage")
            requires_lineage = ev.type in _LINEAGE_REQUIRED_EVENTS or ev.type.startswith("effect.")
            if raw_lineage is None:
                if requires_lineage:
                    raise ProvenanceError("missing_required_lineage")
                continue

            try:
                lineage = Lineage.from_json(raw_lineage)
                lineage.validate(proc, all_events)
                if any(cursor_for[cause_id] >= entry.cursor for cause_id in lineage.caused_by):
                    raise ValueError("causal_order_violation")
            except (TypeError, ValueError, KeyError) as exc:
                raise ProvenanceError("broken_causal_lineage") from exc

        return selected
