from collections.abc import Iterable
from dataclasses import replace
from typing import Any, SupportsIndex

from praxis.kernel.events import Event
from praxis.storage.protocol import ProcessStore


class EventJournal(list[Event]):
    def __init__(self, store: ProcessStore):
        self.store = store
        super().__init__(record.event for record in store.read_events())
        self._seen: set[str] = {item.event_id for item in self}

    def append(self, event: Event) -> None:
        owner = self.store.load(event.process_id)
        # Normalize parent_id to the stored process lineage for callers that omit it.
        bound = event if event.parent_id == owner.parent_id else replace(event, parent_id=owner.parent_id)
        self.store.save(owner, (bound,))
        self.record(bound)

    def record(self, event: Event) -> None:
        """Mirror an event that the caller already persisted durably."""
        if event.event_id not in self._seen:
            self._seen.add(event.event_id)
            super().append(event)

    def __setitem__(self, index: Any, value: Any) -> None:
        super().__setitem__(index, value)
        self._seen = {item.event_id for item in self}

    def __delitem__(self, index: SupportsIndex | slice) -> None:
        super().__delitem__(index)
        self._seen = {item.event_id for item in self}

    def extend(self, events: Iterable[Event]) -> None:
        for event in events:
            self.append(event)
