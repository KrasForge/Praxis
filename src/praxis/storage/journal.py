from dataclasses import replace

from praxis.kernel.events import Event
from praxis.storage.protocol import ProcessStore


class EventJournal(list[Event]):
    def __init__(self, store: ProcessStore):
        self.store = store
        super().__init__(record.event for record in store.read_events())

    def append(self, event: Event) -> None:
        owner = self.store.load(event.process_id)
        # Normalize parent_id to the stored process lineage for callers that omit it.
        bound = event if event.parent_id == owner.parent_id else replace(event, parent_id=owner.parent_id)
        self.store.save(owner, (bound,))
        if not any(item.event_id == bound.event_id for item in self):
            super().append(bound)
