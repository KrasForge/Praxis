from threading import RLock

from praxis.kernel.events import Event
from praxis.kernel.process import Process
from praxis.storage.integrity import _encode_event, _encode_process, validate_update
from praxis.storage.protocol import StoreConflict, StoreError, StoredCheckpoint, StoredEvent


class MemoryStore:
    def __init__(self) -> None:
        self.lock = RLock()
        self.closed = False
        self._processes: dict[str, str] = {}
        self._events: list[tuple[int, str, str]] = []
        self._event_bodies: dict[str, str] = {}
        self._checkpoints: dict[str, StoredCheckpoint] = {}

    def _require_open(self) -> None:
        if self.closed:
            raise StoreError("store_closed")

    def save(self, process: Process, events: tuple[Event, ...] = ()) -> None:
        encoded_process = _encode_process(process)
        with self.lock:
            self._require_open()
            existing_raw = self._processes.get(process.process_id)
            if existing_raw is not None:
                validate_update(Process.from_json(existing_raw), process)
            elif process.parent_id is not None and process.parent_id not in self._processes:
                raise StoreError("missing_parent")

            batch_seen: dict[str, str] = {}
            staged: list[tuple[str, str, str]] = []
            for ev in events:
                body = _encode_event(process, ev)
                prior = batch_seen.get(ev.event_id)
                if prior is None:
                    prior = self._event_bodies.get(ev.event_id)
                if prior is not None:
                    if prior != body:
                        raise StoreConflict("event_identity_conflict")
                    continue
                Event.from_json(body)
                batch_seen[ev.event_id] = body
                staged.append((ev.event_id, ev.process_id, body))

            self._processes[process.process_id] = encoded_process
            for ev_id, proc_id, body in staged:
                cursor = len(self._events) + 1
                self._events.append((cursor, proc_id, body))
                self._event_bodies[ev_id] = body

    def load(self, process_id: str) -> Process:
        with self.lock:
            self._require_open()
            raw = self._processes.get(process_id)
            if raw is None:
                raise StoreError("process_not_found")
            return Process.from_json(raw)

    def list_processes(self) -> tuple[str, ...]:
        with self.lock:
            self._require_open()
            return tuple(sorted(self._processes))

    def read_events(self, process_id: str | None = None, *, after: int = 0) -> tuple[StoredEvent, ...]:
        with self.lock:
            self._require_open()
            entries = self._events[max(after, 0) :] if type(after) is int else self._events
            return tuple(
                StoredEvent(cursor, Event.from_json(body))
                for cursor, proc_id, body in entries
                if cursor > after and (process_id is None or proc_id == process_id)
            )

    def max_cursor(self) -> int:
        with self.lock:
            self._require_open()
            return len(self._events)

    def save_checkpoint(self, checkpoint: StoredCheckpoint) -> None:
        with self.lock:
            owner = self.load(checkpoint.checkpoint.process_id)
            if owner.attempt_id != checkpoint.checkpoint.attempt_id:
                raise StoreError("checkpoint_attempt_mismatch")
            self._checkpoints[owner.process_id] = checkpoint

    def load_checkpoint(self, process_id: str) -> StoredCheckpoint | None:
        with self.lock:
            self._require_open()
            return self._checkpoints.get(process_id)

    def close(self) -> None:
        with self.lock:
            self.closed = True
