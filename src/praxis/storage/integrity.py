from praxis.kernel.events import Event
from praxis.kernel.process import Process
from praxis.storage.protocol import StoreConflict, StoreError


def validate_update(previous: Process, incoming: Process) -> None:
    same_identity = (
        previous.process_id == incoming.process_id
        and previous.parent_id == incoming.parent_id
        and previous.spec.to_json() == incoming.spec.to_json()
    )
    if not same_identity:
        raise StoreConflict("process_identity_conflict")
    prior_len = len(previous.history)
    if len(incoming.history) < prior_len or incoming.history[:prior_len] != previous.history:
        raise StoreConflict("stale_process_history")


def _encode_process(process: Process) -> str:
    encoded = process.to_json()
    Process.from_json(encoded)
    return encoded


def _encode_event(process: Process, event: Event) -> str:
    if event.process_id != process.process_id or event.parent_id != process.parent_id:
        raise StoreError("event_lineage_mismatch")
    return event.to_json()
