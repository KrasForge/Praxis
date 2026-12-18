from dataclasses import dataclass
import json
from typing import Any

from praxis._shared import dump_json, ensure_v1
from praxis.kernel.events import Event
from praxis.kernel.process import Process

_LINK_FIELDS = ("caused_by", "artifact_ids")


def _is_nonempty_str(val: Any) -> bool:
    return isinstance(val, str) and bool(val)


@dataclass(frozen=True)
class Lineage:
    process_id: str
    attempt_id: str
    caused_by: tuple[str, ...] = ()
    invocation_id: str | None = None
    validator_run_id: str | None = None
    effect_id: str | None = None
    artifact_ids: tuple[str, ...] = ()
    schema_version: int = 1

    def __post_init__(self) -> None:
        if not (_is_nonempty_str(self.process_id) and _is_nonempty_str(self.attempt_id)):
            raise ValueError("process and attempt lineage required")
        for opt_id in (self.invocation_id, self.validator_run_id, self.effect_id):
            if opt_id is not None and not _is_nonempty_str(opt_id):
                raise ValueError("invalid lineage identity")
        for links in (self.caused_by, self.artifact_ids):
            if not isinstance(links, tuple) or not all(_is_nonempty_str(el) for el in links):
                raise ValueError("invalid lineage links")
        ensure_v1(self.schema_version, "unsupported lineage version")

    def validate(self, process: Process, events: tuple[Event, ...]) -> None:
        known_attempts = {entry.attempt_id for entry in process.history}
        if process.process_id != self.process_id or self.attempt_id not in known_attempts:
            raise ValueError("broken_process_attempt_lineage")
        known_events = {ev.event_id for ev in events}
        if not set(self.caused_by).issubset(known_events):
            raise ValueError("missing_causal_event")
        if self.invocation_id is not None:
            matched = any(
                ev.type == "executor.invoked"
                and ev.process_id == self.process_id
                and ev.payload.get("invocation_id") == self.invocation_id
                for ev in events
            )
            if not matched:
                raise ValueError("missing_executor_invocation")

    def to_json(self) -> str:
        return dump_json(self)

    @classmethod
    def from_json(cls, raw: str) -> "Lineage":
        try:
            obj = json.loads(raw)
            if not isinstance(obj, dict):
                raise ValueError("lineage must be an object")
            for key in _LINK_FIELDS:
                raw_links = obj.get(key, [])
                if not isinstance(raw_links, list):
                    raise ValueError("lineage links must be arrays")
                obj[key] = tuple(raw_links)
            return cls(**obj)
        except (ValueError, TypeError, KeyError) as exc:
            raise ValueError("invalid lineage") from exc
