from dataclasses import dataclass, field
from typing import Any

from praxis._shared import dump_json, ensure_text, ensure_v1, fresh_uuid, parse_aware_iso, utc_now
from praxis.kernel.parsing import load_object, validate_json

_EVENT_KEYS = frozenset({"process_id", "type", "payload", "parent_id", "event_id", "timestamp", "schema_version"})


class EventError(ValueError):
    code = "invalid_event"


def _validate_json(value: Any) -> None:
    try:
        validate_json(value)
    except ValueError:
        raise EventError("invalid JSON value") from None


@dataclass(frozen=True)
class Event:
    process_id: str
    type: str
    payload: dict[str, Any] = field(default_factory=dict)
    parent_id: str | None = None
    event_id: str = field(default_factory=fresh_uuid)
    timestamp: str = field(default_factory=utc_now)
    schema_version: int = 1

    def __post_init__(self) -> None:
        for item in (self.process_id, self.type, self.event_id):
            ensure_text(item, "identity and type must be nonempty strings", err=EventError)
        if self.parent_id is not None:
            ensure_text(self.parent_id, "invalid parent identity", err=EventError)
        ensure_v1(self.schema_version, "unsupported event version", err=EventError)
        parse_aware_iso(self.timestamp, "timestamp must be timezone-aware ISO 8601", err=EventError)
        if not isinstance(self.payload, dict):
            raise EventError("payload must be an object")
        _validate_json(self.payload)

    def to_json(self) -> str:
        _validate_json(self.payload)
        return dump_json(self)

    @classmethod
    def from_json(cls, raw: str) -> "Event":
        try:
            obj = load_object(raw)
            if obj.keys() != _EVENT_KEYS:
                raise EventError("missing or unknown envelope fields")
            return cls(**obj)
        except (TypeError, ValueError, RecursionError) as exc:
            raise EventError("invalid event envelope") from exc
