from dataclasses import asdict, dataclass
from datetime import datetime
import json
from typing import Protocol

from praxis._shared import dump_json, ensure_int, ensure_text, parse_aware_iso
from praxis.kernel.events import _validate_json

_VALID_STATUSES = frozenset({"available", "partial", "unavailable"})


@dataclass(frozen=True)
class ContextRequest:
    query: str
    filters: tuple[tuple[str, str], ...] = ()
    newer_than: str | None = None
    max_results: int = 10
    max_bytes: int = 65536

    def __post_init__(self) -> None:
        ensure_text(self.query, "context query required")
        ensure_int(self.max_results, "context result bound must be 1..100", minimum=1, maximum=100)
        ensure_int(self.max_bytes, "context byte bound must be 1..1048576", minimum=1, maximum=1_048_576)
        if not isinstance(self.filters, tuple):
            raise ValueError("invalid context filters")
        seen_keys: set[str] = set()
        for entry in self.filters:
            if not isinstance(entry, tuple) or len(entry) != 2 or any(not isinstance(x, str) or not x for x in entry):
                raise ValueError("invalid context filters")
            if entry[0] in seen_keys:
                raise ValueError("duplicate context filters")
            seen_keys.add(entry[0])
        if self.newer_than is not None:
            parse_aware_iso(self.newer_than, "aware context freshness required")

    def to_json(self) -> str:
        return dump_json(self)

    @classmethod
    def from_json(cls, raw: str) -> "ContextRequest":
        try:
            obj = json.loads(raw)
            if not isinstance(obj, dict):
                raise ValueError("context request must be an object")
            raw_filters = obj.get("filters", [])
            obj["filters"] = tuple(tuple(pair) for pair in raw_filters)
            return cls(**obj)
        except (ValueError, TypeError, KeyError, AttributeError) as exc:
            raise ValueError("invalid context request") from exc


@dataclass(frozen=True)
class ContextItem:
    source_id: str
    text: str
    observed_at: str
    provenance_json: str

    def __post_init__(self) -> None:
        if not isinstance(self.source_id, str) or not self.source_id or not isinstance(self.text, str):
            raise ValueError("invalid context item")
        parse_aware_iso(self.observed_at, "aware context timestamp required")
        prov = json.loads(self.provenance_json)
        if not isinstance(prov, dict):
            raise ValueError("context provenance required")
        _validate_json(prov)


@dataclass(frozen=True)
class ContextResponse:
    status: str
    items: tuple[ContextItem, ...] = ()
    reason: str = ""

    def __post_init__(self) -> None:
        if self.status not in _VALID_STATUSES:
            raise ValueError("invalid context status")
        if not isinstance(self.items, tuple) or any(not isinstance(el, ContextItem) for el in self.items):
            raise ValueError("immutable context items required")
        if self.status == "unavailable" and self.items:
            raise ValueError("unavailable context cannot contain items")


class ContextProvider(Protocol):
    async def query(self, request: ContextRequest) -> ContextResponse: ...


def bound_response(request: ContextRequest, response: ContextResponse) -> ContextResponse:
    if response.status == "unavailable":
        return response
    cutoff = datetime.fromisoformat(request.newer_than) if request.newer_than else None
    kept: list[ContextItem] = []
    used_bytes = 0
    for entry in response.items:
        if cutoff is not None and datetime.fromisoformat(entry.observed_at) < cutoff:
            continue
        encoded_len = len(json.dumps(asdict(entry), ensure_ascii=False).encode("utf-8"))
        if len(kept) >= request.max_results or used_bytes + encoded_len > request.max_bytes:
            continue
        kept.append(entry)
        used_bytes += encoded_len
    trimmed = len(kept) < len(response.items)
    return ContextResponse(
        "partial" if trimmed else response.status,
        tuple(kept),
        "context_bounds_applied" if trimmed else response.reason,
    )


class FakeContextProvider:
    def __init__(self, response: ContextResponse):
        self.response = response

    async def query(self, request: ContextRequest) -> ContextResponse:
        return bound_response(request, self.response)
