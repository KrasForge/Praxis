from collections.abc import Callable
from dataclasses import dataclass
import json
from typing import Any

from praxis._shared import dump_json, sha256_hex

_LOWER_HEX = frozenset("0123456789abcdef")


def _derive_id(seed: str, width: int) -> str:
    return sha256_hex(seed.encode())[:width]


def _is_nonzero_hex(candidate: Any, width: int) -> bool:
    return (
        isinstance(candidate, str)
        and len(candidate) == width
        and all(ch in _LOWER_HEX for ch in candidate)
        and candidate != "0" * width
    )


@dataclass(frozen=True)
class TraceContext:
    trace_id: str
    span_id: str
    parent_span_id: str | None = None

    def __post_init__(self) -> None:
        valid_parent = self.parent_span_id is None or _is_nonzero_hex(self.parent_span_id, 16)
        if not (_is_nonzero_hex(self.trace_id, 32) and _is_nonzero_hex(self.span_id, 16) and valid_parent):
            raise ValueError("invalid_trace_context")

    def child(self, kind: str, identity: str) -> "TraceContext":
        next_span = _derive_id(f"{self.trace_id}:{kind}:{identity}", 16)
        return TraceContext(self.trace_id, next_span, self.span_id)

    def to_json(self) -> str:
        return dump_json(self)

    @classmethod
    def from_json(cls, raw: str) -> "TraceContext":
        try:
            doc = json.loads(raw)
            if not isinstance(doc, dict):
                raise TypeError("expected JSON object")
            return cls(**doc)
        except (TypeError, ValueError) as exc:
            raise ValueError("invalid_trace_context") from exc


def process_context(process_id: str, parent_for: Callable[[str], str | None]) -> TraceContext:
    seen = {process_id}
    direct_parent = parent_for(process_id)
    ancestor = process_id
    step = direct_parent
    while step is not None:
        if step in seen:
            raise ValueError("trace_parent_cycle")
        seen.add(step)
        ancestor = step
        step = parent_for(ancestor)
    trace_id = _derive_id(f"praxis:{ancestor}", 32)
    span_id = _derive_id(f"{trace_id}:process:{process_id}", 16)
    parent_span = None if direct_parent is None else _derive_id(f"{trace_id}:process:{direct_parent}", 16)
    return TraceContext(trace_id, span_id, parent_span)
