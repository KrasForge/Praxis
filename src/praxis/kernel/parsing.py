import json
import math
from typing import Any

_MAX_DEPTH = 64
_MAX_NODES = 100_000
_MAX_RAW_LEN = 16 * 1024 * 1024


def validate_json(value: Any) -> None:
    stack: list[tuple[Any, int]] = [(value, 0)]
    seen = 0
    while stack:
        node, level = stack.pop()
        seen += 1
        if level > _MAX_DEPTH or seen > _MAX_NODES:
            raise ValueError("JSON complexity limit")
        kind = type(node)
        if isinstance(node, dict):
            for key, item in node.items():
                if not isinstance(key, str):
                    raise ValueError("JSON keys must be strings")
                stack.append((item, level + 1))
        elif isinstance(node, list):
            for item in node:
                stack.append((item, level + 1))
        elif node is None or kind in (str, int, bool):
            continue
        elif kind is float:
            if not math.isfinite(node):
                raise ValueError("nonfinite JSON value")
        else:
            raise ValueError("invalid JSON value")


def _unique_object(entries: list[tuple[str, Any]]) -> dict[str, Any]:
    out: dict[str, Any] = {}
    for key, val in entries:
        if key in out:
            raise ValueError("duplicate JSON field")
        out[key] = val
    return out


def _reject_constant(name: str) -> Any:
    raise ValueError(f"non-finite JSON number {name}")


def load_value(raw: str) -> Any:
    """Strict JSON: unique keys, finite numbers and bounded size/complexity."""
    try:
        if not isinstance(raw, str) or len(raw) > _MAX_RAW_LEN:
            raise ValueError("JSON size limit")
        parsed = json.loads(raw, object_pairs_hook=_unique_object, parse_constant=_reject_constant)
        validate_json(parsed)
        return parsed
    except (RecursionError, TypeError, ValueError):
        raise ValueError("invalid JSON document") from None


def load_object(raw: str) -> dict[str, Any]:
    parsed = load_value(raw)
    if not isinstance(parsed, dict):
        raise ValueError("invalid JSON document")
    return parsed
