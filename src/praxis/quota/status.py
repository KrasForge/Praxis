"""The gauges a worker reports to the host. Closed schema: numbers and names, nothing else gets through."""

from collections.abc import Mapping
import math
from typing import Any

from praxis.quota.policy import NAME

STATES = frozenset({"ready", "reserved", "exhausted", "unknown", "unavailable"})
SOURCES = frozenset({"exact", "estimate", "limit"})
_NUMBERS = {"remaining_5h_pct": 100.0, "remaining_weekly_pct": 100.0, "reset_5h_epoch_sec": 1e11, "reset_weekly_epoch_sec": 1e11}
_FIELDS = frozenset({"id", "label", "cloud", "state", "source", *_NUMBERS})


def _number(value: Any, high: float) -> bool:
    return type(value) in (int, float) and math.isfinite(value) and 0 <= value <= high


def check_status(data: Any) -> dict[str, Any]:
    if (not isinstance(data, Mapping) or set(data) != {"floor_pct", "as_of_epoch_sec", "pools"}
            or not _number(data["floor_pct"], 100) or not _number(data["as_of_epoch_sec"], 1e11)
            or not isinstance(data["pools"], list) or len(data["pools"]) > 16):
        raise ValueError("invalid_quota_status")
    for pool in data["pools"]:
        if (not isinstance(pool, Mapping) or set(pool) - _FIELDS or not isinstance(pool.get("id"), str) or not NAME.fullmatch(pool["id"])
                or not isinstance(pool.get("label"), str) or not 0 < len(pool["label"]) <= 64 or type(pool.get("cloud")) is not bool
                or pool.get("state") not in STATES or ("source" in pool and pool["source"] not in SOURCES)
                or any(pool.get(name) is not None and not _number(pool[name], high) for name, high in _NUMBERS.items())):
            raise ValueError("invalid_quota_status")
    if len({pool["id"] for pool in data["pools"]}) != len(data["pools"]):
        raise ValueError("invalid_quota_status")
    return {**data, "pools": [dict(pool) for pool in data["pools"]]}
