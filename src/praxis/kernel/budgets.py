from dataclasses import dataclass
import json

from praxis._shared import dump_json, ensure_int, ensure_v1

RESOURCES = frozenset({"tokens", "cost_microusd", "wall_milliseconds", "cpu_milliseconds", "tool_calls"})


@dataclass(frozen=True)
class ResourceBudget:
    tokens: int | None = None
    cost_microusd: int | None = None
    wall_milliseconds: int | None = None
    cpu_milliseconds: int | None = None
    tool_calls: int | None = None
    schema_version: int = 1

    def __post_init__(self) -> None:
        ensure_v1(self.schema_version, "unsupported budget version")
        for dim in RESOURCES:
            limit = getattr(self, dim)
            if limit is not None:
                ensure_int(limit, "resource limits must be nonnegative integer units", minimum=0)

    def to_json(self) -> str:
        return dump_json(self)

    @classmethod
    def from_json(cls, raw: str) -> "ResourceBudget":
        try:
            parsed = json.loads(raw)
            if not isinstance(parsed, dict):
                raise ValueError("budget must be an object")
            return cls(**parsed)
        except (TypeError, ValueError) as exc:
            raise ValueError("invalid resource budget") from exc
