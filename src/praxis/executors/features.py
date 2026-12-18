from dataclasses import dataclass, field
import json

from praxis._shared import dump_json, ensure_text, ensure_v1

FEATURES = frozenset(
    {
        "cancel",
        "checkpoint",
        "isolation",
        "resource_reporting",
        "restore",
        "signal",
        "streaming",
        "suspend",
    }
)


@dataclass(frozen=True)
class ExecutorFeatures:
    name: str
    features: frozenset[str] = field(default_factory=frozenset)
    protocol_version: int = 1

    def __post_init__(self) -> None:
        ensure_text(self.name, "executor name required")
        if not isinstance(self.features, frozenset) or not self.features.issubset(FEATURES):
            raise ValueError("unknown executor feature")
        ensure_v1(self.protocol_version, "unsupported executor protocol")

    def matches(self, required: frozenset[str], protocol_version: int = 1) -> bool:
        if type(protocol_version) is not int or protocol_version != self.protocol_version:
            return False
        return required.issubset(self.features)

    def to_json(self) -> str:
        return dump_json(
            {
                "features": sorted(self.features),
                "name": self.name,
                "protocol_version": self.protocol_version,
            }
        )

    @classmethod
    def from_json(cls, raw: str) -> "ExecutorFeatures":
        try:
            doc = json.loads(raw)
            if not isinstance(doc, dict):
                raise ValueError("descriptor must be an object")
            items = doc["features"]
            if not isinstance(items, list):
                raise ValueError("features must be an array")
            doc["features"] = frozenset(items)
            return cls(**doc)
        except (ValueError, KeyError, TypeError, RecursionError) as exc:
            raise ValueError("invalid executor descriptor") from exc
