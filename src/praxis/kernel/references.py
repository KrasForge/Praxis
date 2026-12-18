from dataclasses import dataclass
from enum import Enum
import json
import re

from praxis._shared import dump_json, ensure_text, ensure_v1, sha256_hex

_SHA256_RE = re.compile(r"[0-9a-f]{64}")


class ReferenceKind(str, Enum):
    ARTIFACT = "artifact"
    EVIDENCE = "evidence"


class Availability(str, Enum):
    PRESENT = "present"
    MISSING = "missing"
    UNAVAILABLE = "unavailable"


@dataclass(frozen=True)
class Reference:
    reference_id: str
    kind: ReferenceKind
    media_type: str
    process_id: str
    attempt_id: str
    uri: str | None = None
    availability: Availability = Availability.PRESENT
    schema_version: int = 1

    def __post_init__(self) -> None:
        for item in (self.reference_id, self.media_type, self.process_id, self.attempt_id):
            ensure_text(item, "reference identity, type, and provenance required")
        if not isinstance(self.kind, ReferenceKind) or not isinstance(self.availability, Availability):
            raise ValueError("invalid reference kind or availability")
        ensure_v1(self.schema_version, "unsupported reference version")
        if self.uri is not None and (not isinstance(self.uri, str) or not self.uri):
            raise ValueError("invalid reference URI")
        if self.reference_id.startswith("sha256:"):
            if _SHA256_RE.fullmatch(self.reference_id[7:]) is None:
                raise ValueError("invalid content address")

    @classmethod
    def from_content(
        cls,
        content: bytes,
        kind: ReferenceKind,
        media_type: str,
        process_id: str,
        attempt_id: str,
        *,
        uri: str | None = None,
    ) -> "Reference":
        return cls(f"sha256:{sha256_hex(content)}", kind, media_type, process_id, attempt_id, uri)

    def to_json(self) -> str:
        return dump_json(self)

    @classmethod
    def from_json(cls, raw: str) -> "Reference":
        try:
            obj = json.loads(raw)
            if not isinstance(obj, dict):
                raise ValueError("reference must be an object")
            obj["kind"] = ReferenceKind(obj["kind"])
            obj["availability"] = Availability(obj.get("availability", Availability.PRESENT.value))
            return cls(**obj)
        except (TypeError, ValueError, KeyError) as exc:
            raise ValueError("invalid reference") from exc
