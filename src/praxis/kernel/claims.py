from dataclasses import dataclass, field
import json

from praxis._shared import dump_json, ensure_finite_num, ensure_text, ensure_v1, fresh_uuid
from praxis.kernel.references import Reference, ReferenceKind


@dataclass(frozen=True)
class Claim:
    statement: str
    process_id: str
    attempt_id: str
    supporting: tuple[str, ...] = ()
    contradicting: tuple[str, ...] = ()
    confidence: float | None = None
    claim_id: str = field(default_factory=fresh_uuid)
    schema_version: int = 1

    def __post_init__(self) -> None:
        for item in (self.statement, self.process_id, self.attempt_id, self.claim_id):
            ensure_text(item, "claim statement and provenance required")
        for group in (self.supporting, self.contradicting):
            if not isinstance(group, tuple) or len(set(group)) != len(group) or any(not isinstance(r, str) or not r for r in group):
                raise ValueError("invalid claim evidence references")
        if self.confidence is not None:
            ensure_finite_num(self.confidence, "confidence must be between zero and one", minimum=0.0, maximum=1.0)
        ensure_v1(self.schema_version, "unsupported claim version")

    @property
    def unsupported(self) -> bool:
        return len(self.supporting) == 0

    def validate_evidence(self, evidence: tuple[Reference, ...]) -> None:
        available = {item.reference_id for item in evidence if item.kind is ReferenceKind.EVIDENCE}
        referenced = set(self.supporting).union(self.contradicting)
        if not referenced.issubset(available):
            raise ValueError("missing_claim_evidence")

    def to_json(self) -> str:
        return dump_json(self)

    @classmethod
    def from_json(cls, raw: str) -> "Claim":
        try:
            obj = json.loads(raw)
            if not isinstance(obj, dict):
                raise ValueError("claim must be an object")
            for key in ("supporting", "contradicting"):
                items = obj.get(key, [])
                if not isinstance(items, list):
                    raise ValueError("evidence references must be arrays")
                obj[key] = tuple(items)
            return cls(**obj)
        except (TypeError, ValueError, KeyError) as exc:
            raise ValueError("invalid claim") from exc
