from dataclasses import dataclass, field, replace
from enum import Enum

from praxis._shared import dump_json, ensure_text, ensure_v1, fresh_uuid
from praxis.kernel.parsing import load_object


class CandidateState(str, Enum):
    PENDING = "pending"
    RUNNING = "running"
    EVALUATING = "evaluating"
    SELECTED = "selected"
    FAILED = "failed"


_ALLOWED_MOVES: dict[CandidateState, frozenset[CandidateState]] = {
    CandidateState.PENDING: frozenset({CandidateState.RUNNING, CandidateState.FAILED}),
    CandidateState.RUNNING: frozenset({CandidateState.EVALUATING, CandidateState.FAILED}),
    CandidateState.EVALUATING: frozenset({CandidateState.SELECTED, CandidateState.FAILED}),
    CandidateState.SELECTED: frozenset(),
    CandidateState.FAILED: frozenset(),
}


@dataclass(frozen=True)
class Candidate:
    candidate_id: str
    process_id: str

    def __post_init__(self) -> None:
        for field_val in (self.candidate_id, self.process_id):
            if not isinstance(field_val, str) or not field_val:
                raise ValueError("candidate identity required")


@dataclass(frozen=True)
class CandidateGroup:
    parent_id: str
    objective: str
    candidates: tuple[Candidate, ...]
    group_id: str = field(default_factory=fresh_uuid)
    state: CandidateState = CandidateState.PENDING
    selected_id: str | None = None
    schema_version: int = 1

    def __post_init__(self) -> None:
        for text_val in (self.parent_id, self.objective, self.group_id):
            ensure_text(text_val, "group identity and objective required")
        if (
            not isinstance(self.candidates, tuple)
            or not self.candidates
            or not all(isinstance(item, Candidate) for item in self.candidates)
        ):
            raise ValueError("candidates required")
        cand_ids = {item.candidate_id for item in self.candidates}
        proc_ids = {item.process_id for item in self.candidates}
        if len(cand_ids) != len(self.candidates) or len(proc_ids) != len(self.candidates):
            raise ValueError("duplicate candidate")
        if not isinstance(self.state, CandidateState):
            raise ValueError("invalid group state")
        if self.state is CandidateState.SELECTED:
            if not isinstance(self.selected_id, str) or self.selected_id not in cand_ids:
                raise ValueError("selection must name candidate")
        elif self.selected_id is not None:
            raise ValueError("selection requires selected state")
        ensure_v1(self.schema_version, "unsupported candidate version")

    def move(self, state: CandidateState, selected_id: str | None = None) -> "CandidateGroup":
        if state not in _ALLOWED_MOVES[self.state]:
            raise ValueError("invalid candidate transition")
        return replace(self, state=state, selected_id=selected_id)

    def to_json(self) -> str:
        return dump_json(self)

    @classmethod
    def from_json(cls, raw: str) -> "CandidateGroup":
        try:
            doc = load_object(raw)
            raw_candidates = doc["candidates"]
            if not isinstance(raw_candidates, list) or not all(isinstance(el, dict) for el in raw_candidates):
                raise ValueError("candidates must be a list of objects")
            doc["candidates"] = tuple(Candidate(**el) for el in raw_candidates)
            doc["state"] = CandidateState(doc["state"])
            return cls(**doc)
        except (ValueError, TypeError, KeyError) as exc:
            raise ValueError("invalid candidate group") from exc
