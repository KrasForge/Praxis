from dataclasses import dataclass, field
import json
from typing import Any, Protocol

from praxis._shared import dump_json, ensure_finite_num, fresh_uuid
from praxis.kernel.parsing import validate_json
from praxis.kernel.results import ProcessResult

_STATUSES = frozenset({"ok", "error", "unavailable"})
_ORDERS = frozenset({-1, 0, 1})


def _require_nonempty_str(value: Any, message: str) -> str:
    if not isinstance(value, str) or not value:
        raise ValueError(message)
    return value


def _check_scores(scores: tuple[tuple[str, float], ...]) -> None:
    seen: set[str] = set()
    for entry in scores:
        if not isinstance(entry, tuple) or len(entry) != 2:
            raise ValueError("invalid score")
        cid, raw_score = entry
        _require_nonempty_str(cid, "invalid score")
        ensure_finite_num(raw_score, "invalid score")
        if cid in seen:
            raise ValueError("duplicate score")
        seen.add(cid)


def _check_comparisons(comparisons: tuple[tuple[str, str, int], ...]) -> None:
    for entry in comparisons:
        if not isinstance(entry, tuple) or len(entry) != 3:
            raise ValueError("invalid comparison")
        first, second, verdict = entry
        _require_nonempty_str(first, "invalid comparison")
        _require_nonempty_str(second, "invalid comparison")
        if first == second or type(verdict) is not int or verdict not in _ORDERS:
            raise ValueError("invalid comparison")


@dataclass(frozen=True)
class EvaluationInput:
    group_id: str
    candidates: tuple[tuple[str, str], ...]
    rubric_json: str

    def __post_init__(self) -> None:
        _require_nonempty_str(self.group_id, "group identity required")
        if not isinstance(self.candidates, tuple) or not self.candidates:
            raise ValueError("immutable candidates required")
        seen: list[str] = []
        for entry in self.candidates:
            if not isinstance(entry, tuple) or len(entry) != 2:
                raise ValueError("immutable candidate pair required")
            cid, serialized = entry
            _require_nonempty_str(cid, "candidate identity required")
            ProcessResult.from_json(serialized)
            seen.append(cid)
        if len(set(seen)) != len(seen):
            raise ValueError("duplicate candidate")
        parsed = json.loads(self.rubric_json)
        if not isinstance(parsed, dict):
            raise ValueError("rubric must be an object")
        validate_json(parsed)

    def results(self) -> tuple[tuple[str, ProcessResult], ...]:
        return tuple((cid, ProcessResult.from_json(raw)) for cid, raw in self.candidates)


@dataclass(frozen=True)
class Evaluation:
    evaluator_id: str
    status: str
    scores: tuple[tuple[str, float], ...] = ()
    comparisons: tuple[tuple[str, str, int], ...] = ()
    rationale: str = ""
    evaluation_id: str = field(default_factory=fresh_uuid)

    def __post_init__(self) -> None:
        _require_nonempty_str(self.evaluator_id, "invalid evaluation")
        _require_nonempty_str(self.evaluation_id, "invalid evaluation")
        if self.status not in _STATUSES:
            raise ValueError("invalid evaluation")
        if not isinstance(self.scores, tuple) or not isinstance(self.comparisons, tuple):
            raise ValueError("immutable evaluation required")
        _check_scores(self.scores)
        _check_comparisons(self.comparisons)
        if self.status != "ok" and (self.scores or self.comparisons):
            raise ValueError("failed evaluation cannot vote")

    def to_json(self) -> str:
        return dump_json(self)


class Evaluator(Protocol):
    @property
    def name(self) -> str: ...
    async def evaluate(self, request: EvaluationInput) -> Evaluation: ...


class FakeEvaluator:
    def __init__(self, result: Evaluation):
        self.result = result
        self.name = result.evaluator_id

    async def evaluate(self, request: EvaluationInput) -> Evaluation:
        return self.result


async def run_evaluator(evaluator: Evaluator, request: EvaluationInput) -> Evaluation:
    try:
        verdict = await evaluator.evaluate(request)
        if not isinstance(verdict, Evaluation) or verdict.evaluator_id != evaluator.name:
            raise ValueError("evaluator identity mismatch")
        allowed_ids = {cid for cid, _ in request.candidates}
        cited_ids = {cid for cid, _ in verdict.scores}
        for first, second, _ in verdict.comparisons:
            cited_ids.add(first)
            cited_ids.add(second)
        if not cited_ids <= allowed_ids:
            raise ValueError("evaluation referenced unknown candidate")
        return verdict
    except Exception:
        return Evaluation(evaluator.name, "error", rationale="evaluator_failed")
