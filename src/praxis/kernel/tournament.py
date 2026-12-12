"""Multi-model tournament template over speculation (PRAXIS-05).

``run_tournament`` forks one candidate per entrant (an executor and its options, typically a
different model), each in its own staging workspace with an equal share of the parent's remaining
budget. After all finish, the evaluators score only the candidates that completed **verified**:
a candidate that failed verification is never eligible, however high an evaluator scores it. The
selected candidate commits (``commit_selected`` re-checks verification) and the rest are
cancelled. The parent journals ``tournament.completed`` with every entrant's state, verification
and scores, so the outcome is visible over SSE.
"""

import json
import math
from collections.abc import Callable, Mapping
from dataclasses import dataclass, field, replace
from typing import Any

from praxis.evaluators.protocol import Evaluator
from praxis.evaluators.selection import Selection, SelectionPolicy
from praxis.kernel.budgets import RESOURCES
from praxis.kernel.events import Event
from praxis.kernel.spec import ProcessSpec
from praxis.kernel.speculation import Speculation
from praxis.workspaces.transaction import CanonicalDirectory


@dataclass(frozen=True)
class Entrant:
    name: str
    executor: str
    metadata: Mapping[str, Any] = field(default_factory=dict)

    def __post_init__(self) -> None:
        if not isinstance(self.name, str) or not self.name.strip() or not isinstance(self.executor, str) \
                or not self.executor.strip():
            raise ValueError("entrant name and executor required")


@dataclass(frozen=True)
class TournamentResult:
    group_id: str
    selection: Selection
    winner: str | None
    entrants: tuple[dict[str, Any], ...]


def split_budget(speculation: Speculation, parent_id: str, count: int) -> dict[str, int]:
    """An equal share of the parent's remaining budget, per limited resource."""
    shares = {}
    for resource in sorted(RESOURCES):
        remaining = speculation.kernel.budgets.remaining(parent_id, resource)
        if remaining is not None:
            shares[resource] = math.floor(remaining / count)
    return shares


async def run_tournament(speculation: Speculation, parent_id: str, base: ProcessSpec, entrants: tuple[Entrant, ...],
                         evaluators: tuple[Evaluator, ...], *, rubric: Mapping[str, Any] | None = None,
                         mode: str = "score", quorum: int = 1, canonical: CanonicalDirectory | None = None,
                         prepare: Callable[[str], None] | None = None) -> TournamentResult:
    if len(entrants) < 2 or len({e.name for e in entrants}) != len(entrants):
        raise ValueError("a tournament needs two or more uniquely named entrants")
    budget = split_budget(speculation, parent_id, len(entrants))
    specs = tuple(replace(base, executor=e.executor, budget={**budget}, capabilities=[],
                          metadata={**base.metadata, **dict(e.metadata), "praxis.tournament": {"entrant": e.name}})
                  for e in entrants)
    group = speculation.fork(parent_id, base.objective, specs, canonical=canonical)
    names = {c.candidate_id: e.name for c, e in zip(group.candidates, entrants)}
    if prepare is not None:
        for candidate in group.candidates:
            prepare(candidate.process_id)
    await speculation.collect(group.group_id)
    policy = SelectionPolicy(mode, frozenset(names), frozenset(e.name for e in evaluators), quorum)
    selection = await speculation.select(group.group_id, policy, evaluators, json.dumps(dict(rubric or {})))
    winner = selection.winners[0] if selection.status == "selected" else None
    if winner is not None:
        speculation.commit_selected(group.group_id, winner)
        await speculation.cancel_losers(group.group_id)
    kernel = speculation.kernel
    scores: dict[str, dict[str, float]] = {}
    for evaluation in selection.evaluations:
        for candidate_id, score in evaluation.scores:
            scores.setdefault(candidate_id, {})[evaluation.evaluator_id] = score
    report = []
    for candidate in group.candidates:
        verification = kernel.verification.get(candidate.process_id)
        report.append({"entrant": names[candidate.candidate_id], "candidate_id": candidate.candidate_id,
                       "process_id": candidate.process_id, "state": kernel.processes[candidate.process_id].state.value,
                       "approved": verification is not None and verification.approved,
                       "scores": scores.get(candidate.candidate_id, {}),
                       "selected": candidate.candidate_id == winner})
    kernel.events.append(Event(parent_id, "tournament.completed", {
        "group_id": group.group_id, "status": selection.status, "reason": selection.reason,
        "winner": None if winner is None else names[winner], "entrants": report},
        parent_id=kernel.processes[parent_id].parent_id))
    return TournamentResult(group.group_id, selection, None if winner is None else names[winner], tuple(report))
