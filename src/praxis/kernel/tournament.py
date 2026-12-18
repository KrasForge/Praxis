from collections.abc import Callable, Mapping
from dataclasses import dataclass, field, replace
import json
from typing import Any

from praxis._shared import ensure_text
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
        ensure_text(self.name, "entrant name and executor required")
        ensure_text(self.executor, "entrant name and executor required")


@dataclass(frozen=True)
class TournamentResult:
    group_id: str
    selection: Selection
    winner: str | None
    entrants: tuple[dict[str, Any], ...]


def _divide_budget(speculation: Speculation, parent_id: str, count: int) -> dict[str, int]:
    shares: dict[str, int] = {}
    for dim in sorted(RESOURCES):
        rem = speculation.kernel.budgets.remaining(parent_id, dim)
        if rem is not None:
            shares[dim] = rem // count
    return shares


def _score_matrix(selection: Selection) -> dict[str, dict[str, float]]:
    table: dict[str, dict[str, float]] = {}
    for ev in selection.evaluations:
        for cid, value in ev.scores:
            table.setdefault(cid, {})[ev.evaluator_id] = value
    return table


async def run_tournament(
    speculation: Speculation,
    parent_id: str,
    base: ProcessSpec,
    entrants: tuple[Entrant, ...],
    evaluators: tuple[Evaluator, ...],
    *,
    rubric: Mapping[str, Any] | None = None,
    mode: str = "score",
    quorum: int = 1,
    canonical: CanonicalDirectory | None = None,
    prepare: Callable[[str], None] | None = None,
) -> TournamentResult:
    if len(entrants) < 2 or len({item.name for item in entrants}) != len(entrants):
        raise ValueError("a tournament needs two or more uniquely named entrants")

    share = _divide_budget(speculation, parent_id, len(entrants))
    specs = tuple(
        replace(
            base,
            executor=item.executor,
            budget=dict(share),
            capabilities=[],
            metadata={**base.metadata, **dict(item.metadata), "praxis.tournament": {"entrant": item.name}},
        )
        for item in entrants
    )
    group = speculation.fork(parent_id, base.objective, specs, canonical=canonical)
    name_by_cid = {cand.candidate_id: item.name for cand, item in zip(group.candidates, entrants)}
    if prepare is not None:
        for cand in group.candidates:
            prepare(cand.process_id)

    await speculation.collect(group.group_id)
    policy = SelectionPolicy(mode, frozenset(name_by_cid), frozenset(ev.name for ev in evaluators), quorum)
    rubric_payload = json.dumps(dict(rubric) if rubric is not None else {})
    selection = await speculation.select(group.group_id, policy, evaluators, rubric_payload)

    winner_cid = selection.winners[0] if selection.status == "selected" else None
    if winner_cid is not None:
        speculation.commit_selected(group.group_id, winner_cid)
        await speculation.cancel_losers(group.group_id)

    kernel = speculation.kernel
    scores = _score_matrix(selection)
    summary: list[dict[str, Any]] = []
    for cand in group.candidates:
        ver = kernel.verification.get(cand.process_id)
        summary.append(
            {
                "entrant": name_by_cid[cand.candidate_id],
                "candidate_id": cand.candidate_id,
                "process_id": cand.process_id,
                "state": kernel.processes[cand.process_id].state.value,
                "approved": ver is not None and ver.approved,
                "scores": scores.get(cand.candidate_id, {}),
                "selected": cand.candidate_id == winner_cid,
            }
        )

    winner_name = None if winner_cid is None else name_by_cid[winner_cid]
    kernel.events.append(
        Event(
            parent_id,
            "tournament.completed",
            {
                "group_id": group.group_id,
                "status": selection.status,
                "reason": selection.reason,
                "winner": winner_name,
                "entrants": summary,
            },
            parent_id=kernel.processes[parent_id].parent_id,
        )
    )
    return TournamentResult(group.group_id, selection, winner_name, tuple(summary))
