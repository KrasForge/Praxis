from dataclasses import dataclass

from praxis._shared import ensure_int
from praxis.evaluators.protocol import Evaluation

_MODES = frozenset({"score", "pairwise", "quorum", "human"})


@dataclass(frozen=True)
class Selection:
    status: str
    winners: tuple[str, ...]
    evaluations: tuple[Evaluation, ...]
    reason: str


@dataclass(frozen=True)
class SelectionPolicy:
    mode: str
    eligible_candidates: frozenset[str]
    eligible_evaluators: frozenset[str]
    quorum: int = 1

    def __post_init__(self) -> None:
        if self.mode not in _MODES:
            raise ValueError("unknown selection mode")
        if not isinstance(self.eligible_candidates, frozenset) or not isinstance(self.eligible_evaluators, frozenset):
            raise ValueError("immutable eligibility required")
        ensure_int(self.quorum, "positive quorum required", minimum=1)

    def select(
        self, evaluations: tuple[Evaluation, ...], *, human_choice: str | None = None, actor: str | None = None
    ) -> Selection:
        pool = self.eligible_candidates
        if not pool:
            return Selection("no_valid_candidate", (), evaluations, "empty_eligibility")
        if self.mode == "human":
            if human_choice is None:
                return Selection("pending", (), evaluations, "human_choice_required")
            if human_choice not in pool or not isinstance(actor, str) or not actor:
                raise ValueError("authenticated eligible human choice required")
            return Selection("selected", (human_choice,), evaluations, f"human:{actor}")
        if human_choice is not None:
            raise ValueError("human choice requires human policy")
        if len({ev.evaluator_id for ev in evaluations}) != len(evaluations):
            raise ValueError("duplicate evaluator vote")
        ballots = [ev for ev in evaluations if ev.status == "ok" and ev.evaluator_id in self.eligible_evaluators]
        tallies: dict[str, float] = {}
        if self.mode == "score":
            complete = [m for ev in ballots if pool <= (m := dict(ev.scores)).keys()]
            if complete:
                tallies = {c: sum(m[c] for m in complete) / len(complete) for c in pool}
        elif self.mode == "quorum":
            counts: dict[str, int] = {}
            for ev in ballots:
                scores = {c: s for c, s in ev.scores if c in pool}
                if scores.keys() == pool:
                    top = max(scores.values())
                    leaders = [c for c, s in scores.items() if s == top]
                    if len(leaders) == 1:
                        counts[leaders[0]] = counts.get(leaders[0], 0) + 1
            tallies = {c: float(v) for c, v in counts.items() if v >= self.quorum}
        else:
            req = len(pool) * (len(pool) - 1) // 2
            for ev in ballots:
                seen: set[frozenset[str]] = set()
                net = {c: 0.0 for c in pool}
                for a, b, v in ev.comparisons:
                    if a in pool and b in pool:
                        pair = frozenset((a, b))
                        if pair in seen:
                            raise ValueError("duplicate pairwise vote")
                        seen.add(pair)
                        net[a] += v
                        net[b] -= v
                if len(seen) == req:
                    for c, d in net.items():
                        tallies[c] = tallies.get(c, 0.0) + d
        if not tallies:
            return Selection("unresolved", (), evaluations, "insufficient_evaluator_votes")
        highest = max(tallies.values())
        winners = tuple(sorted(c for c, s in tallies.items() if s == highest))
        return Selection("selected" if len(winners) == 1 else "tie", winners, evaluations, f"policy:{self.mode}")
