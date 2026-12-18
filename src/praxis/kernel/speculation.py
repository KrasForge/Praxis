import asyncio
from dataclasses import replace
import json
from typing import Any

from praxis._shared import dump_json, ensure_text, fresh_uuid
from praxis.evaluators.protocol import Evaluation, EvaluationInput, Evaluator, run_evaluator
from praxis.evaluators.selection import Selection, SelectionPolicy
from praxis.kernel.budgets import RESOURCES
from praxis.kernel.capabilities import Resource
from praxis.kernel.candidates import Candidate, CandidateGroup, CandidateState
from praxis.kernel.events import Event
from praxis.kernel.lifecycle import State
from praxis.kernel.runtime import Kernel
from praxis.kernel.spec import ProcessSpec
from praxis.workspaces.transaction import CanonicalDirectory


def _as_json_data(value: Any) -> Any:
    return json.loads(dump_json(value))


class Speculation:
    def __init__(self, kernel: Kernel):
        self.kernel = kernel
        self.groups: dict[str, CandidateGroup] = {}

    def _emit_group(self, group: CandidateGroup) -> None:
        grandparent = self.kernel.processes[group.parent_id].parent_id
        self.kernel.events.append(
            Event(group.parent_id, "candidate.group", {"group": group.to_json()}, parent_id=grandparent)
        )
        self.groups[group.group_id] = group

    def _verify_group_budget(self, parent_id: str, specs: list[ProcessSpec]) -> None:
        for dim in RESOURCES:
            avail = self.kernel.budgets.remaining(parent_id, dim)
            if avail is None:
                continue
            reserved = 0
            for spec in specs:
                requested = spec.budget.get(dim)
                if requested is None:
                    raise ValueError("candidate_budget_exceeds_parent")
                reserved += requested
            if reserved > avail:
                raise ValueError("candidate_budget_exceeds_parent")

    def fork(
        self,
        parent_id: str,
        objective: str,
        specs: tuple[ProcessSpec, ...],
        *,
        canonical: CanonicalDirectory | None = None,
    ) -> CandidateGroup:
        if not specs:
            raise ValueError("candidate specs and common objective required")
        ensure_text(objective, "candidate specs and common objective required")
        normalized = [ProcessSpec.from_json(replace(spec, objective=objective).to_json()) for spec in specs]
        self._verify_group_budget(parent_id, normalized)

        group_id = fresh_uuid()
        spawned = []
        try:
            for spec in normalized:
                proc = self.kernel.create(spec, parent_id, canonical=canonical)
                spawned.append(proc)
                self.kernel.deferred_commits.add(proc.process_id)
                self.kernel.events.append(
                    Event(proc.process_id, "candidate.isolated", {"group_id": group_id}, parent_id=parent_id)
                )
        except Exception:
            for proc in spawned:
                self.kernel._move(proc, State.CANCELLED)
                self.kernel.budgets.release(proc.process_id)
                self.kernel.deferred_commits.discard(proc.process_id)
            raise

        members = tuple(Candidate(fresh_uuid(), proc.process_id) for proc in spawned)
        group = CandidateGroup(parent_id, objective, members, group_id=group_id)
        self._emit_group(group)
        for proc in spawned:
            self.kernel.start(proc.process_id)
        running = group.move(CandidateState.RUNNING)
        self._emit_group(running)
        return running

    async def collect(self, group_id: str) -> CandidateGroup:
        group = self.groups[group_id]
        if group.state is not CandidateState.RUNNING:
            raise ValueError("group_not_running")
        await asyncio.gather(*(asyncio.shield(self.kernel.tasks[item.process_id]) for item in group.candidates))
        evaluating = group.move(CandidateState.EVALUATING)
        self._emit_group(evaluating)
        return evaluating

    async def select(
        self,
        group_id: str,
        policy: SelectionPolicy,
        evaluators: tuple[Evaluator, ...],
        rubric_json: str,
        *,
        human_choice: str | None = None,
        actor: str | None = None,
    ) -> Selection:
        group = self.groups[group_id]
        if group.state is CandidateState.RUNNING:
            group = group.move(CandidateState.EVALUATING)
            self._emit_group(group)
        if group.state is not CandidateState.EVALUATING:
            raise ValueError("group_not_evaluating")

        member_ids = {item.candidate_id for item in group.candidates}
        if not policy.eligible_candidates <= member_ids:
            raise ValueError("unknown_eligible_candidate")

        completed_pairs = tuple(
            (item.candidate_id, self.kernel.result(item.process_id).to_json())
            for item in group.candidates
            if self.kernel.processes[item.process_id].state is State.COMPLETED
        )
        completed_ids = {cid for cid, _ in completed_pairs}
        effective_policy = replace(policy, eligible_candidates=frozenset(policy.eligible_candidates & completed_ids))

        eval_request: EvaluationInput | None = None
        ballots: tuple[Evaluation, ...] = ()
        if completed_pairs:
            eval_request = EvaluationInput(group_id, completed_pairs, rubric_json)
            ballots = tuple(await asyncio.gather(*(run_evaluator(ev, eval_request) for ev in evaluators)))

        verdict = effective_policy.select(ballots, human_choice=human_choice, actor=actor)
        grandparent = self.kernel.processes[group.parent_id].parent_id
        self.kernel.events.append(
            Event(
                group.parent_id,
                "candidate.evaluated",
                {
                    "group_id": group_id,
                    "input": None if eval_request is None else _as_json_data(eval_request),
                    "selection": _as_json_data(verdict),
                    "policy": {
                        "mode": effective_policy.mode,
                        "candidates": sorted(effective_policy.eligible_candidates),
                        "evaluators": sorted(effective_policy.eligible_evaluators),
                        "quorum": effective_policy.quorum,
                    },
                },
                parent_id=grandparent,
            )
        )
        if verdict.status == "selected":
            self._emit_group(group.move(CandidateState.SELECTED, verdict.winners[0]))
        return verdict

    def commit_selected(self, group_id: str, candidate_id: str) -> None:
        group = self.groups[group_id]
        if group.state is not CandidateState.SELECTED or group.selected_id != candidate_id:
            raise ValueError("candidate_not_selected")
        winner = next(item for item in group.candidates if item.candidate_id == candidate_id)
        pid = winner.process_id
        report = self.kernel.verification.get(pid)
        if report is None or not report.approved:
            raise ValueError("candidate_not_verified")

        self.kernel.authority.require(pid, Resource.WORKSPACE, "commit", pid)
        if pid in self.kernel.abandoned_transactions:
            raise ValueError("staged_transaction_abandoned")
        tx = self.kernel.staged_transactions.get(pid)
        if pid in self.kernel.canonical_targets and tx is None:
            raise ValueError("staged_transaction_unavailable")
        if tx is not None:
            self.kernel.authority.require(pid, Resource.FILESYSTEM, "write", str(tx.canonical.root))
            self.kernel.events.append(tx.commit(report))

        self.kernel.events.append(Event(pid, "candidate.released", {"group_id": group_id}, parent_id=group.parent_id))
        self.kernel.deferred_commits.discard(pid)

    async def cancel_losers(self, group_id: str) -> None:
        group = self.groups[group_id]
        if group.state is not CandidateState.SELECTED:
            raise ValueError("selection_required")
        for item in group.candidates:
            if item.candidate_id != group.selected_id:
                await self.kernel.cancel(item.process_id)

    def recover_groups(self) -> None:
        for ev in self.kernel.events:
            if ev.type == "candidate.group":
                restored = CandidateGroup.from_json(ev.payload["group"])
                self.groups[restored.group_id] = restored
