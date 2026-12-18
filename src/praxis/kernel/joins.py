import asyncio
from dataclasses import dataclass
from enum import Enum

from praxis.kernel.events import Event
from praxis.kernel.lifecycle import TERMINAL, State
from praxis.kernel.retry import RetryError, RetryPolicy
from praxis.kernel.runtime import ChildOutcome, Kernel


class JoinPolicy(str, Enum):
    ALL = "all"
    ANY = "any"
    QUORUM = "quorum"


class ChildFailurePolicy(str, Enum):
    CONTINUE = "continue"
    FAIL_FAST = "fail_fast"
    RETRY = "retry"
    ESCALATE = "escalate"


@dataclass(frozen=True)
class JoinReport:
    status: str
    outcomes: tuple[ChildOutcome, ...]
    pending: tuple[str, ...]


def _resolve_threshold(policy: JoinPolicy, quorum: int | None, total: int) -> int:
    if policy is JoinPolicy.QUORUM:
        if type(quorum) is not int or not (1 <= quorum <= total):
            raise ValueError("invalid join quorum")
        return quorum
    if quorum is not None:
        raise ValueError("quorum only applies to quorum joins")
    return total if policy is JoinPolicy.ALL else 1


def _evaluate_join_status(
    failure_policy: ChildFailurePolicy,
    has_failures: bool,
    successes: int,
    pending_count: int,
    threshold: int,
) -> str | None:
    if has_failures and failure_policy is ChildFailurePolicy.ESCALATE:
        return "escalated"
    if has_failures and failure_policy is ChildFailurePolicy.FAIL_FAST:
        return "failed"
    if successes >= threshold:
        return "completed"
    if successes + pending_count < threshold or pending_count == 0:
        return "failed"
    return None


async def join_children(
    kernel: Kernel,
    parent_id: str,
    children: tuple[str, ...],
    *,
    policy: JoinPolicy = JoinPolicy.ALL,
    quorum: int | None = None,
    failure_policy: ChildFailurePolicy = ChildFailurePolicy.CONTINUE,
    retry_policy: RetryPolicy = RetryPolicy(),
) -> JoinReport:
    if not children or len(set(children)) != len(children):
        raise ValueError("unique children required")
    if not isinstance(policy, JoinPolicy) or not isinstance(failure_policy, ChildFailurePolicy):
        raise ValueError("typed join policies required")
    threshold = _resolve_threshold(policy, quorum, len(children))

    for cid in children:
        proc = kernel.processes[cid]
        if proc.parent_id != parent_id:
            raise ValueError("join requires direct children")
        if proc.state not in TERMINAL and cid not in kernel.tasks:
            raise ValueError("child has not started")

    exhausted: set[str] = set()
    while True:
        outcomes = tuple(
            ChildOutcome(cid, kernel.processes[cid].state, kernel.results[cid])
            for cid in children
            if kernel.processes[cid].state in TERMINAL
        )
        failed = [entry for entry in outcomes if entry.state is not State.COMPLETED]

        if failure_policy is ChildFailurePolicy.RETRY:
            restarted = False
            for entry in failed:
                if entry.process_id in exhausted:
                    continue
                try:
                    await kernel.retry(entry.process_id, retry_policy)
                    restarted = True
                except RetryError:
                    exhausted.add(entry.process_id)
            if restarted:
                continue

        pending = tuple(cid for cid in children if kernel.processes[cid].state not in TERMINAL)
        ok_count = sum(entry.state is State.COMPLETED for entry in outcomes)
        verdict = _evaluate_join_status(failure_policy, bool(failed), ok_count, len(pending), threshold)
        if verdict is None:
            await asyncio.wait([kernel.tasks[cid] for cid in pending], return_when=asyncio.FIRST_COMPLETED)
            continue

        report = JoinReport(verdict, outcomes, pending)
        parent = kernel.processes[parent_id]
        kernel.events.append(
            Event(
                parent_id,
                "supervisor.joined",
                {
                    "policy": policy.value,
                    "failure_policy": failure_policy.value,
                    "threshold": threshold,
                    "status": verdict,
                    "outcomes": {entry.process_id: entry.state.value for entry in outcomes},
                    "pending": list(pending),
                },
                parent_id=parent.parent_id,
            )
        )
        return report
