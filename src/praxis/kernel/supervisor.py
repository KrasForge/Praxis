from dataclasses import dataclass

from praxis.executors.outcomes import Outcome, OutcomeStatus
from praxis.kernel.events import Event
from praxis.kernel.lifecycle import State
from praxis.kernel.runtime import Kernel
from praxis.kernel.spec import ProcessSpec


@dataclass(frozen=True)
class DelegationRequest:
    capability_id: str
    actions: frozenset[str]
    scope: str
    max_bytes: int | None = None


@dataclass(frozen=True)
class ChildStatus:
    process_id: str
    state: State
    outcome: Outcome | None


class Supervisor:
    def __init__(self, kernel: Kernel, process_id: str):
        if process_id not in kernel.processes:
            raise ValueError("supervisor process not found")
        self.kernel = kernel
        self.process_id = process_id

    def _abort_fork(self, created: list[str]) -> None:
        for cid in created:
            child = self.kernel.processes[cid]
            self.kernel.results[cid] = Outcome(OutcomeStatus.CANCELLED, "fork_setup_failed")
            self.kernel._move(child, State.CANCELLED)
            self.kernel.budgets.release(cid)
        sup_parent = self.kernel.processes[self.process_id].parent_id
        self.kernel.events.append(
            Event(self.process_id, "supervisor.fork_failed", {"children": created}, parent_id=sup_parent)
        )

    def fork(
        self,
        specs: tuple[ProcessSpec, ...],
        *,
        delegations: tuple[tuple[DelegationRequest, ...], ...] | None = None,
    ) -> tuple[str, ...]:
        if not specs:
            raise ValueError("fork requires candidates")
        grants = tuple(() for _ in specs) if delegations is None else delegations
        if len(grants) != len(specs):
            raise ValueError("one explicit delegation set per child required")

        validated = tuple(ProcessSpec.from_json(spec.to_json()) for spec in specs)
        created: list[str] = []
        try:
            for spec, reqs in zip(validated, grants):
                child = self.kernel.create(spec, self.process_id)
                created.append(child.process_id)
                for req in reqs:
                    self.kernel.authority.delegate(
                        self.process_id,
                        child.process_id,
                        req.capability_id,
                        actions=req.actions,
                        scope=req.scope,
                        max_bytes=req.max_bytes,
                    )
        except Exception:
            self._abort_fork(created)
            raise

        for cid in created:
            self.kernel.start(cid)
        sup_parent = self.kernel.processes[self.process_id].parent_id
        self.kernel.events.append(
            Event(self.process_id, "supervisor.forked", {"children": created}, parent_id=sup_parent)
        )
        return tuple(created)

    def monitor(self) -> tuple[ChildStatus, ...]:
        return tuple(
            ChildStatus(proc.process_id, proc.state, self.kernel.results.get(proc.process_id))
            for proc in self.kernel.processes.values()
            if proc.parent_id == self.process_id
        )
