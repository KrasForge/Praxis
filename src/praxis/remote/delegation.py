import asyncio
from collections.abc import Callable
import json
import math
from typing import Any

from praxis.kernel.authority import AuthorizationError
from praxis.kernel.budgets import RESOURCES
from praxis.kernel.capabilities import Capability, Resource, scope_contains
from praxis.kernel.lifecycle import State
from praxis.kernel.runtime import CancellationPolicy
from praxis.kernel.spec import ProcessSpec
from praxis.remote.placement import DistributedScheduler, WorkerPlacementPolicy

MAX_FRACTION = 0.5
MAX_SUMMARY_WORDS = 400


class DelegationError(ValueError):
    def __init__(self, code: str):
        self.code = code
        super().__init__(code)


class ChildDelegation:
    def __init__(self, scheduler: DistributedScheduler, policy_for: Callable[[str], WorkerPlacementPolicy]):
        self.scheduler = scheduler
        self.kernel = scheduler.kernel
        self.policy_for = policy_for

    async def handle(self, process_id: str, attempt_id: str, kind: str, body: dict[str, Any]) -> dict[str, Any]:
        if kind != "spawn":
            raise DelegationError("unsupported_request")
        parent = self.kernel.processes.get(process_id)
        if parent is None or parent.attempt_id != attempt_id or parent.state != State.RUNNING:
            raise DelegationError("requester_not_running")
        objective, inputs = body.get("objective"), body.get("inputs", {})
        requested, fraction = body.get("capabilities", []), body.get("budget_fraction", 0.25)
        if not isinstance(objective, str) or not objective.strip() or not isinstance(inputs, dict):
            raise DelegationError("invalid_child_spec")
        if type(fraction) not in (int, float) or not 0 < fraction <= MAX_FRACTION:
            raise DelegationError("invalid_budget_fraction")
        plan = self._match(process_id, requested)
        budget = {
            res: math.floor(rem * fraction)
            for res in sorted(RESOURCES)
            if (rem := self.kernel.budgets.remaining(process_id, res)) is not None
        }
        spec = ProcessSpec(objective, parent.spec.executor, inputs=inputs, budget=budget, metadata=dict(parent.spec.metadata))
        child = self.kernel.create(spec, process_id)
        for cap, actions, scope in plan:
            self.kernel.authority.delegate(process_id, child.process_id, cap.capability_id, actions=actions, scope=scope)
        try:
            await self.scheduler.run(child.process_id, self.policy_for(child.process_id))
        except asyncio.CancelledError:
            await self.kernel.cancel(child.process_id, CancellationPolicy.TREE)
            raise
        res = self.kernel.result(child.process_id)
        approved = res.verification is not None and res.verification.approved is True
        reply: dict[str, Any] = {
            "child_id": child.process_id,
            "state": res.state.value,
            "approved": approved,
            "reason": res.outcome.reason,
        }
        if res.state == State.COMPLETED and approved:
            reply["summary"] = " ".join(res.outcome.stdout.split()[:MAX_SUMMARY_WORDS])
            reply["artifacts"] = [json.loads(ref.to_json()) for ref in res.artifacts]
        return reply

    def _match(self, process_id: str, requested: Any) -> list[tuple[Capability, frozenset[str], str]]:
        if not isinstance(requested, list) or len(requested) > 32:
            raise DelegationError("invalid_capabilities")
        valid = self.kernel.authority.view(process_id)
        plan: list[tuple[Capability, frozenset[str], str]] = []
        for item in requested:
            if not isinstance(item, dict):
                raise DelegationError("invalid_capabilities")
            try:
                resource = Resource(item.get("resource"))
                actions = frozenset(item.get("actions") or [])
                scope = item.get("scope")
            except (ValueError, TypeError):
                raise DelegationError("invalid_capabilities") from None
            if not actions or not isinstance(scope, str):
                raise DelegationError("invalid_capabilities")
            parent = next(
                (c for c in valid if c.resource == resource and actions <= c.actions and scope_contains(resource, c.scope, scope)),
                None,
            )
            if parent is None:
                raise AuthorizationError("delegation_widens_authority")
            plan.append((parent, actions, scope))
        return plan
