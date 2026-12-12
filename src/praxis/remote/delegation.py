"""Kernel-side answer to a worker's ``spawn`` request: a narrower, budgeted, verified child process.

A worker cannot create processes or grant authority. It asks; the kernel decides:

* every requested capability must fit inside one of the parent's currently valid grants, or the
  request is refused before any child exists (``delegation_widens_authority``);
* the child is a direct child of the requesting process, its extra grants come from
  ``Authority.delegate`` (which re-checks the subset rule) and its budget is at most half of what
  the parent has left, per limited resource;
* the reply carries the child's summary only when the child completed **and** verification
  approved it; otherwise only its state and reason.
"""

import asyncio
import json
import math
from collections.abc import Callable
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
    def __init__(self, scheduler: DistributedScheduler,
                 policy_for: Callable[[str], WorkerPlacementPolicy]):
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
        if isinstance(fraction, bool) or not isinstance(fraction, (int, float)) or not 0 < fraction <= MAX_FRACTION:
            raise DelegationError("invalid_budget_fraction")
        plan = self._match(process_id, requested)  # refuses before any child exists
        budget = {}
        for resource in sorted(RESOURCES):
            remaining = self.kernel.budgets.remaining(process_id, resource)
            if remaining is not None:
                budget[resource] = math.floor(remaining * fraction)
        spec = ProcessSpec(objective, parent.spec.executor, inputs=inputs, budget=budget,
                           metadata=dict(parent.spec.metadata))
        child = self.kernel.create(spec, process_id)
        for capability, actions, scope in plan:
            self.kernel.authority.delegate(process_id, child.process_id, capability.capability_id,
                                           actions=actions, scope=scope)
        try:
            await self.scheduler.run(child.process_id, self.policy_for(child.process_id))
        except asyncio.CancelledError:
            # The parent's attempt ended first: the child does not outlive it.
            await self.kernel.cancel(child.process_id, CancellationPolicy.TREE)
            raise
        result = self.kernel.result(child.process_id)
        approved = result.verification is not None and result.verification.approved is True
        verified = result.state == State.COMPLETED and approved
        reply: dict[str, Any] = {"child_id": child.process_id, "state": result.state.value,
                                 "approved": approved, "reason": result.outcome.reason}
        if verified:
            words = result.outcome.stdout.split()
            reply["summary"] = " ".join(words[:MAX_SUMMARY_WORDS])
            reply["artifacts"] = [json.loads(ref.to_json()) for ref in result.artifacts]
        return reply

    def _match(self, process_id: str, requested: Any) -> list[tuple[Capability, frozenset[str], str]]:
        if not isinstance(requested, list) or len(requested) > 32:
            raise DelegationError("invalid_capabilities")
        valid = self.kernel.authority.view(process_id)
        plan = []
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
            parent = next((c for c in valid if c.resource == resource and actions <= c.actions
                           and scope_contains(resource, c.scope, scope)), None)
            if parent is None:
                raise AuthorizationError("delegation_widens_authority")
            plan.append((parent, actions, scope))
        return plan
