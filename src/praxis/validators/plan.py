from collections.abc import Callable, Collection
import json

from praxis.kernel.budgets import RESOURCES, ResourceBudget
from praxis.kernel.capabilities import Resource
from praxis.kernel.contracts import Check, Contract
from praxis.kernel.plan import PLAN_FILE, Plan, PlanError, parse_plan
from praxis.validators.protocol import CheckResult, CheckStatus, ValidationInput

AllowedGrant = tuple[Resource, frozenset[str], str]


def _check_nodes(plan: Plan, registered: frozenset[str]) -> str | None:
    for key, spec in plan.nodes:
        if spec.executor not in registered:
            return f"unregistered_executor:{key}"
        contract = Contract.from_json(json.dumps(spec.contract))
        if not (contract.required_outputs or contract.invariants or contract.validators):
            return f"empty_contract:{key}"
    return None


def _check_budgets(plan: Plan, ceiling: ResourceBudget | None) -> str | None:
    if ceiling is None:
        return None
    for dim in sorted(RESOURCES):
        limit = getattr(ceiling, dim)
        if limit is None:
            continue
        allocated = 0
        for _, spec in plan.nodes:
            share = spec.budget.get(dim)
            if share is None:
                return f"budget_exceeds_plan:{dim}"
            allocated += share
        if allocated > limit:
            return f"budget_exceeds_plan:{dim}"
    return None


def _check_grants(plan: Plan, allowlist: tuple[AllowedGrant, ...]) -> str | None:
    for req in plan.requested_grants:
        if not req.permitted_by(allowlist):
            return f"grant_not_allowed:{req.node}"
    return None


class PlanValidator:
    protocol_version = 1

    def __init__(
        self,
        executors: Callable[[], Collection[str]],
        budget: Callable[[str], ResourceBudget | None],
        allowlist: Callable[[], Collection[AllowedGrant]],
    ):
        self.executors = executors
        self.budget = budget
        self.allowlist = allowlist

    async def validate(self, source: ValidationInput, check: Check) -> CheckResult:
        raw_bytes = next((body for rel_path, body in source.files if rel_path == PLAN_FILE), None)
        if raw_bytes is None:
            return CheckResult(check.check_id, CheckStatus.FAIL, "plan_missing")
        try:
            plan = parse_plan(raw_bytes.decode())
        except UnicodeError:
            return CheckResult(check.check_id, CheckStatus.FAIL, "invalid_plan", stderr="invalid_encoding")
        except PlanError as err:
            return CheckResult(check.check_id, CheckStatus.FAIL, "invalid_plan", stderr=f"{err.field}: {err.reason}")

        registered = frozenset(self.executors())
        ceiling = self.budget(source.process_id)
        permitted = tuple(self.allowlist())
        failure = _check_nodes(plan, registered) or _check_budgets(plan, ceiling) or _check_grants(plan, permitted)
        if failure is not None:
            return CheckResult(check.check_id, CheckStatus.FAIL, failure)
        summary = f"{len(plan.nodes)} node(s), {len(plan.dependencies)} dependenc(ies)"
        return CheckResult(check.check_id, CheckStatus.PASS, "plan_valid", stdout=summary)
