from praxis._shared import check_nonneg_metrics
from praxis.kernel.budgets import RESOURCES, ResourceBudget
from praxis.kernel.usage import UsageLedger


class BudgetExceeded(ValueError):
    code = "budget_exhausted"


class BudgetManager:
    def __init__(self, usage: UsageLedger):
        self.usage = usage
        self.limits: dict[str, ResourceBudget] = {}
        self.parents: dict[str, str | None] = {}
        self.active: set[str] = set()
        self._children: dict[str, list[str]] = {}

    def _tree_spent(self, process_id: str, resource: str) -> int:
        return self.usage.total(process_id, tree=True).get(resource, 0)

    def _verify_parent_room(
        self,
        parent_id: str,
        budget: ResourceBudget,
        *,
        already_spent: dict[str, int] | None,
        error_reason: str,
    ) -> None:
        for dim in RESOURCES:
            avail = self.remaining(parent_id, dim)
            if avail is None:
                continue
            cap = getattr(budget, dim)
            if cap is None:
                raise BudgetExceeded(error_reason)
            offset = 0 if already_spent is None else already_spent.get(dim, 0)
            if max(0, cap - offset) > avail:
                raise BudgetExceeded(error_reason)

    def allocate(self, process_id: str, budget: ResourceBudget, parent_id: str | None = None) -> None:
        if process_id in self.limits:
            raise ValueError("duplicate allocation")
        if parent_id is not None:
            if parent_id not in self.limits:
                raise ValueError("unknown parent budget")
            self._verify_parent_room(
                parent_id,
                budget,
                already_spent=None,
                error_reason="child_allocation_exceeds_parent",
            )
        self.limits[process_id] = budget
        self.parents[process_id] = parent_id
        self._children[process_id] = []
        if parent_id is not None:
            self._children[parent_id].append(process_id)
        self.active.add(process_id)

    def remaining(self, process_id: str, resource: str) -> int | None:
        cap: int | None = getattr(self.limits[process_id], resource)
        if cap is None:
            return None
        used = self._tree_spent(process_id, resource)
        held = 0
        for child_id in self._children.get(process_id, ()):
            if child_id not in self.active:
                continue
            child_cap = getattr(self.limits[child_id], resource)
            if child_cap is not None:
                held += max(0, child_cap - self._tree_spent(child_id, resource))
        return max(0, cap - used - held)

    def check(self, process_id: str, values: dict[str, int]) -> None:
        check_nonneg_metrics(values, RESOURCES, "invalid usage")
        for dim, delta in values.items():
            rem = self.remaining(process_id, dim)
            if rem is not None and delta > rem:
                raise BudgetExceeded(dim)
            anc = self.parents[process_id]
            while anc is not None:
                anc_cap = getattr(self.limits[anc], dim)
                if anc_cap is not None and self._tree_spent(anc, dim) + delta > anc_cap:
                    raise BudgetExceeded(dim)
                anc = self.parents[anc]

    def release(self, process_id: str) -> None:
        self.active.discard(process_id)

    def reactivate(self, process_id: str) -> None:
        parent_id = self.parents[process_id]
        if parent_id is not None and process_id not in self.active:
            spent_map = self.usage.total(process_id, tree=True)
            self._verify_parent_room(
                parent_id,
                self.limits[process_id],
                already_spent=spent_map,
                error_reason="retry_allocation_exceeds_parent",
            )
        self.active.add(process_id)
