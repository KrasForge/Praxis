"""Chooses the pool that serves a turn. It fails closed: no headroom reading, no cloud turn."""

import asyncio
from collections.abc import Awaitable, Callable, Collection
from dataclasses import dataclass
from pathlib import Path
import time
from typing import Any

from praxis.quota.ledger import QuotaLedger
from praxis.quota.policy import RED_TASK_CLASS, Pool, RouterPolicy
from praxis.quota.probes import Headroom, ProbeError, agy_usage, claude_usage, reset_in

# Runs a vendor's own usage command for a pool and returns what it printed.
Probe = Callable[[Pool], Awaitable[str]]
OVERRIDES = frozenset({"floor", "local"})
UNKNOWN_RESET_S = 900.0  # a pool that is used up and does not say until when is asked again after this


class QuotaError(Exception):
    code = "quota_error"

    def __init__(self, code: str | None = None):
        self.code = code or self.code
        super().__init__(self.code)


class CustodyEgressDenied(QuotaError):
    code = "CUSTODY_EGRESS_DENIED"


class QuotaUnavailable(QuotaError):
    """No pool can serve the turn, and waiting for a reset would not change that."""

    code = "quota_unavailable"


@dataclass(frozen=True)
class Grant:
    pool: Pool
    tier: str
    model: str
    spillover: bool = False
    headroom: Headroom | None = None


@dataclass(frozen=True)
class Parked:
    wake_at: float  # epoch seconds
    pool: str  # the pool that is expected back first
    window: str  # "5h" or "weekly"


class QuotaGovernor:
    def __init__(self, policy: RouterPolicy, ledger: QuotaLedger, probe: Probe, *,
                 local_ready: Callable[[Pool], bool] | None = None, clock: Callable[[], float] = time.time):
        self.policy, self.ledger, self.probe, self.clock = policy, ledger, probe, clock
        self.local_ready = local_ready or (lambda pool: Path(pool.unix_socket).is_socket())
        self._cache: dict[str, tuple[float, Headroom | None]] = {}
        self._lock = asyncio.Lock()

    # -- readings

    async def headroom(self, pool: Pool) -> Headroom | None:
        """What is left of a cloud pool, at most ``probe_ttl_s`` old. None if nothing is known about it."""
        async with self._lock:
            cached = self._cache.get(pool.id)
            if cached is None or not 0 <= self.clock() - cached[0] < self.policy.probe_ttl_s:
                await self._read(pool)
                cached = self._cache[pool.id]
        reading, until = cached[1], self.ledger.exhausted_until(pool.id)
        if until is None:
            return reading
        # A refused turn outranks a percentage. Which window refused it is not always said.
        weekly = reading is not None and reading.remaining_weekly == 0
        return Headroom(0.0, 0.0 if weekly else None if reading is None else reading.remaining_weekly,
                        until, None if reading is None else reading.reset_weekly, "limit")

    async def _read(self, pool: Pool) -> None:
        try:
            raw: str | None = await self.probe(pool)
        except Exception:  # whatever went wrong with the program, there is no reading
            raw = None
        now = self.clock()
        if pool.adapter == "agy_cli":
            try:
                groups = {} if raw is None else agy_usage(raw)
            except ProbeError:
                groups = {}
            for sibling in self.policy.pools.values():  # one answer covers every pool of the same login
                if sibling.adapter == "agy_cli" and (sibling.binary, sibling.cred_dir) == (pool.binary, pool.cred_dir):
                    self._cache[sibling.id] = (now, groups.get(sibling.usage_group))
            return
        reading = None
        if raw is not None:
            try:
                reading = claude_usage(raw, now)
            except ProbeError:
                reading = self.ledger.estimate(pool.id, pool.turn_budget)
        self._cache[pool.id] = (now, reading)

    def forget(self, pool: str) -> None:
        """Ask again before the next turn, as after a phase has ended."""
        self._cache.pop(pool, None)

    def exhausted(self, pool: Pool, message: str = "", reset_at: float | None = None) -> float:
        """The vendor refused a turn. Returns until when the pool counts as used up."""
        now = self.clock()
        cached = self._cache.get(pool.id)
        reading = None if cached is None else cached[1]
        until = reset_at if reset_at is not None else reset_in(message, now)
        if until is None and reading is not None:
            until = reading.reset_weekly if reading.remaining_weekly == 0 else reading.reset_5h
        if until is None or not now < until <= now + 8 * 86400:
            until = now + UNKNOWN_RESET_S
        self.ledger.exhaust(pool.id, until, pool.turn_budget if pool.adapter == "claude_cli" else None)
        return until

    # -- routing

    def _chain(self, task_class: str, enclave: str | None, override: str | None, pool: str | None,
               granted: Collection[str] | None) -> tuple[tuple[str, str], ...]:
        policy = self.policy
        enclave = enclave or policy.default_enclave
        if pool is not None and pool not in policy.pools:
            raise QuotaUnavailable("unknown_pool")
        cloud = enclave is not None and enclave in policy.cloud_enclaves
        if not cloud:
            if pool is not None and policy.pools[pool].cloud:
                raise CustodyEgressDenied()
            task_class = RED_TASK_CLASS
        elif override == "local":
            task_class = RED_TASK_CLASS
        chain = policy.waterfalls.get(task_class)
        if chain is None and cloud:
            raise QuotaUnavailable("no_waterfall")
        steps = tuple(
            step for step in chain or ()
            if (pool is None or step[0] == pool) and enclave in policy.pools[step[0]].enclaves and (cloud or not policy.pools[step[0]].cloud)
        )
        if not steps:
            raise QuotaUnavailable("no_eligible_pool") if cloud else CustodyEgressDenied()
        if granted is not None and not (steps := tuple(step for step in steps if step[0] in granted)):
            raise QuotaUnavailable("provider_not_granted")
        return steps

    def admit(self, task_class: str, enclave: str | None, *, override: str | None = None, pool: str | None = None,
              granted: Collection[str] | None = None) -> None:
        """Refuse, before anything is started, what custody, the policy or the grants never allow."""
        self._chain(task_class, enclave, override, pool, granted)

    async def holds(self, grant: Grant, *, override: str | None = None) -> bool:
        """Whether work that runs on a pool may take its next turn there, so that it need not move for a fuller one."""
        if not grant.pool.cloud:
            return self.local_ready(grant.pool)
        left = await self.headroom(grant.pool)
        if left is None or left.remaining <= (0.0 if override == "floor" else self.policy.floor_pct):
            return False
        return override is not None or not self._opus_capped(grant, left)

    async def route(self, task_class: str, enclave: str | None, *, override: str | None = None, pool: str | None = None,
                    granted: Collection[str] | None = None) -> Grant | Parked:
        """The first step of the waterfall with headroom. ``override`` is the operator's: ``floor`` spends the
        interactive reserve, ``local`` runs on the local model. ``granted`` narrows the pools. Raises before anything is started otherwise."""
        if override is not None and override not in OVERRIDES:
            raise ValueError("unknown quota override")
        steps = self._chain(task_class, enclave, override, pool, granted)
        floor = 0.0 if override == "floor" else self.policy.floor_pct
        usable: list[tuple[int, float, Grant]] = []
        waiting: list[tuple[float, str, str]] = []
        for index, (name, tier) in enumerate(steps):
            candidate = self.policy.pools[name]
            grant = Grant(candidate, tier, candidate.models[tier], index > 0)
            if not candidate.cloud:
                if self.local_ready(candidate):
                    usable.append((index, 100.0, grant))
                continue
            left = await self.headroom(candidate)
            if left is None:
                continue
            if left.remaining <= floor:
                reset = left.reset_above(floor)
                weekly = left.remaining_weekly is not None and left.remaining_weekly <= floor
                waiting.append((self.clock() + UNKNOWN_RESET_S if reset is None else reset, name, "weekly" if weekly else "5h"))
                continue
            if override is None and self._opus_capped(grant, left):
                waiting.append((left.reset_weekly or self.clock() + UNKNOWN_RESET_S, name, "weekly"))
                continue
            usable.append((index, left.remaining, Grant(candidate, tier, grant.model, index > 0, left)))
        if usable:
            return next((grant for _, left_pct, grant in usable if left_pct > self.policy.soft_pct), usable[0][2])
        if not waiting:
            raise QuotaUnavailable("local_pool_unavailable" if all(not self.policy.pools[n].cloud for n, _ in steps) else "quota_probe_failed")
        if not self.policy.park:
            raise QuotaUnavailable("quota_exhausted")
        reset, name, window = min(waiting)
        return Parked(max(reset, self.clock()) + self.policy.wake_margin_s, name, window)

    def _opus_capped(self, grant: Grant, left: Headroom) -> bool:
        """Whether Opus-class work has already had its share of the week."""
        if grant.pool.adapter != "claude_cli" or left.remaining_weekly is None or "opus" not in grant.model.lower():
            return False
        return (100.0 - left.remaining_weekly) * self.ledger.opus_share(grant.pool.id) >= grant.pool.opus_share_cap_pct

    # -- for the operator

    async def status(self) -> dict[str, Any]:
        """Gauges for a dashboard: numbers and pool names only."""
        pools = []
        for pool in self.policy.pools.values():
            view: dict[str, Any] = {"id": pool.id, "label": pool.label, "cloud": pool.cloud}
            if not pool.cloud:
                view["state"] = "ready" if self.local_ready(pool) else "unavailable"
                pools.append(view)
                continue
            left = await self.headroom(pool)
            if left is None:
                pools.append({**view, "state": "unknown"})
                continue
            state = "exhausted" if left.remaining <= 0 else "reserved" if left.remaining <= self.policy.floor_pct else "ready"
            pools.append({
                **view, "state": state, "source": left.source, "remaining_5h_pct": left.remaining_5h,
                "remaining_weekly_pct": left.remaining_weekly, "reset_5h_epoch_sec": _whole(left.reset_5h),
                "reset_weekly_epoch_sec": _whole(left.reset_weekly),
            })
        return {"floor_pct": self.policy.floor_pct, "as_of_epoch_sec": int(self.clock()), "pools": pools}


def _whole(value: float | None) -> int | None:
    return None if value is None else int(value)
