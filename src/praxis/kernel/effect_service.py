from dataclasses import asdict, dataclass
from datetime import datetime
from enum import Enum
import json
import sqlite3
from typing import Any, Protocol, runtime_checkable

from praxis._shared import parse_aware_iso
from praxis.kernel.authority import Authority
from praxis.kernel.capabilities import Resource
from praxis.kernel.effects import Effect, EffectKind, EffectStatus
from praxis.kernel.events import Event
from praxis.kernel.lineage import Lineage
from praxis.kernel.process import now
from praxis.observability.tracing import process_context
from praxis.storage.protocol import StoreConflict, StoreError
from praxis.storage.sqlite import SQLiteStore

_SCHEMA_STATEMENTS = (
    "CREATE TABLE IF NOT EXISTS effects ("
    "id TEXT PRIMARY KEY, "
    "process_id TEXT NOT NULL REFERENCES processes(id), "
    "idempotency_key TEXT UNIQUE NOT NULL, "
    "version INTEGER NOT NULL, "
    "body TEXT NOT NULL)",
    "CREATE TABLE IF NOT EXISTS approvals ("
    "effect_id TEXT REFERENCES effects(id), "
    "effect_version INTEGER, "
    "actor TEXT, "
    "decision TEXT, "
    "reason TEXT, "
    "timestamp TEXT, "
    "expires_at TEXT, "
    "PRIMARY KEY(effect_id, effect_version))",
    "CREATE TABLE IF NOT EXISTS effect_receipts ("
    "effect_id TEXT PRIMARY KEY REFERENCES effects(id), "
    "body TEXT NOT NULL)",
    "CREATE TABLE IF NOT EXISTS effect_compensations ("
    "effect_id TEXT PRIMARY KEY REFERENCES effects(id), "
    "actor TEXT NOT NULL, "
    "reason TEXT NOT NULL, "
    "timestamp TEXT NOT NULL, "
    "body TEXT)",
    "CREATE TABLE IF NOT EXISTS pending_approvals ("
    "effect_id TEXT PRIMARY KEY REFERENCES effects(id), "
    "version INTEGER)",
    "CREATE INDEX IF NOT EXISTS effects_status ON effects(json_extract(body, '$.status'))",
)


@dataclass(frozen=True)
class EffectReceipt:
    applied: bool
    reason: str
    external_id: str | None = None


class EffectAdapter(Protocol):
    async def apply(self, effect: Effect) -> EffectReceipt: ...


@runtime_checkable
class ReconciliableEffectAdapter(EffectAdapter, Protocol):
    async def lookup(self, idempotency_key: str) -> EffectReceipt | None: ...


@runtime_checkable
class CompensatingEffectAdapter(ReconciliableEffectAdapter, Protocol):
    async def compensate(self, effect: Effect, receipt: EffectReceipt) -> EffectReceipt: ...

    async def lookup_compensation(self, idempotency_key: str) -> EffectReceipt | None: ...


@runtime_checkable
class ApproverPolicy(Protocol):
    def may_decide(self, actor: str, effect: Effect) -> bool: ...


class EffectPolicy(str, Enum):
    AUTO = "auto"
    HUMAN = "human"
    DENY = "deny"


@dataclass(frozen=True)
class ApprovalRecord:
    effect_id: str
    effect_version: int
    actor: str
    decision: str
    reason: str
    timestamp: str
    expires_at: str | None


def _request_fingerprint(effect: Effect) -> tuple[Any, ...]:
    return (
        effect.process_id,
        effect.attempt_id,
        effect.kind,
        effect.target,
        effect.payload,
        effect.reversible,
        effect.authority,
        effect.idempotency_key,
    )


class EffectService:
    def __init__(
        self,
        store: SQLiteStore,
        authority: Authority,
        adapters: dict[EffectKind, EffectAdapter] | None = None,
        approvers: ApproverPolicy | None = None,
    ):
        self.store = store
        self.authority = authority
        self.adapters: dict[EffectKind, EffectAdapter] = dict(adapters or {})
        self.approvers = approvers
        with store._transaction() as conn:
            for ddl in _SCHEMA_STATEMENTS:
                conn.execute(ddl)

    def _record_event(
        self,
        conn: sqlite3.Connection,
        effect: Effect,
        capability_id: str | None,
    ) -> None:
        def parent_of(pid: str) -> str | None:
            row = conn.execute("SELECT parent_id FROM processes WHERE id = ?", (pid,)).fetchone()
            if row is None:
                raise StoreError("process_not_found")
            return str(row[0]) if row[0] is not None else None

        parent_id = parent_of(effect.process_id)
        prior_row = conn.execute(
            "SELECT event_id FROM events WHERE process_id = ? ORDER BY cursor DESC LIMIT 1",
            (effect.process_id,),
        ).fetchone()
        caused_by = () if prior_row is None else (prior_row[0],)
        lineage = Lineage(effect.process_id, effect.attempt_id, caused_by, effect_id=effect.effect_id)
        trace = (
            process_context(effect.process_id, parent_of)
            .child("attempt", effect.attempt_id)
            .child("effect", effect.effect_id)
        )
        ev = Event(
            effect.process_id,
            f"effect.{effect.status.value}",
            {
                "effect_id": effect.effect_id,
                "attempt_id": effect.attempt_id,
                "effect": effect.to_json(),
                "capability_id": capability_id,
                "replay_safe": False,
                "lineage": lineage.to_json(),
                "trace": asdict(trace),
            },
            parent_id=parent_id,
            event_id=f"effect:{effect.effect_id}:{effect.version}",
        )
        conn.execute(
            "INSERT INTO events (event_id, process_id, body) VALUES (?, ?, ?)",
            (ev.event_id, effect.process_id, ev.to_json()),
        )

    def _move(self, effect: Effect, expected_version: int, target: EffectStatus) -> Effect:
        return self._commit_transition(effect, expected_version, target)

    def _commit_transition(
        self,
        effect: Effect,
        expected_version: int,
        target: EffectStatus,
        *,
        conflict_code: str = "stale_effect_version",
        approval: tuple[str, str, str, str | None] | None = None,
        receipt: EffectReceipt | None = None,
        compensation: tuple[str, str] | EffectReceipt | None = None,
    ) -> Effect:
        if type(expected_version) is not int or effect.version != expected_version:
            raise StoreConflict(conflict_code)
        updated = effect.move(target)
        with self.store._transaction() as conn:
            cursor = conn.execute(
                "UPDATE effects SET version = ?, body = ? WHERE id = ? AND version = ?",
                (updated.version, updated.to_json(), effect.effect_id, expected_version),
            )
            if cursor.rowcount != 1:
                raise StoreConflict(conflict_code)
            if approval is not None:
                decider, decision_label, reason, expires_at = approval
                conn.execute(
                    "INSERT INTO approvals "
                    "(effect_id, effect_version, actor, decision, reason, timestamp, expires_at) "
                    "VALUES (?, ?, ?, ?, ?, ?, ?)",
                    (effect.effect_id, updated.version, decider, decision_label, reason, now(), expires_at),
                )
                conn.execute("DELETE FROM pending_approvals WHERE effect_id = ?", (effect.effect_id,))
            if receipt is not None:
                conn.execute(
                    "INSERT INTO effect_receipts (effect_id, body) VALUES (?, ?)",
                    (effect.effect_id, json.dumps(asdict(receipt))),
                )
            if isinstance(compensation, EffectReceipt):
                conn.execute(
                    "UPDATE effect_compensations SET body = ? WHERE effect_id = ?",
                    (json.dumps(asdict(compensation)), effect.effect_id),
                )
            elif compensation is not None:
                # A refused attempt may be followed by another one, which replaces who asked and why.
                conn.execute(
                    "INSERT OR REPLACE INTO effect_compensations (effect_id, actor, reason, timestamp, body) VALUES (?, ?, ?, ?, NULL)",
                    (effect.effect_id, *compensation, now()),
                )
            self._record_event(conn, updated, None)
        return updated

    def _is_candidate_isolated(self, process_id: str) -> bool:
        isolated = False
        for entry in self.store.read_events(process_id):
            if entry.event.type == "candidate.isolated":
                isolated = True
            elif entry.event.type == "candidate.released":
                isolated = False
        return isolated

    def load(self, effect_id: str) -> Effect:
        with self.store._transaction() as conn:
            row = conn.execute("SELECT body FROM effects WHERE id = ?", (effect_id,)).fetchone()
            if row is None:
                raise StoreError("effect_not_found")
            return Effect.from_json(row[0])

    def stage(self, effect: Effect) -> Effect:
        if effect.status is not EffectStatus.PROPOSED or effect.version != 0:
            raise ValueError("only new proposed effects can be staged")
        proc = self.store.load(effect.process_id)
        if proc.attempt_id != effect.attempt_id:
            raise ValueError("effect_attempt_mismatch")
        stage_check = self.authority.authorize(effect.process_id, Resource.EFFECT, "stage", effect.target)
        op_check = self.authority.authorize(
            effect.process_id,
            effect.authority.resource,
            effect.authority.action,
            effect.authority.scope,
        )
        candidate = effect if (stage_check.allowed and op_check.allowed) else effect.move(EffectStatus.REJECTED)
        with self.store._transaction() as conn:
            conn.execute("BEGIN IMMEDIATE")
            row = conn.execute(
                "SELECT body FROM effects WHERE idempotency_key = ?",
                (effect.idempotency_key,),
            ).fetchone()
            if row is not None:
                existing = Effect.from_json(row[0])
                if _request_fingerprint(existing) != _request_fingerprint(candidate):
                    raise StoreConflict("effect_idempotency_conflict")
                return existing
            conn.execute(
                "INSERT INTO effects (id, process_id, idempotency_key, version, body) VALUES (?, ?, ?, ?, ?)",
                (candidate.effect_id, candidate.process_id, candidate.idempotency_key, candidate.version, candidate.to_json()),
            )
            self._record_event(conn, candidate, op_check.capability_id)
        return candidate

    def approve(
        self,
        effect_id: str,
        expected_version: int,
        *,
        actor: str | None = None,
        reason: str = "configured policy",
        expires_at: str | None = None,
    ) -> Effect:
        return self.resolve_approval(
            effect_id,
            expected_version,
            True,
            actor=actor,
            reason=reason,
            expires_at=expires_at,
        )

    def resolve_approval(
        self,
        effect_id: str,
        expected_version: int,
        approved: bool,
        *,
        actor: str | None = None,
        reason: str,
        expires_at: str | None = None,
    ) -> Effect:
        effect = self.load(effect_id)
        decider = effect.process_id if actor is None else actor
        if (
            not isinstance(decider, str)
            or not decider
            or not isinstance(reason, str)
            or not reason.strip()
            or type(approved) is not bool
        ):
            raise ValueError("approval actor, reason, and decision required")
        if expires_at is not None:
            deadline = parse_aware_iso(expires_at, "approval_expired")
            if deadline <= datetime.fromisoformat(now()):
                raise ValueError("approval_expired")
        self._require_decider(decider, effect)
        if approved:
            self.authority.require(
                effect.process_id,
                effect.authority.resource,
                effect.authority.action,
                effect.authority.scope,
            )
        if type(expected_version) is not int or effect.version != expected_version or effect.status is not EffectStatus.PROPOSED:
            raise StoreConflict("stale_approval")
        return self._commit_transition(
            effect,
            expected_version,
            EffectStatus.APPROVED if approved else EffectStatus.REJECTED,
            conflict_code="stale_approval",
            approval=(decider, "approved" if approved else "denied", reason, expires_at),
        )

    def _require_decider(self, decider: str, effect: Effect) -> None:
        if decider in self.authority.parents or self.approvers is None:
            self.authority.require(decider, Resource.EFFECT, "approve", effect.target)
        elif not self.approvers.may_decide(decider, effect):
            raise PermissionError("approver_not_authorized")

    def reject_by_policy(self, effect_id: str, expected_version: int, *, actor: str, reason: str) -> Effect:
        """Record a configured denial. Denying never requires, or grants, approval authority."""
        effect = self.load(effect_id)
        if not isinstance(actor, str) or not actor or not isinstance(reason, str) or not reason.strip():
            raise ValueError("approval actor, reason, and decision required")
        if type(expected_version) is not int or effect.version != expected_version or effect.status is not EffectStatus.PROPOSED:
            raise StoreConflict("stale_approval")
        return self._commit_transition(
            effect,
            expected_version,
            EffectStatus.REJECTED,
            conflict_code="stale_approval",
            approval=(actor, "denied", reason, None),
        )

    def apply_policy(
        self,
        effect_id: str,
        expected_version: int,
        policy: EffectPolicy,
        *,
        actor: str,
        reason: str,
    ) -> Effect:
        if not isinstance(policy, EffectPolicy):
            raise ValueError("typed effect policy required")
        if policy is EffectPolicy.HUMAN:
            effect = self.load(effect_id)
            if type(expected_version) is not int or effect.version != expected_version or effect.status is not EffectStatus.PROPOSED:
                raise StoreConflict("stale_approval")
            with self.store._transaction() as conn:
                conn.execute(
                    "INSERT INTO pending_approvals (effect_id, version) VALUES (?, ?) "
                    "ON CONFLICT(effect_id) DO NOTHING",
                    (effect_id, expected_version),
                )
            return effect
        return self.resolve_approval(
            effect_id,
            expected_version,
            policy is EffectPolicy.AUTO,
            actor=actor,
            reason=reason,
        )

    def find(self, idempotency_key: str) -> Effect | None:
        with self.store._transaction() as conn:
            row = conn.execute(
                "SELECT body FROM effects WHERE idempotency_key = ?",
                (idempotency_key,),
            ).fetchone()
            return None if row is None else Effect.from_json(row[0])

    def in_flight(self) -> tuple[Effect, ...]:
        with self.store._transaction() as conn:
            rows = conn.execute(
                "SELECT body FROM effects WHERE json_extract(body, '$.status') IN (?, ?) ORDER BY id",
                (EffectStatus.APPLYING.value, EffectStatus.COMPENSATING.value),
            ).fetchall()
        decoded = (Effect.from_json(raw) for (raw,) in rows)
        return tuple(eff for eff in decoded if eff.status in (EffectStatus.APPLYING, EffectStatus.COMPENSATING))

    def pending(self) -> tuple[Effect, ...]:
        with self.store._transaction() as conn:
            rows = conn.execute(
                "SELECT e.body FROM effects e JOIN pending_approvals p ON e.id = p.effect_id "
                "WHERE e.version = p.version AND json_extract(e.body, '$.status') = ? ORDER BY e.id",
                (EffectStatus.PROPOSED.value,),
            ).fetchall()
            return tuple(Effect.from_json(raw) for (raw,) in rows)

    def approvals(self, effect_id: str) -> tuple[ApprovalRecord, ...]:
        with self.store._transaction() as conn:
            rows = conn.execute(
                "SELECT effect_id, effect_version, actor, decision, reason, timestamp, expires_at "
                "FROM approvals WHERE effect_id = ? ORDER BY effect_version",
                (effect_id,),
            ).fetchall()
            return tuple(ApprovalRecord(*row) for row in rows)

    async def apply(self, effect_id: str, expected_version: int) -> EffectReceipt:
        effect = self.load(effect_id)
        if effect.status is EffectStatus.APPLIED:
            saved = self.receipt(effect_id)
            return saved if saved is not None else EffectReceipt(False, "missing_application_receipt")
        if effect.status is EffectStatus.APPLYING:
            return EffectReceipt(False, "application_uncertain")
        if effect.status is not EffectStatus.APPROVED or type(expected_version) is not int or effect.version != expected_version:
            return EffectReceipt(False, "effect_not_approved_or_stale")
        if self._is_candidate_isolated(effect.process_id):
            return EffectReceipt(False, "candidate_not_selected")

        history = self.approvals(effect_id)
        if not history or history[-1].effect_version != effect.version or history[-1].decision != "approved":
            return EffectReceipt(False, "approval_missing")
        expires_at = history[-1].expires_at
        if expires_at is not None and datetime.fromisoformat(expires_at) <= datetime.fromisoformat(now()):
            self._commit_transition(effect, effect.version, EffectStatus.REJECTED)
            return EffectReceipt(False, "approval_expired")

        verdict = self.authority.authorize(
            effect.process_id,
            effect.authority.resource,
            effect.authority.action,
            effect.authority.scope,
        )
        if not verdict.allowed:
            self._commit_transition(effect, expected_version, EffectStatus.REJECTED)
            return EffectReceipt(False, verdict.reason)

        adapter = self.adapters.get(effect.kind)
        if adapter is None:
            return EffectReceipt(False, "effect_adapter_unavailable")

        in_flight = self._commit_transition(effect, expected_version, EffectStatus.APPLYING)
        try:
            outcome = await adapter.apply(in_flight)
        except Exception:
            # Leave APPLYING when adapter fails ambiguously so callers reconcile instead of retrying.
            return EffectReceipt(False, "application_uncertain")
        self._commit_transition(
            in_flight,
            in_flight.version,
            EffectStatus.APPLIED if outcome.applied else EffectStatus.FAILED,
            receipt=outcome,
        )
        return outcome

    def receipt(self, effect_id: str) -> EffectReceipt | None:
        with self.store._transaction() as conn:
            row = conn.execute(
                "SELECT body FROM effect_receipts WHERE effect_id = ?",
                (effect_id,),
            ).fetchone()
            return None if row is None else EffectReceipt(**json.loads(row[0]))

    async def compensate(self, effect_id: str, expected_version: int, *, actor: str, reason: str) -> EffectReceipt:
        """Undo an applied effect, at most once. Whoever may approve the effect may have it undone."""
        effect = self.load(effect_id)
        if not isinstance(actor, str) or not actor or not isinstance(reason, str) or not reason.strip():
            raise ValueError("compensation actor and reason required")
        self._require_decider(actor, effect)
        if effect.status is EffectStatus.COMPENSATED:
            done = self.compensation(effect_id)
            return done if done is not None else EffectReceipt(False, "missing_compensation_receipt")
        if effect.status is EffectStatus.COMPENSATING:
            return EffectReceipt(False, "compensation_uncertain")
        if effect.status is not EffectStatus.APPLIED or type(expected_version) is not int or effect.version != expected_version:
            return EffectReceipt(False, "effect_not_applied_or_stale")
        if not effect.reversible:
            return EffectReceipt(False, "irreversible_effect")
        verdict = self.authority.authorize(
            effect.process_id, effect.authority.resource, effect.authority.action, effect.authority.scope,
        )
        if not verdict.allowed:
            return EffectReceipt(False, verdict.reason)
        adapter, applied = self.adapters.get(effect.kind), self.receipt(effect_id)
        if not isinstance(adapter, CompensatingEffectAdapter):
            return EffectReceipt(False, "compensation_unavailable")
        if applied is None:
            return EffectReceipt(False, "missing_application_receipt")
        # Recorded before the adapter runs: after a crash the way on is reconcile(), never a second attempt.
        in_flight = self._commit_transition(effect, expected_version, EffectStatus.COMPENSATING, compensation=(actor, reason))
        try:
            outcome = await adapter.compensate(in_flight, applied)
        except Exception:
            return EffectReceipt(False, "compensation_uncertain")
        return self._settle_compensation(in_flight, outcome)

    def _settle_compensation(self, effect: Effect, outcome: EffectReceipt) -> EffectReceipt:
        target = EffectStatus.COMPENSATED if outcome.applied else EffectStatus.APPLIED
        self._commit_transition(effect, effect.version, target, compensation=outcome)
        return outcome

    def compensation(self, effect_id: str) -> EffectReceipt | None:
        with self.store._transaction() as conn:
            row = conn.execute("SELECT body FROM effect_compensations WHERE effect_id = ?", (effect_id,)).fetchone()
        return None if row is None or row[0] is None else EffectReceipt(**json.loads(row[0]))

    async def _reconcile_compensation(self, effect: Effect) -> EffectReceipt:
        adapter = self.adapters.get(effect.kind)
        if not isinstance(adapter, CompensatingEffectAdapter):
            return EffectReceipt(False, "reconciliation_unavailable")
        try:
            outcome = await adapter.lookup_compensation(effect.idempotency_key)
        except Exception:
            return EffectReceipt(False, "reconciliation_unavailable")
        return EffectReceipt(False, "compensation_uncertain") if outcome is None else self._settle_compensation(effect, outcome)

    async def reconcile(self, effect_id: str) -> EffectReceipt:
        effect = self.load(effect_id)
        if effect.status is EffectStatus.COMPENSATING:
            return await self._reconcile_compensation(effect)
        saved = self.receipt(effect_id)
        if saved is not None:
            return saved
        if effect.status is not EffectStatus.APPLYING:
            return EffectReceipt(False, "effect_not_in_flight")
        adapter = self.adapters.get(effect.kind)
        if not isinstance(adapter, ReconciliableEffectAdapter):
            return EffectReceipt(False, "reconciliation_unavailable")
        try:
            outcome = await adapter.lookup(effect.idempotency_key)
        except Exception:
            return EffectReceipt(False, "reconciliation_unavailable")
        if outcome is None:
            return EffectReceipt(False, "application_uncertain")
        self._commit_transition(
            effect,
            effect.version,
            EffectStatus.APPLIED if outcome.applied else EffectStatus.FAILED,
            receipt=outcome,
        )
        return outcome

    def rollback(self, effect_id: str) -> None:
        effect = self.load(effect_id)
        if not effect.reversible:
            raise ValueError("irreversible_effect")
        raise ValueError("explicit_compensating_effect_required")
