"""Deterministic behavioral scenarios for EffectService edge cases and call sequences."""

import asyncio
from dataclasses import replace

from praxis.kernel.authority import Authority, AuthorizationError
from praxis.kernel.capabilities import Resource
from praxis.kernel.effect_service import EffectPolicy, EffectReceipt, EffectService
from praxis.kernel.effects import (
    Effect,
    EffectKind,
    file_write,
    message_send,
)
from praxis.kernel.events import Event
from praxis.kernel.lifecycle import State
from praxis.kernel.process import Process
from praxis.kernel.spec import ProcessSpec
from praxis.storage.sqlite import SQLiteStore


class FixedAdapter:
    def __init__(self, outcome: EffectReceipt | Exception):
        self.outcome = outcome
        self.calls = 0

    async def apply(self, effect: Effect) -> EffectReceipt:
        self.calls += 1
        if isinstance(self.outcome, Exception):
            raise self.outcome
        return self.outcome


class FixedReconcilableAdapter(FixedAdapter):
    def __init__(
        self,
        apply_outcome: EffectReceipt | Exception,
        lookup_outcome: EffectReceipt | Exception | None,
    ):
        super().__init__(apply_outcome)
        self.lookup_outcome = lookup_outcome
        self.lookups = 0

    async def lookup(self, idempotency_key: str) -> EffectReceipt | None:
        self.lookups += 1
        if isinstance(self.lookup_outcome, Exception):
            raise self.lookup_outcome
        return self.lookup_outcome


class AllowSetApprovers:
    def __init__(self, allowed: frozenset[str]):
        self.allowed = allowed

    def may_decide(self, actor: str, effect: Effect) -> bool:
        return actor in self.allowed


PROC_ID = "00000000-0000-4000-8000-000000000001"
PEER_ID = "00000000-0000-4000-8000-000000000002"
ATT_ID = "00000000-0000-4000-8000-000000000011"
PEER_ATT_ID = "00000000-0000-4000-8000-000000000012"


def make_process(process_id: str = PROC_ID, attempt_id: str = ATT_ID) -> Process:
    return Process(ProcessSpec("work", "fake"), process_id=process_id, attempt_id=attempt_id)


def make_message(
    process_id: str = PROC_ID,
    attempt_id: str = ATT_ID,
    target: str = "ops",
    text: str = "hello",
    effect_id: str = "eff-1",
    idempotency_key: str = "key-1",
) -> Effect:
    return replace(
        message_send(process_id, attempt_id, target, text),
        effect_id=effect_id,
        idempotency_key=idempotency_key,
    )


def receipt_tuple(receipt: EffectReceipt | None) -> tuple[bool, str, str | None] | None:
    if receipt is None:
        return None
    return (receipt.applied, receipt.reason, receipt.external_id)


def scenario_stage_missing_both_grants(tmp_path):
    store = SQLiteStore(tmp_path / "s.db")
    try:
        proc = make_process()
        store.save(proc)
        authority = Authority()
        authority.configure_process(proc.process_id)
        service = EffectService(store, authority)
        stored = service.stage(make_message())
        loaded = service.load(stored.effect_id)
        found = service.find("key-1")
        events = tuple(entry.event.type for entry in store.read_events(proc.process_id))
        return (
            stored.status.value,
            stored.version,
            loaded.status.value,
            None if found is None else found.status.value,
            events,
        )
    finally:
        store.close()


def scenario_stage_partial_grants_matrix(tmp_path):
    store = SQLiteStore(tmp_path / "s.db")
    try:
        proc = make_process()
        store.save(proc)
        authority = Authority()
        authority.configure_process(proc.process_id)
        authority.issue(proc.process_id, Resource.EFFECT, frozenset({"stage"}), "only-stage")
        authority.issue(proc.process_id, Resource.EFFECT, frozenset({"apply"}), "message:only-apply")
        authority.issue(proc.process_id, Resource.EFFECT, frozenset({"stage"}), "both")
        authority.issue(proc.process_id, Resource.EFFECT, frozenset({"apply"}), "message:both")
        service = EffectService(store, authority)

        r1 = service.stage(make_message(target="only-stage", effect_id="e1", idempotency_key="k1"))
        r2 = service.stage(make_message(target="only-apply", effect_id="e2", idempotency_key="k2"))
        r3 = service.stage(make_message(target="both", effect_id="e3", idempotency_key="k3"))
        return (
            (r1.status.value, r1.version),
            (r2.status.value, r2.version),
            (r3.status.value, r3.version),
        )
    finally:
        store.close()


def scenario_stage_nonzero_version_proposed_error(tmp_path):
    store = SQLiteStore(tmp_path / "s.db")
    try:
        proc = make_process()
        store.save(proc)
        authority = Authority()
        authority.configure_process(proc.process_id)
        service = EffectService(store, authority)
        return service.stage(replace(make_message(), version=1))
    finally:
        store.close()


def scenario_stage_stale_attempt_after_retry_error(tmp_path):
    store = SQLiteStore(tmp_path / "s.db")
    try:
        proc = make_process()
        store.save(proc)
        proc.move(State.RUNNING)
        proc.move(State.FAILED)
        proc.new_attempt()
        store.save(proc)
        authority = Authority()
        authority.configure_process(proc.process_id)
        service = EffectService(store, authority)
        return service.stage(make_message(attempt_id=ATT_ID))
    finally:
        store.close()


def scenario_stage_unknown_process_error(tmp_path):
    store = SQLiteStore(tmp_path / "s.db")
    try:
        service = EffectService(store, Authority())
        return service.stage(make_message(process_id="absent-proc"))
    finally:
        store.close()


def scenario_stage_duplicate_key_preserves_approved_effect(tmp_path):
    store = SQLiteStore(tmp_path / "s.db")
    try:
        proc = make_process()
        store.save(proc)
        authority = Authority()
        authority.configure_process(proc.process_id)
        authority.issue(proc.process_id, Resource.EFFECT, frozenset({"stage", "approve"}), "ops")
        authority.issue(proc.process_id, Resource.EFFECT, frozenset({"apply"}), "message:ops")
        service = EffectService(store, authority)

        first = service.stage(make_message(effect_id="eff-orig", idempotency_key="idem-1"))
        approved = service.approve(first.effect_id, first.version, reason="ok")
        second = service.stage(make_message(effect_id="eff-dup", idempotency_key="idem-1"))
        return (
            first.effect_id,
            approved.status.value,
            second.effect_id,
            second.status.value,
            second.version,
            len(store.read_events(proc.process_id)),
        )
    finally:
        store.close()


def scenario_stage_duplicate_key_payload_conflict(tmp_path):
    store = SQLiteStore(tmp_path / "s.db")
    try:
        proc = make_process()
        store.save(proc)
        authority = Authority()
        authority.configure_process(proc.process_id)
        authority.issue(proc.process_id, Resource.EFFECT, frozenset({"stage"}), "ops")
        authority.issue(proc.process_id, Resource.EFFECT, frozenset({"apply"}), "message:ops")
        service = EffectService(store, authority)
        service.stage(make_message(text="first", effect_id="e1", idempotency_key="same"))
        return service.stage(make_message(text="second", effect_id="e2", idempotency_key="same"))
    finally:
        store.close()


def scenario_human_policy_repeat_then_deny(tmp_path):
    store = SQLiteStore(tmp_path / "s.db")
    try:
        proc = make_process()
        store.save(proc)
        authority = Authority()
        authority.configure_process(proc.process_id)
        authority.issue(proc.process_id, Resource.EFFECT, frozenset({"stage"}), "ops")
        authority.issue(proc.process_id, Resource.EFFECT, frozenset({"apply"}), "message:ops")
        authority.issue("reviewer", Resource.EFFECT, frozenset({"approve"}), "ops")
        service = EffectService(store, authority)

        eff = service.stage(make_message(effect_id="eff-h", idempotency_key="k-h"))
        service.apply_policy(eff.effect_id, 0, EffectPolicy.HUMAN, actor="reviewer", reason="queue")
        p1 = tuple(item.effect_id for item in service.pending())
        service.apply_policy(eff.effect_id, 0, EffectPolicy.HUMAN, actor="reviewer", reason="queue-again")
        p2 = tuple(item.effect_id for item in service.pending())
        denied = service.resolve_approval(eff.effect_id, 0, False, actor="reviewer", reason="no")
        p3 = tuple(item.effect_id for item in service.pending())
        records = tuple((r.effect_id, r.effect_version, r.actor, r.decision, r.reason, r.expires_at) for r in service.approvals(eff.effect_id))
        return (p1, p2, p3, denied.status.value, denied.version, records)
    finally:
        store.close()


def scenario_auto_and_deny_policy_transitions(tmp_path):
    store = SQLiteStore(tmp_path / "s.db")
    try:
        proc = make_process()
        store.save(proc)
        authority = Authority()
        authority.configure_process(proc.process_id)
        authority.issue(proc.process_id, Resource.EFFECT, frozenset({"stage"}), "ops")
        authority.issue(proc.process_id, Resource.EFFECT, frozenset({"apply"}), "message:ops")
        authority.issue("bot", Resource.EFFECT, frozenset({"approve"}), "ops")
        service = EffectService(store, authority)

        e1 = service.stage(make_message(effect_id="e-auto", idempotency_key="k-auto"))
        e2 = service.stage(make_message(effect_id="e-deny", idempotency_key="k-deny"))
        a1 = service.apply_policy(e1.effect_id, 0, EffectPolicy.AUTO, actor="bot", reason="allow")
        a2 = service.apply_policy(e2.effect_id, 0, EffectPolicy.DENY, actor="bot", reason="block")
        r1 = service.approvals(e1.effect_id)[0]
        r2 = service.approvals(e2.effect_id)[0]
        return (
            (a1.status.value, a1.version, r1.actor, r1.decision, r1.reason),
            (a2.status.value, a2.version, r2.actor, r2.decision, r2.reason),
        )
    finally:
        store.close()


def scenario_approve_naive_expiry_error(tmp_path):
    store = SQLiteStore(tmp_path / "s.db")
    try:
        proc = make_process()
        store.save(proc)
        authority = Authority()
        authority.configure_process(proc.process_id)
        authority.issue(proc.process_id, Resource.EFFECT, frozenset({"stage", "approve"}), "ops")
        authority.issue(proc.process_id, Resource.EFFECT, frozenset({"apply"}), "message:ops")
        service = EffectService(store, authority)
        eff = service.stage(make_message())
        return service.approve(eff.effect_id, 0, expires_at="2099-01-01T00:00:00")
    finally:
        store.close()


def scenario_approve_bool_version_conflict(tmp_path):
    store = SQLiteStore(tmp_path / "s.db")
    try:
        proc = make_process()
        store.save(proc)
        authority = Authority()
        authority.configure_process(proc.process_id)
        authority.issue(proc.process_id, Resource.EFFECT, frozenset({"stage", "approve"}), "ops")
        authority.issue(proc.process_id, Resource.EFFECT, frozenset({"apply"}), "message:ops")
        service = EffectService(store, authority)
        eff = service.stage(make_message())
        return service.approve(eff.effect_id, False, reason="bool")  # type: ignore[arg-type]
    finally:
        store.close()


def scenario_deny_after_apply_grant_revoked(tmp_path):
    store = SQLiteStore(tmp_path / "s.db")
    try:
        proc = make_process()
        store.save(proc)
        authority = Authority()
        authority.configure_process(proc.process_id)
        authority.issue(proc.process_id, Resource.EFFECT, frozenset({"stage"}), "ops")
        apply_grant = authority.issue(proc.process_id, Resource.EFFECT, frozenset({"apply"}), "message:ops")
        service = EffectService(store, authority, approvers=AllowSetApprovers(frozenset({"human/a"})))
        eff = service.stage(make_message())
        authority.revoke(apply_grant.capability_id, actor="kernel", reason="stop")
        try:
            service.approve(eff.effect_id, 0, actor="human/a", reason="try")
            approve_outcome = "allowed"
        except AuthorizationError as exc:
            approve_outcome = f"AuthorizationError:{exc}"
        denied = service.resolve_approval(eff.effect_id, 0, False, actor="human/a", reason="deny")
        return (approve_outcome, denied.status.value, service.approvals(eff.effect_id)[0].decision)
    finally:
        store.close()


def scenario_process_actor_checked_against_authority_not_approver_policy(tmp_path):
    store = SQLiteStore(tmp_path / "s.db")
    try:
        proc = make_process(PROC_ID, ATT_ID)
        peer = make_process(PEER_ID, PEER_ATT_ID)
        store.save(proc)
        store.save(peer)
        authority = Authority()
        authority.configure_process(proc.process_id)
        authority.configure_process(peer.process_id)
        authority.issue(proc.process_id, Resource.EFFECT, frozenset({"stage"}), "ops")
        authority.issue(proc.process_id, Resource.EFFECT, frozenset({"apply"}), "message:ops")
        service = EffectService(store, authority, approvers=AllowSetApprovers(frozenset({PEER_ID})))
        eff = service.stage(make_message())
        return service.approve(eff.effect_id, 0, actor=PEER_ID, reason="peer")
    finally:
        store.close()


def scenario_external_actor_denied_by_approver_policy(tmp_path):
    store = SQLiteStore(tmp_path / "s.db")
    try:
        proc = make_process()
        store.save(proc)
        authority = Authority()
        authority.configure_process(proc.process_id)
        authority.issue(proc.process_id, Resource.EFFECT, frozenset({"stage"}), "ops")
        authority.issue(proc.process_id, Resource.EFFECT, frozenset({"apply"}), "message:ops")
        service = EffectService(store, authority, approvers=AllowSetApprovers(frozenset({"human/alice"})))
        eff = service.stage(make_message())
        return service.approve(eff.effect_id, 0, actor="human/bob", reason="nope")
    finally:
        store.close()


def scenario_candidate_isolate_release_reisolate_sequence(tmp_path):
    async def exercise():
        store = SQLiteStore(tmp_path / "s.db")
        try:
            proc = make_process()
            store.save(proc, (Event(proc.process_id, "candidate.isolated", {"group_id": "g1"}),))
            authority = Authority()
            authority.configure_process(proc.process_id)
            authority.issue(proc.process_id, Resource.EFFECT, frozenset({"stage", "approve"}), "ops")
            authority.issue(proc.process_id, Resource.EFFECT, frozenset({"apply"}), "message:ops")
            service = EffectService(
                store, authority, {EffectKind.MESSAGE_SEND: FixedAdapter(EffectReceipt(True, "sent", "m1"))}
            )

            e1 = service.approve(service.stage(make_message(effect_id="e1", idempotency_key="k1")).effect_id, 0)
            r_blocked = await service.apply(e1.effect_id, 1)
            store.save(proc, (Event(proc.process_id, "candidate.released", {"group_id": "g1"}),))
            r_applied = await service.apply(e1.effect_id, 1)
            store.save(proc, (Event(proc.process_id, "candidate.isolated", {"group_id": "g2"}),))
            e2 = service.approve(service.stage(make_message(effect_id="e2", idempotency_key="k2")).effect_id, 0)
            r_blocked2 = await service.apply(e2.effect_id, 1)
            return (receipt_tuple(r_blocked), receipt_tuple(r_applied), receipt_tuple(r_blocked2))
        finally:
            store.close()

    return asyncio.run(exercise())


def scenario_apply_deterministic_refusal_and_subsequent_calls(tmp_path):
    async def exercise():
        store = SQLiteStore(tmp_path / "s.db")
        try:
            proc = make_process()
            store.save(proc)
            authority = Authority()
            authority.configure_process(proc.process_id)
            authority.issue(proc.process_id, Resource.EFFECT, frozenset({"stage", "approve"}), "ops")
            authority.issue(proc.process_id, Resource.EFFECT, frozenset({"apply"}), "message:ops")
            adapter = FixedAdapter(EffectReceipt(False, "rejected_422"))
            service = EffectService(store, authority, {EffectKind.MESSAGE_SEND: adapter})
            eff = service.approve(service.stage(make_message()).effect_id, 0)
            first = await service.apply(eff.effect_id, 1)
            second = await service.apply(eff.effect_id, 1)
            reconciled = await service.reconcile(eff.effect_id)
            return (
                receipt_tuple(first),
                service.load(eff.effect_id).status.value,
                receipt_tuple(second),
                receipt_tuple(reconciled),
                receipt_tuple(service.receipt(eff.effect_id)),
                tuple(e.effect_id for e in service.in_flight()),
                adapter.calls,
            )
        finally:
            store.close()

    return asyncio.run(exercise())


def scenario_apply_crash_then_reconcile_to_applied(tmp_path):
    async def exercise():
        store = SQLiteStore(tmp_path / "s.db")
        try:
            proc = make_process()
            store.save(proc)
            authority = Authority()
            authority.configure_process(proc.process_id)
            authority.issue(proc.process_id, Resource.EFFECT, frozenset({"stage", "approve"}), "ops")
            authority.issue(proc.process_id, Resource.EFFECT, frozenset({"apply"}), "message:ops")
            adapter = FixedReconcilableAdapter(
                ConnectionError("lost"), EffectReceipt(True, "delivered", "ext-7")
            )
            service = EffectService(store, authority, {EffectKind.MESSAGE_SEND: adapter})
            eff = service.approve(service.stage(make_message()).effect_id, 0)
            uncertain = await service.apply(eff.effect_id, 1)
            in_flight_before = tuple(e.effect_id for e in service.in_flight())
            reconciled = await service.reconcile(eff.effect_id)
            reconciled_again = await service.reconcile(eff.effect_id)
            replayed = await service.apply(eff.effect_id, 1)
            return (
                receipt_tuple(uncertain),
                in_flight_before,
                receipt_tuple(reconciled),
                receipt_tuple(reconciled_again),
                receipt_tuple(replayed),
                service.load(eff.effect_id).status.value,
                tuple(e.effect_id for e in service.in_flight()),
                adapter.calls,
                adapter.lookups,
            )
        finally:
            store.close()

    return asyncio.run(exercise())


def scenario_apply_crash_then_reconcile_to_failed(tmp_path):
    async def exercise():
        store = SQLiteStore(tmp_path / "s.db")
        try:
            proc = make_process()
            store.save(proc)
            authority = Authority()
            authority.configure_process(proc.process_id)
            authority.issue(proc.process_id, Resource.EFFECT, frozenset({"stage", "approve"}), "ops")
            authority.issue(proc.process_id, Resource.EFFECT, frozenset({"apply"}), "message:ops")
            adapter = FixedReconcilableAdapter(
                ConnectionError("lost"), EffectReceipt(False, "not_delivered")
            )
            service = EffectService(store, authority, {EffectKind.MESSAGE_SEND: adapter})
            eff = service.approve(service.stage(make_message()).effect_id, 0)
            uncertain = await service.apply(eff.effect_id, 1)
            reconciled = await service.reconcile(eff.effect_id)
            return (
                receipt_tuple(uncertain),
                receipt_tuple(reconciled),
                service.load(eff.effect_id).status.value,
                tuple(e.effect_id for e in service.in_flight()),
                receipt_tuple(service.receipt(eff.effect_id)),
            )
        finally:
            store.close()

    return asyncio.run(exercise())


def scenario_rollback_irreversible_error(tmp_path):
    store = SQLiteStore(tmp_path / "s.db")
    try:
        proc = make_process()
        store.save(proc)
        authority = Authority()
        authority.configure_process(proc.process_id)
        authority.issue(proc.process_id, Resource.EFFECT, frozenset({"stage"}), "ops")
        authority.issue(proc.process_id, Resource.EFFECT, frozenset({"apply"}), "message:ops")
        service = EffectService(store, authority)
        eff = service.stage(make_message())
        return service.rollback(eff.effect_id)
    finally:
        store.close()


def scenario_rollback_reversible_error(tmp_path):
    store = SQLiteStore(tmp_path / "s.db")
    try:
        proc = make_process()
        store.save(proc)
        authority = Authority()
        authority.configure_process(proc.process_id)
        authority.issue(proc.process_id, Resource.EFFECT, frozenset({"stage"}), "/tmp/data.txt")
        authority.issue(proc.process_id, Resource.FILESYSTEM, frozenset({"write"}), "/tmp/data.txt")
        service = EffectService(store, authority)
        eff = service.stage(
            replace(
                file_write(proc.process_id, proc.attempt_id, "/tmp/data.txt", b"abc"),
                effect_id="eff-fw",
                idempotency_key="key-fw",
            )
        )
        return service.rollback(eff.effect_id)
    finally:
        store.close()
