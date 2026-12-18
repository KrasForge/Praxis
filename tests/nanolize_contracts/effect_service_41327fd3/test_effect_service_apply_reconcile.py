"""Behavioral contract tests for EffectService apply, receipts, in_flight, and reconciliation."""

import asyncio
from dataclasses import replace
from datetime import datetime, timedelta, timezone

import pytest

from praxis.kernel.authority import Authority
from praxis.kernel.capabilities import Resource
from praxis.kernel.effect_service import EffectReceipt, EffectService
from praxis.kernel.effects import Effect, EffectKind, EffectStatus, message_send
from praxis.kernel.events import Event
from praxis.kernel.process import Process
from praxis.kernel.spec import ProcessSpec
from praxis.storage.protocol import StoreError
from praxis.storage.sqlite import SQLiteStore


class CountingAdapter:
    def __init__(self, outcome: EffectReceipt | Exception):
        self.outcome = outcome
        self.calls: list[str] = []

    async def apply(self, effect: Effect) -> EffectReceipt:
        self.calls.append(effect.effect_id)
        if isinstance(self.outcome, Exception):
            raise self.outcome
        return self.outcome


class CountingReconcilableAdapter(CountingAdapter):
    def __init__(
        self,
        apply_outcome: EffectReceipt | Exception,
        lookup_outcome: EffectReceipt | Exception | None,
    ):
        super().__init__(apply_outcome)
        self.lookup_outcome = lookup_outcome
        self.lookups: list[str] = []

    async def lookup(self, idempotency_key: str) -> EffectReceipt | None:
        self.lookups.append(idempotency_key)
        if isinstance(self.lookup_outcome, Exception):
            raise self.lookup_outcome
        return self.lookup_outcome


def test_apply_preconditions_candidate_isolation_expiry_revocation_and_adapter_availability(tmp_path):
    async def exercise():
        store = SQLiteStore(tmp_path / "apply_pre.db")
        try:
            proc = Process(ProcessSpec("work", "fake"))
            store.save(proc)
            authority = Authority()
            authority.configure_process(proc.process_id)
            authority.issue(proc.process_id, Resource.EFFECT, frozenset({"stage", "approve"}), "chan")
            apply_grant = authority.issue(proc.process_id, Resource.EFFECT, frozenset({"apply"}), "message:chan")

            adapter = CountingAdapter(EffectReceipt(True, "sent", "ext-1"))
            service = EffectService(store, authority, {EffectKind.MESSAGE_SEND: adapter})

            # Unknown effect id raises StoreError.
            with pytest.raises(StoreError, match="effect_not_found"):
                await service.apply("missing-id", 1)

            # Proposed effect cannot be applied.
            proposed = service.stage(message_send(proc.process_id, proc.attempt_id, "chan", "msg1"))
            assert service.receipt(proposed.effect_id) is None
            res = await service.apply(proposed.effect_id, proposed.version)
            assert res == EffectReceipt(False, "effect_not_approved_or_stale")
            assert adapter.calls == []

            # Approved effect with stale expected_version cannot be applied.
            approved = service.approve(proposed.effect_id, proposed.version)
            stale = await service.apply(approved.effect_id, 0)
            assert stale == EffectReceipt(False, "effect_not_approved_or_stale")
            assert service.load(approved.effect_id).status == EffectStatus.APPROVED
            assert adapter.calls == []

            # Candidate isolation blocks apply, release unblocks, re-isolation blocks again.
            store.save(proc, (Event(proc.process_id, "candidate.isolated", {"group_id": "g1"}),))
            blocked = await service.apply(approved.effect_id, approved.version)
            assert blocked == EffectReceipt(False, "candidate_not_selected")
            assert service.load(approved.effect_id).status == EffectStatus.APPROVED
            assert adapter.calls == []

            store.save(proc, (Event(proc.process_id, "candidate.released", {"group_id": "g1"}),))
            applied = await service.apply(approved.effect_id, approved.version)
            assert applied == EffectReceipt(True, "sent", "ext-1")
            assert len(adapter.calls) == 1

            # Re-isolation blocks a subsequent approved effect.
            store.save(proc, (Event(proc.process_id, "candidate.isolated", {"group_id": "g2"}),))
            e_reiso = service.stage(message_send(proc.process_id, proc.attempt_id, "chan", "msg-reiso"))
            e_reiso_app = service.approve(e_reiso.effect_id, e_reiso.version)
            assert (await service.apply(e_reiso_app.effect_id, e_reiso_app.version)) == EffectReceipt(
                False, "candidate_not_selected"
            )
            store.save(proc, (Event(proc.process_id, "candidate.released", {"group_id": "g2"}),))

            # Missing adapter leaves effect APPROVED so a service with an adapter can apply it later.
            no_adapter_service = EffectService(store, authority)
            unavail = await no_adapter_service.apply(e_reiso_app.effect_id, e_reiso_app.version)
            assert unavail == EffectReceipt(False, "effect_adapter_unavailable")
            assert no_adapter_service.load(e_reiso_app.effect_id).status == EffectStatus.APPROVED
            later = await service.apply(e_reiso_app.effect_id, e_reiso_app.version)
            assert later == EffectReceipt(True, "sent", "ext-1")
            assert len(adapter.calls) == 2

            # Approval expiring between approve() and apply() rejects the effect without calling adapter.
            exp_eff = service.stage(message_send(proc.process_id, proc.attempt_id, "chan", "expiring"))
            soon = (datetime.now(timezone.utc) + timedelta(milliseconds=60)).isoformat()
            exp_app = service.approve(exp_eff.effect_id, exp_eff.version, expires_at=soon)
            await asyncio.sleep(0.1)
            exp_res = await service.apply(exp_app.effect_id, exp_app.version)
            assert exp_res == EffectReceipt(False, "approval_expired")
            loaded_exp = service.load(exp_app.effect_id)
            assert loaded_exp.status == EffectStatus.REJECTED
            assert loaded_exp.version == 2
            assert service.receipt(exp_app.effect_id) is None
            assert len(adapter.calls) == 2

            # Capability revocation between approve() and apply() rejects the effect without calling adapter.
            rev_eff = service.stage(message_send(proc.process_id, proc.attempt_id, "chan", "revoking"))
            rev_app = service.approve(rev_eff.effect_id, rev_eff.version)
            authority.revoke(apply_grant.capability_id, actor="kernel", reason="stopped")
            rev_res = await service.apply(rev_app.effect_id, rev_app.version)
            assert rev_res == EffectReceipt(False, "capability_revoked")
            loaded_rev = service.load(rev_app.effect_id)
            assert loaded_rev.status == EffectStatus.REJECTED
            assert loaded_rev.version == 2
            assert len(adapter.calls) == 2
        finally:
            store.close()

    asyncio.run(exercise())


def test_apply_success_replay_and_deterministic_failure_receipts(tmp_path):
    async def exercise():
        db_path = tmp_path / "receipts.db"
        store = SQLiteStore(db_path)
        try:
            proc = Process(ProcessSpec("work", "fake"))
            store.save(proc)
            authority = Authority()
            authority.configure_process(proc.process_id)
            authority.issue(proc.process_id, Resource.EFFECT, frozenset({"stage", "approve"}), "chan")
            authority.issue(proc.process_id, Resource.EFFECT, frozenset({"apply"}), "message:chan")

            ok_adapter = CountingAdapter(EffectReceipt(True, "delivered", "msg-99"))
            ok_service = EffectService(store, authority, {EffectKind.MESSAGE_SEND: ok_adapter})
            e_ok = ok_service.stage(message_send(proc.process_id, proc.attempt_id, "chan", "hello"))
            e_ok_app = ok_service.approve(e_ok.effect_id, e_ok.version)

            first = await ok_service.apply(e_ok_app.effect_id, e_ok_app.version)
            assert first == EffectReceipt(True, "delivered", "msg-99")
            assert ok_service.load(e_ok.effect_id).status == EffectStatus.APPLIED
            assert ok_service.load(e_ok.effect_id).version == 3
            assert ok_service.receipt(e_ok.effect_id) == first
            assert ok_service.in_flight() == ()

            # Re-applying an APPLIED effect returns stored receipt without calling adapter again,
            # even when called with an outdated expected_version.
            replay_same = await ok_service.apply(e_ok.effect_id, e_ok_app.version)
            replay_new = await ok_service.apply(e_ok.effect_id, 3)
            assert replay_same == first
            assert replay_new == first
            assert ok_adapter.calls == [e_ok.effect_id]

            # Deterministic adapter refusal moves effect to FAILED, stores receipt, and is not in_flight.
            refuse_adapter = CountingAdapter(EffectReceipt(False, "rejected_422"))
            refuse_service = EffectService(store, authority, {EffectKind.MESSAGE_SEND: refuse_adapter})
            e_fail = refuse_service.stage(message_send(proc.process_id, proc.attempt_id, "chan", "bad"))
            e_fail_app = refuse_service.approve(e_fail.effect_id, e_fail.version)

            fail_receipt = await refuse_service.apply(e_fail_app.effect_id, e_fail_app.version)
            assert fail_receipt == EffectReceipt(False, "rejected_422", None)
            assert refuse_service.load(e_fail.effect_id).status == EffectStatus.FAILED
            assert refuse_service.load(e_fail.effect_id).version == 3
            assert refuse_service.receipt(e_fail.effect_id) == fail_receipt
            assert refuse_service.in_flight() == ()

            # Re-applying a FAILED effect refuses without re-running adapter; reconcile returns stored receipt.
            assert (await refuse_service.apply(e_fail.effect_id, e_fail_app.version)) == EffectReceipt(
                False, "effect_not_approved_or_stale"
            )
            assert (await refuse_service.reconcile(e_fail.effect_id)) == fail_receipt
            assert refuse_adapter.calls == [e_fail.effect_id]
        finally:
            store.close()

        # Reopening database preserves both receipts and final statuses.
        reopened = SQLiteStore(db_path)
        try:
            service2 = EffectService(reopened, Authority())
            assert service2.receipt(e_ok.effect_id) == EffectReceipt(True, "delivered", "msg-99")
            assert service2.receipt(e_fail.effect_id) == EffectReceipt(False, "rejected_422", None)
            assert service2.receipt("unknown-effect") is None
            assert service2.in_flight() == ()
        finally:
            reopened.close()

    asyncio.run(exercise())


def test_in_flight_ordering_durability_and_full_reconciliation_sequences(tmp_path):
    async def exercise():
        db_path = tmp_path / "reconcile.db"
        store = SQLiteStore(db_path)
        try:
            proc = Process(ProcessSpec("work", "fake"))
            store.save(proc)
            authority = Authority()
            authority.configure_process(proc.process_id)
            authority.issue(proc.process_id, Resource.EFFECT, frozenset({"stage", "approve"}), "chan")
            authority.issue(proc.process_id, Resource.EFFECT, frozenset({"apply"}), "message:chan")

            crashing = CountingAdapter(ConnectionError("response lost"))
            service = EffectService(store, authority, {EffectKind.MESSAGE_SEND: crashing})

            # Missing effect raises StoreError on reconcile.
            with pytest.raises(StoreError, match="effect_not_found"):
                await service.reconcile("no-such-effect")

            # Proposed, approved, and rejected effects are not in flight.
            e_prop = service.stage(
                replace(message_send(proc.process_id, proc.attempt_id, "chan", "prop"), effect_id="eff-0")
            )
            assert (await service.reconcile(e_prop.effect_id)) == EffectReceipt(False, "effect_not_in_flight")

            e_rej = service.stage(
                replace(message_send(proc.process_id, proc.attempt_id, "chan", "rej"), effect_id="eff-1")
            )
            service.resolve_approval(e_rej.effect_id, 0, False, reason="denied")
            assert (await service.reconcile(e_rej.effect_id)) == EffectReceipt(False, "effect_not_in_flight")

            # Crash two effects mid-flight in reverse id order to verify sorted in_flight() ordering.
            e_z = service.stage(
                replace(message_send(proc.process_id, proc.attempt_id, "chan", "z"), effect_id="eff-z")
            )
            e_a = service.stage(
                replace(message_send(proc.process_id, proc.attempt_id, "chan", "a"), effect_id="eff-a")
            )
            e_z_app = service.approve(e_z.effect_id, 0)
            e_a_app = service.approve(e_a.effect_id, 0)

            assert (await service.apply(e_z_app.effect_id, 1)) == EffectReceipt(False, "application_uncertain")
            assert (await service.apply(e_a_app.effect_id, 1)) == EffectReceipt(False, "application_uncertain")

            assert [e.effect_id for e in service.in_flight()] == ["eff-a", "eff-z"]
            assert service.receipt("eff-a") is None
            assert service.receipt("eff-z") is None

            # Retrying apply on an in-flight effect refuses without invoking adapter again.
            assert (await service.apply("eff-a", 1)) == EffectReceipt(False, "application_uncertain")
            assert (await service.apply("eff-a", 2)) == EffectReceipt(False, "application_uncertain")
            assert crashing.calls == ["eff-z", "eff-a"]
        finally:
            store.close()

        # Reopen after crash: both remain in_flight and reconcile step by step.
        reopened = SQLiteStore(db_path)
        try:
            # No adapter -> reconciliation_unavailable.
            bare = EffectService(reopened, Authority())
            assert [e.effect_id for e in bare.in_flight()] == ["eff-a", "eff-z"]
            assert (await bare.reconcile("eff-a")) == EffectReceipt(False, "reconciliation_unavailable")

            # Non-reconcilable adapter -> reconciliation_unavailable.
            non_rec = EffectService(
                reopened,
                Authority(),
                {EffectKind.MESSAGE_SEND: CountingAdapter(EffectReceipt(True, "ok"))},
            )
            assert (await non_rec.reconcile("eff-a")) == EffectReceipt(False, "reconciliation_unavailable")

            # Lookup raises -> reconciliation_unavailable, stays in_flight.
            raising_rec = CountingReconcilableAdapter(RuntimeError("x"), RuntimeError("lookup down"))
            svc_err = EffectService(reopened, Authority(), {EffectKind.MESSAGE_SEND: raising_rec})
            assert (await svc_err.reconcile("eff-a")) == EffectReceipt(False, "reconciliation_unavailable")
            assert [e.effect_id for e in svc_err.in_flight()] == ["eff-a", "eff-z"]

            # Lookup returns None -> application_uncertain, stays in_flight.
            unknown_rec = CountingReconcilableAdapter(RuntimeError("x"), None)
            svc_unknown = EffectService(reopened, Authority(), {EffectKind.MESSAGE_SEND: unknown_rec})
            assert (await svc_unknown.reconcile("eff-a")) == EffectReceipt(False, "application_uncertain")
            assert [e.effect_id for e in svc_unknown.in_flight()] == ["eff-a", "eff-z"]

            # Lookup resolves eff-a to APPLIED.
            applied_rec = CountingReconcilableAdapter(
                RuntimeError("x"), EffectReceipt(True, "delivered", "remote-a")
            )
            svc_applied = EffectService(reopened, Authority(), {EffectKind.MESSAGE_SEND: applied_rec})
            resolved_a = await svc_applied.reconcile("eff-a")
            assert resolved_a == EffectReceipt(True, "delivered", "remote-a")
            assert svc_applied.load("eff-a").status == EffectStatus.APPLIED
            assert svc_applied.load("eff-a").version == 3
            assert svc_applied.receipt("eff-a") == resolved_a
            assert [e.effect_id for e in svc_applied.in_flight()] == ["eff-z"]

            # Repeating reconcile returns cached receipt without calling lookup again.
            assert (await svc_applied.reconcile("eff-a")) == resolved_a
            assert len(applied_rec.lookups) == 1

            # Lookup resolves eff-z to deterministic FAILED.
            failed_rec = CountingReconcilableAdapter(
                RuntimeError("x"), EffectReceipt(False, "not_delivered")
            )
            svc_failed = EffectService(reopened, Authority(), {EffectKind.MESSAGE_SEND: failed_rec})
            resolved_z = await svc_failed.reconcile("eff-z")
            assert resolved_z == EffectReceipt(False, "not_delivered", None)
            assert svc_failed.load("eff-z").status == EffectStatus.FAILED
            assert svc_failed.load("eff-z").version == 3
            assert svc_failed.receipt("eff-z") == resolved_z
            assert svc_failed.in_flight() == ()

            # Repeating reconcile on FAILED returns cached receipt without calling lookup again.
            assert (await svc_failed.reconcile("eff-z")) == resolved_z
            assert len(failed_rec.lookups) == 1
        finally:
            reopened.close()

    asyncio.run(exercise())
