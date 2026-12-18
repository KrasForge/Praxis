"""Migrated behavioral tests for EffectService validation, concurrency, reconciliation, and rollback."""

import asyncio
from uuid import uuid4

import pytest

from praxis.kernel.authority import Authority
from praxis.kernel.capabilities import Resource
from praxis.kernel.effect_service import (
    EffectPolicy,
    EffectReceipt,
    EffectService,
)
from praxis.kernel.effects import (
    Effect,
    EffectKind,
    EffectStatus,
    file_write,
    message_send,
)
from praxis.kernel.events import Event
from praxis.kernel.process import Process
from praxis.kernel.spec import ProcessSpec
from praxis.storage.protocol import StoreConflict, StoreError
from praxis.storage.sqlite import SQLiteStore


def test_effect_service_validation_concurrency_reconciliation_and_rollback(tmp_path):
    class SimpleAdapter:
        async def apply(self, effect: Effect) -> EffectReceipt:
            return EffectReceipt(True, "applied", "ext-1")

    class FailingApplyAdapter:
        async def apply(self, effect: Effect) -> EffectReceipt:
            raise RuntimeError("network lost")

    class ReconcilableAdapter:
        def __init__(self, lookup_result: EffectReceipt | None = None, lookup_raises: bool = False):
            self.lookup_result = lookup_result
            self.lookup_raises = lookup_raises

        async def apply(self, effect: Effect) -> EffectReceipt:
            raise RuntimeError("crash mid-flight")

        async def lookup(self, idempotency_key: str) -> EffectReceipt | None:
            if self.lookup_raises:
                raise RuntimeError("lookup offline")
            return self.lookup_result

    async def exercise():
        store = SQLiteStore(tmp_path / "effects.db")
        try:
            proc = Process(ProcessSpec("work", "fake"))
            store.save(proc)
            authority = Authority()
            authority.configure_process(proc.process_id)
            authority.issue(proc.process_id, Resource.EFFECT, frozenset({"stage", "approve"}), "channel")
            authority.issue(proc.process_id, Resource.EFFECT, frozenset({"apply"}), "message:channel")
            authority.issue(proc.process_id, Resource.EFFECT, frozenset({"stage", "approve"}), "/tmp/out.txt")
            authority.issue(proc.process_id, Resource.FILESYSTEM, frozenset({"write"}), "/tmp/out.txt")

            service = EffectService(store, authority, {EffectKind.MESSAGE_SEND: SimpleAdapter()})

            # load missing
            with pytest.raises(StoreError, match="effect_not_found"):
                service.load("missing-effect")

            # stage non-proposed effect
            non_new = message_send(proc.process_id, proc.attempt_id, "channel", "hi").move(EffectStatus.APPROVED)
            with pytest.raises(ValueError, match="only new proposed"):
                service.stage(non_new)

            # stage attempt mismatch
            wrong_attempt = message_send(proc.process_id, str(uuid4()), "channel", "hi")
            with pytest.raises(ValueError, match="effect_attempt_mismatch"):
                service.stage(wrong_attempt)

            # stage idempotency conflict (different payloads, same idempotency_key)
            base_eff = message_send(proc.process_id, proc.attempt_id, "channel", "one")
            e1 = Effect(
                base_eff.process_id, base_eff.attempt_id, base_eff.kind, base_eff.target,
                base_eff.payload, base_eff.reversible, base_eff.authority, idempotency_key="same-key",
            )
            e2 = Effect(
                base_eff.process_id, base_eff.attempt_id, base_eff.kind, base_eff.target,
                {"text": "two"}, base_eff.reversible, base_eff.authority, idempotency_key="same-key",
            )
            staged = service.stage(e1)
            with pytest.raises(StoreConflict, match="effect_idempotency_conflict"):
                service.stage(e2)

            # resolve_approval validation
            with pytest.raises(ValueError, match="approval actor, reason, and decision required"):
                service.resolve_approval(staged.effect_id, staged.version, True, reason="   ")
            with pytest.raises(ValueError, match="approval actor, reason, and decision required"):
                service.resolve_approval(staged.effect_id, staged.version, "yes", reason="ok")  # type: ignore[arg-type]

            # apply_policy validation and stale HUMAN policy
            with pytest.raises(ValueError, match="typed effect policy required"):
                service.apply_policy(staged.effect_id, staged.version, "human", actor=proc.process_id, reason="ok")  # type: ignore[arg-type]
            with pytest.raises(StoreConflict, match="stale_approval"):
                service.apply_policy(staged.effect_id, staged.version + 1, EffectPolicy.HUMAN, actor=proc.process_id, reason="ok")

            # Optimistic concurrency conflict inside resolve_approval via ApproverPolicy callback
            class RacingApprover:
                def may_decide(self, actor: str, effect: Effect) -> bool:
                    service.approve(effect.effect_id, effect.version, reason="concurrent")
                    return True

            raced = service.stage(message_send(proc.process_id, proc.attempt_id, "channel", "race"))
            raced_service = EffectService(store, authority, approvers=RacingApprover())
            with pytest.raises(StoreConflict, match="stale_approval"):
                raced_service.resolve_approval(raced.effect_id, raced.version, True, actor="human-alice", reason="ok")

            service.approve(staged.effect_id, staged.version, reason="ok")

            # candidate.isolated followed by candidate.released allows apply
            store.save(proc, (
                Event(proc.process_id, "candidate.isolated", {"group_id": "g"}),
                Event(proc.process_id, "candidate.released", {"group_id": "g"}),
            ))
            approved_staged = service.load(staged.effect_id)
            receipt = await service.apply(approved_staged.effect_id, approved_staged.version)
            assert receipt.applied

            # effect_adapter_unavailable + rollback on reversible effect
            fw = service.stage(file_write(proc.process_id, proc.attempt_id, "/tmp/out.txt", b"data"))
            fw_approved = service.approve(fw.effect_id, fw.version, reason="ok")
            res = await service.apply(fw_approved.effect_id, fw_approved.version)
            assert not res.applied and res.reason == "effect_adapter_unavailable"
            with pytest.raises(ValueError, match="explicit_compensating_effect_required"):
                service.rollback(fw.effect_id)

            # Finish CAS conflict when DB version changed while adapter was applying
            class ConcurrentFinishAdapter:
                async def apply(self, effect: Effect) -> EffectReceipt:
                    reconciler = EffectService(
                        store,
                        authority,
                        {EffectKind.MESSAGE_SEND: ReconcilableAdapter(lookup_result=EffectReceipt(True, "reconciled", "ext-r"))},
                    )
                    await reconciler.reconcile(effect.effect_id)
                    return EffectReceipt(True, "done")

            cas_service = EffectService(store, authority, {EffectKind.MESSAGE_SEND: ConcurrentFinishAdapter()})
            cas_eff = cas_service.stage(message_send(proc.process_id, proc.attempt_id, "channel", "cas"))
            cas_app = cas_service.approve(cas_eff.effect_id, cas_eff.version, reason="ok")
            with pytest.raises(StoreConflict, match="stale_effect_version"):
                await cas_service.apply(cas_app.effect_id, cas_app.version)

            # reconcile: not in flight
            not_inflight = service.stage(message_send(proc.process_id, proc.attempt_id, "channel", "prop"))
            rec = await service.reconcile(not_inflight.effect_id)
            assert not rec.applied and rec.reason == "effect_not_in_flight"

            # Put an effect into APPLYING via failing adapter
            inflight_svc = EffectService(store, authority, {EffectKind.MESSAGE_SEND: FailingApplyAdapter()})
            inf = inflight_svc.stage(message_send(proc.process_id, proc.attempt_id, "channel", "inflight"))
            inf_app = inflight_svc.approve(inf.effect_id, inf.version, reason="ok")
            assert (await inflight_svc.apply(inf_app.effect_id, inf_app.version)).reason == "application_uncertain"

            # reconcile with non-reconciliable adapter
            rec = await inflight_svc.reconcile(inf.effect_id)
            assert not rec.applied and rec.reason == "reconciliation_unavailable"

            # reconcile where lookup raises
            err_rec_svc = EffectService(store, authority, {EffectKind.MESSAGE_SEND: ReconcilableAdapter(lookup_raises=True)})
            rec = await err_rec_svc.reconcile(inf.effect_id)
            assert not rec.applied and rec.reason == "reconciliation_unavailable"

            # reconcile where lookup returns None
            none_rec_svc = EffectService(store, authority, {EffectKind.MESSAGE_SEND: ReconcilableAdapter(lookup_result=None)})
            rec = await none_rec_svc.reconcile(inf.effect_id)
            assert not rec.applied and rec.reason == "application_uncertain"
        finally:
            store.close()

    asyncio.run(exercise())
