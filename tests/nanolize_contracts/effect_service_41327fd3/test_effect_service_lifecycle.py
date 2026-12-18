"""Behavioral contract tests for EffectService staging, approvals, policies, and rollback."""

import asyncio
from dataclasses import replace
from datetime import datetime, timedelta, timezone

import pytest

from praxis.kernel.authority import Authority, AuthorizationError
from praxis.kernel.capabilities import Resource
from praxis.kernel.effect_service import EffectPolicy, EffectReceipt, EffectService
from praxis.kernel.effects import (
    Effect,
    EffectKind,
    EffectStatus,
    artifact_publish,
    file_write,
    git_commit,
    message_send,
)
from praxis.kernel.lifecycle import State
from praxis.kernel.process import Process
from praxis.kernel.spec import ProcessSpec
from praxis.storage.protocol import StoreConflict, StoreError
from praxis.storage.sqlite import SQLiteStore


def test_effect_policy_and_receipt_value_semantics():
    assert EffectPolicy.AUTO.value == "auto"
    assert EffectPolicy.HUMAN.value == "human"
    assert EffectPolicy.DENY.value == "deny"
    assert isinstance(EffectPolicy.AUTO, str)
    assert EffectPolicy.AUTO == "auto"
    assert {policy.value for policy in EffectPolicy} == {"auto", "human", "deny"}

    default_receipt = EffectReceipt(False, "denied")
    assert default_receipt.applied is False
    assert default_receipt.reason == "denied"
    assert default_receipt.external_id is None

    applied_receipt = EffectReceipt(True, "sent", "ext-123")
    assert applied_receipt == EffectReceipt(applied=True, reason="sent", external_id="ext-123")
    assert applied_receipt != default_receipt


def test_stage_validation_attempt_binding_and_authorization_matrix(tmp_path):
    store = SQLiteStore(tmp_path / "stage.db")
    try:
        proc = Process(ProcessSpec("work", "fake"))
        store.save(proc)
        authority = Authority()
        authority.configure_process(proc.process_id)
        service = EffectService(store, authority)

        # Missing process cannot stage effects.
        ghost_effect = message_send("missing-process", "attempt-1", "chan", "hi")
        with pytest.raises(StoreError, match="process_not_found"):
            service.stage(ghost_effect)

        # Non-zero version even with PROPOSED status is rejected.
        nonzero_proposed = replace(
            message_send(proc.process_id, proc.attempt_id, "chan", "hi"),
            version=1,
        )
        with pytest.raises(ValueError, match="only new proposed effects can be staged"):
            service.stage(nonzero_proposed)

        # Non-PROPOSED status is rejected.
        already_rejected = message_send(proc.process_id, proc.attempt_id, "chan", "hi").move(
            EffectStatus.REJECTED
        )
        with pytest.raises(ValueError, match="only new proposed effects can be staged"):
            service.stage(already_rejected)

        # Missing both stage and apply grants -> persisted as REJECTED v1.
        no_grants = service.stage(message_send(proc.process_id, proc.attempt_id, "chan-none", "a"))
        assert no_grants.status == EffectStatus.REJECTED
        assert no_grants.version == 1
        assert service.load(no_grants.effect_id) == no_grants
        assert service.find(no_grants.idempotency_key) == no_grants

        # Stage grant alone without apply grant -> persisted as REJECTED v1.
        authority.issue(proc.process_id, Resource.EFFECT, frozenset({"stage"}), "chan-stage-only")
        stage_only = service.stage(
            message_send(proc.process_id, proc.attempt_id, "chan-stage-only", "b")
        )
        assert stage_only.status == EffectStatus.REJECTED
        assert stage_only.version == 1

        # Apply grant alone without stage grant -> persisted as REJECTED v1.
        authority.issue(proc.process_id, Resource.EFFECT, frozenset({"apply"}), "message:chan-apply-only")
        apply_only = service.stage(
            message_send(proc.process_id, proc.attempt_id, "chan-apply-only", "c")
        )
        assert apply_only.status == EffectStatus.REJECTED
        assert apply_only.version == 1

        # Both grants -> persisted as PROPOSED v0.
        authority.issue(proc.process_id, Resource.EFFECT, frozenset({"stage"}), "chan-ok")
        authority.issue(proc.process_id, Resource.EFFECT, frozenset({"apply"}), "message:chan-ok")
        proposed = service.stage(message_send(proc.process_id, proc.attempt_id, "chan-ok", "d"))
        assert proposed.status == EffectStatus.PROPOSED
        assert proposed.version == 0
        assert service.load(proposed.effect_id) == proposed
        assert service.find(proposed.idempotency_key) == proposed
        assert service.find("unknown-idempotency-key") is None

        # After process fails and starts a new attempt, old attempt is rejected and new attempt succeeds.
        old_attempt = proc.attempt_id
        proc.move(State.RUNNING)
        proc.move(State.FAILED)
        proc.new_attempt()
        store.save(proc)
        assert proc.attempt_id != old_attempt

        with pytest.raises(ValueError, match="effect_attempt_mismatch"):
            service.stage(message_send(proc.process_id, old_attempt, "chan-ok", "stale-attempt"))

        fresh = service.stage(message_send(proc.process_id, proc.attempt_id, "chan-ok", "new-attempt"))
        assert fresh.status == EffectStatus.PROPOSED
        assert fresh.attempt_id == proc.attempt_id
    finally:
        store.close()


def test_stage_idempotency_deduplication_conflict_and_event_lineage(tmp_path):
    store = SQLiteStore(tmp_path / "idempotency.db")
    try:
        proc = Process(ProcessSpec("work", "fake"))
        store.save(proc)
        authority = Authority()
        authority.configure_process(proc.process_id)
        authority.issue(proc.process_id, Resource.EFFECT, frozenset({"stage", "approve"}), "alerts")
        authority.issue(proc.process_id, Resource.EFFECT, frozenset({"apply"}), "message:alerts")
        service = EffectService(store, authority)

        original = replace(
            message_send(proc.process_id, proc.attempt_id, "alerts", "deploy done"),
            idempotency_key="idem-key-1",
        )
        staged = service.stage(original)
        events_after_first = store.read_events(proc.process_id)
        assert len(events_after_first) == 1
        assert events_after_first[0].event.type == "effect.proposed"
        assert events_after_first[0].event.payload["effect_id"] == staged.effect_id
        assert events_after_first[0].event.payload["replay_safe"] is False

        # Re-staging same idempotency_key with new effect_id returns original and emits no new event.
        duplicate = replace(original, effect_id="distinct-effect-id-1")
        again = service.stage(duplicate)
        assert again == staged
        assert len(store.read_events(proc.process_id)) == 1

        # Approve and re-stage same key: returns updated APPROVED effect with original effect_id.
        approved = service.approve(staged.effect_id, staged.version, reason="verified")
        assert approved.status == EffectStatus.APPROVED
        assert approved.version == 1
        assert service.find("idem-key-1") == approved
        after_approve = service.stage(replace(original, effect_id="distinct-effect-id-2"))
        assert after_approve == approved

        # Re-staging same idempotency_key with different payload raises StoreConflict.
        conflicting_payload = Effect(
            proc.process_id,
            proc.attempt_id,
            EffectKind.MESSAGE_SEND,
            "alerts",
            {"text": "different body"},
            False,
            original.authority,
            idempotency_key="idem-key-1",
        )
        with pytest.raises(StoreConflict, match="effect_idempotency_conflict"):
            service.stage(conflicting_payload)

        # Re-staging same idempotency_key with different target also raises StoreConflict.
        authority.issue(proc.process_id, Resource.EFFECT, frozenset({"stage"}), "other-alerts")
        authority.issue(proc.process_id, Resource.EFFECT, frozenset({"apply"}), "message:other-alerts")
        conflicting_target = replace(
            message_send(proc.process_id, proc.attempt_id, "other-alerts", "deploy done"),
            idempotency_key="idem-key-1",
        )
        with pytest.raises(StoreConflict, match="effect_idempotency_conflict"):
            service.stage(conflicting_target)

        # Original effect remains intact after conflicts.
        assert service.load(staged.effect_id) == approved
        assert len(store.read_events(proc.process_id)) == 2
        assert [e.event.type for e in store.read_events(proc.process_id)] == [
            "effect.proposed",
            "effect.approved",
        ]
    finally:
        store.close()


def test_apply_policy_pending_queue_ordering_and_durability(tmp_path):
    db_path = tmp_path / "policy.db"
    store = SQLiteStore(db_path)
    try:
        proc = Process(ProcessSpec("work", "fake"))
        store.save(proc)
        authority = Authority()
        authority.configure_process(proc.process_id)
        authority.issue(proc.process_id, Resource.EFFECT, frozenset({"stage"}), "ops")
        authority.issue(proc.process_id, Resource.EFFECT, frozenset({"apply"}), "message:ops")
        authority.issue("operator", Resource.EFFECT, frozenset({"approve"}), "ops")
        service = EffectService(store, authority)

        assert service.pending() == ()

        eff_b = service.stage(
            replace(message_send(proc.process_id, proc.attempt_id, "ops", "b"), effect_id="eff-b")
        )
        eff_a = service.stage(
            replace(message_send(proc.process_id, proc.attempt_id, "ops", "a"), effect_id="eff-a")
        )
        eff_auto = service.stage(
            replace(message_send(proc.process_id, proc.attempt_id, "ops", "auto"), effect_id="eff-c")
        )
        eff_deny = service.stage(
            replace(message_send(proc.process_id, proc.attempt_id, "ops", "deny"), effect_id="eff-d")
        )

        # Non-EffectPolicy argument rejected.
        with pytest.raises(ValueError, match="typed effect policy required"):
            service.apply_policy(eff_a.effect_id, 0, "auto", actor="operator", reason="invalid")  # type: ignore[arg-type]

        # HUMAN policy queues effects in sorted effect_id order, is idempotent, and records no approval.
        queued_b = service.apply_policy(eff_b.effect_id, 0, EffectPolicy.HUMAN, actor="operator", reason="review")
        assert queued_b == eff_b
        assert service.approvals(eff_b.effect_id) == ()
        service.apply_policy(eff_a.effect_id, 0, EffectPolicy.HUMAN, actor="operator", reason="review")
        service.apply_policy(eff_a.effect_id, 0, EffectPolicy.HUMAN, actor="operator", reason="repeat")
        assert [e.effect_id for e in service.pending()] == ["eff-a", "eff-b"]

        # AUTO approves and records approval; DENY rejects and records denial.
        auto_res = service.apply_policy(eff_auto.effect_id, 0, EffectPolicy.AUTO, actor="operator", reason="rule-auto")
        assert auto_res.status == EffectStatus.APPROVED
        assert auto_res.version == 1
        auto_records = service.approvals(eff_auto.effect_id)
        assert len(auto_records) == 1
        assert auto_records[0].actor == "operator"
        assert auto_records[0].decision == "approved"
        assert auto_records[0].reason == "rule-auto"
        assert auto_records[0].effect_version == 1
        assert auto_records[0].expires_at is None

        deny_res = service.apply_policy(eff_deny.effect_id, 0, EffectPolicy.DENY, actor="operator", reason="rule-deny")
        assert deny_res.status == EffectStatus.REJECTED
        assert deny_res.version == 1
        deny_records = service.approvals(eff_deny.effect_id)
        assert len(deny_records) == 1
        assert deny_records[0].decision == "denied"
        assert deny_records[0].reason == "rule-deny"

        # HUMAN on already-decided effect raises StoreConflict.
        with pytest.raises(StoreConflict, match="stale_approval"):
            service.apply_policy(eff_auto.effect_id, eff_auto.version, EffectPolicy.HUMAN, actor="operator", reason="late")
        with pytest.raises(StoreConflict, match="stale_approval"):
            service.apply_policy(eff_auto.effect_id, 0, EffectPolicy.HUMAN, actor="operator", reason="stale")
    finally:
        store.close()

    # Reopen database: pending queue and approvals survive restart.
    reopened = SQLiteStore(db_path)
    try:
        authority2 = Authority()
        authority2.configure_process(proc.process_id)
        authority2.issue(proc.process_id, Resource.EFFECT, frozenset({"stage"}), "ops")
        authority2.issue(proc.process_id, Resource.EFFECT, frozenset({"apply"}), "message:ops")
        authority2.issue("operator", Resource.EFFECT, frozenset({"approve"}), "ops")
        service2 = EffectService(reopened, authority2)

        assert [e.effect_id for e in service2.pending()] == ["eff-a", "eff-b"]
        assert service2.approvals("eff-c")[0].decision == "approved"
        assert service2.approvals("eff-d")[0].decision == "denied"
        assert service2.approvals("nonexistent-effect") == ()

        # Resolving eff-a as denied removes it from pending while leaving eff-b.
        denied_a = service2.resolve_approval("eff-a", 0, False, actor="operator", reason="no")
        assert denied_a.status == EffectStatus.REJECTED
        assert [e.effect_id for e in service2.pending()] == ["eff-b"]
    finally:
        reopened.close()


def test_resolve_approval_validation_expiry_and_approver_policy_boundaries(tmp_path):
    class NamedApprovers:
        def __init__(self, allowed: set[str]):
            self.allowed = allowed
            self.checked: list[tuple[str, str]] = []

        def may_decide(self, actor: str, effect: Effect) -> bool:
            self.checked.append((actor, effect.effect_id))
            return actor in self.allowed

    store = SQLiteStore(tmp_path / "approvers.db")
    try:
        proc = Process(ProcessSpec("work", "fake"))
        other_proc = Process(ProcessSpec("peer", "fake"))
        store.save(proc)
        store.save(other_proc)
        authority = Authority()
        authority.configure_process(proc.process_id)
        authority.configure_process(other_proc.process_id)
        authority.issue(proc.process_id, Resource.EFFECT, frozenset({"stage"}), "ops")
        apply_grant = authority.issue(proc.process_id, Resource.EFFECT, frozenset({"apply"}), "message:ops")

        # Without ApproverPolicy, external person without kernel grant is rejected.
        plain_service = EffectService(store, authority)
        e1 = plain_service.stage(message_send(proc.process_id, proc.attempt_id, "ops", "m1"))
        with pytest.raises(AuthorizationError):
            plain_service.approve(e1.effect_id, 0, actor="client/alice", reason="ok")

        # Input validation: empty actor, blank reason, non-bool approved, bool expected_version.
        with pytest.raises(ValueError, match="approval actor, reason, and decision required"):
            plain_service.resolve_approval(e1.effect_id, 0, True, actor="", reason="ok")
        with pytest.raises(ValueError, match="approval actor, reason, and decision required"):
            plain_service.resolve_approval(e1.effect_id, 0, True, actor="client/alice", reason="\t\n ")
        with pytest.raises(ValueError, match="approval actor, reason, and decision required"):
            plain_service.resolve_approval(e1.effect_id, 0, 1, actor="client/alice", reason="ok")  # type: ignore[arg-type]

        # Expiry validation: naive ISO timestamp and past UTC timestamp both rejected.
        with pytest.raises(ValueError, match="approval_expired"):
            plain_service.approve(e1.effect_id, 0, actor="client/alice", reason="ok", expires_at="2099-01-01T00:00:00")
        past = (datetime.now(timezone.utc) - timedelta(seconds=10)).isoformat()
        with pytest.raises(ValueError, match="approval_expired"):
            plain_service.approve(e1.effect_id, 0, actor="client/alice", reason="ok", expires_at=past)

        # With ApproverPolicy:
        approvers = NamedApprovers({"client/alice", other_proc.process_id})
        service = EffectService(store, authority, approvers=approvers)

        # Unauthorized external actor raises PermissionError("approver_not_authorized").
        with pytest.raises(PermissionError, match="approver_not_authorized"):
            service.approve(e1.effect_id, 0, actor="client/bob", reason="nope")

        # Configured process actor MUST use kernel Authority even if ApproverPolicy allows it!
        with pytest.raises(AuthorizationError):
            service.approve(e1.effect_id, 0, actor=other_proc.process_id, reason="bypass")
        assert all(actor != other_proc.process_id for actor, _ in approvers.checked)

        # Bool expected_version (False == 0 in Python) is rejected as stale_approval.
        with pytest.raises(StoreConflict, match="stale_approval"):
            service.approve(e1.effect_id, False, actor="client/alice", reason="bool-ver")  # type: ignore[arg-type]

        # Authorized external actor succeeds with future UTC expiry and default reason via approve().
        future = (datetime.now(timezone.utc) + timedelta(hours=1)).isoformat()
        approved = service.approve(e1.effect_id, 0, actor="client/alice", expires_at=future)
        assert approved.status == EffectStatus.APPROVED
        assert approved.version == 1
        rec = service.approvals(e1.effect_id)[0]
        assert rec.actor == "client/alice"
        assert rec.decision == "approved"
        assert rec.reason == "configured policy"
        assert rec.expires_at == future

        # Default actor=None falls back to effect.process_id and checks kernel approve capability.
        e2 = service.stage(message_send(proc.process_id, proc.attempt_id, "ops", "m2"))
        with pytest.raises(AuthorizationError):
            service.approve(e2.effect_id, 0)
        authority.issue(proc.process_id, Resource.EFFECT, frozenset({"approve"}), "ops")
        self_approved = service.approve(e2.effect_id, 0)
        assert self_approved.status == EffectStatus.APPROVED
        assert service.approvals(e2.effect_id)[0].actor == proc.process_id

        # If process apply capability is revoked after staging: approval fails, but denial succeeds!
        e3 = service.stage(message_send(proc.process_id, proc.attempt_id, "ops", "m3"))
        authority.revoke(apply_grant.capability_id, actor="kernel", reason="revoked")
        with pytest.raises(AuthorizationError, match="capability_revoked"):
            service.approve(e3.effect_id, 0, actor="client/alice", reason="approve-revoked")
        assert service.load(e3.effect_id).status == EffectStatus.PROPOSED

        denied = service.resolve_approval(e3.effect_id, 0, False, actor="client/alice", reason="deny-revoked")
        assert denied.status == EffectStatus.REJECTED
        assert service.approvals(e3.effect_id)[0].decision == "denied"
    finally:
        store.close()


def test_rollback_semantics_and_adapters_defensive_copy(tmp_path):
    class StaticAdapter:
        def __init__(self, ext_id: str):
            self.ext_id = ext_id

        async def apply(self, effect: Effect) -> EffectReceipt:
            return EffectReceipt(True, "ok", self.ext_id)

    async def exercise():
        store = SQLiteStore(tmp_path / "rollback.db")
        try:
            proc = Process(ProcessSpec("work", "fake"))
            store.save(proc)
            authority = Authority()
            authority.configure_process(proc.process_id)
            for target in ("chan", "bucket", "/tmp/file.txt", "repo"):
                authority.issue(proc.process_id, Resource.EFFECT, frozenset({"stage", "approve"}), target)
            authority.issue(proc.process_id, Resource.EFFECT, frozenset({"apply"}), "message:chan")
            authority.issue(proc.process_id, Resource.EFFECT, frozenset({"apply"}), "artifact:bucket")
            authority.issue(proc.process_id, Resource.EFFECT, frozenset({"apply"}), "git:repo")
            authority.issue(proc.process_id, Resource.FILESYSTEM, frozenset({"write"}), "/tmp/file.txt")

            adapters_arg = {EffectKind.MESSAGE_SEND: StaticAdapter("orig")}
            service = EffectService(store, authority, adapters=adapters_arg)
            # Mutating the caller's mapping after construction must not affect EffectService.
            adapters_arg.clear()

            msg = service.stage(message_send(proc.process_id, proc.attempt_id, "chan", "hi"))
            art = service.stage(artifact_publish(proc.process_id, proc.attempt_id, "bucket", "s:f", "text/plain"))
            fw = service.stage(file_write(proc.process_id, proc.attempt_id, "/tmp/file.txt", b"x"))
            gc = service.stage(git_commit(proc.process_id, proc.attempt_id, "repo", "msg", ""))

            msg_app = service.approve(msg.effect_id, msg.version)
            receipt = await service.apply(msg_app.effect_id, msg_app.version)
            assert receipt == EffectReceipt(True, "ok", "orig")

            with pytest.raises(StoreError, match="effect_not_found"):
                service.rollback("missing-effect")

            for irreversible_eff in (msg, art):
                with pytest.raises(ValueError, match="irreversible_effect"):
                    service.rollback(irreversible_eff.effect_id)

            for reversible_eff in (fw, gc):
                with pytest.raises(ValueError, match="explicit_compensating_effect_required"):
                    service.rollback(reversible_eff.effect_id)
        finally:
            store.close()

    asyncio.run(exercise())
