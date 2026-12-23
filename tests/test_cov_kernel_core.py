"""Behavioral coverage tests for core Praxis kernel modules."""

import asyncio
import hashlib
import json
import stat
from datetime import datetime, timedelta, timezone
from uuid import uuid4

import pytest

from praxis.executors.fake import FakeExecutor
from praxis.executors.features import ExecutorFeatures
from praxis.executors.outcomes import Outcome, OutcomeStatus
from praxis.executors.protocol import (
    Checkpoint,
    CheckpointResult,
    ControlResult,
    ExecutionRequest,
)
from praxis.kernel import ed25519
from praxis.kernel.authority import Authority, AuthorizationError
from praxis.kernel.capabilities import Capability, Resource, normalize_scope, scope_contains
from praxis.kernel.checkpoints import CheckpointManager
from praxis.kernel.config import load_config
from praxis.kernel.contracts import Check, Contract
from praxis.kernel.effect_service import (
    EffectPolicy,
    EffectReceipt,
    EffectService,
)
from praxis.kernel.effects import (
    Effect,
    EffectAuthority,
    EffectKind,
    EffectStatus,
    file_write,
    message_send,
)
from praxis.kernel.events import Event
from praxis.kernel.lifecycle import State, transition
from praxis.kernel.parsing import load_object, validate_json
from praxis.kernel.process import Process, ProcessRecords
from praxis.kernel.proposals import (
    MAX_PROPOSAL_BYTES,
    MAX_TOTAL_BYTES,
    EffectProposal,
    ProposalError,
    parse_proposal,
    proposals_from_files,
)
from praxis.kernel.references import Reference, ReferenceKind
from praxis.kernel.results import ProcessResult
from praxis.kernel.retry import RetryError, RetryPolicy
from praxis.kernel.runtime import Kernel, ProcessSignal
from praxis.kernel.secrets import SecretAccess
from praxis.kernel.spec import ProcessSpec, SpecError
from praxis.observability.errors import ErrorCode, RuntimeErrorRecord
from praxis.observability.redaction import RedactionPolicy
from praxis.storage.protocol import StoreConflict, StoreError
from praxis.storage.sqlite import SQLiteStore
from praxis.validators.policy import VerificationReport
from praxis.validators.protocol import CheckResult, CheckStatus
from praxis.workspaces.local import LocalWorkspaces
from praxis.workspaces.protocol import WorkspaceError
from praxis.workspaces.transaction import CanonicalDirectory


# ---------------------------------------------------------------------------
# lifecycle, retry, config, parsing, secrets, ed25519
# ---------------------------------------------------------------------------


def test_lifecycle_transition_rejects_non_state_arguments():
    with pytest.raises(TypeError, match="State values"):
        transition("pending", State.RUNNING)  # type: ignore[arg-type]
    with pytest.raises(TypeError, match="State values"):
        transition(State.PENDING, "running")  # type: ignore[arg-type]


def test_retry_policy_validates_attempts_and_backoff():
    with pytest.raises(ValueError, match="attempt limit"):
        RetryPolicy(max_attempts=0)
    with pytest.raises(ValueError, match="attempt limit"):
        RetryPolicy(max_attempts=True)  # type: ignore[arg-type]
    with pytest.raises(ValueError, match="retry backoff"):
        RetryPolicy(backoff_seconds=-0.5)
    with pytest.raises(ValueError, match="retry backoff"):
        RetryPolicy(backoff_seconds=float("inf"))
    with pytest.raises(ValueError, match="retry backoff"):
        RetryPolicy(backoff_seconds=True)  # type: ignore[arg-type]


def test_config_loads_non_numeric_environment_variables():
    cfg = load_config(environ={"PRAXIS_LOG_LEVEL": "DEBUG", "PRAXIS_STORAGE_PATH": "custom.db"})
    assert cfg.log_level == "DEBUG"
    assert cfg.storage_path == "custom.db"


def test_parsing_rejects_non_string_keys_invalid_values_and_non_string_input():
    with pytest.raises(ValueError, match="strings"):
        validate_json({1: "value"})
    with pytest.raises(ValueError, match="invalid JSON value"):
        validate_json({"bad": object()})
    with pytest.raises(ValueError, match="invalid JSON document"):
        load_object(123)  # type: ignore[arg-type]


def test_secret_access_validates_bindings_values_and_provider_failures():
    class StaticProvider:
        def __init__(self, values: dict[str, object] | None = None, fail: bool = False):
            self.values = values or {}
            self.fail = fail

        def resolve(self, name: str) -> str:
            if self.fail:
                raise RuntimeError("vault offline")
            return self.values[name]  # type: ignore[return-value]

    authority = Authority()
    authority.configure_process("p1")
    authority.issue("p1", Resource.SECRET, frozenset({"read"}), "api_key")
    redaction = RedactionPolicy()

    access = SecretAccess(StaticProvider({"api_key": "ok"}), authority, redaction)
    with pytest.raises(ValueError, match="invalid_secret_binding"):
        access.environment("p1", {"1BAD_ENV": "api_key"})
    with pytest.raises(ValueError, match="invalid_secret_binding"):
        access.environment("p1", {"GOOD_ENV": ""})

    bad_value_access = SecretAccess(StaticProvider({"api_key": "bad\x00value"}), authority, redaction)
    with pytest.raises(ValueError, match="secret_provider_unavailable"):
        bad_value_access.environment("p1", {"API_KEY": "api_key"})

    failing_access = SecretAccess(StaticProvider(fail=True), authority, redaction)
    with pytest.raises(ValueError, match="secret_provider_unavailable"):
        failing_access.environment("p1", {"API_KEY": "api_key"})


def test_ed25519_edge_cases_identity_point_decompress_and_seed_length():
    # y = 1 gives x^2 = 0: sign=0 recovers x=0, sign=1 fails recovery.
    identity_even = (1).to_bytes(32, "little")
    identity_odd = (1 | (1 << 255)).to_bytes(32, "little")
    sig = b"\x00" * 64
    assert not ed25519.verify(identity_even, b"msg", sig)
    assert not ed25519.verify(identity_odd, b"msg", sig)
    assert ed25519._decompress(b"too-short") is None
    with pytest.raises(ValueError, match="32 bytes"):
        ed25519.public_key(b"short")


# ---------------------------------------------------------------------------
# spec, contracts, results, effects, proposals
# ---------------------------------------------------------------------------


def test_process_spec_context_and_deadline_validation():
    dep = {"context_id": "ctx1", "provider": "docs", "request": {"query": "x"}}
    with pytest.raises(SpecError) as exc:
        ProcessSpec("work", "fake", context=[dep, dep])
    assert exc.value.field == "context"

    with pytest.raises(SpecError) as exc:
        ProcessSpec("work", "fake", inputs={"praxis.context": {}}, context=[dep])
    assert exc.value.field == "context"

    with pytest.raises(SpecError) as exc:
        ProcessSpec("work", "fake", deadline="2030-01-01T00:00:00")
    assert exc.value.field == "deadline"


def test_contract_and_check_validation_errors():
    with pytest.raises(ValueError, match="check identity"):
        Check("", "validator")
    with pytest.raises(ValueError, match="invalid required output"):
        Contract(required_outputs=("",))
    with pytest.raises(ValueError, match="invalid required output"):
        Contract(required_outputs=("bad\x00path",))
    with pytest.raises(ValueError, match="invalid validator check"):
        Contract(validators=("not-a-check",))  # type: ignore[arg-type]

    c1 = Check("c1", "v1")
    with pytest.raises(ValueError, match="duplicate contract identity"):
        Contract(invariants=(c1,), validators=(c1,))
    with pytest.raises(ValueError, match="duplicate contract identity"):
        Contract(required_outputs=("out.txt", "out.txt"))
    with pytest.raises(ValueError, match="invalid quorum eligibility"):
        Contract(validators=(c1,), quorum=1, quorum_checks=("missing",))
    with pytest.raises(ValueError, match="invalid quorum eligibility"):
        Contract(validators=(c1,), quorum=1, quorum_checks=("c1", "c1"))
    with pytest.raises(ValueError, match="invalid quorum threshold"):
        Contract(validators=(c1,), quorum=2, quorum_checks=("c1",))
    with pytest.raises(ValueError, match="quorum threshold required"):
        Contract(validators=(c1,), quorum=None, quorum_checks=("c1",))
    with pytest.raises(ValueError, match="invalid contract"):
        Contract.from_json("[]")
    with pytest.raises(ValueError, match="invalid contract"):
        Contract.from_json('{"required_outputs": "not-a-list"}')


def test_process_result_invariants_reject_inconsistent_fields():
    ok = Outcome(OutcomeStatus.COMPLETED, "done")
    failed = Outcome(OutcomeStatus.FAILED, "boom")
    err = RuntimeErrorRecord(ErrorCode.EXECUTOR)

    with pytest.raises(ValueError, match="terminal process identity"):
        ProcessResult("", "a1", State.FAILED, failed)
    with pytest.raises(ValueError, match="terminal process identity"):
        ProcessResult("p1", "a1", State.RUNNING, failed)
    with pytest.raises(ValueError, match="structured outcome"):
        ProcessResult("p1", "a1", State.FAILED, "bad")  # type: ignore[arg-type]
    with pytest.raises(ValueError, match="invalid result error"):
        ProcessResult("p1", "a1", State.COMPLETED, ok, error=err)
    with pytest.raises(ValueError, match="invalid result error"):
        ProcessResult("p1", "a1", State.FAILED, failed, error="bad")  # type: ignore[arg-type]

    inconsistent = VerificationReport(
        approved=True,
        snapshot_id="snap",
        results=(),
        required_failures=("check1",),
        advisory_failures=(),
        missing_outputs=(),
        quorum_passed=True,
    )
    with pytest.raises(ValueError, match="inconsistent verification report"):
        ProcessResult("p1", "a1", State.COMPLETED, ok, verification=inconsistent)

    with pytest.raises(ValueError, match="invalid conclusion"):
        ProcessResult("p1", "a1", State.FAILED, failed, conclusion=123)  # type: ignore[arg-type]

    evidence_ref = Reference("ev1", ReferenceKind.EVIDENCE, "text/plain", "p1", "a1")
    artifact_ref = Reference("art1", ReferenceKind.ARTIFACT, "text/plain", "p1", "a1")
    with pytest.raises(ValueError, match="invalid result reference kind"):
        ProcessResult("p1", "a1", State.FAILED, failed, artifacts=(evidence_ref,))
    with pytest.raises(ValueError, match="invalid result reference kind"):
        ProcessResult("p1", "a1", State.FAILED, failed, evidence=(artifact_ref,))
    with pytest.raises(ValueError, match="invalid unresolved question"):
        ProcessResult("p1", "a1", State.FAILED, failed, unresolved_questions=(123,))  # type: ignore[arg-type]
    with pytest.raises(ValueError, match="invalid result resource usage"):
        ProcessResult("p1", "a1", State.FAILED, failed, usage={"wall_milliseconds": -1})
    with pytest.raises(ValueError, match="invalid result resource usage"):
        ProcessResult("p1", "a1", State.FAILED, failed, usage={"unknown_metric": 1})


def test_effects_validation_rejects_bad_authority_kind_payload_and_file_target():
    with pytest.raises(ValueError, match="invalid effect authority"):
        EffectAuthority("filesystem", "read", "/tmp")  # type: ignore[arg-type]
    with pytest.raises(ValueError, match="invalid effect authority"):
        EffectAuthority(Resource.FILESYSTEM, "unknown", "/tmp")

    auth = EffectAuthority(Resource.EFFECT, "apply", "message:chan")
    with pytest.raises(ValueError, match="invalid effect type or status"):
        Effect("p1", "a1", "message_send", "chan", {"text": "hi"}, False, auth)  # type: ignore[arg-type]
    with pytest.raises(ValueError, match="invalid effect type or status"):
        Effect("p1", "a1", EffectKind.MESSAGE_SEND, "chan", {"text": "hi"}, False, auth, status="proposed")  # type: ignore[arg-type]
    with pytest.raises(ValueError, match="must be strings"):
        Effect("p1", "a1", EffectKind.MESSAGE_SEND, "chan", {"text": 42}, False, auth)

    wild_fs = EffectAuthority(Resource.FILESYSTEM, "write", "*")
    with pytest.raises(ValueError, match="absolute path"):
        Effect("p1", "a1", EffectKind.FILE_WRITE, "*", {"content_base64": ""}, True, wild_fs)


def test_proposals_validation_metadata_merging_and_size_limits():
    with pytest.raises(ProposalError) as exc:
        EffectProposal.from_dict({"path": "not-praxis/a.json"})
    assert exc.value.reason == "invalid_path"

    raw_msg = json.dumps({
        "schema": "praxis.effect-proposal",
        "schema_version": 1,
        "kind": "message_send",
        "target": "alerts",
        "payload": {"text": "hello", "metadata": {"priority": "high"}},
    })
    proposal = parse_proposal(".praxis/effects/01.json", raw_msg)
    effect = proposal.to_effect("p1", "a1", "snap1")
    assert effect.payload["metadata"] == {"proposal": {"priority": "high"}}

    with pytest.raises(ProposalError) as exc:
        parse_proposal(".praxis/effects/big.json", "a" * (MAX_PROPOSAL_BYTES + 1))
    assert exc.value.reason == "proposal_too_large"

    chunk = b"x" * (MAX_PROPOSAL_BYTES - 10)
    many = tuple((f".praxis/effects/{i:02d}.json", chunk) for i in range(MAX_TOTAL_BYTES // len(chunk) + 1))
    with pytest.raises(ProposalError) as exc:
        proposals_from_files(many)
    assert exc.value.reason == "proposals_too_large"


# ---------------------------------------------------------------------------
# process, capabilities, authority
# ---------------------------------------------------------------------------


def test_process_invariants_and_deserialization_checks(tmp_path):
    spec = ProcessSpec("work", "fake")
    pid = str(uuid4())
    with pytest.raises(ValueError, match="parent itself"):
        Process(spec, process_id=pid, parent_id=pid)

    proc = Process(spec)
    with pytest.raises(ValueError, match="terminal failure"):
        proc.new_attempt()

    base = json.loads(proc.to_json())

    # Empty history
    bad = dict(base, history=[])
    with pytest.raises(ValueError, match="corrupt process record"):
        Process.from_json(json.dumps(bad))

    # Naive timestamp
    bad = dict(base, history=[{**base["history"][0], "timestamp": "2030-01-01T00:00:00"}])
    with pytest.raises(ValueError, match="corrupt process record"):
        Process.from_json(json.dumps(bad))

    # Attempt change from non-terminal state
    a1 = base["attempt_id"]
    a2 = str(uuid4())
    t1 = "2030-01-01T00:00:01+00:00"
    t2 = "2030-01-01T00:00:02+00:00"
    t3 = "2030-01-01T00:00:03+00:00"
    t4 = "2030-01-01T00:00:04+00:00"
    t5 = "2030-01-01T00:00:05+00:00"
    bad = dict(
        base,
        attempt_id=a2,
        history=[
            {"state": "pending", "timestamp": t1, "attempt_id": a1},
            {"state": "pending", "timestamp": t2, "attempt_id": a2},
        ],
    )
    with pytest.raises(ValueError, match="corrupt process record"):
        Process.from_json(json.dumps(bad))

    # Reused attempt identity across retries
    bad = dict(
        base,
        attempt_id=a1,
        history=[
            {"state": "pending", "timestamp": t1, "attempt_id": a1},
            {"state": "failed", "timestamp": t2, "attempt_id": a1},
            {"state": "pending", "timestamp": t3, "attempt_id": a2},
            {"state": "failed", "timestamp": t4, "attempt_id": a2},
            {"state": "pending", "timestamp": t5, "attempt_id": a1},
        ],
    )
    with pytest.raises(ValueError, match="corrupt process record"):
        Process.from_json(json.dumps(bad))

    # Unordered timestamps
    bad = dict(
        base,
        history=[
            {"state": "pending", "timestamp": t2, "attempt_id": a1},
            {"state": "running", "timestamp": t1, "attempt_id": a1},
        ],
    )
    with pytest.raises(ValueError, match="corrupt process record"):
        Process.from_json(json.dumps(bad))

    # Top-level attempt_id mismatch
    bad = dict(base, attempt_id=a2)
    with pytest.raises(ValueError, match="corrupt process record"):
        Process.from_json(json.dumps(bad))

    # Record file identity mismatch
    records = ProcessRecords(tmp_path / "records")
    other_id = str(uuid4())
    (tmp_path / "records" / f"{other_id}.json").write_text(proc.to_json())
    with pytest.raises(ValueError, match="record identity mismatch"):
        records.load(other_id)


def test_capabilities_validation_and_scope_normalization():
    with pytest.raises(ValueError, match="unknown capability resource"):
        Capability("filesystem", frozenset({"read"}), "/tmp", "kernel", "p1")  # type: ignore[arg-type]

    cid = str(uuid4())
    with pytest.raises(ValueError, match="self-delegation"):
        Capability(Resource.EFFECT, frozenset({"stage"}), "chan", "p1", "p2", capability_id=cid, parent_id=cid)

    past = (datetime.now(timezone.utc) - timedelta(hours=1)).isoformat()
    with pytest.raises(ValueError, match="invalid capability expiration"):
        Capability(Resource.EFFECT, frozenset({"stage"}), "chan", "kernel", "p1", expires_at=past)
    with pytest.raises(ValueError, match="invalid capability expiration"):
        Capability(Resource.EFFECT, frozenset({"stage"}), "chan", "kernel", "p1", expires_at="2099-01-01T00:00:00")

    with pytest.raises(ValueError, match="invalid resource scope"):
        normalize_scope(Resource.EFFECT, "")
    assert normalize_scope(Resource.NETWORK, "127.0.0.1") == "127.0.0.1"
    with pytest.raises(ValueError, match="partial wildcard"):
        normalize_scope(Resource.EFFECT, "prefix*")
    assert not scope_contains(Resource.EFFECT, "chan", "*")


def test_authority_configuration_constraints_delegation_lineage_and_revocation():
    auth = Authority()
    auth.configure_process("p1")
    with pytest.raises(ValueError, match="already configured"):
        auth.configure_process("p1")
    with pytest.raises(ValueError, match="unknown parent"):
        auth.configure_process("p2", parent_id="missing")

    # max_bytes constraint exceeded
    auth.issue("p1", Resource.FILESYSTEM, frozenset({"write"}), "/tmp", max_bytes=10)
    decision = auth.authorize("p1", Resource.FILESYSTEM, "write", "/tmp/a", byte_count=20)
    assert not decision.allowed
    assert decision.reason == "constraint_exceeded"
    assert auth.authorize("p1", Resource.FILESYSTEM, "write", "/tmp/a", byte_count=5).allowed

    # delegate unknown capability
    auth.configure_process("c1", parent_id="p1")
    with pytest.raises(AuthorizationError, match="unknown_parent_capability"):
        auth.delegate("p1", "c1", str(uuid4()), actions=frozenset({"write"}), scope="/tmp")

    # broken_process_lineage after delegation
    parent_cap = auth.issue("p1", Resource.EFFECT, frozenset({"stage"}), "chan")
    auth.delegate("p1", "c1", parent_cap.capability_id, actions=frozenset({"stage"}), scope="chan")
    auth.parents["c1"] = "someone-else"
    broken = auth.authorize("c1", Resource.EFFECT, "stage", "chan")
    assert not broken.allowed
    assert broken.reason == "broken_process_lineage"

    # capability_lineage_cycle detection
    cycle_auth = Authority()
    cycle_auth.parents = {"a": "b", "b": "a"}
    id1, id2 = str(uuid4()), str(uuid4())
    c_a = Capability(Resource.EFFECT, frozenset({"stage"}), "chan", "b", "a", capability_id=id1, parent_id=id2)
    c_b = Capability(Resource.EFFECT, frozenset({"stage"}), "chan", "a", "b", capability_id=id2, parent_id=id1)
    cycle_auth.grants[id1] = c_a
    cycle_auth.grants[id2] = c_b
    cycled = cycle_auth.authorize("a", Resource.EFFECT, "stage", "chan")
    assert not cycled.allowed
    assert cycled.reason == "capability_lineage_cycle"

    # revoke edge cases: unknown, blank reason, idempotent repeat
    with pytest.raises(AuthorizationError, match="unknown_capability"):
        auth.revoke(str(uuid4()), actor="kernel", reason="test")
    with pytest.raises(ValueError, match="revocation reason required"):
        auth.revoke(parent_cap.capability_id, actor="kernel", reason="   ")
    auth.revoke(parent_cap.capability_id, actor="kernel", reason="first")
    event_count = len(auth.events)
    auth.revoke(parent_cap.capability_id, actor="kernel", reason="second")
    assert len(auth.events) == event_count


# ---------------------------------------------------------------------------
# checkpoints
# ---------------------------------------------------------------------------


class _ConfigurableCheckpointExecutor(FakeExecutor):
    def __init__(
        self,
        *,
        name: str = "fake",
        features: frozenset[str] = frozenset({"checkpoint", "restore"}),
        checkpoint_result: CheckpointResult | None = None,
        restore_result: ControlResult | None = None,
        restore_raises: bool = False,
    ):
        super().__init__()
        self._name = name
        self._features = features
        self._checkpoint_result = checkpoint_result
        self._restore_result = restore_result
        self._restore_raises = restore_raises

    @property
    def descriptor(self) -> ExecutorFeatures:
        return ExecutorFeatures(self._name, self._features)

    async def checkpoint(self, attempt_id: str) -> CheckpointResult:
        if self._checkpoint_result is not None:
            return self._checkpoint_result
        request = self.requests[attempt_id]
        return CheckpointResult(
            ControlResult(True, True, "saved"),
            Checkpoint(self._name, request.process_id, attempt_id, b"state"),
        )

    async def restore(self, request: ExecutionRequest, checkpoint: Checkpoint) -> ControlResult:
        if self._restore_raises:
            raise RuntimeError("restore exploded")
        if self._restore_result is not None:
            return self._restore_result
        return await self.start(request)


def test_checkpoints_capture_restore_failure_and_directory_roundtrip(tmp_path):
    async def exercise():
        store = SQLiteStore(tmp_path / "cp.db")
        try:
            provider = LocalWorkspaces(tmp_path / "ws")
            authority = Authority(execution_defaults=frozenset({"fake"}))
            proc = Process(ProcessSpec("work", "fake"))
            authority.configure_process(proc.process_id)
            store.save(proc)
            handle = provider.create(proc.process_id)
            ws_path = provider.path_for(handle, proc.process_id)
            manager = CheckpointManager(store, provider, authority)

            # Capture rejected when not running/suspended
            res = await manager.capture(proc, _ConfigurableCheckpointExecutor(), handle)
            assert not res.control.applied and res.control.reason == "process_not_running"

            proc.move(State.RUNNING)
            store.save(proc)

            # Capture unavailable when executor lacks checkpoint feature
            res = await manager.capture(proc, FakeExecutor(), handle)
            assert not res.control.supported and res.control.reason == "checkpoint_unavailable"

            # Capture unapplied from executor
            unapplied = _ConfigurableCheckpointExecutor(
                checkpoint_result=CheckpointResult(ControlResult(True, False, "busy"))
            )
            res = await manager.capture(proc, unapplied, handle)
            assert not res.control.applied and res.control.reason == "busy"

            # Capture identity mismatch (checkpoint=None when applied=True)
            mismatch = _ConfigurableCheckpointExecutor(
                checkpoint_result=CheckpointResult(ControlResult(True, True, "saved"), None)
            )
            res = await manager.capture(proc, mismatch, handle)
            assert not res.control.applied and res.control.reason == "checkpoint_identity_mismatch"

            # Restore when no checkpoint exists
            rest = await manager.restore(proc, _ConfigurableCheckpointExecutor(), handle)
            assert not rest.applied and rest.reason == "checkpoint_not_found"

            # Capture with nested directory + file
            (ws_path / "sub").mkdir()
            (ws_path / "sub" / "nested.txt").write_bytes(b"v1")
            executor = _ConfigurableCheckpointExecutor()
            req = ExecutionRequest(proc.process_id, proc.attempt_id, proc.spec, handle.workspace_id, ws_path)
            await executor.start(req)
            assert (await manager.capture(proc, executor, handle)).control.applied

            # Restore with incompatible executor name
            wrong_exec = _ConfigurableCheckpointExecutor(name="other")
            rest = await manager.restore(proc, wrong_exec, handle)
            assert not rest.applied and rest.reason == "incompatible_checkpoint"

            # Modify workspace including an extra directory (to cover rmtree during restore)
            (ws_path / "extra_dir").mkdir()
            (ws_path / "extra_dir" / "temp.txt").write_bytes(b"later")
            (ws_path / "sub" / "nested.txt").write_bytes(b"v2")

            # Restore rejected by executor -> rolls workspace back to baseline (v2)
            rejecting = _ConfigurableCheckpointExecutor(restore_result=ControlResult(True, False, "rejected"))
            rest = await manager.restore(proc, rejecting, handle)
            assert not rest.applied and rest.reason == "rejected"
            assert (ws_path / "sub" / "nested.txt").read_bytes() == b"v2"
            assert (ws_path / "extra_dir" / "temp.txt").read_bytes() == b"later"

            # Restore raising exception -> rolls workspace back to baseline (v2)
            crashing = _ConfigurableCheckpointExecutor(restore_raises=True)
            rest = await manager.restore(proc, crashing, handle)
            assert not rest.applied and rest.reason == "checkpoint_restore_error"
            assert (ws_path / "sub" / "nested.txt").read_bytes() == b"v2"

            # Successful restore removes extra_dir and restores sub/nested.txt to v1
            assert (await manager.restore(proc, _ConfigurableCheckpointExecutor(), handle)).applied
            assert not (ws_path / "extra_dir").exists()
            assert (ws_path / "sub" / "nested.txt").read_bytes() == b"v1"
        finally:
            store.close()

    asyncio.run(exercise())


def test_restore_workspace_rejects_invalid_and_corrupt_snapshots(tmp_path):
    store = SQLiteStore(tmp_path / "cp_corrupt.db")
    try:
        provider = LocalWorkspaces(tmp_path / "ws")
        authority = Authority()
        proc = Process(ProcessSpec("work", "fake"))
        handle = provider.create(proc.process_id)
        ws_path = provider.path_for(handle, proc.process_id)
        (ws_path / "a.txt").write_bytes(b"hello")
        snap = provider.snapshot(handle)
        manager = CheckpointManager(store, provider, authority)

        # Invalid snapshot id
        with pytest.raises(WorkspaceError, match="invalid snapshot identity"):
            manager.restore_workspace(handle, "not-a-sha")

        # Corrupt manifest bytes
        manifest_path = provider.root / "snapshots" / snap.snapshot_id
        original_manifest = manifest_path.read_bytes()
        manifest_path.write_bytes(b"tampered")
        with pytest.raises(WorkspaceError, match="corrupt snapshot manifest"):
            manager.restore_workspace(handle, snap.snapshot_id)
        manifest_path.write_bytes(original_manifest)

        # Escaped snapshot path inside a validly hashed manifest
        escaped_manifest = json.dumps([["../evil.txt", "0" * 64]]).encode()
        escaped_id = hashlib.sha256(escaped_manifest).hexdigest()
        (provider.root / "snapshots" / escaped_id).write_bytes(escaped_manifest)
        with pytest.raises(WorkspaceError, match="escaped snapshot path"):
            manager.restore_workspace(handle, escaped_id)

        # Invalid blob digest inside a validly hashed manifest
        bad_digest_manifest = json.dumps([["good.txt", "not-hex"]]).encode()
        bad_digest_id = hashlib.sha256(bad_digest_manifest).hexdigest()
        (provider.root / "snapshots" / bad_digest_id).write_bytes(bad_digest_manifest)
        with pytest.raises(WorkspaceError, match="invalid blob identity"):
            manager.restore_workspace(handle, bad_digest_id)

        # Corrupt blob content
        _, blob_digest = snap.files[0]
        blob_path = provider.root / "blobs" / blob_digest
        blob_path.write_bytes(b"corrupted-blob")
        with pytest.raises(WorkspaceError, match="corrupt snapshot blob"):
            manager.restore_workspace(handle, snap.snapshot_id)
    finally:
        store.close()


# ---------------------------------------------------------------------------
# effect_service
# ---------------------------------------------------------------------------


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
                    # Simulate a concurrent approval updating the DB row first
                    with store._transaction() as conn:
                        conn.execute("UPDATE effects SET version=version+1 WHERE id=?", (effect.effect_id,))
                    return True

            raced = service.stage(message_send(proc.process_id, proc.attempt_id, "channel", "race"))
            raced_service = EffectService(store, authority, approvers=RacingApprover())
            with pytest.raises(StoreConflict, match="stale_approval"):
                raced_service.resolve_approval(raced.effect_id, raced.version, True, actor="human-alice", reason="ok")

            # _move stale version checks (in-memory and DB CAS)
            with pytest.raises(StoreConflict, match="stale_effect_version"):
                service._move(staged, staged.version + 5, EffectStatus.APPROVED)
            service.approve(staged.effect_id, staged.version, reason="ok")
            with pytest.raises(StoreConflict, match="stale_effect_version"):
                service._move(staged, staged.version, EffectStatus.APPROVED)

            # candidate.isolated followed by candidate.released allows apply
            store.save(proc, (
                Event(proc.process_id, "candidate.isolated", {"group_id": "g"}),
                Event(proc.process_id, "candidate.released", {"group_id": "g"}),
            ))
            approved_staged = service.load(staged.effect_id)
            receipt = await service.apply(approved_staged.effect_id, approved_staged.version)
            assert receipt.applied

            # approval_missing when effect is APPROVED in DB without approval row
            tampered = service.stage(message_send(proc.process_id, proc.attempt_id, "channel", "tampered"))
            approved_tampered = tampered.move(EffectStatus.APPROVED)
            with store._transaction() as conn:
                conn.execute(
                    "UPDATE effects SET version=?, body=? WHERE id=?",
                    (approved_tampered.version, approved_tampered.to_json(), tampered.effect_id),
                )
            res = await service.apply(approved_tampered.effect_id, approved_tampered.version)
            assert not res.applied and res.reason == "approval_missing"

            # effect_adapter_unavailable + rollback on reversible effect
            fw = service.stage(file_write(proc.process_id, proc.attempt_id, "/tmp/out.txt", b"data"))
            fw_approved = service.approve(fw.effect_id, fw.version, reason="ok")
            res = await service.apply(fw_approved.effect_id, fw_approved.version)
            assert not res.applied and res.reason == "effect_adapter_unavailable"
            with pytest.raises(ValueError, match="explicit_compensating_effect_required"):
                service.rollback(fw.effect_id)

            # _finish CAS conflict when DB version changed while adapter was applying
            class ConcurrentFinishAdapter:
                async def apply(self, effect: Effect) -> EffectReceipt:
                    with store._transaction() as conn:
                        conn.execute("UPDATE effects SET version=version+1 WHERE id=?", (effect.effect_id,))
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


# ---------------------------------------------------------------------------
# runtime (Kernel)
# ---------------------------------------------------------------------------


def test_runtime_lifecycle_guards_budgets_signals_cancel_and_join(tmp_path):
    class HangingExecutor(FakeExecutor):
        def __init__(self, *, features: frozenset[str] = frozenset({"cancel", "signal", "resource_reporting"})):
            super().__init__()
            self._features = features
            self.release = asyncio.Event()
            self.signals: list[str] = []

        @property
        def descriptor(self) -> ExecutorFeatures:
            return ExecutorFeatures("hang", self._features)

        async def signal(self, attempt_id: str, signal: str) -> ControlResult:
            self.signals.append(signal)
            return ControlResult(True, True, signal)

        async def cancel(self, attempt_id: str) -> ControlResult:
            self.release.set()
            return ControlResult(True, True, "cancelled")

        async def collect_result(self, attempt_id: str) -> Outcome:
            await self.release.wait()
            return Outcome(OutcomeStatus.CANCELLED, "cancelled")

    class WallExhaustingOnStartExecutor(FakeExecutor):
        def __init__(self, kernel_ref: list[Kernel]):
            super().__init__()
            self.kernel_ref = kernel_ref
            self.cancelled = False

        @property
        def descriptor(self) -> ExecutorFeatures:
            return ExecutorFeatures("exhaust", frozenset({"cancel"}))

        async def start(self, request: ExecutionRequest) -> ControlResult:
            res = await super().start(request)
            # Exhaust remaining wall budget during start so remaining == 0 before wait_for
            self.kernel_ref[0].usage.record(
                request.process_id, request.attempt_id, "pre-wall", {"wall_milliseconds": 5000}
            )
            return res

        async def cancel(self, attempt_id: str) -> ControlResult:
            self.cancelled = True
            return ControlResult(True, True, "cancelled")

    class CrashingStartExecutor(FakeExecutor):
        async def start(self, request: ExecutionRequest) -> ControlResult:
            raise RuntimeError("executor crashed on start")

    async def exercise():
        kernel_ref: list[Kernel] = []
        hang = HangingExecutor()
        exhaust = WallExhaustingOnStartExecutor(kernel_ref)
        crash = CrashingStartExecutor()
        auth = Authority(execution_defaults=frozenset({"ok", "hang", "exhaust", "crash", "noreport"}))
        kernel = Kernel(
            ProcessRecords(tmp_path / "rec"),
            LocalWorkspaces(tmp_path / "ws"),
            {"ok": FakeExecutor(), "hang": hang, "exhaust": exhaust, "crash": crash, "noreport": FakeExecutor()},
            authority=auth,
        )
        kernel_ref.append(kernel)

        # Terminal parent cannot spawn; double start rejected
        parent = kernel.create(ProcessSpec("parent", "ok"))
        kernel.start(parent.process_id)
        with pytest.raises(ValueError, match="already started"):
            kernel.start(parent.process_id)
        await kernel.tasks[parent.process_id]
        with pytest.raises(ValueError, match="terminal parent"):
            kernel.create(ProcessSpec("child", "ok"), parent_id=parent.process_id)

        # Non-wall budget without resource_reporting feature
        budget_proc = kernel.create(ProcessSpec("budget", "noreport", budget={"tokens": 100}))
        kernel.start(budget_proc.process_id)
        out = await kernel.tasks[budget_proc.process_id]
        assert out.status == OutcomeStatus.UNAVAILABLE and out.reason == "budget_measurement_unavailable"

        # Remaining wall budget hits 0 right after start()
        ex_proc = kernel.create(ProcessSpec("exhaust", "exhaust", budget={"wall_milliseconds": 5000}))
        kernel.start(ex_proc.process_id)
        out = await kernel.tasks[ex_proc.process_id]
        assert out.status == OutcomeStatus.BUDGET_EXHAUSTED and exhaust.cancelled

        # Unexpected exception during executor.start()
        cr_proc = kernel.create(ProcessSpec("crash", "crash"))
        kernel.start(cr_proc.process_id)
        out = await kernel.tasks[cr_proc.process_id]
        assert out.status == OutcomeStatus.FAILED and out.reason == "executor_error"

        # join validation: duplicate child & unstarted child
        sup = kernel.create(ProcessSpec("sup", "hang"))
        unstarted = kernel.create(ProcessSpec("c", "ok"), parent_id=sup.process_id)
        with pytest.raises(ValueError, match="duplicate child"):
            await kernel.join(sup.process_id, [unstarted.process_id, unstarted.process_id])
        with pytest.raises(ValueError, match="not started"):
            await kernel.join(sup.process_id, [unstarted.process_id])

        # signal validation: non-ProcessSignal, unstarted process, denied control, INTERRUPT signal
        with pytest.raises(ValueError, match="typed process signal"):
            await kernel.signal(sup.process_id, "suspend")  # type: ignore[arg-type]
        sig_unstarted = await kernel.signal(unstarted.process_id, ProcessSignal.SUSPEND)
        assert not sig_unstarted.applied and sig_unstarted.reason == "invalid_process_state"

        # cancel validation: non-CancellationPolicy
        with pytest.raises(ValueError, match="typed cancellation policy"):
            await kernel.cancel(sup.process_id, "self")  # type: ignore[arg-type]

        # Start hanging process, send INTERRUPT (applied, no state transition), report usage
        kernel.start(sup.process_id)
        await kernel.started[sup.process_id].wait()
        sig_int = await kernel.signal(sup.process_id, ProcessSignal.INTERRUPT)
        assert sig_int.applied and sup.state == State.RUNNING

        # report_usage: inactive attempt fails, first report checks budget, duplicate id is idempotent
        with pytest.raises(ValueError, match="inactive attempt"):
            kernel.report_usage(sup.process_id, "wrong-attempt", "u1", {"tokens": 5})
        kernel.report_usage(sup.process_id, sup.attempt_id, "u1", {"tokens": 5})
        kernel.report_usage(sup.process_id, sup.attempt_id, "u1", {"tokens": 5})
        assert kernel.usage.total(sup.process_id)["tokens"] == 5

        # Revoke control capability -> signal and cancel return denied ControlResult
        for cap in list(auth.view(sup.process_id)):
            if cap.resource == Resource.EXECUTOR:
                auth.revoke(cap.capability_id, actor="kernel", reason="test")
        denied_sig = await kernel.signal(sup.process_id, ProcessSignal.SUSPEND)
        assert not denied_sig.applied and denied_sig.reason == "capability_revoked"
        denied_cancel = await kernel.cancel(sup.process_id)
        assert not denied_cancel[sup.process_id].applied and denied_cancel[sup.process_id].reason == "capability_revoked"

        # Re-grant control and finish hanging process cleanly
        auth.issue(sup.process_id, Resource.EXECUTOR, frozenset({"control"}), "hang")
        await kernel.cancel(sup.process_id)
        assert sup.state == State.CANCELLED

        # report_usage on terminal process raises
        with pytest.raises(ValueError, match="inactive attempt"):
            kernel.report_usage(sup.process_id, sup.attempt_id, "u2", {"tokens": 1})

    asyncio.run(exercise())


def test_runtime_commit_guard_verification_errors_proposals_and_context(tmp_path):
    class GuardedExecutor(FakeExecutor):
        def __init__(self, *, allow_commit: bool = True, files: dict[str, bytes] | None = None):
            super().__init__()
            self.allow_commit = allow_commit
            self.files = files or {}

        async def start(self, request: ExecutionRequest) -> ControlResult:
            for rel, content in self.files.items():
                target = request.workspace_path / rel
                target.parent.mkdir(parents=True, exist_ok=True)
                target.write_bytes(content)
            return await super().start(request)

        def commit_allowed(self, attempt_id: str) -> bool:
            return self.allow_commit

    class BadIdValidator:
        async def validate(self, source, check):
            return CheckResult("wrong_id", CheckStatus.PASS, "ok")

    class FailingContextProvider:
        async def query(self, request):
            raise RuntimeError("context down")

    class FailingSink:
        def propose(self, process_id: str, effects: tuple[Effect, ...]) -> None:
            raise RuntimeError("sink offline")

    async def exercise():
        ws = LocalWorkspaces(tmp_path / "ws")
        decides = {"required_outputs": ["out.txt"]}  # proposals leave a process only when its contract decides

        # 1. CommitGuard denies commit -> PARTIAL / remote_generation_fenced
        auth = Authority(execution_defaults=frozenset({"fenced", "ok", "bad_prop", "bad_mem", "good_prop", "corrupt"}))
        kernel = Kernel(
            ProcessRecords(tmp_path / "rec1"),
            ws,
            {
                "fenced": GuardedExecutor(allow_commit=False),
                "ok": GuardedExecutor(files={"out.txt": b"data"}),
                "bad_prop": GuardedExecutor(files={
                    ".praxis/effects/01.json": json.dumps({
                        "schema": "praxis.effect-proposal",
                        "schema_version": 1,
                        "kind": "message_send",
                        "target": "bad*wildcard",
                        "payload": {"text": "hi"},
                    }).encode(),
                }),
                "bad_mem": GuardedExecutor(files={
                    ".praxis/memory/01.json": b"not-valid-json",
                }),
                "good_prop": GuardedExecutor(files={
                "out.txt": b"data",
                    ".praxis/effects/01.json": json.dumps({
                        "schema": "praxis.effect-proposal",
                        "schema_version": 1,
                        "kind": "message_send",
                        "target": "alerts",
                        "payload": {"text": "hello"},
                    }).encode(),
                }),
                "corrupt": GuardedExecutor(files={"payload.txt": b"tamper-me"}),
            },
            authority=auth,
            validators={"bad_id": BadIdValidator()},
            context_providers={"failing": FailingContextProvider()},
            proposal_sink=None,
        )

        # CommitGuard fencing
        p_fenced = kernel.create(ProcessSpec("fenced", "fenced"))
        kernel.start(p_fenced.process_id)
        out = await kernel.tasks[p_fenced.process_id]
        assert out.status == OutcomeStatus.PARTIAL and out.reason == "remote_generation_fenced"

        # Commit error with canonical transaction -> rollback on exception (missing workspace:commit capability)
        canon_dir = tmp_path / "canonical"
        canon_dir.mkdir()
        canonical = CanonicalDirectory(canon_dir)
        p_commit_err = kernel.create(ProcessSpec("commit-err", "ok", contract={"required_outputs": ["out.txt"]}), canonical=canonical)
        auth.issue(p_commit_err.process_id, Resource.FILESYSTEM, frozenset({"read"}), str(canon_dir))
        kernel.start(p_commit_err.process_id)
        out = await kernel.tasks[p_commit_err.process_id]
        assert out.status == OutcomeStatus.FAILED and out.reason == "verification_or_commit_error"
        assert any(e.type == "workspace.rolled_back" for e in kernel.events if e.process_id == p_commit_err.process_id)

        # Corrupt verification blob -> exception in _verify with transaction is None
        blobs_dir = ws.root / "blobs"
        blobs_dir.mkdir(exist_ok=True, mode=0o700)
        # Pre-seed blob for mode 0o644 (or actual umask file mode) by creating a temp file to detect default mode
        probe = tmp_path / "probe.txt"
        probe.write_bytes(b"tamper-me")
        mode = stat.S_IMODE(probe.lstat().st_mode)
        expected_blob = str(mode).encode() + b"\ntamper-me"
        digest = hashlib.sha256(expected_blob).hexdigest()
        (blobs_dir / digest).write_bytes(b"corrupted-contents")

        p_corrupt = kernel.create(ProcessSpec("corrupt", "corrupt"))
        kernel.start(p_corrupt.process_id)
        out = await kernel.tasks[p_corrupt.process_id]
        assert out.status == OutcomeStatus.FAILED and out.reason == "verification_or_commit_error"

        # Missing destroy capability leaves workspace in place
        p_nodestroy = kernel.create(ProcessSpec("nodestroy", "ok"))
        for cap in list(auth.view(p_nodestroy.process_id)):
            if cap.resource == Resource.WORKSPACE:
                auth.revoke(cap.capability_id, actor="kernel", reason="strip destroy")
        auth.issue(p_nodestroy.process_id, Resource.WORKSPACE, frozenset({"create", "inspect", "snapshot"}), p_nodestroy.process_id)
        kernel.start(p_nodestroy.process_id)
        await kernel.tasks[p_nodestroy.process_id]
        assert ws.path_for(kernel.handles[p_nodestroy.process_id], p_nodestroy.process_id).exists()

        # Missing validator & validator check_id mismatch
        p_val = kernel.create(ProcessSpec(
            "val", "ok",
            contract={
                "validators": [
                    {"check_id": "c_missing", "validator": "nonexistent", "required": False},
                    {"check_id": "c_mismatch", "validator": "bad_id", "required": False},
                ],
            },
        ))
        kernel.start(p_val.process_id)
        await kernel.tasks[p_val.process_id]
        report = kernel.verification[p_val.process_id]
        statuses = {r.check_id: (r.status, r.reason) for r in report.results}
        assert statuses["c_missing"] == (CheckStatus.UNAVAILABLE, "validator_unavailable")
        assert statuses["c_mismatch"] == (CheckStatus.ERROR, "validator_error")

        # Proposal ValueError (wildcard in target) -> effects.proposals_rejected
        p_bad_prop = kernel.create(ProcessSpec("bad-prop", "bad_prop"))
        kernel.start(p_bad_prop.process_id)
        await kernel.tasks[p_bad_prop.process_id]
        assert any(
            e.type == "effects.proposals_rejected" and e.payload["reason"] == "invalid_effect"
            for e in kernel.events if e.process_id == p_bad_prop.process_id
        )

        # Invalid memory proposal -> memory.proposals_rejected
        p_bad_mem = kernel.create(ProcessSpec("bad-mem", "bad_mem"))
        kernel.start(p_bad_mem.process_id)
        await kernel.tasks[p_bad_mem.process_id]
        assert any(
            e.type == "memory.proposals_rejected"
            for e in kernel.events if e.process_id == p_bad_mem.process_id
        )

        # Valid effect proposal with proposal_sink=None -> journaled, proposals() returns it
        p_good = kernel.create(ProcessSpec("good-prop", "good_prop", contract=decides))
        kernel.start(p_good.process_id)
        await kernel.tasks[p_good.process_id]
        # Add an orphan/mismatched effects.proposed event to cover proposals() filtering branch
        kernel.events.append(Event(str(uuid4()), "effects.proposed", {"attempt_id": "x", "effects": []}))
        found = dict(kernel.proposals())
        assert p_good.process_id in found and len(found[p_good.process_id]) == 1

        # Optional context: missing provider + failing provider
        p_ctx = kernel.create(ProcessSpec(
            "ctx", "ok",
            context=[
                {"context_id": "missing_ctx", "provider": "absent", "request": {"query": "a"}, "required": False},
                {"context_id": "failing_ctx", "provider": "failing", "request": {"query": "b"}, "required": False},
            ],
        ))
        kernel.start(p_ctx.process_id)
        out = await kernel.tasks[p_ctx.process_id]
        assert out.status == OutcomeStatus.COMPLETED
        ctx_events = [e for e in kernel.events if e.process_id == p_ctx.process_id and e.type == "context.resolved"]
        reasons = {e.payload["context_id"]: e.payload["response"]["reason"] for e in ctx_events}
        assert reasons["missing_ctx"] == "provider_not_found"
        assert reasons["failing_ctx"] == "context_provider_error"

        # Proposal sink raising exception -> effects.staging_failed
        kernel_sink = Kernel(
            ProcessRecords(tmp_path / "rec2"),
            LocalWorkspaces(tmp_path / "ws2"),
            {"good_prop": GuardedExecutor(files={
                "out.txt": b"data",
                ".praxis/effects/01.json": json.dumps({
                    "schema": "praxis.effect-proposal",
                    "schema_version": 1,
                    "kind": "message_send",
                    "target": "alerts",
                    "payload": {"text": "hello"},
                }).encode(),
            })},
            authority=Authority(execution_defaults=frozenset({"good_prop"})),
            proposal_sink=FailingSink(),
        )
        p_sink = kernel_sink.create(ProcessSpec("sink", "good_prop", contract=decides))
        kernel_sink.start(p_sink.process_id)
        await kernel_sink.tasks[p_sink.process_id]
        assert any(e.type == "effects.staging_failed" for e in kernel_sink.events if e.process_id == p_sink.process_id)

    asyncio.run(exercise())


def test_runtime_retry_and_recovery_edge_cases(tmp_path):
    async def exercise():
        # 1. Retry error cases + family expansion + remote dispatch pending + backoff
        auth = Authority(execution_defaults=frozenset({"ok", "fail_nonretry", "fail_retry"}))
        store = SQLiteStore(tmp_path / "retry.db")
        try:
            kernel = Kernel(
                store,
                LocalWorkspaces(tmp_path / "ws_retry"),
                {
                    "ok": FakeExecutor(),
                    "fail_nonretry": FakeExecutor(Outcome(OutcomeStatus.FAILED, "logic_error", retryable=False)),
                    "fail_retry": FakeExecutor(Outcome(OutcomeStatus.FAILED, "executor_error", retryable=True)),
                },
                authority=auth,
            )

            # Retry on non-failed process -> process_not_failed
            p_ok = kernel.create(ProcessSpec("ok", "ok"))
            kernel.start(p_ok.process_id)
            await kernel.tasks[p_ok.process_id]
            with pytest.raises(RetryError, match="process_not_failed"):
                await kernel.retry(p_ok.process_id, RetryPolicy())

            # Retry on non-retryable failure -> outcome_not_retryable
            p_non = kernel.create(ProcessSpec("non", "fail_nonretry"))
            kernel.start(p_non.process_id)
            await kernel.tasks[p_non.process_id]
            with pytest.raises(RetryError, match="outcome_not_retryable"):
                await kernel.retry(p_non.process_id, RetryPolicy())

            # Retry with child in family & pending remote dispatch -> unsafe_remote_replay
            p_parent = kernel.create(ProcessSpec("parent", "fail_retry"))
            child = kernel.create(ProcessSpec("child", "ok"), parent_id=p_parent.process_id)
            kernel.start(p_parent.process_id)
            await kernel.tasks[p_parent.process_id]
            store.save(child, (Event(child.process_id, "worker.dispatch_pending", {"attempt_id": child.attempt_id}, parent_id=p_parent.process_id),))
            with pytest.raises(RetryError, match="unsafe_remote_replay"):
                await kernel.retry(p_parent.process_id, RetryPolicy())

            # Mark remote dispatch fenced and retry with small backoff
            store.save(child, (Event(child.process_id, "worker.execution_fenced", {"attempt_id": child.attempt_id}, parent_id=p_parent.process_id),))
            new_attempt = await kernel.retry(p_parent.process_id, RetryPolicy(backoff_seconds=0.001), start=False)
            assert new_attempt == p_parent.attempt_id

            # recover_records while tasks exist raises
            with pytest.raises(ValueError, match="running work"):
                kernel.recover_records()
        finally:
            store.close()

        # 2. recover_records requires ProcessStore
        non_store_kernel = Kernel(ProcessRecords(tmp_path / "rec"), LocalWorkspaces(tmp_path / "ws_rec"), {})
        with pytest.raises(ValueError, match="process store"):
            non_store_kernel.recover_records()

        # 3. recover_records: non-string capability payload, capability.revoked,
        #    and abandoned staged transactions (process_not_completed & verification_unavailable)
        store2 = SQLiteStore(tmp_path / "recover.db")
        try:
            p_incomp = Process(ProcessSpec("incomp", "ok"))
            p_unver = Process(ProcessSpec("unver", "ok"))
            p_unver.move(State.RUNNING)
            p_unver.move(State.COMPLETED)

            cap_id = str(uuid4())
            store2.save(p_incomp, (
                Event(p_incomp.process_id, "capability.issued", {"capability": 123}),
                Event(p_incomp.process_id, "capability.revoked", {"capability_id": cap_id}),
                Event(p_incomp.process_id, "transaction.staged", {
                    "workspace_id": str(uuid4()),
                    "snapshot_id": "a" * 64,
                    "baseline_snapshot_id": "b" * 64,
                    "baseline_revision": "rev0",
                    "canonical_root": str(tmp_path / "missing_canon"),
                    "attempt_id": p_incomp.attempt_id,
                }),
            ))
            store2.save(p_unver, (
                Event(p_unver.process_id, "transaction.staged", {
                    "workspace_id": str(uuid4()),
                    "snapshot_id": "c" * 64,
                    "baseline_snapshot_id": "d" * 64,
                    "baseline_revision": "rev0",
                    "canonical_root": str(tmp_path / "missing_canon"),
                    "attempt_id": p_unver.attempt_id,
                }),
            ))

            recovered = Kernel(store2, LocalWorkspaces(tmp_path / "ws_recover"), {})
            recovered.recover_records()
            assert cap_id in recovered.authority.revoked
            assert recovered.abandoned_transactions[p_incomp.process_id] == "process_not_completed"
            assert recovered.abandoned_transactions[p_unver.process_id] == "verification_unavailable"
        finally:
            store2.close()

        # 4. recover_records rejects corrupt capability provenance (recipient != event.process_id)
        store3 = SQLiteStore(tmp_path / "corrupt_cap.db")
        try:
            p = Process(ProcessSpec("p", "ok"))
            forged_cap = Capability(Resource.EFFECT, frozenset({"stage"}), "chan", "kernel", "different-process")
            store3.save(p, (Event(p.process_id, "capability.issued", {"capability": forged_cap.to_json()}),))
            k3 = Kernel(store3, LocalWorkspaces(tmp_path / "ws_corrupt_cap"), {})
            with pytest.raises(ValueError, match="corrupt capability provenance"):
                k3.recover_records()
        finally:
            store3.close()

    asyncio.run(exercise())
