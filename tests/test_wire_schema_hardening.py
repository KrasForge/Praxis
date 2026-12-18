"""Issue #324: closed JSON wire schemas, pre-mutation validation and a strict Noesis validator."""

import asyncio
import json
import os
from pathlib import Path

import pytest

from praxis.api.asgi import Application
from praxis.api.service import ControlPlane
from praxis.kernel.contracts import Check
from praxis.kernel.effects import EffectKind
from praxis.kernel.proposals import EffectProposal, ProposalError, published
from praxis.kernel.spec import ProcessSpec
from praxis.remote.asgi import WorkerApplication
from praxis.remote.heartbeat import RegistryRPC
from praxis.validators.noesis import NoesisBundleValidator, bundle_errors
from praxis.validators.protocol import CheckResult, CheckStatus, ValidationInput

from test_cov_api_remote import _asgi_request, _make_kernel, _trusted_hooks
from test_noesis_validator import answer, bundle, validate


def body(raw: bytes):
    return [{"type": "http.request", "body": raw}]


def response(sent):
    return sent[0]["status"], json.loads(sent[1]["body"])


@pytest.mark.parametrize("raw", [
    b'{"operation": "cancel", "operation": "retry"}',
    b'{"attempt_id": NaN}',
    b'{"attempt_id": Infinity}',
    b'{"attempt_id": -Infinity}',
])
def test_api_rejects_duplicate_keys_and_non_finite_numbers(tmp_path, raw):
    async def go():
        kernel = _make_kernel(tmp_path)
        proc = kernel.create(ProcessSpec("t", "fake"))
        app = Application(ControlPlane(kernel), _trusted_hooks())
        before = len(kernel.events)
        status, resp = response(await _asgi_request(app, "POST", f"/v1/processes/{proc.process_id}/control", body(raw)))
        assert (status, resp["error"]["code"]) == (422, "invalid_request")
        assert len(kernel.events) == before
    asyncio.run(go())


def test_unknown_fields_and_bad_reasons_are_rejected_before_any_mutation(tmp_path):
    async def go():
        kernel = _make_kernel(tmp_path)
        proc = kernel.create(ProcessSpec("t", "fake"))
        app = Application(ControlPlane(kernel), _trusted_hooks())
        path = f"/v1/processes/{proc.process_id}/control"
        before = len(kernel.events)
        cancel = {"operation": "cancel", "attempt_id": proc.attempt_id}
        for data, code in (({**cancel, "surprise": 1}, "unknown_request_field"),
                           ({**cancel, "reason": ""}, "invalid_reason"),
                           ({**cancel, "reason": 7}, "invalid_reason")):
            status, resp = response(await _asgi_request(app, "POST", path, body(json.dumps(data).encode())))
            assert (status, resp["error"]["code"]) == (422, code)
        # Nothing ran and nothing was recorded: the process is still pending.
        assert proc.state.value == "pending" and len(kernel.events) == before
        status, resp = response(await _asgi_request(app, "POST", path, body(json.dumps({**cancel, "reason": "operator"}).encode())))
        assert status == 200 and proc.state.value == "cancelled"
        audit = [e for e in kernel.events if e.type == "api.action"]
        assert audit and audit[-1].payload["reason"] == "operator"
    asyncio.run(go())


def test_worker_rpc_rejects_duplicates_non_finite_and_unknown_fields():
    class Recorder:
        def __init__(self):
            self.calls = []

        async def rpc(self, data, credential):
            self.calls.append(data)
            return {"ok": True}

    async def go():
        node = Recorder()
        app = WorkerApplication(node)
        for raw in (b'{"operation":"poll","operation":"cancel"}', b'{"operation":"poll","after":NaN}'):
            status, resp = response(await _asgi_request(app, "POST", "/v1/worker", body(raw),
                                                        headers=((b"authorization", b"Bearer t"),)))
            assert (status, resp) == (422, {"error": {"code": "invalid_worker_request"}})
        assert node.calls == []
    asyncio.run(go())


def test_registry_rpc_rejects_unknown_fields():
    rpc = RegistryRPC.__new__(RegistryRPC)
    with pytest.raises(ValueError, match="unknown_worker_field"):
        asyncio.run(rpc.rpc({"operation": "register", "worker_id": "w", "incarnation": "i",
                             "protocol_version": 1, "admin": True}, "Bearer x"))


@pytest.mark.parametrize("status", ["unknown", "", None, "COMPLETE"])
def test_unrecognised_completeness_status_fails_closed(status):
    doc = answer()
    doc = bundle(doc["objects"], status=status)
    assert any("completeness" in issue for issue in bundle_errors(doc))


@pytest.mark.parametrize("verdict", ["unverifiable", "partial", "uncited", ""])
def test_contradicted_statements_must_say_so(verdict):
    errors = bundle_errors(answer(verdict=verdict, contradicting=["evidence:other"]), allow_partial=True)
    assert any("contradicted" in issue for issue in errors)
    assert not any("contradicted" in e for e in bundle_errors(answer(verdict="contradicted", contradicting=["x"])))


def test_non_json_and_malformed_referenced_files_do_not_crash():
    record = {"statement": "s", "status": "unverifiable", "bundle_path": "evidence.bundle.json"}
    for broken in (b"\xff\xfe not utf8", b"[" * 100_000, b'{"contract": NaN}', b'{"contract":"noesis-evidence-bundle-v1","objects":[{"no":"id"}]}'):
        result = validate({".praxis/evidence/claim.json": record, "evidence.bundle.json": broken},
                          bundles=[], require_bundle=False)
        assert result.status is CheckStatus.FAIL and result.reason == "noesis_evidence_rejected"
    result = validate({".praxis/evidence/claim.json": b"\xff", "x.bundle.json": answer()})
    assert result.status is CheckStatus.FAIL


def test_leading_dash_bundle_names_cannot_become_verifier_options():
    seen = []

    class Command:
        async def validate(self, source, check):
            seen.append(check.parameters["argv"])
            return CheckResult(check.check_id, CheckStatus.PASS, "exit_zero", "", "", 0)

    source = ValidationInput("p", "a", "s", (("-rf.bundle.json", json.dumps(answer()).encode()),))
    check = Check("e", "noesis-bundle", parameters={"verify_argv": ["noesis", "verify", "{bundle}"]})
    result = asyncio.run(NoesisBundleValidator(Command()).validate(source, check))
    assert result.status is CheckStatus.PASS
    assert seen == [["noesis", "verify", "./-rf.bundle.json"]]


def test_external_kind_is_never_routed_into_artifact_publication():
    proposal = EffectProposal(".praxis/effects/x.json", EffectKind.EXTERNAL, "t", {"artifact_path": "a", "media_type": "m"})
    with pytest.raises(ProposalError, match="kind_not_proposable"):
        proposal.to_effect("p", "a", "s", {"a": b"x"})


def test_reserved_praxis_path_is_never_published_in_any_form(tmp_path):
    assert not published(".praxis") and not published(".praxis/") and not published(".praxis/x")
    assert published(".praxisx") and published("dir/.praxis")


def test_canonical_commit_strips_a_reserved_regular_file(tmp_path):
    from praxis.validators.policy import VerificationReport
    from praxis.workspaces.local import LocalWorkspaces
    from praxis.workspaces.transaction import CanonicalDirectory, WorkspaceTransaction

    provider = LocalWorkspaces(tmp_path / "ws")
    canonical = CanonicalDirectory(tmp_path / "canonical")
    handle = provider.create("p", retain=True)
    tx = WorkspaceTransaction(provider, handle, canonical)
    ws = provider.path_for(handle, "p")
    (ws / "out").write_text("data")
    (ws / ".praxis").write_text("not for publication")
    snap = provider.snapshot(handle)
    report = VerificationReport(snap.snapshot_id, True, (), (), (), (), True)
    tx.commit(report)
    published_tree = Path(canonical.path)
    assert (published_tree / "out").read_text() == "data"
    assert not os.path.lexists(published_tree / ".praxis")
