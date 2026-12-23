"""PRAXIS-INV-01, quarantine and retryable verification, seen from the kernel."""

import asyncio
import json
import os
import time

import pytest

from praxis.executors.outcomes import OutcomeStatus
from praxis.executors.fake import FakeExecutor
from praxis.kernel.authority import Authority
from praxis.kernel.capabilities import Resource
from praxis.kernel.events import Event
from praxis.kernel.grants import AuthorityGrant
from praxis.kernel.retry import RetryError, RetryPolicy
from praxis.kernel.runtime import Kernel
from praxis.kernel.spec import ProcessSpec
from praxis.storage.sqlite import SQLiteStore
from praxis.validators.policy import VerificationReport
from praxis.validators.protocol import CheckResult, CheckStatus
from praxis.workspaces.local import LocalWorkspaces
from praxis.workspaces.retention import RetentionPolicy, sweep
from praxis.workspaces.transaction import CanonicalDirectory, WorkspaceTransaction

PROPOSAL = {"schema": "praxis.effect-proposal", "schema_version": 1, "kind": "message_send", "target": "ops", "payload": {"text": "x"}}


class Writer(FakeExecutor):
    async def start(self, request):
        for name, content in request.spec.inputs.get("files", {}).items():
            path = request.workspace_path / name
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(content)
        return await super().start(request)


class Answers:
    def __init__(self, *results):
        self.results = list(results)

    async def validate(self, source, check):
        status, reason = self.results.pop(0)
        return CheckResult(check.check_id, status, reason)


def boot(root, **validators):
    authority = Authority(execution_defaults=frozenset({"writer"}))
    store = SQLiteStore(root / "db")
    kernel = Kernel(store, LocalWorkspaces(root / "ws"), {"writer": Writer()}, authority=authority, validators=validators)
    kernel.recover_records()
    return kernel, store


def publishing(kernel, root, files, contract, **kwargs):
    canonical = CanonicalDirectory(root / "canonical")
    proc = kernel.create(ProcessSpec("t", "writer", inputs={"files": files}, contract=contract), canonical=canonical, **kwargs)
    kernel.authority.issue(proc.process_id, Resource.WORKSPACE, frozenset({"commit"}), proc.process_id)
    kernel.authority.issue(proc.process_id, Resource.FILESYSTEM, frozenset({"read", "write"}), str(canonical.root))
    return proc, canonical


def go(kernel, proc):
    async def run():
        kernel.start(proc.process_id)
        return await kernel.tasks[proc.process_id]
    return asyncio.run(run())


CHECKED = {"required_outputs": ["a"], "validators": [{"check_id": "v", "validator": "remote"}]}


@pytest.mark.parametrize("contract", [
    {}, {"required_outputs": []}, {"validators": [{"check_id": "v", "validator": "remote", "required": False}]},
])
def test_a_contract_that_decides_nothing_cannot_publish(tmp_path, contract):
    kernel, store = boot(tmp_path)
    with pytest.raises(ValueError, match="contract_required"):
        publishing(kernel, tmp_path, {"a": "1"}, contract)
    assert kernel.processes == {}
    store.close()


def test_nor_release_effects_or_memory(tmp_path):
    kernel, store = boot(tmp_path)
    files = {".praxis/effects/1.json": json.dumps(PROPOSAL)}
    loose = kernel.create(ProcessSpec("t", "writer", inputs={"files": files}))
    go(kernel, loose)
    kinds = [e.type for e in kernel.events if e.process_id == loose.process_id]
    assert "effects.proposals_rejected" in kinds and "effects.proposed" not in kinds
    bound = kernel.create(ProcessSpec("t", "writer", inputs={"files": {**files, "a": "1"}}, contract={"required_outputs": ["a"]}))
    go(kernel, bound)
    assert "effects.proposed" in [e.type for e in kernel.events if e.process_id == bound.process_id]
    store.close()


def test_rejected_output_is_quarantined_with_its_report_and_later_removed(tmp_path):
    kernel, store = boot(tmp_path, remote=Answers((CheckStatus.FAIL, "wrong")))
    proc, canonical = publishing(kernel, tmp_path, {"a": "bad", "bin/run": "#!"}, CHECKED)
    outcome = go(kernel, proc)
    entry = tmp_path / "ws" / "quarantine" / proc.attempt_id
    assert (entry / "tree" / "a").read_text() == "bad" and (entry / "tree" / "bin" / "run").stat().st_mode & 0o111 == 0
    report = json.loads((entry / "report.json").read_text())
    assert report["reason"] == "rejected" and report["process_id"] == proc.process_id
    assert report["verification"]["required_failures"] == ["v"]
    assert not list(canonical.path.iterdir())
    assert outcome.reason != "retryable_failed"
    with pytest.raises(RetryError, match="outcome_not_retryable"):
        asyncio.run(kernel.retry(proc.process_id, RetryPolicy(3)))
    now = time.time()
    kept = sweep(store, kernel.workspaces, RetentionPolicy(7), now=now, dry_run=False)
    assert entry.exists() and any(i.kind == "quarantine" for i in kept.kept)
    sweep(store, kernel.workspaces, RetentionPolicy(7), now=now + 8 * 86400, dry_run=True)
    assert entry.exists()
    gone = sweep(store, kernel.workspaces, RetentionPolicy(7), now=now + 8 * 86400, dry_run=False)
    assert not entry.exists() and any(i.kind == "quarantine" and i.identity == proc.attempt_id for i in gone.removed)
    store.close()


@pytest.mark.parametrize("reason,retry", [("validator_error", True), ("capability_denied", False), ("validator_unavailable", False)])
def test_a_validator_without_an_answer_is_retryable_but_never_an_approval(tmp_path, reason, retry):
    kernel, store = boot(tmp_path, remote=Answers((CheckStatus.UNAVAILABLE, reason), (CheckStatus.PASS, "ok")))
    proc, canonical = publishing(kernel, tmp_path, {"a": "1"}, CHECKED)

    async def run():
        kernel.start(proc.process_id)
        first = await kernel.tasks[proc.process_id]
        assert kernel.verification[proc.process_id].approved is False and proc.state.value == "failed"
        assert not list(canonical.path.iterdir())
        if not retry:
            assert first.reason != "retryable_failed"
            with pytest.raises(RetryError):
                await kernel.retry(proc.process_id, RetryPolicy(3))
            return
        assert (first.status, first.reason, first.retryable) == (OutcomeStatus.UNAVAILABLE, "retryable_failed", True)
        await kernel.retry(proc.process_id, RetryPolicy(3))
        await kernel.tasks[proc.process_id]
        assert proc.state.value == "completed" and (canonical.path / "a").read_text() == "1"
        assert [g for g in store.connection.execute("SELECT generation FROM process_generations ORDER BY generation")] == [(1,), (2,)]
    asyncio.run(run())
    store.close()


def test_a_rejection_next_to_a_missing_answer_stays_final(tmp_path):
    contract = {"required_outputs": ["a"], "validators": [
        {"check_id": "v", "validator": "remote"}, {"check_id": "w", "validator": "remote"}]}
    kernel, store = boot(tmp_path, remote=Answers((CheckStatus.UNAVAILABLE, "validator_error"), (CheckStatus.FAIL, "no")))
    proc, _ = publishing(kernel, tmp_path, {"a": "1"}, contract)
    assert go(kernel, proc).reason != "retryable_failed"
    store.close()


def test_a_grant_bounds_where_output_may_be_staged(tmp_path):
    kernel, store = boot(tmp_path)
    contract = {"required_outputs": ["out/a"]}
    held = AuthorityGrant(fs_stage_write=frozenset({"out"}))
    bad, canonical = publishing(kernel, tmp_path, {"out/a": "1", "secrets.txt": "x"}, contract, grant=held)
    outcome = go(kernel, bad)
    assert outcome.reason == "stage_write_denied" and "secrets.txt" in outcome.stderr
    assert not list(canonical.path.iterdir()) and (tmp_path / "ws/quarantine" / bad.attempt_id / "tree/secrets.txt").exists()
    good, canonical = publishing(kernel, tmp_path, {"out/a": "1"}, contract, grant=held)
    go(kernel, good)
    assert good.state.value == "completed" and (canonical.path / "out/a").read_text() == "1"
    store.close()


class PowerLoss(BaseException):
    pass


def test_a_crash_between_publication_and_journal_does_not_publish_twice(tmp_path, monkeypatch):
    kernel, store = boot(tmp_path)
    proc, canonical = publishing(kernel, tmp_path, {"a": "1"}, {"required_outputs": ["a"]})
    append = kernel.events.append

    def dying(event):
        if event.type == "workspace.committed":
            raise PowerLoss
        append(event)

    monkeypatch.setattr(kernel.events, "append", dying)
    with pytest.raises(PowerLoss):
        go(kernel, proc)
    published = canonical.revision
    assert (canonical.path / "a").read_text() == "1"
    store.close()

    again, store = boot(tmp_path)
    committed = [e for e in again.events if e.type == "workspace.committed"]
    assert [e.payload["revision"] for e in committed] == [published]
    twice, store2 = boot(tmp_path)
    assert len([e for e in twice.events if e.type == "workspace.committed"]) == 1
    from praxis.kernel.runtime import _replay_blocker
    assert _replay_blocker(tuple(again.events), {proc.process_id}) == "unsafe_effect_replay"
    store.close()
    store2.close()


def test_a_canonical_directory_that_is_gone_is_not_made_anew(tmp_path):
    import shutil
    kernel, store = boot(tmp_path)
    proc, canonical = publishing(kernel, tmp_path, {"a": "1"}, {"required_outputs": ["a"]})
    store.close()
    shutil.rmtree(canonical.root)
    kernel, store = boot(tmp_path)
    kernel.authority.issue(proc.process_id, Resource.WORKSPACE, frozenset({"commit"}), proc.process_id)
    assert go(kernel, kernel.processes[proc.process_id]).reason == "canonical_unavailable"
    assert not canonical.root.exists()
    store.close()


def test_a_crash_inside_a_transaction_leaves_nothing_of_it(tmp_path):
    kernel, store = boot(tmp_path)
    proc = kernel.create(ProcessSpec("t", "writer"))
    before = store.max_cursor()
    with pytest.raises(PowerLoss):
        with store._transaction() as conn:
            conn.execute("BEGIN IMMEDIATE")
            kernel.generations.issue(proc.process_id, proc.attempt_id, "w:1", 5.0)
            store.save(proc, (Event(proc.process_id, "x"),))
            raise PowerLoss
    store.close()
    kernel, store = boot(tmp_path)
    assert store.max_cursor() == before and kernel.generations.current(proc.process_id) is None
    assert store.connection.execute("PRAGMA integrity_check").fetchone() == ("ok",)
    store.close()


def test_what_the_journal_names_is_synced_before_it(tmp_path, monkeypatch):
    synced = []
    real = os.fsync

    def fsync(fd):
        synced.append(os.readlink(f"/proc/self/fd/{fd}"))
        real(fd)
    monkeypatch.setattr(os, "fsync", fsync)
    canonical = CanonicalDirectory(tmp_path / "graphs" / "one")
    baseline = canonical.path.parent
    for directory in (tmp_path, tmp_path / "graphs", canonical.root, canonical.versions, baseline):
        assert str(directory) in synced, directory  # each holds a name that was new
    synced.clear()
    workspaces = LocalWorkspaces(tmp_path / "ws")
    handle = workspaces.create("p")
    transaction = WorkspaceTransaction(workspaces, handle, canonical)
    folder = workspaces.path_for(handle, "p") / "docs"
    folder.mkdir()
    (folder / "report.md").write_text("x")
    snapshot = workspaces.snapshot(handle)
    for name in ("blobs", "snapshots"):
        assert str(workspaces.root / name) in synced
    synced.clear()
    transaction.commit(VerificationReport(snapshot.snapshot_id, True, (), (), (), (), True))
    version = canonical.path.parent
    needed = [version / "tree/docs/report.md", version / "tree/docs", version / "tree", version / "commit.json", version, canonical.versions]
    assert {str(p) for p in needed} <= set(synced) and synced[-1] == str(canonical.root)
