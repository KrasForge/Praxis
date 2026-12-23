"""PRAXIS-INV-04: an applied effect can be taken back, at most once."""

import asyncio
import subprocess

import pytest

from praxis.effects.git import GitCommitAdapter
from praxis.kernel.authority import Authority
from praxis.kernel.capabilities import Resource
from praxis.kernel.effect_service import EffectReceipt, EffectService
from praxis.kernel.effects import Effect, EffectKind, EffectStatus, git_commit, message_send
from praxis.kernel.process import Process
from praxis.kernel.spec import ProcessSpec
from praxis.storage.sqlite import SQLiteStore


def git(repo, *args):
    return subprocess.run(["git", "-C", str(repo), "-c", "user.name=t", "-c", "user.email=t@t", *args],
                          check=True, capture_output=True, text=True).stdout.strip()


@pytest.fixture
def setup(tmp_path):
    repo = tmp_path / "repo"
    repo.mkdir()
    git(repo, "init", "-q")
    (repo / "base").write_text("base\n")
    git(repo, "add", "-A")
    git(repo, "commit", "-qm", "base")
    store = SQLiteStore(tmp_path / "db")
    proc = Process(ProcessSpec("t", "fake"))
    store.save(proc, ())
    authority = Authority()
    authority.parents[proc.process_id] = None
    for action in ("stage", "approve"):
        authority.issue(proc.process_id, Resource.EFFECT, frozenset({action}), "main")
    authority.issue(proc.process_id, Resource.EFFECT, frozenset({"apply"}), "git:main")
    service = EffectService(store, authority, {EffectKind.GIT_COMMIT: GitCommitAdapter({"main": str(repo)})})
    yield repo, store, proc, service
    store.close()


def applied(repo, proc, service, content=b"\x00\xff new\n"):
    (repo / "file").write_bytes(content)
    effect = service.stage(git_commit(proc.process_id, proc.attempt_id, "main", "add file", git(repo, "rev-parse", "HEAD")))
    effect = service.approve(effect.effect_id, effect.version)
    assert asyncio.run(service.apply(effect.effect_id, effect.version)).applied
    return service.load(effect.effect_id)


def undo(service, proc, effect, version=None):
    return asyncio.run(service.compensate(
        effect.effect_id, effect.version if version is None else version, actor=proc.process_id, reason="wrong"))


def test_a_commit_is_reverted_by_a_new_commit_and_only_once(setup):
    repo, store, proc, service = setup
    effect = applied(repo, proc, service)
    (repo / "later").write_text("kept")
    git(repo, "add", "-A")
    git(repo, "commit", "-qm", "later work")
    first = undo(service, proc, effect)
    assert first.applied and first.reason == "reverted"
    assert not (repo / "file").exists() and (repo / "later").read_text() == "kept"
    count = git(repo, "rev-list", "--count", "HEAD")
    assert undo(service, proc, effect) == first and undo(service, proc, effect, 99) == first
    assert git(repo, "rev-list", "--count", "HEAD") == count == "4"
    now = service.load(effect.effect_id)
    assert (now.status, now.schema_version) == (EffectStatus.COMPENSATED, 2) and Effect.from_json(now.to_json()) == now
    assert service.receipt(effect.effect_id).reason == "committed"  # what was applied stays on record
    assert [e.event.type for e in store.read_events(proc.process_id)][-2:] == ["effect.compensating", "effect.compensated"]


def test_a_conflicting_or_dirty_tree_is_left_alone(setup):
    repo, _, proc, service = setup
    effect = applied(repo, proc, service, b"one\n")
    (repo / "file").write_text("someone's work\n")
    assert undo(service, proc, effect).reason == "worktree_dirty"
    assert (repo / "file").read_text() == "someone's work\n"
    git(repo, "commit", "-qam", "changed since")
    effect = service.load(effect.effect_id)
    assert effect.status is EffectStatus.APPLIED
    head = git(repo, "rev-parse", "HEAD")
    assert undo(service, proc, effect).reason == "compensation_conflict"
    assert git(repo, "rev-parse", "HEAD") == head and git(repo, "status", "--porcelain") == ""


@pytest.mark.parametrize("after_commit", [True, False])
def test_a_crash_during_compensation_is_reconciled_never_repeated(setup, monkeypatch, after_commit):
    repo, _, proc, service = setup
    effect = applied(repo, proc, service)
    adapter = service.adapters[EffectKind.GIT_COMMIT]
    real = adapter.compensate

    async def dying(*args):
        if after_commit:
            await real(*args)
        raise OSError("gone")

    monkeypatch.setattr(adapter, "compensate", dying)
    assert undo(service, proc, effect).reason == "compensation_uncertain"
    stuck = service.load(effect.effect_id)
    assert stuck.status is EffectStatus.COMPENSATING and [e.effect_id for e in service.in_flight()] == [effect.effect_id]
    monkeypatch.setattr(adapter, "compensate", real)
    assert undo(service, proc, stuck).reason == "compensation_uncertain"
    settled = asyncio.run(service.reconcile(effect.effect_id))
    assert settled.applied is after_commit
    current = service.load(effect.effect_id)
    assert current.status is (EffectStatus.COMPENSATED if after_commit else EffectStatus.APPLIED)
    if not after_commit:
        assert undo(service, proc, current).applied
    assert git(repo, "log", "--format=%s").splitlines().count('Revert "add file"') == 1


def test_restaging_a_compensated_effect_finds_it_again(setup):
    repo, _, proc, service = setup
    effect = applied(repo, proc, service)
    undo(service, proc, effect)
    from dataclasses import replace
    fresh = replace(effect, status=EffectStatus.PROPOSED, version=0)
    assert service.stage(fresh).status is EffectStatus.COMPENSATED


def test_what_cannot_be_undone_is_refused(setup):
    repo, _, proc, service = setup
    effect = applied(repo, proc, service)
    assert undo(service, proc, effect, 1).reason == "effect_not_applied_or_stale"

    class Sends:
        async def apply(self, effect):
            return EffectReceipt(True, "sent")
    for action, scope in (("stage", "ops"), ("approve", "ops"), ("apply", "message:ops")):
        service.authority.issue(proc.process_id, Resource.EFFECT, frozenset({action}), scope)
    service.adapters[EffectKind.MESSAGE_SEND] = Sends()
    sent = service.stage(message_send(proc.process_id, proc.attempt_id, "ops", "hi"))
    sent = service.approve(sent.effect_id, sent.version)
    asyncio.run(service.apply(sent.effect_id, sent.version))
    assert undo(service, proc, service.load(sent.effect_id)).reason == "irreversible_effect"
    with pytest.raises(PermissionError):
        asyncio.run(service.compensate(effect.effect_id, effect.version, actor="stranger", reason="x"))


def test_a_version_1_document_may_not_carry_a_version_2_status(setup):
    _, _, proc, _ = setup
    raw = git_commit(proc.process_id, proc.attempt_id, "main", "m", "h").to_json()
    with pytest.raises(ValueError):
        Effect.from_json(raw.replace('"proposed"', '"compensated"'))
