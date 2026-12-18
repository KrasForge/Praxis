"""Behavioral contract tests for GitCommitAdapter and GitError."""

import asyncio
from dataclasses import replace
from pathlib import Path

import pytest

from praxis.effects.git import GitCommitAdapter, GitError
from praxis.kernel.authority import Authority
from praxis.kernel.capabilities import Resource
from praxis.kernel.effect_service import EffectReceipt, EffectService
from praxis.kernel.effects import Effect, EffectKind, EffectStatus, git_commit
from praxis.kernel.process import Process
from praxis.kernel.spec import ProcessSpec
from praxis.storage.sqlite import SQLiteStore


def init_empty_repo(path: Path) -> Path:
    (path / ".git" / "objects").mkdir(parents=True)
    (path / ".git" / "refs" / "heads").mkdir(parents=True)
    (path / ".git" / "HEAD").write_text("ref: refs/heads/main\n", encoding="utf-8", newline="\n")
    return path


def is_sha1(value: str | None) -> bool:
    return isinstance(value, str) and len(value) == 40 and set(value) <= set("0123456789abcdef")


def test_git_error_type_and_empty_repositories_rejected():
    assert issubclass(GitError, RuntimeError)
    with pytest.raises(ValueError, match="at least one repository required"):
        GitCommitAdapter({})


def test_git_commit_sequence_refusals_hooks_and_custom_author(tmp_path):
    repo = init_empty_repo(tmp_path / "repo")
    adapter = GitCommitAdapter(
        {"main": str(repo)},
        author_name="Release Bot",
        author_email="release@example.test",
    )

    async def exercise():
        # Lookup on empty repository with no commits returns not_committed.
        assert (await adapter.lookup("missing-key")) == EffectReceipt(False, "not_committed", None)

        # Unknown repository (even if given an actual path on disk) is refused.
        unknown = git_commit("p1", "a1", str(repo), "escape", "")
        assert (await adapter.apply(unknown)) == EffectReceipt(False, "unknown_repository", None)

        # Non-empty expected_head on unborn repo is refused as head_moved.
        assert (await adapter.apply(git_commit("p1", "a1", "main", "bad head", "0" * 40))) == EffectReceipt(
            False, "head_moved", None
        )

        # Clean empty repo has nothing to commit.
        assert (await adapter.apply(git_commit("p1", "a1", "main", "empty", ""))) == EffectReceipt(
            False, "nothing_to_commit", None
        )

        # Repository pre-commit hooks must never run.
        hooks_dir = repo / ".git" / "hooks"
        hooks_dir.mkdir(parents=True, exist_ok=True)
        marker = tmp_path / "hook_ran"
        hook = hooks_dir / "pre-commit"
        hook.write_text(f"#!/bin/sh\ntouch {marker}\nexit 1\n", encoding="utf-8", newline="\n")
        hook.chmod(0o755)

        # Commit 1: initial commit on unborn branch.
        (repo / "app.txt").write_text("v1\n", encoding="utf-8", newline="\n")
        e1 = git_commit("p1", "a1", "main", "initial commit\n\n", "")
        r1 = await adapter.apply(e1)
        assert r1.applied is True
        assert r1.reason == "committed"
        assert is_sha1(r1.external_id)
        assert not marker.exists()
        assert (await adapter.lookup(e1.idempotency_key)) == r1

        # Clean tree after commit -> nothing_to_commit.
        assert (await adapter.apply(git_commit("p1", "a1", "main", "noop", r1.external_id or ""))) == EffectReceipt(
            False, "nothing_to_commit", None
        )

        # Modify + add nested file: empty expected_head is now stale -> head_moved.
        (repo / "app.txt").write_text("v2\n", encoding="utf-8", newline="\n")
        (repo / "sub").mkdir()
        (repo / "sub" / "extra.txt").write_text("added\n", encoding="utf-8", newline="\n")
        assert (await adapter.apply(git_commit("p1", "a1", "main", "stale", ""))) == EffectReceipt(
            False, "head_moved", None
        )

        # Commit 2: succeeds with expected_head == r1.external_id.
        e2 = git_commit("p1", "a1", "main", "second commit", r1.external_id or "")
        r2 = await adapter.apply(e2)
        assert r2.applied is True
        assert r2.reason == "committed"
        assert is_sha1(r2.external_id)
        assert r2.external_id != r1.external_id

        # Commit 3: deletion of tracked file succeeds with expected_head == r2.external_id.
        (repo / "app.txt").unlink()
        e3 = git_commit("p1", "a1", "main", "remove app", r2.external_id or "")
        r3 = await adapter.apply(e3)
        assert r3.applied is True
        assert is_sha1(r3.external_id)
        assert r3.external_id not in {r1.external_id, r2.external_id}

        # Stale r1 head is rejected after r3.
        (repo / "new.txt").write_text("v4\n", encoding="utf-8", newline="\n")
        assert (await adapter.apply(git_commit("p1", "a1", "main", "old", r1.external_id or ""))) == EffectReceipt(
            False, "head_moved", None
        )

        # Lookup finds all three distinct commits and reports missing keys as not_committed.
        assert (await adapter.lookup(e1.idempotency_key)) == r1
        assert (await adapter.lookup(e2.idempotency_key)) == r2
        assert (await adapter.lookup(e3.idempotency_key)) == r3
        assert (await adapter.lookup("unknown-key")) == EffectReceipt(False, "not_committed", None)

    asyncio.run(exercise())


def test_git_multi_repo_fixed_string_lookup_failure_and_timeout(tmp_path):
    repo_app = init_empty_repo(tmp_path / "app")
    repo_docs = init_empty_repo(tmp_path / "docs")
    adapter = GitCommitAdapter({"app": str(repo_app), "docs": str(repo_docs)})

    async def exercise():
        (repo_app / "main.py").write_text("x = 1\n", encoding="utf-8", newline="\n")
        e_app = replace(git_commit("p1", "a1", "app", "app change", ""), idempotency_key="keyX5a")
        r_app = await adapter.apply(e_app)
        assert r_app.applied is True and is_sha1(r_app.external_id)

        # Lookup uses fixed-string matching: regex pattern must NOT match "keyX5a".
        assert (await adapter.lookup("key.[0-9]+a")) == EffectReceipt(False, "not_committed", None)

        # Commit in second configured repository with regex metacharacters in key.
        (repo_docs / "guide.md").write_text("# Guide\n", encoding="utf-8", newline="\n")
        e_docs = replace(
            git_commit("p1", "a1", "docs", "docs change", ""),
            idempotency_key="key.[0-9]+(a|b)",
        )
        r_docs = await adapter.apply(e_docs)
        assert r_docs.applied is True and is_sha1(r_docs.external_id)

        # Lookup searches across all configured repositories and matches metacharacters literally.
        assert (await adapter.lookup("key.[0-9]+(a|b)")) == r_docs
        assert (await adapter.lookup("keyX5a")) == r_app

        # Non-git directory fails git add with GitError.
        plain_dir = tmp_path / "plain"
        plain_dir.mkdir()
        broken = GitCommitAdapter({"plain": str(plain_dir)})
        with pytest.raises(GitError, match="git add failed"):
            await broken.apply(git_commit("p1", "a1", "plain", "fail", ""))

        # Hanging git command exceeds timeout and raises GitError("git_timeout").
        slow_git = tmp_path / "slow-git.sh"
        slow_git.write_text("#!/bin/sh\nexec sleep 5\n", encoding="utf-8", newline="\n")
        slow_git.chmod(0o755)
        slow_adapter = GitCommitAdapter({"slow": str(plain_dir)}, timeout=0.05, git=str(slow_git))
        with pytest.raises(GitError, match="git_timeout"):
            await slow_adapter.apply(git_commit("p1", "a1", "slow", "timeout", ""))

    asyncio.run(exercise())


def test_git_commit_adapter_reconciliation_after_crash_through_effect_service(tmp_path):
    repo = init_empty_repo(tmp_path / "repo")
    real_adapter = GitCommitAdapter({"main": str(repo)})

    class CrashAfterCommitAdapter:
        def __init__(self) -> None:
            self.committed_sha: str | None = None

        async def apply(self, effect: Effect) -> EffectReceipt:
            receipt = await real_adapter.apply(effect)
            self.committed_sha = receipt.external_id
            raise RuntimeError("controller crashed after git commit")

        async def lookup(self, idempotency_key: str) -> EffectReceipt | None:
            return await real_adapter.lookup(idempotency_key)

    async def exercise():
        store = SQLiteStore(tmp_path / "git_service.db")
        try:
            proc = Process(ProcessSpec("commit-work", "fake"))
            store.save(proc)
            authority = Authority()
            authority.configure_process(proc.process_id)
            authority.issue(proc.process_id, Resource.EFFECT, frozenset({"stage", "approve"}), "main")
            authority.issue(proc.process_id, Resource.EFFECT, frozenset({"apply"}), "git:main")

            wrapper = CrashAfterCommitAdapter()
            service = EffectService(store, authority, {EffectKind.GIT_COMMIT: wrapper})

            (repo / "feature.txt").write_text("implemented\n", encoding="utf-8", newline="\n")
            eff = service.stage(git_commit(proc.process_id, proc.attempt_id, "main", "add feature", ""))
            app = service.approve(eff.effect_id, eff.version)

            uncertain = await service.apply(app.effect_id, app.version)
            assert uncertain == EffectReceipt(False, "application_uncertain", None)
            assert is_sha1(wrapper.committed_sha)
            assert [e.effect_id for e in service.in_flight()] == [eff.effect_id]

            # Reconciling with real GitCommitAdapter locates commit via trailer and finishes effect.
            reconciler = EffectService(store, authority, {EffectKind.GIT_COMMIT: real_adapter})
            reconciled = await reconciler.reconcile(eff.effect_id)
            assert reconciled == EffectReceipt(True, "committed", wrapper.committed_sha)
            assert reconciler.load(eff.effect_id).status == EffectStatus.APPLIED
            assert reconciler.receipt(eff.effect_id) == reconciled
            assert reconciler.in_flight() == ()
        finally:
            store.close()

    asyncio.run(exercise())
