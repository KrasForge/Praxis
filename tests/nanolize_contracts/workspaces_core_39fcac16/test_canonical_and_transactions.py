"""Tests for CanonicalDirectory and WorkspaceTransaction lifecycle and sequences."""

import shutil
import stat
from pathlib import Path

import pytest

from praxis.kernel.contracts import Check, Contract
from praxis.kernel.events import Event
from praxis.validators.policy import VerificationReport, evaluate
from praxis.validators.protocol import CheckResult, CheckStatus, ValidationInput
from praxis.workspaces.local import LocalWorkspaces
from praxis.workspaces.protocol import Snapshot, WorkspaceDiff, WorkspaceError
from praxis.workspaces.transaction import CanonicalDirectory, WorkspaceTransaction


def approve_snapshot(process_id: str, snapshot_id: str) -> VerificationReport:
    return evaluate(Contract(), ValidationInput(process_id, "attempt-1", snapshot_id, ()), ())


def test_canonical_directory_init_reinit_open_and_dynamic_view(tmp_path: Path) -> None:
    # open() rejects non-existent path without creating it.
    missing = tmp_path / "does_not_exist"
    with pytest.raises(WorkspaceError, match="canonical directory unavailable"):
        CanonicalDirectory.open(missing)
    assert not missing.exists()

    # open() rejects an existing empty directory without mutating it.
    uninitialized = tmp_path / "empty_existing"
    uninitialized.mkdir()
    with pytest.raises(WorkspaceError, match="canonical directory unavailable"):
        CanonicalDirectory.open(uninitialized)
    assert list(uninitialized.iterdir()) == []

    # __init__ creates nested directories, initializes an empty UUID revision, and resolves the root.
    raw_root = tmp_path / "nested" / "sub" / ".." / "canonical"
    canonical = CanonicalDirectory(raw_root)
    initial_rev = canonical.revision
    initial_path = canonical.path

    assert isinstance(initial_rev, str) and initial_rev
    assert initial_path.is_dir()
    assert list(initial_path.iterdir()) == []

    (initial_path / "seed.txt").write_text("v0", encoding="utf-8")

    # Re-initializing or opening preserves the existing revision and files.
    reinitialized = CanonicalDirectory(raw_root)
    assert reinitialized.revision == initial_rev
    assert reinitialized.path == initial_path
    assert (reinitialized.path / "seed.txt").read_text(encoding="utf-8") == "v0"

    reader = CanonicalDirectory.open(raw_root.resolve())
    assert reader.revision == initial_rev
    assert reader.path == initial_path

    # Publishing a commit dynamically updates an existing open reader while keeping old revision path readable.
    provider = LocalWorkspaces(tmp_path / "ws")
    handle = provider.create("writer")
    tx = WorkspaceTransaction(provider, handle, canonical)
    (provider.path_for(handle, "writer") / "seed.txt").write_text("v1", encoding="utf-8")
    snap = provider.snapshot(handle)
    event = tx.commit(approve_snapshot("writer", snap.snapshot_id))

    assert reader.revision == event.payload["revision"]
    assert reader.revision != initial_rev
    assert reader.path != initial_path
    assert (reader.path / "seed.txt").read_text(encoding="utf-8") == "v1"
    assert (initial_path / "seed.txt").read_text(encoding="utf-8") == "v0"


def test_transaction_init_guards_record_and_receipt_progression(tmp_path: Path) -> None:
    canonical = CanonicalDirectory(tmp_path / "canonical")
    provider = LocalWorkspaces(tmp_path / "ws")

    # Non-empty workspace with a file is rejected.
    with_file = provider.create("p1")
    (provider.path_for(with_file, "p1") / "leftover.txt").write_text("dirty", encoding="utf-8")
    with pytest.raises(WorkspaceError, match="empty staged workspace"):
        WorkspaceTransaction(provider, with_file, canonical)

    # Non-empty workspace with even an empty subdirectory is rejected.
    with_dir = provider.create("p2")
    (provider.path_for(with_dir, "p2") / "empty_sub").mkdir()
    with pytest.raises(WorkspaceError, match="empty staged workspace"):
        WorkspaceTransaction(provider, with_dir, canonical)

    # Destroyed handle is rejected.
    destroyed = provider.create("p3")
    provider.destroy(destroyed)
    with pytest.raises(WorkspaceError):
        WorkspaceTransaction(provider, destroyed, canonical)

    # Valid transaction on empty canonical starts with receipt() == None and exact durable record().
    h1 = provider.create("p1")
    rev0 = canonical.revision
    tx1 = WorkspaceTransaction(provider, h1, canonical)
    assert tx1.receipt() is None

    staged1 = provider.path_for(h1, "p1")
    assert list(staged1.iterdir()) == []
    base_snap = provider.snapshot(h1)

    (staged1 / "doc.txt").write_text("first", encoding="utf-8")
    snap1 = provider.snapshot(h1)
    assert tx1.record(snap1.snapshot_id) == {
        "workspace_id": h1.workspace_id,
        "snapshot_id": snap1.snapshot_id,
        "canonical_root": str((tmp_path / "canonical").resolve()),
        "baseline_revision": rev0,
        "baseline_snapshot_id": base_snap.snapshot_id,
    }
    # Canonical remains untouched before commit.
    assert not (canonical.path / "doc.txt").exists()

    ev1 = tx1.commit(approve_snapshot("p1", snap1.snapshot_id))
    assert isinstance(ev1, Event)
    assert ev1.process_id == "p1"
    assert ev1.type == "workspace.committed"
    assert ev1.payload == {
        "workspace_id": h1.workspace_id,
        "snapshot_id": snap1.snapshot_id,
        "revision": canonical.revision,
        "previous_revision": rev0,
    }
    assert tx1.receipt() == ev1

    # A second transaction sees the previous commit's receipt immediately, and chains revisions.
    h2 = provider.create("p2")
    tx2 = WorkspaceTransaction(provider, h2, canonical)
    assert tx2.receipt() == ev1

    staged2 = provider.path_for(h2, "p2")
    assert (staged2 / "doc.txt").read_text(encoding="utf-8") == "first"
    (staged2 / "doc.txt").write_text("second", encoding="utf-8")
    snap2 = provider.snapshot(h2)
    ev2 = tx2.commit(approve_snapshot("p2", snap2.snapshot_id))

    assert ev2.payload == {
        "workspace_id": h2.workspace_id,
        "snapshot_id": snap2.snapshot_id,
        "revision": canonical.revision,
        "previous_revision": ev1.payload["revision"],
    }
    assert tx2.receipt() == ev2
    assert tx1.receipt() == ev2


def test_transaction_commit_verification_guards_and_double_commit(tmp_path: Path) -> None:
    canonical = CanonicalDirectory(tmp_path / "canonical")
    provider = LocalWorkspaces(tmp_path / "ws")
    handle = provider.create("p")
    tx = WorkspaceTransaction(provider, handle, canonical)
    staged = provider.path_for(handle, "p")

    file_path = staged / "out.txt"
    file_path.write_bytes(b"v1")
    file_path.chmod(0o644)
    snap = provider.snapshot(handle)

    # 1. Unapproved report from failing required check is rejected.
    contract = Contract(validators=(Check("lint", "fake", required=True),))
    denied = evaluate(
        contract,
        ValidationInput("p", "a1", snap.snapshot_id, (("out.txt", b"v1"),)),
        (CheckResult("lint", CheckStatus.FAIL, "lint_failed"),),
    )
    assert denied.approved is False
    with pytest.raises(WorkspaceError, match="verification of current snapshot"):
        tx.commit(denied)

    # 2. Non-boolean truthy approved value (1) is rejected.
    truthy_non_bool = VerificationReport(snap.snapshot_id, 1, (), (), (), (), True)  # type: ignore[arg-type]
    with pytest.raises(WorkspaceError, match="verification of current snapshot"):
        tx.commit(truthy_non_bool)

    # 3. Report with mismatched snapshot_id is rejected.
    wrong_id_report = approve_snapshot("p", "0" * 64)
    with pytest.raises(WorkspaceError, match="verification of current snapshot"):
        tx.commit(wrong_id_report)

    # 4. Stale report after content or mode mutation is rejected; reverting restores eligibility.
    valid_report = approve_snapshot("p", snap.snapshot_id)
    file_path.write_bytes(b"unverified-edit")
    with pytest.raises(WorkspaceError, match="verification of current snapshot"):
        tx.commit(valid_report)

    file_path.write_bytes(b"v1")
    file_path.chmod(0o755)
    with pytest.raises(WorkspaceError, match="verification of current snapshot"):
        tx.commit(valid_report)

    file_path.chmod(0o644)
    rev_before = canonical.revision
    event = tx.commit(valid_report)
    assert event.type == "workspace.committed"
    assert canonical.revision != rev_before
    assert (canonical.path / "out.txt").read_bytes() == b"v1"

    # 5. Second commit on an already-committed transaction is rejected without changing revision or receipt.
    committed_rev = canonical.revision
    with pytest.raises(WorkspaceError, match="transaction already committed"):
        tx.commit(valid_report)
    assert canonical.revision == committed_rev
    assert tx.receipt() == event


def test_transaction_commit_excludes_reserved_praxis_directory_only(tmp_path: Path) -> None:
    canonical = CanonicalDirectory(tmp_path / "canonical")
    provider = LocalWorkspaces(tmp_path / "ws")
    handle = provider.create("p")
    tx = WorkspaceTransaction(provider, handle, canonical)
    staged = provider.path_for(handle, "p")

    # Reserved top-level .praxis/ directory with nested proposals & evidence.
    effects_dir = staged / ".praxis" / "effects"
    effects_dir.mkdir(parents=True)
    (effects_dir / "proposal.json").write_text('{"kind":"message_send"}', encoding="utf-8")
    evidence_dir = staged / ".praxis" / "evidence"
    evidence_dir.mkdir(parents=True)
    (evidence_dir / "note.json").write_text("{}", encoding="utf-8")

    # Normal files, sibling dotfiles, and nested .praxis directory under a subdirectory.
    (staged / "answer.txt").write_text("published", encoding="utf-8")
    (staged / ".env").write_text("KEY=1", encoding="utf-8")
    (staged / ".praxis-keep.txt").write_text("keep-me", encoding="utf-8")
    nested_praxis = staged / "sub" / ".praxis"
    nested_praxis.mkdir(parents=True)
    (nested_praxis / "inside.txt").write_text("nested-ok", encoding="utf-8")

    snap = provider.snapshot(handle)
    names = {name for name, _ in snap.files}
    assert ".praxis/effects/proposal.json" in names
    assert "answer.txt" in names

    event = tx.commit(approve_snapshot("p", snap.snapshot_id))
    assert event.type == "workspace.committed"
    assert event.payload["snapshot_id"] == snap.snapshot_id

    # Published canonical tree excludes top-level .praxis/ while publishing everything else.
    assert not (canonical.path / ".praxis").exists()
    assert (canonical.path / "answer.txt").read_text(encoding="utf-8") == "published"
    assert (canonical.path / ".env").read_text(encoding="utf-8") == "KEY=1"
    assert (canonical.path / ".praxis-keep.txt").read_text(encoding="utf-8") == "keep-me"
    assert (canonical.path / "sub" / ".praxis" / "inside.txt").read_text(encoding="utf-8") == "nested-ok"

    # Staged workspace retains its own .praxis/ files.
    assert (staged / ".praxis" / "effects" / "proposal.json").is_file()


def test_transaction_sequential_commits_deletions_noop_and_conflicts(tmp_path: Path) -> None:
    canonical = CanonicalDirectory(tmp_path / "canonical")
    provider = LocalWorkspaces(tmp_path / "ws")

    rev0 = canonical.revision
    path0 = canonical.path

    # Revision 1: add files, binary bytes, empty dir, and permissions.
    h1 = provider.create("p1")
    tx1 = WorkspaceTransaction(provider, h1, canonical)
    s1 = provider.path_for(h1, "p1")
    (s1 / "keep.bin").write_bytes(b"\x00\xff")
    (s1 / "keep.bin").chmod(0o640)
    (s1 / "drop.txt").write_text("temporary", encoding="utf-8")
    (s1 / "empty_dir").mkdir()
    (s1 / "empty_dir").chmod(0o750)
    snap1 = provider.snapshot(h1)
    ev1 = tx1.commit(approve_snapshot("p1", snap1.snapshot_id))
    rev1 = canonical.revision
    path1 = canonical.path

    assert ev1.payload["previous_revision"] == rev0
    assert (path1 / "keep.bin").read_bytes() == b"\x00\xff"
    assert stat.S_IMODE((path1 / "keep.bin").stat().st_mode) == 0o640
    assert (path1 / "empty_dir").is_dir()
    assert stat.S_IMODE((path1 / "empty_dir").stat().st_mode) == 0o750

    # Revision 2: delete drop.txt while keeping keep.bin.
    h2 = provider.create("p2")
    tx2 = WorkspaceTransaction(provider, h2, canonical)
    s2 = provider.path_for(h2, "p2")
    (s2 / "drop.txt").unlink()
    snap2 = provider.snapshot(h2)
    ev2 = tx2.commit(approve_snapshot("p2", snap2.snapshot_id))
    rev2 = canonical.revision
    path2 = canonical.path

    assert ev2.payload["previous_revision"] == rev1
    assert not (path2 / "drop.txt").exists()
    assert (path2 / "keep.bin").read_bytes() == b"\x00\xff"
    # Historical revisions remain intact.
    assert list(path0.iterdir()) == []
    assert (path1 / "drop.txt").read_text(encoding="utf-8") == "temporary"

    # Revision 3: valid no-op commit advances revision cleanly.
    h3 = provider.create("p3")
    tx3 = WorkspaceTransaction(provider, h3, canonical)
    snap3 = provider.snapshot(h3)
    ev3 = tx3.commit(approve_snapshot("p3", snap3.snapshot_id))
    rev3 = canonical.revision
    assert rev3 != rev2
    assert ev3.payload["previous_revision"] == rev2
    assert (canonical.path / "keep.bin").read_bytes() == b"\x00\xff"

    # Conflict A: competing transaction commits first.
    ha = provider.create("pa")
    hb = provider.create("pb")
    txa = WorkspaceTransaction(provider, ha, canonical)
    txb = WorkspaceTransaction(provider, hb, canonical)
    (provider.path_for(ha, "pa") / "winner.txt").write_text("a", encoding="utf-8")
    (provider.path_for(hb, "pb") / "loser.txt").write_text("b", encoding="utf-8")
    snapa = provider.snapshot(ha)
    snapb = provider.snapshot(hb)
    txa.commit(approve_snapshot("pa", snapa.snapshot_id))
    with pytest.raises(WorkspaceError, match="canonical_conflict"):
        txb.commit(approve_snapshot("pb", snapb.snapshot_id))
    assert (canonical.path / "winner.txt").read_text(encoding="utf-8") == "a"
    assert not (canonical.path / "loser.txt").exists()

    # Conflict B: external mutation directly inside canonical.path without changing revision.
    hc = provider.create("pc")
    txc = WorkspaceTransaction(provider, hc, canonical)
    (provider.path_for(hc, "pc") / "winner.txt").write_text("c", encoding="utf-8")
    snapc = provider.snapshot(hc)
    (canonical.path / "winner.txt").write_text("external-tamper", encoding="utf-8")
    with pytest.raises(WorkspaceError, match="canonical_conflict"):
        txc.commit(approve_snapshot("pc", snapc.snapshot_id))


def test_transaction_rollback_sequences_modes_symlinks_and_post_commit_guard(tmp_path: Path) -> None:
    canonical = CanonicalDirectory(tmp_path / "canonical")
    nested = canonical.path / "nested" / "deep"
    nested.mkdir(parents=True)
    (canonical.path / "nested").chmod(0o750)
    nested.chmod(0o700)
    keep_file = nested / "keep.bin"
    keep_file.write_bytes(b"\x01\x02\x03")
    keep_file.chmod(0o640)
    script = canonical.path / "run.sh"
    script.write_text("#!/bin/sh\n", encoding="utf-8")
    script.chmod(0o755)
    empty_dir = canonical.path / "empty"
    empty_dir.mkdir()
    empty_dir.chmod(0o750)

    provider = LocalWorkspaces(tmp_path / "ws")
    handle = provider.create("p")
    tx = WorkspaceTransaction(provider, handle, canonical)
    staged = provider.path_for(handle, "p")
    baseline = provider.snapshot(handle)

    # Mutate staged workspace heavily: delete dirs, edit files, chmod, add files, add symlink.
    shutil.rmtree(staged / "nested")
    (staged / "empty").rmdir()
    (staged / "run.sh").write_text("corrupted", encoding="utf-8")
    (staged / "run.sh").chmod(0o600)
    (staged / "extra_dir").mkdir()
    (staged / "extra_dir" / "junk.txt").write_text("junk", encoding="utf-8")
    (staged / "stray_link").symlink_to(tmp_path)

    ev_rb1 = tx.rollback()
    assert isinstance(ev_rb1, Event)
    assert ev_rb1.process_id == "p"
    assert ev_rb1.type == "workspace.rolled_back"
    assert ev_rb1.payload == {
        "workspace_id": handle.workspace_id,
        "snapshot_id": baseline.snapshot_id,
    }
    assert provider.diff(handle, baseline) == WorkspaceDiff((), (), ())
    assert not (staged / "extra_dir").exists()
    assert not (staged / "stray_link").is_symlink()
    assert (staged / "nested" / "deep" / "keep.bin").read_bytes() == b"\x01\x02\x03"
    assert stat.S_IMODE((staged / "nested").stat().st_mode) == 0o750
    assert stat.S_IMODE((staged / "nested" / "deep").stat().st_mode) == 0o700
    assert stat.S_IMODE((staged / "nested" / "deep" / "keep.bin").stat().st_mode) == 0o640
    assert stat.S_IMODE((staged / "run.sh").stat().st_mode) == 0o755
    assert (staged / "empty").is_dir()
    assert stat.S_IMODE((staged / "empty").stat().st_mode) == 0o750

    # Calling rollback a second time is idempotent and returns another workspace.rolled_back event.
    ev_rb2 = tx.rollback()
    assert ev_rb2.type == "workspace.rolled_back"
    assert ev_rb2.payload == ev_rb1.payload
    assert provider.diff(handle, baseline) == WorkspaceDiff((), (), ())

    # After rollback, the transaction can still perform new edits and commit successfully.
    (staged / "fresh.txt").write_text("after-rollback", encoding="utf-8")
    snap = provider.snapshot(handle)
    ev_commit = tx.commit(approve_snapshot("p", snap.snapshot_id))
    assert ev_commit.type == "workspace.committed"
    assert (canonical.path / "fresh.txt").read_text(encoding="utf-8") == "after-rollback"

    # Once committed, rollback is refused.
    with pytest.raises(WorkspaceError, match="published revisions cannot be rolled back implicitly"):
        tx.rollback()


def test_transaction_resume_full_lifecycle_conflict_and_rollback(tmp_path: Path) -> None:
    canon_root = tmp_path / "canonical"
    ws_root = tmp_path / "ws"
    canonical = CanonicalDirectory(canon_root)
    (canonical.path / "base.txt").write_text("v0", encoding="utf-8")
    provider = LocalWorkspaces(ws_root)

    # Guard: resume rejects mismatched workspace_id.
    h_bad = provider.create("p")
    wrong_snap = Snapshot("different-workspace-id", "0" * 64, ())
    with pytest.raises(WorkspaceError, match="snapshot workspace mismatch"):
        WorkspaceTransaction.resume(provider, h_bad, canonical, canonical.revision, wrong_snap)

    # Path A: stage edits, record durable facts, simulate restart with fresh instances, resume, and commit.
    h1 = provider.create("p1", retain=True)
    tx1 = WorkspaceTransaction(provider, h1, canonical)
    staged1 = provider.path_for(h1, "p1")
    (staged1 / "base.txt").write_text("v1-resumed", encoding="utf-8")
    (staged1 / "added.txt").write_text("new", encoding="utf-8")
    snap1 = provider.snapshot(h1)
    durable1 = tx1.record(snap1.snapshot_id)

    reopened_provider = LocalWorkspaces(ws_root)
    reopened_canonical = CanonicalDirectory.open(Path(durable1["canonical_root"]))
    loaded_base1 = reopened_provider.load_snapshot(durable1["workspace_id"], durable1["baseline_snapshot_id"])
    resumed1 = WorkspaceTransaction.resume(
        reopened_provider, h1, reopened_canonical, durable1["baseline_revision"], loaded_base1
    )

    # resume() preserves existing uncommitted staged edits and matching durable record().
    assert (reopened_provider.path_for(h1, "p1") / "base.txt").read_text(encoding="utf-8") == "v1-resumed"
    assert (reopened_provider.path_for(h1, "p1") / "added.txt").read_text(encoding="utf-8") == "new"
    assert resumed1.record(snap1.snapshot_id) == durable1
    assert resumed1.receipt() is None

    # Stale verification still rejected after resume.
    with pytest.raises(WorkspaceError, match="verification of current snapshot"):
        resumed1.commit(approve_snapshot("p1", loaded_base1.snapshot_id))

    # Valid verified commit succeeds after resume, and double commit is rejected.
    ev1 = resumed1.commit(approve_snapshot("p1", snap1.snapshot_id))
    assert ev1.type == "workspace.committed"
    assert ev1.payload["previous_revision"] == durable1["baseline_revision"]
    assert resumed1.receipt() == ev1
    assert (reopened_canonical.path / "base.txt").read_text(encoding="utf-8") == "v1-resumed"
    assert (reopened_canonical.path / "added.txt").read_text(encoding="utf-8") == "new"
    with pytest.raises(WorkspaceError, match="transaction already committed"):
        resumed1.commit(approve_snapshot("p1", snap1.snapshot_id))

    # Path B: resumed transaction detects canonical_conflict and can still rollback to its baseline.
    h2 = reopened_provider.create("p2", retain=True)
    tx2 = WorkspaceTransaction(reopened_provider, h2, reopened_canonical)
    staged2 = reopened_provider.path_for(h2, "p2")
    (staged2 / "base.txt").write_text("v2-candidate", encoding="utf-8")
    (staged2 / "temp.txt").write_text("discard", encoding="utf-8")
    snap2 = reopened_provider.snapshot(h2)
    durable2 = tx2.record(snap2.snapshot_id)

    # Another writer advances canonical before p2 resumes.
    h3 = reopened_provider.create("p3")
    tx3 = WorkspaceTransaction(reopened_provider, h3, reopened_canonical)
    (reopened_provider.path_for(h3, "p3") / "base.txt").write_text("v2-winner", encoding="utf-8")
    snap3 = reopened_provider.snapshot(h3)
    tx3.commit(approve_snapshot("p3", snap3.snapshot_id))

    loaded_base2 = reopened_provider.load_snapshot(durable2["workspace_id"], durable2["baseline_snapshot_id"])
    resumed2 = WorkspaceTransaction.resume(
        reopened_provider, h2, reopened_canonical, durable2["baseline_revision"], loaded_base2
    )
    with pytest.raises(WorkspaceError, match="canonical_conflict"):
        resumed2.commit(approve_snapshot("p2", snap2.snapshot_id))

    rb_event = resumed2.rollback()
    assert rb_event.type == "workspace.rolled_back"
    assert rb_event.payload == {
        "workspace_id": h2.workspace_id,
        "snapshot_id": loaded_base2.snapshot_id,
    }
    assert (staged2 / "base.txt").read_text(encoding="utf-8") == "v1-resumed"
    assert not (staged2 / "temp.txt").exists()
    assert (reopened_canonical.path / "base.txt").read_text(encoding="utf-8") == "v2-winner"
