"""Deterministic behavioral scenarios for CanonicalDirectory and WorkspaceTransaction."""

import shutil
import stat
from pathlib import Path

from praxis.kernel.contracts import Contract
from praxis.validators.policy import VerificationReport, evaluate
from praxis.validators.protocol import ValidationInput
from praxis.workspaces.local import LocalWorkspaces
from praxis.workspaces.protocol import Snapshot
from praxis.workspaces.transaction import CanonicalDirectory, WorkspaceTransaction


def approved_report(process_id: str, snapshot_id: str) -> VerificationReport:
    return evaluate(Contract(), ValidationInput(process_id, "a1", snapshot_id, ()), ())


def scenario_canonical_open_missing_path(tmp_path):
    return CanonicalDirectory.open(tmp_path / "missing_canonical")


def scenario_canonical_open_empty_dir(tmp_path):
    empty = tmp_path / "empty"
    empty.mkdir()
    return CanonicalDirectory.open(empty)


def scenario_canonical_reinit_preserves_state(tmp_path):
    root = tmp_path / "canonical"
    first = CanonicalDirectory(root)
    (first.path / "note.txt").write_text("saved", encoding="utf-8")
    second = CanonicalDirectory(root)
    opened = CanonicalDirectory.open(root)
    return {
        "reinit_same_revision": first.revision == second.revision,
        "open_same_revision": first.revision == opened.revision,
        "reinit_same_path": first.path == second.path,
        "content": (opened.path / "note.txt").read_text(encoding="utf-8"),
    }


def scenario_transaction_non_empty_workspace_error(tmp_path):
    canonical = CanonicalDirectory(tmp_path / "canonical")
    provider = LocalWorkspaces(tmp_path / "ws")
    handle = provider.create("p")
    (provider.path_for(handle, "p") / "dirty.txt").write_text("x", encoding="utf-8")
    return WorkspaceTransaction(provider, handle, canonical)


def scenario_transaction_commit_unapproved_report(tmp_path):
    canonical = CanonicalDirectory(tmp_path / "canonical")
    provider = LocalWorkspaces(tmp_path / "ws")
    handle = provider.create("p")
    tx = WorkspaceTransaction(provider, handle, canonical)
    snap = provider.snapshot(handle)
    denied = VerificationReport(snap.snapshot_id, False, (), ("check-1",), (), (), True)
    return tx.commit(denied)


def scenario_transaction_commit_non_bool_approved_report(tmp_path):
    canonical = CanonicalDirectory(tmp_path / "canonical")
    provider = LocalWorkspaces(tmp_path / "ws")
    handle = provider.create("p")
    tx = WorkspaceTransaction(provider, handle, canonical)
    snap = provider.snapshot(handle)
    bad_report = VerificationReport(snap.snapshot_id, 1, (), (), (), (), True)  # type: ignore[arg-type]
    return tx.commit(bad_report)


def scenario_transaction_commit_stale_after_edit(tmp_path):
    canonical = CanonicalDirectory(tmp_path / "canonical")
    provider = LocalWorkspaces(tmp_path / "ws")
    handle = provider.create("p")
    tx = WorkspaceTransaction(provider, handle, canonical)
    staged = provider.path_for(handle, "p")
    (staged / "a.txt").write_text("v1", encoding="utf-8")
    snap = provider.snapshot(handle)
    report = approved_report("p", snap.snapshot_id)
    (staged / "a.txt").write_text("v2", encoding="utf-8")
    return tx.commit(report)


def scenario_transaction_commit_excludes_reserved_praxis(tmp_path):
    canonical = CanonicalDirectory(tmp_path / "canonical")
    provider = LocalWorkspaces(tmp_path / "ws")
    handle = provider.create("p")
    tx = WorkspaceTransaction(provider, handle, canonical)
    staged = provider.path_for(handle, "p")

    (staged / ".praxis" / "effects").mkdir(parents=True)
    (staged / ".praxis" / "effects" / "e1.json").write_text("{}", encoding="utf-8")
    (staged / "visible.txt").write_text("pub", encoding="utf-8")
    (staged / ".praxis-extra.txt").write_text("keep", encoding="utf-8")
    (staged / "sub" / ".praxis").mkdir(parents=True)
    (staged / "sub" / ".praxis" / "nested.txt").write_text("nested", encoding="utf-8")

    snap = provider.snapshot(handle)
    event = tx.commit(approved_report("p", snap.snapshot_id))

    return {
        "event_type": event.type,
        "canonical_has_praxis": (canonical.path / ".praxis").exists(),
        "staged_keeps_praxis": (staged / ".praxis" / "effects" / "e1.json").is_file(),
        "visible": (canonical.path / "visible.txt").read_text(encoding="utf-8"),
        "extra": (canonical.path / ".praxis-extra.txt").read_text(encoding="utf-8"),
        "nested": (canonical.path / "sub" / ".praxis" / "nested.txt").read_text(encoding="utf-8"),
    }


def scenario_transaction_double_commit_error(tmp_path):
    canonical = CanonicalDirectory(tmp_path / "canonical")
    provider = LocalWorkspaces(tmp_path / "ws")
    handle = provider.create("p")
    tx = WorkspaceTransaction(provider, handle, canonical)
    snap = provider.snapshot(handle)
    report = approved_report("p", snap.snapshot_id)
    tx.commit(report)
    return tx.commit(report)


def scenario_transaction_rollback_after_commit_error(tmp_path):
    canonical = CanonicalDirectory(tmp_path / "canonical")
    provider = LocalWorkspaces(tmp_path / "ws")
    handle = provider.create("p")
    tx = WorkspaceTransaction(provider, handle, canonical)
    snap = provider.snapshot(handle)
    tx.commit(approved_report("p", snap.snapshot_id))
    return tx.rollback()


def scenario_transaction_sequential_commits_and_receipts(tmp_path):
    canonical = CanonicalDirectory(tmp_path / "canonical")
    provider = LocalWorkspaces(tmp_path / "ws")
    rev0 = canonical.revision
    path0 = canonical.path

    h1 = provider.create("p1")
    tx1 = WorkspaceTransaction(provider, h1, canonical)
    receipt_before = tx1.receipt() is None
    (provider.path_for(h1, "p1") / "item.txt").write_text("one", encoding="utf-8")
    snap1 = provider.snapshot(h1)
    ev1 = tx1.commit(approved_report("p1", snap1.snapshot_id))
    rev1 = canonical.revision
    path1 = canonical.path
    receipt_after_one = tx1.receipt() == ev1

    h2 = provider.create("p2")
    tx2 = WorkspaceTransaction(provider, h2, canonical)
    tx2_initial_receipt_matches_ev1 = tx2.receipt() == ev1
    (provider.path_for(h2, "p2") / "item.txt").write_text("two", encoding="utf-8")
    snap2 = provider.snapshot(h2)
    ev2 = tx2.commit(approved_report("p2", snap2.snapshot_id))
    rev2 = canonical.revision

    return {
        "receipt_before_is_none": receipt_before,
        "receipt_after_one": receipt_after_one,
        "tx2_initial_receipt_matches_ev1": tx2_initial_receipt_matches_ev1,
        "tx2_final_receipt_matches_ev2": tx2.receipt() == ev2,
        "rev1_prev_matches_rev0": ev1.payload["previous_revision"] == rev0,
        "rev2_prev_matches_rev1": ev2.payload["previous_revision"] == rev1,
        "all_revisions_distinct": len({rev0, rev1, rev2}) == 3,
        "path0_empty": list(path0.iterdir()) == [],
        "path1_text": (path1 / "item.txt").read_text(encoding="utf-8"),
        "path2_text": (canonical.path / "item.txt").read_text(encoding="utf-8"),
    }


def scenario_transaction_competing_commit_conflict(tmp_path):
    canonical = CanonicalDirectory(tmp_path / "canonical")
    provider = LocalWorkspaces(tmp_path / "ws")
    h1 = provider.create("p1")
    h2 = provider.create("p2")
    tx1 = WorkspaceTransaction(provider, h1, canonical)
    tx2 = WorkspaceTransaction(provider, h2, canonical)
    (provider.path_for(h1, "p1") / "a.txt").write_text("winner", encoding="utf-8")
    (provider.path_for(h2, "p2") / "b.txt").write_text("loser", encoding="utf-8")
    snap1 = provider.snapshot(h1)
    snap2 = provider.snapshot(h2)
    tx1.commit(approved_report("p1", snap1.snapshot_id))
    return tx2.commit(approved_report("p2", snap2.snapshot_id))


def scenario_transaction_rollback_twice_then_commit(tmp_path):
    canonical = CanonicalDirectory(tmp_path / "canonical")
    sub = canonical.path / "sub"
    sub.mkdir()
    sub.chmod(0o750)
    seed = sub / "seed.txt"
    seed.write_bytes(b"base")
    seed.chmod(0o640)

    provider = LocalWorkspaces(tmp_path / "ws")
    handle = provider.create("p")
    tx = WorkspaceTransaction(provider, handle, canonical)
    staged = provider.path_for(handle, "p")
    baseline = provider.snapshot(handle)

    shutil.rmtree(staged / "sub")
    (staged / "extra.txt").write_text("junk", encoding="utf-8")
    (staged / "link").symlink_to(tmp_path)

    rb1 = tx.rollback()
    rb2 = tx.rollback()
    diff_after_rb = provider.diff(handle, baseline)
    mode_dir = stat.S_IMODE((staged / "sub").stat().st_mode)
    mode_file = stat.S_IMODE((staged / "sub" / "seed.txt").stat().st_mode)

    (staged / "final.txt").write_text("ready", encoding="utf-8")
    snap = provider.snapshot(handle)
    commit_ev = tx.commit(approved_report("p", snap.snapshot_id))

    return {
        "rb1_type": rb1.type,
        "rb2_type": rb2.type,
        "rb_same_payload": rb1.payload == rb2.payload,
        "diff_after_rb": (diff_after_rb.added, diff_after_rb.changed, diff_after_rb.removed),
        "restored_dir_mode": mode_dir,
        "restored_file_mode": mode_file,
        "commit_type": commit_ev.type,
        "published_final": (canonical.path / "final.txt").read_text(encoding="utf-8"),
        "published_seed": (canonical.path / "sub" / "seed.txt").read_bytes(),
    }


def scenario_transaction_resume_mismatch_error(tmp_path):
    canonical = CanonicalDirectory(tmp_path / "canonical")
    provider = LocalWorkspaces(tmp_path / "ws")
    handle = provider.create("p")
    wrong = Snapshot("other-workspace", "0" * 64, ())
    return WorkspaceTransaction.resume(provider, handle, canonical, canonical.revision, wrong)


def scenario_transaction_resume_commit_roundtrip(tmp_path):
    canon_root = tmp_path / "canonical"
    ws_root = tmp_path / "ws"
    canonical = CanonicalDirectory(canon_root)
    (canonical.path / "file.txt").write_text("v0", encoding="utf-8")
    provider = LocalWorkspaces(ws_root)

    handle = provider.create("p", retain=True)
    tx = WorkspaceTransaction(provider, handle, canonical)
    (provider.path_for(handle, "p") / "file.txt").write_text("v1", encoding="utf-8")
    snap = provider.snapshot(handle)
    durable = tx.record(snap.snapshot_id)

    reopened_ws = LocalWorkspaces(ws_root)
    reopened_canon = CanonicalDirectory.open(Path(durable["canonical_root"]))
    loaded_base = reopened_ws.load_snapshot(durable["workspace_id"], durable["baseline_snapshot_id"])
    resumed = WorkspaceTransaction.resume(
        reopened_ws, handle, reopened_canon, durable["baseline_revision"], loaded_base
    )
    record_matches = resumed.record(snap.snapshot_id) == durable
    event = resumed.commit(approved_report("p", snap.snapshot_id))
    return {
        "record_keys": sorted(durable.keys()),
        "record_matches": record_matches,
        "event_type": event.type,
        "prev_matches_baseline": event.payload["previous_revision"] == durable["baseline_revision"],
        "published": (reopened_canon.path / "file.txt").read_text(encoding="utf-8"),
        "receipt_matches": resumed.receipt() == event,
    }


def scenario_transaction_resume_rollback_restores_baseline(tmp_path):
    canon_root = tmp_path / "canonical"
    ws_root = tmp_path / "ws"
    canonical = CanonicalDirectory(canon_root)
    (canonical.path / "file.txt").write_text("orig", encoding="utf-8")
    provider = LocalWorkspaces(ws_root)

    handle = provider.create("p", retain=True)
    tx = WorkspaceTransaction(provider, handle, canonical)
    staged = provider.path_for(handle, "p")
    (staged / "file.txt").write_text("changed", encoding="utf-8")
    (staged / "added.txt").write_text("extra", encoding="utf-8")
    snap = provider.snapshot(handle)
    durable = tx.record(snap.snapshot_id)

    reopened_ws = LocalWorkspaces(ws_root)
    reopened_canon = CanonicalDirectory.open(Path(durable["canonical_root"]))
    loaded_base = reopened_ws.load_snapshot(durable["workspace_id"], durable["baseline_snapshot_id"])
    resumed = WorkspaceTransaction.resume(
        reopened_ws, handle, reopened_canon, durable["baseline_revision"], loaded_base
    )
    rb = resumed.rollback()
    return {
        "rb_type": rb.type,
        "restored_text": (staged / "file.txt").read_text(encoding="utf-8"),
        "added_removed": not (staged / "added.txt").exists(),
    }
