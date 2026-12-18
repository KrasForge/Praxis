"""Public contract tests for snapshot, blob, and canonical revision retention sweeps."""

from datetime import datetime, timezone
import os
from pathlib import Path

from praxis.executors.protocol import Checkpoint
from praxis.kernel.events import Event
from praxis.kernel.lifecycle import State
from praxis.kernel.process import Process
from praxis.kernel.spec import ProcessSpec
from praxis.storage.journal import EventJournal
from praxis.storage.memory import MemoryStore
from praxis.storage.protocol import StoredCheckpoint
from praxis.validators.policy import VerificationReport
from praxis.workspaces.local import LocalWorkspaces
from praxis.workspaces.retention import DAY_SECONDS, RetentionPolicy, sweep
from praxis.workspaces.transaction import CanonicalDirectory, WorkspaceTransaction

BASE_EPOCH = 1_700_000_000.0


def iso_at(epoch: float) -> str:
    return datetime.fromtimestamp(epoch, timezone.utc).isoformat()


def pid_for(index: int) -> str:
    return f"00000000-0000-4000-8000-{index:012d}"


def save_process(
    store: MemoryStore,
    index: int,
    state: State,
    *,
    created_at: float = BASE_EPOCH,
    terminal_at: float | None = None,
) -> Process:
    proc = Process(ProcessSpec("job", "fake"), process_id=pid_for(index))
    if state == State.RUNNING:
        proc.move(State.RUNNING)
    elif state == State.COMPLETED:
        proc.move(State.RUNNING)
        proc.move(State.COMPLETED)
    events: list[Event] = [
        Event(proc.process_id, "process.created", {}, event_id=f"ev-c-{index}", timestamp=iso_at(created_at))
    ]
    if terminal_at is not None:
        events.append(
            Event(
                proc.process_id,
                "process.state",
                {"state": state.value},
                event_id=f"ev-t-{index}",
                timestamp=iso_at(terminal_at),
            )
        )
    store.save(proc, tuple(events))
    return proc


def test_snapshot_shared_blobs_fresh_unreferenced_blob_and_active_process_cutoff(tmp_path: Path) -> None:
    store = MemoryStore()
    workspaces = LocalWorkspaces(tmp_path / "workspaces")

    # Create three snapshots:
    # - snap_a: shared.bin + unique_a.bin (manifest & blobs old)
    # - snap_b: shared.bin + unique_b.bin (manifest fresh -> protects shared.bin & unique_b.bin)
    # - snap_c: unique_c.bin (manifest old, but unique_c blob mtime is fresh -> manifest removed, blob kept)
    owner = "snapshot-maker"
    h_a = workspaces.create(owner)
    p_a = workspaces.path_for(h_a, owner)
    (p_a / "shared.bin").write_bytes(b"shared-payload")
    (p_a / "shared.bin").chmod(0o600)
    (p_a / "unique_a.bin").write_bytes(b"only-in-a")
    (p_a / "unique_a.bin").chmod(0o600)
    snap_a = workspaces.snapshot(h_a)
    workspaces.destroy(h_a)

    h_b = workspaces.create(owner)
    p_b = workspaces.path_for(h_b, owner)
    (p_b / "shared.bin").write_bytes(b"shared-payload")
    (p_b / "shared.bin").chmod(0o600)
    (p_b / "unique_b.bin").write_bytes(b"only-in-b")
    (p_b / "unique_b.bin").chmod(0o600)
    snap_b = workspaces.snapshot(h_b)
    workspaces.destroy(h_b)

    h_c = workspaces.create(owner)
    p_c = workspaces.path_for(h_c, owner)
    (p_c / "unique_c.bin").write_bytes(b"only-in-c")
    (p_c / "unique_c.bin").chmod(0o600)
    snap_c = workspaces.snapshot(h_c)
    workspaces.destroy(h_c)

    files_a = dict(snap_a.files)
    files_b = dict(snap_b.files)
    files_c = dict(snap_c.files)
    shared_digest = files_a["shared.bin"]
    assert shared_digest == files_b["shared.bin"]
    digest_a = files_a["unique_a.bin"]
    digest_b = files_b["unique_b.bin"]
    digest_c = files_c["unique_c.bin"]

    manifests_dir = workspaces.root / "snapshots"
    blobs_dir = workspaces.root / "blobs"
    fresh_ts = BASE_EPOCH + 8 * DAY_SECONDS

    for path in list(manifests_dir.iterdir()) + list(blobs_dir.iterdir()):
        os.utime(path, (BASE_EPOCH, BASE_EPOCH))
    os.utime(manifests_dir / snap_b.snapshot_id, (fresh_ts, fresh_ts))
    os.utime(blobs_dir / digest_c, (fresh_ts, fresh_ts))

    policy = RetentionPolicy(workspace_days=5)
    sweep_now = BASE_EPOCH + 10 * DAY_SECONDS  # cutoff = BASE_EPOCH + 5 days

    # Young active process (created at +6 days > cutoff) does NOT block snapshot sweeping.
    save_process(store, 1, State.RUNNING, created_at=BASE_EPOCH + 6 * DAY_SECONDS)
    expected_bytes = (
        (manifests_dir / snap_a.snapshot_id).stat().st_size
        + (manifests_dir / snap_c.snapshot_id).stat().st_size
        + (blobs_dir / digest_a).stat().st_size
    )
    dry_report = sweep(store, workspaces, policy, dry_run=True, now=sweep_now)
    assert {(i.kind, i.identity, i.reason, i.process_id) for i in dry_report.removed} == {
        ("snapshot", snap_a.snapshot_id, "unreferenced_expired", None),
        ("snapshot", snap_c.snapshot_id, "unreferenced_expired", None),
        ("blob", digest_a, "unreferenced_expired", None),
    }
    assert dry_report.removed_bytes == expected_bytes
    assert (manifests_dir / snap_a.snapshot_id).is_file()
    assert (blobs_dir / digest_a).is_file()

    # Old active process created exactly AT cutoff (+5 days == cutoff) blocks ALL snapshot/blob removal.
    p_old = save_process(store, 2, State.RUNNING, created_at=BASE_EPOCH + 5 * DAY_SECONDS)
    blocked = sweep(store, workspaces, policy, dry_run=False, now=sweep_now)
    assert blocked.removed == ()
    assert [(i.kind, i.identity, i.reason) for i in blocked.kept] == [("snapshot", "*", "long_running_process")]
    assert (manifests_dir / snap_a.snapshot_id).is_file()
    assert (blobs_dir / digest_a).is_file()

    # Once the old active process finishes, apply removes snap_a, snap_c, and digest_a; keeps snap_b, shared, digest_b, digest_c.
    p_old.move(State.COMPLETED)
    store.save(
        p_old,
        (
            Event(
                p_old.process_id,
                "process.state",
                {"state": "completed"},
                event_id="ev-p2-done",
                timestamp=iso_at(BASE_EPOCH + 9 * DAY_SECONDS),
            ),
        ),
    )
    journal_sink: list[Event] = []
    applied = sweep(store, workspaces, policy, dry_run=False, now=sweep_now + 1, journal=journal_sink)
    assert {(i.kind, i.identity) for i in applied.removed} == {
        ("snapshot", snap_a.snapshot_id),
        ("snapshot", snap_c.snapshot_id),
        ("blob", digest_a),
    }
    assert applied.removed_bytes == expected_bytes
    assert journal_sink == []  # snapshots and blobs have no owning process
    assert not (manifests_dir / snap_a.snapshot_id).exists()
    assert not (manifests_dir / snap_c.snapshot_id).exists()
    assert not (blobs_dir / digest_a).exists()
    assert (manifests_dir / snap_b.snapshot_id).is_file()
    assert (blobs_dir / shared_digest).is_file()
    assert (blobs_dir / digest_b).is_file()
    assert (blobs_dir / digest_c).is_file()

    # Advance clock past fresh_ts + 5 days (cutoff = +9 days > +8 days) -> remaining manifest and blobs expire.
    later_now = BASE_EPOCH + 14 * DAY_SECONDS
    # Keep young active process out of the way by completing it.
    p_young = store.load(pid_for(1))
    p_young.move(State.COMPLETED)
    store.save(
        p_young,
        (
            Event(
                p_young.process_id,
                "process.state",
                {"state": "completed"},
                event_id="ev-p1-done",
                timestamp=iso_at(BASE_EPOCH + 13 * DAY_SECONDS),
            ),
        ),
    )
    final = sweep(store, workspaces, policy, dry_run=False, now=later_now)
    assert {(i.kind, i.identity) for i in final.removed} == {
        ("snapshot", snap_b.snapshot_id),
        ("blob", shared_digest),
        ("blob", digest_b),
        ("blob", digest_c),
    }
    assert list(manifests_dir.iterdir()) == []
    assert list(blobs_dir.iterdir()) == []


def test_snapshots_protected_by_staged_baseline_and_checkpoint_and_missing_dir(tmp_path: Path) -> None:
    store = MemoryStore()
    workspaces = LocalWorkspaces(tmp_path / "workspaces")

    # Missing snapshots/ directory returns cleanly.
    empty = sweep(store, workspaces, RetentionPolicy(workspace_days=0), dry_run=False, now=BASE_EPOCH + DAY_SECONDS)
    assert empty.removed == ()
    assert empty.kept == ()

    p_done = save_process(store, 3, State.COMPLETED, terminal_at=BASE_EPOCH)

    def make_snap(filename: str, content: bytes):
        h = workspaces.create(p_done.process_id)
        f = workspaces.path_for(h, p_done.process_id) / filename
        f.write_bytes(content)
        f.chmod(0o600)
        s = workspaces.snapshot(h)
        workspaces.destroy(h)
        return s

    snap_staged = make_snap("staged.bin", b"staged-content")
    snap_baseline = make_snap("base.bin", b"baseline-content")
    snap_ckpt = make_snap("ckpt.bin", b"checkpoint-content")

    for path in list((workspaces.root / "snapshots").iterdir()) + list((workspaces.root / "blobs").iterdir()):
        os.utime(path, (BASE_EPOCH, BASE_EPOCH))

    journal = EventJournal(store)
    journal.append(
        Event(
            p_done.process_id,
            "transaction.staged",
            {
                "workspace_id": "missing-ws",
                "snapshot_id": snap_staged.snapshot_id,
                "baseline_snapshot_id": snap_baseline.snapshot_id,
                "canonical_root": str(tmp_path / "canonical"),
                "baseline_revision": "rev-0",
            },
            event_id="ev-stage-snaps",
            timestamp=iso_at(BASE_EPOCH + 1),
        )
    )
    store.save_checkpoint(
        StoredCheckpoint(
            Checkpoint("fake", p_done.process_id, p_done.attempt_id, b"state", 1),
            snap_ckpt.snapshot_id,
        )
    )

    later = BASE_EPOCH + 5 * DAY_SECONDS
    r1 = sweep(store, workspaces, RetentionPolicy(workspace_days=0), dry_run=False, now=later, journal=journal)
    assert r1.removed == ()
    assert {p.name for p in (workspaces.root / "snapshots").iterdir()} == {
        snap_staged.snapshot_id,
        snap_baseline.snapshot_id,
        snap_ckpt.snapshot_id,
    }

    # Commit closes the pending transaction: both staged and baseline snapshots and their blobs are removed,
    # while the checkpointed snapshot and its blob survive.
    journal.append(Event(p_done.process_id, "workspace.committed", {}, event_id="ev-commit-snaps", timestamp=iso_at(BASE_EPOCH + 2)))
    r2 = sweep(store, workspaces, RetentionPolicy(workspace_days=0), dry_run=False, now=later + 1, journal=journal)
    assert {i.identity for i in r2.removed if i.kind == "snapshot"} == {
        snap_staged.snapshot_id,
        snap_baseline.snapshot_id,
    }
    assert {i.identity for i in r2.removed if i.kind == "blob"} == {
        dict(snap_staged.files)["staged.bin"],
        dict(snap_baseline.files)["base.bin"],
    }
    assert {p.name for p in (workspaces.root / "snapshots").iterdir()} == {snap_ckpt.snapshot_id}
    assert {p.name for p in (workspaces.root / "blobs").iterdir()} == {dict(snap_ckpt.files)["ckpt.bin"]}


def test_canonical_revisions_multi_root_receipt_order_pinning_and_journaling(tmp_path: Path) -> None:
    store = MemoryStore()
    workspaces = LocalWorkspaces(tmp_path / "workspaces")
    other = LocalWorkspaces(tmp_path / "other")

    p_owner = save_process(store, 4, State.COMPLETED, terminal_at=BASE_EPOCH)
    canon_a = CanonicalDirectory(tmp_path / "canon_a")
    canon_b = CanonicalDirectory(tmp_path / "canon_b")
    missing_dir = tmp_path / "nonexistent_canonical"
    plain_dir = tmp_path / "not_a_canonical_dir"
    plain_dir.mkdir()

    initial_a = canon_a.revision
    initial_b = canon_b.revision
    os.utime(canon_a.versions / initial_a, (BASE_EPOCH - 1000, BASE_EPOCH - 1000))
    os.utime(canon_b.versions / initial_b, (BASE_EPOCH - 1000, BASE_EPOCH - 1000))

    def publish(canon: CanonicalDirectory, owner_id: str, text: str, receipt_epoch: float) -> str:
        handle = other.create(owner_id)
        tx = WorkspaceTransaction(other, handle, canon)
        (other.path_for(handle, owner_id) / "data.txt").write_text(text, encoding="utf-8", newline="\n")
        snap = other.snapshot(handle)
        committed = tx.commit(VerificationReport(snap.snapshot_id, True, (), (), (), (), True))
        rev = str(committed.payload["revision"])
        # Write a deterministic receipt timestamp so ordering by commit.json is exercised directly.
        receipt = Event(
            owner_id,
            "workspace.committed",
            dict(committed.payload),
            event_id=committed.event_id,
            timestamp=iso_at(receipt_epoch),
        )
        (canon.versions / rev / "commit.json").write_text(receipt.to_json(), encoding="utf-8", newline="\n")
        return rev

    r1 = publish(canon_a, p_owner.process_id, "one", BASE_EPOCH + 100)
    r2 = publish(canon_a, p_owner.process_id, "two", BASE_EPOCH + 200)
    r3 = publish(canon_a, p_owner.process_id, "three", BASE_EPOCH + 300)
    r4 = publish(canon_a, p_owner.process_id, "four", BASE_EPOCH + 400)
    assert canon_a.revision == r4

    # Invert directory mtimes so r1 looks newer on disk than r2, verifying commit.json timestamp takes precedence.
    os.utime(canon_a.versions / r1, (BASE_EPOCH + 900, BASE_EPOCH + 900))
    os.utime(canon_a.versions / r2, (BASE_EPOCH + 10, BASE_EPOCH + 10))

    # Add non-directory file and symlink inside versions/ -> must be ignored and preserved.
    stray_file = canon_a.versions / "stray.txt"
    stray_file.write_text("keep-me", encoding="utf-8", newline="\n")
    stray_link = canon_a.versions / "alias"
    stray_link.symlink_to(canon_a.versions / r4)

    # Publish two revisions on canon_b with an owner NOT present in store.
    b1 = publish(canon_b, "external-publisher", "b-one", BASE_EPOCH + 100)
    b2 = publish(canon_b, "external-publisher", "b-two", BASE_EPOCH + 200)
    assert canon_b.revision == b2

    # Pin r1 on canon_a (and also list b1 under canon_a's root to prove cross-root isolation).
    journal = EventJournal(store)
    journal.append(
        Event(
            p_owner.process_id,
            "transaction.staged",
            {
                "workspace_id": "w",
                "snapshot_id": "s",
                "baseline_snapshot_id": "b",
                "canonical_root": str(canon_a.root),
                "baseline_revision": r1,
            },
            event_id="ev-pin-r1",
            timestamp=iso_at(BASE_EPOCH + 500),
        )
    )

    # Pass 1: canonical_revisions=2 across all 4 roots (supplied via a generator iterable).
    roots = [canon_a.root, canon_b.root, missing_dir, plain_dir]
    pass1 = sweep(
        store,
        workspaces,
        RetentionPolicy(canonical_revisions=2),
        canonical=(p for p in roots),
        dry_run=False,
        now=BASE_EPOCH + 1000,
        journal=journal,
    )
    assert [(i.kind, i.identity, i.reason, i.process_id) for i in pass1.removed] == [
        ("revision", initial_a, "superseded", None),
    ]
    assert {(i.kind, i.identity, i.reason, i.process_id) for i in pass1.kept} == {
        ("revision", r1, "staged_baseline", p_owner.process_id),
        ("revision", str(missing_dir), "canonical_missing", None),
        ("revision", str(plain_dir), "canonical_missing", None),
    }
    assert not missing_dir.exists()
    assert not (canon_a.versions / initial_a).exists()
    assert (canon_a.versions / r1).is_dir()
    assert (canon_a.versions / r2).is_dir()
    assert (canon_a.versions / r3).is_dir()
    assert (canon_a.versions / r4).is_dir()
    assert (canon_b.versions / initial_b).is_dir()
    assert (canon_b.versions / b1).is_dir()

    # Pass 2: canonical_revisions=0 -> removes r3, r2 on canon_a (journaled on p_owner) and initial_b, b1 on canon_b (not journaled).
    pass2 = sweep(
        store,
        workspaces,
        RetentionPolicy(canonical_revisions=0),
        canonical=[canon_a.root, canon_b.root],
        dry_run=False,
        now=BASE_EPOCH + 1001,
        journal=journal,
    )
    removed_ids = {i.identity: i for i in pass2.removed}
    assert set(removed_ids) == {r3, r2, initial_b, b1}
    assert removed_ids[r3].process_id == p_owner.process_id and removed_ids[r3].bytes > 0
    assert removed_ids[r2].process_id == p_owner.process_id and removed_ids[r2].bytes > 0
    assert removed_ids[b1].process_id == "external-publisher" and removed_ids[b1].bytes > 0
    assert removed_ids[initial_b].process_id is None
    assert [(i.identity, i.reason) for i in pass2.kept] == [(r1, "staged_baseline")]

    journaled_revs = [e for e in journal if e.type == "retention.removed"]
    assert {e.payload["identity"] for e in journaled_revs} == {r3, r2}
    assert all(e.process_id == p_owner.process_id and e.payload["kind"] == "revision" for e in journaled_revs)
    assert stray_file.is_file() and stray_link.is_symlink()
    assert {p.name for p in canon_b.versions.iterdir()} == {b2}

    # Pass 3: rollback closes staged transaction -> r1 is now removed and journaled, leaving only current r4.
    journal.append(Event(p_owner.process_id, "workspace.rolled_back", {}, event_id="ev-unpin", timestamp=iso_at(BASE_EPOCH + 600)))
    pass3 = sweep(
        store,
        workspaces,
        RetentionPolicy(canonical_revisions=0),
        canonical=[canon_a.root],
        dry_run=False,
        now=BASE_EPOCH + 1002,
        journal=journal,
    )
    assert [(i.identity, i.reason, i.process_id) for i in pass3.removed] == [(r1, "superseded", p_owner.process_id)]
    assert pass3.kept == ()
    assert not (canon_a.versions / r1).exists()
    assert (canon_a.versions / r4).is_dir()
    assert (canon_a.path / "data.txt").read_text(encoding="utf-8") == "four"
    assert len([e for e in journal if e.type == "retention.removed"]) == 3
