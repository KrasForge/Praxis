"""Tests for LocalWorkspaces snapshots, load_snapshot, diff, and snapshot_lock."""

import os
import threading
from dataclasses import replace
from pathlib import Path

import pytest

from praxis.workspaces.local import LocalWorkspaces
from praxis.workspaces.protocol import Snapshot, WorkspaceDiff, WorkspaceError


def test_snapshot_empty_and_content_addressed_across_workspaces(tmp_path: Path) -> None:
    provider = LocalWorkspaces(tmp_path / "ws")
    first = provider.create("p1")
    second = provider.create("p2")

    empty_first = provider.snapshot(first)
    empty_second = provider.snapshot(second)
    assert empty_first.workspace_id == first.workspace_id
    assert empty_first.files == ()
    assert empty_first.snapshot_id == empty_second.snapshot_id
    assert isinstance(empty_first.snapshot_id, str) and empty_first.snapshot_id
    assert provider.snapshot(first) == empty_first

    # Populate both workspaces with identical nested files, empty dir, empty file, binary data, and explicit modes.
    for handle in (first, second):
        ws_dir = provider.path_for(handle, handle.process_id)
        sub = ws_dir / "alpha" / "beta"
        sub.mkdir(parents=True)
        (ws_dir / "alpha").chmod(0o750)
        sub.chmod(0o750)
        empty_dir = ws_dir / "empty_dir"
        empty_dir.mkdir()
        empty_dir.chmod(0o700)

        empty_file = ws_dir / "zero.bin"
        empty_file.write_bytes(b"")
        empty_file.chmod(0o644)

        binary_file = sub / "raw.bin"
        binary_file.write_bytes(b"\x00\x01\x7f\x80\xff")
        binary_file.chmod(0o600)

        utf8_file = ws_dir / "café.txt"
        utf8_file.write_text("héllo\n", encoding="utf-8")
        utf8_file.chmod(0o644)

    snap_first = provider.snapshot(first)
    snap_second = provider.snapshot(second)

    assert snap_first.workspace_id == first.workspace_id
    assert snap_second.workspace_id == second.workspace_id
    assert snap_first.snapshot_id == snap_second.snapshot_id
    assert snap_first.snapshot_id != empty_first.snapshot_id
    assert snap_first.files == snap_second.files
    assert [name for name, _ in snap_first.files] == [
        "alpha/",
        "alpha/beta/",
        "alpha/beta/raw.bin",
        "café.txt",
        "empty_dir/",
        "zero.bin",
    ]
    assert provider.snapshot(first) == snap_first


def test_snapshot_detects_content_and_mode_changes_preserving_unchanged_digests(tmp_path: Path) -> None:
    provider = LocalWorkspaces(tmp_path / "ws")
    handle = provider.create("p")
    ws_dir = provider.path_for(handle, "p")

    keep = ws_dir / "keep.txt"
    keep.write_bytes(b"unchanged")
    keep.chmod(0o644)

    target = ws_dir / "target.txt"
    target.write_bytes(b"v1")
    target.chmod(0o644)

    folder = ws_dir / "folder"
    folder.mkdir()
    folder.chmod(0o750)

    base = provider.snapshot(handle)
    base_map = dict(base.files)

    # Change content of target.txt -> target digest & snapshot_id change; keep & folder unchanged.
    target.write_bytes(b"v2")
    after_content = provider.snapshot(handle)
    content_map = dict(after_content.files)
    assert after_content.snapshot_id != base.snapshot_id
    assert content_map["target.txt"] != base_map["target.txt"]
    assert content_map["keep.txt"] == base_map["keep.txt"]
    assert content_map["folder/"] == base_map["folder/"]

    # Change only file mode of keep.txt -> keep digest & snapshot_id change.
    keep.chmod(0o755)
    after_file_mode = provider.snapshot(handle)
    file_mode_map = dict(after_file_mode.files)
    assert after_file_mode.snapshot_id != after_content.snapshot_id
    assert file_mode_map["keep.txt"] != content_map["keep.txt"]
    assert file_mode_map["target.txt"] == content_map["target.txt"]

    # Change only directory mode of folder/ -> folder digest & snapshot_id change.
    folder.chmod(0o700)
    after_dir_mode = provider.snapshot(handle)
    dir_mode_map = dict(after_dir_mode.files)
    assert after_dir_mode.snapshot_id != after_file_mode.snapshot_id
    assert dir_mode_map["folder/"] != file_mode_map["folder/"]
    assert dir_mode_map["keep.txt"] == file_mode_map["keep.txt"]


def test_snapshot_rejects_symlinks_and_special_files(tmp_path: Path) -> None:
    provider = LocalWorkspaces(tmp_path / "ws")
    handle = provider.create("p")
    ws_dir = provider.path_for(handle, "p")

    real_file = ws_dir / "real.txt"
    real_file.write_text("ok", encoding="utf-8")

    # 1. Symlink pointing to a file inside the workspace is rejected.
    internal_link = ws_dir / "internal_link"
    internal_link.symlink_to(real_file)
    with pytest.raises(WorkspaceError, match="symlinks"):
        provider.snapshot(handle)
    internal_link.unlink()

    # 2. Dangling symlink is rejected.
    dangling = ws_dir / "broken_link"
    dangling.symlink_to(ws_dir / "missing_target")
    with pytest.raises(WorkspaceError, match="symlinks"):
        provider.snapshot(handle)
    dangling.unlink()

    # 3. Symlink inside a nested directory pointing outside is rejected.
    nested = ws_dir / "sub"
    nested.mkdir()
    outside = tmp_path / "outside.txt"
    outside.write_text("secret", encoding="utf-8")
    nested_link = nested / "escape"
    nested_link.symlink_to(outside)
    with pytest.raises(WorkspaceError, match="symlinks"):
        provider.snapshot(handle)
    nested_link.unlink()

    # 4. Special file (FIFO) is rejected, and removing it allows snapshot to succeed.
    fifo = ws_dir / "pipe"
    os.mkfifo(fifo)
    with pytest.raises(WorkspaceError, match="special files"):
        provider.snapshot(handle)
    fifo.unlink()

    snap = provider.snapshot(handle)
    assert [name for name, _ in snap.files] == ["real.txt", "sub/"]


def test_load_snapshot_persistence_immutability_and_missing_rejection(tmp_path: Path) -> None:
    ws_root = tmp_path / "ws"
    provider = LocalWorkspaces(ws_root)
    handle = provider.create("p")

    # Before any snapshot exists, load_snapshot fails.
    with pytest.raises(WorkspaceError, match="snapshot unavailable"):
        provider.load_snapshot(handle.workspace_id, "0" * 64)

    empty_snap = provider.snapshot(handle)
    assert provider.load_snapshot(handle.workspace_id, empty_snap.snapshot_id) == empty_snap

    ws_dir = provider.path_for(handle, "p")
    (ws_dir / "a.txt").write_bytes(b"immutable")
    (ws_dir / "dir").mkdir()
    snap = provider.snapshot(handle)

    # Mutate files, then destroy workspace completely; persisted snapshot remains loadable from a fresh provider.
    (ws_dir / "a.txt").write_bytes(b"overwritten")
    (ws_dir / "extra.txt").write_bytes(b"added")
    provider.destroy(handle)

    reopened = LocalWorkspaces(ws_root)
    loaded = reopened.load_snapshot(handle.workspace_id, snap.snapshot_id)
    assert loaded == snap

    for bad_id in ("", "nonexistent", "0" * 64, "../records"):
        with pytest.raises(WorkspaceError, match="snapshot unavailable"):
            reopened.load_snapshot(handle.workspace_id, bad_id)


def test_diff_tracks_all_mutations_reverts_and_guards_mismatches(tmp_path: Path) -> None:
    provider = LocalWorkspaces(tmp_path / "ws")
    handle = provider.create("p")
    ws_dir = provider.path_for(handle, "p")

    f_keep = ws_dir / "keep.txt"
    f_keep.write_bytes(b"same")
    f_keep.chmod(0o644)

    f_edit = ws_dir / "edit.txt"
    f_edit.write_bytes(b"before")
    f_edit.chmod(0o644)

    f_mode = ws_dir / "mode.txt"
    f_mode.write_bytes(b"chmod-me")
    f_mode.chmod(0o644)

    f_remove = ws_dir / "remove.txt"
    f_remove.write_bytes(b"gone")
    f_remove.chmod(0o644)

    f_to_dir = ws_dir / "swap_a"
    f_to_dir.write_bytes(b"was-file")
    f_to_dir.chmod(0o644)

    d_to_file = ws_dir / "swap_b"
    d_to_file.mkdir()
    d_to_file.chmod(0o750)

    baseline = provider.snapshot(handle)
    assert provider.diff(handle, baseline) == WorkspaceDiff((), (), ())

    # Edit and revert back to original bytes + mode -> diff returns to empty.
    f_edit.write_bytes(b"temporary")
    assert provider.diff(handle, baseline) == WorkspaceDiff((), ("edit.txt",), ())
    f_edit.write_bytes(b"before")
    f_edit.chmod(0o644)
    assert provider.diff(handle, baseline) == WorkspaceDiff((), (), ())

    # Simultaneous additions, content/mode changes, removals, and file<->dir swaps.
    f_edit.write_bytes(b"after")
    f_mode.chmod(0o755)
    f_remove.unlink()
    f_to_dir.unlink()
    f_to_dir.mkdir()
    d_to_file.rmdir()
    d_to_file.write_bytes(b"now-file")
    added_dir = ws_dir / "new_dir"
    added_dir.mkdir()
    (added_dir / "child.txt").write_bytes(b"child")

    diff = provider.diff(handle, baseline)
    assert diff == WorkspaceDiff(
        added=("new_dir/", "new_dir/child.txt", "swap_a/", "swap_b"),
        changed=("edit.txt", "mode.txt"),
        removed=("remove.txt", "swap_a", "swap_b/"),
    )

    # Guard 1: snapshot belonging to a different workspace is rejected.
    other = provider.create("p")
    with pytest.raises(WorkspaceError, match="snapshot workspace mismatch"):
        provider.diff(other, baseline)

    # Guard 2: tampered snapshot_id is rejected.
    with pytest.raises(WorkspaceError, match="corrupt snapshot"):
        provider.diff(handle, replace(baseline, snapshot_id="0" * 64))

    # Guard 3: tampered files tuple with original snapshot_id is rejected.
    tampered_files = Snapshot(handle.workspace_id, baseline.snapshot_id, (("fake.txt", "0" * 64),))
    with pytest.raises(WorkspaceError, match="corrupt snapshot"):
        provider.diff(handle, tampered_files)

    # Guard 4: symlink or FIFO introduced before diff fails closed.
    fifo = ws_dir / "bad_fifo"
    os.mkfifo(fifo)
    with pytest.raises(WorkspaceError, match="special files"):
        provider.diff(handle, baseline)
    fifo.unlink()

    # Guard 5: destroyed handle fails closed.
    provider.destroy(handle)
    with pytest.raises(WorkspaceError):
        provider.diff(handle, baseline)


def test_snapshot_lock_shared_reentrancy_exception_release_and_exclusion(tmp_path: Path) -> None:
    provider = LocalWorkspaces(tmp_path / "ws")
    handle = provider.create("p")
    (provider.path_for(handle, "p") / "a.txt").write_text("data", encoding="utf-8")

    # Multiple shared locks can be held concurrently and allow snapshot() inside.
    with provider.snapshot_lock(exclusive=False) as outer_val:
        assert outer_val is None
        with provider.snapshot_lock() as inner_val:
            assert inner_val is None
            snap = provider.snapshot(handle)
            assert [name for name, _ in snap.files] == ["a.txt"]

    # Exception raised inside an exclusive lock propagates and releases the lock.
    with pytest.raises(RuntimeError, match="boom"):
        with provider.snapshot_lock(exclusive=True):
            raise RuntimeError("boom")

    with provider.snapshot_lock(exclusive=True) as ex_val:
        assert ex_val is None

    # Exclusive lock blocks a concurrent shared lock until the exclusive lock exits.
    order: list[str] = []
    ready = threading.Event()
    entered = threading.Event()

    def shared_reader() -> None:
        ready.set()
        with provider.snapshot_lock(exclusive=False):
            order.append("shared_entered")
            entered.set()

    with provider.snapshot_lock(exclusive=True):
        worker = threading.Thread(target=shared_reader)
        worker.start()
        assert ready.wait(timeout=5.0)
        assert not entered.wait(timeout=0.05)
        order.append("exclusive_exiting")

    worker.join(timeout=5.0)
    assert not worker.is_alive()
    assert entered.is_set()
    assert order == ["exclusive_exiting", "shared_entered"]
