"""Tests for workspace protocol types and LocalWorkspaces lifecycle."""

import stat
from dataclasses import replace
from pathlib import Path
from uuid import uuid4

import pytest

from praxis.workspaces.local import LocalWorkspaces
from praxis.workspaces.protocol import (
    Snapshot,
    UnsupportedWorkspaceOperation,
    WorkspaceDiff,
    WorkspaceError,
    WorkspaceHandle,
    WorkspaceInfo,
    WorkspaceProvider,
)


def test_workspace_exception_hierarchy_and_codes() -> None:
    err = WorkspaceError("bad workspace")
    unsupported = UnsupportedWorkspaceOperation("no snapshot")

    assert isinstance(err, ValueError)
    assert isinstance(err, WorkspaceError)
    assert err.code == "workspace_error"
    assert str(err) == "bad workspace"

    assert isinstance(unsupported, ValueError)
    assert isinstance(unsupported, WorkspaceError)
    assert isinstance(unsupported, UnsupportedWorkspaceOperation)
    assert unsupported.code == "workspace_operation_unavailable"
    assert str(unsupported) == "no snapshot"


def test_workspace_handle_valid_equality_hash_and_invalid_identities() -> None:
    handle = WorkspaceHandle("ws-1", "proc-1", "local")
    same = WorkspaceHandle("ws-1", "proc-1", "local")
    other = WorkspaceHandle("ws-2", "proc-1", "local")

    assert handle.workspace_id == "ws-1"
    assert handle.process_id == "proc-1"
    assert handle.provider == "local"
    assert handle == same
    assert handle != other
    assert hash(handle) == hash(same)
    assert {handle, same, other} == {handle, other}

    invalid_cases: tuple[tuple[object, object, object], ...] = (
        ("", "proc-1", "local"),
        ("ws-1", "", "local"),
        ("ws-1", "proc-1", ""),
        ("", "", ""),
        (None, "proc-1", "local"),
        ("ws-1", None, "local"),
        ("ws-1", "proc-1", None),
        (123, "proc-1", "local"),
        ("ws-1", 456, "local"),
        ("ws-1", "proc-1", b"local"),
    )
    for bad_ws, bad_proc, bad_provider in invalid_cases:
        with pytest.raises(WorkspaceError, match="workspace identity required"):
            WorkspaceHandle(bad_ws, bad_proc, bad_provider)  # type: ignore[arg-type]


def test_workspace_value_objects_fields_equality_and_hashing() -> None:
    handle = WorkspaceHandle("ws-1", "proc-1", "local")
    info = WorkspaceInfo(handle, True, frozenset({"snapshot", "diff"}))
    assert info.handle == handle
    assert info.retained is True
    assert info.features == frozenset({"snapshot", "diff"})
    assert info == WorkspaceInfo(handle, True, frozenset({"diff", "snapshot"}))
    assert hash(info) == hash(WorkspaceInfo(handle, True, frozenset({"diff", "snapshot"})))

    empty_snap = Snapshot("ws-1", "snap-0", ())
    snap = Snapshot("ws-1", "snap-1", (("a.txt", "d1"), ("sub/", "d2")))
    assert empty_snap.files == ()
    assert snap.workspace_id == "ws-1"
    assert snap.snapshot_id == "snap-1"
    assert snap.files == (("a.txt", "d1"), ("sub/", "d2"))
    assert snap != empty_snap
    assert {snap, empty_snap} == {empty_snap, snap}

    empty_diff = WorkspaceDiff((), (), ())
    diff = WorkspaceDiff(("new.txt",), ("mod.txt",), ("old.txt",))
    assert empty_diff == WorkspaceDiff((), (), ())
    assert diff.added == ("new.txt",)
    assert diff.changed == ("mod.txt",)
    assert diff.removed == ("old.txt",)
    assert diff != empty_diff
    assert hash(diff) == hash(WorkspaceDiff(("new.txt",), ("mod.txt",), ("old.txt",)))


def test_workspace_provider_runtime_protocol_checks(tmp_path: Path) -> None:
    class CompleteProvider:
        protocol_version = 1

        def create(self, process_id: str, *, retain: bool = False) -> WorkspaceHandle:
            return WorkspaceHandle("id-1", process_id, "custom")

        def inspect(self, handle: WorkspaceHandle) -> WorkspaceInfo:
            return WorkspaceInfo(handle, False, frozenset({"snapshot"}))

        def snapshot(self, handle: WorkspaceHandle) -> Snapshot:
            return Snapshot(handle.workspace_id, "snap-id", ())

        def diff(self, handle: WorkspaceHandle, baseline: Snapshot) -> WorkspaceDiff:
            return WorkspaceDiff((), (), ())

        def destroy(self, handle: WorkspaceHandle) -> None:
            return None

    class MissingDestroyProvider:
        protocol_version = 1

        def create(self, process_id: str, *, retain: bool = False) -> WorkspaceHandle:
            return WorkspaceHandle("id-1", process_id, "custom")

        def inspect(self, handle: WorkspaceHandle) -> WorkspaceInfo:
            return WorkspaceInfo(handle, False, frozenset())

        def snapshot(self, handle: WorkspaceHandle) -> Snapshot:
            return Snapshot(handle.workspace_id, "snap-id", ())

        def diff(self, handle: WorkspaceHandle, baseline: Snapshot) -> WorkspaceDiff:
            return WorkspaceDiff((), (), ())

    class MissingVersionProvider:
        def create(self, process_id: str, *, retain: bool = False) -> WorkspaceHandle:
            return WorkspaceHandle("id-1", process_id, "custom")

        def inspect(self, handle: WorkspaceHandle) -> WorkspaceInfo:
            return WorkspaceInfo(handle, False, frozenset())

        def snapshot(self, handle: WorkspaceHandle) -> Snapshot:
            return Snapshot(handle.workspace_id, "snap-id", ())

        def diff(self, handle: WorkspaceHandle, baseline: Snapshot) -> WorkspaceDiff:
            return WorkspaceDiff((), (), ())

        def destroy(self, handle: WorkspaceHandle) -> None:
            return None

    complete = CompleteProvider()
    assert isinstance(complete, WorkspaceProvider)
    assert not isinstance(MissingDestroyProvider(), WorkspaceProvider)
    assert not isinstance(MissingVersionProvider(), WorkspaceProvider)
    assert not isinstance(object(), WorkspaceProvider)

    handle = complete.create("proc-a")
    assert complete.inspect(handle) == WorkspaceInfo(handle, False, frozenset({"snapshot"}))
    snap = complete.snapshot(handle)
    assert snap == Snapshot("id-1", "snap-id", ())
    assert complete.diff(handle, snap) == WorkspaceDiff((), (), ())
    complete.destroy(handle)

    local = LocalWorkspaces(tmp_path / "nested" / "ws-root")
    assert isinstance(local, WorkspaceProvider)
    assert local.protocol_version == 1


def test_local_workspaces_init_create_isolation_and_persistence(tmp_path: Path) -> None:
    root = tmp_path / "deep" / "dir" / ".." / "workspaces"
    provider = LocalWorkspaces(root)
    resolved_root = root.resolve()
    assert resolved_root.is_dir()
    assert stat.S_IMODE(resolved_root.stat().st_mode) == 0o700

    first = provider.create("proc-1")
    second = provider.create("proc-1", retain=True)
    assert first.provider == "local"
    assert second.provider == "local"
    assert first.process_id == "proc-1"
    assert second.process_id == "proc-1"
    assert isinstance(first.workspace_id, str) and first.workspace_id
    assert isinstance(second.workspace_id, str) and second.workspace_id
    assert first.workspace_id != second.workspace_id

    first_path = provider.path_for(first, "proc-1")
    second_path = provider.path_for(second, "proc-1")
    assert first_path != second_path
    assert first_path.is_dir()
    assert second_path.is_dir()
    assert list(first_path.iterdir()) == []
    assert list(second_path.iterdir()) == []
    assert stat.S_IMODE(first_path.stat().st_mode) == 0o700
    assert stat.S_IMODE(second_path.stat().st_mode) == 0o700

    (first_path / "only-first.txt").write_text("alpha", encoding="utf-8")
    assert not (second_path / "only-first.txt").exists()

    assert provider.inspect(first) == WorkspaceInfo(first, False, frozenset({"snapshot", "diff"}))
    assert provider.inspect(second) == WorkspaceInfo(second, True, frozenset({"snapshot", "diff"}))

    reopened = LocalWorkspaces(resolved_root)
    assert reopened.path_for(first, "proc-1") == first_path
    assert reopened.inspect(first) == WorkspaceInfo(first, False, frozenset({"snapshot", "diff"}))
    assert reopened.inspect(second) == WorkspaceInfo(second, True, frozenset({"snapshot", "diff"}))
    assert (reopened.path_for(first, "proc-1") / "only-first.txt").read_text(encoding="utf-8") == "alpha"

    with pytest.raises(WorkspaceError, match="workspace identity required"):
        provider.create("")


def test_local_workspaces_path_for_and_inspect_reject_invalid_or_tampered_handles(tmp_path: Path) -> None:
    provider = LocalWorkspaces(tmp_path / "ws")
    handle = provider.create("owner")

    for bad_handle, caller in (
        (handle, "other"),
        (replace(handle, process_id="other"), "other"),
        (replace(handle, provider="remote"), "owner"),
        (WorkspaceHandle("not-a-uuid", "owner", "local"), "owner"),
        (WorkspaceHandle("../escape", "owner", "local"), "owner"),
        (WorkspaceHandle(str(uuid4()), "owner", "local"), "owner"),
    ):
        with pytest.raises(WorkspaceError):
            provider.path_for(bad_handle, caller)

    for bad_inspect in (
        replace(handle, process_id="other"),
        replace(handle, provider="remote"),
        WorkspaceHandle("not-a-uuid", "owner", "local"),
        WorkspaceHandle(str(uuid4()), "owner", "local"),
    ):
        with pytest.raises(WorkspaceError):
            provider.inspect(bad_inspect)

    # Deleting the underlying directory or replacing it with a regular file or symlink fails closed.
    deleted_handle = provider.create("owner")
    deleted_path = provider.path_for(deleted_handle, "owner")
    deleted_path.rmdir()
    with pytest.raises(WorkspaceError):
        provider.path_for(deleted_handle, "owner")
    with pytest.raises(WorkspaceError):
        provider.inspect(deleted_handle)

    deleted_path.write_text("not a dir", encoding="utf-8")
    with pytest.raises(WorkspaceError):
        provider.path_for(deleted_handle, "owner")

    deleted_path.unlink()
    outside = tmp_path / "outside"
    outside.mkdir()
    deleted_path.symlink_to(outside, target_is_directory=True)
    with pytest.raises(WorkspaceError):
        provider.path_for(deleted_handle, "owner")


def test_local_workspaces_destroy_and_cleanup_state_sequences(tmp_path: Path) -> None:
    provider = LocalWorkspaces(tmp_path / "ws")

    # Retained workspace resists cleanup repeatedly, even across a reopened provider,
    # yet explicit destroy removes it and its nested contents.
    retained = provider.create("proc-retained", retain=True)
    retained_path = provider.path_for(retained, "proc-retained")
    nested = retained_path / "a" / "b"
    nested.mkdir(parents=True)
    (nested / "data.bin").write_bytes(b"\x00\x01\x02")

    assert provider.cleanup(retained) is False
    assert LocalWorkspaces(tmp_path / "ws").cleanup(retained) is False
    assert (retained_path / "a" / "b" / "data.bin").read_bytes() == b"\x00\x01\x02"

    # Destroying with wrong ownership fails and leaves workspace intact.
    with pytest.raises(WorkspaceError):
        provider.destroy(replace(retained, process_id="intruder"))
    with pytest.raises(WorkspaceError):
        provider.destroy(replace(retained, provider="other"))
    assert retained_path.is_dir()

    provider.destroy(retained)
    assert not retained_path.exists()

    # Every subsequent operation on the destroyed handle fails.
    with pytest.raises(WorkspaceError):
        provider.destroy(retained)
    with pytest.raises(WorkspaceError):
        provider.cleanup(retained)
    with pytest.raises(WorkspaceError):
        provider.inspect(retained)
    with pytest.raises(WorkspaceError):
        provider.path_for(retained, "proc-retained")
    with pytest.raises(WorkspaceError):
        provider.snapshot(retained)

    # Non-retained workspace is removed by cleanup; second cleanup fails.
    ephemeral = provider.create("proc-ephemeral", retain=False)
    ephemeral_path = provider.path_for(ephemeral, "proc-ephemeral")
    (ephemeral_path / "temp.txt").write_text("bye", encoding="utf-8")

    assert provider.cleanup(ephemeral) is True
    assert not ephemeral_path.exists()
    with pytest.raises(WorkspaceError):
        provider.cleanup(ephemeral)
    with pytest.raises(WorkspaceError):
        provider.inspect(ephemeral)
