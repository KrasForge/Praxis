"""Deterministic behavioral scenarios for workspace protocol and LocalWorkspaces."""

import os
from dataclasses import replace

from praxis.workspaces.local import LocalWorkspaces
from praxis.workspaces.protocol import (
    Snapshot,
    UnsupportedWorkspaceOperation,
    WorkspaceError,
    WorkspaceHandle,
)


def scenario_error_codes_and_hierarchy():
    err = WorkspaceError("boom")
    unsupported = UnsupportedWorkspaceOperation("nope")
    return {
        "error_code": err.code,
        "error_is_value_error": isinstance(err, ValueError),
        "unsupported_code": unsupported.code,
        "unsupported_is_workspace_error": isinstance(unsupported, WorkspaceError),
    }


def scenario_empty_workspace_id_handle():
    return WorkspaceHandle("", "proc-1", "local")


def scenario_empty_process_id_handle():
    return WorkspaceHandle("ws-1", "", "local")


def scenario_empty_provider_handle():
    return WorkspaceHandle("ws-1", "proc-1", "")


def scenario_non_string_workspace_id_handle():
    return WorkspaceHandle(123, "proc-1", "local")  # type: ignore[arg-type]


def scenario_create_inspect_and_cleanup_sequence(tmp_path):
    provider = LocalWorkspaces(tmp_path / "ws")
    ephemeral = provider.create("proc-a")
    retained = provider.create("proc-a", retain=True)
    info_ephemeral = provider.inspect(ephemeral)
    info_retained = provider.inspect(retained)

    cleanup_retained_first = provider.cleanup(retained)
    cleanup_retained_reopened = LocalWorkspaces(tmp_path / "ws").cleanup(retained)
    cleanup_ephemeral = provider.cleanup(ephemeral)

    return {
        "distinct_ids": ephemeral.workspace_id != retained.workspace_id,
        "provider_name": ephemeral.provider,
        "ephemeral_retained": info_ephemeral.retained,
        "retained_flag": info_retained.retained,
        "features": sorted(info_ephemeral.features),
        "cleanup_retained_first": cleanup_retained_first,
        "cleanup_retained_reopened": cleanup_retained_reopened,
        "cleanup_ephemeral": cleanup_ephemeral,
        "retained_still_exists": provider.path_for(retained, "proc-a").is_dir(),
    }


def scenario_destroy_retained_then_inspect(tmp_path):
    provider = LocalWorkspaces(tmp_path / "ws")
    handle = provider.create("proc-r", retain=True)
    ws_dir = provider.path_for(handle, "proc-r")
    (ws_dir / "nested").mkdir()
    (ws_dir / "nested" / "file.txt").write_text("data", encoding="utf-8")
    provider.destroy(handle)
    return provider.inspect(handle)


def scenario_cleanup_twice_on_ephemeral(tmp_path):
    provider = LocalWorkspaces(tmp_path / "ws")
    handle = provider.create("proc-e", retain=False)
    provider.cleanup(handle)
    return provider.cleanup(handle)


def scenario_path_for_wrong_caller_process(tmp_path):
    provider = LocalWorkspaces(tmp_path / "ws")
    handle = provider.create("owner")
    return provider.path_for(handle, "intruder")


def scenario_path_for_wrong_provider_name(tmp_path):
    provider = LocalWorkspaces(tmp_path / "ws")
    handle = provider.create("owner")
    return provider.path_for(replace(handle, provider="remote"), "owner")


def scenario_path_for_traversal_workspace_id(tmp_path):
    provider = LocalWorkspaces(tmp_path / "ws")
    forged = WorkspaceHandle("../escape", "owner", "local")
    return provider.path_for(forged, "owner")


def scenario_snapshot_empty_and_identical_trees(tmp_path):
    provider = LocalWorkspaces(tmp_path / "ws")
    first = provider.create("p1")
    second = provider.create("p2")

    empty_one = provider.snapshot(first)
    empty_two = provider.snapshot(second)

    for handle in (first, second):
        ws_dir = provider.path_for(handle, handle.process_id)
        sub = ws_dir / "dir"
        sub.mkdir()
        sub.chmod(0o750)
        item = sub / "data.bin"
        item.write_bytes(b"\x00\xffhello")
        item.chmod(0o644)

    snap_one = provider.snapshot(first)
    snap_two = provider.snapshot(second)
    return {
        "empty_files": list(empty_one.files),
        "empty_same_id": empty_one.snapshot_id == empty_two.snapshot_id,
        "populated_same_id": snap_one.snapshot_id == snap_two.snapshot_id,
        "populated_same_files": snap_one.files == snap_two.files,
        "entry_names": [name for name, _ in snap_one.files],
        "non_empty_id": bool(snap_one.snapshot_id),
        "differs_from_empty": snap_one.snapshot_id != empty_one.snapshot_id,
    }


def scenario_snapshot_mode_changes_digest(tmp_path):
    provider = LocalWorkspaces(tmp_path / "ws")
    handle = provider.create("p")
    ws_dir = provider.path_for(handle, "p")
    item = ws_dir / "script.sh"
    item.write_bytes(b"#!/bin/sh\n")
    item.chmod(0o644)
    folder = ws_dir / "box"
    folder.mkdir()
    folder.chmod(0o750)

    before = provider.snapshot(handle)
    item.chmod(0o755)
    after_file_chmod = provider.diff(handle, before)
    folder.chmod(0o700)
    after_dir_chmod = provider.diff(handle, before)
    return {
        "after_file_chmod": (after_file_chmod.added, after_file_chmod.changed, after_file_chmod.removed),
        "after_dir_chmod": (after_dir_chmod.added, after_dir_chmod.changed, after_dir_chmod.removed),
    }


def scenario_snapshot_internal_symlink_error(tmp_path):
    provider = LocalWorkspaces(tmp_path / "ws")
    handle = provider.create("p")
    ws_dir = provider.path_for(handle, "p")
    real_file = ws_dir / "real.txt"
    real_file.write_text("ok", encoding="utf-8")
    (ws_dir / "alias.txt").symlink_to(real_file)
    return provider.snapshot(handle)


def scenario_snapshot_dangling_symlink_error(tmp_path):
    provider = LocalWorkspaces(tmp_path / "ws")
    handle = provider.create("p")
    ws_dir = provider.path_for(handle, "p")
    (ws_dir / "dangling").symlink_to(ws_dir / "nowhere")
    return provider.snapshot(handle)


def scenario_snapshot_fifo_special_file_error(tmp_path):
    provider = LocalWorkspaces(tmp_path / "ws")
    handle = provider.create("p")
    ws_dir = provider.path_for(handle, "p")
    os.mkfifo(ws_dir / "named_pipe")
    return provider.snapshot(handle)


def scenario_load_snapshot_after_workspace_destroyed(tmp_path):
    ws_root = tmp_path / "ws"
    provider = LocalWorkspaces(ws_root)
    handle = provider.create("p")
    ws_dir = provider.path_for(handle, "p")
    item = ws_dir / "keep.txt"
    item.write_bytes(b"durable")
    item.chmod(0o644)
    snap = provider.snapshot(handle)
    provider.destroy(handle)

    reopened = LocalWorkspaces(ws_root)
    loaded = reopened.load_snapshot(handle.workspace_id, snap.snapshot_id)
    return {
        "matches_original": loaded == snap,
        "entry_names": [name for name, _ in loaded.files],
    }


def scenario_load_snapshot_missing_id(tmp_path):
    provider = LocalWorkspaces(tmp_path / "ws")
    handle = provider.create("p")
    return provider.load_snapshot(handle.workspace_id, "0" * 64)


def scenario_diff_file_dir_swap_and_revert(tmp_path):
    provider = LocalWorkspaces(tmp_path / "ws")
    handle = provider.create("p")
    ws_dir = provider.path_for(handle, "p")

    node_a = ws_dir / "alpha"
    node_a.write_bytes(b"v1")
    node_a.chmod(0o644)

    node_b = ws_dir / "beta"
    node_b.mkdir()
    node_b.chmod(0o750)

    baseline = provider.snapshot(handle)

    node_a.write_bytes(b"v2")
    mid_diff = provider.diff(handle, baseline)

    node_a.write_bytes(b"v1")
    node_a.chmod(0o644)
    reverted_diff = provider.diff(handle, baseline)

    node_a.unlink()
    node_a.mkdir()
    node_b.rmdir()
    node_b.write_bytes(b"now-file")
    swapped_diff = provider.diff(handle, baseline)

    return {
        "mid": (mid_diff.added, mid_diff.changed, mid_diff.removed),
        "reverted": (reverted_diff.added, reverted_diff.changed, reverted_diff.removed),
        "swapped": (swapped_diff.added, swapped_diff.changed, swapped_diff.removed),
    }


def scenario_diff_other_workspace_snapshot(tmp_path):
    provider = LocalWorkspaces(tmp_path / "ws")
    first = provider.create("p")
    second = provider.create("p")
    snap = provider.snapshot(first)
    return provider.diff(second, snap)


def scenario_diff_tampered_files_tuple(tmp_path):
    provider = LocalWorkspaces(tmp_path / "ws")
    handle = provider.create("p")
    snap = provider.snapshot(handle)
    forged = Snapshot(handle.workspace_id, snap.snapshot_id, (("injected.txt", "0" * 64),))
    return provider.diff(handle, forged)
