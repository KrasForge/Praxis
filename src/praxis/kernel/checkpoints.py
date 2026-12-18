import json
from pathlib import PurePosixPath
from typing import Any

from praxis._shared import sha256_hex
from praxis.executors.protocol import Checkpoint, CheckpointResult, ControlResult, ExecutionRequest, Executor
from praxis.kernel.authority import Authority
from praxis.kernel.capabilities import Resource
from praxis.kernel.events import Event
from praxis.kernel.lifecycle import State
from praxis.kernel.process import Process
from praxis.storage.protocol import ProcessStore, StoredCheckpoint
from praxis.workspaces.local import LocalWorkspaces, _is_sha256
from praxis.workspaces.protocol import WorkspaceError, WorkspaceHandle
from praxis.workspaces.transaction import _clear_directory


def _safe_snapshot_path(rel_path: Any) -> bool:
    if not isinstance(rel_path, str) or not rel_path or "\x00" in rel_path:
        return False
    parsed = PurePosixPath(rel_path)
    normalized = rel_path.removesuffix("/")
    return not parsed.is_absolute() and ".." not in parsed.parts and str(parsed) != "." and str(parsed) == normalized


def _checkpoint_matches(cp: Checkpoint | None, process: Process, executor: Executor) -> bool:
    if cp is None:
        return False
    desc = executor.descriptor
    return (cp.process_id, cp.attempt_id, cp.executor, cp.protocol_version) == (
        process.process_id,
        process.attempt_id,
        desc.name,
        desc.protocol_version,
    )


class CheckpointManager:
    def __init__(self, store: ProcessStore, workspaces: LocalWorkspaces, authority: Authority):
        self.store = store
        self.workspaces = workspaces
        self.authority = authority

    def _authorize(self, process: Process) -> None:
        pid = process.process_id
        self.authority.require(pid, Resource.EXECUTOR, "control", process.spec.executor)
        self.authority.require(pid, Resource.WORKSPACE, "snapshot", pid)

    async def capture(self, process: Process, executor: Executor, handle: WorkspaceHandle) -> CheckpointResult:
        self._authorize(process)
        if process.state not in (State.RUNNING, State.SUSPENDED):
            return CheckpointResult(ControlResult(True, False, "process_not_running"))
        if "checkpoint" not in executor.descriptor.features:
            return CheckpointResult(ControlResult(False, False, "checkpoint_unavailable"))

        captured = await executor.checkpoint(process.attempt_id)
        if not captured.control.applied:
            return captured
        if not _checkpoint_matches(captured.checkpoint, process, executor):
            return CheckpointResult(ControlResult(True, False, "checkpoint_identity_mismatch"))

        assert captured.checkpoint is not None
        snap = self.workspaces.snapshot(handle)
        self.store.save_checkpoint(StoredCheckpoint(captured.checkpoint, snap.snapshot_id))
        saved_event = Event(
            process.process_id,
            "checkpoint.saved",
            {
                "snapshot_id": snap.snapshot_id,
                "attempt_id": process.attempt_id,
                "executor": captured.checkpoint.executor,
            },
            parent_id=process.parent_id,
        )
        self.store.save(process, (saved_event,))
        return captured

    async def restore(self, process: Process, executor: Executor, handle: WorkspaceHandle) -> ControlResult:
        self._authorize(process)
        record = self.store.load_checkpoint(process.process_id)
        if record is None:
            return ControlResult(True, False, "checkpoint_not_found")
        if "restore" not in executor.descriptor.features:
            return ControlResult(False, False, "restore_unavailable")
        if not _checkpoint_matches(record.checkpoint, process, executor):
            return ControlResult(True, False, "incompatible_checkpoint")

        rollback_snap = self.workspaces.snapshot(handle)
        try:
            self.restore_workspace(handle, record.workspace_snapshot_id)
            ws_path = self.workspaces.path_for(handle, process.process_id)
            req = ExecutionRequest(
                process.process_id,
                process.attempt_id,
                process.spec,
                handle.workspace_id,
                ws_path,
            )
            outcome = await executor.restore(req, record.checkpoint)
            if not outcome.applied:
                self.restore_workspace(handle, rollback_snap.snapshot_id)
            return outcome
        except Exception:
            self.restore_workspace(handle, rollback_snap.snapshot_id)
            return ControlResult(True, False, "checkpoint_restore_error")

    def restore_workspace(self, handle: WorkspaceHandle, snapshot_id: str) -> None:
        if not _is_sha256(snapshot_id):
            raise WorkspaceError("invalid snapshot identity")
        manifest_bytes = (self.workspaces.root / "snapshots" / snapshot_id).read_bytes()
        if sha256_hex(manifest_bytes) != snapshot_id:
            raise WorkspaceError("corrupt snapshot manifest")

        raw_entries = json.loads(manifest_bytes)
        blobs_dir = self.workspaces.root / "blobs"
        staged: list[tuple[str, int, bytes]] = []
        for rel_path, digest in raw_entries:
            if not _safe_snapshot_path(rel_path):
                raise WorkspaceError("escaped snapshot path")
            if not _is_sha256(digest):
                raise WorkspaceError("invalid blob identity")
            blob = (blobs_dir / digest).read_bytes()
            if sha256_hex(blob) != digest:
                raise WorkspaceError("corrupt snapshot blob")
            raw_mode, body = blob.split(b"\n", 1)
            staged.append((rel_path, int(raw_mode), body))

        ws_root = self.workspaces.path_for(handle, handle.process_id)
        _clear_directory(ws_root)
        for rel_path, mode, body in staged:
            dest = ws_root / rel_path
            if rel_path.endswith("/"):
                dest.mkdir(parents=True, exist_ok=True)
            else:
                dest.parent.mkdir(parents=True, exist_ok=True)
                dest.write_bytes(body)
                dest.chmod(mode)
        # Apply directory modes bottom-up so read-only parents do not block child writes.
        for rel_path, mode, _ in reversed(staged):
            if rel_path.endswith("/"):
                (ws_root / rel_path).chmod(mode)
