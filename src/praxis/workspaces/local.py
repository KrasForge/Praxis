from collections.abc import Iterator, Sequence
from contextlib import contextmanager
import fcntl
import json
import os
from pathlib import Path
import shutil
import stat
import sys
import tempfile
from typing import Any
from uuid import UUID

from praxis._shared import fresh_uuid, fsync_dir, sha256_hex
from praxis.workspaces.protocol import Snapshot, WorkspaceDiff, WorkspaceError, WorkspaceHandle, WorkspaceInfo

_HEX = frozenset("0123456789abcdef")
_FEATURES = frozenset({"snapshot", "diff"})
_MAX_CHMOD_RECOVERIES = 10_000


def remove_tree(root: Path) -> None:
    """``shutil.rmtree`` that survives workload-created read-only directories (e.g. ``0o500``).

    Recovery is bounded and confined to ``root``: only real directories inside it are made
    writable again, symlinks are never followed, and other errors propagate.
    """
    budget = [_MAX_CHMOD_RECOVERIES]

    def recover(func: Any, path_str: str, exc: BaseException) -> None:
        item = Path(path_str)
        if not isinstance(exc, PermissionError) or budget[0] <= 0:
            raise exc
        budget[0] -= 1
        for directory in (item.parent, item):
            if (
                (directory == root or directory.is_relative_to(root))
                and not directory.is_symlink()
                and directory.is_dir()
            ):
                directory.chmod(0o700)
        func(path_str)

    rmtree_with_handler(root, recover)


def rmtree_with_handler(root: Path, handler: Any) -> None:
    """``shutil.rmtree`` with an ``onexc``-style handler on every supported Python (3.11 has only ``onerror``)."""
    if sys.version_info >= (3, 12):
        shutil.rmtree(root, onexc=handler)  # type: ignore[call-arg,unused-ignore]
    else:
        shutil.rmtree(root, onerror=lambda func, path, info: handler(func, path, info[1]))


def _is_sha256(digest: str) -> bool:
    return isinstance(digest, str) and len(digest) == 64 and all(ch in _HEX for ch in digest)


def _encode_manifest(entries: Sequence[tuple[str, str]]) -> bytes:
    return json.dumps(entries, separators=(",", ":")).encode("utf-8")


@contextmanager
def _file_lock(lock_path: Path, *, exclusive: bool) -> Iterator[None]:
    with lock_path.open("a") as fh:
        fcntl.flock(fh, fcntl.LOCK_EX if exclusive else fcntl.LOCK_SH)
        try:
            yield
        finally:
            fcntl.flock(fh, fcntl.LOCK_UN)


def _write_immutable(dest: Path, data: bytes) -> None:
    if dest.exists():
        return
    fd, tmp = tempfile.mkstemp(dir=dest.parent, prefix=".obj-")
    try:
        with os.fdopen(fd, "wb") as fh:
            fh.write(data)
            fh.flush()
            os.fsync(fh.fileno())  # a name that is taken is never written again, so it must never hold half a file
        os.replace(tmp, dest)
    finally:
        Path(tmp).unlink(missing_ok=True)


def _scan_tree(base: Path, *, blobs_dir: Path | None = None) -> tuple[bytes, str, tuple[tuple[str, str], ...]]:
    root = base.resolve()
    collected: list[tuple[str, str]] = []

    def walk(directory: Path, prefix: str) -> None:
        with os.scandir(directory) as listing:
            entries = sorted(listing, key=lambda e: e.name)
        for entry in entries:
            st = entry.stat(follow_symlinks=False)
            p = Path(entry.path)
            if stat.S_ISLNK(st.st_mode) or not p.resolve().is_relative_to(root):
                raise WorkspaceError("snapshot cannot contain symlinks")
            rel, mode = f"{prefix}{entry.name}", stat.S_IMODE(st.st_mode)
            if stat.S_ISDIR(st.st_mode):
                key, body = f"{rel}/", b"directory"
            elif stat.S_ISREG(st.st_mode):
                key = rel
                try:
                    fd = os.open(p, os.O_RDONLY | os.O_NOFOLLOW)
                except OSError as exc:
                    raise WorkspaceError("workspace changed during snapshot") from exc
                with os.fdopen(fd, "rb") as fh:
                    body, after = fh.read(), os.fstat(fh.fileno())
                if (st.st_ino, st.st_size, st.st_mtime_ns) != (after.st_ino, after.st_size, after.st_mtime_ns):
                    raise WorkspaceError("workspace changed during snapshot")
            else:
                raise WorkspaceError("snapshot cannot contain special files")
            blob = f"{mode}\n".encode("ascii") + body
            digest = sha256_hex(blob)
            if blobs_dir is not None:
                _write_immutable(blobs_dir / digest, blob)
            collected.append((key, digest))
            if stat.S_ISDIR(st.st_mode):
                walk(p, key)

    walk(root, "")
    manifest = _encode_manifest(collected)
    return manifest, sha256_hex(manifest), tuple(collected)


class LocalWorkspaces:
    protocol_version = 1

    def __init__(self, root: Path):
        self.root = root.resolve()
        self.data, self.records = self.root / "data", self.root / "records"
        for d in (self.root, self.data, self.records):
            d.mkdir(parents=True, exist_ok=True, mode=0o700)

    def _read_record(self, workspace_id: str) -> dict[str, Any]:
        UUID(workspace_id)
        parsed = json.loads((self.records / f"{workspace_id}.json").read_text(encoding="utf-8"))
        if not isinstance(parsed, dict):
            raise WorkspaceError("invalid workspace record")
        return parsed

    def create(self, process_id: str, *, retain: bool = False) -> WorkspaceHandle:
        handle = WorkspaceHandle(fresh_uuid(), process_id, "local")
        ws_dir = self.data / handle.workspace_id
        ws_dir.mkdir(mode=0o700)
        try:
            (self.records / f"{handle.workspace_id}.json").write_text(
                json.dumps({"process_id": process_id, "retain": retain}), encoding="utf-8"
            )
        except BaseException:
            ws_dir.rmdir()
            raise
        return handle

    def inspect(self, handle: WorkspaceHandle) -> WorkspaceInfo:
        self.path_for(handle, handle.process_id)
        return WorkspaceInfo(handle, bool(self._read_record(handle.workspace_id)["retain"]), _FEATURES)

    def path_for(self, handle: WorkspaceHandle, process_id: str) -> Path:
        try:
            if handle.provider != "local" or handle.process_id != process_id:
                raise WorkspaceError("workspace ownership mismatch")
            if self._read_record(handle.workspace_id)["process_id"] != process_id:
                raise WorkspaceError("workspace ownership mismatch")
            ws_dir = self.data / handle.workspace_id
            if ws_dir.is_symlink() or not ws_dir.is_dir() or ws_dir.resolve().parent != self.data:
                raise WorkspaceError("workspace path unavailable or escaped")
            return ws_dir
        except (OSError, ValueError, KeyError, TypeError) as exc:
            raise WorkspaceError("invalid or unavailable workspace") from exc

    @contextmanager
    def snapshot_lock(self, *, exclusive: bool = False) -> Iterator[None]:
        with _file_lock(self.root / "snapshot.lock", exclusive=exclusive):
            yield

    def snapshot(self, handle: WorkspaceHandle) -> Snapshot:
        with self.snapshot_lock():
            ws_dir = self.path_for(handle, handle.process_id)
            blobs, snaps = self.root / "blobs", self.root / "snapshots"
            blobs.mkdir(exist_ok=True, mode=0o700)
            snaps.mkdir(exist_ok=True, mode=0o700)
            manifest, snap_id, entries = _scan_tree(ws_dir, blobs_dir=blobs)
            _write_immutable(snaps / snap_id, manifest)
            for directory in (blobs, snaps, self.root):
                fsync_dir(directory)
            return Snapshot(handle.workspace_id, snap_id, entries)

    def load_snapshot(self, workspace_id: str, snapshot_id: str) -> Snapshot:
        try:
            if not _is_sha256(snapshot_id):
                raise WorkspaceError("corrupt snapshot")
            manifest = (self.root / "snapshots" / snapshot_id).read_bytes()
            parsed = json.loads(manifest)
            if sha256_hex(manifest) != snapshot_id or not isinstance(parsed, list):
                raise WorkspaceError("corrupt snapshot")
            blobs, checked, entries = self.root / "blobs", set(), []
            for item in parsed:
                if not isinstance(item, list) or len(item) != 2:
                    raise WorkspaceError("corrupt snapshot")
                rel, digest = str(item[0]), str(item[1])
                if digest not in checked:
                    if not _is_sha256(digest) or sha256_hex((blobs / digest).read_bytes()) != digest:
                        raise WorkspaceError("corrupt snapshot blob")
                    checked.add(digest)
                entries.append((rel, digest))
        except (OSError, ValueError, TypeError) as exc:
            raise WorkspaceError("snapshot unavailable") from exc
        return Snapshot(workspace_id, snapshot_id, tuple(entries))

    def diff(self, handle: WorkspaceHandle, baseline: Snapshot) -> WorkspaceDiff:
        if baseline.workspace_id != handle.workspace_id:
            raise WorkspaceError("snapshot workspace mismatch")
        if sha256_hex(_encode_manifest(baseline.files)) != baseline.snapshot_id:
            raise WorkspaceError("corrupt snapshot")
        prev, curr = dict(baseline.files), dict(self.snapshot(handle).files)
        return WorkspaceDiff(
            added=tuple(sorted(curr.keys() - prev.keys())),
            changed=tuple(sorted(k for k in prev.keys() & curr.keys() if prev[k] != curr[k])),
            removed=tuple(sorted(prev.keys() - curr.keys())),
        )

    def destroy(self, handle: WorkspaceHandle) -> None:
        remove_tree(self.path_for(handle, handle.process_id))
        (self.records / f"{handle.workspace_id}.json").unlink()

    def cleanup(self, handle: WorkspaceHandle) -> bool:
        if self.inspect(handle).retained:
            return False
        self.destroy(handle)
        return True
