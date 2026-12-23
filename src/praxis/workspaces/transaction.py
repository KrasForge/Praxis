from collections.abc import Iterable
import os
from pathlib import Path
import shutil
from typing import Any

from praxis._shared import fresh_uuid, fsync_dir, make_dirs, sha256_hex
from praxis.kernel.events import Event
from praxis.kernel.proposals import RESERVED_PREFIX, published
from praxis.validators.policy import VerificationReport
from praxis.workspaces.local import (
    LocalWorkspaces,
    _encode_manifest,
    _file_lock,
    _is_sha256,
    _scan_tree,
    rmtree_with_handler,
)
from praxis.workspaces.protocol import Snapshot, WorkspaceError, WorkspaceHandle

_CLOSE_EVENTS = frozenset({"workspace.committed", "workspace.rolled_back", "candidate.released"})


def staged_transactions(events: Iterable[Event]) -> tuple[dict[str, dict[str, object]], dict[str, str]]:
    pending: dict[str, dict[str, object]] = {}
    abandoned: dict[str, str] = {}
    for ev in events:
        pid = ev.process_id
        if ev.type == "transaction.staged":
            pending[pid] = dict(ev.payload)
            abandoned.pop(pid, None)
        elif ev.type == "transaction.abandoned":
            pending.pop(pid, None)
            abandoned[pid] = str(ev.payload.get("reason"))
        elif ev.type in _CLOSE_EVENTS:
            pending.pop(pid, None)
            abandoned.pop(pid, None)
    return pending, abandoned


def _published_digest(snapshot: Snapshot) -> str:
    kept = [entry for entry in snapshot.files if published(entry[0])]
    return sha256_hex(_encode_manifest(kept))


def _fsync_tree(directory: Path) -> None:
    """The files and the names that lead to them."""
    for item in (directory, *directory.rglob("*")):
        if not item.is_symlink() and (item.is_file() or item.is_dir()):
            fsync_dir(item)
    fsync_dir(directory.parent)


def _load_rollback_blobs(
    blobs_dir: Path,
    files: tuple[tuple[str, str], ...],
) -> list[tuple[str, int, bytes]]:
    restored: list[tuple[str, int, bytes]] = []
    for rel, digest in files:
        try:
            if not _is_sha256(digest):
                raise WorkspaceError("corrupt rollback snapshot")
            raw = (blobs_dir / digest).read_bytes()
            if sha256_hex(raw) != digest:
                raise WorkspaceError("corrupt rollback snapshot")
            raw_mode, body = raw.split(b"\n", 1)
            mode = int(raw_mode)
        except (OSError, ValueError) as exc:
            raise WorkspaceError("corrupt rollback snapshot") from exc
        restored.append((rel, mode, body))
    return restored


def _clear_directory(target: Path) -> None:
    def _on_error(func: Any, path_str: str, exc: BaseException) -> None:
        if isinstance(exc, PermissionError):
            item = Path(path_str)
            parent = item.parent
            if parent.is_relative_to(target) and not parent.is_symlink():
                parent.chmod(0o700)
            if item.is_dir() and not item.is_symlink():
                item.chmod(0o700)
            func(path_str)
            return
        raise exc

    for child in target.iterdir():
        if child.is_dir() and not child.is_symlink():
            rmtree_with_handler(child, _on_error)
        else:
            child.unlink()


class CanonicalDirectory:
    def __init__(self, root: Path):
        self.root = root.resolve()
        self.versions = self.root / "versions"
        make_dirs(self.versions)
        self.pointer = self.root / "current"
        with _file_lock(self.root / "lock", exclusive=True):
            if not self.pointer.is_symlink():
                if self.pointer.exists():
                    raise WorkspaceError("canonical pointer must be a symlink")
                rev = fresh_uuid()
                make_dirs(self.versions / rev / "tree")
                self.pointer.symlink_to(Path("versions") / rev / "tree")
                fsync_dir(self.root)  # the journal is about to name this directory

    @classmethod
    def open(cls, root: Path) -> "CanonicalDirectory":
        if not root.is_dir() or not (root / "current").is_symlink():
            raise WorkspaceError("canonical directory unavailable")
        return cls(root)

    @property
    def path(self) -> Path:
        resolved = self.pointer.resolve(strict=True)
        if resolved.parent.parent != self.versions or resolved.name != "tree":
            raise WorkspaceError("canonical pointer escaped")
        return resolved

    @property
    def revision(self) -> str:
        return self.path.parent.name


class WorkspaceTransaction:
    def __init__(self, provider: LocalWorkspaces, handle: WorkspaceHandle, canonical: CanonicalDirectory):
        staged_dir = provider.path_for(handle, handle.process_id)
        if any(staged_dir.iterdir()):
            raise WorkspaceError("transaction requires an empty staged workspace")
        with _file_lock(canonical.root / "lock", exclusive=True):
            baseline_rev = canonical.revision
            shutil.copytree(canonical.path, staged_dir, dirs_exist_ok=True, symlinks=True)
            baseline_snap = provider.snapshot(handle)
        self._init_state(provider, handle, canonical, baseline_rev, baseline_snap)

    def _init_state(
        self,
        provider: LocalWorkspaces,
        handle: WorkspaceHandle,
        canonical: CanonicalDirectory,
        baseline_revision: str,
        baseline: Snapshot,
    ) -> None:
        self.provider = provider
        self.handle = handle
        self.canonical = canonical
        self.baseline_revision = baseline_revision
        self.baseline = baseline
        self.events: list[Event] = []
        self.committed = False

    @classmethod
    def resume(
        cls,
        provider: LocalWorkspaces,
        handle: WorkspaceHandle,
        canonical: CanonicalDirectory,
        baseline_revision: str,
        baseline: Snapshot,
    ) -> "WorkspaceTransaction":
        if baseline.workspace_id != handle.workspace_id:
            raise WorkspaceError("snapshot workspace mismatch")
        tx = cls.__new__(cls)
        tx._init_state(provider, handle, canonical, baseline_revision, baseline)
        return tx

    def record(self, snapshot_id: str) -> dict[str, str]:
        return {
            "workspace_id": self.handle.workspace_id,
            "snapshot_id": snapshot_id,
            "canonical_root": str(self.canonical.root),
            "baseline_revision": self.baseline_revision,
            "baseline_snapshot_id": self.baseline.snapshot_id,
        }

    def commit(self, report: VerificationReport) -> Event:
        if self.committed:
            raise WorkspaceError("transaction already committed")
        current = self.provider.snapshot(self.handle)
        if report.approved is not True or report.snapshot_id != current.snapshot_id:
            raise WorkspaceError("commit requires verification of current snapshot")
        with _file_lock(self.canonical.root / "lock", exclusive=True):
            if (
                self.canonical.revision != self.baseline_revision
                or _scan_tree(self.canonical.path)[1] != self.baseline.snapshot_id
            ):
                raise WorkspaceError("canonical_conflict")
            revision = fresh_uuid()
            version_dir = self.canonical.versions / revision
            version_dir.mkdir()
            staging_link = self.canonical.root / f".publish-{revision}"
            published_ok = False
            try:
                staged_dir = self.provider.path_for(self.handle, self.handle.process_id)
                tree_dir = version_dir / "tree"
                shutil.copytree(staged_dir, tree_dir, symlinks=True)
                # Strip kernel-reserved .praxis/ proposals before publishing into canonical storage.
                reserved_dir = tree_dir / RESERVED_PREFIX.rstrip("/")
                if reserved_dir.is_symlink() or reserved_dir.is_file():
                    reserved_dir.unlink()
                elif reserved_dir.is_dir():
                    shutil.rmtree(reserved_dir)
                elif reserved_dir.exists():
                    raise WorkspaceError("reserved_path_not_publishable")
                if _scan_tree(tree_dir)[1] != _published_digest(current):
                    raise WorkspaceError("staged_workspace_changed")
                event = Event(
                    self.handle.process_id,
                    "workspace.committed",
                    {
                        "workspace_id": self.handle.workspace_id,
                        "snapshot_id": current.snapshot_id,
                        "revision": revision,
                        "previous_revision": self.baseline_revision,
                    },
                )
                (version_dir / "commit.json").write_text(event.to_json(), encoding="utf-8")
                _fsync_tree(version_dir)
                staging_link.symlink_to(Path("versions") / revision / "tree")
                os.replace(staging_link, self.canonical.pointer)
                published_ok = True
                self.committed = True
                fsync_dir(self.canonical.root)
            finally:
                if not published_ok:
                    staging_link.unlink(missing_ok=True)
                    shutil.rmtree(version_dir, ignore_errors=True)
            self.events.append(event)
            return event

    def receipt(self) -> Event | None:
        return self.receipt_of(self.canonical)

    @staticmethod
    def receipt_of(canonical: CanonicalDirectory) -> Event | None:
        commit_file = canonical.path.parent / "commit.json"
        if not commit_file.exists():
            return None
        return Event.from_json(commit_file.read_text(encoding="utf-8"))

    def rollback(self) -> Event:
        if self.committed:
            raise WorkspaceError("published revisions cannot be rolled back implicitly")
        staged_dir = self.provider.path_for(self.handle, self.handle.process_id)
        restored = _load_rollback_blobs(self.provider.root / "blobs", self.baseline.files)
        _clear_directory(staged_dir)
        for rel, mode, body in restored:
            dest = staged_dir / rel
            if rel.endswith("/"):
                dest.mkdir(parents=True, exist_ok=True)
            else:
                dest.parent.mkdir(parents=True, exist_ok=True)
                dest.write_bytes(body)
                dest.chmod(mode)
        # Apply directory modes bottom-up so read-only parents do not block child writes.
        for rel, mode, _ in reversed(restored):
            if rel.endswith("/"):
                (staged_dir / rel).chmod(mode)
        event = Event(
            self.handle.process_id,
            "workspace.rolled_back",
            {
                "workspace_id": self.handle.workspace_id,
                "snapshot_id": self.baseline.snapshot_id,
            },
        )
        self.events.append(event)
        return event
