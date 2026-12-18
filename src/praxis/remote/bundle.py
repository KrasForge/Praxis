import base64
from dataclasses import dataclass
import json
from pathlib import PurePosixPath
import shutil
from typing import Any

from praxis._shared import dump_json, ensure_int, is_rel_posix
from praxis.workspaces.local import LocalWorkspaces
from praxis.workspaces.protocol import WorkspaceHandle

_MAX_ENTRIES = 4096
_MAX_BYTES = 8 * 1024 * 1024


@dataclass(frozen=True)
class WorkspaceBundle:
    entries: tuple[tuple[str, str | None, int], ...]

    def __post_init__(self) -> None:
        if not isinstance(self.entries, tuple) or len(self.entries) > _MAX_ENTRIES:
            raise ValueError("workspace_bundle_too_large")
        names: set[str] = set()
        files: set[str] = set()
        size = 0
        for entry in self.entries:
            if not isinstance(entry, tuple) or len(entry) != 3:
                raise ValueError("invalid_bundle_entry")
            name, content, mode = entry
            if not is_rel_posix(name) or "\\" in name or name in names:
                raise ValueError("invalid_bundle_path")
            ensure_int(mode, "invalid_bundle_mode", minimum=0, maximum=0o777)
            names.add(name)
            if content is not None:
                if not isinstance(content, str):
                    raise ValueError("invalid_bundle_content")
                size += len(base64.b64decode(content, validate=True))
                files.add(name)
        if size > _MAX_BYTES:
            raise ValueError("workspace_bundle_too_large")
        if any(str(parent) in files for name in names for parent in PurePosixPath(name).parents):
            raise ValueError("bundle_file_directory_conflict")

    def to_json(self) -> str:
        return dump_json({"entries": self.entries})

    @classmethod
    def from_json(cls, raw: str) -> "WorkspaceBundle":
        data = json.loads(raw)
        if not isinstance(data, dict) or set(data) != {"entries"} or not isinstance(data["entries"], list):
            raise ValueError("invalid_workspace_bundle")
        entries: Any = tuple(tuple(e) for e in data["entries"])
        return cls(entries)

    @classmethod
    def capture(cls, provider: LocalWorkspaces, handle: WorkspaceHandle) -> "WorkspaceBundle":
        snap = provider.snapshot(handle)
        root = provider.path_for(handle, handle.process_id)
        entries: list[tuple[str, str | None, int]] = []
        for name, _ in snap.files:
            path = root / name
            data = None if name.endswith("/") else base64.b64encode(path.read_bytes()).decode()
            entries.append((name.rstrip("/"), data, path.stat().st_mode & 0o777))
        return cls(tuple(entries))

    def restore(self, provider: LocalWorkspaces, handle: WorkspaceHandle) -> None:
        provider.snapshot(handle)
        root = provider.path_for(handle, handle.process_id)
        for path in root.iterdir():
            if path.is_dir():
                shutil.rmtree(path)
            else:
                path.unlink()
        for name, content, _ in sorted(self.entries, key=lambda e: (len(PurePosixPath(e[0]).parts), e[0])):
            path = root / name
            path.parent.mkdir(parents=True, exist_ok=True)
            if content is None:
                path.mkdir(exist_ok=True)
            else:
                path.write_bytes(base64.b64decode(content, validate=True))
        for name, _, mode in sorted(self.entries, key=lambda e: len(PurePosixPath(e[0]).parts), reverse=True):
            (root / name).chmod(mode)
