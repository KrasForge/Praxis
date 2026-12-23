"""Keeps output that verification rejected, out of reach of the canonical directory."""

from collections.abc import Iterator
from dataclasses import asdict
import json
from pathlib import Path
import tempfile

from praxis._shared import dump_json, ensure_uuid, utc_now
from praxis.validators.policy import VerificationReport
from praxis.workspaces.local import LocalWorkspaces, remove_tree
from praxis.workspaces.protocol import WorkspaceHandle

DIRECTORY = "quarantine"


def quarantine_output(
    provider: LocalWorkspaces, handle: WorkspaceHandle, attempt_id: str, report: VerificationReport, reason: str
) -> Path:
    """Write the exact snapshot that was judged to ``quarantine/<attempt_id>/tree``, with ``report.json`` beside it."""
    ensure_uuid(attempt_id)
    snapshot = provider.load_snapshot(handle.workspace_id, report.snapshot_id)
    root = provider.root / DIRECTORY
    root.mkdir(exist_ok=True, mode=0o700)
    target = root / attempt_id
    if target.exists():
        return target
    staging = Path(tempfile.mkdtemp(dir=root, prefix=".new-"))
    try:
        tree = staging / "tree"
        tree.mkdir()
        for rel, digest in snapshot.files:
            path = tree / rel
            if rel.endswith("/"):
                path.mkdir(parents=True, exist_ok=True)
                continue
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes((provider.root / "blobs" / digest).read_bytes().split(b"\n", 1)[1])
            path.chmod(0o600)  # evidence to read, never a program to run
        (staging / "report.json").write_text(dump_json({
            "process_id": handle.process_id, "attempt_id": attempt_id, "reason": reason,
            "quarantined_at": utc_now(), "verification": asdict(report),
        }), encoding="utf-8")
        staging.rename(target)
    except BaseException:
        remove_tree(staging)
        raise
    return target


def quarantined(provider: LocalWorkspaces) -> Iterator[tuple[Path, str | None]]:
    """Every entry with the process it belongs to, or ``None`` when its report cannot be read."""
    root = provider.root / DIRECTORY
    if not root.is_dir():
        return
    for entry in sorted(root.iterdir()):
        try:
            owner = json.loads((entry / "report.json").read_text(encoding="utf-8"))["process_id"]
        except (OSError, ValueError, KeyError, TypeError):
            owner = None
        yield entry, owner if isinstance(owner, str) else None
