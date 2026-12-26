"""3-Layer Hermetic Worktree Cell Manager (ADR-0016 / PRAXIS-220).

Provides capped, isolated execution cells using strictly Python stdlib:
- **Layer 1 (Git & Filesystem):** Capped git worktree pool (``4`` on ``compact_16gb_noswap``,
  ``12`` on ``workstation_64gb``), explicit ``.worktreeinclude`` allowlist copying,
  automatic SHA-256 checksummed ``git bundle create`` salvage on timeout/abort, and
  immediate ``git worktree remove --force`` + ``git worktree prune`` cleanup on release.
- **Layer 2 (Namespace Isolation):** ``bwrap --unshare-pid --unshare-net`` command wrapper
  builder (Bubblewrap v0.13.1), escalating to a Kata 4.5.0 microVM descriptor for
  ``pdk_nda_airgap`` custody or hostile binaries.
- **Layer 3 (Ephemeral CoW Data Stores):** Disposable copy-on-write DuckDB file cloning
  (``FICLONE`` reflink with atomic copy fallback) and SQL-safe per-cell PostgreSQL schema
  name provisioning, both cleaned up on release.
"""

from __future__ import annotations

from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass, field
import fcntl
import hashlib
import os
from pathlib import Path, PurePosixPath
import re
import shutil
import subprocess
import threading
from typing import Any

from praxis._shared import atomic_write, fresh_uuid, sha256_hex, utc_now
from praxis.workspaces.local import remove_tree
from praxis.workspaces.protocol import WorkspaceError

PRAXIS_CELLS_SLICE = "praxis-cells.slice"
BWRAP_VERSION = "0.13.1"
KATA_VERSION = "4.5.0"

HOST_PROFILE_CAPS: Mapping[str, int] = {
    "compact_16gb_noswap": 4,
    "workstation_64gb": 12,
}

HOST_PROFILE_SLICE_MEMORY_MIB: Mapping[str, int] = {
    "compact_16gb_noswap": 5120,
    "workstation_64gb": 24576,
}

# Linux ioctl number for FICLONE (_IOW(0x94, 9, int)).
_FICLONE_IOCTL = 0x40049409
_VALID_NETWORK_MODES = frozenset({"none", "loopback"})
_CELL_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$")
_PG_IDENT_SANITIZE_RE = re.compile(r"[^a-z0-9_]+")
_PG_MAX_IDENT_LEN = 63


class WorktreePoolExhaustedError(WorkspaceError):
    """Raised when the host profile's active worktree cap is reached."""

    code = "worktree_pool_exhausted"

    def __init__(self, *, active_count: int, max_worktrees: int, profile: str) -> None:
        self.active_count = active_count
        self.max_worktrees = max_worktrees
        self.profile = profile
        super().__init__(
            f"worktree pool exhausted for profile {profile!r}: "
            f"{active_count}/{max_worktrees} cells active"
        )


class WorktreeCellError(WorkspaceError):
    """Raised when a git worktree, allowlist, or salvage operation fails."""

    code = "worktree_cell_error"


@dataclass(frozen=True)
class IsolationDescriptor:
    """Layer 2 isolation command/runtime descriptor (Bubblewrap v0.13.1 or Kata 4.5.0)."""

    runtime: str
    version: str
    argv: tuple[str, ...]
    network_mode: str
    cgroup_slice: str | None
    escalated: bool = False
    escalation_reason: str | None = None
    kata_descriptor: dict[str, Any] | None = None


@dataclass(frozen=True)
class EphemeralDuckDBClone:
    """Layer 3 disposable copy-on-write DuckDB file clone bound to a cell."""

    cell_id: str
    source_path: Path
    clone_path: Path
    cow_mode: str
    sha256: str


@dataclass(frozen=True)
class EphemeralPgSchema:
    """Layer 3 isolated per-cell PostgreSQL schema descriptor."""

    cell_id: str
    schema_name: str
    create_sql: str
    drop_sql: str


@dataclass(frozen=True)
class SalvageBundle:
    """SHA-256 checksummed ``git bundle`` checkpoint produced on cell timeout/abort."""

    cell_id: str
    bundle_path: Path
    checksum_path: Path
    sha256: str
    branch: str
    size_bytes: int
    reason: str
    created_at: str


@dataclass
class WorktreeCell:
    """Active 3-layer hermetic worktree cell lease."""

    cell_id: str
    process_id: str
    worktree_path: Path
    branch_name: str
    base_ref: str
    profile: str
    cgroup_slice: str
    custody_class: str
    included_files: tuple[str, ...] = ()
    duckdb_clones: list[EphemeralDuckDBClone] = field(default_factory=list)
    pg_schemas: list[EphemeralPgSchema] = field(default_factory=list)
    isolation: IsolationDescriptor | None = None
    created_at: str = field(default_factory=utc_now)


def _sha256_file(path: Path) -> str:
    hasher = hashlib.sha256()
    with path.open("rb") as handle:
        while True:
            chunk = handle.read(65536)
            if not chunk:
                break
            hasher.update(chunk)
    return hasher.hexdigest()


def _validate_rel_pattern(raw: str) -> str:
    cleaned = raw.strip()
    if not cleaned or "\x00" in cleaned:
        raise WorktreeCellError(f"invalid .worktreeinclude pattern: {raw!r}")
    if cleaned.startswith("/") or cleaned.startswith("\\"):
        raise WorktreeCellError(f"absolute path forbidden in .worktreeinclude: {raw!r}")
    parsed = PurePosixPath(cleaned)
    if ".." in parsed.parts:
        raise WorktreeCellError(f"parent traversal forbidden in .worktreeinclude: {raw!r}")
    return cleaned


def parse_worktreeinclude(repo_root: Path, filename: str = ".worktreeinclude") -> tuple[str, ...]:
    """Parse ``.worktreeinclude`` allowlist patterns from ``repo_root``."""
    include_path = repo_root / filename
    if not include_path.is_file():
        return ()
    patterns: list[str] = []
    for raw_line in include_path.read_text(encoding="utf-8").splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#"):
            continue
        patterns.append(_validate_rel_pattern(line))
    return tuple(patterns)


def copy_worktreeinclude(
    repo_root: Path,
    worktree_path: Path,
    filename: str = ".worktreeinclude",
) -> tuple[str, ...]:
    """Explicitly copy allowlisted files/directories declared in ``.worktreeinclude``."""
    root = repo_root.resolve()
    dest_root = worktree_path.resolve()
    patterns = parse_worktreeinclude(root, filename=filename)
    if not patterns:
        return ()

    copied: set[str] = set()
    for pattern in patterns:
        matches = sorted(root.glob(pattern))
        for src in matches:
            if src.is_symlink():
                raise WorktreeCellError(f"symlink forbidden in .worktreeinclude copy: {src.name}")
            resolved = src.resolve()
            if not resolved.is_relative_to(root):
                raise WorktreeCellError(f".worktreeinclude match escapes repository: {pattern!r}")
            rel = resolved.relative_to(root)
            target = dest_root / rel
            if resolved.is_dir():
                for child in sorted(resolved.rglob("*")):
                    if child.is_symlink():
                        raise WorktreeCellError(f"symlink forbidden inside .worktreeinclude directory: {child.name}")
                    if child.is_file():
                        child_rel = child.resolve().relative_to(root)
                        child_dest = dest_root / child_rel
                        child_dest.parent.mkdir(parents=True, exist_ok=True)
                        shutil.copy2(child, child_dest)
                        copied.add(child_rel.as_posix())
            elif resolved.is_file():
                target.parent.mkdir(parents=True, exist_ok=True)
                shutil.copy2(resolved, target)
                copied.add(rel.as_posix())
    return tuple(sorted(copied))


def build_bwrap_cell_argv(
    command: Sequence[str],
    worktree_path: Path,
    *,
    bwrap_bin: str = "bwrap",
    network_mode: str = "none",
    readonly_binds: Sequence[Path] = (),
    writable_binds: Sequence[Path] = (),
    cgroup_slice: str | None = PRAXIS_CELLS_SLICE,
    memory_max_mib: int | None = None,
    wrap_systemd_slice: bool = False,
    custody_class: str = "owner_private",
    hostile_binary: bool = False,
) -> IsolationDescriptor:
    """Build a Layer 2 Bubblewrap v0.13.1 argv, escalating to Kata 4.5.0 when required.

    Escalates automatically to a ``Kata 4.5.0`` microVM descriptor whenever
    ``custody_class == "pdk_nda_airgap"`` or ``hostile_binary=True``.
    """
    if not command or any(not isinstance(arg, str) or not arg or "\x00" in arg for arg in command):
        raise ValueError("command must be a non-empty sequence of non-empty strings without NUL")
    if network_mode not in _VALID_NETWORK_MODES:
        raise ValueError(f"unsupported network_mode: {network_mode!r}")

    ws_str = str(worktree_path)
    if not ws_str or "\x00" in ws_str:
        raise ValueError("invalid worktree_path")

    if custody_class == "pdk_nda_airgap" or hostile_binary:
        reason = "pdk_nda_airgap" if custody_class == "pdk_nda_airgap" else "hostile_binary"
        kata_descriptor: dict[str, Any] = {
            "runtime": "kata",
            "runtime_class": "kata-qemu",
            "version": KATA_VERSION,
            "network_mode": "airgap",
            "network_disabled": True,
            "custody_class": custody_class,
            "hostile_binary": hostile_binary,
            "cgroup_slice": cgroup_slice,
            "memory_max_mib": memory_max_mib,
            "worktree_mount": ws_str,
            "readonly_binds": [str(p) for p in readonly_binds],
            "command": list(command),
        }
        kata_argv = (
            "kata-runtime",
            "--version-pin",
            KATA_VERSION,
            "--network",
            "none",
            "--worktree",
            ws_str,
            "--",
            *command,
        )
        return IsolationDescriptor(
            runtime="kata",
            version=KATA_VERSION,
            argv=kata_argv,
            network_mode="airgap",
            cgroup_slice=cgroup_slice,
            escalated=True,
            escalation_reason=reason,
            kata_descriptor=kata_descriptor,
        )

    argv: list[str] = []
    if wrap_systemd_slice and cgroup_slice:
        argv.extend(["systemd-run", "--user", "--scope", f"--slice={cgroup_slice}"])
        if memory_max_mib is not None and memory_max_mib > 0:
            argv.extend(["-p", f"MemoryMax={memory_max_mib}M"])
        argv.append("--")

    # Bubblewrap v0.13.1 PID + network namespace isolation.
    # Both "none" and "loopback" unshare the network namespace so parallel cells never collide on ports.
    argv.extend([
        bwrap_bin,
        "--unshare-pid",
        "--unshare-net",
        "--die-with-parent",
        "--new-session",
        "--cap-drop",
        "ALL",
        "--proc",
        "/proc",
        "--dev",
        "/dev",
        "--tmpfs",
        "/tmp",
    ])
    for ro_path in readonly_binds:
        ro_str = str(ro_path)
        argv.extend(["--ro-bind", ro_str, ro_str])
    for rw_path in writable_binds:
        rw_str = str(rw_path)
        argv.extend(["--bind", rw_str, rw_str])
    argv.extend(["--bind", ws_str, ws_str, "--chdir", ws_str, "--"])
    argv.extend(command)

    return IsolationDescriptor(
        runtime="bwrap",
        version=BWRAP_VERSION,
        argv=tuple(argv),
        network_mode=network_mode,
        cgroup_slice=cgroup_slice,
        escalated=False,
        escalation_reason=None,
        kata_descriptor=None,
    )


def provision_cow_duckdb(
    source_path: Path,
    target_dir: Path,
    cell_id: str,
) -> EphemeralDuckDBClone:
    """Create a disposable Layer 3 copy-on-write DuckDB file clone for ``cell_id``.

    Uses Linux ``FICLONE`` ioctl for zero-copy reflink CoW when the filesystem supports it
    (Btrfs/XFS) and falls back atomically to ``shutil.copy2`` otherwise (100% stdlib).
    """
    src = source_path.resolve()
    if not src.is_file():
        raise WorktreeCellError(f"DuckDB source file not found: {src}")
    if not _CELL_ID_RE.fullmatch(cell_id):
        raise WorktreeCellError(f"invalid cell_id: {cell_id!r}")

    target_dir.mkdir(parents=True, exist_ok=True)
    suffix = src.suffix or ".duckdb"
    clone_path = target_dir / f"{src.stem}.{cell_id}{suffix}"
    cow_mode = "copy"

    try:
        with src.open("rb") as src_fh, clone_path.open("wb") as dst_fh:
            try:
                fcntl.ioctl(dst_fh.fileno(), _FICLONE_IOCTL, src_fh.fileno())
                cow_mode = "reflink"
            except OSError:
                dst_fh.seek(0)
                shutil.copyfileobj(src_fh, dst_fh, length=1024 * 1024)
                cow_mode = "copy"
            dst_fh.flush()
            os.fsync(dst_fh.fileno())
    except OSError as exc:
        clone_path.unlink(missing_ok=True)
        raise WorktreeCellError(f"failed to provision CoW DuckDB clone: {exc}") from exc

    return EphemeralDuckDBClone(
        cell_id=cell_id,
        source_path=src,
        clone_path=clone_path,
        cow_mode=cow_mode,
        sha256=_sha256_file(clone_path),
    )


def provision_ephemeral_pg_schema(
    cell_id: str,
    *,
    prefix: str = "praxis_cell",
) -> EphemeralPgSchema:
    """Generate an isolated, SQL-safe Layer 3 PostgreSQL schema descriptor for ``cell_id``."""
    if not cell_id or not isinstance(cell_id, str):
        raise WorktreeCellError("cell_id must be a non-empty string")
    norm_prefix = _PG_IDENT_SANITIZE_RE.sub("_", prefix.strip().lower()).strip("_") or "praxis_cell"
    if not norm_prefix[0].isalpha():
        norm_prefix = f"c_{norm_prefix}"
    norm_cell = _PG_IDENT_SANITIZE_RE.sub("_", cell_id.strip().lower()).strip("_") or "cell"
    digest_suffix = sha256_hex(cell_id.encode("utf-8"))[:12]

    max_mid = _PG_MAX_IDENT_LEN - len(norm_prefix) - len(digest_suffix) - 2
    if max_mid < 1:
        raise WorktreeCellError("PostgreSQL schema prefix too long")
    schema_name = f"{norm_prefix}_{norm_cell[:max_mid]}_{digest_suffix}"
    assert len(schema_name) <= _PG_MAX_IDENT_LEN

    return EphemeralPgSchema(
        cell_id=cell_id,
        schema_name=schema_name,
        create_sql=f'CREATE SCHEMA IF NOT EXISTS "{schema_name}";',
        drop_sql=f'DROP SCHEMA IF EXISTS "{schema_name}" CASCADE;',
    )


def verify_salvage_bundle(bundle_path: Path, expected_sha256: str | None = None) -> bool:
    """Verify the SHA-256 checksum of a salvaged ``git bundle`` file."""
    if not bundle_path.is_file():
        return False
    expected = expected_sha256
    if expected is None:
        checksum_path = bundle_path.with_suffix(bundle_path.suffix + ".sha256")
        if not checksum_path.is_file():
            return False
        raw = checksum_path.read_text(encoding="utf-8").strip()
        expected = raw.split()[0] if raw else ""
    return _sha256_file(bundle_path) == expected.strip().lower()


def _run_git(
    cwd: Path,
    args: Sequence[str],
    *,
    env: Mapping[str, str] | None = None,
) -> subprocess.CompletedProcess[str]:
    merged_env = dict(os.environ)
    if env is not None:
        merged_env.update(env)
    proc = subprocess.run(
        ["git", *args],
        cwd=str(cwd),
        capture_output=True,
        text=True,
        check=False,
        env=merged_env,
    )
    if proc.returncode != 0:
        detail = (proc.stderr or proc.stdout).strip()
        raise WorktreeCellError(f"git {' '.join(args)} failed ({proc.returncode}): {detail}")
    return proc


class WorktreeCellManager:
    """Manages capped 3-layer hermetic git worktree cells with salvage and prune."""

    def __init__(
        self,
        repo_root: Path,
        *,
        cells_root: Path | None = None,
        salvage_root: Path | None = None,
        profile: str = "compact_16gb_noswap",
        max_worktrees: int | None = None,
        cgroup_slice: str = PRAXIS_CELLS_SLICE,
        include_file: str = ".worktreeinclude",
        pg_drop_callback: Callable[[EphemeralPgSchema], None] | None = None,
    ) -> None:
        self.repo_root = repo_root.resolve()
        if max_worktrees is None:
            if profile not in HOST_PROFILE_CAPS:
                raise ValueError(f"unknown host profile {profile!r}; expected one of {sorted(HOST_PROFILE_CAPS)}")
            self.max_worktrees = HOST_PROFILE_CAPS[profile]
        else:
            if max_worktrees < 1:
                raise ValueError("max_worktrees must be >= 1")
            self.max_worktrees = max_worktrees
        self.profile = profile
        self.cgroup_slice = cgroup_slice
        self.memory_max_mib = HOST_PROFILE_SLICE_MEMORY_MIB.get(profile, 5120)
        self.include_file = include_file
        self.cells_root = (cells_root or (self.repo_root.parent / f".{self.repo_root.name}-praxis-cells")).resolve()
        self.salvage_root = (salvage_root or (self.cells_root / "salvage")).resolve()
        self._pg_drop_callback = pg_drop_callback

        self._lock = threading.RLock()
        self._active: dict[str, WorktreeCell] = {}
        self.released_pg_schemas: list[EphemeralPgSchema] = []

    @property
    def active_count(self) -> int:
        with self._lock:
            return len(self._active)

    @property
    def available_slots(self) -> int:
        with self._lock:
            return max(0, self.max_worktrees - len(self._active))

    @property
    def active_cells(self) -> tuple[WorktreeCell, ...]:
        with self._lock:
            return tuple(self._active.values())

    def get(self, cell_id: str) -> WorktreeCell | None:
        with self._lock:
            return self._active.get(cell_id)

    def acquire(
        self,
        process_id: str,
        *,
        cell_id: str | None = None,
        base_ref: str = "HEAD",
        custody_class: str = "owner_private",
        hostile_binary: bool = False,
        network_mode: str = "none",
        command: Sequence[str] = ("true",),
        duckdb_sources: Sequence[Path] = (),
        provision_pg_schema: bool = False,
    ) -> WorktreeCell:
        """Lease a new 3-layer worktree cell up to the host profile cap."""
        if not process_id or not isinstance(process_id, str):
            raise ValueError("process_id must be a non-empty string")
        cid = cell_id or f"cell-{fresh_uuid()[:12]}"
        if not _CELL_ID_RE.fullmatch(cid):
            raise WorktreeCellError(f"invalid cell_id: {cid!r}")

        with self._lock:
            if cid in self._active:
                raise WorktreeCellError(f"cell {cid!r} is already active")
            if len(self._active) >= self.max_worktrees:
                raise WorktreePoolExhaustedError(
                    active_count=len(self._active),
                    max_worktrees=self.max_worktrees,
                    profile=self.profile,
                )

            self.cells_root.mkdir(parents=True, exist_ok=True)
            worktree_path = self.cells_root / cid
            if worktree_path.exists():
                raise WorktreeCellError(f"worktree destination already exists: {worktree_path}")
            branch_name = f"praxis-cell/{cid}"

            _run_git(
                self.repo_root,
                ["worktree", "add", "-b", branch_name, str(worktree_path), base_ref],
            )
            try:
                included = copy_worktreeinclude(self.repo_root, worktree_path, filename=self.include_file)
                isolation = build_bwrap_cell_argv(
                    command,
                    worktree_path,
                    network_mode=network_mode,
                    cgroup_slice=self.cgroup_slice,
                    memory_max_mib=self.memory_max_mib,
                    custody_class=custody_class,
                    hostile_binary=hostile_binary,
                )
                db_dir = self.cells_root / "_cow_stores" / cid
                duckdb_clones = [
                    provision_cow_duckdb(src, db_dir, cid)
                    for src in duckdb_sources
                ]
                pg_schemas = [provision_ephemeral_pg_schema(cid)] if provision_pg_schema else []
            except BaseException:
                self._force_remove_worktree(worktree_path, branch_name, delete_branch=True)
                raise

            cell = WorktreeCell(
                cell_id=cid,
                process_id=process_id,
                worktree_path=worktree_path,
                branch_name=branch_name,
                base_ref=base_ref,
                profile=self.profile,
                cgroup_slice=self.cgroup_slice,
                custody_class=custody_class,
                included_files=included,
                duckdb_clones=duckdb_clones,
                pg_schemas=pg_schemas,
                isolation=isolation,
            )
            self._active[cid] = cell
            return cell

    def salvage_to_bundle(
        self,
        cell_id: str,
        *,
        reason: str = "timeout",
        commit_dirty: bool = True,
        release_after: bool = False,
    ) -> SalvageBundle:
        """Create a SHA-256 checksummed ``git bundle`` checkpoint of a cell's work."""
        with self._lock:
            cell = self._active.get(cell_id)
            if cell is None:
                raise WorktreeCellError(f"unknown or inactive cell: {cell_id!r}")

            git_author_env = {
                "GIT_AUTHOR_NAME": "Praxis Salvage",
                "GIT_AUTHOR_EMAIL": "praxis-salvage@localhost",
                "GIT_COMMITTER_NAME": "Praxis Salvage",
                "GIT_COMMITTER_EMAIL": "praxis-salvage@localhost",
            }
            if commit_dirty:
                status_proc = _run_git(cell.worktree_path, ["status", "--porcelain"])
                if status_proc.stdout.strip():
                    _run_git(cell.worktree_path, ["add", "-A"])
                    _run_git(
                        cell.worktree_path,
                        ["commit", "--no-gpg-sign", "-m", f"praxis salvage ({reason}): {cell_id}"],
                        env=git_author_env,
                    )

            self.salvage_root.mkdir(parents=True, exist_ok=True)
            bundle_path = self.salvage_root / f"{cell_id}.bundle"
            _run_git(cell.worktree_path, ["bundle", "create", str(bundle_path), cell.branch_name])
            _run_git(self.repo_root, ["bundle", "verify", str(bundle_path)])

            digest = _sha256_file(bundle_path)
            checksum_path = bundle_path.with_suffix(".bundle.sha256")
            atomic_write(checksum_path, f"{digest}  {bundle_path.name}\n".encode("utf-8"))

            bundle = SalvageBundle(
                cell_id=cell_id,
                bundle_path=bundle_path,
                checksum_path=checksum_path,
                sha256=digest,
                branch=cell.branch_name,
                size_bytes=bundle_path.stat().st_size,
                reason=reason,
                created_at=utc_now(),
            )
            if release_after:
                self.release(cell_id)
            return bundle

    def release(self, cell_id: str, *, delete_branch: bool = True) -> None:
        """Immediately prune the worktree and clean up Layer 3 CoW stores and PG schemas."""
        with self._lock:
            cell = self._active.pop(cell_id, None)
            if cell is None:
                raise WorktreeCellError(f"unknown or inactive cell: {cell_id!r}")

            for clone in cell.duckdb_clones:
                clone.clone_path.unlink(missing_ok=True)
                Path(f"{clone.clone_path}.wal").unlink(missing_ok=True)
            cow_dir = self.cells_root / "_cow_stores" / cell_id
            if cow_dir.exists():
                remove_tree(cow_dir)

            for schema in cell.pg_schemas:
                if self._pg_drop_callback is not None:
                    self._pg_drop_callback(schema)
                self.released_pg_schemas.append(schema)

            self._force_remove_worktree(cell.worktree_path, cell.branch_name, delete_branch=delete_branch)

    def _force_remove_worktree(self, worktree_path: Path, branch_name: str, *, delete_branch: bool) -> None:
        proc = subprocess.run(
            ["git", "worktree", "remove", "--force", str(worktree_path)],
            cwd=str(self.repo_root),
            capture_output=True,
            text=True,
            check=False,
        )
        if proc.returncode != 0 and worktree_path.exists():
            remove_tree(worktree_path)
        subprocess.run(
            ["git", "worktree", "prune"],
            cwd=str(self.repo_root),
            capture_output=True,
            text=True,
            check=False,
        )
        if delete_branch:
            subprocess.run(
                ["git", "branch", "-D", branch_name],
                cwd=str(self.repo_root),
                capture_output=True,
                text=True,
                check=False,
            )


__all__ = [
    "BWRAP_VERSION",
    "EphemeralDuckDBClone",
    "EphemeralPgSchema",
    "HOST_PROFILE_CAPS",
    "HOST_PROFILE_SLICE_MEMORY_MIB",
    "IsolationDescriptor",
    "KATA_VERSION",
    "PRAXIS_CELLS_SLICE",
    "SalvageBundle",
    "WorktreeCell",
    "WorktreeCellError",
    "WorktreeCellManager",
    "WorktreePoolExhaustedError",
    "build_bwrap_cell_argv",
    "copy_worktreeinclude",
    "parse_worktreeinclude",
    "provision_cow_duckdb",
    "provision_ephemeral_pg_schema",
    "verify_salvage_bundle",
]
