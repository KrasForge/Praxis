from collections import deque
from dataclasses import dataclass
import os
from pathlib import Path
import shutil
import sys

_DEFAULT_ROOTS = (Path("/usr"), Path("/bin"), Path("/lib"), Path("/lib64"), Path(sys.base_prefix))
_SANDBOX_FLAGS = ("--unshare-all", "--die-with-parent", "--cap-drop", "ALL")
_MAX_SYMLINK_HOPS = 40
EGRESS_MOUNT = "/run/praxis-egress"


def _resolve_interpreter(executable: str) -> str:
    return str(Path(sys.executable).resolve()) if executable == sys.executable else executable


def _conflicts_with_workspace(mount: Path, workspace: Path) -> bool:
    return mount == Path("/") or workspace.is_relative_to(mount) or mount.is_relative_to(workspace)


def _sandbox_mounts(roots: tuple[Path, ...]) -> tuple[Path, ...]:
    mounts: list[Path] = []
    for entry in roots:
        if not entry.exists():
            continue
        target = entry.resolve()
        mounts.append(target)
        if entry != target:
            mounts.append(entry)
    return tuple(mounts)


@dataclass(frozen=True)
class LinuxIsolation:
    # Host-configured read-only runtime mounts; never derived from untrusted argv.
    runtime_roots: tuple[Path, ...] = _DEFAULT_ROOTS

    def command(
        self, argv: list[str], workspace: Path, *, readable: tuple[Path, ...] = (), egress: Path | None = None
    ) -> list[str]:
        """``readable`` are granted host paths, shown read-only. ``egress`` is the directory of an egress proxy."""
        bwrap_bin = shutil.which("bwrap")
        if sys.platform != "linux" or bwrap_bin is None:
            raise ValueError("isolation_unavailable")
        if workspace.is_symlink() or not workspace.is_dir() or workspace != workspace.resolve():
            raise ValueError("invalid_isolation_workspace")

        cmd = [bwrap_bin, *_SANDBOX_FLAGS]
        mounted: set[Path] = set()
        for entry in self.runtime_roots:
            if not entry.exists():
                continue
            target = entry.resolve()
            if _conflicts_with_workspace(target, workspace):
                raise ValueError("unsafe_runtime_mount")
            target_text = str(target)
            if target not in mounted:
                mounted.add(target)
                cmd.extend(("--ro-bind", target_text, target_text))
            if entry != target:
                cmd.extend(("--symlink", target_text, str(entry)))

        cmd.extend(("--proc", "/proc", "--dev", "/dev", "--tmpfs", "/tmp"))
        for path in readable:
            # A link could lead outside the granted scope, so only a real path is bound.
            if not path.exists() or path != path.resolve() or _conflicts_with_workspace(path, workspace):
                raise ValueError("unsafe_readable_mount")
            cmd.extend(("--ro-bind", str(path), str(path)))
        if egress is not None:
            cmd.extend(("--ro-bind", str(egress), EGRESS_MOUNT))
        ws_text = str(workspace)
        cmd.extend(("--bind", ws_text, ws_text, "--chdir", ws_text, "--"))
        cmd.append(_resolve_interpreter(argv[0]))
        cmd.extend(argv[1:])
        return cmd

    def environment_args(self, environment: dict[str, str]) -> bytes:
        """NUL-separated bwrap arguments that rebuild the workload environment inside the sandbox.

        Passed through ``--args <fd>`` so values stay out of ``/proc/<pid>/cmdline`` and out of
        the environment the host dynamic loader sees while starting ``bwrap`` itself.
        """
        parts = ["--clearenv"]
        for key, value in sorted(environment.items()):
            if not key or "=" in key or "\x00" in key or "\x00" in value:
                raise ValueError("invalid_environment")
            parts.extend(("--setenv", key, value))
        return b"".join(part.encode("utf-8") + b"\x00" for part in parts)

    def executable_path(self, executable: str) -> tuple[Path | None, Path]:
        program = _resolve_interpreter(executable)
        located = program if "/" in program else (shutil.which(program) or program)
        mounts = _sandbox_mounts(self.runtime_roots)
        queue = deque(Path(os.path.abspath(located)).parts[1:])
        cursor = Path("/")
        hops = 0

        while queue:
            cursor = cursor / queue.popleft()
            if not any(cursor.is_relative_to(m) or m.is_relative_to(cursor) for m in mounts):
                return None, cursor.joinpath(*queue)
            if cursor.is_symlink():
                hops += 1
                if hops > _MAX_SYMLINK_HOPS:
                    return None, cursor
                raw_target = Path(os.readlink(cursor))
                expanded = Path(os.path.normpath(raw_target if raw_target.is_absolute() else cursor.parent / raw_target))
                queue.extendleft(reversed(expanded.parts[1:]))
                cursor = Path("/")

        if cursor.is_file() and any(cursor.is_relative_to(m) for m in mounts):
            return cursor, cursor
        return None, cursor
