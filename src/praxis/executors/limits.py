"""Resource limits of a sandboxed command, applied by ``prlimit`` before Bubblewrap starts."""

from dataclasses import dataclass
import shutil

from praxis._shared import ensure_int
from praxis.kernel.grants import AuthorityGrant

_MIB = 1024 * 1024


@dataclass(frozen=True)
class SandboxLimits:
    """Upper bounds of the host. They hold per process: a command that forks gets them once for every child."""

    cpu_seconds: int = 3600
    memory_mb: int = 16384
    open_files: int = 4096

    def __post_init__(self) -> None:
        for value, low in ((self.cpu_seconds, 1), (self.memory_mb, 64), (self.open_files, 16)):
            ensure_int(value, "invalid_sandbox_limit", minimum=low, maximum=2**31 - 1)

    def lowered_by(self, grant: AuthorityGrant | None) -> "SandboxLimits":
        if grant is None:
            return self
        return SandboxLimits(
            self.cpu_seconds if grant.cpu_sec is None else min(self.cpu_seconds, grant.cpu_sec),
            self.memory_mb if grant.mem_mb is None else min(self.memory_mb, grant.mem_mb),
            self.open_files,
        )

    def command(self) -> list[str]:
        """The prefix that sets soft and hard limits, so that nothing inside can raise them again."""
        binary = shutil.which("prlimit")
        if binary is None:
            raise ValueError("resource_limits_unavailable")
        return [
            binary, f"--cpu={self.cpu_seconds}", f"--as={self.memory_mb * _MIB}",
            f"--nofile={self.open_files}", "--core=0", "--",
        ]
