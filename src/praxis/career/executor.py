"""The executor of a career worker: a closed list of commands, with the environment of the worker.

The usual executor of a worker runs anything in a sandbox without a network and without an environment. The browser of an
application needs both: it goes out through its own egress proxy, and contact data and keys come from the machine. So
these commands run outside that sandbox, and in return nobody can choose them: a workflow names one of the lines below,
word by word. Chromium itself, which reads what strangers wrote, is in a sandbox of its own (``techne.browser_cell.confine``).
"""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import replace
import os
from pathlib import Path

from praxis.executors.limits import SandboxLimits
from praxis.executors.local import LocalProcessExecutor
from praxis.executors.protocol import ControlResult, ExecutionRequest
from praxis.workspaces.local import LocalWorkspaces

COMMANDS = frozenset({
    *(("python3", "-m", "praxis.career", step) for step in ("prepare", "authorize", "receipt")),
    *(("python3", "-m", "techne.browser_cell", step, "--job", ".") for step in ("tailor", "stage", "submit", "deliver")),
})
#: What a command may see of the worker's environment. The token of the worker is not among it.
_NAMES = frozenset({"PATH", "HOME", "LANG", "TZDIR", "LOCALE_ARCHIVE", "FONTCONFIG_FILE", "PYTHONPATH", "SSL_CERT_FILE", "NIX_SSL_CERT_FILE"})
_PREFIXES = ("PRAXIS_CAREER_", "TECHNE_CAREER_", "TECHNE_CHROMIUM", "PLAYWRIGHT_")


class CareerExecutor(LocalProcessExecutor):
    def __init__(self, workspaces: LocalWorkspaces, environ: Mapping[str, str], *, limits: SandboxLimits = SandboxLimits()):
        super().__init__(workspaces, isolation=None, limits=limits)
        self.environment = {k: v for k, v in environ.items() if k in _NAMES or k.startswith(_PREFIXES)}

    def _prepare(
        self, request: ExecutionRequest, egress: Path | None = None
    ) -> tuple[list[str], Path, dict[str, str], bytes, float | None] | ControlResult:
        argv = request.spec.inputs.get("argv")
        if not isinstance(argv, list) or tuple(argv) not in COMMANDS:
            return ControlResult(True, False, "command_not_allowed")
        if request.spec.environment:
            return ControlResult(True, False, "unsafe_environment")
        prepared = super()._prepare(request, None)
        if isinstance(prepared, ControlResult):
            return prepared
        launch, directory, _, stdin, timeout = prepared
        # The workspace came from outside: Python must not import from it.
        return launch, directory, {**self.environment, "PYTHONSAFEPATH": "1", "PYTHONDONTWRITEBYTECODE": "1"}, stdin, timeout


def career_executor(workspaces: LocalWorkspaces, limits: SandboxLimits) -> CareerExecutor:
    """``memory_mb`` limits addresses, not memory, and Chromium reserves terabytes of them: with any usual limit it does not
    start. So it is lifted here, and the memory of a career worker is limited around it, by the cgroup of its service."""
    return CareerExecutor(workspaces, os.environ, limits=replace(limits, memory_mb=2**31 - 1))
