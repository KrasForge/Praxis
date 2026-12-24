from collections.abc import Iterator
from contextlib import contextmanager
from dataclasses import dataclass
from pathlib import Path
from tempfile import TemporaryDirectory
from typing import Any

from praxis._shared import fresh_uuid
from praxis.executors.limits import SandboxLimits
from praxis.executors.local import LocalProcessExecutor
from praxis.executors.outcomes import Outcome, OutcomeStatus
from praxis.executors.protocol import ExecutionRequest
from praxis.kernel.authority import Authority
from praxis.kernel.capabilities import Resource
from praxis.kernel.contracts import Check
from praxis.kernel.spec import ProcessSpec
from praxis.validators.protocol import CheckResult, CheckStatus, ValidationInput
from praxis.workspaces.local import LocalWorkspaces

_DEFAULT_TIMEOUT = 30
_STATUS_BY_OUTCOME = {
    OutcomeStatus.COMPLETED: CheckStatus.PASS,
    OutcomeStatus.FAILED: CheckStatus.FAIL,
}


def _write_snapshot_files(root: Path, files: tuple[tuple[str, bytes], ...]) -> None:
    for rel_path, content in files:
        dest = root / rel_path
        dest.parent.mkdir(parents=True, exist_ok=True)
        dest.write_bytes(content)


@dataclass(frozen=True)
class SnapshotCopy:
    process_id: str
    workspaces: LocalWorkspaces
    workspace_id: str
    path: Path


@contextmanager
def snapshot_copy(source: ValidationInput) -> Iterator[SnapshotCopy]:
    """A disposable workspace with the files of the snapshot."""
    with TemporaryDirectory(prefix="praxis-validator-") as tmpdir:
        workspaces = LocalWorkspaces(Path(tmpdir))
        handle = workspaces.create(source.process_id)
        ws_dir = workspaces.path_for(handle, source.process_id)
        _write_snapshot_files(ws_dir, source.files)
        yield SnapshotCopy(source.process_id, workspaces, handle.workspace_id, ws_dir)


async def run_in_copy(copy: SnapshotCopy, argv: list[str], timeout: Any, stdin: Any = "", limits: SandboxLimits = SandboxLimits()) -> Outcome | str:
    """One command in the sandbox of the local executor, in that copy; a string says why it did not start."""
    spec = ProcessSpec(objective="validate", executor="local", inputs={"argv": argv, "timeout": timeout, "stdin": stdin})
    runner = LocalProcessExecutor(copy.workspaces, limits=limits)
    req = ExecutionRequest(copy.process_id, fresh_uuid(), spec, copy.workspace_id, copy.path)
    started = await runner.start(req)
    if not started.applied:
        return started.reason
    return await runner.collect_result(req.attempt_id)


class CommandValidator:
    protocol_version = 1

    def __init__(self, authority: Authority):
        self.authority = authority

    async def validate(self, source: ValidationInput, check: Check) -> CheckResult:
        verdict = self.authority.authorize(source.process_id, Resource.EXECUTOR, "execute", "validator.command")
        if not verdict.allowed:
            return CheckResult(check.check_id, CheckStatus.UNAVAILABLE, "capability_denied")

        argv = check.parameters.get("argv")
        if not isinstance(argv, list) or not argv or not all(isinstance(tok, str) for tok in argv):
            return CheckResult(check.check_id, CheckStatus.ERROR, "invalid_validator_argv")

        with snapshot_copy(source) as copy:
            outcome = await run_in_copy(copy, argv, check.parameters.get("timeout", _DEFAULT_TIMEOUT), check.parameters.get("stdin", ""))
        if isinstance(outcome, str):
            return CheckResult(check.check_id, CheckStatus.ERROR, outcome)

        status = _STATUS_BY_OUTCOME.get(outcome.status, CheckStatus.ERROR)
        return CheckResult(
            check.check_id,
            status,
            outcome.reason,
            outcome.stdout,
            outcome.stderr,
            outcome.exit_code,
        )
