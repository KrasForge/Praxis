from dataclasses import dataclass
from pathlib import Path
from typing import Protocol, runtime_checkable

from praxis._shared import ensure_v1
from praxis.executors.features import ExecutorFeatures
from praxis.executors.outcomes import Outcome
from praxis.kernel.spec import ProcessSpec

_MAX_CHECKPOINT_BYTES = 16 * 1024 * 1024


@dataclass(frozen=True)
class ExecutionRequest:
    process_id: str
    attempt_id: str
    spec: ProcessSpec
    workspace_id: str
    workspace_path: Path
    protocol_version: int = 1
    parent_id: str | None = None
    lineage_json: str | None = None
    trace_json: str | None = None
    # Attached by the kernel from active capabilities rather than user spec input.
    authority_json: str | None = None
    # The grant of a version 2 graph node, for an executor on this host.
    grant_json: str | None = None

    def __post_init__(self) -> None:
        ensure_v1(self.protocol_version, "unsupported executor protocol")
        if not (self.process_id and self.attempt_id and self.workspace_id):
            raise ValueError("execution identity required")


@dataclass(frozen=True)
class ControlResult:
    supported: bool
    applied: bool
    reason: str

    def __post_init__(self) -> None:
        if self.applied and not self.supported:
            raise ValueError("unsupported control cannot be applied")


@dataclass(frozen=True)
class Checkpoint:
    executor: str
    process_id: str
    attempt_id: str
    payload: bytes
    protocol_version: int = 1

    def __post_init__(self) -> None:
        for ident in (self.executor, self.process_id, self.attempt_id):
            if not isinstance(ident, str) or not ident or "\x00" in ident:
                raise ValueError("invalid_checkpoint_identity")
        ensure_v1(self.protocol_version, "unsupported_checkpoint_version")
        if not isinstance(self.payload, bytes) or len(self.payload) > _MAX_CHECKPOINT_BYTES:
            raise ValueError("invalid_checkpoint_payload")


@dataclass(frozen=True)
class CheckpointResult:
    control: ControlResult
    checkpoint: Checkpoint | None = None


@runtime_checkable
class Executor(Protocol):
    @property
    def descriptor(self) -> ExecutorFeatures: ...

    async def start(self, request: ExecutionRequest) -> ControlResult: ...

    async def signal(self, attempt_id: str, signal: str) -> ControlResult: ...

    async def checkpoint(self, attempt_id: str) -> CheckpointResult: ...

    async def restore(self, request: ExecutionRequest, checkpoint: Checkpoint) -> ControlResult: ...

    async def cancel(self, attempt_id: str) -> ControlResult: ...

    async def collect_result(self, attempt_id: str) -> Outcome: ...


@runtime_checkable
class GenerationSource(Protocol):
    """An executor that hands out generations itself, because it can lease one attempt more than once."""

    def generation_of(self, attempt_id: str) -> int | None: ...


@runtime_checkable
class CommitGuard(Protocol):
    def commit_allowed(self, attempt_id: str) -> bool: ...
