from praxis.executors.features import ExecutorFeatures
from praxis.executors.outcomes import Outcome, OutcomeStatus
from praxis.executors.protocol import Checkpoint, CheckpointResult, ControlResult, ExecutionRequest


class FakeExecutor:
    def __init__(self, outcome: Outcome | None = None):
        self.outcome = outcome if outcome is not None else Outcome(OutcomeStatus.COMPLETED, "fake.completed")
        self.requests: dict[str, ExecutionRequest] = {}
        self.results: dict[str, Outcome] = {}

    @property
    def descriptor(self) -> ExecutorFeatures:
        return ExecutorFeatures("fake", frozenset({"cancel"}))

    async def start(self, request: ExecutionRequest) -> ControlResult:
        existing = self.requests.get(request.attempt_id)
        if existing is not None:
            if existing == request:
                return ControlResult(True, True, "duplicate")
            return ControlResult(True, False, "identity_conflict")
        self.requests[request.attempt_id] = request
        self.results[request.attempt_id] = self.outcome
        return ControlResult(True, True, "started")

    async def signal(self, attempt_id: str, signal: str) -> ControlResult:
        return ControlResult(False, False, "signal_unavailable")

    async def checkpoint(self, attempt_id: str) -> CheckpointResult:
        return CheckpointResult(ControlResult(False, False, "checkpoint_unavailable"))

    async def restore(self, request: ExecutionRequest, checkpoint: Checkpoint) -> ControlResult:
        return ControlResult(False, False, "restore_unavailable")

    async def cancel(self, attempt_id: str) -> ControlResult:
        reason = "already_terminal" if attempt_id in self.requests else "attempt_not_found"
        return ControlResult(True, False, reason)

    async def collect_result(self, attempt_id: str) -> Outcome:
        found = self.results.get(attempt_id)
        if found is None:
            return Outcome(OutcomeStatus.UNAVAILABLE, "attempt_not_found")
        return found
