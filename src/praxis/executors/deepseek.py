import asyncio
import importlib
from pathlib import Path
import tempfile
from typing import Any

from praxis.executors._agents import (
    check_duplicate,
    collect_task,
    encode_prompt,
    extract_sdk_options,
    verify_workspace,
)
from praxis.executors.environment import unsafe_keys
from praxis.executors.fake import FakeExecutor
from praxis.executors.features import ExecutorFeatures
from praxis.executors.outcomes import Outcome, OutcomeStatus
from praxis.executors.protocol import ControlResult, ExecutionRequest
from praxis.kernel.authority import Authority
from praxis.kernel.capabilities import Resource
from praxis.workspaces.local import LocalWorkspaces

_ALLOWED_OPTIONS = frozenset({"model", "provider"})
_FINISH_STATUS = {
    "completed": OutcomeStatus.COMPLETED,
    "error": OutcomeStatus.FAILED,
}


class DeepSeekExecutor(FakeExecutor):
    def __init__(
        self,
        workspaces: LocalWorkspaces,
        authority: Authority,
        home_root: Path,
        *,
        isolated_worker: bool = False,
        sdk: Any = None,
    ):
        super().__init__()
        self.workspaces = workspaces
        self.authority = authority
        self.home_root = home_root.resolve()
        self.isolated_worker = isolated_worker
        self.sdk = sdk
        self.tasks: dict[str, asyncio.Task[Outcome]] = {}

    @property
    def descriptor(self) -> ExecutorFeatures:
        return ExecutorFeatures("deepseek", frozenset())

    async def start(self, request: ExecutionRequest) -> ControlResult:
        dup = check_duplicate(self.requests, request)
        if dup is not None:
            return dup
        if unsafe_keys(request.spec.environment):
            return ControlResult(True, False, "unsafe_environment")
        # Checked before authority because sdk-minimal permits unrestricted native tools.
        if self.isolated_worker is not True:
            return ControlResult(True, False, "isolation_required")
        if not self.authority.authorize(request.process_id, Resource.EXECUTOR, "execute", "deepseek").allowed:
            return ControlResult(True, False, "deepseek_capability_denied")
        try:
            verify_workspace(self.workspaces, request)
            native = extract_sdk_options(request.spec.metadata, "deepseek", _ALLOWED_OPTIONS)
            sdk_mod = self.sdk or importlib.import_module("deepseek_harness")
            self.home_root.mkdir(parents=True, exist_ok=True)
        except (ImportError, OSError, ValueError, TypeError):
            return ControlResult(True, False, "deepseek_unavailable")

        self.requests[request.attempt_id] = request
        self.tasks[request.attempt_id] = asyncio.create_task(
            asyncio.to_thread(self._execute_sync, request, sdk_mod, native)
        )
        return ControlResult(True, True, "started")

    def _execute_sync(self, request: ExecutionRequest, sdk_mod: Any, native: dict[str, str]) -> Outcome:
        try:
            ws_text = str(request.workspace_path)
            with tempfile.TemporaryDirectory(dir=self.home_root) as dsh_home:
                with sdk_mod.DeepSeekHarness(
                    cwd=ws_text,
                    runtime_cwd=ws_text,
                    dsh_home=dsh_home,
                    profile="sdk-minimal",
                    env=request.spec.environment,
                    **native,
                ) as harness:
                    run_result = harness.run(encode_prompt(request), session_id=request.attempt_id)
            finish = run_result.finish_reason
            status = _FINISH_STATUS.get(finish, OutcomeStatus.PARTIAL)
            outcome = Outcome(status, f"deepseek_{finish or 'incomplete'}", run_result.final_response)
        except Exception:
            outcome = Outcome(OutcomeStatus.UNAVAILABLE, "deepseek_transport_error", retryable=True)
        self.results[request.attempt_id] = outcome
        return outcome

    async def collect_result(self, attempt_id: str) -> Outcome:
        return await collect_task(self.tasks, attempt_id)

    async def cancel(self, attempt_id: str) -> ControlResult:
        return ControlResult(False, False, "cancel_unavailable")
