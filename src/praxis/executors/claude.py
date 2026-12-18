import asyncio
import importlib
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

_ALLOWED_OPTIONS = frozenset({"model"})


class ClaudeExecutor(FakeExecutor):
    def __init__(
        self,
        workspaces: LocalWorkspaces,
        authority: Authority,
        sdk: Any = None,
        *,
        isolated_worker: bool = False,
    ):
        super().__init__()
        self.workspaces = workspaces
        self.authority = authority
        self.sdk = sdk
        self.isolated_worker = isolated_worker
        self.tasks: dict[str, asyncio.Task[Outcome]] = {}

    @property
    def descriptor(self) -> ExecutorFeatures:
        return ExecutorFeatures("claude", frozenset())

    async def start(self, request: ExecutionRequest) -> ControlResult:
        dup = check_duplicate(self.requests, request)
        if dup is not None:
            return dup
        if unsafe_keys(request.spec.environment):
            return ControlResult(True, False, "unsafe_environment")
        if not self.authority.authorize(request.process_id, Resource.EXECUTOR, "execute", "claude").allowed:
            return ControlResult(True, False, "claude_capability_denied")
        if self.isolated_worker is not True:
            return ControlResult(True, False, "isolation_required")
        try:
            ws_dir = verify_workspace(self.workspaces, request)
            native = extract_sdk_options(request.spec.metadata, "claude", _ALLOWED_OPTIONS)
            sdk_mod = self.sdk or importlib.import_module("claude_agent_sdk")
            # Tool-free by default; allowed_tools alone does not enforce host isolation.
            options = sdk_mod.ClaudeAgentOptions(
                cwd=str(ws_dir),
                tools=[],
                setting_sources=[],
                strict_mcp_config=True,
                mcp_servers={},
                permission_mode="dontAsk",
                env=request.spec.environment,
                **native,
            )
        except (ImportError, OSError, ValueError, TypeError):
            return ControlResult(True, False, "claude_unavailable")

        self.requests[request.attempt_id] = request
        self.tasks[request.attempt_id] = asyncio.create_task(self._execute(request, sdk_mod, options))
        return ControlResult(True, True, "started")

    async def _execute(self, request: ExecutionRequest, sdk_mod: Any, options: Any) -> Outcome:
        outcome = Outcome(OutcomeStatus.PARTIAL, "claude_missing_result")
        try:
            prompt = encode_prompt(request)
            async for message in sdk_mod.query(prompt=prompt, options=options):
                if isinstance(message, sdk_mod.ResultMessage):
                    if message.is_error:
                        status = OutcomeStatus.FAILED
                    elif message.subtype == "success":
                        status = OutcomeStatus.COMPLETED
                    else:
                        status = OutcomeStatus.PARTIAL
                    outcome = Outcome(status, f"claude_{message.subtype}", message.result or "")
        except Exception:
            outcome = Outcome(
                OutcomeStatus.UNAVAILABLE,
                "claude_transport_error",
                stdout=outcome.stdout,
                retryable=True,
            )
        self.results[request.attempt_id] = outcome
        return outcome

    async def collect_result(self, attempt_id: str) -> Outcome:
        return await collect_task(self.tasks, attempt_id)

    async def cancel(self, attempt_id: str) -> ControlResult:
        return ControlResult(False, False, "cancel_unavailable")
