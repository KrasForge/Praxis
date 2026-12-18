from dataclasses import replace
from typing import Any

from praxis.executors.features import ExecutorFeatures
from praxis.executors.local import LocalProcessExecutor
from praxis.executors.protocol import ControlResult, ExecutionRequest
from praxis.kernel.authority import Authority
from praxis.kernel.capabilities import Resource
from praxis.workspaces.local import LocalWorkspaces


def _rewrite_shell_inputs(inputs: dict[str, Any]) -> dict[str, Any] | str:
    cmd = inputs.get("command")
    if not isinstance(cmd, str) or not cmd.strip() or "\x00" in cmd:
        return "invalid_shell_command"
    if "argv" in inputs:
        return "ambiguous_shell_input"
    rewritten = {k: v for k, v in inputs.items() if k != "command"}
    rewritten["argv"] = ["/bin/sh", "-c", cmd]
    return rewritten


class ShellExecutor(LocalProcessExecutor):
    def __init__(self, workspaces: LocalWorkspaces, authority: Authority):
        super().__init__(workspaces)
        self.authority = authority

    @property
    def descriptor(self) -> ExecutorFeatures:
        base = super().descriptor
        return ExecutorFeatures("shell", base.features, base.protocol_version)

    async def start(self, request: ExecutionRequest) -> ControlResult:
        if not self.authority.authorize(request.process_id, Resource.EXECUTOR, "shell", "shell").allowed:
            return ControlResult(True, False, "shell_capability_denied")
        rewritten = _rewrite_shell_inputs(request.spec.inputs)
        if isinstance(rewritten, str):
            return ControlResult(True, False, rewritten)
        mapped = replace(request, spec=replace(request.spec, inputs=rewritten))
        return await super().start(mapped)
