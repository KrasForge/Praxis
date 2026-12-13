import asyncio

import pytest

from praxis.executors.outcomes import OutcomeStatus
from praxis.executors.protocol import ExecutionRequest
from praxis.executors.shell import ShellExecutor
from praxis.kernel.authority import Authority
from praxis.kernel.capabilities import Resource
from praxis.kernel.spec import ProcessSpec
from praxis.workspaces.local import LocalWorkspaces


@pytest.mark.parametrize("mode", ["success", "cancel", "timeout", "signal"])
def test_shell_gate_and_controls(tmp_path, mode):
    async def exercise():
        provider = LocalWorkspaces(tmp_path)
        authority = Authority()
        handle = provider.create("p")
        command = "printf '%s' shell-output" if mode == "success" else "sleep 60"
        spec = ProcessSpec("shell", "shell", inputs={"command": command, "timeout": 0.1 if mode == "timeout" else 10})
        request = ExecutionRequest("p", "a", spec, handle.workspace_id, provider.path_for(handle, "p"))
        executor = ShellExecutor(provider, authority)
        assert not (await executor.start(request)).applied
        assert not executor.processes
        authority.issue("p", Resource.EXECUTOR, frozenset({"shell"}), "shell")
        assert (await executor.start(request)).applied
        if mode == "cancel":
            assert (await executor.cancel("a")).applied
        if mode == "signal":
            assert (await executor.signal("a", "terminate")).applied
        outcome = await executor.collect_result("a")
        assert outcome.status == {"success": OutcomeStatus.COMPLETED, "cancel": OutcomeStatus.CANCELLED,
                                  "timeout": OutcomeStatus.TIMED_OUT, "signal": OutcomeStatus.FAILED}[mode]
        if mode == "success":
            assert outcome.stdout == "shell-output"
    asyncio.run(exercise())


def test_terminate_ends_an_attempt_even_if_sigterm_is_ignored_or_lost(tmp_path):
    """Issue #295: terminate repeats SIGTERM to the process group, then SIGKILLs it."""
    from praxis.executors.local import LocalProcessExecutor

    async def exercise():
        provider = LocalWorkspaces(tmp_path)
        handle = provider.create("p")
        # Unsandboxed, the shell and its sleep both ignore SIGTERM: only the escalation ends them.
        spec = ProcessSpec("ignore TERM", "local",
                           inputs={"argv": ["/bin/sh", "-c", "trap '' TERM; sleep 60"], "timeout": 20})
        request = ExecutionRequest("p", "a", spec, handle.workspace_id, provider.path_for(handle, "p"))
        executor = LocalProcessExecutor(provider, isolation=None)
        assert (await executor.start(request)).applied
        await asyncio.sleep(0.3)
        started = asyncio.get_running_loop().time()
        assert (await executor.signal("a", "terminate")).applied
        outcome = await executor.collect_result("a")
        elapsed = asyncio.get_running_loop().time() - started
        assert outcome.status == OutcomeStatus.FAILED and outcome.reason == "signal_terminated"
        assert 1.5 < elapsed < 10, elapsed  # SIGTERM was ignored; SIGKILL after the 2 s grace
    asyncio.run(exercise())
