"""Direct argv execution in an explicitly granted local workspace."""

import asyncio
import logging
import math
import os
import signal
import shutil
from pathlib import Path

from praxis.kernel.secrets import SecretAccess
from praxis.kernel.authority import AuthorizationError
from praxis.executors.isolation import LinuxIsolation
from praxis.executors.fake import FakeExecutor
from praxis.executors.features import ExecutorFeatures
from praxis.executors.outcomes import Outcome, OutcomeStatus
from praxis.executors.protocol import ControlResult, ExecutionRequest
from praxis.workspaces.local import LocalWorkspaces
from praxis.workspaces.protocol import WorkspaceError, WorkspaceHandle

logger = logging.getLogger("praxis.executors.local")


class LocalProcessExecutor(FakeExecutor):
    def __init__(self, workspaces: LocalWorkspaces, *, secrets: SecretAccess | None = None,
                 secret_bindings: dict[str, str] | None = None,
                 isolation: LinuxIsolation | None = LinuxIsolation(), max_output_bytes: int = 1048576):
        super().__init__()
        self.workspaces = workspaces
        self.isolation = isolation
        if type(max_output_bytes) is not int or max_output_bytes < 1:
            raise ValueError("positive_output_limit_required")
        self.max_output_bytes = max_output_bytes
        self.output_limited: set[str] = set()
        self.secrets = secrets
        self.secret_bindings = dict(secret_bindings or {})
        self._terminators: set[asyncio.Task[None]] = set()
        if self.secret_bindings and secrets is None:
            raise ValueError("secret_provider_required")
        self.processes: dict[str, asyncio.subprocess.Process] = {}
        self.tasks: dict[str, asyncio.Task[Outcome]] = {}
        self.cancelled: set[str] = set()
        self.lock = asyncio.Lock()

    @property
    def descriptor(self) -> ExecutorFeatures:
        features = {"cancel"}
        if self.isolation is not None:
            features.add("isolation")
        if os.name == "posix":
            features.update({"signal", "suspend"})
        return ExecutorFeatures("local", frozenset(features))

    async def start(self, request: ExecutionRequest) -> ControlResult:
        async with self.lock:
            if request.attempt_id in self.requests:
                same = self.requests[request.attempt_id] == request
                return ControlResult(True, same, "duplicate" if same else "identity_conflict")
            try:
                handle = WorkspaceHandle(request.workspace_id, request.process_id, "local")
                path = self.workspaces.path_for(handle, request.process_id)
                if request.workspace_path.resolve() != path:
                    raise WorkspaceError("workspace grant mismatch")
                argv = request.spec.inputs.get("argv")
                if not isinstance(argv, list) or not argv or any(
                    not isinstance(arg, str) or "\x00" in arg for arg in argv
                ):
                    return ControlResult(True, False, "invalid_argv")
                stdin = request.spec.inputs.get("stdin", "")
                timeout = request.spec.inputs.get("timeout")
                if not isinstance(stdin, str):
                    return ControlResult(True, False, "invalid_stdin")
                if timeout is not None and (
                    type(timeout) not in (float, int) or not math.isfinite(timeout) or timeout <= 0
                ):
                    return ControlResult(True, False, "invalid_timeout")
                if not (Path(argv[0]).is_file() if "/" in argv[0] else shutil.which(argv[0])):
                    return ControlResult(True, False, "executor_unavailable")
                if self.isolation is not None:
                    reachable, where = self.isolation.executable_path(argv[0])
                    if reachable is None:
                        # Fail before launch with a stable reason; the path is diagnostic, not API.
                        logger.warning("%s is not reachable in the sandbox: %s is outside the runtime mounts",
                                       argv[0], where)
                        return ControlResult(True, False, "executable_not_in_sandbox")
                    argv = self.isolation.command(argv, path)
                environment = dict(request.spec.environment)
                if self.secrets is not None:
                    environment.update(self.secrets.environment(request.process_id, self.secret_bindings))
                process = await asyncio.create_subprocess_exec(
                    *argv, cwd=path, env=environment,
                    stdin=asyncio.subprocess.PIPE, stdout=asyncio.subprocess.PIPE,
                    stderr=asyncio.subprocess.PIPE, start_new_session=os.name == "posix",
                )
            except AuthorizationError:
                return ControlResult(True, False, "secret_capability_denied")
            except (OSError, ValueError):
                return ControlResult(True, False, "executor_unavailable")
            self.requests[request.attempt_id] = request
            self.processes[request.attempt_id] = process
            self.tasks[request.attempt_id] = asyncio.create_task(
                self._collect(request.attempt_id, process, stdin.encode(), timeout)
            )
            return ControlResult(True, True, "started")

    def _kill(self, process: asyncio.subprocess.Process) -> None:
        try:
            if os.name == "posix":
                os.killpg(process.pid, signal.SIGKILL)
            else:
                process.kill()
        except ProcessLookupError:
            pass

    async def _collect(
        self, attempt_id: str, process: asyncio.subprocess.Process,
        stdin: bytes, timeout: float | None,
    ) -> Outcome:
        async def communicate() -> tuple[bytes, bytes]:
            assert process.stdin is not None and process.stdout is not None and process.stderr is not None
            async def feed() -> None:
                assert process.stdin is not None
                try:
                    process.stdin.write(stdin)
                    await process.stdin.drain()
                except (BrokenPipeError, ConnectionResetError):
                    pass
                finally:
                    process.stdin.close()
            output, error, _ = await asyncio.gather(
                self._read_output(attempt_id, process, process.stdout),
                self._read_output(attempt_id, process, process.stderr), feed())
            await process.wait()
            return output, error
        communication = asyncio.create_task(communicate())
        timed_out = False
        try:
            stdout, stderr = await asyncio.wait_for(asyncio.shield(communication), timeout)
        except TimeoutError:
            timed_out = True
            self._kill(process)
            stdout, stderr = await communication
        if attempt_id in self.cancelled:
            status, reason = OutcomeStatus.CANCELLED, "cancelled"
        elif attempt_id in self.output_limited:
            status, reason = OutcomeStatus.FAILED, "output_limit_exceeded"
        elif timed_out:
            status, reason = OutcomeStatus.TIMED_OUT, "deadline_exceeded"
        elif process.returncode == 0:
            status, reason = OutcomeStatus.COMPLETED, "exit_zero"
        else:
            status = OutcomeStatus.FAILED
            reason = "signal_terminated" if (process.returncode or 0) < 0 else "exit_nonzero"
        output = stdout.decode(errors="replace")
        error = stderr.decode(errors="replace")
        if self.secrets is not None:
            output = self.secrets.redaction.clean(output)
            error = self.secrets.redaction.clean(error)
        result = Outcome(status, reason, output, error, process.returncode)
        self.results[attempt_id] = result
        return result

    async def _read_output(self, attempt_id: str, process: asyncio.subprocess.Process,
                           stream: asyncio.StreamReader) -> bytes:
        output = bytearray()
        while chunk := await stream.read(65536):
            remaining = self.max_output_bytes - len(output)
            output.extend(chunk[:remaining])
            if len(chunk) > remaining:
                self.output_limited.add(attempt_id)
                self._kill(process)
        return bytes(output)

    async def collect_result(self, attempt_id: str) -> Outcome:
        if attempt_id not in self.tasks:
            return Outcome(OutcomeStatus.UNAVAILABLE, "attempt_not_found")
        return await asyncio.shield(self.tasks[attempt_id])

    async def cancel(self, attempt_id: str) -> ControlResult:
        process = self.processes.get(attempt_id)
        if process is None:
            return ControlResult(True, False, "attempt_not_found")
        if process.returncode is not None:
            return ControlResult(True, False, "already_terminal")
        self.cancelled.add(attempt_id)
        self._kill(process)
        await self.collect_result(attempt_id)
        return ControlResult(True, True, "cancelled")

    async def signal(self, attempt_id: str, signal_name: str) -> ControlResult:
        if os.name != "posix":
            return ControlResult(False, False, "signal_unavailable")
        signals = {"suspend": signal.SIGSTOP, "resume": signal.SIGCONT,
                   "terminate": signal.SIGTERM, "interrupt": signal.SIGINT}
        if signal_name not in signals:
            return ControlResult(False, False, "signal_unavailable")
        process = self.processes.get(attempt_id)
        if process is None or process.returncode is not None:
            return ControlResult(True, False, "attempt_not_running")
        try:
            os.killpg(process.pid, signals[signal_name])
        except ProcessLookupError:
            return ControlResult(True, False, "already_terminal")
        if signal_name == "terminate":
            # A child still starting up (a sandboxed shell before it execs its command) can lose the
            # first SIGTERM (issue #295): repeat it briefly, then end the whole group.
            task = asyncio.get_running_loop().create_task(self._repeat_terminate(process))
            self._terminators.add(task)
            task.add_done_callback(self._terminators.discard)
        return ControlResult(True, True, "signal_delivered")

    async def _repeat_terminate(self, process: asyncio.subprocess.Process, grace: float = 2.0) -> None:
        """Repeat SIGTERM to the attempt's process group every 0.2 s, then SIGKILL it after ``grace``.

        The group is watched, not the first process: if a sandbox's outer process dies before its
        inner process has armed --die-with-parent, the inner one lives on in the same group with the
        output pipes open (issue #295). Like a container stop, a terminated attempt always ends.
        """
        loop = asyncio.get_running_loop()
        deadline = loop.time() + grace
        group = process.pid
        while True:
            await asyncio.sleep(0.2)
            try:
                os.killpg(group, 0)
            except ProcessLookupError:
                return  # the whole group is gone
            final = loop.time() >= deadline
            try:
                os.killpg(group, signal.SIGKILL if final else signal.SIGTERM)
            except ProcessLookupError:
                return
            if final:
                return
