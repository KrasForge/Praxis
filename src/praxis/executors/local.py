import asyncio
import logging
import math
import os
from pathlib import Path
import shutil
import signal
import sys
import tempfile
from typing import Any

from praxis._shared import ensure_int
from praxis.executors.fake import FakeExecutor
from praxis.executors.environment import unsafe_keys
from praxis.executors.features import ExecutorFeatures
from praxis.executors.egress import PROXY_ENV, RELAY, EgressSource, EgressProxy
from praxis.executors.isolation import LinuxIsolation, _resolve_interpreter
from praxis.executors.limits import SandboxLimits
from praxis.executors.outcomes import Outcome, OutcomeStatus
from praxis.executors.protocol import ControlResult, ExecutionRequest
from praxis.kernel.authority import AuthorizationError
from praxis.kernel.grants import AuthorityGrant
from praxis.kernel.secrets import SecretAccess
from praxis.workspaces.local import LocalWorkspaces
from praxis.workspaces.protocol import WorkspaceError, WorkspaceHandle

logger = logging.getLogger("praxis.executors.local")
_TERM_GRACE_SECS = 5.0
_TERM_POLL_SECS = 0.2


def _posix_signals() -> dict[str, int]:
    return {
        "terminate": signal.SIGTERM,
        "interrupt": signal.SIGINT,
        "suspend": getattr(signal, "SIGSTOP", 0),
        "resume": getattr(signal, "SIGCONT", 0),
    }


def _extract_inputs(inputs: dict[str, Any]) -> tuple[list[str], str, float | None] | str:
    argv = inputs.get("argv")
    if not isinstance(argv, list) or not argv or not all(isinstance(a, str) and a and "\x00" not in a for a in argv):
        return "invalid_argv"
    stdin_text = inputs.get("stdin", "")
    if not isinstance(stdin_text, str):
        return "invalid_stdin"
    timeout = inputs.get("timeout")
    if timeout is not None and (type(timeout) not in (int, float) or not math.isfinite(timeout) or timeout <= 0):
        return "invalid_timeout"
    return argv, stdin_text, timeout


def _kill_group(proc: asyncio.subprocess.Process) -> None:
    try:
        if os.name == "posix":
            os.killpg(proc.pid, signal.SIGKILL)
        else:
            proc.kill()
    except ProcessLookupError:
        pass


def _grant_of(request: ExecutionRequest) -> AuthorityGrant | None:
    return None if request.grant_json is None else AuthorityGrant.from_json(request.grant_json)


async def _write_stdin(writer: asyncio.StreamWriter, data: bytes) -> None:
    try:
        writer.write(data)
        await writer.drain()
    except (BrokenPipeError, ConnectionResetError):
        pass
    finally:
        writer.close()


async def _terminate_watchdog(pgid: int, grace: float = _TERM_GRACE_SECS) -> None:
    loop = asyncio.get_running_loop()
    cutoff = loop.time() + grace
    while True:
        await asyncio.sleep(_TERM_POLL_SECS)
        try:
            os.killpg(pgid, 0)
        except ProcessLookupError:
            return
        timed_out = loop.time() >= cutoff
        try:
            os.killpg(pgid, signal.SIGKILL if timed_out else signal.SIGTERM)
        except ProcessLookupError:
            return
        if timed_out:
            return


def _private_args_fd(blob: bytes) -> int:
    """A readable fd holding ``blob``, positioned at its start and visible to no other process.

    Prefers an anonymous memfd; Python builds without ``os.memfd_create`` (some portable
    CPython builds) fall back to an unlinked temporary file.
    """
    memfd_create = getattr(os, "memfd_create", None)
    fd: int | None = None
    if memfd_create is not None:
        try:
            fd = int(memfd_create("praxis-bwrap-args", getattr(os, "MFD_CLOEXEC", 0)))
        except OSError:
            fd = None
    if fd is None:
        with tempfile.TemporaryFile() as handle:
            fd = os.dup(handle.fileno())
    try:
        view = memoryview(blob)
        while view:
            view = view[os.write(fd, view):]
        os.lseek(fd, 0, os.SEEK_SET)
    except BaseException:
        os.close(fd)
        raise
    return fd


class LocalProcessExecutor(FakeExecutor):
    def __init__(
        self, workspaces: LocalWorkspaces, *, secrets: SecretAccess | None = None,
        secret_bindings: dict[str, str] | None = None, isolation: LinuxIsolation | None = LinuxIsolation(),
        max_output_bytes: int = 1048576, limits: SandboxLimits = SandboxLimits(), egress: EgressSource | None = None,
    ):
        super().__init__()
        ensure_int(max_output_bytes, "positive_output_limit_required", minimum=1)
        bindings = dict(secret_bindings or {})
        if bindings and secrets is None:
            raise ValueError("secret_provider_required")
        self.workspaces, self.isolation, self.max_output_bytes = workspaces, isolation, max_output_bytes
        self.secrets, self.secret_bindings = secrets, bindings
        self.limits, self.egress = limits, egress
        self.proxies: dict[str, EgressProxy] = {}
        self.output_limited: set[str] = set()
        self.processes: dict[str, asyncio.subprocess.Process] = {}
        self.tasks: dict[str, asyncio.Task[Outcome]] = {}
        self.cancelled: set[str] = set()
        self.lock = asyncio.Lock()
        self._terminators: set[asyncio.Task[None]] = set()

    @property
    def descriptor(self) -> ExecutorFeatures:
        supported = {"cancel"}
        if self.isolation is not None:
            supported.add("isolation")
        if os.name == "posix":
            supported.update(("signal", "suspend"))
        return ExecutorFeatures("local", frozenset(supported))

    def _prepare(self, request: ExecutionRequest, egress: Path | None = None) -> tuple[list[str], Path, dict[str, str], bytes, float | None] | ControlResult:
        if unsafe_keys(request.spec.environment):
            return ControlResult(True, False, "unsafe_environment")
        ws_dir = self.workspaces.path_for(WorkspaceHandle(request.workspace_id, request.process_id, "local"), request.process_id)
        if request.workspace_path.resolve() != ws_dir:
            raise WorkspaceError("workspace grant mismatch")
        parsed = _extract_inputs(request.spec.inputs)
        if isinstance(parsed, str):
            return ControlResult(True, False, parsed)
        argv, stdin_text, timeout = parsed
        # prlimit starts first, so a file that cannot run would otherwise fail only after "started".
        if not (Path(argv[0]).is_file() and os.access(argv[0], os.X_OK) if "/" in argv[0] else bool(shutil.which(argv[0]))):
            return ControlResult(True, False, "executor_unavailable")
        launch_argv = argv
        if self.isolation is not None:
            resolved_bin, blocked = self.isolation.executable_path(argv[0])
            if resolved_bin is None:
                logger.warning("%s is not reachable in the sandbox: %s is outside the runtime mounts", argv[0], blocked)
                return ControlResult(True, False, "executable_not_in_sandbox")
            if egress is not None:
                argv = [sys.executable, "-I", "-S", "-c", RELAY, _resolve_interpreter(argv[0]), *argv[1:]]
            grant = _grant_of(request)
            readable = () if grant is None else tuple(Path(p) for p in sorted(grant.fs_read))
            launch_argv = self.isolation.command(argv, ws_dir, readable=readable, egress=egress)
        env = {**request.spec.environment, **({} if egress is None else PROXY_ENV)}
        if self.secrets is not None:
            env.update(self.secrets.environment(request.process_id, self.secret_bindings))
        return launch_argv, ws_dir, env, stdin_text.encode("utf-8"), timeout

    async def start(self, request: ExecutionRequest) -> ControlResult:
        async with self.lock:
            if (existing := self.requests.get(request.attempt_id)) is not None:
                same = existing == request
                return ControlResult(True, same, "duplicate" if same else "identity_conflict")
            proxy: EgressProxy | None = None
            launched = False
            try:
                proxy = self._proxy_for(request)
                prep = self._prepare(request, None if proxy is None else await proxy.start())
                if isinstance(prep, ControlResult):
                    return prep
                launch_argv, ws_dir, env, stdin_bytes, timeout = prep
                prefix = self.limits.lowered_by(_grant_of(request)).command()
                proc = await self._spawn(launch_argv, ws_dir, env, prefix)
                launched = True
            except AuthorizationError:
                return ControlResult(True, False, "secret_capability_denied")
            except (OSError, ValueError):
                return ControlResult(True, False, "executor_unavailable")
            finally:
                if proxy is not None and not launched:
                    await proxy.aclose()
            if proxy is not None:
                self.proxies[request.attempt_id] = proxy
            self.requests[request.attempt_id] = request
            self.processes[request.attempt_id] = proc
            self.tasks[request.attempt_id] = asyncio.create_task(self._run_attempt(request.attempt_id, proc, stdin_bytes, timeout))
            return ControlResult(True, True, "started")

    def _proxy_for(self, request: ExecutionRequest) -> EgressProxy | None:
        """A way out only for a process that holds a network grant, and only from a real sandbox."""
        policy = None if self.egress is None or self.isolation is None else self.egress.policy(request)
        return None if policy is None else EgressProxy(policy.allows, policy.record)

    async def _spawn(
        self, launch_argv: list[str], ws_dir: Path, env: dict[str, str], prefix: list[str] | None = None
    ) -> asyncio.subprocess.Process:
        before = prefix or []
        common: dict[str, Any] = {
            "cwd": ws_dir, "stdin": asyncio.subprocess.PIPE, "stdout": asyncio.subprocess.PIPE,
            "stderr": asyncio.subprocess.PIPE, "start_new_session": os.name == "posix",
        }
        if self.isolation is None:
            return await asyncio.create_subprocess_exec(*before, *launch_argv, env=env, **common)
        # bwrap starts with an empty host environment: the workload environment is applied
        # inside the sandbox via --clearenv/--setenv read from a private memfd.
        fd = _private_args_fd(self.isolation.environment_args(env))
        try:
            argv = [*before, launch_argv[0], "--args", str(fd), *launch_argv[1:]]
            return await asyncio.create_subprocess_exec(*argv, env={}, pass_fds=(fd,), **common)
        finally:
            os.close(fd)

    async def _drain_stream(self, attempt_id: str, proc: asyncio.subprocess.Process, stream: asyncio.StreamReader) -> bytes:
        captured = bytearray()
        while chunk := await stream.read(65_536):
            avail = self.max_output_bytes - len(captured)
            if avail > 0:
                captured.extend(chunk[:avail])
            if len(chunk) > avail:
                self.output_limited.add(attempt_id)
                _kill_group(proc)
        return bytes(captured)

    async def _run_attempt(self, attempt_id: str, proc: asyncio.subprocess.Process, stdin_bytes: bytes, timeout: float | None) -> Outcome:
        async def drive() -> tuple[bytes, bytes]:
            assert proc.stdin is not None and proc.stdout is not None and proc.stderr is not None
            raw_out, raw_err, _ = await asyncio.gather(
                self._drain_stream(attempt_id, proc, proc.stdout),
                self._drain_stream(attempt_id, proc, proc.stderr),
                _write_stdin(proc.stdin, stdin_bytes),
            )
            await proc.wait()
            return raw_out, raw_err

        pipe_task = asyncio.create_task(drive())
        timed_out = False
        try:
            raw_out, raw_err = await asyncio.wait_for(asyncio.shield(pipe_task), timeout)
        except TimeoutError:
            timed_out = True
            _kill_group(proc)
            raw_out, raw_err = await pipe_task
        if attempt_id in self.cancelled:
            status, reason = OutcomeStatus.CANCELLED, "cancelled"
        elif attempt_id in self.output_limited:
            status, reason = OutcomeStatus.FAILED, "output_limit_exceeded"
        elif timed_out:
            status, reason = OutcomeStatus.TIMED_OUT, "deadline_exceeded"
        elif proc.returncode == 0:
            status, reason = OutcomeStatus.COMPLETED, "exit_zero"
        else:
            status, reason = OutcomeStatus.FAILED, "signal_terminated" if (proc.returncode or 0) < 0 else "exit_nonzero"
        out_t, err_t = raw_out.decode("utf-8", errors="replace"), raw_err.decode("utf-8", errors="replace")
        if self.secrets is not None:
            out_t, err_t = self.secrets.redaction.clean(out_t), self.secrets.redaction.clean(err_t)
        outcome = Outcome(status, reason, out_t, err_t, proc.returncode)
        self.results[attempt_id] = outcome
        proxy = self.proxies.pop(attempt_id, None)
        if proxy is not None:
            await proxy.aclose()
        return outcome

    async def collect_result(self, attempt_id: str) -> Outcome:
        task = self.tasks.get(attempt_id)
        return Outcome(OutcomeStatus.UNAVAILABLE, "attempt_not_found") if task is None else await asyncio.shield(task)

    async def cancel(self, attempt_id: str) -> ControlResult:
        proc = self.processes.get(attempt_id)
        if proc is None:
            return ControlResult(True, False, "attempt_not_found")
        if proc.returncode is not None:
            return ControlResult(True, False, "already_terminal")
        self.cancelled.add(attempt_id)
        _kill_group(proc)
        await self.collect_result(attempt_id)
        return ControlResult(True, True, "cancelled")

    async def signal(self, attempt_id: str, signal_name: str) -> ControlResult:
        if os.name != "posix" or (sig := _posix_signals().get(signal_name)) is None:
            return ControlResult(False, False, "signal_unavailable")
        proc = self.processes.get(attempt_id)
        if proc is None or proc.returncode is not None:
            return ControlResult(True, False, "attempt_not_running")
        try:
            os.killpg(proc.pid, sig)
        except ProcessLookupError:
            return ControlResult(True, False, "already_terminal")
        if signal_name == "terminate":
            watcher = asyncio.get_running_loop().create_task(self._repeat_terminate(proc))
            self._terminators.add(watcher)
            watcher.add_done_callback(self._terminators.discard)
        return ControlResult(True, True, "signal_delivered")

    @staticmethod
    def _kill(proc: asyncio.subprocess.Process) -> None:
        _kill_group(proc)

    @staticmethod
    async def _repeat_terminate(proc: asyncio.subprocess.Process, grace: float = _TERM_GRACE_SECS) -> None:
        await _terminate_watchdog(proc.pid, grace)
