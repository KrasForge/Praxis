import asyncio
from collections.abc import Callable
from dataclasses import replace
import json

from praxis.executors._agents import encode_prompt
from praxis.executors.features import ExecutorFeatures
from praxis.executors.local import LocalProcessExecutor, _kill_group, _write_stdin
from praxis.executors.outcomes import Outcome, OutcomeStatus
from praxis.executors.protocol import ControlResult, ExecutionRequest
from praxis.kernel.authority import Authority
from praxis.kernel.capabilities import Resource
from praxis.kernel.events import Event
from praxis.kernel.secrets import SecretAccess
from praxis.workspaces.local import LocalWorkspaces

_CODEX_FLAGS = (
    "--skip-git-repo-check", "--ephemeral", "--ignore-user-config", "--ignore-rules",
    "-c", 'approval_policy="never"', "-c", "sandbox_workspace_write.network_access=false",
)
_TERMINAL_TYPES = frozenset({"turn.completed", "turn.failed", "error"})


class CodexExecutor(LocalProcessExecutor):
    def __init__(
        self, workspaces: LocalWorkspaces, authority: Authority, executable: str = "codex",
        event_sink: Callable[[Event], None] | None = None, *, isolated_worker: bool = False,
        secrets: SecretAccess | None = None, secret_bindings: dict[str, str] | None = None,
    ):
        super().__init__(workspaces, secrets=secrets, secret_bindings=secret_bindings, isolation=None)
        self.isolated_worker, self.authority, self.executable = isolated_worker, authority, executable
        self.events: list[Event] = []
        self.event_sink = event_sink

    @property
    def descriptor(self) -> ExecutorFeatures:
        return ExecutorFeatures("codex", frozenset({"cancel", "streaming"}))

    def map_request(self, request: ExecutionRequest) -> ExecutionRequest:
        cfg = request.spec.metadata.get("codex", {})
        if not isinstance(cfg, dict) or not cfg.keys() <= {"model"}:
            raise ValueError("invalid_codex_options")
        model = cfg.get("model")
        if model is not None and (not isinstance(model, str) or not model.strip() or "\x00" in model):
            raise ValueError("invalid_codex_model")
        can_write = self.authority.authorize(request.process_id, Resource.FILESYSTEM, "write", str(request.workspace_path)).allowed
        argv = [self.executable, "exec", "--json", "--cd", str(request.workspace_path), "--sandbox",
                "workspace-write" if can_write else "read-only", *_CODEX_FLAGS]
        if model is not None:
            argv.extend(("--model", model))
        argv.append("-")
        mapped: dict[str, object] = {"argv": argv, "stdin": encode_prompt(request, ensure_ascii=False)}
        timeout = request.spec.inputs.get("timeout")
        if timeout is not None:
            mapped["timeout"] = timeout  # validated by the local executor like any other timeout
        return replace(request, spec=replace(request.spec, inputs=mapped))

    async def start(self, request: ExecutionRequest) -> ControlResult:
        if not self.authority.authorize(request.process_id, Resource.EXECUTOR, "execute", "codex").allowed:
            return ControlResult(True, False, "codex_capability_denied")
        if self.isolated_worker is not True:
            return ControlResult(True, False, "isolation_required")
        try:
            mapped = self.map_request(request)
        except ValueError:
            return ControlResult(True, False, "invalid_codex_options")
        return await super().start(mapped)

    def _emit_stream_line(self, attempt_id: str, process_id: str, raw_line: bytes) -> tuple[str, str | None] | None:
        try:
            record = json.loads(raw_line)
            if not isinstance(record, dict) or not isinstance(record.get("type"), str):
                return None
            if self.secrets is not None:
                record = self.secrets.redaction.clean(record)
            ev = Event(process_id, "executor.stream", {"attempt_id": attempt_id, "executor": "codex", "codex": record})
            ev.to_json()
            self.events.append(ev)
            if self.event_sink is not None:
                self.event_sink(ev)
        except (ValueError, TypeError):
            return None
        ev_type: str = record["type"]
        item = record.get("item") if ev_type == "item.completed" else None
        text = item["text"] if isinstance(item, dict) and item.get("type") == "agent_message" and isinstance(item.get("text"), str) else None
        return ev_type, text

    async def _consume_stdout(
        self, attempt_id: str, process_id: str, proc: asyncio.subprocess.Process
    ) -> tuple[list[str], str | None, bool, bool]:
        assert proc.stdout is not None
        messages: list[str] = []
        terminal: str | None = None
        malformed = saw_event = False
        consumed, buf = 0, bytearray()

        def handle(line: bytes) -> bool:
            nonlocal terminal, malformed, saw_event, consumed
            consumed += len(line)
            if consumed > self.max_output_bytes:
                self.output_limited.add(attempt_id)
                _kill_group(proc)
                return False
            parsed = self._emit_stream_line(attempt_id, process_id, line)
            if parsed is None:
                malformed = True
            else:
                saw_event = True
                if parsed[0] in _TERMINAL_TYPES:
                    terminal = parsed[0]
                if parsed[1] is not None:
                    messages.append(parsed[1])
            return True

        while chunk := await proc.stdout.read(65_536):
            buf.extend(chunk)
            while (nl := buf.find(b"\n")) != -1:
                line = bytes(buf[: nl + 1])
                del buf[: nl + 1]
                if not handle(line):
                    return messages, terminal, malformed, saw_event
            if consumed + len(buf) > self.max_output_bytes:
                self.output_limited.add(attempt_id)
                _kill_group(proc)
                return messages, terminal, malformed, saw_event
        if buf:
            handle(bytes(buf))
        return messages, terminal, malformed, saw_event

    async def _run_attempt(
        self, attempt_id: str, proc: asyncio.subprocess.Process, stdin_bytes: bytes, timeout: float | None
    ) -> Outcome:
        assert proc.stdin is not None and proc.stdout is not None and proc.stderr is not None
        stderr_task = asyncio.create_task(self._drain_stream(attempt_id, proc, proc.stderr))
        stdin_task = asyncio.create_task(_write_stdin(proc.stdin, stdin_bytes))
        messages: list[str] = []
        terminal: str | None = None
        malformed = saw_event = timed_out = False
        try:
            messages, terminal, malformed, saw_event = await asyncio.wait_for(
                self._consume_stdout(attempt_id, self.requests[attempt_id].process_id, proc), timeout,
            )
        except TimeoutError:
            timed_out = True
            _kill_group(proc)
        except (OSError, ValueError):
            malformed = True
            _kill_group(proc)
        await stdin_task
        await proc.wait()
        stderr_text = (await stderr_task).decode("utf-8", errors="replace")
        if self.secrets is not None:
            stderr_text = self.secrets.redaction.clean(stderr_text)
            messages = [self.secrets.redaction.clean(m) for m in messages]
        if attempt_id in self.cancelled:
            status, reason = OutcomeStatus.CANCELLED, "cancelled"
        elif attempt_id in self.output_limited:
            status, reason = OutcomeStatus.PARTIAL, "output_limit_exceeded"
        elif timed_out:
            status, reason = OutcomeStatus.TIMED_OUT, "deadline_exceeded"
        elif malformed:
            status, reason = OutcomeStatus.PARTIAL, "codex_invalid_stream"
        elif terminal in ("turn.failed", "error"):
            status, reason = OutcomeStatus.FAILED, "codex_turn_failed"
        elif terminal == "turn.completed" and proc.returncode == 0:
            status, reason = OutcomeStatus.COMPLETED, "codex_completed"
        elif saw_event:
            status, reason = OutcomeStatus.PARTIAL, "codex_incomplete_stream"
        else:
            status, reason = OutcomeStatus.UNAVAILABLE, "codex_unavailable"
        outcome = Outcome(status, reason, "\n".join(messages), stderr_text, proc.returncode)
        self.results[attempt_id] = outcome
        return outcome

    async def signal(self, attempt_id: str, signal_name: str) -> ControlResult:
        return ControlResult(False, False, "signal_unavailable")
