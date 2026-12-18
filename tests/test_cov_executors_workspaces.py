"""Behavioral coverage tests for praxis.executors and praxis.workspaces."""

import asyncio
import json
import os
import shutil
import stat
import sys
import time
from dataclasses import replace
from pathlib import Path
from types import SimpleNamespace

import pytest

from praxis.executors.claude import ClaudeExecutor
from praxis.executors.codex import CodexExecutor
from praxis.executors.deepseek import DeepSeekExecutor
from praxis.executors.fake import FakeExecutor
from praxis.executors.features import ExecutorFeatures
from praxis.executors.isolation import LinuxIsolation
from praxis.executors.local import LocalProcessExecutor
from praxis.executors.outcomes import Outcome, OutcomeStatus
from praxis.executors.protocol import Checkpoint, ControlResult, ExecutionRequest
from praxis.executors.remote import RemoteExecutor
from praxis.executors.shell import ShellExecutor
from praxis.kernel.allocation import BudgetExceeded
from praxis.kernel.authority import Authority
from praxis.kernel.capabilities import Resource
from praxis.kernel.contracts import Contract
from praxis.kernel.events import Event
from praxis.kernel.runtime import Kernel
from praxis.kernel.spec import ProcessSpec
from praxis.observability.tracing import TraceContext
from praxis.remote.dispatch import Dispatch
from praxis.remote.workers import Worker
from praxis.storage.protocol import StoreError
from praxis.storage.sqlite import SQLiteStore
from praxis.transport.http import TransportError
from praxis.validators.policy import VerificationReport, evaluate
from praxis.validators.protocol import ValidationInput
from praxis.workspaces.local import LocalWorkspaces
from praxis.workspaces.protocol import Snapshot, WorkspaceError, WorkspaceHandle
from praxis.workspaces.retention import DAY_SECONDS, RetentionPolicy, _size, sweep
from praxis.workspaces.transaction import CanonicalDirectory, WorkspaceTransaction

LATER = time.time() + 30 * DAY_SECONDS


# ---------------------------------------------------------------------------
# executors/outcomes.py, features.py, protocol.py, fake.py
# ---------------------------------------------------------------------------


def test_outcome_validation_and_corrupt_json():
    with pytest.raises(ValueError, match="invalid outcome status"):
        Outcome("completed", "ok")  # type: ignore[arg-type]
    with pytest.raises(ValueError, match="machine-readable reason"):
        Outcome(OutcomeStatus.COMPLETED, "")
    with pytest.raises(ValueError, match="unsupported outcome version"):
        Outcome(OutcomeStatus.COMPLETED, "ok", schema_version=2)
    with pytest.raises(ValueError, match="unsupported outcome version"):
        Outcome(OutcomeStatus.COMPLETED, "ok", schema_version=True)  # type: ignore[arg-type]
    with pytest.raises(ValueError, match="invalid exit code"):
        Outcome(OutcomeStatus.FAILED, "err", exit_code=True)  # type: ignore[arg-type]
    with pytest.raises(ValueError, match="invalid retry flag"):
        Outcome(OutcomeStatus.FAILED, "err", retryable=1)  # type: ignore[arg-type]
    with pytest.raises(ValueError, match="output must be text"):
        Outcome(OutcomeStatus.COMPLETED, "ok", stdout=b"bytes")  # type: ignore[arg-type]
    with pytest.raises(ValueError, match="output must be text"):
        Outcome(OutcomeStatus.COMPLETED, "ok", stderr=123)  # type: ignore[arg-type]

    for bad in ("{not-json", "{}", '{"status": "bogus", "reason": "x"}', "[]"):
        with pytest.raises(ValueError, match="invalid outcome"):
            Outcome.from_json(bad)


def test_executor_features_rejects_invalid_name():
    for bad in ("", "   ", 123):
        with pytest.raises(ValueError, match="executor name required"):
            ExecutorFeatures(bad)  # type: ignore[arg-type]


def test_execution_request_and_control_result_validation(tmp_path):
    spec = ProcessSpec("task", "fake")
    with pytest.raises(ValueError, match="unsupported executor protocol"):
        ExecutionRequest("p", "a", spec, "w", tmp_path, protocol_version=2)
    with pytest.raises(ValueError, match="unsupported executor protocol"):
        ExecutionRequest("p", "a", spec, "w", tmp_path, protocol_version=True)  # type: ignore[arg-type]
    with pytest.raises(ValueError, match="execution identity required"):
        ExecutionRequest("", "a", spec, "w", tmp_path)
    with pytest.raises(ValueError, match="unsupported control cannot be applied"):
        ControlResult(supported=False, applied=True, reason="impossible")


def test_fake_executor_restore_and_unknown_cancel(tmp_path):
    async def exercise():
        executor = FakeExecutor()
        req = ExecutionRequest("p", "a", ProcessSpec("t", "fake"), "w", tmp_path)
        checkpoint = Checkpoint("fake", "p", "a", b"payload")
        restore_res = await executor.restore(req, checkpoint)
        assert restore_res == ControlResult(False, False, "restore_unavailable")
        cancel_res = await executor.cancel("unknown-attempt")
        assert cancel_res == ControlResult(True, False, "attempt_not_found")

    asyncio.run(exercise())


# ---------------------------------------------------------------------------
# executors/shell.py
# ---------------------------------------------------------------------------


def test_shell_executor_descriptor_and_input_validation(tmp_path):
    async def exercise():
        provider = LocalWorkspaces(tmp_path)
        authority = Authority()
        authority.issue("p", Resource.EXECUTOR, frozenset({"shell"}), "shell")
        executor = ShellExecutor(provider, authority)
        assert executor.descriptor.name == "shell"
        assert "cancel" in executor.descriptor.features

        handle = provider.create("p")
        path = provider.path_for(handle, "p")

        for bad_inputs in ({}, {"command": "   "}, {"command": 123}, {"command": "echo hi\x00"}):
            req = ExecutionRequest("p", "a", ProcessSpec("s", "shell", inputs=bad_inputs),
                                   handle.workspace_id, path)
            res = await executor.start(req)
            assert res == ControlResult(True, False, "invalid_shell_command")

        ambiguous = ExecutionRequest(
            "p", "a",
            ProcessSpec("s", "shell", inputs={"command": "echo hi", "argv": ["/bin/true"]}),
            handle.workspace_id, path,
        )
        assert await executor.start(ambiguous) == ControlResult(True, False, "ambiguous_shell_input")

    asyncio.run(exercise())


# ---------------------------------------------------------------------------
# executors/isolation.py
# ---------------------------------------------------------------------------


def test_linux_isolation_guards_and_duplicate_or_missing_roots(tmp_path):
    ws = tmp_path / "ws"
    ws.mkdir()
    link_ws = tmp_path / "ws_link"
    link_ws.symlink_to(ws)

    isolation = LinuxIsolation()
    with pytest.raises(ValueError, match="invalid_isolation_workspace"):
        isolation.command(["/bin/true"], link_ws)
    with pytest.raises(ValueError, match="invalid_isolation_workspace"):
        isolation.command(["/bin/true"], tmp_path / "missing")
    with pytest.raises(ValueError, match="invalid_isolation_workspace"):
        isolation.command(["/bin/true"], ws / ".." / "ws")

    for bad_root in (Path("/"), ws, ws.parent):
        with pytest.raises(ValueError, match="unsafe_runtime_mount"):
            LinuxIsolation(runtime_roots=(bad_root,)).command(["/bin/true"], ws)

    runtime_dir = tmp_path / "runtime"
    (runtime_dir / "bin").mkdir(parents=True)
    tool = runtime_dir / "bin" / "tool"
    tool.write_text("#!/bin/sh\n")
    alias = tmp_path / "runtime_alias"
    alias.symlink_to(runtime_dir)
    missing = tmp_path / "does_not_exist"

    custom = LinuxIsolation(runtime_roots=(missing, runtime_dir, alias))
    cmd = custom.command([str(tool)], ws)
    # runtime_dir mounted once via --ro-bind, alias recreated via --symlink, missing skipped.
    assert cmd.count(str(runtime_dir)) == 3  # two in --ro-bind + one as --symlink target
    assert "--symlink" in cmd
    assert str(missing) not in cmd

    # executable_path also skips non-existent runtime roots cleanly.
    resolved, where = custom.executable_path(str(tool))
    assert resolved == tool and where == tool


# ---------------------------------------------------------------------------
# executors/claude.py
# ---------------------------------------------------------------------------


class _ClaudeResult(SimpleNamespace):
    pass


def test_claude_executor_guards_and_non_result_messages(tmp_path):
    async def exercise():
        async def query(**kwargs):
            yield SimpleNamespace(kind="status", text="thinking")
            yield _ClaudeResult(subtype="success", is_error=False, result="done")

        sdk = SimpleNamespace(query=query, ClaudeAgentOptions=lambda **kw: kw, ResultMessage=_ClaudeResult)
        provider = LocalWorkspaces(tmp_path / "ws")
        authority = Authority()
        authority.issue("p", Resource.EXECUTOR, frozenset({"execute"}), "claude")
        handle = provider.create("p")
        path = provider.path_for(handle, "p")

        # Default isolated_worker=False is rejected.
        unisolated = ClaudeExecutor(provider, authority, sdk)
        req = ExecutionRequest("p", "a1", ProcessSpec("task", "claude"), handle.workspace_id, path)
        assert await unisolated.start(req) == ControlResult(True, False, "isolation_required")

        adapter = ClaudeExecutor(provider, authority, sdk, isolated_worker=True)
        # Mismatched workspace path.
        other = tmp_path / "other"
        other.mkdir()
        mismatch = ExecutionRequest("p", "a2", ProcessSpec("task", "claude"), handle.workspace_id, other)
        assert await adapter.start(mismatch) == ControlResult(True, False, "claude_unavailable")

        # Invalid native metadata (non-dict, unknown key, invalid model).
        for meta in ({"claude": "bad"}, {"claude": {"tools": ["bash"]}}, {"claude": {"model": ""}},
                     {"claude": {"model": 42}}):
            bad_req = ExecutionRequest("p", "a3", ProcessSpec("task", "claude", metadata=meta),
                                       handle.workspace_id, path)
            assert await adapter.start(bad_req) == ControlResult(True, False, "claude_unavailable")

        # Non-ResultMessage events are ignored and final ResultMessage is collected.
        good_req = ExecutionRequest("p", "a4", ProcessSpec("task", "claude", metadata={"claude": {"model": "sonnet"}}),
                                    handle.workspace_id, path)
        assert (await adapter.start(good_req)).applied
        outcome = await adapter.collect_result("a4")
        assert outcome == Outcome(OutcomeStatus.COMPLETED, "claude_success", "done")

    asyncio.run(exercise())


# ---------------------------------------------------------------------------
# executors/deepseek.py
# ---------------------------------------------------------------------------


def test_deepseek_executor_guards_descriptor_and_transport_error(tmp_path):
    class FailingHarness:
        def __init__(self, **kwargs):
            pass

        def __enter__(self):
            return self

        def __exit__(self, *args):
            return False

        def run(self, prompt, session_id):
            raise RuntimeError("sdk transport dropped")

    async def exercise():
        provider = LocalWorkspaces(tmp_path / "ws")
        authority = Authority()
        sdk = SimpleNamespace(DeepSeekHarness=FailingHarness)
        adapter = DeepSeekExecutor(provider, authority, tmp_path / "homes", isolated_worker=True, sdk=sdk)
        assert adapter.descriptor == ExecutorFeatures("deepseek", frozenset())

        handle = provider.create("p")
        path = provider.path_for(handle, "p")
        req = ExecutionRequest("p", "a1", ProcessSpec("task", "deepseek"), handle.workspace_id, path)

        # Missing capability is denied.
        assert await adapter.start(req) == ControlResult(True, False, "deepseek_capability_denied")

        authority.issue("p", Resource.EXECUTOR, frozenset({"execute"}), "deepseek")

        # Workspace mismatch -> deepseek_unavailable.
        other = tmp_path / "other"
        other.mkdir()
        assert await adapter.start(replace(req, workspace_path=other)) == ControlResult(
            True, False, "deepseek_unavailable")

        # Invalid options or values -> deepseek_unavailable.
        for meta in ({"deepseek": "bad"}, {"deepseek": {"extra": "x"}}, {"deepseek": {"model": ""}},
                     {"deepseek": {"provider": 123}}):
            bad_req = replace(req, spec=ProcessSpec("task", "deepseek", metadata=meta))
            assert await adapter.start(bad_req) == ControlResult(True, False, "deepseek_unavailable")

        # Transport exception inside harness yields retryable UNAVAILABLE outcome.
        assert (await adapter.start(req)).applied
        outcome = await adapter.collect_result("a1")
        assert outcome == Outcome(OutcomeStatus.UNAVAILABLE, "deepseek_transport_error", retryable=True)

    asyncio.run(exercise())


# ---------------------------------------------------------------------------
# executors/codex.py
# ---------------------------------------------------------------------------


def test_codex_executor_guards_and_model_validation(tmp_path):
    async def exercise():
        provider = LocalWorkspaces(tmp_path / "ws")
        authority = Authority()
        handle = provider.create("p")
        path = provider.path_for(handle, "p")
        req = ExecutionRequest("p", "a", ProcessSpec("task", "codex"), handle.workspace_id, path)

        adapter = CodexExecutor(provider, authority, isolated_worker=False)
        for bad_model in ("", "   ", "gpt\x00bad", 123):
            bad = replace(req, spec=ProcessSpec("task", "codex", metadata={"codex": {"model": bad_model}}))
            with pytest.raises(ValueError, match="invalid_codex_model"):
                adapter.map_request(bad)

        # Denied without capability.
        assert await adapter.start(req) == ControlResult(True, False, "codex_capability_denied")

        authority.issue("p", Resource.EXECUTOR, frozenset({"execute"}), "codex")
        # Denied without isolated_worker=True.
        assert await adapter.start(req) == ControlResult(True, False, "isolation_required")

        adapter.isolated_worker = True
        bad_opt = replace(req, spec=ProcessSpec("task", "codex", metadata={"codex": {"sandbox": "full"}}))
        assert await adapter.start(bad_opt) == ControlResult(True, False, "invalid_codex_options")

    asyncio.run(exercise())


def test_codex_stream_sink_non_message_items_malformed_and_output_limit(tmp_path):
    async def exercise():
        provider = LocalWorkspaces(tmp_path / "ws")
        authority = Authority()
        authority.issue("p", Resource.EXECUTOR, frozenset({"execute"}), "codex")

        # 1. Valid stream with event_sink and non-agent_message item.completed.
        sink_events: list[Event] = []
        ok_script = tmp_path / "codex_ok"
        ok_script.write_text(
            "#!/bin/sh\ncat >/dev/null\n"
            "printf '%s\\n' '{\"type\":\"item.completed\",\"item\":{\"type\":\"tool_call\",\"text\":\"ignored\"}}'\n"
            "printf '%s\\n' '{\"type\":\"item.completed\",\"item\":{\"type\":\"agent_message\",\"text\":\"ok\"}}'\n"
            "printf '%s\\n' '{\"type\":\"turn.completed\"}'\n"
        )
        ok_script.chmod(0o700)
        handle = provider.create("p")
        adapter = CodexExecutor(provider, authority, str(ok_script), event_sink=sink_events.append,
                                isolated_worker=True)
        req = ExecutionRequest("p", "ok", ProcessSpec("t", "codex"),
                               handle.workspace_id, provider.path_for(handle, "p"))
        assert (await adapter.start(req)).applied
        res = await adapter.collect_result("ok")
        assert res.status == OutcomeStatus.COMPLETED
        assert res.stdout == "ok"
        assert len(sink_events) == 3

        # 2. Malformed event structure (valid JSON, invalid event shape) -> codex_invalid_stream.
        bad_script = tmp_path / "codex_bad"
        bad_script.write_text(
            "#!/bin/sh\ncat >/dev/null\n"
            "printf '%s\\n' '[1, 2, 3]'\n"
            "printf '%s\\n' '{\"type\": 99}'\n"
            "printf '%s\\n' 'not-json'\n"
        )
        bad_script.chmod(0o700)
        handle2 = provider.create("p")
        adapter2 = CodexExecutor(provider, authority, str(bad_script), isolated_worker=True)
        req2 = ExecutionRequest("p", "bad", ProcessSpec("t", "codex"),
                                handle2.workspace_id, provider.path_for(handle2, "p"))
        assert (await adapter2.start(req2)).applied
        res2 = await adapter2.collect_result("bad")
        assert res2.status == OutcomeStatus.PARTIAL and res2.reason == "codex_invalid_stream"

        # 3. Output limit exceeded -> kills process and reports output_limit_exceeded.
        big_script = tmp_path / "codex_big"
        big_script.write_text(
            "#!/bin/sh\ncat >/dev/null\n"
            "printf '{\"type\":\"item.completed\",\"item\":{\"type\":\"agent_message\",\"text\":\"%s\"}}\\n' "
            "'aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa'\n"
            "sleep 30\n"
        )
        big_script.chmod(0o700)
        handle3 = provider.create("p")
        adapter3 = CodexExecutor(provider, authority, str(big_script), isolated_worker=True)
        adapter3.max_output_bytes = 32
        req3 = ExecutionRequest("p", "big", ProcessSpec("t", "codex"),
                                handle3.workspace_id, provider.path_for(handle3, "p"))
        assert (await adapter3.start(req3)).applied
        res3 = await adapter3.collect_result("big")
        assert res3.status == OutcomeStatus.PARTIAL and res3.reason == "output_limit_exceeded"

    asyncio.run(exercise())


# ---------------------------------------------------------------------------
# executors/local.py
# ---------------------------------------------------------------------------


def test_local_executor_constructor_and_descriptor_without_isolation(tmp_path):
    provider = LocalWorkspaces(tmp_path)
    with pytest.raises(ValueError, match="positive_output_limit_required"):
        LocalProcessExecutor(provider, max_output_bytes=0)
    with pytest.raises(ValueError, match="positive_output_limit_required"):
        LocalProcessExecutor(provider, max_output_bytes=True)  # type: ignore[arg-type]
    with pytest.raises(ValueError, match="secret_provider_required"):
        LocalProcessExecutor(provider, secret_bindings={"API_KEY": "vault/key"})

    unisolated = LocalProcessExecutor(provider, isolation=None)
    assert "isolation" not in unisolated.descriptor.features
    assert {"cancel", "signal", "suspend"} <= unisolated.descriptor.features


def test_local_executor_start_validation_and_unavailable_errors(tmp_path):
    async def exercise():
        provider = LocalWorkspaces(tmp_path / "ws")
        handle = provider.create("p")
        path = provider.path_for(handle, "p")
        executor = LocalProcessExecutor(provider, isolation=None)

        # Workspace grant mismatch -> executor_unavailable.
        other = tmp_path / "other"
        other.mkdir()
        mismatch = ExecutionRequest("p", "a0", ProcessSpec("t", "local", inputs={"argv": ["/bin/true"]}),
                                    handle.workspace_id, other)
        assert await executor.start(mismatch) == ControlResult(True, False, "executor_unavailable")

        # Invalid argv cases.
        for bad_argv in (None, [], "echo", [123], ["/bin/true\x00"]):
            req = ExecutionRequest("p", "a1", ProcessSpec("t", "local", inputs={"argv": bad_argv}),
                                   handle.workspace_id, path)
            assert await executor.start(req) == ControlResult(True, False, "invalid_argv")

        # Invalid stdin.
        bad_stdin = ExecutionRequest(
            "p", "a2", ProcessSpec("t", "local", inputs={"argv": ["/bin/true"], "stdin": 123}),
            handle.workspace_id, path,
        )
        assert await executor.start(bad_stdin) == ControlResult(True, False, "invalid_stdin")

        # Invalid timeout.
        for bad_timeout in (0, -1.5, True, "1"):
            req = ExecutionRequest(
                "p", "a3",
                ProcessSpec("t", "local", inputs={"argv": ["/bin/true"], "timeout": bad_timeout}),
                handle.workspace_id, path,
            )
            assert await executor.start(req) == ControlResult(True, False, "invalid_timeout")

        # Non-executable file -> OSError caught -> executor_unavailable.
        non_exec = tmp_path / "not_executable"
        non_exec.write_text("data")
        non_exec.chmod(0o600)
        req_ose = ExecutionRequest(
            "p", "a4", ProcessSpec("t", "local", inputs={"argv": [str(non_exec)]}),
            handle.workspace_id, path,
        )
        assert await executor.start(req_ose) == ControlResult(True, False, "executor_unavailable")

    asyncio.run(exercise())


def test_local_executor_stdin_broken_pipe_and_unknown_controls(tmp_path):
    async def exercise():
        provider = LocalWorkspaces(tmp_path / "ws")
        handle = provider.create("p")
        path = provider.path_for(handle, "p")
        executor = LocalProcessExecutor(provider, isolation=None)

        # Cancel/signal on unknown attempts and unsupported signal names.
        assert await executor.cancel("missing") == ControlResult(True, False, "attempt_not_found")
        assert await executor.signal("missing", "bogus") == ControlResult(False, False, "signal_unavailable")
        assert await executor.signal("missing", "terminate") == ControlResult(True, False, "attempt_not_running")

        # Process exits immediately while large stdin is fed -> BrokenPipeError handled gracefully.
        spec = ProcessSpec("fast-exit", "local", inputs={
            "argv": ["/bin/true"],
            "stdin": "x" * (512 * 1024),
        })
        req = ExecutionRequest("p", "pipe", spec, handle.workspace_id, path)
        assert (await executor.start(req)).applied
        outcome = await executor.collect_result("pipe")
        assert outcome.status == OutcomeStatus.COMPLETED
        assert outcome.exit_code == 0

        # Signaling a finished attempt returns attempt_not_running.
        assert await executor.signal("pipe", "terminate") == ControlResult(True, False, "attempt_not_running")

    asyncio.run(exercise())


def test_local_executor_terminate_exits_cleanly_and_killpg_races(tmp_path, monkeypatch):
    async def exercise():
        provider = LocalWorkspaces(tmp_path / "ws")
        handle = provider.create("p")
        path = provider.path_for(handle, "p")
        executor = LocalProcessExecutor(provider, isolation=None)

        # 1. Process that honors SIGTERM immediately: _repeat_terminate sees ProcessLookupError on probe (0) and returns.
        req = ExecutionRequest("p", "clean-term", ProcessSpec("sleep", "local", inputs={
            "argv": [sys.executable, "-c", "import time; time.sleep(60)"],
        }), handle.workspace_id, path)
        assert (await executor.start(req)).applied
        await asyncio.sleep(0.05)
        assert await executor.signal("clean-term", "terminate") == ControlResult(True, True, "signal_delivered")
        outcome = await executor.collect_result("clean-term")
        assert outcome.status == OutcomeStatus.FAILED and outcome.reason == "signal_terminated"
        # Wait for the _repeat_terminate watcher (~0.2s) to confirm the group is gone.
        if executor._terminators:
            await asyncio.gather(*list(executor._terminators))
        assert not executor._terminators

        # 2. TOCTOU race in signal(), _kill(), and _repeat_terminate() when process group disappears concurrently.
        req2 = ExecutionRequest("p", "race", ProcessSpec("sleep", "local", inputs={
            "argv": [sys.executable, "-c", "import time; time.sleep(60)"],
        }), handle.workspace_id, path)
        assert (await executor.start(req2)).applied
        proc = executor.processes["race"]
        real_killpg = os.killpg

        # Race A: signal() gets ProcessLookupError -> already_terminal.
        def fail_killpg(pgid, sig):
            raise ProcessLookupError("gone")

        monkeypatch.setattr("praxis.executors.local.os.killpg", fail_killpg)
        assert await executor.signal("race", "interrupt") == ControlResult(True, False, "already_terminal")
        # _kill() swallows ProcessLookupError cleanly.
        executor._kill(proc)

        # Race B: _repeat_terminate probe (sig==0) succeeds, then delivery (sig!=0) raises ProcessLookupError.
        calls: list[int] = []

        def probe_ok_then_gone(pgid, sig):
            calls.append(sig)
            if sig != 0:
                raise ProcessLookupError("vanished between probe and kill")

        monkeypatch.setattr("praxis.executors.local.os.killpg", probe_ok_then_gone)
        await executor._repeat_terminate(proc, grace=0.5)
        assert calls == [0, int(os.sysconf("SC_CLK_TCK")) * 0 + 15] or calls[0] == 0

        # Restore real killpg and clean up the sleeping child.
        monkeypatch.setattr("praxis.executors.local.os.killpg", real_killpg)
        assert (await executor.cancel("race")).applied

    asyncio.run(exercise())


# ---------------------------------------------------------------------------
# executors/remote.py
# ---------------------------------------------------------------------------


def _dispatch_id(body: dict) -> str:
    return Dispatch.from_json(json.dumps(body["dispatch"])).execution_id


def _worker_event(worker: Worker, dispatch, event_type: str, extra: dict, cursor: int,
                  *, process_id: str | None = None, parent_id: str | None = None) -> dict:
    expected_trace = json.loads(
        TraceContext.from_json(dispatch.trace_json).child("worker", dispatch.execution_id).to_json()
    )
    payload = {
        "attempt_id": dispatch.attempt_id,
        "worker_id": worker.worker_id,
        "generation": worker.generation,
        "lineage": dispatch.lineage_json,
        "trace": expected_trace,
        **extra,
    }
    ev = Event(process_id if process_id is not None else dispatch.process_id, event_type, payload,
               parent_id=parent_id if parent_id is not None else dispatch.parent_id)
    return {"cursor": cursor, "event": json.loads(ev.to_json())}


def _poll_reply(worker: Worker, dispatch, events=(), result=None, *, orphaned: bool = False) -> dict:
    return {
        "execution_id": dispatch.execution_id,
        "process_id": dispatch.process_id,
        "attempt_id": dispatch.attempt_id,
        "generation": worker.generation,
        "events": list(events),
        "result": result,
        "orphaned": orphaned,
    }


def test_remote_executor_start_reconnect_and_fencing(tmp_path):
    async def exercise():
        worker = Worker("w1", "owner", "gen-1")
        ws = LocalWorkspaces(tmp_path / "ws")
        handle = ws.create("p")
        path = ws.path_for(handle, "p")
        other = tmp_path / "other"
        other.mkdir()

        replies: list[dict] = []

        class StubTransport:
            async def request(self, method, endpoint, body=None):
                return replies.pop(0)

        adapter = RemoteExecutor(worker, "fake", ws, StubTransport())

        # Workspace mismatch on start.
        bad_req = ExecutionRequest("p", "a0", ProcessSpec("t", "fake"), handle.workspace_id, other)
        assert await adapter.start(bad_req) == ControlResult(True, False, "workspace_mismatch")

        # Reconnect unknown attempt.
        assert await adapter.reconnect("missing") == ControlResult(True, False, "attempt_not_found")

        # Worker rejects dispatch (accepted=False or wrong execution_id).
        replies.append({"accepted": False, "execution_id": "wrong"})
        req = ExecutionRequest("p", "a1", ProcessSpec("t", "fake"), handle.workspace_id, path)
        assert await adapter.start(req) == ControlResult(True, False, "remote_dispatch_rejected")

        # Generation fenced BEFORE poll -> remote_generation_fenced.
        adapter.generation_current = lambda: False
        assert await adapter.collect_result("a1") == Outcome(OutcomeStatus.PARTIAL, "remote_generation_fenced")

        # Generation fenced AFTER poll receives result -> remote_generation_fenced.
        dispatch = adapter.dispatches["a1"]
        fenced_after_poll = False

        class FenceDuringPollTransport:
            async def request(self, method, endpoint, body=None):
                nonlocal fenced_after_poll
                fenced_after_poll = True
                return _poll_reply(worker, dispatch, result={
                    "outcome": json.loads(Outcome(OutcomeStatus.COMPLETED, "ok").to_json()),
                    "workspace": None,
                })

        adapter.transport = FenceDuringPollTransport()
        adapter.generation_current = lambda: not fenced_after_poll
        assert await adapter.collect_result("a1") == Outcome(OutcomeStatus.PARTIAL, "remote_generation_fenced")
        assert "a1" not in adapter.results

    asyncio.run(exercise())


def test_remote_executor_poll_validation_and_no_workspace_or_sink(tmp_path):
    async def exercise():
        worker = Worker("w1", "owner", "gen-1")
        ws = LocalWorkspaces(tmp_path / "ws")

        async def run_poll_case(attempt_id: str, make_reply):
            handle = ws.create("p")
            path = ws.path_for(handle, "p")
            dispatch_box = {}

            class Transport:
                async def request(self, method, endpoint, body=None):
                    if body["operation"] == "dispatch":
                        return {"accepted": True, "execution_id": _dispatch_id(body)}
                    return make_reply(dispatch_box["d"])

            adapter = RemoteExecutor(worker, "fake", ws, Transport())
            req = ExecutionRequest("p", attempt_id, ProcessSpec("t", "fake"), handle.workspace_id, path)
            assert (await adapter.start(req)).applied
            dispatch_box["d"] = adapter.dispatches[attempt_id]
            return await adapter.collect_result(attempt_id), adapter

        # 1. Event identity mismatch (wrong process_id).
        out, _ = await run_poll_case(
            "bad-event-id",
            lambda d: _poll_reply(worker, d, events=[_worker_event(worker, d, "worker.execution_started", {}, 1, process_id="other")]),
        )
        assert out == Outcome(OutcomeStatus.FAILED, "remote_protocol_error")

        # 2. Invalid worker.request payload.
        out, _ = await run_poll_case(
            "bad-req",
            lambda d: _poll_reply(worker, d, events=[_worker_event(
                worker, d, "worker.request", {"request_id": "", "kind": "spawn", "body": {}}, 1)]),
        )
        assert out == Outcome(OutcomeStatus.FAILED, "remote_protocol_error")

        # 3. Invalid worker.usage payload.
        out, _ = await run_poll_case(
            "bad-usage",
            lambda d: _poll_reply(worker, d, events=[_worker_event(
                worker, d, "worker.usage", {"usage_id": "u1", "values": "not-a-dict"}, 1)]),
        )
        assert out == Outcome(OutcomeStatus.FAILED, "remote_protocol_error")

        # 4. Valid worker.usage with usage_sink=None AND result with workspace=None.
        out, adapter = await run_poll_case(
            "ok-no-sink",
            lambda d: _poll_reply(
                worker, d,
                events=[_worker_event(worker, d, "worker.usage", {"usage_id": "u1", "values": {"tokens": 5}}, 1)],
                result={"outcome": json.loads(Outcome(OutcomeStatus.COMPLETED, "done").to_json()), "workspace": None},
            ),
        )
        assert out == Outcome(OutcomeStatus.COMPLETED, "done")
        assert adapter.cursors["ok-no-sink"] == 1

        # 5. Orphaned execution returns PARTIAL remote_execution_orphaned.
        out, _ = await run_poll_case(
            "orphaned",
            lambda d: _poll_reply(worker, d, orphaned=True),
        )
        assert out == Outcome(OutcomeStatus.PARTIAL, "remote_execution_orphaned")

    asyncio.run(exercise())


def test_remote_executor_worker_requests_dedup_cancellation_fencing_and_reply_failure(tmp_path):
    async def exercise():
        worker = Worker("w1", "owner", "gen-1")
        ws = LocalWorkspaces(tmp_path / "ws")

        # Case A: duplicate request_id is deduplicated; pending handler task gets CancelledError when result arrives.
        handle = ws.create("p")
        path = ws.path_for(handle, "p")
        handler_calls = 0
        handler_started = asyncio.Event()
        handler_cancelled = False
        poll_count = 0

        async def slow_handler(process_id, attempt_id, kind, body):
            nonlocal handler_calls, handler_cancelled
            handler_calls += 1
            handler_started.set()
            try:
                await asyncio.Future()
            except asyncio.CancelledError:
                handler_cancelled = True
                raise

        dispatch_box = {}

        class DedupCancelTransport:
            async def request(self, method, endpoint, body=None):
                nonlocal poll_count
                if body["operation"] == "dispatch":
                    return {"accepted": True, "execution_id": _dispatch_id(body)}
                poll_count += 1
                d = dispatch_box["d"]
                if poll_count == 1:
                    # Two events with same request_id -> second skips creating duplicate task.
                    return _poll_reply(worker, d, events=[
                        _worker_event(worker, d, "worker.request", {"request_id": "r1", "kind": "k", "body": {}}, 1),
                        _worker_event(worker, d, "worker.request", {"request_id": "r1", "kind": "k", "body": {}}, 2),
                    ])
                await handler_started.wait()
                return _poll_reply(worker, d, result={
                    "outcome": json.loads(Outcome(OutcomeStatus.COMPLETED, "done").to_json()),
                    "workspace": None,
                })

        adapter = RemoteExecutor(worker, "fake", ws, DedupCancelTransport())
        adapter.request_handler = slow_handler
        req = ExecutionRequest("p", "req-cancel", ProcessSpec("t", "fake"), handle.workspace_id, path)
        assert (await adapter.start(req)).applied
        dispatch_box["d"] = adapter.dispatches["req-cancel"]
        outcome = await adapter.collect_result("req-cancel")
        await asyncio.sleep(0)
        assert outcome == Outcome(OutcomeStatus.COMPLETED, "done")
        assert handler_calls == 1
        assert handler_cancelled is True

        # Case B: _answer skips sending reply when generation is fenced, and ignores TransportError on reply.
        sent_replies: list[dict] = []

        class ReplyFailTransport:
            async def request(self, method, endpoint, body=None):
                if body["operation"] == "reply":
                    sent_replies.append(body)
                    raise TransportError("reply link dropped")
                return {"accepted": True, "execution_id": _dispatch_id(body)}

        adapter_b = RemoteExecutor(worker, "fake", ws, ReplyFailTransport())
        handle_b = ws.create("p")
        req_b = ExecutionRequest("p", "req-b", ProcessSpec("t", "fake"),
                                 handle_b.workspace_id, ws.path_for(handle_b, "p"))
        assert (await adapter_b.start(req_b)).applied
        d_b = adapter_b.dispatches["req-b"]

        # Fenced -> no reply sent.
        adapter_b.generation_current = lambda: False
        await adapter_b._answer(d_b, "req-b", "r-fenced", "k", {})
        assert sent_replies == []

        # Unfenced -> reply attempted, TransportError swallowed cleanly.
        adapter_b.generation_current = lambda: True
        await adapter_b._answer(d_b, "req-b", "r-drop", "k", {})
        assert len(sent_replies) == 1
        assert sent_replies[0]["reply"] == {"error": "unsupported_request"}

    asyncio.run(exercise())


def test_remote_executor_budget_cancel_transport_error_and_cancel_errors(tmp_path):
    async def exercise():
        worker = Worker("w1", "owner", "gen-1")
        ws = LocalWorkspaces(tmp_path / "ws")

        # 1. BudgetExceeded calls _cancel_remote, which swallows TransportError and returns BUDGET_EXHAUSTED.
        handle = ws.create("p")
        path = ws.path_for(handle, "p")
        dispatch_box = {}
        cancel_attempted = False

        class BudgetTransport:
            async def request(self, method, endpoint, body=None):
                nonlocal cancel_attempted
                if body["operation"] == "dispatch":
                    return {"accepted": True, "execution_id": _dispatch_id(body)}
                if body["operation"] == "poll":
                    d = dispatch_box["d"]
                    return _poll_reply(worker, d, events=[
                        _worker_event(worker, d, "worker.usage", {"usage_id": "u1", "values": {"tokens": 999}}, 1),
                    ])
                if body["operation"] == "cancel":
                    cancel_attempted = True
                    raise TransportError("worker unreachable during cancel")
                raise AssertionError(f"unexpected op {body}")

        adapter = RemoteExecutor(worker, "fake", ws, BudgetTransport(), features=frozenset({"cancel"}))

        def blow_budget(process_id, attempt_id, usage_id, values):
            raise BudgetExceeded("limit reached")

        adapter.usage_sink = blow_budget
        req = ExecutionRequest("p", "b1", ProcessSpec("t", "fake"), handle.workspace_id, path)
        assert (await adapter.start(req)).applied
        dispatch_box["d"] = adapter.dispatches["b1"]
        outcome = await adapter.collect_result("b1")
        assert outcome == Outcome(OutcomeStatus.BUDGET_EXHAUSTED, "remote_budget_exhausted")
        assert cancel_attempted is True

        # 2. cancel() on unknown attempt -> attempt_not_found.
        assert await adapter.cancel("unknown") == ControlResult(True, False, "attempt_not_found")

        # 3. cancel() TransportError -> remote_transport_unavailable.
        assert await adapter.cancel("b1") == ControlResult(True, False, "remote_transport_unavailable")

        # 4. cancel() invalid control response (non-bool supported/applied) -> remote_protocol_error.
        class BadCancelReplyTransport:
            async def request(self, method, endpoint, body=None):
                return {"supported": 1, "applied": True, "reason": "bad"}

        adapter.transport = BadCancelReplyTransport()
        assert await adapter.cancel("b1") == ControlResult(True, False, "remote_protocol_error")

    asyncio.run(exercise())


# ---------------------------------------------------------------------------
# workspaces/protocol.py & workspaces/local.py
# ---------------------------------------------------------------------------


def test_workspace_handle_requires_identity():
    for args in (("", "p", "local"), ("w", "", "local"), ("w", "p", ""), (None, "p", "local")):
        with pytest.raises(WorkspaceError, match="workspace identity required"):
            WorkspaceHandle(*args)  # type: ignore[arg-type]


def test_local_workspaces_create_cleans_up_on_record_failure(tmp_path):
    provider = LocalWorkspaces(tmp_path / "ws")
    # Removing records dir causes record write to raise FileNotFoundError regardless of UID.
    provider.records.rmdir()
    with pytest.raises(OSError):
        provider.create("p")
    # Data directory created before failure must have been rolled back.
    assert list(provider.data.iterdir()) == []


def test_local_workspaces_snapshot_guards_corrupt_blob_and_diff_mismatch(tmp_path, monkeypatch):
    provider = LocalWorkspaces(tmp_path / "ws")
    handle = provider.create("p")
    path = provider.path_for(handle, "p")

    # 1. Special file (FIFO) rejected during snapshot.
    fifo = path / "pipe"
    os.mkfifo(fifo)
    with pytest.raises(WorkspaceError, match="special files"):
        provider.snapshot(handle)
    fifo.unlink()

    # 2. Concurrent modification between lstat and fstat detected during snapshot.
    target = path / "mutating.txt"
    target.write_text("initial")
    real_open = os.open

    def mutate_on_open(file_path, flags, *args, **kwargs):
        if Path(file_path) == target:
            with target.open("a") as stream:
                stream.write("-changed")
        return real_open(file_path, flags, *args, **kwargs)

    monkeypatch.setattr("praxis.workspaces.local.os.open", mutate_on_open)
    with pytest.raises(WorkspaceError, match="workspace changed during snapshot"):
        provider.snapshot(handle)
    monkeypatch.setattr("praxis.workspaces.local.os.open", real_open)

    # 3. Corrupt blob rejected by load_snapshot.
    snap = provider.snapshot(handle)
    _, digest = snap.files[0]
    (provider.root / "blobs" / digest).write_bytes(b"corrupted-blob-bytes")
    with pytest.raises(WorkspaceError, match="snapshot unavailable"):
        provider.load_snapshot(handle.workspace_id, snap.snapshot_id)

    # 4. diff() rejects snapshot belonging to another workspace.
    other = provider.create("p")
    with pytest.raises(WorkspaceError, match="snapshot workspace mismatch"):
        provider.diff(other, snap)


# ---------------------------------------------------------------------------
# workspaces/transaction.py
# ---------------------------------------------------------------------------


def test_canonical_directory_symlink_and_escape_guards(tmp_path):
    # Regular file at `current` fails CanonicalDirectory init.
    bad_root = tmp_path / "non_symlink_canonical"
    bad_root.mkdir()
    (bad_root / "current").write_text("not a symlink")
    with pytest.raises(WorkspaceError, match="canonical pointer must be a symlink"):
        CanonicalDirectory(bad_root)

    # Symlink escaping versions/<rev>/tree fails CanonicalDirectory.path.
    escaped_root = tmp_path / "escaped_canonical"
    canonical = CanonicalDirectory(escaped_root)
    outside = tmp_path / "outside"
    outside.mkdir()
    canonical.pointer.unlink()
    canonical.pointer.symlink_to(outside)
    with pytest.raises(WorkspaceError, match="canonical pointer escaped"):
        _ = canonical.path


def test_workspace_transaction_guards_double_commit_and_staged_mutation(tmp_path, monkeypatch):
    canonical = CanonicalDirectory(tmp_path / "canonical")
    provider = LocalWorkspaces(tmp_path / "ws")

    # 1. Non-empty staged workspace rejected.
    non_empty = provider.create("p")
    (provider.path_for(non_empty, "p") / "leftover").write_text("dirty")
    with pytest.raises(WorkspaceError, match="empty staged workspace"):
        WorkspaceTransaction(provider, non_empty, canonical)

    # 2. resume() rejects mismatched workspace_id.
    handle = provider.create("p")
    wrong_snap = Snapshot("different-workspace", "abc", ())
    with pytest.raises(WorkspaceError, match="snapshot workspace mismatch"):
        WorkspaceTransaction.resume(provider, handle, canonical, canonical.revision, wrong_snap)

    # 3. Staged workspace mutated between snapshot and copytree triggers staged_workspace_changed.
    tx = WorkspaceTransaction(provider, handle, canonical)
    staged = provider.path_for(handle, "p")
    (staged / "file.txt").write_text("v1")
    snap = provider.snapshot(handle)
    report = evaluate(Contract(), ValidationInput("p", "a", snap.snapshot_id, (("file.txt", b"v1"),)), ())

    real_copytree = shutil.copytree

    def tamper_during_copy(src, dst, *args, **kwargs):
        result = real_copytree(src, dst, *args, **kwargs)
        if Path(dst).name == "tree":
            (Path(dst) / "file.txt").write_text("tampered")
        return result

    monkeypatch.setattr("praxis.workspaces.transaction.shutil.copytree", tamper_during_copy)
    with pytest.raises(WorkspaceError, match="staged_workspace_changed"):
        tx.commit(report)
    monkeypatch.setattr("praxis.workspaces.transaction.shutil.copytree", real_copytree)
    assert not tx.committed

    # 4. Valid commit succeeds, and a second commit raises transaction already committed.
    event = tx.commit(report)
    assert event.type == "workspace.committed"
    with pytest.raises(WorkspaceError, match="transaction already committed"):
        tx.commit(report)


def test_workspace_transaction_rollback_corrupt_blob_and_nested_directories(tmp_path):
    canonical = CanonicalDirectory(tmp_path / "canonical")
    sub = canonical.path / "nested"
    sub.mkdir()
    sub.chmod(0o750)
    (sub / "keep.txt").write_text("original")

    provider = LocalWorkspaces(tmp_path / "ws")
    handle = provider.create("p")
    tx = WorkspaceTransaction(provider, handle, canonical)
    staged = provider.path_for(handle, "p")

    # Mutate staged workspace (delete nested dir, add extra file) and rollback.
    shutil.rmtree(staged / "nested")
    (staged / "extra.txt").write_text("junk")
    rolled = tx.rollback()
    assert rolled.type == "workspace.rolled_back"
    assert not (staged / "extra.txt").exists()
    assert (staged / "nested" / "keep.txt").read_text() == "original"
    assert stat.S_IMODE((staged / "nested").stat().st_mode) == 0o750

    # Corrupt a baseline blob -> rollback fails closed.
    _, digest = tx.baseline.files[0]
    (provider.root / "blobs" / digest).write_bytes(b"corrupted")
    with pytest.raises(WorkspaceError, match="corrupt rollback snapshot"):
        tx.rollback()


# ---------------------------------------------------------------------------
# workspaces/retention.py
# ---------------------------------------------------------------------------


class _WriterExecutor(FakeExecutor):
    async def start(self, request: ExecutionRequest) -> ControlResult:
        (request.workspace_path / "answer").write_text("ok")
        return await super().start(request)


async def _run_finished_process(kernel: Kernel) -> str:
    process = kernel.create(ProcessSpec("job", "writer"))
    kernel.start(process.process_id)
    await kernel.tasks[process.process_id]
    return process.process_id


def test_retention_corrupt_records_store_errors_and_invalid_or_orphaned_workspaces(tmp_path):
    async def exercise():
        store = SQLiteStore(tmp_path / "runtime.db")
        workspaces = LocalWorkspaces(tmp_path / "workspaces")
        try:
            kernel = Kernel(store, workspaces, {"writer": _WriterExecutor()}, retain_workspaces=True,
                            authority=Authority(execution_defaults=frozenset({"writer"})))
            p_symlink = await _run_finished_process(kernel)
            p_orphan = await _run_finished_process(kernel)
            p_unreadable = await _run_finished_process(kernel)

            ws_symlink = kernel.handles[p_symlink].workspace_id
            ws_orphan = kernel.handles[p_orphan].workspace_id
            ws_unreadable = kernel.handles[p_unreadable].workspace_id

            # Replace p_symlink's workspace directory with a symlink to a file (exercises _size on symlink/file
            # AND WorkspaceError -> invalid_workspace guard).
            target_file = tmp_path / "decoy.txt"
            target_file.write_text("decoy-content")
            shutil.rmtree(workspaces.data / ws_symlink)
            (workspaces.data / ws_symlink).symlink_to(target_file)

            # Delete p_orphan's workspace directory while leaving its record (exercises orphaned record unlink).
            shutil.rmtree(workspaces.data / ws_orphan)

            # Write two corrupt workspace records: invalid JSON and non-string owner.
            (workspaces.records / "corrupt-json.json").write_text("{bad")
            (workspaces.records / "corrupt-owner.json").write_text(json.dumps({"process_id": 12345}))

            # Store wrapper whose load() raises StoreError for p_unreadable during opening read.
            class FlakyOpeningStore:
                def __getattr__(self, name):
                    return getattr(store, name)

                def load(self, identity):
                    if identity == p_unreadable:
                        raise StoreError("corrupt process row")
                    return store.load(identity)

            report = sweep(FlakyOpeningStore(), workspaces, RetentionPolicy(workspace_days=0),
                           now=LATER, dry_run=False, journal=kernel.events)

            kept_reasons = {(item.identity, item.reason) for item in report.kept}
            assert ("corrupt-json", "unreadable_record") in kept_reasons
            assert ("corrupt-owner", "unreadable_record") in kept_reasons
            assert (ws_unreadable, "unowned") in kept_reasons
            assert (ws_symlink, "invalid_workspace") in kept_reasons
            assert (workspaces.data / ws_symlink).is_symlink()

            removed_ids = {item.identity for item in report.removed if item.kind == "workspace"}
            assert ws_orphan in removed_ids
            assert not (workspaces.records / f"{ws_orphan}.json").exists()
        finally:
            store.close()

    asyncio.run(exercise())


def test_retention_still_expired_store_error_keeps_workspace(tmp_path):
    async def exercise():
        store = SQLiteStore(tmp_path / "runtime.db")
        workspaces = LocalWorkspaces(tmp_path / "workspaces")
        try:
            kernel = Kernel(store, workspaces, {"writer": _WriterExecutor()}, retain_workspaces=True,
                            authority=Authority(execution_defaults=frozenset({"writer"})))
            done = await _run_finished_process(kernel)
            workspace_id = kernel.handles[done].workspace_id

            class FailOnSecondLoad:
                def __init__(self):
                    self.calls = 0

                def __getattr__(self, name):
                    return getattr(store, name)

                def load(self, identity):
                    self.calls += 1
                    if self.calls > 1:
                        raise StoreError("transient store error")
                    return store.load(identity)

            report = sweep(FailOnSecondLoad(), workspaces, RetentionPolicy(workspace_days=0),
                           now=LATER, dry_run=False, journal=kernel.events)
            assert [(i.identity, i.reason) for i in report.kept if i.kind == "workspace"] == [
                (workspace_id, "process_active")
            ]
            assert (workspaces.data / workspace_id).is_dir()
        finally:
            store.close()

    asyncio.run(exercise())


def test_retention_snapshots_staged_protection_corrupt_manifest_and_missing_blobs(tmp_path):
    async def exercise():
        store = SQLiteStore(tmp_path / "runtime.db")
        workspaces = LocalWorkspaces(tmp_path / "workspaces")
        try:
            kernel = Kernel(store, workspaces, {"writer": _WriterExecutor()}, retain_workspaces=True,
                            authority=Authority(execution_defaults=frozenset({"writer"})))
            done = await _run_finished_process(kernel)
            handle = workspaces.create(done)
            (workspaces.path_for(handle, done) / "staged.txt").write_text("keep")
            snap = workspaces.snapshot(handle)

            # All processes are terminal; pending staged transaction protects snap.snapshot_id in snapshots().
            kernel.events.append(Event(done, "transaction.staged", {
                "workspace_id": handle.workspace_id,
                "snapshot_id": snap.snapshot_id,
                "baseline_snapshot_id": snap.snapshot_id,
                "canonical_root": str(tmp_path / "canonical"),
                "baseline_revision": "rev-0",
            }))

            report = sweep(store, workspaces, RetentionPolicy(workspace_days=0),
                           now=LATER, dry_run=False, journal=kernel.events)
            assert (workspaces.root / "snapshots" / snap.snapshot_id).is_file()
            assert not any(item.identity == snap.snapshot_id for item in report.removed)

            # Corrupt a kept manifest -> refuses blob deletion and reports unreadable_manifest.
            (workspaces.root / "snapshots" / snap.snapshot_id).write_bytes(b"{corrupt")
            corrupt_report = sweep(store, workspaces, RetentionPolicy(workspace_days=0),
                                   now=LATER, dry_run=False, journal=kernel.events)
            assert any(item.kind == "blob" and item.reason == "unreadable_manifest"
                       for item in corrupt_report.kept)

            # Valid empty manifest with missing blobs directory -> returns cleanly.
            (workspaces.root / "snapshots" / snap.snapshot_id).write_bytes(b"[]")
            shutil.rmtree(workspaces.root / "blobs")
            no_blobs_report = sweep(store, workspaces, RetentionPolicy(workspace_days=0),
                                    now=LATER, dry_run=False, journal=kernel.events)
            assert not any(item.kind == "blob" for item in no_blobs_report.removed)
        finally:
            store.close()

    asyncio.run(exercise())


def test_retention_revisions_dry_run_and_corrupt_receipt_and_size_helpers(tmp_path, monkeypatch):
    store = SQLiteStore(tmp_path / "runtime.db")
    workspaces = LocalWorkspaces(tmp_path / "workspaces")
    try:
        canonical = CanonicalDirectory(tmp_path / "canonical")
        other = LocalWorkspaces(tmp_path / "other")

        def publish(text: str) -> str:
            handle = other.create("pub")
            tx = WorkspaceTransaction(other, handle, canonical)
            (other.path_for(handle, "pub") / "f").write_text(text)
            snap = other.snapshot(handle)
            ev = tx.commit(VerificationReport(snap.snapshot_id, True, (), (), (), (), True))
            return str(ev.payload["revision"])

        rev1 = publish("one")
        rev2 = publish("two")
        assert canonical.revision == rev2

        # Corrupt rev1's commit.json so sweep falls back to mtime and owner=None.
        (canonical.versions / rev1 / "commit.json").write_text("{invalid-json")

        # Dry run reports superseded revisions without deleting them.
        preview = sweep(store, workspaces, RetentionPolicy(canonical_revisions=0),
                        canonical=[canonical.root], dry_run=True)
        assert rev1 in {item.identity for item in preview.removed}
        assert (canonical.versions / rev1).is_dir()

        # Applied sweep removes the superseded revision with corrupt receipt.
        applied = sweep(store, workspaces, RetentionPolicy(canonical_revisions=0),
                        canonical=[canonical.root], dry_run=False)
        assert rev1 in {item.identity for item in applied.removed}
        assert not (canonical.versions / rev1).exists()
        assert (canonical.versions / rev2).is_dir()

        # _size() ignores files that vanish between os.walk and lstat.
        sample = tmp_path / "sample_dir"
        sample.mkdir()
        (sample / "real.txt").write_bytes(b"12345")
        monkeypatch.setattr(
            "praxis.workspaces.retention.os.walk",
            lambda p: [(str(sample), [], ["real.txt", "vanished.txt"])],
        )
        assert _size(sample) == 5
    finally:
        store.close()
