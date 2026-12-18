"""Behavioral contract tests for LocalProcessExecutor cancel, signal, timeout, and concurrency."""

import asyncio
from pathlib import Path
import signal
import sys

from praxis.executors.local import LocalProcessExecutor
from praxis.executors.outcomes import Outcome, OutcomeStatus
from praxis.executors.protocol import ControlResult, ExecutionRequest
from praxis.kernel.spec import ProcessSpec
from praxis.workspaces.local import LocalWorkspaces


async def wait_for_file(marker: Path, deadline: float = 5.0) -> None:
    loop = asyncio.get_running_loop()
    end = loop.time() + deadline
    while not marker.exists():
        if loop.time() >= end:
            raise AssertionError(f"marker {marker.name} was not created before timeout")
        await asyncio.sleep(0.01)


def test_cancel_sequences_unknown_running_repeated_completed_and_timed_out(tmp_path):
    async def exercise():
        provider = LocalWorkspaces(tmp_path / "ws")
        handle = provider.create("p1")
        path = provider.path_for(handle, "p1")
        executor = LocalProcessExecutor(provider)

        assert await executor.cancel("unknown") == ControlResult(True, False, "attempt_not_found")

        # Cancel a running attempt, then cancel again -> already_terminal
        sleep_code = "from pathlib import Path; import time; Path('r1').write_text('1', encoding='utf-8'); time.sleep(30)"
        req_cancel = ExecutionRequest(
            "p1",
            "to-cancel",
            ProcessSpec("sleep", "local", inputs={"argv": [sys.executable, "-c", sleep_code], "timeout": 15}),
            handle.workspace_id,
            path,
        )
        assert await executor.start(req_cancel) == ControlResult(True, True, "started")
        await wait_for_file(path / "r1")

        assert await executor.cancel("to-cancel") == ControlResult(True, True, "cancelled")
        assert await executor.cancel("to-cancel") == ControlResult(True, False, "already_terminal")
        cancelled_out = await executor.collect_result("to-cancel")
        assert cancelled_out.status == OutcomeStatus.CANCELLED
        assert cancelled_out.reason == "cancelled"

        # Cancel after natural completion -> already_terminal
        req_done = ExecutionRequest(
            "p1",
            "done",
            ProcessSpec("ok", "local", inputs={"argv": [sys.executable, "-c", "print('ok')"]}),
            handle.workspace_id,
            path,
        )
        assert await executor.start(req_done) == ControlResult(True, True, "started")
        assert await executor.collect_result("done") == Outcome(OutcomeStatus.COMPLETED, "exit_zero", "ok\n", "", 0)
        assert await executor.cancel("done") == ControlResult(True, False, "already_terminal")

        # Cancel after timeout -> already_terminal
        req_timeout = ExecutionRequest(
            "p1",
            "timed",
            ProcessSpec("slow", "local", inputs={"argv": [sys.executable, "-c", "import time; time.sleep(30)"], "timeout": 0.15}),
            handle.workspace_id,
            path,
        )
        assert await executor.start(req_timeout) == ControlResult(True, True, "started")
        timed_out = await executor.collect_result("timed")
        assert timed_out.status == OutcomeStatus.TIMED_OUT
        assert timed_out.reason == "deadline_exceeded"
        assert await executor.cancel("timed") == ControlResult(True, False, "already_terminal")

    asyncio.run(exercise())


def test_signal_validation_and_non_running_attempts(tmp_path):
    async def exercise():
        provider = LocalWorkspaces(tmp_path / "ws")
        handle = provider.create("p1")
        path = provider.path_for(handle, "p1")
        executor = LocalProcessExecutor(provider, isolation=None)

        for bad_sig in ("kill", "SIGKILL", "hup", "", "TERMINATE"):
            assert await executor.signal("missing", bad_sig) == ControlResult(False, False, "signal_unavailable")

        for valid_sig in ("suspend", "resume", "terminate", "interrupt"):
            assert await executor.signal("missing", valid_sig) == ControlResult(True, False, "attempt_not_running")

        # Running process rejects unsupported signal name with signal_unavailable
        code = "from pathlib import Path; import time; Path('run').write_text('1', encoding='utf-8'); time.sleep(30)"
        req = ExecutionRequest(
            "p1", "a1", ProcessSpec("wait", "local", inputs={"argv": [sys.executable, "-c", code]}), handle.workspace_id, path
        )
        assert await executor.start(req) == ControlResult(True, True, "started")
        await wait_for_file(path / "run")
        assert await executor.signal("a1", "kill") == ControlResult(False, False, "signal_unavailable")
        assert await executor.cancel("a1") == ControlResult(True, True, "cancelled")

        # Cancelled attempt reports attempt_not_running for valid signals
        for valid_sig in ("suspend", "resume", "terminate", "interrupt"):
            assert await executor.signal("a1", valid_sig) == ControlResult(True, False, "attempt_not_running")

        # Completed attempt reports attempt_not_running for valid signals
        done_req = ExecutionRequest(
            "p1", "a2", ProcessSpec("ok", "local", inputs={"argv": ["/bin/true"]}), handle.workspace_id, path
        )
        assert await executor.start(done_req) == ControlResult(True, True, "started")
        assert await executor.collect_result("a2") == Outcome(OutcomeStatus.COMPLETED, "exit_zero", "", "", 0)
        assert await executor.signal("a2", "terminate") == ControlResult(True, False, "attempt_not_running")

    asyncio.run(exercise())


def test_signal_terminate_default_and_graceful_handlers(tmp_path):
    async def exercise():
        provider = LocalWorkspaces(tmp_path / "ws")
        handle = provider.create("p1")
        path = provider.path_for(handle, "p1")

        # 1. Unisolated default SIGTERM -> FAILED / signal_terminated / -SIGTERM
        unisolated = LocalProcessExecutor(provider, isolation=None)
        sleep_code = "from pathlib import Path; import time; Path('u_ready').write_text('1', encoding='utf-8'); time.sleep(30)"
        req_u = ExecutionRequest(
            "p1", "u-term", ProcessSpec("sleep", "local", inputs={"argv": [sys.executable, "-c", sleep_code]}), handle.workspace_id, path
        )
        assert await unisolated.start(req_u) == ControlResult(True, True, "started")
        await wait_for_file(path / "u_ready")
        assert await unisolated.signal("u-term", "terminate") == ControlResult(True, True, "signal_delivered")
        out_u = await unisolated.collect_result("u-term")
        assert out_u.status == OutcomeStatus.FAILED
        assert out_u.reason == "signal_terminated"
        assert out_u.exit_code == -signal.SIGTERM
        assert await unisolated.signal("u-term", "terminate") == ControlResult(True, False, "attempt_not_running")
        assert await unisolated.cancel("u-term") == ControlResult(True, False, "already_terminal")

        # 2. Isolated default SIGTERM -> FAILED / signal_terminated
        isolated = LocalProcessExecutor(provider)
        iso_code = "from pathlib import Path; import time; Path('i_ready').write_text('1', encoding='utf-8'); time.sleep(30)"
        req_i = ExecutionRequest(
            "p1", "i-term", ProcessSpec("sleep", "local", inputs={"argv": [sys.executable, "-c", iso_code]}), handle.workspace_id, path
        )
        assert await isolated.start(req_i) == ControlResult(True, True, "started")
        await wait_for_file(path / "i_ready")
        assert await isolated.signal("i-term", "terminate") == ControlResult(True, True, "signal_delivered")
        out_i = await isolated.collect_result("i-term")
        assert out_i.status == OutcomeStatus.FAILED
        assert out_i.reason == "signal_terminated"
        assert out_i.exit_code in (-signal.SIGTERM, -signal.SIGKILL)

        # 3. Graceful SIGTERM handler exits 0 -> COMPLETED / exit_zero
        graceful_code = (
            "from pathlib import Path\n"
            "import signal, sys, time\n"
            "def on_term(signum, frame):\n"
            "    print('clean-exit', flush=True)\n"
            "    sys.exit(0)\n"
            "signal.signal(signal.SIGTERM, on_term)\n"
            "Path('g_ready').write_text('1', encoding='utf-8')\n"
            "time.sleep(30)\n"
        )
        req_g = ExecutionRequest(
            "p1",
            "g-term",
            ProcessSpec("graceful", "local", inputs={"argv": [sys.executable, "-c", graceful_code]}),
            handle.workspace_id,
            path,
        )
        assert await unisolated.start(req_g) == ControlResult(True, True, "started")
        await wait_for_file(path / "g_ready")
        assert await unisolated.signal("g-term", "terminate") == ControlResult(True, True, "signal_delivered")
        out_g = await unisolated.collect_result("g-term")
        assert out_g == Outcome(OutcomeStatus.COMPLETED, "exit_zero", "clean-exit\n", "", 0)

    asyncio.run(exercise())


def test_signal_terminate_escalates_when_sigterm_ignored(tmp_path):
    async def exercise():
        provider = LocalWorkspaces(tmp_path / "ws")
        handle = provider.create("p1")
        path = provider.path_for(handle, "p1")
        executor = LocalProcessExecutor(provider, isolation=None)

        ign_code = (
            "from pathlib import Path\n"
            "import signal, time\n"
            "signal.signal(signal.SIGTERM, signal.SIG_IGN)\n"
            "Path('ign_ready').write_text('1', encoding='utf-8')\n"
            "time.sleep(30)\n"
        )
        req = ExecutionRequest(
            "p1", "ign", ProcessSpec("stubborn", "local", inputs={"argv": [sys.executable, "-c", ign_code]}), handle.workspace_id, path
        )
        assert await executor.start(req) == ControlResult(True, True, "started")
        await wait_for_file(path / "ign_ready")
        assert await executor.signal("ign", "terminate") == ControlResult(True, True, "signal_delivered")
        outcome = await asyncio.wait_for(executor.collect_result("ign"), timeout=10.0)
        assert outcome.status == OutcomeStatus.FAILED
        assert outcome.reason == "signal_terminated"
        assert outcome.exit_code == -signal.SIGKILL

    asyncio.run(exercise())


def test_signal_interrupt_suspend_and_resume(tmp_path):
    async def exercise():
        provider = LocalWorkspaces(tmp_path / "ws")
        handle = provider.create("p1")
        path = provider.path_for(handle, "p1")
        executor = LocalProcessExecutor(provider, isolation=None)

        # 1. SIGINT caught by handler
        catch_int = (
            "from pathlib import Path\n"
            "import signal, sys, time\n"
            "def on_int(signum, frame):\n"
            "    print('caught-int', flush=True)\n"
            "    sys.exit(0)\n"
            "signal.signal(signal.SIGINT, on_int)\n"
            "Path('int_ready').write_text('1', encoding='utf-8')\n"
            "time.sleep(30)\n"
        )
        req_int = ExecutionRequest(
            "p1", "int-catch", ProcessSpec("int", "local", inputs={"argv": [sys.executable, "-c", catch_int]}), handle.workspace_id, path
        )
        assert await executor.start(req_int) == ControlResult(True, True, "started")
        await wait_for_file(path / "int_ready")
        assert await executor.signal("int-catch", "interrupt") == ControlResult(True, True, "signal_delivered")
        assert await executor.collect_result("int-catch") == Outcome(
            OutcomeStatus.COMPLETED, "exit_zero", "caught-int\n", "", 0
        )

        # 2. SIGINT with default handler fails the process
        default_int = (
            "from pathlib import Path\n"
            "import signal, time\n"
            "signal.signal(signal.SIGINT, signal.SIG_DFL)\n"
            "Path('dfl_ready').write_text('1', encoding='utf-8')\n"
            "time.sleep(30)\n"
        )
        req_dfl = ExecutionRequest(
            "p1", "int-dfl", ProcessSpec("int", "local", inputs={"argv": [sys.executable, "-c", default_int]}), handle.workspace_id, path
        )
        assert await executor.start(req_dfl) == ControlResult(True, True, "started")
        await wait_for_file(path / "dfl_ready")
        assert await executor.signal("int-dfl", "interrupt") == ControlResult(True, True, "signal_delivered")
        dfl_out = await executor.collect_result("int-dfl")
        assert dfl_out.status == OutcomeStatus.FAILED
        assert dfl_out.reason == "signal_terminated"
        assert dfl_out.exit_code == -signal.SIGINT

        # 3. Suspend (SIGSTOP) pauses execution, resume (SIGCONT) allows completion
        suspend_code = (
            "from pathlib import Path\n"
            "import time\n"
            "Path('sus_ready').write_text('1', encoding='utf-8')\n"
            "while not Path('release').exists():\n"
            "    time.sleep(0.01)\n"
            "Path('done').write_text('1', encoding='utf-8')\n"
            "print('resumed', flush=True)\n"
        )
        req_sus = ExecutionRequest(
            "p1", "sus", ProcessSpec("sus", "local", inputs={"argv": [sys.executable, "-c", suspend_code]}), handle.workspace_id, path
        )
        assert await executor.start(req_sus) == ControlResult(True, True, "started")
        await wait_for_file(path / "sus_ready")
        assert await executor.signal("sus", "suspend") == ControlResult(True, True, "signal_delivered")
        await asyncio.sleep(0.02)
        (path / "release").write_text("go", encoding="utf-8")
        await asyncio.sleep(0.08)
        assert not (path / "done").exists()
        assert await executor.signal("sus", "resume") == ControlResult(True, True, "signal_delivered")
        sus_out = await executor.collect_result("sus")
        assert sus_out == Outcome(OutcomeStatus.COMPLETED, "exit_zero", "resumed\n", "", 0)
        assert (path / "done").exists()

    asyncio.run(exercise())


def test_timeout_process_group_cleanup_and_concurrent_attempts(tmp_path):
    async def exercise():
        provider = LocalWorkspaces(tmp_path / "ws")
        handle = provider.create("p1")
        path = provider.path_for(handle, "p1")
        executor = LocalProcessExecutor(provider, isolation=None)

        # Grandchild holding stdout open is killed with the process group on timeout
        fork_code = (
            "import os, time\n"
            "pid = os.fork()\n"
            "if pid == 0:\n"
            "    time.sleep(15)\n"
            "else:\n"
            "    print('before-timeout', flush=True)\n"
            "    time.sleep(15)\n"
        )
        req_pg = ExecutionRequest(
            "p1",
            "pg-timeout",
            ProcessSpec("fork", "local", inputs={"argv": [sys.executable, "-c", fork_code], "timeout": 0.2}),
            handle.workspace_id,
            path,
        )
        assert await executor.start(req_pg) == ControlResult(True, True, "started")
        pg_out = await asyncio.wait_for(executor.collect_result("pg-timeout"), timeout=5.0)
        assert pg_out.status == OutcomeStatus.TIMED_OUT
        assert pg_out.reason == "deadline_exceeded"

        # Two concurrent attempts: cancelling one does not disturb the other
        slow_code = "from pathlib import Path; import time; Path('slow_r').write_text('1', encoding='utf-8'); time.sleep(30)"
        fast_code = "import time; time.sleep(0.05); print('fast-ok')"
        req_slow = ExecutionRequest(
            "p1", "slow", ProcessSpec("s", "local", inputs={"argv": [sys.executable, "-c", slow_code]}), handle.workspace_id, path
        )
        req_fast = ExecutionRequest(
            "p1", "fast", ProcessSpec("f", "local", inputs={"argv": [sys.executable, "-c", fast_code]}), handle.workspace_id, path
        )
        assert await executor.start(req_slow) == ControlResult(True, True, "started")
        assert await executor.start(req_fast) == ControlResult(True, True, "started")
        await wait_for_file(path / "slow_r")

        assert await executor.cancel("slow") == ControlResult(True, True, "cancelled")
        slow_out = await executor.collect_result("slow")
        fast_out = await executor.collect_result("fast")
        assert slow_out.status == OutcomeStatus.CANCELLED
        assert slow_out.reason == "cancelled"
        assert fast_out == Outcome(OutcomeStatus.COMPLETED, "exit_zero", "fast-ok\n", "", 0)

    asyncio.run(exercise())
