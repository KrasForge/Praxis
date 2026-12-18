"""Behavioral scenarios for LocalProcessExecutor."""

import asyncio
from dataclasses import replace
from pathlib import Path
import sys

from praxis.executors.local import LocalProcessExecutor
from praxis.executors.protocol import Checkpoint, ControlResult, ExecutionRequest
from praxis.kernel.authority import Authority
from praxis.kernel.capabilities import Resource
from praxis.kernel.secrets import SecretAccess
from praxis.kernel.spec import ProcessSpec
from praxis.observability.redaction import RedactionPolicy
from praxis.workspaces.local import LocalWorkspaces


class StaticSecrets:
    def __init__(self, values: dict[str, str], *, fail: bool = False):
        self.values = dict(values)
        self.fail = fail
        self.calls: list[str] = []

    def resolve(self, name: str) -> str:
        self.calls.append(name)
        if self.fail:
            raise RuntimeError("backend failed")
        return self.values[name]


def ctrl_tuple(result: ControlResult) -> tuple[bool, bool, str]:
    return (result.supported, result.applied, result.reason)


async def wait_marker(marker: Path, deadline: float = 5.0) -> None:
    loop = asyncio.get_running_loop()
    end = loop.time() + deadline
    while not marker.exists():
        if loop.time() >= end:
            raise RuntimeError("marker timeout")
        await asyncio.sleep(0.01)


def scenario_descriptors_isolated_and_unisolated(tmp_path):
    workspaces = LocalWorkspaces(tmp_path / "ws")
    isolated = LocalProcessExecutor(workspaces)
    unisolated = LocalProcessExecutor(workspaces, isolation=None)
    return {
        "isolated": (isolated.descriptor.name, sorted(isolated.descriptor.features)),
        "unisolated": (unisolated.descriptor.name, sorted(unisolated.descriptor.features)),
    }


def scenario_init_zero_output_limit_rejected(tmp_path):
    workspaces = LocalWorkspaces(tmp_path / "ws")
    return LocalProcessExecutor(workspaces, max_output_bytes=0)


def scenario_init_bool_output_limit_rejected(tmp_path):
    workspaces = LocalWorkspaces(tmp_path / "ws")
    return LocalProcessExecutor(workspaces, max_output_bytes=True)  # type: ignore[arg-type]


def scenario_init_secret_bindings_without_provider_rejected(tmp_path):
    workspaces = LocalWorkspaces(tmp_path / "ws")
    return LocalProcessExecutor(workspaces, secret_bindings={"TOKEN": "vault/token"})


def scenario_start_validation_matrix(tmp_path):
    base = tmp_path.resolve()

    async def run():
        workspaces = LocalWorkspaces(base / "ws")
        handle = workspaces.create("p1")
        path = workspaces.path_for(handle, "p1")
        other = base / "other"
        other.mkdir()
        executor = LocalProcessExecutor(workspaces, isolation=None)

        cases = [
            ("missing_argv", ExecutionRequest("p1", "a", ProcessSpec("t", "local", inputs={}), handle.workspace_id, path)),
            ("empty_argv", ExecutionRequest("p1", "a", ProcessSpec("t", "local", inputs={"argv": []}), handle.workspace_id, path)),
            ("nul_argv", ExecutionRequest("p1", "a", ProcessSpec("t", "local", inputs={"argv": ["/bin/true\x00"]}), handle.workspace_id, path)),
            ("bad_stdin", ExecutionRequest("p1", "a", ProcessSpec("t", "local", inputs={"argv": ["/bin/true"], "stdin": 42}), handle.workspace_id, path)),
            ("zero_timeout", ExecutionRequest("p1", "a", ProcessSpec("t", "local", inputs={"argv": ["/bin/true"], "timeout": 0}), handle.workspace_id, path)),
            ("neg_timeout", ExecutionRequest("p1", "a", ProcessSpec("t", "local", inputs={"argv": ["/bin/true"], "timeout": -1}), handle.workspace_id, path)),
            ("bool_timeout", ExecutionRequest("p1", "a", ProcessSpec("t", "local", inputs={"argv": ["/bin/true"], "timeout": True}), handle.workspace_id, path)),
            ("wrong_owner", ExecutionRequest("p2", "a", ProcessSpec("t", "local", inputs={"argv": ["/bin/true"]}), handle.workspace_id, path)),
            ("unknown_ws", ExecutionRequest("p1", "a", ProcessSpec("t", "local", inputs={"argv": ["/bin/true"]}), "bad-ws-id", path)),
            ("path_mismatch", ExecutionRequest("p1", "a", ProcessSpec("t", "local", inputs={"argv": ["/bin/true"]}), handle.workspace_id, other)),
            ("missing_bin", ExecutionRequest("p1", "a", ProcessSpec("t", "local", inputs={"argv": ["praxis_missing_bin_999"]}), handle.workspace_id, path)),
            ("dir_bin", ExecutionRequest("p1", "a", ProcessSpec("t", "local", inputs={"argv": [str(other)]}), handle.workspace_id, path)),
        ]
        results = []
        for label, req in cases:
            results.append((label, ctrl_tuple(await executor.start(req))))
        return results

    return asyncio.run(run())


def scenario_failed_start_then_retry_duplicate_conflict_and_collect(tmp_path):
    async def run():
        workspaces = LocalWorkspaces(tmp_path / "ws")
        handle = workspaces.create("p1")
        path = workspaces.path_for(handle, "p1")
        executor = LocalProcessExecutor(workspaces)

        unknown_out = await executor.collect_result("a1")
        bad_req = ExecutionRequest("p1", "a1", ProcessSpec("t", "local", inputs={"argv": []}), handle.workspace_id, path)
        first_fail = await executor.start(bad_req)

        good_req = ExecutionRequest(
            "p1",
            "a1",
            ProcessSpec("t", "local", inputs={"argv": [sys.executable, "-c", "print('hello')"]}),
            handle.workspace_id,
            path / ".",
        )
        started = await executor.start(good_req)
        dup_running = await executor.start(good_req)
        conflict_req = replace(
            good_req, spec=ProcessSpec("t", "local", inputs={"argv": [sys.executable, "-c", "print('diff')"]})
        )
        conflict = await executor.start(conflict_req)
        out1 = await executor.collect_result("a1")
        out2 = await executor.collect_result("a1")
        dup_after = await executor.start(good_req)
        return {
            "unknown_collect": (unknown_out.status.value, unknown_out.reason),
            "first_fail": ctrl_tuple(first_fail),
            "started": ctrl_tuple(started),
            "dup_running": ctrl_tuple(dup_running),
            "conflict": ctrl_tuple(conflict),
            "out1": (out1.status.value, out1.reason, out1.stdout, out1.stderr, out1.exit_code),
            "out2": (out2.status.value, out2.reason, out2.stdout, out2.stderr, out2.exit_code),
            "dup_after": ctrl_tuple(dup_after),
        }

    return asyncio.run(run())


def scenario_output_limit_exact_boundary_and_stderr_overflow(tmp_path):
    async def run():
        workspaces = LocalWorkspaces(tmp_path / "ws")
        handle = workspaces.create("p1")
        path = workspaces.path_for(handle, "p1")
        executor = LocalProcessExecutor(workspaces, isolation=None, max_output_bytes=12)

        req_ok = ExecutionRequest(
            "p1",
            "ok",
            ProcessSpec(
                "t",
                "local",
                inputs={"argv": [sys.executable, "-c", "import sys; sys.stdout.write('a'*12); sys.stderr.write('b'*12)"]},
            ),
            handle.workspace_id,
            path,
        )
        await executor.start(req_ok)
        out_ok = await executor.collect_result("ok")

        req_out = ExecutionRequest(
            "p1",
            "over_out",
            ProcessSpec("t", "local", inputs={"argv": [sys.executable, "-c", "import sys; sys.stdout.write('a'*13)"]}),
            handle.workspace_id,
            path,
        )
        await executor.start(req_out)
        out_over = await executor.collect_result("over_out")

        req_err = ExecutionRequest(
            "p1",
            "over_err",
            ProcessSpec("t", "local", inputs={"argv": [sys.executable, "-c", "import sys; sys.stderr.write('b'*13)"]}),
            handle.workspace_id,
            path,
        )
        await executor.start(req_err)
        err_over = await executor.collect_result("over_err")

        return {
            "exact": (out_ok.status.value, out_ok.reason, out_ok.stdout, out_ok.stderr, out_ok.exit_code),
            "stdout_over": (out_over.status.value, out_over.reason, out_over.stdout, out_over.stderr),
            "stderr_over": (err_over.status.value, err_over.reason, err_over.stdout, err_over.stderr),
        }

    return asyncio.run(run())


def scenario_invalid_utf8_and_nonzero_exit(tmp_path):
    async def run():
        workspaces = LocalWorkspaces(tmp_path / "ws")
        handle = workspaces.create("p1")
        path = workspaces.path_for(handle, "p1")
        executor = LocalProcessExecutor(workspaces)
        code = "import sys; sys.stdout.buffer.write(b'\\xff\\xfeA'); sys.stderr.buffer.write(b'B\\x80'); sys.exit(7)"
        req = ExecutionRequest(
            "p1", "raw", ProcessSpec("t", "local", inputs={"argv": [sys.executable, "-c", code]}), handle.workspace_id, path
        )
        started = await executor.start(req)
        out = await executor.collect_result("raw")
        return {
            "started": ctrl_tuple(started),
            "outcome": (out.status.value, out.reason, out.stdout, out.stderr, out.exit_code),
        }

    return asyncio.run(run())


def scenario_secret_deny_grant_override_and_both_stream_redaction(tmp_path):
    async def run():
        workspaces = LocalWorkspaces(tmp_path / "ws")
        handle = workspaces.create("p1")
        path = workspaces.path_for(handle, "p1")
        authority = Authority()
        provider = StaticSecrets({"vault/tok": "secret-xyz-999"})
        access = SecretAccess(provider, authority, RedactionPolicy())
        executor = LocalProcessExecutor(workspaces, secrets=access, secret_bindings={"TOK": "vault/tok"}, isolation=None)

        code = "import os, sys; print(os.environ['TOK'], os.environ['PUB']); print(os.environ['TOK'], file=sys.stderr)"
        req = ExecutionRequest(
            "p1",
            "sec",
            ProcessSpec(
                "sec",
                "local",
                inputs={"argv": [sys.executable, "-c", code]},
                environment={"TOK": "overridden", "PUB": "visible"},
            ),
            handle.workspace_id,
            path,
        )
        denied = await executor.start(req)
        calls_while_denied = len(provider.calls)
        authority.issue("p1", Resource.SECRET, frozenset({"read"}), "vault/tok")
        started = await executor.start(req)
        out = await executor.collect_result("sec")
        return {
            "denied": ctrl_tuple(denied),
            "calls_while_denied": calls_while_denied,
            "started": ctrl_tuple(started),
            "calls_after_grant": len(provider.calls),
            "outcome": (out.status.value, out.reason, out.stdout, out.stderr, out.exit_code),
        }

    return asyncio.run(run())


def scenario_cancel_twice_and_cancel_after_completion(tmp_path):
    async def run():
        workspaces = LocalWorkspaces(tmp_path / "ws")
        handle = workspaces.create("p1")
        path = workspaces.path_for(handle, "p1")
        executor = LocalProcessExecutor(workspaces)

        cancel_missing = await executor.cancel("missing")
        sleep_code = "from pathlib import Path; import time; Path('r').write_text('1', encoding='utf-8'); time.sleep(30)"
        req_sleep = ExecutionRequest(
            "p1", "sleep", ProcessSpec("s", "local", inputs={"argv": [sys.executable, "-c", sleep_code]}), handle.workspace_id, path
        )
        await executor.start(req_sleep)
        await wait_marker(path / "r")
        cancel_first = await executor.cancel("sleep")
        cancel_second = await executor.cancel("sleep")
        cancelled_out = await executor.collect_result("sleep")

        req_fast = ExecutionRequest(
            "p1", "fast", ProcessSpec("f", "local", inputs={"argv": ["/bin/true"]}), handle.workspace_id, path
        )
        await executor.start(req_fast)
        fast_out = await executor.collect_result("fast")
        cancel_done = await executor.cancel("fast")

        return {
            "cancel_missing": ctrl_tuple(cancel_missing),
            "cancel_first": ctrl_tuple(cancel_first),
            "cancel_second": ctrl_tuple(cancel_second),
            "cancelled_outcome": (cancelled_out.status.value, cancelled_out.reason, cancelled_out.stdout, cancelled_out.stderr),
            "fast_outcome": (fast_out.status.value, fast_out.reason, fast_out.exit_code),
            "cancel_done": ctrl_tuple(cancel_done),
        }

    return asyncio.run(run())


def scenario_signal_sequence_unsupported_suspend_interrupt_terminate(tmp_path):
    async def run():
        workspaces = LocalWorkspaces(tmp_path / "ws")
        handle = workspaces.create("p1")
        path = workspaces.path_for(handle, "p1")
        executor = LocalProcessExecutor(workspaces, isolation=None)

        unsupported = await executor.signal("missing", "kill")
        not_running = await executor.signal("missing", "terminate")

        # Suspend and resume
        sus_code = (
            "from pathlib import Path\n"
            "import time\n"
            "Path('s_ready').write_text('1', encoding='utf-8')\n"
            "while not Path('s_go').exists():\n"
            "    time.sleep(0.01)\n"
            "print('resumed', flush=True)\n"
        )
        req_sus = ExecutionRequest(
            "p1", "sus", ProcessSpec("s", "local", inputs={"argv": [sys.executable, "-c", sus_code]}), handle.workspace_id, path
        )
        await executor.start(req_sus)
        await wait_marker(path / "s_ready")
        sig_sus = await executor.signal("sus", "suspend")
        (path / "s_go").write_text("1", encoding="utf-8")
        sig_res = await executor.signal("sus", "resume")
        sus_out = await executor.collect_result("sus")

        # Caught interrupt
        int_code = (
            "from pathlib import Path\n"
            "import signal, sys, time\n"
            "signal.signal(signal.SIGINT, lambda s, f: (print('got-int', flush=True), sys.exit(0)))\n"
            "Path('i_ready').write_text('1', encoding='utf-8')\n"
            "time.sleep(30)\n"
        )
        req_int = ExecutionRequest(
            "p1", "intr", ProcessSpec("i", "local", inputs={"argv": [sys.executable, "-c", int_code]}), handle.workspace_id, path
        )
        await executor.start(req_int)
        await wait_marker(path / "i_ready")
        sig_int = await executor.signal("intr", "interrupt")
        int_out = await executor.collect_result("intr")

        # Default terminate
        term_code = "from pathlib import Path; import time; Path('t_ready').write_text('1', encoding='utf-8'); time.sleep(30)"
        req_term = ExecutionRequest(
            "p1", "term", ProcessSpec("t", "local", inputs={"argv": [sys.executable, "-c", term_code]}), handle.workspace_id, path
        )
        await executor.start(req_term)
        await wait_marker(path / "t_ready")
        sig_term = await executor.signal("term", "terminate")
        term_out = await executor.collect_result("term")
        sig_after_term = await executor.signal("term", "terminate")

        return {
            "unsupported": ctrl_tuple(unsupported),
            "not_running": ctrl_tuple(not_running),
            "sig_sus": ctrl_tuple(sig_sus),
            "sig_res": ctrl_tuple(sig_res),
            "sus_out": (sus_out.status.value, sus_out.reason, sus_out.stdout, sus_out.exit_code),
            "sig_int": ctrl_tuple(sig_int),
            "int_out": (int_out.status.value, int_out.reason, int_out.stdout, int_out.exit_code),
            "sig_term": ctrl_tuple(sig_term),
            "term_out": (term_out.status.value, term_out.reason, term_out.exit_code),
            "sig_after_term": ctrl_tuple(sig_after_term),
        }

    return asyncio.run(run())


def scenario_timeout_deadline_exceeded_and_unsupported_checkpoint_restore(tmp_path):
    async def run():
        workspaces = LocalWorkspaces(tmp_path / "ws")
        handle = workspaces.create("p1")
        path = workspaces.path_for(handle, "p1")
        executor = LocalProcessExecutor(workspaces)

        req = ExecutionRequest(
            "p1",
            "slow",
            ProcessSpec("s", "local", inputs={"argv": [sys.executable, "-c", "import time; time.sleep(30)"], "timeout": 0.15}),
            handle.workspace_id,
            path,
        )
        await executor.start(req)
        out = await executor.collect_result("slow")
        cp_res = await executor.checkpoint("slow")
        rest_res = await executor.restore(req, Checkpoint("local", "p1", "slow", b"data"))
        return {
            "timed_out": (out.status.value, out.reason, out.stdout, out.stderr),
            "checkpoint": (ctrl_tuple(cp_res.control), cp_res.checkpoint),
            "restore": ctrl_tuple(rest_res),
        }

    return asyncio.run(run())
