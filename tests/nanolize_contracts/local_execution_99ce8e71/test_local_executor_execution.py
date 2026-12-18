"""Behavioral contract tests for LocalProcessExecutor execution, validation, output bounds, and secrets."""

import asyncio
from dataclasses import replace
import os
from pathlib import Path
import shutil
import sys

import pytest

from praxis.executors.fake import FakeExecutor
from praxis.executors.features import ExecutorFeatures
from praxis.executors.isolation import LinuxIsolation
from praxis.executors.local import LocalProcessExecutor
from praxis.executors.outcomes import Outcome, OutcomeStatus
from praxis.executors.protocol import Checkpoint, CheckpointResult, ControlResult, ExecutionRequest, Executor
from praxis.kernel.authority import Authority
from praxis.kernel.capabilities import Resource
from praxis.kernel.secrets import SecretAccess
from praxis.kernel.spec import ProcessSpec
from praxis.observability.redaction import REDACTED, RedactionPolicy
from praxis.workspaces.local import LocalWorkspaces


class MapSecretProvider:
    def __init__(self, values: dict[str, str], *, fail: bool = False):
        self.values = dict(values)
        self.fail = fail
        self.calls: list[str] = []

    def resolve(self, name: str) -> str:
        self.calls.append(name)
        if self.fail:
            raise RuntimeError("secret backend down")
        return self.values[name]


def test_constructor_validation_hierarchy_descriptor_and_unsupported_controls(tmp_path):
    provider = LocalWorkspaces(tmp_path / "ws")

    for bad_limit in (0, -1, -100, True, False, 1.5, "16", None):
        with pytest.raises(ValueError, match="^positive_output_limit_required$"):
            LocalProcessExecutor(provider, max_output_bytes=bad_limit)  # type: ignore[arg-type]

    with pytest.raises(ValueError, match="^secret_provider_required$"):
        LocalProcessExecutor(provider, secret_bindings={"TOKEN": "vault/token"})

    min_limit_exec = LocalProcessExecutor(provider, secret_bindings={}, max_output_bytes=1)
    assert issubclass(LocalProcessExecutor, FakeExecutor)
    assert isinstance(min_limit_exec, Executor)

    expected_posix = {"signal", "suspend"} if os.name == "posix" else set()
    assert min_limit_exec.descriptor == ExecutorFeatures(
        "local", frozenset({"cancel", "isolation"} | expected_posix)
    )

    custom_iso_exec = LocalProcessExecutor(provider, isolation=LinuxIsolation(runtime_roots=()))
    assert custom_iso_exec.descriptor == ExecutorFeatures(
        "local", frozenset({"cancel", "isolation"} | expected_posix)
    )

    unisolated = LocalProcessExecutor(provider, isolation=None)
    assert unisolated.descriptor == ExecutorFeatures("local", frozenset({"cancel"} | expected_posix))

    async def exercise():
        handle = provider.create("p1")
        path = provider.path_for(handle, "p1")
        req = ExecutionRequest("p1", "a1", ProcessSpec("t", "local", inputs={"argv": ["/bin/true"]}), handle.workspace_id, path)
        cp = Checkpoint("local", "p1", "a1", b"state")
        assert await unisolated.checkpoint("a1") == CheckpointResult(
            ControlResult(False, False, "checkpoint_unavailable"), None
        )
        assert await unisolated.restore(req, cp) == ControlResult(False, False, "restore_unavailable")

    asyncio.run(exercise())


def test_start_input_workspace_and_isolation_validation_edges(tmp_path):
    base = tmp_path.resolve()

    async def exercise():
        provider = LocalWorkspaces(base / "ws")
        handle = provider.create("p1")
        path = provider.path_for(handle, "p1")
        executor = LocalProcessExecutor(provider, isolation=None)

        # Missing or invalid argv
        missing_argv = ExecutionRequest("p1", "a_missing", ProcessSpec("t", "local", inputs={}), handle.workspace_id, path)
        assert await executor.start(missing_argv) == ControlResult(True, False, "invalid_argv")

        for bad_argv in (
            None,
            [],
            "echo",
            123,
            {"cmd": "/bin/true"},
            [123],
            ["/bin/true", None],
            ["/bin/true\x00"],
            [sys.executable, "-c", "a\x00b"],
        ):
            req = ExecutionRequest(
                "p1", "a_argv", ProcessSpec("t", "local", inputs={"argv": bad_argv}), handle.workspace_id, path
            )
            assert await executor.start(req) == ControlResult(True, False, "invalid_argv")

        # Invalid stdin
        for bad_stdin in (123, True, None, ["line"], {"text": "hi"}):
            req = ExecutionRequest(
                "p1",
                "a_stdin",
                ProcessSpec("t", "local", inputs={"argv": ["/bin/true"], "stdin": bad_stdin}),
                handle.workspace_id,
                path,
            )
            assert await executor.start(req) == ControlResult(True, False, "invalid_stdin")

        # Invalid timeout
        for bad_timeout in (0, 0.0, -1, -0.01, True, False, "5", [1]):
            req = ExecutionRequest(
                "p1",
                "a_timeout",
                ProcessSpec("t", "local", inputs={"argv": ["/bin/true"], "timeout": bad_timeout}),
                handle.workspace_id,
                path,
            )
            assert await executor.start(req) == ControlResult(True, False, "invalid_timeout")

        # Workspace validation: wrong owner, unknown id, mismatched path, destroyed workspace
        wrong_owner = ExecutionRequest(
            "p2", "a_owner", ProcessSpec("t", "local", inputs={"argv": ["/bin/true"]}), handle.workspace_id, path
        )
        assert await executor.start(wrong_owner) == ControlResult(True, False, "executor_unavailable")

        unknown_ws = ExecutionRequest(
            "p1", "a_unk_ws", ProcessSpec("t", "local", inputs={"argv": ["/bin/true"]}), "not-a-uuid", path
        )
        assert await executor.start(unknown_ws) == ControlResult(True, False, "executor_unavailable")

        other_dir = base / "other_dir"
        other_dir.mkdir()
        wrong_path = ExecutionRequest(
            "p1", "a_wpath", ProcessSpec("t", "local", inputs={"argv": ["/bin/true"]}), handle.workspace_id, other_dir
        )
        assert await executor.start(wrong_path) == ControlResult(True, False, "executor_unavailable")

        temp_handle = provider.create("p1")
        temp_path = provider.path_for(temp_handle, "p1")
        provider.destroy(temp_handle)
        destroyed_req = ExecutionRequest(
            "p1", "a_dead_ws", ProcessSpec("t", "local", inputs={"argv": ["/bin/true"]}), temp_handle.workspace_id, temp_path
        )
        assert await executor.start(destroyed_req) == ControlResult(True, False, "executor_unavailable")

        # Executable availability: missing path, directory, missing bare name, non-executable file
        non_exec = base / "not_exec"
        non_exec.write_bytes(b"#!/bin/sh\n")
        non_exec.chmod(0o600)
        for bad_exec in (str(base / "no_such_bin"), str(other_dir), "praxis_no_such_cmd_999", str(non_exec)):
            req = ExecutionRequest(
                "p1", "a_exec", ProcessSpec("t", "local", inputs={"argv": [bad_exec]}), handle.workspace_id, path
            )
            assert await executor.start(req) == ControlResult(True, False, "executor_unavailable")

        # Unsafe isolation mount during start -> ValueError caught -> executor_unavailable
        unsafe_exec = LocalProcessExecutor(provider, isolation=LinuxIsolation(runtime_roots=(Path("/"),)))
        unsafe_req = ExecutionRequest(
            "p1", "a_unsafe", ProcessSpec("t", "local", inputs={"argv": [sys.executable, "-c", "pass"]}), handle.workspace_id, path
        )
        assert await unsafe_exec.start(unsafe_req) == ControlResult(True, False, "executor_unavailable")

        # Unreachable executable in custom sandbox -> executable_not_in_sandbox, nothing launched
        rt = base / "rt_empty"
        rt.mkdir()
        outside_bin = base / "outside_true"
        true_src = shutil.which("true")
        assert true_src is not None
        shutil.copy2(true_src, outside_bin)
        outside_bin.chmod(0o755)
        iso_exec = LocalProcessExecutor(provider, isolation=LinuxIsolation(runtime_roots=(rt,)))
        unreachable_req = ExecutionRequest(
            "p1", "a_unreach", ProcessSpec("t", "local", inputs={"argv": [str(outside_bin)]}), handle.workspace_id, path
        )
        assert await iso_exec.start(unreachable_req) == ControlResult(True, False, "executable_not_in_sandbox")
        assert await iso_exec.collect_result("a_unreach") == Outcome(OutcomeStatus.UNAVAILABLE, "attempt_not_found")

    asyncio.run(exercise())


def test_start_failure_recovery_idempotency_conflict_and_collect_repeat(tmp_path):
    async def exercise():
        provider = LocalWorkspaces(tmp_path / "ws")
        handle = provider.create("p1")
        path = provider.path_for(handle, "p1")
        executor = LocalProcessExecutor(provider)

        assert await executor.collect_result("unknown") == Outcome(OutcomeStatus.UNAVAILABLE, "attempt_not_found")

        # Failed start must not reserve attempt_id
        bad_req = ExecutionRequest("p1", "a1", ProcessSpec("t", "local", inputs={"argv": []}), handle.workspace_id, path)
        assert await executor.start(bad_req) == ControlResult(True, False, "invalid_argv")

        # Subsequent valid start with same attempt_id and equivalent workspace path (path / ".") succeeds
        good_req = ExecutionRequest(
            "p1",
            "a1",
            ProcessSpec("t", "local", inputs={"argv": [sys.executable, "-c", "print('hello')"]}),
            handle.workspace_id,
            path / ".",
        )
        assert await executor.start(good_req) == ControlResult(True, True, "started")
        assert await executor.start(good_req) == ControlResult(True, True, "duplicate")

        conflict_req = replace(
            good_req,
            spec=ProcessSpec("t", "local", inputs={"argv": [sys.executable, "-c", "print('other')"]}),
        )
        assert await executor.start(conflict_req) == ControlResult(True, False, "identity_conflict")

        first = await executor.collect_result("a1")
        second = await executor.collect_result("a1")
        expected = Outcome(OutcomeStatus.COMPLETED, "exit_zero", "hello\n", "", 0)
        assert first == expected
        assert second == expected

        # Duplicate and conflict still work identically after completion
        assert await executor.start(good_req) == ControlResult(True, True, "duplicate")
        assert await executor.start(conflict_req) == ControlResult(True, False, "identity_conflict")

    asyncio.run(exercise())


def test_io_environment_isolation_bare_command_and_invalid_utf8(tmp_path):
    async def exercise():
        provider = LocalWorkspaces(tmp_path / "ws")
        handle = provider.create("p1")
        path = provider.path_for(handle, "p1")
        executor = LocalProcessExecutor(provider)

        # Bare command on PATH runs inside sandbox
        bare_req = ExecutionRequest("p1", "bare", ProcessSpec("t", "local", inputs={"argv": ["true"]}), handle.workspace_id, path)
        assert await executor.start(bare_req) == ControlResult(True, True, "started")
        assert await executor.collect_result("bare") == Outcome(OutcomeStatus.COMPLETED, "exit_zero", "", "", 0)

        # Explicit environment only (host env not leaked), UTF-8 stdin, nonzero exit
        code = (
            "import os, sys\n"
            "print(os.environ.get('EXPLICIT_VAR', 'MISSING'))\n"
            "leaked = [k for k in ('HOME', 'PATH', 'PYTHONPATH') if k in os.environ]\n"
            "print('NO_LEAK' if not leaked else 'LEAKED:' + ','.join(leaked))\n"
            "print(sys.stdin.read())\n"
            "sys.stderr.write('warn-msg\\n')\n"
            "sys.exit(42)\n"
        )
        env_req = ExecutionRequest(
            "p1",
            "env-io",
            ProcessSpec(
                "t",
                "local",
                inputs={"argv": [sys.executable, "-c", code], "stdin": "caf\u00e9-input", "timeout": 10},
                environment={"EXPLICIT_VAR": "present"},
            ),
            handle.workspace_id,
            path,
        )
        assert await executor.start(env_req) == ControlResult(True, True, "started")
        env_out = await executor.collect_result("env-io")
        assert env_out == Outcome(
            OutcomeStatus.FAILED,
            "exit_nonzero",
            "present\nNO_LEAK\ncaf\u00e9-input\n",
            "warn-msg\n",
            42,
        )

        # Invalid UTF-8 bytes in stdout and stderr decoded with replacement characters
        raw_code = "import sys; sys.stdout.buffer.write(b'\\xff\\xfeok'); sys.stderr.buffer.write(b'err\\x80')"
        raw_req = ExecutionRequest(
            "p1",
            "raw-bytes",
            ProcessSpec("t", "local", inputs={"argv": [sys.executable, "-c", raw_code], "timeout": 5.0}),
            handle.workspace_id,
            path,
        )
        assert await executor.start(raw_req) == ControlResult(True, True, "started")
        raw_out = await executor.collect_result("raw-bytes")
        assert raw_out == Outcome(OutcomeStatus.COMPLETED, "exit_zero", "\ufffd\ufffdok", "err\ufffd", 0)

    asyncio.run(exercise())


def test_output_limit_exact_boundaries_for_stdout_and_stderr(tmp_path):
    async def exercise():
        provider = LocalWorkspaces(tmp_path / "ws")
        handle = provider.create("p1")
        path = provider.path_for(handle, "p1")

        # Boundary at max_output_bytes=16
        exec16 = LocalProcessExecutor(provider, isolation=None, max_output_bytes=16)

        exact_both = ExecutionRequest(
            "p1",
            "exact16",
            ProcessSpec(
                "t",
                "local",
                inputs={
                    "argv": [
                        sys.executable,
                        "-c",
                        "import sys; sys.stdout.write('a' * 16); sys.stderr.write('b' * 16)",
                    ]
                },
            ),
            handle.workspace_id,
            path,
        )
        assert await exec16.start(exact_both) == ControlResult(True, True, "started")
        assert await exec16.collect_result("exact16") == Outcome(
            OutcomeStatus.COMPLETED, "exit_zero", "a" * 16, "b" * 16, 0
        )

        over_stdout = ExecutionRequest(
            "p1",
            "over_out",
            ProcessSpec("t", "local", inputs={"argv": [sys.executable, "-c", "import sys; sys.stdout.write('a' * 17)"]}),
            handle.workspace_id,
            path,
        )
        assert await exec16.start(over_stdout) == ControlResult(True, True, "started")
        out_res = await exec16.collect_result("over_out")
        assert out_res.status == OutcomeStatus.FAILED
        assert out_res.reason == "output_limit_exceeded"
        assert out_res.stdout == "a" * 16

        over_stderr = ExecutionRequest(
            "p1",
            "over_err",
            ProcessSpec("t", "local", inputs={"argv": [sys.executable, "-c", "import sys; sys.stderr.write('b' * 17)"]}),
            handle.workspace_id,
            path,
        )
        assert await exec16.start(over_stderr) == ControlResult(True, True, "started")
        err_res = await exec16.collect_result("over_err")
        assert err_res.status == OutcomeStatus.FAILED
        assert err_res.reason == "output_limit_exceeded"
        assert err_res.stderr == "b" * 16

        # Minimum boundary max_output_bytes=1
        exec1 = LocalProcessExecutor(provider, isolation=None, max_output_bytes=1)
        one_ok = ExecutionRequest(
            "p1",
            "one_ok",
            ProcessSpec("t", "local", inputs={"argv": [sys.executable, "-c", "import sys; sys.stdout.write('x')"]}),
            handle.workspace_id,
            path,
        )
        assert await exec1.start(one_ok) == ControlResult(True, True, "started")
        assert await exec1.collect_result("one_ok") == Outcome(OutcomeStatus.COMPLETED, "exit_zero", "x", "", 0)

        two_fail = ExecutionRequest(
            "p1",
            "two_fail",
            ProcessSpec("t", "local", inputs={"argv": [sys.executable, "-c", "import sys; sys.stdout.write('xy')"]}),
            handle.workspace_id,
            path,
        )
        assert await exec1.start(two_fail) == ControlResult(True, True, "started")
        two_res = await exec1.collect_result("two_fail")
        assert two_res.status == OutcomeStatus.FAILED
        assert two_res.reason == "output_limit_exceeded"
        assert two_res.stdout == "x"

    asyncio.run(exercise())


def test_secrets_authorization_defensive_copy_override_and_both_stream_redaction(tmp_path):
    async def exercise():
        workspaces = LocalWorkspaces(tmp_path / "ws")
        handle = workspaces.create("p1")
        path = workspaces.path_for(handle, "p1")

        authority = Authority()
        provider = MapSecretProvider({"vault/first": "canary-alpha-111", "vault/second": "canary-beta-222"})
        access = SecretAccess(provider, authority, RedactionPolicy())

        bindings = {"TOK1": "vault/first", "TOK2": "vault/second"}
        executor = LocalProcessExecutor(workspaces, secrets=access, secret_bindings=bindings, isolation=None)
        # Mutating caller dict must not affect executor bindings
        bindings["EXTRA"] = "vault/extra"

        code = (
            "import os, sys\n"
            "print(os.environ['TOK1'], os.environ['PLAIN'], 'EXTRA' in os.environ)\n"
            "print(os.environ['TOK2'], file=sys.stderr)\n"
        )
        req = ExecutionRequest(
            "p1",
            "sec-attempt",
            ProcessSpec(
                "sec",
                "local",
                inputs={"argv": [sys.executable, "-c", code]},
                environment={"TOK1": "untrusted-placeholder", "PLAIN": "keep-me"},
            ),
            handle.workspace_id,
            path,
        )

        # Denied before capability granted; provider untouched and attempt_id not reserved
        assert await executor.start(req) == ControlResult(True, False, "secret_capability_denied")
        assert provider.calls == []

        # Partial authorization (only one of two bindings) is also denied without contacting provider
        authority.issue("p1", Resource.SECRET, frozenset({"read"}), "vault/first")
        assert await executor.start(req) == ControlResult(True, False, "secret_capability_denied")
        assert provider.calls == []

        # Grant second secret and retry same attempt_id
        authority.issue("p1", Resource.SECRET, frozenset({"read"}), "vault/second")
        assert await executor.start(req) == ControlResult(True, True, "started")
        outcome = await executor.collect_result("sec-attempt")
        assert outcome.status == OutcomeStatus.COMPLETED
        assert outcome.reason == "exit_zero"
        assert outcome.stdout == f"{REDACTED} keep-me False\n"
        assert outcome.stderr == f"{REDACTED}\n"
        assert "canary-alpha-111" not in outcome.stdout
        assert "canary-beta-222" not in outcome.stderr
        assert "untrusted-placeholder" not in outcome.stdout

        # Failing secret provider -> executor_unavailable
        failing_access = SecretAccess(MapSecretProvider({}, fail=True), authority, RedactionPolicy())
        failing_exec = LocalProcessExecutor(
            workspaces, secrets=failing_access, secret_bindings={"TOK1": "vault/first"}, isolation=None
        )
        assert await failing_exec.start(replace(req, attempt_id="fail-prov")) == ControlResult(
            True, False, "executor_unavailable"
        )

        # Invalid secret binding key -> ValueError caught -> executor_unavailable
        invalid_key_exec = LocalProcessExecutor(
            workspaces, secrets=access, secret_bindings={"1BAD": "vault/first"}, isolation=None
        )
        assert await invalid_key_exec.start(replace(req, attempt_id="bad-key")) == ControlResult(
            True, False, "executor_unavailable"
        )

        # Secrets object provided with empty bindings needs no secret capability
        empty_bind_exec = LocalProcessExecutor(workspaces, secrets=SecretAccess(provider, Authority(), RedactionPolicy()), isolation=None)
        simple_req = ExecutionRequest(
            "p1", "no-bind", ProcessSpec("t", "local", inputs={"argv": ["/bin/true"]}), handle.workspace_id, path
        )
        assert await empty_bind_exec.start(simple_req) == ControlResult(True, True, "started")
        assert await empty_bind_exec.collect_result("no-bind") == Outcome(OutcomeStatus.COMPLETED, "exit_zero", "", "", 0)

    asyncio.run(exercise())


def test_isolated_execution_persists_workspace_writes_and_blocks_host_paths(tmp_path):
    base = tmp_path.resolve()
    canary = base / "host_canary.txt"
    canary.write_text("do-not-read", encoding="utf-8")

    async def exercise():
        workspaces = LocalWorkspaces(base / "ws")
        handle = workspaces.create("p1")
        path = workspaces.path_for(handle, "p1")
        executor = LocalProcessExecutor(workspaces)

        code = (
            "from pathlib import Path\n"
            "import sys\n"
            "try:\n"
            "    Path(sys.argv[1]).read_text(encoding='utf-8')\n"
            "except OSError:\n"
            "    print('blocked')\n"
            "else:\n"
            "    print('leaked')\n"
            "Path('created.txt').write_text('inside', encoding='utf-8')\n"
        )
        req = ExecutionRequest(
            "p1",
            "iso-run",
            ProcessSpec("iso", "local", inputs={"argv": [sys.executable, "-c", code, str(canary)], "timeout": 10}),
            handle.workspace_id,
            path,
        )
        assert await executor.start(req) == ControlResult(True, True, "started")
        outcome = await executor.collect_result("iso-run")
        assert outcome == Outcome(OutcomeStatus.COMPLETED, "exit_zero", "blocked\n", "", 0)
        assert (path / "created.txt").read_text(encoding="utf-8") == "inside"
        assert canary.read_text(encoding="utf-8") == "do-not-read"

    asyncio.run(exercise())
