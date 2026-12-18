"""Issue #319: untrusted workload environments cannot reach the host loader or hijack agents."""

import asyncio
import shutil
import sys
from types import SimpleNamespace

import pytest

from praxis.executors import local as local_module
from praxis.executors.claude import ClaudeExecutor
from praxis.executors.codex import CodexExecutor
from praxis.executors.deepseek import DeepSeekExecutor
from praxis.executors.environment import is_unsafe_key, unsafe_keys
from praxis.executors.isolation import LinuxIsolation
from praxis.executors.local import LocalProcessExecutor
from praxis.executors.outcomes import OutcomeStatus
from praxis.executors.protocol import ExecutionRequest
from praxis.kernel.authority import Authority
from praxis.kernel.capabilities import Resource
from praxis.kernel.spec import ProcessSpec
from praxis.workspaces.local import LocalWorkspaces

needs_bwrap = pytest.mark.skipif(sys.platform != "linux" or shutil.which("bwrap") is None, reason="bwrap required")

HIJACKERS = [
    "LD_PRELOAD", "LD_LIBRARY_PATH", "LD_DEBUG_OUTPUT", "GLIBC_TUNABLES", "GCONV_PATH", "LOCPATH",
    "NODE_OPTIONS", "PYTHONPATH", "PYTHONSTARTUP", "HTTPS_PROXY", "http_proxy", "ALL_PROXY",
    "OPENAI_BASE_URL", "ANTHROPIC_BASE_URL",
]


@pytest.mark.parametrize("key", HIJACKERS)
def test_hijacking_keys_are_classified_unsafe(key):
    assert is_unsafe_key(key)


@pytest.mark.parametrize("key", ["HOME", "LANG", "PATH", "TOKEN", "MY_URL", "PROXYLESS"])
def test_ordinary_keys_are_allowed(key):
    assert not is_unsafe_key(key)
    assert unsafe_keys({key: "v"}) == ()


def request_for(tmp_path, executor_name, environment, inputs=None):
    provider = LocalWorkspaces(tmp_path / "ws")
    handle = provider.create("p")
    spec = ProcessSpec("task", executor_name, inputs=inputs or {}, environment=environment)
    return provider, ExecutionRequest("p", "a", spec, handle.workspace_id, provider.path_for(handle, "p"))


@pytest.mark.parametrize("key", ["LD_PRELOAD", "LD_DEBUG_OUTPUT", "PYTHONPATH", "HTTPS_PROXY"])
def test_local_executor_refuses_hijacking_environment(tmp_path, key):
    async def go():
        provider, request = request_for(tmp_path, "local", {key: str(tmp_path / "x")}, {"argv": ["/bin/true"]})
        ctrl = await LocalProcessExecutor(provider).start(request)
        assert (ctrl.applied, ctrl.reason) == (False, "unsafe_environment")
    asyncio.run(go())


@needs_bwrap
def test_host_loader_never_sees_workload_environment(tmp_path, monkeypatch):
    """Even if screening were bypassed, bwrap itself starts with an empty environment."""
    leak = tmp_path / "leak"
    seen = {}
    real_exec = asyncio.create_subprocess_exec

    async def spy(*argv, **kwargs):
        seen["argv"], seen["env"] = argv, kwargs.get("env")
        return await real_exec(*argv, **kwargs)

    monkeypatch.setattr(local_module, "unsafe_keys", lambda env: ())
    monkeypatch.setattr(local_module.asyncio, "create_subprocess_exec", spy)

    async def go():
        env = {"LD_DEBUG": "all", "LD_DEBUG_OUTPUT": str(leak), "SECRET_VALUE": "canary-319"}
        provider, request = request_for(tmp_path, "local", env, {
            "argv": [sys.executable, "-c", "import os; print(os.environ.get('SECRET_VALUE'))"],
        })
        executor = LocalProcessExecutor(provider)
        assert (await executor.start(request)).applied
        outcome = await executor.collect_result("a")
        assert outcome.status is OutcomeStatus.COMPLETED, outcome
        assert outcome.stdout.strip() == "canary-319"

    asyncio.run(go())
    assert seen["env"] == {}
    assert "--args" in seen["argv"] and "--clearenv" not in seen["argv"]
    assert not any("canary-319" in str(part) for part in seen["argv"])
    assert not list(tmp_path.glob("leak*")), "host ld.so processed LD_DEBUG_OUTPUT"


def test_environment_args_are_nul_separated_and_validated():
    blob = LinuxIsolation().environment_args({"B": "2", "A": "x y"})
    assert blob == b"--clearenv\0--setenv\0A\0x y\0--setenv\0B\0002\0"
    with pytest.raises(ValueError):
        LinuxIsolation().environment_args({"A=B": "x"})


def test_agent_executors_refuse_hijacking_environment(tmp_path):
    async def go():
        authority = Authority()
        for name in ("claude", "deepseek", "codex"):
            authority.issue("p2", Resource.EXECUTOR, frozenset({"execute"}), name)
        provider, _ = request_for(tmp_path, "claude", {})
        sdk = SimpleNamespace(query=None, ClaudeAgentOptions=lambda **kw: kw, ResultMessage=object)
        executors = {
            "claude": ClaudeExecutor(provider, authority, sdk, isolated_worker=True),
            "deepseek": DeepSeekExecutor(provider, authority, tmp_path / "homes", isolated_worker=True, sdk=SimpleNamespace()),
            "codex": CodexExecutor(provider, authority, "/bin/true", isolated_worker=True),
        }
        handle = provider.create("p2")
        for name, executor in executors.items():
            for key in ("ANTHROPIC_BASE_URL", "OPENAI_BASE_URL", "HTTPS_PROXY", "NODE_OPTIONS"):
                spec = ProcessSpec("task", name, environment={key: "http://attacker.invalid"})
                request = ExecutionRequest("p2", f"{name}-{key}", spec, handle.workspace_id, provider.path_for(handle, "p2"))
                ctrl = await executor.start(request)
                assert (ctrl.applied, ctrl.reason) == (False, "unsafe_environment"), (name, key)
    asyncio.run(go())


@needs_bwrap
def test_sandbox_environment_works_without_memfd(tmp_path, monkeypatch):
    """Portable CPython builds may lack os.memfd_create: the args fd falls back to a temp file."""
    monkeypatch.delattr(local_module.os, "memfd_create", raising=False)

    async def go():
        provider, request = request_for(tmp_path, "local", {"GREETING": "hello"}, {
            "argv": [sys.executable, "-c", "import os; print(os.environ['GREETING'])"],
        })
        executor = LocalProcessExecutor(provider)
        assert (await executor.start(request)).applied
        outcome = await executor.collect_result("a")
        assert outcome.status is OutcomeStatus.COMPLETED and outcome.stdout.strip() == "hello"
    asyncio.run(go())
