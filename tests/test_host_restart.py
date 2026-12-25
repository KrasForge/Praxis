"""Work that ran inside the host when it stopped: settled at the next start, and retried only if that is safe."""

import asyncio
import json
import signal
import subprocess
import sys

import pytest

from praxis.executors.fake import FakeExecutor
from praxis.executors.outcomes import Outcome, OutcomeStatus
from praxis.host.app import build_host
from praxis.kernel.authority import Authority
from praxis.kernel.events import Event
from praxis.kernel.lifecycle import State
from praxis.kernel.retry import RetryError, RetryPolicy
from praxis.kernel.runtime import Kernel
from praxis.kernel.spec import ProcessSpec
from praxis.storage.sqlite import SQLiteStore
from praxis.workspaces.local import LocalWorkspaces
from test_host_effects import MODULO, call, host_config

KILLED_HOST = '''
import asyncio, os, signal, sys
from pathlib import Path
sys.path.insert(0, sys.argv[2])
from praxis.host.app import build_host
from test_host_effects import MODULO, call, host_config

async def run():
    host = build_host(host_config(Path(sys.argv[1])))
    node = lambda name: {"node_id": name, "authority": {"fs_stage_write": ["."]}, "spec": {
        "objective": name, "executor": "local", "inputs": {"argv": ["sleep", "60"]}, "contract": {"required_outputs": ["x"]}}}
    status, body = await call(host.app, "POST", "/v1/graphs", MODULO, {
        "schema": "praxis.process-graph", "schema_version": 2, "nodes": [node("a"), node("b")],
        "dependencies": [{"prerequisite": "a", "dependent": "b"}]}, user="alice")
    assert status == 202, body
    pid = body["nodes"]["a"]
    while not (host.kernel.started.get(pid) and host.kernel.started[pid].is_set()):
        await asyncio.sleep(0.01)
    print(pid, body["graph_id"], flush=True)
    os.kill(os.getpid(), signal.SIGKILL)

asyncio.run(run())
'''


def test_local_work_of_a_killed_host_is_failed_and_can_be_retried(tmp_path):
    done = subprocess.run([sys.executable, "-c", KILLED_HOST, str(tmp_path), str(__file__).rsplit("/", 1)[0]],
                          capture_output=True, text=True, timeout=60)
    assert done.returncode == -signal.SIGKILL, done.stderr
    pid, graph_id = done.stdout.split()

    async def run():
        host = build_host(host_config(tmp_path))
        proc = host.kernel.processes[pid]
        assert proc.state is State.FAILED
        assert host.kernel.result(pid).outcome.reason == "local_host_restarted"
        assert host.kernel.results[pid].retryable is True
        status, view = await call(host.app, "GET", f"/v1/processes/{pid}", MODULO, user="alice")
        assert status == 200 and view["state"] == "failed"
        for recover in host.app.recovery:
            await recover()
        status, graph = await call(host.app, "GET", f"/v1/graphs/{graph_id}", MODULO, user="alice")
        assert status == 200 and graph["nodes"]["a"]["state"] == "failed"
        old = proc.attempt_id
        status, _ = await call(host.app, "POST", f"/v1/processes/{pid}/control", MODULO,
                               {"operation": "retry", "attempt_id": old}, user="alice")
        assert status == 200 and proc.attempt_id != old
        while proc.state is State.PENDING:
            await asyncio.sleep(0.01)
        status, _ = await call(host.app, "POST", f"/v1/processes/{pid}/control", MODULO,
                               {"operation": "cancel", "attempt_id": proc.attempt_id}, user="alice")
        assert status == 200
        await host.kernel.tasks[pid]
        assert proc.state is State.CANCELLED
        host.close()
        # A second restart finds nothing to settle.
        host = build_host(host_config(tmp_path))
        assert host.kernel.processes[pid].state is State.CANCELLED
        host.close()
    asyncio.run(run())


def restarted(tmp_path, *events, state=State.RUNNING, executor="fake"):
    """A kernel after a restart, with one process that stopped in ``state`` after these journal events."""
    store = SQLiteStore(tmp_path / "runtime.db")
    first = Kernel(store, LocalWorkspaces(tmp_path / "workspaces"), {"fake": FakeExecutor(), "far": FakeExecutor()},
                   authority=Authority(execution_defaults=frozenset({"fake", "far"})))
    proc = first.create(ProcessSpec("work", executor))
    first._move(proc, State.RUNNING)
    if state is not State.RUNNING:
        first._move(proc, state)
    for kind, payload in events:
        first.events.append(Event(proc.process_id, kind, {"attempt_id": proc.attempt_id, **payload}))
    kernel = Kernel(store, LocalWorkspaces(tmp_path / "workspaces"), {"fake": FakeExecutor(), "far": FakeExecutor()})
    kernel.recover_records()
    return kernel, proc.process_id


def outcome(status, reason):
    payload = json.loads(Outcome(status, reason).to_json())
    return "process.outcome", payload


@pytest.mark.parametrize("state", [State.RUNNING, State.SUSPENDED])
def test_interrupted_work_settles_once_with_a_result(tmp_path, state):
    kernel, pid = restarted(tmp_path, state=state)
    assert kernel.settle_interrupted({"fake"}) == (pid,)
    assert kernel.processes[pid].state is State.FAILED
    assert kernel.result(pid).outcome.reason == "host_restarted" and kernel.results[pid].retryable
    kinds = [ev.type for ev in kernel._durable_events(pid)]
    assert kinds[-3:] == ["process.outcome", "process.state", "process.result"]
    assert kernel.settle_interrupted({"fake"}) == ()


def test_published_output_blocks_a_retry(tmp_path):
    kernel, pid = restarted(tmp_path, ("workspace.committed", {}))
    kernel.settle_interrupted({"fake"})
    with pytest.raises(RetryError, match="unsafe_effect_replay"):
        asyncio.run(kernel.retry(pid, RetryPolicy(max_attempts=3)))


def test_work_that_may_still_run_elsewhere_is_left_alone(tmp_path):
    kernel, pid = restarted(tmp_path, executor="far")
    assert kernel.settle_interrupted({"fake"}) == ()
    (tmp_path / "b").mkdir()
    dispatched, other = restarted(tmp_path / "b", ("worker.dispatch_pending", {}))
    assert dispatched.settle_interrupted({"fake"}) == ()
    assert kernel.processes[pid].state is dispatched.processes[other].state is State.RUNNING


def test_an_outcome_from_before_the_crash_is_kept(tmp_path):
    store = SQLiteStore(tmp_path / "runtime.db")
    first = Kernel(store, LocalWorkspaces(tmp_path / "workspaces"), {"fake": FakeExecutor()})
    pids = []
    for status, reason in ((OutcomeStatus.TIMED_OUT, "deadline_exceeded"), (OutcomeStatus.CANCELLED, "cancelled"),
                           (OutcomeStatus.COMPLETED, "exit_zero")):
        proc = first.create(ProcessSpec("work", "fake"))
        first._move(proc, State.RUNNING)
        first.events.append(Event(proc.process_id, *outcome(status, reason)))
        pids.append(proc.process_id)
    kernel = Kernel(store, LocalWorkspaces(tmp_path / "workspaces"), {"fake": FakeExecutor()})
    kernel.recover_records()
    kernel.settle_interrupted({"fake"})
    assert [(kernel.processes[p].state.value, kernel.results[p].reason) for p in pids] == [
        ("failed", "deadline_exceeded"), ("cancelled", "cancelled"), ("failed", "host_restarted")]
    assert sum(ev.type == "process.outcome" for ev in kernel._durable_events(pids[0])) == 1


@pytest.mark.parametrize("name", ["client_submit_per_minute", "client_max_streams"])
def test_a_client_limit_works_without_any_other(tmp_path, name):
    async def run():
        host = build_host(host_config(tmp_path, limits={name: 1}))
        limiter = host.app.limiter
        assert limiter is not None
        if name == "client_max_streams":
            assert limiter.open_stream("modulo/alice", "modulo") is None
            assert limiter.open_stream("modulo/bob", "modulo").status == 429
        else:
            body = {"objective": "x", "executor": "local", "inputs": {"argv": ["true"]}}
            statuses = [(await call(host.app, "POST", "/v1/processes", MODULO, body, user=u))[0] for u in ("alice", "bob")]
            assert statuses == [202, 429]
            await asyncio.gather(*host.kernel.tasks.values())
        host.close()
    asyncio.run(run())


def test_no_limits_no_limiter(tmp_path):
    host = build_host(host_config(tmp_path, limits={"exempt_admin": False}))
    assert host.app.limiter is None
    host.close()


@pytest.mark.parametrize("state", [State.RUNNING, State.SUSPENDED])
def test_simulated_crashed_local_attempt_settles_with_local_host_restarted(tmp_path, state):
    """A local attempt left running/suspended after a host crash settles deterministically as local_host_restarted."""
    from pathlib import Path
    from praxis.executors.local import LocalProcessExecutor

    cfg = host_config(tmp_path)
    data_dir = Path(cfg.data_dir)
    data_dir.mkdir(parents=True, exist_ok=True)
    store = SQLiteStore(data_dir / "runtime.db")
    workspaces = LocalWorkspaces(data_dir / "workspaces")
    first = Kernel(
        store,
        workspaces,
        {"local": LocalProcessExecutor(workspaces)},
        authority=Authority(execution_defaults=frozenset({"local"})),
    )
    proc = first.create(ProcessSpec("local-job", "local", inputs={"argv": [sys.executable, "-c", "print('ok')"]}))
    first._move(proc, State.RUNNING)
    if state is not State.RUNNING:
        first._move(proc, state)
    store.close()

    host = build_host(cfg)
    try:
        recovered = host.kernel.processes[proc.process_id]
        assert recovered.state is State.FAILED
        outcome = host.kernel.results[proc.process_id]
        assert outcome.status is OutcomeStatus.UNAVAILABLE
        assert outcome.reason == "local_host_restarted"
        assert outcome.retryable is True
        assert host.kernel.result(proc.process_id).outcome.reason == "local_host_restarted"

        # Safe retry is allowed and moves to a fresh attempt.
        async def do_retry():
            new_attempt = await host.kernel.retry(proc.process_id, RetryPolicy(max_attempts=3), start=False)
            assert new_attempt != proc.attempt_id
            assert host.kernel.processes[proc.process_id].state is State.PENDING

        asyncio.run(do_retry())
    finally:
        host.close()


def test_simulated_crashed_local_attempt_with_unsafe_effect_blocks_retry(tmp_path):
    from pathlib import Path
    from praxis.executors.local import LocalProcessExecutor

    cfg = host_config(tmp_path)
    data_dir = Path(cfg.data_dir)
    data_dir.mkdir(parents=True, exist_ok=True)
    store = SQLiteStore(data_dir / "runtime.db")
    workspaces = LocalWorkspaces(data_dir / "workspaces")
    first = Kernel(
        store,
        workspaces,
        {"local": LocalProcessExecutor(workspaces)},
        authority=Authority(execution_defaults=frozenset({"local"})),
    )
    proc = first.create(ProcessSpec("local-unsafe", "local", inputs={"argv": ["true"]}))
    first._move(proc, State.RUNNING)
    first.events.append(Event(proc.process_id, "effect.applied", {"attempt_id": proc.attempt_id, "replay_safe": False}))
    store.close()

    host = build_host(cfg)
    try:
        assert host.kernel.processes[proc.process_id].state is State.FAILED
        assert host.kernel.results[proc.process_id].reason == "local_host_restarted"
        with pytest.raises(RetryError, match="unsafe_effect_replay"):
            asyncio.run(host.kernel.retry(proc.process_id, RetryPolicy(max_attempts=3), start=False))
    finally:
        host.close()


def test_oci_dockerfile_ships_bwrap_and_prlimit_non_root():
    from pathlib import Path

    dockerfile = (Path(__file__).resolve().parents[1] / "deploy" / "oci" / "Dockerfile").read_text(encoding="utf-8")
    assert "bubblewrap" in dockerfile
    assert "util-linux" in dockerfile
    assert "--no-install-recommends" in dockerfile
    assert "USER praxis" in dockerfile
