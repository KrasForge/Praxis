"""Work that meets an empty subscription window waits for it and then goes on (SAB-QUOTA-04, kernel side)."""

import asyncio
from dataclasses import replace
import json
import time

import pytest

from praxis.executors.fake import FakeExecutor
from praxis.executors.outcomes import Outcome, OutcomeStatus
from praxis.host.app import build_host
from praxis.host.remote import HostWorker
from praxis.kernel.lifecycle import State
from praxis.kernel.runtime import ProcessSignal
from praxis.quota import parking
from praxis.transport.http import TransportError

from test_host_effects import MODULO, call
from test_host_remote import ASGIJSON, DISPATCH, REGISTRATION, host_config, worker_config

SPEC = {"objective": "write", "executor": "remote", "contract": {"required_outputs": ["output"]},
        "metadata": {parking.METADATA: {"resume": True, "override": "floor"}, "mine": 1}}


def parked(wake_in, **change):
    body = {"wake_at": time.time() + wake_in, "pool": "ultra_gemini", "window": "5h", **change}
    return Outcome(OutcomeStatus.PARTIAL, "quota_parked", json.dumps(body), retryable=True)


class Agent(FakeExecutor):
    """Writes half of its work, finds no quota left, and finishes when it is called again."""

    def __init__(self, *first):
        super().__init__()
        self.script, self.seen = list(first), []

    async def start(self, request):
        ctrl = await super().start(request)
        root = request.workspace_path
        self.seen.append((request.spec.metadata.get(parking.METADATA), sorted(p.name for p in root.iterdir())))
        if self.script:
            (root / "half").write_text("kept")
            (root / ".praxis").mkdir(exist_ok=True)
            (root / ".praxis" / "ledger").write_text("state")
            self.results[request.attempt_id] = self.script.pop(0)
        else:
            (root / "output").write_text((root / "half").read_text() if (root / "half").exists() else "afresh")
        return ctrl


class Stack:
    def __init__(self, tmp_path, agent):
        self.tmp_path, self.agent, self.node = tmp_path, agent, None

    async def open(self, incarnation=0):
        self.host = build_host(host_config(self.tmp_path), environ={"PRAXIS_DISPATCH_TOKEN": DISPATCH},
                               remote_transports={"worker-1": self})
        self.worker = HostWorker(worker_config(self.tmp_path), {"PRAXIS_WORKER_TOKEN": REGISTRATION},
                                 registry=ASGIJSON(self.host.app, REGISTRATION))
        self.worker.executors = {"remote": self.agent}
        await self.worker.register()
        self.node = ASGIJSON(self.worker.app(), DISPATCH)
        await self.worker.heartbeat()
        self.worker.start_heartbeats()
        return self

    async def request(self, *args):
        return await self.node.request(*args)

    async def close(self):
        for task in list(self.host.remote.tasks.values()):
            task.cancel()
        await asyncio.gather(*self.host.remote.tasks.values(), return_exceptions=True)
        await self.worker.stop()
        self.host.close()

    async def submit(self, spec=SPEC):
        status, body = await call(self.host.app, "POST", "/v1/processes", MODULO, spec, user="alice")
        assert status == 202, body
        return body["process_id"]

    async def until_parked(self, pid):
        async with asyncio.timeout(10):
            while pid not in self.host.kernel.parked:
                await asyncio.sleep(0.01)

    async def finish(self, pid):
        return await asyncio.wait_for(asyncio.shield(self.host.remote.tasks[pid]), 20)

    async def view(self, path, user="alice"):
        status, body = await call(self.host.app, "GET", path, MODULO, user=user)
        assert status == 200, body
        return body

    def output(self, pid):
        return [ev.event.type for ev in self.host.store.read_events(pid)]

    def bundles(self):
        return list((self.tmp_path / "host" / "quota").glob("*.json"))


def run(tmp_path, agent, scenario):
    async def go():
        stack = await Stack(tmp_path, agent).open()
        try:
            await scenario(stack)
        finally:
            await stack.close()
    asyncio.run(go())


def test_it_parks_keeps_its_workspace_and_finishes_by_itself(tmp_path):
    agent = Agent(parked(1.5))

    async def scenario(stack):
        pid = await stack.submit()
        await stack.until_parked(pid)
        proc = stack.host.kernel.processes[pid]
        first = proc.attempt_id
        assert proc.state is State.SUSPENDED
        assert [path.stat().st_mode & 0o777 for path in stack.bundles()] == [0o600]
        view = await stack.view(f"/v1/processes/{pid}")
        assert view["blocking_reason"] == "quota_parked" and view["state"] == "suspended"
        assert view["quota"]["pool_id"] == "ultra_gemini" and view["quota"]["window"] == "5h"
        quota = await stack.view("/v1/quota")
        assert [entry["process_id"] for entry in quota["parked"]] == [pid] and quota["available"] is False
        assert (await stack.view("/v1/quota", user="bob"))["parked"] == []
        assert (await stack.host.kernel.signal(pid, ProcessSignal.RESUME)).reason == "quota_parked"
        assert (await stack.finish(pid)).status is OutcomeStatus.COMPLETED
        assert proc.state is State.COMPLETED and proc.attempt_id != first and proc.counted_attempts == 1
        # What the submitter wrote under the host's key never reached the worker.
        assert agent.seen == [(None, []), ({"resume": True, "override": None}, [".praxis", "half"])]
        types = stack.output(pid)
        assert types.index("process.quota_parked") < types.index("process.quota_resumed") < types.index("process.result")
        assert types.count("process.outcome") == 1 and "failed" not in {entry.state.value for entry in proc.history}
        assert stack.bundles() == [] and (await stack.view(f"/v1/processes/{pid}"))["quota"] is None
    run(tmp_path, agent, scenario)


@pytest.mark.parametrize("mode", ["floor", "local"])
def test_the_operator_need_not_wait(tmp_path, mode):
    agent = Agent(parked(3600))

    async def scenario(stack):
        pid = await stack.submit()
        await stack.until_parked(pid)
        attempt = stack.host.kernel.processes[pid].attempt_id

        async def control(**change):
            body = {"operation": "quota_resume", "attempt_id": attempt, "mode": mode, **change}
            return await call(stack.host.app, "POST", f"/v1/processes/{pid}/control", MODULO, body, user="alice")
        assert (await control(mode="everything"))[0] == 409 and (await control(attempt_id="old"))[0] == 409
        status, body = await control()
        assert status == 200 and body["control"]["applied"] is True
        await stack.finish(pid)
        assert agent.seen[1][0] == {"resume": True, "override": mode}
        attempt = stack.host.kernel.processes[pid].attempt_id
        assert (await control(attempt_id=attempt))[1]["control"]["applied"] is False
    run(tmp_path, agent, scenario)


def test_parked_work_can_be_cancelled(tmp_path):
    async def scenario(stack):
        pid = await stack.submit()
        await stack.until_parked(pid)
        body = {"operation": "cancel", "attempt_id": stack.host.kernel.processes[pid].attempt_id}
        status, _ = await call(stack.host.app, "POST", f"/v1/processes/{pid}/control", MODULO, body, user="alice")
        assert status == 200 and (await stack.finish(pid)).status is OutcomeStatus.CANCELLED
        assert stack.host.kernel.processes[pid].state is State.CANCELLED and stack.bundles() == []
    run(tmp_path, Agent(parked(3600)), scenario)


def test_it_can_park_twice(tmp_path):
    async def scenario(stack):
        pid = await stack.submit()
        assert (await stack.finish(pid)).status is OutcomeStatus.COMPLETED
        assert stack.output(pid).count("process.quota_parked") == 2
        assert stack.host.kernel.processes[pid].counted_attempts == 1
    run(tmp_path, Agent(parked(1), parked(1, window="weekly")), scenario)


@pytest.mark.parametrize("change", [{"wake_at": float("inf")}, {"wake_at": "soon"}, {"pool": "../x"}, {"window": "month"}])
def test_a_malformed_park_is_an_ordinary_result(tmp_path, change):
    async def scenario(stack):
        pid = await stack.submit()
        assert (await stack.finish(pid)).reason == "quota_parked"
        assert stack.host.kernel.processes[pid].state is State.FAILED and stack.bundles() == []
    run(tmp_path, Agent(parked(1, **change)), scenario)


def test_nothing_waits_longer_than_a_subscription_window():
    now = time.time()
    assert parking.requested(parked(1e9), "a", now).wake_at == now + parking.MAX_PARK_S
    assert parking.requested(parked(-1e9), "a", now).wake_at == now + parking.MIN_PARK_S


def test_a_restart_of_the_host_does_not_lose_parked_work(tmp_path):
    agent = Agent(parked(2.5))

    async def go():
        stack = await Stack(tmp_path, agent).open()
        pid = await stack.submit()
        await stack.until_parked(pid)
        await stack.close()
        await stack.open()
        assert pid in stack.host.kernel.parked
        for recover in stack.host.app.recovery:
            await recover()
        try:
            assert (await stack.finish(pid)).status is OutcomeStatus.COMPLETED
            assert agent.seen[1] == ({"resume": True, "override": None}, [".praxis", "half"])
        finally:
            await stack.close()
    asyncio.run(go())


GRAPH = {
    "schema": "praxis.process-graph", "schema_version": 2,
    "nodes": [{"node_id": name, "authority": {"fs_stage_write": ["."]}, "spec": {
        "objective": "write", "executor": "remote", "contract": {"required_outputs": ["output"]}}}
              for name in ("first", "second")],
    "dependencies": [{"prerequisite": "first", "dependent": "second"}],
}


@pytest.mark.parametrize("restart", [False, True])
def test_a_graph_goes_on_after_a_parked_node(tmp_path, restart):
    agent = Agent(parked(2))

    async def go():
        stack = await Stack(tmp_path, agent).open()
        record = stack.host.control.graphs.admit(json.loads(json.dumps(GRAPH)), "modulo/alice")
        await stack.host.control.graphs.advance(record["owner"])
        first, second = record["nodes"]["first"], record["nodes"]["second"]
        await stack.until_parked(first)
        if restart:
            await stack.close()
            await stack.open()
            for recover in stack.host.app.recovery:
                await recover()
        view = stack.host.control.graphs.inspect(record["graph_id"])["nodes"]
        assert view["first"]["quota"]["pool_id"] == "ultra_gemini" and view["second"]["state"] == "pending"
        try:
            async with asyncio.timeout(20):
                while stack.host.kernel.processes[second].state is not State.COMPLETED:
                    await asyncio.sleep(0.02)
            assert stack.host.kernel.processes[first].state is State.COMPLETED
        finally:
            await stack.close()
    asyncio.run(go())


def test_a_checkpoint_made_on_another_revision_is_not_put_back(tmp_path):
    agent = Agent(parked(3600))

    async def scenario(stack):
        record = stack.host.control.graphs.admit(json.loads(json.dumps({**GRAPH, "nodes": GRAPH["nodes"][:1], "dependencies": []})),
                                                 "modulo/alice")
        await stack.host.control.graphs.advance(record["owner"])
        pid = record["nodes"]["first"]
        await stack.until_parked(pid)
        kernel = stack.host.kernel
        (kernel.canonical_targets[pid].path / "news").write_text("published meanwhile")
        kernel.wake(pid, "floor")
        await stack.finish(pid)
        assert agent.seen[1] == ({"resume": False, "override": "floor"}, ["news"])
    run(tmp_path, agent, scenario)


STATUS = {"floor_pct": 20.0, "as_of_epoch_sec": 1, "pools": [
    {"id": "claude_max", "label": "Claude Max", "cloud": True, "state": "ready", "source": "exact", "remaining_5h_pct": 72,
     "remaining_weekly_pct": 80.5, "reset_5h_epoch_sec": 1798618200, "reset_weekly_epoch_sec": None}]}


def test_a_worker_reports_its_pools_to_the_host(tmp_path):
    async def scenario(stack):
        registry = ASGIJSON(stack.host.app, REGISTRATION)
        assert "quota" in (await registry.request("POST", "/v1/worker", {"operation": "features"}))["features"]
        report = {"operation": "quota", "worker_id": "worker-1", "generation": stack.worker.worker.generation, "status": STATUS}
        await registry.request("POST", "/v1/worker", report)
        quota = await stack.view("/v1/quota")
        assert quota["available"] is True and quota["pools"] == STATUS["pools"] and quota["floor_pct"] == 20
        bad = {**STATUS, "pools": [{**STATUS["pools"][0], "note": "free text"}]}
        for change in ({"status": bad}, {"generation": 99}, {"extra": 1}):
            with pytest.raises(TransportError):
                await registry.request("POST", "/v1/worker", {**report, **change})
        with pytest.raises(TransportError):
            await ASGIJSON(stack.host.app, "x" * 48).request("POST", "/v1/worker", report)
        stack.host.remote.heartbeats.quota["worker-1"] = (time.time() - 3600, STATUS)
        assert (await stack.view("/v1/quota"))["available"] is False
    run(tmp_path, Agent(), scenario)


def test_only_a_runtime_that_wakes_it_again_may_park_a_process(tmp_path):
    """A child of a running agent is awaited by its parent: it reports, and the parent parks itself."""
    async def scenario(stack):
        kernel = stack.host.kernel
        spec = replace(kernel.processes[await stack.submit()].spec, metadata={})
        child = kernel.create(spec)
        from praxis.remote.placement import WorkerPlacementPolicy
        outcome = await stack.host.remote.scheduler.run(child.process_id, WorkerPlacementPolicy("remote"))
        assert outcome.reason == "quota_parked" and child.state is State.FAILED
    run(tmp_path, Agent(parked(3600), parked(3600)), scenario)
