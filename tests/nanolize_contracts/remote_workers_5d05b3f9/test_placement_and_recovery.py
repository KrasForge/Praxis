import asyncio

import pytest

from praxis.executors.fake import FakeExecutor
from praxis.executors.features import ExecutorFeatures
from praxis.executors.outcomes import Outcome, OutcomeStatus
from praxis.executors.protocol import ControlResult, ExecutionRequest
from praxis.kernel.authority import Authority, AuthorizationError
from praxis.kernel.capabilities import Resource
from praxis.kernel.events import Event
from praxis.kernel.lifecycle import State
from praxis.kernel.retry import RetryError
from praxis.kernel.runtime import Kernel
from praxis.kernel.spec import ProcessSpec
from praxis.remote.heartbeat import Heartbeats, WorkerCapabilities
from praxis.remote.node import WorkerNode
from praxis.remote.placement import DistributedScheduler, WorkerPlacement, WorkerPlacementPolicy
from praxis.remote.recovery import OrphanRecovery
from praxis.remote.workers import WorkerError, WorkerRegistry
from praxis.storage.sqlite import SQLiteStore
from praxis.workspaces.local import LocalWorkspaces


def test_worker_placement_ranking_precedence_filtering_events_and_finish_semantics(tmp_path):
    store = SQLiteStore(tmp_path / "place.db")
    try:
        registry = WorkerRegistry(store, lambda cred, wid: "owner")
        clock = [100.0]
        heartbeats = Heartbeats(registry, ttl_seconds=60, clock=lambda: clock[0])

        specs = [
            ("w-excluded", "east", 2, frozenset({"cancel"})),
            ("w-incompat", "east", 2, frozenset()),
            ("w-pref", "west", 1, frozenset({"cancel"})),
            ("w-east-a", "east", 2, frozenset({"cancel"})),
            ("w-east-b", "east", 2, frozenset({"cancel"})),
        ]
        for wid, locality, capacity, features in specs:
            registry.register(wid, "boot", 1, "cred")
            heartbeats.heartbeat(
                wid,
                1,
                1,
                WorkerCapabilities((ExecutorFeatures("fake", features),), frozenset({"local"}), capacity, locality),
                "cred",
            )

        placement = WorkerPlacement(heartbeats)
        ws = LocalWorkspaces(tmp_path / "ws")
        kernel = Kernel(store, ws, {"fake": FakeExecutor()}, authority=Authority(execution_defaults=frozenset({"fake"})))

        policy = WorkerPlacementPolicy(
            "fake",
            workspace="local",
            required_features=frozenset({"cancel"}),
            locality="east",
            preferred_workers=("w-pref",),
            allowed_workers=frozenset({"w-incompat", "w-pref", "w-east-a", "w-east-b"}),
        )

        # Workspace mismatch yields no_compatible_worker.
        p0 = kernel.create(ProcessSpec("ws-check", "fake"))
        with pytest.raises(WorkerError) as caught:
            placement.reserve(p0, WorkerPlacementPolicy("fake", workspace="gpu"))
        assert caught.value.code == "no_compatible_worker"

        # Preferred worker beats locality match; rejected reasons recorded in worker.placed event.
        p1 = kernel.create(ProcessSpec("p1", "fake"))
        r1 = placement.reserve(p1, policy)
        assert r1.worker_id == "w-pref"
        placed_events = [entry.event for entry in store.read_events(p1.process_id) if entry.event.type == "worker.placed"]
        assert len(placed_events) == 1
        assert placed_events[0].payload["rejected"] == {
            "w-excluded": "policy_excluded",
            "w-incompat": "incompatible_capabilities",
        }

        # Reserving the same (process_id, attempt_id) twice fails with attempt_already_placed.
        with pytest.raises(WorkerError) as caught:
            placement.reserve(p1, policy)
        assert caught.value.code == "attempt_already_placed"

        # w-pref is at capacity -> rejected as capacity_exhausted; locality + lexicographical tie-break picks w-east-a.
        p2 = kernel.create(ProcessSpec("p2", "fake"))
        r2 = placement.reserve(p2, policy)
        assert r2.worker_id == "w-east-a"
        p2_event = next(e.event for e in store.read_events(p2.process_id) if e.event.type == "worker.placed")
        assert p2_event.payload["rejected"]["w-pref"] == "capacity_exhausted"

        # Active load tie-breaker spreads p3 onto w-east-b (load 0 < load 1).
        p3 = kernel.create(ProcessSpec("p3", "fake"))
        r3 = placement.reserve(p3, policy)
        assert r3.worker_id == "w-east-b"

        # finish(uncertain=True) transitions to orphaned and retains capacity reservation on w-pref.
        placement.finish(r1, uncertain=True)
        p4 = kernel.create(ProcessSpec("p4", "fake"))
        r4 = placement.reserve(p4, policy)
        assert r4.worker_id == "w-east-a"

        # finish(uncertain=False) releases orphaned assignment and frees w-pref capacity.
        placement.finish(r1, uncertain=False)
        p5 = kernel.create(ProcessSpec("p5", "fake"))
        r5 = placement.reserve(p5, policy)
        assert r5.worker_id == "w-pref"

        # Calling finish(uncertain=True) AFTER finish(uncertain=False) does not re-orphan a released slot.
        placement.finish(r5, uncertain=False)
        placement.finish(r5, uncertain=True)
        p6 = kernel.create(ProcessSpec("p6", "fake"))
        r6 = placement.reserve(p6, policy)
        assert r6.worker_id == "w-pref"

        # Non-PENDING process cannot be reserved.
        async def finish_local():
            kernel.start(p0.process_id)
            return await kernel.tasks[p0.process_id]

        assert asyncio.run(finish_local()).status == OutcomeStatus.COMPLETED
        with pytest.raises(WorkerError) as caught:
            placement.reserve(p0, policy)
        assert caught.value.code == "placement_requires_pending_process"

        for rec in (r2, r3, r4, r6):
            placement.finish(rec)
    finally:
        store.close()


def test_distributed_scheduler_store_check_auth_setup_failure_and_end_to_end(tmp_path):
    class UsageExecutor(FakeExecutor):
        def __init__(self):
            super().__init__()
            self.reporter = None

        @property
        def descriptor(self) -> ExecutorFeatures:
            return ExecutorFeatures("fake", frozenset({"cancel", "resource_reporting"}))

        def bind_usage_reporter(self, reporter):
            self.reporter = reporter

        async def start(self, request: ExecutionRequest) -> ControlResult:
            self.requests[request.attempt_id] = request
            tokens = request.spec.inputs.get("tokens", 10)
            self.reporter(request.attempt_id, "turn-1", {"tokens": tokens})
            return ControlResult(True, True, "started")

        async def collect_result(self, attempt_id: str) -> Outcome:
            return Outcome(OutcomeStatus.COMPLETED, "ok")

    async def exercise():
        store = SQLiteStore(tmp_path / "sched.db")
        other_store = SQLiteStore(tmp_path / "other.db")
        node_store = SQLiteStore(tmp_path / "node.db")
        try:
            registry = WorkerRegistry(store, lambda cred, wid: "owner")
            heartbeats = Heartbeats(registry, ttl_seconds=60)
            registry.register("w1", "boot", 1, "cred")
            usage_exec = UsageExecutor()
            heartbeats.heartbeat(
                "w1",
                1,
                1,
                WorkerCapabilities((usage_exec.descriptor,), frozenset({"local"}), capacity=1),
                "cred",
            )
            placement = WorkerPlacement(heartbeats)
            kernel = Kernel(
                store,
                LocalWorkspaces(tmp_path / "ctrl"),
                {},
                authority=Authority(execution_defaults=frozenset({"other"})),
            )
            other_kernel = Kernel(other_store, LocalWorkspaces(tmp_path / "other_ctrl"), {})

            # Store mismatch rejected at construction.
            with pytest.raises(ValueError, match="kernel and placement must share a durable store"):
                DistributedScheduler(other_kernel, placement, lambda worker: None)

            node = WorkerNode(
                registry.load("w1"),
                node_store,
                LocalWorkspaces(tmp_path / "worker_ws"),
                {"fake": usage_exec},
                lambda cred: cred == "cred",
            )

            class InProcTransport:
                async def request(self, method, path, body=None):
                    return await node.rpc(body, "cred")

            policy = WorkerPlacementPolicy("fake")
            scheduler = DistributedScheduler(kernel, placement, lambda worker: InProcTransport())

            # Unauthorized process raises AuthorizationError before reserving capacity.
            p_unauth = kernel.create(ProcessSpec("no-auth", "fake"))
            with pytest.raises(AuthorizationError):
                await scheduler.run(p_unauth.process_id, policy)
            assert kernel.processes[p_unauth.process_id].state == State.PENDING

            # Setup failure releases reservation so capacity=1 remains available for the next run.
            def failing_transport(worker):
                raise RuntimeError("broken transport")

            broken_scheduler = DistributedScheduler(kernel, placement, failing_transport)
            p_setup_fail = kernel.create(ProcessSpec("setup-fail", "fake"))
            kernel.authority.issue(p_setup_fail.process_id, Resource.EXECUTOR, frozenset({"execute"}), "fake")
            setup_outcome = await broken_scheduler.run(p_setup_fail.process_id, policy)
            assert setup_outcome == Outcome(OutcomeStatus.UNAVAILABLE, "remote_placement_setup_failed", retryable=True)
            assert kernel.processes[p_setup_fail.process_id].state == State.FAILED

            # Run within budget succeeds and records usage + trace parent linkage.
            p_ok = kernel.create(ProcessSpec("within-budget", "fake", inputs={"tokens": 40}, budget={"tokens": 100}))
            kernel.authority.issue(p_ok.process_id, Resource.EXECUTOR, frozenset({"execute"}), "fake")
            ok_outcome = await scheduler.run(p_ok.process_id, policy)
            assert ok_outcome.status == OutcomeStatus.COMPLETED
            assert kernel.usage.total(p_ok.process_id)["tokens"] == 40
            events = [entry.event for entry in store.read_events(p_ok.process_id)]
            invoked_trace = next(e.payload["trace"] for e in events if e.type == "executor.invoked")
            completed_trace = next(e.payload["trace"] for e in events if e.type == "worker.execution_completed")
            assert completed_trace["trace_id"] == invoked_trace["trace_id"]
            assert completed_trace["parent_span_id"] == invoked_trace["span_id"]

            # Run exceeding budget ends with BUDGET_EXHAUSTED and releases capacity for subsequent work.
            p_over = kernel.create(ProcessSpec("over-budget", "fake", inputs={"tokens": 250}, budget={"tokens": 100}))
            kernel.authority.issue(p_over.process_id, Resource.EXECUTOR, frozenset({"execute"}), "fake")
            over_outcome = await scheduler.run(p_over.process_id, policy)
            assert over_outcome == Outcome(OutcomeStatus.BUDGET_EXHAUSTED, "remote_budget_exhausted")

            p_after = kernel.create(ProcessSpec("after-budget", "fake", inputs={"tokens": 10}, budget={"tokens": 100}))
            kernel.authority.issue(p_after.process_id, Resource.EXECUTOR, frozenset({"execute"}), "fake")
            assert (await scheduler.run(p_after.process_id, policy)).status == OutcomeStatus.COMPLETED
        finally:
            store.close()
            other_store.close()
            node_store.close()

    asyncio.run(exercise())


def test_orphan_recovery_generation_replacement_idempotency_and_relocate_guards(tmp_path):
    class GatedExecutor(FakeExecutor):
        def __init__(self):
            super().__init__()
            self.started: dict[str, asyncio.Event] = {}
            self.release: dict[str, asyncio.Event] = {}

        async def start(self, request: ExecutionRequest) -> ControlResult:
            self.requests[request.attempt_id] = request
            self.started.setdefault(request.process_id, asyncio.Event()).set()
            return ControlResult(True, True, "started")

        async def collect_result(self, attempt_id: str) -> Outcome:
            process_id = self.requests[attempt_id].process_id
            await self.release.setdefault(process_id, asyncio.Event()).wait()
            return Outcome(OutcomeStatus.COMPLETED, "done")

    async def exercise():
        store = SQLiteStore(tmp_path / "rec1.db")
        wa_store = SQLiteStore(tmp_path / "wa.db")
        wb_store = SQLiteStore(tmp_path / "wb.db")
        try:
            registry = WorkerRegistry(store, lambda cred, wid: "owner")
            clock = [100.0]
            heartbeats = Heartbeats(registry, ttl_seconds=30, clock=lambda: clock[0])
            caps = WorkerCapabilities((ExecutorFeatures("fake"),), frozenset({"local"}), capacity=2)
            for wid in ("a", "b"):
                registry.register(wid, "boot-1", 1, "cred")
                heartbeats.heartbeat(wid, 1, 1, caps, "cred")

            placement = WorkerPlacement(heartbeats)
            kernel = Kernel(
                store,
                LocalWorkspaces(tmp_path / "ctrl"),
                {},
                authority=Authority(execution_defaults=frozenset({"fake"})),
            )
            gate_a = GatedExecutor()
            node_a = WorkerNode(registry.load("a"), wa_store, LocalWorkspaces(tmp_path / "wa"), {"fake": gate_a}, lambda c: True)
            node_b = WorkerNode(registry.load("b"), wb_store, LocalWorkspaces(tmp_path / "wb"), {"fake": FakeExecutor()}, lambda c: True)
            nodes = {"a": node_a, "b": node_b}

            class Transport:
                def __init__(self, worker):
                    self.node = nodes[worker.worker_id]

                async def request(self, method, path, body=None):
                    return await self.node.rpc(body, "cred")

            scheduler = DistributedScheduler(kernel, placement, Transport)
            recovery = OrphanRecovery(scheduler)

            p1 = kernel.create(ProcessSpec("job-1", "fake"))
            p_max1 = kernel.create(ProcessSpec("job-max1", "fake"))
            old_attempt_1 = p1.attempt_id

            t1 = asyncio.create_task(scheduler.run(p1.process_id, WorkerPlacementPolicy("fake", allowed_workers=frozenset({"a"}))))
            t_max1 = asyncio.create_task(
                scheduler.run(p_max1.process_id, WorkerPlacementPolicy("fake", allowed_workers=frozenset({"a"})))
            )
            await asyncio.wait_for(gate_a.started.setdefault(p1.process_id, asyncio.Event()).wait(), 5)
            await asyncio.wait_for(gate_a.started.setdefault(p_max1.process_id, asyncio.Event()).wait(), 5)

            # Healthy worker -> detect() returns empty and relocate() refuses.
            assert recovery.detect() == ()
            assert recovery.load(p1.process_id, old_attempt_1) is None

            async def confirm_true(record):
                return True

            with pytest.raises(WorkerError) as caught:
                await recovery.relocate(p1.process_id, WorkerPlacementPolicy("fake"), confirm_true)
            assert caught.value.code == "process_not_orphaned"

            # Replacing worker 'a' generation orphans both gen-1 jobs without TTL expiry.
            registry.register("a", "boot-2", 1, "cred", replace_generation=1)
            heartbeats.heartbeat("a", 2, 1, caps, "cred")

            detected = recovery.detect()
            assert {rec.process_id for rec in detected} == {p1.process_id, p_max1.process_id}
            assert all(rec.state == "orphaned" and rec.generation == 1 for rec in detected)

            # Repeated detect() is idempotent and does not duplicate process.recovery events.
            assert recovery.detect() == detected
            rec_events = [e.event for e in store.read_events(p1.process_id) if e.event.type == "process.recovery"]
            assert len(rec_events) == 1

            # confirm_stopped returning False or None fails with worker_fencing_required.
            for bad_confirm_val in (False, None):
                async def bad_confirm(record, value=bad_confirm_val):
                    return value

                with pytest.raises(WorkerError) as caught:
                    await recovery.relocate(
                        p1.process_id,
                        WorkerPlacementPolicy("fake", allowed_workers=frozenset({"b"})),
                        bad_confirm,
                    )
                assert caught.value.code == "worker_fencing_required"

            # max_attempts=1 rejects retry with RetryError.
            async def confirm_max1(record):
                gate_a.release.setdefault(p_max1.process_id, asyncio.Event()).set()
                return True

            with pytest.raises(RetryError):
                await recovery.relocate(
                    p_max1.process_id,
                    WorkerPlacementPolicy("fake", allowed_workers=frozenset({"b"})),
                    confirm_max1,
                    max_attempts=1,
                )
            await t_max1

            # Relocate p1 onto worker 'b' succeeds, emits worker.execution_fenced, and marks old record relocated.
            async def confirm_p1(record):
                gate_a.release.setdefault(p1.process_id, asyncio.Event()).set()
                return True

            relocated_outcome = await recovery.relocate(
                p1.process_id,
                WorkerPlacementPolicy("fake", allowed_workers=frozenset({"b"})),
                confirm_p1,
            )
            await t1
            assert relocated_outcome.status == OutcomeStatus.COMPLETED
            new_attempt = kernel.processes[p1.process_id].attempt_id
            assert new_attempt != old_attempt_1
            loaded = recovery.load(p1.process_id, old_attempt_1)
            assert loaded is not None
            assert loaded.state == "relocated"
            assert loaded.reason == "worker_fenced"
            assert loaded.replacement_attempt == new_attempt
            assert any(e.event.type == "worker.execution_fenced" for e in store.read_events(p1.process_id))

            # Second relocate after already relocated raises process_not_orphaned.
            with pytest.raises(WorkerError) as caught:
                await recovery.relocate(
                    p1.process_id,
                    WorkerPlacementPolicy("fake", allowed_workers=frozenset({"b"})),
                    confirm_true,
                )
            assert caught.value.code == "process_not_orphaned"
        finally:
            store.close()
            wa_store.close()
            wb_store.close()

    asyncio.run(exercise())


def test_orphan_recovery_unsafe_effects_on_descendants_and_replay_safe_relocation(tmp_path):
    class GatedExecutor(FakeExecutor):
        def __init__(self):
            super().__init__()
            self.started: dict[str, asyncio.Event] = {}
            self.release: dict[str, asyncio.Event] = {}

        async def start(self, request: ExecutionRequest) -> ControlResult:
            self.requests[request.attempt_id] = request
            self.started.setdefault(request.process_id, asyncio.Event()).set()
            return ControlResult(True, True, "started")

        async def collect_result(self, attempt_id: str) -> Outcome:
            process_id = self.requests[attempt_id].process_id
            await self.release.setdefault(process_id, asyncio.Event()).wait()
            return Outcome(OutcomeStatus.COMPLETED, "done")

    async def run_effect_case(case_name: str, *, expect_safe: bool):
        case_dir = tmp_path / case_name
        case_dir.mkdir()
        store = SQLiteStore(case_dir / "db")
        wa_store = SQLiteStore(case_dir / "wa.db")
        wb_store = SQLiteStore(case_dir / "wb.db")
        try:
            registry = WorkerRegistry(store, lambda cred, wid: "owner")
            clock = [100.0]
            heartbeats = Heartbeats(registry, ttl_seconds=10, clock=lambda: clock[0])
            caps = WorkerCapabilities((ExecutorFeatures("fake"),), frozenset({"local"}), capacity=2)
            for wid in ("a", "b"):
                registry.register(wid, "boot", 1, "cred")
                heartbeats.heartbeat(wid, 1, 1, caps, "cred")

            placement = WorkerPlacement(heartbeats)
            kernel = Kernel(
                store,
                LocalWorkspaces(case_dir / "ctrl"),
                {},
                authority=Authority(execution_defaults=frozenset({"fake"})),
            )
            gate_a = GatedExecutor()
            node_a = WorkerNode(registry.load("a"), wa_store, LocalWorkspaces(case_dir / "wa"), {"fake": gate_a}, lambda c: True)
            node_b = WorkerNode(registry.load("b"), wb_store, LocalWorkspaces(case_dir / "wb"), {"fake": FakeExecutor()}, lambda c: True)
            nodes = {"a": node_a, "b": node_b}

            class Transport:
                def __init__(self, worker):
                    self.node = nodes[worker.worker_id]

                async def request(self, method, path, body=None):
                    return await self.node.rpc(body, "cred")

            scheduler = DistributedScheduler(kernel, placement, Transport)
            recovery = OrphanRecovery(scheduler)

            root = kernel.create(ProcessSpec("root", "fake"))
            child = kernel.create(ProcessSpec("child", "fake"), parent_id=root.process_id)
            grandchild = kernel.create(ProcessSpec("grandchild", "fake"), parent_id=child.process_id)

            task = asyncio.create_task(
                scheduler.run(root.process_id, WorkerPlacementPolicy("fake", allowed_workers=frozenset({"a"})))
            )
            await asyncio.wait_for(gate_a.started.setdefault(root.process_id, asyncio.Event()).wait(), 5)

            clock[0] += 11
            heartbeats.heartbeat("b", 1, 2, caps, "cred")
            assert len(recovery.detect()) == 1
            gate_a.release.setdefault(root.process_id, asyncio.Event()).set()
            await task

            if case_name == "self_applied_unsafe":
                kernel.events.append(Event(root.process_id, "effect.applied", {"replay_safe": False}))
            elif case_name == "grandchild_applying_unsafe":
                kernel.events.append(
                    Event(grandchild.process_id, "effect.applying", {"replay_safe": False}, parent_id=child.process_id)
                )
            elif case_name == "child_workspace_committed":
                kernel.events.append(Event(child.process_id, "workspace.committed", {}, parent_id=root.process_id))
            elif case_name == "self_applied_replay_safe":
                kernel.events.append(Event(root.process_id, "effect.applied", {"replay_safe": True}))

            async def confirm_true(record):
                return True

            policy_b = WorkerPlacementPolicy("fake", allowed_workers=frozenset({"b"}))
            if expect_safe:
                outcome = await recovery.relocate(root.process_id, policy_b, confirm_true)
                assert outcome.status == OutcomeStatus.COMPLETED
            else:
                with pytest.raises(WorkerError) as caught:
                    await recovery.relocate(root.process_id, policy_b, confirm_true)
                assert caught.value.code == "unsafe_effect_relocation"
        finally:
            store.close()
            wa_store.close()
            wb_store.close()

    async def exercise():
        await run_effect_case("self_applied_unsafe", expect_safe=False)
        await run_effect_case("grandchild_applying_unsafe", expect_safe=False)
        await run_effect_case("child_workspace_committed", expect_safe=False)
        await run_effect_case("self_applied_replay_safe", expect_safe=True)

    asyncio.run(exercise())
