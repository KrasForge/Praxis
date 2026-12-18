import asyncio
import base64
import json
from dataclasses import replace

from praxis.executors.fake import FakeExecutor
from praxis.executors.features import ExecutorFeatures
from praxis.executors.outcomes import Outcome, OutcomeStatus
from praxis.executors.protocol import ControlResult, ExecutionRequest
from praxis.executors.remote import RemoteExecutor
from praxis.kernel.authority import Authority
from praxis.kernel.events import Event
from praxis.kernel.lineage import Lineage
from praxis.kernel.runtime import Kernel
from praxis.kernel.spec import ProcessSpec
from praxis.observability.redaction import RedactionPolicy
from praxis.remote.asgi import WorkerApplication
from praxis.remote.bundle import WorkspaceBundle
from praxis.remote.delegation import ChildDelegation
from praxis.remote.dispatch import Dispatch
from praxis.remote.heartbeat import Heartbeats, RegistryRPC, WorkerCapabilities
from praxis.remote.node import WorkerNode
from praxis.remote.placement import DistributedScheduler, WorkerPlacement, WorkerPlacementPolicy
from praxis.remote.recovery import OrphanRecovery
from praxis.remote.secrets import WorkerSecrets
from praxis.remote.workers import Worker, WorkerError, WorkerRegistry
from praxis.storage.sqlite import SQLiteStore
from praxis.workspaces.local import LocalWorkspaces


def scenario_worker_canonical_json_encoding():
    worker = Worker("node-7", "operator", "inc-2", generation=2, protocol_version=1)
    return worker.to_json()


def scenario_worker_generation_zero_error():
    return Worker("node-7", "operator", "inc-1", generation=0)


def scenario_worker_bool_protocol_error():
    return Worker("node-7", "operator", "inc-1", protocol_version=True)


def scenario_registry_repeat_and_generation_chain(tmp_path):
    store = SQLiteStore(tmp_path / "reg.db")
    try:
        registry = WorkerRegistry(store, lambda cred, wid: "owner" if cred == "ok" else None)
        g1 = registry.register("w1", "inc-1", 1, "ok")
        g1_repeat = registry.register("w1", "inc-1", 1, "ok")
        g2 = registry.register("w1", "inc-2", 1, "ok", replace_generation=1)
        g3 = registry.register("w1", "inc-3", 1, "ok", replace_generation=2)
        events = registry.events("w1")
        return {
            "repeat_same": g1 == g1_repeat,
            "generations": [g1.generation, g2.generation, g3.generation],
            "loaded_generation": registry.load("w1").generation,
            "event_types": [event["type"] for event in events],
            "event_generations": [event["payload"]["generation"] for event in events],
        }
    finally:
        store.close()


def scenario_registry_owner_mismatch_error(tmp_path):
    store = SQLiteStore(tmp_path / "mismatch.db")
    try:
        registry = WorkerRegistry(
            store,
            lambda cred, wid: "owner-a" if cred == "a" else ("owner-b" if cred == "b" else None),
        )
        registry.register("w1", "inc-1", 1, "a")
        return registry.register("w1", "inc-1", 1, "b")
    finally:
        store.close()


def scenario_capabilities_zero_capacity_canonical_json():
    caps = WorkerCapabilities(
        (ExecutorFeatures("local", frozenset({"cancel"})),),
        frozenset({"b", "a"}),
        capacity=0,
        locality="us",
        features=frozenset({"results", "dispatch"}),
        version=3,
    )
    return caps.to_json()


def scenario_heartbeats_clock_boundary_sequence(tmp_path):
    store = SQLiteStore(tmp_path / "hb.db")
    try:
        registry = WorkerRegistry(store, lambda cred, wid: "owner" if cred == "ok" else None)
        registry.register("w1", "boot-1", 1, "ok")
        clock = [50.0]
        heartbeats = Heartbeats(registry, ttl_seconds=10.0, clock=lambda: clock[0])
        caps = WorkerCapabilities((ExecutorFeatures("fake"),), frozenset({"local"}), capacity=1)
        heartbeats.heartbeat("w1", 1, 1, caps, "ok")
        readings = []
        for label, now_val in (("before_seen", 49.5), ("at_seen", 50.0), ("before_ttl", 59.5), ("at_ttl", 60.0)):
            clock[0] = now_val
            readings.append([label, sorted(heartbeats.available().keys())])
        clock[0] = 55.0
        registry.register("w1", "boot-2", 1, "ok", replace_generation=1)
        readings.append(["after_replace_before_hb", sorted(heartbeats.available(include_saturated=True).keys())])
        heartbeats.heartbeat("w1", 2, 1, caps, "ok")
        readings.append(["after_gen2_hb", sorted(heartbeats.available().keys())])
        return readings
    finally:
        store.close()


def scenario_heartbeats_capability_version_regression_error(tmp_path):
    store = SQLiteStore(tmp_path / "hb_reg.db")
    try:
        registry = WorkerRegistry(store, lambda cred, wid: "owner" if cred == "ok" else None)
        registry.register("w1", "boot-1", 1, "ok")
        heartbeats = Heartbeats(registry, ttl_seconds=30.0, clock=lambda: 100.0)
        v1 = WorkerCapabilities((ExecutorFeatures("fake"),), frozenset({"local"}), capacity=1, version=1)
        v2 = replace(v1, capacity=2, version=2)
        heartbeats.heartbeat("w1", 1, 1, v1, "ok")
        heartbeats.heartbeat("w1", 1, 2, v2, "ok")
        return heartbeats.heartbeat("w1", 1, 3, v1, "ok")
    finally:
        store.close()


def scenario_asgi_route_and_auth_status_matrix(tmp_path):
    async def exercise():
        store = SQLiteStore(tmp_path / "asgi.db")
        try:
            registry = WorkerRegistry(store, lambda cred, wid: "ops" if cred == "Bearer tok" else None)
            heartbeats = Heartbeats(registry, ttl_seconds=60.0, clock=lambda: 10.0)
            app = WorkerApplication(RegistryRPC(heartbeats))

            async def invoke(method, path, body_bytes, auth=None):
                sent = []
                headers = [(b"authorization", auth)] if auth is not None else []

                async def receive():
                    return {"type": "http.request", "body": body_bytes}

                async def send(message):
                    sent.append(message)

                await app({"type": "http", "method": method, "path": path, "headers": headers}, receive, send)
                return [sent[0]["status"], json.loads(sent[1]["body"])]

            reg_ok = json.dumps({
                "operation": "register",
                "worker_id": "w1",
                "incarnation": "b1",
                "protocol_versions": [1, 2],
            }).encode()
            reg_conflict = json.dumps({
                "operation": "register",
                "worker_id": "w1",
                "incarnation": "b2",
                "protocol_version": 1,
            }).encode()
            return [
                ["wrong_method", await invoke("GET", "/v1/worker", b"{}")],
                ["bad_json", await invoke("POST", "/v1/worker", b"{bad")],
                ["non_dict", await invoke("POST", "/v1/worker", b"[1]")],
                ["unauth", await invoke("POST", "/v1/worker", reg_ok)],
                ["register_ok", await invoke("POST", "/v1/worker", reg_ok, b"Bearer tok")],
                ["conflict", await invoke("POST", "/v1/worker", reg_conflict, b"Bearer tok")],
                ["unsupported", await invoke("POST", "/v1/worker", b'{"operation":"nope"}', b"Bearer tok")],
            ]
        finally:
            store.close()

    return asyncio.run(exercise())


def scenario_bundle_capture_and_restore_empty_wipe(tmp_path):
    ws = LocalWorkspaces(tmp_path / "ws")
    src = ws.create("src")
    src_root = ws.path_for(src, "src")
    (src_root / "dir_empty").mkdir()
    (src_root / "dir_empty").chmod(0o755)
    (src_root / "sub").mkdir()
    (src_root / "sub").chmod(0o755)
    file_path = src_root / "sub" / "hello.txt"
    file_path.write_bytes(b"hello-bytes")
    file_path.chmod(0o644)

    bundle = WorkspaceBundle.capture(ws, src)
    roundtripped = WorkspaceBundle.from_json(bundle.to_json())

    dst = ws.create("dst")
    dst_root = ws.path_for(dst, "dst")
    (dst_root / "stale.txt").write_bytes(b"old")
    roundtripped.restore(ws, dst)
    after_restore = sorted(str(p.relative_to(dst_root)) for p in dst_root.rglob("*"))
    restored_text = (dst_root / "sub" / "hello.txt").read_text(encoding="utf-8")

    WorkspaceBundle(()).restore(ws, dst)
    after_empty = sorted(str(p.relative_to(dst_root)) for p in dst_root.rglob("*"))
    return {
        "after_restore": after_restore,
        "restored_text": restored_text,
        "after_empty": after_empty,
    }


def scenario_bundle_file_directory_conflict_error():
    return WorkspaceBundle((("x", base64.b64encode(b"1").decode("ascii"), 0o644), ("x/y", "", 0o644)))


def scenario_dispatch_deterministic_execution_id():
    spec_json = ProcessSpec("job", "fake").to_json()
    ws_json = WorkspaceBundle(()).to_json()
    d1 = Dispatch("w1", 1, "proc-a", "att-1", "fake", spec_json, ws_json, Lineage("proc-a", "att-1").to_json())
    d2 = Dispatch("w9", 4, "proc-a", "att-1", "fake", spec_json, ws_json, Lineage("proc-a", "att-1").to_json())
    d3 = Dispatch("w1", 1, "proc-a", "att-2", "fake", spec_json, ws_json, Lineage("proc-a", "att-2").to_json())
    return {
        "execution_id": d1.execution_id,
        "same_across_workers": d1.execution_id == d2.execution_id,
        "diff_attempt": d1.execution_id != d3.execution_id,
        "roundtrip_equal": Dispatch.from_json(d1.to_json()) == d1,
    }


def scenario_dispatch_spec_capabilities_rejected():
    return Dispatch(
        "w1",
        1,
        "proc-a",
        "att-1",
        "fake",
        ProcessSpec("job", "fake", capabilities=[{"resource": "secret"}]).to_json(),
        WorkspaceBundle(()).to_json(),
        Lineage("proc-a", "att-1").to_json(),
    )


def scenario_secrets_mixed_grants_and_redaction(tmp_path):
    class MapProvider:
        def __init__(self):
            self.resolved = []

        def resolve(self, name):
            self.resolved.append(name)
            return {"svc/a": "secret-a-val", "svc/b": "secret-b-val"}[name]

    provider = MapProvider()
    policy = RedactionPolicy()
    secrets = WorkerSecrets(provider, redaction=policy)
    grants = json.dumps([
        {"resource": "network", "actions": ["connect"], "scope": "*"},
        {"resource": "secret", "actions": ["write"], "scope": "svc/b"},
        {"resource": "secret", "actions": ["read"], "scope": "svc/a"},
    ])
    request = ExecutionRequest("p", "a", ProcessSpec("t", "fake"), "w", tmp_path, authority_json=grants)
    granted = list(secrets.granted(request))
    env = secrets.environment(request, {"A": "svc/a", "B": "svc/b"})
    return {
        "granted": granted,
        "env": env,
        "resolved": provider.resolved,
        "scrubbed": policy.scrub({"line": "found secret-a-val here"}),
    }


def scenario_secrets_invalid_binding_key_error(tmp_path):
    class DummyProvider:
        def resolve(self, name):
            return "v"

    request = ExecutionRequest("p", "a", ProcessSpec("t", "fake"), "w", tmp_path)
    return WorkerSecrets(DummyProvider()).environment(request, {"9BAD": "svc/a"})


def scenario_placement_ranking_and_finish_lifecycle(tmp_path):
    store = SQLiteStore(tmp_path / "place.db")
    try:
        registry = WorkerRegistry(store, lambda cred, wid: "owner")
        heartbeats = Heartbeats(registry, ttl_seconds=60.0, clock=lambda: 100.0)
        for wid, locality, cap in (("w-pref", "west", 1), ("w-east-a", "east", 2), ("w-east-b", "east", 2)):
            registry.register(wid, "boot", 1, "cred")
            heartbeats.heartbeat(
                wid,
                1,
                1,
                WorkerCapabilities((ExecutorFeatures("fake"),), frozenset({"local"}), cap, locality),
                "cred",
            )
        placement = WorkerPlacement(heartbeats)
        kernel = Kernel(store, LocalWorkspaces(tmp_path / "ws"), {})
        policy = WorkerPlacementPolicy("fake", locality="east", preferred_workers=("w-pref",))
        r1 = placement.reserve(kernel.create(ProcessSpec("1", "fake")), policy)
        r2 = placement.reserve(kernel.create(ProcessSpec("2", "fake")), policy)
        r3 = placement.reserve(kernel.create(ProcessSpec("3", "fake")), policy)
        placement.finish(r1, uncertain=True)
        r4 = placement.reserve(kernel.create(ProcessSpec("4", "fake")), policy)
        placement.finish(r1, uncertain=False)
        r5 = placement.reserve(kernel.create(ProcessSpec("5", "fake")), policy)
        for rec in (r2, r3, r4, r5):
            placement.finish(rec)
        return [r1.worker_id, r2.worker_id, r3.worker_id, r4.worker_id, r5.worker_id]
    finally:
        store.close()


def scenario_worker_node_dispatch_dedup_and_terminal_cancel(tmp_path):
    async def exercise():
        worker = Worker("w1", "ops", "boot-1")
        store = SQLiteStore(tmp_path / "node.db")
        try:
            node = WorkerNode(
                worker,
                store,
                LocalWorkspaces(tmp_path / "ws"),
                {"fake": FakeExecutor()},
                lambda cred: cred == "ok",
            )
            dispatch = Dispatch(
                "w1",
                1,
                "proc-1",
                "att-1",
                "fake",
                ProcessSpec("job", "fake").to_json(),
                WorkspaceBundle(()).to_json(),
                Lineage("proc-1", "att-1").to_json(),
            )
            payload = {"operation": "dispatch", "dispatch": json.loads(dispatch.to_json())}
            first = await node.rpc(payload, "ok")
            second = await node.rpc(payload, "ok")
            polled = await node.rpc({"operation": "poll", "execution_id": dispatch.execution_id}, "ok")
            while polled["result"] is None:
                await asyncio.sleep(0.01)
                polled = await node.rpc({"operation": "poll", "execution_id": dispatch.execution_id}, "ok")
            cancel_reply = await node.rpc(
                {"operation": "cancel", "execution_id": dispatch.execution_id, "attempt_id": "att-1", "generation": 1},
                "ok",
            )
            return {
                "first": first,
                "second": second,
                "status": polled["result"]["outcome"]["status"],
                "event_types": [entry["event"]["type"] for entry in polled["events"]],
                "cancel": cancel_reply,
            }
        finally:
            store.close()

    return asyncio.run(exercise())


def scenario_remote_executor_feature_filtering_and_unknown_attempt(tmp_path):
    class UnusedTransport:
        async def request(self, method, path, body=None):
            return {}

    async def exercise():
        worker = Worker("w1", "ops", "boot-1")
        ws = LocalWorkspaces(tmp_path / "ws")
        plain = RemoteExecutor(worker, "fake", ws, UnusedTransport())
        filtered = RemoteExecutor(
            worker,
            "fake",
            ws,
            UnusedTransport(),
            features=frozenset({"cancel", "resource_reporting", "checkpoint", "extra"}),
        )
        cancel_unavail = await plain.cancel("missing")
        reconnect_missing = await filtered.reconnect("missing")
        collect_missing = await filtered.collect_result("missing")
        return {
            "plain_features": sorted(plain.descriptor.features),
            "filtered_features": sorted(filtered.descriptor.features),
            "cancel_unavail": [cancel_unavail.supported, cancel_unavail.applied, cancel_unavail.reason],
            "reconnect_missing": [reconnect_missing.supported, reconnect_missing.applied, reconnect_missing.reason],
            "collect_missing": [collect_missing.status.value, collect_missing.reason],
            "commit_allowed_missing": filtered.commit_allowed("missing"),
        }

    return asyncio.run(exercise())


def scenario_delegation_invalid_budget_fraction_error(tmp_path):
    class HoldParent(FakeExecutor):
        def __init__(self):
            super().__init__()
            self.started = asyncio.Event()
            self.release = asyncio.Event()

        @property
        def descriptor(self):
            return ExecutorFeatures("worker", frozenset({"cancel", "resource_reporting"}))

        async def start(self, request):
            self.requests[request.attempt_id] = request
            self.started.set()
            return ControlResult(True, True, "started")

        async def collect_result(self, attempt_id):
            await self.release.wait()
            return Outcome(OutcomeStatus.COMPLETED, "done")

    async def exercise():
        store = SQLiteStore(tmp_path / "del.db")
        node_store = SQLiteStore(tmp_path / "node.db")
        try:
            registry = WorkerRegistry(store, lambda cred, wid: "owner")
            heartbeats = Heartbeats(registry, ttl_seconds=60.0)
            registry.register("w1", "boot", 1, "cred")
            executor = HoldParent()
            heartbeats.heartbeat(
                "w1",
                1,
                1,
                WorkerCapabilities((executor.descriptor,), frozenset({"local"}), capacity=2),
                "cred",
            )
            kernel = Kernel(
                store,
                LocalWorkspaces(tmp_path / "ctrl"),
                {},
                authority=Authority(execution_defaults=frozenset({"worker"})),
            )
            node = WorkerNode(
                registry.load("w1"),
                node_store,
                LocalWorkspaces(tmp_path / "w"),
                {"worker": executor},
                lambda cred: True,
            )

            class Transport:
                async def request(self, method, path, body=None):
                    return await node.rpc(body, "cred")

            policy = WorkerPlacementPolicy("worker")
            scheduler = DistributedScheduler(kernel, WorkerPlacement(heartbeats), lambda worker: Transport())
            delegation = ChildDelegation(scheduler, lambda cid: policy)
            parent = kernel.create(ProcessSpec("parent", "worker", budget={"tokens": 100}))
            parent_task = asyncio.create_task(scheduler.run(parent.process_id, policy))
            await asyncio.wait_for(executor.started.wait(), 5)
            try:
                return await delegation.handle(
                    parent.process_id,
                    parent.attempt_id,
                    "spawn",
                    {"objective": "child", "budget_fraction": 0.6},
                )
            finally:
                executor.release.set()
                await parent_task
        finally:
            store.close()
            node_store.close()

    return asyncio.run(exercise())


def scenario_orphan_recovery_replay_safe_relocation_sequence(tmp_path):
    class HoldOnce(FakeExecutor):
        def __init__(self):
            super().__init__()
            self.started = asyncio.Event()
            self.release = asyncio.Event()

        async def start(self, request):
            self.requests[request.attempt_id] = request
            self.started.set()
            return ControlResult(True, True, "started")

        async def collect_result(self, attempt_id):
            await self.release.wait()
            return Outcome(OutcomeStatus.COMPLETED, "done")

    async def exercise():
        store = SQLiteStore(tmp_path / "rec.db")
        wa_store = SQLiteStore(tmp_path / "wa.db")
        wb_store = SQLiteStore(tmp_path / "wb.db")
        try:
            registry = WorkerRegistry(store, lambda cred, wid: "owner")
            clock = [100.0]
            heartbeats = Heartbeats(registry, ttl_seconds=10.0, clock=lambda: clock[0])
            caps = WorkerCapabilities((ExecutorFeatures("fake"),), frozenset({"local"}), capacity=2)
            for wid in ("a", "b"):
                registry.register(wid, "boot", 1, "cred")
                heartbeats.heartbeat(wid, 1, 1, caps, "cred")
            placement = WorkerPlacement(heartbeats)
            kernel = Kernel(
                store,
                LocalWorkspaces(tmp_path / "ctrl"),
                {},
                authority=Authority(execution_defaults=frozenset({"fake"})),
            )
            hold = HoldOnce()
            nodes = {
                "a": WorkerNode(registry.load("a"), wa_store, LocalWorkspaces(tmp_path / "wa"), {"fake": hold}, lambda c: True),
                "b": WorkerNode(registry.load("b"), wb_store, LocalWorkspaces(tmp_path / "wb"), {"fake": FakeExecutor()}, lambda c: True),
            }

            class Transport:
                def __init__(self, worker):
                    self.node = nodes[worker.worker_id]

                async def request(self, method, path, body=None):
                    return await self.node.rpc(body, "cred")

            scheduler = DistributedScheduler(kernel, placement, Transport)
            recovery = OrphanRecovery(scheduler)
            proc = kernel.create(ProcessSpec("task", "fake"))
            old_attempt = proc.attempt_id
            run_task = asyncio.create_task(
                scheduler.run(proc.process_id, WorkerPlacementPolicy("fake", allowed_workers=frozenset({"a"})))
            )
            await asyncio.wait_for(hold.started.wait(), 5)
            clock[0] += 11.0
            heartbeats.heartbeat("b", 1, 2, caps, "cred")
            detected = recovery.detect()
            hold.release.set()
            await run_task
            kernel.events.append(Event(proc.process_id, "effect.applied", {"replay_safe": True}))

            async def reject_fence(record):
                return False

            async def accept_fence(record):
                return True

            policy_b = WorkerPlacementPolicy("fake", allowed_workers=frozenset({"b"}))
            try:
                await recovery.relocate(proc.process_id, policy_b, reject_fence)
                unconfirmed_error = None
            except WorkerError as exc:
                unconfirmed_error = exc.code

            relocated = await recovery.relocate(proc.process_id, policy_b, accept_fence)
            loaded = recovery.load(proc.process_id, old_attempt)
            return {
                "detected_state": detected[0].state,
                "unconfirmed_error": unconfirmed_error,
                "relocated_status": relocated.status.value,
                "loaded_state": loaded.state if loaded else None,
                "loaded_reason": loaded.reason if loaded else None,
                "attempt_changed": kernel.processes[proc.process_id].attempt_id != old_attempt,
            }
        finally:
            store.close()
            wa_store.close()
            wb_store.close()

    return asyncio.run(exercise())
