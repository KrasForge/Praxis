import asyncio
import json
from dataclasses import replace

import pytest

from praxis.compatibility import CompatibilityError
from praxis.executors.features import ExecutorFeatures
from praxis.remote.asgi import WorkerApplication
from praxis.remote.heartbeat import Heartbeats, RegistryRPC, WorkerCapabilities
from praxis.remote.workers import Worker, WorkerError, WorkerRegistry
from praxis.storage.sqlite import SQLiteStore


async def call_asgi(app: WorkerApplication, scope: dict, chunks: list[dict]) -> list[dict]:
    sent: list[dict] = []
    remaining = list(chunks)

    async def receive() -> dict:
        return remaining.pop(0)

    async def send(message: dict) -> None:
        sent.append(message)

    await app(scope, receive, send)
    return sent


def test_worker_validation_boundaries_and_canonical_json():
    error = WorkerError("custom_code")
    assert isinstance(error, ValueError)
    assert error.code == "custom_code"
    assert str(error) == "custom_code"

    edge_min = Worker("a", "b", "c", generation=1, protocol_version=1)
    edge_max = Worker("w" * 200, "p" * 200, "i" * 200, generation=42, protocol_version=1)
    assert Worker.from_json(edge_min.to_json()) == edge_min
    assert Worker.from_json(edge_max.to_json()) == edge_max

    sample = Worker("w-1", "ops", "boot-3", generation=3, protocol_version=1)
    assert sample.to_json() == (
        '{"generation": 3, "incarnation": "boot-3", "principal": "ops", '
        '"protocol_version": 1, "worker_id": "w-1"}'
    )
    assert Worker.from_json(sample.to_json()) == sample

    for bad_args in (
        ("", "ops", "boot"),
        (" \t\n", "ops", "boot"),
        ("w" * 201, "ops", "boot"),
        (123, "ops", "boot"),
        ("w1", "", "boot"),
        ("w1", "p" * 201, "boot"),
        ("w1", None, "boot"),
        ("w1", "ops", "   "),
        ("w1", "ops", "i" * 201),
    ):
        with pytest.raises(WorkerError) as caught:
            Worker(*bad_args)
        assert caught.value.code == "invalid_worker_identity"

    for bad_generation in (0, -1, True, False, 1.5, "1"):
        with pytest.raises(WorkerError) as caught:
            Worker("w1", "ops", "boot", generation=bad_generation)
        assert caught.value.code == "invalid_worker_generation"

    for bad_protocol in (0, 2, -1, True, False, "1"):
        with pytest.raises(WorkerError) as caught:
            Worker("w1", "ops", "boot", protocol_version=bad_protocol)
        assert caught.value.code == "incompatible_worker_protocol"

    for bad_raw in (
        "{not-json",
        "[]",
        json.dumps({"worker_id": "w1"}),
        json.dumps({"worker_id": "w1", "principal": "ops", "incarnation": "b", "extra": 1}),
        json.dumps({"worker_id": "w1", "principal": "ops", "incarnation": "b", "generation": 0}),
    ):
        with pytest.raises(WorkerError) as caught:
            Worker.from_json(bad_raw)
        assert caught.value.code == "invalid_worker_record"


def test_worker_registry_lifecycle_idempotency_conflicts_and_persistence(tmp_path):
    db_path = tmp_path / "workers.db"
    store = SQLiteStore(db_path)

    def authenticate(credential: str, worker_id: str) -> str | None:
        if credential == "raise":
            raise RuntimeError("auth backend failure")
        if credential == "tok-a":
            return "owner-a"
        if credential == "tok-b":
            return "owner-b"
        if credential == "empty":
            return ""
        return None

    try:
        registry = WorkerRegistry(store, authenticate)

        for bad_cred in ("wrong", "empty", "raise"):
            with pytest.raises(WorkerError) as caught:
                registry.register("w1", "inc-1", 1, bad_cred)
            assert caught.value.code == "worker_unauthorized"

        with pytest.raises(WorkerError) as caught:
            registry.register("w1", "inc-1", 1, "tok-a", replace_generation=1)
        assert caught.value.code == "worker_not_found"

        with pytest.raises(WorkerError) as caught:
            registry.load("missing")
        assert caught.value.code == "worker_not_found"
        assert registry.events("missing") == ()

        gen1 = registry.register("w1", "inc-1", 1, "tok-a")
        assert gen1 == Worker("w1", "owner-a", "inc-1", generation=1, protocol_version=1)
        assert registry.load("w1") == gen1

        # Idempotent re-registration with identical incarnation does not bump generation or add an event.
        assert registry.register("w1", "inc-1", 1, "tok-a") == gen1
        assert registry.register("w1", "inc-1", 1, "tok-a", replace_generation=99) == gen1
        events_after_idempotent = registry.events("w1")
        assert len(events_after_idempotent) == 1
        assert events_after_idempotent[0]["type"] == "worker.registered"
        assert events_after_idempotent[0]["payload"] == json.loads(gen1.to_json())
        assert "tok-a" not in json.dumps(events_after_idempotent)

        # Another principal cannot claim or replace the same worker_id.
        with pytest.raises(WorkerError) as caught:
            registry.register("w1", "inc-1", 1, "tok-b")
        assert caught.value.code == "worker_owner_mismatch"
        with pytest.raises(WorkerError) as caught:
            registry.register("w1", "inc-2", 1, "tok-b", replace_generation=1)
        assert caught.value.code == "worker_owner_mismatch"

        # New incarnation requires matching integer replace_generation (booleans rejected).
        for bad_replace in (None, 2, 0, True):
            with pytest.raises(WorkerError) as caught:
                registry.register("w1", "inc-2", 1, "tok-a", replace_generation=bad_replace)
            assert caught.value.code == "worker_identity_conflict"

        gen2 = registry.register("w1", "inc-2", 1, "tok-a", replace_generation=1)
        assert gen2 == Worker("w1", "owner-a", "inc-2", generation=2, protocol_version=1)

        with pytest.raises(WorkerError) as caught:
            registry.register("w1", "inc-3", 1, "tok-a", replace_generation=1)
        assert caught.value.code == "worker_identity_conflict"

        gen3 = registry.register("w1", "inc-3", 1, "tok-a", replace_generation=2)
        assert gen3 == Worker("w1", "owner-a", "inc-3", generation=3, protocol_version=1)
        assert registry.load("w1") == gen3

        events = registry.events("w1")
        assert [event["payload"]["generation"] for event in events] == [1, 2, 3]
        assert events[0]["cursor"] < events[1]["cursor"] < events[2]["cursor"]
    finally:
        store.close()

    reopened = SQLiteStore(db_path)
    try:
        reloaded_registry = WorkerRegistry(reopened, authenticate)
        assert reloaded_registry.load("w1") == Worker("w1", "owner-a", "inc-3", generation=3, protocol_version=1)
        assert len(reloaded_registry.events("w1")) == 3
    finally:
        reopened.close()


def test_worker_capabilities_boundaries_and_canonical_json():
    minimal = WorkerCapabilities(
        (ExecutorFeatures("fake"),),
        frozenset({"local"}),
        capacity=0,
        locality="",
        features=frozenset(),
        version=1,
    )
    assert minimal.to_json() == (
        '{"capacity": 0, "executors": [{"features": [], "name": "fake", "protocol_version": 1}], '
        '"features": [], "locality": "", "version": 1, "workspaces": ["local"]}'
    )
    assert WorkerCapabilities.from_json(minimal.to_json()) == minimal

    all_features = frozenset({"dispatch", "events", "results", "cancel", "reconnect", "checkpoint"})
    rich = WorkerCapabilities(
        (ExecutorFeatures("local", frozenset({"cancel"})), ExecutorFeatures("fake")),
        frozenset({"local", "scratch"}),
        capacity=4,
        locality="eu-west",
        features=all_features,
        version=5,
    )
    parsed = json.loads(rich.to_json())
    assert parsed["workspaces"] == ["local", "scratch"]
    assert parsed["features"] == sorted(all_features)
    assert WorkerCapabilities.from_json(rich.to_json()) == rich

    for bad_executors in ((), [ExecutorFeatures("fake")], ("fake",)):
        with pytest.raises(WorkerError) as caught:
            WorkerCapabilities(bad_executors, frozenset({"local"}), 1)
        assert caught.value.code == "invalid_worker_executors"

    with pytest.raises(WorkerError) as caught:
        WorkerCapabilities(
            (ExecutorFeatures("dup"), ExecutorFeatures("dup", frozenset({"cancel"}))),
            frozenset({"local"}),
            1,
        )
    assert caught.value.code == "duplicate_worker_executor"

    for bad_workspaces in (frozenset(), {"local"}, frozenset({""}), frozenset({1})):
        with pytest.raises(WorkerError) as caught:
            WorkerCapabilities((ExecutorFeatures("fake"),), bad_workspaces, 1)
        assert caught.value.code == "invalid_worker_workspaces"

    for bad_capacity, bad_version in ((-1, 1), (True, 1), (False, 1), (1, 0), (1, -2), (1, True)):
        with pytest.raises(WorkerError) as caught:
            WorkerCapabilities((ExecutorFeatures("fake"),), frozenset({"local"}), bad_capacity, version=bad_version)
        assert caught.value.code == "invalid_worker_capacity_version"

    for bad_locality, bad_features in (
        (123, frozenset({"dispatch"})),
        ("east", {"dispatch"}),
        ("east", frozenset({"dispatch", "unsupported"})),
    ):
        with pytest.raises(WorkerError) as caught:
            WorkerCapabilities(
                (ExecutorFeatures("fake"),),
                frozenset({"local"}),
                1,
                locality=bad_locality,
                features=bad_features,
            )
        assert caught.value.code == "invalid_worker_features"

    for bad_json in (
        "{bad",
        json.dumps({"executors": "nope", "workspaces": ["local"], "features": [], "capacity": 1}),
        json.dumps({"executors": [], "workspaces": ["local"], "features": [], "capacity": 1}),
        json.dumps({"executors": [{"name": "fake"}], "workspaces": "local", "features": [], "capacity": 1}),
    ):
        with pytest.raises(WorkerError) as caught:
            WorkerCapabilities.from_json(bad_json)
        assert caught.value.code == "invalid_worker_capabilities"


def test_heartbeats_ttl_boundaries_monotonicity_and_generation_reset(tmp_path):
    store = SQLiteStore(tmp_path / "hb.db")

    def authenticate(credential: str, worker_id: str) -> str | None:
        if credential == "boom":
            raise RuntimeError("auth crashed")
        if credential == "valid":
            return "owner"
        if credential == "other":
            return "stranger"
        return None

    try:
        registry = WorkerRegistry(store, authenticate)
        for bad_ttl in (0, -1, float("inf"), float("-inf"), float("nan")):
            with pytest.raises(WorkerError) as caught:
                Heartbeats(registry, ttl_seconds=bad_ttl)
            assert caught.value.code == "invalid_heartbeat_ttl"

        clock = [100.0]
        heartbeats = Heartbeats(registry, ttl_seconds=10.0, clock=lambda: clock[0])
        caps_v1 = WorkerCapabilities((ExecutorFeatures("fake"),), frozenset({"local"}), capacity=2, version=1)

        with pytest.raises(WorkerError) as caught:
            heartbeats.heartbeat("missing", 1, 1, caps_v1, "valid")
        assert caught.value.code == "worker_not_found"

        registry.register("w1", "boot-1", 1, "valid")

        for bad_cred in ("invalid", "other", "boom"):
            with pytest.raises(WorkerError) as caught:
                heartbeats.heartbeat("w1", 1, 1, caps_v1, bad_cred)
            assert caught.value.code == "worker_unauthorized"

        for bad_gen in (0, 2, True):
            with pytest.raises(WorkerError) as caught:
                heartbeats.heartbeat("w1", bad_gen, 1, caps_v1, "valid")
            assert caught.value.code == "stale_worker_generation"

        for bad_seq in (0, -1, True):
            with pytest.raises(WorkerError) as caught:
                heartbeats.heartbeat("w1", 1, bad_seq, caps_v1, "valid")
            assert caught.value.code == "invalid_heartbeat_sequence"

        # Initial heartbeat at t=100.0.
        heartbeats.heartbeat("w1", 1, 1, caps_v1, "valid")
        assert heartbeats.available() == {"w1": caps_v1}

        # Negative clock skew (age < 0) excludes worker; age == 0 and age < ttl include; age == ttl excludes.
        clock[0] = 99.9
        assert heartbeats.available() == {}
        clock[0] = 100.0
        assert heartbeats.available() == {"w1": caps_v1}
        clock[0] = 109.999
        assert heartbeats.available() == {"w1": caps_v1}
        clock[0] = 110.0
        assert heartbeats.available() == {}

        # Sequence replay rejected; unchanged capability renewal with higher sequence refreshes lease.
        with pytest.raises(WorkerError) as caught:
            heartbeats.heartbeat("w1", 1, 1, caps_v1, "valid")
        assert caught.value.code == "replayed_heartbeat"

        heartbeats.heartbeat("w1", 1, 2, caps_v1, "valid")
        assert heartbeats.available() == {"w1": caps_v1}

        # Changing capabilities without bumping version is rejected.
        with pytest.raises(WorkerError) as caught:
            heartbeats.heartbeat("w1", 1, 3, replace(caps_v1, capacity=1), "valid")
        assert caught.value.code == "stale_capability_version"

        # Bumping version to 2 with capacity=0 marks worker saturated.
        caps_v2_sat = replace(caps_v1, capacity=0, version=2)
        heartbeats.heartbeat("w1", 1, 3, caps_v2_sat, "valid")
        assert heartbeats.available() == {}
        assert heartbeats.available(include_saturated=True) == {"w1": caps_v2_sat}

        # Downgrading capability version in same generation is rejected.
        with pytest.raises(WorkerError) as caught:
            heartbeats.heartbeat("w1", 1, 4, caps_v1, "valid")
        assert caught.value.code == "stale_capability_version"

        # Replacing worker generation invalidates gen 1 liveness and allows sequence & version reset for gen 2.
        registry.register("w1", "boot-2", 1, "valid", replace_generation=1)
        assert heartbeats.available(include_saturated=True) == {}

        with pytest.raises(WorkerError) as caught:
            heartbeats.heartbeat("w1", 1, 5, caps_v2_sat, "valid")
        assert caught.value.code == "stale_worker_generation"

        heartbeats.heartbeat("w1", 2, 1, caps_v1, "valid")
        assert heartbeats.available() == {"w1": caps_v1}

        hb_events = [event for event in registry.events("w1") if event["type"] == "worker.heartbeat"]
        assert [(event["payload"]["generation"], event["payload"]["sequence"]) for event in hb_events] == [
            (1, 1),
            (1, 2),
            (1, 3),
            (2, 1),
        ]
    finally:
        store.close()


def test_registry_rpc_and_worker_application_asgi_protocol(tmp_path):
    async def exercise():
        store = SQLiteStore(tmp_path / "rpc.db")
        try:
            registry = WorkerRegistry(store, lambda token, worker: "ops" if token == "Bearer secret" else None)
            heartbeats = Heartbeats(registry, ttl_seconds=60)
            rpc = RegistryRPC(heartbeats)
            app = WorkerApplication(rpc)

            auth = [(b"authorization", b"Bearer secret")]
            # Non-HTTP scopes and http.disconnect send no messages.
            assert await call_asgi(app, {"type": "lifespan"}, []) == []
            assert await call_asgi(app, {"type": "websocket"}, []) == []
            assert await call_asgi(
                app,
                {"type": "http", "method": "POST", "path": "/v1/worker", "headers": auth},
                [{"type": "http.disconnect"}],
            ) == []
            # Without a bearer credential the body is never read.
            unread = await call_asgi(
                app,
                {"type": "http", "method": "POST", "path": "/v1/worker", "headers": []},
                [],
            )
            assert unread[0]["status"] == 403
            assert json.loads(unread[1]["body"]) == {"error": {"code": "worker_unauthorized"}}
            assert await call_asgi(
                app,
                {"type": "http", "method": "POST", "path": "/v1/worker", "headers": auth},
                [{"type": "http.request", "body": b"{", "more_body": True}, {"type": "http.disconnect"}],
            ) == []

            # Route mismatch -> 409 worker_route_not_found.
            for method, path in (("GET", "/v1/worker"), ("POST", "/v2/worker"), ("POST", "/v1/worker/")):
                sent = await call_asgi(
                    app,
                    {"type": "http", "method": method, "path": path, "headers": []},
                    [{"type": "http.request", "body": b"{}"}],
                )
                assert sent[0]["status"] == 409
                assert sent[0]["headers"] == [(b"content-type", b"application/json")]
                assert json.loads(sent[1]["body"]) == {"error": {"code": "worker_route_not_found"}}

            # Oversized body (> 16 MiB) -> 409 worker_request_too_large.
            half = b" " * (8 * 1024 * 1024)
            oversized = await call_asgi(
                app,
                {"type": "http", "method": "POST", "path": "/v1/worker", "headers": auth},
                [
                    {"type": "http.request", "body": half, "more_body": True},
                    {"type": "http.request", "body": half + b"x", "more_body": False},
                ],
            )
            assert oversized[0]["status"] == 409
            assert json.loads(oversized[1]["body"]) == {"error": {"code": "worker_request_too_large"}}

            # A non-ASCII authorization header is refused before the body is read.
            bad_header = await call_asgi(
                app,
                {"type": "http", "method": "POST", "path": "/v1/worker", "headers": [(b"authorization", b"\xff\xfe")]},
                [{"type": "http.request", "body": b"{}"}],
            )
            assert bad_header[0]["status"] == 403
            # Malformed bodies -> 422 invalid_worker_request.
            for headers, raw_body in (
                (auth, b"\xff\xfe"),
                (auth, b"not-json"),
                (auth, b"[1, 2]"),
                (auth, b'"scalar"'),
            ):
                sent = await call_asgi(
                    app,
                    {"type": "http", "method": "POST", "path": "/v1/worker", "headers": headers},
                    [{"type": "http.request", "body": raw_body}],
                )
                assert sent[0]["status"] == 422
                assert json.loads(sent[1]["body"]) == {"error": {"code": "invalid_worker_request"}}

            # Missing or bad authorization -> 403 worker_unauthorized.
            reg_body = {
                "operation": "register",
                "worker_id": "w1",
                "incarnation": "boot-1",
                "protocol_versions": [1, 2],
            }
            unauth = await call_asgi(
                app,
                {"type": "http", "method": "POST", "path": "/v1/worker", "headers": []},
                [{"type": "http.request", "body": json.dumps(reg_body).encode()}],
            )
            assert unauth[0]["status"] == 403
            assert json.loads(unauth[1]["body"]) == {"error": {"code": "worker_unauthorized"}}

            # Incompatible protocol_versions raises CompatibilityError directly and maps to 422 over ASGI.
            incompat = {
                "operation": "register",
                "worker_id": "w1",
                "incarnation": "boot-1",
                "protocol_versions": [99],
            }
            with pytest.raises(CompatibilityError):
                await rpc.rpc(incompat, "Bearer secret")
            incompat_resp = await call_asgi(
                app,
                {
                    "type": "http",
                    "method": "POST",
                    "path": "/v1/worker",
                    "headers": [(b"Authorization", b"Bearer secret")],
                },
                [{"type": "http.request", "body": json.dumps(incompat).encode()}],
            )
            assert incompat_resp[0]["status"] == 422
            assert json.loads(incompat_resp[1]["body"]) == {"error": {"code": "invalid_worker_request"}}

            # Multi-chunk registration with mixed-case Authorization header and version negotiation succeeds.
            encoded = json.dumps(reg_body).encode()
            split = len(encoded) // 2
            ok_reg = await call_asgi(
                app,
                {
                    "type": "http",
                    "method": "POST",
                    "path": "/v1/worker",
                    "headers": [(b"AuThOrIzAtIoN", b"Bearer secret")],
                },
                [
                    {"type": "http.request", "body": encoded[:split], "more_body": True},
                    {"type": "http.request", "body": encoded[split:], "more_body": False},
                ],
            )
            assert ok_reg[0]["status"] == 200
            assert json.loads(ok_reg[1]["body"]) == {
                "worker": {
                    "worker_id": "w1",
                    "principal": "ops",
                    "incarnation": "boot-1",
                    "generation": 1,
                    "protocol_version": 1,
                }
            }

            # Conflicting incarnation without replace_generation -> 409 worker_identity_conflict.
            conflict = await call_asgi(
                app,
                {
                    "type": "http",
                    "method": "POST",
                    "path": "/v1/worker",
                    "headers": [(b"authorization", b"Bearer secret")],
                },
                [{
                    "type": "http.request",
                    "body": json.dumps({
                        "operation": "register",
                        "worker_id": "w1",
                        "incarnation": "boot-2",
                        "protocol_version": 1,
                    }).encode(),
                }],
            )
            assert conflict[0]["status"] == 409
            assert json.loads(conflict[1]["body"]) == {"error": {"code": "worker_identity_conflict"}}

            # Heartbeat over ASGI updates availability.
            caps = WorkerCapabilities((ExecutorFeatures("fake"),), frozenset({"local"}), capacity=2)
            hb_resp = await call_asgi(
                app,
                {
                    "type": "http",
                    "method": "POST",
                    "path": "/v1/worker",
                    "headers": [(b"authorization", b"Bearer secret")],
                },
                [{
                    "type": "http.request",
                    "body": json.dumps({
                        "operation": "heartbeat",
                        "worker_id": "w1",
                        "generation": 1,
                        "sequence": 1,
                        "capabilities": json.loads(caps.to_json()),
                    }).encode(),
                }],
            )
            assert hb_resp[0]["status"] == 200
            assert json.loads(hb_resp[1]["body"]) == {"accepted": True}
            assert heartbeats.available() == {"w1": caps}

            # Unsupported registry operation -> 409.
            unknown_op = await call_asgi(
                app,
                {
                    "type": "http",
                    "method": "POST",
                    "path": "/v1/worker",
                    "headers": [(b"authorization", b"Bearer secret")],
                },
                [{"type": "http.request", "body": json.dumps({"operation": "drain"}).encode()}],
            )
            assert unknown_op[0]["status"] == 409
            assert json.loads(unknown_op[1]["body"]) == {"error": {"code": "unsupported_registry_operation"}}
        finally:
            store.close()

    asyncio.run(exercise())
