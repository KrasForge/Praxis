"""Contract tests for Noesis publication worker and remote worker configuration/runtime."""

import asyncio
import hashlib
import json
from pathlib import Path
from typing import Any

import pytest

from praxis.executors.fake import FakeExecutor
from praxis.executors.outcomes import Outcome, OutcomeStatus
from praxis.host.app import build_host
from praxis.host.auth import token_digest
from praxis.host.config import parse_host_config
from praxis.host.publisher import PublicationWorker, Publisher
from praxis.host.remote import (
    HostWorker,
    RemoteConfigError,
    build_remote,
    load_worker_config,
    parse_remote,
    parse_worker_config,
)
from praxis.kernel.authority import Authority
from praxis.kernel.capabilities import Resource
from praxis.kernel.runtime import Kernel
from praxis.kernel.spec import ProcessSpec
from praxis.knowledge.policy import PublicationService
from praxis.knowledge.publication import NoesisExporter
from praxis.remote.asgi import WorkerApplication
from praxis.remote.heartbeat import WorkerCapabilities
from praxis.remote.placement import WorkerPlacementPolicy
from praxis.remote.workers import Worker
from praxis.storage.sqlite import SQLiteStore
from praxis.transport.http import TransportError
from praxis.workspaces.local import LocalWorkspaces

DISPATCH_TOKEN = "d" * 32
REGISTRATION_TOKEN = "r" * 32
OPS_TOKEN = "o" * 40


class StubNoesisTransport:
    def __init__(self) -> None:
        self.documents: list[dict[str, Any]] = []
        self.fail: Exception | None = None

    async def request(self, method: str, path: str, body: dict[str, Any] | None = None) -> dict[str, Any]:
        if self.fail is not None:
            raise self.fail
        assert (method, path) == ("POST", "/documents/ingest")
        assert body is not None
        self.documents.append(body)
        return {**body, "ingested_at": 1}


class ASGIJSONTransport:
    def __init__(self, app: Any, token: str) -> None:
        self.app = app
        self.token = token

    async def request(self, method: str, path: str, body: dict[str, Any] | None = None) -> dict[str, Any]:
        sent: list[dict[str, Any]] = []
        payload = json.dumps(body or {}).encode("utf-8")

        async def receive() -> dict[str, Any]:
            return {"type": "http.request", "body": payload}

        async def send(message: dict[str, Any]) -> None:
            sent.append(message)

        await self.app(
            {
                "type": "http",
                "method": method,
                "path": path,
                "query_string": b"",
                "headers": [(b"authorization", f"Bearer {self.token}".encode("utf-8"))],
            },
            receive,
            send,
        )
        status = sent[0]["status"]
        data = json.loads(sent[1]["body"])
        if status >= 400:
            raise TransportError(data.get("error", {}).get("code", "http_error"), status)
        return data


DELIVERS = {"required_outputs": ["output"]}


class DeliveringExecutor(FakeExecutor):
    """Only work with a contract that decides is published, so the fake has to deliver something."""

    async def start(self, request: Any) -> Any:
        (request.workspace_path / "output").write_text("answer")
        return await super().start(request)


def build_publisher_stack(
    tmp_path: Path,
    executor: FakeExecutor | None = None,
) -> tuple[SQLiteStore, Kernel, Authority, Publisher, StubNoesisTransport]:
    store = SQLiteStore(tmp_path / "runtime.db")
    authority = Authority(execution_defaults=frozenset({"fake"}))
    kernel = Kernel(
        store,
        LocalWorkspaces(tmp_path / "ws"),
        {"fake": DeliveringExecutor() if executor is None else executor},
        authority=authority,
    )
    transport = StubNoesisTransport()
    service = PublicationService(store, authority, NoesisExporter(transport, "/documents/ingest"), target="noesis")
    publisher = Publisher(kernel, store, authority, service)
    return store, kernel, authority, publisher, transport


def test_publisher_grant_request_replay_and_ineligible_process(tmp_path: Path) -> None:
    async def exercise() -> None:
        store, kernel, _, publisher, transport = build_publisher_stack(tmp_path)
        try:
            proc = kernel.create(ProcessSpec("answer", "fake", contract=DELIVERS), submission_actor="modulo/alice")
            kernel.start(proc.process_id)
            await kernel.tasks[proc.process_id]

            assert publisher.authorize(proc.process_id) is False
            publisher.grant(proc.process_id)
            assert publisher.authorize(proc.process_id) is True
            # Granting a second time is idempotent.
            publisher.grant(proc.process_id)
            assert publisher.authorize(proc.process_id) is True

            first = await publisher.request(proc.process_id, "modulo/alice")
            assert first.status == "accepted"
            assert len(transport.documents) == 1

            # Second request appends another host.publication_requested event after process.result,
            # yet lineage slicing keeps the document digest identical -> duplicate without resending.
            second = await publisher.request(proc.process_id, "modulo/alice")
            assert second.status == "duplicate"
            assert second.document_id == first.document_id
            assert len(transport.documents) == 1

            req_events = [e for e in kernel.events if e.type == "host.publication_requested"]
            assert len(req_events) == 2
            assert req_events[0].payload["actor"] == "modulo/alice"
            assert req_events[0].payload["target"] == "noesis"

            # Failed process is ineligible even with a grant.
            fail_dir = tmp_path / "failed_case"
            fail_dir.mkdir(parents=True, exist_ok=True)
            fstore, fkernel, _, fpublisher, _ = build_publisher_stack(
                fail_dir,
                executor=FakeExecutor(Outcome(OutcomeStatus.FAILED, "boom")),
            )
            try:
                failed = fkernel.create(ProcessSpec("fail", "fake"))
                fkernel.start(failed.process_id)
                await fkernel.tasks[failed.process_id]
                rejected = await fpublisher.request(failed.process_id, "modulo/alice")
                assert rejected.status == "rejected"
                assert rejected.reason == "publication_ineligible"
            finally:
                fstore.close()
        finally:
            store.close()

    asyncio.run(exercise())


def test_publication_worker_backoff_dead_letter_restart_and_run_stop(tmp_path: Path) -> None:
    async def exercise() -> None:
        store, kernel, _, publisher, transport = build_publisher_stack(tmp_path)
        try:
            for bad_attempts in (0, -1, True, 1.5):
                with pytest.raises(ValueError, match="positive integer"):
                    PublicationWorker(publisher, max_attempts=bad_attempts)  # type: ignore[arg-type]

            now = [1000.0]
            worker = PublicationWorker(
                publisher,
                interval=2.0,
                max_backoff=3.0,
                clock=lambda: now[0],
                max_attempts=3,
            )
            assert worker.cursor() == 0
            assert worker.pending() == ()
            assert worker.dead_letters() == ()
            assert worker.scan() == 0

            # Two finished processes: one authorized, one unauthorized.
            granted = kernel.create(ProcessSpec("publish-me", "fake", contract=DELIVERS))
            ungranted = kernel.create(ProcessSpec("skip-me", "fake", contract=DELIVERS))
            publisher.grant(granted.process_id)
            for pid in (granted.process_id, ungranted.process_id):
                kernel.start(pid)
                await kernel.tasks[pid]

            assert worker.scan() == 1
            assert worker.cursor() > 0
            assert worker.scan() == 0
            assert worker.pending() == ((granted.process_id, granted.attempt_id, 0),)

            # Backoff sequence: attempt 1 -> delay 2.0s, attempt 2 -> capped at max_backoff 3.0s, attempt 3 -> dead-letter.
            transport.fail = TransportError("transport_unavailable")
            r1 = await worker.drain()
            assert [(pid, res.status) for pid, res in r1] == [(granted.process_id, "unavailable")]
            assert worker.pending() == ((granted.process_id, granted.attempt_id, 1),)
            assert await worker.drain() == []  # not due yet

            # Reconstruct worker from same SQLiteStore to verify durable cursor and queue.
            restarted = PublicationWorker(
                publisher,
                interval=2.0,
                max_backoff=3.0,
                clock=lambda: now[0],
                max_attempts=3,
            )
            assert restarted.cursor() == worker.cursor()
            assert restarted.pending() == ((granted.process_id, granted.attempt_id, 1),)

            now[0] += 1.9
            assert await restarted.drain() == []
            now[0] += 0.2  # past 1002.0 -> 2nd failure schedules min(3.0, 2.0 * 2) = 3.0s
            r2 = await restarted.drain()
            assert [(pid, res.status) for pid, res in r2] == [(granted.process_id, "unavailable")]
            assert restarted.pending() == ((granted.process_id, granted.attempt_id, 2),)

            now[0] += 2.9
            assert await restarted.drain() == []
            now[0] += 0.2  # 3rd failure hits max_attempts=3 -> dead-lettered
            r3 = await restarted.drain()
            assert [(pid, res.status) for pid, res in r3] == [(granted.process_id, "unavailable")]
            assert restarted.pending() == ()
            assert restarted.dead_letters() == (
                (granted.process_id, granted.attempt_id, 3, "noesis_transport_unavailable"),
            )
            assert await restarted.drain() == []

            retry_events = [e for e in kernel.events if e.type == "knowledge.publication_retry"]
            assert [(e.payload["retry"], e.payload["delay_seconds"]) for e in retry_events] == [(1, 2.0), (2, 3.0)]
            dl_events = [e for e in kernel.events if e.type == "knowledge.publication_dead_lettered"]
            assert len(dl_events) == 1
            assert dl_events[0].payload["attempts"] == 3

            # Background run() loop publishes a fresh process and terminates cleanly on stop().
            transport.fail = None
            fresh = kernel.create(ProcessSpec("bg-publish", "fake", contract=DELIVERS))
            publisher.grant(fresh.process_id)
            kernel.start(fresh.process_id)
            await kernel.tasks[fresh.process_id]

            runner = PublicationWorker(publisher, interval=0.01, clock=lambda: now[0])
            task = asyncio.create_task(runner.run())
            for _ in range(50):
                if len(transport.documents) == 1:
                    break
                await asyncio.sleep(0.01)
            runner.stop()
            await asyncio.wait_for(task, timeout=2.0)
            assert len(transport.documents) == 1
            assert runner.pending() == ()
        finally:
            store.close()

    asyncio.run(exercise())


def test_parse_remote_parse_worker_config_and_load_worker_config_boundaries(tmp_path: Path) -> None:
    err = RemoteConfigError("bad remote")
    assert isinstance(err, ValueError)

    valid_remote = parse_remote(
        {
            "executors": ["remote-a", "remote-b"],
            "dispatch_token_env": "DISPATCH_TOK",
            "heartbeat_ttl_seconds": 3600,
            "workers": [
                {"id": "w1", "url": "http://127.0.0.1:9443/", "token_sha256": "0" * 64},
                {
                    "id": "w2",
                    "url": "https://w2.internal:9443/",
                    "token_sha256": "1" * 64,
                    "ca_file": "/etc/ssl/ca.pem",
                    "client_certfile": "/etc/ssl/c.pem",
                    "client_keyfile": "/etc/ssl/c.key",
                },
            ],
        },
        frozenset({"fake"}),
    )
    assert valid_remote.executors == frozenset({"remote-a", "remote-b"})
    assert valid_remote.heartbeat_ttl_seconds == 3600.0
    assert valid_remote.worker("w1") is not None
    assert valid_remote.worker("w1").url == "http://127.0.0.1:9443"
    assert valid_remote.worker("missing") is None

    # Exact lower boundary heartbeat_ttl_seconds=1.
    min_remote = parse_remote(
        {
            "executors": ["r1"],
            "dispatch_token_env": "TOK",
            "heartbeat_ttl_seconds": 1,
            "workers": [{"id": "w1", "url": "http://localhost:9443", "token_sha256": "0" * 64}],
        },
        frozenset(),
    )
    assert min_remote.heartbeat_ttl_seconds == 1.0

    bad_remotes: list[dict[str, Any]] = [
        {"executors": ["fake"], "dispatch_token_env": "TOK", "workers": [{"id": "w1", "url": "http://127.0.0.1:9", "token_sha256": "0" * 64}]},
        {"executors": ["r1", "r1"], "dispatch_token_env": "TOK", "workers": [{"id": "w1", "url": "http://127.0.0.1:9", "token_sha256": "0" * 64}]},
        {"executors": ["r1"], "dispatch_token_env": "lower", "workers": [{"id": "w1", "url": "http://127.0.0.1:9", "token_sha256": "0" * 64}]},
        {"executors": ["r1"], "dispatch_token_env": "TOK", "heartbeat_ttl_seconds": 0.9, "workers": [{"id": "w1", "url": "http://127.0.0.1:9", "token_sha256": "0" * 64}]},
        {"executors": ["r1"], "dispatch_token_env": "TOK", "heartbeat_ttl_seconds": 3600.1, "workers": [{"id": "w1", "url": "http://127.0.0.1:9", "token_sha256": "0" * 64}]},
        {"executors": ["r1"], "dispatch_token_env": "TOK", "heartbeat_ttl_seconds": True, "workers": [{"id": "w1", "url": "http://127.0.0.1:9", "token_sha256": "0" * 64}]},
        {"executors": ["r1"], "dispatch_token_env": "TOK", "workers": []},
        {"executors": ["r1"], "dispatch_token_env": "TOK", "extra": 1, "workers": [{"id": "w1", "url": "http://127.0.0.1:9", "token_sha256": "0" * 64}]},
        {"executors": ["r1"], "dispatch_token_env": "TOK", "workers": [{"id": "w1", "url": "http://10.0.0.5:9", "token_sha256": "0" * 64}]},
        {"executors": ["r1"], "dispatch_token_env": "TOK", "workers": [{"id": "w1", "url": "http://127.0.0.1:9", "token_sha256": "0" * 64, "ca_file": "/ca.pem"}]},
        {"executors": ["r1"], "dispatch_token_env": "TOK", "workers": [{"id": "w1", "url": "https://w1.internal:9", "token_sha256": "0" * 64, "client_certfile": "/c.pem"}]},
        {"executors": ["r1"], "dispatch_token_env": "TOK", "workers": [{"id": "w1", "url": "https://w1.internal:9", "token_sha256": "0" * 64, "ca_file": "relative.pem"}]},
        {
            "executors": ["r1"],
            "dispatch_token_env": "TOK",
            "workers": [
                {"id": "dup", "url": "http://127.0.0.1:9", "token_sha256": "0" * 64},
                {"id": "dup", "url": "http://127.0.0.1:10", "token_sha256": "1" * 64},
            ],
        },
    ]
    for bad in bad_remotes:
        with pytest.raises(RemoteConfigError):
            parse_remote(bad, frozenset({"fake"}))

    def worker_data(**overrides: Any) -> dict[str, Any]:
        base: dict[str, Any] = {
            "worker_id": "worker-1",
            "data_dir": str(tmp_path / "wdata"),
            "registry_url": "http://127.0.0.1:8443/",
            "registration_token_env": "WORKER_TOK",
            "dispatch_token_sha256": "a" * 64,
            "executors": {"b": "local", "a": "fake"},
            "capacity": 0,
            "heartbeat_seconds": 0.05,
            "server": {"host": "127.0.0.1", "port": 0},
        }
        base.update(overrides)
        return base

    wcfg_min = parse_worker_config(worker_data())
    assert wcfg_min.registry_url == "http://127.0.0.1:8443"
    assert wcfg_min.executors == (("a", "fake"), ("b", "local"))
    assert wcfg_min.capacity == 0
    assert wcfg_min.heartbeat_seconds == 0.05
    assert wcfg_min.server.port == 0

    wcfg_max = parse_worker_config(worker_data(capacity=256, heartbeat_seconds=600, server={"host": "::1", "port": 65535}))
    assert wcfg_max.capacity == 256
    assert wcfg_max.heartbeat_seconds == 600.0
    assert wcfg_max.server.port == 65535

    bad_workers: list[dict[str, Any]] = [
        {"unknown_key": 1},
        {"worker_id": "Bad"},
        {"data_dir": "relative/dir"},
        {"registry_url": "http://10.0.0.1:8443"},
        {"registration_token_env": "bad_env"},
        {"dispatch_token_sha256": "short"},
        {"executors": {}},
        {"executors": {"remote": "shell"}},
        {"capacity": -1},
        {"capacity": 257},
        {"capacity": True},
        {"heartbeat_seconds": 0.04},
        {"heartbeat_seconds": 600.1},
        {"heartbeat_seconds": True},
        {"server": {"port": -1}},
        {"server": {"port": 65536}},
        {"server": {"port": True}},
        {"server": {"host": "0.0.0.0"}},
        {"server": {"host": "127.0.0.1", "tls_certfile": "/c.pem"}},
    ]
    for overrides in bad_workers:
        with pytest.raises(RemoteConfigError):
            parse_worker_config(worker_data(**overrides))

    toml_file = tmp_path / "worker.toml"
    toml_file.write_text(
        'worker_id = "worker-1"\n'
        f'data_dir = "{tmp_path / "w2"}"\n'
        'registry_url = "http://127.0.0.1:8443"\n'
        'registration_token_env = "WORKER_TOK"\n'
        f'dispatch_token_sha256 = "{"b" * 64}"\n'
        'executors = { remote = "fake" }\n',
        encoding="utf-8",
    )
    loaded = load_worker_config(toml_file)
    assert loaded.worker_id == "worker-1"
    assert loaded.executors == (("remote", "fake"),)

    with pytest.raises(RemoteConfigError):
        load_worker_config(tmp_path / "nonexistent.toml")
    broken = tmp_path / "broken.toml"
    broken.write_text("worker_id = [\n", encoding="utf-8")
    with pytest.raises(RemoteConfigError):
        load_worker_config(broken)


def test_host_worker_lifecycle_reregistration_revocation_and_end_to_end_dispatch(tmp_path: Path) -> None:
    async def exercise() -> None:
        wcfg = parse_worker_config(
            {
                "worker_id": "worker-1",
                "data_dir": str(tmp_path / "worker"),
                "registry_url": "http://127.0.0.1:8443",
                "registration_token_env": "PRAXIS_WORKER_TOKEN",
                "dispatch_token_sha256": hashlib.sha256(DISPATCH_TOKEN.encode("utf-8")).hexdigest(),
                "executors": {"remote": "fake"},
                "capacity": 2,
                "heartbeat_seconds": 0.05,
            }
        )

        # Token length boundary: 31 rejected, 32 accepted.
        with pytest.raises(RemoteConfigError, match="at least 32 characters"):
            HostWorker(wcfg, {"PRAXIS_WORKER_TOKEN": "r" * 31})

        class MockRegistry:
            def __init__(self) -> None:
                self.requests: list[dict[str, Any]] = []
                self.override_worker: dict[str, Any] | None = None
                self.heartbeat_error: TransportError | None = None
                self.gen = 0

            async def request(self, method: str, path: str, body: dict[str, Any] | None = None) -> dict[str, Any]:
                assert method == "POST" and path == "/v1/worker" and body is not None
                self.requests.append(body)
                if body["operation"] == "register":
                    if self.override_worker is not None:
                        return {"worker": self.override_worker}
                    self.gen += 1
                    return {
                        "worker": {
                            "worker_id": body["worker_id"],
                            "principal": f"worker:{body['worker_id']}",
                            "generation": self.gen,
                            "incarnation": body["incarnation"],
                            "protocol_version": 1,
                        }
                    }
                if self.heartbeat_error is not None:
                    raise self.heartbeat_error
                return {"ok": True}

        stub = MockRegistry()
        worker = HostWorker(wcfg, {"PRAXIS_WORKER_TOKEN": REGISTRATION_TOKEN}, registry=stub)
        assert worker.state_file == Path(wcfg.data_dir) / "generation.json"
        with pytest.raises(RuntimeError, match="worker_not_registered"):
            worker.app()
        with pytest.raises(RuntimeError, match="worker_not_registered"):
            await worker.heartbeat()

        caps = worker.capabilities()
        assert isinstance(caps, WorkerCapabilities)
        assert caps.capacity == 2
        assert caps.workspaces == frozenset({"local"})
        assert [e.name for e in caps.executors] == ["remote"]

        # Registry identity mismatch is rejected and does not persist generation.json.
        stub.override_worker = {
            "worker_id": "wrong-id",
            "principal": "worker:wrong-id",
            "generation": 1,
            "incarnation": worker.incarnation,
            "protocol_version": 1,
        }
        with pytest.raises(RemoteConfigError, match="registry_identity_mismatch"):
            await worker.register()
        assert not worker.state_file.exists()

        # Successful registration persists generation 1.
        stub.override_worker = None
        reg1 = await worker.register()
        assert isinstance(reg1, Worker)
        assert reg1.generation == 1
        assert isinstance(worker.app(), WorkerApplication)
        assert json.loads(worker.state_file.read_text(encoding="utf-8")) == {
            "worker_id": "worker-1",
            "generation": 1,
        }

        # Heartbeat succeeds, survives transient 500, revokes on 403, then short-circuits.
        assert await worker.heartbeat() is True
        stub.heartbeat_error = TransportError("http_error", 500)
        assert await worker.heartbeat() is True
        stub.heartbeat_error = TransportError("http_error", 403)
        assert await worker.heartbeat() is False
        assert worker.capabilities().capacity == 0
        count_before = len(stub.requests)
        assert await worker.heartbeat() is False
        assert len(stub.requests) == count_before  # did not call registry again

        # Restarting HostWorker on same data_dir replaces generation 1 -> generation 2.
        stub.heartbeat_error = None
        worker2 = HostWorker(wcfg, {"PRAXIS_WORKER_TOKEN": REGISTRATION_TOKEN}, registry=stub)
        try:
            reg2 = await worker2.register()
            assert reg2.generation == 2
            assert stub.requests[-1]["replace_generation"] == 1
            worker2.start_heartbeats()
            await asyncio.sleep(0.08)
            await worker2.stop()
            assert worker2.capabilities().capacity == 0
        finally:
            for item in (worker, worker2):
                if item.node is not None:
                    item.node.store.close()

        # End-to-end build_remote + HostWorker execution via DistributedScheduler.
        host = build_host(
            parse_host_config(
                {
                    "data_dir": str(tmp_path / "host"),
                    "clients": [{"id": "ops", "token_sha256": token_digest(OPS_TOKEN), "roles": ["admin"]}],
                }
            )
        )
        try:
            rc = parse_remote(
                {
                    "executors": ["remote"],
                    "dispatch_token_env": "PRAXIS_DISPATCH_TOKEN",
                    "workers": [
                        {
                            "id": "worker-1",
                            "url": "http://127.0.0.1:9443",
                            "token_sha256": hashlib.sha256(REGISTRATION_TOKEN.encode("utf-8")).hexdigest(),
                        }
                    ],
                },
                frozenset({"fake"}),
            )
            with pytest.raises(RemoteConfigError, match="at least 32 characters"):
                build_remote(rc, host.kernel, host.store, {"PRAXIS_DISPATCH_TOKEN": "short"})

            holder: dict[str, ASGIJSONTransport] = {}

            class LazyTransport:
                async def request(self, method: str, path: str, body: dict[str, Any] | None = None) -> dict[str, Any]:
                    return await holder["node"].request(method, path, body)

            runtime = build_remote(
                rc,
                host.kernel,
                host.store,
                {},
                transports={"worker-1": LazyTransport()},
            )
            e2e_cfg = parse_worker_config(
                {
                    "worker_id": "worker-1",
                    "data_dir": str(tmp_path / "e2e_worker"),
                    "registry_url": "http://127.0.0.1:8443",
                    "registration_token_env": "PRAXIS_WORKER_TOKEN",
                    "dispatch_token_sha256": hashlib.sha256(DISPATCH_TOKEN.encode("utf-8")).hexdigest(),
                    "executors": {"remote": "fake"},
                }
            )
            e2e_worker = HostWorker(
                e2e_cfg,
                {"PRAXIS_WORKER_TOKEN": REGISTRATION_TOKEN},
                registry=ASGIJSONTransport(runtime.app, REGISTRATION_TOKEN),
            )
            await e2e_worker.register()
            holder["node"] = ASGIJSONTransport(e2e_worker.app(), DISPATCH_TOKEN)
            assert await e2e_worker.heartbeat() is True

            proc = host.kernel.create(ProcessSpec("remote-run", "remote"))
            host.authority.issue(proc.process_id, Resource.EXECUTOR, frozenset({"execute"}), "remote")
            outcome = await asyncio.wait_for(
                runtime.scheduler.run(proc.process_id, WorkerPlacementPolicy("remote")),
                timeout=10.0,
            )
            assert outcome.status == OutcomeStatus.COMPLETED
            await e2e_worker.stop()
            if e2e_worker.node is not None:
                e2e_worker.node.store.close()
        finally:
            host.close()

    asyncio.run(exercise())
