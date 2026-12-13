"""Remote workers for the deployment host (issue #297).

The host keeps the worker registry. A worker started with ``python -m praxis.host worker``
registers at ``POST /v1/worker`` on the host with its registration token, renews its lease with
heartbeats that advertise its executors, and serves ``POST /v1/worker`` itself for dispatch,
events and results. A process whose ``executor`` is listed in ``[remote] executors`` is placed by
:class:`~praxis.remote.placement.DistributedScheduler` on a live worker that advertises that name;
the host authenticates to workers with its dispatch token.

Host::

    [remote]
    executors = ["remote"]                    # names submitted processes may use
    dispatch_token_env = "PRAXIS_DISPATCH_TOKEN"
    heartbeat_ttl_seconds = 30

    [[remote.workers]]
    id = "worker-1"
    url = "https://worker-1.internal:9443"
    token_sha256 = "..."                      # digest of the worker's registration token
    ca_file = "/etc/praxis/internal-ca.pem"   # optional, with client_certfile/client_keyfile

Worker (``worker.toml``)::

    worker_id = "worker-1"
    data_dir = "/var/lib/praxis-worker"
    registry_url = "https://praxis.internal:8443"
    registration_token_env = "PRAXIS_WORKER_TOKEN"
    dispatch_token_sha256 = "..."             # digest of the host's dispatch token
    executors = { remote = "local" }          # advertised name -> built-in executor
    capacity = 2
    heartbeat_seconds = 10
    [server]
    host = "127.0.0.1"
    port = 9443
"""

import asyncio
import contextlib
import hashlib
import hmac
import json
import re
import ssl
import tomllib
import uuid
from collections.abc import Mapping
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from praxis.executors.fake import FakeExecutor
from praxis.executors.features import ExecutorFeatures
from praxis.executors.local import LocalProcessExecutor
from praxis.executors.protocol import Executor
from praxis.executors.outcomes import Outcome, OutcomeStatus
from praxis.kernel.events import Event
from praxis.kernel.lifecycle import State
from praxis.kernel.runtime import Kernel
from praxis.remote.asgi import WorkerApplication
from praxis.remote.heartbeat import Heartbeats, RegistryRPC, WorkerCapabilities
from praxis.remote.node import WorkerNode
from praxis.remote.placement import DistributedScheduler, WorkerPlacement, WorkerPlacementPolicy
from praxis.remote.workers import Worker, WorkerError, WorkerRegistry
from praxis.storage.sqlite import SQLiteStore
from praxis.transport.http import HTTPTransport, JSONTransport, TransportError
from praxis.workspaces.local import LocalWorkspaces

NAME = re.compile(r"[a-z0-9][a-z0-9._-]{0,63}")
DIGEST = re.compile(r"[0-9a-f]{64}")
ENV = re.compile(r"[A-Z_][A-Z0-9_]*")
WORKER_KINDS = frozenset({"fake", "local"})


class RemoteConfigError(ValueError):
    pass


@dataclass(frozen=True)
class RemoteWorkerConfig:
    id: str
    url: str
    token_sha256: str
    ca_file: str | None = None
    client_certfile: str | None = None
    client_keyfile: str | None = None


@dataclass(frozen=True)
class RemoteConfig:
    executors: frozenset[str]
    dispatch_token_env: str
    workers: tuple[RemoteWorkerConfig, ...]
    heartbeat_ttl_seconds: float = 30.0

    def worker(self, worker_id: str) -> RemoteWorkerConfig | None:
        return next((w for w in self.workers if w.id == worker_id), None)


def _optional_path(field_name: str, value: Any) -> str | None:
    if value is None:
        return None
    if not isinstance(value, str) or not value.startswith("/"):
        raise RemoteConfigError(f"{field_name}: expected an absolute path")
    return value


def _url(field_name: str, value: Any) -> str:
    from praxis.host.config import is_loopback
    from urllib.parse import urlsplit
    parsed = urlsplit(value) if isinstance(value, str) else None
    if parsed is None or parsed.scheme not in {"http", "https"} or not parsed.hostname or parsed.path not in {"", "/"} \
            or parsed.username or parsed.password or parsed.query or parsed.fragment:
        raise RemoteConfigError(f"{field_name}: expected an http(s) origin")
    if parsed.scheme == "http" and not is_loopback(parsed.hostname):
        raise RemoteConfigError(f"{field_name}: a non-loopback worker requires https")
    return str(value).rstrip("/")


def parse_remote(data: Any, local_executors: frozenset[str]) -> RemoteConfig:
    if not isinstance(data, Mapping) or set(data) - {"executors", "dispatch_token_env", "workers", "heartbeat_ttl_seconds"}:
        raise RemoteConfigError("remote: expected executors, dispatch_token_env, workers, heartbeat_ttl_seconds")
    names = data.get("executors")
    if not isinstance(names, list) or not names or len(set(names)) != len(names) \
            or not all(isinstance(n, str) and NAME.fullmatch(n) for n in names):
        raise RemoteConfigError("remote.executors: expected unique executor names")
    if set(names) & local_executors:
        raise RemoteConfigError("remote.executors: a name is also a local executor")
    token_env = data.get("dispatch_token_env")
    if not isinstance(token_env, str) or not ENV.fullmatch(token_env):
        raise RemoteConfigError("remote.dispatch_token_env: expected an environment variable name")
    ttl = data.get("heartbeat_ttl_seconds", 30.0)
    if type(ttl) not in (int, float) or not 1 <= ttl <= 3600:
        raise RemoteConfigError("remote.heartbeat_ttl_seconds: expected 1..3600")
    raw = data.get("workers")
    if not isinstance(raw, list) or not raw:
        raise RemoteConfigError("remote.workers: expected at least one worker")
    workers = []
    for index, entry in enumerate(raw):
        name = f"remote.workers[{index}]"
        allowed = {"id", "url", "token_sha256", "ca_file", "client_certfile", "client_keyfile"}
        if not isinstance(entry, Mapping) or set(entry) - allowed or not {"id", "url", "token_sha256"} <= set(entry):
            raise RemoteConfigError(f"{name}: expected id, url, token_sha256 and optional TLS files")
        if not isinstance(entry["id"], str) or not NAME.fullmatch(entry["id"]):
            raise RemoteConfigError(f"{name}.id: expected a worker id")
        if not isinstance(entry["token_sha256"], str) or not DIGEST.fullmatch(entry["token_sha256"]):
            raise RemoteConfigError(f"{name}.token_sha256: expected a hex SHA-256 digest")
        url = _url(f"{name}.url", entry["url"])
        tls = {key: _optional_path(f"{name}.{key}", entry.get(key)) for key in ("ca_file", "client_certfile", "client_keyfile")}
        if (tls["client_certfile"] is None) != (tls["client_keyfile"] is None):
            raise RemoteConfigError(f"{name}: client_certfile and client_keyfile go together")
        if any(tls.values()) and not url.startswith("https://"):
            raise RemoteConfigError(f"{name}: TLS files require an https url")
        workers.append(RemoteWorkerConfig(entry["id"], url, entry["token_sha256"], **tls))
    if len({w.id for w in workers}) != len(workers):
        raise RemoteConfigError("remote.workers: duplicate worker id")
    return RemoteConfig(frozenset(names), token_env, tuple(workers), float(ttl))


def _digest(credential: str) -> str | None:
    if not credential.startswith("Bearer "):
        return None
    return hashlib.sha256(credential[len("Bearer "):].encode()).hexdigest()


def _client_ssl(ca_file: str | None, certfile: str | None, keyfile: str | None) -> ssl.SSLContext:
    context = ssl.create_default_context(cafile=ca_file)
    context.minimum_version = ssl.TLSVersion.TLSv1_2
    if certfile is not None:
        context.load_cert_chain(certfile, keyfile)
    return context


@dataclass
class RemoteRuntime:
    """The host side: registry, heartbeats and placement sharing the kernel's store."""
    config: RemoteConfig
    registry: WorkerRegistry
    heartbeats: Heartbeats
    scheduler: DistributedScheduler
    app: WorkerApplication
    tasks: dict[str, asyncio.Task[Any]] = field(default_factory=dict)

    def start(self, process_id: str, executor: str) -> None:
        self.tasks[process_id] = asyncio.get_running_loop().create_task(self.run(process_id, executor))

    async def run(self, process_id: str, executor: str) -> Outcome:
        try:
            return await self.scheduler.run(process_id, WorkerPlacementPolicy(executor))
        except WorkerError as exc:
            # No live worker could take it (none registered, none advertising the executor, or full):
            # the process fails visibly and may be retried, instead of waiting forever.
            kernel = self.scheduler.kernel
            process = kernel.processes[process_id]
            outcome = Outcome(OutcomeStatus.UNAVAILABLE, exc.code, retryable=True)
            kernel.results[process_id] = outcome
            kernel._move(process, State.FAILED)
            kernel.budgets.release(process_id)
            kernel.events.append(Event(process_id, "process.outcome", json.loads(outcome.to_json()),
                                       parent_id=process.parent_id))
            return outcome


def build_remote(config: RemoteConfig, kernel: Kernel, store: SQLiteStore, environ: Mapping[str, str],
                 transports: Mapping[str, JSONTransport] | None = None) -> RemoteRuntime:
    def authenticate(credential: str, worker_id: str) -> str | None:
        entry = config.worker(worker_id)
        digest = _digest(credential)
        if entry is None or digest is None or not hmac.compare_digest(digest, entry.token_sha256):
            return None
        return f"worker:{worker_id}"

    dispatch = environ.get(config.dispatch_token_env, "")
    if transports is None and len(dispatch) < 32:
        raise RemoteConfigError(f"{config.dispatch_token_env}: a dispatch token of at least 32 characters is required")
    registry = WorkerRegistry(store, authenticate)
    heartbeats = Heartbeats(registry, ttl_seconds=config.heartbeat_ttl_seconds)

    def transport(worker: Worker) -> JSONTransport:
        if transports is not None and worker.worker_id in transports:
            return transports[worker.worker_id]
        entry = config.worker(worker.worker_id)
        if entry is None:
            raise RemoteConfigError("unknown_worker")
        context = _client_ssl(entry.ca_file, entry.client_certfile, entry.client_keyfile) \
            if entry.url.startswith("https://") else None
        return HTTPTransport(entry.url, headers={"Authorization": "Bearer " + dispatch}, timeout=30,
                             max_bytes=16 * 1024 * 1024, ssl_context=context)

    scheduler = DistributedScheduler(kernel, WorkerPlacement(heartbeats), transport)
    return RemoteRuntime(config, registry, heartbeats, scheduler, WorkerApplication(RegistryRPC(heartbeats)))


# ---------------------------------------------------------------- worker side


@dataclass(frozen=True)
class WorkerServer:
    host: str = "127.0.0.1"
    port: int = 9443
    tls_certfile: str | None = None
    tls_keyfile: str | None = None
    tls_client_ca: str | None = None


@dataclass(frozen=True)
class WorkerConfig:
    worker_id: str
    data_dir: str
    registry_url: str
    registration_token_env: str
    dispatch_token_sha256: str
    executors: tuple[tuple[str, str], ...]
    capacity: int = 1
    heartbeat_seconds: float = 10.0
    server: WorkerServer = WorkerServer()
    registry_ca_file: str | None = None
    registry_client_certfile: str | None = None
    registry_client_keyfile: str | None = None


def parse_worker_config(data: Mapping[str, Any]) -> WorkerConfig:
    allowed = {"worker_id", "data_dir", "registry_url", "registration_token_env", "dispatch_token_sha256", "executors",
               "capacity", "heartbeat_seconds", "server", "registry_ca_file", "registry_client_certfile",
               "registry_client_keyfile"}
    if set(data) - allowed:
        raise RemoteConfigError("worker: unknown key(s) " + ", ".join(sorted(set(data) - allowed)))
    worker_id = data.get("worker_id")
    if not isinstance(worker_id, str) or not NAME.fullmatch(worker_id):
        raise RemoteConfigError("worker_id: expected a worker id")
    data_dir = _optional_path("data_dir", data.get("data_dir"))
    if data_dir is None:
        raise RemoteConfigError("data_dir: required")
    registry_url = _url("registry_url", data.get("registry_url"))
    token_env = data.get("registration_token_env")
    if not isinstance(token_env, str) or not ENV.fullmatch(token_env):
        raise RemoteConfigError("registration_token_env: expected an environment variable name")
    dispatch = data.get("dispatch_token_sha256")
    if not isinstance(dispatch, str) or not DIGEST.fullmatch(dispatch):
        raise RemoteConfigError("dispatch_token_sha256: expected a hex SHA-256 digest")
    executors = data.get("executors")
    if not isinstance(executors, Mapping) or not executors or not all(
            isinstance(k, str) and NAME.fullmatch(k) and v in WORKER_KINDS for k, v in executors.items()):
        raise RemoteConfigError("executors: expected { name = \"local\" | \"fake\" }")
    capacity = data.get("capacity", 1)
    if type(capacity) is not int or not 0 <= capacity <= 256:
        raise RemoteConfigError("capacity: expected 0..256")
    beat = data.get("heartbeat_seconds", 10.0)
    if type(beat) not in (int, float) or not 0.05 <= beat <= 600:
        raise RemoteConfigError("heartbeat_seconds: expected 0.05..600")
    raw_server = data.get("server", {})
    if not isinstance(raw_server, Mapping) or set(raw_server) - {"host", "port", "tls_certfile", "tls_keyfile", "tls_client_ca"}:
        raise RemoteConfigError("server: expected host, port and TLS files")
    port = raw_server.get("port", 9443)
    if type(port) is not int or not 0 <= port <= 65535:
        raise RemoteConfigError("server.port: expected 0..65535")
    server = WorkerServer(str(raw_server.get("host", "127.0.0.1")), port,
                          *(_optional_path(f"server.{k}", raw_server.get(k)) for k in ("tls_certfile", "tls_keyfile", "tls_client_ca")))
    if (server.tls_certfile is None) != (server.tls_keyfile is None):
        raise RemoteConfigError("server: tls_certfile and tls_keyfile go together")
    from praxis.host.config import is_loopback
    if server.tls_certfile is None and not is_loopback(server.host):
        raise RemoteConfigError("server.host: a non-loopback worker requires TLS")
    registry_tls = {k: _optional_path(k, data.get(k)) for k in ("registry_ca_file", "registry_client_certfile", "registry_client_keyfile")}
    return WorkerConfig(worker_id, data_dir, registry_url, token_env, dispatch, tuple(sorted(executors.items())),
                        capacity, float(beat), server, **registry_tls)


def load_worker_config(path: Path) -> WorkerConfig:
    try:
        return parse_worker_config(tomllib.loads(path.read_text()))
    except (OSError, tomllib.TOMLDecodeError) as exc:
        raise RemoteConfigError(f"{path}: {exc}") from None


class HostWorker:
    """A worker process: registers at the host, heartbeats, and serves dispatch."""

    def __init__(self, config: WorkerConfig, environ: Mapping[str, str], registry: JSONTransport | None = None):
        self.config = config
        token = environ.get(config.registration_token_env, "")
        if len(token) < 32:
            raise RemoteConfigError(f"{config.registration_token_env}: a registration token of at least 32 characters is required")
        if registry is None:
            context = _client_ssl(config.registry_ca_file, config.registry_client_certfile, config.registry_client_keyfile) \
                if config.registry_url.startswith("https://") else None
            registry = HTTPTransport(config.registry_url, headers={"Authorization": "Bearer " + token},
                                     ssl_context=context)
        self.registry = registry
        self.incarnation = uuid.uuid4().hex
        self.sequence = 0
        self.worker: Worker | None = None
        self.node: WorkerNode | None = None
        self.revoked = False
        self._task: asyncio.Task[None] | None = None
        root = Path(config.data_dir)
        root.mkdir(mode=0o700, parents=True, exist_ok=True)
        self.workspaces = LocalWorkspaces(root / "workspaces")
        self.executors: dict[str, Executor] = {
            name: LocalProcessExecutor(self.workspaces) if kind == "local" else FakeExecutor()
            for name, kind in config.executors}

    @property
    def state_file(self) -> Path:
        return Path(self.config.data_dir) / "generation.json"

    def _authenticate(self, credential: str) -> bool:
        digest = _digest(credential)
        return digest is not None and hmac.compare_digest(digest, self.config.dispatch_token_sha256)

    async def register(self) -> Worker:
        previous = json.loads(self.state_file.read_text()) if self.state_file.exists() else None
        body: dict[str, Any] = {"operation": "register", "worker_id": self.config.worker_id,
                                "incarnation": self.incarnation, "protocol_version": 1}
        if previous is not None and previous.get("worker_id") == self.config.worker_id:
            body["replace_generation"] = previous["generation"]
        reply = await self.registry.request("POST", "/v1/worker", body)
        worker = Worker(**reply["worker"])
        if worker.worker_id != self.config.worker_id or worker.incarnation != self.incarnation:
            raise RemoteConfigError("registry_identity_mismatch")
        self.state_file.write_text(json.dumps({"worker_id": worker.worker_id, "generation": worker.generation}))
        self.worker = worker
        self.node = WorkerNode(worker, SQLiteStore(Path(self.config.data_dir) / "worker.db"), self.workspaces,
                               self.executors, self._authenticate)
        return worker

    def capabilities(self) -> WorkerCapabilities:
        return WorkerCapabilities(tuple(executor_features(name, executor) for name, executor in self.executors.items()),
                                  frozenset({"local"}), 0 if self.revoked else self.config.capacity)

    async def heartbeat(self) -> bool:
        if self.worker is None:
            raise RuntimeError("worker_not_registered")
        if self.revoked:
            return False
        self.sequence += 1
        try:
            await self.registry.request("POST", "/v1/worker", {
                "operation": "heartbeat", "worker_id": self.worker.worker_id, "generation": self.worker.generation,
                "sequence": self.sequence, "capabilities": json.loads(self.capabilities().to_json())})
        except TransportError as exc:
            if exc.status in (403, 409):
                self.revoked = True  # replaced or refused: stop accepting work under this generation
        return not self.revoked

    async def run_heartbeats(self) -> None:
        while await self.heartbeat():
            await asyncio.sleep(self.config.heartbeat_seconds)

    def start_heartbeats(self) -> None:
        self._task = asyncio.get_running_loop().create_task(self.run_heartbeats())

    async def stop(self) -> None:
        self.revoked = True
        if self._task is not None:
            self._task.cancel()
            with contextlib.suppress(asyncio.CancelledError):
                await self._task

    def app(self) -> WorkerApplication:
        if self.node is None:
            raise RuntimeError("worker_not_registered")
        return WorkerApplication(self.node)


def executor_features(name: str, executor: Executor) -> "ExecutorFeatures":
    return ExecutorFeatures(name, executor.descriptor.features)
