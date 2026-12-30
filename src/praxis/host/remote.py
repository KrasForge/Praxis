import asyncio
from collections.abc import Mapping
import contextlib
from dataclasses import dataclass, field
import hmac
import json
import logging
from pathlib import Path
import re
import time
import tomllib
from typing import Any
from urllib.parse import urlsplit
import uuid

from praxis._shared import client_ssl_context, sha256_hex
from praxis.career.executor import CareerExecutor, career_executor
from praxis.executors.fake import FakeExecutor
from praxis.executors.features import ExecutorFeatures
from praxis.executors.limits import SandboxLimits
from praxis.executors.local import LocalProcessExecutor
from praxis.executors.outcomes import Outcome, OutcomeStatus
from praxis.executors.protocol import Executor
from praxis.host.heavy_lock import HeavyLock, HeavySlotAborted, trigger_heavy_override
from praxis.kernel.events import Event
from praxis.kernel.lifecycle import TERMINAL, State
from praxis.kernel.runtime import Kernel
from praxis.observability.redaction import RedactionPolicy
from praxis.quota.parking import Checkpoints
from praxis.remote.asgi import WorkerApplication
from praxis.remote.heartbeat import Heartbeats, RegistryRPC, WorkerCapabilities
from praxis.remote.delegation import ChildDelegation
from praxis.remote.egress import DispatchedEgress
from praxis.remote.lease_worker import LeaseWorker
from praxis.remote.leases import LEASE_FIELDS, LeaseExecutor, LeaseService
from praxis.remote.node import WorkerNode
from praxis.remote.placement import DistributedScheduler, WorkerPlacement, WorkerPlacementPolicy
from praxis.remote.workers import Worker, WorkerError, WorkerRegistry
from praxis.storage.sqlite import SQLiteStore
from praxis.transport.http import HTTPTransport, JSONTransport, TransportError
from praxis.workspaces.local import LocalWorkspaces

NAME = re.compile(r"[a-z0-9][a-z0-9._-]{0,63}")
DIGEST = re.compile(r"[0-9a-f]{64}")
ENV = re.compile(r"[A-Z_][A-Z0-9_]*")
QUEUE_POLL_SECONDS = 0.25
LEASE_POLL_SECONDS = 1.0
PARK_POLL_SECONDS = 60.0  # a suspended or corrected clock is noticed within this
logger = logging.getLogger("praxis.host")
WORKER_KINDS = frozenset({"fake", "local", "career"})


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
    queue_seconds: float = 0.0
    leased_executors: frozenset[str] = frozenset()
    lease_seconds: float = 30.0

    @property
    def names(self) -> frozenset[str]:
        return self.executors | self.leased_executors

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
    parsed = urlsplit(value) if isinstance(value, str) else None
    if (parsed is None or parsed.scheme not in {"http", "https"} or not parsed.hostname
            or parsed.path not in {"", "/"} or parsed.username or parsed.password or parsed.query or parsed.fragment):
        raise RemoteConfigError(f"{field_name}: expected an http(s) origin")
    if parsed.scheme == "http" and not is_loopback(parsed.hostname):
        raise RemoteConfigError(f"{field_name}: a non-loopback worker requires https")
    return str(value).rstrip("/")


def parse_remote(data: Any, local_executors: frozenset[str]) -> RemoteConfig:
    if not isinstance(data, Mapping) or set(data) - {
        "executors", "dispatch_token_env", "workers", "heartbeat_ttl_seconds", "queue_seconds", "leased_executors", "lease_seconds",
    }:
        raise RemoteConfigError(
            "remote: expected executors, dispatch_token_env, workers, heartbeat_ttl_seconds, queue_seconds, "
            "leased_executors, lease_seconds"
        )
    leased = data.get("leased_executors", [])
    names = data.get("executors", [] if leased else None)
    for key, value in (("executors", names), ("leased_executors", leased)):
        if (not isinstance(value, list) or len(set(value)) != len(value)
                or not all(isinstance(n, str) and NAME.fullmatch(n) for n in value)):
            raise RemoteConfigError(f"remote.{key}: expected unique executor names")
        if set(value) & local_executors:
            raise RemoteConfigError(f"remote.{key}: a name is also a local executor")
    if not names and not leased:
        raise RemoteConfigError("remote.executors: expected unique executor names")
    if set(names) & set(leased):
        raise RemoteConfigError("remote.leased_executors: a name is dispatched or leased, not both")
    lease_seconds = data.get("lease_seconds", 30.0)
    if type(lease_seconds) not in (int, float) or not 1 <= lease_seconds <= 3600:
        raise RemoteConfigError("remote.lease_seconds: expected 1..3600")
    token_env = data.get("dispatch_token_env", None if names else "")
    if not isinstance(token_env, str) or not (ENV.fullmatch(token_env) or not names and not token_env):
        raise RemoteConfigError("remote.dispatch_token_env: expected an environment variable name")
    ttl = data.get("heartbeat_ttl_seconds", 30.0)
    if type(ttl) not in (int, float) or not 1 <= ttl <= 3600:
        raise RemoteConfigError("remote.heartbeat_ttl_seconds: expected 1..3600")
    queue = data.get("queue_seconds", 0.0)
    if type(queue) not in (int, float) or not 0 <= queue <= 86400:
        raise RemoteConfigError("remote.queue_seconds: expected 0..86400")
    raw = data.get("workers")
    if not isinstance(raw, list) or not raw:
        raise RemoteConfigError("remote.workers: expected at least one worker")
    workers = []
    allowed = {"id", "url", "token_sha256", "ca_file", "client_certfile", "client_keyfile"}
    for i, entry in enumerate(raw):
        name = f"remote.workers[{i}]"
        # A worker that only leases calls the host and is never called, so it needs no address.
        required = {"id", "url", "token_sha256"} if names else {"id", "token_sha256"}
        if not isinstance(entry, Mapping) or set(entry) - allowed or not required <= set(entry):
            raise RemoteConfigError(f"{name}: expected id, url, token_sha256 and optional TLS files")
        if not isinstance(entry["id"], str) or not NAME.fullmatch(entry["id"]):
            raise RemoteConfigError(f"{name}.id: expected a worker id")
        if not isinstance(entry["token_sha256"], str) or not DIGEST.fullmatch(entry["token_sha256"]):
            raise RemoteConfigError(f"{name}.token_sha256: expected a hex SHA-256 digest")
        url = _url(f"{name}.url", entry["url"]) if "url" in entry else ""
        tls = {k: _optional_path(f"{name}.{k}", entry.get(k)) for k in ("ca_file", "client_certfile", "client_keyfile")}
        if (tls["client_certfile"] is None) != (tls["client_keyfile"] is None):
            raise RemoteConfigError(f"{name}: client_certfile and client_keyfile go together")
        if any(tls.values()) and not url.startswith("https://"):
            raise RemoteConfigError(f"{name}: TLS files require an https url")
        workers.append(RemoteWorkerConfig(entry["id"], url, entry["token_sha256"], **tls))
    if len({w.id for w in workers}) != len(workers):
        raise RemoteConfigError("remote.workers: duplicate worker id")
    return RemoteConfig(frozenset(names), token_env, tuple(workers), float(ttl), float(queue), frozenset(leased), float(lease_seconds))


def _digest(credential: str) -> str | None:
    return sha256_hex(credential[7:].encode()) if credential.startswith("Bearer ") else None


_client_ssl = client_ssl_context


@dataclass
class RemoteRuntime:
    config: RemoteConfig
    registry: WorkerRegistry
    heartbeats: Heartbeats
    scheduler: DistributedScheduler
    app: WorkerApplication
    leases: LeaseService | None = None
    heavy_lock: HeavyLock | None = None
    tasks: dict[str, asyncio.Task[Any]] = field(default_factory=dict)
    waiting: dict[str, str] = field(default_factory=dict)  # process id -> executor, oldest first
    children: set[str] = field(default_factory=set)  # asked for by a running process, which waits for them

    @property
    def running(self) -> int:
        """Processes placed on a worker, whose result is not back yet."""
        return len(self.tasks.keys() - self.waiting.keys())

    async def resume(self) -> None:
        """Queue again what was waiting when the host stopped: nothing was dispatched for it yet.

        Work that is parked for quota waits on for its reset.
        """
        if self.leases is not None:
            self.leases.recover()
        kernel, queued = self.scheduler.kernel, dict[str, None]()
        for ev in kernel.events:
            if ev.type == "scheduler.queued":
                queued[ev.process_id] = None
            elif ev.type in ("scheduler.placed", "scheduler.blocked"):
                queued.pop(ev.process_id, None)
        for pid in (*queued, *kernel.parked, *kernel.unparked):
            proc = kernel.processes.get(pid)
            if proc is not None and (proc.state is State.PENDING or pid in kernel.parked) and proc.spec.executor in self.config.executors and pid not in self.tasks:
                self.start(pid, proc.spec.executor)

    async def wait_for_worker(self, process_id: str, policy: WorkerPlacementPolicy) -> None:
        """Hold a process until a worker has room for it, at most ``queue_seconds``, first in first out.

        Returning without a worker is not an error here: placement then reports it as always.
        """
        placement, kernel = self.scheduler.placement, self.scheduler.kernel
        proc = kernel.processes[process_id]

        def ready() -> bool:
            line = [pid for pid, name in self.waiting.items() if name == policy.executor]
            # A child first: its parent holds a place until the child is done.
            head = next((pid for pid in line if pid in self.children), process_id if process_id in self.children else next(iter(line), process_id))
            return head == process_id and placement.placeable(policy)

        if self.config.queue_seconds <= 0 or ready():
            return
        loop = asyncio.get_running_loop()
        began = loop.time()
        kernel.events.append(Event(process_id, "scheduler.queued", parent_id=proc.parent_id))
        self.waiting[process_id] = policy.executor
        event = "scheduler.blocked"
        payload: dict[str, Any] = {"reason": "placement_error"}
        try:
            while proc.state is State.PENDING and not ready():
                if loop.time() - began >= self.config.queue_seconds:
                    payload = {"reason": "no_compatible_worker"}
                    return
                await asyncio.sleep(QUEUE_POLL_SECONDS)
            if proc.state is State.PENDING:
                event, payload = "scheduler.placed", {
                    "executor": f"remote:{policy.executor}", "wait_seconds": loop.time() - began, "attempt_id": proc.attempt_id,
                }
            else:
                payload = {"reason": "cancelled"}
        except asyncio.CancelledError:
            event = ""  # the host is stopping: the journal keeps it queued for resume()
            raise
        finally:
            self.waiting.pop(process_id, None)
            if event:
                kernel.events.append(Event(process_id, event, payload, parent_id=proc.parent_id))

    def start(self, process_id: str, executor: str) -> "asyncio.Task[Any]":
        if process_id in self.tasks:
            return self.tasks[process_id]
        task = asyncio.get_running_loop().create_task(self.run(process_id, executor))
        self.tasks[process_id] = task
        task.add_done_callback(lambda done: self._forget(process_id, done))
        return task

    async def run_child(self, process_id: str) -> Outcome:
        self.children.add(process_id)
        try:
            outcome: Outcome = await self.start(process_id, self.scheduler.kernel.processes[process_id].spec.executor)
            return outcome
        finally:
            self.children.discard(process_id)

    def _forget(self, process_id: str, task: "asyncio.Task[Any]") -> None:
        if self.tasks.get(process_id) is task:
            del self.tasks[process_id]

    async def run(self, process_id: str, executor: str) -> Outcome:
        """Run a process to its end. Between two attempts it may wait for a subscription window."""
        kernel = self.scheduler.kernel
        kernel.parkable.add(process_id)
        try:
            while True:
                if process_id in kernel.parked and not await self._wait_for_quota(process_id):
                    return kernel.results.get(process_id, Outcome(OutcomeStatus.CANCELLED, "cancelled"))
                outcome = await self._run_attempt(process_id, executor)
                if process_id not in kernel.parked:
                    return outcome
        finally:
            kernel.parkable.discard(process_id)

    async def _wait_for_quota(self, process_id: str) -> bool:
        kernel = self.scheduler.kernel
        park = kernel.parked[process_id]
        while not park.woken.is_set() and (left := park.wake_at - time.time()) > 0:
            with contextlib.suppress(TimeoutError):
                await asyncio.wait_for(park.woken.wait(), min(left, PARK_POLL_SECONDS))
        return await kernel.unpark(process_id)

    async def _run_attempt(self, process_id: str, executor: str) -> Outcome:
        kernel = self.scheduler.kernel
        proc = kernel.processes[process_id]
        if proc.state in TERMINAL:
            return kernel.results.get(process_id, Outcome(OutcomeStatus.CANCELLED, "cancelled"))
        policy = WorkerPlacementPolicy(executor)
        try:
            await self.wait_for_worker(process_id, policy)
            override = trigger_heavy_override(proc.spec.metadata)
            # The parent of a child holds the heavy slot already, and would wait for itself.
            use_heavy = self.heavy_lock is not None and process_id not in self.children and (
                override is True or (override is None and self.heavy_lock.matches(executor))
            )
            if use_heavy:
                assert self.heavy_lock is not None
                try:
                    async with self.heavy_lock.process_slot(
                        process_id, note=f"praxis:{executor}", stop_waiting=lambda: proc.state in TERMINAL,
                    ):
                        return await self.scheduler.run(process_id, policy)
                except HeavySlotAborted:
                    return kernel.results.get(process_id, Outcome(OutcomeStatus.CANCELLED, "cancelled"))
                except TimeoutError:
                    raise WorkerError("heavy_slot_busy") from None
            return await self.scheduler.run(process_id, policy)
        except WorkerError as exc:
            if proc.state in TERMINAL:
                # Cancelled while waiting for placement; the cancellation already settled it.
                return kernel.results.get(process_id, Outcome(OutcomeStatus.CANCELLED, "cancelled"))
            outcome = Outcome(OutcomeStatus.UNAVAILABLE, exc.code, retryable=True)
            kernel.results[process_id] = outcome
            kernel._move(proc, State.FAILED)
            kernel.budgets.release(process_id)
            kernel.events.append(Event(process_id, "process.outcome", json.loads(outcome.to_json()), parent_id=proc.parent_id))
            return outcome


def build_remote(
    config: RemoteConfig,
    kernel: Kernel,
    store: SQLiteStore,
    environ: Mapping[str, str],
    transports: Mapping[str, JSONTransport] | None = None,
    *,
    heavy_lock: HeavyLock | None = None,
) -> RemoteRuntime:
    def authenticate(credential: str, worker_id: str) -> str | None:
        entry, digest = config.worker(worker_id), _digest(credential)
        if entry is None or digest is None or not hmac.compare_digest(digest, entry.token_sha256):
            return None
        return f"worker:{worker_id}"

    dispatch = environ.get(config.dispatch_token_env, "")
    if transports is None and config.executors and len(dispatch) < 32:
        raise RemoteConfigError(f"{config.dispatch_token_env}: a dispatch token of at least 32 characters is required")
    registry = WorkerRegistry(store, authenticate)
    heartbeats = Heartbeats(registry, ttl_seconds=config.heartbeat_ttl_seconds)

    def transport(worker: Worker) -> JSONTransport:
        if transports is not None and worker.worker_id in transports:
            return transports[worker.worker_id]
        entry = config.worker(worker.worker_id)
        if entry is None or not entry.url:
            raise RemoteConfigError("unknown_worker")
        ctx = _client_ssl(entry.ca_file, entry.client_certfile, entry.client_keyfile) if entry.url.startswith("https://") else None
        return HTTPTransport(entry.url, headers={"Authorization": "Bearer " + dispatch}, timeout=30, max_bytes=16 * 1024 * 1024, ssl_context=ctx)

    kernel.checkpoints = Checkpoints(kernel.workspaces.root.parent / "quota")
    scheduler = DistributedScheduler(kernel, WorkerPlacement(heartbeats), transport)
    leases = None
    if config.leased_executors:
        leases = LeaseService(kernel, heartbeats, config.lease_seconds)
        for name in config.leased_executors:
            kernel.executors[name] = LeaseExecutor(name, leases)
    rpc = RegistryRPC(heartbeats, leases, LEASE_FIELDS)
    runtime = RemoteRuntime(config, registry, heartbeats, scheduler, WorkerApplication(rpc), leases, heavy_lock)
    scheduler.request_handler = ChildDelegation(
        scheduler, lambda child_id: WorkerPlacementPolicy(kernel.processes[child_id].spec.executor), run=runtime.run_child,
    ).handle
    return runtime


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
    lease: bool = False
    sandbox: SandboxLimits = SandboxLimits()


def parse_worker_config(data: Mapping[str, Any]) -> WorkerConfig:
    allowed = {
        "worker_id", "data_dir", "registry_url", "registration_token_env", "dispatch_token_sha256",
        "executors", "capacity", "heartbeat_seconds", "server",
        "registry_ca_file", "registry_client_certfile", "registry_client_keyfile", "lease", "sandbox",
    }
    if set(data) - allowed:
        raise RemoteConfigError("worker: unknown key(s) " + ", ".join(sorted(set(data) - allowed)))
    wid = data.get("worker_id")
    if not isinstance(wid, str) or not NAME.fullmatch(wid):
        raise RemoteConfigError("worker_id: expected a worker id")
    data_dir = _optional_path("data_dir", data.get("data_dir"))
    if data_dir is None:
        raise RemoteConfigError("data_dir: required")
    reg_url = _url("registry_url", data.get("registry_url"))
    token_env = data.get("registration_token_env")
    if not isinstance(token_env, str) or not ENV.fullmatch(token_env):
        raise RemoteConfigError("registration_token_env: expected an environment variable name")
    lease = data.get("lease", False)
    if type(lease) is not bool:
        raise RemoteConfigError("lease: expected a boolean")
    if lease and {"server", "dispatch_token_sha256"} & set(data):
        raise RemoteConfigError("lease: a worker that leases opens no port; remove server and dispatch_token_sha256")
    dispatch = "0" * 64 if lease else data.get("dispatch_token_sha256")
    if not isinstance(dispatch, str) or not DIGEST.fullmatch(dispatch):
        raise RemoteConfigError("dispatch_token_sha256: expected a hex SHA-256 digest")
    executors = data.get("executors")
    if not isinstance(executors, Mapping) or not executors or not all(
        isinstance(k, str) and NAME.fullmatch(k) and v in WORKER_KINDS for k, v in executors.items()
    ):
        raise RemoteConfigError('executors: expected { name = "local" | "career" | "fake" }')
    capacity = data.get("capacity", 1)
    if type(capacity) is not int or not 0 <= capacity <= 256:
        raise RemoteConfigError("capacity: expected 0..256")
    beat = data.get("heartbeat_seconds", 10.0)
    if type(beat) not in (int, float) or not 0.05 <= beat <= 600:
        raise RemoteConfigError("heartbeat_seconds: expected 0.05..600")
    raw_srv = data.get("server", {})
    if not isinstance(raw_srv, Mapping) or set(raw_srv) - {"host", "port", "tls_certfile", "tls_keyfile", "tls_client_ca"}:
        raise RemoteConfigError("server: expected host, port and TLS files")
    port = raw_srv.get("port", 9443)
    if type(port) is not int or not 0 <= port <= 65535:
        raise RemoteConfigError("server.port: expected 0..65535")
    server = WorkerServer(
        str(raw_srv.get("host", "127.0.0.1")), port,
        *(_optional_path(f"server.{k}", raw_srv.get(k)) for k in ("tls_certfile", "tls_keyfile", "tls_client_ca")),
    )
    if (server.tls_certfile is None) != (server.tls_keyfile is None):
        raise RemoteConfigError("server: tls_certfile and tls_keyfile go together")
    from praxis.host.config import HostConfigError, _sandbox, is_loopback
    try:
        sandbox = _sandbox(data.get("sandbox", {}))
    except HostConfigError as exc:
        raise RemoteConfigError(str(exc)) from None
    if server.tls_certfile is None and not is_loopback(server.host):
        raise RemoteConfigError("server.host: a non-loopback worker requires TLS")
    reg_tls = {k: _optional_path(k, data.get(k)) for k in ("registry_ca_file", "registry_client_certfile", "registry_client_keyfile")}
    return WorkerConfig(wid, data_dir, reg_url, token_env, dispatch, tuple(sorted(executors.items())), capacity, float(beat), server, **reg_tls, lease=lease, sandbox=sandbox)


def load_worker_config(path: Path) -> WorkerConfig:
    try:
        return parse_worker_config(tomllib.loads(path.read_text()))
    except (OSError, tomllib.TOMLDecodeError) as exc:
        raise RemoteConfigError(f"{path}: {exc}") from None


class HostWorker:
    def __init__(self, config: WorkerConfig, environ: Mapping[str, str], registry: JSONTransport | None = None):
        self.config = config
        token = environ.get(config.registration_token_env, "")
        if len(token) < 32:
            raise RemoteConfigError(f"{config.registration_token_env}: a registration token of at least 32 characters is required")
        if registry is None:
            ctx = _client_ssl(config.registry_ca_file, config.registry_client_certfile, config.registry_client_keyfile) if config.registry_url.startswith("https://") else None
            registry = HTTPTransport(
                config.registry_url, headers={"Authorization": "Bearer " + token}, ssl_context=ctx, max_bytes=16 * 1024 * 1024,
            )
        self.registry = registry
        self.redaction = RedactionPolicy()
        self.redaction.register(token)
        self.incarnation = uuid.uuid4().hex
        self.sequence = 0
        self.worker: Worker | None = None
        self.node: WorkerNode | None = None
        self.leases: LeaseWorker | None = None
        self.revoked = False
        self._task: asyncio.Task[None] | None = None
        root = Path(config.data_dir)
        root.mkdir(mode=0o700, parents=True, exist_ok=True)
        self.workspaces = LocalWorkspaces(root / "workspaces")
        self.executors: dict[str, Executor] = {
            name: LocalProcessExecutor(self.workspaces, limits=config.sandbox) if kind == "local"
            else career_executor(self.workspaces, config.sandbox) if kind == "career" else FakeExecutor()
            for name, kind in config.executors
        }

    @property
    def state_file(self) -> Path:
        return Path(self.config.data_dir) / "generation.json"

    def _authenticate(self, credential: str) -> bool:
        if self.revoked:
            return False
        digest = _digest(credential)
        return digest is not None and hmac.compare_digest(digest, self.config.dispatch_token_sha256)

    async def register(self) -> Worker:
        prev = json.loads(self.state_file.read_text()) if self.state_file.exists() else None
        body: dict[str, Any] = {
            "operation": "register", "worker_id": self.config.worker_id,
            "incarnation": self.incarnation, "protocol_version": 1,
        }
        if prev is not None and prev.get("worker_id") == self.config.worker_id:
            body["replace_generation"] = prev["generation"]
        reply = await self.registry.request("POST", "/v1/worker", body)
        worker = Worker(**reply["worker"])
        if worker.worker_id != self.config.worker_id or worker.incarnation != self.incarnation:
            raise RemoteConfigError("registry_identity_mismatch")
        self.state_file.write_text(json.dumps({"worker_id": worker.worker_id, "generation": worker.generation}))
        self.worker = worker
        # A connection nobody can journal is not made: an older host leaves the sandbox without a way out.
        local = [e for e in self.executors.values() if isinstance(e, LocalProcessExecutor) and not isinstance(e, CareerExecutor)]
        egress = DispatchedEgress(self._report_egress) if local and "egress" in await self._host_features() else None
        for executor in local:
            executor.egress = egress
        self.node = WorkerNode(worker, SQLiteStore(Path(self.config.data_dir) / "worker.db"), self.workspaces, self.executors, self._authenticate)
        return worker

    async def _host_features(self) -> frozenset[str]:
        try:
            reply = await self.registry.request("POST", "/v1/worker", {"operation": "features"})
        except TransportError as exc:
            if exc.status is None:
                raise
            return frozenset()  # a host from before this question
        return frozenset(f for f in reply.get("features", ()) if isinstance(f, str))

    def _report_egress(self, attempt_id: str, entry: dict[str, Any]) -> None:
        if self.leases is not None:
            self.leases.report_egress(attempt_id, entry)
        elif self.node is not None:
            self.node.report_egress(attempt_id, entry)

    def capabilities(self) -> WorkerCapabilities:
        return WorkerCapabilities(
            tuple(executor_features(n, e) for n, e in self.executors.items()),
            frozenset({"local"}),
            # A worker that leases takes work itself; capacity 0 keeps the host from dispatching to it.
            0 if self.revoked or self.config.lease else self.config.capacity,
        )

    async def run_leases(self) -> None:
        """Take work in ``capacity`` slots until the registry has replaced this worker."""
        if self.worker is None:
            raise RuntimeError("worker_not_registered")
        runner = self.leases = LeaseWorker(self.worker, self.registry, self.workspaces, self.executors)

        async def slot() -> None:
            while not self.revoked:
                try:
                    worked = await runner.run_once()
                except TransportError as exc:
                    self.revoked = self.revoked or exc.status in (403, 409)
                    worked = None
                except (OSError, ValueError, KeyError):
                    logger.exception("a lease failed on this worker")
                    worked = None
                if worked is None:
                    await asyncio.sleep(LEASE_POLL_SECONDS)

        await asyncio.gather(*(slot() for _ in range(self.config.capacity)))

    async def heartbeat(self) -> bool:
        if self.worker is None:
            raise RuntimeError("worker_not_registered")
        if self.revoked:
            return False
        self.sequence += 1
        try:
            await self.registry.request("POST", "/v1/worker", {
                "operation": "heartbeat", "worker_id": self.worker.worker_id, "generation": self.worker.generation,
                "sequence": self.sequence, "capabilities": json.loads(self.capabilities().to_json()),
            })
        except TransportError as exc:
            if exc.status in (403, 409):
                self.revoked = True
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
        if self.node is not None:
            self.node.store.close()

    def app(self) -> WorkerApplication:
        if self.node is None:
            raise RuntimeError("worker_not_registered")
        return WorkerApplication(self.node)


def executor_features(name: str, executor: Executor) -> ExecutorFeatures:
    return ExecutorFeatures(name, executor.descriptor.features)
