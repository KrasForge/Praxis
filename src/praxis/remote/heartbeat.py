from collections.abc import Callable
from dataclasses import asdict, dataclass
import json
import math
import time
from typing import Any, Protocol

from praxis._shared import dump_json, ensure_int, utc_now
from praxis.compatibility import negotiate
from praxis.executors.features import ExecutorFeatures
from praxis.quota.status import check_status
from praxis.remote.workers import WorkerError, WorkerRegistry

_FEATURES = frozenset({"dispatch", "events", "results", "cancel", "reconnect", "checkpoint", "verdict", "lease", "egress", "quota"})
_QUOTA_FRESH_S = 900.0


@dataclass(frozen=True)
class WorkerCapabilities:
    executors: tuple[ExecutorFeatures, ...]
    workspaces: frozenset[str]
    capacity: int
    locality: str = ""
    features: frozenset[str] = frozenset({"dispatch", "events", "results"})
    version: int = 1

    def __post_init__(self) -> None:
        if not isinstance(self.executors, tuple) or not self.executors or any(not isinstance(e, ExecutorFeatures) for e in self.executors):
            raise WorkerError("invalid_worker_executors")
        if len({e.name for e in self.executors}) != len(self.executors):
            raise WorkerError("duplicate_worker_executor")
        if not isinstance(self.workspaces, frozenset) or not self.workspaces or any(not isinstance(w, str) or not w for w in self.workspaces):
            raise WorkerError("invalid_worker_workspaces")
        ensure_int(self.capacity, "invalid_worker_capacity_version", minimum=0, err=WorkerError)
        ensure_int(self.version, "invalid_worker_capacity_version", minimum=1, err=WorkerError)
        if not isinstance(self.locality, str) or not isinstance(self.features, frozenset) or not self.features <= _FEATURES:
            raise WorkerError("invalid_worker_features")

    def to_json(self) -> str:
        return dump_json(
            {
                "executors": [json.loads(e.to_json()) for e in self.executors],
                "workspaces": sorted(self.workspaces),
                "capacity": self.capacity,
                "locality": self.locality,
                "features": sorted(self.features),
                "version": self.version,
            }
        )

    @classmethod
    def from_json(cls, raw: str) -> "WorkerCapabilities":
        try:
            data = json.loads(raw)
            if not isinstance(data, dict) or any(not isinstance(data.get(k), list) for k in ("executors", "workspaces", "features")):
                raise ValueError("capability arrays required")
            data["executors"] = tuple(ExecutorFeatures.from_json(json.dumps(e)) for e in data["executors"])
            data["workspaces"] = frozenset(data["workspaces"])
            data["features"] = frozenset(data["features"])
            return cls(**data)
        except (ValueError, TypeError, KeyError) as exc:
            raise WorkerError("invalid_worker_capabilities") from exc


class Heartbeats:
    def __init__(self, registry: WorkerRegistry, *, ttl_seconds: float = 30, clock: Callable[[], float] = time.time):
        if type(ttl_seconds) not in (int, float) or not math.isfinite(ttl_seconds) or ttl_seconds <= 0:
            raise WorkerError("invalid_heartbeat_ttl")
        self.registry = registry
        self.clock = clock
        self.ttl = ttl_seconds
        self.quota: dict[str, tuple[float, dict[str, Any]]] = {}  # worker -> when, its subscription pools
        with registry.store._transaction() as conn:
            conn.execute(
                "CREATE TABLE IF NOT EXISTS worker_status "
                "(worker_id TEXT PRIMARY KEY, generation INTEGER, sequence INTEGER, seen REAL, capabilities TEXT)"
            )

    def _admit(self, worker_id: str, generation: int, credential: str) -> None:
        worker = self.registry.load(worker_id)
        try:
            authorized = self.registry.authenticate(credential, worker_id) == worker.principal
        except Exception:
            authorized = False
        if not authorized:
            raise WorkerError("worker_unauthorized")
        if type(generation) is not int or generation != worker.generation:
            raise WorkerError("stale_worker_generation")

    def report_quota(self, worker_id: str, generation: int, status: Any, credential: str) -> None:
        self._admit(worker_id, generation, credential)
        self.quota[worker_id] = (self.clock(), check_status(status))

    def quota_status(self) -> dict[str, Any] | None:
        """The newest report. The pools belong to one subscription, whichever worker looked last."""
        fresh = [entry for entry in self.quota.values() if 0 <= self.clock() - entry[0] < _QUOTA_FRESH_S]
        return max(fresh, key=lambda entry: entry[0])[1] if fresh else None

    def heartbeat(
        self,
        worker_id: str,
        generation: int,
        sequence: int,
        capabilities: WorkerCapabilities,
        credential: str,
    ) -> None:
        self._admit(worker_id, generation, credential)
        ensure_int(sequence, "invalid_heartbeat_sequence", minimum=1, err=WorkerError)
        raw = capabilities.to_json()
        with self.registry.store._transaction() as conn:
            conn.execute("BEGIN IMMEDIATE")
            if self.registry.load(worker_id).generation != generation:
                raise WorkerError("stale_worker_generation")
            prev = conn.execute("SELECT generation,sequence,capabilities FROM worker_status WHERE worker_id=?", (worker_id,)).fetchone()
            if prev is not None and prev[0] == generation:
                if sequence <= prev[1]:
                    raise WorkerError("replayed_heartbeat")
                old = WorkerCapabilities.from_json(prev[2])
                if capabilities.version < old.version or (raw != prev[2] and capabilities.version == old.version):
                    raise WorkerError("stale_capability_version")
            conn.execute(
                "INSERT INTO worker_status VALUES(?,?,?,?,?) ON CONFLICT(worker_id) DO UPDATE SET "
                "generation=excluded.generation,sequence=excluded.sequence,seen=excluded.seen,capabilities=excluded.capabilities",
                (worker_id, generation, sequence, self.clock(), raw),
            )
            payload = json.dumps({"generation": generation, "sequence": sequence, "capabilities": json.loads(raw)})
            conn.execute(
                "INSERT INTO worker_events(worker_id,type,timestamp,payload) VALUES(?,?,?,?)",
                (worker_id, "worker.heartbeat", utc_now(), payload),
            )

    def available(self, *, include_saturated: bool = False) -> dict[str, WorkerCapabilities]:
        result: dict[str, WorkerCapabilities] = {}
        with self.registry.store._transaction() as conn:
            rows = conn.execute("SELECT worker_id,generation,seen,capabilities FROM worker_status").fetchall()
        for wid, gen, seen, raw in rows:
            if 0 <= self.clock() - seen < self.ttl and self.registry.load(wid).generation == gen:
                caps = WorkerCapabilities.from_json(raw)
                if include_saturated or caps.capacity > 0:
                    result[wid] = caps
        return result


_REGISTRY_FIELDS: dict[str, frozenset[str]] = {
    "register": frozenset({"operation", "worker_id", "incarnation", "protocol_version", "protocol_versions", "replace_generation"}),
    "heartbeat": frozenset({"operation", "worker_id", "generation", "sequence", "capabilities"}),
    "features": frozenset({"operation"}),
    "quota": frozenset({"operation", "worker_id", "generation", "status"}),
}


class LeaseRPC(Protocol):
    async def rpc(self, data: dict[str, Any], credential: str) -> dict[str, Any]: ...


class RegistryRPC:
    leases: LeaseRPC | None = None
    lease_fields: dict[str, frozenset[str]] = {}

    def __init__(self, heartbeats: Heartbeats, leases: LeaseRPC | None = None, lease_fields: dict[str, frozenset[str]] | None = None):
        self.heartbeats = heartbeats
        self.leases, self.lease_fields = leases, lease_fields or {}

    async def rpc(self, data: dict[str, Any], credential: str) -> dict[str, Any]:
        op = data.get("operation")
        allowed = {**self.lease_fields, **_REGISTRY_FIELDS}.get(op) if isinstance(op, str) else None
        if allowed is not None and set(data) - allowed:
            raise ValueError("unknown_worker_field")
        if op == "register":
            ver = negotiate("worker", data["protocol_versions"]) if "protocol_versions" in data else data["protocol_version"]
            worker = self.heartbeats.registry.register(
                data["worker_id"], data["incarnation"], ver, credential, replace_generation=data.get("replace_generation")
            )
            return {"worker": asdict(worker)}
        if op == "features":  # what a worker may advertise here: an unknown feature fails its heartbeat
            return {"features": sorted(_FEATURES)}
        if op == "heartbeat":
            caps = WorkerCapabilities.from_json(json.dumps(data["capabilities"]))
            self.heartbeats.heartbeat(data["worker_id"], data["generation"], data["sequence"], caps, credential)
            return {"accepted": True}
        if op == "quota":
            self.heartbeats.report_quota(data["worker_id"], data["generation"], data["status"], credential)
            return {"accepted": True}
        if self.leases is not None and op in self.lease_fields:
            return await self.leases.rpc(data, credential)
        raise WorkerError("unsupported_registry_operation")
