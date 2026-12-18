from collections.abc import Callable
from dataclasses import dataclass
import json
from typing import Any

from praxis._shared import dump_json, ensure_int, ensure_v1, utc_now
from praxis.storage.sqlite import SQLiteStore


class WorkerError(ValueError):
    def __init__(self, code: str):
        self.code = code
        super().__init__(code)


@dataclass(frozen=True)
class Worker:
    worker_id: str
    principal: str
    incarnation: str
    generation: int = 1
    protocol_version: int = 1

    def __post_init__(self) -> None:
        if any(not isinstance(v, str) or not v.strip() or len(v) > 200 for v in (self.worker_id, self.principal, self.incarnation)):
            raise WorkerError("invalid_worker_identity")
        ensure_int(self.generation, "invalid_worker_generation", minimum=1, err=WorkerError)
        ensure_v1(self.protocol_version, "incompatible_worker_protocol", err=WorkerError)

    def to_json(self) -> str:
        return dump_json(self)

    @classmethod
    def from_json(cls, raw: str) -> "Worker":
        try:
            return cls(**json.loads(raw))
        except (ValueError, TypeError) as exc:
            raise WorkerError("invalid_worker_record") from exc


class WorkerRegistry:
    def __init__(self, store: SQLiteStore, authenticate: Callable[[str, str], str | None]):
        self.store = store
        self.authenticate = authenticate
        with store._transaction() as conn:
            conn.execute("CREATE TABLE IF NOT EXISTS workers (id TEXT PRIMARY KEY, generation INTEGER, body TEXT)")
            conn.execute(
                "CREATE TABLE IF NOT EXISTS worker_events "
                "(cursor INTEGER PRIMARY KEY AUTOINCREMENT, worker_id TEXT, type TEXT, timestamp TEXT, payload TEXT)"
            )

    def register(
        self,
        worker_id: str,
        incarnation: str,
        protocol_version: int,
        credential: str,
        *,
        replace_generation: int | None = None,
    ) -> Worker:
        try:
            principal = self.authenticate(credential, worker_id)
        except Exception:
            principal = None
        if not principal:
            raise WorkerError("worker_unauthorized")
        worker = Worker(worker_id, principal, incarnation, protocol_version=protocol_version)
        with self.store._transaction() as conn:
            conn.execute("BEGIN IMMEDIATE")
            row = conn.execute("SELECT body FROM workers WHERE id=?", (worker_id,)).fetchone()
            if row is not None:
                prev = Worker.from_json(row[0])
                if prev.principal != principal:
                    raise WorkerError("worker_owner_mismatch")
                if prev.incarnation == incarnation and prev.protocol_version == protocol_version:
                    return prev
                if type(replace_generation) is not int or replace_generation != prev.generation:
                    raise WorkerError("worker_identity_conflict")
                worker = Worker(worker_id, principal, incarnation, prev.generation + 1, protocol_version)
            elif replace_generation is not None:
                raise WorkerError("worker_not_found")
            body = worker.to_json()
            conn.execute(
                "INSERT INTO workers VALUES(?,?,?) "
                "ON CONFLICT(id) DO UPDATE SET generation=excluded.generation,body=excluded.body",
                (worker_id, worker.generation, body),
            )
            conn.execute(
                "INSERT INTO worker_events(worker_id,type,timestamp,payload) VALUES(?,?,?,?)",
                (worker_id, "worker.registered", utc_now(), body),
            )
        return worker

    def load(self, worker_id: str) -> Worker:
        with self.store._transaction() as conn:
            row = conn.execute("SELECT body FROM workers WHERE id=?", (worker_id,)).fetchone()
        if row is None:
            raise WorkerError("worker_not_found")
        worker = Worker.from_json(row[0])
        if worker.worker_id != worker_id:
            raise WorkerError("worker_identity_corrupt")
        return worker

    def events(self, worker_id: str) -> tuple[dict[str, Any], ...]:
        with self.store._transaction() as conn:
            rows = conn.execute(
                "SELECT cursor,type,timestamp,payload FROM worker_events WHERE worker_id=? ORDER BY cursor",
                (worker_id,),
            ).fetchall()
        return tuple({"cursor": c, "type": t, "timestamp": ts, "payload": json.loads(raw)} for c, t, ts, raw in rows)
