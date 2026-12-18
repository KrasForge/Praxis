import asyncio
from collections.abc import Callable
from dataclasses import asdict, dataclass
import logging
import time
from typing import Any

from praxis.kernel.authority import Authority
from praxis.kernel.capabilities import Resource
from praxis.kernel.events import Event
from praxis.kernel.results import ProcessResult
from praxis.kernel.runtime import Kernel
from praxis.knowledge.policy import PublicationService
from praxis.knowledge.publication import PublicationResult
from praxis.storage.sqlite import SQLiteStore

TARGET = "noesis"
logger = logging.getLogger("praxis.host.publication")


@dataclass(frozen=True)
class Publisher:
    kernel: Kernel
    store: SQLiteStore
    authority: Authority
    service: PublicationService

    def grant(self, process_id: str) -> None:
        if not self.authorize(process_id):
            self.authority.issue(process_id, Resource.EFFECT, frozenset({"apply"}), TARGET)

    def authorize(self, process_id: str) -> bool:
        return self.authority.authorize(process_id, Resource.EFFECT, "apply", TARGET).allowed

    async def publish(self, process_id: str) -> PublicationResult:
        # Publish the result frozen in the journal when the process settled. The live
        # kernel.result() changes as effects move later, which would break idempotent replays.
        attempt_id = self.kernel.processes[process_id].attempt_id
        history = tuple(entry.event for entry in self.store.read_events(process_id))
        end: int | None = None
        result: ProcessResult | None = None
        for index, event in enumerate(history):
            if event.type != "process.result":
                continue
            try:
                candidate = ProcessResult.from_json(event.payload["result"])
            except (KeyError, TypeError, ValueError):
                continue
            if candidate.attempt_id == attempt_id:
                end, result = index, candidate
        if result is None or end is None:
            return PublicationResult("rejected", "publication_stale_result")
        return await self.service.publish(result, history[:end + 1])

    async def request(self, process_id: str, actor: str) -> PublicationResult:
        process = self.kernel.processes[process_id]
        self.kernel.events.append(Event(
            process_id, "host.publication_requested",
            {"actor": actor, "target": TARGET, "attempt_id": process.attempt_id},
            parent_id=process.parent_id,
        ))
        self.grant(process_id)
        return await self.publish(process_id)


class PublicationWorker:
    def __init__(
        self,
        publisher: Publisher,
        *,
        interval: float = 1.0,
        max_backoff: float = 300.0,
        clock: Callable[[], float] = time.time,
        max_attempts: int = 8,
    ):
        if type(max_attempts) is not int or max_attempts < 1:
            raise ValueError("max_attempts must be a positive integer")
        self.max_attempts, self.publisher = max_attempts, publisher
        self.interval, self.max_backoff, self._now = interval, max_backoff, clock
        self._stopping = asyncio.Event()
        with publisher.store._transaction() as conn:
            conn.execute("CREATE TABLE IF NOT EXISTS host_publication_cursor (name TEXT PRIMARY KEY, cursor INTEGER NOT NULL)")
            conn.execute(
                "CREATE TABLE IF NOT EXISTS host_publication_queue "
                "(process_id TEXT NOT NULL, attempt_id TEXT NOT NULL, attempts INTEGER NOT NULL, due REAL NOT NULL, "
                "PRIMARY KEY(process_id, attempt_id))"
            )
            conn.execute(
                "CREATE TABLE IF NOT EXISTS host_publication_dead_letter "
                "(process_id TEXT NOT NULL, attempt_id TEXT NOT NULL, attempts INTEGER NOT NULL, reason TEXT NOT NULL, "
                "at REAL NOT NULL, PRIMARY KEY(process_id, attempt_id))"
            )

    def cursor(self) -> int:
        with self.publisher.store._transaction() as conn:
            row = conn.execute("SELECT cursor FROM host_publication_cursor WHERE name='noesis'").fetchone()
        return 0 if row is None else int(row[0])

    def pending(self) -> tuple[tuple[str, str, int], ...]:
        with self.publisher.store._transaction() as conn:
            rows = conn.execute(
                "SELECT process_id, attempt_id, attempts FROM host_publication_queue ORDER BY due, process_id"
            ).fetchall()
        return tuple((str(r[0]), str(r[1]), int(r[2])) for r in rows)

    def scan(self) -> int:
        entries = self.publisher.store.read_events(after=self.cursor())
        if not entries:
            return 0
        queued = []
        for entry in entries:
            if entry.event.type == "process.result":
                res = ProcessResult.from_json(entry.event.payload["result"])
                if self.publisher.authorize(res.process_id):
                    queued.append((res.process_id, res.attempt_id))
        with self.publisher.store._transaction() as conn:
            conn.execute("BEGIN IMMEDIATE")
            conn.executemany("INSERT OR IGNORE INTO host_publication_queue VALUES (?,?,0,?)", [(p, a, self._now()) for p, a in queued])
            conn.execute(
                "INSERT INTO host_publication_cursor VALUES ('noesis', ?) ON CONFLICT(name) DO UPDATE SET cursor=excluded.cursor",
                (entries[-1].cursor,),
            )
        return len(queued)

    async def drain(self) -> list[tuple[str, PublicationResult]]:
        with self.publisher.store._transaction() as conn:
            due = conn.execute(
                "SELECT process_id, attempt_id, attempts FROM host_publication_queue WHERE due <= ? ORDER BY due, process_id",
                (self._now(),),
            ).fetchall()
        done = []
        for pid, aid, attempts in due:
            proc = self.publisher.kernel.processes.get(pid)
            if proc is None or proc.attempt_id != aid:
                self._forget(pid, aid)
                continue
            receipt = await self.publisher.publish(pid)
            done.append((pid, receipt))
            if receipt.status == "unavailable" and receipt.reason != "publication_in_progress":
                if attempts + 1 >= self.max_attempts:
                    self._dead_letter(pid, aid, attempts + 1, receipt.reason)
                else:
                    delay = min(self.max_backoff, self.interval * 2 ** attempts)
                    self._journal(pid, "knowledge.publication_retry", {
                        "attempt_id": aid, "reason": receipt.reason, "retry": attempts + 1, "delay_seconds": delay,
                    })
                    with self.publisher.store._transaction() as conn:
                        conn.execute(
                            "UPDATE host_publication_queue SET attempts=?, due=? WHERE process_id=? AND attempt_id=?",
                            (attempts + 1, self._now() + delay, pid, aid),
                        )
                    logger.warning("noesis publication unavailable for %s (%s); retry %d in %.0fs", pid, receipt.reason, attempts + 1, delay)
                continue
            if receipt.reason == "publication_in_progress":
                logger.error("noesis publication for %s needs operator reconciliation", pid)
            elif receipt.status == "rejected":
                logger.log(
                    logging.INFO if receipt.reason == "publication_ineligible" else logging.WARNING,
                    "noesis publication for %s rejected (%s)", pid, receipt.reason,
                )
            self._forget(pid, aid)
        return done

    async def run_once(self) -> list[tuple[str, PublicationResult]]:
        self.scan()
        return await self.drain()

    async def run(self) -> None:
        while not self._stopping.is_set():
            try:
                await self.run_once()
            except Exception:
                logger.exception("publication worker iteration failed")
            try:
                await asyncio.wait_for(self._stopping.wait(), self.interval)
            except TimeoutError:
                pass

    def stop(self) -> None:
        self._stopping.set()

    def dead_letters(self) -> tuple[tuple[str, str, int, str], ...]:
        with self.publisher.store._transaction() as conn:
            rows = conn.execute(
                "SELECT process_id, attempt_id, attempts, reason FROM host_publication_dead_letter ORDER BY at, process_id"
            ).fetchall()
        return tuple((str(r[0]), str(r[1]), int(r[2]), str(r[3])) for r in rows)

    def _journal(self, process_id: str, kind: str, payload: dict[str, Any]) -> None:
        proc = self.publisher.kernel.processes.get(process_id)
        self.publisher.kernel.events.append(Event(process_id, kind, payload, parent_id=None if proc is None else proc.parent_id))

    def _dead_letter(self, process_id: str, attempt_id: str, attempts: int, reason: str) -> None:
        with self.publisher.store._transaction() as conn:
            conn.execute("BEGIN IMMEDIATE")
            conn.execute("INSERT OR REPLACE INTO host_publication_dead_letter VALUES (?,?,?,?,?)", (process_id, attempt_id, attempts, reason, self._now()))
            conn.execute("DELETE FROM host_publication_queue WHERE process_id=? AND attempt_id=?", (process_id, attempt_id))
        self._journal(process_id, "knowledge.publication_dead_lettered", {"attempt_id": attempt_id, "reason": reason, "attempts": attempts})
        logger.error("noesis publication for %s dead-lettered after %d attempts (%s)", process_id, attempts, reason)

    def _forget(self, process_id: str, attempt_id: str) -> None:
        with self.publisher.store._transaction() as conn:
            conn.execute("DELETE FROM host_publication_queue WHERE process_id=? AND attempt_id=?", (process_id, attempt_id))


def result_payload(receipt: PublicationResult) -> dict[str, Any]:
    return asdict(receipt)
