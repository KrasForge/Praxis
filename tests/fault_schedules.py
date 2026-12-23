"""Seeded schedules of partitions, crashes and torn writes against the real kernel, store and leases.

One schedule: a controller, three workers and a reader of the event stream. The seed decides every step. A crash
copies the database files as they are at that moment, also in the middle of a transaction, appends a torn frame to
the write-ahead log and starts a new controller on the copy. Only the clock and the network are simulated.
"""

import asyncio
import json
from pathlib import Path
import random
import shutil

from praxis.kernel.authority import Authority
from praxis.kernel.capabilities import Resource
from praxis.kernel.retry import RetryError, RetryPolicy
from praxis.kernel.runtime import Kernel
from praxis.kernel.spec import ProcessSpec
from praxis.remote.bundle import WorkspaceBundle
from praxis.remote.heartbeat import Heartbeats
from praxis.remote.leases import LeaseExecutor, LeaseService
from praxis.remote.workers import WorkerError, WorkerRegistry
from praxis.storage.sqlite import SQLiteStore
from praxis.workspaces.local import LocalWorkspaces
from praxis.workspaces.transaction import CanonicalDirectory

TTL = 10.0
WORKERS = ("w0", "w1", "w2")


class Crash(BaseException):
    pass


class Schedule:
    def __init__(self, root: Path, seed: int):
        self.root, self.rng, self.now, self.boots = root, random.Random(seed), 0.0, 0
        self.accepted: dict[str, str] = {}      # process -> text of the completion the controller confirmed
        self.stale = 0
        self.held: list[tuple[str, dict, dict]] = []
        self.seen: list[tuple[int, str]] = []
        self.sent: dict[tuple[str, int], str] = {}
        self.pids: list[str] = []
        self.counts = {"crash": 0, "torn": 0, "lost": 0, "stale": 0}
        self.hand = LocalWorkspaces(root / "hand")
        self.armed: str | None = None

    # -- the controller -----------------------------------------------------------------------------------------
    def boot(self) -> None:
        self.db = self.root / f"db{self.boots}"
        self.boots += 1
        self.db.mkdir(exist_ok=True)
        self.store = SQLiteStore(self.db / "runtime.db")
        # The simulated power loss is a file copy, which needs no fsync to be exact.
        self.store.connection.execute("PRAGMA synchronous=OFF")
        self.kernel = Kernel(self.store, LocalWorkspaces(self.root / "ws"), {}, authority=Authority(execution_defaults=frozenset({"pool"})))
        self.kernel.recover_records()
        registry = WorkerRegistry(self.store, lambda credential, worker: f"worker:{worker}" if credential == worker else None)
        self.leases = LeaseService(self.kernel, Heartbeats(registry), TTL, clock=lambda: self.now)
        self.kernel.executors["pool"] = LeaseExecutor("pool", self.leases)
        for name in WORKERS:
            registry.register(name, name, 1, name)
        self.leases.recover()
        self.arm()

    def arm(self) -> None:
        """Let a crash strike right before an event is journaled: in a transaction, or after a publication."""
        append = self.kernel.events.append

        def dying(event):
            if self.armed == event.type:
                self.armed = None
                raise Crash
            append(event)
        self.kernel.events.append = dying
        original = self.leases._event

        def in_transaction(pid, kind, payload):
            if self.armed == kind:
                self.armed = None
                self.snapshot()  # the generation is written, its transaction still open
                raise Crash
            original(pid, kind, payload)
        self.leases._event = in_transaction
        self.copied = False

    def snapshot(self) -> None:
        target = self.root / f"db{self.boots}"
        shutil.copytree(self.db, target, ignore=shutil.ignore_patterns("*-shm"))
        self.copied = True
        wal = target / "runtime.db-wal"
        if wal.exists() and self.rng.random() < 0.7:
            size = wal.stat().st_size
            if size > 32:
                start, length = self.rng.randrange(32, size), self.rng.randrange(1, 9000)
                torn = wal.read_bytes()[start:start + length] if self.rng.random() < 0.5 else self.rng.randbytes(length)
                with wal.open("ab") as handle:
                    handle.write(torn)
                self.counts["torn"] += 1

    async def crash(self) -> None:
        self.counts["crash"] += 1
        if not self.copied:
            self.snapshot()
        tasks = [t for t in self.kernel.tasks.values() if not t.done()]
        for task in tasks:
            task.cancel()
        self.kernel.events.append = lambda event: None  # what dies now writes nothing any more
        self.store.close()
        await asyncio.gather(*self.kernel.tasks.values(), return_exceptions=True)
        shutil.rmtree(self.db)
        self.boot()
        for pid in self.pids:
            if self.kernel.processes[pid].state.value == "pending":
                self.grant(pid)
                self.kernel.start(pid)

    # -- the steps ----------------------------------------------------------------------------------------------
    def grant(self, pid: str) -> None:
        held = self.kernel.authority
        if not held.authorize(pid, Resource.WORKSPACE, "commit", pid).allowed:
            held.issue(pid, Resource.WORKSPACE, frozenset({"commit"}), pid)
            held.issue(pid, Resource.FILESYSTEM, frozenset({"read", "write"}), str(self.root / "canonical" / str(self.pids.index(pid))))

    def submit(self) -> None:
        spec = ProcessSpec("t", "pool", contract={"required_outputs": ["output"]})
        pid = self.kernel.create(spec, canonical=CanonicalDirectory(self.root / "canonical" / str(len(self.pids)))).process_id
        self.pids.append(pid)
        self.grant(pid)
        self.kernel.start(pid)

    async def rpc(self, worker: str, operation: str, **fields):
        """``None``: the network lost the request, or the answer after the controller had acted."""
        lost = self.rng.random()
        if lost < 0.12:
            self.counts["lost"] += 1
            return None
        body = {"operation": operation, "worker_id": worker, "worker_generation": 1, **fields}
        answer = await self.leases.rpc(body, worker)
        if lost < 0.24:
            self.counts["lost"] += 1
            return None
        return answer

    async def claim(self) -> None:
        worker = self.rng.choice(WORKERS)
        answer = await self.rpc(worker, "claim", executors=["pool"])
        if answer and answer["lease"]:
            lease = answer["lease"]
            text = f"{lease['process_id']}:{lease['generation']}:{lease['attempt_id']}"
            handle = self.hand.create(lease["process_id"])
            path = self.hand.path_for(handle, lease["process_id"])
            (path / "output").write_text(text)
            bundle = json.loads(WorkspaceBundle.capture(self.hand, handle).to_json())
            self.held.append((worker, lease, {"outcome": {"status": "completed", "reason": "ok"}, "workspace": bundle, "text": text}))

    async def settle(self, operation: str) -> None:
        if not self.held:
            return
        index = self.rng.randrange(len(self.held))
        worker, lease, result = self.held[index]
        pid, generation = lease["process_id"], lease["generation"]
        fields = {} if operation == "renew" else {"result": {k: v for k, v in result.items() if k != "text"}}
        current = self.leases.ledger.current(pid)
        valid = current is not None and current.generation == generation and current.attempt_id == lease["attempt_id"]
        try:
            answer = await self.rpc(worker, operation, process_id=pid, generation=generation, **fields)
        except WorkerError as exc:
            assert exc.code == "stale_generation"
            self.counts["stale"] += 1
            self.held.pop(index)
            return
        if answer is not None:
            assert valid, "a superseded generation was accepted"
            if operation == "complete":
                self.held.pop(index)

    async def retry(self) -> None:
        failed = [p for p in self.pids if self.kernel.processes[p].state.value == "failed"]
        if failed:
            pid = self.rng.choice(failed)
            self.grant(pid)
            try:
                await self.kernel.retry(pid, RetryPolicy(1000))
            except RetryError:
                pass

    def read(self) -> None:
        """The reader goes on from its last cursor, whichever controller answers."""
        after = self.seen[-1][0] if self.seen else 0
        self.seen += [(e.cursor, e.event.event_id) for e in self.store.read_events(after=after)]

    # -- what must hold -----------------------------------------------------------------------------------------
    def check(self) -> None:
        events = self.store.read_events()
        assert self.store.connection.execute("PRAGMA integrity_check").fetchone() == ("ok",)
        committed: dict[str, int] = {}
        completed: dict[str, list[int]] = {}
        for entry in events:
            if entry.event.type == "workspace.committed":
                committed[entry.event.process_id] = committed.get(entry.event.process_id, 0) + 1
            elif entry.event.type == "lease.completed":
                completed.setdefault(entry.event.process_id, []).append(entry.event.payload["generation"])
        for number, pid in enumerate(self.pids):
            root = self.root / "canonical" / str(number)
            versions = [v for v in (root / "versions").iterdir() if (v / "commit.json").exists()]
            assert len(versions) <= 1 and committed.get(pid, 0) == len(versions), "split-brain: more than one publication"
            if self.kernel.processes[pid].state.value == "completed":
                assert len(versions) == 1
            if versions:
                owner, generation, _ = (versions[0] / "tree" / "output").read_text().split(":")
                assert owner == pid and int(generation) == completed[pid][-1], "published by a generation that was not accepted"
            rows = self.store.connection.execute(
                "SELECT generation, state FROM process_generations WHERE process_id=? ORDER BY generation", (pid,)).fetchall()
            assert [g for g, _ in rows] == list(range(1, len(rows) + 1)) and sum(s != "tombstoned" for _, s in rows) <= 1
        self.read()
        assert self.seen == [(e.cursor, e.event.event_id) for e in events], "the reader lost, repeated or reordered an event"

    async def run(self, steps: int = 24) -> dict[str, int]:
        self.boot()
        self.submit()
        for _ in range(steps):
            step = self.rng.choices(
                ("claim", "complete", "renew", "wait", "crash", "arm", "retry", "submit", "read"), (6, 5, 2, 3, 1, 2, 2, 1, 2))[0]
            try:
                if step == "claim":
                    await self.claim()
                elif step in ("complete", "renew"):
                    await self.settle(step)
                elif step == "wait":
                    self.now += self.rng.choice((1.0, TTL / 2, TTL + 1))
                elif step == "crash":
                    raise Crash
                elif step == "arm":
                    self.armed = self.rng.choice(("lease.claimed", "lease.completed", "workspace.committed", "contract.evaluated"))
                elif step == "retry":
                    await self.retry()
                elif step == "submit" and len(self.pids) < 3:
                    self.submit()
                elif step == "read":
                    self.read()
                for _ in range(12):
                    await asyncio.sleep(0)
                if any(t.done() and not t.cancelled() and isinstance(t.exception(), Crash) for t in self.kernel.tasks.values()):
                    raise Crash
            except Crash:
                await self.crash()
        self.check()
        await self.crash()
        self.check()
        for task in self.kernel.tasks.values():
            task.cancel()
        await asyncio.gather(*self.kernel.tasks.values(), return_exceptions=True)
        self.store.close()
        return self.counts


def run_schedules(root: Path, seeds) -> dict[str, int]:
    total: dict[str, int] = {}
    for seed in seeds:
        folder = root / str(seed)
        folder.mkdir()
        try:
            counts = asyncio.run(Schedule(folder, seed).run())
        except BaseException as exc:
            raise AssertionError(f"schedule {seed}: {exc!r}") from exc
        shutil.rmtree(folder)
        for key, value in counts.items():
            total[key] = total.get(key, 0) + value
    return total
