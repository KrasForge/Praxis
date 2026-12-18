import asyncio
import sqlite3

from praxis.api.service import ControlPlane
from praxis.executors.fake import FakeExecutor
from praxis.kernel.authority import Authority
from praxis.kernel.effect_service import EffectService
from praxis.kernel.runtime import Kernel
from praxis.kernel.spec import ProcessSpec
from praxis.remote.node import WorkerNode
from praxis.storage.journal import EventJournal
from praxis.storage.memory import MemoryStore
from praxis.storage.sqlite import SQLiteStore
from praxis.workspaces.local import LocalWorkspaces


class CountingStore(SQLiteStore):
    def __init__(self, path):
        super().__init__(path)
        self.saves = 0

    def save(self, process, events=()):
        self.saves += 1
        super().save(process, events)


def kernel_for(store, tmp_path):
    return Kernel(store, LocalWorkspaces(tmp_path / "ws"), {"fake": FakeExecutor()},
                  authority=Authority(execution_defaults=frozenset({"fake"})))


def test_each_transition_writes_once(tmp_path):
    store = CountingStore(tmp_path / "db")
    kernel = kernel_for(store, tmp_path)
    proc = kernel.create(ProcessSpec("work", "fake"))
    from praxis.kernel.lifecycle import State
    before, journal_before = store.saves, len(kernel.events)
    kernel._move(proc, State.CANCELLED)
    assert store.saves == before + 1
    assert len(kernel.events) == journal_before + 1 and kernel.events[-1].type == "process.state"
    assert [e.event_id for e in kernel.events] == [e.event.event_id for e in store.read_events()]
    store.close()


def test_event_journal_deduplicates_by_identity(tmp_path):
    store = SQLiteStore(tmp_path / "db")
    kernel = kernel_for(store, tmp_path)
    proc = kernel.create(ProcessSpec("work", "fake"))
    journal = kernel.events
    assert isinstance(journal, EventJournal)
    first = journal[0]
    size = len(journal)
    journal.append(first)
    journal.record(first)
    assert len(journal) == size
    journal[:] = []
    journal.record(first)
    journal.record(first)
    assert len(journal) == 1 and proc.process_id == first.process_id
    store.close()


def test_max_cursor_on_both_stores(tmp_path):
    for store in (MemoryStore(), SQLiteStore(tmp_path / "db")):
        assert store.max_cursor() == 0
        kernel = kernel_for(store, tmp_path)
        kernel.create(ProcessSpec("a", "fake"))
        kernel.create(ProcessSpec("b", "fake"))
        assert store.max_cursor() == len(store.read_events()) == store.read_events()[-1].cursor
        store.close()


def test_control_plane_reads_only_events_after_cursor(tmp_path):
    store = SQLiteStore(tmp_path / "db")
    kernel = kernel_for(store, tmp_path)
    proc = kernel.create(ProcessSpec("a", "fake"))
    kernel.create(ProcessSpec("b", "fake"))
    head = store.max_cursor()
    calls = []
    original = store.read_events

    def spy(process_id=None, *, after=0):
        calls.append((process_id, after))
        return original(process_id, after=after)

    store.read_events = spy
    plane = ControlPlane(kernel)
    assert plane.events(proc.process_id, after=head) == ()
    assert calls == [(proc.process_id, head)]

    async def drain():
        kernel.start(proc.process_id)
        await kernel.tasks[proc.process_id]
        calls.clear()
        return [entry async for entry in plane.stream(proc.process_id, after=head)]

    streamed = asyncio.run(drain())
    assert streamed and all(entry.cursor > head and entry.event.process_id == proc.process_id for entry in streamed)
    assert streamed[-1].event.type == "process.result" or any(e.event.type == "process.result" for e in streamed)
    assert all(after >= head for _, after in calls)
    store.close()


def test_remote_events_and_effect_status_are_indexed(tmp_path):
    store = SQLiteStore(tmp_path / "db")
    WorkerNode("w", store, LocalWorkspaces(tmp_path / "ws"), {}, lambda token: True)
    EffectService(store, Authority())
    conn = sqlite3.connect(tmp_path / "db")
    plan = " ".join(
        str(row) for row in conn.execute(
            "EXPLAIN QUERY PLAN SELECT cursor, body FROM remote_events WHERE execution_id=? AND cursor>? ORDER BY cursor",
            ("x", 0),
        )
    )
    assert "remote_events_execution_cursor" in plan
    plan = " ".join(
        str(row) for row in conn.execute(
            "EXPLAIN QUERY PLAN SELECT body FROM effects WHERE json_extract(body, '$.status') = ?", ("applying",)
        )
    )
    assert "effects_status" in plan
    conn.close()
    store.close()
