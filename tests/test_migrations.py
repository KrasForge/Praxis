import sqlite3

import pytest

from praxis.kernel.events import Event
from praxis.kernel.process import Process
from praxis.kernel.spec import ProcessSpec
from praxis.storage.migrations import CURRENT_VERSION, MIGRATIONS, Migration, migrate
from praxis.storage.protocol import StoreError
from praxis.storage.sqlite import SQLiteStore


def historical(path):
    connection = sqlite3.connect(path)
    migrate(connection, MIGRATIONS[:1])
    process = Process(ProcessSpec("historical", "fake"))
    event = Event(process.process_id, "process.created")
    connection.execute("INSERT INTO processes VALUES(?,?,?)", (process.process_id, None, process.to_json()))
    connection.execute("INSERT INTO events(event_id,process_id,body) VALUES(?,?,?)", (event.event_id, process.process_id, event.to_json()))
    connection.commit()
    return connection, process, event


def test_upgrade_preserves_records_and_cursors(tmp_path):
    connection, process, event = historical(tmp_path / "db")
    connection.close()
    store = SQLiteStore(tmp_path / "db")
    assert store.load(process.process_id).to_json() == process.to_json()
    assert store.read_events()[0].cursor == 1 and store.read_events()[0].event == event
    assert store.connection.execute("PRAGMA user_version").fetchone()[0] == CURRENT_VERSION
    assert store.connection.execute("SELECT version FROM schema_migrations ORDER BY version").fetchall() == [(v,) for v in range(1, CURRENT_VERSION + 1)]
    store.close()
    SQLiteStore(tmp_path / "db").close()


def test_failed_upgrade_rolls_back_schema_and_data(tmp_path):
    connection, process, event = historical(tmp_path / "db")
    broken = (*MIGRATIONS[:1], Migration(2, ("DELETE FROM events", "CREATE TABLE temporary_change(x)", "INVALID SQL")))
    with pytest.raises(StoreError, match="migration_failed"):
        migrate(connection, broken)
    assert connection.execute("PRAGMA user_version").fetchone()[0] == 1
    assert connection.execute("SELECT body FROM events").fetchone()[0] == event.to_json()
    assert not connection.execute("SELECT name FROM sqlite_master WHERE name='temporary_change'").fetchall()
    assert migrate(connection) == CURRENT_VERSION
    connection.close()


def test_future_and_unordered_layouts_rejected():
    connection = sqlite3.connect(":memory:")
    connection.execute("PRAGMA user_version=99")
    with pytest.raises(StoreError):
        migrate(connection)
    assert connection.execute("PRAGMA user_version").fetchone()[0] == 99
    with pytest.raises(StoreError, match="order"):
        migrate(connection, (Migration(2, ()),))
    connection.close()


@pytest.mark.parametrize("layout", [1, 2])
def test_an_upgrade_leaves_a_copy_that_the_old_release_can_open(tmp_path, layout):
    connection, process, event = historical(tmp_path / "db")
    migrate(connection, MIGRATIONS[:layout])
    connection.execute("PRAGMA journal_mode=WAL")
    connection.execute("UPDATE processes SET body = body")  # still in the write-ahead log
    connection.commit()
    SQLiteStore(tmp_path / "db").close()
    connection.close()
    SQLiteStore(tmp_path / "db").close()
    copy, = tmp_path.glob("db.layout*")
    assert copy.name.startswith(f"db.layout{layout}-") and copy.suffix == ".bak" and copy.stat().st_mode & 0o777 == 0o600
    old = sqlite3.connect(copy)
    assert old.execute("PRAGMA user_version").fetchone() == (layout,)
    assert old.execute("SELECT body FROM processes").fetchone()[0] == process.to_json()
    assert old.execute("SELECT body FROM events").fetchone()[0] == event.to_json()
    old.close()


def test_without_a_copy_there_is_no_upgrade(tmp_path, monkeypatch):
    historical(tmp_path / "db")[0].close()

    def full(*args, **kwargs):
        raise OSError("no space left on device")
    monkeypatch.setattr("praxis.storage.sqlite.os.fsync", full)
    with pytest.raises(StoreError):
        SQLiteStore(tmp_path / "db")
    assert sqlite3.connect(tmp_path / "db").execute("PRAGMA user_version").fetchone() == (1,)
    assert not [p for p in tmp_path.iterdir() if p.name.startswith("db.layout")]


def test_a_new_store_needs_no_copy(tmp_path):
    SQLiteStore(tmp_path / "db").close()
    assert not list(tmp_path.glob("*.bak"))
