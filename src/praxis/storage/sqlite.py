from collections.abc import Iterator
import contextlib
from contextlib import contextmanager
from datetime import datetime, timezone
import logging
import os
from pathlib import Path
import sqlite3
from threading import RLock
from typing import Any, cast

from praxis.executors.protocol import Checkpoint
from praxis.kernel.events import Event
from praxis.kernel.process import Process
from praxis.storage.integrity import _encode_event, _encode_process, validate_update
from praxis.storage.migrations import CURRENT_VERSION, migrate
from praxis.storage.protocol import StoreConflict, StoreError, StoredCheckpoint, StoredEvent

logger = logging.getLogger("praxis.storage")

_UPSERT_PROCESS = (
    "INSERT INTO processes (id, parent_id, body) VALUES (?, ?, ?) "
    "ON CONFLICT(id) DO UPDATE SET parent_id = excluded.parent_id, body = excluded.body"
)
_UPSERT_CHECKPOINT = (
    "INSERT INTO checkpoints (process_id, attempt_id, executor, protocol_version, payload, snapshot_id) "
    "VALUES (?, ?, ?, ?, ?, ?) ON CONFLICT(process_id) DO UPDATE SET attempt_id = excluded.attempt_id, "
    "executor = excluded.executor, protocol_version = excluded.protocol_version, payload = excluded.payload, "
    "snapshot_id = excluded.snapshot_id"
)


class _NestedConnection:
    """Connection view handed to nested transactions.

    The outermost transaction owns ``BEGIN``/``COMMIT``; nested blocks run inside a
    savepoint, so their explicit ``BEGIN`` statements become no-ops instead of failing
    or committing the caller's work early.
    """

    def __init__(self, connection: sqlite3.Connection):
        self._connection = connection

    def execute(self, sql: str, parameters: Any = (), /) -> sqlite3.Cursor:
        if sql.lstrip().upper().startswith("BEGIN"):
            return self._connection.cursor()
        return self._connection.execute(sql, parameters)

    def __getattr__(self, name: str) -> Any:
        return getattr(self._connection, name)


def _decode_process(raw: str, expected_id: str | None = None) -> Process:
    try:
        proc = Process.from_json(raw)
        if expected_id is not None and proc.process_id != expected_id:
            raise ValueError("process identity mismatch")
        return proc
    except ValueError as exc:
        raise StoreError("corrupt_process_record") from exc


def _back_up_before_upgrade(connection: sqlite3.Connection, path: Path) -> Path | None:
    """An older release cannot open an upgraded store, so the way back is a copy of the old one."""
    layout = connection.execute("PRAGMA user_version").fetchone()[0]
    if not 0 < layout < CURRENT_VERSION or str(path) == ":memory:":
        return None
    stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%S%fZ")
    target = Path(f"{path}.layout{layout}-{stamp}.bak")
    partial = target.with_suffix(".partial")
    try:
        os.close(os.open(partial, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600))
        with contextlib.closing(sqlite3.connect(partial)) as copy:
            connection.backup(copy)
            if copy.execute("PRAGMA integrity_check").fetchone() != ("ok",):
                raise StoreError("store_backup_failed")
        with partial.open("rb") as handle:
            os.fsync(handle.fileno())
        partial.rename(target)
    except (OSError, sqlite3.DatabaseError) as exc:
        raise StoreError("store_backup_failed") from exc
    finally:
        partial.unlink(missing_ok=True)
    logger.warning("store layout %d is upgraded to %d; the store as it was is %s", layout, CURRENT_VERSION, target)
    return target


class SQLiteStore:
    def __init__(self, path: Path):
        self.lock, self.closed = RLock(), False
        self._tx_depth = 0
        conn: sqlite3.Connection | None = None
        try:
            conn = sqlite3.connect(path, check_same_thread=False)
            for setting in ("foreign_keys=ON", "journal_mode=WAL", "synchronous=FULL"):
                conn.execute(f"PRAGMA {setting}")
            _back_up_before_upgrade(conn, path)
            migrate(conn)
        except (sqlite3.DatabaseError, StoreError) as exc:
            if conn is not None:
                conn.close()
            raise StoreError("cannot_open_store") from exc
        self.connection = conn

    @contextmanager
    def _transaction(self) -> Iterator[sqlite3.Connection]:
        with self.lock:
            if self.closed:
                raise StoreError("store_closed")
            if self._tx_depth:
                with self._savepoint() as nested:
                    yield nested
                return
            self._tx_depth = 1
            try:
                with self.connection:
                    yield self.connection
            except sqlite3.DatabaseError as exc:
                raise StoreError("database_error") from exc
            finally:
                self._tx_depth = 0

    @contextmanager
    def _savepoint(self) -> Iterator[sqlite3.Connection]:
        conn = self.connection
        name = f"praxis_sp_{self._tx_depth}"
        self._tx_depth += 1
        try:
            try:
                if not conn.in_transaction:
                    conn.execute("BEGIN")
                conn.execute(f"SAVEPOINT {name}")
            except sqlite3.DatabaseError as exc:
                raise StoreError("database_error") from exc
            try:
                yield cast(sqlite3.Connection, _NestedConnection(conn))
            except BaseException:
                try:
                    conn.execute(f"ROLLBACK TO SAVEPOINT {name}")
                    conn.execute(f"RELEASE SAVEPOINT {name}")
                except sqlite3.DatabaseError:
                    pass
                raise
            try:
                conn.execute(f"RELEASE SAVEPOINT {name}")
            except sqlite3.DatabaseError as exc:
                raise StoreError("database_error") from exc
        except sqlite3.DatabaseError as exc:
            raise StoreError("database_error") from exc
        finally:
            self._tx_depth -= 1

    def save(self, process: Process, events: tuple[Event, ...] = ()) -> None:
        encoded = _encode_process(process)
        with self._transaction() as conn:
            conn.execute("BEGIN IMMEDIATE")
            if (row := conn.execute("SELECT body FROM processes WHERE id = ?", (process.process_id,)).fetchone()) is not None:
                validate_update(_decode_process(row[0]), process)
            conn.execute(_UPSERT_PROCESS, (process.process_id, process.parent_id, encoded))
            for ev in events:
                body = _encode_event(process, ev)
                existing = conn.execute("SELECT body FROM events WHERE event_id = ?", (ev.event_id,)).fetchone()
                if existing is not None:
                    if existing[0] != body:
                        raise StoreConflict("event_identity_conflict")
                    continue
                conn.execute("INSERT INTO events (event_id, process_id, body) VALUES (?, ?, ?)", (ev.event_id, ev.process_id, body))

    def load(self, process_id: str) -> Process:
        with self._transaction() as conn:
            row = conn.execute("SELECT body FROM processes WHERE id = ?", (process_id,)).fetchone()
            if row is None:
                raise StoreError("process_not_found")
            return _decode_process(row[0], expected_id=process_id)

    def list_processes(self) -> tuple[str, ...]:
        with self._transaction() as conn:
            return tuple(pid for (pid,) in conn.execute("SELECT id FROM processes ORDER BY id"))

    def read_events(self, process_id: str | None = None, *, after: int = 0) -> tuple[StoredEvent, ...]:
        with self._transaction() as conn:
            rows = (
                conn.execute("SELECT cursor, body FROM events WHERE cursor > ? ORDER BY cursor", (after,))
                if process_id is None
                else conn.execute("SELECT cursor, body FROM events WHERE process_id = ? AND cursor > ? ORDER BY cursor", (process_id, after))
            )
            try:
                return tuple(StoredEvent(cursor, Event.from_json(body)) for cursor, body in rows)
            except ValueError as exc:
                raise StoreError("corrupt_event_record") from exc

    def max_cursor(self) -> int:
        with self._transaction() as conn:
            row = conn.execute("SELECT COALESCE(MAX(cursor), 0) FROM events").fetchone()
            return int(row[0])

    def save_checkpoint(self, checkpoint: StoredCheckpoint) -> None:
        cp = checkpoint.checkpoint
        with self._transaction() as conn:
            row = conn.execute("SELECT body FROM processes WHERE id = ?", (cp.process_id,)).fetchone()
            if row is None or _decode_process(row[0]).attempt_id != cp.attempt_id:
                raise StoreError("checkpoint_attempt_mismatch")
            conn.execute(_UPSERT_CHECKPOINT, (cp.process_id, cp.attempt_id, cp.executor, cp.protocol_version, cp.payload, checkpoint.workspace_snapshot_id))

    def load_checkpoint(self, process_id: str) -> StoredCheckpoint | None:
        with self._transaction() as conn:
            row = conn.execute(
                "SELECT executor, process_id, attempt_id, payload, protocol_version, snapshot_id FROM checkpoints WHERE process_id = ?",
                (process_id,),
            ).fetchone()
            return None if row is None else StoredCheckpoint(Checkpoint(*row[:5]), row[5])

    def close(self) -> None:
        with self.lock:
            self.connection.close()
            self.closed = True
