from dataclasses import dataclass
import sqlite3

from praxis.storage.protocol import StoreError


@dataclass(frozen=True)
class Migration:
    version: int
    statements: tuple[str, ...]


_V1_SCHEMA = (
    "CREATE TABLE IF NOT EXISTS processes ("
    "id TEXT PRIMARY KEY, "
    "parent_id TEXT REFERENCES processes(id), "
    "body TEXT NOT NULL)",
    "CREATE TABLE IF NOT EXISTS events ("
    "cursor INTEGER PRIMARY KEY AUTOINCREMENT, "
    "event_id TEXT NOT NULL UNIQUE, "
    "process_id TEXT NOT NULL REFERENCES processes(id), "
    "body TEXT NOT NULL)",
    "CREATE TABLE IF NOT EXISTS checkpoints ("
    "process_id TEXT PRIMARY KEY REFERENCES processes(id), "
    "attempt_id TEXT NOT NULL, "
    "executor TEXT NOT NULL, "
    "protocol_version INTEGER NOT NULL, "
    "payload BLOB NOT NULL, "
    "snapshot_id TEXT NOT NULL)",
)

_V2_SCHEMA = (
    "CREATE INDEX IF NOT EXISTS events_process_cursor ON events(process_id, cursor)",
    "CREATE TABLE schema_migrations ("
    "version INTEGER PRIMARY KEY, "
    "applied_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP)",
    "INSERT INTO schema_migrations(version) VALUES (1), (2)",
)

_V3_SCHEMA = (
    "CREATE TABLE process_generations ("
    "process_id TEXT NOT NULL REFERENCES processes(id), "
    "generation INTEGER NOT NULL, "
    "attempt_id TEXT NOT NULL, "
    "holder TEXT NOT NULL, "
    "state TEXT NOT NULL CHECK (state IN ('active', 'settled', 'tombstoned')), "
    "expires_at REAL, "
    "PRIMARY KEY (process_id, generation))",
    # The database itself refuses two holders of one process.
    "CREATE UNIQUE INDEX one_current_generation ON process_generations(process_id) WHERE state != 'tombstoned'",
    "INSERT INTO schema_migrations(version) VALUES (3)",
)

MIGRATIONS: tuple[Migration, ...] = (
    Migration(version=1, statements=_V1_SCHEMA),
    Migration(version=2, statements=_V2_SCHEMA),
    Migration(version=3, statements=_V3_SCHEMA),
)
CURRENT_VERSION = MIGRATIONS[-1].version


def migrate(connection: sqlite3.Connection, migrations: tuple[Migration, ...] = MIGRATIONS) -> int:
    if not migrations:
        raise StoreError("invalid_migration_order")
    for expected, step in enumerate(migrations, start=1):
        if type(step.version) is not int or step.version != expected:
            raise StoreError("invalid_migration_order")
    if connection.in_transaction:
        raise StoreError("migration_requires_idle_connection")

    target = migrations[-1].version
    try:
        connection.execute("BEGIN IMMEDIATE")
        row = connection.execute("PRAGMA user_version").fetchone()
        current = row[0] if row is not None else 0
        if current < 0 or current > target:
            raise StoreError("unsupported_store_version")
        for step in migrations[current:]:
            for sql in step.statements:
                connection.execute(sql)
            connection.execute(f"PRAGMA user_version = {step.version}")
        connection.commit()
    except StoreError:
        connection.rollback()
        raise
    except Exception:
        connection.rollback()
        raise StoreError("store_migration_failed") from None
    return target
