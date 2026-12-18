import sqlite3

import pytest

from praxis.storage.migrations import migrate
from praxis.storage.protocol import StoreError
from praxis.storage.sqlite import SQLiteStore


@pytest.fixture
def store(tmp_path):
    s = SQLiteStore(tmp_path / "tx.db")
    with s._transaction() as conn:
        conn.execute("CREATE TABLE t (v TEXT)")
    yield s
    s.close()


def rows(store):
    return [v for (v,) in store.connection.execute("SELECT v FROM t ORDER BY rowid")]


def test_nested_transaction_keeps_outer_transaction_open(store):
    with store._transaction() as outer:
        outer.execute("BEGIN IMMEDIATE")
        outer.execute("INSERT INTO t VALUES ('outer')")
        with store._transaction() as inner:
            inner.execute("BEGIN IMMEDIATE")  # nested BEGIN is absorbed by the savepoint
            inner.execute("INSERT INTO t VALUES ('inner')")
        assert store.connection.in_transaction
        outer.execute("INSERT INTO t VALUES ('after')")
        assert store.connection.in_transaction
    assert not store.connection.in_transaction
    assert rows(store) == ["outer", "inner", "after"]


def test_inner_failure_rolls_back_only_the_savepoint(store):
    with store._transaction() as outer:
        outer.execute("BEGIN IMMEDIATE")
        outer.execute("INSERT INTO t VALUES ('outer')")
        with pytest.raises(RuntimeError):
            with store._transaction() as inner:
                inner.execute("INSERT INTO t VALUES ('doomed')")
                raise RuntimeError("inner")
        assert store.connection.in_transaction
    assert rows(store) == ["outer"]


def test_failure_after_nested_block_rolls_back_everything(store):
    with pytest.raises(RuntimeError):
        with store._transaction() as outer:
            outer.execute("BEGIN IMMEDIATE")
            outer.execute("INSERT INTO t VALUES ('outer')")
            with store._transaction() as inner:
                inner.execute("INSERT INTO t VALUES ('inner')")
            raise RuntimeError("late failure")
    assert rows(store) == []
    assert store._tx_depth == 0


def test_nested_block_without_outer_write_does_not_commit_early(store, tmp_path):
    other = sqlite3.connect(tmp_path / "tx.db", timeout=0)
    try:
        with store._transaction():
            with store._transaction() as inner:
                inner.execute("INSERT INTO t VALUES ('x')")
            assert store.connection.in_transaction
            assert other.execute("SELECT count(*) FROM t").fetchone() == (0,)
        assert other.execute("SELECT count(*) FROM t").fetchone() == (1,)
    finally:
        other.close()


def test_nested_database_errors_map_to_store_error(store):
    with store._transaction() as outer:
        outer.execute("INSERT INTO t VALUES ('kept')")
        with pytest.raises(StoreError, match="database_error"):
            with store._transaction() as inner:
                inner.execute("INSERT INTO missing VALUES (1)")
    assert rows(store) == ["kept"]


def test_migrate_reraises_store_error_codes(tmp_path):
    conn = sqlite3.connect(tmp_path / "future.db")
    conn.execute("PRAGMA user_version = 99")
    with pytest.raises(StoreError, match="unsupported_store_version"):
        migrate(conn)
    conn.close()
