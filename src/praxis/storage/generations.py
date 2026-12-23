"""The generation of a process: who may still hand in its result (PRAXIS-INV-02)."""

from dataclasses import dataclass

from praxis.storage.protocol import StoreConflict
from praxis.storage.sqlite import SQLiteStore


class StaleGeneration(StoreConflict):
    code = "stale_generation"


@dataclass(frozen=True)
class Generation:
    process_id: str
    generation: int
    attempt_id: str
    holder: str
    state: str
    expires_at: float | None


_COLUMNS = "process_id, generation, attempt_id, holder, state, expires_at"


class GenerationLedger:
    def __init__(self, store: SQLiteStore):
        self.store = store

    def issue(self, process_id: str, attempt_id: str, holder: str, expires_at: float | None = None) -> int:
        """The next generation. Whoever held an earlier one is out from here on."""
        with self.store._transaction() as conn:
            conn.execute("BEGIN IMMEDIATE")
            conn.execute(
                "UPDATE process_generations SET state='tombstoned' WHERE process_id=? AND state!='tombstoned'", (process_id,)
            )
            last = conn.execute("SELECT COALESCE(MAX(generation),0) FROM process_generations WHERE process_id=?", (process_id,)).fetchone()
            generation = int(last[0]) + 1
            conn.execute(
                f"INSERT INTO process_generations({_COLUMNS}) VALUES(?,?,?,?,'active',?)",
                (process_id, generation, attempt_id, holder, expires_at),
            )
            return generation

    def current(self, process_id: str) -> Generation | None:
        with self.store._transaction() as conn:
            row = conn.execute(
                f"SELECT {_COLUMNS} FROM process_generations WHERE process_id=? AND state!='tombstoned'", (process_id,)
            ).fetchone()
        return None if row is None else Generation(*row)

    def require(self, process_id: str, generation: int, holder: str, now: float) -> Generation:
        """The live lease with exactly this token, or ``StaleGeneration``."""
        found = self.current(process_id)
        if (
            found is None or type(generation) is not int or found.generation != generation or found.holder != holder
            or found.state != "active" or (found.expires_at is not None and found.expires_at <= now)
        ):
            raise StaleGeneration("stale_generation")
        return found

    def renew(self, process_id: str, generation: int, holder: str, now: float, expires_at: float) -> None:
        with self.store._transaction() as conn:
            conn.execute("BEGIN IMMEDIATE")
            self.require(process_id, generation, holder, now)
            conn.execute(
                "UPDATE process_generations SET expires_at=? WHERE process_id=? AND generation=?", (expires_at, process_id, generation)
            )

    def settle(self, process_id: str, generation: int) -> None:
        """The result of this generation is in; it stays the current one, but takes nothing more."""
        with self.store._transaction() as conn:
            changed = conn.execute(
                "UPDATE process_generations SET state='settled' WHERE process_id=? AND generation=? AND state='active'",
                (process_id, generation),
            )
            if changed.rowcount != 1:
                raise StaleGeneration("stale_generation")

    def tombstone(self, process_id: str) -> None:
        with self.store._transaction() as conn:
            conn.execute("UPDATE process_generations SET state='tombstoned' WHERE process_id=? AND state!='tombstoned'", (process_id,))
