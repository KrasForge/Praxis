"""What this worker has used of the pools (SQLite). It holds counts and times, never a prompt or an answer."""

from collections.abc import Callable
from pathlib import Path
import sqlite3
import threading
import time

from praxis._shared import make_dirs
from praxis.quota.probes import Headroom

WINDOW_S = 5 * 3600.0
WEEK_S = 7 * 86400.0
OPUS_WEIGHT = 3.5
# The vendor publishes no weekly turn count. Ten full sessions a week errs on the side of the operator.
WINDOWS_PER_WEEK = 10


def turn_weight(model: str) -> float:
    return 1.0 if any(name in model.lower() for name in ("sonnet", "haiku")) else OPUS_WEIGHT


class QuotaLedger:
    def __init__(self, path: Path | str = ":memory:", clock: Callable[[], float] = time.time):
        if isinstance(path, Path):
            make_dirs(path.parent)
        self.clock = clock
        self.lock = threading.Lock()
        self.db = sqlite3.connect(path, check_same_thread=False, isolation_level=None, timeout=10)
        self.db.executescript(
            "CREATE TABLE IF NOT EXISTS quota_ledger (at REAL NOT NULL, pool TEXT NOT NULL, model TEXT NOT NULL,"
            " turns INTEGER NOT NULL, weight REAL NOT NULL, input_tokens INTEGER NOT NULL, output_tokens INTEGER NOT NULL,"
            " cache_read_tokens INTEGER NOT NULL, duration_ms INTEGER NOT NULL);"
            "CREATE INDEX IF NOT EXISTS quota_ledger_by_pool ON quota_ledger (pool, at);"
            "CREATE TABLE IF NOT EXISTS quota_pools (pool TEXT PRIMARY KEY, exhausted_until REAL, window_reset REAL, turn_budget REAL);"
        )

    def close(self) -> None:
        with self.lock:
            self.db.close()

    def record(self, pool: str, model: str, *, turns: int = 1, input_tokens: int = 0, output_tokens: int = 0,
               cache_read_tokens: int = 0, duration_ms: int = 0) -> None:
        with self.lock:
            self.db.execute("DELETE FROM quota_ledger WHERE at < ?", (self.clock() - 2 * WEEK_S,))
            self.db.execute("INSERT INTO quota_ledger VALUES (?,?,?,?,?,?,?,?,?)", (
                self.clock(), pool, model, turns, turn_weight(model), input_tokens, output_tokens, cache_read_tokens, duration_ms))

    def _pool(self, pool: str) -> tuple[float | None, float | None, float | None]:
        row = self.db.execute("SELECT exhausted_until, window_reset, turn_budget FROM quota_pools WHERE pool=?", (pool,)).fetchone()
        return (None, None, None) if row is None else (row[0], row[1], row[2])

    def exhausted_until(self, pool: str) -> float | None:
        with self.lock:
            until = self._pool(pool)[0]
        return until if until is not None and until > self.clock() else None

    def exhaust(self, pool: str, until: float, budget: int | None = None) -> None:
        """The vendor refused a turn until ``until``. With ``budget`` the turn estimate learns from it."""
        with self.lock:
            learned = self._pool(pool)[2]
            if budget is not None:
                used = self._units(pool, self._window_start(pool))
                learned = min(4.0 * budget, max(budget / 4.0, ((learned or budget) + used) / 2))
            self.db.execute(
                "INSERT INTO quota_pools VALUES (?,?,?,?) ON CONFLICT(pool) DO UPDATE SET exhausted_until=excluded.exhausted_until,"
                " window_reset=excluded.window_reset, turn_budget=excluded.turn_budget", (pool, until, until, learned))

    def _units(self, pool: str, since: float) -> float:
        return float(self.db.execute("SELECT COALESCE(SUM(turns*weight),0) FROM quota_ledger WHERE pool=? AND at>=?",
                                     (pool, since)).fetchone()[0])

    def _window_start(self, pool: str) -> float:
        """The first turn of the running 5-hour window, or now if none is running."""
        now = self.clock()
        reset = self._pool(pool)[1]
        start: float | None = None
        for (at,) in self.db.execute("SELECT at FROM quota_ledger WHERE pool=? AND at>=? ORDER BY at", (pool, now - 2 * WEEK_S)):
            if start is None or at >= start + WINDOW_S or (reset is not None and start < reset <= at):
                start = at
        if start is None or now >= start + WINDOW_S or (reset is not None and start < reset <= now):
            return now
        return start

    def opus_share(self, pool: str) -> float:
        """How much of this worker's weekly use of a pool went to Opus-class models (0..1)."""
        with self.lock:
            since = self.clock() - WEEK_S
            total = self._units(pool, since)
            deep = self.db.execute("SELECT COALESCE(SUM(turns*weight),0) FROM quota_ledger WHERE pool=? AND at>=? AND weight>1",
                                   (pool, since)).fetchone()[0]
        return float(deep) / total if total else 0.0

    def estimate(self, pool: str, budget: int) -> Headroom:
        """What is left by this worker's own count, for when the vendor's program gives no figure."""
        with self.lock:
            now, start = self.clock(), self._window_start(pool)
            limit = self._pool(pool)[2] or float(budget)
            week_start = self.db.execute("SELECT MIN(at) FROM quota_ledger WHERE pool=? AND at>=?", (pool, now - WEEK_S)).fetchone()[0]
            window, week = self._units(pool, start), self._units(pool, now - WEEK_S)
        return Headroom(
            max(0.0, 100.0 - 100.0 * window / limit), max(0.0, 100.0 - 100.0 * week / (limit * WINDOWS_PER_WEEK)),
            start + WINDOW_S if window else None, None if week_start is None else week_start + WEEK_S, "estimate")
