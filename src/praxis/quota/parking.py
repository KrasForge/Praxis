"""Work that waits for a subscription window: what a worker reports, and the checkpoint the host keeps meanwhile."""

import asyncio
from collections.abc import Mapping
from dataclasses import dataclass, field
import json
import math
from pathlib import Path
import re
from typing import Any

from praxis._shared import atomic_write, ensure_uuid, make_dirs
from praxis.executors.outcomes import Outcome, OutcomeStatus
from praxis.remote.bundle import WorkspaceBundle

REASON = "quota_parked"
METADATA = "praxis.quota"  # host-controlled: never taken from a submitted spec
MAX_PARK_S = 8 * 86400.0  # no subscription window is longer than a week
MIN_PARK_S = 1.0
MODES = frozenset({"floor", "local"})
_POOL = re.compile(r"[a-z0-9][a-z0-9_]{0,63}")


@dataclass
class Park:
    attempt_id: str
    wake_at: float
    pool: str
    window: str
    baseline: str | None = None  # the canonical snapshot the checkpoint was made on
    workspace: bool = False
    mode: str | None = None  # the operator's override
    woken: asyncio.Event = field(default_factory=asyncio.Event)

    def view(self) -> dict[str, Any]:
        return {"parked_until_epoch_sec": int(self.wake_at), "pool_id": self.pool, "window": self.window}

    def payload(self) -> dict[str, Any]:
        return {**self.view(), "attempt_id": self.attempt_id, "wake_at": self.wake_at, "baseline": self.baseline,
                "workspace": self.workspace}

    @classmethod
    def from_payload(cls, data: Mapping[str, Any]) -> "Park":
        return cls(data["attempt_id"], float(data["wake_at"]), data["pool_id"], data["window"], data["baseline"], data["workspace"])


def requested(outcome: Outcome, attempt_id: str, now: float) -> Park | None:
    """The park a worker asks for, or None if the outcome is something else or malformed."""
    if outcome.status is not OutcomeStatus.PARTIAL or outcome.reason != REASON:
        return None
    try:
        data = json.loads(outcome.stdout)
        wake, pool, window = data["wake_at"], data["pool"], data["window"]
    except (ValueError, KeyError, TypeError):
        return None
    if (type(wake) not in (int, float) or not math.isfinite(wake) or not isinstance(pool, str) or not _POOL.fullmatch(pool)
            or window not in ("5h", "weekly")):
        return None
    return Park(attempt_id, min(max(float(wake), now + MIN_PARK_S), now + MAX_PARK_S), pool, window)


class Checkpoints:
    """One workspace bundle per parked process, readable by the host's user alone."""

    def __init__(self, root: Path):
        self.root = root

    def _path(self, process_id: str) -> Path:
        return self.root / f"{ensure_uuid(process_id)}.json"

    def save(self, process_id: str, bundle: WorkspaceBundle) -> None:
        make_dirs(self.root)
        self.root.chmod(0o700)
        atomic_write(self._path(process_id), bundle.to_json().encode(), prefix=".park-")

    def load(self, process_id: str) -> WorkspaceBundle:
        return WorkspaceBundle.from_json(self._path(process_id).read_text(encoding="utf-8"))

    def drop(self, process_id: str) -> None:
        self._path(process_id).unlink(missing_ok=True)
