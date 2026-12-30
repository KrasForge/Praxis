from dataclasses import asdict, dataclass, field
from datetime import datetime
import json
from pathlib import Path
from typing import Any

from praxis._shared import atomic_write, dump_json, ensure_uuid, fresh_uuid, parse_aware_iso, utc_now
from praxis.kernel.lifecycle import State, transition
from praxis.kernel.spec import ProcessSpec


def now() -> str:
    return utc_now()


@dataclass(frozen=True)
class LifecycleEntry:
    state: State
    timestamp: str
    attempt_id: str


def _deserialize_history(raw_entries: Any) -> list[LifecycleEntry]:
    if not isinstance(raw_entries, list) or not raw_entries:
        raise ValueError("missing lifecycle history")
    out: list[LifecycleEntry] = []
    seen_attempts: set[str] = set()
    prev_dt: datetime | None = None
    for row in raw_entries:
        st = State(row["state"])
        ts_str = row["timestamp"]
        ts_dt = parse_aware_iso(ts_str, "missing timezone")
        att_id = ensure_uuid(row["attempt_id"])
        if not out:
            if st is not State.PENDING:
                raise ValueError("missing initial pending state")
        else:
            prev = out[-1]
            if att_id == prev.attempt_id:
                transition(prev.state, st)
            else:
                if prev.state not in (State.FAILED, State.CANCELLED, State.SUSPENDED) or st is not State.PENDING:
                    raise ValueError("invalid retry boundary")
                if att_id in seen_attempts:
                    raise ValueError("attempt identity reused")
            if prev_dt is not None and ts_dt < prev_dt:
                raise ValueError("unordered lifecycle timestamps")
        seen_attempts.add(att_id)
        prev_dt = ts_dt
        out.append(LifecycleEntry(st, ts_str, att_id))
    return out


@dataclass
class Process:
    spec: ProcessSpec
    process_id: str = field(default_factory=fresh_uuid)
    parent_id: str | None = None
    attempt_id: str = field(default_factory=fresh_uuid)
    history: list[LifecycleEntry] = field(default_factory=list)

    def __post_init__(self) -> None:
        ensure_uuid(self.process_id)
        ensure_uuid(self.attempt_id)
        if self.parent_id is not None:
            ensure_uuid(self.parent_id)
            if self.parent_id == self.process_id:
                raise ValueError("process cannot parent itself")
        if not self.history:
            self.history.append(LifecycleEntry(State.PENDING, now(), self.attempt_id))

    @property
    def state(self) -> State:
        return self.history[-1].state

    @property
    def created_at(self) -> str:
        return self.history[0].timestamp

    def move(self, target: State) -> None:
        transition(self.state, target)
        self.history.append(LifecycleEntry(target, now(), self.attempt_id))

    @property
    def counted_attempts(self) -> int:
        """Attempts that count against a retry limit: one that was parked for quota did not fail."""
        resumed = sum(a.state is State.SUSPENDED and a.attempt_id != b.attempt_id for a, b in zip(self.history, self.history[1:]))
        return len({entry.attempt_id for entry in self.history}) - resumed

    def new_attempt(self, *, parked: bool = False) -> None:
        """A retry after a failure or, with ``parked``, the continuation of work that waited for quota."""
        if self.state not in ((State.SUSPENDED,) if parked else (State.FAILED, State.CANCELLED)):
            raise ValueError("retry requires terminal failure")
        self.attempt_id = fresh_uuid()
        self.history.append(LifecycleEntry(State.PENDING, now(), self.attempt_id))

    def to_json(self) -> str:
        validated_spec = json.loads(self.spec.to_json())
        doc = asdict(self)
        doc["spec"] = validated_spec
        return dump_json(doc)

    @classmethod
    def from_json(cls, raw: str) -> "Process":
        try:
            doc = json.loads(raw)
            if not isinstance(doc, dict):
                raise ValueError("process must be an object")
            doc["spec"] = ProcessSpec.from_json(json.dumps(doc["spec"]))
            entries = _deserialize_history(doc["history"])
            doc["history"] = entries
            proc = cls(**doc)
            if proc.attempt_id != entries[-1].attempt_id:
                raise ValueError("attempt mismatch")
            return proc
        except (KeyError, TypeError, ValueError) as exc:
            raise ValueError("corrupt process record") from exc


class ProcessRecords:
    def __init__(self, root: Path):
        self.root = root
        root.mkdir(parents=True, exist_ok=True)

    def save(self, process: Process) -> None:
        ensure_uuid(process.process_id)
        encoded = process.to_json()
        Process.from_json(encoded)
        atomic_write(self.root / f"{process.process_id}.json", encoded.encode("utf-8"), prefix=".record-")

    def load(self, process_id: str) -> Process:
        ensure_uuid(process_id)
        raw = (self.root / f"{process_id}.json").read_text(encoding="utf-8")
        proc = Process.from_json(raw)
        if proc.process_id != process_id:
            raise ValueError("record identity mismatch")
        return proc
