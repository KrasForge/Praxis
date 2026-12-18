from dataclasses import dataclass
from enum import Enum
import json

from praxis._shared import dump_json, ensure_int, ensure_v1
from praxis.kernel.lifecycle import State


class OutcomeStatus(str, Enum):
    COMPLETED = "completed"
    FAILED = "failed"
    UNAVAILABLE = "unavailable"
    CANCELLED = "cancelled"
    TIMED_OUT = "timed_out"
    PARTIAL = "partial"
    BUDGET_EXHAUSTED = "budget_exhausted"


@dataclass(frozen=True)
class Outcome:
    status: OutcomeStatus
    reason: str
    stdout: str = ""
    stderr: str = ""
    exit_code: int | None = None
    retryable: bool = False
    schema_version: int = 1

    def __post_init__(self) -> None:
        if not isinstance(self.status, OutcomeStatus):
            raise ValueError("invalid outcome status")
        if not isinstance(self.reason, str) or not self.reason:
            raise ValueError("outcome requires machine-readable reason")
        ensure_v1(self.schema_version, "unsupported outcome version")
        if self.exit_code is not None:
            ensure_int(self.exit_code, "invalid exit code")
        if self.status is OutcomeStatus.COMPLETED and self.exit_code not in (None, 0):
            raise ValueError("nonzero exit cannot be completed")
        if type(self.retryable) is not bool:
            raise ValueError("invalid retry flag")
        if not isinstance(self.stdout, str) or not isinstance(self.stderr, str):
            raise ValueError("output must be text")

    def process_state(self, *, verified: bool) -> State:
        if self.status is OutcomeStatus.CANCELLED:
            return State.CANCELLED
        if self.status is OutcomeStatus.COMPLETED and verified is True:
            return State.COMPLETED
        return State.FAILED

    def to_json(self) -> str:
        return dump_json(self)

    @classmethod
    def from_json(cls, raw: str) -> "Outcome":
        try:
            doc = json.loads(raw)
            if not isinstance(doc, dict):
                raise ValueError("outcome must be an object")
            doc["status"] = OutcomeStatus(doc["status"])
            return cls(**doc)
        except (ValueError, TypeError, KeyError, RecursionError) as exc:
            raise ValueError("invalid outcome") from exc
