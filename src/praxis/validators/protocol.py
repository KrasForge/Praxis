from dataclasses import dataclass
from enum import Enum
import json
from typing import Protocol, runtime_checkable

from praxis._shared import dump_json, ensure_v1, is_rel_posix
from praxis.kernel.contracts import Check


class CheckStatus(str, Enum):
    PASS = "pass"
    FAIL = "fail"
    ERROR = "error"
    UNAVAILABLE = "unavailable"


@dataclass(frozen=True)
class ValidationInput:
    process_id: str
    attempt_id: str
    snapshot_id: str
    files: tuple[tuple[str, bytes], ...]
    schema_version: int = 1

    def __post_init__(self) -> None:
        if any(not isinstance(val, str) or not val for val in (self.process_id, self.attempt_id, self.snapshot_id)):
            raise ValueError("validation lineage required")
        ensure_v1(self.schema_version, "unsupported validation input version")
        if not isinstance(self.files, tuple):
            raise ValueError("validation files must be immutable")
        seen: set[str] = set()
        for entry in self.files:
            if not isinstance(entry, tuple) or len(entry) != 2:
                raise ValueError("invalid validation file")
            rel_path, content = entry
            if not isinstance(content, bytes) or not is_rel_posix(rel_path):
                raise ValueError("invalid validation file")
            if rel_path in seen:
                raise ValueError("duplicate validation file")
            seen.add(rel_path)


# A missing validator or grant stays missing: trying the same work again cannot help.
_PERMANENT = frozenset({"validator_unavailable", "capability_denied"})


@dataclass(frozen=True)
class CheckResult:
    check_id: str
    status: CheckStatus
    reason: str
    stdout: str = ""
    stderr: str = ""
    exit_code: int | None = None
    schema_version: int = 1

    def __post_init__(self) -> None:
        if (
            not isinstance(self.status, CheckStatus)
            or not isinstance(self.check_id, str)
            or not self.check_id
            or not isinstance(self.reason, str)
            or not self.reason
        ):
            raise ValueError("invalid check result")
        ensure_v1(self.schema_version, "unsupported check result version")

    @property
    def retryable(self) -> bool:
        return self.status is CheckStatus.UNAVAILABLE and self.reason not in _PERMANENT

    def to_json(self) -> str:
        return dump_json(self)

    @classmethod
    def from_json(cls, raw: str) -> "CheckResult":
        try:
            doc = json.loads(raw)
            if not isinstance(doc, dict):
                raise ValueError("check result must be an object")
            doc["status"] = CheckStatus(doc["status"])
            return cls(**doc)
        except (ValueError, TypeError, KeyError, RecursionError) as exc:
            raise ValueError("invalid check result") from exc


@runtime_checkable
class Validator(Protocol):
    protocol_version: int

    async def validate(self, source: ValidationInput, check: Check) -> CheckResult: ...


class FakeValidator:
    protocol_version = 1

    def __init__(self, status: CheckStatus = CheckStatus.PASS):
        self.status = status

    async def validate(self, source: ValidationInput, check: Check) -> CheckResult:
        return CheckResult(check.check_id, self.status, "fixture.result")
