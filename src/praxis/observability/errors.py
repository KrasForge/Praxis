from dataclasses import dataclass
from enum import Enum
import json
from typing import Any

from praxis._shared import dump_json, ensure_v1
from praxis.executors.outcomes import Outcome, OutcomeStatus
from praxis.kernel.lifecycle import State

_MAX_DEPTH = 16
_MAX_NODES = 256
_MAX_RAW_LEN = 65_536
_RECORD_FIELDS = frozenset({"code", "causes", "schema_version"})


class ErrorCode(str, Enum):
    TRANSPORT = "transport_unavailable"
    EXECUTOR = "executor_failed"
    CONTRACT = "contract_rejected"
    POLICY = "policy_denied"
    BUDGET = "budget_exhausted"
    CANCELLED = "execution_cancelled"


def _check_chain_bounds(root: "RuntimeErrorRecord") -> None:
    stack: list[tuple[RuntimeErrorRecord, int]] = [(root, 0)]
    visited = 0
    while stack:
        current, depth = stack.pop()
        visited += 1
        if depth > _MAX_DEPTH or visited > _MAX_NODES:
            raise ValueError("error chain limit")
        for sub in current.causes:
            stack.append((sub, depth + 1))


@dataclass(frozen=True)
class RuntimeErrorRecord:
    code: ErrorCode
    causes: tuple["RuntimeErrorRecord", ...] = ()
    schema_version: int = 1

    def __post_init__(self) -> None:
        if not isinstance(self.code, ErrorCode):
            raise ValueError("invalid runtime error")
        ensure_v1(self.schema_version, "invalid runtime error")
        if not isinstance(self.causes, tuple) or not all(isinstance(item, RuntimeErrorRecord) for item in self.causes):
            raise ValueError("invalid error causes")
        _check_chain_bounds(self)

    def to_json(self) -> str:
        return dump_json(self)

    @classmethod
    def from_json(cls, raw: str) -> "RuntimeErrorRecord":
        def build(node: Any, depth: int) -> "RuntimeErrorRecord":
            if depth > _MAX_DEPTH or not isinstance(node, dict) or not node.keys() <= _RECORD_FIELDS:
                raise ValueError("invalid error chain")
            raw_causes = node.get("causes", [])
            if not isinstance(raw_causes, list):
                raise ValueError("invalid error causes")
            parsed_causes = tuple(build(child, depth + 1) for child in raw_causes)
            return cls(ErrorCode(node["code"]), parsed_causes, node.get("schema_version", 1))

        try:
            if len(raw) > _MAX_RAW_LEN:
                raise ValueError("error chain limit")
            return build(json.loads(raw), 0)
        except (KeyError, RecursionError, TypeError, ValueError) as exc:
            raise ValueError("invalid runtime error") from exc


_STATUS_FALLBACK = {
    OutcomeStatus.BUDGET_EXHAUSTED: ErrorCode.BUDGET,
    OutcomeStatus.CANCELLED: ErrorCode.CANCELLED,
}


def classify(outcome: Outcome, state: State) -> RuntimeErrorRecord | None:
    if state == State.COMPLETED:
        return None
    if outcome.status == OutcomeStatus.COMPLETED:
        return RuntimeErrorRecord(ErrorCode.CONTRACT)
    reason = outcome.reason
    if any(tok in reason for tok in ("transport", "connection")):
        return RuntimeErrorRecord(ErrorCode.TRANSPORT)
    if any(tok in reason for tok in ("denied", "capability", "policy")):
        return RuntimeErrorRecord(ErrorCode.POLICY)
    return RuntimeErrorRecord(_STATUS_FALLBACK.get(outcome.status, ErrorCode.EXECUTOR))
