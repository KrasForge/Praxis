from dataclasses import dataclass, field
import json
from typing import Any

from praxis._shared import dump_json, parse_aware_iso
from praxis.kernel.budgets import ResourceBudget
from praxis.kernel.contracts import Contract
from praxis.kernel.events import EventError, _validate_json
from praxis.kernel.parsing import load_object
from praxis.knowledge.dependencies import ContextDependency

_DICT_FIELDS = ("inputs", "environment", "contract", "budget", "metadata")


class SpecError(ValueError):
    code = "invalid_process_spec"

    def __init__(self, field: str, reason: str):
        self.field = field
        self.reason = reason
        super().__init__(f"{self.code}: {field}: {reason}")

    def to_dict(self) -> dict[str, str]:
        return {"code": self.code, "field": self.field, "reason": self.reason}


def _assert_finite_json(field_name: str, value: Any) -> None:
    try:
        _validate_json(value)
    except (EventError, RecursionError):
        raise SpecError(field_name, "expected finite JSON values") from None


def _check_context_deps(raw_context: Any, inputs: Any) -> None:
    try:
        if not isinstance(raw_context, list):
            raise ValueError("context must be an array")
        parsed = [ContextDependency.from_dict(entry) for entry in raw_context]
        if len({dep.context_id for dep in parsed}) != len(parsed):
            raise ValueError("duplicate context identity")
        if parsed and "praxis.context" in inputs:
            raise ValueError("reserved context input")
    except (ValueError, TypeError) as exc:
        raise SpecError("context", "invalid context dependency") from exc


@dataclass(frozen=True)
class ProcessSpec:
    objective: str
    executor: str
    inputs: dict[str, Any] = field(default_factory=dict)
    environment: dict[str, str] = field(default_factory=dict)
    capabilities: list[dict[str, Any]] = field(default_factory=list)
    contract: dict[str, Any] = field(default_factory=dict)
    budget: dict[str, Any] = field(default_factory=dict)
    priority: int = 0
    deadline: str | None = None
    metadata: dict[str, Any] = field(default_factory=dict)
    schema_version: int = 1
    context: list[dict[str, Any]] = field(default_factory=list)

    def __post_init__(self) -> None:
        _check_context_deps(self.context, self.inputs)
        for text_field in ("objective", "executor"):
            val = getattr(self, text_field)
            if not isinstance(val, str) or not val.strip():
                raise SpecError(text_field, "required nonempty string")
        if type(self.schema_version) is not int or self.schema_version != 1:
            raise SpecError("schema_version", "unsupported version")
        for mapping_field in _DICT_FIELDS:
            val = getattr(self, mapping_field)
            if not isinstance(val, dict):
                raise SpecError(mapping_field, "expected object")
            _assert_finite_json(mapping_field, val)
        if type(self.priority) is not int:
            raise SpecError("priority", "expected integer")
        try:
            ResourceBudget.from_json(json.dumps(self.budget))
        except ValueError:
            raise SpecError("budget", "invalid resource budget") from None
        try:
            Contract.from_json(json.dumps(self.contract))
        except ValueError:
            raise SpecError("contract", "invalid contract") from None
        if not all(isinstance(v, str) for v in self.environment.values()):
            raise SpecError("environment", "expected string values")
        if not isinstance(self.capabilities, list) or not all(isinstance(el, dict) for el in self.capabilities):
            raise SpecError("capabilities", "expected array of objects")
        _assert_finite_json("capabilities", self.capabilities)
        if self.deadline is not None:
            try:
                parse_aware_iso(self.deadline, "expected timezone-aware timestamp")
            except ValueError:
                raise SpecError("deadline", "expected timezone-aware timestamp") from None

    def to_json(self) -> str:
        self.__post_init__()
        return dump_json(self)

    @classmethod
    def from_json(cls, raw: str) -> "ProcessSpec":
        try:
            obj = load_object(raw)
            return cls(**obj)
        except SpecError:
            raise
        except (ValueError, TypeError, RecursionError):
            raise SpecError("schema", "malformed, missing, or unknown fields") from None
