from dataclasses import dataclass, field
import json
from typing import Any

from praxis._shared import dump_json, ensure_int, ensure_text, ensure_v1, is_rel_posix
from praxis.kernel.events import _validate_json

_COLLECTION_FIELDS = ("required_outputs", "invariants", "validators", "acceptance_checks", "quorum_checks")


@dataclass(frozen=True)
class Check:
    check_id: str
    validator: str
    required: bool = True
    parameters: dict[str, Any] = field(default_factory=dict)

    def __post_init__(self) -> None:
        ensure_text(self.check_id, "check identity and validator required")
        ensure_text(self.validator, "check identity and validator required")
        if type(self.required) is not bool or not isinstance(self.parameters, dict):
            raise ValueError("invalid check configuration")
        _validate_json(self.parameters)


@dataclass(frozen=True)
class Contract:
    required_outputs: tuple[str, ...] = ()
    invariants: tuple[Check, ...] = ()
    validators: tuple[Check, ...] = ()
    acceptance_checks: tuple[str, ...] = ()
    quorum: int | None = None
    quorum_checks: tuple[str, ...] = ()
    schema_version: int = 1

    def __post_init__(self) -> None:
        ensure_v1(self.schema_version, "unsupported contract version")
        for out_path in self.required_outputs:
            if not is_rel_posix(out_path):
                raise ValueError("invalid required output")
        all_checks = (*self.invariants, *self.validators)
        if not all(isinstance(chk, Check) for chk in all_checks):
            raise ValueError("invalid validator check")
        known_ids = {chk.check_id for chk in all_checks}
        if len(known_ids) != len(all_checks) or len(set(self.required_outputs)) != len(self.required_outputs):
            raise ValueError("duplicate contract identity")
        if not set(self.acceptance_checks).issubset(known_ids):
            raise ValueError("unknown acceptance check")
        quorum_set = set(self.quorum_checks)
        if not quorum_set.issubset(known_ids) or len(quorum_set) != len(self.quorum_checks):
            raise ValueError("invalid quorum eligibility")
        if self.quorum is None:
            if self.quorum_checks:
                raise ValueError("quorum threshold required")
        else:
            ensure_int(self.quorum, "invalid quorum threshold", minimum=1, maximum=len(self.quorum_checks))

    @property
    def decides(self) -> bool:
        """Whether some output could fail this contract. An empty or purely advisory one approves anything."""
        return bool(
            self.required_outputs or self.invariants or self.acceptance_checks or self.quorum is not None
            or any(check.required for check in self.validators)
        )

    def to_json(self) -> str:
        return dump_json(self)

    @classmethod
    def from_json(cls, raw: str) -> "Contract":
        try:
            obj = json.loads(raw)
            if not isinstance(obj, dict):
                raise ValueError("contract must be an object")
            for field_name in _COLLECTION_FIELDS:
                raw_items = obj.get(field_name, [])
                if not isinstance(raw_items, list):
                    raise ValueError("contract collections must be arrays")
                if field_name in ("invariants", "validators"):
                    obj[field_name] = tuple(Check(**entry) for entry in raw_items)
                else:
                    obj[field_name] = tuple(raw_items)
            return cls(**obj)
        except (TypeError, ValueError, KeyError, RecursionError) as exc:
            raise ValueError("invalid contract") from exc
