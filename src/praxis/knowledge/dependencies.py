from dataclasses import dataclass
import json
from typing import Any

from praxis.knowledge.context import ContextRequest

_DEP_FIELDS = frozenset({"context_id", "provider", "request", "required"})


class RequiredContextUnavailable(ValueError):
    pass


@dataclass(frozen=True)
class ContextDependency:
    context_id: str
    provider: str
    request: ContextRequest
    required: bool = True

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "ContextDependency":
        if not isinstance(data, dict) or not set(data).issubset(_DEP_FIELDS):
            raise ValueError("invalid context dependency")
        cid, prov = data.get("context_id"), data.get("provider")
        if not isinstance(cid, str) or not cid or not isinstance(prov, str) or not prov:
            raise ValueError("context identity and provider required")
        req_flag = data.get("required", True)
        if type(req_flag) is not bool:
            raise ValueError("context required must be boolean")
        req = ContextRequest.from_json(json.dumps(data.get("request")))
        return cls(cid, prov, req, req_flag)
