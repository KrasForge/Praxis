from dataclasses import asdict, dataclass, field
from datetime import datetime
from enum import Enum
import ipaddress
import json
from pathlib import Path
import re

from praxis._shared import ensure_int, ensure_text, ensure_uuid, ensure_v1, fresh_uuid, parse_aware_iso, utc_now
from praxis.kernel.parsing import load_object

_HOST_LABEL_RE = re.compile(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?")


class Resource(str, Enum):
    FILESYSTEM = "filesystem"
    NETWORK = "network"
    EXECUTOR = "executor"
    WORKSPACE = "workspace"
    SECRET = "secret"
    EFFECT = "effect"
    MCP = "mcp"


ACTIONS = {
    Resource.FILESYSTEM: frozenset({"read", "write"}),
    Resource.NETWORK: frozenset({"connect", "listen"}),
    Resource.EXECUTOR: frozenset({"execute", "shell", "control"}),
    Resource.WORKSPACE: frozenset({"create", "inspect", "snapshot", "commit", "destroy"}),
    Resource.SECRET: frozenset({"read"}),
    Resource.EFFECT: frozenset({"stage", "apply", "approve"}),
    Resource.MCP: frozenset({"call"}),
}


def _normalize_network(scope: str) -> str:
    is_wild = scope.startswith("*.")
    target = scope[2:] if is_wild else scope
    try:
        addr = ipaddress.ip_address(target)
    except ValueError:
        addr = None
    if addr is not None:
        if is_wild:
            raise ValueError("IP wildcards are unsupported")
        return str(addr)
    ascii_host = target.rstrip(".").encode("idna").decode("ascii").lower()
    labels = ascii_host.split(".")
    if len(ascii_host) > 253 or any(_HOST_LABEL_RE.fullmatch(part) is None for part in labels):
        raise ValueError("invalid network host scope")
    return f"*.{ascii_host}" if is_wild else ascii_host


def normalize_scope(resource: Resource, scope: str) -> str:
    if not isinstance(scope, str) or not scope or "\x00" in scope:
        raise ValueError("invalid resource scope")
    if scope == "*":
        return "*"
    if resource is Resource.FILESYSTEM:
        fs_path = Path(scope)
        if not fs_path.is_absolute():
            raise ValueError("filesystem scope must be absolute")
        return str(fs_path.resolve())
    if resource is Resource.NETWORK:
        return _normalize_network(scope)
    if resource is Resource.MCP and scope.endswith("/*") and "*" not in scope[:-1]:
        return scope
    if "*" in scope:
        raise ValueError("partial wildcard is unsupported")
    return scope


def scope_contains(resource: Resource, granted: str, requested: str) -> bool:
    try:
        norm_granted = normalize_scope(resource, granted)
        norm_requested = normalize_scope(resource, requested)
    except (ValueError, OSError, UnicodeError, RuntimeError):
        return False
    if norm_granted == "*":
        return True
    if norm_requested == "*":
        return False
    if resource is Resource.FILESYSTEM:
        return Path(norm_requested).is_relative_to(Path(norm_granted))
    if resource is Resource.NETWORK and norm_granted.startswith("*."):
        suffix = norm_granted[1:]
        return norm_requested == norm_granted or norm_requested.removeprefix("*.").endswith(suffix)
    if resource is Resource.MCP and norm_granted.endswith("/*"):
        return norm_requested.startswith(norm_granted[:-1])
    return norm_granted == norm_requested


@dataclass(frozen=True)
class Capability:
    resource: Resource
    actions: frozenset[str]
    scope: str
    issuer: str
    recipient: str
    capability_id: str = field(default_factory=fresh_uuid)
    parent_id: str | None = None
    issued_at: str = field(default_factory=utc_now)
    expires_at: str | None = None
    max_bytes: int | None = None
    schema_version: int = 1

    def __post_init__(self) -> None:
        if not isinstance(self.resource, Resource):
            raise ValueError("unknown capability resource")
        if not isinstance(self.actions, frozenset) or not self.actions or not self.actions.issubset(ACTIONS[self.resource]):
            raise ValueError("invalid capability actions")
        for item in (self.scope, self.issuer, self.recipient):
            ensure_text(item, "capability scope and provenance required", no_nul=True)
        object.__setattr__(self, "scope", normalize_scope(self.resource, self.scope))
        ensure_uuid(self.capability_id)
        if self.parent_id is not None:
            ensure_uuid(self.parent_id)
            if self.parent_id == self.capability_id:
                raise ValueError("self-delegation")
        issued_dt = parse_aware_iso(self.issued_at, "issued_at must have timezone")
        if self.expires_at is not None:
            exp_dt = parse_aware_iso(self.expires_at, "invalid capability expiration")
            if exp_dt <= issued_dt:
                raise ValueError("invalid capability expiration")
        if self.max_bytes is not None:
            ensure_int(self.max_bytes, "invalid byte constraint", minimum=0)
        ensure_v1(self.schema_version, "unsupported capability version")

    def is_subset_of(self, parent: "Capability") -> bool:
        if self.resource != parent.resource or not self.actions.issubset(parent.actions):
            return False
        if not scope_contains(self.resource, parent.scope, self.scope):
            return False
        if parent.max_bytes is not None and (self.max_bytes is None or self.max_bytes > parent.max_bytes):
            return False
        if parent.expires_at is not None:
            if self.expires_at is None:
                return False
            if datetime.fromisoformat(self.expires_at) > datetime.fromisoformat(parent.expires_at):
                return False
        return True

    def to_json(self) -> str:
        encoded = asdict(self)
        encoded["actions"] = sorted(self.actions)
        return json.dumps(encoded, sort_keys=True)

    @classmethod
    def from_json(cls, raw: str) -> "Capability":
        try:
            obj = load_object(raw)
            obj["resource"] = Resource(obj["resource"])
            raw_actions = obj["actions"]
            if not isinstance(raw_actions, list) or len(raw_actions) != len(set(raw_actions)):
                raise ValueError("actions must be a unique array")
            obj["actions"] = frozenset(raw_actions)
            return cls(**obj)
        except (ValueError, TypeError, KeyError, AttributeError, OSError, RuntimeError) as exc:
            raise ValueError("invalid capability") from exc
