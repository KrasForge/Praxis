"""What a process may touch, as one value with a computed meet (PRAXIS-INV-03).

Every set field is laminar: two entries either contain one another or have nothing in common. The meet of two
sets is therefore the set of pairwise meets without the entries another one covers, and that form is unique.
"""

from collections.abc import Callable, Iterable
from dataclasses import dataclass, fields
from functools import lru_cache
import json
from pathlib import PurePosixPath
import re
from typing import Any

from praxis._shared import dump_json, ensure_int
from praxis.kernel.capabilities import Resource, normalize_scope, scope_contains

_NAME = r"[A-Za-z0-9][A-Za-z0-9_.-]{0,127}"
_MCP = re.compile(rf"\*|{_NAME}(/(\*|{_NAME}))?")
_SECRET = re.compile(r"[A-Za-z0-9][A-Za-z0-9_./:-]{0,255}")
_GLOB = frozenset("*?[]")
_MAX_ENTRIES = 256

Covers = Callable[[str, str], bool]


class GrantError(ValueError):
    def __init__(self, code: str, field: str):
        self.code, self.field = code, field
        super().__init__(f"{code}: {field}")


def _path(value: str, *, absolute: bool) -> str:
    """A path stands for itself and all below it; ``p/**`` is another spelling of ``p``."""
    if absolute:
        trimmed = "/" if value == "/**" else value.removesuffix("/**")
    else:
        trimmed = "." if value == "**" else value.removesuffix("/**")
    path = PurePosixPath(trimmed)
    if not trimmed or "\x00" in trimmed or _GLOB & set(trimmed) or ".." in path.parts or path.is_absolute() is not absolute:
        raise ValueError("invalid path scope")
    if absolute and trimmed.startswith("//"):
        raise ValueError("invalid path scope")
    return str(path)


def path_covers(outer: str, inner: str) -> bool:
    """Both in normal form, as ``_path`` returns them."""
    return outer == inner or outer in ("/", ".") or inner.startswith(outer + "/")


@lru_cache(maxsize=4096)
def _host_covers(outer: str, inner: str) -> bool:
    return scope_contains(Resource.NETWORK, outer, inner)


def mcp_covers(outer: str, inner: str) -> bool:
    if outer in ("*", inner):
        return True
    return outer.endswith("/*") and inner.startswith(outer[:-1])


def _mcp(value: str) -> str:
    if _MCP.fullmatch(value) is None:
        raise ValueError("invalid mcp scope")
    return value if value == "*" or "/" in value else value + "/*"


def _secret(value: str) -> str:
    if _SECRET.fullmatch(value) is None:
        raise ValueError("invalid secret handle")
    return value


_SETS: dict[str, tuple[Callable[[str], str], Covers]] = {
    "fs_read": (lambda v: _path(v, absolute=True), path_covers),
    "fs_stage_write": (lambda v: _path(v, absolute=False), path_covers),
    "net_egress_fqdns": (lambda v: normalize_scope(Resource.NETWORK, v), _host_covers),
    "mcp_scopes": (_mcp, mcp_covers),
    "secret_handles": (_secret, lambda a, b: a == b),
}
_LIMITS = ("cpu_sec", "mem_mb")


def _reduce(values: Iterable[str], covers: Covers) -> frozenset[str]:
    unique = frozenset(values)
    return frozenset(v for v in unique if not any(o != v and covers(o, v) for o in unique))


def _least(a: int | None, b: int | None) -> int | None:
    return b if a is None else a if b is None else min(a, b)


@dataclass(frozen=True)
class AuthorityGrant:
    """``AuthorityGrant()`` holds nothing. A limit of ``None`` sets no bound of its own; the host still has one."""

    fs_read: frozenset[str] = frozenset()
    fs_stage_write: frozenset[str] = frozenset()
    net_egress_fqdns: frozenset[str] = frozenset()
    mcp_scopes: frozenset[str] = frozenset()
    secret_handles: frozenset[str] = frozenset()
    cpu_sec: int | None = None
    mem_mb: int | None = None

    def __post_init__(self) -> None:
        for name, (normalize, covers) in _SETS.items():
            raw = getattr(self, name)
            if not isinstance(raw, frozenset) or len(raw) > _MAX_ENTRIES or any(not isinstance(v, str) for v in raw):
                raise GrantError("invalid_authority", name)
            try:
                normal = _reduce((normalize(v) for v in raw), covers)
            except (ValueError, UnicodeError):
                raise GrantError("invalid_authority", name) from None
            object.__setattr__(self, name, normal)
        for name in _LIMITS:
            limit = getattr(self, name)
            if limit is not None:
                try:
                    ensure_int(limit, "limit", minimum=1, maximum=2**31 - 1)
                except ValueError:
                    raise GrantError("invalid_authority", name) from None

    def meet(self, other: "AuthorityGrant") -> "AuthorityGrant":
        common: dict[str, Any] = {}
        for name, (_, covers) in _SETS.items():
            mine, theirs = getattr(self, name), getattr(other, name)
            common[name] = frozenset(
                [a for a in mine if any(covers(b, a) for b in theirs)] + [b for b in theirs if any(covers(a, b) for a in mine)]
            )
        common.update({n: _least(getattr(self, n), getattr(other, n)) for n in _LIMITS})
        return AuthorityGrant(**common)

    __and__ = meet

    def exceeds(self, other: "AuthorityGrant") -> str | None:
        """The first field in which this grant is not below ``other``."""
        common = self.meet(other)
        return next((f.name for f in fields(self) if getattr(common, f.name) != getattr(self, f.name)), None)

    def __le__(self, other: "AuthorityGrant") -> bool:
        return self.exceeds(other) is None

    def delegate(self, requested: "AuthorityGrant") -> "AuthorityGrant":
        """What a child gets. Asking for more than the parent holds is an error, not silently cut down."""
        beyond = requested.exceeds(self)
        if beyond in _LIMITS and getattr(requested, beyond) is None:
            beyond = replace_limits(requested, self).exceeds(self)  # an unset limit inherits the parent's
        if beyond is not None:
            raise GrantError("authority_escalation", beyond)
        return self.meet(requested)

    def may_stage(self, path: str) -> bool:
        return any(path_covers(scope, path) for scope in self.fs_stage_write)

    def to_dict(self) -> dict[str, Any]:
        return {
            **{name: sorted(getattr(self, name)) for name in _SETS},
            **{name: getattr(self, name) for name in _LIMITS},
        }

    def to_json(self) -> str:
        return dump_json(self.to_dict())

    @classmethod
    def from_dict(cls, raw: Any) -> "AuthorityGrant":
        if not isinstance(raw, dict):
            raise GrantError("invalid_authority", "authority")
        unknown = set(raw) - _SETS.keys() - set(_LIMITS)
        if unknown:
            raise GrantError("unknown_field", min(map(str, unknown)))
        values: dict[str, Any] = {name: raw.get(name) for name in _LIMITS}
        for name in _SETS:
            entries = raw.get(name, [])
            if not isinstance(entries, list) or any(not isinstance(v, str) for v in entries):
                raise GrantError("invalid_authority", name)
            values[name] = frozenset(entries)
        return cls(**values)

    @classmethod
    def from_json(cls, raw: str) -> "AuthorityGrant":
        return cls.from_dict(json.loads(raw))


def replace_limits(grant: AuthorityGrant, bound: AuthorityGrant) -> AuthorityGrant:
    values = {f.name: getattr(grant, f.name) for f in fields(grant)}
    return AuthorityGrant(**{**values, **{n: values[n] if values[n] is not None else getattr(bound, n) for n in _LIMITS}})
