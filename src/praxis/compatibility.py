import re
from types import MappingProxyType
import warnings

_COMPONENTS = (
    "process_spec",
    "process_result",
    "event",
    "executor",
    "workspace",
    "capability",
    "contract",
    "effect",
    "effect_proposal",
    "plan",
    "worker",
    "workflow",
)
VERSIONS = MappingProxyType({
    **{comp: frozenset({1}) for comp in _COMPONENTS},
    "effect": frozenset({1, 2}), "process_graph": frozenset({2}), "receipt": frozenset({2}),
})
_IDENT_RE = re.compile(r"[A-Za-z0-9_.:/-]{1,100}")


class CompatibilityError(ValueError):
    code = "incompatible_version"


class PraxisDeprecationWarning(FutureWarning):
    pass


def negotiate(component: str, offered: list[int] | tuple[int, ...]) -> int:
    supported = VERSIONS.get(component)
    valid_offer = (
        supported is not None
        and isinstance(offered, (list, tuple))
        and bool(offered)
        and all(type(item) is int and item >= 1 for item in offered)
    )
    if not valid_offer or supported is None:
        raise CompatibilityError("invalid_version_offer")
    overlap = supported.intersection(offered)
    if not overlap:
        raise CompatibilityError("incompatible_version")
    return max(overlap)


def warn_deprecated(feature: str, *, replacement: str, removal: str) -> None:
    if any(not isinstance(token, str) or _IDENT_RE.fullmatch(token) is None for token in (feature, replacement, removal)):
        raise ValueError("invalid_deprecation_notice")
    warnings.warn(
        f"deprecated:{feature}; replacement:{replacement}; removal:{removal}",
        PraxisDeprecationWarning,
        stacklevel=2,
    )
