from urllib.parse import quote

from praxis.kernel.effect_service import EffectAdapter, ReconciliableEffectAdapter
from praxis.kernel.effects import EffectKind

IRREVERSIBLE = frozenset({EffectKind.MESSAGE_SEND, EffectKind.ARTIFACT_PUBLISH})


def reconcilable(adapter: EffectAdapter) -> bool:
    return isinstance(adapter, ReconciliableEffectAdapter)


def require_reconcilable(adapters: dict[EffectKind, EffectAdapter]) -> None:
    for kind, adapter in adapters.items():
        if kind in IRREVERSIBLE and not reconcilable(adapter):
            raise ValueError(f"effect adapter for {kind.value} must implement lookup")


def _require_abs_path(path: str, message: str) -> str:
    if not isinstance(path, str) or not path.startswith("/") or path.startswith("//"):
        raise ValueError(message)
    return path


def _keyed_path(prefix: str, key: str) -> str:
    return f"{prefix}/{quote(key, safe='')}"


def _client_rejection_reason(status: int | None) -> str | None:
    if status is not None and 400 <= status < 500 and status not in (408, 429):
        return f"rejected_{status}"
    return None
