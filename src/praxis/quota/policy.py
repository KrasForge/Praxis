"""The router policy file (``/etc/oikos/praxis-subscription-router.toml``). Strict: an unknown key is an error."""

from collections.abc import Mapping
from dataclasses import dataclass
from pathlib import Path
import re
import tomllib
from types import MappingProxyType
from typing import Any

# ADR-0013 custody enclaves. Only the first may ever leave the host: no policy file can widen this.
CLOUD_ENCLAVE = "internal_eng"
RED_ENCLAVES = frozenset({"personal_vault", "engagement_airgap", "pdk_nda_airgap"})
ENCLAVES = RED_ENCLAVES | {CLOUD_ENCLAVE}
RED_TASK_CLASS = "red_airgap_any"
CLOUD_ADAPTERS = frozenset({"claude_cli", "agy_cli"})
LOCAL_ADAPTER = "local_openai_socket"
# How `agy usage --json` names its two groups, next to the names a policy may use for them.
USAGE_GROUPS = MappingProxyType({"gemini": "gemini", "3p": "3p", "gemini_frontier": "gemini", "partner_models": "3p"})
# Variables that switch either program from the subscription to metered billing.
PAY_AS_YOU_GO = frozenset({
    "ANTHROPIC_API_KEY", "ANTHROPIC_AUTH_TOKEN", "CLAUDE_API_KEY", "GEMINI_API_KEY", "GOOGLE_API_KEY",
    "GOOGLE_APPLICATION_CREDENTIALS", "OPENAI_API_KEY",
})
LABELS = MappingProxyType({
    "claude_max": "Claude Max", "ultra_gemini": "AI Ultra • Gemini", "ultra_partner": "AI Ultra • Partner",
    "local_llama": "Local Llama (Air-Gap)",
})
NAME = re.compile(r"[a-z0-9][a-z0-9_]{0,63}")
_MODEL = re.compile(r"[A-Za-z0-9][A-Za-z0-9._:/-]{0,127}")

_GOVERNOR = frozenset({
    "billing_mode", "interactive_headroom_floor_pct", "soft_spillover_threshold_pct", "probe_cache_ttl_sec",
    "park_on_all_pools_at_floor", "allowed_cloud_enclaves", "default_enclave", "wake_margin_sec",
})
_COMMON = frozenset({"adapter", "models"})
_POOL = {
    "claude_cli": _COMMON | {"binary", "cred_dir", "window_5h_turn_budget_est", "weekly_opus_share_cap_pct"},
    "agy_cli": _COMMON | {"binary", "cred_dir", "usage_probe_cmd", "usage_group_key"},
    LOCAL_ADAPTER: _COMMON | {"unix_socket", "requires_heavy_flock", "allowed_enclaves"},
}


class PolicyError(ValueError):
    pass


@dataclass(frozen=True)
class Pool:
    id: str
    adapter: str
    models: Mapping[str, str]
    binary: str = ""
    cred_dir: str = ""
    turn_budget: int = 220
    opus_share_cap_pct: int = 65
    usage_group: str = ""
    unix_socket: str = ""
    heavy_flock: bool = False
    enclaves: frozenset[str] = frozenset({CLOUD_ENCLAVE})

    @property
    def cloud(self) -> bool:
        return self.adapter in CLOUD_ADAPTERS

    @property
    def label(self) -> str:
        return LABELS.get(self.id, self.id)


@dataclass(frozen=True)
class RouterPolicy:
    pools: Mapping[str, Pool]
    waterfalls: Mapping[str, tuple[tuple[str, str], ...]]  # task class -> (pool, tier), first choice first
    floor_pct: float = 20.0
    soft_pct: float = 30.0
    probe_ttl_s: float = 60.0
    wake_margin_s: float = 30.0
    park: bool = True
    cloud_enclaves: frozenset[str] = frozenset({CLOUD_ENCLAVE})
    default_enclave: str | None = None

    @classmethod
    def load(cls, path: Path) -> "RouterPolicy":
        try:
            return cls.parse(tomllib.loads(path.read_text(encoding="utf-8")))
        except (OSError, UnicodeError, tomllib.TOMLDecodeError) as exc:
            raise PolicyError(f"{path}: {exc}") from None

    @classmethod
    def parse(cls, data: Mapping[str, Any]) -> "RouterPolicy":
        _keys("", data, frozenset({"governor", "pools", "waterfalls"}))
        gov = _table("governor", data.get("governor", {}))
        _keys("governor", gov, _GOVERNOR)
        if gov.get("billing_mode", "subscription_only") != "subscription_only":
            raise PolicyError("governor.billing_mode: only subscription_only is supported")
        floor = _number("governor.interactive_headroom_floor_pct", gov.get("interactive_headroom_floor_pct", 20), 0, 99)
        soft = _number("governor.soft_spillover_threshold_pct", gov.get("soft_spillover_threshold_pct", 30), 0, 100)
        if soft < floor:
            raise PolicyError("governor.soft_spillover_threshold_pct: must not be below the interactive floor")
        cloud = _enclaves("governor.allowed_cloud_enclaves", gov.get("allowed_cloud_enclaves", [CLOUD_ENCLAVE]))
        if cloud & RED_ENCLAVES:
            raise PolicyError("governor.allowed_cloud_enclaves: a TLP:RED enclave never reaches a cloud pool")
        default = gov.get("default_enclave")
        if default is not None and default not in ENCLAVES:
            raise PolicyError("governor.default_enclave: unknown enclave")
        pools = {name: _pool(name, raw) for name, raw in _table("pools", data.get("pools")).items()}
        if not pools:
            raise PolicyError("pools: at least one pool is required")
        waterfalls = {
            name: _chain(name, chain, pools) for name, chain in _table("waterfalls", data.get("waterfalls")).items()
        }
        if any(pools[pool].cloud for pool, _ in waterfalls.get(RED_TASK_CLASS, ())):
            raise PolicyError(f"waterfalls.{RED_TASK_CLASS}: a cloud pool cannot serve a TLP:RED enclave")
        return cls(
            MappingProxyType(pools), MappingProxyType(waterfalls), floor, soft,
            _number("governor.probe_cache_ttl_sec", gov.get("probe_cache_ttl_sec", 60), 1, 3600),
            _number("governor.wake_margin_sec", gov.get("wake_margin_sec", 30), 0, 3600),
            _flag("governor.park_on_all_pools_at_floor", gov.get("park_on_all_pools_at_floor", True)), cloud, default,
        )


def _table(name: str, value: Any) -> Mapping[str, Any]:
    if not isinstance(value, Mapping):
        raise PolicyError(f"{name}: expected a table")
    return value


def _keys(name: str, table: Mapping[str, Any], allowed: frozenset[str]) -> None:
    if unknown := sorted(set(table) - allowed):
        raise PolicyError(f"{name or 'policy'}: unknown key(s) {', '.join(unknown)}")


def _number(name: str, value: Any, low: float, high: float) -> float:
    if type(value) not in (int, float) or not low <= value <= high:
        raise PolicyError(f"{name}: expected {low:g}..{high:g}")
    return float(value)


def _flag(name: str, value: Any) -> bool:
    if type(value) is not bool:
        raise PolicyError(f"{name}: expected true or false")
    return value


def _path(name: str, value: Any) -> str:
    if not isinstance(value, str) or not value.startswith("/"):
        raise PolicyError(f"{name}: expected an absolute path")
    return value


def _enclaves(name: str, value: Any) -> frozenset[str]:
    if not isinstance(value, list) or not all(isinstance(item, str) for item in value) or set(value) - ENCLAVES:
        raise PolicyError(f"{name}: expected some of {', '.join(sorted(ENCLAVES))}")
    return frozenset(value)


def _pool(name: str, raw: Any) -> Pool:
    where = f"pools.{name}"
    table = _table(where, raw)
    if not NAME.fullmatch(name):
        raise PolicyError(f"{where}: invalid pool name")
    adapter = table.get("adapter")
    if not isinstance(adapter, str) or adapter not in _POOL:
        raise PolicyError(f"{where}.adapter: expected one of {', '.join(sorted(_POOL))}")
    _keys(where, table, _POOL[adapter])
    local = adapter == LOCAL_ADAPTER
    models = _table(f"{where}.models", table.get("models", {"local": "local"} if local else None))
    if not models or not all(
        NAME.fullmatch(tier) and isinstance(model, str) and _MODEL.fullmatch(model) for tier, model in models.items()
    ):
        raise PolicyError(f'{where}.models: expected tiers such as {{ deep = "model" }}')
    models = MappingProxyType(dict(models))
    if local:
        enclaves = _enclaves(f"{where}.allowed_enclaves", table.get("allowed_enclaves", sorted(ENCLAVES)))
        return Pool(
            name, adapter, models, unix_socket=_path(f"{where}.unix_socket", table.get("unix_socket")),
            heavy_flock=_flag(f"{where}.requires_heavy_flock", table.get("requires_heavy_flock", True)), enclaves=enclaves,
        )
    binary, cred_dir = (_path(f"{where}.{key}", table.get(key)) for key in ("binary", "cred_dir"))
    if adapter == "claude_cli":
        return Pool(
            name, adapter, models, binary, cred_dir,
            int(_number(f"{where}.window_5h_turn_budget_est", table.get("window_5h_turn_budget_est", 220), 1, 100_000)),
            int(_number(f"{where}.weekly_opus_share_cap_pct", table.get("weekly_opus_share_cap_pct", 65), 1, 100)),
        )
    if table.get("usage_probe_cmd", ["agy", "usage", "--json"]) != ["agy", "usage", "--json"]:
        raise PolicyError(f'{where}.usage_probe_cmd: only ["agy", "usage", "--json"] is supported')
    group = table.get("usage_group_key")
    if not isinstance(group, str) or group not in USAGE_GROUPS:
        raise PolicyError(f"{where}.usage_group_key: expected one of {', '.join(sorted(USAGE_GROUPS))}")
    return Pool(name, adapter, models, binary, cred_dir, usage_group=USAGE_GROUPS[group])


def _chain(name: str, raw: Any, pools: Mapping[str, Pool]) -> tuple[tuple[str, str], ...]:
    where = f"waterfalls.{name}"
    if not NAME.fullmatch(name) or not isinstance(raw, list) or not raw or not all(isinstance(step, str) for step in raw):
        raise PolicyError(f'{where}: expected steps such as ["claude_max:deep"]')
    chain = []
    for step in raw:
        pool, _, tier = step.partition(":")
        if pool not in pools or tier not in pools[pool].models:
            raise PolicyError(f"{where}: {step} names no configured pool and tier")
        chain.append((pool, tier))
    if len(set(chain)) != len(chain):
        raise PolicyError(f"{where}: a step is listed twice")
    return tuple(chain)
