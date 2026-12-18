from collections.abc import Mapping
from dataclasses import asdict, dataclass
import os
from pathlib import Path
import tomllib
from typing import Any

from praxis._shared import dump_json

_VALID_LEVELS = frozenset({"DEBUG", "INFO", "WARNING", "ERROR", "CRITICAL"})


class ConfigError(ValueError):
    code = "invalid_config"

    def __init__(self, field: str, reason: str):
        self.field = field
        self.reason = reason
        super().__init__(f"{self.code}: {field}: {reason}")

    def to_dict(self) -> dict[str, str]:
        return {"code": self.code, "field": self.field, "reason": self.reason}


@dataclass(frozen=True)
class Config:
    storage_path: str = "praxis.db"
    workspace_root: str = ".praxis/workspaces"
    log_level: str = "INFO"
    max_concurrency: int = 4

    def __post_init__(self) -> None:
        for attr in ("storage_path", "workspace_root"):
            raw = getattr(self, attr)
            if not isinstance(raw, str) or not raw.strip() or "\x00" in raw:
                raise ConfigError(attr, "expected nonempty path")
        if self.log_level not in _VALID_LEVELS:
            raise ConfigError("log_level", "unsupported log level")
        if type(self.max_concurrency) is not int or self.max_concurrency < 1:
            raise ConfigError("max_concurrency", "expected positive integer")

    def to_json(self) -> str:
        return dump_json(self)


def _apply_mapping(dest: dict[str, Any], updates: Mapping[str, Any]) -> None:
    unknown = set(updates) - set(dest)
    if unknown:
        raise ConfigError("schema", "unknown configuration field")
    dest.update(updates)


def _read_toml(path: Path) -> Mapping[str, Any]:
    try:
        with path.open("rb") as fh:
            return tomllib.load(fh)
    except (OSError, ValueError) as exc:
        raise ConfigError("file", "cannot read valid TOML") from exc


def load_config(
    path: Path | None = None,
    environ: Mapping[str, str] | None = None,
    overrides: Mapping[str, Any] | None = None,
) -> Config:
    merged = asdict(Config())
    if path is not None:
        _apply_mapping(merged, _read_toml(path))
    env_map = os.environ if environ is None else environ
    for key in tuple(merged):
        env_var = f"PRAXIS_{key.upper()}"
        if env_var not in env_map:
            continue
        raw_val: Any = env_map[env_var]
        if key == "max_concurrency":
            try:
                raw_val = int(raw_val)
            except ValueError:
                raise ConfigError(key, "expected positive integer") from None
        merged[key] = raw_val
    if overrides:
        _apply_mapping(merged, overrides)
    return Config(**merged)
