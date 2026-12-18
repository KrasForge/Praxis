from collections.abc import Callable
import json
import logging
import re
from typing import Any

REDACTED = "[REDACTED]"
_MAX_DEPTH = 32
_SENSITIVE_KEY = re.compile(
    r"secret|password|credential|authorization|api.?key|access.?token|private.?key|capabilit|^environment$",
    re.IGNORECASE,
)


def _sort_secrets(items: tuple[str, ...]) -> tuple[str, ...]:
    # Longest-first prevents shorter secrets from partially masking longer ones.
    return tuple(sorted((tok for tok in items if tok), key=len, reverse=True))


def _replace_secrets(text: str, secrets: tuple[str, ...]) -> str:
    for token in secrets:
        text = text.replace(token, REDACTED)
    return text


class RedactionPolicy:
    def __init__(self, secrets: tuple[str, ...] = ()):
        self._secrets = _sort_secrets(secrets)

    def register(self, secret: str) -> None:
        if secret and secret not in self._secrets:
            self._secrets = _sort_secrets((*self._secrets, secret))

    def clean(self, value: Any, *, _depth: int = 0) -> Any:
        if _depth > _MAX_DEPTH:
            return REDACTED
        next_depth = _depth + 1
        if isinstance(value, dict):
            cleaned: dict[Any, Any] = {}
            for raw_k, raw_v in value.items():
                key_text = str(raw_k)
                clean_k = self.clean(key_text, _depth=next_depth)
                cleaned[clean_k] = REDACTED if _SENSITIVE_KEY.search(key_text) else self.clean(raw_v, _depth=next_depth)
            return cleaned
        if isinstance(value, (list, tuple)):
            return [self.clean(item, _depth=next_depth) for item in value]
        if isinstance(value, str):
            stripped = value.lstrip()
            if stripped.startswith(("{", "[")):
                try:
                    return json.dumps(self.clean(json.loads(value), _depth=next_depth), sort_keys=True)
                except (ValueError, RecursionError):
                    return REDACTED
            return _replace_secrets(value, self._secrets)
        return value

    def scrub(self, value: Any, *, _depth: int = 0) -> Any:
        if _depth > _MAX_DEPTH:
            return REDACTED
        next_depth = _depth + 1
        if isinstance(value, dict):
            return {self.scrub(k, _depth=next_depth): self.scrub(v, _depth=next_depth) for k, v in value.items()}
        if isinstance(value, (list, tuple)):
            return [self.scrub(item, _depth=next_depth) for item in value]
        if isinstance(value, str):
            return _replace_secrets(value, self._secrets)
        return value

    def emit(self, sink: Callable[[Any], None], value: Any) -> None:
        sink(self.clean(value))


class RedactingLogFilter(logging.Filter):
    def __init__(self, policy: RedactionPolicy):
        super().__init__()
        self.policy = policy

    def filter(self, record: logging.LogRecord) -> bool:
        record.msg = self.policy.clean(record.getMessage())
        record.args = ()
        record.exc_info = None
        record.exc_text = None
        record.stack_info = None
        attrs = record.__dict__
        for key, val in tuple(attrs.items()):
            if _SENSITIVE_KEY.search(key):
                attrs[key] = REDACTED
            elif isinstance(val, (str, dict, list, tuple)):
                attrs[key] = self.policy.clean(val)
        return True
