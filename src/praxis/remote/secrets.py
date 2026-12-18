from collections.abc import Callable, Mapping
import json
import re
from typing import Protocol, runtime_checkable

from praxis.executors.protocol import ExecutionRequest
from praxis.kernel.capabilities import Resource, scope_contains
from praxis.kernel.secrets import SecretProvider
from praxis.observability.redaction import RedactionPolicy

SecretResolver = Callable[[ExecutionRequest, Mapping[str, str]], dict[str, str]]
VARIABLE = re.compile(r"[A-Za-z_][A-Za-z0-9_]*")


class WorkerSecrets:
    def __init__(self, provider: SecretProvider, redaction: RedactionPolicy | None = None):
        self.provider = provider
        self.redaction = redaction or RedactionPolicy()

    def granted(self, request: ExecutionRequest) -> tuple[str, ...]:
        if not request.authority_json:
            return ()
        return tuple(
            str(g.get("scope"))
            for g in json.loads(request.authority_json)
            if isinstance(g, dict) and g.get("resource") == Resource.SECRET.value and "read" in (g.get("actions") or [])
        )

    def environment(self, request: ExecutionRequest, bindings: Mapping[str, str]) -> dict[str, str]:
        if any(
            not isinstance(k, str) or not VARIABLE.fullmatch(k) or not isinstance(n, str) or not n
            for k, n in bindings.items()
        ):
            raise ValueError("invalid_secret_binding")
        scopes = self.granted(request)
        values: dict[str, str] = {}
        for key, name in sorted(bindings.items()):
            if not any(scope_contains(Resource.SECRET, scope, name) for scope in scopes):
                continue
            try:
                value = self.provider.resolve(name)
            except Exception:
                raise ValueError("secret_provider_unavailable") from None
            if not isinstance(value, str) or not value or "\x00" in value or len(value) > 65536:
                raise ValueError("invalid_secret_value")
            self.redaction.register(value)
            values[key] = value
        return values


@runtime_checkable
class SecretConsumer(Protocol):
    def bind_secrets(self, resolver: SecretResolver) -> None: ...
