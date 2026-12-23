from collections.abc import Callable, Mapping
from datetime import datetime, timezone
import json
import re
from typing import Protocol, runtime_checkable

from praxis.executors.protocol import ExecutionRequest
from praxis.kernel.capabilities import Capability, Resource, scope_contains
from praxis.kernel.secrets import SecretProvider
from praxis.observability.redaction import RedactionPolicy

SecretResolver = Callable[[ExecutionRequest, Mapping[str, str]], dict[str, str]]
VARIABLE = re.compile(r"[A-Za-z_][A-Za-z0-9_]*")


def granted_scopes(request: ExecutionRequest, resource: Resource, action: str) -> tuple[str, ...]:
    """The scopes that the dispatch of this process grants now; anything unreadable grants nothing."""
    if not request.authority_json:
        return ()
    try:
        raw = json.loads(request.authority_json)
    except ValueError:
        return ()
    if not isinstance(raw, list):
        return ()
    current = datetime.now(timezone.utc)
    scopes: list[str] = []
    for grant in raw:
        try:
            cap = Capability.from_json(json.dumps(grant))
        except (ValueError, TypeError):
            continue
        if cap.resource is not resource or action not in cap.actions or cap.recipient != request.process_id:
            continue
        if cap.expires_at is not None and datetime.fromisoformat(cap.expires_at) <= current:
            continue
        scopes.append(cap.scope)
    return tuple(scopes)


class WorkerSecrets:
    def __init__(self, provider: SecretProvider, redaction: RedactionPolicy | None = None):
        self.provider = provider
        self.redaction = redaction or RedactionPolicy()

    def granted(self, request: ExecutionRequest) -> tuple[str, ...]:
        return granted_scopes(request, Resource.SECRET, "read")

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
