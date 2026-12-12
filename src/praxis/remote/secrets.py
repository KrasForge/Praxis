"""TM-7 on a remote worker: opaque secret names in, values only inside the authorized run.

The controller never resolves a value for a remote run and a dispatch never carries one. The worker
owns its bindings (environment variable -> secret name) and its provider. ``WorkerSecrets`` resolves
a binding only when the kernel's grant view in the dispatch holds ``secret:read`` for that name;
other bindings are skipped, never resolved. Every resolved value is registered with the worker's
``RedactionPolicy``, which ``WorkerNode`` applies to outcomes and events before they are journaled
or sent to the kernel.
"""

import json
import re
from collections.abc import Callable, Mapping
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
        """Secret scopes the kernel granted this process (from the dispatch's grant view)."""
        if not request.authority_json:
            return ()
        grants = json.loads(request.authority_json)
        return tuple(str(g.get("scope")) for g in grants if isinstance(g, dict)
                     and g.get("resource") == Resource.SECRET.value and "read" in (g.get("actions") or []))

    def environment(self, request: ExecutionRequest, bindings: Mapping[str, str]) -> dict[str, str]:
        if any(not isinstance(key, str) or not VARIABLE.fullmatch(key) or not isinstance(name, str) or not name
               for key, name in bindings.items()):
            raise ValueError("invalid_secret_binding")
        scopes = self.granted(request)
        values = {}
        for key, name in sorted(bindings.items()):
            if not any(scope_contains(Resource.SECRET, scope, name) for scope in scopes):
                continue  # not granted to this process: never resolved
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
    """An executor that receives granted secrets from the worker (never from the dispatch)."""

    def bind_secrets(self, resolver: SecretResolver) -> None: ...
