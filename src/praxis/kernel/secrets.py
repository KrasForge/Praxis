from collections.abc import Mapping
import re
from typing import Protocol

from praxis.kernel.authority import Authority, AuthorizationError
from praxis.kernel.capabilities import Resource
from praxis.observability.redaction import RedactionPolicy

_ENV_VAR_RE = re.compile(r"[A-Za-z_][A-Za-z0-9_]*")
_MAX_SECRET_BYTES = 65_536


class SecretProvider(Protocol):
    def resolve(self, name: str) -> str: ...


class SecretAccess:
    def __init__(self, provider: SecretProvider, authority: Authority, redaction: RedactionPolicy):
        self.provider = provider
        self.authority = authority
        self.redaction = redaction

    def environment(self, process_id: str, bindings: Mapping[str, str]) -> dict[str, str]:
        for env_key, secret_name in bindings.items():
            valid_key = isinstance(env_key, str) and _ENV_VAR_RE.fullmatch(env_key) is not None
            valid_name = isinstance(secret_name, str) and bool(secret_name)
            if not (valid_key and valid_name):
                raise ValueError("invalid_secret_binding")

        # Check all capabilities before querying the provider for any secret.
        for secret_name in bindings.values():
            verdict = self.authority.authorize(process_id, Resource.SECRET, "read", secret_name)
            if not verdict.allowed:
                raise AuthorizationError("secret_capability_denied")

        resolved_env: dict[str, str] = {}
        try:
            for env_key, secret_name in bindings.items():
                secret_val = self.provider.resolve(secret_name)
                if (
                    not isinstance(secret_val, str)
                    or not secret_val
                    or "\x00" in secret_val
                    or len(secret_val) > _MAX_SECRET_BYTES
                ):
                    raise ValueError("invalid_secret_value")
                self.redaction.register(secret_val)
                resolved_env[env_key] = secret_val
        except Exception:
            raise ValueError("secret_provider_unavailable") from None
        return resolved_env
