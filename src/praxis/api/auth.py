from collections.abc import Callable
from dataclasses import dataclass

from praxis._shared import ensure_text


@dataclass(frozen=True)
class Actor:
    identity: str
    attributes: tuple[tuple[str, str], ...] = ()

    def __post_init__(self) -> None:
        ensure_text(self.identity, "authenticated actor identity required")


def _deny_authentication(headers: dict[str, str]) -> Actor | None:
    return None


def _deny_authorization(actor: Actor, action: str, process: str | None) -> bool:
    return False


@dataclass(frozen=True)
class SecurityHooks:
    authenticate: Callable[[dict[str, str]], Actor | None] = _deny_authentication
    authorize: Callable[[Actor, str, str | None], bool] = _deny_authorization
