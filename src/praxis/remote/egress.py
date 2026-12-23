"""The way out of a sandbox on a worker: the grants of the dispatch, and a report of each connection to the host."""

from collections.abc import Callable
from typing import Any

from praxis.executors.egress import EgressPolicy
from praxis.executors.protocol import ExecutionRequest
from praxis.kernel.capabilities import Resource, scope_contains
from praxis.remote.secrets import granted_scopes

KINDS = frozenset({"egress.opened", "egress.refused"})
_FIELDS = frozenset({"connection", "target", "address", "reason"})
Report = Callable[[str, dict[str, Any]], None]


def check_report(entry: Any) -> dict[str, Any]:
    """A worker tells what its proxy did. It is trusted to be honest, not to be well-formed."""
    if (
        not isinstance(entry, dict) or entry.get("connection") not in KINDS or not set(entry) <= _FIELDS
        or any(not isinstance(value, str) or len(value) > 300 for value in entry.values())
    ):
        raise ValueError("invalid_egress_report")
    return dict(entry)


class DispatchedEgress:
    """The dispatch holds the grants as they were when it was sent; a revocation arrives as a cancellation."""

    def __init__(self, report: Report):
        self.report = report

    def policy(self, request: ExecutionRequest) -> EgressPolicy | None:
        def scopes() -> tuple[str, ...]:
            return granted_scopes(request, Resource.NETWORK, "connect")
        if not scopes():
            return None
        return EgressPolicy(
            lambda host: any(scope_contains(Resource.NETWORK, scope, host) for scope in scopes()),
            lambda kind, payload: self.report(request.attempt_id, {"connection": kind, **payload}),
        )
