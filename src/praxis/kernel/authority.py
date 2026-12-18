from dataclasses import dataclass
from datetime import datetime
from typing import Any

from praxis._shared import ensure_text
from praxis.kernel.capabilities import Capability, Resource, scope_contains
from praxis.kernel.events import Event
from praxis.kernel.process import now

_DEFAULT_EXECUTOR_ACTIONS = frozenset({"execute", "control"})
_DEFAULT_WORKSPACE_ACTIONS = frozenset({"create", "inspect", "snapshot", "destroy"})


@dataclass(frozen=True)
class Decision:
    allowed: bool
    reason: str
    capability_id: str | None = None


class AuthorizationError(PermissionError):
    code = "capability_denied"


class Authority:
    def __init__(self, *, execution_defaults: frozenset[str] = frozenset()):
        self.execution_defaults = execution_defaults
        self.grants: dict[str, Capability] = {}
        self.events: list[Event] = []
        self.parents: dict[str, str | None] = {}
        self.revoked: set[str] = set()

    def _emit(
        self,
        process_id: str,
        event_type: str,
        payload: dict[str, Any],
        *,
        parent_id: str | None = None,
    ) -> None:
        self.events.append(Event(process_id, event_type, payload, parent_id=parent_id))

    def _grants_for(self, recipient: str) -> list[Capability]:
        return sorted(
            (cap for cap in self.grants.values() if cap.recipient == recipient),
            key=lambda cap: cap.capability_id,
        )

    def _chain_defect(self, capability: Capability) -> str | None:
        seen: set[str] = set()
        cutoff = datetime.fromisoformat(now())
        cur = capability
        while True:
            cid = cur.capability_id
            if cid in seen:
                return "capability_lineage_cycle"
            seen.add(cid)
            if cid in self.revoked:
                return "capability_revoked"
            if cur.expires_at is not None and datetime.fromisoformat(cur.expires_at) <= cutoff:
                return "capability_expired"
            if cur.parent_id is None:
                return None if cur.issuer == "kernel" else "forged_capability_provenance"
            upstream = self.grants.get(cur.parent_id)
            if upstream is None or upstream.recipient != cur.issuer or not cur.is_subset_of(upstream):
                return "broken_capability_lineage"
            if self.parents.get(cur.recipient) != cur.issuer:
                return "broken_process_lineage"
            cur = upstream

    def configure_process(self, process_id: str, parent_id: str | None = None) -> None:
        if process_id in self.parents:
            raise ValueError("process already configured")
        if parent_id is not None and parent_id not in self.parents:
            raise ValueError("unknown parent")
        self.parents[process_id] = parent_id
        for exec_name in sorted(self.execution_defaults):
            self.issue(process_id, Resource.EXECUTOR, _DEFAULT_EXECUTOR_ACTIONS, exec_name)
        if self.execution_defaults:
            self.issue(process_id, Resource.WORKSPACE, _DEFAULT_WORKSPACE_ACTIONS, process_id)

    def issue(
        self,
        recipient: str,
        resource: Resource,
        actions: frozenset[str],
        scope: str,
        *,
        expires_at: str | None = None,
        max_bytes: int | None = None,
    ) -> Capability:
        cap = Capability(
            resource,
            actions,
            scope,
            "kernel",
            recipient,
            expires_at=expires_at,
            max_bytes=max_bytes,
        )
        self.grants[cap.capability_id] = cap
        self._emit(
            recipient,
            "capability.issued",
            {"capability_id": cap.capability_id, "capability": cap.to_json()},
        )
        return cap

    def authorize(
        self,
        recipient: str,
        resource: Resource,
        action: str,
        target: str,
        *,
        byte_count: int | None = None,
    ) -> Decision:
        verdict = Decision(False, "no_matching_capability")
        for cap in self._grants_for(recipient):
            if cap.resource != resource or action not in cap.actions:
                continue
            if not scope_contains(resource, cap.scope, target):
                continue
            defect = self._chain_defect(cap)
            if defect is not None:
                verdict = Decision(False, defect)
                continue
            if cap.max_bytes is not None and (
                type(byte_count) is not int or byte_count < 0 or byte_count > cap.max_bytes
            ):
                verdict = Decision(False, "constraint_exceeded")
                continue
            verdict = Decision(True, "allowed", cap.capability_id)
            break
        self._emit(
            recipient,
            "capability.decision",
            {
                "resource": resource.value,
                "action": action,
                "allowed": verdict.allowed,
                "reason": verdict.reason,
                "capability_id": verdict.capability_id,
            },
        )
        return verdict

    def view(self, recipient: str) -> tuple[Capability, ...]:
        return tuple(cap for cap in self._grants_for(recipient) if self._chain_defect(cap) is None)

    def require(self, recipient: str, resource: Resource, action: str, target: str) -> None:
        verdict = self.authorize(recipient, resource, action, target)
        if not verdict.allowed:
            raise AuthorizationError(verdict.reason)

    def delegate(
        self,
        parent_id: str,
        child_id: str,
        capability_id: str,
        *,
        actions: frozenset[str],
        scope: str,
        max_bytes: int | None = None,
        expires_at: str | None = None,
    ) -> Capability:
        upstream = self.grants.get(capability_id)
        if upstream is None or upstream.recipient != parent_id:
            raise AuthorizationError("unknown_parent_capability")
        if self.parents.get(child_id) != parent_id or child_id not in self.parents:
            raise AuthorizationError("not_direct_child")
        defect = self._chain_defect(upstream)
        if defect is not None:
            raise AuthorizationError(defect)
        delegated = Capability(
            upstream.resource,
            actions,
            scope,
            parent_id,
            child_id,
            parent_id=capability_id,
            max_bytes=upstream.max_bytes if max_bytes is None else max_bytes,
            expires_at=upstream.expires_at if expires_at is None else expires_at,
        )
        if not delegated.is_subset_of(upstream):
            raise AuthorizationError("delegation_widens_authority")
        self.grants[delegated.capability_id] = delegated
        self._emit(
            child_id,
            "capability.delegated",
            {
                "capability_id": delegated.capability_id,
                "parent_capability_id": capability_id,
                "capability": delegated.to_json(),
                "issuer": parent_id,
                "recipient": child_id,
                "issued_at": delegated.issued_at,
            },
            parent_id=parent_id,
        )
        return delegated

    def revoke(self, capability_id: str, *, actor: str, reason: str) -> None:
        cap = self.grants.get(capability_id)
        if cap is None:
            raise AuthorizationError("unknown_capability")
        if actor not in ("kernel", cap.issuer, cap.recipient):
            raise AuthorizationError("revocation_denied")
        ensure_text(reason, "revocation reason required")
        if capability_id in self.revoked:
            return
        self.revoked.add(capability_id)
        self._emit(
            cap.recipient,
            "capability.revoked",
            {"capability_id": capability_id, "actor": actor, "reason": reason},
        )
