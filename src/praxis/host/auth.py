import hmac
import re
import secrets

from praxis._shared import sha256_hex
from praxis.api.auth import Actor, SecurityHooks
from praxis.host.config import ClientConfig, HostConfig
from praxis.kernel.runtime import Kernel
from praxis.storage.protocol import ProcessStore

ON_BEHALF_OF = "x-praxis-on-behalf-of"
PRINCIPAL = re.compile(r"[A-Za-z0-9][A-Za-z0-9._@+-]{0,127}")
ACTION_ROLES = {
    "health": "health", "metrics": "health", "submit": "submit", "inspect": "read", "tree": "read", "events": "read",
    "control": "control", "interventions": "control", "approvals": "approve", "publication": "publish",
    "effects": "publish", "plan": "approve", "graph": "read", "receipt": "read", "receipt-key": "read",
    "gates": "approve", "workflows": "read", "quota": "read",
}


def token_digest(token: str) -> str:
    return sha256_hex(token.encode())


def new_token() -> tuple[str, str]:
    token = "praxis_" + secrets.token_urlsafe(32)
    return token, token_digest(token)


class HostSecurity:
    def __init__(self, config: HostConfig, kernel: Kernel):
        self.config = config
        self.kernel = kernel
        self.owners: dict[str, str] = {}

    def hooks(self) -> SecurityHooks:
        return SecurityHooks(self.authenticate, self.authorize)

    def authenticate(self, headers: dict[str, str]) -> Actor | None:
        scheme, _, token = headers.get("authorization", "").partition(" ")
        if scheme.lower() != "bearer" or not token:
            return None
        presented = token_digest(token)
        client: ClientConfig | None = None
        for candidate in self.config.clients:
            for digest in candidate.token_sha256:
                if hmac.compare_digest(presented, digest):
                    client = candidate
        if client is None:
            return None
        principal = headers.get(ON_BEHALF_OF)
        if principal is None:
            return Actor(client.id, (("client", client.id),))
        if not client.delegate or not PRINCIPAL.fullmatch(principal):
            return None
        return Actor(f"{client.id}/{principal}", (("client", client.id), ("principal", principal)))

    def client_of(self, actor: Actor) -> ClientConfig | None:
        return self.config.client(dict(actor.attributes).get("client", ""))

    def authorize(self, actor: Actor, action: str, process_id: str | None) -> bool:
        client = self.client_of(actor)
        role = ACTION_ROLES.get(action)
        if client is None or role is None or not (role in client.roles or "admin" in client.roles):
            return False
        if process_id is None or "admin" in client.roles:
            return True
        owner = self.owner(process_id)
        if action == "approvals" and owner is not None and self.config.approver(actor.identity):
            return True
        if owner is None:
            return process_id not in self.kernel.processes
        if dict(actor.attributes).get("principal") is not None:
            return owner == actor.identity
        return owner == client.id or owner.startswith(client.id + "/")

    def owner(self, process_id: str) -> str | None:
        seen: set[str] = set()
        pid = process_id
        while pid in self.kernel.processes and pid not in seen:
            seen.add(pid)
            parent = self.kernel.processes[pid].parent_id
            if parent is None:
                break
            pid = parent
        if pid not in self.kernel.processes:
            return None
        if pid not in self.owners:
            records = self.kernel.records
            history = (
                tuple(e.event for e in records.read_events(pid))
                if isinstance(records, ProcessStore)
                else tuple(e for e in self.kernel.events if e.process_id == pid)
            )
            created = next((e for e in history if e.type == "process.created"), None)
            actor = None if created is None else created.payload.get("actor")
            self.owners[pid] = actor if isinstance(actor, str) and actor else ""
        return self.owners[pid]
