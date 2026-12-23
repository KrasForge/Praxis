import base64
from dataclasses import dataclass, field, replace
from enum import Enum
from typing import Any

from praxis._shared import dump_json, ensure_int, ensure_text, fresh_uuid
from praxis.kernel.capabilities import ACTIONS, Resource, normalize_scope
from praxis.kernel.events import _validate_json
from praxis.kernel.parsing import load_object


class EffectKind(str, Enum):
    FILE_WRITE = "file_write"
    GIT_COMMIT = "git_commit"
    MESSAGE_SEND = "message_send"
    ARTIFACT_PUBLISH = "artifact_publish"
    EXTERNAL = "external"


class EffectStatus(str, Enum):
    PROPOSED = "proposed"
    APPROVED = "approved"
    APPLYING = "applying"
    APPLIED = "applied"
    FAILED = "failed"
    REJECTED = "rejected"
    COMPENSATING = "compensating"
    COMPENSATED = "compensated"


EFFECT_TRANSITIONS = {
    EffectStatus.PROPOSED: frozenset({EffectStatus.APPROVED, EffectStatus.REJECTED}),
    EffectStatus.APPROVED: frozenset({EffectStatus.APPLYING, EffectStatus.REJECTED}),
    EffectStatus.APPLYING: frozenset({EffectStatus.APPLIED, EffectStatus.FAILED}),
    EffectStatus.APPLIED: frozenset({EffectStatus.COMPENSATING}),
    # Back to APPLIED only when the adapter knows that nothing was undone.
    EffectStatus.COMPENSATING: frozenset({EffectStatus.COMPENSATED, EffectStatus.APPLIED}),
    EffectStatus.COMPENSATED: frozenset(),
    EffectStatus.FAILED: frozenset(),
    EffectStatus.REJECTED: frozenset(),
}

# A version 1 reader knows none of these, so an effect becomes version 2 when it first enters one.
V2_STATUSES = frozenset({EffectStatus.COMPENSATING, EffectStatus.COMPENSATED})

_REQUIRED_PAYLOAD_KEYS = {
    EffectKind.FILE_WRITE: frozenset({"content_base64"}),
    EffectKind.GIT_COMMIT: frozenset({"message", "expected_head"}),
    EffectKind.MESSAGE_SEND: frozenset({"text"}),
    EffectKind.ARTIFACT_PUBLISH: frozenset({"artifact_ref", "media_type"}),
}
_SCOPE_PREFIX = {
    EffectKind.GIT_COMMIT: "git",
    EffectKind.MESSAGE_SEND: "message",
    EffectKind.ARTIFACT_PUBLISH: "artifact",
}


@dataclass(frozen=True)
class EffectAuthority:
    resource: Resource
    action: str
    scope: str

    def __post_init__(self) -> None:
        if not isinstance(self.resource, Resource) or self.action not in ACTIONS[self.resource]:
            raise ValueError("invalid effect authority")
        object.__setattr__(self, "scope", normalize_scope(self.resource, self.scope))


@dataclass(frozen=True)
class Effect:
    process_id: str
    attempt_id: str
    kind: EffectKind
    target: str
    payload: dict[str, Any]
    reversible: bool
    authority: EffectAuthority
    effect_id: str = field(default_factory=fresh_uuid)
    idempotency_key: str = field(default_factory=fresh_uuid)
    status: EffectStatus = EffectStatus.PROPOSED
    version: int = 0
    schema_version: int = 1

    def __post_init__(self) -> None:
        for item in (self.process_id, self.attempt_id, self.target, self.effect_id, self.idempotency_key):
            ensure_text(item, "effect identity and target required", no_nul=True)
        if not isinstance(self.kind, EffectKind) or not isinstance(self.status, EffectStatus):
            raise ValueError("invalid effect type or status")
        if type(self.reversible) is not bool or not isinstance(self.authority, EffectAuthority) or not isinstance(self.payload, dict):
            raise ValueError("invalid effect fields")
        ensure_int(self.version, "invalid effect version", minimum=0)
        ensure_int(self.schema_version, "invalid effect version", minimum=2 if self.status in V2_STATUSES else 1, maximum=2)
        _validate_json(self.payload)
        self._verify_typed_contract()

    def _verify_typed_contract(self) -> None:
        req = _REQUIRED_PAYLOAD_KEYS.get(self.kind)
        if req is None:
            return
        keys = frozenset(self.payload)
        if not req.issubset(keys) or not keys.issubset(req | {"metadata"}):
            raise ValueError("invalid typed effect payload")
        if any(not isinstance(self.payload[k], str) for k in req):
            raise ValueError("typed effect fields must be strings")
        if self.kind is EffectKind.FILE_WRITE:
            base64.b64decode(self.payload["content_base64"], validate=True)
            resolved = normalize_scope(Resource.FILESYSTEM, self.target)
            if resolved != self.target or resolved == "*":
                raise ValueError("file effect target must be an absolute path")
            expected_auth = EffectAuthority(Resource.FILESYSTEM, "write", resolved)
        else:
            expected_auth = EffectAuthority(Resource.EFFECT, "apply", f"{_SCOPE_PREFIX[self.kind]}:{self.target}")
        if self.authority != expected_auth:
            raise ValueError("effect authority does not match operation")
        if self.kind in (EffectKind.MESSAGE_SEND, EffectKind.ARTIFACT_PUBLISH) and self.reversible:
            raise ValueError("external publication is not implicitly reversible")

    def move(self, status: EffectStatus) -> "Effect":
        if not isinstance(status, EffectStatus) or status not in EFFECT_TRANSITIONS[self.status]:
            raise ValueError("invalid_effect_transition")
        schema_version = 2 if status in V2_STATUSES else self.schema_version
        return replace(self, status=status, version=self.version + 1, schema_version=schema_version)

    def to_json(self) -> str:
        return dump_json(self)

    @classmethod
    def from_json(cls, raw: str) -> "Effect":
        try:
            obj = load_object(raw)
            obj["kind"] = EffectKind(obj["kind"])
            obj["status"] = EffectStatus(obj.get("status", EffectStatus.PROPOSED.value))
            auth = obj["authority"]
            if not isinstance(auth, dict):
                raise ValueError("invalid effect authority")
            auth["resource"] = Resource(auth["resource"])
            obj["authority"] = EffectAuthority(**auth)
            return cls(**obj)
        except (TypeError, ValueError, KeyError, RecursionError) as exc:
            raise ValueError("invalid effect") from exc


def file_write(process_id: str, attempt_id: str, target: str, content: bytes) -> Effect:
    resolved = normalize_scope(Resource.FILESYSTEM, target)
    return Effect(
        process_id,
        attempt_id,
        EffectKind.FILE_WRITE,
        resolved,
        {"content_base64": base64.b64encode(content).decode("ascii")},
        True,
        EffectAuthority(Resource.FILESYSTEM, "write", resolved),
    )


def git_commit(process_id: str, attempt_id: str, repository: str, message: str, expected_head: str) -> Effect:
    return Effect(
        process_id,
        attempt_id,
        EffectKind.GIT_COMMIT,
        repository,
        {"message": message, "expected_head": expected_head},
        True,
        EffectAuthority(Resource.EFFECT, "apply", f"git:{repository}"),
    )


def message_send(process_id: str, attempt_id: str, destination: str, text: str) -> Effect:
    return Effect(
        process_id,
        attempt_id,
        EffectKind.MESSAGE_SEND,
        destination,
        {"text": text},
        False,
        EffectAuthority(Resource.EFFECT, "apply", f"message:{destination}"),
    )


def artifact_publish(process_id: str, attempt_id: str, destination: str, artifact_ref: str, media_type: str) -> Effect:
    return Effect(
        process_id,
        attempt_id,
        EffectKind.ARTIFACT_PUBLISH,
        destination,
        {"artifact_ref": artifact_ref, "media_type": media_type},
        False,
        EffectAuthority(Resource.EFFECT, "apply", f"artifact:{destination}"),
    )
