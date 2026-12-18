import base64
from dataclasses import dataclass, replace
import json
from pathlib import PurePosixPath
from typing import Any

from praxis._shared import dump_json, is_rel_posix, sha256_hex
from praxis.kernel.effects import Effect, EffectKind, artifact_publish, file_write, git_commit, message_send
from praxis.kernel.parsing import load_object

SCHEMA = "praxis.effect-proposal"
RESERVED_PREFIX = ".praxis/"
PROPOSAL_PREFIX = ".praxis/effects/"
MAX_PROPOSALS = 64
MAX_PROPOSAL_BYTES = 1_048_576
MAX_TOTAL_BYTES = 4_194_304
_ENVELOPE_FIELDS = frozenset({"schema", "schema_version", "kind", "target", "payload"})
_KIND_FIELDS = {
    EffectKind.FILE_WRITE: frozenset({"content_base64"}),
    EffectKind.GIT_COMMIT: frozenset({"message", "expected_head"}),
    EffectKind.MESSAGE_SEND: frozenset({"text"}),
    EffectKind.ARTIFACT_PUBLISH: frozenset({"artifact_path", "media_type"}),
}


class ProposalError(ValueError):
    code = "invalid_effect_proposal"

    def __init__(self, path: str, reason: str):
        self.path = path
        self.reason = reason
        super().__init__(f"{self.code}: {path}: {reason}")


@dataclass(frozen=True)
class EffectProposal:
    path: str
    kind: EffectKind
    target: str
    payload: dict[str, Any]
    schema_version: int = 1

    def __post_init__(self) -> None:
        if type(self.schema_version) is not int or self.schema_version != 1:
            raise ProposalError(self.path, "unsupported_version")

    def to_dict(self) -> dict[str, Any]:
        return {
            "path": self.path,
            "schema": SCHEMA,
            "schema_version": self.schema_version,
            "kind": self.kind.value,
            "target": self.target,
            "payload": self.payload,
        }

    def to_json(self) -> str:
        return dump_json(self.to_dict())

    @classmethod
    def from_json(cls, raw: str) -> "EffectProposal":
        try:
            obj = load_object(raw)
        except ValueError:
            raise ProposalError("", "invalid_json") from None
        return cls.from_dict(obj)

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "EffectProposal":
        proposal_path = data.get("path")
        if not isinstance(proposal_path, str) or not proposal_path.startswith(PROPOSAL_PREFIX):
            raise ProposalError(str(proposal_path), "invalid_path")
        stripped = {k: v for k, v in data.items() if k != "path"}
        return parse_proposal(proposal_path, json.dumps(stripped))

    def idempotency_key(self, process_id: str, attempt_id: str) -> str:
        return sha256_hex(f"{process_id}\0{attempt_id}\0{self.path}".encode())

    def to_effect(
        self,
        process_id: str,
        attempt_id: str,
        snapshot_id: str,
        files: dict[str, bytes] | None = None,
    ) -> Effect:
        if self.kind is EffectKind.FILE_WRITE:
            raw_bytes = base64.b64decode(self.payload["content_base64"], validate=True)
            built = file_write(process_id, attempt_id, self.target, raw_bytes)
        elif self.kind is EffectKind.GIT_COMMIT:
            built = git_commit(process_id, attempt_id, self.target, self.payload["message"], self.payload["expected_head"])
        elif self.kind is EffectKind.MESSAGE_SEND:
            built = message_send(process_id, attempt_id, self.target, self.payload["text"])
        elif self.kind is EffectKind.ARTIFACT_PUBLISH:
            rel_path = self.payload["artifact_path"]
            blob = None if files is None else files.get(rel_path)
            if blob is None:
                raise ProposalError(self.path, "artifact_not_in_snapshot")
            built = artifact_publish(process_id, attempt_id, self.target, f"{snapshot_id}:{rel_path}", self.payload["media_type"])
            built = replace(built, payload={**built.payload, "metadata": {"sha256": sha256_hex(blob), "size": len(blob)}})
        else:
            raise ProposalError(self.path, "kind_not_proposable")
        if "metadata" in self.payload:
            merged_meta = {**built.payload.get("metadata", {}), "proposal": self.payload["metadata"]}
            built = replace(built, payload={**built.payload, "metadata": merged_meta})
        return replace(built, idempotency_key=self.idempotency_key(process_id, attempt_id))


def parse_proposal(path: str, raw: str) -> EffectProposal:
    if not isinstance(raw, str) or len(raw.encode()) > MAX_PROPOSAL_BYTES:
        raise ProposalError(path, "proposal_too_large")
    try:
        obj = load_object(raw)
    except ValueError:
        raise ProposalError(path, "invalid_json") from None
    if set(obj) - _ENVELOPE_FIELDS:
        raise ProposalError(path, "unknown_field")
    if obj.get("schema") != SCHEMA:
        raise ProposalError(path, "unknown_schema")
    if type(obj.get("schema_version")) is not int or obj["schema_version"] != 1:
        raise ProposalError(path, "unsupported_version")
    try:
        kind = EffectKind(obj.get("kind"))
    except ValueError:
        raise ProposalError(path, "unknown_kind") from None
    req_keys = _KIND_FIELDS.get(kind)
    if req_keys is None:
        raise ProposalError(path, "kind_not_proposable")
    target, payload = obj.get("target"), obj.get("payload")
    if not isinstance(target, str) or not target.strip() or "\x00" in target or len(target) > 1024:
        raise ProposalError(path, "invalid_target")
    if not isinstance(payload, dict):
        raise ProposalError(path, "invalid_payload")
    pkeys = frozenset(payload)
    if not req_keys.issubset(pkeys) or not pkeys.issubset(req_keys | {"metadata"}):
        raise ProposalError(path, "invalid_payload")
    if any(not isinstance(payload[k], str) for k in req_keys):
        raise ProposalError(path, "invalid_payload")
    if kind is EffectKind.FILE_WRITE:
        try:
            base64.b64decode(payload["content_base64"], validate=True)
        except ValueError:
            raise ProposalError(path, "invalid_payload") from None
        if not PurePosixPath(target).is_absolute():
            raise ProposalError(path, "invalid_target")
    elif kind is EffectKind.ARTIFACT_PUBLISH:
        art_path = payload["artifact_path"]
        if not is_rel_posix(art_path) or art_path.startswith(RESERVED_PREFIX):
            raise ProposalError(path, "invalid_artifact_path")
    return EffectProposal(path, kind, target, payload)


def proposals_from_files(files: tuple[tuple[str, bytes], ...]) -> tuple[EffectProposal, ...]:
    candidates = sorted((p, b) for p, b in files if p.startswith(PROPOSAL_PREFIX) and not p.endswith("/"))
    if len(candidates) > MAX_PROPOSALS:
        raise ProposalError(PROPOSAL_PREFIX, "too_many_proposals")
    if sum(len(b) for _, b in candidates) > MAX_TOTAL_BYTES:
        raise ProposalError(PROPOSAL_PREFIX, "proposals_too_large")
    parsed: list[EffectProposal] = []
    prefix_len = len(PROPOSAL_PREFIX)
    for rel_path, blob in candidates:
        if not rel_path.endswith(".json") or "/" in rel_path[prefix_len:]:
            raise ProposalError(rel_path, "unexpected_file")
        try:
            text = blob.decode("utf-8")
        except UnicodeError:
            raise ProposalError(rel_path, "invalid_json") from None
        parsed.append(parse_proposal(rel_path, text))
    return tuple(parsed)


def published(path: str) -> bool:
    # ".praxis" is reserved whatever it is: a directory, a regular file or a symlink.
    reserved = RESERVED_PREFIX.rstrip("/")
    return path not in (reserved, RESERVED_PREFIX) and not path.startswith(RESERVED_PREFIX)
