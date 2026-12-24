import base64
from collections.abc import Sequence
from dataclasses import dataclass
import json
from typing import Any

from praxis._shared import canonical_bytes, sha256_hex
from praxis.kernel import ed25519
from praxis.kernel.effects import Effect

FORMAT = "modulo.approval.decision.v1"
FIELDS = (
    "format", "keyId", "decisionId", "requestId", "requestRevision", "runId", "runAttempt", "nodeId",
    "blueprintDigest", "evidenceDigest", "policyDigest", "nonceDigest", "checkpoint", "actor", "outcome",
    "comment", "commentDigest", "decidedAt", "idempotencyKey",
)
OUTCOMES = {"APPROVE": True, "REJECT": False}
MAX_STATEMENT = 32768


class DecisionError(ValueError):
    def __init__(self, status: int, code: str):
        self.status, self.code = status, code
        super().__init__(code)


@dataclass(frozen=True)
class DecisionSigner:
    id: str
    client: str
    public_key: bytes
    max_statement: int = MAX_STATEMENT

    @property
    def key_id(self) -> str:
        return sha256_hex(ed25519.SPKI_PREFIX + self.public_key)


@dataclass(frozen=True)
class Decision:
    approved: bool
    actor: str
    reason: str
    idempotency_key: str
    statement_digest: str
    fields: dict[str, str]


@dataclass(frozen=True)
class Signed:
    signer: DecisionSigner
    fields: dict[str, str]
    statement_digest: str


def effect_digest(effect: Effect) -> str:
    return sha256_hex(canonical_bytes({
        "effect_id": effect.effect_id, "process_id": effect.process_id, "attempt_id": effect.attempt_id,
        "kind": effect.kind.value, "target": effect.target, "payload": effect.payload,
    }))


def open_envelope(envelope: Any, signers: Sequence[DecisionSigner]) -> tuple[DecisionSigner, str]:
    """The signer and the statement of a signed envelope, whatever the statement is about."""
    if not isinstance(envelope, dict):
        raise DecisionError(422, "invalid_decision_envelope")
    statement, signature, key_id = envelope.get("statement"), envelope.get("signature"), envelope.get("keyId")
    if (envelope.get("algorithm") != "Ed25519" or type(envelope.get("formatVersion")) is not int
            or envelope.get("formatVersion") != 1
            or not all(isinstance(v, str) for v in (statement, signature, key_id))):
        raise DecisionError(422, "invalid_decision_envelope")
    assert isinstance(statement, str) and isinstance(signature, str) and isinstance(key_id, str)
    signer = next((s for s in signers if s.key_id == key_id), None)
    if signer is None:
        raise DecisionError(403, "decision_signer_unknown")
    raw = statement.encode()
    try:
        sig_bytes = base64.b64decode(signature, validate=True)
    except ValueError:
        raise DecisionError(422, "invalid_decision_signature") from None
    if len(raw) > signer.max_statement or not ed25519.verify(signer.public_key, raw, sig_bytes):
        raise DecisionError(403, "decision_signature_invalid")
    return signer, statement


def authenticate(envelope: Any, signers: tuple[DecisionSigner, ...]) -> Signed:
    signer, statement = open_envelope(envelope, signers)
    raw, key_id = statement.encode(), signer.key_id
    try:
        values = json.loads(statement)
    except ValueError:
        raise DecisionError(422, "invalid_decision_statement") from None
    if not isinstance(values, list) or len(values) != len(FIELDS) or not all(isinstance(v, str) for v in values):
        raise DecisionError(422, "invalid_decision_statement")
    fields = dict(zip(FIELDS, values))
    if (fields["format"] != FORMAT or fields["keyId"] != key_id or fields["outcome"] not in OUTCOMES
            or not fields["actor"] or not fields["idempotencyKey"]):
        raise DecisionError(422, "invalid_decision_statement")
    return Signed(signer, fields, sha256_hex(raw))


def bind(signed: Signed, effect: Effect, *, revision: bool = True) -> Decision:
    fields = signed.fields
    expected = {
        "requestId": effect.effect_id, "runId": effect.process_id,
        "runAttempt": effect.attempt_id, "evidenceDigest": effect_digest(effect),
    }
    if revision:
        expected["requestRevision"] = str(effect.version)
    for name, value in expected.items():
        if fields[name] != value:
            raise DecisionError(409, f"decision_{name}_mismatch")
    return Decision(
        OUTCOMES[fields["outcome"]], f"{signed.signer.client}/{fields['actor']}",
        fields["comment"].strip() or fields["outcome"].lower(), fields["idempotencyKey"],
        signed.statement_digest, fields,
    )


def verify(envelope: Any, effect: Effect, signers: tuple[DecisionSigner, ...]) -> Decision:
    return bind(authenticate(envelope, signers), effect)


def parse_signer(index: int, data: Any) -> DecisionSigner:
    field = f"decision_signers[{index}]"
    keys = ("id", "client", "public_key")
    if not isinstance(data, dict) or set(data) != set(keys):
        raise ValueError(f"{field}: expected id, client and public_key")
    if not all(isinstance(data[k], str) and data[k].strip() for k in keys):
        raise ValueError(f"{field}: expected nonempty strings")
    try:
        key = ed25519.raw_public_key(base64.b64decode(data["public_key"], validate=True))
        if not ed25519.is_valid_public_key(key):
            raise ValueError("small-order or non-canonical Ed25519 key")
    except ValueError:
        raise ValueError(f"{field}.public_key: expected a base64 Ed25519 SubjectPublicKeyInfo") from None
    return DecisionSigner(data["id"], data["client"], key)
