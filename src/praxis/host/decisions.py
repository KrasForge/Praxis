"""Signed approval decisions for staged effects (PRAXIS-02).

A reviewer decides in Modulo; Modulo's server signs the decision as a ``modulo.approval.decision.v1``
statement (Ed25519, canonical JSON array of fixed string fields, ``shared/approval/canonical.mjs``)
and posts the envelope to ``POST /v1/effects/{effect_id}/decision``. The host:

1. accepts only signers listed in ``[[decision_signers]]``: the public key comes from ``host.toml``,
   never from the envelope, and ``keyId`` is the SHA-256 of its SubjectPublicKeyInfo DER;
2. verifies the signature over the exact statement bytes;
3. binds the statement to the effect: ``requestId`` = effect id, ``requestRevision`` = effect
   version, ``runId`` = process id, ``runAttempt`` = attempt id, ``evidenceDigest`` = SHA-256 of the
   effect content the reviewer saw (``effect_digest``);
4. turns the signed ``actor`` into ``<signer client>/<actor>`` and lets the ``[[effect_policy]]``
   approver rules (ADR 0002) decide whether that person may decide this effect.

An approved effect is then applied once under its idempotency receipt. Decisions are recorded per
``idempotencyKey``: replaying the same statement returns the stored response, and a different
statement under the same key is a conflict.
"""

import base64
import hashlib
import json
from dataclasses import dataclass
from typing import Any

from praxis.kernel import ed25519
from praxis.kernel.effects import Effect

FORMAT = "modulo.approval.decision.v1"
FIELDS = ("format", "keyId", "decisionId", "requestId", "requestRevision", "runId", "runAttempt", "nodeId",
          "blueprintDigest", "evidenceDigest", "policyDigest", "nonceDigest", "checkpoint", "actor", "outcome",
          "comment", "commentDigest", "decidedAt", "idempotencyKey")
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
    public_key: bytes  # raw 32-byte Ed25519 key

    @property
    def key_id(self) -> str:
        return hashlib.sha256(ed25519.SPKI_PREFIX + self.public_key).hexdigest()


@dataclass(frozen=True)
class Decision:
    approved: bool
    actor: str
    reason: str
    idempotency_key: str
    statement_digest: str
    fields: dict[str, str]


def effect_digest(effect: Effect) -> str:
    """SHA-256 of the effect content a reviewer approves: identity, kind, target and payload."""
    content = {"effect_id": effect.effect_id, "process_id": effect.process_id, "attempt_id": effect.attempt_id,
               "kind": effect.kind.value, "target": effect.target, "payload": effect.payload}
    return hashlib.sha256(json.dumps(content, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
                          .encode()).hexdigest()


@dataclass(frozen=True)
class Signed:
    signer: DecisionSigner
    fields: dict[str, str]
    statement_digest: str


def authenticate(envelope: Any, signers: tuple[DecisionSigner, ...]) -> Signed:
    """Check the envelope, the signer (from host.toml) and the signature; parse the statement."""
    if not isinstance(envelope, dict):
        raise DecisionError(422, "invalid_decision_envelope")
    statement, signature, key_id = envelope.get("statement"), envelope.get("signature"), envelope.get("keyId")
    if envelope.get("algorithm") != "Ed25519" or envelope.get("formatVersion") != 1 \
            or not isinstance(statement, str) or not isinstance(signature, str) or not isinstance(key_id, str):
        raise DecisionError(422, "invalid_decision_envelope")
    signer = next((s for s in signers if s.key_id == key_id), None)
    if signer is None:
        raise DecisionError(403, "decision_signer_unknown")
    raw = statement.encode()
    try:
        signature_bytes = base64.b64decode(signature, validate=True)
    except ValueError:
        raise DecisionError(422, "invalid_decision_signature") from None
    if len(raw) > MAX_STATEMENT or not ed25519.verify(signer.public_key, raw, signature_bytes):
        raise DecisionError(403, "decision_signature_invalid")
    try:
        values = json.loads(statement)
    except ValueError:
        raise DecisionError(422, "invalid_decision_statement") from None
    if not isinstance(values, list) or len(values) != len(FIELDS) or not all(isinstance(v, str) for v in values):
        raise DecisionError(422, "invalid_decision_statement")
    fields = dict(zip(FIELDS, values))
    if fields["format"] != FORMAT or fields["keyId"] != key_id or fields["outcome"] not in OUTCOMES \
            or not fields["actor"] or not fields["idempotencyKey"]:
        raise DecisionError(422, "invalid_decision_statement")
    return Signed(signer, fields, hashlib.sha256(raw).hexdigest())


def bind(signed: Signed, effect: Effect, *, revision: bool = True) -> Decision:
    """The decision, if the signed statement names exactly this effect version and content.

    ``revision=False`` is only for re-driving an effect this decision already approved: the version
    has moved on since, but identity, attempt and content must still match.
    """
    fields = signed.fields
    expected = {"requestId": effect.effect_id, "runId": effect.process_id,
                "runAttempt": effect.attempt_id, "evidenceDigest": effect_digest(effect)}
    if revision:
        expected["requestRevision"] = str(effect.version)
    for name, value in expected.items():
        if fields[name] != value:
            raise DecisionError(409, f"decision_{name}_mismatch")
    return Decision(OUTCOMES[fields["outcome"]], f"{signed.signer.client}/{fields['actor']}",
                    fields["comment"].strip() or fields["outcome"].lower(), fields["idempotencyKey"],
                    signed.statement_digest, fields)


def verify(envelope: Any, effect: Effect, signers: tuple[DecisionSigner, ...]) -> Decision:
    return bind(authenticate(envelope, signers), effect)


def parse_signer(index: int, data: Any) -> DecisionSigner:
    field = f"decision_signers[{index}]"
    if not isinstance(data, dict) or set(data) - {"id", "client", "public_key"} or not {"id", "client", "public_key"} <= set(data):
        raise ValueError(f"{field}: expected id, client and public_key")
    if not all(isinstance(data[k], str) and data[k].strip() for k in ("id", "client", "public_key")):
        raise ValueError(f"{field}: expected nonempty strings")
    try:
        key = ed25519.raw_public_key(base64.b64decode(data["public_key"], validate=True))
    except ValueError:
        raise ValueError(f"{field}.public_key: expected a base64 Ed25519 SubjectPublicKeyInfo") from None
    return DecisionSigner(data["id"], data["client"], key)
