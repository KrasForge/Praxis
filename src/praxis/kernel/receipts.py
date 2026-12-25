"""The document ``praxis.receipt`` version 2: what ran, what was approved, and the digests of what it left."""

import base64
from collections.abc import Mapping
from dataclasses import asdict, dataclass, field
from datetime import datetime, timedelta, timezone
import json
import os
from pathlib import Path
from typing import TYPE_CHECKING, Any

from praxis._shared import canonical_bytes, dump_json, parse_aware_iso, sha256_hex
from praxis.kernel import ed25519
from praxis.kernel.events import Event
from praxis.kernel.parsing import load_object
from praxis.kernel.spec import ProcessSpec

if TYPE_CHECKING:
    from praxis.kernel.runtime import Kernel

SCHEMA = "praxis.receipt"
VERSION = 2
FIELDS = frozenset({
    "schema", "schema_version", "process_id", "attempt_id", "generation", "spec_sha256", "contract_sha256",
    "state", "outcome", "verification", "artifacts", "canonical_revision", "issued_at", "signature",
})
TRUSTED_KEYS_SCHEMA = "praxis.trusted-keys"
TRUSTED_KEYS_VERSION = 1
_TRUSTED_KEY_FIELDS = frozenset({"algorithm", "key_id", "public_key", "retired_valid_until"})
_TRUSTED_RING_FIELDS = frozenset({"schema", "schema_version", "keys"})


@dataclass(frozen=True)
class ReceiptSigner:
    """Holds the seed of the host. Signing happens on the host only; anyone can verify with the public key."""

    seed: bytes = field(repr=False)

    @classmethod
    def at(cls, path: Path) -> "ReceiptSigner":
        """The seed in this file, made on first use and readable by its owner only."""
        try:
            descriptor = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        except FileExistsError:
            pass
        else:
            with os.fdopen(descriptor, "wb") as handle:
                handle.write(os.urandom(32))
                handle.flush()
                os.fsync(handle.fileno())
        seed = path.read_bytes()
        if len(seed) != 32:
            raise ValueError(f"{path} must hold the 32 bytes of an ed25519 seed")
        return cls(seed)

    def describe(self) -> dict[str, str]:
        return {"algorithm": "ed25519", "key_id": self.key_id, "public_key": base64.b64encode(self.public_key).decode()}

    def trusted_key(self, *, retired_valid_until: str | datetime | None = None) -> "TrustedKey":
        cutoff = (
            None if retired_valid_until is None
            else _parse_utc_iso(retired_valid_until, "retired_valid_until") if isinstance(retired_valid_until, str)
            else _require_utc_datetime(retired_valid_until, "retired_valid_until")
        )
        return TrustedKey(self.public_key, retired_valid_until=cutoff)

    @property
    def public_key(self) -> bytes:
        return ed25519.public_key(self.seed)

    @property
    def key_id(self) -> str:
        return key_id(self.public_key)

    def sign(self, body: Mapping[str, Any]) -> dict[str, Any]:
        value = ed25519.sign(self.seed, canonical_bytes(dict(body)))
        return {**body, "signature": {
            "algorithm": "ed25519", "key_id": self.key_id, "value": base64.b64encode(value).decode(),
        }}


def key_id(public_key: bytes) -> str:
    return "sha256:" + sha256_hex(public_key)


def body(
    *, process_id: str, attempt_id: str, generation: int | None, spec: ProcessSpec, state: str, outcome: Mapping[str, Any],
    verification: Mapping[str, Any] | None, artifacts: tuple[tuple[str, str, int], ...], canonical_revision: str | None, issued_at: str,
) -> dict[str, Any]:
    return {
        "schema": SCHEMA, "schema_version": VERSION, "process_id": process_id, "attempt_id": attempt_id, "generation": generation,
        "spec_sha256": sha256_hex(spec.to_json().encode()), "contract_sha256": sha256_hex(dump_json(spec.contract).encode()),
        "state": state, "outcome": dict(outcome), "verification": None if verification is None else dict(verification),
        "artifacts": [{"path": path, "sha256": digest, "bytes": size} for path, digest, size in artifacts],
        "canonical_revision": canonical_revision, "issued_at": issued_at,
    }


def process_receipt(kernel: "Kernel", process_id: str, history: tuple[Event, ...], signer: ReceiptSigner) -> dict[str, Any]:
    """The receipt of a settled process. It depends on the journal alone, so asking twice gives the same bytes."""
    process, result = kernel.processes[process_id], kernel.result(process_id)
    attempt = process.attempt_id
    last: dict[str, Event] = {}
    for ev in history:
        if ev.payload.get("attempt_id", attempt) == attempt:
            last[ev.type] = ev
    settled = last["process.result"] if "process.result" in last else history[-1]
    checked, committed = last.get("contract.evaluated"), last.get("workspace.committed")
    current = None if kernel.generations is None else kernel.generations.current(process_id)
    approved = result.verification is not None and result.verification.approved
    return signer.sign(body(
        process_id=process_id, attempt_id=attempt,
        generation=current.generation if current is not None and current.attempt_id == attempt else None,
        spec=process.spec, state=process.state.value,
        outcome={"status": result.outcome.status.value, "reason": result.outcome.reason},
        verification=None if result.verification is None else json.loads(json.dumps(asdict(result.verification))),
        artifacts=tuple(
            (a["path"], a["sha256"], a["bytes"])
            for a in (checked.payload.get("artifacts", ()) if approved and checked is not None else ())
        ),
        canonical_revision=None if committed is None else committed.payload.get("revision"),
        issued_at=settled.timestamp,
    ))


def _require_utc_datetime(value: Any, label: str) -> datetime:
    if not isinstance(value, datetime) or value.utcoffset() != timedelta(0):
        raise ValueError(f"{label} must be an ISO-8601 UTC timestamp")
    return value.astimezone(timezone.utc)


def _parse_utc_iso(value: Any, label: str) -> datetime:
    dt = parse_aware_iso(value, f"{label} must be an ISO-8601 UTC timestamp")
    return _require_utc_datetime(dt, label)


def _decode_public_key(value: Any) -> bytes:
    if not isinstance(value, str) or not value:
        raise ValueError("public_key must be a base64 Ed25519 key")
    try:
        raw = base64.b64decode(value, validate=True)
    except ValueError:
        raise ValueError("public_key must be valid base64") from None
    if len(raw) == 44:
        raw = ed25519.raw_public_key(raw)
    if not ed25519.is_valid_public_key(raw):
        raise ValueError("invalid or small-order Ed25519 public key")
    return raw


@dataclass(frozen=True)
class TrustedKey:
    """One Ed25519 receipt verification key, optionally retired after ``retired_valid_until`` (UTC)."""

    public_key: bytes
    retired_valid_until: datetime | None = None

    def __post_init__(self) -> None:
        if not ed25519.is_valid_public_key(self.public_key):
            raise ValueError("invalid or small-order Ed25519 public key")
        if self.retired_valid_until is not None:
            object.__setattr__(
                self, "retired_valid_until", _require_utc_datetime(self.retired_valid_until, "retired_valid_until"),
            )

    @property
    def key_id(self) -> str:
        return key_id(self.public_key)

    def is_valid_at(self, issued_at: datetime) -> bool:
        """True if this key was valid to sign receipts at ``issued_at`` (inclusive of ``retired_valid_until``)."""
        if issued_at.utcoffset() is None:
            return False
        if self.retired_valid_until is None:
            return True
        return issued_at.astimezone(timezone.utc) <= self.retired_valid_until

    def to_dict(self) -> dict[str, Any]:
        out: dict[str, Any] = {
            "algorithm": "ed25519",
            "key_id": self.key_id,
            "public_key": base64.b64encode(self.public_key).decode(),
        }
        if self.retired_valid_until is not None:
            out["retired_valid_until"] = self.retired_valid_until.astimezone(timezone.utc).isoformat().replace("+00:00", "Z")
        return out

    @classmethod
    def from_dict(cls, data: Any) -> "TrustedKey":
        if not isinstance(data, dict) or set(data) - _TRUSTED_KEY_FIELDS:
            raise ValueError("invalid trusted key entry")
        if "algorithm" in data and data["algorithm"] != "ed25519":
            raise ValueError("unsupported key algorithm")
        raw_key = _decode_public_key(data.get("public_key"))
        expected_id = key_id(raw_key)
        if "key_id" in data:
            if not isinstance(data["key_id"], str) or data["key_id"] != expected_id:
                raise ValueError("key_id does not match public_key")
        raw_retired = data.get("retired_valid_until")
        retired = None if raw_retired is None else _parse_utc_iso(raw_retired, "retired_valid_until")
        return cls(raw_key, retired_valid_until=retired)


@dataclass(frozen=True)
class TrustedKeyRing:
    """Multi-key Ed25519 receipt verification ring supporting key rotation via ``retired_valid_until``."""

    keys: tuple[TrustedKey, ...]

    def __post_init__(self) -> None:
        if not self.keys:
            raise ValueError("trusted key ring must contain at least one key")
        seen: set[str] = set()
        for entry in self.keys:
            if entry.key_id in seen:
                raise ValueError(f"duplicate key_id in trusted key ring: {entry.key_id}")
            seen.add(entry.key_id)

    def get(self, kid: str) -> TrustedKey | None:
        for entry in self.keys:
            if entry.key_id == kid:
                return entry
        return None

    def verify(self, receipt: Any) -> bool:
        """Verify a receipt against the key ring, enforcing ``retired_valid_until`` fail-closed."""
        if not isinstance(receipt, dict) or set(receipt) != FIELDS:
            return False
        if receipt["schema"] != SCHEMA or type(receipt["schema_version"]) is not int or receipt["schema_version"] != VERSION:
            return False
        signature = receipt["signature"]
        if (
            not isinstance(signature, dict)
            or set(signature) != {"algorithm", "key_id", "value"}
            or signature["algorithm"] != "ed25519"
            or not isinstance(signature["key_id"], str)
        ):
            return False
        entry = self.get(signature["key_id"])
        if entry is None:
            return False
        try:
            issued_at = parse_aware_iso(receipt["issued_at"], "invalid issued_at")
        except ValueError:
            return False
        if not entry.is_valid_at(issued_at):
            return False
        return _verify_with_key(receipt, entry.public_key)

    def to_dict(self) -> dict[str, Any]:
        return {
            "schema": TRUSTED_KEYS_SCHEMA,
            "schema_version": TRUSTED_KEYS_VERSION,
            "keys": [entry.to_dict() for entry in self.keys],
        }

    def to_json(self) -> str:
        return json.dumps(self.to_dict(), sort_keys=True, indent=2)

    @classmethod
    def from_dict(cls, data: Any) -> "TrustedKeyRing":
        if not isinstance(data, dict) or set(data) - _TRUSTED_RING_FIELDS:
            raise ValueError("invalid trusted_keys document")
        if ("schema" in data) != ("schema_version" in data):
            raise ValueError("schema and schema_version must be set together")
        if "schema" in data:
            if data["schema"] != TRUSTED_KEYS_SCHEMA:
                raise ValueError("unknown trusted_keys schema")
            if type(data["schema_version"]) is not int or data["schema_version"] != TRUSTED_KEYS_VERSION:
                raise ValueError("unsupported trusted_keys schema_version")
        raw_keys = data.get("keys")
        if not isinstance(raw_keys, list) or not raw_keys:
            raise ValueError("trusted_keys.keys must be a nonempty list")
        return cls(tuple(TrustedKey.from_dict(item) for item in raw_keys))

    @classmethod
    def from_json(cls, raw: str) -> "TrustedKeyRing":
        return cls.from_dict(load_object(raw))

    @classmethod
    def load(cls, path: Path) -> "TrustedKeyRing":
        return cls.from_json(path.read_text(encoding="utf-8"))


def load_trusted_keys(path: Path) -> TrustedKeyRing:
    """Load and strictly validate a ``trusted_keys.json`` Ed25519 key ring."""
    return TrustedKeyRing.load(path)


def _verify_with_key(receipt: Any, public_key: bytes) -> bool:
    if not isinstance(receipt, dict) or set(receipt) != FIELDS:
        return False
    if receipt["schema"] != SCHEMA or type(receipt["schema_version"]) is not int or receipt["schema_version"] != VERSION:
        return False
    signature = receipt["signature"]
    if not isinstance(signature, dict) or set(signature) != {"algorithm", "key_id", "value"} or signature["algorithm"] != "ed25519":
        return False
    if signature["key_id"] != key_id(public_key) or not ed25519.is_valid_public_key(public_key):
        return False
    try:
        raw = base64.b64decode(signature["value"], validate=True)
        signed = canonical_bytes({k: v for k, v in receipt.items() if k != "signature"})
    except (ValueError, TypeError):
        return False
    return ed25519.verify(public_key, signed, raw)


def verify(receipt: Any, public_key: bytes | TrustedKeyRing) -> bool:
    """Whether this exact receipt was signed with the key (or key ring). Unknown fields or versions never verify."""
    if isinstance(public_key, TrustedKeyRing):
        return public_key.verify(receipt)
    return _verify_with_key(receipt, public_key)


def load(raw: str) -> dict[str, Any]:
    parsed = json.loads(raw)
    if not isinstance(parsed, dict):
        raise ValueError("invalid receipt")
    return parsed
