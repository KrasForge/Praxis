"""The document ``praxis.receipt`` version 2: what ran, what was approved, and the digests of what it left."""

import base64
from collections.abc import Mapping
from dataclasses import asdict, dataclass, field
import json
import os
from pathlib import Path
from typing import TYPE_CHECKING, Any

from praxis._shared import canonical_bytes, dump_json, sha256_hex
from praxis.kernel import ed25519
from praxis.kernel.events import Event
from praxis.kernel.spec import ProcessSpec

if TYPE_CHECKING:
    from praxis.kernel.runtime import Kernel

SCHEMA = "praxis.receipt"
VERSION = 2
FIELDS = frozenset({
    "schema", "schema_version", "process_id", "attempt_id", "generation", "spec_sha256", "contract_sha256",
    "state", "outcome", "verification", "artifacts", "canonical_revision", "issued_at", "signature",
})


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


def verify(receipt: Any, public_key: bytes) -> bool:
    """Whether this exact receipt was signed with the key. Unknown fields or versions never verify."""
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


def load(raw: str) -> dict[str, Any]:
    parsed = json.loads(raw)
    if not isinstance(parsed, dict):
        raise ValueError("invalid receipt")
    return parsed
