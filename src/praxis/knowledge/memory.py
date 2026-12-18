from collections.abc import Mapping
import hashlib
import hmac
import re
from typing import Any

from praxis._shared import canonical_bytes, sha256_hex
from praxis.kernel.parsing import load_object

SCHEMA = "praxis.memory-proposal"
PREFIX = ".praxis/memory/"
MAX_PROPOSALS = 16
MAX_ASSERTIONS = 100
MAX_BYTES = 1_048_576
# The namespace is signed so a receipt cannot be replayed into a different memory namespace.
_RECEIPT_KEYS = (
    "process_id", "attempt_id", "namespace", "contract_hash", "snapshot_digest", "assertions_digest", "issued_at_ms",
)
_PROPOSAL_KEYS = frozenset({"schema", "schema_version", "namespace", "assertions"})
_NS_RE = re.compile(r"[A-Za-z0-9][A-Za-z0-9._:-]{0,127}")


class MemoryProposalError(ValueError):
    def __init__(self, path: str, reason: str):
        self.path = path
        self.reason = reason
        super().__init__(f"invalid_memory_proposal: {path}: {reason}")


def contract_hash(contract: Mapping[str, Any]) -> str:
    return sha256_hex(canonical_bytes(contract))


def parse_proposal(path: str, raw: bytes) -> dict[str, Any]:
    if len(raw) > MAX_BYTES:
        raise MemoryProposalError(path, "too_large")
    try:
        doc = load_object(raw.decode("utf-8"))
    except (ValueError, UnicodeError):
        raise MemoryProposalError(path, "invalid_json") from None
    if not isinstance(doc, dict) or doc.keys() != _PROPOSAL_KEYS:
        raise MemoryProposalError(path, "invalid_fields")
    if doc["schema"] != SCHEMA or type(doc["schema_version"]) is not int or doc["schema_version"] != 1:
        raise MemoryProposalError(path, "unsupported_schema")
    ns = doc["namespace"]
    if not isinstance(ns, str) or _NS_RE.fullmatch(ns) is None or ns.startswith("quarantine:"):
        raise MemoryProposalError(path, "invalid_namespace")
    assertions = doc["assertions"]
    if not isinstance(assertions, list) or not (1 <= len(assertions) <= MAX_ASSERTIONS):
        raise MemoryProposalError(path, "invalid_assertions")
    for entry in assertions:
        valid = (
            isinstance(entry, dict)
            and isinstance(entry.get("subject_entity"), str)
            and isinstance(entry.get("predicate"), str)
            and "object_value" in entry
        )
        if not valid:
            raise MemoryProposalError(path, "invalid_assertion")
    return {"path": path, "namespace": ns, "assertions": assertions}


def proposals_from_files(files: tuple[tuple[str, bytes], ...]) -> tuple[dict[str, Any], ...]:
    matches = sorted((rel, blob) for rel, blob in files if rel.startswith(PREFIX) and rel.endswith(".json"))
    if len(matches) > MAX_PROPOSALS:
        raise MemoryProposalError(PREFIX, "too_many_proposals")
    return tuple(parse_proposal(rel, blob) for rel, blob in matches)


def memory_batch(
    proposal: Mapping[str, Any],
    *,
    process_id: str,
    attempt_id: str,
    contract: Mapping[str, Any],
    snapshot_id: str,
    key: bytes,
    issued_at_ms: int,
) -> dict[str, Any]:
    tag = "praxis-" + sha256_hex(f"{process_id}:{attempt_id}:{proposal['path']}".encode())[:32]
    receipt_body = {
        "process_id": process_id,
        "attempt_id": attempt_id,
        "namespace": proposal["namespace"],
        "contract_hash": contract_hash(contract),
        "snapshot_digest": snapshot_id,
        "assertions_digest": sha256_hex(canonical_bytes(proposal["assertions"])),
        "issued_at_ms": issued_at_ms,
    }
    ordered = {k: receipt_body[k] for k in _RECEIPT_KEYS}
    sig = hmac.new(key, canonical_bytes(ordered), hashlib.sha256).hexdigest()
    return {
        "namespace": proposal["namespace"],
        "batch_id": tag,
        "idempotency_key": tag,
        "praxis_process_id": process_id,
        "assertions": list(proposal["assertions"]),
        "praxis_receipt": {**ordered, "signature": sig},
    }
