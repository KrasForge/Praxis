"""Verified memory publication into the Noesis memory ledger (noesis-memory-v2).

A workload proposes memory the same way it proposes effects (ADR 0001): it writes
``praxis.memory-proposal`` v1 documents under ``.praxis/memory/``. The kernel reads them from the
verified snapshot only when verification approved the work, and journals them (``memory.proposed``)
only when the process completed. The publisher then signs a receipt per proposal and sends the
batch to Noesis, which commits it into the owner's namespace only if the receipt verifies.

The receipt is HMAC-SHA256 over the canonical JSON of ``process_id``, ``attempt_id``,
``contract_hash``, ``snapshot_digest``, ``assertions_digest`` and ``issued_at_ms``, keyed with the
secret praxis.host shares with Noesis. ``assertions_digest`` covers the exact ``assertions`` array
sent, so a receipt authorizes one batch and nothing else.
"""

import hashlib
import hmac
import json
import re
from collections.abc import Mapping
from typing import Any

SCHEMA = "praxis.memory-proposal"
PREFIX = ".praxis/memory/"
MAX_PROPOSALS = 16
MAX_ASSERTIONS = 100
MAX_BYTES = 1048576
RECEIPT_FIELDS = ("process_id", "attempt_id", "contract_hash", "snapshot_digest", "assertions_digest", "issued_at_ms")
NAMESPACE = re.compile(r"[A-Za-z0-9][A-Za-z0-9._:-]{0,127}")


class MemoryProposalError(ValueError):
    def __init__(self, path: str, reason: str):
        self.path, self.reason = path, reason
        super().__init__(f"invalid_memory_proposal: {path}: {reason}")


def canonical(value: Any) -> bytes:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False, allow_nan=False).encode()


def contract_hash(contract: Mapping[str, Any]) -> str:
    return hashlib.sha256(canonical(contract)).hexdigest()


def parse_proposal(path: str, raw: bytes) -> dict[str, Any]:
    if len(raw) > MAX_BYTES:
        raise MemoryProposalError(path, "too_large")
    try:
        data = json.loads(raw)
    except (ValueError, UnicodeError):
        raise MemoryProposalError(path, "invalid_json") from None
    if not isinstance(data, dict) or set(data) != {"schema", "schema_version", "namespace", "assertions"}:
        raise MemoryProposalError(path, "invalid_fields")
    if data["schema"] != SCHEMA or data["schema_version"] != 1:
        raise MemoryProposalError(path, "unsupported_schema")
    if not isinstance(data["namespace"], str) or not NAMESPACE.fullmatch(data["namespace"]) \
            or data["namespace"].startswith("quarantine:"):
        raise MemoryProposalError(path, "invalid_namespace")
    assertions = data["assertions"]
    if not isinstance(assertions, list) or not 1 <= len(assertions) <= MAX_ASSERTIONS:
        raise MemoryProposalError(path, "invalid_assertions")
    for item in assertions:
        if not isinstance(item, dict) or not isinstance(item.get("subject_entity"), str) \
                or not isinstance(item.get("predicate"), str) or "object_value" not in item:
            raise MemoryProposalError(path, "invalid_assertion")
    return {"path": path, "namespace": data["namespace"], "assertions": assertions}


def proposals_from_files(files: tuple[tuple[str, bytes], ...]) -> tuple[dict[str, Any], ...]:
    """Every memory proposal in a verified snapshot, all or nothing, in path order."""
    selected = sorted((p, c) for p, c in files if p.startswith(PREFIX) and p.endswith(".json"))
    if len(selected) > MAX_PROPOSALS:
        raise MemoryProposalError(PREFIX, "too_many_proposals")
    return tuple(parse_proposal(path, content) for path, content in selected)


def sign_receipt(fields: Mapping[str, Any], key: bytes) -> dict[str, Any]:
    body = {name: fields[name] for name in RECEIPT_FIELDS}
    return {**body, "signature": hmac.new(key, canonical(body), hashlib.sha256).hexdigest()}


def memory_batch(proposal: Mapping[str, Any], *, process_id: str, attempt_id: str, contract: Mapping[str, Any],
                 snapshot_id: str, key: bytes, issued_at_ms: int) -> dict[str, Any]:
    """The noesis-memory-v2 batch envelope for one verified proposal, with its signed receipt."""
    identity = hashlib.sha256(f"{process_id}:{attempt_id}:{proposal['path']}".encode()).hexdigest()[:32]
    receipt = sign_receipt({"process_id": process_id, "attempt_id": attempt_id,
                            "contract_hash": contract_hash(contract), "snapshot_digest": snapshot_id,
                            "assertions_digest": hashlib.sha256(canonical(proposal["assertions"])).hexdigest(),
                            "issued_at_ms": issued_at_ms}, key)
    return {"namespace": proposal["namespace"], "batch_id": "praxis-" + identity,
            "idempotency_key": "praxis-" + identity, "praxis_process_id": process_id,
            "assertions": list(proposal["assertions"]), "praxis_receipt": receipt}
