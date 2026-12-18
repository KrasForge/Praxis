from dataclasses import dataclass
import json
from typing import Any

from praxis._shared import sha256_hex
from praxis.kernel.events import Event
from praxis.kernel.results import ProcessResult
from praxis.transport.http import JSONTransport, TransportError

_STATUSES = frozenset({"accepted", "rejected", "unavailable", "duplicate"})
_RETRYABLE_4XX = frozenset({408, 429})


@dataclass(frozen=True)
class PublicationResult:
    status: str
    reason: str
    document_id: str | None = None

    def __post_init__(self) -> None:
        if self.status not in _STATUSES:
            raise ValueError("invalid publication status")


def publication_document(
    result: ProcessResult, lineage: tuple[Event, ...], provenance: dict[str, Any] | None = None
) -> dict[str, Any]:
    # Round-trip through JSON to validate and isolate caller-owned mutable fields.
    clean = ProcessResult.from_json(result.to_json())
    raw_json = clean.to_json()
    doc_id = f"praxis-{sha256_hex(f'{clean.process_id}:{clean.attempt_id}'.encode())}"
    praxis_meta: dict[str, Any] = {
        "result": json.loads(raw_json),
        "lineage": [json.loads(ev.to_json()) for ev in lineage],
        "verified": clean.verification is not None and clean.verification.approved,
        "schema_version": 1,
    }
    if provenance is not None:
        praxis_meta["provenance"] = provenance
    return {
        "document_id": doc_id,
        "source_type": "note",
        "language": "en",
        "source_id": f"praxis:{clean.process_id}",
        "title": f"Praxis result: {clean.state.value}",
        "content": raw_json,
        "metadata": {"praxis": praxis_meta},
    }


async def _deliver(
    transport: JSONTransport,
    path: str,
    payload: dict[str, Any],
    *,
    id_field: str,
    ok_reason: str,
    mismatch_reason: str,
    err_prefix: str,
) -> PublicationResult:
    expected_id = payload[id_field]
    try:
        ack = await transport.request("POST", path, payload)
    except TransportError as err:
        permanent = err.status is not None and 400 <= err.status < 500 and err.status not in _RETRYABLE_4XX
        return PublicationResult("rejected" if permanent else "unavailable", f"{err_prefix}{err.code}", expected_id)
    if ack.get(id_field) != expected_id:
        return PublicationResult("rejected", mismatch_reason)
    return PublicationResult("accepted", ok_reason, expected_id)


class NoesisExporter:
    def __init__(self, transport: JSONTransport, path: str = "/documents/ingest"):
        self.transport = transport
        self.path = path

    async def export(
        self, result: ProcessResult, lineage: tuple[Event, ...] = (), provenance: dict[str, Any] | None = None
    ) -> PublicationResult:
        doc = publication_document(result, lineage, provenance)
        return await _deliver(
            self.transport, self.path, doc,
            id_field="document_id", ok_reason="noesis_ingested",
            mismatch_reason="noesis_receipt_mismatch", err_prefix="noesis_",
        )


class NoesisMemoryExporter:
    def __init__(self, transport: JSONTransport, path: str = "/memory/assertions"):
        self.transport = transport
        self.path = path

    async def export(self, batch: dict[str, Any]) -> PublicationResult:
        return await _deliver(
            self.transport, self.path, batch,
            id_field="batch_id", ok_reason="noesis_memory_committed",
            mismatch_reason="noesis_memory_receipt_mismatch", err_prefix="noesis_memory_",
        )
