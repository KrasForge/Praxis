from dataclasses import asdict, dataclass
from datetime import datetime
import json
from typing import Any

from praxis._shared import sha256_hex
from praxis.kernel.authority import Authority
from praxis.kernel.capabilities import Resource
from praxis.kernel.contracts import Contract
from praxis.kernel.events import Event
from praxis.kernel.lifecycle import State
from praxis.kernel.process import Process
from praxis.kernel.results import ProcessResult
from praxis.knowledge.memory import contract_hash, memory_batch
from praxis.knowledge.publication import NoesisExporter, NoesisMemoryExporter, PublicationResult, publication_document
from praxis.storage.protocol import StoredEvent
from praxis.storage.sqlite import SQLiteStore

_PUBLICATIONS_DDL = "CREATE TABLE IF NOT EXISTS publications (key TEXT PRIMARY KEY, digest TEXT NOT NULL, receipt TEXT)"


def _payload_digest(payload: dict[str, Any]) -> str:
    return sha256_hex(json.dumps(payload, sort_keys=True).encode())


def _candidate_isolated(events: tuple[StoredEvent, ...]) -> bool:
    isolated = False
    for entry in events:
        if entry.event.type == "candidate.isolated":
            isolated = True
        elif entry.event.type == "candidate.released":
            isolated = False
    return isolated


@dataclass(frozen=True)
class PublicationPolicy:
    require_verified: bool = True
    allowed_states: frozenset[State] = frozenset({State.COMPLETED})

    def eligible(self, result: ProcessResult) -> bool:
        if result.state not in self.allowed_states:
            return False
        return not self.require_verified or (result.verification is not None and result.verification.approved is True)


class PublicationService:
    def __init__(
        self,
        store: SQLiteStore,
        authority: Authority,
        exporter: NoesisExporter,
        policy: PublicationPolicy = PublicationPolicy(),
        target: str = "noesis",
        *,
        memory: NoesisMemoryExporter | None = None,
        receipt_key: bytes | None = None,
    ):
        self.store = store
        self.authority = authority
        self.exporter = exporter
        self.policy = policy
        self.target = target
        self.memory = memory
        self.receipt_key = receipt_key
        with store._transaction() as conn:
            conn.execute(_PUBLICATIONS_DDL)

    def _record_outcome(self, key: str, receipt: PublicationResult, event: Event) -> None:
        with self.store._transaction() as conn:
            conn.execute("UPDATE publications SET receipt = ? WHERE key = ?", (json.dumps(asdict(receipt)), key))
            conn.execute(
                "INSERT INTO events (event_id, process_id, body) VALUES (?, ?, ?)",
                (event.event_id, event.process_id, event.to_json()),
            )

    def _claim_document(self, key: str, digest: str) -> PublicationResult | None:
        with self.store._transaction() as conn:
            conn.execute("BEGIN IMMEDIATE")
            row = conn.execute("SELECT digest, receipt FROM publications WHERE key = ?", (key,)).fetchone()
            if row is None:
                conn.execute("INSERT INTO publications (key, digest, receipt) VALUES (?, ?, NULL)", (key, digest))
                return None
            prev_digest, prev_raw = row
            if prev_digest != digest:
                return PublicationResult("rejected", "publication_idempotency_conflict")
            if prev_raw is None:
                return PublicationResult("unavailable", "publication_in_progress")
            prev = PublicationResult(**json.loads(prev_raw))
            if prev.status == "accepted":
                return PublicationResult("duplicate", "publication_already_accepted", prev.document_id)
            # Clear non-accepted receipt so transient failures can retry against Noesis's upsert key.
            conn.execute("UPDATE publications SET receipt = NULL WHERE key = ?", (key,))
            return None

    def _claim_memory(self, key: str, digest: str) -> str | None:
        with self.store._transaction() as conn:
            conn.execute("BEGIN IMMEDIATE")
            row = conn.execute("SELECT digest, receipt FROM publications WHERE key = ?", (key,)).fetchone()
            if row is not None:
                prev_digest, prev_raw = row
                if prev_digest != digest:
                    return "conflict"
                if prev_raw is None:
                    # Claimed by an export whose outcome was never recorded: resending could
                    # duplicate the batch, so it waits for reconciliation like documents do.
                    return "in_progress"
                if json.loads(prev_raw)["status"] == "accepted":
                    return "skip"
            conn.execute(
                "INSERT INTO publications (key, digest, receipt) VALUES (?, ?, NULL) "
                "ON CONFLICT(key) DO UPDATE SET receipt = NULL",
                (key, digest),
            )
            return None

    async def _export_document(
        self, result: ProcessResult, lineage: tuple[Event, ...], provenance: dict[str, Any], parent_id: str | None
    ) -> PublicationResult:
        doc = publication_document(result, lineage, provenance)
        key = f"{self.target}:{doc['document_id']}"
        existing = self._claim_document(key, _payload_digest(doc))
        if existing is not None:
            return existing
        receipt = await self.exporter.export(result, lineage, provenance)
        ev = Event(
            result.process_id,
            "knowledge.published",
            {"target": self.target, "attempt_id": result.attempt_id, "receipt": asdict(receipt)},
            parent_id=parent_id,
        )
        self._record_outcome(key, receipt, ev)
        return receipt

    async def _export_memory(self, result: ProcessResult, process: Process) -> PublicationResult | None:
        assert self.memory is not None
        proposed = [
            e.event
            for e in self.store.read_events(result.process_id)
            if e.event.type == "memory.proposed" and e.event.payload.get("attempt_id") == result.attempt_id
        ]
        if not proposed:
            return None
        if not self.receipt_key:
            return PublicationResult("rejected", "noesis_memory_receipt_key_unconfigured")
        latest = proposed[-1]
        issued_ms = int(datetime.fromisoformat(latest.timestamp).timestamp() * 1000)
        snapshot_id = latest.payload["snapshot_id"]
        for proposal in latest.payload["proposals"]:
            batch = memory_batch(
                proposal,
                process_id=result.process_id,
                attempt_id=result.attempt_id,
                contract=process.spec.contract,
                snapshot_id=snapshot_id,
                key=self.receipt_key,
                issued_at_ms=issued_ms,
            )
            key = f"noesis-memory:{batch['batch_id']}"
            status = self._claim_memory(key, _payload_digest(batch))
            if status == "conflict":
                return PublicationResult("rejected", "memory_publication_idempotency_conflict")
            if status == "in_progress":
                return PublicationResult("unavailable", "publication_in_progress")
            if status == "skip":
                continue
            receipt = await self.memory.export(batch)
            ev = Event(
                result.process_id,
                "knowledge.memory_published",
                {"attempt_id": result.attempt_id, "namespace": batch["namespace"], "batch_id": batch["batch_id"], "receipt": asdict(receipt)},
                parent_id=process.parent_id,
            )
            self._record_outcome(key, receipt, ev)
            if receipt.status != "accepted":
                return receipt
        return None

    async def publish(self, result: ProcessResult, lineage: tuple[Event, ...] = ()) -> PublicationResult:
        process = self.store.load(result.process_id)
        if process.attempt_id != result.attempt_id or process.state != result.state:
            return PublicationResult("rejected", "publication_stale_result")
        if not self.policy.eligible(result):
            return PublicationResult("rejected", "publication_ineligible")
        if self.policy.require_verified and not Contract.from_json(json.dumps(process.spec.contract)).decides:
            return PublicationResult("rejected", "contract_required")  # approved, but nothing judged it
        if not self.authority.authorize(result.process_id, Resource.EFFECT, "apply", self.target).allowed:
            return PublicationResult("rejected", "publication_capability_denied")
        if _candidate_isolated(self.store.read_events(result.process_id)):
            return PublicationResult("rejected", "candidate_not_selected")

        provenance: dict[str, Any] = {
            "process_id": result.process_id,
            "attempt_id": result.attempt_id,
            "contract_hash": contract_hash(process.spec.contract),
            "snapshot_digest": None if result.verification is None else result.verification.snapshot_id,
            "evidence_locators": [ref.uri or ref.reference_id for ref in result.evidence],
        }
        receipt = await self._export_document(result, lineage, provenance, process.parent_id)
        if receipt.status not in ("accepted", "duplicate") or self.memory is None:
            return receipt
        mem_failure = await self._export_memory(result, process)
        return receipt if mem_failure is None else mem_failure
