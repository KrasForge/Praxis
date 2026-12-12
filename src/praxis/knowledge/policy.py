"""Capability-gated publication with durable idempotency and eligibility."""

import hashlib
import json
from dataclasses import asdict, dataclass
from datetime import datetime
from typing import Any

from praxis.kernel.authority import Authority
from praxis.kernel.capabilities import Resource
from praxis.kernel.events import Event
from praxis.kernel.lifecycle import State
from praxis.kernel.results import ProcessResult
from praxis.knowledge.memory import contract_hash, memory_batch
from praxis.knowledge.publication import NoesisExporter, NoesisMemoryExporter, PublicationResult, publication_document
from praxis.storage.sqlite import SQLiteStore


@dataclass(frozen=True)
class PublicationPolicy:
    require_verified: bool = True
    allowed_states: frozenset[State] = frozenset({State.COMPLETED})

    def eligible(self, result: ProcessResult) -> bool:
        return result.state in self.allowed_states and (not self.require_verified or
            (result.verification is not None and result.verification.approved is True))


class PublicationService:
    def __init__(self, store: SQLiteStore, authority: Authority, exporter: NoesisExporter,
                 policy: PublicationPolicy = PublicationPolicy(), target: str = "noesis",
                 *, memory: NoesisMemoryExporter | None = None, receipt_key: bytes | None = None):
        self.store = store
        self.memory = memory
        self.receipt_key = receipt_key
        self.authority = authority
        self.exporter = exporter
        self.policy = policy
        self.target = target
        with store._transaction() as connection:
            connection.execute("CREATE TABLE IF NOT EXISTS publications ("
                               "key TEXT PRIMARY KEY, digest TEXT NOT NULL, receipt TEXT)")

    async def publish(self, result: ProcessResult, lineage: tuple[Event, ...] = ()) -> PublicationResult:
        process = self.store.load(result.process_id)
        if process.attempt_id != result.attempt_id or process.state != result.state:
            return PublicationResult("rejected", "publication_stale_result")
        if not self.policy.eligible(result):
            return PublicationResult("rejected", "publication_ineligible")
        if not self.authority.authorize(result.process_id, Resource.EFFECT, "apply", self.target).allowed:
            return PublicationResult("rejected", "publication_capability_denied")
        isolated = False
        for stored in self.store.read_events(result.process_id):
            if stored.event.type == "candidate.isolated":
                isolated = True
            elif stored.event.type == "candidate.released":
                isolated = False
        if isolated:
            return PublicationResult("rejected", "candidate_not_selected")
        provenance: dict[str, Any] = {"process_id": result.process_id, "attempt_id": result.attempt_id,
                      "contract_hash": contract_hash(process.spec.contract),
                      "snapshot_digest": None if result.verification is None else result.verification.snapshot_id,
                      "evidence_locators": [ref.uri or ref.reference_id for ref in result.evidence]}
        receipt = await self._publish_document(result, lineage, provenance, process.parent_id)
        if receipt.status not in ("accepted", "duplicate") or self.memory is None:
            return receipt
        memory = await self._publish_memory(result, process)
        return receipt if memory is None else memory

    async def _publish_document(self, result: ProcessResult, lineage: tuple[Event, ...], provenance: dict[str, Any],
                                parent_id: str | None) -> PublicationResult:
        document = publication_document(result, lineage, provenance)
        key = self.target + ":" + document["document_id"]
        digest = hashlib.sha256(json.dumps(document, sort_keys=True).encode()).hexdigest()
        with self.store._transaction() as connection:
            connection.execute("BEGIN IMMEDIATE")
            previous = connection.execute("SELECT digest,receipt FROM publications WHERE key=?", (key,)).fetchone()
            if previous is not None:
                if previous[0] != digest:
                    return PublicationResult("rejected", "publication_idempotency_conflict")
                if previous[1] is None:
                    return PublicationResult("unavailable", "publication_in_progress")
                receipt = PublicationResult(**json.loads(previous[1]))
                if receipt.status == "accepted":
                    return PublicationResult("duplicate", "publication_already_accepted", receipt.document_id)
                # An uncertain result can be replayed using Noesis's stable document upsert key.
                connection.execute("UPDATE publications SET receipt=NULL WHERE key=?", (key,))
            else:
                connection.execute("INSERT INTO publications VALUES(?,?,NULL)", (key, digest))
        receipt = await self.exporter.export(result, lineage, provenance)
        event = Event(result.process_id, "knowledge.published", {"target": self.target,
                      "attempt_id": result.attempt_id, "receipt": asdict(receipt)}, parent_id=parent_id)
        with self.store._transaction() as connection:
            connection.execute("UPDATE publications SET receipt=? WHERE key=?", (json.dumps(asdict(receipt)), key))
            connection.execute("INSERT INTO events(event_id,process_id,body) VALUES(?,?,?)",
                               (event.event_id, event.process_id, event.to_json()))
        return receipt

    async def _publish_memory(self, result: ProcessResult, process: Any) -> PublicationResult | None:
        """Send every verified memory proposal of this attempt; None when all are committed (or none)."""
        proposed = [stored.event for stored in self.store.read_events(result.process_id)
                    if stored.event.type == "memory.proposed" and stored.event.payload.get("attempt_id") == result.attempt_id]
        if not proposed:
            return None
        if not self.receipt_key:
            return PublicationResult("rejected", "noesis_memory_receipt_key_unconfigured")
        event = proposed[-1]
        issued_at_ms = int(datetime.fromisoformat(event.timestamp).timestamp() * 1000)
        for proposal in event.payload["proposals"]:
            batch = memory_batch(proposal, process_id=result.process_id, attempt_id=result.attempt_id,
                                 contract=process.spec.contract, snapshot_id=event.payload["snapshot_id"],
                                 key=self.receipt_key, issued_at_ms=issued_at_ms)
            key = "noesis-memory:" + batch["batch_id"]
            digest = hashlib.sha256(json.dumps(batch, sort_keys=True).encode()).hexdigest()
            with self.store._transaction() as connection:
                connection.execute("BEGIN IMMEDIATE")
                previous = connection.execute("SELECT digest,receipt FROM publications WHERE key=?", (key,)).fetchone()
                if previous is not None and previous[0] != digest:
                    return PublicationResult("rejected", "memory_publication_idempotency_conflict")
                if previous is not None and previous[1] is not None and \
                        json.loads(previous[1])["status"] == "accepted":
                    continue
                connection.execute("INSERT INTO publications VALUES(?,?,NULL) ON CONFLICT(key) DO UPDATE SET receipt=NULL",
                                   (key, digest))
            receipt = await self.memory.export(batch) if self.memory is not None else None
            assert receipt is not None
            journal = Event(result.process_id, "knowledge.memory_published", {
                "attempt_id": result.attempt_id, "namespace": batch["namespace"], "batch_id": batch["batch_id"],
                "receipt": asdict(receipt)}, parent_id=process.parent_id)
            with self.store._transaction() as connection:
                connection.execute("UPDATE publications SET receipt=? WHERE key=?", (json.dumps(asdict(receipt)), key))
                connection.execute("INSERT INTO events(event_id,process_id,body) VALUES(?,?,?)",
                                   (journal.event_id, journal.process_id, journal.to_json()))
            if receipt.status != "accepted":
                return receipt
        return None
