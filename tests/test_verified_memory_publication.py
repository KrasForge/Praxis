"""PRAXIS-03: only verified commits reach Noesis; memory batches carry a receipt Noesis can verify."""

import asyncio
import hashlib
import hmac
import json
import sys

import pytest

from praxis.executors.local import LocalProcessExecutor
from praxis.executors.outcomes import Outcome, OutcomeStatus
from praxis.host.publisher import Publisher, PublicationWorker
from praxis.kernel.authority import Authority
from praxis.kernel.capabilities import Resource
from praxis.kernel.contracts import Check, Contract
from praxis.kernel.lifecycle import State
from praxis.kernel.results import ProcessResult
from praxis.kernel.runtime import Kernel
from praxis.kernel.spec import ProcessSpec
from praxis.knowledge.policy import PublicationPolicy, PublicationService
from praxis.knowledge.publication import NoesisExporter, NoesisMemoryExporter
from praxis.storage.sqlite import SQLiteStore
from praxis.transport.http import TransportError
from praxis.validators.noesis import NoesisBundleValidator
from praxis.workspaces.local import LocalWorkspaces
from praxis.workspaces.transaction import CanonicalDirectory

from test_noesis_validator import answer

KEY = b"shared-praxis-noesis-receipt-key"
ASSERTIONS = [{"subject_entity": "project:modulo", "predicate": "status", "object_value": "shipping",
               "source_locator": "noesis:doc/42#p3"}]
WRITE = """
import json
from pathlib import Path
Path('answer.bundle.json').write_text({bundle!r})
Path('.praxis/memory').mkdir(parents=True)
Path('.praxis/memory/status.json').write_text({memory!r})
Path('report.md').write_text('new report')
"""


class Noesis:
    """Records requests; ``memory`` lists replies for memory batches ("ok" or an HTTP status)."""

    def __init__(self, memory=("ok",), documents=("ok",)):
        self.memory, self.documents, self.requests = list(memory), list(documents), []

    async def request(self, method, path, body=None):
        self.requests.append((path, body))
        queue = self.documents if path == "/documents/ingest" else self.memory
        reply = queue.pop(0) if len(queue) > 1 else queue[0]
        if reply != "ok":
            raise TransportError("http_error", reply)
        return {"document_id": body["document_id"]} if path == "/documents/ingest" else {"batch_id": body["batch_id"]}


def run(tmp_path, document, noesis, *, max_attempts=8):
    async def go():
        store = SQLiteStore(tmp_path / "runtime.db")
        workspaces = LocalWorkspaces(tmp_path / "ws")
        authority = Authority(execution_defaults=frozenset({"local"}))
        kernel = Kernel(store, workspaces, {"local": LocalProcessExecutor(workspaces)}, authority=authority,
                        validators={"noesis-bundle": NoesisBundleValidator()})
        contract = Contract(required_outputs=("answer.bundle.json",), validators=(Check("evidence", "noesis-bundle"),))
        canonical = CanonicalDirectory(tmp_path / "canonical")
        memory = json.dumps({"schema": "praxis.memory-proposal", "schema_version": 1, "namespace": "owner",
                             "assertions": ASSERTIONS})
        process = kernel.create(ProcessSpec("research", "local", inputs={"argv": [
            sys.executable, "-c", WRITE.format(bundle=json.dumps(document), memory=memory)]},
            contract=json.loads(contract.to_json())), canonical=canonical)
        authority.issue(process.process_id, Resource.WORKSPACE, frozenset({"commit"}), process.process_id)
        authority.issue(process.process_id, Resource.FILESYSTEM, frozenset({"read", "write"}), str(canonical.root))
        kernel.start(process.process_id)
        await kernel.tasks[process.process_id]
        service = PublicationService(store, authority, NoesisExporter(noesis),
                                     memory=NoesisMemoryExporter(noesis), receipt_key=KEY)
        publisher = Publisher(kernel, store, authority, service)
        publisher.grant(process.process_id)
        clock = [0.0]
        worker = PublicationWorker(publisher, interval=1.0, clock=lambda: clock[0], max_attempts=max_attempts)
        before = sorted(p.name for p in canonical.root.rglob("*") if p.is_file())
        for _ in range(max_attempts + 2):
            await worker.run_once()
            clock[0] += 1000
        after = sorted(p.name for p in canonical.root.rglob("*") if p.is_file())
        events = [e.event for e in store.read_events(process.process_id)]
        return kernel.result(process.process_id), kernel.processes[process.process_id].spec, events, worker, before, after
    return asyncio.run(go())


def c14n(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode()


def test_a_verified_commit_publishes_provenance_and_a_receipt_noesis_can_verify(tmp_path):
    noesis = Noesis()
    result, spec, events, _, _, _ = run(tmp_path, answer(), noesis)
    assert result.state == State.COMPLETED
    [document] = [body for path, body in noesis.requests if path == "/documents/ingest"]
    provenance = document["metadata"]["praxis"]["provenance"]
    assert provenance["process_id"] == result.process_id and provenance["attempt_id"] == result.attempt_id
    assert provenance["contract_hash"] == hashlib.sha256(c14n(spec.contract)).hexdigest()
    assert provenance["snapshot_digest"] == result.verification.snapshot_id
    [batch] = [body for path, body in noesis.requests if path == "/memory/assertions"]
    receipt = batch["praxis_receipt"]
    fields = ("process_id", "attempt_id", "namespace", "contract_hash", "snapshot_digest", "assertions_digest", "issued_at_ms")
    # Exactly what Noesis's src/kb/memory_receipts.verify recomputes:
    assert receipt["signature"] == hmac.new(KEY, c14n({f: receipt[f] for f in fields}), hashlib.sha256).hexdigest()
    assert receipt["assertions_digest"] == hashlib.sha256(c14n(batch["assertions"])).hexdigest()
    assert batch["praxis_process_id"] == receipt["process_id"] == result.process_id
    assert batch["assertions"] == ASSERTIONS and batch["namespace"] == "owner" == receipt["namespace"]
    assert "knowledge.memory_published" in [e.type for e in events]


def test_an_unverified_run_publishes_nothing_and_proposes_no_memory(tmp_path):
    noesis = Noesis()
    result, _, events, worker, _, _ = run(tmp_path, answer(refs=()), noesis)
    assert result.outcome.status == OutcomeStatus.COMPLETED and result.state == State.FAILED
    assert noesis.requests == []                                       # zero rows can reach noesis-memory
    assert "memory.proposed" not in [e.type for e in events]
    assert worker.dead_letters() == ()


@pytest.mark.parametrize("state, outcome", [
    (State.FAILED, Outcome(OutcomeStatus.COMPLETED, "exited_zero")),
    (State.CANCELLED, Outcome(OutcomeStatus.CANCELLED, "cancelled")),
    (State.FAILED, Outcome(OutcomeStatus.PARTIAL, "partial")),
    (State.FAILED, Outcome(OutcomeStatus.TIMED_OUT, "timed_out")),
])
def test_only_completed_and_approved_results_are_eligible(state, outcome):
    assert PublicationPolicy().eligible(ProcessResult("p", "a", state, outcome)) is False


def test_memory_outages_are_retried_without_resending_the_document(tmp_path):
    noesis = Noesis(memory=(503, "ok"))
    result, _, events, worker, _, _ = run(tmp_path, answer(), noesis)
    paths = [path for path, _ in noesis.requests]
    assert paths.count("/documents/ingest") == 1 and paths.count("/memory/assertions") == 2
    kinds = [e.type for e in worker.publisher.kernel.events if e.process_id == result.process_id]
    assert kinds.count("knowledge.publication_retry") == 1 and worker.dead_letters() == ()
    assert [e.payload["receipt"]["status"] for e in events if e.type == "knowledge.memory_published"] == [
        "unavailable", "accepted"]
    bodies = [body for path, body in noesis.requests if path == "/memory/assertions"]
    assert bodies[0] == bodies[1]                                      # identical, idempotent replay


def test_a_persistent_outage_is_dead_lettered_and_the_canonical_directory_is_untouched(tmp_path):
    noesis = Noesis(memory=(503,), documents=(503,))
    result, _, _, worker, before, after = run(tmp_path, answer(), noesis, max_attempts=3)
    assert result.state == State.COMPLETED
    [(process_id, attempt_id, attempts, reason)] = worker.dead_letters()
    assert (process_id, attempt_id, attempts) == (result.process_id, result.attempt_id, 3)
    assert reason.startswith("noesis_")
    assert before == after and "report.md" in "".join(after)
    kinds = [e.type for e in worker.publisher.kernel.events if e.process_id == result.process_id]
    assert kinds.count("knowledge.publication_retry") == 2 and "knowledge.publication_dead_lettered" in kinds
