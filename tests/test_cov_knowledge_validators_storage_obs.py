"""Behavioral coverage tests for evaluators, knowledge, validators, storage, and observability."""

import asyncio
import copy
import hashlib
import json
import logging
import sqlite3
from uuid import uuid4

import pytest

from praxis.evaluators.protocol import Evaluation, EvaluationInput
from praxis.evaluators.selection import SelectionPolicy
from praxis.executors.fake import FakeExecutor
from praxis.executors.outcomes import Outcome, OutcomeStatus
from praxis.executors.protocol import Checkpoint
from praxis.kernel.authority import Authority
from praxis.kernel.capabilities import Resource
from praxis.kernel.contracts import Check
from praxis.kernel.effects import Effect, EffectAuthority, EffectKind, EffectStatus
from praxis.kernel.events import Event
from praxis.kernel.graph import Dependency, ProcessGraph
from praxis.kernel.lifecycle import State
from praxis.kernel.process import Process, ProcessRecords
from praxis.kernel.results import ProcessResult
from praxis.kernel.runtime import Kernel
from praxis.kernel.spec import ProcessSpec
from praxis.knowledge.context import ContextItem, ContextRequest, ContextResponse
from praxis.knowledge.dependencies import ContextDependency
from praxis.knowledge.memory import (
    contract_hash,
    MAX_ASSERTIONS,
    MAX_BYTES,
    MAX_PROPOSALS,
    MemoryProposalError,
    memory_batch,
    parse_proposal,
    proposals_from_files,
)
from praxis.knowledge.noesis import NoesisContextProvider
from praxis.knowledge.policy import PublicationPolicy, PublicationService
from praxis.knowledge.publication import NoesisExporter, NoesisMemoryExporter, PublicationResult, publication_document
from praxis.observability.errors import ErrorCode, RuntimeErrorRecord, classify
from praxis.observability.health import RuntimeHealth
from praxis.observability.metrics import Metrics
from praxis.observability.redaction import REDACTED, RedactingLogFilter, RedactionPolicy
from praxis.observability.runtime import RuntimeMetrics
from praxis.observability.tracing import TraceContext, process_context
from praxis.storage.graphs import GraphStore
from praxis.storage.integrity import validate_update
from praxis.storage.journal import EventJournal
from praxis.storage.memory import MemoryStore
from praxis.storage.migrations import migrate
from praxis.storage.protocol import StoreConflict, StoredCheckpoint, StoredEvent, StoreError
from praxis.storage.sqlite import SQLiteStore
from praxis.validators.command import CommandValidator
from praxis.validators.noesis import NoesisBundleValidator, bundle_errors
from praxis.validators.policy import VerificationReport
from praxis.validators.protocol import CheckResult, CheckStatus, ValidationInput
from praxis.workspaces.local import LocalWorkspaces


def _verified_result(process_id: str = "proc-1", attempt_id: str = "att-1", snapshot_id: str = "snap-1") -> ProcessResult:
    report = VerificationReport(snapshot_id, True, (), (), (), (), True)
    return ProcessResult(process_id, attempt_id, State.COMPLETED, Outcome(OutcomeStatus.COMPLETED, "done"),
                         verification=report)


def _c14n(value: object) -> bytes:
    return json.dumps(value, ensure_ascii=False, allow_nan=False, sort_keys=True, separators=(",", ":")).encode()


def _digest(value: object) -> str:
    return "sha256:" + hashlib.sha256(_c14n(value)).hexdigest()


def _make_bundle(objects: list[dict], *, status: str = "complete", roots: list[str] | None = None,
                 external_references: list[dict] | None = None) -> dict:
    records = []
    for record in objects:
        entry = {"references": [], **record}
        entry["sha256"] = _digest({k: entry[k] for k in ("id", "type", "payload", "references")})
        records.append(entry)
    records.sort(key=lambda r: r["id"])
    doc = {
        "contract": "noesis-evidence-bundle-v1",
        "created_at_ms": 1,
        "operation": {"type": "answer", "inputs": {}},
        "roots": [records[0]["id"]] if roots is None else roots,
        "external_references": [] if external_references is None else external_references,
        "completeness": {"status": status, "omissions": []},
        "manifest": {
            "canonicalization": "noesis-json-c14n-v1",
            "hash_algorithm": "sha256",
            "entries": [{"id": r["id"], "sha256": r["sha256"], "type": r["type"]} for r in records],
            "entry_count": len(records),
        },
        "objects": records,
    }
    doc["bundle_id"] = _digest({k: doc[k] for k in (
        "contract", "created_at_ms", "operation", "roots", "manifest", "external_references", "completeness")})
    return doc


def _cited_evidence(eid: str = "ev:1", document_id: str = "doc-1") -> dict:
    return {"id": eid, "type": "evidence", "payload": {"locator": {"cited": True, "document_id": document_id}}}


class _StubTransport:
    def __init__(self, reply: dict):
        self.reply = reply
        self.calls: list[tuple[str, str, dict | None]] = []

    async def request(self, method: str, path: str, body: dict | None = None) -> dict:
        self.calls.append((method, path, body))
        return self.reply


# ---------------------------------------------------------------------------
# Evaluators: protocol.py & selection.py
# ---------------------------------------------------------------------------


def test_evaluation_input_validation_rejects_malformed_fields():
    raw = _verified_result().to_json()
    with pytest.raises(ValueError, match="group identity required"):
        EvaluationInput("", (("c1", raw),), "{}")
    with pytest.raises(ValueError, match="immutable candidates required"):
        EvaluationInput("g1", (), "{}")
    with pytest.raises(ValueError, match="immutable candidates required"):
        EvaluationInput("g1", [("c1", raw)], "{}")  # type: ignore[arg-type]
    with pytest.raises(ValueError, match="immutable candidate pair required"):
        EvaluationInput("g1", (("c1",),), "{}")  # type: ignore[arg-type]
    with pytest.raises(ValueError, match="candidate identity required"):
        EvaluationInput("g1", (("", raw),), "{}")
    with pytest.raises(ValueError, match="duplicate candidate"):
        EvaluationInput("g1", (("c1", raw), ("c1", raw)), "{}")
    with pytest.raises(ValueError, match="rubric must be an object"):
        EvaluationInput("g1", (("c1", raw),), "[]")


def test_evaluation_validation_and_serialization():
    with pytest.raises(ValueError, match="invalid evaluation"):
        Evaluation("", "ok")
    with pytest.raises(ValueError, match="invalid evaluation"):
        Evaluation("e1", "invalid")
    with pytest.raises(ValueError, match="immutable evaluation required"):
        Evaluation("e1", "ok", scores=[("a", 1.0)])  # type: ignore[arg-type]
    with pytest.raises(ValueError, match="invalid score"):
        Evaluation("e1", "ok", scores=(("a",),))  # type: ignore[arg-type]
    with pytest.raises(ValueError, match="duplicate score"):
        Evaluation("e1", "ok", scores=(("a", 1.0), ("a", 2.0)))
    with pytest.raises(ValueError, match="invalid comparison"):
        Evaluation("e1", "ok", comparisons=(("a", "b"),))  # type: ignore[arg-type]
    with pytest.raises(ValueError, match="invalid comparison"):
        Evaluation("e1", "ok", comparisons=(("a", "a", 1),))
    with pytest.raises(ValueError, match="invalid comparison"):
        Evaluation("e1", "ok", comparisons=(("a", "b", 2),))
    with pytest.raises(ValueError, match="invalid comparison"):
        Evaluation("e1", "ok", comparisons=(("a", "b", True),))
    with pytest.raises(ValueError, match="failed evaluation cannot vote"):
        Evaluation("e1", "error", scores=(("a", 1.0),))
    with pytest.raises(ValueError, match="failed evaluation cannot vote"):
        Evaluation("e1", "unavailable", comparisons=(("a", "b", 1),))

    valid = Evaluation("e1", "ok", scores=(("a", 0.9),), rationale="best", evaluation_id="eval-1")
    serialized = json.loads(valid.to_json())
    assert serialized["evaluator_id"] == "e1"
    assert serialized["evaluation_id"] == "eval-1"
    assert serialized["scores"] == [["a", 0.9]]


def test_selection_policy_validation_human_quorum_and_pairwise_edge_cases():
    with pytest.raises(ValueError, match="unknown selection mode"):
        SelectionPolicy("random", frozenset({"a"}), frozenset({"e1"}))
    with pytest.raises(ValueError, match="immutable eligibility required"):
        SelectionPolicy("score", {"a"}, frozenset({"e1"}))  # type: ignore[arg-type]
    with pytest.raises(ValueError, match="positive quorum required"):
        SelectionPolicy("quorum", frozenset({"a"}), frozenset({"e1"}), quorum=0)
    with pytest.raises(ValueError, match="positive quorum required"):
        SelectionPolicy("quorum", frozenset({"a"}), frozenset({"e1"}), quorum=True)

    human = SelectionPolicy("human", frozenset({"a", "b"}), frozenset())
    pending = human.select(())
    assert pending.status == "pending" and pending.reason == "human_choice_required"
    with pytest.raises(ValueError, match="authenticated eligible human choice required"):
        human.select((), human_choice="c", actor="alice")
    with pytest.raises(ValueError, match="authenticated eligible human choice required"):
        human.select((), human_choice="a", actor="")

    score_policy = SelectionPolicy("score", frozenset({"a", "b"}), frozenset({"e1"}))
    with pytest.raises(ValueError, match="human choice requires human policy"):
        score_policy.select((), human_choice="a", actor="alice")

    # Quorum skips incomplete ballots that omit an eligible candidate
    quorum_policy = SelectionPolicy("quorum", frozenset({"a", "b"}), frozenset({"e1", "e2"}), quorum=1)
    incomplete = Evaluation("e1", "ok", scores=(("a", 10.0),))
    complete = Evaluation("e2", "ok", scores=(("a", 1.0), ("b", 2.0)))
    chosen = quorum_policy.select((incomplete, complete))
    assert chosen.status == "selected" and chosen.winners == ("b",)

    # Pairwise ignores ineligible candidates, detects duplicate pairs, and skips incomplete ballots
    pairwise = SelectionPolicy("pairwise", frozenset({"a", "b", "c"}), frozenset({"e1"}))
    incomplete_pairs = Evaluation("e1", "ok", comparisons=(("a", "b", 1), ("a", "z", 1)))
    unresolved = pairwise.select((incomplete_pairs,))
    assert unresolved.status == "unresolved" and unresolved.reason == "insufficient_evaluator_votes"

    duplicate_pairs = Evaluation("e1", "ok", comparisons=(("a", "b", 1), ("b", "a", -1)))
    with pytest.raises(ValueError, match="duplicate pairwise vote"):
        pairwise.select((duplicate_pairs,))


# ---------------------------------------------------------------------------
# Knowledge: context.py, dependencies.py, memory.py, noesis.py, publication.py, policy.py
# ---------------------------------------------------------------------------


def test_context_contracts_reject_invalid_inputs():
    with pytest.raises(ValueError, match="context query required"):
        ContextRequest("   ")
    with pytest.raises(ValueError, match="context result bound"):
        ContextRequest("q", max_results=0)
    with pytest.raises(ValueError, match="context result bound"):
        ContextRequest("q", max_results=True)
    with pytest.raises(ValueError, match="invalid context filters"):
        ContextRequest("q", filters=(("domain", ""),))
    with pytest.raises(ValueError, match="duplicate context filters"):
        ContextRequest("q", filters=(("domain", "a"), ("domain", "b")))
    with pytest.raises(ValueError, match="aware context freshness required"):
        ContextRequest("q", newer_than="2026-01-01T00:00:00")
    with pytest.raises(ValueError, match="invalid context request"):
        ContextRequest.from_json("not-json")
    with pytest.raises(ValueError, match="invalid context request"):
        ContextRequest.from_json(json.dumps({"query": "ok", "unknown": 1}))

    with pytest.raises(ValueError, match="invalid context item"):
        ContextItem("", "text", "2026-01-01T00:00:00+00:00", "{}")
    with pytest.raises(ValueError, match="aware context timestamp required"):
        ContextItem("src", "text", "2026-01-01T00:00:00", "{}")
    with pytest.raises(ValueError, match="context provenance required"):
        ContextItem("src", "text", "2026-01-01T00:00:00+00:00", "[]")

    item = ContextItem("src", "text", "2026-01-01T00:00:00+00:00", '{"k": 1}')
    with pytest.raises(ValueError, match="invalid context status"):
        ContextResponse("unknown")
    with pytest.raises(ValueError, match="immutable context items required"):
        ContextResponse("available", items=[item])  # type: ignore[arg-type]
    with pytest.raises(ValueError, match="unavailable context cannot contain items"):
        ContextResponse("unavailable", items=(item,))


def test_context_dependency_validation_errors():
    req = {"query": "rates"}
    with pytest.raises(ValueError, match="invalid context dependency"):
        ContextDependency.from_dict({"context_id": "ctx", "provider": "noesis", "request": req, "extra": 1})
    with pytest.raises(ValueError, match="context identity and provider required"):
        ContextDependency.from_dict({"context_id": "", "provider": "noesis", "request": req})
    with pytest.raises(ValueError, match="context identity and provider required"):
        ContextDependency.from_dict({"context_id": "ctx", "provider": "", "request": req})
    with pytest.raises(ValueError, match="context required must be boolean"):
        ContextDependency.from_dict({"context_id": "ctx", "provider": "noesis", "request": req, "required": 1})


def test_memory_proposal_parsing_and_bounds():
    path = ".praxis/memory/p.json"
    base = {
        "schema": "praxis.memory-proposal",
        "schema_version": 1,
        "namespace": "owner",
        "assertions": [{"subject_entity": "e", "predicate": "p", "object_value": "v"}],
    }

    with pytest.raises(MemoryProposalError, match="too_large") as exc_info:
        parse_proposal(path, b"x" * (MAX_BYTES + 1))
    assert exc_info.value.path == path and exc_info.value.reason == "too_large"

    with pytest.raises(MemoryProposalError, match="invalid_json"):
        parse_proposal(path, b"{bad json")
    with pytest.raises(MemoryProposalError, match="invalid_json"):
        parse_proposal(path, b"\xff\xfe")
    with pytest.raises(MemoryProposalError, match="invalid_fields"):
        parse_proposal(path, json.dumps({**base, "extra": True}).encode())
    with pytest.raises(MemoryProposalError, match="unsupported_schema"):
        parse_proposal(path, json.dumps({**base, "schema_version": 2}).encode())
    with pytest.raises(MemoryProposalError, match="invalid_namespace"):
        parse_proposal(path, json.dumps({**base, "namespace": "quarantine:user"}).encode())
    with pytest.raises(MemoryProposalError, match="invalid_namespace"):
        parse_proposal(path, json.dumps({**base, "namespace": "-bad"}).encode())
    with pytest.raises(MemoryProposalError, match="invalid_assertions"):
        parse_proposal(path, json.dumps({**base, "assertions": []}).encode())
    with pytest.raises(MemoryProposalError, match="invalid_assertions"):
        parse_proposal(path, json.dumps({**base, "assertions": base["assertions"] * (MAX_ASSERTIONS + 1)}).encode())
    with pytest.raises(MemoryProposalError, match="invalid_assertion"):
        parse_proposal(path, json.dumps({**base, "assertions": [{"subject_entity": "e", "predicate": "p"}]}).encode())

    too_many = tuple((f".praxis/memory/{i:02d}.json", json.dumps(base).encode()) for i in range(MAX_PROPOSALS + 1))
    with pytest.raises(MemoryProposalError, match="too_many_proposals"):
        proposals_from_files(too_many)


def test_noesis_context_provider_rejects_bad_filters_and_invalid_responses():
    async def run():
        provider = NoesisContextProvider(_StubTransport({}))
        missing_domain = await provider.query(ContextRequest("inflation"))
        assert missing_domain.status == "unavailable"
        assert missing_domain.reason == "noesis_domain_filter_required"

        req = ContextRequest("inflation", filters=(("domain", "macro"),))

        wrong_contract = await NoesisContextProvider(_StubTransport(
            {"contract": "other", "domain": "macro", "as_of_ms": 1000, "data": []})).query(req)
        assert wrong_contract.status == "unavailable" and wrong_contract.reason == "noesis_invalid_response"

        bad_types = await NoesisContextProvider(_StubTransport(
            {"contract": "noesis-kb-v1", "domain": "macro", "as_of_ms": True, "data": []})).query(req)
        assert bad_types.status == "unavailable" and bad_types.reason == "noesis_invalid_response"

        missing_id = await NoesisContextProvider(_StubTransport(
            {"contract": "noesis-kb-v1", "domain": "macro", "as_of_ms": 1000, "data": [{"title": "x"}]})).query(req)
        assert missing_id.status == "unavailable" and missing_id.reason == "noesis_invalid_response"

    asyncio.run(run())


def test_publication_result_and_exporter_receipt_mismatch():
    with pytest.raises(ValueError, match="invalid publication status"):
        PublicationResult("unknown", "reason")

    async def run():
        result = _verified_result()
        exporter = NoesisExporter(_StubTransport({"document_id": "wrong-id"}))
        doc_reply = await exporter.export(result)
        assert doc_reply.status == "rejected" and doc_reply.reason == "noesis_receipt_mismatch"

        mem_exporter = NoesisMemoryExporter(_StubTransport({"batch_id": "wrong-batch"}))
        mem_reply = await mem_exporter.export({"batch_id": "praxis-abc"})
        assert mem_reply.status == "rejected" and mem_reply.reason == "noesis_memory_receipt_mismatch"

    asyncio.run(run())


def test_publication_service_guards_and_memory_idempotency(tmp_path):
    store = SQLiteStore(tmp_path / "pub.db")
    try:
        authority = Authority()
        process = Process(ProcessSpec("research", "fake", contract={"required_outputs": ["output"]}))
        process.move(State.RUNNING)
        process.move(State.COMPLETED)
        store.save(process, (Event(process.process_id, "process.created"),))
        authority.issue(process.process_id, Resource.EFFECT, frozenset({"apply"}), "noesis")

        result = _verified_result(process.process_id, process.attempt_id)
        doc = publication_document(result, (), {
            "process_id": result.process_id,
            "attempt_id": result.attempt_id,
            "contract_hash": contract_hash(process.spec.contract),
            "snapshot_digest": "snap-1",
            "evidence_locators": [],
        })
        doc_id = doc["document_id"]

        class EchoTransport:
            def __init__(self) -> None:
                self.memory_calls = 0

            async def request(self, method: str, path: str, body: dict | None = None) -> dict:
                assert body is not None
                if path == "/documents/ingest":
                    return {"document_id": body["document_id"]}
                self.memory_calls += 1
                return {"batch_id": body["batch_id"]}

        transport = EchoTransport()
        service = PublicationService(
            store, authority, NoesisExporter(transport),
            policy=PublicationPolicy(),
            memory=NoesisMemoryExporter(transport),
            receipt_key=b"secret-key",
        )

        # 1. Stale result (wrong attempt_id)
        stale = _verified_result(process.process_id, "different-attempt")
        r_stale = asyncio.run(service.publish(stale))
        assert r_stale.status == "rejected" and r_stale.reason == "publication_stale_result"

        # 2. Candidate isolated blocks publication until released
        store.save(process, (Event(process.process_id, "candidate.isolated"),))
        r_iso = asyncio.run(service.publish(result))
        assert r_iso.status == "rejected" and r_iso.reason == "candidate_not_selected"

        store.save(process, (Event(process.process_id, "candidate.released"),))

        # 3. Document in-progress returns unavailable
        key = "noesis:" + doc_id
        digest = hashlib.sha256(json.dumps(doc, sort_keys=True).encode()).hexdigest()
        with store._transaction() as conn:
            conn.execute("INSERT INTO publications VALUES(?,?,NULL)", (key, digest))
        r_inprog = asyncio.run(service.publish(result))
        assert r_inprog.status == "unavailable" and r_inprog.reason == "publication_in_progress"
        with store._transaction() as conn:
            conn.execute("DELETE FROM publications WHERE key=?", (key,))

        # 4. No memory.proposed event -> document accepted, _publish_memory returns None
        r_no_mem = asyncio.run(service.publish(result))
        assert r_no_mem.status == "accepted" and transport.memory_calls == 0

        # 5. Memory proposed but receipt_key unconfigured -> rejected
        proposal = {
            "path": ".praxis/memory/a.json",
            "namespace": "owner",
            "assertions": [{"subject_entity": "e", "predicate": "p", "object_value": "v"}],
        }
        mem_event = Event(process.process_id, "memory.proposed", {
            "attempt_id": process.attempt_id,
            "snapshot_id": "snap-1",
            "proposals": [proposal],
        })
        store.save(process, (mem_event,))

        service_no_key = PublicationService(
            store, authority, NoesisExporter(transport),
            memory=NoesisMemoryExporter(transport),
            receipt_key=None,
        )
        r_nokey = asyncio.run(service_no_key.publish(result))
        assert r_nokey.status == "rejected" and r_nokey.reason == "noesis_memory_receipt_key_unconfigured"

        # 6. Pre-existing conflicting digest in publications for memory batch -> conflict
        from datetime import datetime
        issued_ms = int(datetime.fromisoformat(mem_event.timestamp).timestamp() * 1000)
        batch = memory_batch(
            proposal, process_id=process.process_id, attempt_id=process.attempt_id,
            contract=process.spec.contract, snapshot_id="snap-1", key=b"secret-key", issued_at_ms=issued_ms,
        )
        mem_key = "noesis-memory:" + batch["batch_id"]
        with store._transaction() as conn:
            conn.execute("INSERT INTO publications VALUES(?,?,NULL)", (mem_key, "wrong-digest"))
        r_conflict = asyncio.run(service.publish(result))
        assert r_conflict.status == "rejected" and r_conflict.reason == "memory_publication_idempotency_conflict"

        # 7. Publish memory once, then republish -> already-accepted memory batch is skipped cleanly
        with store._transaction() as conn:
            conn.execute("DELETE FROM publications WHERE key=?", (mem_key,))
        r_first = asyncio.run(service.publish(result))
        assert r_first.status == "duplicate" and transport.memory_calls == 1
        r_second = asyncio.run(service.publish(result))
        assert r_second.status == "duplicate" and transport.memory_calls == 1
    finally:
        store.close()


# ---------------------------------------------------------------------------
# Validators: protocol.py, command.py, noesis.py
# ---------------------------------------------------------------------------


def test_validator_protocol_rejects_malformed_inputs_and_results():
    with pytest.raises(ValueError, match="validation lineage required"):
        ValidationInput("", "a", "s", ())
    with pytest.raises(ValueError, match="unsupported validation input version"):
        ValidationInput("p", "a", "s", (), schema_version=2)
    with pytest.raises(ValueError, match="unsupported validation input version"):
        ValidationInput("p", "a", "s", (), schema_version=True)
    with pytest.raises(ValueError, match="invalid validation file"):
        ValidationInput("p", "a", "s", (("only-path",),))  # type: ignore[arg-type]
    with pytest.raises(ValueError, match="duplicate validation file"):
        ValidationInput("p", "a", "s", (("a.txt", b"1"), ("a.txt", b"2")))

    with pytest.raises(ValueError, match="invalid check result"):
        CheckResult("", CheckStatus.PASS, "ok")
    with pytest.raises(ValueError, match="invalid check result"):
        CheckResult("c1", "pass", "ok")  # type: ignore[arg-type]
    with pytest.raises(ValueError, match="unsupported check result version"):
        CheckResult("c1", CheckStatus.PASS, "ok", schema_version=2)
    with pytest.raises(ValueError, match="invalid check result"):
        CheckResult.from_json("{invalid")
    with pytest.raises(ValueError, match="invalid check result"):
        CheckResult.from_json(json.dumps({"check_id": "c1", "status": "bogus", "reason": "x"}))


def test_command_validator_rejects_invalid_argv():
    authority = Authority()
    authority.issue("p1", Resource.EXECUTOR, frozenset({"execute"}), "validator.command")
    validator = CommandValidator(authority)
    source = ValidationInput("p1", "a1", "s1", ())

    for bad_params in ({}, {"argv": []}, {"argv": "echo hi"}, {"argv": ["echo", 123]}):
        check = Check("cmd", "command", parameters=bad_params)
        result = asyncio.run(validator.validate(source, check))
        assert result.status == CheckStatus.ERROR and result.reason == "invalid_validator_argv"


def test_noesis_bundle_errors_covers_structure_graph_evidence_answer_and_claim_rules():
    # Non-dict / wrong contract
    assert bundle_errors("not-a-bundle") == ["not a noesis-evidence-bundle-v1 document"]
    assert bundle_errors({"contract": "other"}) == ["not a noesis-evidence-bundle-v1 document"]

    # Duplicate object ids
    ev = _cited_evidence("ev:1")
    dup_bundle = _make_bundle([ev])
    dup_bundle["objects"].append(copy.deepcopy(dup_bundle["objects"][0]))
    assert any("unique objects" in e for e in bundle_errors(dup_bundle))

    # Manifest mismatch & bundle_id mismatch
    bad_manifest = _make_bundle([ev])
    bad_manifest["manifest"]["entry_count"] = 99
    errs = bundle_errors(bad_manifest)
    assert any("manifest does not exactly match" in e for e in errs)
    assert any("bundle_id mismatch" in e for e in errs)

    # Incomplete bundle structure (missing manifest triggers KeyError)
    incomplete = _make_bundle([ev])
    del incomplete["manifest"]
    assert any("bundle structure is incomplete" in e for e in bundle_errors(incomplete))

    # Missing reference and missing root
    dangling = _make_bundle([
        {"id": "ans:1", "type": "answer", "payload": {"data": {"statements": [
            {"text": "ok", "verdict": "unverifiable", "evidence_refs": ["missing:ref"]}
        ]}}, "references": ["missing:ref"]},
    ], roots=["missing:root"])
    errs = bundle_errors(dangling)
    assert any("references missing 'missing:ref'" in e for e in errs)
    assert any("root 'missing:root' is not in the bundle" in e for e in errs)

    # Evidence with missing explicit cited bool, and cited without document_id
    bad_ev = _make_bundle([
        {"id": "ev:nocited", "type": "evidence", "payload": {"locator": {"document_id": "d1"}}},
        {"id": "ev:nodoc", "type": "evidence", "payload": {"locator": {"cited": True}}},
    ])
    errs = bundle_errors(bad_ev)
    assert any("no explicit cited state" in e for e in errs)
    assert any("cited without a document_id" in e for e in errs)

    # Answer with non-dict payload (no structured statements) and nested data.statements with non-cited ref before cited ref
    non_dict_ans = _make_bundle([{"id": "ans:bad", "type": "answer", "payload": "raw-string"}])
    assert any("no structured statements" in e for e in bundle_errors(non_dict_ans))

    nested_ans = _make_bundle([
        {"id": "ev:uncited", "type": "evidence", "payload": {"locator": {"cited": False}}},
        _cited_evidence("ev:cited"),
        {"id": "ans:nested", "type": "answer", "payload": {"data": {"statements": [
            {"text": "nested", "verdict": "supported", "evidence_refs": ["ev:uncited", "ev:cited"]},
        ]}}, "references": ["ev:uncited", "ev:cited"]},
    ])
    assert bundle_errors(nested_ans) == []

    # Claims: uncited without citation_state='uncited' fails; explicitly uncited or cited passes
    uncited_claim = _make_bundle([{"id": "cl:1", "type": "claim", "payload": {"text": "x"}}])
    assert any("has no cited evidence" in e for e in bundle_errors(uncited_claim))

    ok_claims = _make_bundle([
        _cited_evidence("ev:1"),
        {"id": "cl:uncited", "type": "claim", "payload": {"citation_state": "uncited"}},
        {"id": "cl:cited", "type": "claim", "payload": {"text": "backed"}, "references": ["ev:1"]},
    ])
    assert bundle_errors(ok_claims) == []


def test_noesis_bundle_validator_parameters_invalid_json_and_evidence_records():
    validator = NoesisBundleValidator()
    good_bundle = _make_bundle([_cited_evidence("ev:1")])
    bad_bundle = _make_bundle([{"id": "cl:1", "type": "claim", "payload": {}}])

    def run(files: dict[str, bytes | dict], **params: object) -> CheckResult:
        encoded = tuple(sorted((k, v if isinstance(v, bytes) else json.dumps(v).encode()) for k, v in files.items()))
        return asyncio.run(validator.validate(
            ValidationInput("p", "a", "s", encoded),
            Check("ev", "noesis-bundle", parameters=dict(params)),
        ))

    # Invalid bundles parameter
    res_param = run({}, bundles="a.bundle.json")
    assert res_param.status == CheckStatus.ERROR and res_param.reason == "invalid_bundle_parameters"

    # Explicit bundles parameter: missing file and invalid JSON
    res_missing = run({"a.bundle.json": good_bundle}, bundles=["a.bundle.json", "missing.bundle.json"])
    assert res_missing.status == CheckStatus.FAIL and "missing.bundle.json: required bundle is missing" in res_missing.stderr

    res_bad_json = run({"bad.bundle.json": b"{not-json"})
    assert res_bad_json.status == CheckStatus.FAIL and "not valid JSON" in res_bad_json.stderr

    # Evidence record edge cases under .praxis/evidence/
    res_ev_json = run({"a.bundle.json": good_bundle, ".praxis/evidence/1.json": b"{bad"})
    assert res_ev_json.status == CheckStatus.FAIL and "evidence record is not valid JSON" in res_ev_json.stderr

    res_ev_stmt = run({"a.bundle.json": good_bundle, ".praxis/evidence/1.json": {"status": "supported"}})
    assert res_ev_stmt.status == CheckStatus.FAIL and "evidence record has no statement" in res_ev_stmt.stderr

    res_ev_status = run({"a.bundle.json": good_bundle, ".praxis/evidence/1.json": {
        "statement": "x", "status": "guessed",
    }})
    assert res_ev_status.status == CheckStatus.FAIL and "is not allowed by the contract" in res_ev_status.stderr

    # Evidence record without bundle_path (bundle is None) passes cleanly
    res_ev_nobundle = run({"a.bundle.json": good_bundle, ".praxis/evidence/1.json": {
        "statement": "unknown", "status": "unverifiable", "bundle_path": None,
    }})
    assert res_ev_nobundle.status == CheckStatus.PASS

    # Evidence record pointing to a non-auto-discovered invalid bundle fails verification
    res_ev_bad_bundle = run({
        "a.bundle.json": good_bundle,
        "custom.json": bad_bundle,
        ".praxis/evidence/1.json": {
            "statement": "x", "status": "supported", "locators": ["doc:1"], "bundle_path": "custom.json",
        },
    })
    assert res_ev_bad_bundle.status == CheckStatus.FAIL and "does not verify" in res_ev_bad_bundle.stderr


# ---------------------------------------------------------------------------
# Storage: integrity.py, journal.py, memory.py, migrations.py, sqlite.py, graphs.py
# ---------------------------------------------------------------------------


def test_storage_integrity_and_event_journal_idempotency():
    p1 = Process(ProcessSpec("work", "fake"))
    p2 = Process(ProcessSpec("different", "fake"), process_id=p1.process_id)
    with pytest.raises(StoreConflict, match="process_identity_conflict"):
        validate_update(p1, p2)

    store = MemoryStore()
    store.save(p1)
    journal = EventJournal(store)
    ev = Event(p1.process_id, "custom.event", event_id="ev-idempotent")
    journal.append(ev)
    journal.append(ev)
    assert [e.event_id for e in journal] == ["ev-idempotent"]
    store.close()


def test_memory_store_error_paths():
    store = MemoryStore()
    parent = Process(ProcessSpec("parent", "fake"))
    child = Process(ProcessSpec("child", "fake"), parent_id=parent.process_id)

    with pytest.raises(StoreError, match="missing_parent"):
        store.save(child)

    store.save(parent)
    wrong_event = Event(child.process_id, "created")
    with pytest.raises(StoreError, match="event_lineage_mismatch"):
        store.save(parent, (wrong_event,))

    with pytest.raises(StoreError, match="process_not_found"):
        store.load("does-not-exist")

    bad_cp = StoredCheckpoint(Checkpoint("fake", parent.process_id, "wrong-attempt", b"data"), "snap-1")
    with pytest.raises(StoreError, match="checkpoint_attempt_mismatch"):
        store.save_checkpoint(bad_cp)
    store.close()


def test_migrations_requires_idle_connection():
    conn = sqlite3.connect(":memory:")
    try:
        conn.execute("BEGIN")
        with pytest.raises(StoreError, match="migration_requires_idle_connection"):
            migrate(conn)
        conn.rollback()
    finally:
        conn.close()


def test_sqlite_store_error_paths_and_corruption_guards(tmp_path):
    # Open failure before connection exists (non-existent parent directory)
    with pytest.raises(StoreError, match="cannot_open_store"):
        SQLiteStore(tmp_path / "missing_dir" / "runtime.db")

    # Open failure after connection exists (unsupported user_version closes connection cleanly)
    future_db = tmp_path / "future.db"
    raw_conn = sqlite3.connect(future_db)
    raw_conn.execute("PRAGMA user_version=99")
    raw_conn.commit()
    raw_conn.close()
    with pytest.raises(StoreError, match="cannot_open_store"):
        SQLiteStore(future_db)

    store = SQLiteStore(tmp_path / "runtime.db")
    try:
        p1 = Process(ProcessSpec("work", "fake"))
        orphan = Process(ProcessSpec("orphan", "fake"), parent_id=str(uuid4()))
        # Foreign key violation inside _transaction translates to StoreError("database_error")
        with pytest.raises(StoreError, match="database_error"):
            store.save(orphan)

        store.save(p1)
        # Event lineage mismatch
        with pytest.raises(StoreError, match="event_lineage_mismatch"):
            store.save(p1, (Event("other-process", "created"),))

        # Missing process
        with pytest.raises(StoreError, match="process_not_found"):
            store.load("missing-id")

        # Checkpoint attempt mismatch (unknown process and wrong attempt)
        with pytest.raises(StoreError, match="checkpoint_attempt_mismatch"):
            store.save_checkpoint(StoredCheckpoint(Checkpoint("fake", p1.process_id, "wrong-att", b"x"), "s1"))

        # Corrupt process identity mismatch (row id != body process_id)
        store.connection.execute("INSERT INTO processes(id,parent_id,body) VALUES(?,NULL,?)",
                                 ("alias-id", p1.to_json()))
        store.connection.commit()
        with pytest.raises(StoreError, match="corrupt_process_record"):
            store.load("alias-id")

        # Corrupt event body
        store.connection.execute("INSERT INTO events(event_id,process_id,body) VALUES(?,?,?)",
                                 ("bad-ev", p1.process_id, "not-valid-json"))
        store.connection.commit()
        with pytest.raises(StoreError, match="corrupt_event_record"):
            store.read_events(p1.process_id)
    finally:
        store.close()


def test_graph_store_error_paths(tmp_path):
    store = SQLiteStore(tmp_path / "graphs.db")
    try:
        graphs = GraphStore(store)
        p1 = Process(ProcessSpec("a", "fake"))
        p2 = Process(ProcessSpec("b", "fake"))
        store.save(p1)
        store.save(p2)

        with pytest.raises(StoreError, match="initial_graph_version_must_be_zero"):
            graphs.create(ProcessGraph(frozenset({p1.process_id}), version=1), p1.process_id)

        with pytest.raises(StoreError, match="missing_graph_process"):
            graphs.create(ProcessGraph(frozenset({p1.process_id, "unknown"})), p1.process_id)

        with pytest.raises(StoreError, match="graph_not_found"):
            graphs.load("no-such-graph")

        with pytest.raises(StoreError, match="graph_not_found"):
            graphs.mutate("no-such-graph", 0, "add_node", node=p2.process_id)

        g = ProcessGraph(frozenset({p1.process_id}))
        graphs.create(g, p1.process_id)

        # Duplicate node or unknown process node
        with pytest.raises(StoreError, match="invalid_new_graph_node"):
            graphs.mutate(g.graph_id, 0, "add_node", node=p1.process_id)
        with pytest.raises(StoreError, match="invalid_new_graph_node"):
            graphs.mutate(g.graph_id, 0, "add_node", node="unknown-proc")

        # Removing node not in graph
        with pytest.raises(StoreError, match="missing_graph_node"):
            graphs.mutate(g.graph_id, 0, "remove_node", node=p2.process_id)

        # Removing edge not in graph
        missing_edge = Dependency(p1.process_id, p2.process_id)
        with pytest.raises(StoreError, match="missing_graph_edge"):
            graphs.mutate(g.graph_id, 0, "remove_edge", edge=missing_edge)

        # Invalid operation / argument combination
        with pytest.raises(StoreError, match="invalid_graph_mutation"):
            graphs.mutate(g.graph_id, 0, "noop")
    finally:
        store.close()


# ---------------------------------------------------------------------------
# Observability: errors.py, metrics.py, redaction.py, tracing.py, runtime.py, health.py
# ---------------------------------------------------------------------------


def test_runtime_error_record_limits_and_validation():
    with pytest.raises(ValueError, match="invalid error causes"):
        RuntimeErrorRecord(ErrorCode.EXECUTOR, causes=[RuntimeErrorRecord(ErrorCode.TRANSPORT)])  # type: ignore[arg-type]

    # Build a chain deeper than 16
    chain = RuntimeErrorRecord(ErrorCode.TRANSPORT)
    for _ in range(16):
        chain = RuntimeErrorRecord(ErrorCode.EXECUTOR, causes=(chain,))
    with pytest.raises(ValueError, match="error chain limit"):
        RuntimeErrorRecord(ErrorCode.EXECUTOR, causes=(chain,))

    with pytest.raises(ValueError, match="invalid runtime error"):
        RuntimeErrorRecord.from_json(json.dumps({"code": "executor_failed", "causes": "not-a-list"}))

    with pytest.raises(ValueError, match="invalid runtime error"):
        RuntimeErrorRecord.from_json(" " * 65537)

    budget_err = classify(Outcome(OutcomeStatus.BUDGET_EXHAUSTED, "limit reached"), State.FAILED)
    assert budget_err is not None and budget_err.code == ErrorCode.BUDGET


def test_metrics_rejects_unknown_metric():
    metrics = Metrics()
    with pytest.raises(ValueError, match="unknown_metric"):
        metrics.emit("praxis_not_in_catalog", 1)


def test_redaction_policy_edge_cases_and_sensitive_log_extra():
    policy = RedactionPolicy(("top-secret",))
    # Empty or duplicate registration is a no-op; new secret is registered and scrubbed
    policy.register("")
    policy.register("top-secret")
    policy.register("extra-secret")
    assert policy._secrets == ("extra-secret", "top-secret")
    assert policy.scrub({"capabilities": "has extra-secret", "n": 1}) == {
        "capabilities": f"has {REDACTED}",
        "n": 1,
    }

    # Malformed JSON-like string redacts safely instead of leaking
    assert policy.clean("{not valid json with top-secret") == REDACTED

    # Depth limit > 32 triggers redaction in both clean() and scrub()
    nested: object = "leaf"
    for _ in range(35):
        nested = [nested]
    cleaned = policy.clean(nested)
    scrubbed = policy.scrub(nested)
    cur_c, cur_s = cleaned, scrubbed
    for _ in range(33):
        cur_c, cur_s = cur_c[0], cur_s[0]
    assert cur_c == REDACTED and cur_s == REDACTED

    # RedactingLogFilter redacts sensitive extra attributes directly
    log_filter = RedactingLogFilter(policy)
    record = logging.LogRecord("praxis", logging.INFO, __file__, 1, "msg %s", ("top-secret",), None)
    record.__dict__["api_key"] = "raw-key-value"
    assert log_filter.filter(record) is True
    assert record.msg == f"msg {REDACTED}"
    assert record.__dict__["api_key"] == REDACTED


def test_tracing_validation_and_parent_cycle():
    with pytest.raises(ValueError, match="invalid_trace_context"):
        TraceContext("0" * 32, "a" * 16)
    with pytest.raises(ValueError, match="invalid_trace_context"):
        TraceContext("not-hex", "a" * 16)
    with pytest.raises(ValueError, match="invalid_trace_context"):
        TraceContext.from_json("{bad-json")
    with pytest.raises(ValueError, match="invalid_trace_context"):
        TraceContext.from_json(json.dumps({"trace_id": "a" * 32}))

    parents = {"a": "b", "b": "a"}
    with pytest.raises(ValueError, match="trace_parent_cycle"):
        process_context("a", lambda pid: parents.get(pid))


def test_runtime_metrics_stale_cursor_blocked_untracked_placement_and_outcome():
    ev_queued = Event("p1", "scheduler.queued")
    ev_blocked = Event("p1", "scheduler.blocked", {"reason": "budget"})
    ev_placed_not_queued = Event("p1", "scheduler.placed", {"executor": "local"})
    ev_outcome_no_start = Event("p1", "process.outcome", {"status": "failed", "reason": "boom"})
    effect_payload = json.dumps({"kind": EffectKind.EXTERNAL.value, "status": EffectStatus.APPLIED.value})
    ev_effect = Event("p1", "effect.applied", {"effect": effect_payload})

    feed = [
        StoredEvent(1, ev_queued),
        StoredEvent(1, ev_queued),  # stale cursor <= self.cursor must be skipped
        StoredEvent(2, ev_blocked),
        StoredEvent(3, ev_placed_not_queued),
        StoredEvent(4, ev_outcome_no_start),
        StoredEvent(5, ev_effect),
    ]
    rm = RuntimeMetrics(lambda after: tuple(feed), lambda pid: "local")
    snap = rm.snapshot()
    assert snap["cursor"] == 5
    assert rm.collector.value("praxis_queue_depth") == 0
    assert rm.collector.value("praxis_executor_outcomes_total", executor="local", outcome="failed") == 1
    assert rm.collector.value("praxis_execution_seconds", executor="local") == 0
    assert rm.collector.value("praxis_effects_total", effect_kind="external", effect_status="applied") == 1


def test_runtime_health_blocking_reasons_and_in_memory_events(tmp_path):
    workspaces = LocalWorkspaces(tmp_path / "ws")
    # Use ProcessRecords (non-ProcessStore) so health scans kernel.events across multiple processes
    kernel = Kernel(ProcessRecords(tmp_path / "records"), workspaces, {"fake": FakeExecutor()})

    p_other = kernel.create(ProcessSpec("other", "fake"))
    p_blocked = kernel.create(ProcessSpec("blocked", "fake"))
    p_running = kernel.create(ProcessSpec("running", "fake"))
    p_suspended = kernel.create(ProcessSpec("suspended", "fake"))
    p_done = kernel.create(ProcessSpec("done", "fake"))
    p_uncertain = kernel.create(ProcessSpec("uncertain", "fake"))

    class _StubEffects:
        def in_flight(self) -> tuple[Effect, ...]:
            return (Effect(
                p_uncertain.process_id,
                p_uncertain.attempt_id,
                EffectKind.EXTERNAL,
                "ext",
                {},
                False,
                EffectAuthority(Resource.EFFECT, "apply", "ext"),
                status=EffectStatus.APPLYING,
            ),)

    health = RuntimeHealth(kernel, effects=_StubEffects())  # type: ignore[arg-type]

    # Add an event for another process after p_blocked's scheduler.blocked event
    kernel.events.append(Event(p_blocked.process_id, "scheduler.blocked", {"reason": "dependency_failed"}))
    kernel.events.append(Event(p_other.process_id, "process.created"))
    assert health.blocking_reason(p_blocked.process_id) == "dependency_failed"

    # A subsequent executor.invoked clears the earlier scheduler.blocked reason
    kernel.events.append(Event(p_blocked.process_id, "executor.invoked", {"executor": "fake"}))
    assert health.blocking_reason(p_blocked.process_id) == "awaiting_dispatch"

    # Running process has no blocking reason (returns None)
    p_running.move(State.RUNNING)
    assert health.blocking_reason(p_running.process_id) is None

    # Suspended process reports "suspended"
    p_suspended.move(State.RUNNING)
    p_suspended.move(State.SUSPENDED)
    assert health.blocking_reason(p_suspended.process_id) == "suspended"

    # Terminal process has no blocking reason and is skipped for budget pressure
    p_done.move(State.RUNNING)
    p_done.move(State.COMPLETED)
    assert health.blocking_reason(p_done.process_id) is None

    # Process with in-flight applying effect reports "effect_uncertain"
    assert health.blocking_reason(p_uncertain.process_id) == "effect_uncertain"

    snap = health.snapshot()
    blocked_map = {entry["process_id"]: entry["reason"] for entry in snap["blocked_processes"]}
    assert blocked_map[p_suspended.process_id] == "suspended"
    assert blocked_map[p_uncertain.process_id] == "effect_uncertain"
    assert p_running.process_id not in blocked_map
    assert p_done.process_id not in blocked_map
