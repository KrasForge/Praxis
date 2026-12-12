"""PRAXIS-01: research output must carry verified, cited Noesis evidence before it can commit."""

import asyncio
import copy
import hashlib
import json
import sys
from pathlib import Path

import pytest

from praxis.executors.local import LocalProcessExecutor
from praxis.executors.outcomes import OutcomeStatus
from praxis.kernel.authority import Authority
from praxis.kernel.capabilities import Resource
from praxis.kernel.contracts import Check, Contract
from praxis.kernel.lifecycle import State
from praxis.kernel.runtime import Kernel
from praxis.kernel.spec import ProcessSpec
from praxis.storage.sqlite import SQLiteStore
from praxis.validators.noesis import NoesisBundleValidator, bundle_errors
from praxis.validators.protocol import CheckStatus, ValidationInput
from praxis.workspaces.local import LocalWorkspaces
from praxis.workspaces.transaction import CanonicalDirectory

FIXTURES = Path(__file__).parent / "fixtures" / "noesis"
CHECK = Check("evidence", "noesis-bundle")


def c14n(value):
    return json.dumps(value, ensure_ascii=False, allow_nan=False, sort_keys=True, separators=(",", ":")).encode()


def digest(value):
    return "sha256:" + hashlib.sha256(c14n(value)).hexdigest()


def bundle(objects, *, status="complete"):
    """Build a noesis-evidence-bundle-v1 the way Noesis's builder does."""
    records = []
    for record in objects:
        record = {"references": [], **record}
        record["sha256"] = digest({k: record[k] for k in ("id", "type", "payload", "references")})
        records.append(record)
    records.sort(key=lambda r: r["id"])
    document = {"contract": "noesis-evidence-bundle-v1", "created_at_ms": 0, "operation": {"type": "answer", "inputs": {}},
                "roots": [records[0]["id"]], "external_references": [],
                "completeness": {"status": status, "omissions": []},
                "manifest": {"canonicalization": "noesis-json-c14n-v1", "hash_algorithm": "sha256",
                             "entries": [{"id": r["id"], "sha256": r["sha256"], "type": r["type"]} for r in records],
                             "entry_count": len(records)},
                "objects": records}
    document["bundle_id"] = digest({k: document[k] for k in ("contract", "created_at_ms", "operation", "roots",
                                                            "manifest", "external_references", "completeness")})
    return document


def answer(verdict="supported", refs=("evidence:doc42",), contradicting=()):
    statement = {"text": "Annual inflation was 3.0 percent in 2025.", "verdict": verdict,
                 "evidence_refs": list(refs), "contradicting_evidence": list(contradicting)}
    objects = [{"id": "answer:1", "type": "answer", "payload": {"statements": [statement]}, "references": list(refs)}]
    if refs:
        objects.append({"id": "evidence:doc42", "type": "evidence",
                        "payload": {"locator": {"cited": True, "document_id": "doc-42", "excerpt": "3.0 percent"}}})
    return bundle(objects)


def validate(files, **parameters):
    source = ValidationInput("p", "a", "s", tuple(sorted((k, v if isinstance(v, bytes) else json.dumps(v).encode())
                                                        for k, v in files.items())))
    return asyncio.run(NoesisBundleValidator().validate(source, Check("evidence", "noesis-bundle", parameters=parameters)))


def test_noesis_own_example_bundles_are_read_exactly_as_noesis_reads_them():
    for name in ("valid-minimal", "valid-external-reference"):
        assert bundle_errors(json.loads((FIXTURES / f"{name}.bundle.json").read_text())) == [], name
    tampered = bundle_errors(json.loads((FIXTURES / "invalid-tampered-object.bundle.json").read_text()))
    assert any("digest mismatch" in e for e in tampered)


def test_a_cited_answer_passes():
    result = validate({"answer.bundle.json": answer()})
    assert result.status == CheckStatus.PASS


@pytest.mark.parametrize("files, reason", [
    ({}, "noesis_bundle_missing"),
    ({"answer.bundle.json": answer(refs=())}, "uncited and not marked unverifiable"),
    ({"answer.bundle.json": answer(contradicting=[{"document_id": "doc-9"}])}, "contradicted but presented as supported"),
])
def test_uncited_or_contradicted_answers_fail(files, reason):
    result = validate(files)
    assert result.status == CheckStatus.FAIL
    assert reason in result.reason + result.stderr


def test_an_explicitly_unverifiable_statement_is_honest_and_passes():
    assert validate({"answer.bundle.json": answer(verdict="unverifiable", refs=())}).status == CheckStatus.PASS


def test_a_tampered_bundle_fails():
    tampered = copy.deepcopy(answer())
    tampered["objects"][0]["payload"]["statements"][0]["text"] = "Annual inflation was 9.0 percent in 2025."
    result = validate({"answer.bundle.json": tampered})
    assert result.status == CheckStatus.FAIL and "digest mismatch" in result.stderr


def test_partial_evidence_needs_the_contract_to_allow_it():
    partial = bundle(answer()["objects"], status="partial")
    assert validate({"a.bundle.json": partial}).status == CheckStatus.FAIL
    assert validate({"a.bundle.json": partial}, allow_partial=True).status == CheckStatus.PASS


def test_harness_evidence_records_need_locators_and_a_verifying_bundle():
    record = {"schema": "praxis-harness.evidence", "statement": "Rates rose.", "status": "supported",
              "locators": [], "bundle_path": None}
    assert "no citation locators" in validate({"a.bundle.json": answer(), ".praxis/evidence/1.json": record}).stderr
    record.update(locators=["noesis:doc/42"], bundle_path="missing.bundle.json")
    assert "is missing" in validate({"a.bundle.json": answer(), ".praxis/evidence/1.json": record}).stderr
    record.update(bundle_path="a.bundle.json")
    assert validate({"a.bundle.json": answer(), ".praxis/evidence/1.json": record}).status == CheckStatus.PASS


WRITE = """
import json
from pathlib import Path
Path('answer.bundle.json').write_text({bundle!r})
Path('report.md').write_text('Inflation report')
"""


def run_research(tmp_path, document):
    async def go():
        workspaces = LocalWorkspaces(tmp_path / "ws")
        authority = Authority(execution_defaults=frozenset({"local"}))
        kernel = Kernel(SQLiteStore(tmp_path / "runtime.db"), workspaces, {"local": LocalProcessExecutor(workspaces)},
                        authority=authority, validators={"noesis-bundle": NoesisBundleValidator()})
        contract = Contract(required_outputs=("answer.bundle.json",), validators=(CHECK,))
        canonical = CanonicalDirectory(tmp_path / "canonical")
        (canonical.pointer.resolve() / "report.md").write_text("previous report")
        process = kernel.create(ProcessSpec("research", "local", inputs={"argv": [
            sys.executable, "-c", WRITE.format(bundle=json.dumps(document))]},
            contract=json.loads(contract.to_json())), canonical=canonical)
        authority.issue(process.process_id, Resource.WORKSPACE, frozenset({"commit"}), process.process_id)
        authority.issue(process.process_id, Resource.FILESYSTEM, frozenset({"read", "write"}), str(canonical.root))
        kernel.start(process.process_id)
        await kernel.tasks[process.process_id]
        return kernel.result(process.process_id), (canonical.pointer.resolve() / "report.md").read_text()
    return asyncio.run(go())


def test_an_executor_that_completes_with_uncited_evidence_fails_verification_and_commits_nothing(tmp_path):
    result, canonical = run_research(tmp_path, answer(refs=()))
    assert result.outcome.status == OutcomeStatus.COMPLETED          # the executor exited 0
    assert result.state == State.FAILED                              # but verification refused it
    assert result.verification is not None and result.verification.approved is False
    assert canonical == "previous report"                            # CanonicalDirectory unchanged


def test_the_same_run_with_cited_evidence_commits(tmp_path):
    result, canonical = run_research(tmp_path, answer())
    assert result.state == State.COMPLETED and result.verification.approved is True
    assert canonical == "Inflation report"


def test_verify_argv_delegates_to_a_command_on_a_disposable_copy():
    from praxis.validators.command import CommandValidator

    authority = Authority()
    authority.configure_process("p")
    authority.issue("p", Resource.EXECUTOR, frozenset({"execute"}), "validator.command")
    source = ValidationInput("p", "a", "s", (("answer.bundle.json", json.dumps(answer()).encode()),))
    ok = [sys.executable, "-c", "import json,sys; json.load(open(sys.argv[1]))", "{bundle}"]
    bad = [sys.executable, "-c", "import sys; sys.exit(3)", "{bundle}"]

    async def go(argv):
        return await NoesisBundleValidator(CommandValidator(authority)).validate(
            source, Check("evidence", "noesis-bundle", parameters={"verify_argv": argv}))
    assert asyncio.run(go(ok)).status == CheckStatus.PASS
    failed = asyncio.run(go(bad))
    assert failed.status == CheckStatus.FAIL and failed.reason.startswith("noesis_verify_")
    without = asyncio.run(NoesisBundleValidator().validate(source, Check("e", "noesis-bundle", parameters={"verify_argv": ok})))
    assert without.status == CheckStatus.UNAVAILABLE
