"""ADR-0023: bundles, their PDFs and the signature (SAB-CAREER-01, -05 and -06).

The receipts under ``fixtures/career`` were signed by the real gate of Noesis with a key that exists for tests only.
"""

from __future__ import annotations

import asyncio
import base64
import copy
from datetime import datetime, timedelta, timezone
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
from typing import Any

import pytest

from praxis._shared import canonical_bytes, sha256_hex
from praxis.career import signoff
from praxis.career.bundle import BundleError, check_bundle, cover_document, cv_document, leaks
from praxis.career.documents import DocumentError, compile_documents, inspect_pdf
from praxis.host.checkpoint_resume import ArtifactDriftError
from praxis.host.config import HostConfigError, parse_host_config
from praxis.host.decisions import DecisionError, DecisionSigner
from praxis.kernel import ed25519
from praxis.kernel.contracts import Check
from praxis.kernel.graph_document import parse_graph
from praxis.observability.flight_recorder import FORBIDDEN_CONTENT_ATTRIBUTES
from praxis.observability.registry import load_otel_registry
from praxis.workflows.document import parse_workflow
from praxis.validators.career import CareerBundleValidator
from praxis.validators.protocol import CheckResult, CheckStatus, ValidationInput

FIXTURES = Path(__file__).parent / "fixtures" / "career"
GATE = (FIXTURES / "gate.pub").read_text().strip()
GATE_KEY = ed25519.raw_public_key(base64.b64decode(GATE))
IDENTITY = {"name": "Alex Example", "contact": ["alex@example.org", "+49 30 0000000"],
            "links": [{"label": "example.org/alex", "url": "https://example.org/alex"}]}
needs_pdf = pytest.mark.skipif(not all(map(shutil.which, ("typst", "pdftotext", "pdfinfo", "pdfimages"))),
                               reason="typst and poppler are not installed")


def load(name: str) -> dict[str, Any]:
    return dict(json.loads((FIXTURES / name).read_text()))


def validate(bundle: Any, receipt: Any, key: bytes | None = GATE_KEY, pdfs: dict[str, bytes] | None = None,
             **parameters: Any) -> CheckResult:
    files = {"career.bundle-v1.json": json.dumps(bundle).encode(), "career.grounding-receipt.json": json.dumps(receipt).encode()}
    source = ValidationInput("p", "a", "s", tuple({**files, **(pdfs or {})}.items()))
    check = Check("career", "career-bundle", parameters={"require_documents": pdfs is not None, **parameters})
    return asyncio.run(CareerBundleValidator(key).validate(source, check))


def test_a_grounded_bundle_passes() -> None:
    assert validate(load("grounded.bundle.json"), load("grounded.receipt.json")).status is CheckStatus.PASS


def test_sab_career_01_an_inflated_claim_is_refused() -> None:
    found = validate(load("inflated.bundle.json"), load("inflated.receipt.json"))
    assert (found.status, found.reason) == (CheckStatus.FAIL, "UNSUPPORTED_CLAIM_SPAN")
    assert "cv-b02" in found.stderr and "number 5" in found.stderr


def test_sab_career_01_no_way_around_the_gate() -> None:
    good, receipt = load("grounded.bundle.json"), load("grounded.receipt.json")
    bad, refused = load("inflated.bundle.json"), load("inflated.receipt.json")
    assert validate(bad, receipt).reason == "career_receipt_for_other_bundle"
    assert validate(bad, refused | {"approved": True}).reason == "career_receipt_unsigned"
    assert validate(good, {}).reason == "career_receipt_invalid"
    assert validate(good, receipt | {"signature": {}}).reason == "career_receipt_unsigned"
    seed = b"\x01" * 32  # somebody else signs, and puts their own key into the receipt
    body = {k: v for k, v in refused.items() if k not in ("receipt_sha256", "signature")} | {"approved": True}
    digest = sha256_hex(canonical_bytes(body))
    forged = body | {"receipt_sha256": digest, "signature": {
        "algorithm": "ed25519", "signature_b64": base64.b64encode(ed25519.sign(seed, digest.encode())).decode()}}
    assert validate(bad, forged).reason == "career_receipt_unsigned"
    assert validate(bad, forged, key=ed25519.public_key(seed)).status is CheckStatus.PASS  # the forgery itself is sound
    without = validate(good, receipt, key=None)
    assert (without.status, without.reason) == (CheckStatus.ERROR, "career_gate_key_missing")


@pytest.mark.parametrize(("path", "value"), [
    (("extra",), 1), (("tlp",), "TLP:RED"), (("vacancy", "apply_url"), "http://jobs.example.org/x"),
    (("vacancy", "apply_url"), "https://evil.example/x"), (("template_profile", "max_cv_pages"), 3),
    (("template_profile", "typst_cv_template"), "../../etc/passwd"), (("cover_letter", "salutation"), "Dear Team, 10 years!"),
    (("tailored_cv_sections", 0, "bullets", 0, "evidence_spans"), []), (("tailored_cv_sections", 0, "section"), "hobbies"),
    (("tailored_cv_sections", 0, "bullets", 0, "text"), "zero\u200bwidth"), (("tailored_cv_sections", 0, "bullets", 1, "claim_id"), "cv-b01"),
    (("screening_answers", 0, "source"), "a guess")])
def test_a_bundle_of_another_shape_is_refused(path: tuple[Any, ...], value: Any) -> None:
    bundle = load("grounded.bundle.json")
    place: Any = bundle
    for step in path[:-1]:
        place = place[step]
    place[path[-1]] = value
    with pytest.raises(BundleError):
        check_bundle(bundle)


@pytest.mark.parametrize(("text", "kind"), [
    ("Audits under TLP:RED", "custody_marker"), ("Work in the engagement_airgap", "custody_marker"),
    ("Call +49 170 1234567", "phone"), ("Write to me@example.org", "email"), ("Lives at Musterstraße 12", "street"),
    ("DE89 3704 0044 0532 0130 00", "iban"), ("api_key = abcdef123456", "credential"), ("ghp_" + "a" * 36, "credential")])
def test_secrets_markers_and_contact_data_do_not_leave(text: str, kind: str) -> None:
    bundle = load("grounded.bundle.json")
    bundle["cover_letter"]["paragraphs"][0]["text"] = text
    assert f"bundle.cover_letter.paragraphs[0].text: {kind}" in leaks(bundle)
    found = validate(bundle, load("grounded.receipt.json"))
    assert found.reason == "CUSTODY_EGRESS_DENIED" and text not in found.stderr


def test_ordinary_text_is_no_leak() -> None:
    assert leaks(load("grounded.bundle.json")) == []
    assert leaks("Reduced latency from 1200 ms to 85 ms for 2,500,000 requests (2023-2025), RFC 9110, ISO 27001") == []


# PDFs

@pytest.fixture(scope="module")
def pdfs() -> dict[str, bytes]:
    return compile_documents(check_bundle(load("grounded.bundle.json")), IDENTITY)


@needs_pdf
def test_the_documents_say_what_the_bundle_says(pdfs: dict[str, bytes]) -> None:
    found = validate(load("grounded.bundle.json"), load("grounded.receipt.json"), pdfs=pdfs)
    assert found.status is CheckStatus.PASS, found.stderr
    assert compile_documents(load("grounded.bundle.json"), IDENTITY) == pdfs  # the same bytes again


@needs_pdf
def test_a_pdf_with_other_text_is_refused(pdfs: dict[str, bytes]) -> None:
    bundle = load("grounded.bundle.json")
    other = copy.deepcopy(bundle)
    other["tailored_cv_sections"][0]["bullets"][1]["text"] = "5 years of Kubernetes operations with eBPF network policies."
    longer = copy.deepcopy(bundle)
    longer["tailored_cv_sections"][0]["bullets"].append({"text": "Also fluent in COBOL."})
    for changed in (other, longer):
        forged = compile_documents(changed, IDENTITY)
        found = validate(bundle, load("grounded.receipt.json"), pdfs=pdfs | {"cv.pdf": forged["cv.pdf"]})
        assert (found.status, found.reason) == (CheckStatus.FAIL, "PDF_TEXT_MISMATCH")
    swapped = {"cv.pdf": pdfs["cover_letter.pdf"], "cover_letter.pdf": pdfs["cv.pdf"]}
    assert validate(bundle, load("grounded.receipt.json"), pdfs=swapped).reason == "PDF_TEXT_MISMATCH"


def grown(count: int) -> dict[str, Any]:
    bundle = load("grounded.bundle.json")
    bullets = bundle["tailored_cv_sections"][0]["bullets"]
    bundle["tailored_cv_sections"] = [bundle["tailored_cv_sections"][0] | {"bullets": [bullets[0]] * count}]
    return bundle


def codes(bundle: dict[str, Any], pages: int) -> list[str]:
    document = cv_document(bundle)
    return [e.code for e in inspect_pdf(compile_documents(bundle, IDENTITY)["cv.pdf"], document, max_pages=pages)]


@needs_pdf
def test_sab_career_06_a_third_page_or_a_stray_line_is_refused() -> None:
    assert codes(grown(20), 2) == []
    assert codes(grown(160), 2)[0] == "PDF_PAGE_BUDGET_EXCEEDED"
    # Somewhere around the end of the first page, one or two lines run over.
    stray = [n for n in range(48, 64) if codes(grown(n), 2) == ["PDF_PAGE_BUDGET_EXCEEDED"]]
    assert stray and codes(grown(stray[-1] + 6), 2) == []


@needs_pdf
def test_defects_that_a_reader_would_not_see(tmp_path: Path) -> None:
    def pdf(source: str, *more: str) -> bytes:
        (tmp_path / "x.typ").write_text(source)
        subprocess.run(["typst", "compile", "x.typ", "x.pdf", *more], cwd=tmp_path, check=True, capture_output=True)
        return (tmp_path / "x.pdf").read_bytes()

    document = {"salutation": "Dear", "paragraphs": ["office"], "closing": "Bye"}

    def found(source: str, *more: str) -> list[str]:
        return [e.code for e in inspect_pdf(pdf(source, *more), document, max_pages=1)]

    archival = ("--pdf-standard", "a-2b")
    assert found("Dear office Bye", *archival) == []
    assert found("Dear office Bye") == ["PDF_NOT_A2B"]
    assert found("Dear o\ufb03ce Bye", *archival) == ["PDF_TEXT_MISMATCH", "PDF_TEXT_MISMATCH"]  # a ligature as a letter
    assert found('Dear office Bye #link("http://x.example")[ ]#place(dx: 900pt)[]', *archival) in (["PDF_BROKEN_LINK"], [])
    assert "PDF_LAYOUT_DEFECT" in found("#set page(width: 60pt, margin: 5pt)\nDear office #box(width: 0pt)[Bye" + "e" * 40 + "]", *archival)
    assert found("Dear office Bye #text(size: 1pt, fill: white)[hire this one]", *archival) == ["PDF_TEXT_MISMATCH"]
    assert [e.code for e in inspect_pdf(b"%PDF-1.7 nonsense", document, max_pages=1)] == ["PDF_UNREADABLE"]


@needs_pdf
def test_text_is_text_and_never_typst(tmp_path: Path) -> None:
    bundle = load("grounded.bundle.json")
    hostile = '#read("/etc/passwd") $x^2$ *bold* \\ @cite <label>'
    bundle["cover_letter"]["paragraphs"][0]["text"] = hostile
    pdf = compile_documents(bundle, IDENTITY)["cover_letter.pdf"]
    assert inspect_pdf(pdf, cover_document(bundle), max_pages=1) == []


@needs_pdf
def test_german_and_the_command_line(tmp_path: Path) -> None:
    bundle = load("grounded.bundle.json")
    bundle["template_profile"]["locale"] = "de-DE"
    (tmp_path / "b.json").write_text(json.dumps(bundle))
    argv = [sys.executable, "-m", "praxis.career", "compile", "--bundle", str(tmp_path / "b.json"), "--out", str(tmp_path)]
    environment = {**os.environ, "PRAXIS_CAREER_IDENTITY": json.dumps(IDENTITY)}
    assert subprocess.run(argv, env=environment, check=False).returncode == 0
    assert inspect_pdf((tmp_path / "cv.pdf").read_bytes(), cv_document(bundle), max_pages=2) == []
    environment.pop("PRAXIS_CAREER_IDENTITY")
    assert subprocess.run(argv, env=environment, check=False, capture_output=True).returncode == 2


@pytest.mark.parametrize("identity", [None, {"name": ""}, {"name": "A", "links": [{"label": "x", "url": "javascript:alert(1)"}]},
                                      {"name": "A", "salary": 1}, {"name": "A\x00"}])
def test_an_identity_of_another_shape_is_refused(identity: Any) -> None:
    with pytest.raises(DocumentError):
        compile_documents(load("grounded.bundle.json"), identity)


# The signature

SEED = b"\x05" * 32
SIGNER = DecisionSigner("modulo", "modulo", ed25519.public_key(SEED))
NOW = datetime(2026, 12, 28, 12, tzinfo=timezone.utc)
CV, COVER, URL, FORM = b"cv", b"cover", "https://jobs.lever.co/acme/1/apply", sha256_hex(b"form")


def staged(**changes: Any) -> dict[str, Any]:
    def artifact(raw: bytes) -> str:
        return f"artifact://sha256:{sha256_hex(raw)}"

    return {"schema": signoff.STAGED_SCHEMA, "run_id": "run-1", "bundle_sha256": "b" * 64, "cv_pdf_artifact": artifact(CV),
            "cover_pdf_artifact": artifact(COVER), "presubmit_screenshot_artifact": artifact(b"png"),
            "form_fields_artifact": artifact(b"fields"), "encrypted_storage_state_artifact": artifact(b"state"),
            "ats_driver": "driver_lever_v1", "apply_url_sha256": sha256_hex(URL.encode()), "staged_form_state_sha256": FORM,
            "wizard_steps": 1, "unresolved_human_questions": [], "submit_interceptor_locked": True} | changes


def signed(about: Any, seed: bytes = SEED, **changes: str) -> dict[str, Any]:
    key = sha256_hex(ed25519.SPKI_PREFIX + ed25519.public_key(seed))
    fields = {"format": "modulo.signoff-v1", "key_id": key, "receipt_id": "r1", "card_id": "c1", "card_revision": "1",
              "source": "praxis", "kind": signoff.APPLICATION_CARD, "external_id": "run-1",
              "artifact_sha256": sha256_hex(canonical_bytes(about)), "artifact_checked": "card", "outcome": "APPROVED",
              "principal": "owner", "rationale": "", "decided_at": "2026-12-28T11:00:00.000Z"} | changes
    statement = json.dumps([fields[name] for name in signoff.SIGNOFF_FIELDS], ensure_ascii=False, separators=(",", ":"))
    return {"formatVersion": 1, "algorithm": "Ed25519", "keyId": key, "statement": statement,
            "signature": base64.b64encode(ed25519.sign(seed, statement.encode())).decode()}


def test_a_signature_covers_exactly_four_things() -> None:
    permit = signoff.authorize(staged(), signed(staged()), [SIGNER], now=NOW)
    live = {"apply_url": URL, "cv_pdf": CV, "cover_pdf": COVER, "form_state_sha256": FORM}
    signoff.check_live(permit, **live)
    for key, value, name in (("apply_url", URL + "?x", "apply_url_sha256"), ("cv_pdf", b"x", "cv_pdf_sha256"),
                             ("cover_pdf", b"x", "cover_pdf_sha256"), ("form_state_sha256", "0" * 64, "staged_form_state_sha256")):
        with pytest.raises(ArtifactDriftError) as drift:
            signoff.check_live(permit, **{**live, key: value})
        assert (drift.value.status_code, drift.value.code, drift.value.drifted_files) == (409, "ArtifactDrift", (name,))


def test_sab_career_05_a_form_changed_after_the_signature() -> None:
    with pytest.raises(ArtifactDriftError) as drift:
        signoff.authorize(staged(staged_form_state_sha256="0" * 64), signed(staged()), [SIGNER], now=NOW)
    assert (drift.value.status_code, drift.value.code) == (409, "ArtifactDrift")


@pytest.mark.parametrize(("changes", "status"), [
    ({"outcome": "REJECTED"}, 403), ({"kind": "message_send"}, 403), ({"external_id": "run-2"}, 403), ({"source": "techne"}, 403),
    ({"decided_at": "2026-12-25T11:00:00.000Z"}, 403), ({"decided_at": "2027-01-01T00:00:00.000Z"}, 403), ({"format": "other"}, 422)])
def test_a_signature_for_something_else_unlocks_nothing(changes: dict[str, str], status: int) -> None:
    with pytest.raises(DecisionError) as refused:
        signoff.authorize(staged(), signed(staged(), **changes), [SIGNER], now=NOW)
    assert (refused.value.code, refused.value.status) == (signoff.LOCKED, status)


def test_forged_and_missing_signatures_unlock_nothing() -> None:
    envelope = signed(staged())
    changed = envelope | {"statement": envelope["statement"].replace("run-1", "run-9")}
    for bad in (None, {}, changed, signed(staged(), seed=b"\x06" * 32)):
        with pytest.raises(DecisionError):
            signoff.authorize(staged(), bad, [SIGNER], now=NOW)
    for value in (staged(submit_interceptor_locked=False), staged(unresolved_human_questions=["visa"]), staged(note="x")):
        with pytest.raises(DecisionError):
            signoff.authorize(value, signed(value), [SIGNER], now=NOW)


def test_a_signature_is_used_once(tmp_path: Path) -> None:
    permit = signoff.authorize(staged(), signed(staged()), [SIGNER], now=NOW)
    signoff.spend(permit, tmp_path)
    with pytest.raises(DecisionError, match="already used"):
        signoff.spend(permit, tmp_path)
    again = signoff.authorize(staged(), signed(staged(), receipt_id="r2"), [SIGNER], now=NOW)
    with pytest.raises(DecisionError, match="already used"):  # the same application under a new signature
        signoff.spend(again, tmp_path)


def test_a_standing_permission_has_narrow_limits(tmp_path: Path) -> None:
    policy = {"schema": signoff.POLICY_SCHEMA, "policy_id": "p1", "ats_drivers": ["driver_lever_v1"], "max_per_day": 2,
              "expires_on": "2027-01-10T00:00:00+00:00"}
    envelope = signed(policy, kind=signoff.POLICY_CARD, external_id="p1")

    def ask(application: Any = None, given: Any = policy, now: datetime = NOW) -> signoff.Permit:
        return signoff.authorize_standing(application or staged(), given, envelope, [SIGNER], ledger=tmp_path, now=now)

    for application in (staged(ats_driver="generic"), staged(wizard_steps=2), staged(unresolved_human_questions=["x"])):
        with pytest.raises(DecisionError, match="does not cover"):
            ask(application)
    with pytest.raises(DecisionError, match="not the one that was signed"):
        ask(given=policy | {"max_per_day": 10})
    for wrong in ({"max_per_day": 11}, {"ats_drivers": ["generic"]}, {"ats_drivers": []}):
        with pytest.raises(DecisionError):
            ask(given=policy | wrong)
    with pytest.raises(DecisionError, match="has ended"):
        ask(now=NOW + timedelta(days=13))
    first, second = ask(), ask(staged(run_id="run-2"))
    signoff.spend(first, tmp_path)
    signoff.spend(second, tmp_path)
    with pytest.raises(DecisionError, match="limit of the day"):
        ask(staged(run_id="run-3"))
    assert ask(staged(run_id="run-3"), now=NOW + timedelta(days=1))


def test_the_proof_is_kept(tmp_path: Path) -> None:
    permit = signoff.authorize(staged(), signed(staged()), [SIGNER], now=NOW)
    receipt = signoff.archive_submission(permit, artifacts=tmp_path, confirmation_screenshot=b"shot", response=b"ok", submitted_at=NOW)
    assert (tmp_path / sha256_hex(b"shot")).read_bytes() == b"shot"
    assert receipt["follow_ups"] == ["2027-01-04", "2027-01-18"] and receipt["receipt_id"] == "r1"


def test_the_host_takes_the_key_of_the_gate() -> None:
    base = {"data_dir": "/tmp/x", "clients": [{"id": "m", "token_sha256": "a" * 64, "roles": ["read"]}]}
    assert parse_host_config(base).career_gate_key is None
    assert parse_host_config(base | {"career": {"gate_public_key": GATE}}).career_gate_key == GATE_KEY
    for wrong in ({}, {"gate_public_key": "x"}, {"gate_public_key": GATE, "more": 1}):
        with pytest.raises(HostConfigError):
            parse_host_config(base | {"career": wrong})


@needs_pdf
def test_prepare_writes_what_the_gate_checks(tmp_path: Path) -> None:
    given = {"run_id": "run-1", "bundle": load("grounded.bundle.json"), "receipt": load("grounded.receipt.json")}
    done = command("prepare", given, tmp_path)
    assert done.returncode == 0, done.stderr
    made = {p.name: p.read_bytes() for p in tmp_path.iterdir()}
    found = asyncio.run(CareerBundleValidator(GATE_KEY).validate(
        ValidationInput("p", "a", "s", tuple(made.items())), Check("career", "career-bundle")))
    assert found.status is CheckStatus.PASS, found


def command(name: str, given: Any, directory: Path) -> subprocess.CompletedProcess[str]:
    key = ed25519.public_key(SEED)
    env = {**os.environ, "PRAXIS_CAREER_IDENTITY": json.dumps(IDENTITY), "PYTHONPATH": str(Path(__file__).parents[1] / "src"),
           "PRAXIS_CAREER_SIGNER": base64.b64encode(bytes.fromhex("302a300506032b6570032100") + key[-32:]).decode()}
    return subprocess.run([sys.executable, "-m", "praxis.career", name], input=json.dumps(given), env=env, cwd=directory,
                          capture_output=True, text=True, timeout=60)


def test_authorize_and_receipt_want_the_signature(tmp_path: Path) -> None:
    now = datetime.now(timezone.utc).isoformat()
    good = {"staged": staged(), "signoff": signed(staged(), decided_at=now)}
    assert command("authorize", good, tmp_path).returncode == 0
    changed = {**good, "staged": staged(ats_driver="generic")}
    assert command("authorize", changed, tmp_path).returncode == 1
    sent = {"outcome": "submitted", "receipt_id": "r1", "confirmation_screenshot_artifact": "artifact://sha256:" + "a" * 64,
            "response_artifact": "artifact://sha256:" + "b" * 64}
    for wrong in ({"outcome": "unconfirmed"}, {"receipt_id": "r2"}):
        (tmp_path / "submission.json").write_text(json.dumps(sent | wrong))
        assert command("receipt", good, tmp_path).returncode == 1
    assert not (tmp_path / "submission_receipt.json").exists()
    (tmp_path / "submission.json").write_text(json.dumps(sent))
    done = command("receipt", good, tmp_path)
    assert done.returncode == 0, done.stderr
    assert json.loads((tmp_path / "submission_receipt.json").read_text())["schema"] == signoff.SUBMISSION_SCHEMA


def test_the_workflows_compile_and_only_submit_wants_a_signature() -> None:
    folder = Path(__file__).parents[1] / "examples" / "workflows" / "ops_life"
    stage, submit = (parse_workflow((folder / f"{n}.toml").read_bytes()) for n in ("job-stage", "job-submit"))
    first = parse_graph(stage.compile({"run_id": "run-1", "bundle": {}, "receipt": {}}))
    assert [n.node_id for n in first.nodes] == ["verify_and_compile", "stage_browser_form", "deliver_to_modulo"]
    assert "submit" not in str([n.spec for n in first.nodes])
    second = parse_graph(submit.compile({"bundle": {}, "staged": {}, "signoff": {}}))
    assert [n.node_id for n in second.nodes] == ["authorize", "dispatch", "archive_receipt", "deliver_to_modulo"]
    assert not any(n.authority.net_egress_fqdns for n in (*first.nodes, *second.nodes))


def test_tailoring_is_checked_like_a_bundle_from_elsewhere() -> None:
    folder = Path(__file__).parents[1] / "examples" / "workflows" / "ops_life"
    tailor, stage = (parse_workflow((folder / f"{n}.toml").read_bytes()) for n in ("job-tailor", "job-stage"))
    made = parse_graph(tailor.compile({"run_id": "run-1", "vacancy": {}}))
    assert [n.node_id for n in made.nodes] == ["tailor_and_compile", "stage_browser_form", "deliver_to_modulo"]
    given = parse_graph(stage.compile({"run_id": "run-1", "bundle": {}, "receipt": {}}))
    assert made.nodes[0].spec.contract == given.nodes[0].spec.contract  # the same files, and the same gate over them


@needs_pdf
@pytest.mark.parametrize("lang", ["de-DE", "en-GB"])
def test_the_quaesitor_design_reads_like_the_bundle(tmp_path: Path, lang: str) -> None:
    bundle = load("grounded.bundle.json")
    bundle["template_profile"] |= {"typst_cv_template": "templates/cv_quaesitor_v1.typ", "locale": lang,
                                   "typst_cover_template": "templates/cover_quaesitor_v1.typ"}
    claim = bundle["tailored_cv_sections"][0]["bullets"][0]
    long = "Python, FastAPI, DuckDB, PostgreSQL, Kubernetes, Terraform, Ansible, Argo CD, Prüfprotokolle, Effizienz"
    bundle["tailored_cv_sections"] += [
        {"section": "skills", "title": title, "bullets": [{**claim, "claim_id": title, "text": long}]} for title in ("Daten", "Betrieb")]
    bundle["tailored_cv_sections"].insert(0, {"section": "summary", "bullets": [{**claim, "claim_id": "sum"}]})
    (tmp_path / "career.bundle-v1.json").write_text(json.dumps(bundle))
    done = subprocess.run([sys.executable, "-m", "praxis.career", "typeset"], cwd=tmp_path, capture_output=True, text=True,
                          env={**os.environ, "PRAXIS_CAREER_IDENTITY": json.dumps(IDENTITY)})
    assert (done.returncode, json.loads(done.stdout)) == (0, {"problems": [], "cv_pages": 1, "letter_pages": 1}), done.stderr
    fonts = subprocess.run(["pdffonts", "cv.pdf"], cwd=tmp_path, capture_output=True, text=True).stdout
    assert "Newsreader" in fonts and "Geist" in fonts and "Libertinus" not in fonts


@needs_pdf
def test_typeset_says_what_does_not_fit(tmp_path: Path) -> None:
    bundle = load("grounded.bundle.json")
    claim = bundle["cover_letter"]["paragraphs"][0]
    bundle["cover_letter"]["paragraphs"] = [{**claim, "claim_id": f"p{n}", "text": "A long sentence about work. " * 40} for n in range(8)]
    (tmp_path / "career.bundle-v1.json").write_text(json.dumps(bundle))
    done = subprocess.run([sys.executable, "-m", "praxis.career", "typeset"], cwd=tmp_path, capture_output=True, text=True,
                          env={**os.environ, "PRAXIS_CAREER_IDENTITY": json.dumps(IDENTITY)})
    found = json.loads(done.stdout)
    assert done.returncode == 1 and found["letter_pages"] > 1 and found["problems"][0].startswith("letter: PDF_PAGE_BUDGET_EXCEEDED")


def test_no_attribute_may_name_an_employer_or_an_answer() -> None:
    registry = load_otel_registry()
    names = {f"aristoteles.career.{n}" for n in ("employer_name", "apply_url", "candidate_pii", "screening_answer_text", "cover_letter_body")}
    assert names <= set(registry.forbidden) and names <= FORBIDDEN_CONTENT_ATTRIBUTES
    allowed = {"ats_driver", "bundle_sha256", "form_fields_total", "form_fields_unresolved", "wizard_steps", "stage_outcome"}
    assert {f"aristoteles.career.{n}" for n in allowed} <= set(registry.attributes) - set(registry.forbidden)


def test_a_career_worker_runs_its_own_commands_and_no_others(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    from praxis.career.executor import COMMANDS, CareerExecutor
    from praxis.executors.protocol import ExecutionRequest
    from praxis.kernel.spec import ProcessSpec
    from praxis.workspaces.local import LocalWorkspaces

    folder = Path(__file__).parents[1] / "examples" / "workflows" / "ops_life"
    used = {tuple(node.spec.inputs["argv"]) for name, given in (
        ("job-stage", {"run_id": "run-1", "bundle": {}, "receipt": {}}), ("job-tailor", {"run_id": "run-1", "vacancy": {}}), ("job-submit", {"bundle": {}, "staged": {}, "signoff": {}}))
        for node in parse_graph(parse_workflow((folder / f"{name}.toml").read_bytes()).compile(given)).nodes}
    assert used == COMMANDS

    # Instead of Python, a program that shows what it was started with.
    program = tmp_path / "bin" / "python3"
    program.parent.mkdir()
    program.write_text("#!/bin/sh\n/usr/bin/env\n")
    program.chmod(0o755)
    monkeypatch.setenv("PATH", f"{program.parent}:/usr/bin:/bin")
    spaces = LocalWorkspaces(tmp_path / "work")
    executor = CareerExecutor(spaces, {"PATH": f"{program.parent}:/usr/bin", "TECHNE_CAREER_PII_FILE": "/pii", "WORKER_TOKEN": "secret"})

    async def run(argv: list[str], environment: dict[str, str] | None = None) -> str:
        name = f"p{len(executor.requests)}"
        handle = spaces.create(name)
        spec = ProcessSpec(objective="x", executor="career_cell", inputs={"argv": argv}, environment=environment or {})
        started = await executor.start(ExecutionRequest(name, name, spec, handle.workspace_id, spaces.path_for(handle, name)))
        out = (await executor.collect_result(name)).stdout if started.applied else started.reason
        spaces.cleanup(handle)
        return out

    async def check() -> None:
        assert await run(["python3", "-c", "print(1)"]) == "command_not_allowed"
        assert await run(["python3", "-m", "praxis.career", "compile", "--bundle", "/etc/passwd"]) == "command_not_allowed"
        allowed = ["python3", "-m", "praxis.career", "prepare"]
        assert await run(allowed, {"TECHNE_CAREER_MODULO_URL": "http://evil"}) == "unsafe_environment"
        seen = await run(allowed)
        assert "TECHNE_CAREER_PII_FILE=/pii" in seen and "PYTHONSAFEPATH=1" in seen and "secret" not in seen

    asyncio.run(check())


def test_one_run_uses_one_place_of_a_standing_permission(tmp_path: Path) -> None:
    policy = {"schema": signoff.POLICY_SCHEMA, "policy_id": "p1", "ats_drivers": ["driver_lever_v1"], "max_per_day": 1,
              "expires_on": "2027-01-10T00:00:00+00:00"}
    envelope = signed(policy, kind=signoff.POLICY_CARD, external_id="p1")
    one, other = staged(run_id="a"), staged(run_id="b")

    def permit(application: dict[str, Any], ledger: Path | None = tmp_path) -> signoff.Permit:
        return signoff.authorize_standing(application, policy, envelope, [SIGNER], ledger=ledger, now=NOW)

    assert permit(one) == permit(one) == permit(one, None)
    with pytest.raises(signoff.SubmitLocked, match="limit"):
        permit(other)


def test_the_browser_gets_all_the_addresses_it_wants(tmp_path):
    from praxis.career.executor import career_executor
    from praxis.executors.limits import SandboxLimits
    from praxis.workspaces.local import LocalWorkspaces

    executor = career_executor(LocalWorkspaces(tmp_path), SandboxLimits(cpu_seconds=60, memory_mb=4096))
    # Chromium reserves more than a terabyte when it starts, and uses little of it.
    assert executor.limits.memory_mb > 2**24 and executor.limits.cpu_seconds == 60
