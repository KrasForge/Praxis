"""The steps of an application as workflow nodes: ``python -m praxis.career prepare|typeset|authorize|receipt|compile``.

- ``prepare`` reads ``{"run_id", "bundle", "receipt"}`` and writes the files that the ``career-bundle`` gate checks.
- ``typeset`` makes the PDFs of ``career.bundle-v1.json`` in this directory and says what is wrong with them, as JSON.
- ``authorize`` reads ``{"staged", "signoff"}`` and fails unless a person has signed exactly this.
- ``receipt`` reads the same and ``submission.json`` of the browser, and writes ``submission_receipt.json``.
- ``compile`` makes the PDFs of a bundle on its own.

Inputs come on standard input. The identity (name, contact, links) is JSON in ``PRAXIS_CAREER_IDENTITY``, or in the file ``PRAXIS_CAREER_IDENTITY_FILE``, and the public
key of Modulo is in ``PRAXIS_CAREER_SIGNER``. Neither is an argument, so they are in no process list and in no log.
``PRAXIS_CAREER_LEDGER`` is the directory that counts what goes out under a standing permission.
"""

from __future__ import annotations

import argparse
import base64
from datetime import datetime, timezone
import json
import os
from pathlib import Path
import sys
from typing import Any

from praxis.career import signoff
from praxis.career.bundle import BundleError, check_bundle, cover_document, cv_document, leaks
from praxis.career.documents import DocumentError, compile_documents, inspect_pdf, page_count
from praxis.host.checkpoint_resume import ArtifactDriftError
from praxis.host.decisions import DecisionError, DecisionSigner
from praxis.kernel import ed25519
from praxis.kernel.parsing import load_value


def _compile(bundle_text: str, out: Path) -> None:
    file = os.environ.get("PRAXIS_CAREER_IDENTITY_FILE")
    identity = json.loads(Path(file).read_text(encoding="utf-8") if file else os.environ["PRAXIS_CAREER_IDENTITY"])
    for name, raw in compile_documents(check_bundle(load_value(bundle_text)), identity).items():
        (out / name).write_bytes(raw)


def _typeset(here: Path) -> dict[str, Any]:
    """What the gate of the host will say about these PDFs, before it says it. For whoever chooses what goes into them."""
    text = (here / "career.bundle-v1.json").read_text(encoding="utf-8")
    bundle = check_bundle(load_value(text))
    _compile(text, here)
    cv, letter = (here / "cv.pdf").read_bytes(), (here / "cover_letter.pdf").read_bytes()
    problems = [f"CUSTODY_EGRESS_DENIED: {found}" for found in leaks(bundle)]
    problems += [f"cv: {e}" for e in inspect_pdf(cv, cv_document(bundle), max_pages=bundle["template_profile"]["max_cv_pages"])]
    problems += [f"letter: {e}" for e in inspect_pdf(letter, cover_document(bundle), max_pages=1)]
    return {"problems": problems, "cv_pages": page_count(cv), "letter_pages": page_count(letter)}


def _write(path: Path, value: Any) -> None:
    path.write_text(json.dumps(value, ensure_ascii=False, sort_keys=True), encoding="utf-8")


def _permit(given: Any, now: datetime, *, count: bool = False) -> signoff.Permit:
    """``signoff`` is the signature over this application, or ``{"policy", "signoff"}``: a signed standing permission."""
    signer = DecisionSigner("modulo", "modulo", ed25519.raw_public_key(base64.b64decode(os.environ["PRAXIS_CAREER_SIGNER"])))
    signed = given["signoff"]
    if isinstance(signed, dict) and "policy" in signed:
        ledger = Path(os.environ["PRAXIS_CAREER_LEDGER"]) if count else None
        return signoff.authorize_standing(given["staged"], signed["policy"], signed["signoff"], (signer,), ledger=ledger, now=now)
    return signoff.authorize(given["staged"], signed, (signer,), now=now)


def _receipt(given: Any, submission: Any, now: datetime) -> dict[str, Any]:
    permit = _permit(given, now)
    if submission["outcome"] != "submitted" or submission["receipt_id"] != permit.receipt_id:
        raise ValueError("the browser did not confirm that this application was sent")
    digests = [str(submission[k]).removeprefix("artifact://sha256:") for k in ("confirmation_screenshot_artifact", "response_artifact")]
    return signoff.submission_receipt(permit, confirmation_screenshot_sha256=digests[0], response_sha256=digests[1], submitted_at=now)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="praxis.career")
    commands = parser.add_subparsers(dest="command", required=True)
    for name in ("prepare", "typeset", "authorize", "receipt"):
        commands.add_parser(name)
    compiling = commands.add_parser("compile")
    compiling.add_argument("--bundle", type=Path, required=True)
    compiling.add_argument("--out", type=Path, required=True)
    options = parser.parse_args(argv)
    now, here = datetime.now(timezone.utc), Path()
    try:
        if options.command == "compile":
            _compile(options.bundle.read_text(encoding="utf-8"), options.out)
            return 0
        if options.command == "typeset":
            print(json.dumps(found := _typeset(here), ensure_ascii=False))
            return 1 if found["problems"] else 0
        given = json.load(sys.stdin)
        if options.command == "prepare":
            _write(here / "run.json", {"run_id": given["run_id"]})
            _write(here / "career.bundle-v1.json", given["bundle"])
            _write(here / "career.grounding-receipt.json", given["receipt"])
            _compile((here / "career.bundle-v1.json").read_text(encoding="utf-8"), here)
        elif options.command == "authorize":
            _write(here / "permit.json", {"run_id": (permit := _permit(given, now, count=True)).run_id, "staged_sha256": permit.staged_sha256})
        else:
            _write(here / "submission_receipt.json", _receipt(given, json.loads((here / "submission.json").read_text()), now))
    except KeyError as error:
        print(f"{error.args[0]} is missing", file=sys.stderr)
        return 2
    except (BundleError, DocumentError, DecisionError, ArtifactDriftError, OSError, ValueError, TypeError) as error:
        print(error, file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
