"""What has to be true before an application goes out (ADR-0023, CAREER-110 and -111).

A person signs in Modulo's inbox. The receipt is the ``modulo.signoff-v1`` that every inbox decision has. Its
``artifact_sha256`` is the digest of the staged application, and that names the address, both PDFs and the state of the
form. So one signature covers exactly these four things, once.

A standing permission is the same signature over a policy: which drivers, how many a day, until when. It never covers a
form with an open question or with more than one page.
"""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from datetime import datetime, timedelta
import json
import os
from pathlib import Path
import re
from typing import Any

from praxis._shared import atomic_write, canonical_bytes, fsync_dir, make_dirs, parse_aware_iso, sha256_hex
from praxis.host.checkpoint_resume import ArtifactDriftError
from praxis.host.decisions import DecisionError, DecisionSigner, open_envelope

STAGED_SCHEMA = "aristoteles.career.staged_application-v1"
POLICY_SCHEMA = "aristoteles.career.standing_permission-v1"
SUBMISSION_SCHEMA = "aristoteles.career.submission_receipt-v1"
SIGNOFF_FORMAT = "modulo.signoff-v1"
SIGNOFF_FIELDS = ("format", "key_id", "receipt_id", "card_id", "card_revision", "source", "kind", "external_id",
                  "artifact_sha256", "artifact_checked", "outcome", "principal", "rationale", "decided_at")
APPLICATION_CARD = "job_application_preview"
POLICY_CARD = "career_standing_permission"
LOCKED = "SUBMIT_LOCKED_AWAITING_MODULO_SIGNOFF"
SIGNOFF_LASTS = timedelta(hours=72)
MOST_PER_DAY = 10
MOST_DAYS = 90
#: Drivers whose whole form is known. Everything else is read by a model and stays with a person.
TIER_A = frozenset({"driver_greenhouse_v2", "driver_lever_v1", "driver_ashby_v1", "driver_personio_workable_v1"})
FOLLOW_UP_DAYS = (7, 21)

_HEX = re.compile(r"[0-9a-f]{64}")
_ARTIFACT = re.compile(r"artifact://sha256:([0-9a-f]{64})")
_RUN = re.compile(r"[A-Za-z0-9][A-Za-z0-9._:-]{0,127}")
_ARTIFACTS = ("cv_pdf_artifact", "cover_pdf_artifact", "presubmit_screenshot_artifact", "form_fields_artifact",
              "encrypted_storage_state_artifact")
_STAGED = {"schema", "run_id", "bundle_sha256", *_ARTIFACTS, "ats_driver", "apply_url_sha256", "staged_form_state_sha256",
           "wizard_steps", "unresolved_human_questions", "submit_interceptor_locked"}


class SubmitLocked(DecisionError):
    def __init__(self, reason: str, status: int = 403) -> None:
        self.reason = reason
        super().__init__(status, LOCKED)
        self.args = (f"{LOCKED}: {reason}",)


@dataclass(frozen=True)
class Permit:
    """The four digests a submission has to have, and the signature they come from."""

    run_id: str
    staged_sha256: str
    receipt_id: str
    signed_by: str
    apply_url_sha256: str
    cv_pdf_sha256: str
    cover_pdf_sha256: str
    staged_form_state_sha256: str


def check_staged(value: Any) -> Mapping[str, Any]:
    if not isinstance(value, dict) or set(value) != _STAGED or value["schema"] != STAGED_SCHEMA:
        raise SubmitLocked("not a complete staged application", 422)
    digests = ("bundle_sha256", "apply_url_sha256", "staged_form_state_sha256")
    if (not all(isinstance(value[k], str) and _HEX.fullmatch(value[k]) for k in digests)
            or not all(isinstance(value[k], str) and _ARTIFACT.fullmatch(value[k]) for k in _ARTIFACTS)
            or not isinstance(value["run_id"], str) or not _RUN.fullmatch(value["run_id"])
            or not isinstance(value["ats_driver"], str) or type(value["wizard_steps"]) is not int
            or not isinstance(value["unresolved_human_questions"], list)):
        raise SubmitLocked("not a valid staged application", 422)
    if value["submit_interceptor_locked"] is not True:
        raise SubmitLocked("it was staged with an open submit lock", 422)
    return value


def staged_sha256(staged: Mapping[str, Any]) -> str:
    return sha256_hex(canonical_bytes(staged))


def _signoff(envelope: Any, signers: Sequence[DecisionSigner], *, kind: str, about: str, now: datetime) -> dict[str, str]:
    signer, statement = open_envelope(envelope, signers)
    try:
        values = json.loads(statement)
    except ValueError:
        raise SubmitLocked("the statement is no JSON", 422) from None
    if not isinstance(values, list) or len(values) != len(SIGNOFF_FIELDS) or not all(isinstance(v, str) for v in values):
        raise SubmitLocked("the statement is no sign-off", 422)
    fields = dict(zip(SIGNOFF_FIELDS, values, strict=True))
    if fields["format"] != SIGNOFF_FORMAT or fields["key_id"] != signer.key_id:
        raise SubmitLocked("the statement is no sign-off", 422)
    if fields["kind"] != kind or fields["source"] != "praxis" or fields["external_id"] != about:
        raise SubmitLocked("the signature is for something else")
    if fields["outcome"] != "APPROVED":
        raise SubmitLocked(f"the decision was {fields['outcome']}")
    if parse_aware_iso(fields["decided_at"].replace("Z", "+00:00"), "decided_at") > now + timedelta(minutes=5):
        raise SubmitLocked("the signature is from the future")
    return fields


def _artifact(staged: Mapping[str, Any], key: str) -> str:
    return str(staged[key]).removeprefix("artifact://sha256:")


def _drift(staged: Mapping[str, Any], expected: str, actual: str, what: Sequence[str]) -> ArtifactDriftError:
    return ArtifactDriftError(checkpoint_id=str(staged["run_id"]), expected_digest=expected, actual_digest=actual,
                              drifted_files=what)


def authorize(staged_value: Any, envelope: Any, signers: Sequence[DecisionSigner], *, now: datetime) -> Permit:
    """The permit for one submission, from a person's signature over exactly this staged application."""
    staged = check_staged(staged_value)
    if staged["unresolved_human_questions"]:
        raise SubmitLocked("questions are still open", 409)
    fields = _signoff(envelope, signers, kind=APPLICATION_CARD, about=staged["run_id"], now=now)
    digest = staged_sha256(staged)
    if fields["artifact_sha256"] != digest:
        raise _drift(staged, fields["artifact_sha256"], digest, ["career.staged_application-v1.json"])
    if now - parse_aware_iso(fields["decided_at"].replace("Z", "+00:00"), "decided_at") > SIGNOFF_LASTS:
        raise SubmitLocked("the signature is too old: stage the form again")
    return _permit(staged, digest, fields)


def _permit(staged: Mapping[str, Any], digest: str, fields: Mapping[str, str]) -> Permit:
    return Permit(str(staged["run_id"]), digest, fields["receipt_id"], fields["principal"], str(staged["apply_url_sha256"]),
                  _artifact(staged, "cv_pdf_artifact"), _artifact(staged, "cover_pdf_artifact"),
                  str(staged["staged_form_state_sha256"]))


def check_policy(value: Any) -> Mapping[str, Any]:
    keys = {"schema", "policy_id", "ats_drivers", "max_per_day", "expires_on"}
    if not isinstance(value, dict) or set(value) != keys or value["schema"] != POLICY_SCHEMA:
        raise SubmitLocked("not a standing permission", 422)
    drivers = value["ats_drivers"]
    if (not isinstance(drivers, list) or not drivers or not set(map(str, drivers)) <= TIER_A
            or type(value["max_per_day"]) is not int or not 1 <= value["max_per_day"] <= MOST_PER_DAY
            or not isinstance(value["policy_id"], str) or not _RUN.fullmatch(value["policy_id"])):
        raise SubmitLocked(f"a standing permission names known drivers and at most {MOST_PER_DAY} a day", 422)
    parse_aware_iso(value["expires_on"], "expires_on")
    return value


def authorize_standing(staged_value: Any, policy_value: Any, envelope: Any, signers: Sequence[DecisionSigner], *,
                       ledger: Path | None, now: datetime) -> Permit:
    """The permit for one submission under a policy that a person has signed. Counts it, so that the limit holds.

    The same run counts once. Without a ledger nothing is counted: for the receipt of what was sent already."""
    staged, policy = check_staged(staged_value), check_policy(policy_value)
    fields = _signoff(envelope, signers, kind=POLICY_CARD, about=policy["policy_id"], now=now)
    if fields["artifact_sha256"] != sha256_hex(canonical_bytes(policy)):
        raise SubmitLocked("the policy is not the one that was signed")
    signed = parse_aware_iso(fields["decided_at"].replace("Z", "+00:00"), "decided_at")
    expires = parse_aware_iso(policy["expires_on"], "expires_on")
    if now >= min(expires, signed + timedelta(days=MOST_DAYS)):
        raise SubmitLocked("the standing permission has ended")
    if staged["ats_driver"] not in policy["ats_drivers"] or staged["wizard_steps"] != 1 or staged["unresolved_human_questions"]:
        raise SubmitLocked("the standing permission does not cover this form")
    digest = staged_sha256(staged)
    permit = _permit(staged, digest, {**fields, "receipt_id": f"{fields['receipt_id']}:{staged['run_id']}"})
    if ledger is None:
        return permit
    day = ledger / "standing" / policy["policy_id"] / now.strftime("%Y-%m-%d")
    make_dirs(day)
    for number in range(policy["max_per_day"]):
        if _claim(day / str(number), staged["run_id"]) or (day / str(number)).read_text() == staged["run_id"]:
            return permit
    raise SubmitLocked("the limit of the day is reached", 429)


def _claim(path: Path, text: str) -> bool:
    """Create ``path``, or say that somebody already has. Safe between processes."""
    try:
        descriptor = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    except FileExistsError:
        return False
    with os.fdopen(descriptor, "w") as handle:
        handle.write(text)
        handle.flush()
        os.fsync(handle.fileno())
    fsync_dir(path.parent)
    return True


def spend(permit: Permit, ledger: Path) -> None:
    """Use up a permit, before the form is sent. What happens afterwards, it is never sent a second time."""
    used = ledger / "submitted"
    make_dirs(used)
    for name in (f"receipt-{sha256_hex(permit.receipt_id.encode())}", f"run-{sha256_hex(permit.run_id.encode())}"):
        if not _claim(used / name, permit.staged_sha256):
            raise SubmitLocked("this signature was already used", 409)


def check_live(permit: Permit, *, apply_url: str, cv_pdf: bytes, cover_pdf: bytes, form_state_sha256: str) -> None:
    """``409 ArtifactDrift`` if the form in the browser or a document is not what was signed (SAB-CAREER-05)."""
    live = {"apply_url_sha256": sha256_hex(apply_url.encode()), "cv_pdf_sha256": sha256_hex(cv_pdf),
            "cover_pdf_sha256": sha256_hex(cover_pdf), "staged_form_state_sha256": form_state_sha256}
    drifted = [key for key, digest in live.items() if getattr(permit, key) != digest]
    if drifted:
        raise ArtifactDriftError(checkpoint_id=permit.run_id, expected_digest=getattr(permit, drifted[0]),
                                 actual_digest=live[drifted[0]], drifted_files=drifted)


def archive_submission(permit: Permit, *, artifacts: Path, confirmation_screenshot: bytes, response: bytes,
                       submitted_at: datetime) -> dict[str, Any]:
    """Keep the proof that it went out, and say when to ask again. Contents are named by their digest."""
    kept = {}
    for key, raw in (("confirmation_screenshot", confirmation_screenshot), ("response", response)):
        kept[key] = sha256_hex(raw)
        if not (artifacts / kept[key]).is_file():
            atomic_write(artifacts / kept[key], raw)
    return submission_receipt(permit, confirmation_screenshot_sha256=kept["confirmation_screenshot"],
                              response_sha256=kept["response"], submitted_at=submitted_at)


def submission_receipt(permit: Permit, *, confirmation_screenshot_sha256: str, response_sha256: str,
                       submitted_at: datetime) -> dict[str, Any]:
    return {
        "schema": SUBMISSION_SCHEMA, "run_id": permit.run_id, "staged_sha256": permit.staged_sha256,
        "receipt_id": permit.receipt_id, "signed_by": permit.signed_by, "submitted_at": submitted_at.isoformat(),
        "confirmation_screenshot_artifact": f"artifact://sha256:{confirmation_screenshot_sha256}",
        "response_artifact": f"artifact://sha256:{response_sha256}",
        # For the record of the employer in Modulo's CRM (#148).
        "follow_ups": [(submitted_at + timedelta(days=days)).date().isoformat() for days in FOLLOW_UP_DAYS],
    }
