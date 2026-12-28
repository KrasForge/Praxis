"""``career-bundle``: nothing about a person goes out that their own dossier does not say (CAREER-104, -105).

The validator uses no model and asks nobody. It needs

1. a bundle of the closed ``aristoteles.career.bundle-v1`` shape, without secrets, custody markers or contact data;
2. the receipt of Noesis' gate #049 over exactly this bundle, signed with the key in the host's configuration;
3. PDFs that say, letter for letter, what the bundle says, on as many pages as allowed.

Without a configured key it refuses everything: a receipt that anybody could have signed proves nothing.
"""

from __future__ import annotations

import base64
from collections.abc import Mapping
import re
from typing import Any

from praxis._shared import canonical_bytes, is_rel_posix, sha256_hex
from praxis.career.bundle import BundleError, bundle_sha256, check_bundle, claim_ids, cover_document, cv_document, leaks
from praxis.career.documents import ToolMissing, inspect_pdf
from praxis.kernel import ed25519
from praxis.kernel.contracts import Check
from praxis.kernel.parsing import load_value
from praxis.validators.protocol import CheckResult, CheckStatus, ValidationInput

CAREER_BUNDLE = "career-bundle"
RECEIPT_SCHEMA = "noesis.career_grounding_receipt-v1"
UNSUPPORTED = "UNSUPPORTED_CLAIM_SPAN"
_PATHS = {"bundle_path": "career.bundle-v1.json", "receipt_path": "career.grounding-receipt.json", "cv_path": "cv.pdf",
          "cover_path": "cover_letter.pdf"}
_PARAMETERS = frozenset({*_PATHS, "require_documents"})
_MAX_ERRORS = 20


def _receipt_problem(receipt: Any, bundle: Mapping[str, Any], key: bytes) -> tuple[str, str] | None:
    """The reason and the detail of what is wrong with the receipt of the gate."""
    if not isinstance(receipt, dict) or receipt.get("schema") != RECEIPT_SCHEMA:
        return "career_receipt_invalid", "no receipt of the grounding gate"
    unsigned = {k: v for k, v in receipt.items() if k not in ("receipt_sha256", "signature")}
    digest, signature = sha256_hex(canonical_bytes(unsigned)), receipt.get("signature")
    encoded = signature.get("signature_b64") if isinstance(signature, dict) else None
    try:
        raw = base64.b64decode(encoded, validate=True) if isinstance(encoded, str) else b""
    except ValueError:
        raw = b""
    # The key inside the receipt is not looked at. Only the configured one counts.
    if receipt.get("receipt_sha256") != digest or not ed25519.verify(key, digest.encode("ascii"), raw):
        return "career_receipt_unsigned", "the receipt is not signed by the configured gate"
    if receipt.get("bundle_sha256") != bundle_sha256(bundle):
        return "career_receipt_for_other_bundle", "the receipt is for another bundle, or the bundle was changed afterwards"
    if receipt.get("approved") is not True:
        found = receipt.get("violations")
        rows = [f"{v.get('code')} {v.get('claim_id')}: {v.get('message')}" for v in found if isinstance(v, dict)] \
            if isinstance(found, list) else []
        code = receipt.get("error_code")
        reason = code if isinstance(code, str) and re.fullmatch("[A-Z][A-Z_]{2,63}", code) else UNSUPPORTED
        return reason, "\n".join(rows[:_MAX_ERRORS])
    if receipt.get("claim_ids") != claim_ids(bundle):
        return UNSUPPORTED, "the gate did not look at every statement"
    return None


class CareerBundleValidator:
    protocol_version = 1

    def __init__(self, gate_key: bytes | None = None) -> None:
        self._gate_key = gate_key

    async def validate(self, source: ValidationInput, check: Check) -> CheckResult:
        def result(status: CheckStatus, reason: str, detail: str = "") -> CheckResult:
            return CheckResult(check.check_id, status, reason, stderr=detail)

        given = dict(check.parameters)
        paths = {key: given.get(key, default) for key, default in _PATHS.items()}
        documents = given.get("require_documents", True)
        if set(given) - _PARAMETERS or type(documents) is not bool or not all(is_rel_posix(p) for p in paths.values()):
            return result(CheckStatus.ERROR, "invalid_career_bundle_parameters")
        if self._gate_key is None:
            return result(CheckStatus.ERROR, "career_gate_key_missing", "[career] gate_public_key is not configured")
        files = dict(source.files)
        wanted = ["bundle_path", "receipt_path", *(("cv_path", "cover_path") if documents else ())]
        if missing := [paths[key] for key in wanted if paths[key] not in files]:
            return result(CheckStatus.FAIL, "career_artifact_missing", ", ".join(missing))
        try:
            bundle = check_bundle(load_value(files[paths["bundle_path"]].decode("utf-8")))
        except (BundleError, UnicodeError, ValueError, RecursionError, TypeError) as error:
            return result(CheckStatus.FAIL, "career_bundle_invalid", str(error)[:1000])
        if found := leaks(bundle):
            return result(CheckStatus.FAIL, "CUSTODY_EGRESS_DENIED", "\n".join(found[:_MAX_ERRORS]))
        try:
            receipt = load_value(files[paths["receipt_path"]].decode("utf-8"))
        except (UnicodeError, ValueError, RecursionError, TypeError):
            receipt = None
        if (problem := _receipt_problem(receipt, bundle, self._gate_key)) is not None:
            return result(CheckStatus.FAIL, *problem)
        if documents:
            try:
                defects = [
                    *((paths["cv_path"], e) for e in inspect_pdf(
                        files[paths["cv_path"]], cv_document(bundle), max_pages=bundle["template_profile"]["max_cv_pages"])),
                    *((paths["cover_path"], e) for e in inspect_pdf(
                        files[paths["cover_path"]], cover_document(bundle), max_pages=1)),
                ]
            except ToolMissing as error:
                return result(CheckStatus.UNAVAILABLE, "career_pdf_tools_missing", str(error))
            if defects:
                return result(CheckStatus.FAIL, defects[0][1].code, "\n".join(f"{p}: {e}" for p, e in defects))
        return result(CheckStatus.PASS, "career_bundle_grounded")
