"""The ``noesis-bundle`` validator: research output must be cited before it can commit.

It reads the immutable validation input only and uses the standard library: for every
``noesis-evidence-bundle-v1`` file (``*.bundle.json``) it recomputes the canonical object digests,
the manifest and the ``bundle_id`` (``noesis-json-c14n-v1``, exactly as Noesis does), requires a
closed reference graph, and applies Noesis's evidence rules:

* a factual answer statement must reference cited evidence, unless its verdict explicitly says
  it is not supported (``unverifiable``, ``uncited``, ``refused``, ``insufficient_evidence``,
  ``not_found``; ``partial`` only when the check allows it);
* a statement with contradicting evidence must not be presented as ``supported``;
* a claim needs cited evidence unless it is marked ``uncited``.

It also checks the harness evidence records under ``.praxis/evidence/``: a ``supported`` record
needs locators, and a named bundle must exist and pass. With ``verify_argv`` the check also runs
that command (for example ``["noesis", "verify", "{bundle}"]``) on a disposable copy, per bundle.
A process that exits 0 with an uncited or tampered bundle therefore fails verification and never
reaches the canonical directory.
"""

import hashlib
import json
from collections.abc import Mapping
from typing import Any

from praxis.kernel.contracts import Check
from praxis.validators.protocol import CheckResult, CheckStatus, ValidationInput

CONTRACT = "noesis-evidence-bundle-v1"
EVIDENCE_PREFIX = ".praxis/evidence/"
NOT_SUPPORTED = frozenset({"unverifiable", "uncited", "refused", "insufficient_evidence", "not_found"})
MAX_REPORTED = 20


def _canonical(value: Any) -> bytes:
    return json.dumps(value, ensure_ascii=False, allow_nan=False, sort_keys=True, separators=(",", ":")).encode()


def _digest(value: Any) -> str:
    return "sha256:" + hashlib.sha256(_canonical(value)).hexdigest()


def _statements(payload: Any) -> list[dict[str, Any]]:
    if not isinstance(payload, dict):
        return []
    rows = payload.get("statements")
    if not isinstance(rows, list) and isinstance(payload.get("data"), dict):
        rows = payload["data"].get("statements")
    return [row for row in rows if isinstance(row, dict)] if isinstance(rows, list) else []


def _cited(objects: Mapping[str, Mapping[str, Any]], refs: Any) -> bool:
    for ref in refs if isinstance(refs, list) else []:
        record = objects.get(ref)
        payload = record.get("payload") if isinstance(record, Mapping) else None
        locator = payload.get("locator") if isinstance(payload, dict) else None
        if record and record.get("type") == "evidence" and isinstance(locator, dict) and locator.get("cited") is True:
            return True
    return False


def bundle_errors(bundle: Any, *, allow_partial: bool = False) -> list[str]:
    """Every reason ``bundle`` is not a trustworthy, cited Noesis evidence bundle."""
    if not isinstance(bundle, dict) or bundle.get("contract") != CONTRACT:
        return ["not a noesis-evidence-bundle-v1 document"]
    errors: list[str] = []
    objects = [o for o in bundle.get("objects", []) if isinstance(o, dict)]
    by_id: dict[str, dict[str, Any]] = {o["id"]: o for o in objects if isinstance(o.get("id"), str)}
    if len(by_id) != len(bundle.get("objects", [])):
        errors.append("objects must be unique objects with string ids")
    try:
        for record in objects:
            expected = _digest({"id": record["id"], "type": record["type"], "payload": record["payload"],
                                "references": record.get("references", [])})
            if record.get("sha256") != expected:
                errors.append(f"object {record.get('id')!r} digest mismatch")
        manifest = bundle["manifest"]
        entries = sorted(({"id": o["id"], "sha256": o.get("sha256"), "type": o["type"]} for o in objects),
                         key=lambda e: str(e["id"]))
        if manifest.get("entries") != entries or manifest.get("entry_count") != len(entries):
            errors.append("manifest does not exactly match the objects")
        identity = {k: bundle[k] for k in ("contract", "created_at_ms", "operation", "roots", "manifest",
                                           "external_references", "completeness")}
        if bundle.get("bundle_id") != _digest(identity):
            errors.append("bundle_id mismatch")
    except (KeyError, TypeError, AttributeError, ValueError):
        return errors + ["bundle structure is incomplete"]
    external = {e.get("id") for e in bundle.get("external_references", []) if isinstance(e, dict)}
    for record in objects:
        for ref in record.get("references", []):
            if ref not in by_id and ref not in external:
                errors.append(f"object {record['id']!r} references missing {ref!r}")
    for root in bundle.get("roots", []):
        if root not in by_id:
            errors.append(f"root {root!r} is not in the bundle")
    if bundle.get("completeness", {}).get("status") == "partial" and not allow_partial:
        errors.append("bundle is partial and the contract does not allow partial evidence")
    allowed = NOT_SUPPORTED | ({"partial"} if allow_partial else set())
    for record in objects:
        kind, payload = record.get("type"), record.get("payload")
        if kind == "evidence":
            locator = payload.get("locator") if isinstance(payload, dict) else None
            if not isinstance(locator, dict) or not isinstance(locator.get("cited"), bool):
                errors.append(f"evidence {record['id']!r} has no explicit cited state")
            elif locator["cited"] and not locator.get("document_id"):
                errors.append(f"evidence {record['id']!r} is cited without a document_id")
        elif kind == "answer":
            statements = _statements(payload)
            if not statements:
                errors.append(f"answer {record['id']!r} has no structured statements")
            for index, statement in enumerate(statements):
                verdict = str(statement.get("verdict") or statement.get("status") or "").lower()
                if verdict == "supported" and (statement.get("contradicting_evidence")
                                               or statement.get("contradicting_refs")):
                    errors.append(f"answer {record['id']!r} statement {index} is contradicted but presented as supported")
                if not _cited(by_id, statement.get("evidence_refs", [])) and verdict not in allowed:
                    errors.append(f"answer {record['id']!r} statement {index} is uncited and not marked unverifiable")
        elif kind == "claim":
            state = payload.get("citation_state") if isinstance(payload, dict) else None
            if not _cited(by_id, record.get("references", [])) and state != "uncited":
                errors.append(f"claim {record['id']!r} has no cited evidence")
    return errors


class NoesisBundleValidator:
    """Check parameters: ``bundles`` (paths; default every ``*.bundle.json``), ``require_bundle``
    (default true), ``allow_partial`` (default false), ``verify_argv`` (optional command with a
    ``{bundle}`` placeholder, run through ``command`` on a disposable copy)."""

    protocol_version = 1

    def __init__(self, command: Any = None):
        self.command = command  # a CommandValidator for verify_argv, or None

    async def validate(self, source: ValidationInput, check: Check) -> CheckResult:
        files = dict(source.files)
        parameters = check.parameters
        allow_partial = parameters.get("allow_partial", False) is True
        names = parameters.get("bundles")
        if names is None:
            names = sorted(path for path in files if path.endswith(".bundle.json"))
        if not isinstance(names, list) or any(not isinstance(n, str) for n in names):
            return CheckResult(check.check_id, CheckStatus.ERROR, "invalid_bundle_parameters")
        if not names and parameters.get("require_bundle", True) is not False:
            return CheckResult(check.check_id, CheckStatus.FAIL, "noesis_bundle_missing")
        errors: list[str] = []
        valid: set[str] = set()
        for name in names:
            if name not in files:
                errors.append(f"{name}: required bundle is missing")
                continue
            try:
                found = bundle_errors(json.loads(files[name]), allow_partial=allow_partial)
            except (ValueError, UnicodeError, RecursionError):
                found = ["not valid JSON"]
            errors += [f"{name}: {e}" for e in found]
            if not found:
                valid.add(name)
        for path, content in sorted(files.items()):
            if path.startswith(EVIDENCE_PREFIX) and path.endswith(".json"):
                errors += [f"{path}: {e}" for e in self._record_errors(content, files, valid, allow_partial)]
        if errors:
            return CheckResult(check.check_id, CheckStatus.FAIL, "noesis_evidence_rejected",
                               stderr="\n".join(errors[:MAX_REPORTED]))
        argv = parameters.get("verify_argv")
        if argv is not None:
            if self.command is None:
                return CheckResult(check.check_id, CheckStatus.UNAVAILABLE, "noesis_verify_unavailable")
            for name in names:
                command = Check(check.check_id, "command", parameters={
                    "argv": [part.replace("{bundle}", name) for part in argv], "timeout": parameters.get("timeout", 60)})
                result = await self.command.validate(source, command)
                if result.status != CheckStatus.PASS:
                    return CheckResult(check.check_id, result.status, "noesis_verify_" + result.reason,
                                       result.stdout, result.stderr, result.exit_code)
        return CheckResult(check.check_id, CheckStatus.PASS, "noesis_evidence_verified",
                           stdout=f"{len(names)} bundle(s) verified")

    @staticmethod
    def _record_errors(content: bytes, files: Mapping[str, bytes], valid: set[str], allow_partial: bool) -> list[str]:
        try:
            record = json.loads(content)
        except (ValueError, UnicodeError):
            return ["evidence record is not valid JSON"]
        if not isinstance(record, dict) or not isinstance(record.get("statement"), str):
            return ["evidence record has no statement"]
        status = record.get("status")
        allowed = {"supported", "unverifiable"} | ({"partial"} if allow_partial else set())
        if status not in allowed:
            return [f"evidence record status {status!r} is not allowed by the contract"]
        locators, bundle = record.get("locators"), record.get("bundle_path")
        if status == "supported" and not locators:
            return ["supported claim has no citation locators"]
        if bundle is not None:
            if bundle not in files:
                return [f"evidence bundle {bundle!r} is missing"]
            if bundle not in valid and bundle_errors(json.loads(files[bundle]), allow_partial=allow_partial):
                return [f"evidence bundle {bundle!r} does not verify"]
        return []
