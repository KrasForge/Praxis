from collections.abc import Hashable, Mapping
from typing import Any

from praxis._shared import canonical_bytes, sha256_hex
from praxis.kernel.contracts import Check
from praxis.kernel.parsing import load_value
from praxis.validators.protocol import CheckResult, CheckStatus, ValidationInput

_BUNDLE_CONTRACT = "noesis-evidence-bundle-v1"
_EVIDENCE_DIR = ".praxis/evidence/"
_IDENTITY_KEYS = ("contract", "created_at_ms", "operation", "roots", "manifest", "external_references", "completeness")
_UNCITED_VERDICTS = frozenset({"unverifiable", "uncited", "refused", "insufficient_evidence", "not_found"})
_MAX_ERRORS = 20
_CONTRADICTED_VERDICTS = frozenset({"contradicted", "refuted"})


def _parse(raw: bytes) -> Any:
    """Strict JSON for evidence files; raises ValueError for anything that is not clean JSON."""
    try:
        return load_value(raw.decode("utf-8"))
    except (UnicodeError, ValueError, RecursionError, TypeError, AttributeError):
        raise ValueError("invalid JSON") from None


def _safe_bundle_errors(raw: bytes, *, allow_partial: bool) -> list[str]:
    try:
        parsed = _parse(raw)
    except ValueError:
        return ["not valid JSON"]
    try:
        return bundle_errors(parsed, allow_partial=allow_partial)
    except Exception:
        return ["bundle structure is incomplete"]


def _argv_path(path: str) -> str:
    # A leading "-" would be read as an option by the verifier: anchor it to the workspace.
    return "./" + path if path.startswith("-") else path


def _sha256_tag(value: Any) -> str:
    return f"sha256:{sha256_hex(canonical_bytes(value))}"


def _extract_statements(payload: Any) -> list[dict[str, Any]]:
    if not isinstance(payload, dict):
        return []
    raw = payload.get("statements")
    if not isinstance(raw, list) and isinstance(payload.get("data"), dict):
        raw = payload["data"].get("statements")
    return [item for item in raw if isinstance(item, dict)] if isinstance(raw, list) else []


def _has_cited_evidence(index: Mapping[str, Mapping[str, Any]], refs: Any) -> bool:
    if not isinstance(refs, list):
        return False
    for ref in refs:
        if not isinstance(ref, str):
            continue
        target = index.get(ref)
        if target is None or target.get("type") != "evidence":
            continue
        payload = target.get("payload")
        locator = payload.get("locator") if isinstance(payload, dict) else None
        if isinstance(locator, dict) and locator.get("cited") is True:
            return True
    return False


def _object_semantics(
    record: Mapping[str, Any], index: Mapping[str, Mapping[str, Any]], allowed_verdicts: frozenset[str]
) -> list[str]:
    rec_id, kind, payload = record["id"], record.get("type"), record.get("payload")
    issues: list[str] = []
    if kind == "evidence":
        locator = payload.get("locator") if isinstance(payload, dict) else None
        if not isinstance(locator, dict) or not isinstance(locator.get("cited"), bool):
            issues.append(f"evidence {rec_id!r} has no explicit cited state")
        elif locator["cited"] and not locator.get("document_id"):
            issues.append(f"evidence {rec_id!r} is cited without a document_id")
    elif kind == "answer":
        statements = _extract_statements(payload)
        if not statements:
            issues.append(f"answer {rec_id!r} has no structured statements")
        for idx, stmt in enumerate(statements):
            verdict = str(stmt.get("verdict") or stmt.get("status") or "").lower()
            if (stmt.get("contradicting_evidence") or stmt.get("contradicting_refs")) and verdict not in _CONTRADICTED_VERDICTS:
                issues.append(f"answer {rec_id!r} statement {idx} is contradicted but presented as {verdict or 'unmarked'}")
            if not _has_cited_evidence(index, stmt.get("evidence_refs", [])) and verdict not in allowed_verdicts:
                issues.append(f"answer {rec_id!r} statement {idx} is uncited and not marked unverifiable")
    elif kind == "claim":
        cite_state = payload.get("citation_state") if isinstance(payload, dict) else None
        if not _has_cited_evidence(index, record.get("references", [])) and cite_state != "uncited":
            issues.append(f"claim {rec_id!r} has no cited evidence")
    return issues


def bundle_errors(bundle: Any, *, allow_partial: bool = False) -> list[str]:
    if not isinstance(bundle, dict) or bundle.get("contract") != _BUNDLE_CONTRACT:
        return ["not a noesis-evidence-bundle-v1 document"]
    raw_objects = bundle.get("objects", [])
    if not isinstance(raw_objects, list):
        return ["bundle structure is incomplete"]
    objects = [item for item in raw_objects if isinstance(item, dict)]
    by_id: dict[str, dict[str, Any]] = {item["id"]: item for item in objects if isinstance(item.get("id"), str)}
    issues: list[str] = []
    if len(by_id) != len(raw_objects):
        issues.append("objects must be unique objects with string ids")

    try:
        for rec in objects:
            body = {"id": rec["id"], "type": rec["type"], "payload": rec["payload"], "references": rec.get("references", [])}
            if rec.get("sha256") != _sha256_tag(body):
                issues.append(f"object {rec.get('id')!r} digest mismatch")
        manifest = bundle["manifest"]
        expected = sorted(
            ({"id": rec["id"], "sha256": rec.get("sha256"), "type": rec["type"]} for rec in objects),
            key=lambda entry: str(entry["id"]),
        )
        if manifest.get("entries") != expected or manifest.get("entry_count") != len(expected):
            issues.append("manifest does not exactly match the objects")
        if bundle.get("bundle_id") != _sha256_tag({k: bundle[k] for k in _IDENTITY_KEYS}):
            issues.append("bundle_id mismatch")
    except (KeyError, TypeError, AttributeError, ValueError):
        return [*issues, "bundle structure is incomplete"]

    raw_ext = bundle.get("external_references", [])
    ext_ids = {e.get("id") for e in raw_ext if isinstance(e, dict)} if isinstance(raw_ext, list) else set()
    for rec in objects:
        refs = rec.get("references", [])
        if isinstance(refs, list):
            for ref in refs:
                if not isinstance(ref, Hashable) or (ref not in by_id and ref not in ext_ids):
                    issues.append(f"object {rec.get('id')!r} references missing {ref!r}")
    raw_roots = bundle.get("roots", [])
    if isinstance(raw_roots, list):
        for root in raw_roots:
            if not isinstance(root, Hashable) or root not in by_id:
                issues.append(f"root {root!r} is not in the bundle")

    comp = bundle.get("completeness")
    comp_status = comp.get("status") if isinstance(comp, dict) else None
    if comp_status == "partial":
        if not allow_partial:
            issues.append("bundle is partial and the contract does not allow partial evidence")
    elif comp_status != "complete":
        issues.append(f"bundle completeness status {comp_status!r} is not recognised")

    allowed = _UNCITED_VERDICTS | _CONTRADICTED_VERDICTS | ({"partial"} if allow_partial else set())
    for rec in by_id.values():
        issues.extend(_object_semantics(rec, by_id, allowed))
    return issues


def _evidence_record_errors(
    raw: bytes, files: Mapping[str, bytes], verified: set[str], allow_partial: bool
) -> list[str]:
    try:
        record = _parse(raw)
    except ValueError:
        return ["evidence record is not valid JSON"]
    if not isinstance(record, dict) or not isinstance(record.get("statement"), str):
        return ["evidence record has no statement"]
    status = record.get("status")
    allowed = {"supported", "unverifiable"} | ({"partial"} if allow_partial else set())
    if status not in allowed:
        return [f"evidence record status {status!r} is not allowed by the contract"]
    if status == "supported" and not record.get("locators"):
        return ["supported claim has no citation locators"]
    bpath = record.get("bundle_path")
    if bpath is not None:
        if not isinstance(bpath, str) or bpath not in files:
            return [f"evidence bundle {bpath!r} is missing"]
        if bpath not in verified and _safe_bundle_errors(files[bpath], allow_partial=allow_partial):
            return [f"evidence bundle {bpath!r} does not verify"]
    return []


class NoesisBundleValidator:
    protocol_version = 1

    def __init__(self, command: Any = None):
        self.command = command

    async def validate(self, source: ValidationInput, check: Check) -> CheckResult:
        files = dict(source.files)
        params = check.parameters
        allow_partial = params.get("allow_partial", False) is True
        targets = params.get("bundles")
        if targets is None:
            targets = sorted(path for path in files if path.endswith(".bundle.json"))
        if not isinstance(targets, list) or any(not isinstance(item, str) for item in targets):
            return CheckResult(check.check_id, CheckStatus.ERROR, "invalid_bundle_parameters")
        if not targets and params.get("require_bundle", True) is not False:
            return CheckResult(check.check_id, CheckStatus.FAIL, "noesis_bundle_missing")

        issues: list[str] = []
        verified: set[str] = set()
        for bpath in targets:
            if bpath not in files:
                issues.append(f"{bpath}: required bundle is missing")
                continue
            found = _safe_bundle_errors(files[bpath], allow_partial=allow_partial)
            if found:
                issues.extend(f"{bpath}: {msg}" for msg in found)
            else:
                verified.add(bpath)

        for path, raw in sorted(files.items()):
            if path.startswith(_EVIDENCE_DIR) and path.endswith(".json"):
                issues.extend(f"{path}: {msg}" for msg in _evidence_record_errors(raw, files, verified, allow_partial))

        if issues:
            return CheckResult(check.check_id, CheckStatus.FAIL, "noesis_evidence_rejected", stderr="\n".join(issues[:_MAX_ERRORS]))

        verify_argv = params.get("verify_argv")
        if verify_argv is not None:
            if self.command is None:
                return CheckResult(check.check_id, CheckStatus.UNAVAILABLE, "noesis_verify_unavailable")
            timeout = params.get("timeout", 60)
            for bpath in targets:
                if not isinstance(verify_argv, list) or not all(isinstance(tok, str) for tok in verify_argv):
                    return CheckResult(check.check_id, CheckStatus.ERROR, "invalid_bundle_parameters")
                argv = [tok.replace("{bundle}", _argv_path(bpath)) for tok in verify_argv]
                subcheck = Check(check.check_id, "command", parameters={"argv": argv, "timeout": timeout})
                res = await self.command.validate(source, subcheck)
                if res.status is not CheckStatus.PASS:
                    return CheckResult(check.check_id, res.status, f"noesis_verify_{res.reason}", res.stdout, res.stderr, res.exit_code)

        return CheckResult(check.check_id, CheckStatus.PASS, "noesis_evidence_verified", stdout=f"{len(targets)} bundle(s) verified")
