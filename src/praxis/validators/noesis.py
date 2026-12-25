from collections.abc import Hashable, Iterable, Mapping
from pathlib import PurePosixPath
import re
from typing import Any

from praxis._shared import canonical_bytes, sha256_hex
from praxis.kernel.contracts import Check
from praxis.kernel.parsing import load_value
from praxis.validators.protocol import CheckResult, CheckStatus, ValidationInput

NOESIS_BUNDLE = "noesis-bundle"
COMPOSE_RELEASE = "compose-release"

_BUNDLE_CONTRACT = "noesis-evidence-bundle-v1"
_COMPOSITION_SCHEMA = "composition.v1"
_EVIDENCE_DIR = ".praxis/evidence/"
_IDENTITY_KEYS = ("contract", "created_at_ms", "operation", "roots", "manifest", "external_references", "completeness")
_UNCITED_VERDICTS = frozenset({"unverifiable", "uncited", "refused", "insufficient_evidence", "not_found"})
_MAX_ERRORS = 20
_CONTRADICTED_VERDICTS = frozenset({"contradicted", "refuted"})

_SHA256_RE = re.compile(r"^(?:sha256:)?([0-9a-f]{64})$")
_FACTUAL_ROLES = frozenset({"cited_fact", "quote"})
_SUPPORTED_CITATION_STATUSES = frozenset({"supported", "verified"})
_LOCK_DIGEST_KEYS = ("bundle_sha256", "origin_sha256", "source_sha256", "sha256", "digest")
_PAYLOAD_DIGEST_KEYS = ("sha256", "origin_sha256", "source_sha256", "content_sha256", "document_sha256", "digest")
_REPRO_FLAGS = ("network_isolated", "deterministic_clock", "reproducible", "offline")
_MANIFEST_CANDIDATES = (
    "release/release-manifest.json",
    "release/build-manifest.json",
    "release-manifest.json",
    "build-manifest.json",
    "release/manifest.json",
)
_COMPOSE_TRIGGER_KEYS = frozenset({
    "composition",
    "citations_lock",
    "release_manifest",
    "build_manifest",
    "release_artifacts",
    "artifacts",
    "build_1_sha256",
    "build_2_sha256",
    "require_double_build",
})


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


def _normalize_sha256(value: Any) -> str | None:
    if not isinstance(value, str):
        return None
    match = _SHA256_RE.fullmatch(value)
    return match.group(1) if match is not None else None


def _repro_flag_errors(mapping: Mapping[str, Any], label: str) -> list[str]:
    issues: list[str] = []
    for flag in _REPRO_FLAGS:
        if flag in mapping and mapping[flag] is not True:
            issues.append(f"{label}: {flag} must be true")
    return issues


def _extract_payload_digests(obj: Any) -> set[str]:
    found: set[str] = set()
    if not isinstance(obj, Mapping):
        return found
    for key in _PAYLOAD_DIGEST_KEYS:
        norm = _normalize_sha256(obj.get(key))
        if norm is not None:
            found.add(norm)
    locator = obj.get("locator")
    if isinstance(locator, Mapping):
        for key in _PAYLOAD_DIGEST_KEYS:
            norm = _normalize_sha256(locator.get(key))
            if norm is not None:
                found.add(norm)
    return found


def _collect_evidence_digests(
    files: Mapping[str, bytes], bundle_paths: Iterable[str]
) -> tuple[set[str], dict[str, set[str]], dict[str, set[str]], set[str], list[str]]:
    known: set[str] = set()
    by_id: dict[str, set[str]] = {}
    origin_by_id: dict[str, set[str]] = {}
    proof_digests: set[str] = set()
    issues: list[str] = []

    for bpath in bundle_paths:
        raw = files.get(bpath)
        if raw is None:
            continue
        file_sha = sha256_hex(raw)
        known.add(file_sha)
        try:
            parsed = _parse(raw)
        except ValueError:
            continue
        if not isinstance(parsed, dict) or parsed.get("contract") != _BUNDLE_CONTRACT:
            continue
        bundle_level: set[str] = {file_sha}
        bundle_id = _normalize_sha256(parsed.get("bundle_id"))
        if bundle_id is not None:
            known.add(bundle_id)
            bundle_level.add(bundle_id)
        objects = [rec for rec in parsed.get("objects", []) if isinstance(rec, dict) and isinstance(rec.get("id"), str)]
        obj_digests: dict[str, set[str]] = {}
        obj_origins: dict[str, set[str]] = {}
        for rec in objects:
            rec_id = rec["id"]
            dset: set[str] = set()
            rec_sha = _normalize_sha256(rec.get("sha256"))
            if rec_sha is not None:
                known.add(rec_sha)
                dset.add(rec_sha)
            payload_d = _extract_payload_digests(rec.get("payload"))
            known.update(payload_d)
            dset.update(payload_d)
            obj_digests[rec_id] = dset
            if payload_d:
                obj_origins[rec_id] = set(payload_d)
        for rec in objects:
            rec_id = rec["id"]
            combined = set(bundle_level) | obj_digests.get(rec_id, set())
            origins = set(obj_origins.get(rec_id, set()))
            refs = rec.get("references", [])
            if isinstance(refs, list):
                for ref in refs:
                    if isinstance(ref, str):
                        combined.update(obj_digests.get(ref, set()))
                        origins.update(obj_origins.get(ref, set()))
            by_id.setdefault(rec_id, set()).update(combined)
            if origins:
                origin_by_id.setdefault(rec_id, set()).update(origins)
            payload = rec.get("payload")
            locator = payload.get("locator") if isinstance(payload, dict) else None
            doc_id = locator.get("document_id") if isinstance(locator, dict) else None
            if isinstance(doc_id, str) and doc_id:
                by_id.setdefault(doc_id, set()).update(combined)
                if origins:
                    origin_by_id.setdefault(doc_id, set()).update(origins)
        for ext in parsed.get("external_references", []):
            if not isinstance(ext, dict):
                continue
            ext_d = _extract_payload_digests(ext)
            known.update(ext_d)
            ext_id = ext.get("id")
            if isinstance(ext_id, str) and ext_id and ext_d:
                by_id.setdefault(ext_id, set()).update(bundle_level | ext_d)
                origin_by_id.setdefault(ext_id, set()).update(ext_d)

    for path, raw in sorted(files.items()):
        if not ((path.startswith("proofs/") or path.startswith(".compose/bundles/")) and path.endswith(".json")):
            continue
        stem = PurePosixPath(path).stem
        expected = _normalize_sha256(stem)
        if expected is None:
            continue
        actual = sha256_hex(raw)
        if actual != expected:
            issues.append(f"{path}: proof digest mismatch (expected {expected}, got {actual})")
            continue
        proof_digests.add(expected)
        known.add(expected)

    return known, by_id, origin_by_id, proof_digests, issues


def _parse_citations_lock(raw: bytes, lock_path: str) -> tuple[dict[str, dict[str, Any]], dict[str, Any] | None, list[str]]:
    try:
        lock_doc = _parse(raw)
    except ValueError:
        return {}, None, [f"{lock_path}: citations lock is not valid JSON"]
    if not isinstance(lock_doc, dict):
        return {}, None, [f"{lock_path}: citations lock must be a JSON object"]

    issues: list[str] = []
    schema = lock_doc.get("schema")
    version = lock_doc.get("version")
    has_schema = isinstance(schema, str) and bool(schema.strip())
    has_version = (isinstance(version, str) and bool(version.strip())) or (type(version) is int and version >= 1)
    if not has_schema and not has_version:
        issues.append(f"{lock_path}: citations lock must declare a non-empty schema or version")

    raw_entries: Any = lock_doc.get("entries")
    if raw_entries is None and "citations" in lock_doc:
        raw_entries = lock_doc["citations"]

    entries: dict[str, dict[str, Any]] = {}
    if isinstance(raw_entries, dict):
        for key, value in raw_entries.items():
            if not isinstance(key, str) or not key.strip() or not isinstance(value, dict):
                issues.append(f"{lock_path}: citation entry {key!r} must be an object with a non-empty key")
            else:
                entries[key] = value
    elif isinstance(raw_entries, list):
        for idx, item in enumerate(raw_entries):
            if not isinstance(item, dict):
                issues.append(f"{lock_path}: citation entry [{idx}] must be an object")
                continue
            key = item.get("id") or item.get("key") or item.get("citation_id")
            if not isinstance(key, str) or not key.strip():
                issues.append(f"{lock_path}: citation entry [{idx}] missing string id/key")
                continue
            if key in entries:
                issues.append(f"{lock_path}: duplicate citation key {key!r}")
                continue
            entries[key] = item
    else:
        issues.append(f"{lock_path}: citations lock must contain non-empty entries or citations")

    if not entries and not issues:
        issues.append(f"{lock_path}: citations lock has no locked citations")

    return entries, lock_doc, issues


def _verify_proof_file(
    files: Mapping[str, bytes], lock_path: str, ckey: str, entry: Mapping[str, Any], digest: str
) -> list[str]:
    issues: list[str] = []
    for candidate in (f"proofs/{digest}.json", f".compose/bundles/{digest}.json"):
        raw = files.get(candidate)
        if raw is None:
            continue
        actual = sha256_hex(raw)
        if actual != digest:
            issues.append(f"{candidate}: proof file for citation {ckey!r} digest mismatch")
            continue
        try:
            proof = _parse(raw)
        except ValueError:
            issues.append(f"{candidate}: proof file for citation {ckey!r} is not valid JSON")
            continue
        if not isinstance(proof, dict):
            issues.append(f"{candidate}: proof file for citation {ckey!r} must be a JSON object")
            continue
        pstatus = proof.get("status")
        if pstatus is not None and (not isinstance(pstatus, str) or pstatus.lower() not in _SUPPORTED_CITATION_STATUSES):
            issues.append(f"{candidate}: proof for citation {ckey!r} has non-supported status {pstatus!r}")
        pclaim = proof.get("claim_id")
        eclaim = entry.get("claim_id")
        if isinstance(pclaim, str) and isinstance(eclaim, str) and pclaim != eclaim:
            issues.append(f"{lock_path}: citation {ckey!r} claim_id {eclaim!r} does not match proof claim_id {pclaim!r}")
    return issues


def _check_lock_entries(
    entries: Mapping[str, dict[str, Any]],
    lock_path: str,
    files: Mapping[str, bytes],
    known_digests: set[str],
    digests_by_id: Mapping[str, set[str]],
    origin_by_id: Mapping[str, set[str]],
    proof_digests: set[str],
    has_evidence_sources: bool,
) -> tuple[list[str], set[str]]:
    issues: list[str] = []
    bad_keys: set[str] = set()

    for ckey, entry in sorted(entries.items()):
        entry_issues: list[str] = []
        if entry.get("retracted") is True:
            entry_issues.append(f"{lock_path}: citation {ckey!r} is retracted")
        raw_status = entry.get("claim_status") if "claim_status" in entry else entry.get("status")
        if raw_status is not None:
            if not isinstance(raw_status, str) or raw_status.lower() not in _SUPPORTED_CITATION_STATUSES:
                entry_issues.append(f"{lock_path}: citation {ckey!r} has disallowed status {raw_status!r}")

        parsed_digests: dict[str, str] = {}
        for dkey in _LOCK_DIGEST_KEYS:
            if dkey not in entry:
                continue
            norm = _normalize_sha256(entry[dkey])
            if norm is None:
                entry_issues.append(f"{lock_path}: citation {ckey!r} has invalid {dkey} digest")
            else:
                parsed_digests[dkey] = norm

        if not parsed_digests:
            entry_issues.append(f"{lock_path}: citation {ckey!r} has no valid SHA-256 digest")

        bpath = entry.get("bundle_path")
        if bpath is not None:
            if not isinstance(bpath, str) or bpath not in files:
                entry_issues.append(f"{lock_path}: citation {ckey!r} references missing bundle_path {bpath!r}")
            else:
                b_known, _, _, _, _ = _collect_evidence_digests(files, (bpath,))
                if parsed_digests and not (set(parsed_digests.values()) & b_known):
                    entry_issues.append(f"{lock_path}: citation {ckey!r} digest does not match bundle_path {bpath!r}")

        for norm in set(parsed_digests.values()):
            entry_issues.extend(_verify_proof_file(files, lock_path, ckey, entry, norm))

        if has_evidence_sources and parsed_digests:
            digest_vals = set(parsed_digests.values())
            if not (digest_vals & known_digests):
                entry_issues.append(
                    f"{lock_path}: citation {ckey!r} digest does not match any verified evidence bundle or proof"
                )
            else:
                for ref_field in ("claim_id", "object_id", "evidence_ref", "document_id"):
                    ref_val = entry.get(ref_field)
                    if not isinstance(ref_val, str) or ref_val not in digests_by_id:
                        continue
                    allowed = digests_by_id[ref_val] | proof_digests
                    if not (digest_vals & allowed):
                        entry_issues.append(
                            f"{lock_path}: citation {ckey!r} digest does not match evidence object {ref_val!r}"
                        )
                    explicit_origins = origin_by_id.get(ref_val)
                    if explicit_origins:
                        for okey in ("origin_sha256", "source_sha256"):
                            oval = parsed_digests.get(okey)
                            if oval is not None and oval not in explicit_origins:
                                entry_issues.append(
                                    f"{lock_path}: citation {ckey!r} {okey} does not match origin digest for {ref_val!r}"
                                )

        if entry_issues:
            bad_keys.add(ckey)
            issues.extend(entry_issues)

    return issues, bad_keys


def _walk_composition_blocks(blocks: Any, path: str) -> tuple[list[dict[str, Any]], list[str]]:
    if not isinstance(blocks, list):
        return [], [f"{path}: blocks must be a list"]
    collected: list[dict[str, Any]] = []
    issues: list[str] = []
    seen_ids: set[str] = set()

    def _visit(items: list[Any], here: str) -> None:
        for idx, block in enumerate(items):
            loc = f"{here}[{idx}]"
            if not isinstance(block, dict):
                issues.append(f"{loc}: block must be an object")
                continue
            bid = block.get("id")
            if not isinstance(bid, str) or not bid.strip():
                issues.append(f"{loc}: block must have a non-empty string id")
                continue
            if bid in seen_ids:
                issues.append(f"{loc}: duplicate block id {bid!r}")
                continue
            seen_ids.add(bid)
            if not isinstance(block.get("role"), str) or not block["role"].strip():
                issues.append(f"{loc}: block {bid!r} must declare a role")
            collected.append(block)
            if "children" in block:
                children = block["children"]
                if not isinstance(children, list):
                    issues.append(f"{loc}: block {bid!r} children must be a list")
                else:
                    _visit(children, f"{loc}.children")

    _visit(blocks, path)
    return collected, issues


def _check_composition(
    raw: bytes,
    comp_path: str,
    files: Mapping[str, bytes],
    lock_entries: Mapping[str, dict[str, Any]],
    bad_lock_keys: set[str],
) -> list[str]:
    try:
        doc = _parse(raw)
    except ValueError:
        return [f"{comp_path}: composition is not valid JSON"]
    if not isinstance(doc, dict):
        return [f"{comp_path}: composition must be a JSON object"]
    if doc.get("schema") != _COMPOSITION_SCHEMA:
        return [f"{comp_path}: composition schema must be {_COMPOSITION_SCHEMA!r}"]

    issues: list[str] = []
    raw_blocks = doc.get("blocks")
    if not isinstance(raw_blocks, list) or not raw_blocks:
        issues.append(f"{comp_path}: composition must have a non-empty blocks list")
        blocks: list[dict[str, Any]] = []
    else:
        blocks, block_issues = _walk_composition_blocks(raw_blocks, f"{comp_path}.blocks")
        issues.extend(block_issues)

    raw_citations = doc.get("citations")
    doc_citations: dict[str, Any] | None = None
    if raw_citations is not None:
        if not isinstance(raw_citations, dict):
            issues.append(f"{comp_path}: citations must be an object")
        else:
            doc_citations = raw_citations
            for ckey, cmeta in sorted(doc_citations.items()):
                if not isinstance(cmeta, dict):
                    issues.append(f"{comp_path}: citation declaration {ckey!r} must be an object")
                    continue
                claim_id = cmeta.get("noesis_claim_id")
                locked = lock_entries.get(ckey)
                if locked is not None and isinstance(claim_id, str) and isinstance(locked.get("claim_id"), str):
                    if locked["claim_id"] != claim_id:
                        issues.append(
                            f"{comp_path}: citation {ckey!r} noesis_claim_id {claim_id!r} != locked {locked['claim_id']!r}"
                        )

    raw_assets = doc.get("assets", {})
    doc_assets: dict[str, dict[str, Any]] = {}
    if not isinstance(raw_assets, dict):
        issues.append(f"{comp_path}: assets must be an object")
    else:
        for asset_id, asset in sorted(raw_assets.items()):
            if not isinstance(asset, dict):
                issues.append(f"{comp_path}: asset {asset_id!r} must be an object")
                continue
            asset_sha = _normalize_sha256(asset.get("sha256"))
            asset_path = asset.get("path")
            if asset_sha is None or not isinstance(asset_path, str) or not asset_path:
                issues.append(f"{comp_path}: asset {asset_id!r} requires valid path and sha256")
                continue
            doc_assets[asset_id] = asset
            if asset_path in files:
                actual = sha256_hex(files[asset_path])
                if actual != asset_sha:
                    issues.append(f"{comp_path}: asset {asset_id!r} ({asset_path}) digest mismatch")

    for block in blocks:
        bid = block["id"]
        role = block.get("role")
        raw_cites = block.get("cites", [])
        if not isinstance(raw_cites, list) or any(not isinstance(c, str) or not c.strip() for c in raw_cites):
            issues.append(f"{comp_path}: block {bid!r} cites must be a list of non-empty strings")
            cites: list[str] = []
        else:
            cites = raw_cites

        if role in _FACTUAL_ROLES and not cites:
            issues.append(f"{comp_path}: uncited factual block {bid!r} (role={role})")

        if role == "derived_figure":
            asset_ref = block.get("asset")
            if asset_ref is not None:
                if not isinstance(asset_ref, str) or asset_ref not in doc_assets:
                    issues.append(f"{comp_path}: derived_figure block {bid!r} references missing/invalid asset {asset_ref!r}")
            elif not cites:
                issues.append(f"{comp_path}: derived_figure block {bid!r} has neither citations nor a pinned asset")

        for ckey in cites:
            if doc_citations is not None and ckey not in doc_citations:
                issues.append(f"{comp_path}: block {bid!r} references undeclared citation {ckey!r}")
            if ckey not in lock_entries:
                issues.append(f"{comp_path}: block {bid!r} references unlocked citation {ckey!r}")
            elif ckey in bad_lock_keys:
                issues.append(f"{comp_path}: block {bid!r} references invalid locked citation {ckey!r}")

    return issues


def _resolve_target_file(files: Mapping[str, bytes], manifest_path: str | None, target_name: str, rel_file: str) -> str | None:
    candidates: list[str] = []
    if manifest_path is not None:
        parent = PurePosixPath(manifest_path).parent
        if str(parent) != ".":
            candidates.append(str(parent / target_name / rel_file))
            candidates.append(str(parent / rel_file))
    candidates.append(f"{target_name}/{rel_file}")
    candidates.append(rel_file)
    for cand in candidates:
        if cand in files:
            return cand
    return None


def _check_pair_hashes(
    mapping: Mapping[str, Any], label: str
) -> tuple[str | None, list[str]]:
    has_b1 = "build_1_sha256" in mapping
    has_b2 = "build_2_sha256" in mapping
    if not has_b1 and not has_b2:
        return None, []
    b1 = _normalize_sha256(mapping.get("build_1_sha256"))
    b2 = _normalize_sha256(mapping.get("build_2_sha256"))
    if b1 is None or b2 is None:
        return None, [f"{label}: build_1_sha256 and build_2_sha256 must both be valid SHA-256 digests"]
    if b1 != b2:
        return None, [f"{label}: double-build hash mismatch (build_1_sha256={b1} != build_2_sha256={b2})"]
    return b1, []


def _check_double_build_and_artifacts(
    files: Mapping[str, bytes],
    *,
    comp_path: str,
    lock_path: str,
    lock_doc: dict[str, Any] | None,
    manifest_path: str | None,
    required_artifacts: list[str] | None,
    param_b1: str | None,
    param_b2: str | None,
    require_double_build: bool,
) -> list[str]:
    issues: list[str] = []
    manifest: dict[str, Any] | None = None
    manifest_label = ""
    effective_manifest_path: str | None = None

    if manifest_path is not None:
        if manifest_path not in files:
            return [f"{manifest_path}: required release manifest is missing"]
        try:
            parsed = _parse(files[manifest_path])
        except ValueError:
            return [f"{manifest_path}: release manifest is not valid JSON"]
        if not isinstance(parsed, dict):
            return [f"{manifest_path}: release manifest must be a JSON object"]
        manifest = parsed
        manifest_label = manifest_path
        effective_manifest_path = manifest_path
    else:
        for cand in _MANIFEST_CANDIDATES:
            if cand in files:
                try:
                    parsed = _parse(files[cand])
                except ValueError:
                    return [f"{cand}: release manifest is not valid JSON"]
                if not isinstance(parsed, dict):
                    return [f"{cand}: release manifest must be a JSON object"]
                manifest = parsed
                manifest_label = cand
                effective_manifest_path = cand
                break

    if manifest is None and lock_doc is not None:
        for key in ("release", "build"):
            embedded = lock_doc.get(key)
            if isinstance(embedded, dict):
                manifest = embedded
                manifest_label = f"{lock_path}.{key}"
                break
        if manifest is None and any(
            k in lock_doc for k in ("build_1_sha256", "build_2_sha256", "artifacts", "release_artifacts", "targets")
        ):
            manifest = lock_doc
            manifest_label = lock_path

    if manifest is None and (param_b1 is not None or param_b2 is not None):
        manifest = {}
        manifest_label = "compose-release"

    if manifest is None:
        return ["compose release manifest or double-build proof is missing"]

    issues.extend(_repro_flag_errors(manifest, manifest_label))
    for subkey in ("build", "reproducibility", "double_build"):
        sub = manifest.get(subkey)
        if isinstance(sub, dict):
            issues.extend(_repro_flag_errors(sub, f"{manifest_label}.{subkey}"))

    if "composition_sha256" in manifest:
        expected_comp = _normalize_sha256(manifest["composition_sha256"])
        actual_comp = sha256_hex(files[comp_path])
        if expected_comp is None or expected_comp != actual_comp:
            issues.append(f"{manifest_label}: composition_sha256 mismatch for {comp_path}")

    for lkey in ("citations_lock_sha256", "lock_sha256"):
        if lkey in manifest:
            expected_lock = _normalize_sha256(manifest[lkey])
            actual_lock = sha256_hex(files[lock_path])
            if expected_lock is None or expected_lock != actual_lock:
                issues.append(f"{manifest_label}: {lkey} mismatch for {lock_path}")

    verified_artifacts: set[str] = set()
    has_double_build_proof = False

    # 1. Techne build-manifest.v1 targets
    if "targets" in manifest:
        targets = manifest["targets"]
        if not isinstance(targets, dict) or not targets:
            issues.append(f"{manifest_label}: targets must be a non-empty object")
        else:
            for tname, tinfo in sorted(targets.items()):
                tlabel = f"{manifest_label}.targets.{tname}"
                if not isinstance(tinfo, dict):
                    issues.append(f"{tlabel}: target entry must be an object")
                    continue
                issues.extend(_repro_flag_errors(tinfo, tlabel))
                t_double, pair_err = _check_pair_hashes(tinfo, tlabel)
                issues.extend(pair_err)
                if t_double is not None:
                    has_double_build_proof = True
                expected_tree = _normalize_sha256(tinfo.get("tree_sha256"))
                if "tree_sha256" in tinfo and expected_tree is None:
                    issues.append(f"{tlabel}: invalid tree_sha256")
                if t_double is not None and expected_tree is not None and t_double != expected_tree:
                    issues.append(f"{tlabel}: tree_sha256 does not match double-build hash")
                tfiles = tinfo.get("files")
                if not isinstance(tfiles, dict) or not tfiles:
                    issues.append(f"{tlabel}: files must be a non-empty object")
                    continue
                actual_files: dict[str, str] = {}
                target_ok = True
                for rel_file, exp_raw in sorted(tfiles.items()):
                    exp_sha = _normalize_sha256(exp_raw)
                    if not isinstance(rel_file, str) or exp_sha is None:
                        issues.append(f"{tlabel}: invalid file digest entry {rel_file!r}")
                        target_ok = False
                        continue
                    found_path = _resolve_target_file(files, effective_manifest_path, str(tname), rel_file)
                    if found_path is None:
                        issues.append(f"{tlabel}: missing release artifact {rel_file!r}")
                        target_ok = False
                        continue
                    actual = sha256_hex(files[found_path])
                    if actual != exp_sha:
                        issues.append(f"{found_path}: release artifact digest mismatch")
                        target_ok = False
                        continue
                    actual_files[rel_file] = actual
                    verified_artifacts.add(found_path)
                if expected_tree is not None and target_ok:
                    computed_tree = sha256_hex(canonical_bytes(sorted(actual_files.items())))
                    if computed_tree != expected_tree:
                        issues.append(f"{tlabel}: tree_sha256 mismatch")
                    elif manifest.get("schema") == "build-manifest.v1":
                        has_double_build_proof = True

    # 2. Explicit artifacts list or dict (in manifest["artifacts"] or manifest["release_artifacts"])
    raw_artifacts = manifest.get("artifacts")
    if raw_artifacts is None and isinstance(manifest.get("release_artifacts"), dict):
        raw_artifacts = manifest["release_artifacts"]
    if raw_artifacts is not None:
        artifact_items: list[tuple[str, Any]] = []
        if isinstance(raw_artifacts, dict):
            if not raw_artifacts:
                issues.append(f"{manifest_label}: artifacts must be non-empty")
            for apath, ainfo in sorted(raw_artifacts.items()):
                if not isinstance(apath, str) or not apath:
                    issues.append(f"{manifest_label}: artifact path must be a non-empty string")
                else:
                    artifact_items.append((apath, ainfo))
        elif isinstance(raw_artifacts, list):
            if not raw_artifacts:
                issues.append(f"{manifest_label}: artifacts must be non-empty")
            for idx, item in enumerate(raw_artifacts):
                if not isinstance(item, dict) or not isinstance(item.get("path"), str) or not item["path"]:
                    issues.append(f"{manifest_label}: artifacts[{idx}] must be an object with a string path")
                else:
                    artifact_items.append((item["path"], item))
        else:
            issues.append(f"{manifest_label}: artifacts must be a list or object")

        for apath, ainfo in artifact_items:
            alabel = f"{manifest_label}({apath})"
            if apath not in files:
                issues.append(f"{apath}: missing release artifact")
                continue
            actual = sha256_hex(files[apath])
            if isinstance(ainfo, str):
                exp = _normalize_sha256(ainfo)
                if exp is None:
                    issues.append(f"{alabel}: invalid artifact sha256")
                elif actual != exp:
                    issues.append(f"{apath}: release artifact digest mismatch")
                else:
                    verified_artifacts.add(apath)
                continue
            if not isinstance(ainfo, dict):
                issues.append(f"{alabel}: artifact entry must be an object or sha256 string")
                continue
            issues.extend(_repro_flag_errors(ainfo, alabel))
            a_double, pair_err = _check_pair_hashes(ainfo, alabel)
            issues.extend(pair_err)
            matched_any = False
            ok = not pair_err
            if a_double is not None:
                has_double_build_proof = True
                matched_any = True
                if actual != a_double:
                    issues.append(f"{apath}: release artifact digest does not match double-build hash")
                    ok = False
            for dkey in ("sha256", "digest"):
                if dkey in ainfo:
                    exp = _normalize_sha256(ainfo[dkey])
                    matched_any = True
                    if exp is None:
                        issues.append(f"{alabel}: invalid {dkey}")
                        ok = False
                    elif actual != exp:
                        issues.append(f"{apath}: release artifact digest mismatch")
                        ok = False
            if not matched_any:
                issues.append(f"{alabel}: artifact entry has no sha256 or double-build hashes")
            elif ok:
                verified_artifacts.add(apath)

    # 3. Top-level or nested double-build hashes (manifest, manifest["double_build"], or check parameters)
    top_pair_sources: list[tuple[Mapping[str, Any], str]] = [(manifest, manifest_label)]
    if isinstance(manifest.get("double_build"), dict):
        top_pair_sources.append((manifest["double_build"], f"{manifest_label}.double_build"))
    if isinstance(manifest.get("build"), dict):
        top_pair_sources.append((manifest["build"], f"{manifest_label}.build"))
    if param_b1 is not None or param_b2 is not None:
        param_map: dict[str, Any] = {}
        if param_b1 is not None:
            param_map["build_1_sha256"] = param_b1
        if param_b2 is not None:
            param_map["build_2_sha256"] = param_b2
        top_pair_sources.append((param_map, "parameters"))

    for source_map, slabel in top_pair_sources:
        pair_hash, pair_err = _check_pair_hashes(source_map, slabel)
        if pair_err:
            issues.extend(pair_err)
            continue
        if pair_hash is None:
            continue
        has_double_build_proof = True
        explicit_path = source_map.get("artifact_path") or source_map.get("path")
        if explicit_path is not None:
            if not isinstance(explicit_path, str) or explicit_path not in files:
                issues.append(f"{slabel}: missing release artifact {explicit_path!r}")
            elif sha256_hex(files[explicit_path]) != pair_hash:
                issues.append(f"{explicit_path}: release artifact digest does not match double-build hash")
            else:
                verified_artifacts.add(explicit_path)
            continue

        candidate_paths = (
            list(required_artifacts)
            if required_artifacts
            else sorted(verified_artifacts)
            if verified_artifacts
            else sorted(
                p
                for p in files
                if p.startswith("release/") and p != effective_manifest_path and not p.endswith("manifest.json")
            )
        )
        if not candidate_paths:
            issues.append(f"{slabel}: no release artifact found to verify against double-build hash")
            continue
        missing = [p for p in candidate_paths if p not in files]
        if missing:
            for mpath in missing:
                issues.append(f"{mpath}: missing release artifact")
            continue
        if len(candidate_paths) == 1:
            only = candidate_paths[0]
            if sha256_hex(files[only]) != pair_hash:
                issues.append(f"{only}: release artifact digest does not match double-build hash")
            else:
                verified_artifacts.add(only)
        else:
            tree = sha256_hex(canonical_bytes(sorted((p, sha256_hex(files[p])) for p in candidate_paths)))
            if tree != pair_hash:
                issues.append(f"{slabel}: release artifacts tree digest does not match double-build hash")
            else:
                verified_artifacts.update(candidate_paths)

    if required_artifacts:
        for req_path in required_artifacts:
            if req_path not in files:
                if not any(req_path in msg for msg in issues):
                    issues.append(f"{req_path}: missing release artifact")
            elif req_path not in verified_artifacts:
                issues.append(f"{req_path}: release artifact is not covered by manifest or double-build digest")

    if not verified_artifacts and not issues:
        issues.append(f"{manifest_label}: no release artifact digest verified")
    if require_double_build and not has_double_build_proof:
        issues.append(f"{manifest_label}: double-build reproducibility hashes (build_1_sha256/build_2_sha256) required")

    return issues


def compose_release_errors(
    files: Mapping[str, bytes],
    *,
    composition_path: str | None = None,
    citations_lock_path: str | None = None,
    release_manifest_path: str | None = None,
    release_artifacts: list[str] | None = None,
    bundle_paths: Iterable[str] | None = None,
    build_1_sha256: str | None = None,
    build_2_sha256: str | None = None,
    require_double_build: bool = False,
) -> list[str]:
    issues: list[str] = []

    comp_path = composition_path
    if comp_path is None:
        discovered = sorted(p for p in files if p.endswith(".composition.json") or p == "composition.json")
        if len(discovered) == 1:
            comp_path = discovered[0]
        elif len(discovered) > 1:
            return [f"multiple composition files found ({', '.join(discovered)}); specify composition parameter"]
        else:
            return ["composition.v1 file is missing"]
    if comp_path not in files:
        return [f"{comp_path}: composition file is missing"]

    lock_path = citations_lock_path or "citations.lock.json"
    if lock_path not in files:
        return [f"{lock_path}: citations lock is missing"]

    if bundle_paths is None:
        effective_bundles: list[str] = sorted(
            p for p in files if p.endswith(".bundle.json") and not p.endswith(".svg.bundle.json")
        )
    else:
        effective_bundles = list(bundle_paths)

    known_digests, digests_by_id, origin_by_id, proof_digests, evidence_issues = _collect_evidence_digests(
        files, effective_bundles
    )
    issues.extend(evidence_issues)
    has_evidence_sources = bool(known_digests)

    lock_entries, lock_doc, lock_issues = _parse_citations_lock(files[lock_path], lock_path)
    issues.extend(lock_issues)

    entry_issues, bad_lock_keys = _check_lock_entries(
        lock_entries,
        lock_path,
        files,
        known_digests,
        digests_by_id,
        origin_by_id,
        proof_digests,
        has_evidence_sources,
    )
    issues.extend(entry_issues)

    issues.extend(_check_composition(files[comp_path], comp_path, files, lock_entries, bad_lock_keys))
    issues.extend(
        _check_double_build_and_artifacts(
            files,
            comp_path=comp_path,
            lock_path=lock_path,
            lock_doc=lock_doc,
            manifest_path=release_manifest_path,
            required_artifacts=release_artifacts,
            param_b1=build_1_sha256,
            param_b2=build_2_sha256,
            require_double_build=require_double_build,
        )
    )
    return issues


def _extract_compose_config(
    check: Check, files: Mapping[str, bytes]
) -> tuple[bool, dict[str, Any] | None]:
    params = check.parameters
    is_alias = check.validator == COMPOSE_RELEASE
    raw_flag = params.get("compose_release")
    if raw_flag is not None and not isinstance(raw_flag, (bool, dict)):
        return False, None
    if is_alias and raw_flag is False:
        return False, None
    if not is_alias and raw_flag is False:
        return False, {}

    merged: dict[str, Any] = {}
    if isinstance(raw_flag, dict):
        merged.update(raw_flag)
    for key in _COMPOSE_TRIGGER_KEYS:
        if key in params and key not in merged:
            merged[key] = params[key]

    auto_discovered = (
        "citations.lock.json" in files
        or any(p.endswith(".composition.json") or p == "composition.json" for p in files)
    )
    active = (
        is_alias
        or raw_flag is True
        or isinstance(raw_flag, dict)
        or params.get("mode") == COMPOSE_RELEASE
        or bool(merged)
        or auto_discovered
    )
    if not active:
        return False, {}

    composition = merged.get("composition")
    citations_lock = merged.get("citations_lock")
    release_manifest = merged.get("release_manifest") if "release_manifest" in merged else merged.get("build_manifest")
    release_artifacts = merged.get("release_artifacts") if "release_artifacts" in merged else merged.get("artifacts")
    build_1 = merged.get("build_1_sha256")
    build_2 = merged.get("build_2_sha256")
    require_double = merged.get("require_double_build", False)

    for opt_str in (composition, citations_lock, release_manifest, build_1, build_2):
        if opt_str is not None and (not isinstance(opt_str, str) or not opt_str):
            return False, None
    if release_artifacts is not None and (
        not isinstance(release_artifacts, list) or any(not isinstance(item, str) or not item for item in release_artifacts)
    ):
        return False, None
    if type(require_double) is not bool:
        return False, None

    return True, {
        "composition_path": composition,
        "citations_lock_path": citations_lock,
        "release_manifest_path": release_manifest,
        "release_artifacts": release_artifacts,
        "build_1_sha256": build_1,
        "build_2_sha256": build_2,
        "require_double_build": require_double,
    }


class NoesisBundleValidator:
    protocol_version = 1

    def __init__(self, command: Any = None):
        self.command = command

    async def validate(self, source: ValidationInput, check: Check) -> CheckResult:
        files = dict(source.files)
        params = check.parameters
        is_compose_alias = check.validator == COMPOSE_RELEASE
        allow_partial = params.get("allow_partial", False) is True

        compose_active, compose_cfg = _extract_compose_config(check, files)
        if compose_cfg is None:
            return CheckResult(check.check_id, CheckStatus.ERROR, "invalid_compose_release_parameters")

        targets = params.get("bundles")
        if targets is None:
            targets = sorted(
                path for path in files if path.endswith(".bundle.json") and not path.endswith(".svg.bundle.json")
            )
        if not isinstance(targets, list) or any(not isinstance(item, str) for item in targets):
            return CheckResult(check.check_id, CheckStatus.ERROR, "invalid_bundle_parameters")
        default_require_bundle = not is_compose_alias
        require_bundle = params.get("require_bundle", default_require_bundle) is not False
        if not targets and require_bundle:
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

        if compose_active:
            compose_issues = compose_release_errors(
                files,
                bundle_paths=sorted(verified),
                **compose_cfg,
            )
            if compose_issues:
                return CheckResult(
                    check.check_id,
                    CheckStatus.FAIL,
                    "compose_release_rejected",
                    stderr="\n".join(compose_issues[:_MAX_ERRORS]),
                )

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

        if is_compose_alias:
            return CheckResult(check.check_id, CheckStatus.PASS, "compose_release_verified", stdout="compose release verified")
        summary = f"{len(targets)} bundle(s) and compose release verified" if compose_active else f"{len(targets)} bundle(s) verified"
        return CheckResult(check.check_id, CheckStatus.PASS, "noesis_evidence_verified", stdout=summary)
