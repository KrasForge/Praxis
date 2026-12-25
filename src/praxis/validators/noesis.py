from collections.abc import Hashable, Iterable, Mapping
from dataclasses import dataclass
import json
import math
from pathlib import PurePosixPath
import re
import tomllib
from typing import Any, TypeGuard

from praxis._shared import canonical_bytes, sha256_hex
from praxis.kernel.contracts import Check
from praxis.kernel.parsing import load_value
from praxis.validators.protocol import CheckResult, CheckStatus, ValidationInput

NOESIS_BUNDLE = "noesis-bundle"
COMPOSE_RELEASE = "compose-release"
NOESIS_KG_BUNDLE = "noesis-kg-bundle"
NOESIS_WIKI_BUNDLE = "noesis-wiki-bundle"

_BUNDLE_CONTRACT = "noesis-evidence-bundle-v1"
_COMPOSITION_SCHEMA = "composition.v1"
_WIKI_PAGE_SCHEMA = "noesis.wiki-page.v1"
_EVIDENCE_DIR = ".praxis/evidence/"
_IDENTITY_KEYS = ("contract", "created_at_ms", "operation", "roots", "manifest", "external_references", "completeness")
_UNCITED_VERDICTS = frozenset({"unverifiable", "uncited", "refused", "insufficient_evidence", "not_found"})
_MAX_ERRORS = 20
_CONTRADICTED_VERDICTS = frozenset({"contradicted", "refuted"})

_SHA256_RE = re.compile(r"^(?:sha256:)?([0-9a-f]{64})$")
_HEX64_RE = re.compile(r"^[0-9a-f]{64}$")
_CUSTODY_CLASSES = frozenset({"public_reference", "topical_corpus", "engagement_airgap", "owner_private"})
_RESTRICTED_CUSTODY_CLASSES = frozenset({"engagement_airgap", "owner_private"})
_KG_STANCES = frozenset({"SUPPORTS", "REFUTES"})
_KG_DERIVATION_KINDS = frozenset({"EXTRACTED", "TABULAR_METRON", "LOGOS_INFERRED"})
_KG_LOCATOR_KINDS = frozenset({"utf8_char_range", "pdf_bbox", "metron_row_key"})
_KG_BUNDLE_FILENAMES = frozenset({"kg.bundle.json", "kg-bundle.json", "kg_bundle.json"})
_KG_BUNDLE_SUFFIXES = (".kg.bundle.json", ".kg-bundle.json", ".kg_bundle.json", ".kg.json")
_WIKI_BUNDLE_FILENAMES = frozenset({"wiki.bundle.json", "wiki-bundle.json", "wiki_bundle.json"})
_WIKI_BUNDLE_SUFFIXES = (".wiki.bundle.json", ".wiki-bundle.json", ".wiki_bundle.json")
_WIKI_MANIFEST_NAMES = ("manifest.json", "wiki-manifest.json")
_MANAGED_START_RE = re.compile(r"^<!--\s*noesis:managed:start(?:\s+(.*?))?\s*-->$")
_MANAGED_END_RE = re.compile(r"^<!--\s*noesis:managed:end\s*-->$")
_MANAGED_ATTR_RE = re.compile(r'([A-Za-z_][A-Za-z0-9_-]*)\s*=\s*(?:"([^"]*)"|\'([^\']*)\'|([^\s"\'<>`]+))')
_WIKILINK_RE = re.compile(r"(?<!!)\[\[([^\[\]\n]+)\]\]")
_INLINE_CODE_RE = re.compile(r"`[^`\n]*`")
_BULLET_RE = re.compile(r"^\s*(?:[*+-]|\d+\.)\s+(.*)$")
_HEADING_RE = re.compile(r"^(#{1,6})\s+(.+?)\s*#*\s*$")
_FENCE_OPEN_RE = re.compile(r"^(`{3,}|~{3,})\s*([^\s`~]*)(.*)$")
_EXPLICIT_EPISTEMIC_STATUS_RE = re.compile(r"(?:^|[^A-Za-z0-9_])(ABSTAIN|CONTRADICTED)(?:$|[^A-Za-z0-9_])")
_NON_FACT_SECTIONS = frozenset({
    "index", "moc", "toc", "directory", "navigation", "metadata",
    "header", "backlinks", "aliases", "clusters", "graph", "canvas",
})
_FACT_SECTIONS = frozenset({
    "facts", "claims", "assertions", "relationships", "verified_facts",
    "evidence", "contradictions", "contested", "gaps", "dossier",
})
_FACT_HEADING_RE = re.compile(
    r"\b(?:facts?|claims?|assertions?|relationships?|verified|contested|contradictions?|abstentions?|open\s+gaps?|inferred|evidence)\b",
    re.IGNORECASE,
)
_NON_FACT_HEADING_RE = re.compile(
    r"\b(?:index|directory|contents?|navigation|backlinks?|aliases|clusters?|topology|canvas|metadata)\b",
    re.IGNORECASE,
)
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


def _is_strict_int(value: Any) -> TypeGuard[int]:
    return type(value) is int


def _is_finite_number(value: Any) -> TypeGuard[int | float]:
    return type(value) in (int, float) and math.isfinite(value)


def _is_hex64(value: Any) -> TypeGuard[str]:
    return isinstance(value, str) and _HEX64_RE.fullmatch(value) is not None


def _nonempty_str(value: Any) -> TypeGuard[str]:
    return isinstance(value, str) and bool(value.strip())


def _collect_kg_sources(
    bundle: Mapping[str, Any],
    files: Mapping[str, bytes] | None,
    sources: Mapping[str, bytes | str] | None,
) -> tuple[dict[str, bytes], dict[str, bytes]]:
    by_sha: dict[str, bytes] = {}
    by_path: dict[str, bytes] = {}

    if files is not None:
        for fpath, raw in files.items():
            by_path[fpath] = raw
            by_sha.setdefault(sha256_hex(raw), raw)

    if sources is not None:
        for key, val in sources.items():
            raw_bytes = val if isinstance(val, bytes) else val.encode("utf-8")
            by_path[key] = raw_bytes
            by_sha[sha256_hex(raw_bytes)] = raw_bytes
            if _is_hex64(key):
                by_sha.setdefault(key, raw_bytes)

    for container_key in ("artifacts", "sources", "documents", "source_texts"):
        raw_container = bundle.get(container_key)
        if isinstance(raw_container, Mapping):
            for key, val in raw_container.items():
                if not isinstance(key, str):
                    continue
                content: bytes | None = None
                if isinstance(val, str):
                    content = val.encode("utf-8")
                elif isinstance(val, bytes):
                    content = val
                elif isinstance(val, Mapping):
                    text_val = val.get("text") if isinstance(val.get("text"), str) else val.get("content")
                    if isinstance(text_val, str):
                        content = text_val.encode("utf-8")
                if content is not None:
                    by_path.setdefault(key, content)
                    by_sha.setdefault(sha256_hex(content), content)
        elif isinstance(raw_container, list):
            for item in raw_container:
                if not isinstance(item, Mapping):
                    continue
                text_val = item.get("text") if isinstance(item.get("text"), str) else item.get("content")
                if not isinstance(text_val, str):
                    continue
                content = text_val.encode("utf-8")
                by_sha.setdefault(sha256_hex(content), content)
                for pkey in ("path", "artifact_path", "document_id"):
                    pval = item.get(pkey)
                    if isinstance(pval, str) and pval:
                        by_path.setdefault(pval, content)

    return by_sha, by_path


def _validate_kg_span(
    span: Any,
    label: str,
    *,
    expected_assertion_id: str | None,
    by_sha: Mapping[str, bytes],
    by_path: Mapping[str, bytes],
) -> tuple[str | None, str | None, list[str]]:
    if not isinstance(span, dict):
        return None, None, [f"{label}: evidence span must be an object"]

    issues: list[str] = []
    span_id = span.get("span_id")
    if not _nonempty_str(span_id):
        issues.append(f"{label}: span_id must be a non-empty string")
        span_id = None

    assertion_id = span.get("assertion_id")
    if expected_assertion_id is not None:
        if assertion_id is not None and assertion_id != expected_assertion_id:
            issues.append(f"{label}: assertion_id {assertion_id!r} does not match parent {expected_assertion_id!r}")
        effective_assertion_id: str | None = expected_assertion_id
    else:
        if not _nonempty_str(assertion_id):
            issues.append(f"{label}: assertion_id must be a non-empty string")
            effective_assertion_id = None
        else:
            effective_assertion_id = assertion_id

    artifact_sha = span.get("artifact_sha256")
    if not _is_hex64(artifact_sha):
        issues.append(f"{label}: artifact_sha256 must be a 64-char lowercase hex SHA-256")
        artifact_sha = None

    quote_sha = span.get("quote_sha256")
    if not _is_hex64(quote_sha):
        issues.append(f"{label}: quote_sha256 must be a 64-char lowercase hex SHA-256")
        quote_sha = None

    locator_kind = span.get("locator_kind")
    if not isinstance(locator_kind, str) or locator_kind not in _KG_LOCATOR_KINDS:
        issues.append(f"{label}: locator_kind {locator_kind!r} must be one of {sorted(_KG_LOCATOR_KINDS)}")
        return effective_assertion_id, span_id, issues

    # Verify artifact_path / source_path integrity if provided
    resolved_artifact_bytes: bytes | None = None
    artifact_path = span.get("artifact_path") if "artifact_path" in span else span.get("source_path")
    if artifact_path is not None:
        if not _nonempty_str(artifact_path):
            issues.append(f"{label}: artifact_path must be a non-empty string")
        elif artifact_path in by_path:
            resolved_artifact_bytes = by_path[artifact_path]
            if artifact_sha is not None and sha256_hex(resolved_artifact_bytes) != artifact_sha:
                issues.append(f"{label}: artifact {artifact_path!r} SHA-256 does not match artifact_sha256")
        else:
            issues.append(f"{label}: referenced artifact_path {artifact_path!r} is missing")
    elif artifact_sha is not None and artifact_sha in by_sha:
        resolved_artifact_bytes = by_sha[artifact_sha]

    # Verify explicit inline quote text against quote_sha256 if provided
    inline_quote = span.get("quote")
    if inline_quote is not None:
        if not isinstance(inline_quote, str) or not inline_quote:
            issues.append(f"{label}: quote must be a non-empty string when provided")
        elif quote_sha is not None and sha256_hex(inline_quote.encode("utf-8")) != quote_sha:
            issues.append(f"{label}: quote digest does not match quote_sha256")

    if locator_kind == "utf8_char_range":
        start_offset = span.get("start_offset")
        end_offset = span.get("end_offset")
        offsets_valid = True
        if not _is_strict_int(start_offset) or start_offset < 0:
            issues.append(f"{label}: utf8_char_range requires non-negative integer start_offset")
            offsets_valid = False
        if not _is_strict_int(end_offset) or end_offset <= 0:
            issues.append(f"{label}: utf8_char_range requires positive integer end_offset")
            offsets_valid = False
        if offsets_valid and _is_strict_int(start_offset) and _is_strict_int(end_offset) and start_offset >= end_offset:
            issues.append(f"{label}: start_offset ({start_offset}) must be < end_offset ({end_offset})")
            offsets_valid = False

        source_text: str | None = None
        if "source_text" in span and span["source_text"] is not None:
            if not isinstance(span["source_text"], str):
                issues.append(f"{label}: source_text must be a string")
            else:
                source_text = span["source_text"]
        elif resolved_artifact_bytes is not None:
            try:
                source_text = resolved_artifact_bytes.decode("utf-8")
            except UnicodeError:
                issues.append(f"{label}: artifact bytes are not valid UTF-8 for utf8_char_range")

        if source_text is not None and offsets_valid:
            assert isinstance(start_offset, int) and isinstance(end_offset, int)
            if end_offset > len(source_text):
                issues.append(
                    f"{label}: utf8_char_range [{start_offset}:{end_offset}] out of bounds for source length {len(source_text)}"
                )
            else:
                sliced = source_text[start_offset:end_offset]
                actual_quote_sha = sha256_hex(sliced.encode("utf-8"))
                if quote_sha is not None and actual_quote_sha != quote_sha:
                    issues.append(
                        f"{label}: utf8_char_range slice SHA-256 ({actual_quote_sha}) != quote_sha256 ({quote_sha})"
                    )
                if isinstance(inline_quote, str) and sliced != inline_quote:
                    issues.append(f"{label}: utf8_char_range slice does not match inline quote")

    elif locator_kind == "pdf_bbox":
        page_num = span.get("start_offset")
        if not _is_strict_int(page_num) or page_num < 0:
            issues.append(f"{label}: pdf_bbox requires non-negative integer start_offset (page number)")
        raw_bbox = span.get("bbox_json")
        parsed_bbox: Any = None
        if isinstance(raw_bbox, str):
            try:
                parsed_bbox = _parse(raw_bbox.encode("utf-8"))
            except ValueError:
                issues.append(f"{label}: pdf_bbox bbox_json is not valid JSON")
        elif isinstance(raw_bbox, list):
            parsed_bbox = raw_bbox
        else:
            issues.append(f"{label}: pdf_bbox requires bbox_json as '[x0, y0, x1, y1]' JSON string or 4-number list")

        if parsed_bbox is not None:
            if (
                not isinstance(parsed_bbox, list)
                or len(parsed_bbox) != 4
                or not all(_is_finite_number(coord) for coord in parsed_bbox)
            ):
                issues.append(f"{label}: pdf_bbox bbox_json must contain 4 finite numbers [x0, y0, x1, y1]")
            elif parsed_bbox[2] <= parsed_bbox[0] or parsed_bbox[3] <= parsed_bbox[1]:
                issues.append(f"{label}: pdf_bbox bbox_json requires x1 > x0 and y1 > y0")

    elif locator_kind == "metron_row_key":
        row_key = span.get("row_primary_key")
        if not _nonempty_str(row_key):
            issues.append(f"{label}: metron_row_key requires non-empty string row_primary_key")

    return effective_assertion_id, span_id, issues


def kg_bundle_errors(
    bundle: Any,
    *,
    files: Mapping[str, bytes] | None = None,
    sources: Mapping[str, bytes | str] | None = None,
) -> list[str]:
    if isinstance(bundle, bytes):
        try:
            bundle = _parse(bundle)
        except ValueError:
            return ["KG bundle is not valid JSON"]
    if not isinstance(bundle, dict):
        return ["KG bundle must be a JSON object"]

    issues: list[str] = []
    if "schema" in bundle and not _nonempty_str(bundle["schema"]):
        issues.append("schema must be a non-empty string")
    if "contract" in bundle and not _nonempty_str(bundle["contract"]):
        issues.append("contract must be a non-empty string")

    kb_id = bundle.get("kb_id")
    if not _nonempty_str(kb_id):
        issues.append("kb_id must be a non-empty string")

    custody_class = bundle.get("custody_class")
    if not isinstance(custody_class, str) or custody_class not in _CUSTODY_CLASSES:
        issues.append(f"custody_class {custody_class!r} must be one of {sorted(_CUSTODY_CLASSES)}")

    raw_entities = bundle.get("entities") if "entities" in bundle else bundle.get("kg_entities")
    if not isinstance(raw_entities, list):
        issues.append("entities must be a list")
        raw_entities = []

    entity_ids: set[str] = set()
    wiki_slugs: set[str] = set()
    for idx, ent in enumerate(raw_entities):
        elabel = f"entities[{idx}]"
        if not isinstance(ent, dict):
            issues.append(f"{elabel}: entity must be an object")
            continue
        eid = ent.get("entity_id")
        if not _nonempty_str(eid):
            issues.append(f"{elabel}: entity_id must be a non-empty string")
            continue
        if eid in entity_ids:
            issues.append(f"{elabel}: duplicate entity_id {eid!r}")
            continue
        entity_ids.add(eid)
        if not _nonempty_str(ent.get("canonical_name")):
            issues.append(f"{elabel} ({eid}): canonical_name must be a non-empty string")
        if "entity_kind" in ent and not _nonempty_str(ent["entity_kind"]):
            issues.append(f"{elabel} ({eid}): entity_kind must be a non-empty string")
        if "kb_id" in ent and _nonempty_str(kb_id) and ent["kb_id"] != kb_id:
            issues.append(f"{elabel} ({eid}): entity kb_id {ent['kb_id']!r} != bundle kb_id {kb_id!r}")
        if "wiki_slug" in ent and ent["wiki_slug"] is not None:
            slug = ent["wiki_slug"]
            if not _nonempty_str(slug):
                issues.append(f"{elabel} ({eid}): wiki_slug must be a non-empty string")
            elif slug in wiki_slugs:
                issues.append(f"{elabel} ({eid}): duplicate wiki_slug {slug!r}")
            else:
                wiki_slugs.add(slug)

    raw_assertions = bundle.get("assertions") if "assertions" in bundle else bundle.get("kg_assertions")
    if not isinstance(raw_assertions, list):
        issues.append("assertions must be a list")
        raw_assertions = []

    has_top_spans = "evidence_spans" in bundle or "kg_evidence_spans" in bundle
    raw_spans_obj = bundle.get("evidence_spans") if "evidence_spans" in bundle else bundle.get("kg_evidence_spans")
    raw_spans: list[Any]
    if has_top_spans:
        if not isinstance(raw_spans_obj, list):
            issues.append("evidence_spans must be a list")
            raw_spans = []
        else:
            raw_spans = raw_spans_obj
    else:
        raw_spans = []

    by_sha, by_path = _collect_kg_sources(bundle, files, sources)

    assertion_ids: set[str] = set()
    spans_by_assertion: dict[str, int] = {}
    seen_span_keys: set[tuple[str, str]] = set()
    has_inline_spans = False

    for idx, asrt in enumerate(raw_assertions):
        alabel = f"assertions[{idx}]"
        if not isinstance(asrt, dict):
            issues.append(f"{alabel}: assertion must be an object")
            continue
        aid = asrt.get("assertion_id")
        if not _nonempty_str(aid):
            issues.append(f"{alabel}: assertion_id must be a non-empty string")
            continue
        if aid in assertion_ids:
            issues.append(f"{alabel}: duplicate assertion_id {aid!r}")
            continue
        assertion_ids.add(aid)
        spans_by_assertion[aid] = 0
        alabel = f"assertion {aid!r}"

        subj = asrt.get("subject_id")
        if not _nonempty_str(subj):
            issues.append(f"{alabel}: subject_id must be a non-empty string")
        elif subj not in entity_ids:
            issues.append(f"{alabel}: subject_id {subj!r} is not declared in entities")

        if not _nonempty_str(asrt.get("predicate")):
            issues.append(f"{alabel}: predicate must be a non-empty string")

        obj_id = asrt.get("object_entity_id")
        if obj_id is not None:
            if not _nonempty_str(obj_id):
                issues.append(f"{alabel}: object_entity_id must be a non-empty string when provided")
            elif obj_id not in entity_ids:
                issues.append(f"{alabel}: object_entity_id {obj_id!r} is not declared in entities")

        lit_num = asrt.get("literal_num")
        lit_text = asrt.get("literal_text")
        if obj_id is None and lit_num is None and lit_text is None:
            issues.append(f"{alabel}: must specify at least one of object_entity_id, literal_num, or literal_text")

        if lit_num is not None:
            if not _is_finite_number(lit_num):
                issues.append(f"{alabel}: literal_num must be a finite number")
            if not _nonempty_str(asrt.get("unit_ucum")):
                issues.append(f"{alabel}: unit_ucum is required when literal_num is non-null")

        ci_lower = asrt.get("ci_lower")
        ci_upper = asrt.get("ci_upper")
        if ci_lower is not None and not _is_finite_number(ci_lower):
            issues.append(f"{alabel}: ci_lower must be a finite number")
        if ci_upper is not None and not _is_finite_number(ci_upper):
            issues.append(f"{alabel}: ci_upper must be a finite number")
        if _is_finite_number(ci_lower) and _is_finite_number(ci_upper) and ci_lower > ci_upper:
            issues.append(f"{alabel}: ci_lower ({ci_lower}) must be <= ci_upper ({ci_upper})")

        stance = asrt.get("stance")
        if not isinstance(stance, str) or stance not in _KG_STANCES:
            issues.append(f"{alabel}: stance {stance!r} must be one of {sorted(_KG_STANCES)}")

        derivation = asrt.get("derivation_kind")
        if not isinstance(derivation, str) or derivation not in _KG_DERIVATION_KINDS:
            issues.append(f"{alabel}: derivation_kind {derivation!r} must be one of {sorted(_KG_DERIVATION_KINDS)}")
        else:
            receipt_id = asrt.get("logos_receipt_id")
            if derivation == "LOGOS_INFERRED":
                if not _nonempty_str(receipt_id):
                    issues.append(f"{alabel}: LOGOS_INFERRED assertion requires non-empty logos_receipt_id")
            elif receipt_id is not None:
                issues.append(f"{alabel}: logos_receipt_id is only allowed when derivation_kind is 'LOGOS_INFERRED'")

        if "origin_cluster_id" in asrt and asrt["origin_cluster_id"] is not None and not _nonempty_str(asrt["origin_cluster_id"]):
            issues.append(f"{alabel}: origin_cluster_id must be a non-empty string")

        nested_spans = (
            asrt.get("evidence_spans")
            if "evidence_spans" in asrt
            else asrt.get("kg_evidence_spans")
        )
        if nested_spans is not None:
            has_inline_spans = True
            if not isinstance(nested_spans, list):
                issues.append(f"{alabel}: nested evidence_spans must be a list")
            else:
                for sidx, sp in enumerate(nested_spans):
                    eff_aid, sid, sp_issues = _validate_kg_span(
                        sp,
                        f"{alabel}.evidence_spans[{sidx}]",
                        expected_assertion_id=aid,
                        by_sha=by_sha,
                        by_path=by_path,
                    )
                    issues.extend(sp_issues)
                    if eff_aid is not None and sid is not None:
                        key = (eff_aid, sid)
                        if key in seen_span_keys:
                            issues.append(f"{alabel}: duplicate span_id {sid!r}")
                        else:
                            seen_span_keys.add(key)
                            spans_by_assertion[eff_aid] = spans_by_assertion.get(eff_aid, 0) + 1

    if not has_top_spans and not has_inline_spans:
        issues.append("evidence_spans must be provided")

    for sidx, sp in enumerate(raw_spans):
        eff_aid, sid, sp_issues = _validate_kg_span(
            sp,
            f"evidence_spans[{sidx}]",
            expected_assertion_id=None,
            by_sha=by_sha,
            by_path=by_path,
        )
        issues.extend(sp_issues)
        if eff_aid is None:
            continue
        if eff_aid not in assertion_ids:
            issues.append(f"evidence_spans[{sidx}]: references unknown assertion_id {eff_aid!r}")
            continue
        if sid is not None:
            key = (eff_aid, sid)
            if key in seen_span_keys:
                issues.append(f"evidence_spans[{sidx}]: duplicate (assertion_id, span_id) {key!r}")
            else:
                seen_span_keys.add(key)
                spans_by_assertion[eff_aid] = spans_by_assertion.get(eff_aid, 0) + 1

    for aid in sorted(assertion_ids):
        if spans_by_assertion.get(aid, 0) < 1:
            issues.append(f"assertion {aid!r}: must have at least 1 kg_evidence_spans entry")

    return issues


def _parse_yaml_scalar(raw: str) -> Any:
    text = raw.strip()
    if text == "" or text in ("null", "~"):
        return None
    if text == "true":
        return True
    if text == "false":
        return False
    if (text.startswith('"') and text.endswith('"')) or (text.startswith("'") and text.endswith("'")):
        if len(text) < 2:
            raise ValueError("unclosed quoted string")
        if text[0] == '"':
            try:
                return json.loads(text)
            except ValueError:
                return text[1:-1]
        return text[1:-1].replace("''", "'")
    if text.startswith("[") and text.endswith("]"):
        return _parse_yaml_inline_list(text)
    if re.fullmatch(r"-?\d+", text):
        return int(text)
    if re.fullmatch(r"-?\d+\.\d+", text):
        return float(text)
    return text


def _parse_yaml_inline_list(raw: str) -> list[Any]:
    inner = raw[1:-1].strip()
    if not inner:
        return []
    items: list[str] = []
    buf: list[str] = []
    quote: str | None = None
    escaped = False
    for ch in inner:
        if escaped:
            buf.append(ch)
            escaped = False
            continue
        if ch == "\\" and quote == '"':
            buf.append(ch)
            escaped = True
            continue
        if quote is not None:
            buf.append(ch)
            if ch == quote:
                quote = None
            continue
        if ch in ('"', "'"):
            quote = ch
            buf.append(ch)
        elif ch == ",":
            items.append("".join(buf))
            buf = []
        else:
            buf.append(ch)
    if quote is not None:
        raise ValueError("unclosed quote in inline YAML list")
    items.append("".join(buf))
    return [_parse_yaml_scalar(item) for item in items]


def _parse_frontmatter(text: str) -> tuple[dict[str, Any] | None, str, list[str]]:
    normalized = text.replace("\r\n", "\n").replace("\r", "\n")
    if normalized.startswith("\ufeff"):
        normalized = normalized[1:]
    lines = normalized.split("\n")
    if not lines or lines[0].rstrip() != "---":
        return None, normalized, ["missing YAML frontmatter opening '---'"]

    end_idx: int | None = None
    for idx in range(1, len(lines)):
        if lines[idx].rstrip() == "---":
            end_idx = idx
            break
    if end_idx is None:
        return None, normalized, ["unclosed YAML frontmatter (missing closing '---')"]

    fm_lines = lines[1:end_idx]
    body = "\n".join(lines[end_idx + 1 :])
    data: dict[str, Any] = {}
    issues: list[str] = []
    active_list_key: str | None = None

    for lno, raw_line in enumerate(fm_lines, start=2):
        stripped = raw_line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        if stripped.startswith("- "):
            if active_list_key is None:
                issues.append(f"frontmatter line {lno}: unexpected list item without parent key")
                continue
            item_val = stripped[2:].strip()
            try:
                parsed_item = _parse_yaml_scalar(item_val)
            except ValueError as exc:
                issues.append(f"frontmatter line {lno}: {exc}")
                continue
            target_list = data.get(active_list_key)
            if isinstance(target_list, list):
                target_list.append(parsed_item)
            continue

        if ":" not in raw_line:
            issues.append(f"frontmatter line {lno}: expected 'key: value'")
            active_list_key = None
            continue
        key, _, rest = raw_line.partition(":")
        key = key.strip()
        if not key or any(c.isspace() for c in key):
            issues.append(f"frontmatter line {lno}: invalid key {key!r}")
            active_list_key = None
            continue
        if key in data:
            issues.append(f"frontmatter line {lno}: duplicate key {key!r}")
            active_list_key = None
            continue
        val_str = rest.strip()
        if val_str == "":
            data[key] = []
            active_list_key = key
        else:
            active_list_key = None
            try:
                data[key] = _parse_yaml_scalar(val_str)
            except ValueError as exc:
                issues.append(f"frontmatter line {lno}: {exc}")

    return data, body, issues


@dataclass(frozen=True)
class _ManagedBlock:
    index: int
    section: str | None
    declared_sha256: str | None
    body_exact: str
    body_trimmed: str
    body_raw: str
    start_line: int


def _parse_managed_attrs(attr_str: str) -> tuple[dict[str, str], list[str]]:
    attrs: dict[str, str] = {}
    issues: list[str] = []
    pos = 0
    text = attr_str.strip()
    while pos < len(text):
        while pos < len(text) and text[pos].isspace():
            pos += 1
        if pos >= len(text):
            break
        match = _MANAGED_ATTR_RE.match(text, pos)
        if match is None:
            issues.append(f"malformed managed-block attributes near {text[pos:]!r}")
            break
        key = match.group(1)
        val = match.group(2) if match.group(2) is not None else (match.group(3) if match.group(3) is not None else match.group(4))
        attrs[key] = val
        pos = match.end()
    return attrs, issues


def _extract_managed_blocks(body: str) -> tuple[list[_ManagedBlock], list[str]]:
    lines = body.split("\n")
    blocks: list[_ManagedBlock] = []
    issues: list[str] = []
    open_block: tuple[int, dict[str, str], int] | None = None
    buf: list[str] = []

    for lno, line in enumerate(lines, start=1):
        stripped = line.strip()
        start_match = _MANAGED_START_RE.fullmatch(stripped)
        end_match = _MANAGED_END_RE.fullmatch(stripped)
        if start_match is not None:
            if open_block is not None:
                issues.append(f"line {lno}: nested noesis:managed:start inside unclosed managed block from line {open_block[2]}")
                continue
            attr_text = start_match.group(1) or ""
            attrs, attr_issues = _parse_managed_attrs(attr_text)
            issues.extend(f"line {lno}: {msg}" for msg in attr_issues)
            open_block = (len(blocks), attrs, lno)
            buf = []
        elif end_match is not None:
            if open_block is None:
                issues.append(f"line {lno}: unexpected noesis:managed:end without matching start")
                continue
            bidx, attrs, start_line = open_block
            inner_trimmed = "\n".join(buf)
            inner_exact = inner_trimmed + ("\n" if buf else "")
            inner_raw = "\n" + inner_exact
            declared = attrs.get("sha256")
            if declared is not None:
                if not _is_hex64(declared):
                    issues.append(f"managed block #{bidx} (line {start_line}): invalid sha256 attribute {declared!r}")
                else:
                    candidates = {
                        sha256_hex(inner_trimmed.encode("utf-8")),
                        sha256_hex(inner_exact.encode("utf-8")),
                        sha256_hex(inner_raw.encode("utf-8")),
                    }
                    if declared not in candidates:
                        issues.append(
                            f"managed block #{bidx} (line {start_line}): body SHA-256 mismatch (declared {declared})"
                        )
            blocks.append(
                _ManagedBlock(
                    index=bidx,
                    section=attrs.get("section"),
                    declared_sha256=declared,
                    body_exact=inner_exact,
                    body_trimmed=inner_trimmed,
                    body_raw=inner_raw,
                    start_line=start_line,
                )
            )
            open_block = None
            buf = []
        elif "noesis:managed:" in line:
            issues.append(f"line {lno}: malformed noesis:managed marker")
            if open_block is not None:
                buf.append(line)
        elif open_block is not None:
            buf.append(line)

    if open_block is not None:
        issues.append(f"line {open_block[2]}: unclosed noesis:managed:start block")

    return blocks, issues


def _parse_evidence_fence(lines: list[str], expected_kb_id: str | None) -> tuple[set[str], list[str]]:
    raw_text = "\n".join(lines).strip()
    if not raw_text:
        return set(), ["empty noesis-evidence block"]

    parsed: dict[str, Any] = {}
    issues: list[str] = []
    if raw_text.startswith("{"):
        try:
            obj = _parse(raw_text.encode("utf-8"))
        except ValueError:
            return set(), ["noesis-evidence JSON block is invalid"]
        if not isinstance(obj, dict):
            return set(), ["noesis-evidence JSON block must be an object"]
        parsed = obj
    else:
        for line in lines:
            stripped = line.strip()
            if not stripped or stripped.startswith("#"):
                continue
            if ":" not in line:
                issues.append(f"malformed noesis-evidence line {stripped!r}")
                continue
            k, _, v = line.partition(":")
            key = k.strip()
            if not key:
                issues.append(f"malformed noesis-evidence line {stripped!r}")
                continue
            try:
                parsed[key] = _parse_yaml_scalar(v.strip())
            except ValueError:
                parsed[key] = v.strip()

    ev_kb = parsed.get("kb_id")
    if not _nonempty_str(ev_kb):
        issues.append("noesis-evidence block missing kb_id")
    elif expected_kb_id is not None and ev_kb != expected_kb_id:
        issues.append(f"noesis-evidence kb_id {ev_kb!r} != page kb_id {expected_kb_id!r}")

    has_claim_text = any(_nonempty_str(parsed.get(k)) for k in ("claim", "quote", "statement", "excerpt"))
    if not has_claim_text:
        issues.append("noesis-evidence block missing claim/quote text")

    for sha_key in ("quote_sha256", "artifact_sha256"):
        if sha_key in parsed and parsed[sha_key] is not None and not _is_hex64(parsed[sha_key]):
            issues.append(f"noesis-evidence block has invalid {sha_key}")

    ids: set[str] = set()
    for id_key in ("assertion_id", "evidence_id", "claim_id", "span_id", "logos_receipt_id"):
        val = parsed.get(id_key)
        if _nonempty_str(val):
            ids.add(val.strip())
    for list_key in ("assertion_ids", "evidence_ids"):
        val = parsed.get(list_key)
        if isinstance(val, list):
            for item in val:
                if _nonempty_str(item):
                    ids.add(item.strip())

    if not ids and not _is_hex64(parsed.get("quote_sha256")):
        issues.append("noesis-evidence block missing assertion_id or evidence reference")

    return ids, issues


def _token_present(text: str, token: str) -> bool:
    escaped = re.escape(token)
    return re.search(rf"(?:^|[^A-Za-z0-9_-]){escaped}(?:$|[^A-Za-z0-9_-])", text) is not None


def _check_managed_citations(block: _ManagedBlock, page_label: str, kb_id: str | None) -> list[str]:
    issues: list[str] = []
    sec = block.section.lower() if isinstance(block.section, str) else None
    if sec in _NON_FACT_SECTIONS:
        in_facts = False
    elif sec in _FACT_SECTIONS:
        in_facts = True
    else:
        in_facts = True

    items: list[tuple[str, Any, int, bool]] = []
    lines = block.body_trimmed.split("\n")
    idx = 0
    while idx < len(lines):
        line = lines[idx]
        stripped = line.strip()
        if not stripped or (stripped.startswith("<!--") and stripped.endswith("-->")):
            idx += 1
            continue

        fence_match = _FENCE_OPEN_RE.match(stripped)
        if fence_match is not None:
            fence_marker = fence_match.group(1)
            fence_char = fence_marker[0]
            fence_len = len(fence_marker)
            fence_lang = fence_match.group(2).lower()
            fence_start_line = block.start_line + idx + 1
            idx += 1
            fence_body: list[str] = []
            closed = False
            while idx < len(lines):
                cand = lines[idx].strip()
                if len(cand) >= fence_len and set(cand) == {fence_char}:
                    closed = True
                    idx += 1
                    break
                fence_body.append(lines[idx])
                idx += 1
            if not closed:
                issues.append(f"{page_label} (line {fence_start_line}): unclosed fenced code block")
            elif fence_lang == "noesis-evidence":
                ev_ids, ev_issues = _parse_evidence_fence(fence_body, kb_id)
                if ev_issues:
                    issues.extend(f"{page_label} (line {fence_start_line}): {msg}" for msg in ev_issues)
                else:
                    items.append(("evidence", ev_ids, fence_start_line, in_facts))
            else:
                items.append(("other_fence", fence_lang, fence_start_line, in_facts))
            continue

        heading_match = _HEADING_RE.match(stripped)
        if heading_match is not None:
            heading_text = heading_match.group(2)
            is_fact_h = _FACT_HEADING_RE.search(heading_text) is not None
            is_non_fact_h = _NON_FACT_HEADING_RE.search(heading_text) is not None
            if is_fact_h:
                in_facts = True
            elif is_non_fact_h:
                in_facts = False
            items.append(("heading", heading_text, block.start_line + idx + 1, in_facts))
            idx += 1
            continue

        bullet_match = _BULLET_RE.match(line)
        if bullet_match is not None:
            claim_line = block.start_line + idx + 1
            parts = [bullet_match.group(1).strip()]
            idx += 1
            while idx < len(lines):
                nxt = lines[idx]
                nxt_stripped = nxt.strip()
                if (
                    not nxt_stripped
                    or _BULLET_RE.match(nxt) is not None
                    or _HEADING_RE.match(nxt_stripped) is not None
                    or _FENCE_OPEN_RE.match(nxt_stripped) is not None
                ):
                    break
                parts.append(nxt_stripped)
                idx += 1
            items.append(("claim", " ".join(parts), claim_line, in_facts))
            continue

        # Markdown table lines: skip separator/header syntax, skip pure structural dividers
        if stripped.startswith("|") or re.fullmatch(r"[-*_]{3,}", stripped):
            idx += 1
            continue

        # Prose paragraph inside managed block
        para_line = block.start_line + idx + 1
        para_parts = [stripped]
        idx += 1
        while idx < len(lines):
            nxt = lines[idx]
            nxt_stripped = nxt.strip()
            if (
                not nxt_stripped
                or _BULLET_RE.match(nxt) is not None
                or _HEADING_RE.match(nxt_stripped) is not None
                or _FENCE_OPEN_RE.match(nxt_stripped) is not None
                or nxt_stripped.startswith("|")
            ):
                break
            para_parts.append(nxt_stripped)
            idx += 1
        items.append(("claim", " ".join(para_parts), para_line, in_facts))

    all_evidence_ids: set[str] = set()
    evidence_ids_by_pos: dict[int, set[str]] = {}
    for pos, (kind, payload, _, _) in enumerate(items):
        if kind == "evidence":
            all_evidence_ids.update(payload)
            evidence_ids_by_pos[pos] = set(payload)

    # Evidence blocks explicitly referenced by ID on some claim cannot be silently
    # reused by adjacency to cover an unrelated uncited claim inserted above them.
    bound_evidence_positions: set[int] = set()
    explicitly_cited_claims: set[int] = set()
    for pos, (kind, payload, _, item_in_facts) in enumerate(items):
        if kind != "claim" or not item_in_facts:
            continue
        claim_text = str(payload)
        matched_ids = {eid for eid in all_evidence_ids if _token_present(claim_text, eid)}
        if matched_ids:
            explicitly_cited_claims.add(pos)
            for ev_pos, ev_ids in evidence_ids_by_pos.items():
                if ev_ids & matched_ids:
                    bound_evidence_positions.add(ev_pos)

    for pos, (kind, payload, line_no, item_in_facts) in enumerate(items):
        if kind != "claim" or not item_in_facts:
            continue
        claim_text = str(payload)
        if _EXPLICIT_EPISTEMIC_STATUS_RE.search(claim_text) is not None:
            continue
        if pos in explicitly_cited_claims:
            continue
        if (
            pos + 1 < len(items)
            and items[pos + 1][0] == "evidence"
            and (pos + 1) not in bound_evidence_positions
        ):
            continue
        snippet = claim_text if len(claim_text) <= 80 else claim_text[:77] + "..."
        issues.append(
            f"{page_label} (line {line_no}): uncited claim in managed facts section ({snippet!r})"
        )

    return issues


def _extract_wikilinks(text: str) -> list[str]:
    targets: list[str] = []
    in_fence = False
    fence_char = ""
    fence_len = 0
    for line in text.split("\n"):
        stripped = line.strip()
        if not in_fence:
            fm = _FENCE_OPEN_RE.match(stripped)
            if fm is not None:
                in_fence = True
                fence_char = fm.group(1)[0]
                fence_len = len(fm.group(1))
                continue
        else:
            if len(stripped) >= fence_len and set(stripped) == {fence_char}:
                in_fence = False
            continue
        scrubbed = _INLINE_CODE_RE.sub("", line)
        for match in _WIKILINK_RE.finditer(scrubbed):
            raw_target = match.group(1)
            target = raw_target.split("|", 1)[0].split("#", 1)[0].strip()
            targets.append(target)
    return targets


def _extract_h1_title(body: str) -> str | None:
    in_fence = False
    fence_char = ""
    fence_len = 0
    for line in body.split("\n"):
        stripped = line.strip()
        if not in_fence:
            fm = _FENCE_OPEN_RE.match(stripped)
            if fm is not None:
                in_fence = True
                fence_char = fm.group(1)[0]
                fence_len = len(fm.group(1))
                continue
        else:
            if len(stripped) >= fence_len and set(stripped) == {fence_char}:
                in_fence = False
            continue
        if stripped.startswith("# ") and not stripped.startswith("## "):
            title = stripped[2:].strip().rstrip("#").strip()
            if title:
                return title
    return None


def _normalize_wiki_prefix(wiki_dir: str | None) -> str:
    if not wiki_dir:
        return ""
    cleaned = wiki_dir.strip("/")
    return f"{cleaned}/" if cleaned else ""


def _load_kb_toml_meta(files: Mapping[str, bytes], prefix: str) -> tuple[dict[str, Any], list[str]]:
    candidates = [f"{prefix}kb.toml", "kb.toml"] if prefix else ["kb.toml"]
    for cand in candidates:
        raw = files.get(cand)
        if raw is None:
            continue
        try:
            doc = tomllib.loads(raw.decode("utf-8"))
        except (UnicodeError, tomllib.TOMLDecodeError):
            return {}, [f"{cand}: invalid TOML"]
        meta: dict[str, Any] = {}
        if isinstance(doc.get("kb_id"), str):
            meta["kb_id"] = doc["kb_id"]
        if isinstance(doc.get("custody_class"), str):
            meta["custody_class"] = doc["custody_class"]
        policy = doc.get("policy")
        if isinstance(policy, dict) and "allow_public_garden_export" in policy:
            meta["allow_public_garden_export"] = policy["allow_public_garden_export"]
        return meta, []
    return {}, []


def _extract_inline_wiki_payload(
    payload: Mapping[str, Any],
) -> tuple[dict[str, bytes], dict[str, Any] | None, list[str]]:
    issues: list[str] = []
    md_files: dict[str, bytes] = {}
    manifest: dict[str, Any] | None = None

    raw_manifest = payload.get("manifest")
    if raw_manifest is not None:
        if not isinstance(raw_manifest, dict):
            issues.append("wiki bundle manifest must be an object")
        else:
            manifest = dict(raw_manifest)
    else:
        meta_keys = ("kb_id", "kb_snapshot_sha256", "custody_class", "allow_public_garden_export", "allow_garden_export", "pages", "aliases")
        extracted = {k: payload[k] for k in meta_keys if k in payload}
        if extracted:
            manifest = extracted

    raw_files = payload.get("files")
    if isinstance(raw_files, Mapping):
        for path, content in raw_files.items():
            if not isinstance(path, str) or not path:
                issues.append("wiki bundle files keys must be non-empty strings")
                continue
            if path.endswith(".md"):
                if isinstance(content, bytes):
                    md_files[path] = content
                elif isinstance(content, str):
                    md_files[path] = content.encode("utf-8")
                else:
                    issues.append(f"{path}: wiki file content must be a string or bytes")
            elif PurePosixPath(path).name in _WIKI_MANIFEST_NAMES and manifest is None:
                raw_bytes = content if isinstance(content, bytes) else (content.encode("utf-8") if isinstance(content, str) else None)
                if raw_bytes is not None:
                    try:
                        parsed_m = _parse(raw_bytes)
                    except ValueError:
                        issues.append(f"{path}: manifest is not valid JSON")
                    else:
                        if isinstance(parsed_m, dict):
                            manifest = parsed_m
                        else:
                            issues.append(f"{path}: manifest must be a JSON object")

    raw_pages = payload.get("pages")
    if isinstance(raw_pages, list):
        for idx, page in enumerate(raw_pages):
            if not isinstance(page, dict):
                continue
            content = page.get("content") if "content" in page else page.get("markdown")
            if content is None:
                continue
            ppath = page.get("path") or (f"{page['title']}.md" if _nonempty_str(page.get("title")) else f"page_{idx}.md")
            if not isinstance(ppath, str):
                issues.append(f"pages[{idx}]: path must be a string")
                continue
            if isinstance(content, bytes):
                md_files[ppath] = content
            elif isinstance(content, str):
                md_files[ppath] = content.encode("utf-8")
            else:
                issues.append(f"pages[{idx}]: content must be a string or bytes")

    return md_files, manifest, issues


def wiki_bundle_errors(
    source: Any,
    *,
    wiki_dir: str | None = None,
    manifest_path: str | None = None,
    custody_class: str | None = None,
    allow_public_garden_export: bool | None = None,
    kb_id: str | None = None,
    require_manifest: bool = False,
    check_wikilinks: bool | None = None,
) -> list[str]:
    if isinstance(source, bytes):
        try:
            source = _parse(source)
        except ValueError:
            return ["wiki bundle is not valid JSON"]
    if not isinstance(source, Mapping):
        return ["wiki bundle must be a mapping of files or inline wiki bundle object"]

    issues: list[str] = []
    prefix = _normalize_wiki_prefix(wiki_dir)
    md_files: dict[str, bytes] = {}
    manifest: dict[str, Any] | None = None
    manifest_label = "manifest.json"
    kb_toml_meta: dict[str, Any] = {}

    is_files_mapping = all(isinstance(k, str) and isinstance(v, bytes) for k, v in source.items()) and bool(source)
    if is_files_mapping:
        files_map: Mapping[str, bytes] = source
        kb_toml_meta, toml_issues = _load_kb_toml_meta(files_map, prefix)
        issues.extend(toml_issues)

        for path, raw in sorted(files_map.items()):
            if prefix and not path.startswith(prefix):
                continue
            if path.endswith(".md"):
                md_files[path] = raw

        if manifest_path is not None:
            if manifest_path not in files_map:
                issues.append(f"{manifest_path}: required wiki manifest is missing")
            else:
                manifest_label = manifest_path
                try:
                    parsed_m = _parse(files_map[manifest_path])
                except ValueError:
                    issues.append(f"{manifest_path}: wiki manifest is not valid JSON")
                else:
                    if not isinstance(parsed_m, dict):
                        issues.append(f"{manifest_path}: wiki manifest must be a JSON object")
                    else:
                        manifest = parsed_m
        else:
            cand_manifests = (
                [f"{prefix}{name}" for name in _WIKI_MANIFEST_NAMES]
                if prefix
                else [*_WIKI_MANIFEST_NAMES, *(f"wiki/{name}" for name in _WIKI_MANIFEST_NAMES)]
            )
            for cand in cand_manifests:
                if cand in files_map:
                    manifest_label = cand
                    try:
                        parsed_m = _parse(files_map[cand])
                    except ValueError:
                        issues.append(f"{cand}: wiki manifest is not valid JSON")
                    else:
                        if not isinstance(parsed_m, dict):
                            issues.append(f"{cand}: wiki manifest must be a JSON object")
                        else:
                            manifest = parsed_m
                    break
    else:
        md_files, manifest, inline_issues = _extract_inline_wiki_payload(source)
        issues.extend(inline_issues)
        manifest_label = "wiki_bundle"

    if require_manifest and manifest is None:
        issues.append("wiki manifest is required but missing")

    if not md_files:
        return [*issues, "no compiled Markdown wiki pages found"]

    # Validate manifest metadata and gather declared targets
    known_targets: set[str] = set()
    effective_custody: str | None = custody_class
    effective_allow_garden: bool | None = allow_public_garden_export
    effective_kb_id: str | None = kb_id
    manifest_snapshot_sha: str | None = None

    if "custody_class" in kb_toml_meta and effective_custody is None:
        effective_custody = kb_toml_meta["custody_class"]
    if "allow_public_garden_export" in kb_toml_meta and effective_allow_garden is None:
        if type(kb_toml_meta["allow_public_garden_export"]) is bool:
            effective_allow_garden = kb_toml_meta["allow_public_garden_export"]
        else:
            issues.append("kb.toml: allow_public_garden_export must be a boolean")
    if "kb_id" in kb_toml_meta and effective_kb_id is None:
        effective_kb_id = kb_toml_meta["kb_id"]

    if manifest is not None:
        if "schema" in manifest and not _nonempty_str(manifest["schema"]):
            issues.append(f"{manifest_label}: schema must be a non-empty string")
        m_kb = manifest.get("kb_id")
        if m_kb is not None:
            if not _nonempty_str(m_kb):
                issues.append(f"{manifest_label}: kb_id must be a non-empty string")
            elif effective_kb_id is not None and m_kb != effective_kb_id:
                issues.append(f"{manifest_label}: kb_id {m_kb!r} does not match expected {effective_kb_id!r}")
            else:
                effective_kb_id = m_kb

        m_snap = manifest.get("kb_snapshot_sha256")
        if m_snap is not None:
            if not _is_hex64(m_snap):
                issues.append(f"{manifest_label}: kb_snapshot_sha256 must be a 64-char lowercase hex SHA-256")
            else:
                manifest_snapshot_sha = m_snap

        m_custody = manifest.get("custody_class")
        if m_custody is not None:
            if not isinstance(m_custody, str) or m_custody not in _CUSTODY_CLASSES:
                issues.append(f"{manifest_label}: custody_class {m_custody!r} must be one of {sorted(_CUSTODY_CLASSES)}")
            else:
                if effective_custody is not None and m_custody != effective_custody:
                    issues.append(f"{manifest_label}: custody_class {m_custody!r} conflicts with {effective_custody!r}")
                else:
                    effective_custody = m_custody

        for garden_key in ("allow_public_garden_export", "allow_garden_export"):
            if garden_key in manifest:
                gval = manifest[garden_key]
                if type(gval) is not bool:
                    issues.append(f"{manifest_label}: {garden_key} must be a boolean")
                else:
                    if effective_allow_garden is None:
                        effective_allow_garden = gval
                    elif gval is False:
                        effective_allow_garden = False

        if effective_custody in _RESTRICTED_CUSTODY_CLASSES and effective_allow_garden is True:
            issues.append(
                f"{manifest_label}: custody_class {effective_custody!r} cannot set allow_public_garden_export=true"
            )

        raw_m_pages = manifest.get("pages")
        if raw_m_pages is not None:
            if isinstance(raw_m_pages, list):
                for pidx, entry in enumerate(raw_m_pages):
                    if isinstance(entry, str) and entry.strip():
                        known_targets.add(entry.strip())
                        if entry.endswith(".md"):
                            known_targets.add(PurePosixPath(entry).stem)
                    elif isinstance(entry, dict):
                        for tkey in ("title", "wiki_slug", "canonical_name"):
                            tval = entry.get(tkey)
                            if _nonempty_str(tval):
                                known_targets.add(tval.strip())
                        p_aliases = entry.get("aliases")
                        if isinstance(p_aliases, list):
                            for al in p_aliases:
                                if _nonempty_str(al):
                                    known_targets.add(al.strip())
                        epath = entry.get("path")
                        if isinstance(epath, str) and epath:
                            known_targets.add(PurePosixPath(epath).stem)
                            cand_path = epath if epath in md_files else (f"{prefix}{epath}" if f"{prefix}{epath}" in md_files else None)
                            if cand_path is None:
                                issues.append(f"{manifest_label}: declared page {epath!r} is missing")
                            elif "sha256" in entry:
                                exp_sha = entry["sha256"]
                                if not _is_hex64(exp_sha):
                                    issues.append(f"{manifest_label}: pages[{pidx}] has invalid sha256")
                                elif sha256_hex(md_files[cand_path]) != exp_sha:
                                    issues.append(f"{cand_path}: page SHA-256 does not match manifest")
                    else:
                        issues.append(f"{manifest_label}: pages[{pidx}] must be a string or object")
            elif isinstance(raw_m_pages, dict):
                for epath, meta in raw_m_pages.items():
                    if not isinstance(epath, str) or not epath:
                        continue
                    known_targets.add(PurePosixPath(epath).stem)
                    cand_path = epath if epath in md_files else (f"{prefix}{epath}" if f"{prefix}{epath}" in md_files else None)
                    if cand_path is None:
                        issues.append(f"{manifest_label}: declared page {epath!r} is missing")
                    if isinstance(meta, dict):
                        for tkey in ("title", "wiki_slug", "canonical_name"):
                            if _nonempty_str(meta.get(tkey)):
                                known_targets.add(meta[tkey].strip())
                        if isinstance(meta.get("aliases"), list):
                            for al in meta["aliases"]:
                                if _nonempty_str(al):
                                    known_targets.add(al.strip())
                        if cand_path is not None and "sha256" in meta:
                            if not _is_hex64(meta["sha256"]):
                                issues.append(f"{manifest_label}: page {epath!r} has invalid sha256")
                            elif sha256_hex(md_files[cand_path]) != meta["sha256"]:
                                issues.append(f"{cand_path}: page SHA-256 does not match manifest")
            else:
                issues.append(f"{manifest_label}: pages must be a list or object")

        raw_m_aliases = manifest.get("aliases")
        if isinstance(raw_m_aliases, dict):
            for k, v in raw_m_aliases.items():
                if _nonempty_str(k):
                    known_targets.add(k.strip())
                if _nonempty_str(v):
                    known_targets.add(v.strip())
        elif isinstance(raw_m_aliases, list):
            for item in raw_m_aliases:
                if _nonempty_str(item):
                    known_targets.add(item.strip())

    if effective_custody is not None and effective_custody not in _CUSTODY_CLASSES:
        issues.append(f"custody_class {effective_custody!r} must be one of {sorted(_CUSTODY_CLASSES)}")

    # Pass 1: parse all pages, validate frontmatter, custody, managed blocks & citations, collect targets
    parsed_pages: list[tuple[str, dict[str, Any], list[_ManagedBlock]]] = []
    seen_kb_ids: set[str] = set()
    has_index_page = False

    for path, raw in sorted(md_files.items()):
        try:
            text = raw.decode("utf-8")
        except UnicodeError:
            issues.append(f"{path}: wiki page is not valid UTF-8")
            continue

        fm, body, fm_issues = _parse_frontmatter(text)
        if fm_issues:
            issues.extend(f"{path}: {msg}" for msg in fm_issues)
        if fm is None:
            continue

        if fm.get("modulo_schema") != _WIKI_PAGE_SCHEMA:
            issues.append(f"{path}: frontmatter modulo_schema must be {_WIKI_PAGE_SCHEMA!r}")

        page_kb_id = fm.get("kb_id")
        if not _nonempty_str(page_kb_id):
            issues.append(f"{path}: frontmatter kb_id must be a non-empty string")
            page_kb_id = None
        else:
            seen_kb_ids.add(page_kb_id)
            if effective_kb_id is not None and page_kb_id != effective_kb_id:
                issues.append(f"{path}: frontmatter kb_id {page_kb_id!r} != expected {effective_kb_id!r}")

        page_snap = fm.get("kb_snapshot_sha256")
        if not _is_hex64(page_snap):
            issues.append(f"{path}: frontmatter kb_snapshot_sha256 must be a 64-char lowercase hex SHA-256")
        elif manifest_snapshot_sha is not None and page_snap != manifest_snapshot_sha:
            issues.append(f"{path}: frontmatter kb_snapshot_sha256 does not match manifest")

        page_custody = fm.get("custody_class")
        if page_custody is not None:
            if not isinstance(page_custody, str) or page_custody not in _CUSTODY_CLASSES:
                issues.append(f"{path}: frontmatter custody_class {page_custody!r} is not valid")
                page_custody = None

        page_allow_garden: bool | None = None
        for gkey in ("allow_public_garden_export", "allow_garden_export"):
            if gkey in fm:
                if type(fm[gkey]) is not bool:
                    issues.append(f"{path}: frontmatter {gkey} must be a boolean")
                else:
                    page_allow_garden = fm[gkey]

        visibility = fm.get("visibility")
        if not _nonempty_str(visibility):
            issues.append(f"{path}: frontmatter visibility must be a non-empty string")
            visibility = None

        garden_blocked = fm.get("public_garden_blocked")
        if "public_garden_blocked" in fm and type(garden_blocked) is not bool:
            issues.append(f"{path}: frontmatter public_garden_blocked must be a boolean")

        must_be_private = (
            effective_custody in _RESTRICTED_CUSTODY_CLASSES
            or page_custody in _RESTRICTED_CUSTODY_CLASSES
            or effective_allow_garden is False
            or page_allow_garden is False
        )
        if must_be_private:
            if visibility != "private_vault":
                issues.append(
                    f"{path}: restricted custody KB requires frontmatter visibility: private_vault (got {visibility!r})"
                )
            if garden_blocked is False:
                issues.append(
                    f"{path}: restricted custody KB cannot set public_garden_blocked: false"
                )
        elif visibility == "public_garden" and garden_blocked is True:
            issues.append(f"{path}: contradictory visibility 'public_garden' with public_garden_blocked: true")

        # Collect page identifiers for wikilink integrity
        stem = PurePosixPath(path).stem
        known_targets.add(stem)
        rel_no_ext = path[len(prefix) : -3] if prefix and path.startswith(prefix) else path[:-3]
        known_targets.add(rel_no_ext)
        h1 = _extract_h1_title(body)
        if h1:
            known_targets.add(h1)
        for tkey in ("title", "canonical_name", "wiki_slug"):
            tval = fm.get(tkey)
            if _nonempty_str(tval):
                known_targets.add(tval.strip())
        aliases = fm.get("aliases")
        if aliases is not None:
            if not isinstance(aliases, list) or any(not _nonempty_str(a) for a in aliases):
                issues.append(f"{path}: frontmatter aliases must be a list of non-empty strings")
            else:
                for al in aliases:
                    known_targets.add(al.strip())

        if (
            stem.lower() in {"index", "readme", "moc"}
            or str(fm.get("page_kind") or fm.get("page_type") or "").lower() in {"index", "moc"}
            or (h1 is not None and ("— Index" in h1 or h1.lower().endswith("index")))
        ):
            has_index_page = True

        blocks, block_issues = _extract_managed_blocks(body)
        issues.extend(f"{path}: {msg}" for msg in block_issues)
        if not blocks and not block_issues:
            issues.append(f"{path}: compiled wiki page must contain at least one noesis:managed block")

        for blk in blocks:
            if isinstance(blk.section, str) and blk.section.lower() in {"index", "moc", "toc", "directory"}:
                has_index_page = True
            issues.extend(_check_managed_citations(blk, path, page_kb_id))

        parsed_pages.append((path, fm, blocks))

    if len(seen_kb_ids) > 1:
        issues.append(f"wiki bundle mixes multiple kb_id values: {sorted(seen_kb_ids)}")

    # Pass 2: verify [[Wiki Link]] integrity inside managed sections when manifest/index is present
    should_check_links = check_wikilinks if check_wikilinks is not None else (manifest is not None or has_index_page)
    if should_check_links:
        for path, _, blocks in parsed_pages:
            for blk in blocks:
                for target in _extract_wikilinks(blk.body_trimmed):
                    if not target:
                        issues.append(f"{path}: empty [[Wiki Link]] in managed block #{blk.index}")
                    elif target not in known_targets:
                        issues.append(
                            f"{path}: dangling internal wikilink [[{target}]] in managed block #{blk.index}"
                        )

    return issues


def _discover_kg_bundles(files: Mapping[str, bytes]) -> list[str]:
    found: list[str] = []
    for path in sorted(files):
        name = PurePosixPath(path).name
        if name in _KG_BUNDLE_FILENAMES or path.endswith(_KG_BUNDLE_SUFFIXES):
            found.append(path)
            continue
        if path.endswith(".json"):
            try:
                parsed = _parse(files[path])
            except ValueError:
                continue
            if isinstance(parsed, dict):
                schema = parsed.get("schema") or parsed.get("contract")
                if (
                    (isinstance(schema, str) and (schema.startswith("noesis.kg") or schema.startswith("noesis-kg")))
                    or ("kb_id" in parsed and ("assertions" in parsed or "kg_assertions" in parsed))
                ):
                    found.append(path)
    return found


def _discover_inline_wiki_bundle(files: Mapping[str, bytes]) -> str | None:
    for path in sorted(files):
        name = PurePosixPath(path).name
        if name in _WIKI_BUNDLE_FILENAMES or path.endswith(_WIKI_BUNDLE_SUFFIXES):
            return path
    return None


class NoesisBundleValidator:
    protocol_version = 1

    def __init__(self, command: Any = None):
        self.command = command

    def _validate_kg_bundle(self, files: Mapping[str, bytes], check: Check) -> CheckResult:
        params = check.parameters
        raw_targets = params.get("kg_bundles") if "kg_bundles" in params else params.get("bundles")
        single = params.get("kg_bundle") if "kg_bundle" in params else params.get("path")
        if raw_targets is not None and single is not None:
            return CheckResult(check.check_id, CheckStatus.ERROR, "invalid_kg_bundle_parameters")
        if single is not None:
            if not _nonempty_str(single):
                return CheckResult(check.check_id, CheckStatus.ERROR, "invalid_kg_bundle_parameters")
            targets = [single]
        elif raw_targets is not None:
            if not isinstance(raw_targets, list) or not raw_targets or any(not _nonempty_str(t) for t in raw_targets):
                return CheckResult(check.check_id, CheckStatus.ERROR, "invalid_kg_bundle_parameters")
            targets = list(raw_targets)
        else:
            targets = _discover_kg_bundles(files)

        if not targets:
            return CheckResult(check.check_id, CheckStatus.FAIL, "noesis_kg_bundle_missing", stderr="no KG bundle found")

        issues: list[str] = []
        for tpath in targets:
            if tpath not in files:
                issues.append(f"{tpath}: required KG bundle is missing")
                continue
            try:
                parsed = _parse(files[tpath])
            except ValueError:
                issues.append(f"{tpath}: not valid JSON")
                continue
            found = kg_bundle_errors(parsed, files=files)
            issues.extend(f"{tpath}: {msg}" for msg in found)

        if issues:
            return CheckResult(
                check.check_id,
                CheckStatus.FAIL,
                "noesis_kg_bundle_rejected",
                stderr="\n".join(issues[:_MAX_ERRORS]),
            )
        return CheckResult(
            check.check_id,
            CheckStatus.PASS,
            "noesis_kg_bundle_verified",
            stdout=f"{len(targets)} KG bundle(s) verified",
        )

    def _validate_wiki_bundle(self, files: Mapping[str, bytes], check: Check) -> CheckResult:
        params = check.parameters
        wiki_dir = params.get("wiki_dir")
        manifest_path = params.get("manifest_path") if "manifest_path" in params else params.get("manifest")
        wiki_bundle_path = params.get("wiki_bundle") if "wiki_bundle" in params else params.get("bundle")
        custody_class = params.get("custody_class")
        allow_garden = params.get("allow_public_garden_export")
        kb_id = params.get("kb_id")
        require_manifest = params.get("require_manifest", False)
        check_wikilinks = params.get("check_wikilinks")

        for opt_str in (wiki_dir, manifest_path, wiki_bundle_path, custody_class, kb_id):
            if opt_str is not None and not _nonempty_str(opt_str):
                return CheckResult(check.check_id, CheckStatus.ERROR, "invalid_wiki_bundle_parameters")
        for opt_bool in (allow_garden, check_wikilinks):
            if opt_bool is not None and type(opt_bool) is not bool:
                return CheckResult(check.check_id, CheckStatus.ERROR, "invalid_wiki_bundle_parameters")
        if type(require_manifest) is not bool:
            return CheckResult(check.check_id, CheckStatus.ERROR, "invalid_wiki_bundle_parameters")

        prefix = _normalize_wiki_prefix(wiki_dir)
        has_md = any(p.endswith(".md") and (not prefix or p.startswith(prefix)) for p in files)

        if wiki_bundle_path is not None:
            if wiki_bundle_path not in files:
                return CheckResult(
                    check.check_id,
                    CheckStatus.FAIL,
                    "noesis_wiki_bundle_missing",
                    stderr=f"{wiki_bundle_path}: required wiki bundle is missing",
                )
            try:
                target_source: Any = _parse(files[wiki_bundle_path])
            except ValueError:
                return CheckResult(
                    check.check_id,
                    CheckStatus.FAIL,
                    "noesis_wiki_bundle_rejected",
                    stderr=f"{wiki_bundle_path}: not valid JSON",
                )
        elif not has_md:
            inline_path = _discover_inline_wiki_bundle(files)
            if inline_path is None:
                return CheckResult(
                    check.check_id,
                    CheckStatus.FAIL,
                    "noesis_wiki_bundle_missing",
                    stderr="no compiled Markdown wiki pages found",
                )
            try:
                target_source = _parse(files[inline_path])
            except ValueError:
                return CheckResult(
                    check.check_id,
                    CheckStatus.FAIL,
                    "noesis_wiki_bundle_rejected",
                    stderr=f"{inline_path}: not valid JSON",
                )
        else:
            target_source = files

        issues = wiki_bundle_errors(
            target_source,
            wiki_dir=wiki_dir,
            manifest_path=manifest_path,
            custody_class=custody_class,
            allow_public_garden_export=allow_garden,
            kb_id=kb_id,
            require_manifest=require_manifest,
            check_wikilinks=check_wikilinks,
        )
        if issues:
            return CheckResult(
                check.check_id,
                CheckStatus.FAIL,
                "noesis_wiki_bundle_rejected",
                stderr="\n".join(issues[:_MAX_ERRORS]),
            )
        return CheckResult(
            check.check_id,
            CheckStatus.PASS,
            "noesis_wiki_bundle_verified",
            stdout="noesis wiki bundle verified",
        )

    async def validate(self, source: ValidationInput, check: Check) -> CheckResult:
        files = dict(source.files)
        params = check.parameters
        if check.validator == NOESIS_KG_BUNDLE or params.get("mode") == NOESIS_KG_BUNDLE:
            return self._validate_kg_bundle(files, check)
        if check.validator == NOESIS_WIKI_BUNDLE or params.get("mode") == NOESIS_WIKI_BUNDLE:
            return self._validate_wiki_bundle(files, check)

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
