"""Memoized Logos ``ProofGate`` validator (ADR-0021 / LOGOS-237).

Validates ``logos.receipt-v1`` and ``logos.arch_verdict-v1`` nodes in Praxis ``ProcessGraph`` DAGs:
1. **Deterministic Crash-Recovery Memoization:** persists verdicts in an atomic disk + in-memory
   content-addressed cache keyed strictly by ``(logos_image_sha256, solver_digest, spec_sha256)``.
   Resuming a crashed ``ProcessGraph`` with identical inputs hits the cache with ``0`` solver
   re-invocations (``cache_hit == True``, ``runner_invocations == 0``), while mutating any element
   of the 3-tuple invalidates cleanly.
2. **Fail-Closed Axiom, Vacuity & Drift Enforcement (`LOGOS-INV-02`):**
   - Rejects ``VACUOUS_SPEC_ERROR``, ``UNSOUND_AXIOM_ERROR``, ``REFUTED``, ``UNSAT``,
     ``UNKNOWN_OR_TIMEOUT``, and ``logos.arch_verdict-v1`` ``VIOLATION``.
   - Independently re-checks ``lean_axioms_used[]`` against the strict standard-axiom whitelist
     ``{"propext", "Classical.choice", "Quot.sound"}``, failing closed if any non-standard axiom
     or ``sorry`` appears even when the receipt claims ``PROVEN_UNBOUNDED``.
   - Enforces Stage 2 (``logos check-arch`` zero violations) and Stage 6 (``logos drift``
     ``bindings_sha256`` matching ``models/bindings.json`` SHA-256) via
     :func:`verify_swe_patch_logos_stages` and ``ProofGateValidator`` stage checks.
3. **Sub-2 KiB Spill-Safe Verdict Envelope:** guarantees every serialized verdict payload
   returned to agent context stays strictly ``< 2,048`` bytes, atomically spilling full
   witness/counterexample payloads to ``.praxis/artifacts/<sha256>.json`` with a compact pointer.
"""

from __future__ import annotations

from collections.abc import Awaitable, Callable, Mapping
from dataclasses import dataclass, field
import inspect
import json
from pathlib import Path, PurePosixPath
import re
from typing import Any

from praxis._shared import atomic_write, canonical_bytes, sha256_hex
from praxis.kernel.contracts import Check
from praxis.kernel.parsing import load_value
from praxis.validators.protocol import CheckResult, CheckStatus, ValidationInput

PROOF_GATE = "proof-gate"
LOGOS_RECEIPT_SCHEMA = "logos.receipt-v1"
LOGOS_ARCH_VERDICT_SCHEMA = "logos.arch_verdict-v1"
LOGOS_WITNESS_SCHEMA = "logos.witness-v1"
LOGOS_ENVELOPE_SCHEMA = "logos.envelope-v1"
PROOF_GATE_VERDICT_SCHEMA = "praxis.proof_gate_verdict-v1"
MAX_SUMMARY_BYTES = 2048

STANDARD_LEAN_AXIOMS = frozenset({
    "propext",
    "Classical.choice",
    "Quot.sound",
})

PASSING_VERDICTS = frozenset({
    "PROVEN_UNBOUNDED",
    "VERIFIED_BOUNDED",
    "OPTIMAL_SAT",
})

REJECTED_VERDICTS = frozenset({
    "REFUTED",
    "UNSAT",
    "VACUOUS_SPEC_ERROR",
    "UNSOUND_AXIOM_ERROR",
    "UNKNOWN_OR_TIMEOUT",
})

ALL_VERDICTS = PASSING_VERDICTS | REJECTED_VERDICTS

ARCH_PASSING_STATUSES = frozenset({"PASS", "OK", "CLEAN"})
ARCH_REJECTED_STATUSES = frozenset({"VIOLATION", "FAIL", "ERROR"})

_REJECTED_VERDICT_REASONS: Mapping[str, str] = {
    "VACUOUS_SPEC_ERROR": "proof_gate_vacuous_spec",
    "UNSOUND_AXIOM_ERROR": "proof_gate_unsound_axiom",
    "REFUTED": "proof_gate_refuted",
    "UNSAT": "proof_gate_unsat",
    "UNKNOWN_OR_TIMEOUT": "proof_gate_unknown_or_timeout",
}

_SHA256_RE = re.compile(r"^(?:sha256:)?([0-9a-f]{64})$")

_PARAMETERS = frozenset({
    "receipt_path",
    "arch_verdict_path",
    "spec_path",
    "bindings_path",
    "root",
    "logos_image_sha256",
    "solver_digest",
    "spec_sha256",
    "expected_bindings_sha256",
    "allow_bounded",
    "require_non_vacuous",
    "require_arch_verdict",
    "require_bindings_match",
    "swe_patch_stages",
    "allow_cache",
})

ProofGateRunner = Callable[
    [bytes, str],
    Mapping[str, Any] | Awaitable[Mapping[str, Any]],
]


@dataclass(frozen=True)
class _Config:
    receipt_path: str
    arch_verdict_path: str
    spec_path: str
    bindings_path: str
    root: str
    logos_image_sha256: str | None
    solver_digest: str | None
    spec_sha256: str | None
    expected_bindings_sha256: str | None
    allow_bounded: bool
    require_non_vacuous: bool
    require_arch_verdict: bool
    require_bindings_match: bool
    swe_patch_stages: bool
    allow_cache: bool


@dataclass(frozen=True)
class CachedProofVerdict:
    """Content-addressed ``ProofGate`` verdict cached by ``(logos_image_sha256, solver_digest, spec_sha256)``."""

    logos_image_sha256: str
    solver_digest: str
    spec_sha256: str
    cache_key: str
    status: CheckStatus
    reason: str
    verdict: str
    envelope: dict[str, Any]


@dataclass(frozen=True)
class SwePatchLogosStageResult:
    """Result of enforcing ADR-0016 / ADR-0021 Stage 2 (``check-arch``) and Stage 6 (``bindings.json`` drift)."""

    passed: bool
    stage2_arch_passed: bool
    stage6_drift_passed: bool
    reason: str
    violations_count: int
    bindings_sha256_expected: str | None
    bindings_sha256_actual: str | None
    errors: tuple[str, ...] = ()
    envelope: dict[str, Any] = field(default_factory=dict)


def _rel_posix(value: Any) -> str:
    if not isinstance(value, str) or not value or "\x00" in value:
        raise ValueError("invalid path")
    path = PurePosixPath(value)
    if path.is_absolute() or ".." in path.parts:
        raise ValueError("path outside workspace")
    return str(path)


def _join_root(root: str, rel: str) -> str:
    return f"{root.rstrip('/')}/{rel}" if root else rel


def normalize_sha256(raw: Any) -> str | None:
    """Normalize a 64-char hex SHA-256 digest (with optional ``sha256:`` prefix), or ``None``."""
    if not isinstance(raw, str):
        return None
    match = _SHA256_RE.fullmatch(raw.strip().lower())
    return match.group(1) if match else None


def _parse_json(raw: bytes) -> Any:
    try:
        return load_value(raw.decode("utf-8"))
    except (UnicodeError, ValueError, RecursionError, TypeError, AttributeError) as exc:
        raise ValueError("invalid JSON") from exc


def compute_spec_sha256(spec: bytes | str | Mapping[str, Any]) -> str:
    """Compute the canonical SHA-256 digest of a Logos specification input."""
    if isinstance(spec, bytes):
        return sha256_hex(spec)
    if isinstance(spec, str):
        return sha256_hex(spec.encode("utf-8"))
    return sha256_hex(canonical_bytes(dict(spec)))


def compute_solver_digest(solver_digests: str | Mapping[str, Any]) -> str:
    """Compute a normalized 64-hex solver digest from a single digest or ``solver_digests{}`` mapping."""
    if isinstance(solver_digests, str):
        normalized = normalize_sha256(solver_digests)
        if normalized is None:
            raise ValueError("invalid solver_digest")
        return normalized
    if not isinstance(solver_digests, Mapping) or not solver_digests:
        raise ValueError("solver_digests must be a non-empty mapping or SHA-256 string")
    normalized_map: dict[str, str] = {}
    for name in sorted(solver_digests):
        if not isinstance(name, str) or not name.strip():
            raise ValueError("solver_digests keys must be non-empty strings")
        digest = normalize_sha256(solver_digests[name])
        if digest is None:
            raise ValueError(f"invalid SHA-256 digest for solver {name!r}")
        normalized_map[name] = digest
    return sha256_hex(
        canonical_bytes({
            "schema": "praxis.logos_solver_digests-v1",
            "solver_digests": normalized_map,
        })
    )


def _extract_receipt_solver_digest(receipt: Mapping[str, Any]) -> tuple[str | None, frozenset[str], str | None]:
    """Extract canonical solver digest and acceptable single-entry match digests from a receipt.

    Returns ``(canonical_digest, acceptable_digests, error_message)``.
    """
    raw_single = receipt.get("solver_digest")
    raw_map = receipt.get("solver_digests")

    acceptable: set[str] = set()
    canonical: str | None = None

    if raw_single is not None:
        norm_single = normalize_sha256(raw_single)
        if norm_single is None:
            return None, frozenset(), "receipt solver_digest must be a valid SHA-256 digest"
        canonical = norm_single
        acceptable.add(norm_single)

    if raw_map is not None:
        try:
            map_digest = compute_solver_digest(raw_map)
        except ValueError as exc:
            return None, frozenset(), str(exc)
        if canonical is None:
            canonical = map_digest
        acceptable.add(map_digest)
        if isinstance(raw_map, Mapping) and len(raw_map) == 1:
            only_val = normalize_sha256(next(iter(raw_map.values())))
            if only_val is not None:
                acceptable.add(only_val)

    return canonical, frozenset(acceptable), None


def proof_gate_cache_key(
    logos_image_sha256: str,
    solver_digest: str,
    spec_sha256: str,
) -> str:
    """Derive the content-addressed cache key strictly from ``(logos_image_sha256, solver_digest, spec_sha256)``."""
    image_sha = normalize_sha256(logos_image_sha256)
    solver_sha = normalize_sha256(solver_digest)
    spec_sha = normalize_sha256(spec_sha256)
    if image_sha is None or solver_sha is None or spec_sha is None:
        raise ValueError("invalid proof-gate cache key tuple")
    return sha256_hex(
        canonical_bytes({
            "schema": "praxis.proof_gate_cache_key-v1",
            "logos_image_sha256": image_sha,
            "solver_digest": solver_sha,
            "spec_sha256": spec_sha,
        })
    )


class ProofGateCache:
    """Crash-safe disk + in-memory cache keyed strictly by ``(logos_image_sha256, solver_digest, spec_sha256)``."""

    def __init__(self, cache_dir: Path | None = None):
        self.cache_dir = Path(cache_dir) if cache_dir is not None else None
        self._memory: dict[str, CachedProofVerdict] = {}

    def _entry_path(self, key: str) -> Path | None:
        if self.cache_dir is None:
            return None
        return self.cache_dir / f"{key}.json"

    def get(
        self,
        logos_image_sha256: str,
        solver_digest: str,
        spec_sha256: str,
    ) -> CachedProofVerdict | None:
        key = proof_gate_cache_key(logos_image_sha256, solver_digest, spec_sha256)
        image_sha = normalize_sha256(logos_image_sha256)
        solver_sha = normalize_sha256(solver_digest)
        spec_sha = normalize_sha256(spec_sha256)
        assert image_sha is not None and solver_sha is not None and spec_sha is not None

        in_mem = self._memory.get(key)
        if in_mem is not None:
            if (
                in_mem.logos_image_sha256 == image_sha
                and in_mem.solver_digest == solver_sha
                and in_mem.spec_sha256 == spec_sha
            ):
                return in_mem
            return None

        path = self._entry_path(key)
        if path is None or not path.is_file():
            return None

        try:
            doc = json.loads(path.read_text(encoding="utf-8"))
            if not isinstance(doc, dict):
                return None
            if (
                doc.get("schema") != "praxis.proof_gate_cache_entry-v1"
                or doc.get("cache_key") != key
                or doc.get("logos_image_sha256") != image_sha
                or doc.get("solver_digest") != solver_sha
                or doc.get("spec_sha256") != spec_sha
                or not isinstance(doc.get("reason"), str)
                or not isinstance(doc.get("verdict"), str)
                or not isinstance(doc.get("envelope"), dict)
            ):
                return None
            status = CheckStatus(doc["status"])
            if status not in (CheckStatus.PASS, CheckStatus.FAIL):
                return None
            entry = CachedProofVerdict(
                logos_image_sha256=image_sha,
                solver_digest=solver_sha,
                spec_sha256=spec_sha,
                cache_key=key,
                status=status,
                reason=doc["reason"],
                verdict=doc["verdict"],
                envelope=dict(doc["envelope"]),
            )
        except (OSError, ValueError, KeyError, TypeError):
            return None

        self._memory[key] = entry
        return entry

    def put(self, entry: CachedProofVerdict) -> None:
        if entry.status not in (CheckStatus.PASS, CheckStatus.FAIL):
            return
        self._memory[entry.cache_key] = entry
        path = self._entry_path(entry.cache_key)
        if path is not None:
            payload = {
                "schema": "praxis.proof_gate_cache_entry-v1",
                "cache_key": entry.cache_key,
                "logos_image_sha256": entry.logos_image_sha256,
                "solver_digest": entry.solver_digest,
                "spec_sha256": entry.spec_sha256,
                "status": entry.status.value,
                "reason": entry.reason,
                "verdict": entry.verdict,
                "envelope": entry.envelope,
            }
            atomic_write(path, canonical_bytes(payload))


def audit_lean_axioms(receipt: Mapping[str, Any]) -> tuple[bool, list[str], list[str]]:
    """Fail-closed audit of ``lean_axioms_used[]`` and ``sorry`` indicators against ``STANDARD_LEAN_AXIOMS``.

    Returns ``(ok, forbidden_axioms, errors)``.
    """
    forbidden: list[str] = []
    errors: list[str] = []

    raw_axioms = receipt.get("lean_axioms_used")
    if raw_axioms is not None:
        if not isinstance(raw_axioms, list):
            errors.append("LOGOS-INV-02: lean_axioms_used must be a list of axiom names")
            return False, forbidden, errors
        for item in raw_axioms:
            if not isinstance(item, str) or not item.strip():
                forbidden.append("<invalid>")
                errors.append("LOGOS-INV-02: lean_axioms_used contains a non-string or empty entry")
                continue
            axiom = item.strip()
            if axiom not in STANDARD_LEAN_AXIOMS:
                forbidden.append(axiom)
                if "sorry" in axiom.lower():
                    errors.append(f"LOGOS-INV-02: forbidden sorry axiom detected: {axiom!r}")
                else:
                    errors.append(
                        f"LOGOS-INV-02: non-standard Lean axiom {axiom!r} outside whitelist "
                        f"{sorted(STANDARD_LEAN_AXIOMS)}"
                    )

    sorry_count = receipt.get("sorry_count")
    if sorry_count is not None:
        if type(sorry_count) is not int or sorry_count < 0:
            errors.append("LOGOS-INV-02: sorry_count must be a non-negative integer")
        elif sorry_count > 0:
            if "sorry" not in forbidden:
                forbidden.append("sorry")
            errors.append(f"LOGOS-INV-02: receipt reports sorry_count={sorry_count} (> 0)")

    has_sorry = receipt.get("has_sorry")
    if has_sorry is not None:
        if type(has_sorry) is not bool:
            errors.append("LOGOS-INV-02: has_sorry must be a boolean")
        elif has_sorry:
            if "sorry" not in forbidden:
                forbidden.append("sorry")
            errors.append("LOGOS-INV-02: receipt reports has_sorry=true")

    custom_axioms = receipt.get("custom_axioms")
    if custom_axioms is not None:
        if not isinstance(custom_axioms, list):
            errors.append("LOGOS-INV-02: custom_axioms must be a list")
        elif custom_axioms:
            for item in custom_axioms:
                name = item.strip() if isinstance(item, str) and item.strip() else "<invalid>"
                if name not in forbidden:
                    forbidden.append(name)
            errors.append(f"LOGOS-INV-02: custom Lean axioms forbidden: {custom_axioms!r}")

    return (not forbidden and not errors), forbidden, errors


def _audit_non_vacuity(receipt: Mapping[str, Any], *, require_non_vacuous: bool) -> tuple[bool, list[str]]:
    """Fail-closed check for ``cover_obligations_satisfied`` on a ``logos.receipt-v1`` payload."""
    val = receipt.get("cover_obligations_satisfied")
    total_raw = receipt.get("cover_obligations_total")
    total_covers = total_raw if type(total_raw) is int and total_raw > 0 else 0

    if val is None:
        if require_non_vacuous:
            return False, ["LOGOS-INV-02: cover_obligations_satisfied is required for non-vacuity verification"]
        return True, []

    if type(val) is bool:
        if not val:
            return False, ["LOGOS-INV-02: cover_obligations_satisfied is false (vacuous proof rejected)"]
        return True, []

    if type(val) is int:
        if val < 0:
            return False, [f"LOGOS-INV-02: cover_obligations_satisfied={val} is negative"]
        if val == 0 and (require_non_vacuous or total_covers > 0):
            return False, ["LOGOS-INV-02: zero cover obligations satisfied (vacuous proof rejected)"]
        if total_covers > 0 and val < total_covers:
            return False, [
                f"LOGOS-INV-02: only {val}/{total_covers} cover obligations satisfied (vacuous proof rejected)"
            ]
        return True, []

    return False, ["LOGOS-INV-02: cover_obligations_satisfied must be a boolean or non-negative integer"]


def _validate_arch_verdict(
    arch_verdict: Mapping[str, Any],
) -> tuple[bool, str, int, list[str], str | None, str | None]:
    """Validate ``logos.arch_verdict-v1`` fail-closed.

    Returns ``(passed, reason, violations_count, errors, pack_binary_sha256, facts_merkle_root)``.
    """
    if arch_verdict.get("schema") != LOGOS_ARCH_VERDICT_SCHEMA:
        return (
            False,
            "proof_gate_invalid_arch_verdict",
            0,
            [f"arch verdict schema must be {LOGOS_ARCH_VERDICT_SCHEMA!r}"],
            None,
            None,
        )

    pack_id = arch_verdict.get("pack_id")
    if not isinstance(pack_id, str) or not pack_id.strip():
        return (
            False,
            "proof_gate_invalid_arch_verdict",
            0,
            ["arch verdict pack_id must be a non-empty string"],
            None,
            None,
        )

    pack_bin_sha = normalize_sha256(arch_verdict.get("pack_binary_sha256"))
    facts_root = normalize_sha256(arch_verdict.get("facts_merkle_root"))
    if pack_bin_sha is None:
        return (
            False,
            "proof_gate_invalid_arch_verdict",
            0,
            ["arch verdict missing valid pack_binary_sha256"],
            None,
            facts_root,
        )
    if facts_root is None:
        return (
            False,
            "proof_gate_invalid_arch_verdict",
            0,
            ["arch verdict missing valid facts_merkle_root"],
            pack_bin_sha,
            None,
        )

    status = arch_verdict.get("status")
    if not isinstance(status, str) or not status.strip():
        return (
            False,
            "proof_gate_invalid_arch_verdict",
            0,
            ["arch verdict status must be a non-empty string"],
            pack_bin_sha,
            facts_root,
        )

    violations = arch_verdict.get("violations")
    if not isinstance(violations, list):
        return (
            False,
            "proof_gate_invalid_arch_verdict",
            0,
            ["arch verdict violations must be a list"],
            pack_bin_sha,
            facts_root,
        )

    count = len(violations)
    status_upper = status.strip().upper()
    if status_upper in ARCH_REJECTED_STATUSES or count > 0:
        first_msg = ""
        if count > 0 and isinstance(violations[0], Mapping):
            rule_id = violations[0].get("rule_id", "UNKNOWN")
            msg = violations[0].get("message", "")
            first_msg = f" (first: {rule_id}: {msg})" if msg else f" (first: {rule_id})"
        return (
            False,
            "proof_gate_arch_violation",
            count,
            [f"Stage 2 logos check-arch failed with status={status_upper!r}, violations={count}{first_msg}"],
            pack_bin_sha,
            facts_root,
        )

    if status_upper not in ARCH_PASSING_STATUSES:
        return (
            False,
            "proof_gate_invalid_arch_verdict",
            count,
            [f"arch verdict status {status!r} is not recognized"],
            pack_bin_sha,
            facts_root,
        )

    return True, "proof_gate_arch_clean", 0, [], pack_bin_sha, facts_root


def _compact_witness_summary(witness: Any) -> dict[str, Any] | None:
    if not isinstance(witness, Mapping):
        return None
    summary: dict[str, Any] = {}
    for key in ("schema", "witness_kind", "invariant_id", "rule_id", "severity"):
        if key in witness and isinstance(witness[key], (str, int, float, bool)):
            summary[key] = witness[key]
    for trace_key in ("state_trace", "steps", "ordered_events", "waveform_coi"):
        seq = witness.get(trace_key)
        if isinstance(seq, list):
            summary["step_count"] = len(seq)
            break
    for core_key in ("unsat_core", "unsat_core_atoms"):
        core = witness.get(core_key)
        if isinstance(core, list):
            summary["unsat_core_count"] = len(core)
            break
    return summary or None


def _compact_violations_summary(violations: Any) -> list[dict[str, Any]] | None:
    if not isinstance(violations, list) or not violations:
        return None
    items: list[dict[str, Any]] = []
    for entry in violations[:3]:
        if not isinstance(entry, Mapping):
            continue
        item: dict[str, Any] = {}
        for key in ("rule_id", "severity", "subject_id", "file"):
            val = entry.get(key)
            if isinstance(val, str):
                item[key] = val[:96]
        line = entry.get("line")
        if type(line) is int:
            item["line"] = line
        if item:
            items.append(item)
    return items or None


def _spill_artifact(artifacts_dir: Path, payload: Mapping[str, Any]) -> dict[str, Any]:
    artifact_bytes = canonical_bytes(dict(payload))
    artifact_sha256 = sha256_hex(artifact_bytes)
    dest = artifacts_dir / f"{artifact_sha256}.json"
    atomic_write(dest, artifact_bytes)
    return {
        "path": str(dest),
        "ref": f".praxis/artifacts/{artifact_sha256}.json",
        "sha256": artifact_sha256,
        "bytes": len(artifact_bytes),
    }


def _should_spill(payload: Mapping[str, Any]) -> bool:
    for heavy_key in ("witness", "counterexample", "state_trace", "waveform_coi", "unsat_core", "unsat_core_atoms", "envelope"):
        if heavy_key in payload and payload[heavy_key] is not None:
            return True
    violations = payload.get("violations")
    if isinstance(violations, list) and len(violations) > 0:
        return True
    return len(canonical_bytes(dict(payload))) >= MAX_SUMMARY_BYTES


def _compact_envelope_json(envelope: dict[str, Any], *, cache_hit: bool) -> str:
    """Serialize a verdict envelope strictly under ``MAX_SUMMARY_BYTES`` (2,048 bytes)."""
    working: dict[str, Any] = {**envelope, "cache_hit": cache_hit}

    def _encode(doc: Mapping[str, Any]) -> bytes:
        return canonical_bytes(dict(doc))

    encoded = _encode(working)
    if len(encoded) < MAX_SUMMARY_BYTES:
        return encoded.decode("utf-8")

    # Progressive compaction ladder: preserve cryptographic digests & spill pointer first.
    for drop_key in ("witness_summary", "violations_summary", "lean_axioms_used", "forbidden_axioms"):
        if drop_key in working:
            working.pop(drop_key, None)
            encoded = _encode(working)
            if len(encoded) < MAX_SUMMARY_BYTES:
                return encoded.decode("utf-8")

    errors = working.get("errors")
    if isinstance(errors, list) and errors:
        working["errors"] = [str(err)[:120] for err in errors[:3]]
        encoded = _encode(working)
        if len(encoded) < MAX_SUMMARY_BYTES:
            return encoded.decode("utf-8")

    spill = working.get("artifact_spill")
    if isinstance(spill, Mapping) and isinstance(spill.get("ref"), str):
        working["artifact_spill"] = {
            "path": spill["ref"],
            "sha256": spill["sha256"],
            "bytes": spill["bytes"],
        }
        encoded = _encode(working)
        if len(encoded) < MAX_SUMMARY_BYTES:
            return encoded.decode("utf-8")

    # Hard fallback: drop verbose fields while preserving mandatory digests & spill pointer.
    minimal: dict[str, Any] = {
        "schema": PROOF_GATE_VERDICT_SCHEMA,
        "verdict": working.get("verdict", "UNKNOWN"),
        "cache_hit": cache_hit,
    }
    for key in (
        "cache_key",
        "logos_image_sha256",
        "solver_digest",
        "spec_sha256",
        "bindings_sha256",
        "facts_merkle_root",
        "artifact_spill",
    ):
        if key in working and working[key] is not None:
            minimal[key] = working[key]
    encoded = _encode(minimal)
    assert len(encoded) < MAX_SUMMARY_BYTES
    return encoded.decode("utf-8")


def verify_swe_patch_logos_stages(
    *,
    arch_verdict: Mapping[str, Any] | None,
    receipt: Mapping[str, Any] | None,
    bindings_bytes: bytes | None = None,
    bindings_path: Path | None = None,
    allow_bounded: bool = True,
    require_non_vacuous: bool = False,
    artifacts_dir: Path | None = None,
) -> SwePatchLogosStageResult:
    """Enforce ADR-0016 / ADR-0021 Stage 2 (``logos check-arch``) and Stage 6 (``models/bindings.json`` drift).

    Stage 2 passes iff ``arch_verdict`` is a valid ``logos.arch_verdict-v1`` payload with zero violations.
    Stage 6 passes iff ``receipt`` is a sound, non-vacuous passing ``logos.receipt-v1`` payload whose
    ``bindings_sha256`` exactly matches the SHA-256 digest of ``models/bindings.json``.
    """
    errors: list[str] = []
    stage2_passed = False
    violations_count = 0
    stage2_reason = "proof_gate_arch_clean"
    facts_root: str | None = None

    if arch_verdict is None:
        stage2_reason = "proof_gate_arch_verdict_missing"
        errors.append("Stage 2 logos check-arch verdict (logos.arch_verdict-v1) is missing")
    else:
        ok2, reason2, v_count, errs2, _, facts_root = _validate_arch_verdict(arch_verdict)
        stage2_passed = ok2
        stage2_reason = reason2
        violations_count = v_count
        errors.extend(errs2)

    stage6_passed = False
    stage6_reason = "proof_gate_verified"
    expected_bindings_sha: str | None = None
    actual_bindings_sha: str | None = None
    receipt_verdict = "MISSING"

    raw_bindings: bytes | None = bindings_bytes
    if raw_bindings is None and bindings_path is not None:
        try:
            raw_bindings = Path(bindings_path).read_bytes()
        except OSError:
            raw_bindings = None

    if raw_bindings is not None:
        actual_bindings_sha = sha256_hex(raw_bindings)

    if receipt is None:
        stage6_reason = "proof_gate_receipt_missing"
        errors.append("Stage 6 logos.receipt-v1 is missing")
    elif receipt.get("schema") != LOGOS_RECEIPT_SCHEMA:
        stage6_reason = "proof_gate_invalid_receipt"
        errors.append(f"Stage 6 receipt schema must be {LOGOS_RECEIPT_SCHEMA!r}")
    else:
        raw_verdict = receipt.get("verdict")
        receipt_verdict = raw_verdict if isinstance(raw_verdict, str) else "INVALID"
        expected_bindings_sha = normalize_sha256(receipt.get("bindings_sha256"))

        if receipt_verdict in _REJECTED_VERDICT_REASONS:
            stage6_reason = _REJECTED_VERDICT_REASONS[receipt_verdict]
            errors.append(f"Stage 6 logos receipt rejected with verdict {receipt_verdict!r}")
        elif receipt_verdict not in PASSING_VERDICTS:
            stage6_reason = "proof_gate_invalid_receipt"
            errors.append(f"Stage 6 logos receipt has unknown verdict {receipt_verdict!r}")
        elif receipt_verdict == "VERIFIED_BOUNDED" and not allow_bounded:
            stage6_reason = "proof_gate_bounded_disallowed"
            errors.append("Stage 6 logos receipt VERIFIED_BOUNDED rejected because allow_bounded=false")
        else:
            axioms_ok, _, axiom_errs = audit_lean_axioms(receipt)
            vacuity_ok, vacuity_errs = _audit_non_vacuity(receipt, require_non_vacuous=require_non_vacuous)
            if not axioms_ok:
                stage6_reason = "proof_gate_unsound_axiom"
                receipt_verdict = "UNSOUND_AXIOM_ERROR"
                errors.extend(axiom_errs)
            elif not vacuity_ok:
                stage6_reason = "proof_gate_vacuous_spec"
                receipt_verdict = "VACUOUS_SPEC_ERROR"
                errors.extend(vacuity_errs)
            elif raw_bindings is None:
                stage6_reason = "proof_gate_bindings_missing"
                errors.append("Stage 6 models/bindings.json is missing")
            elif expected_bindings_sha is None:
                stage6_reason = "proof_gate_bindings_digest_missing"
                errors.append("Stage 6 logos.receipt-v1 missing valid bindings_sha256")
            elif actual_bindings_sha != expected_bindings_sha:
                stage6_reason = "proof_gate_bindings_drift"
                errors.append(
                    f"Stage 6 bindings drift: models/bindings.json sha256={actual_bindings_sha} "
                    f"!= receipt bindings_sha256={expected_bindings_sha}"
                )
            else:
                stage6_passed = True

    passed = stage2_passed and stage6_passed
    final_reason = "proof_gate_swe_patch_verified" if passed else (stage2_reason if not stage2_passed else stage6_reason)

    envelope: dict[str, Any] = {
        "schema": PROOF_GATE_VERDICT_SCHEMA,
        "verdict": receipt_verdict if stage2_passed else "VIOLATION",
        "stage2_arch_passed": stage2_passed,
        "stage6_drift_passed": stage6_passed,
        "violations_count": violations_count,
    }
    if facts_root is not None:
        envelope["facts_merkle_root"] = facts_root
    if expected_bindings_sha is not None:
        envelope["bindings_sha256"] = expected_bindings_sha
    if errors:
        envelope["errors"] = errors
    if artifacts_dir is not None:
        combined: dict[str, Any] = {}
        if arch_verdict is not None and _should_spill(arch_verdict):
            combined["arch_verdict"] = dict(arch_verdict)
        if receipt is not None and _should_spill(receipt):
            combined["receipt"] = dict(receipt)
        if combined:
            envelope["artifact_spill"] = _spill_artifact(artifacts_dir, combined)

    compact_doc = json.loads(_compact_envelope_json(envelope, cache_hit=False))
    return SwePatchLogosStageResult(
        passed=passed,
        stage2_arch_passed=stage2_passed,
        stage6_drift_passed=stage6_passed,
        reason=final_reason,
        violations_count=violations_count,
        bindings_sha256_expected=expected_bindings_sha,
        bindings_sha256_actual=actual_bindings_sha,
        errors=tuple(errors),
        envelope=compact_doc,
    )


def _parse_parameters(params: Mapping[str, Any]) -> _Config:
    if set(params) - _PARAMETERS:
        raise ValueError("unknown proof-gate parameter")

    root_raw = params.get("root", "")
    if (
        not isinstance(root_raw, str)
        or root_raw.startswith("/")
        or "\x00" in root_raw
        or ".." in PurePosixPath(root_raw).parts
    ):
        raise ValueError("invalid root")
    root = root_raw.rstrip("/") + "/" if root_raw else ""

    def _opt_sha(key: str) -> str | None:
        raw = params.get(key)
        if raw is None:
            return None
        norm = normalize_sha256(raw)
        if norm is None:
            raise ValueError(f"invalid {key}")
        return norm

    def _bool_param(key: str, default: bool) -> bool:
        val = params.get(key, default)
        if type(val) is not bool:
            raise ValueError(f"invalid {key}")
        return val

    swe_patch_stages = _bool_param("swe_patch_stages", False)

    return _Config(
        receipt_path=_rel_posix(params.get("receipt_path", "logos.receipt-v1.json")),
        arch_verdict_path=_rel_posix(params.get("arch_verdict_path", "logos.arch_verdict-v1.json")),
        spec_path=_rel_posix(params.get("spec_path", "logos.spec")),
        bindings_path=_rel_posix(params.get("bindings_path", "models/bindings.json")),
        root=root,
        logos_image_sha256=_opt_sha("logos_image_sha256"),
        solver_digest=_opt_sha("solver_digest"),
        spec_sha256=_opt_sha("spec_sha256"),
        expected_bindings_sha256=_opt_sha("expected_bindings_sha256"),
        allow_bounded=_bool_param("allow_bounded", True),
        require_non_vacuous=_bool_param("require_non_vacuous", False),
        require_arch_verdict=_bool_param("require_arch_verdict", False) or swe_patch_stages,
        require_bindings_match=_bool_param("require_bindings_match", False) or swe_patch_stages,
        swe_patch_stages=swe_patch_stages,
        allow_cache=_bool_param("allow_cache", True),
    )


class ProofGateValidator:
    """Memoized Praxis ``Validator`` for ``logos.receipt-v1`` / ``logos.arch_verdict-v1`` DAG nodes."""

    protocol_version = 1

    def __init__(
        self,
        *,
        cache: ProofGateCache | None = None,
        cache_dir: Path | None = None,
        artifacts_dir: Path | None = None,
        runner: ProofGateRunner | None = None,
        logos_image_sha256: str | None = None,
        solver_digest: str | None = None,
    ):
        if cache is not None and cache_dir is not None:
            raise ValueError("specify at most one of cache or cache_dir")
        if logos_image_sha256 is not None:
            norm_img = normalize_sha256(logos_image_sha256)
            if norm_img is None:
                raise ValueError("invalid logos_image_sha256")
            self.logos_image_sha256: str | None = norm_img
        else:
            self.logos_image_sha256 = None
        if solver_digest is not None:
            norm_solver = normalize_sha256(solver_digest)
            if norm_solver is None:
                raise ValueError("invalid solver_digest")
            self.solver_digest: str | None = norm_solver
        else:
            self.solver_digest = None
        self.cache = cache if cache is not None else ProofGateCache(cache_dir)
        self.artifacts_dir = Path(artifacts_dir) if artifacts_dir is not None else Path(".praxis/artifacts")
        self.runner = runner
        self.runner_invocations = 0
        self.cache_hits = 0
        self.cache_misses = 0

    async def validate(self, source: ValidationInput, check: Check) -> CheckResult:
        try:
            cfg = _parse_parameters(check.parameters)
        except ValueError:
            return CheckResult(check.check_id, CheckStatus.ERROR, "invalid_proof_gate_parameters")

        files = dict(source.files)
        receipt_key = _join_root(cfg.root, cfg.receipt_path)
        arch_key = _join_root(cfg.root, cfg.arch_verdict_path)
        spec_key = _join_root(cfg.root, cfg.spec_path)
        bindings_key = _join_root(cfg.root, cfg.bindings_path)

        spec_bytes: bytes | None = files.get(spec_key)
        raw_spec_sha: str | None = compute_spec_sha256(spec_bytes) if spec_bytes is not None else None
        canonical_spec_sha: str | None = None
        if spec_bytes is not None:
            try:
                parsed_spec = _parse_json(spec_bytes)
                if isinstance(parsed_spec, Mapping):
                    canonical_spec_sha = compute_spec_sha256(parsed_spec)
            except ValueError:
                pass

        if cfg.spec_sha256 is not None and raw_spec_sha is not None:
            if cfg.spec_sha256 not in {raw_spec_sha, canonical_spec_sha}:
                return self._fail_envelope(
                    check.check_id,
                    "proof_gate_spec_digest_mismatch",
                    "INVALID_SPEC",
                    errors=[f"{spec_key} SHA-256 does not match configured spec_sha256"],
                    image_sha=cfg.logos_image_sha256 or self.logos_image_sha256,
                    solver_digest=cfg.solver_digest or self.solver_digest,
                    spec_sha=raw_spec_sha,
                )

        bindings_bytes: bytes | None = files.get(bindings_key)

        receipt: dict[str, Any] | None = None
        if receipt_key in files:
            try:
                parsed_receipt = _parse_json(files[receipt_key])
            except ValueError:
                return self._fail_envelope(
                    check.check_id,
                    "proof_gate_invalid_receipt",
                    "INVALID_RECEIPT",
                    errors=[f"{receipt_key} is not valid JSON"],
                )
            if not isinstance(parsed_receipt, dict):
                return self._fail_envelope(
                    check.check_id,
                    "proof_gate_invalid_receipt",
                    "INVALID_RECEIPT",
                    errors=[f"{receipt_key} must be a JSON object"],
                )
            receipt = parsed_receipt

        arch_verdict: dict[str, Any] | None = None
        if arch_key in files:
            try:
                parsed_arch = _parse_json(files[arch_key])
            except ValueError:
                return self._fail_envelope(
                    check.check_id,
                    "proof_gate_invalid_arch_verdict",
                    "INVALID_ARCH_VERDICT",
                    errors=[f"{arch_key} is not valid JSON"],
                )
            if not isinstance(parsed_arch, dict):
                return self._fail_envelope(
                    check.check_id,
                    "proof_gate_invalid_arch_verdict",
                    "INVALID_ARCH_VERDICT",
                    errors=[f"{arch_key} must be a JSON object"],
                )
            arch_verdict = parsed_arch

        # Support arch_verdict placed directly at receipt_path when schema says logos.arch_verdict-v1.
        if (
            receipt is not None
            and arch_verdict is None
            and receipt.get("schema") == LOGOS_ARCH_VERDICT_SCHEMA
        ):
            arch_verdict = receipt
            receipt = None

        if receipt is None and arch_verdict is None and spec_bytes is None and cfg.spec_sha256 is None:
            return self._fail_envelope(
                check.check_id,
                "proof_gate_input_missing",
                "MISSING_INPUT",
                errors=[f"neither {receipt_key}, {arch_key}, nor {spec_key} present in snapshot"],
            )

        # Resolve expected cache key tuple (logos_image_sha256, solver_digest, spec_sha256) before runner.
        expected_image_sha = cfg.logos_image_sha256 or self.logos_image_sha256
        expected_solver_digest = cfg.solver_digest or self.solver_digest

        receipt_solver_sha: str | None = None
        if receipt is not None:
            receipt_solver_sha, _, _ = _extract_receipt_solver_digest(receipt)
        arch_solver_sha = (
            normalize_sha256(arch_verdict.get("pack_binary_sha256")) if arch_verdict is not None else None
        )

        resolved_image_sha = (
            expected_image_sha
            or (normalize_sha256(receipt.get("logos_image_sha256")) if receipt is not None else None)
            or (normalize_sha256(arch_verdict.get("logos_image_sha256")) if arch_verdict is not None else None)
        )
        resolved_solver_digest = expected_solver_digest or receipt_solver_sha or arch_solver_sha
        resolved_spec_sha = (
            raw_spec_sha
            or cfg.spec_sha256
            or (
                normalize_sha256(receipt.get("input_sha256")) or normalize_sha256(receipt.get("spec_sha256"))
                if receipt is not None
                else None
            )
            or (normalize_sha256(arch_verdict.get("facts_merkle_root")) if arch_verdict is not None else None)
        )

        # Deterministic crash-recovery cache lookup strictly keyed by (logos_image_sha256, solver_digest, spec_sha256).
        cache_tuple_ready = (
            cfg.allow_cache
            and resolved_image_sha is not None
            and resolved_solver_digest is not None
            and resolved_spec_sha is not None
        )
        if cache_tuple_ready:
            assert resolved_image_sha is not None and resolved_solver_digest is not None and resolved_spec_sha is not None
            cached = self.cache.get(resolved_image_sha, resolved_solver_digest, resolved_spec_sha)
            if cached is not None and self._cache_entry_consistent(
                cached,
                receipt=receipt,
                arch_verdict=arch_verdict,
                bindings_bytes=bindings_bytes,
                cfg=cfg,
                expected_image_sha=expected_image_sha,
                expected_solver_digest=expected_solver_digest,
                spec_digests={d for d in (raw_spec_sha, canonical_spec_sha, cfg.spec_sha256) if d is not None},
            ):
                self.cache_hits += 1
                stdout = _compact_envelope_json(cached.envelope, cache_hit=True)
                return CheckResult(check.check_id, cached.status, cached.reason, stdout=stdout)

        self.cache_misses += 1

        # Stage 2 (logos check-arch) gate before invoking any heavy solver or accepting receipts.
        stage2_facts_root: str | None = None
        if arch_verdict is not None:
            ok2, reason2, v_count, errs2, pack_bin_sha, facts_root = _validate_arch_verdict(arch_verdict)
            stage2_facts_root = facts_root
            if not ok2:
                return self._finalize_and_cache(
                    check_id=check.check_id,
                    status=CheckStatus.FAIL,
                    reason=reason2,
                    verdict="VIOLATION" if reason2 == "proof_gate_arch_violation" else "INVALID_ARCH_VERDICT",
                    image_sha=resolved_image_sha,
                    solver_digest=resolved_solver_digest or pack_bin_sha,
                    spec_sha=resolved_spec_sha or facts_root,
                    bindings_sha=None,
                    facts_merkle_root=facts_root,
                    stage2_arch_passed=False,
                    stage6_drift_passed=None,
                    violations_count=v_count,
                    violations_summary=_compact_violations_summary(arch_verdict.get("violations")),
                    errors=errs2,
                    raw_artifact=arch_verdict if _should_spill(arch_verdict) else None,
                    allow_cache=cfg.allow_cache and reason2 == "proof_gate_arch_violation",
                )
            # Arch-verdict-only DAG node (no receipt, no spec to invoke runner, no bindings requirement).
            if (
                receipt is None
                and spec_bytes is None
                and cfg.spec_sha256 is None
                and not cfg.require_bindings_match
                and cfg.expected_bindings_sha256 is None
            ):
                if expected_solver_digest is not None and pack_bin_sha != expected_solver_digest:
                    return self._fail_envelope(
                        check.check_id,
                        "proof_gate_solver_digest_mismatch",
                        "VIOLATION",
                        errors=["arch verdict pack_binary_sha256 does not match expected solver_digest"],
                        image_sha=resolved_image_sha,
                        solver_digest=expected_solver_digest,
                        spec_sha=facts_root,
                    )
                return self._finalize_and_cache(
                    check_id=check.check_id,
                    status=CheckStatus.PASS,
                    reason="proof_gate_arch_clean",
                    verdict="PASS",
                    image_sha=resolved_image_sha,
                    solver_digest=resolved_solver_digest or pack_bin_sha,
                    spec_sha=resolved_spec_sha or facts_root,
                    bindings_sha=None,
                    facts_merkle_root=facts_root,
                    stage2_arch_passed=True,
                    stage6_drift_passed=None,
                    violations_count=0,
                    errors=[],
                    raw_artifact=arch_verdict if _should_spill(arch_verdict) else None,
                    allow_cache=cfg.allow_cache,
                )
        elif cfg.require_arch_verdict:
            return self._fail_envelope(
                check.check_id,
                "proof_gate_arch_verdict_missing",
                "MISSING_ARCH_VERDICT",
                errors=[f"Stage 2 required arch verdict {arch_key} is missing"],
                image_sha=resolved_image_sha,
                solver_digest=resolved_solver_digest,
                spec_sha=resolved_spec_sha,
            )

        # Invoke Logos runner when no pre-supplied receipt exists.
        if receipt is None:
            if self.runner is None or resolved_spec_sha is None:
                return self._fail_envelope(
                    check.check_id,
                    "proof_gate_receipt_missing",
                    "MISSING_RECEIPT",
                    errors=[f"{receipt_key} is missing and no Logos runner is configured"],
                    image_sha=resolved_image_sha,
                    solver_digest=resolved_solver_digest,
                    spec_sha=resolved_spec_sha,
                )
            try:
                self.runner_invocations += 1
                produced = self.runner(spec_bytes if spec_bytes is not None else b"", resolved_spec_sha)
                if inspect.isawaitable(produced):
                    produced = await produced
            except Exception as exc:
                return CheckResult(
                    check.check_id,
                    CheckStatus.UNAVAILABLE,
                    "proof_gate_runner_unavailable",
                    stdout=_compact_envelope_json(
                        {
                            "schema": PROOF_GATE_VERDICT_SCHEMA,
                            "verdict": "UNAVAILABLE",
                            "errors": [f"logos runner failed: {type(exc).__name__}"],
                        },
                        cache_hit=False,
                    ),
                )
            if not isinstance(produced, Mapping):
                return CheckResult(
                    check.check_id,
                    CheckStatus.UNAVAILABLE,
                    "proof_gate_runner_invalid_response",
                )
            produced_dict = dict(produced)
            if produced_dict.get("schema") == LOGOS_ARCH_VERDICT_SCHEMA:
                ok_p, reason_p, v_cnt, errs_p, p_bin, p_root = _validate_arch_verdict(produced_dict)
                return self._finalize_and_cache(
                    check_id=check.check_id,
                    status=CheckStatus.PASS if ok_p else CheckStatus.FAIL,
                    reason=reason_p,
                    verdict="PASS" if ok_p else ("VIOLATION" if reason_p == "proof_gate_arch_violation" else "INVALID_ARCH_VERDICT"),
                    image_sha=resolved_image_sha or normalize_sha256(produced_dict.get("logos_image_sha256")),
                    solver_digest=resolved_solver_digest or p_bin,
                    spec_sha=resolved_spec_sha or p_root,
                    bindings_sha=None,
                    facts_merkle_root=p_root,
                    stage2_arch_passed=ok_p,
                    stage6_drift_passed=None,
                    violations_count=v_cnt,
                    violations_summary=_compact_violations_summary(produced_dict.get("violations")),
                    errors=errs_p,
                    raw_artifact=produced_dict if _should_spill(produced_dict) else None,
                    allow_cache=cfg.allow_cache and (ok_p or reason_p == "proof_gate_arch_violation"),
                )
            receipt = produced_dict

        return self._evaluate_receipt(
            check_id=check.check_id,
            cfg=cfg,
            receipt=receipt,
            bindings_bytes=bindings_bytes,
            stage2_arch_passed=True if arch_verdict is not None else None,
            stage2_facts_root=stage2_facts_root,
            expected_image_sha=expected_image_sha,
            expected_solver_digest=expected_solver_digest,
            raw_spec_sha=raw_spec_sha,
            canonical_spec_sha=canonical_spec_sha,
        )

    @staticmethod
    def _cache_entry_consistent(
        cached: CachedProofVerdict,
        *,
        receipt: Mapping[str, Any] | None,
        arch_verdict: Mapping[str, Any] | None,
        bindings_bytes: bytes | None,
        cfg: _Config,
        expected_image_sha: str | None,
        expected_solver_digest: str | None,
        spec_digests: set[str],
    ) -> bool:
        """Prevent tampered workspace receipts, drifted bindings, or new arch violations from hitting cache."""
        if not cfg.allow_bounded and cached.verdict == "VERIFIED_BOUNDED" and cached.status is CheckStatus.PASS:
            return False

        if arch_verdict is not None:
            ok2, _, _, _, _, facts_root = _validate_arch_verdict(arch_verdict)
            if cached.status is CheckStatus.PASS and not ok2:
                return False
            cached_facts = cached.envelope.get("facts_merkle_root")
            if cached_facts is not None and facts_root != cached_facts:
                return False
        elif cfg.require_arch_verdict and cached.status is CheckStatus.PASS:
            if cached.envelope.get("stage2_arch_passed") is not True:
                return False

        if bindings_bytes is not None:
            actual_bindings_sha = sha256_hex(bindings_bytes)
            if cached.status is CheckStatus.PASS and cached.envelope.get("bindings_sha256") != actual_bindings_sha:
                return False
        elif cfg.require_bindings_match and cached.status is CheckStatus.PASS:
            return False

        if cfg.expected_bindings_sha256 is not None and cached.status is CheckStatus.PASS:
            if cached.envelope.get("bindings_sha256") != cfg.expected_bindings_sha256:
                return False

        if receipt is None:
            return True

        if receipt.get("schema") != LOGOS_RECEIPT_SCHEMA:
            return False
        if receipt.get("verdict") != cached.verdict:
            return False

        axioms_ok, _, _ = audit_lean_axioms(receipt)
        if cached.status is CheckStatus.PASS and not axioms_ok:
            return False

        vacuity_ok, _ = _audit_non_vacuity(receipt, require_non_vacuous=cfg.require_non_vacuous)
        if cached.status is CheckStatus.PASS and not vacuity_ok:
            return False

        rec_img = normalize_sha256(receipt.get("logos_image_sha256"))
        if expected_image_sha is not None and rec_img is not None and rec_img != expected_image_sha:
            return False

        _, acceptable_solvers, solver_err = _extract_receipt_solver_digest(receipt)
        if solver_err is not None:
            return False
        if expected_solver_digest is not None and acceptable_solvers and expected_solver_digest not in acceptable_solvers:
            return False

        rec_spec = normalize_sha256(receipt.get("input_sha256")) or normalize_sha256(receipt.get("spec_sha256"))
        if spec_digests and rec_spec is not None and rec_spec not in spec_digests:
            return False

        cached_bindings = cached.envelope.get("bindings_sha256")
        rec_bindings = normalize_sha256(receipt.get("bindings_sha256"))
        if cached_bindings is not None and rec_bindings != cached_bindings:
            return False

        return True

    def _evaluate_receipt(
        self,
        *,
        check_id: str,
        cfg: _Config,
        receipt: Mapping[str, Any],
        bindings_bytes: bytes | None,
        stage2_arch_passed: bool | None,
        stage2_facts_root: str | None,
        expected_image_sha: str | None,
        expected_solver_digest: str | None,
        raw_spec_sha: str | None,
        canonical_spec_sha: str | None,
    ) -> CheckResult:
        rec_image_sha = normalize_sha256(receipt.get("logos_image_sha256"))
        rec_solver_sha, acceptable_solvers, solver_err = _extract_receipt_solver_digest(receipt)
        rec_spec_sha = normalize_sha256(receipt.get("input_sha256")) or normalize_sha256(receipt.get("spec_sha256"))
        rec_bindings_sha = normalize_sha256(receipt.get("bindings_sha256"))

        effective_image_sha = expected_image_sha or rec_image_sha
        effective_solver_digest = expected_solver_digest or rec_solver_sha
        effective_spec_sha = raw_spec_sha or cfg.spec_sha256 or rec_spec_sha

        if receipt.get("schema") != LOGOS_RECEIPT_SCHEMA:
            return self._fail_envelope(
                check_id,
                "proof_gate_invalid_receipt",
                "INVALID_RECEIPT",
                errors=[f"receipt schema must be {LOGOS_RECEIPT_SCHEMA!r}"],
                image_sha=effective_image_sha,
                solver_digest=effective_solver_digest,
                spec_sha=effective_spec_sha,
            )

        verdict = receipt.get("verdict")
        if not isinstance(verdict, str) or verdict not in ALL_VERDICTS:
            return self._fail_envelope(
                check_id,
                "proof_gate_invalid_receipt",
                "INVALID_RECEIPT",
                errors=[f"receipt verdict must be one of {sorted(ALL_VERDICTS)}"],
                image_sha=effective_image_sha,
                solver_digest=effective_solver_digest,
                spec_sha=effective_spec_sha,
            )

        witness_obj = receipt.get("witness") or receipt.get("counterexample")
        witness_summary = _compact_witness_summary(witness_obj)
        if witness_summary is None and isinstance(receipt.get("unsat_core_atoms"), list):
            witness_summary = {
                "witness_kind": "unsat_core",
                "unsat_core_count": len(receipt["unsat_core_atoms"]),
            }

        # Fail-closed handling for explicitly rejected receipt verdicts.
        if verdict in _REJECTED_VERDICT_REASONS:
            reason = _REJECTED_VERDICT_REASONS[verdict]
            errors: list[str] = []
            raw_reason = receipt.get("reason")
            if isinstance(raw_reason, str) and raw_reason.strip():
                errors.append(raw_reason.strip())
            else:
                errors.append(f"logos receipt rejected with verdict {verdict!r}")
            _, forbidden_axioms, axiom_errs = audit_lean_axioms(receipt)
            errors.extend(axiom_errs)
            return self._finalize_and_cache(
                check_id=check_id,
                status=CheckStatus.FAIL,
                reason=reason,
                verdict=verdict,
                image_sha=effective_image_sha,
                solver_digest=effective_solver_digest,
                spec_sha=effective_spec_sha,
                bindings_sha=rec_bindings_sha,
                facts_merkle_root=stage2_facts_root,
                stage2_arch_passed=stage2_arch_passed,
                stage6_drift_passed=None,
                witness_summary=witness_summary,
                forbidden_axioms=forbidden_axioms,
                errors=errors,
                raw_artifact=receipt if _should_spill(receipt) else None,
                allow_cache=cfg.allow_cache,
            )

        # Defense-in-depth: re-audit Lean axioms & sorry EVEN IF receipt claims PROVEN_UNBOUNDED / VERIFIED_BOUNDED!
        axioms_ok, forbidden_axioms, axiom_errs = audit_lean_axioms(receipt)
        if not axioms_ok:
            return self._finalize_and_cache(
                check_id=check_id,
                status=CheckStatus.FAIL,
                reason="proof_gate_unsound_axiom",
                verdict="UNSOUND_AXIOM_ERROR",
                image_sha=effective_image_sha,
                solver_digest=effective_solver_digest,
                spec_sha=effective_spec_sha,
                bindings_sha=rec_bindings_sha,
                facts_merkle_root=stage2_facts_root,
                stage2_arch_passed=stage2_arch_passed,
                stage6_drift_passed=None,
                witness_summary=witness_summary,
                forbidden_axioms=forbidden_axioms,
                errors=axiom_errs,
                raw_artifact=receipt if _should_spill(receipt) else None,
                allow_cache=False,
            )

        # Defense-in-depth: re-audit non-vacuity EVEN IF receipt claims PROVEN_UNBOUNDED / VERIFIED_BOUNDED!
        vacuity_ok, vacuity_errs = _audit_non_vacuity(receipt, require_non_vacuous=cfg.require_non_vacuous)
        if not vacuity_ok:
            return self._finalize_and_cache(
                check_id=check_id,
                status=CheckStatus.FAIL,
                reason="proof_gate_vacuous_spec",
                verdict="VACUOUS_SPEC_ERROR",
                image_sha=effective_image_sha,
                solver_digest=effective_solver_digest,
                spec_sha=effective_spec_sha,
                bindings_sha=rec_bindings_sha,
                facts_merkle_root=stage2_facts_root,
                stage2_arch_passed=stage2_arch_passed,
                stage6_drift_passed=None,
                witness_summary=witness_summary,
                errors=vacuity_errs,
                raw_artifact=receipt if _should_spill(receipt) else None,
                allow_cache=False,
            )

        if verdict == "VERIFIED_BOUNDED" and not cfg.allow_bounded:
            return self._fail_envelope(
                check_id,
                "proof_gate_bounded_disallowed",
                verdict,
                errors=["VERIFIED_BOUNDED verdict rejected because allow_bounded=false"],
                image_sha=effective_image_sha,
                solver_digest=effective_solver_digest,
                spec_sha=effective_spec_sha,
            )

        # Verify cryptographic bindings on passing receipts.
        if "logos_image_sha256" in receipt and receipt["logos_image_sha256"] is not None and rec_image_sha is None:
            return self._fail_envelope(
                check_id,
                "proof_gate_invalid_receipt",
                verdict,
                errors=["receipt logos_image_sha256 is malformed"],
                image_sha=effective_image_sha,
                solver_digest=effective_solver_digest,
                spec_sha=effective_spec_sha,
            )
        if expected_image_sha is not None and rec_image_sha is not None and rec_image_sha != expected_image_sha:
            return self._fail_envelope(
                check_id,
                "proof_gate_image_digest_mismatch",
                verdict,
                errors=["receipt logos_image_sha256 does not match expected Logos image digest"],
                image_sha=expected_image_sha,
                solver_digest=effective_solver_digest,
                spec_sha=effective_spec_sha,
            )

        if solver_err is not None:
            return self._fail_envelope(
                check_id,
                "proof_gate_invalid_receipt",
                verdict,
                errors=[solver_err],
                image_sha=effective_image_sha,
                solver_digest=effective_solver_digest,
                spec_sha=effective_spec_sha,
            )
        if rec_solver_sha is None:
            return self._fail_envelope(
                check_id,
                "proof_gate_solver_digest_missing",
                verdict,
                errors=["passing logos.receipt-v1 missing valid solver_digests or solver_digest"],
                image_sha=effective_image_sha,
                solver_digest=effective_solver_digest,
                spec_sha=effective_spec_sha,
            )
        if expected_solver_digest is not None and expected_solver_digest not in acceptable_solvers:
            return self._fail_envelope(
                check_id,
                "proof_gate_solver_digest_mismatch",
                verdict,
                errors=["receipt solver digest does not match expected solver_digest"],
                image_sha=effective_image_sha,
                solver_digest=expected_solver_digest,
                spec_sha=effective_spec_sha,
            )

        if rec_spec_sha is None:
            return self._fail_envelope(
                check_id,
                "proof_gate_spec_digest_missing",
                verdict,
                errors=["passing logos.receipt-v1 missing valid input_sha256 / spec_sha256"],
                image_sha=effective_image_sha,
                solver_digest=effective_solver_digest,
                spec_sha=effective_spec_sha,
            )
        expected_spec_digests = {d for d in (raw_spec_sha, canonical_spec_sha, cfg.spec_sha256) if d is not None}
        if expected_spec_digests and rec_spec_sha not in expected_spec_digests:
            return self._fail_envelope(
                check_id,
                "proof_gate_spec_digest_mismatch",
                verdict,
                errors=["receipt input_sha256 does not match workspace specification digest"],
                image_sha=effective_image_sha,
                solver_digest=effective_solver_digest,
                spec_sha=effective_spec_sha,
            )

        # Stage 6 (models/bindings.json drift fencing).
        stage6_drift_passed: bool | None = None
        if (
            bindings_bytes is not None
            or cfg.require_bindings_match
            or cfg.expected_bindings_sha256 is not None
        ):
            if bindings_bytes is None and cfg.require_bindings_match:
                return self._fail_envelope(
                    check_id,
                    "proof_gate_bindings_missing",
                    verdict,
                    errors=[f"Stage 6 required bindings file {cfg.bindings_path} is missing"],
                    image_sha=effective_image_sha,
                    solver_digest=effective_solver_digest,
                    spec_sha=effective_spec_sha,
                )
            if rec_bindings_sha is None:
                return self._fail_envelope(
                    check_id,
                    "proof_gate_bindings_digest_missing",
                    verdict,
                    errors=["Stage 6 logos.receipt-v1 missing valid bindings_sha256"],
                    image_sha=effective_image_sha,
                    solver_digest=effective_solver_digest,
                    spec_sha=effective_spec_sha,
                )
            if bindings_bytes is not None:
                actual_bindings_sha = sha256_hex(bindings_bytes)
                if rec_bindings_sha != actual_bindings_sha:
                    return self._fail_envelope(
                        check_id,
                        "proof_gate_bindings_drift",
                        verdict,
                        errors=[
                            f"Stage 6 bindings drift: {cfg.bindings_path} sha256={actual_bindings_sha} "
                            f"!= receipt bindings_sha256={rec_bindings_sha}"
                        ],
                        image_sha=effective_image_sha,
                        solver_digest=effective_solver_digest,
                        spec_sha=effective_spec_sha,
                        bindings_sha=rec_bindings_sha,
                    )
            if cfg.expected_bindings_sha256 is not None and rec_bindings_sha != cfg.expected_bindings_sha256:
                return self._fail_envelope(
                    check_id,
                    "proof_gate_bindings_drift",
                    verdict,
                    errors=["receipt bindings_sha256 does not match expected_bindings_sha256"],
                    image_sha=effective_image_sha,
                    solver_digest=effective_solver_digest,
                    spec_sha=effective_spec_sha,
                    bindings_sha=rec_bindings_sha,
                )
            stage6_drift_passed = True

        lean_axioms: list[str] | None = None
        if isinstance(receipt.get("lean_axioms_used"), list):
            lean_axioms = [str(a) for a in receipt["lean_axioms_used"]]

        return self._finalize_and_cache(
            check_id=check_id,
            status=CheckStatus.PASS,
            reason="proof_gate_verified",
            verdict=verdict,
            image_sha=effective_image_sha,
            solver_digest=effective_solver_digest,
            spec_sha=effective_spec_sha,
            bindings_sha=rec_bindings_sha,
            facts_merkle_root=stage2_facts_root,
            stage2_arch_passed=stage2_arch_passed,
            stage6_drift_passed=stage6_drift_passed,
            lean_axioms_used=lean_axioms,
            witness_summary=witness_summary,
            errors=[],
            raw_artifact=receipt if _should_spill(receipt) else None,
            allow_cache=cfg.allow_cache,
        )

    def _fail_envelope(
        self,
        check_id: str,
        reason: str,
        verdict: str,
        *,
        errors: list[str],
        image_sha: str | None = None,
        solver_digest: str | None = None,
        spec_sha: str | None = None,
        bindings_sha: str | None = None,
    ) -> CheckResult:
        envelope: dict[str, Any] = {
            "schema": PROOF_GATE_VERDICT_SCHEMA,
            "verdict": verdict,
            "errors": errors,
        }
        if image_sha is not None:
            envelope["logos_image_sha256"] = image_sha
        if solver_digest is not None:
            envelope["solver_digest"] = solver_digest
        if spec_sha is not None:
            envelope["spec_sha256"] = spec_sha
        if bindings_sha is not None:
            envelope["bindings_sha256"] = bindings_sha
        stdout = _compact_envelope_json(envelope, cache_hit=False)
        return CheckResult(check_id, CheckStatus.FAIL, reason, stdout=stdout)

    def _finalize_and_cache(
        self,
        *,
        check_id: str,
        status: CheckStatus,
        reason: str,
        verdict: str,
        image_sha: str | None,
        solver_digest: str | None,
        spec_sha: str | None,
        bindings_sha: str | None,
        facts_merkle_root: str | None,
        stage2_arch_passed: bool | None,
        stage6_drift_passed: bool | None,
        errors: list[str],
        raw_artifact: Mapping[str, Any] | None,
        allow_cache: bool,
        lean_axioms_used: list[str] | None = None,
        forbidden_axioms: list[str] | None = None,
        witness_summary: dict[str, Any] | None = None,
        violations_count: int | None = None,
        violations_summary: list[dict[str, Any]] | None = None,
    ) -> CheckResult:
        cache_key: str | None = None
        if image_sha is not None and solver_digest is not None and spec_sha is not None:
            cache_key = proof_gate_cache_key(image_sha, solver_digest, spec_sha)

        spill_pointer: dict[str, Any] | None = None
        if raw_artifact is not None:
            spill_pointer = _spill_artifact(self.artifacts_dir, raw_artifact)

        envelope: dict[str, Any] = {
            "schema": PROOF_GATE_VERDICT_SCHEMA,
            "verdict": verdict,
        }
        if cache_key is not None:
            envelope["cache_key"] = cache_key
        if image_sha is not None:
            envelope["logos_image_sha256"] = image_sha
        if solver_digest is not None:
            envelope["solver_digest"] = solver_digest
        if spec_sha is not None:
            envelope["spec_sha256"] = spec_sha
        if bindings_sha is not None:
            envelope["bindings_sha256"] = bindings_sha
        if facts_merkle_root is not None:
            envelope["facts_merkle_root"] = facts_merkle_root
        if stage2_arch_passed is not None:
            envelope["stage2_arch_passed"] = stage2_arch_passed
        if stage6_drift_passed is not None:
            envelope["stage6_drift_passed"] = stage6_drift_passed
        if lean_axioms_used is not None:
            envelope["lean_axioms_used"] = lean_axioms_used
        if forbidden_axioms:
            envelope["forbidden_axioms"] = forbidden_axioms
        if witness_summary is not None:
            envelope["witness_summary"] = witness_summary
        if violations_count is not None:
            envelope["violations_count"] = violations_count
        if violations_summary is not None:
            envelope["violations_summary"] = violations_summary
        if errors:
            envelope["errors"] = errors
        if spill_pointer is not None:
            envelope["artifact_spill"] = spill_pointer

        if (
            allow_cache
            and cache_key is not None
            and image_sha is not None
            and solver_digest is not None
            and spec_sha is not None
        ):
            self.cache.put(
                CachedProofVerdict(
                    logos_image_sha256=image_sha,
                    solver_digest=solver_digest,
                    spec_sha256=spec_sha,
                    cache_key=cache_key,
                    status=status,
                    reason=reason,
                    verdict=verdict,
                    envelope=envelope,
                )
            )

        stdout = _compact_envelope_json(envelope, cache_hit=False)
        return CheckResult(check_id, status, reason, stdout=stdout)
