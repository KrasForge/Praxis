"""3-Tier Change Capsule Validator & Blast-Radius Router (ADR-0016 / PRAXIS-223).

Validates ``changes/<id>/`` capsules (``spec.toml``, EARS ``spec.md``, CPG-derived
``design.md``, requirement-to-test ``tasks.json``) and routes diffs using ``Basanos``
CPG boundary tags into:
- **Tier 1** (Reproducer-First Patch): ``local_bugfix`` / internal non-boundary fixes.
- **Tier 2** (Modulo-Approved Change Capsule): ``public_api`` / schema / cross-module changes.
- **Tier 3** (Logos/Glossa Formal Kernel): ``kernel_formal`` / ``custody_boundary`` changes.
"""

from __future__ import annotations

from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass
from enum import Enum
import json
from pathlib import Path, PurePosixPath
import re
import tomllib
from typing import Any

from praxis._shared import canonical_bytes
from praxis.kernel.contracts import Check
from praxis.validators.protocol import CheckResult, CheckStatus, ValidationInput

CHANGE_CAPSULE = "change-capsule"

TIER_3_BOUNDARY_TAGS: frozenset[str] = frozenset({
    "kernel_formal",
    "custody_boundary",
    "formal_kernel",
    "consensus_state",
    "airgap_policy",
})

TIER_2_BOUNDARY_TAGS: frozenset[str] = frozenset({
    "public_api",
    "schema_change",
    "protocol_contract",
    "cross_module",
})

TIER_1_BOUNDARY_TAGS: frozenset[str] = frozenset({
    "local_bugfix",
    "internal_refactor",
    "test_only",
    "docs_only",
})

# EARS requirement patterns (Ubiquitous, Event-driven, State-driven, Unwanted, Optional).
_EARS_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(r"\bWHEN\b.+\bSHALL\b", re.IGNORECASE),
    re.compile(r"\bWHILE\b.+\bSHALL\b", re.IGNORECASE),
    re.compile(r"\bIF\b.+\bTHEN\b.+\bSHALL\b", re.IGNORECASE),
    re.compile(r"\bWHERE\b.+\bSHALL\b", re.IGNORECASE),
    re.compile(r"\bThe\s+[A-Za-z0-9_./-]+\s+shall\b", re.IGNORECASE),
)
_REQ_ID_RE = re.compile(r"\b((?:REQ|EARS)-[A-Za-z0-9_.-]+)\b")
_CPG_EVIDENCE_RE = re.compile(r"\b(?:cpg|basanos|blast[_ -]?radius|boundary|dependency|call[_ -]?graph)\b", re.IGNORECASE)
_CAPSULE_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$")


class ChangeTier(str, Enum):
    TIER_1 = "tier_1"
    TIER_2 = "tier_2"
    TIER_3 = "tier_3"

    @property
    def rank(self) -> int:
        return {ChangeTier.TIER_1: 1, ChangeTier.TIER_2: 2, ChangeTier.TIER_3: 3}[self]


_TIER_ALIASES: Mapping[str, ChangeTier] = {
    "tier_1": ChangeTier.TIER_1,
    "tier1": ChangeTier.TIER_1,
    "1": ChangeTier.TIER_1,
    "reproducer_first": ChangeTier.TIER_1,
    "tier_2": ChangeTier.TIER_2,
    "tier2": ChangeTier.TIER_2,
    "2": ChangeTier.TIER_2,
    "change_capsule": ChangeTier.TIER_2,
    "tier_3": ChangeTier.TIER_3,
    "tier3": ChangeTier.TIER_3,
    "3": ChangeTier.TIER_3,
    "formal_kernel": ChangeTier.TIER_3,
}


@dataclass(frozen=True)
class BlastRadiusDecision:
    """Routing decision derived from Basanos CPG boundary tags."""

    tier: ChangeTier
    matched_tags: tuple[str, ...]
    required_gates: tuple[str, ...]
    requires_capsule: bool
    requires_modulo_approval: bool
    requires_formal_proof: bool
    reason: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "tier": self.tier.value,
            "matched_tags": list(self.matched_tags),
            "required_gates": list(self.required_gates),
            "requires_capsule": self.requires_capsule,
            "requires_modulo_approval": self.requires_modulo_approval,
            "requires_formal_proof": self.requires_formal_proof,
            "reason": self.reason,
        }


@dataclass(frozen=True)
class CapsuleValidationResult:
    """Validation outcome for a ``changes/<id>/`` capsule."""

    valid: bool
    capsule_id: str
    declared_tier: ChangeTier | None
    routed_decision: BlastRadiusDecision | None
    ears_requirement_count: int
    task_count: int
    errors: tuple[str, ...] = ()

    def to_dict(self) -> dict[str, Any]:
        return {
            "valid": self.valid,
            "capsule_id": self.capsule_id,
            "declared_tier": None if self.declared_tier is None else self.declared_tier.value,
            "routed_decision": None if self.routed_decision is None else self.routed_decision.to_dict(),
            "ears_requirement_count": self.ears_requirement_count,
            "task_count": self.task_count,
            "errors": list(self.errors),
        }


def parse_tier(raw: Any) -> ChangeTier | None:
    if isinstance(raw, ChangeTier):
        return raw
    if isinstance(raw, int) and not isinstance(raw, bool):
        return _TIER_ALIASES.get(str(raw))
    if isinstance(raw, str):
        return _TIER_ALIASES.get(raw.strip().lower().replace("-", "_"))
    return None


def route_blast_radius(
    boundary_tags: Iterable[str],
    *,
    changed_files: Sequence[str] = (),
    loc_delta: int = 0,
) -> BlastRadiusDecision:
    """Route a diff into Tier 1, Tier 2, or Tier 3 using Basanos CPG boundary tags."""
    normalized = tuple(sorted({t.strip().lower() for t in boundary_tags if isinstance(t, str) and t.strip()}))
    tier3_hits = tuple(t for t in normalized if t in TIER_3_BOUNDARY_TAGS)
    if tier3_hits:
        return BlastRadiusDecision(
            tier=ChangeTier.TIER_3,
            matched_tags=tier3_hits,
            required_gates=("swe-patch", "change-capsule", "modulo-approval", "proof-gate", "logos-proof"),
            requires_capsule=True,
            requires_modulo_approval=True,
            requires_formal_proof=True,
            reason=f"Basanos CPG boundary tags require Tier 3 Logos/Glossa formal kernel: {', '.join(tier3_hits)}",
        )

    tier2_hits = tuple(t for t in normalized if t in TIER_2_BOUNDARY_TAGS)
    unknown_tags = tuple(t for t in normalized if t not in (TIER_1_BOUNDARY_TAGS | TIER_2_BOUNDARY_TAGS | TIER_3_BOUNDARY_TAGS))
    if tier2_hits or unknown_tags:
        hits = tuple(sorted(set(tier2_hits) | set(unknown_tags)))
        reason = (
            f"Basanos CPG boundary tags require Tier 2 Modulo-approved change capsule: {', '.join(hits)}"
            if tier2_hits
            else f"Unrecognized CPG boundary tag(s) fail-closed to Tier 2: {', '.join(unknown_tags)}"
        )
        return BlastRadiusDecision(
            tier=ChangeTier.TIER_2,
            matched_tags=hits,
            required_gates=("swe-patch", "change-capsule", "modulo-approval"),
            requires_capsule=True,
            requires_modulo_approval=True,
            requires_formal_proof=False,
            reason=reason,
        )

    # Escalate large multi-file diffs without explicit local_bugfix override if desired;
    # keep local_bugfix in Tier 1.
    if not normalized and (len(changed_files) > 10 or loc_delta > 400):
        return BlastRadiusDecision(
            tier=ChangeTier.TIER_2,
            matched_tags=(),
            required_gates=("swe-patch", "change-capsule", "modulo-approval"),
            requires_capsule=True,
            requires_modulo_approval=True,
            requires_formal_proof=False,
            reason="Untagged large diff escalated fail-closed to Tier 2 change capsule",
        )

    return BlastRadiusDecision(
        tier=ChangeTier.TIER_1,
        matched_tags=normalized,
        required_gates=("swe-patch",),
        requires_capsule=False,
        requires_modulo_approval=False,
        requires_formal_proof=False,
        reason="Local blast radius qualifies for Tier 1 reproducer-first patch",
    )


def _extract_ears_requirements(spec_md: str) -> tuple[int, set[str]]:
    count = 0
    for line in spec_md.splitlines():
        stripped = line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        if any(pat.search(stripped) for pat in _EARS_PATTERNS):
            count += 1
    req_ids = set(_REQ_ID_RE.findall(spec_md))
    return count, req_ids


def _validate_capsule_files(
    capsule_id: str,
    files: Mapping[str, bytes],
    *,
    cpg_boundary_tags: Iterable[str] | None = None,
) -> CapsuleValidationResult:
    errors: list[str] = []
    if not _CAPSULE_ID_RE.fullmatch(capsule_id):
        errors.append(f"invalid capsule id: {capsule_id!r}")

    required_files = ("spec.toml", "spec.md", "design.md", "tasks.json")
    for fname in required_files:
        if fname not in files:
            errors.append(f"missing required capsule file: changes/{capsule_id}/{fname}")

    declared_tier: ChangeTier | None = None
    spec_tags: list[str] = []

    if "spec.toml" in files:
        try:
            spec_toml = tomllib.loads(files["spec.toml"].decode("utf-8"))
        except (UnicodeDecodeError, tomllib.TOMLDecodeError) as exc:
            errors.append(f"spec.toml invalid TOML: {exc}")
            spec_toml = {}
        if isinstance(spec_toml, Mapping):
            toml_id = spec_toml.get("id")
            if toml_id != capsule_id:
                errors.append(f"spec.toml id mismatch: {toml_id!r} != {capsule_id!r}")
            title = spec_toml.get("title")
            if not isinstance(title, str) or not title.strip():
                errors.append("spec.toml requires a non-empty 'title'")
            raw_tier = spec_toml.get("tier")
            if raw_tier is not None:
                declared_tier = parse_tier(raw_tier)
                if declared_tier is None:
                    errors.append(f"spec.toml invalid tier: {raw_tier!r}")
            raw_tags = spec_toml.get("boundary_tags")
            if not isinstance(raw_tags, list) or not raw_tags or any(not isinstance(t, str) or not t.strip() for t in raw_tags):
                errors.append("spec.toml requires a non-empty list of 'boundary_tags'")
            else:
                spec_tags = [t.strip().lower() for t in raw_tags]

    merged_tags: set[str] = set(spec_tags)
    if cpg_boundary_tags is not None:
        merged_tags.update(t.strip().lower() for t in cpg_boundary_tags if isinstance(t, str) and t.strip())
    routed = route_blast_radius(merged_tags) if merged_tags else None

    if declared_tier is not None and routed is not None and declared_tier.rank < routed.tier.rank:
        errors.append(
            f"TIER_DOWNGRADE_FORBIDDEN: spec.toml declared {declared_tier.value} "
            f"but CPG boundary tags require {routed.tier.value}"
        )

    ears_count = 0
    spec_req_ids: set[str] = set()
    if "spec.md" in files:
        try:
            spec_md = files["spec.md"].decode("utf-8")
        except UnicodeDecodeError:
            errors.append("spec.md is not valid UTF-8")
            spec_md = ""
        ears_count, spec_req_ids = _extract_ears_requirements(spec_md)
        if ears_count == 0:
            errors.append("spec.md must contain at least one EARS requirement statement (WHEN/WHILE/IF..THEN/WHERE/shall)")

    if "design.md" in files:
        try:
            design_md = files["design.md"].decode("utf-8")
        except UnicodeDecodeError:
            errors.append("design.md is not valid UTF-8")
            design_md = ""
        if not design_md.strip():
            errors.append("design.md must be non-empty")
        elif _CPG_EVIDENCE_RE.search(design_md) is None:
            errors.append("design.md must reference CPG / Basanos blast-radius or boundary analysis")

    task_count = 0
    if "tasks.json" in files:
        try:
            raw_tasks = json.loads(files["tasks.json"].decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            errors.append(f"tasks.json invalid JSON: {exc}")
            raw_tasks = None

        task_list: Any = None
        if isinstance(raw_tasks, list):
            task_list = raw_tasks
        elif isinstance(raw_tasks, Mapping) and isinstance(raw_tasks.get("tasks"), list):
            task_list = raw_tasks["tasks"]
        elif raw_tasks is not None:
            errors.append("tasks.json must be a JSON array or object with 'tasks' array")

        if isinstance(task_list, list):
            if not task_list:
                errors.append("tasks.json must declare at least one requirement-to-test mapping")
            seen_task_ids: set[str] = set()
            for idx, item in enumerate(task_list):
                if not isinstance(item, Mapping):
                    errors.append(f"tasks.json[{idx}] must be an object")
                    continue
                tid = item.get("id")
                req_id = item.get("requirement_id")
                test_ref = item.get("test_ref") or item.get("tests")
                if not isinstance(tid, str) or not tid.strip():
                    errors.append(f"tasks.json[{idx}] missing non-empty 'id'")
                elif tid in seen_task_ids:
                    errors.append(f"tasks.json[{idx}] duplicate task id: {tid!r}")
                else:
                    seen_task_ids.add(tid)
                if not isinstance(req_id, str) or not req_id.strip():
                    errors.append(f"tasks.json[{idx}] missing non-empty 'requirement_id'")
                elif spec_req_ids and req_id not in spec_req_ids:
                    errors.append(f"tasks.json[{idx}] requirement_id {req_id!r} not declared in spec.md")
                valid_test_ref = (
                    (isinstance(test_ref, str) and bool(test_ref.strip()))
                    or (isinstance(test_ref, list) and bool(test_ref) and all(isinstance(x, str) and x.strip() for x in test_ref))
                )
                if not valid_test_ref:
                    errors.append(f"tasks.json[{idx}] missing non-empty 'test_ref' or 'tests'")
                task_count += 1

    return CapsuleValidationResult(
        valid=not errors,
        capsule_id=capsule_id,
        declared_tier=declared_tier,
        routed_decision=routed,
        ears_requirement_count=ears_count,
        task_count=task_count,
        errors=tuple(errors),
    )


def validate_change_capsule(
    capsule_dir: Path,
    *,
    expected_id: str | None = None,
    cpg_boundary_tags: Iterable[str] | None = None,
) -> CapsuleValidationResult:
    """Validate a ``changes/<id>/`` directory on disk."""
    resolved = capsule_dir.resolve()
    capsule_id = expected_id or resolved.name
    files: dict[str, bytes] = {}
    if resolved.is_dir():
        for name in ("spec.toml", "spec.md", "design.md", "tasks.json"):
            candidate = resolved / name
            if candidate.is_file():
                files[name] = candidate.read_bytes()
    return _validate_capsule_files(capsule_id, files, cpg_boundary_tags=cpg_boundary_tags)


class ChangeCapsuleValidator:
    """Praxis ``Validator`` protocol adapter for ``changes/<id>/`` capsules."""

    protocol_version = 1

    async def validate(self, source: ValidationInput, check: Check) -> CheckResult:
        params = check.parameters
        raw_id = params.get("capsule_id")
        if not isinstance(raw_id, str) or not raw_id.strip():
            return CheckResult(check.check_id, CheckStatus.FAIL, "change_capsule.missing_capsule_id")
        capsule_id = raw_id.strip()
        prefix = f"changes/{capsule_id}/"
        capsule_files: dict[str, bytes] = {}
        for rel_path, content in source.files:
            norm = str(PurePosixPath(rel_path))
            if norm.startswith(prefix):
                leaf = norm[len(prefix) :]
                if "/" not in leaf:
                    capsule_files[leaf] = content

        raw_tags = params.get("cpg_boundary_tags")
        cpg_tags: list[str] | None = None
        if isinstance(raw_tags, list) and all(isinstance(t, str) for t in raw_tags):
            cpg_tags = raw_tags

        result = _validate_capsule_files(capsule_id, capsule_files, cpg_boundary_tags=cpg_tags)
        payload = canonical_bytes(result.to_dict()).decode("utf-8")
        if result.valid:
            return CheckResult(check.check_id, CheckStatus.PASS, "change_capsule.verified", stdout=payload)
        return CheckResult(check.check_id, CheckStatus.FAIL, "change_capsule.invalid", stdout=payload)


__all__ = [
    "BlastRadiusDecision",
    "CHANGE_CAPSULE",
    "CapsuleValidationResult",
    "ChangeCapsuleValidator",
    "ChangeTier",
    "TIER_1_BOUNDARY_TAGS",
    "TIER_2_BOUNDARY_TAGS",
    "TIER_3_BOUNDARY_TAGS",
    "parse_tier",
    "route_blast_radius",
    "validate_change_capsule",
]
