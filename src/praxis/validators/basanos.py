"""Basanos multi-substrate assurance validator (ADR-0015 / BASANOS-255).

Fails closed at Praxis TM-4 before canonical publication whenever a Basanos run violates:
1. ``phase-ledger.json`` closure completeness across ``p0``..``p10`` (respecting dynamic
   ``engagement_mode`` / ``target-profile.json`` rule-outs and explicit attributed waivers),
2. ``validated-findings.json`` Three-Gate proof receipts (real-target execution proof,
   integrity / no-cheatcode & no-mock lint, and counterfactual baseline differential), or
3. ``/run/oikos/locks/heavy_solver.flock`` serialization metadata (and
   ``aristoteles.oikos.flock_wait_ms`` telemetry compatibility) when heavy solvers
   (Logos, Laplace, Kani, CBMC, Chora) execute.
"""

from __future__ import annotations

from collections.abc import Iterable, Mapping
from dataclasses import dataclass
from pathlib import PurePosixPath
import re
from typing import Any

from praxis._shared import canonical_bytes
from praxis.kernel.contracts import Check
from praxis.kernel.parsing import load_value
from praxis.validators.protocol import CheckResult, CheckStatus, ValidationInput

BASANOS_VALIDATOR = "basanos"
BASANOS_AUDIT = "basanos-audit"

PHASES: tuple[str, ...] = ("p0", "p1", "p2", "p3", "p4", "p5", "p6", "p7", "p8", "p9", "p10")
PHASE_INDEX: Mapping[str, int] = {phase: idx for idx, phase in enumerate(PHASES)}

SUBSTRATES: frozenset[str] = frozenset({
    "evm_protocol",
    "systems_native",
    "app_service",
    "infra_policy",
    "supply_chain",
})
ENGAGEMENT_MODES: frozenset[str] = frozenset({"formal", "bounty", "internal_dogfood"})

HEAVY_SOLVERS: frozenset[str] = frozenset({"logos", "laplace", "kani", "cbmc", "chora"})
_HEAVY_SOLVER_ALIASES: Mapping[str, str] = {
    "logos": "logos",
    "z3": "logos",
    "souffle": "logos",
    "clingo": "logos",
    "apalache": "logos",
    "tlc": "logos",
    "laplace": "laplace",
    "kani": "kani",
    "cbmc": "cbmc",
    "chora": "chora",
    "halmos": "logos",
}

DEFAULT_HEAVY_LOCK_PATH = "/run/oikos/locks/heavy_solver.flock"
CHEATCODE_MOCK_VIOLATION = "CHEATCODE_MOCK_VIOLATION"
PHASE_ORDER_VIOLATION = "PHASE_ORDER_VIOLATION"
HARNESS_BLOCKED_OR_DECOY = "HARNESS_BLOCKED_OR_DECOY"
NEGATIVE_RECEIPT_SCHEMA = "basanos.negative_receipt-v1"
NEGATIVE_RECEIPT_DISCHARGE_KINDS: frozenset[str] = frozenset({
    "cpg_dominator_proven",
    "smt_unsat_proven",
    "dynamic_challenge_falsified",
    "explicit_human_waiver_signed",
})
_TARPIT_STATUS_CODES: frozenset[int] = frozenset({403, 429, 503})

_MAX_ERRORS = 20
_SHA256_RE = re.compile(r"^(?:sha256:)?[0-9a-f]{64}$")
_TX_HASH_RE = re.compile(r"^0x[0-9a-fA-F]{64}$")
_SLOT_SUFFIX_RE = re.compile(r"\.([0-9]+)$")

_PARAMETERS = frozenset({
    "ledger_path",
    "findings_path",
    "target_profile_path",
    "safety_assumptions_path",
    "negative_receipts_path",
    "lock_evidence_path",
    "expected_phase",
    "engagement_mode",
    "require_validated_findings",
    "require_negative_receipts",
    "require_heavy_lock",
    "expected_lock_path",
    "root",
})

_EXECUTED_TOOL_STATUSES = frozenset({"ran", "completed", "passed"})
_DEGRADED_TOOL_STATUSES = frozenset({"degraded"})
_SKIPPED_TOOL_STATUSES = frozenset({"skipped", "not_applicable", "ruled_out"})
_WAIVED_TOOL_STATUSES = frozenset({"waived"})
_OPEN_TOOL_STATUSES = frozenset({"open", "pending", "running", "in_progress", "not_started", "unrun"})
_ERRORED_TOOL_STATUSES = frozenset({"errored", "error", "failed", "blocked", "incomplete"})
_CLOSED_PHASE_STATUSES = frozenset({"closed", "completed", "complete", "done", "ran", "passed"})
_OPEN_PHASE_STATUSES = frozenset({"open", "pending", "running", "in_progress", "errored", "error", "failed", "blocked", "incomplete"})
_WAIVER_KINDS = frozenset({"does_not_apply", "order_override", "engagement_mode", "target_rule_out"})

_DEMOTED_TOOLS = frozenset({"pragma_scan", "pragma-scan"})

_P0_CLIENT_GATE_TOOLS = frozenset({
    "engagement-terms",
    "engagement_terms",
    "scope-signoff",
    "scope_signoff",
    "engagement-source",
    "engagement_source",
    "intake",
})

_HEAVY_SOLVER_TOOLS: Mapping[str, str] = {
    "design-model-check": "logos",
    "design_model_check": "logos",
    "mitigation-cutset": "logos",
    "mitigation_cutset": "logos",
    "monitor-placement": "logos",
    "monitor_placement": "logos",
    "laplace-trace-inspect": "laplace",
    "laplace_trace_inspect": "laplace",
    "fault-schedule-probe": "laplace",
    "fault_schedule_probe": "laplace",
    "laplace-replay": "laplace",
    "laplace_replay": "laplace",
    "laplace-detonate": "laplace",
    "laplace_detonate": "laplace",
    "chora-sweep": "chora",
    "chora_sweep": "chora",
    "kani-check": "kani",
    "kani_check": "kani",
    "kani-verify": "kani",
    "kani_verify": "kani",
    "cbmc-check": "cbmc",
    "cbmc_check": "cbmc",
    "cbmc-verify": "cbmc",
    "cbmc_verify": "cbmc",
    "formal-verify": "logos",
    "formal_verify": "logos",
    "invariant-discharge": "logos",
    "invariant_discharge": "logos",
    "halmos-check": "logos",
    "halmos_check": "logos",
}

_LOCK_EVIDENCE_CANDIDATES = (
    "heavy-solver-locks.json",
    "heavy_solver_locks.json",
    ".praxis/heavy_solver_locks.json",
    "run-metadata.json",
)

_CHEATCODE_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("vm.store", re.compile(r"\bvm\.store\b")),
    ("vm.deal", re.compile(r"\bvm\.deal\b")),
    ("vm.etch", re.compile(r"\bvm\.etch\b")),
    ("vm.mockCall", re.compile(r"\bvm\.mockCall(?:Revert)?\b")),
    ("hevm.store/deal", re.compile(r"\bhevm\.(?:store|deal)\b")),
    ("anvil/hardhat state tamper", re.compile(r"\b(?:hardhat_setStorageAt|anvil_setStorageAt|anvil_setBalance|anvil_setCode|evm_setAccountCode)\b")),
    ("unittest.mock.patch", re.compile(r"\bunittest\.mock\.patch\b")),
    ("mock.patch", re.compile(r"(?:^|[^A-Za-z0-9_])(?:mock\.patch|@patch\s*\()")),
    ("monkeypatch.setattr", re.compile(r"\bmonkeypatch\.setattr\b")),
    ("MagicMock/AsyncMock", re.compile(r"\b(?:MagicMock|AsyncMock|create_autospec)\b")),
    ("@MockBean/@SpyBean", re.compile(r"@(?:MockBean|SpyBean)\b")),
    ("Mockito mock", re.compile(r"\bMockito\.(?:mock|when|spy)\b")),
    ("JS/TS mock", re.compile(r"\b(?:jest\.mock|vi\.mock|sinon\.stub)\b")),
    ("synthetic memory poke", re.compile(r"\b(?:laplace_poke_mem|poke_memory|synthetic_memory_poke|PTRACE_POKEDATA|PTRACE_POKETEXT)\b|/proc/self/mem")),
    ("test-only auth bypass", re.compile(r"\b(?:TEST_ONLY_AUTH_BYPASS|bypass_auth_for_test|disable_auth_check|direct_db_poke)\b")),
)

_FINDING_PATH_KEYS = (
    "harness_path",
    "poc_path",
    "test_path",
    "script_path",
    "reproducer_path",
    "proof_path",
)


@dataclass(frozen=True)
class _Config:
    ledger_path: str
    findings_path: str
    target_profile_path: str
    safety_assumptions_path: str
    negative_receipts_path: str | None
    lock_evidence_path: str | None
    expected_phase: str | None
    engagement_mode: str | None
    require_validated_findings: bool
    require_negative_receipts: bool
    require_heavy_lock: bool
    expected_lock_path: str
    root: str


@dataclass(frozen=True)
class _HeavyInvocation:
    phase: str
    tool: str
    solver: str
    inline_lock: Mapping[str, Any] | None


def _rel_posix(value: Any, *, allow_empty: bool = False) -> str:
    if not isinstance(value, str) or "\x00" in value:
        raise ValueError("invalid path")
    if not value:
        if allow_empty:
            return ""
        raise ValueError("empty path")
    path = PurePosixPath(value)
    if path.is_absolute() or ".." in path.parts:
        raise ValueError("path outside workspace")
    return str(path)


def _join_root(root: str, rel: str) -> str:
    if not root:
        return rel
    return f"{root.rstrip('/')}/{rel}"


def _parse_parameters(params: Mapping[str, Any]) -> _Config:
    if set(params) - _PARAMETERS:
        raise ValueError("unknown basanos parameter")
    root_raw = params.get("root", "")
    if not isinstance(root_raw, str) or root_raw.startswith("/") or "\x00" in root_raw or ".." in PurePosixPath(root_raw).parts:
        raise ValueError("invalid root")
    root = root_raw.rstrip("/") + "/" if root_raw else ""

    expected_phase = params.get("expected_phase")
    if expected_phase is not None and (not isinstance(expected_phase, str) or expected_phase not in PHASE_INDEX):
        raise ValueError("invalid expected_phase")

    engagement_mode = params.get("engagement_mode")
    if engagement_mode is not None and (not isinstance(engagement_mode, str) or engagement_mode not in ENGAGEMENT_MODES):
        raise ValueError("invalid engagement_mode")

    require_findings = params.get("require_validated_findings", False)
    require_negative_receipts = params.get("require_negative_receipts", False)
    require_heavy_lock = params.get("require_heavy_lock", True)
    if (
        type(require_findings) is not bool
        or type(require_negative_receipts) is not bool
        or type(require_heavy_lock) is not bool
    ):
        raise ValueError("invalid boolean parameter")

    expected_lock_path = params.get("expected_lock_path", DEFAULT_HEAVY_LOCK_PATH)
    if not isinstance(expected_lock_path, str) or not expected_lock_path.startswith("/") or "\x00" in expected_lock_path:
        raise ValueError("invalid expected_lock_path")

    negative_receipts_raw = params.get("negative_receipts_path")
    if negative_receipts_raw is None:
        negative_receipts_path = "negative-receipts.json" if require_negative_receipts else None
    else:
        negative_receipts_path = _rel_posix(negative_receipts_raw)

    lock_evidence_raw = params.get("lock_evidence_path")
    lock_evidence_path = None if lock_evidence_raw is None else _rel_posix(lock_evidence_raw)

    return _Config(
        ledger_path=_rel_posix(params.get("ledger_path", "phase-ledger.json")),
        findings_path=_rel_posix(params.get("findings_path", "validated-findings.json")),
        target_profile_path=_rel_posix(params.get("target_profile_path", "target-profile.json")),
        safety_assumptions_path=_rel_posix(params.get("safety_assumptions_path", "safety-assumptions.json")),
        negative_receipts_path=negative_receipts_path,
        lock_evidence_path=lock_evidence_path,
        expected_phase=expected_phase,
        engagement_mode=engagement_mode,
        require_validated_findings=require_findings,
        require_negative_receipts=require_negative_receipts,
        require_heavy_lock=require_heavy_lock,
        expected_lock_path=expected_lock_path,
        root=root,
    )


def _parse_json(raw: bytes) -> Any:
    try:
        return load_value(raw.decode("utf-8"))
    except (UnicodeError, ValueError, RecursionError, TypeError, AttributeError) as exc:
        raise ValueError("invalid JSON") from exc


def _normalize_tool(name: str) -> str:
    return name.strip().lower()


def _normalize_solver(name: Any) -> str | None:
    if not isinstance(name, str) or not name.strip():
        return None
    norm = name.strip().lower().replace("-", "_")
    return _HEAVY_SOLVER_ALIASES.get(norm)


def _iter_tools(raw_tools: Any) -> list[tuple[str, Mapping[str, Any]]]:
    """Normalize ``phases[p]['tools']`` whether stored as a mapping or a list of tool records."""
    if isinstance(raw_tools, Mapping):
        out: list[tuple[str, Mapping[str, Any]]] = []
        for name, entry in raw_tools.items():
            if not isinstance(name, str) or not name.strip() or not isinstance(entry, Mapping):
                raise ValueError("malformed tool entry")
            out.append((name, entry))
        return out
    if isinstance(raw_tools, list):
        out = []
        seen: set[str] = set()
        for entry in raw_tools:
            if not isinstance(entry, Mapping):
                raise ValueError("malformed tool list item")
            name = entry.get("name") or entry.get("tool")
            if not isinstance(name, str) or not name.strip() or name in seen:
                raise ValueError("missing or duplicate tool name")
            seen.add(name)
            out.append((name, entry))
        return out
    raise ValueError("tools must be a mapping or list")


def _valid_waiver_record(waiver: Any) -> bool:
    if not isinstance(waiver, Mapping):
        return False
    actor = waiver.get("waived_by") or waiver.get("actor") or waiver.get("approver") or waiver.get("attributed_to")
    reason = waiver.get("reason") or waiver.get("justification")
    kind = waiver.get("kind") or waiver.get("waiver_kind")
    if not isinstance(actor, str) or not actor.strip():
        return False
    if not isinstance(reason, str) or not reason.strip():
        return False
    if kind is not None and (not isinstance(kind, str) or kind not in _WAIVER_KINDS):
        return False
    return True


def _index_waivers(raw_waivers: Any) -> tuple[dict[tuple[str, str], Mapping[str, Any]], list[str]]:
    indexed: dict[tuple[str, str], Mapping[str, Any]] = {}
    errors: list[str] = []
    if raw_waivers is None:
        return indexed, errors
    if not isinstance(raw_waivers, list):
        return indexed, ["phase-ledger.json waivers must be a list"]
    for idx, item in enumerate(raw_waivers):
        if not isinstance(item, Mapping):
            errors.append(f"waivers[{idx}]: must be an object")
            continue
        phase = item.get("phase")
        tool = item.get("tool")
        if not isinstance(phase, str) or phase not in PHASE_INDEX or not isinstance(tool, str) or not tool.strip():
            errors.append(f"waivers[{idx}]: requires valid phase and tool")
            continue
        if not _valid_waiver_record(item):
            errors.append(f"waivers[{idx}] ({phase}/{tool}): waiver missing attribution (waived_by) or reason")
            continue
        indexed[(phase, _normalize_tool(tool))] = item
    return indexed, errors


def _extract_target_substrates(profile: Mapping[str, Any] | None) -> tuple[frozenset[str] | None, list[str]]:
    if profile is None or "substrates" not in profile:
        return None, []
    raw = profile["substrates"]
    if not isinstance(raw, list) or not raw or any(not isinstance(s, str) for s in raw):
        return None, ["target-profile.json substrates must be a non-empty list of strings"]
    unknown = sorted(set(raw) - SUBSTRATES)
    if unknown:
        return None, [f"target-profile.json contains unknown substrate(s): {', '.join(unknown)}"]
    return frozenset(raw), []


def _is_phase_waived_by_mode(phase: str, engagement_mode: str, profile: Mapping[str, Any] | None) -> bool:
    if engagement_mode != "bounty":
        return False
    if phase == "p9":
        fix_branch = bool(profile.get("fix_branch")) if isinstance(profile, Mapping) else False
        return not fix_branch
    if phase == "p10":
        return True
    return False


def _is_tool_ruled_out(
    phase: str,
    tool_name: str,
    engagement_mode: str,
    substrates: frozenset[str] | None,
    profile: Mapping[str, Any] | None,
    safety_assumptions_count: int | None,
) -> bool:
    """Compute ADR-0015 §5 dynamic closure rule-outs from engagement_mode and target-profile."""
    norm = _normalize_tool(tool_name)
    if norm in _DEMOTED_TOOLS:
        return True

    # Mode-based dynamic waivers (§5)
    if phase == "p0" and norm in _P0_CLIENT_GATE_TOOLS:
        return engagement_mode in {"bounty", "internal_dogfood"}
    if phase == "p9" and _is_phase_waived_by_mode("p9", engagement_mode, profile):
        return True
    if phase == "p10" and _is_phase_waived_by_mode("p10", engagement_mode, profile):
        return True

    prof = profile if isinstance(profile, Mapping) else {}

    # Target-profile substrate/feature rule-outs (§5)
    if phase == "p3" and norm in {"vyper_scan", "vyper-scan"}:
        if substrates is not None and "evm_protocol" not in substrates:
            return True
        if prof.get("vyper_files") == 0 or prof.get("has_vyper") is False:
            return True
        return False

    if phase == "p3" and norm in {"conservation_scan", "conservation-scan", "pause_coverage_scan", "pause-coverage-scan"}:
        if prof.get("has_value_ledger") is False or prof.get("stateful_value_pools") == 0:
            return True
        return False

    if phase == "p3" and norm in {"unsafe_ffi_scan", "unsafe-ffi-scan"}:
        if substrates is not None and "systems_native" not in substrates:
            return True
        if prof.get("unsafe_blocks") == 0:
            return True
        return False

    if phase == "p3" and norm in {"tenant_rls_scan", "tenant-rls-scan"}:
        if substrates is not None and "app_service" not in substrates:
            return True
        if prof.get("has_multi_principal_storage") is False:
            return True
        return False

    if phase == "p5" and norm in {
        "prepare_assumption_challenges",
        "apply_assumption_challenges",
        "prepare-assumption-challenges",
        "apply-assumption-challenges",
    }:
        count = safety_assumptions_count
        if count is None and type(prof.get("safety_assumptions_count")) is int:
            count = int(prof["safety_assumptions_count"])
        return count == 0

    if phase == "p5" and norm in {
        "prepare_harness_stages",
        "apply_harness_stages",
        "prepare-harness-stages",
        "apply-harness-stages",
    }:
        if substrates is not None and substrates == frozenset({"infra_policy"}):
            return True
        if (
            substrates is not None
            and substrates == frozenset({"evm_protocol"})
            and prof.get("foundry_scaffolded") is True
        ):
            return True
        return False

    if phase == "p6" and norm in {
        "laplace_trace_inspect",
        "laplace-trace-inspect",
        "fault_schedule_probe",
        "fault-schedule-probe",
    }:
        if substrates is not None and not (substrates & {"systems_native", "supply_chain"}):
            return True
        return False

    if phase == "p6" and norm in {"chora-sweep", "chora_sweep"}:
        if prof.get("chora_applicable") is False:
            return True
        if prof.get("has_oracle_or_collateral") is False and prof.get("has_coupled_feedback_dynamics") is False:
            return True
        return False

    return False


def _detect_heavy_solver(tool_name: str, entry: Mapping[str, Any]) -> str | None:
    for key in ("solver", "engine", "heavy_solver"):
        found = _normalize_solver(entry.get(key))
        if found is not None:
            return found
    solvers = entry.get("solvers")
    if isinstance(solvers, list):
        for item in solvers:
            found = _normalize_solver(item)
            if found is not None:
                return found
    mapped = _HEAVY_SOLVER_TOOLS.get(_normalize_tool(tool_name))
    if mapped is not None:
        return mapped
    if entry.get("heavy") is True or entry.get("requires_heavy_lock") is True:
        return _normalize_tool(tool_name)
    return None


def _validate_phase_ledger(
    ledger: Mapping[str, Any],
    *,
    profile: Mapping[str, Any] | None,
    safety_assumptions_count: int | None,
    expected_phase: str | None,
    mode_override: str | None,
) -> tuple[str | None, str, frozenset[str] | None, list[_HeavyInvocation], list[str]]:
    """Validate ``phase-ledger.json`` closure completeness (ADR-0015 §3, §5)."""
    errors: list[str] = []
    heavy_invocations: list[_HeavyInvocation] = []

    if ledger.get("diagnostic") is True:
        errors.append(f"{PHASE_ORDER_VIOLATION}: diagnostic ledger cannot pass production verification")
    if ledger.get("allow_open_phases") is True:
        errors.append(f"{PHASE_ORDER_VIOLATION}: allow_open_phases bypass is forbidden")
    phase_gate = ledger.get("phase_gate")
    if isinstance(phase_gate, str) and phase_gate.strip().lower() == "off":
        errors.append(f"{PHASE_ORDER_VIOLATION}: AUDIT_CORE_PHASE_GATE=off bypass is forbidden")

    ledger_mode = ledger.get("engagement_mode")
    profile_mode = profile.get("engagement_mode") if isinstance(profile, Mapping) else None
    raw_mode = ledger_mode if ledger_mode is not None else (profile_mode if profile_mode is not None else "formal")
    if not isinstance(raw_mode, str) or raw_mode not in ENGAGEMENT_MODES:
        errors.append(f"phase-ledger.json has invalid engagement_mode: {raw_mode!r}")
        mode = "formal"
    else:
        mode = raw_mode
    if mode_override is not None:
        if ledger_mode is not None and ledger_mode != mode_override:
            errors.append(f"engagement_mode mismatch: ledger={ledger_mode!r} != expected={mode_override!r}")
        mode = mode_override

    merged_profile: Mapping[str, Any] | None = profile
    if merged_profile is None and isinstance(ledger.get("target_profile"), Mapping):
        merged_profile = ledger["target_profile"]
    substrates, sub_errors = _extract_target_substrates(merged_profile)
    if substrates is None and "substrates" in ledger:
        substrates, ledger_sub_errors = _extract_target_substrates(ledger)
        sub_errors.extend(ledger_sub_errors)
    errors.extend(sub_errors)

    waivers, waiver_errors = _index_waivers(ledger.get("waivers"))
    errors.extend(waiver_errors)

    raw_phases = ledger.get("phases")
    if not isinstance(raw_phases, Mapping) or not raw_phases:
        errors.append("phase-ledger.json requires a non-empty 'phases' mapping")
        return None, mode, substrates, heavy_invocations, errors

    unknown_phases = sorted(p for p in raw_phases if not isinstance(p, str) or p not in PHASE_INDEX)
    if unknown_phases:
        errors.append(f"phase-ledger.json contains unknown phase key(s): {', '.join(map(str, unknown_phases))}")

    claimed_phases: set[str] = set()
    claimed_explicit = ledger.get("claimed_phase") or ledger.get("current_phase")
    if claimed_explicit is not None:
        if not isinstance(claimed_explicit, str) or claimed_explicit not in PHASE_INDEX:
            errors.append(f"phase-ledger.json has invalid claimed_phase: {claimed_explicit!r}")
        else:
            claimed_phases.add(claimed_explicit)

    completed_list = ledger.get("completed_phases")
    if completed_list is not None:
        if not isinstance(completed_list, list) or any(not isinstance(p, str) or p not in PHASE_INDEX for p in completed_list):
            errors.append("phase-ledger.json completed_phases must be a list of valid phase names (p0..p10)")
        else:
            claimed_phases.update(completed_list)

    parsed_phases: dict[str, tuple[Mapping[str, Any], list[tuple[str, Mapping[str, Any]]]]] = {}
    for phase_key, phase_body in raw_phases.items():
        if not isinstance(phase_key, str) or phase_key not in PHASE_INDEX:
            continue
        if not isinstance(phase_body, Mapping):
            errors.append(f"phase {phase_key}: phase entry must be an object")
            continue
        raw_tools = phase_body.get("tools", {})
        try:
            tool_items = _iter_tools(raw_tools)
        except ValueError as exc:
            errors.append(f"phase {phase_key}: {exc}")
            continue
        parsed_phases[phase_key] = (phase_body, tool_items)

        p_status = phase_body.get("status")
        if isinstance(p_status, str) and p_status.strip().lower() in _CLOSED_PHASE_STATUSES:
            claimed_phases.add(phase_key)
        if any(
            isinstance(t.get("status"), str) and t["status"].strip().lower() in _EXECUTED_TOOL_STATUSES
            for _, t in tool_items
        ):
            claimed_phases.add(phase_key)

    if not claimed_phases:
        errors.append(f"{PHASE_ORDER_VIOLATION}: phase-ledger.json claims no executed or completed phases")
        return None, mode, substrates, heavy_invocations, errors

    max_idx = max(PHASE_INDEX[p] for p in claimed_phases)
    claimed_phase = PHASES[max_idx]

    if expected_phase is not None and max_idx < PHASE_INDEX[expected_phase]:
        errors.append(
            f"{PHASE_ORDER_VIOLATION}: claimed phase {claimed_phase} is earlier than required expected_phase {expected_phase}"
        )

    check_until = max(max_idx, PHASE_INDEX[expected_phase]) if expected_phase is not None else max_idx

    for idx in range(check_until + 1):
        phase = PHASES[idx]
        if phase not in parsed_phases:
            if _is_phase_waived_by_mode(phase, mode, merged_profile):
                continue
            errors.append(
                f"{PHASE_ORDER_VIOLATION}: phase {phase} is missing from phase-ledger.json while {claimed_phase} is claimed"
            )
            continue

        phase_body, tool_items = parsed_phases[phase]
        p_status_raw = phase_body.get("status")
        if p_status_raw is not None:
            if not isinstance(p_status_raw, str):
                errors.append(f"phase {phase}: status must be a string")
            else:
                p_status = p_status_raw.strip().lower()
                if p_status in _OPEN_PHASE_STATUSES:
                    errors.append(
                        f"{PHASE_ORDER_VIOLATION}: phase {phase} has status {p_status!r} while {claimed_phase} is claimed"
                    )
                elif p_status not in (_CLOSED_PHASE_STATUSES | _SKIPPED_TOOL_STATUSES | _WAIVED_TOOL_STATUSES):
                    errors.append(f"phase {phase}: unrecognized phase status {p_status!r}")

        if not tool_items and not _is_phase_waived_by_mode(phase, mode, merged_profile):
            errors.append(f"{PHASE_ORDER_VIOLATION}: phase {phase} records zero tools")
            continue

        tool_statuses: dict[str, str] = {}
        for tool_name, tool_entry in tool_items:
            norm_tool = _normalize_tool(tool_name)
            raw_status = tool_entry.get("status")
            if not isinstance(raw_status, str) or not raw_status.strip():
                errors.append(f"{PHASE_ORDER_VIOLATION}: phase {phase} tool {tool_name!r} missing valid status")
                continue
            status = raw_status.strip().lower()
            tool_statuses[norm_tool] = status

            ruled_out = _is_tool_ruled_out(
                phase, tool_name, mode, substrates, merged_profile, safety_assumptions_count,
            )
            inline_waiver = tool_entry.get("waiver") if isinstance(tool_entry.get("waiver"), Mapping) else tool_entry
            has_waiver = _valid_waiver_record(inline_waiver) or (phase, norm_tool) in waivers

            if status in _ERRORED_TOOL_STATUSES:
                errors.append(
                    f"{PHASE_ORDER_VIOLATION}: phase {phase} tool {tool_name!r} is {status!r} while {claimed_phase} is claimed"
                )
            elif status in _OPEN_TOOL_STATUSES:
                if not ruled_out:
                    errors.append(
                        f"{PHASE_ORDER_VIOLATION}: phase {phase} tool {tool_name!r} is {status!r} while {claimed_phase} is claimed"
                    )
            elif status in _SKIPPED_TOOL_STATUSES:
                if not ruled_out and not has_waiver:
                    errors.append(
                        f"{PHASE_ORDER_VIOLATION}: phase {phase} required tool {tool_name!r} skipped without target rule-out or attributed waiver"
                    )
            elif status in _WAIVED_TOOL_STATUSES:
                if not ruled_out and not has_waiver:
                    errors.append(
                        f"{PHASE_ORDER_VIOLATION}: phase {phase} tool {tool_name!r} waived without explicit attribution and reason"
                    )
            elif status in _DEGRADED_TOOL_STATUSES:
                if norm_tool in {"exploit-validation", "exploit_validation"}:
                    errors.append(f"phase {phase} tool {tool_name!r} cannot close in degraded mode")
                else:
                    degraded_reason = (
                        tool_entry.get("reason")
                        or tool_entry.get("degraded_reason")
                        or tool_entry.get("detail")
                        or tool_entry.get("missing_binary")
                    )
                    if not isinstance(degraded_reason, str) or not degraded_reason.strip():
                        errors.append(f"phase {phase} tool {tool_name!r} degraded without recorded reason")
            elif status not in _EXECUTED_TOOL_STATUSES:
                errors.append(f"{PHASE_ORDER_VIOLATION}: phase {phase} tool {tool_name!r} has unknown status {status!r}")

            # Collect heavy solver executions whenever the tool ran (or ran degraded).
            if status in (_EXECUTED_TOOL_STATUSES | _DEGRADED_TOOL_STATUSES):
                solver = _detect_heavy_solver(tool_name, tool_entry)
                if solver is not None:
                    raw_lock = (
                        tool_entry.get("heavy_lock")
                        or tool_entry.get("flock")
                        or tool_entry.get("lock")
                    )
                    inline_lock = raw_lock if isinstance(raw_lock, Mapping) else None
                    heavy_invocations.append(_HeavyInvocation(phase, tool_name, solver, inline_lock))

        # Hard p7 ordering rule (#1959): severity_triage must run before prepare/apply_severity_decisions
        if phase == "p7":
            prep_ran = any(
                tool_statuses.get(name) in _EXECUTED_TOOL_STATUSES
                for name in (
                    "prepare_severity_decisions",
                    "prepare-severity-decisions",
                    "apply_severity_decisions",
                    "apply-severity-decisions",
                )
            )
            triage_ran = any(
                tool_statuses.get(name) in _EXECUTED_TOOL_STATUSES
                for name in ("severity_triage", "severity-triage")
            )
            if prep_ran and not triage_ran:
                errors.append(
                    f"{PHASE_ORDER_VIOLATION}: p7 severity decision tools ran without completed severity_triage (#1959)"
                )

    return claimed_phase, mode, substrates, heavy_invocations, errors


def _iter_strings(obj: Any) -> Iterable[str]:
    if isinstance(obj, str):
        yield obj
    elif isinstance(obj, Mapping):
        for val in obj.values():
            yield from _iter_strings(val)
    elif isinstance(obj, list):
        for item in obj:
            yield from _iter_strings(item)


def _scan_cheatcodes(text: str) -> list[str]:
    hits: list[str] = []
    for label, pattern in _CHEATCODE_PATTERNS:
        if pattern.search(text):
            hits.append(label)
    return hits


def _referenced_paths(finding: Mapping[str, Any], root: str) -> list[str]:
    paths: list[str] = []
    containers: list[Mapping[str, Any]] = [finding]
    for subkey in ("real_target_proof", "execution_proof", "proof", "gates"):
        sub = finding.get(subkey)
        if isinstance(sub, Mapping):
            containers.append(sub)
            for inner in sub.values():
                if isinstance(inner, Mapping):
                    containers.append(inner)
    for container in containers:
        for key in _FINDING_PATH_KEYS:
            val = container.get(key)
            if isinstance(val, str) and val.strip():
                paths.append(val.strip())
                if root:
                    paths.append(_join_root(root, val.strip()))
        extra_files = container.get("files")
        if isinstance(extra_files, list):
            for item in extra_files:
                if isinstance(item, str) and item.strip():
                    paths.append(item.strip())
                    if root:
                        paths.append(_join_root(root, item.strip()))
    return list(dict.fromkeys(paths))


def _valid_digest(val: Any) -> bool:
    return isinstance(val, str) and bool(_SHA256_RE.fullmatch(val.strip()))


def _validate_validated_findings(
    raw_findings: Any,
    files: Mapping[str, bytes],
    *,
    root: str,
) -> tuple[int, list[_HeavyInvocation], list[str], bool]:
    """Validate ``validated-findings.json`` against ADR-0015 Three Proof Gates."""
    errors: list[str] = []
    cheatcode_violation = False
    heavy_invocations: list[_HeavyInvocation] = []

    if isinstance(raw_findings, list):
        entries: Any = raw_findings
    elif isinstance(raw_findings, Mapping):
        entries = raw_findings.get("findings")
        if entries is None:
            entries = raw_findings.get("validated_findings")
    else:
        return 0, heavy_invocations, ["validated-findings.json must be a JSON object or list"], False

    if not isinstance(entries, list):
        return 0, heavy_invocations, ["validated-findings.json requires a 'findings' list"], False

    for idx, finding in enumerate(entries):
        if not isinstance(finding, Mapping):
            errors.append(f"findings[{idx}]: must be an object")
            continue

        fid_raw = finding.get("id") or finding.get("finding_id")
        fid = fid_raw if isinstance(fid_raw, str) and fid_raw.strip() else f"findings[{idx}]"
        if not isinstance(fid_raw, str) or not fid_raw.strip():
            errors.append(f"{fid}: missing non-empty finding id")

        # Chora model_result cannot enter validated-findings.json unless reproduced
        chora_status = finding.get("chora_status") or finding.get("model_status")
        finding_status = finding.get("status")
        source_engine = _normalize_solver(finding.get("solver") or finding.get("engine") or finding.get("source"))
        if chora_status == "model_result" or (
            source_engine == "chora"
            and isinstance(finding_status, str)
            and finding_status.lower() == "model_result"
            and finding.get("reproduced") is not True
        ):
            errors.append(f"{fid}: Chora model_result cannot enter validated-findings.json without reproduction")

        if source_engine is not None:
            raw_lock = finding.get("heavy_lock") or finding.get("flock") or finding.get("lock")
            inline_lock = raw_lock if isinstance(raw_lock, Mapping) else None
            heavy_invocations.append(_HeavyInvocation("p6", f"finding:{fid}", source_engine, inline_lock))

        raw_gates = finding.get("gates")
        gates: Mapping[str, Any] = raw_gates if isinstance(raw_gates, Mapping) else {}

        # --- Gate 1: Real Target Execution Proof ---
        proof = (
            finding.get("real_target_proof")
            or finding.get("execution_proof")
            or gates.get("real_target")
            or gates.get("real_target_execution")
        )
        if not isinstance(proof, Mapping):
            errors.append(f"{fid}: Gate 1 failed: missing real_target_proof")
        else:
            if (
                proof.get("mocked") is True
                or proof.get("mocked_target") is True
                or proof.get("uses_mock_target") is True
                or (
                    isinstance(proof.get("target_kind"), str)
                    and proof["target_kind"].strip().lower() in {"mock", "stub", "fake", "synthetic", "simulated"}
                )
            ):
                cheatcode_violation = True
                errors.append(f"{fid}: {CHEATCODE_MOCK_VIOLATION}: real_target_proof uses mocked/synthetic target")

            p_status = proof.get("status")
            p_status_norm = p_status.strip().lower() if isinstance(p_status, str) else ""
            explicit_fail = (
                proof.get("verified") is False
                or proof.get("passed") is False
                or proof.get("reproduced") is False
                or p_status_norm in {"fail", "failed", "unverified", "mocked", "skipped", "model_result"}
            )
            explicit_pass = (
                proof.get("verified") is True
                or proof.get("passed") is True
                or proof.get("reproduced") is True
                or p_status_norm in {"pass", "passed", "verified", "reproduced"}
            )
            if explicit_fail or not explicit_pass:
                errors.append(f"{fid}: Gate 1 failed: real_target_proof is not verified")

            has_target = any(
                isinstance(proof.get(k), str) and bool(str(proof.get(k)).strip())
                for k in ("target", "target_artifact", "target_binary", "contract", "service", "target_sha256", "binary_sha256", "harness_path", "poc_path", "reproducer_path", "command")
            )
            has_receipt = (
                any(
                    _valid_digest(proof.get(k))
                    for k in ("receipt_sha256", "proof_sha256", "artifact_sha256", "witness_sha256", "transcript_sha256", "laplace_bundle_sha256", "stdout_sha256")
                )
                or (isinstance(proof.get("tx_hash"), str) and bool(_TX_HASH_RE.fullmatch(proof["tx_hash"].strip())))
                or type(proof.get("exit_code")) is int
            )
            if not has_target or not has_receipt:
                errors.append(f"{fid}: Gate 1 failed: real_target_proof requires target identifier and execution receipt digest/exit_code")

            for epochs_container in (
                proof,
                finding,
                proof.get("laplace") if isinstance(proof.get("laplace"), Mapping) else None,
                finding.get("laplace") if isinstance(finding.get("laplace"), Mapping) else None,
            ):
                if isinstance(epochs_container, Mapping) and "epochs_diverged" in epochs_container:
                    epochs = epochs_container["epochs_diverged"]
                    if type(epochs) is not int or epochs != 0:
                        errors.append(f"{fid}: Gate 1 failed: Laplace replay epochs_diverged must be 0 (got {epochs!r})")
                        break

        # --- Gate 2: Integrity / No-Cheatcode & No-Mock Lint ---
        lint = (
            finding.get("integrity_lint")
            or finding.get("cheatcode_lint")
            or finding.get("no_cheatcodes")
            or gates.get("no_cheatcodes")
            or gates.get("integrity")
        )
        if isinstance(lint, Mapping):
            l_status = lint.get("status")
            l_status_norm = l_status.strip().lower() if isinstance(l_status, str) else ""
            lint_violations = lint.get("violations")
            if (
                lint.get("passed") is False
                or lint.get("verified") is False
                or l_status_norm in {"fail", "failed", "violation"}
                or (isinstance(lint_violations, list) and len(lint_violations) > 0)
            ):
                cheatcode_violation = True
                errors.append(f"{fid}: {CHEATCODE_MOCK_VIOLATION}: integrity_lint reported violations")

        for flag_key in ("synthetic_memory_poke", "cheatcode_detected", "uses_mocks", "uses_cheatcodes"):
            if finding.get(flag_key) is True or (isinstance(proof, Mapping) and proof.get(flag_key) is True):
                cheatcode_violation = True
                errors.append(f"{fid}: {CHEATCODE_MOCK_VIOLATION}: forbidden flag {flag_key}=true")

        for list_key in ("cheatcodes_used", "mocks_used", "mock_markers"):
            used = finding.get(list_key)
            if isinstance(used, list) and len(used) > 0:
                cheatcode_violation = True
                errors.append(f"{fid}: {CHEATCODE_MOCK_VIOLATION}: {list_key} is non-empty ({used!r})")

        found_markers: set[str] = set()
        for text in _iter_strings(finding):
            found_markers.update(_scan_cheatcodes(text))
        for ref_path in _referenced_paths(finding, root):
            raw_ref = files.get(ref_path)
            if raw_ref is not None:
                found_markers.update(_scan_cheatcodes(raw_ref.decode("utf-8", errors="replace")))
        if found_markers:
            cheatcode_violation = True
            errors.append(
                f"{fid}: {CHEATCODE_MOCK_VIOLATION}: forbidden mock/cheatcode marker(s): {', '.join(sorted(found_markers))}"
            )

        # --- Gate 3: Counterfactual Baseline Differential ---
        cf = (
            finding.get("counterfactual_baseline")
            or finding.get("counterfactual")
            or finding.get("baseline_differential")
            or gates.get("counterfactual")
            or gates.get("counterfactual_baseline")
        )
        if not isinstance(cf, Mapping):
            errors.append(f"{fid}: Gate 3 failed: missing counterfactual_baseline differential")
        else:
            b_status = cf.get("baseline_status") or cf.get("benign_status")
            b_status_norm = b_status.strip().lower() if isinstance(b_status, str) else ""
            baseline_ok = (
                cf.get("baseline_passed") is True
                or cf.get("baseline_invariant_holds") is True
                or cf.get("benign_passed") is True
                or b_status_norm in {"pass", "passed", "holds", "ok", "clean"}
            )
            baseline_bad = (
                cf.get("baseline_passed") is False
                or cf.get("baseline_invariant_holds") is False
                or cf.get("benign_passed") is False
                or b_status_norm in {"fail", "failed", "violated", "broken"}
            )

            a_status = cf.get("attack_status") or cf.get("exploit_status")
            a_status_norm = a_status.strip().lower() if isinstance(a_status, str) else ""
            attack_breaks = (
                cf.get("attack_failed_invariant") is True
                or cf.get("attack_breaks_invariant") is True
                or cf.get("exploit_breaks_invariant") is True
                or cf.get("attack_triggered") is True
                or cf.get("invariant_violated") is True
                or a_status_norm in {"fail", "failed", "violated", "broken", "exploited", "triggered"}
            )
            attack_not_broken = (
                cf.get("attack_failed_invariant") is False
                or cf.get("attack_breaks_invariant") is False
                or cf.get("exploit_breaks_invariant") is False
                or cf.get("attack_triggered") is False
                or cf.get("invariant_violated") is False
                or a_status_norm in {"pass", "passed", "holds", "clean", "untriggered"}
            )

            cf_rejected = (
                cf.get("differential_verified") is False
                or cf.get("verified") is False
                or cf.get("passed") is False
            )

            if baseline_bad or not baseline_ok:
                errors.append(f"{fid}: Gate 3 failed: counterfactual benign baseline did not hold")
            if attack_not_broken or not attack_breaks:
                errors.append(f"{fid}: Gate 3 failed: counterfactual attack sequence did not break invariant")
            if cf_rejected:
                errors.append(f"{fid}: Gate 3 failed: counterfactual differential marked unverified")

            b_sha = cf.get("baseline_sha256") or cf.get("baseline_digest")
            a_sha = cf.get("attack_sha256") or cf.get("attack_digest")
            if isinstance(b_sha, str) and isinstance(a_sha, str) and b_sha.strip() and b_sha.strip() == a_sha.strip():
                errors.append(f"{fid}: Gate 3 failed: baseline and attack trace digests are identical")

    return len(entries), heavy_invocations, errors, cheatcode_violation


def _extract_lock_records(
    ledger: Mapping[str, Any],
    files: Mapping[str, bytes],
    *,
    root: str,
    lock_evidence_path: str | None,
) -> tuple[list[Mapping[str, Any]], list[str]]:
    records: list[Mapping[str, Any]] = []
    errors: list[str] = []

    def _collect_from_container(source_name: str, container: Any) -> None:
        if container is None:
            return
        if isinstance(container, list):
            for idx, item in enumerate(container):
                if isinstance(item, Mapping):
                    records.append(item)
                else:
                    errors.append(f"{source_name}[{idx}]: lock record must be an object")
            return
        if isinstance(container, Mapping):
            for key, item in container.items():
                if isinstance(item, Mapping):
                    merged = dict(item)
                    merged.setdefault("tool", key)
                    records.append(merged)
                else:
                    errors.append(f"{source_name}.{key}: lock record must be an object")
            return
        errors.append(f"{source_name}: heavy lock metadata must be a list or mapping")

    for field in ("heavy_solver_locks", "heavy_locks", "locks"):
        if field in ledger:
            _collect_from_container(f"phase-ledger.json:{field}", ledger[field])

    if lock_evidence_path is not None:
        full_path = _join_root(root, lock_evidence_path)
        raw = files.get(full_path) or files.get(lock_evidence_path)
        if raw is None:
            errors.append(f"heavy_solver.flock evidence file missing: {lock_evidence_path}")
        else:
            try:
                parsed = _parse_json(raw)
            except ValueError:
                errors.append(f"{lock_evidence_path}: invalid JSON")
            else:
                if isinstance(parsed, Mapping):
                    for key in ("heavy_solver_locks", "heavy_locks", "locks", "acquisitions"):
                        if key in parsed:
                            _collect_from_container(f"{lock_evidence_path}:{key}", parsed[key])
                            break
                    else:
                        if any(k in parsed for k in ("lock_file", "lock_path", "acquired")):
                            records.append(parsed)
                        else:
                            _collect_from_container(lock_evidence_path, parsed)
                else:
                    _collect_from_container(lock_evidence_path, parsed)
    else:
        for candidate in _LOCK_EVIDENCE_CANDIDATES:
            full = _join_root(root, candidate)
            raw = files.get(full)
            if raw is None and root:
                raw = files.get(candidate)
            if raw is None:
                continue
            try:
                parsed = _parse_json(raw)
            except ValueError:
                errors.append(f"{candidate}: invalid JSON")
                continue
            if isinstance(parsed, Mapping):
                for key in ("heavy_solver_locks", "heavy_locks", "locks", "acquisitions"):
                    if key in parsed:
                        _collect_from_container(f"{candidate}:{key}", parsed[key])
                        break
            elif isinstance(parsed, list):
                _collect_from_container(candidate, parsed)

    return records, errors


def _matches_lock_path(actual: str, expected: str, slot: int | None) -> bool:
    if actual == expected:
        return slot is None or slot == 0
    if not actual.startswith(expected + "."):
        return False
    suffix = actual[len(expected):]
    match = _SLOT_SUFFIX_RE.fullmatch(suffix)
    if match is None:
        return False
    parsed_slot = int(match.group(1))
    return slot is None or slot == parsed_slot


def _match_record_for_invocation(
    inv: _HeavyInvocation,
    records: list[Mapping[str, Any]],
) -> Mapping[str, Any] | None:
    if inv.inline_lock is not None:
        return inv.inline_lock
    norm_tool = _normalize_tool(inv.tool)
    for rec in records:
        rec_tool = rec.get("tool")
        rec_phase = rec.get("phase")
        rec_solver = _normalize_solver(rec.get("solver") or rec.get("engine") or rec.get("service"))
        if isinstance(rec_tool, str) and _normalize_tool(rec_tool) == norm_tool:
            if rec_phase is None or rec_phase == inv.phase:
                return rec
        if rec_solver is not None and rec_solver == inv.solver:
            if rec_phase is None or rec_phase == inv.phase:
                return rec
    return None


def _extract_wait_ms(rec: Mapping[str, Any]) -> int | None:
    for key in ("aristoteles.oikos.flock_wait_ms", "flock_wait_ms", "wait_ms"):
        if key in rec:
            val = rec[key]
            if type(val) is int and val >= 0:
                return val
            return -1  # invalid type or negative
    return None


def _extract_interval(rec: Mapping[str, Any]) -> tuple[float, float] | None | str:
    start = None
    end = None
    for key in ("acquired_at_ms", "acquired_at", "since"):
        if key in rec:
            start = rec[key]
            break
    for key in ("released_at_ms", "released_at", "until"):
        if key in rec:
            end = rec[key]
            break
    if start is None and end is None:
        return None
    if start is None or end is None:
        return "incomplete lock interval timestamps"
    if type(start) not in (int, float) or type(end) not in (int, float):
        return "lock interval timestamps must be numeric"
    if end < start:
        return "lock released_at precedes acquired_at"
    return float(start), float(end)


def _validate_heavy_solver_locks(
    invocations: list[_HeavyInvocation],
    records: list[Mapping[str, Any]],
    *,
    expected_lock_path: str,
) -> tuple[int, list[str]]:
    """Verify ``/run/oikos/locks/heavy_solver.flock`` acquisition and serialization metadata."""
    errors: list[str] = []
    total_wait_ms = 0
    intervals_by_slot: dict[int, list[tuple[float, float, str]]] = {}

    # Deduplicate invocations by (phase, tool, solver) while preserving inline lock metadata.
    unique: list[_HeavyInvocation] = []
    seen_keys: set[tuple[str, str, str]] = set()
    for inv in invocations:
        key = (inv.phase, _normalize_tool(inv.tool), inv.solver)
        if key not in seen_keys:
            seen_keys.add(key)
            unique.append(inv)

    counted_records: set[int] = set()
    for inv in unique:
        label = f"{inv.phase}/{inv.tool} ({inv.solver})"
        rec = _match_record_for_invocation(inv, records)
        if rec is None:
            errors.append(
                f"heavy_solver_flock_missing: {label} executed without {expected_lock_path} serialization evidence"
            )
            continue

        rec_id = id(rec)
        if rec_id in counted_records:
            continue
        counted_records.add(rec_id)

        if rec.get("acquired") is not True:
            errors.append(f"heavy_solver_flock_not_acquired: {label} lock record must assert acquired=true")

        slot_raw = rec.get("slot")
        slot: int | None = None
        if slot_raw is not None:
            if type(slot_raw) is not int or slot_raw < 0:
                errors.append(f"heavy_solver_flock_invalid_slot: {label} slot must be a non-negative int")
            else:
                slot = slot_raw

        lock_path = rec.get("lock_file") or rec.get("lock_path") or rec.get("path")
        if not isinstance(lock_path, str) or not _matches_lock_path(lock_path, expected_lock_path, slot):
            errors.append(
                f"heavy_solver_flock_invalid_path: {label} lock_file {lock_path!r} does not match {expected_lock_path}"
            )

        pid = rec.get("pid")
        if pid is not None and (type(pid) is not int or pid <= 0):
            errors.append(f"heavy_solver_flock_invalid_pid: {label} pid must be a positive int")

        wait_ms = _extract_wait_ms(rec)
        if wait_ms is None or wait_ms < 0:
            errors.append(
                f"heavy_solver_flock_missing_wait_ms: {label} requires non-negative integer aristoteles.oikos.flock_wait_ms / wait_ms"
            )
        else:
            total_wait_ms += wait_ms

        interval = _extract_interval(rec)
        if isinstance(interval, str):
            errors.append(f"heavy_solver_flock_invalid_interval: {label}: {interval}")
        elif interval is not None:
            slot_key = 0 if slot is None else slot
            intervals_by_slot.setdefault(slot_key, []).append((interval[0], interval[1], label))

    for slot_key, items in sorted(intervals_by_slot.items()):
        ordered = sorted(items, key=lambda entry: (entry[0], entry[1]))
        for prev, curr in zip(ordered, ordered[1:], strict=False):
            if curr[0] < prev[1]:
                errors.append(
                    f"heavy_solver_flock_overlap: slot {slot_key} held concurrently by {prev[2]} and {curr[2]}"
                )

    return total_wait_ms, errors


def _validate_negative_receipts(raw: Any) -> tuple[int, list[str], bool]:
    """Validate ``basanos.negative_receipt-v1`` discharge receipts (BASANOS-HARD-03 / SAB-ARTEX-04).

    Accepts ONLY the 4 legal discharge kinds:
    - ``cpg_dominator_proven``
    - ``smt_unsat_proven``
    - ``dynamic_challenge_falsified`` (with strict non-tarpit & handler-coverage guards)
    - ``explicit_human_waiver_signed``

    Free-text prose (e.g. ``"tested, nothing found"``) and WAF/decoy tarpit runs fail closed.
    """
    errors: list[str] = []
    harness_blocked_or_decoy = False

    if isinstance(raw, list):
        receipts = raw
    elif isinstance(raw, Mapping):
        if "receipts" in raw:
            if not isinstance(raw["receipts"], list):
                return 0, ["negative_receipts: 'receipts' must be a list"], False
            receipts = raw["receipts"]
        elif "negative_receipts" in raw:
            if not isinstance(raw["negative_receipts"], list):
                return 0, ["negative_receipts: 'negative_receipts' must be a list"], False
            receipts = raw["negative_receipts"]
        else:
            receipts = [raw]
    else:
        return (
            0,
            [
                f"negative_receipts: free-text prose or non-object discharge is invalid; "
                f"expected {NEGATIVE_RECEIPT_SCHEMA} object(s)"
            ],
            False,
        )

    for idx, item in enumerate(receipts):
        if not isinstance(item, Mapping):
            errors.append(
                f"negative_receipts[{idx}]: free-text prose is structurally invalid as a discharge proof; "
                f"expected {NEGATIVE_RECEIPT_SCHEMA} object"
            )
            continue

        rid = item.get("receipt_id")
        label = rid.strip() if isinstance(rid, str) and rid.strip() else f"negative_receipts[{idx}]"

        if item.get("schema") != NEGATIVE_RECEIPT_SCHEMA:
            errors.append(
                f"{label}: schema must be {NEGATIVE_RECEIPT_SCHEMA!r}, got {item.get('schema')!r}"
            )
        if not isinstance(rid, str) or not rid.strip():
            errors.append(f"{label}: missing non-empty receipt_id")
        anchor_id = item.get("subject_anchor_id")
        if not isinstance(anchor_id, str) or not anchor_id.strip():
            errors.append(f"{label}: missing non-empty subject_anchor_id")
        hyp_class = item.get("hypothesis_class")
        if not isinstance(hyp_class, str) or not hyp_class.strip():
            errors.append(f"{label}: missing non-empty hypothesis_class")
        recorded_at = item.get("recorded_at_utc")
        if recorded_at is not None and (not isinstance(recorded_at, str) or not recorded_at.strip()):
            errors.append(f"{label}: recorded_at_utc must be a non-empty string when provided")

        discharge_kind = item.get("discharge_kind")
        if not isinstance(discharge_kind, str) or discharge_kind not in NEGATIVE_RECEIPT_DISCHARGE_KINDS:
            errors.append(
                f"{label}: invalid discharge_kind {discharge_kind!r}; "
                f"free-text prose is rejected, must be one of {sorted(NEGATIVE_RECEIPT_DISCHARGE_KINDS)}"
            )
            continue

        evidence = item.get("evidence")
        if not isinstance(evidence, Mapping):
            errors.append(f"{label}: evidence must be a JSON object")
            if discharge_kind == "dynamic_challenge_falsified":
                harness_blocked_or_decoy = True
                errors.append(f"{label}: {HARNESS_BLOCKED_OR_DECOY}: missing dynamic challenge evidence")
            continue

        if discharge_kind == "cpg_dominator_proven":
            rule_id = evidence.get("souffle_rule_id")
            merkle_root = evidence.get("cpg_facts_merkle_root")
            if not isinstance(rule_id, str) or not rule_id.strip():
                errors.append(f"{label}: cpg_dominator_proven requires non-empty evidence.souffle_rule_id")
            if not isinstance(merkle_root, str) or not _SHA256_RE.match(merkle_root):
                errors.append(f"{label}: cpg_dominator_proven requires valid SHA-256 evidence.cpg_facts_merkle_root")

        elif discharge_kind == "smt_unsat_proven":
            smt_sha = evidence.get("logos_smt_receipt_sha256")
            if not isinstance(smt_sha, str) or not _SHA256_RE.match(smt_sha):
                errors.append(f"{label}: smt_unsat_proven requires valid SHA-256 evidence.logos_smt_receipt_sha256")

        elif discharge_kind == "dynamic_challenge_falsified":
            harness = evidence.get("harness_run")
            if not isinstance(harness, Mapping):
                harness_blocked_or_decoy = True
                errors.append(f"{label}: {HARNESS_BLOCKED_OR_DECOY}: missing evidence.harness_run object")
                continue

            test_symbol = harness.get("test_symbol")
            if not isinstance(test_symbol, str) or not test_symbol.strip():
                errors.append(f"{label}: dynamic_challenge_falsified requires non-empty harness_run.test_symbol")

            exit_code = harness.get("exit_code")
            if type(exit_code) is not int or exit_code != 0:
                harness_blocked_or_decoy = True
                errors.append(
                    f"{label}: {HARNESS_BLOCKED_OR_DECOY}: harness_run.exit_code must be 0, got {exit_code!r}"
                )

            lines_hit = harness.get("target_handler_lines_hit")
            if type(lines_hit) is not int or lines_hit <= 0:
                harness_blocked_or_decoy = True
                errors.append(
                    f"{label}: {HARNESS_BLOCKED_OR_DECOY}: harness_run.target_handler_lines_hit must be > 0, got {lines_hit!r}"
                )

            lines_total = harness.get("target_handler_lines_total")
            if lines_total is not None:
                if type(lines_total) is not int or lines_total <= 0:
                    errors.append(f"{label}: harness_run.target_handler_lines_total must be a positive integer")
                elif type(lines_hit) is int and lines_hit > lines_total:
                    errors.append(
                        f"{label}: harness_run.target_handler_lines_hit ({lines_hit}) exceeds target_handler_lines_total ({lines_total})"
                    )

            baseline_code = harness.get("baseline_status_code")
            adversarial_code = harness.get("adversarial_status_code")
            if type(baseline_code) is not int or type(adversarial_code) is not int:
                harness_blocked_or_decoy = True
                errors.append(
                    f"{label}: {HARNESS_BLOCKED_OR_DECOY}: baseline_status_code and adversarial_status_code must be integers"
                )
            elif baseline_code == adversarial_code:
                harness_blocked_or_decoy = True
                if baseline_code in _TARPIT_STATUS_CODES:
                    errors.append(
                        f"{label}: {HARNESS_BLOCKED_OR_DECOY}: identical tarpit status code {baseline_code} on baseline and adversarial probe"
                    )
                else:
                    errors.append(
                        f"{label}: {HARNESS_BLOCKED_OR_DECOY}: baseline_status_code ({baseline_code}) equals adversarial_status_code ({adversarial_code})"
                    )
            elif baseline_code in _TARPIT_STATUS_CODES:
                harness_blocked_or_decoy = True
                errors.append(
                    f"{label}: {HARNESS_BLOCKED_OR_DECOY}: baseline request returned blocked/tarpit status code {baseline_code}"
                )

            decoy_check = harness.get("decoy_anomaly_check")
            if decoy_check != "PASS_NON_TARPIT":
                harness_blocked_or_decoy = True
                errors.append(
                    f"{label}: {HARNESS_BLOCKED_OR_DECOY}: harness_run.decoy_anomaly_check must be 'PASS_NON_TARPIT', got {decoy_check!r}"
                )

        elif discharge_kind == "explicit_human_waiver_signed":
            signer = (
                evidence.get("signed_by")
                or evidence.get("operator_id")
                or evidence.get("waived_by")
                or evidence.get("decision_id")
                or evidence.get("inbox_decision_id")
                or evidence.get("waiver_decision_id")
            )
            sig = (
                evidence.get("ed25519_signature")
                or evidence.get("signature")
                or evidence.get("ledger_receipt_sha256")
                or evidence.get("merkle_root")
            )
            if not isinstance(signer, str) or not signer.strip():
                errors.append(
                    f"{label}: explicit_human_waiver_signed requires operator attribution "
                    "(signed_by, operator_id, waived_by, or inbox_decision_id)"
                )
            if not isinstance(sig, str) or not sig.strip():
                errors.append(
                    f"{label}: explicit_human_waiver_signed requires signed cryptographic proof "
                    "(ed25519_signature, signature, or ledger_receipt_sha256)"
                )

    return len(receipts), errors, harness_blocked_or_decoy


def basanos_telemetry_attributes(
    *,
    phase: str,
    tool: str,
    ledger_status: str,
    flock_wait_ms: int | None = None,
) -> dict[str, Any]:
    """Build ADR-0014 / ADR-0015 §4.2 Weaver-compliant span attributes for Basanos telemetry."""
    if phase not in PHASE_INDEX:
        raise ValueError(f"invalid Basanos phase: {phase!r}")
    if not isinstance(tool, str) or not tool.strip():
        raise ValueError("Basanos tool name must be non-empty")
    valid_statuses = frozenset({"ran", "skipped", "degraded", "waived", "open", "errored"})
    if ledger_status not in valid_statuses:
        raise ValueError(f"invalid Basanos ledger_status: {ledger_status!r}")
    attrs: dict[str, Any] = {
        "aristoteles.basanos.phase": phase,
        "aristoteles.basanos.tool": tool.strip(),
        "aristoteles.basanos.ledger_status": ledger_status,
    }
    if flock_wait_ms is not None:
        if type(flock_wait_ms) is not int or flock_wait_ms < 0:
            raise ValueError("flock_wait_ms must be a non-negative integer")
        attrs["aristoteles.oikos.flock_wait_ms"] = flock_wait_ms
    return attrs


class BasanosValidator:
    """Validates Basanos assurance runs before Praxis commits outputs to canonical state (TM-4).

    Enforces:
    - ``phase-ledger.json`` closure completeness across ``p0``..``p10``,
    - Three-Gate ``validated-findings.json`` receipts (real-target proof, no-cheatcode/no-mock
      lint, and counterfactual baseline differential), and
    - ``/run/oikos/locks/heavy_solver.flock`` serialization metadata (with
      ``aristoteles.oikos.flock_wait_ms`` telemetry compatibility) when heavy solvers execute.
    """

    protocol_version = 1

    async def validate(self, source: ValidationInput, check: Check) -> CheckResult:
        try:
            cfg = _parse_parameters(check.parameters)
        except ValueError:
            return CheckResult(check.check_id, CheckStatus.ERROR, "invalid_basanos_parameters")

        files = dict(source.files)
        ledger_key = _join_root(cfg.root, cfg.ledger_path)
        raw_ledger = files.get(ledger_key)
        if raw_ledger is None:
            return CheckResult(
                check.check_id,
                CheckStatus.FAIL,
                "basanos_phase_ledger_missing",
                stderr=f"{ledger_key}: required phase-ledger.json is missing",
            )
        try:
            ledger = _parse_json(raw_ledger)
        except ValueError:
            return CheckResult(
                check.check_id,
                CheckStatus.FAIL,
                "basanos_phase_ledger_invalid",
                stderr=f"{ledger_key}: not valid strict JSON",
            )
        if not isinstance(ledger, Mapping):
            return CheckResult(
                check.check_id,
                CheckStatus.FAIL,
                "basanos_phase_ledger_invalid",
                stderr=f"{ledger_key}: root must be a JSON object",
            )

        # Optional target-profile.json
        profile: Mapping[str, Any] | None = None
        profile_key = _join_root(cfg.root, cfg.target_profile_path)
        if profile_key in files:
            try:
                parsed_profile = _parse_json(files[profile_key])
            except ValueError:
                return CheckResult(
                    check.check_id,
                    CheckStatus.FAIL,
                    "basanos_phase_ledger_invalid",
                    stderr=f"{profile_key}: not valid strict JSON",
                )
            if not isinstance(parsed_profile, Mapping):
                return CheckResult(
                    check.check_id,
                    CheckStatus.FAIL,
                    "basanos_phase_ledger_invalid",
                    stderr=f"{profile_key}: root must be a JSON object",
                )
            profile = parsed_profile

        # Optional safety-assumptions.json (for p5 assumption-challenge dynamic rule-out)
        safety_assumptions_count: int | None = None
        assumptions_key = _join_root(cfg.root, cfg.safety_assumptions_path)
        if assumptions_key in files:
            try:
                parsed_assumptions = _parse_json(files[assumptions_key])
            except ValueError:
                return CheckResult(
                    check.check_id,
                    CheckStatus.FAIL,
                    "basanos_phase_ledger_invalid",
                    stderr=f"{assumptions_key}: not valid strict JSON",
                )
            if isinstance(parsed_assumptions, list):
                safety_assumptions_count = len(parsed_assumptions)
            elif isinstance(parsed_assumptions, Mapping) and isinstance(parsed_assumptions.get("assumptions"), list):
                safety_assumptions_count = len(parsed_assumptions["assumptions"])
            else:
                return CheckResult(
                    check.check_id,
                    CheckStatus.FAIL,
                    "basanos_phase_ledger_invalid",
                    stderr=f"{assumptions_key}: must be a JSON list or object with 'assumptions' list",
                )

        # 1. Phase ledger closure completeness
        claimed_phase, mode, substrates, ledger_heavy, ledger_errors = _validate_phase_ledger(
            ledger,
            profile=profile,
            safety_assumptions_count=safety_assumptions_count,
            expected_phase=cfg.expected_phase,
            mode_override=cfg.engagement_mode,
        )

        # 2. Three-Gate validated-findings.json receipts
        findings_key = _join_root(cfg.root, cfg.findings_path)
        findings_present = findings_key in files
        phase_requires_findings = claimed_phase is not None and PHASE_INDEX[claimed_phase] >= PHASE_INDEX["p6"]
        findings_missing = False
        findings_errors: list[str] = []
        cheatcode_violation = False
        findings_heavy: list[_HeavyInvocation] = []
        findings_count = 0

        if findings_present:
            try:
                parsed_findings = _parse_json(files[findings_key])
            except ValueError:
                findings_errors.append(f"{findings_key}: not valid strict JSON")
            else:
                findings_count, findings_heavy, findings_errors, cheatcode_violation = _validate_validated_findings(
                    parsed_findings, files, root=cfg.root,
                )
        elif cfg.require_validated_findings or phase_requires_findings:
            findings_missing = True
            findings_errors.append(f"{findings_key}: required validated-findings.json is missing for phase {claimed_phase or 'unknown'}")

        # 3. Optional basanos.negative_receipt-v1 verification (BASANOS-HARD-03 / SAB-ARTEX-04)
        negative_receipts_count = 0
        negative_receipts_missing = False
        negative_receipts_errors: list[str] = []
        harness_blocked_or_decoy = False
        if cfg.negative_receipts_path is not None:
            neg_key = _join_root(cfg.root, cfg.negative_receipts_path)
            if neg_key in files:
                try:
                    parsed_neg = _parse_json(files[neg_key])
                except ValueError:
                    negative_receipts_errors.append(f"{neg_key}: not valid strict JSON")
                else:
                    (
                        negative_receipts_count,
                        negative_receipts_errors,
                        harness_blocked_or_decoy,
                    ) = _validate_negative_receipts(parsed_neg)
            else:
                negative_receipts_missing = True
                negative_receipts_errors.append(
                    f"{neg_key}: required {NEGATIVE_RECEIPT_SCHEMA} file is missing"
                )

        # 4. /run/oikos/locks/heavy_solver.flock serialization verification
        ledger_phase_solvers = {(inv.phase, inv.solver) for inv in ledger_heavy}
        extra_finding_heavy = [
            inv for inv in findings_heavy
            if inv.inline_lock is not None or (inv.phase, inv.solver) not in ledger_phase_solvers
        ]
        all_heavy = [*ledger_heavy, *extra_finding_heavy]
        lock_errors: list[str] = []
        total_flock_wait_ms = 0
        if cfg.require_heavy_lock and all_heavy:
            lock_records, parse_lock_errors = _extract_lock_records(
                ledger, files, root=cfg.root, lock_evidence_path=cfg.lock_evidence_path,
            )
            lock_errors.extend(parse_lock_errors)
            total_flock_wait_ms, verify_lock_errors = _validate_heavy_solver_locks(
                all_heavy, lock_records, expected_lock_path=cfg.expected_lock_path,
            )
            lock_errors.extend(verify_lock_errors)

        all_errors = [*ledger_errors, *findings_errors, *negative_receipts_errors, *lock_errors]
        if all_errors:
            if ledger_errors:
                reason = "basanos_phase_ledger_incomplete"
            elif cheatcode_violation:
                reason = "basanos_cheatcode_mock_violation"
            elif findings_missing:
                reason = "basanos_validated_findings_missing"
            elif findings_errors:
                reason = "basanos_validated_findings_rejected"
            elif negative_receipts_missing:
                reason = "basanos_negative_receipts_missing"
            elif harness_blocked_or_decoy:
                reason = HARNESS_BLOCKED_OR_DECOY
            elif negative_receipts_errors:
                reason = "basanos_negative_receipts_rejected"
            else:
                reason = "basanos_heavy_lock_violation"
            return CheckResult(
                check.check_id,
                CheckStatus.FAIL,
                reason,
                stderr="\n".join(all_errors[:_MAX_ERRORS]),
            )

        assert claimed_phase is not None
        evidence = {
            "schema": "praxis.basanos-validation-v1",
            "claimed_phase": claimed_phase,
            "engagement_mode": mode,
            "substrates": sorted(substrates) if substrates is not None else [],
            "validated_findings_count": findings_count,
            "negative_receipts_count": negative_receipts_count,
            "heavy_solvers_verified": sorted({inv.solver for inv in all_heavy}),
            "heavy_solver_invocations": len({(inv.phase, _normalize_tool(inv.tool), inv.solver) for inv in all_heavy}),
            "telemetry": basanos_telemetry_attributes(
                phase=claimed_phase,
                tool="basanos-validator",
                ledger_status="ran",
                flock_wait_ms=total_flock_wait_ms,
            ),
        }
        return CheckResult(
            check.check_id,
            CheckStatus.PASS,
            "basanos_run_verified",
            stdout=canonical_bytes(evidence).decode("utf-8"),
        )
