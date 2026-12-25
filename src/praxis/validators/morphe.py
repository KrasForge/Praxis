"""Domain IV Hardware, EDA & Physical Verification validator (ADR-0018 / MORPHE-109, 116).

Fails closed before Modulo Reviewer Inbox tapeout/bitstream promotion whenever a
``morphe.signoff_receipt-v1.json`` capsule violates any ADR-0018 invariant:
1. **Formal SVA & Cover Vacuity (`SAB-HW-01`):** ``cover_vacuity_failures == 0`` and valid
   ``formal_sva_status`` (``proved_unbounded`` required at Tier 3).
2. **CDC Structural Assurance (`SAB-HW-02`):** ``cdc_souffle_violations == 0``.
3. **SystemRDL Single Source of Truth (`SAB-HW-03`):** ``artifacts.systemrdl_sha256`` matches
   expected digest, workspace ``registers.rdl`` bytes (if present), and firmware/RTL header hashes.
4. **Physical & Multi-Physics Closure:** ``drc_violations == 0``, ``lvs_mismatches == 0``,
   ``sta_worst_setup_slack_ns >= 0``, ``sta_worst_hold_slack_ns >= 0``, and explicit Chora
   ``chora_worst_droop_mv`` & ``chora_peak_junction_c`` within bounds (zero-guess ``SAB-HW-05``).
5. **Foundry NDA Air-Gap & ``TLP:RED`` Custody (`SAB-HW-06`):** when ``pdk_nda_airgap`` is active,
   enforces zero external network egress, ``TLP:RED`` custody classification, zero cloud LLM egress,
   and ``--unshare-net`` sandbox isolation.
6. **``heavy_solver.flock`` Serialization (`MORPHE-109`):** verifies lock acquisition, slot index,
   and ``aristoteles.oikos.heavy_solver_flock_wait_ms`` / ``aristoteles.oikos.flock_wait_ms``.
7. **Zero-Content ``aristoteles.morphe.*`` OTel Telemetry (`MORPHE-116`, `OBS-INV-01`):** validates
   telemetry against ``registry/aristoteles_otel.yaml`` and blocks ``aristoteles.morphe.nda_pdk_name``
   and ``aristoteles.morphe.proprietary_rtl_source``.
"""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass
import math
from pathlib import PurePosixPath
import re
import tomllib
from typing import Any, TypeGuard

from praxis._shared import canonical_bytes, sha256_hex
from praxis.kernel.contracts import Check
from praxis.kernel.parsing import load_value
from praxis.observability.flight_recorder import (
    FORBIDDEN_CONTENT_ATTRIBUTES,
    RESTRICTED_CUSTODY_CLASSES,
    root_trace_context,
)
from praxis.observability.registry import load_otel_registry, validate_spans_against_registry
from praxis.validators.protocol import CheckResult, CheckStatus, ValidationInput

MORPHE_SIGNOFF = "morphe-signoff"
MORPHE_SIGNOFF_SCHEMA = "aristoteles.morphe.signoff_receipt-v1"
DEFAULT_HEAVY_LOCK_PATH = "/run/oikos/locks/heavy_solver.flock"
DEFAULT_MAX_DROOP_MV = 110.0
DEFAULT_MAX_JUNCTION_C = 125.0

_MAX_ERRORS = 20
_SHA256_RE = re.compile(r"^(?:sha256:)?([0-9a-f]{64})$")
_GIT_SHA_RE = re.compile(r"^[0-9a-f]{7,64}$")
_SLOT_SUFFIX_RE = re.compile(r"\.([0-9]+)$")

_VALID_CUSTODY_MODES = frozenset({"open_pdk_local", "pdk_nda_airgap"})
_VALID_FORMAL_STATUSES = frozenset({"proved_unbounded", "proved_bounded", "passed"})

_PARAMETERS = frozenset({
    "receipt_path",
    "systemrdl_path",
    "firmware_manifest_path",
    "hardware_profile_path",
    "lock_evidence_path",
    "spans_path",
    "root",
    "expected_systemrdl_sha256",
    "max_droop_mv",
    "max_junction_c",
    "min_setup_slack_ns",
    "min_hold_slack_ns",
    "min_mutation_kill_rate",
    "require_heavy_lock",
    "expected_lock_path",
    "require_pdk_nda_airgap",
})


@dataclass(frozen=True)
class _Config:
    receipt_path: str
    systemrdl_path: str | None
    firmware_manifest_path: str | None
    hardware_profile_path: str | None
    lock_evidence_path: str | None
    spans_path: str | None
    root: str
    expected_systemrdl_sha256: str | None
    max_droop_mv: float
    max_junction_c: float
    min_setup_slack_ns: float
    min_hold_slack_ns: float
    min_mutation_kill_rate: float
    require_heavy_lock: bool
    expected_lock_path: str
    require_pdk_nda_airgap: bool


def _rel_posix(value: Any) -> str:
    if not isinstance(value, str) or not value or "\x00" in value:
        raise ValueError("invalid path")
    path = PurePosixPath(value)
    if path.is_absolute() or ".." in path.parts:
        raise ValueError("path outside workspace")
    return str(path)


def _join_root(root: str, rel: str) -> str:
    return f"{root.rstrip('/')}/{rel}" if root else rel


def _normalize_sha256(raw: Any) -> str | None:
    if not isinstance(raw, str):
        return None
    match = _SHA256_RE.fullmatch(raw.strip().lower())
    return match.group(1) if match else None


def _is_finite_number(value: Any) -> TypeGuard[int | float]:
    return isinstance(value, (int, float)) and not isinstance(value, bool) and math.isfinite(float(value))


def _lock_path_matches(actual: str, expected: str) -> bool:
    if actual == expected:
        return True
    match = _SLOT_SUFFIX_RE.search(actual)
    return bool(match and actual[: match.start()] == expected)


def _parse_json(raw: bytes) -> Any:
    try:
        return load_value(raw.decode("utf-8"))
    except (UnicodeError, ValueError, RecursionError, TypeError, AttributeError) as exc:
        raise ValueError("invalid JSON") from exc


def _parse_parameters(params: Mapping[str, Any]) -> _Config:
    if set(params) - _PARAMETERS:
        raise ValueError("unknown morphe-signoff parameter")

    root_raw = params.get("root", "")
    if (
        not isinstance(root_raw, str)
        or root_raw.startswith("/")
        or "\x00" in root_raw
        or ".." in PurePosixPath(root_raw).parts
    ):
        raise ValueError("invalid root")
    root = root_raw.rstrip("/") + "/" if root_raw else ""

    max_droop = params.get("max_droop_mv", DEFAULT_MAX_DROOP_MV)
    if not _is_finite_number(max_droop) or float(max_droop) <= 0.0:
        raise ValueError("invalid max_droop_mv")

    max_junction = params.get("max_junction_c", DEFAULT_MAX_JUNCTION_C)
    if not _is_finite_number(max_junction) or float(max_junction) <= 0.0:
        raise ValueError("invalid max_junction_c")

    min_setup = params.get("min_setup_slack_ns", 0.0)
    if not _is_finite_number(min_setup):
        raise ValueError("invalid min_setup_slack_ns")

    min_hold = params.get("min_hold_slack_ns", 0.0)
    if not _is_finite_number(min_hold):
        raise ValueError("invalid min_hold_slack_ns")

    min_kill = params.get("min_mutation_kill_rate", 0.0)
    if not _is_finite_number(min_kill) or not 0.0 <= float(min_kill) <= 1.0:
        raise ValueError("invalid min_mutation_kill_rate")

    require_heavy_lock = params.get("require_heavy_lock", True)
    if type(require_heavy_lock) is not bool:
        raise ValueError("invalid require_heavy_lock")

    require_airgap = params.get("require_pdk_nda_airgap", False)
    if type(require_airgap) is not bool:
        raise ValueError("invalid require_pdk_nda_airgap")

    expected_lock_path = params.get("expected_lock_path", DEFAULT_HEAVY_LOCK_PATH)
    if not isinstance(expected_lock_path, str) or not expected_lock_path.startswith("/") or "\x00" in expected_lock_path:
        raise ValueError("invalid expected_lock_path")

    exp_rdl_raw = params.get("expected_systemrdl_sha256")
    exp_rdl: str | None = None
    if exp_rdl_raw is not None:
        exp_rdl = _normalize_sha256(exp_rdl_raw)
        if exp_rdl is None:
            raise ValueError("invalid expected_systemrdl_sha256")

    def _opt_path(key: str) -> str | None:
        raw = params.get(key)
        return None if raw is None else _rel_posix(raw)

    return _Config(
        receipt_path=_rel_posix(params.get("receipt_path", "morphe.signoff_receipt-v1.json")),
        systemrdl_path=_opt_path("systemrdl_path"),
        firmware_manifest_path=_opt_path("firmware_manifest_path"),
        hardware_profile_path=_opt_path("hardware_profile_path"),
        lock_evidence_path=_opt_path("lock_evidence_path"),
        spans_path=_opt_path("spans_path"),
        root=root,
        expected_systemrdl_sha256=exp_rdl,
        max_droop_mv=float(max_droop),
        max_junction_c=float(max_junction),
        min_setup_slack_ns=float(min_setup),
        min_hold_slack_ns=float(min_hold),
        min_mutation_kill_rate=float(min_kill),
        require_heavy_lock=require_heavy_lock,
        expected_lock_path=expected_lock_path,
        require_pdk_nda_airgap=require_airgap,
    )


def _validate_structure(receipt: Mapping[str, Any]) -> tuple[int, str, list[str]]:
    errors: list[str] = []
    if receipt.get("schema") != MORPHE_SIGNOFF_SCHEMA:
        errors.append(f"morphe receipt schema must be {MORPHE_SIGNOFF_SCHEMA!r}")

    capsule_id = receipt.get("capsule_id")
    if not isinstance(capsule_id, str) or not capsule_id.strip():
        errors.append("morphe receipt requires non-empty capsule_id")

    tier = receipt.get("tier")
    if type(tier) is not int or tier not in (1, 2, 3):
        errors.append(f"morphe receipt tier must be 1, 2, or 3 (got {tier!r})")
        tier_val = 3
    else:
        tier_val = tier

    pdk = receipt.get("pdk")
    if not isinstance(pdk, str) or not pdk.strip():
        errors.append("morphe receipt requires non-empty pdk")

    custody_mode = receipt.get("custody_mode")
    if not isinstance(custody_mode, str) or custody_mode not in _VALID_CUSTODY_MODES:
        errors.append(
            f"morphe receipt custody_mode must be one of {sorted(_VALID_CUSTODY_MODES)} (got {custody_mode!r})"
        )
        custody_val = "open_pdk_local"
    else:
        custody_val = custody_mode

    if tier_val >= 2:
        approval_ref = receipt.get("modulo_inbox_approval_ref")
        if not isinstance(approval_ref, str) or not approval_ref.startswith("modulo://approvals/"):
            errors.append(
                "Tier 2/3 morphe receipt requires modulo_inbox_approval_ref starting with 'modulo://approvals/'"
            )

    return tier_val, custody_val, errors


def _validate_systemrdl_and_artifacts(
    receipt: Mapping[str, Any],
    *,
    tier: int,
    files: Mapping[str, bytes],
    cfg: _Config,
) -> list[str]:
    errors: list[str] = []
    artifacts = receipt.get("artifacts")
    if not isinstance(artifacts, Mapping):
        return ["SAB-HW-03: morphe receipt missing 'artifacts' object"]

    rtl_sha = artifacts.get("rtl_commit_sha")
    if not isinstance(rtl_sha, str) or not _GIT_SHA_RE.fullmatch(rtl_sha.strip().lower()):
        errors.append("artifacts.rtl_commit_sha must be a valid hex commit SHA")

    rdl_digest = _normalize_sha256(artifacts.get("systemrdl_sha256"))
    if rdl_digest is None:
        errors.append("SAB-HW-03: artifacts.systemrdl_sha256 must be a valid SHA-256 digest")
        return errors

    if cfg.expected_systemrdl_sha256 is not None and rdl_digest != cfg.expected_systemrdl_sha256:
        errors.append(
            f"SAB-HW-03: artifacts.systemrdl_sha256 ({rdl_digest}) does not match expected "
            f"({cfg.expected_systemrdl_sha256})"
        )

    for sibling_key in ("firmware_systemrdl_sha256", "rtl_systemrdl_sha256"):
        if sibling_key in artifacts:
            sibling_digest = _normalize_sha256(artifacts[sibling_key])
            if sibling_digest is None or sibling_digest != rdl_digest:
                errors.append(
                    f"SAB-HW-03: artifacts.{sibling_key} drifted from artifacts.systemrdl_sha256"
                )

    rdl_rel = cfg.systemrdl_path or ("registers.rdl" if _join_root(cfg.root, "registers.rdl") in files else None)
    if rdl_rel is not None:
        rdl_key = _join_root(cfg.root, rdl_rel)
        if rdl_key not in files:
            errors.append(f"SAB-HW-03: configured systemrdl_path {rdl_key!r} is missing")
        else:
            actual_rdl_digest = sha256_hex(files[rdl_key])
            if actual_rdl_digest != rdl_digest:
                errors.append(
                    f"SAB-HW-03: {rdl_key} SHA-256 ({actual_rdl_digest}) mismatches receipt "
                    f"artifacts.systemrdl_sha256 ({rdl_digest})"
                )

    fw_rel = cfg.firmware_manifest_path or (
        "firmware_mmio.json" if _join_root(cfg.root, "firmware_mmio.json") in files else None
    )
    if fw_rel is not None:
        fw_key = _join_root(cfg.root, fw_rel)
        if fw_key not in files:
            errors.append(f"SAB-HW-03: configured firmware_manifest_path {fw_key!r} is missing")
        else:
            try:
                fw_doc = _parse_json(files[fw_key])
            except ValueError:
                errors.append(f"SAB-HW-03: {fw_key} is not valid strict JSON")
            else:
                if not isinstance(fw_doc, Mapping):
                    errors.append(f"SAB-HW-03: {fw_key} root must be a JSON object")
                else:
                    fw_digest = _normalize_sha256(fw_doc.get("systemrdl_sha256"))
                    if fw_digest is None or fw_digest != rdl_digest:
                        errors.append(
                            f"SAB-HW-03: {fw_key} systemrdl_sha256 ({fw_digest}) drifted from "
                            f"receipt artifacts.systemrdl_sha256 ({rdl_digest})"
                        )

    if tier == 3:
        gds_digest = _normalize_sha256(artifacts.get("gdsii_sha256"))
        bitstream_digest = _normalize_sha256(artifacts.get("bitstream_sha256"))
        if gds_digest is None and bitstream_digest is None:
            errors.append("Tier 3 morphe receipt requires valid artifacts.gdsii_sha256 or artifacts.bitstream_sha256")
    elif "gdsii_sha256" in artifacts and _normalize_sha256(artifacts["gdsii_sha256"]) is None:
        errors.append("artifacts.gdsii_sha256 must be a valid SHA-256 digest when present")

    return errors


def _validate_verification_gates(
    receipt: Mapping[str, Any],
    *,
    tier: int,
    cfg: _Config,
) -> tuple[list[str], list[str], list[str]]:
    """Return ``(vacuity_errors, cdc_errors, physical_errors)``."""
    vacuity_errors: list[str] = []
    cdc_errors: list[str] = []
    physical_errors: list[str] = []

    gates = receipt.get("verification_gates")
    if not isinstance(gates, Mapping):
        msg = "morphe receipt missing 'verification_gates' object"
        return [msg], [], []

    # SAB-HW-01: Formal SVA & cover vacuity
    formal_status = gates.get("formal_sva_status")
    if not isinstance(formal_status, str) or formal_status not in _VALID_FORMAL_STATUSES:
        vacuity_errors.append(
            f"SAB-HW-01: verification_gates.formal_sva_status must be one of {sorted(_VALID_FORMAL_STATUSES)} "
            f"(got {formal_status!r})"
        )
    elif tier == 3 and formal_status != "proved_unbounded":
        vacuity_errors.append(
            f"SAB-HW-01: Tier 3 sign-off requires formal_sva_status == 'proved_unbounded' (got {formal_status!r})"
        )

    cover_vacuity = gates.get("cover_vacuity_failures")
    if type(cover_vacuity) is not int or cover_vacuity != 0:
        vacuity_errors.append(
            f"SAB-HW-01: verification_gates.cover_vacuity_failures must be 0 (got {cover_vacuity!r})"
        )

    # SAB-HW-02: CDC Souffle violations
    cdc_violations = gates.get("cdc_souffle_violations")
    if type(cdc_violations) is not int or cdc_violations != 0:
        cdc_errors.append(
            f"SAB-HW-02: verification_gates.cdc_souffle_violations must be 0 (got {cdc_violations!r})"
        )

    # Physical & timing sign-off: DRC, LVS, STA setup & hold
    drc = gates.get("drc_violations")
    if type(drc) is not int or drc != 0:
        physical_errors.append(f"verification_gates.drc_violations must be 0 (got {drc!r})")

    lvs = gates.get("lvs_mismatches")
    if type(lvs) is not int or lvs != 0:
        physical_errors.append(f"verification_gates.lvs_mismatches must be 0 (got {lvs!r})")

    setup_slack = gates.get("sta_worst_setup_slack_ns")
    if not _is_finite_number(setup_slack):
        physical_errors.append("verification_gates.sta_worst_setup_slack_ns must be a finite number")
    elif float(setup_slack) < cfg.min_setup_slack_ns:
        physical_errors.append(
            f"verification_gates.sta_worst_setup_slack_ns ({float(setup_slack):.4f} ns) "
            f"< minimum ({cfg.min_setup_slack_ns:.4f} ns)"
        )

    hold_slack = gates.get("sta_worst_hold_slack_ns")
    if not _is_finite_number(hold_slack):
        physical_errors.append("verification_gates.sta_worst_hold_slack_ns must be a finite number")
    elif float(hold_slack) < cfg.min_hold_slack_ns:
        physical_errors.append(
            f"verification_gates.sta_worst_hold_slack_ns ({float(hold_slack):.4f} ns) "
            f"< minimum ({cfg.min_hold_slack_ns:.4f} ns)"
        )

    # Optional HDL mutation kill rate
    if "hdl_mutation_kill_rate" in gates:
        kill_rate = gates["hdl_mutation_kill_rate"]
        if not _is_finite_number(kill_rate) or not 0.0 <= float(kill_rate) <= 1.0:
            physical_errors.append("verification_gates.hdl_mutation_kill_rate must be in [0.0, 1.0]")
        elif float(kill_rate) < cfg.min_mutation_kill_rate:
            physical_errors.append(
                f"verification_gates.hdl_mutation_kill_rate ({float(kill_rate):.4f}) "
                f"< minimum ({cfg.min_mutation_kill_rate:.4f})"
            )

    # Chora multi-physics thermal & PDN droop bounds (SAB-HW-05 zero-guess enforcement)
    if gates.get("chora_status") == "needs-parameters":
        physical_errors.append("SAB-HW-05: Chora halted with 'needs-parameters' (missing physical constants)")

    bounds = receipt.get("chora_bounds")
    max_droop = cfg.max_droop_mv
    max_junction = cfg.max_junction_c
    if isinstance(bounds, Mapping):
        if _is_finite_number(bounds.get("max_allowable_droop_mv")):
            max_droop = min(max_droop, float(bounds["max_allowable_droop_mv"]))
        if _is_finite_number(bounds.get("max_junction_temp_c")):
            max_junction = min(max_junction, float(bounds["max_junction_temp_c"]))

    droop = gates.get("chora_worst_droop_mv")
    if not _is_finite_number(droop) or float(droop) < 0.0:
        physical_errors.append(
            "SAB-HW-05: verification_gates.chora_worst_droop_mv must be an explicit non-negative number"
        )
    elif float(droop) > max_droop:
        physical_errors.append(
            f"verification_gates.chora_worst_droop_mv ({float(droop):.2f} mV) exceeds bound ({max_droop:.2f} mV)"
        )

    junction = gates.get("chora_peak_junction_c")
    if not _is_finite_number(junction):
        physical_errors.append(
            "SAB-HW-05: verification_gates.chora_peak_junction_c must be an explicit finite number"
        )
    elif float(junction) > max_junction:
        physical_errors.append(
            f"verification_gates.chora_peak_junction_c ({float(junction):.2f} C) exceeds bound ({max_junction:.2f} C)"
        )

    return vacuity_errors, cdc_errors, physical_errors


def _validate_pdk_nda_airgap(
    receipt: Mapping[str, Any],
    *,
    custody_mode: str,
    files: Mapping[str, bytes],
    cfg: _Config,
) -> list[str]:
    """Enforce ADR-0018 SAB-HW-06 zero-egress & TLP:RED custody whenever NDA PDK air-gap is active."""
    errors: list[str] = []
    custody = receipt.get("custody")
    custody_map: Mapping[str, Any] = custody if isinstance(custody, Mapping) else {}

    profile_airgap = False
    profile_block_net: bool | None = None
    profile_rel = cfg.hardware_profile_path or (
        "hardware-eda.toml" if _join_root(cfg.root, "hardware-eda.toml") in files else None
    )
    if profile_rel is not None:
        profile_key = _join_root(cfg.root, profile_rel)
        if profile_key not in files:
            errors.append(f"SAB-HW-06: configured hardware_profile_path {profile_key!r} is missing")
        else:
            try:
                parsed_profile = tomllib.loads(files[profile_key].decode("utf-8"))
            except (UnicodeError, ValueError):
                errors.append(f"SAB-HW-06: {profile_key} is not valid TOML")
            else:
                prof_custody = parsed_profile.get("custody", {})
                if isinstance(prof_custody, Mapping):
                    profile_airgap = bool(prof_custody.get("pdk_nda_airgap", False))
                    if "block_outbound_network_in_cells" in prof_custody:
                        profile_block_net = bool(prof_custody["block_outbound_network_in_cells"])

    airgap_active = (
        cfg.require_pdk_nda_airgap
        or custody_mode == "pdk_nda_airgap"
        or custody_map.get("pdk_nda_airgap") is True
        or profile_airgap
    )
    if not airgap_active:
        return errors

    if custody_mode != "pdk_nda_airgap":
        errors.append("SAB-HW-06: pdk_nda_airgap active but receipt.custody_mode != 'pdk_nda_airgap'")

    if not custody_map:
        errors.append("SAB-HW-06: pdk_nda_airgap requires explicit receipt.custody block with TLP:RED and zero-egress")
        return errors

    if custody_map.get("pdk_nda_airgap") is not True:
        errors.append("SAB-HW-06: receipt.custody.pdk_nda_airgap must be true")

    tlp = custody_map.get("tlp_level") or custody_map.get("tlp_classification") or receipt.get("tlp_level")
    if tlp != "TLP:RED":
        errors.append(f"SAB-HW-06: pdk_nda_airgap enforces TLP:RED local-only custody (got {tlp!r})")

    network_blocked = (
        custody_map.get("network_egress_blocked") is True
        or custody_map.get("block_outbound_network_in_cells") is True
        or custody_map.get("network") == "none"
    )
    if not network_blocked or profile_block_net is False:
        errors.append("SAB-HW-06: pdk_nda_airgap requires zero outbound network egress")

    if custody_map.get("outbound_sockets_allowed") is True:
        errors.append("SAB-HW-06: outbound network sockets are forbidden under pdk_nda_airgap")

    if custody_map.get("cloud_llm_egress_allowed") is True or custody_map.get("llm_egress") not in (
        None,
        "blocked",
        "local_weights_only",
    ):
        errors.append("SAB-HW-06: cloud LLM egress is forbidden under pdk_nda_airgap")

    egress_fqdns = custody_map.get("net_egress_fqdns")
    if egress_fqdns is not None and (not isinstance(egress_fqdns, list) or len(egress_fqdns) > 0):
        errors.append("SAB-HW-06: net_egress_fqdns must be empty under pdk_nda_airgap")

    sandbox_cmd = receipt.get("sandbox_command")
    if sandbox_cmd is not None:
        if not isinstance(sandbox_cmd, list) or "--unshare-net" not in sandbox_cmd:
            errors.append("SAB-HW-06: pdk_nda_airgap sandbox_command must include --unshare-net")

    return errors


def _validate_heavy_lock(
    receipt: Mapping[str, Any],
    *,
    files: Mapping[str, bytes],
    cfg: _Config,
) -> tuple[int, list[str]]:
    errors: list[str] = []
    lock: Any = receipt.get("heavy_lock")
    if lock is None:
        lock_rel = cfg.lock_evidence_path or (
            "heavy_solver_locks.json" if _join_root(cfg.root, "heavy_solver_locks.json") in files else None
        )
        if lock_rel is not None:
            lock_key = _join_root(cfg.root, lock_rel)
            if lock_key not in files:
                return 0, [f"MORPHE-109: configured lock_evidence_path {lock_key!r} is missing"]
            try:
                lock = _parse_json(files[lock_key])
            except ValueError:
                return 0, [f"MORPHE-109: {lock_key} is not valid strict JSON"]

    if not isinstance(lock, Mapping):
        return 0, ["MORPHE-109: missing heavy_solver.flock serialization evidence"]

    lock_file = lock.get("lock_file")
    if not isinstance(lock_file, str) or not _lock_path_matches(lock_file, cfg.expected_lock_path):
        errors.append(
            f"MORPHE-109: heavy_lock.lock_file {lock_file!r} does not match expected {cfg.expected_lock_path!r}"
        )

    if lock.get("acquired") is not True:
        errors.append("MORPHE-109: heavy_lock.acquired must be true")

    slot = lock.get("slot")
    if type(slot) is not int or slot < 0:
        errors.append("MORPHE-109: heavy_lock.slot must be a non-negative integer")

    wait_ms = lock.get("aristoteles.oikos.heavy_solver_flock_wait_ms", lock.get("aristoteles.oikos.flock_wait_ms"))
    if type(wait_ms) is not int or wait_ms < 0:
        errors.append(
            "MORPHE-109: heavy_lock requires non-negative int 'aristoteles.oikos.heavy_solver_flock_wait_ms' "
            "or 'aristoteles.oikos.flock_wait_ms'"
        )
        return 0, errors

    return wait_ms, errors


def _validate_telemetry(
    receipt: Mapping[str, Any],
    *,
    custody_mode: str,
    process_id: str,
    raw_spans: Any | None,
) -> list[str]:
    errors: list[str] = []
    registry = load_otel_registry()
    pdk_name = str(receipt.get("pdk", "")).strip()

    telemetry = receipt.get("telemetry")
    if telemetry is not None:
        if not isinstance(telemetry, Mapping):
            errors.append("morphe receipt telemetry must be a JSON object")
        else:
            for key, value in telemetry.items():
                skey = str(key)
                if skey in FORBIDDEN_CONTENT_ATTRIBUTES or skey in registry.forbidden:
                    errors.append(f"OBS-INV-01: forbidden telemetry attribute {skey!r}")
                if (
                    custody_mode == "pdk_nda_airgap"
                    and pdk_name
                    and isinstance(value, str)
                    and pdk_name.lower() in value.lower()
                ):
                    errors.append(f"SAB-HW-06: NDA PDK name leaked inside telemetry attribute {skey!r}")

            custody_class = telemetry.get("aristoteles.custody.class")
            if custody_mode == "pdk_nda_airgap":
                if custody_class is not None and custody_class not in RESTRICTED_CUSTODY_CLASSES:
                    errors.append(
                        f"SAB-HW-06: pdk_nda_airgap telemetry requires restricted custody class (got {custody_class!r})"
                    )
                effective_custody = custody_class if isinstance(custody_class, str) else "pdk_nda_airgap"
            else:
                effective_custody = custody_class if isinstance(custody_class, str) else "owner_private"

            ctx = root_trace_context(process_id)
            synthetic_span = {
                "trace_id": ctx.trace_id,
                "span_id": ctx.span_id,
                "traceparent": ctx.traceparent,
                "name": "morphe.signoff.validate",
                "attributes": {
                    "aristoteles.praxis.process_id": process_id,
                    "aristoteles.custody.class": effective_custody,
                    **{str(k): v for k, v in telemetry.items()},
                },
            }
            res = validate_spans_against_registry([synthetic_span])
            for violation in res.violations:
                errors.append(f"telemetry[{violation.code}]: {violation.message}")

    if raw_spans is not None:
        if not isinstance(raw_spans, list):
            errors.append("spans file must be a JSON list of spans")
        else:
            span_res = validate_spans_against_registry(raw_spans)
            for violation in span_res.violations:
                errors.append(f"spans[{violation.code}]: {violation.message}")

    return errors


class MorpheValidator:
    """Praxis validator enforcing Domain IV ``morphe.signoff_receipt-v1`` gates (ADR-0018)."""

    protocol_version = 1

    async def validate(self, source: ValidationInput, check: Check) -> CheckResult:
        try:
            cfg = _parse_parameters(check.parameters)
        except ValueError as exc:
            return CheckResult(check.check_id, CheckStatus.ERROR, "invalid_morphe_parameters", stderr=str(exc))

        files = dict(source.files)
        receipt_key = _join_root(cfg.root, cfg.receipt_path)
        raw_receipt = files.get(receipt_key)
        if raw_receipt is None:
            return CheckResult(
                check.check_id,
                CheckStatus.FAIL,
                "morphe_receipt_missing",
                stderr=f"{receipt_key}: required morphe.signoff_receipt-v1.json is missing",
            )
        try:
            receipt = _parse_json(raw_receipt)
        except ValueError:
            return CheckResult(
                check.check_id,
                CheckStatus.FAIL,
                "morphe_receipt_invalid",
                stderr=f"{receipt_key}: not valid strict JSON",
            )
        if not isinstance(receipt, Mapping):
            return CheckResult(
                check.check_id,
                CheckStatus.FAIL,
                "morphe_receipt_invalid",
                stderr=f"{receipt_key}: root must be a JSON object",
            )

        raw_spans: Any | None = None
        if cfg.spans_path is not None:
            spans_key = _join_root(cfg.root, cfg.spans_path)
            if spans_key not in files:
                return CheckResult(
                    check.check_id,
                    CheckStatus.FAIL,
                    "morphe_telemetry_violation",
                    stderr=f"{spans_key}: configured spans_path is missing",
                )
            try:
                raw_spans = _parse_json(files[spans_key])
            except ValueError:
                return CheckResult(
                    check.check_id,
                    CheckStatus.FAIL,
                    "morphe_telemetry_violation",
                    stderr=f"{spans_key}: not valid strict JSON",
                )

        tier, custody_mode, structure_errors = _validate_structure(receipt)
        airgap_errors = _validate_pdk_nda_airgap(receipt, custody_mode=custody_mode, files=files, cfg=cfg)
        vacuity_errors, cdc_errors, physical_errors = _validate_verification_gates(receipt, tier=tier, cfg=cfg)
        rdl_errors = _validate_systemrdl_and_artifacts(receipt, tier=tier, files=files, cfg=cfg)
        telemetry_errors = _validate_telemetry(
            receipt,
            custody_mode=custody_mode,
            process_id=source.process_id,
            raw_spans=raw_spans,
        )

        lock_wait_ms = 0
        lock_errors: list[str] = []
        if cfg.require_heavy_lock:
            lock_wait_ms, lock_errors = _validate_heavy_lock(receipt, files=files, cfg=cfg)

        all_errors = [
            *airgap_errors,
            *vacuity_errors,
            *cdc_errors,
            *rdl_errors,
            *telemetry_errors,
            *lock_errors,
            *physical_errors,
            *structure_errors,
        ]
        if all_errors:
            if airgap_errors:
                reason = "morphe_airgap_violation"
            elif vacuity_errors:
                reason = "morphe_formal_vacuity_violation"
            elif cdc_errors:
                reason = "morphe_cdc_violation"
            elif rdl_errors:
                reason = "morphe_systemrdl_drift"
            elif telemetry_errors:
                reason = "morphe_telemetry_violation"
            elif lock_errors:
                reason = "morphe_heavy_lock_violation"
            elif physical_errors:
                reason = "morphe_physical_signoff_failed"
            else:
                reason = "morphe_receipt_invalid"
            return CheckResult(
                check.check_id,
                CheckStatus.FAIL,
                reason,
                stderr="\n".join(all_errors[:_MAX_ERRORS]),
            )

        gates = receipt["verification_gates"]
        evidence = {
            "schema": "praxis.morphe-signoff-validation-v1",
            "capsule_id": str(receipt["capsule_id"]),
            "tier": tier,
            "custody_mode": custody_mode,
            "sta_worst_setup_slack_ns": float(gates["sta_worst_setup_slack_ns"]),
            "sta_worst_hold_slack_ns": float(gates["sta_worst_hold_slack_ns"]),
            "drc_violations": 0,
            "lvs_mismatches": 0,
            "telemetry": {
                "aristoteles.morphe.stage": "signoff",
                "aristoteles.morphe.slack_ns": min(
                    float(gates["sta_worst_setup_slack_ns"]),
                    float(gates["sta_worst_hold_slack_ns"]),
                ),
                "aristoteles.morphe.drc_count": 0,
                "aristoteles.morphe.lvs_count": 0,
                "aristoteles.morphe.custody_mode": custody_mode,
                "aristoteles.morphe.pdk_tier": (
                    "commercial_nda_airgap" if custody_mode == "pdk_nda_airgap" else "open_pdk"
                ),
                "aristoteles.oikos.heavy_solver_flock_wait_ms": lock_wait_ms,
            },
        }
        return CheckResult(
            check.check_id,
            CheckStatus.PASS,
            "morphe_signoff_verified",
            stdout=canonical_bytes(evidence).decode("utf-8"),
        )


__all__ = [
    "DEFAULT_HEAVY_LOCK_PATH",
    "DEFAULT_MAX_DROOP_MV",
    "DEFAULT_MAX_JUNCTION_C",
    "MORPHE_SIGNOFF",
    "MORPHE_SIGNOFF_SCHEMA",
    "MorpheValidator",
]
