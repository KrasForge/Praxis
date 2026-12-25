"""Domain I v3.0 ``/mev-sim`` validator (MEV-111).

Fails closed before Modulo Reviewer Inbox alpha promotion whenever a ``/mev-sim``
snapshot violates any of four hard invariants:
1. **Keyless Custody & Network Fence:** ``allow_live_keys == False``,
   ``allow_relay_submission == False``, zero private keys or relay credentials in
   ``sim_scorecard.json`` / ``mev.alpha_spec-v1.json``, Bubblewrap ``--unshare-net``
   isolation, and read-only Reth MDBX mount.
2. **``engagement_airgap`` Clearance (`SAB-MEV-01`):** ``airgap_verified == True``,
   no ``CUSTODY_BLOCKED_AUDIT_SCOPE`` flags, and zero target contract matches against
   configured ``airgap_hashes``.
3. **``SAB-MEV-05`` Net EV & Revert-Rate Gate:** ``sim_scorecard.json`` evaluates all
   three slip modes (``exact_backrun``, ``plus_1_tx``, ``plus_1_block``) under a
   ``>= 0.75`` (P75) bribe haircut quantile, verifies arithmetic integrity of each
   mode's ``net_ev_wei`` and ``revert_rate``, enforces ``revert_rate < 0.02``, and
   requires strictly positive net EV under ``+1``-tx slip & P75 bribe haircut.
4. **Zero-Content ``aristoteles.mev.*`` Telemetry & Heavy Lock Metadata:** validates
   scorecard telemetry (and optional OTLP spans) against ``registry/aristoteles_otel.yaml``,
   strictly blocking ``aristoteles.mev.contract_address``, ``aristoteles.mev.alpha_params``,
   ``aristoteles.mev.private_key``, and raw EVM addresses / 32-byte keys in telemetry
   values, while checking ``heavy_solver.flock`` & ``aristoteles.oikos.flock_wait_ms``.
"""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass
import math
from pathlib import PurePosixPath
import re
from typing import Any

from praxis._shared import canonical_bytes
from praxis.kernel.contracts import Check
from praxis.kernel.parsing import load_value
from praxis.mev.sim_harness import (
    DEFAULT_BRIBE_HAIRCUT_QUANTILE,
    DEFAULT_HEAVY_LOCK_PATH,
    MAX_ALLOWED_REVERT_RATE,
    SIM_SCORECARD_SCHEMA,
    SLIP_MODES,
    extract_target_addresses,
    scan_forbidden_key_material,
)
from praxis.mev.target_ranker import (
    AirgapRegistry,
    CUSTODY_BLOCKED_AUDIT_SCOPE,
    mev_telemetry_attributes,
)
from praxis.observability.flight_recorder import FORBIDDEN_CONTENT_ATTRIBUTES, root_trace_context
from praxis.observability.registry import load_otel_registry, validate_spans_against_registry
from praxis.validators.protocol import CheckResult, CheckStatus, ValidationInput

MEV_SIM = "mev-sim"
_MAX_ERRORS = 20
_SLOT_SUFFIX_RE = re.compile(r"\.([0-9]+)$")
_EVM_ADDR_IN_TEXT_RE = re.compile(r"\b0x[0-9a-fA-F]{40}\b")
_HEX_KEY_IN_TEXT_RE = re.compile(r"\b0x[0-9a-fA-F]{64}\b")

_PARAMETERS = frozenset({
    "scorecard_path",
    "alpha_spec_path",
    "spans_path",
    "root",
    "max_revert_rate",
    "min_bribe_quantile",
    "min_net_ev_wei",
    "require_heavy_lock",
    "expected_lock_path",
    "airgap_hashes",
})


@dataclass(frozen=True)
class _Config:
    scorecard_path: str
    alpha_spec_path: str
    spans_path: str | None
    root: str
    max_revert_rate: float
    min_bribe_quantile: float
    min_net_ev_wei: int
    require_heavy_lock: bool
    expected_lock_path: str
    airgap_registry: AirgapRegistry


def _rel_posix(value: Any) -> str:
    if not isinstance(value, str) or not value or "\x00" in value:
        raise ValueError("invalid path")
    path = PurePosixPath(value)
    if path.is_absolute() or ".." in path.parts:
        raise ValueError("path outside workspace")
    return str(path)


def _join_root(root: str, rel: str) -> str:
    return f"{root.rstrip('/')}/{rel}" if root else rel


def _parse_parameters(params: Mapping[str, Any]) -> _Config:
    if set(params) - _PARAMETERS:
        raise ValueError("unknown mev-sim parameter")

    root_raw = params.get("root", "")
    if (
        not isinstance(root_raw, str)
        or root_raw.startswith("/")
        or "\x00" in root_raw
        or ".." in PurePosixPath(root_raw).parts
    ):
        raise ValueError("invalid root")
    root = root_raw.rstrip("/") + "/" if root_raw else ""

    max_revert = params.get("max_revert_rate", MAX_ALLOWED_REVERT_RATE)
    if isinstance(max_revert, bool) or not isinstance(max_revert, (int, float)) or not 0.0 < float(max_revert) <= 1.0:
        raise ValueError("invalid max_revert_rate")

    min_bribe = params.get("min_bribe_quantile", DEFAULT_BRIBE_HAIRCUT_QUANTILE)
    if isinstance(min_bribe, bool) or not isinstance(min_bribe, (int, float)) or not 0.0 <= float(min_bribe) <= 1.0:
        raise ValueError("invalid min_bribe_quantile")

    min_ev = params.get("min_net_ev_wei", 1)
    if type(min_ev) is not int or min_ev < 1:
        raise ValueError("invalid min_net_ev_wei")

    require_heavy_lock = params.get("require_heavy_lock", True)
    if type(require_heavy_lock) is not bool:
        raise ValueError("invalid require_heavy_lock")

    expected_lock_path = params.get("expected_lock_path", DEFAULT_HEAVY_LOCK_PATH)
    if not isinstance(expected_lock_path, str) or not expected_lock_path.startswith("/") or "\x00" in expected_lock_path:
        raise ValueError("invalid expected_lock_path")

    spans_raw = params.get("spans_path")
    spans_path = None if spans_raw is None else _rel_posix(spans_raw)

    raw_hashes = params.get("airgap_hashes", [])
    if not isinstance(raw_hashes, list) or any(not isinstance(h, str) for h in raw_hashes):
        raise ValueError("invalid airgap_hashes")
    airgap_registry = AirgapRegistry(blocked_hashes=frozenset(raw_hashes))

    return _Config(
        scorecard_path=_rel_posix(params.get("scorecard_path", "sim_scorecard.json")),
        alpha_spec_path=_rel_posix(params.get("alpha_spec_path", "mev.alpha_spec-v1.json")),
        spans_path=spans_path,
        root=root,
        max_revert_rate=float(max_revert),
        min_bribe_quantile=float(min_bribe),
        min_net_ev_wei=min_ev,
        require_heavy_lock=require_heavy_lock,
        expected_lock_path=expected_lock_path,
        airgap_registry=airgap_registry,
    )


def _parse_json(raw: bytes) -> Any:
    try:
        return load_value(raw.decode("utf-8"))
    except (UnicodeError, ValueError, RecursionError, TypeError, AttributeError) as exc:
        raise ValueError("invalid JSON") from exc


def _lock_path_matches(actual: str, expected: str) -> bool:
    if actual == expected:
        return True
    match = _SLOT_SUFFIX_RE.search(actual)
    return bool(match and actual[: match.start()] == expected)


def _validate_custody(scorecard: Mapping[str, Any], alpha_spec: Mapping[str, Any] | None) -> list[str]:
    errors: list[str] = []
    errors.extend(scan_forbidden_key_material(scorecard, path="sim_scorecard"))
    if alpha_spec is not None:
        errors.extend(scan_forbidden_key_material(alpha_spec, path="mev.alpha_spec-v1"))

    custody = scorecard.get("custody")
    if not isinstance(custody, Mapping):
        errors.append("sim_scorecard.custody: missing custody block")
        return errors

    if custody.get("allow_live_keys") is not False:
        errors.append("sim_scorecard.custody.allow_live_keys must be false")
    if custody.get("allow_relay_submission") is not False:
        errors.append("sim_scorecard.custody.allow_relay_submission must be false")
    if custody.get("network_isolated") is not True:
        errors.append("sim_scorecard.custody.network_isolated must be true")
    if custody.get("reth_mdbx_readonly") is not True:
        errors.append("sim_scorecard.custody.reth_mdbx_readonly must be true")

    cmd = scorecard.get("sandbox_command")
    if not isinstance(cmd, list) or not all(isinstance(arg, str) for arg in cmd):
        errors.append("sim_scorecard.sandbox_command must be a list of strings")
    else:
        if "bwrap" not in cmd[0] if cmd else True:
            errors.append("sim_scorecard.sandbox_command must invoke Bubblewrap (bwrap)")
        if "--unshare-net" not in cmd:
            errors.append("sim_scorecard.sandbox_command missing --unshare-net network fence")
        if "--clearenv" not in cmd:
            errors.append("sim_scorecard.sandbox_command missing --clearenv credential isolation")
        if "--ro-bind" not in cmd:
            errors.append("sim_scorecard.sandbox_command missing --ro-bind read-only archive mount")
    return errors


def _validate_airgap(
    scorecard: Mapping[str, Any],
    alpha_spec: Mapping[str, Any] | None,
    airgap_registry: AirgapRegistry,
) -> list[str]:
    errors: list[str] = []
    custody = scorecard.get("custody")
    if isinstance(custody, Mapping) and custody.get("airgap_verified") is not True:
        errors.append(f"{CUSTODY_BLOCKED_AUDIT_SCOPE}: sim_scorecard.custody.airgap_verified is not true")

    reasons = scorecard.get("reasons")
    if isinstance(reasons, list) and any(
        isinstance(r, str) and CUSTODY_BLOCKED_AUDIT_SCOPE in r for r in reasons
    ):
        errors.append(f"{CUSTODY_BLOCKED_AUDIT_SCOPE}: scorecard reports engagement_airgap block")

    if alpha_spec is not None and airgap_registry.blocked_hashes:
        for addr in extract_target_addresses(alpha_spec):
            if airgap_registry.is_blocked(contract_address=addr):
                errors.append(
                    f"{CUSTODY_BLOCKED_AUDIT_SCOPE}: alpha_spec target matched engagement_airgap registry"
                )
    return errors


def _validate_heavy_lock(scorecard: Mapping[str, Any], *, expected_lock_path: str) -> tuple[int, list[str]]:
    errors: list[str] = []
    lock = scorecard.get("heavy_lock")
    if not isinstance(lock, Mapping):
        return 0, ["sim_scorecard.heavy_lock: missing heavy_solver.flock evidence"]

    lock_file = lock.get("lock_file")
    if not isinstance(lock_file, str) or not _lock_path_matches(lock_file, expected_lock_path):
        errors.append(
            f"sim_scorecard.heavy_lock.lock_file {lock_file!r} does not match expected {expected_lock_path!r}"
        )
    if lock.get("acquired") is not True:
        errors.append("sim_scorecard.heavy_lock.acquired must be true")
    slot = lock.get("slot")
    if type(slot) is not int or slot < 0:
        errors.append("sim_scorecard.heavy_lock.slot must be a non-negative integer")
    wait_ms = lock.get("aristoteles.oikos.flock_wait_ms")
    if type(wait_ms) is not int or wait_ms < 0:
        errors.append("sim_scorecard.heavy_lock['aristoteles.oikos.flock_wait_ms'] must be a non-negative int")
        return 0, errors
    return wait_ms, errors


def _validate_ev_and_revert_gates(scorecard: Mapping[str, Any], cfg: _Config) -> list[str]:
    errors: list[str] = []
    if scorecard.get("schema") != SIM_SCORECARD_SCHEMA:
        errors.append(f"sim_scorecard.schema must be {SIM_SCORECARD_SCHEMA!r}")

    verdict = scorecard.get("verdict")
    if verdict != "PASS":
        errors.append(f"sim_scorecard.verdict is {verdict!r}; required 'PASS'")

    policy = scorecard.get("backtest_policy")
    if not isinstance(policy, Mapping):
        errors.append("sim_scorecard.backtest_policy: missing policy block")
    else:
        quantile = policy.get("bribe_haircut_quantile")
        if (
            isinstance(quantile, bool)
            or not isinstance(quantile, (int, float))
            or float(quantile) < cfg.min_bribe_quantile
        ):
            errors.append(
                f"sim_scorecard.backtest_policy.bribe_haircut_quantile ({quantile!r}) "
                f"below required P75 floor ({cfg.min_bribe_quantile})"
            )
        slip_modes = policy.get("latency_slip_modes")
        if not isinstance(slip_modes, list) or not set(SLIP_MODES).issubset(set(slip_modes)):
            errors.append(f"sim_scorecard.backtest_policy.latency_slip_modes must include {list(SLIP_MODES)}")

    modes = scorecard.get("modes")
    if not isinstance(modes, Mapping):
        errors.append("sim_scorecard.modes: missing slip-mode breakdown")
        return errors

    for mode_name in SLIP_MODES:
        entry = modes.get(mode_name)
        if not isinstance(entry, Mapping):
            errors.append(f"sim_scorecard.modes.{mode_name}: missing mode metrics")
            continue
        blocks = entry.get("blocks_evaluated")
        reverts = entry.get("reverts")
        gross = entry.get("gross_ev_wei")
        bribe = entry.get("bribe_haircut_wei")
        gas = entry.get("gas_cost_wei")
        net = entry.get("net_ev_wei")
        rev_rate = entry.get("revert_rate")

        if any(type(v) is not int for v in (blocks, reverts, gross, bribe, gas, net)):
            errors.append(f"sim_scorecard.modes.{mode_name}: integer EV/block counters required")
            continue
        assert isinstance(blocks, int) and isinstance(reverts, int)
        assert isinstance(gross, int) and isinstance(bribe, int) and isinstance(gas, int) and isinstance(net, int)

        if blocks <= 0:
            errors.append(f"sim_scorecard.modes.{mode_name}: blocks_evaluated must be > 0")
            continue
        if reverts < 0 or reverts > blocks:
            errors.append(f"sim_scorecard.modes.{mode_name}: invalid reverts count {reverts}/{blocks}")
            continue
        expected_net = gross - bribe - gas
        if net != expected_net:
            errors.append(
                f"sim_scorecard.modes.{mode_name}: net_ev_wei mismatch ({net} != {expected_net})"
            )
        computed_rate = reverts / blocks
        if isinstance(rev_rate, bool) or not isinstance(rev_rate, (int, float)) or not math.isclose(
            float(rev_rate), computed_rate, rel_tol=0.0, abs_tol=1e-4
        ):
            errors.append(f"sim_scorecard.modes.{mode_name}: revert_rate mismatch ({rev_rate!r} != {computed_rate:.6f})")

        if mode_name in {"exact_backrun", "plus_1_tx"}:
            if computed_rate >= cfg.max_revert_rate:
                errors.append(
                    f"sim_scorecard.modes.{mode_name}: revert_rate {computed_rate:.4f} >= {cfg.max_revert_rate:.4f}"
                )
            if net <= 0:
                errors.append(
                    f"SAB-MEV-05: sim_scorecard.modes.{mode_name} net_ev_wei ({net}) <= 0 under P75 bribe haircut"
                )
        if mode_name == "plus_1_tx" and net < cfg.min_net_ev_wei:
            errors.append(
                f"sim_scorecard.modes.plus_1_tx: net_ev_wei ({net}) < min_net_ev_wei ({cfg.min_net_ev_wei})"
            )

    return errors


def _validate_zero_content_telemetry(
    scorecard: Mapping[str, Any],
    *,
    process_id: str,
    raw_spans: Any | None = None,
) -> list[str]:
    errors: list[str] = []
    registry = load_otel_registry()
    telemetry = scorecard.get("telemetry")
    if not isinstance(telemetry, Mapping) or not telemetry:
        return ["sim_scorecard.telemetry: missing zero-content aristoteles.mev.* telemetry block"]

    # Check both forbidden keys and accidental raw EVM address/key leaks inside attribute values.
    for key, value in telemetry.items():
        skey = str(key)
        if skey in FORBIDDEN_CONTENT_ATTRIBUTES or skey in registry.forbidden:
            errors.append(f"OBS-INV-01: forbidden telemetry attribute {skey!r}")
        if isinstance(value, str) and skey != "aristoteles.artifact.sha256":
            if _EVM_ADDR_IN_TEXT_RE.search(value):
                errors.append(f"OBS-INV-01: raw EVM address leaked in telemetry attribute {skey!r}")
            if _HEX_KEY_IN_TEXT_RE.search(value):
                errors.append(f"OBS-INV-01: raw 32-byte hex secret leaked in telemetry attribute {skey!r}")

    if "aristoteles.mev.stage" not in telemetry:
        errors.append("sim_scorecard.telemetry missing required 'aristoteles.mev.stage'")

    # Validate telemetry as a synthetic span against registry/aristoteles_otel.yaml (Weaver parity).
    ctx = root_trace_context(process_id)
    synthetic_span = {
        "trace_id": ctx.trace_id,
        "span_id": ctx.span_id,
        "traceparent": ctx.traceparent,
        "name": "mev.sim.validate",
        "attributes": {
            "aristoteles.praxis.process_id": process_id,
            "aristoteles.custody.class": "owner_private",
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


class MevSimValidator:
    """Praxis validator enforcing Domain I v3.0 ``/mev-sim`` invariants (MEV-111)."""

    protocol_version = 1

    async def validate(self, source: ValidationInput, check: Check) -> CheckResult:
        try:
            cfg = _parse_parameters(check.parameters)
        except ValueError as exc:
            return CheckResult(check.check_id, CheckStatus.ERROR, "invalid_mev_sim_parameters", stderr=str(exc))

        files = dict(source.files)
        scorecard_key = _join_root(cfg.root, cfg.scorecard_path)
        raw_scorecard = files.get(scorecard_key)
        if raw_scorecard is None:
            return CheckResult(
                check.check_id,
                CheckStatus.FAIL,
                "mev_sim_scorecard_missing",
                stderr=f"{scorecard_key}: required sim_scorecard.json is missing",
            )
        try:
            scorecard = _parse_json(raw_scorecard)
        except ValueError:
            return CheckResult(
                check.check_id,
                CheckStatus.FAIL,
                "mev_sim_scorecard_invalid",
                stderr=f"{scorecard_key}: not valid strict JSON",
            )
        if not isinstance(scorecard, Mapping):
            return CheckResult(
                check.check_id,
                CheckStatus.FAIL,
                "mev_sim_scorecard_invalid",
                stderr=f"{scorecard_key}: root must be a JSON object",
            )

        alpha_spec: Mapping[str, Any] | None = None
        alpha_key = _join_root(cfg.root, cfg.alpha_spec_path)
        if alpha_key in files:
            try:
                parsed_alpha = _parse_json(files[alpha_key])
            except ValueError:
                return CheckResult(
                    check.check_id,
                    CheckStatus.FAIL,
                    "mev_sim_alpha_spec_invalid",
                    stderr=f"{alpha_key}: not valid strict JSON",
                )
            if not isinstance(parsed_alpha, Mapping):
                return CheckResult(
                    check.check_id,
                    CheckStatus.FAIL,
                    "mev_sim_alpha_spec_invalid",
                    stderr=f"{alpha_key}: root must be a JSON object",
                )
            alpha_spec = parsed_alpha

        raw_spans: Any | None = None
        if cfg.spans_path is not None:
            spans_key = _join_root(cfg.root, cfg.spans_path)
            if spans_key not in files:
                return CheckResult(
                    check.check_id,
                    CheckStatus.FAIL,
                    "mev_sim_telemetry_violation",
                    stderr=f"{spans_key}: configured spans_path is missing",
                )
            try:
                raw_spans = _parse_json(files[spans_key])
            except ValueError:
                return CheckResult(
                    check.check_id,
                    CheckStatus.FAIL,
                    "mev_sim_telemetry_violation",
                    stderr=f"{spans_key}: not valid strict JSON",
                )

        airgap_errors = _validate_airgap(scorecard, alpha_spec, cfg.airgap_registry)
        custody_errors = _validate_custody(scorecard, alpha_spec)
        telemetry_errors = _validate_zero_content_telemetry(
            scorecard, process_id=source.process_id, raw_spans=raw_spans
        )
        lock_wait_ms = 0
        lock_errors: list[str] = []
        if cfg.require_heavy_lock:
            lock_wait_ms, lock_errors = _validate_heavy_lock(
                scorecard, expected_lock_path=cfg.expected_lock_path
            )
        ev_errors = _validate_ev_and_revert_gates(scorecard, cfg)

        all_errors = [*airgap_errors, *custody_errors, *telemetry_errors, *lock_errors, *ev_errors]
        if all_errors:
            if airgap_errors:
                reason = "mev_sim_airgap_violation"
            elif custody_errors:
                reason = "mev_sim_custody_violation"
            elif telemetry_errors:
                reason = "mev_sim_telemetry_violation"
            elif lock_errors:
                reason = "mev_sim_heavy_lock_violation"
            else:
                reason = "mev_sim_ev_gate_failed"
            return CheckResult(
                check.check_id,
                CheckStatus.FAIL,
                reason,
                stderr="\n".join(all_errors[:_MAX_ERRORS]),
            )

        summary = scorecard.get("summary", {})
        plus_1_tx_ev = summary.get("plus_1_tx_net_ev_wei", 0) if isinstance(summary, Mapping) else 0
        revert_rate = float(summary.get("revert_rate", 0.0)) if isinstance(summary, Mapping) else 0.0
        archetype = scorecard.get("archetype", "none")
        if not isinstance(archetype, str):
            archetype = "none"

        evidence = {
            "schema": "praxis.mev-sim-validation-v1",
            "spec_id": str(scorecard.get("spec_id", "")),
            "verdict": "PASS",
            "plus_1_tx_net_ev_wei": plus_1_tx_ev,
            "revert_rate": revert_rate,
            "telemetry": mev_telemetry_attributes(
                stage="mev_sim",
                gate_status="passed",
                status_code="PASS",
                archetype=archetype,
                verdict="PASS",
                slip_mode="plus_1_tx",
                revert_rate=revert_rate,
                flock_wait_ms=lock_wait_ms,
            ),
        }
        return CheckResult(
            check.check_id,
            CheckStatus.PASS,
            "mev_sim_verified",
            stdout=canonical_bytes(evidence).decode("utf-8"),
        )


__all__ = [
    "MEV_SIM",
    "MevSimValidator",
]
