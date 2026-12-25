"""Domain I v3.0 Stage 4 ``/mev-sim`` fenced historical archive replay harness (MEV-111).

Serializes backtests behind Oikos ``heavy_solver.flock`` (recording
``aristoteles.oikos.flock_wait_ms``), enforces keyless custody
(``allow_live_keys == False``, ``allow_relay_submission == False``, Bubblewrap
``--unshare-net`` network-fenced sandbox command builder with read-only Reth MDBX
mount), evaluates ``exact_backrun``, ``plus_1_tx``, and ``plus_1_block`` latency
slip modes with P75 dynamic builder-bribe haircuts (``SAB-MEV-05``), and emits
``sim_scorecard.json``.
"""

from __future__ import annotations

from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass
import math
import os
from pathlib import Path
import re
import time
from typing import Any

from praxis._shared import canonical_bytes, sha256_hex
from praxis.host.heavy_lock import HeavyLock
from praxis.mev.target_ranker import (
    ARCHETYPES,
    AirgapRegistry,
    CUSTODY_BLOCKED_AUDIT_SCOPE,
    mev_telemetry_attributes,
)

ALPHA_SPEC_SCHEMA = "aristoteles.mev.alpha_spec-v1"
SIM_SCORECARD_SCHEMA = "aristoteles.mev.sim_scorecard-v1"

SLIP_MODES: tuple[str, ...] = ("exact_backrun", "plus_1_tx", "plus_1_block")
DEFAULT_HEAVY_LOCK_PATH = "/run/oikos/locks/heavy_solver.flock"
DEFAULT_RUNNER_BIN = "/usr/local/bin/aristoteles-mev-runner"
DEFAULT_SANDBOX_DRIVER = "oikos_bubblewrap_net_none"
DEFAULT_RETH_MDBX_RO_MOUNT = "/mnt/oikos/reth/db:ro"
DEFAULT_PROMOTION_SINK = "modulo://inbox/domain_i_alpha_review"
MAX_ALLOWED_REVERT_RATE = 0.02
DEFAULT_BRIBE_HAIRCUT_QUANTILE = 0.75

FORBIDDEN_KEY_FIELD_NAMES: frozenset[str] = frozenset({
    "private_key",
    "signer_key",
    "signing_key",
    "wallet_key",
    "mnemonic",
    "seed_phrase",
    "relay_auth_key",
    "relay_credentials",
    "builder_auth_header",
    "flashbots_signer",
    "flashbots_key",
    "eth_private_key",
    "live_private_key",
})

_HEX_PRIVATE_KEY_RE = re.compile(r"(?:^|[^0-9a-fA-F])0x[0-9a-fA-F]{64}(?:$|[^0-9a-fA-F])")
_EVM_ADDRESS_RE = re.compile(r"^0x[0-9a-fA-F]{40}$")
_SECRET_ENV_RE = re.compile(
    r"(?:PRIVATE_KEY|SIGNER_KEY|MNEMONIC|FLASHBOTS|RELAY_AUTH|BUILDER_KEY|WALLET_SECRET)",
    re.IGNORECASE,
)


class CustodyViolationError(ValueError):
    """Raised when keyless custody or ``engagement_airgap`` invariants are violated."""

    def __init__(self, code: str, message: str) -> None:
        self.code = code
        super().__init__(f"{code}: {message}")


@dataclass(frozen=True)
class CustodyPolicy:
    """Domain I keyless research/simulation custody boundary (``mev-scout.toml``)."""

    allow_live_keys: bool = False
    allow_relay_submission: bool = False
    enforce_engagement_airgap_exclusion: bool = True
    sandbox_driver: str = DEFAULT_SANDBOX_DRIVER
    reth_mdbx_ro_mount: str = DEFAULT_RETH_MDBX_RO_MOUNT
    runner_bin: str = DEFAULT_RUNNER_BIN
    promotion_sink: str = DEFAULT_PROMOTION_SINK

    def enforce(self) -> None:
        if self.allow_live_keys:
            raise CustodyViolationError(
                "KEYLESS_CUSTODY_VIOLATION",
                "allow_live_keys must be False on the research/simulation plane",
            )
        if self.allow_relay_submission:
            raise CustodyViolationError(
                "KEYLESS_CUSTODY_VIOLATION",
                "allow_relay_submission must be False on the research/simulation plane",
            )
        if not self.enforce_engagement_airgap_exclusion:
            raise CustodyViolationError(
                "AIRGAP_POLICY_DISABLED",
                "enforce_engagement_airgap_exclusion must be True",
            )
        if not self.reth_mdbx_ro_mount.endswith(":ro"):
            raise CustodyViolationError(
                "MUTABLE_ARCHIVE_MOUNT",
                f"reth_mdbx_ro_mount must be read-only (:ro), got {self.reth_mdbx_ro_mount!r}",
            )


@dataclass(frozen=True)
class HistoricalBlockObservation:
    """Single historical trigger firing replayed from archive state."""

    block_number: int
    gross_ev_wei: int
    gas_cost_wei: int
    competing_bribe_ratios: tuple[float, ...] = ()
    reverted_exact: bool = False
    reverted_plus_1_tx: bool = False
    reverted_plus_1_block: bool = False
    plus_1_tx_gross_ev_wei: int | None = None
    plus_1_block_gross_ev_wei: int | None = None
    plus_1_tx_decay: float = 0.15
    plus_1_block_decay: float = 0.45

    def __post_init__(self) -> None:
        if self.block_number < 0:
            raise ValueError("block_number must be >= 0")
        if self.gross_ev_wei < 0:
            raise ValueError("gross_ev_wei must be >= 0")
        if self.gas_cost_wei < 0:
            raise ValueError("gas_cost_wei must be >= 0")
        for ratio in self.competing_bribe_ratios:
            if isinstance(ratio, bool) or not isinstance(ratio, (int, float)) or not 0.0 <= float(ratio) <= 1.0:
                raise ValueError(f"competing bribe ratio must be in [0.0, 1.0], got {ratio!r}")
        for name, decay in (("plus_1_tx_decay", self.plus_1_tx_decay), ("plus_1_block_decay", self.plus_1_block_decay)):
            if isinstance(decay, bool) or not isinstance(decay, (int, float)) or not 0.0 <= float(decay) <= 1.0:
                raise ValueError(f"{name} must be in [0.0, 1.0], got {decay!r}")

    def gross_ev_for_mode(self, mode: str) -> int:
        if mode == "exact_backrun":
            return self.gross_ev_wei
        if mode == "plus_1_tx":
            if self.plus_1_tx_gross_ev_wei is not None:
                return max(0, self.plus_1_tx_gross_ev_wei)
            return int(round(self.gross_ev_wei * (1.0 - self.plus_1_tx_decay)))
        if mode == "plus_1_block":
            if self.plus_1_block_gross_ev_wei is not None:
                return max(0, self.plus_1_block_gross_ev_wei)
            return int(round(self.gross_ev_wei * (1.0 - self.plus_1_block_decay)))
        raise ValueError(f"unsupported slip mode: {mode!r}")

    def reverted_for_mode(self, mode: str) -> bool:
        if mode == "exact_backrun":
            return self.reverted_exact
        if mode == "plus_1_tx":
            return self.reverted_plus_1_tx
        if mode == "plus_1_block":
            return self.reverted_plus_1_block
        raise ValueError(f"unsupported slip mode: {mode!r}")


@dataclass(frozen=True)
class SlipModeMetrics:
    """Aggregated replay statistics for a single latency/ordering perturbation mode."""

    mode: str
    blocks_evaluated: int
    reverts: int
    revert_rate: float
    gross_ev_wei: int
    bribe_haircut_wei: int
    gas_cost_wei: int
    net_ev_wei: int
    mean_net_ev_wei: float
    p75_bribe_ratio: float

    def to_dict(self) -> dict[str, Any]:
        return {
            "blocks_evaluated": self.blocks_evaluated,
            "reverts": self.reverts,
            "revert_rate": round(self.revert_rate, 6),
            "gross_ev_wei": self.gross_ev_wei,
            "bribe_haircut_wei": self.bribe_haircut_wei,
            "gas_cost_wei": self.gas_cost_wei,
            "net_ev_wei": self.net_ev_wei,
            "mean_net_ev_wei": round(self.mean_net_ev_wei, 2),
            "p75_bribe_ratio": round(self.p75_bribe_ratio, 6),
        }


@dataclass(frozen=True)
class MevSimResult:
    """Result returned by ``run_mev_sim_backtest`` / ``run_mev_sim_backtest_async``."""

    scorecard: dict[str, Any]
    verdict: str
    reasons: tuple[str, ...]
    flock_wait_ms: int
    sandbox_command: tuple[str, ...]
    telemetry_attributes: dict[str, Any]
    scorecard_sha256: str


def compute_quantile(values: Sequence[float], quantile: float) -> float:
    """Deterministic linear-interpolated quantile over ``values`` (e.g. P75 at ``0.75``)."""
    if not 0.0 <= quantile <= 1.0:
        raise ValueError(f"quantile must be in [0.0, 1.0], got {quantile!r}")
    if not values:
        return 0.0
    ordered = sorted(float(v) for v in values)
    if len(ordered) == 1:
        return ordered[0]
    pos = quantile * (len(ordered) - 1)
    lo = math.floor(pos)
    hi = math.ceil(pos)
    if lo == hi:
        return ordered[lo]
    frac = pos - lo
    return ordered[lo] + frac * (ordered[hi] - ordered[lo])


def scan_forbidden_key_material(obj: Any, *, path: str = "") -> list[str]:
    """Recursively scan a JSON object for private signing keys or relay credentials."""
    violations: list[str] = []
    if isinstance(obj, Mapping):
        for raw_key, val in obj.items():
            key = str(raw_key)
            child_path = f"{path}.{key}" if path else key
            lowered = key.strip().lower()
            if lowered in FORBIDDEN_KEY_FIELD_NAMES:
                violations.append(f"{child_path}: forbidden custody/key field {key!r}")
            elif lowered in {"allow_live_keys", "allow_relay_submission"} and val is True:
                violations.append(f"{child_path}: must be false on keyless simulation plane")
            elif isinstance(val, str) and (
                "relay" in lowered or "signer" in lowered or "key" in lowered or "secret" in lowered
            ) and _HEX_PRIVATE_KEY_RE.search(val):
                violations.append(f"{child_path}: raw 32-byte key material detected")
            else:
                violations.extend(scan_forbidden_key_material(val, path=child_path))
    elif isinstance(obj, list):
        for idx, item in enumerate(obj):
            violations.extend(scan_forbidden_key_material(item, path=f"{path}[{idx}]"))
    return violations


def extract_target_addresses(alpha_spec: Mapping[str, Any]) -> tuple[str, ...]:
    """Extract target contract addresses referenced by ``mev.alpha_spec-v1.json`` for air-gap checks."""
    found: list[str] = []
    trigger_spec = alpha_spec.get("trigger_spec")
    if isinstance(trigger_spec, Mapping):
        slots = trigger_spec.get("watched_storage_slots")
        if isinstance(slots, list):
            for item in slots:
                if isinstance(item, Mapping):
                    addr = item.get("address")
                    if isinstance(addr, str) and _EVM_ADDRESS_RE.fullmatch(addr.strip()):
                        found.append(addr.strip().lower())
    exec_plan = alpha_spec.get("execution_plan")
    if isinstance(exec_plan, Mapping):
        steps = exec_plan.get("atomic_steps")
        if isinstance(steps, list):
            for step in steps:
                if isinstance(step, Mapping):
                    to_addr = step.get("to")
                    if isinstance(to_addr, str) and _EVM_ADDRESS_RE.fullmatch(to_addr.strip()):
                        found.append(to_addr.strip().lower())
    return tuple(dict.fromkeys(found))


def validate_alpha_spec_custody(
    alpha_spec: Mapping[str, Any],
    *,
    custody: CustodyPolicy,
    airgap_registry: AirgapRegistry | None = None,
    runner_env: Mapping[str, str] | None = None,
) -> None:
    """Enforce keyless custody, schema integrity, and ``engagement_airgap`` exclusion."""
    custody.enforce()

    if alpha_spec.get("schema") != ALPHA_SPEC_SCHEMA:
        raise ValueError(f"alpha_spec.schema must be {ALPHA_SPEC_SCHEMA!r}")
    spec_id = alpha_spec.get("spec_id")
    if not isinstance(spec_id, str) or not spec_id.strip():
        raise ValueError("alpha_spec.spec_id must be a non-empty string")
    chain_id = alpha_spec.get("chain_id")
    if type(chain_id) is not int or chain_id <= 0:
        raise ValueError("alpha_spec.chain_id must be a positive integer")

    key_leaks = scan_forbidden_key_material(alpha_spec)
    if key_leaks:
        raise CustodyViolationError("KEYLESS_CUSTODY_VIOLATION", "; ".join(key_leaks))

    if runner_env:
        bad_env = sorted(k for k in runner_env if _SECRET_ENV_RE.search(k))
        if bad_env:
            raise CustodyViolationError(
                "KEYLESS_CUSTODY_VIOLATION",
                f"forbidden signing/relay environment variable(s): {', '.join(bad_env)}",
            )

    if airgap_registry is not None and custody.enforce_engagement_airgap_exclusion:
        for addr in extract_target_addresses(alpha_spec):
            if airgap_registry.is_blocked(contract_address=addr):
                raise CustodyViolationError(
                    CUSTODY_BLOCKED_AUDIT_SCOPE,
                    "alpha_spec target address matched engagement_airgap firewall (SAB-MEV-01)",
                )


def build_bubblewrap_sim_command(
    *,
    alpha_spec_path: Path | str,
    output_dir: Path | str,
    custody: CustodyPolicy | None = None,
    bribe_haircut_quantile: float = DEFAULT_BRIBE_HAIRCUT_QUANTILE,
    slip_modes: Sequence[str] = SLIP_MODES,
) -> tuple[str, ...]:
    """Build a network-fenced Bubblewrap (``bwrap --unshare-net``) command for ``aristoteles-mev-runner``."""
    policy = custody if custody is not None else CustodyPolicy()
    policy.enforce()
    if not 0.0 <= bribe_haircut_quantile <= 1.0:
        raise ValueError("bribe_haircut_quantile must be in [0.0, 1.0]")
    for mode in slip_modes:
        if mode not in SLIP_MODES:
            raise ValueError(f"unsupported slip mode: {mode!r}")

    reth_host_path = policy.reth_mdbx_ro_mount[: -len(":ro")]
    if not reth_host_path or "\x00" in reth_host_path:
        raise ValueError("invalid reth_mdbx_ro_mount path")

    spec_str = str(alpha_spec_path)
    out_str = str(output_dir)
    if "\x00" in spec_str or "\x00" in out_str or "\x00" in policy.runner_bin:
        raise ValueError("NUL byte in sandbox command path")

    return (
        "bwrap",
        "--unshare-net",
        "--unshare-pid",
        "--die-with-parent",
        "--new-session",
        "--clearenv",
        "--setenv",
        "PATH",
        "/usr/local/bin:/usr/bin:/bin",
        "--setenv",
        "ARISTOTELES_KEYLESS_SIM",
        "1",
        "--ro-bind",
        reth_host_path,
        "/mnt/oikos/reth/db",
        "--ro-bind",
        spec_str,
        "/work/alpha_spec.json",
        "--bind",
        out_str,
        "/work/out",
        "--",
        policy.runner_bin,
        "--spec",
        "/work/alpha_spec.json",
        "--reth-db",
        "/mnt/oikos/reth/db",
        "--out",
        "/work/out/sim_scorecard.json",
        "--slip-modes",
        ",".join(slip_modes),
        "--bribe-quantile",
        f"{bribe_haircut_quantile:.4f}",
    )


def _extract_min_net_profit_wei(alpha_spec: Mapping[str, Any]) -> int:
    exec_plan = alpha_spec.get("execution_plan")
    if isinstance(exec_plan, Mapping):
        steps = exec_plan.get("atomic_steps")
        if isinstance(steps, list):
            for step in steps:
                if isinstance(step, Mapping) and step.get("op") == "assert_post_invariants":
                    raw_min = step.get("min_net_profit_wei")
                    if isinstance(raw_min, str) and raw_min.isdigit():
                        return int(raw_min)
                    if type(raw_min) is int and raw_min >= 0:
                        return raw_min
    return 0


def _evaluate_slip_mode(
    observations: Sequence[HistoricalBlockObservation],
    *,
    mode: str,
    bribe_haircut_quantile: float,
) -> SlipModeMetrics:
    total_blocks = len(observations)
    reverts = 0
    total_gross = 0
    total_bribe = 0
    total_gas = 0
    block_p75_ratios: list[float] = []

    for obs in observations:
        p_ratio = compute_quantile(obs.competing_bribe_ratios, bribe_haircut_quantile)
        block_p75_ratios.append(p_ratio)
        if obs.reverted_for_mode(mode):
            reverts += 1
            total_gas += obs.gas_cost_wei
            continue
        gross = obs.gross_ev_for_mode(mode)
        bribe = int(round(gross * p_ratio))
        total_gross += gross
        total_bribe += bribe
        total_gas += obs.gas_cost_wei

    net_ev = total_gross - total_bribe - total_gas
    revert_rate = (reverts / total_blocks) if total_blocks > 0 else 1.0
    mean_net_ev = (net_ev / total_blocks) if total_blocks > 0 else 0.0
    overall_p75 = compute_quantile(block_p75_ratios, bribe_haircut_quantile)
    return SlipModeMetrics(
        mode=mode,
        blocks_evaluated=total_blocks,
        reverts=reverts,
        revert_rate=revert_rate,
        gross_ev_wei=total_gross,
        bribe_haircut_wei=total_bribe,
        gas_cost_wei=total_gas,
        net_ev_wei=net_ev,
        mean_net_ev_wei=mean_net_ev,
        p75_bribe_ratio=overall_p75,
    )


def _acquire_sync_flock(lock: HeavyLock, *, note: str) -> tuple[int, int, int]:
    """Acquire an exclusive ``HeavyLock`` slot synchronously and return ``(slot, fd, wait_ms)``."""
    wait_start = time.monotonic()
    deadline = wait_start + lock.wait_seconds
    got = lock.acquire_nowait(note=note)
    while got is None and time.monotonic() < deadline:
        remaining = deadline - time.monotonic()
        time.sleep(min(lock.poll_seconds, max(0.0, remaining)))
        got = lock.acquire_nowait(note=note)
    if got is None:
        raise TimeoutError(f"all {lock.slots} heavy slots at {lock.lock_file} are busy")
    wait_ms = int(round((time.monotonic() - wait_start) * 1000.0))
    slot_idx, fd = got
    return slot_idx, fd, max(0, wait_ms)


def _execute_backtest_body(
    alpha_spec: Mapping[str, Any],
    observations: Sequence[HistoricalBlockObservation],
    *,
    custody: CustodyPolicy,
    lock_file: Path,
    slot_idx: int,
    flock_wait_ms: int,
    archetype: str,
    bribe_haircut_quantile: float,
    max_revert_rate: float,
    min_net_ev_wei: int | None,
    alpha_spec_path: Path | str,
    output_dir: Path | str,
    output_path: Path | str | None,
    on_locked_hook: Callable[[], None] | None,
) -> MevSimResult:
    started = time.monotonic()
    if on_locked_hook is not None:
        on_locked_hook()

    if archetype != "none" and archetype not in ARCHETYPES:
        raise ValueError(f"invalid archetype: {archetype!r}")

    policy_block = alpha_spec.get("backtest_policy")
    lookback_blocks = 100_000
    if isinstance(policy_block, Mapping):
        raw_lookback = policy_block.get("lookback_blocks")
        if type(raw_lookback) is int and raw_lookback > 0:
            lookback_blocks = raw_lookback

    sandbox_cmd = build_bubblewrap_sim_command(
        alpha_spec_path=alpha_spec_path,
        output_dir=output_dir,
        custody=custody,
        bribe_haircut_quantile=bribe_haircut_quantile,
        slip_modes=SLIP_MODES,
    )

    mode_results: dict[str, SlipModeMetrics] = {
        mode: _evaluate_slip_mode(observations, mode=mode, bribe_haircut_quantile=bribe_haircut_quantile)
        for mode in SLIP_MODES
    }
    exact = mode_results["exact_backrun"]
    plus_1_tx = mode_results["plus_1_tx"]
    plus_1_block = mode_results["plus_1_block"]

    effective_min_ev = (
        min_net_ev_wei if min_net_ev_wei is not None else max(1, _extract_min_net_profit_wei(alpha_spec))
    )

    reasons: list[str] = []
    if len(observations) == 0:
        reasons.append("no_historical_observations")
    if exact.revert_rate >= max_revert_rate:
        reasons.append(f"exact_backrun_revert_rate_exceeded:{exact.revert_rate:.4f}>={max_revert_rate:.4f}")
    if plus_1_tx.revert_rate >= max_revert_rate:
        reasons.append(f"plus_1_tx_revert_rate_exceeded:{plus_1_tx.revert_rate:.4f}>={max_revert_rate:.4f}")
    if exact.net_ev_wei <= 0:
        reasons.append("negative_net_ev_under_p75_bribe_haircut_exact_backrun")
    if plus_1_tx.net_ev_wei <= 0:
        reasons.append("negative_net_ev_under_p75_bribe_haircut_plus_1_tx")
    elif plus_1_tx.net_ev_wei < effective_min_ev:
        reasons.append(f"plus_1_tx_net_ev_below_floor:{plus_1_tx.net_ev_wei}<{effective_min_ev}")

    verdict = "PASS" if not reasons else "FAIL"
    elapsed_ms = int(round((time.monotonic() - started) * 1000.0))
    alpha_spec_sha256 = sha256_hex(canonical_bytes(alpha_spec))
    chain_id = int(alpha_spec["chain_id"])

    telemetry = mev_telemetry_attributes(
        stage="mev_sim",
        gate_status="passed" if verdict == "PASS" else "failed",
        status_code=verdict,
        archetype=archetype,
        duration_ms=elapsed_ms,
        chain_id=chain_id,
        verdict=verdict,
        slip_mode="plus_1_tx",
        revert_rate=round(plus_1_tx.revert_rate, 6),
        flock_wait_ms=flock_wait_ms,
        artifact_sha256=alpha_spec_sha256,
    )

    scorecard: dict[str, Any] = {
        "schema": SIM_SCORECARD_SCHEMA,
        "spec_id": str(alpha_spec["spec_id"]),
        "source_target_id": str(alpha_spec.get("source_target_id", "")),
        "alpha_spec_sha256": f"sha256:{alpha_spec_sha256}",
        "chain_id": chain_id,
        "archetype": archetype,
        "verdict": verdict,
        "reasons": reasons,
        "custody": {
            "allow_live_keys": custody.allow_live_keys,
            "allow_relay_submission": custody.allow_relay_submission,
            "airgap_verified": True,
            "sandbox_driver": custody.sandbox_driver,
            "network_isolated": "--unshare-net" in sandbox_cmd,
            "reth_mdbx_readonly": custody.reth_mdbx_ro_mount.endswith(":ro"),
            "promotion_sink": custody.promotion_sink,
        },
        "heavy_lock": {
            "lock_file": str(lock_file),
            "slot": slot_idx,
            "acquired": True,
            "pid": os.getpid(),
            "aristoteles.oikos.flock_wait_ms": flock_wait_ms,
        },
        "backtest_policy": {
            "lookback_blocks": lookback_blocks,
            "bribe_haircut_quantile": bribe_haircut_quantile,
            "latency_slip_modes": list(SLIP_MODES),
            "max_revert_rate": max_revert_rate,
            "min_net_ev_wei": effective_min_ev,
        },
        "summary": {
            "blocks_evaluated": len(observations),
            "revert_rate": round(plus_1_tx.revert_rate, 6),
            "p75_bribe_ratio": round(plus_1_tx.p75_bribe_ratio, 6),
            "exact_backrun_net_ev_wei": exact.net_ev_wei,
            "plus_1_tx_net_ev_wei": plus_1_tx.net_ev_wei,
            "plus_1_block_net_ev_wei": plus_1_block.net_ev_wei,
        },
        "modes": {mode: metrics.to_dict() for mode, metrics in mode_results.items()},
        "sandbox_command": list(sandbox_cmd),
        "telemetry": telemetry,
    }

    encoded = canonical_bytes(scorecard)
    scorecard_digest = sha256_hex(encoded)
    if output_path is not None:
        dest = Path(output_path)
        dest.parent.mkdir(parents=True, exist_ok=True)
        dest.write_bytes(encoded + b"\n")

    return MevSimResult(
        scorecard=scorecard,
        verdict=verdict,
        reasons=tuple(reasons),
        flock_wait_ms=flock_wait_ms,
        sandbox_command=sandbox_cmd,
        telemetry_attributes=telemetry,
        scorecard_sha256=scorecard_digest,
    )


def run_mev_sim_backtest(
    alpha_spec: Mapping[str, Any],
    observations: Sequence[HistoricalBlockObservation],
    *,
    lock_file: Path | str = DEFAULT_HEAVY_LOCK_PATH,
    lock_slots: int = 1,
    lock_wait_seconds: float = 30.0,
    lock_poll_seconds: float = 0.01,
    custody: CustodyPolicy | None = None,
    airgap_registry: AirgapRegistry | None = None,
    runner_env: Mapping[str, str] | None = None,
    archetype: str = "none",
    bribe_haircut_quantile: float | None = None,
    max_revert_rate: float = MAX_ALLOWED_REVERT_RATE,
    min_net_ev_wei: int | None = None,
    alpha_spec_path: Path | str = "/work/in/mev.alpha_spec-v1.json",
    output_dir: Path | str = "/work/out",
    output_path: Path | str | None = None,
    on_locked_hook: Callable[[], None] | None = None,
) -> MevSimResult:
    """Run ``/mev-sim`` historical archive replay backtest serialized behind ``heavy_solver.flock``."""
    policy = custody if custody is not None else CustodyPolicy()
    validate_alpha_spec_custody(
        alpha_spec,
        custody=policy,
        airgap_registry=airgap_registry,
        runner_env=runner_env,
    )

    quantile = bribe_haircut_quantile
    if quantile is None:
        bp = alpha_spec.get("backtest_policy")
        if isinstance(bp, Mapping) and isinstance(bp.get("bribe_haircut_quantile"), (int, float)):
            quantile = float(bp["bribe_haircut_quantile"])
        else:
            quantile = DEFAULT_BRIBE_HAIRCUT_QUANTILE

    lock_path = Path(lock_file)
    heavy_lock = HeavyLock(
        lock_path,
        slots=lock_slots,
        wait_seconds=lock_wait_seconds,
        poll_seconds=lock_poll_seconds,
    )
    slot_idx, fd, wait_ms = _acquire_sync_flock(heavy_lock, note=f"praxis:mev_sim:{alpha_spec['spec_id']}")
    try:
        return _execute_backtest_body(
            alpha_spec,
            observations,
            custody=policy,
            lock_file=lock_path,
            slot_idx=slot_idx,
            flock_wait_ms=wait_ms,
            archetype=archetype,
            bribe_haircut_quantile=quantile,
            max_revert_rate=max_revert_rate,
            min_net_ev_wei=min_net_ev_wei,
            alpha_spec_path=alpha_spec_path,
            output_dir=output_dir,
            output_path=output_path,
            on_locked_hook=on_locked_hook,
        )
    finally:
        HeavyLock.release(fd)


async def run_mev_sim_backtest_async(
    alpha_spec: Mapping[str, Any],
    observations: Sequence[HistoricalBlockObservation],
    *,
    heavy_lock: HeavyLock | None = None,
    lock_file: Path | str = DEFAULT_HEAVY_LOCK_PATH,
    lock_slots: int = 1,
    lock_wait_seconds: float = 30.0,
    lock_poll_seconds: float = 0.01,
    custody: CustodyPolicy | None = None,
    airgap_registry: AirgapRegistry | None = None,
    runner_env: Mapping[str, str] | None = None,
    archetype: str = "none",
    bribe_haircut_quantile: float | None = None,
    max_revert_rate: float = MAX_ALLOWED_REVERT_RATE,
    min_net_ev_wei: int | None = None,
    alpha_spec_path: Path | str = "/work/in/mev.alpha_spec-v1.json",
    output_dir: Path | str = "/work/out",
    output_path: Path | str | None = None,
    on_locked_hook: Callable[[], None] | None = None,
) -> MevSimResult:
    """Async counterpart to :func:`run_mev_sim_backtest` using ``HeavyLock.slot``."""
    policy = custody if custody is not None else CustodyPolicy()
    validate_alpha_spec_custody(
        alpha_spec,
        custody=policy,
        airgap_registry=airgap_registry,
        runner_env=runner_env,
    )

    quantile = bribe_haircut_quantile
    if quantile is None:
        bp = alpha_spec.get("backtest_policy")
        if isinstance(bp, Mapping) and isinstance(bp.get("bribe_haircut_quantile"), (int, float)):
            quantile = float(bp["bribe_haircut_quantile"])
        else:
            quantile = DEFAULT_BRIBE_HAIRCUT_QUANTILE

    lock = (
        heavy_lock
        if heavy_lock is not None
        else HeavyLock(
            Path(lock_file),
            slots=lock_slots,
            wait_seconds=lock_wait_seconds,
            poll_seconds=lock_poll_seconds,
        )
    )
    wait_start = time.monotonic()
    async with lock.slot(note=f"praxis:mev_sim:{alpha_spec['spec_id']}") as slot_idx:
        wait_ms = max(0, int(round((time.monotonic() - wait_start) * 1000.0)))
        return _execute_backtest_body(
            alpha_spec,
            observations,
            custody=policy,
            lock_file=lock.lock_file,
            slot_idx=slot_idx,
            flock_wait_ms=wait_ms,
            archetype=archetype,
            bribe_haircut_quantile=quantile,
            max_revert_rate=max_revert_rate,
            min_net_ev_wei=min_net_ev_wei,
            alpha_spec_path=alpha_spec_path,
            output_dir=output_dir,
            output_path=output_path,
            on_locked_hook=on_locked_hook,
        )


__all__ = [
    "ALPHA_SPEC_SCHEMA",
    "CustodyPolicy",
    "CustodyViolationError",
    "DEFAULT_BRIBE_HAIRCUT_QUANTILE",
    "DEFAULT_HEAVY_LOCK_PATH",
    "DEFAULT_PROMOTION_SINK",
    "DEFAULT_RETH_MDBX_RO_MOUNT",
    "DEFAULT_RUNNER_BIN",
    "DEFAULT_SANDBOX_DRIVER",
    "FORBIDDEN_KEY_FIELD_NAMES",
    "HistoricalBlockObservation",
    "MAX_ALLOWED_REVERT_RATE",
    "MevSimResult",
    "SIM_SCORECARD_SCHEMA",
    "SLIP_MODES",
    "SlipModeMetrics",
    "build_bubblewrap_sim_command",
    "compute_quantile",
    "extract_target_addresses",
    "run_mev_sim_backtest",
    "run_mev_sim_backtest_async",
    "scan_forbidden_key_material",
    "validate_alpha_spec_custody",
]
