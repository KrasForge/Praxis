"""DES worktree & ``heavy_solver.flock`` tuning helper (ADR-0017 §3.1, §4.7 / TECHNE-130).

Constructs canonical ``chora.model-v1`` manifests (``mode: "des_calendar"``, matching
§3.1 ``praxis_worktree_flock_contention``) and computes deterministic ``max_worktrees``
and ``heavy_solver.flock`` timeout bounds from observed ``solver_hold_ms_p95`` metrics.
"""

from __future__ import annotations

from dataclasses import dataclass
import math
from typing import Any

from praxis._shared import canonical_bytes, ensure_finite_num, ensure_int, sha256_hex
from praxis.validators.sim_gate import (
    CHORA_MODEL_SCHEMA,
    VALID_SOURCE_KINDS,
    compute_model_sha256,
    normalize_sha256,
)

CHORA_MODEL_SCHEMA_URI = "https://krasforge.local/schemas/chora.model-v1.json"
WORKTREE_FLOCK_MODEL_ID = "praxis_worktree_flock_contention"
DEFAULT_MASTER_SEED = 20261225
DEFAULT_TRAJECTORIES = 4000
DEFAULT_HORIZON_NS = 600_000_000_000
DEFAULT_ARRIVAL_RATE_HZ = 0.25
DEFAULT_HOLD_JITTER_SIGMA = 0.4
DEFAULT_MAX_WORKTREES_REF = "repo://Praxis/src/praxis/host/heavy_lock.py"
MAX_FLOCK_TIMEOUT_MS = 86_400_000


@dataclass(frozen=True)
class FlockTuningRecommendation:
    """Recommended Praxis worktree & ``heavy_solver.flock`` bounds with bound ``chora.model-v1``."""

    max_worktrees: int
    flock_timeout_ms: int
    heavy_lock_wait_seconds: float
    heavy_slots: int
    solver_hold_ms_p95: float
    expected_queue_waves: int
    model: dict[str, Any]
    model_sha256: str


def _format_sha256_digest(digest: str) -> str:
    normalized = normalize_sha256(digest)
    if normalized is None:
        raise ValueError("expected 64-char hex SHA-256 digest")
    return f"sha256:{normalized}"


def build_worktree_flock_model(
    *,
    max_worktrees: int = 12,
    solver_hold_ms_p95: float = 14200.0,
    flock_timeout_ms: int | None = None,
    max_worktrees_source_ref: str = DEFAULT_MAX_WORKTREES_REF,
    solver_hold_source_digest: str | None = None,
    flock_timeout_source_kind: str = "noesis_cited",
    flock_timeout_source_ref: str = "repo://Praxis/src/praxis/host/sim_tuning.py",
    arrival_rate_hz: float = DEFAULT_ARRIVAL_RATE_HZ,
    hold_jitter_sigma: float = DEFAULT_HOLD_JITTER_SIGMA,
    master_seed: int = DEFAULT_MASTER_SEED,
    trajectories: int = DEFAULT_TRAJECTORIES,
    horizon_ns: int = DEFAULT_HORIZON_NS,
    allow_caller_assumed: bool = False,
    halt_on_unbound: bool = True,
) -> dict[str, Any]:
    """Build the canonical §3.1 ``praxis_worktree_flock_contention`` ``chora.model-v1`` manifest."""
    ensure_int(max_worktrees, "max_worktrees must be >= 1", minimum=1, maximum=10_000)
    hold_ms = ensure_finite_num(solver_hold_ms_p95, "solver_hold_ms_p95 must be > 0", minimum=1.0)
    rate_hz = ensure_finite_num(arrival_rate_hz, "arrival_rate_hz must be > 0", minimum=1e-6)
    sigma = ensure_finite_num(hold_jitter_sigma, "hold_jitter_sigma must be >= 0", minimum=0.0)
    ensure_int(master_seed, "master_seed must be an integer")
    ensure_int(trajectories, "trajectories must be >= 1", minimum=1)
    ensure_int(horizon_ns, "horizon_ns must be >= 1", minimum=1)
    if type(allow_caller_assumed) is not bool or type(halt_on_unbound) is not bool:
        raise ValueError("provenance_policy flags must be booleans")
    if not isinstance(max_worktrees_source_ref, str) or not max_worktrees_source_ref.strip():
        raise ValueError("max_worktrees_source_ref must be a non-empty string")

    if solver_hold_source_digest is None:
        hold_digest = "sha256:" + sha256_hex(
            canonical_bytes({"metric": "solver_hold_ms_p95", "value": hold_ms})
        )
    else:
        hold_digest = _format_sha256_digest(solver_hold_source_digest)

    if flock_timeout_ms is None:
        flock_param: dict[str, Any] = {
            "type": "u64",
            "status": "unbound",
            "source_kind": "unbound",
        }
    else:
        ensure_int(
            flock_timeout_ms,
            "flock_timeout_ms must be between 1 and 86_400_000",
            minimum=1,
            maximum=MAX_FLOCK_TIMEOUT_MS,
        )
        if flock_timeout_source_kind not in VALID_SOURCE_KINDS or flock_timeout_source_kind == "unbound":
            raise ValueError(f"invalid bound flock_timeout_source_kind: {flock_timeout_source_kind!r}")
        flock_param = {
            "type": "u64",
            "value": flock_timeout_ms,
            "source_kind": flock_timeout_source_kind,
            "source_ref": flock_timeout_source_ref,
        }

    return {
        "$schema": CHORA_MODEL_SCHEMA_URI,
        "schema": CHORA_MODEL_SCHEMA,
        "model_id": WORKTREE_FLOCK_MODEL_ID,
        "mode": "des_calendar",
        "determinism": {
            "master_seed": master_seed,
            "trajectories": trajectories,
            "horizon_ns": horizon_ns,
            "fp_contract": "off",
            "reduction": "fixed_tree_4",
        },
        "provenance_policy": {
            "allow_caller_assumed": allow_caller_assumed,
            "halt_on_unbound": halt_on_unbound,
        },
        "parameters": {
            "max_worktrees": {
                "type": "u64",
                "value": max_worktrees,
                "source_kind": "ast_extracted",
                "source_ref": max_worktrees_source_ref,
            },
            "solver_hold_ms_p95": {
                "type": "f64",
                "value": hold_ms,
                "source_kind": "metron_attested",
                "source_digest": hold_digest,
            },
            "flock_timeout_ms": flock_param,
        },
        "state": {
            "queued_solvers": {"type": "u64", "init": 0},
            "timed_out_runs": {"type": "u64", "init": 0},
        },
        "stochastic": {
            "hold_jitter": {"dist": "lognormal", "mu": 0.0, "sigma": sigma},
        },
        "transitions": [
            {
                "id": "arrival",
                "trigger": f"poisson_rate({rate_hz:g})",
                "expr": "queued_solvers' = queued_solvers + 1",
            }
        ],
        "invariants": [
            {
                "id": "inv_zero_flock_starvation",
                "expr": "timed_out_runs == 0",
                "margin_expr": "flock_timeout_ms - observed_wait_ms",
            }
        ],
        "outputs": ["receipt", "min_violating_witness", "quantiles"],
    }


def tune_worktree_flock_bounds(
    *,
    solver_hold_ms_p95: float,
    heavy_slots: int = 1,
    max_worktrees: int | None = None,
    arrival_rate_hz: float = DEFAULT_ARRIVAL_RATE_HZ,
    memory_budget_mb: int = 16_384,
    worktree_memory_mb: int = 512,
    safety_factor: float = 1.5,
    hold_jitter_sigma: float = DEFAULT_HOLD_JITTER_SIGMA,
    solver_hold_source_digest: str | None = None,
    master_seed: int = DEFAULT_MASTER_SEED,
    trajectories: int = DEFAULT_TRAJECTORIES,
    horizon_ns: int = DEFAULT_HORIZON_NS,
) -> FlockTuningRecommendation:
    """Derive ``max_worktrees`` and ``heavy_solver.flock`` timeout bounds from ``solver_hold_ms_p95``."""
    hold_ms = ensure_finite_num(solver_hold_ms_p95, "solver_hold_ms_p95 must be > 0", minimum=1.0)
    ensure_int(heavy_slots, "heavy_slots must be between 1 and 64", minimum=1, maximum=64)
    ensure_int(memory_budget_mb, "memory_budget_mb must be >= 512", minimum=512)
    ensure_int(worktree_memory_mb, "worktree_memory_mb must be >= 64", minimum=64)
    rate_hz = ensure_finite_num(arrival_rate_hz, "arrival_rate_hz must be > 0", minimum=1e-6)
    factor = ensure_finite_num(safety_factor, "safety_factor must be >= 1.0", minimum=1.0)
    sigma = ensure_finite_num(hold_jitter_sigma, "hold_jitter_sigma must be >= 0", minimum=0.0)

    # Bound worktree concurrency by both swap-disabled RAM budget (<= 50% reserved for worktrees)
    # and heavy-solver queueing throughput so long solver holds tighten concurrency rather than OOMing.
    memory_cap = max(1, (memory_budget_mb // 2) // worktree_memory_mb)
    hold_seconds = hold_ms / 1000.0
    # Target keeping worst-case backlog drain within a 3-minute queue window per slot.
    queue_cap = max(heavy_slots, int(math.floor((180.0 / hold_seconds) * heavy_slots)))
    if max_worktrees is None:
        recommended_worktrees = max(heavy_slots, min(memory_cap, queue_cap, 32))
    else:
        ensure_int(max_worktrees, "max_worktrees must be >= 1", minimum=1, maximum=10_000)
        recommended_worktrees = max_worktrees

    # Worst-case wait when all worktrees contend for heavy_slots, adjusted for lognormal hold jitter.
    queue_waves = max(1, math.ceil(recommended_worktrees / heavy_slots))
    jitter_multiplier = math.exp(0.5 * sigma)
    raw_timeout_ms = math.ceil(queue_waves * hold_ms * factor * jitter_multiplier)
    # Guarantee at least 2x p95 hold time and align cleanly to whole seconds.
    min_timeout_ms = math.ceil(2.0 * hold_ms)
    aligned_timeout_ms = int(math.ceil(max(raw_timeout_ms, min_timeout_ms) / 1000.0) * 1000)
    recommended_timeout_ms = min(MAX_FLOCK_TIMEOUT_MS, max(1000, aligned_timeout_ms))

    model = build_worktree_flock_model(
        max_worktrees=recommended_worktrees,
        solver_hold_ms_p95=hold_ms,
        flock_timeout_ms=recommended_timeout_ms,
        solver_hold_source_digest=solver_hold_source_digest,
        arrival_rate_hz=rate_hz,
        hold_jitter_sigma=sigma,
        master_seed=master_seed,
        trajectories=trajectories,
        horizon_ns=horizon_ns,
    )
    return FlockTuningRecommendation(
        max_worktrees=recommended_worktrees,
        flock_timeout_ms=recommended_timeout_ms,
        heavy_lock_wait_seconds=recommended_timeout_ms / 1000.0,
        heavy_slots=heavy_slots,
        solver_hold_ms_p95=hold_ms,
        expected_queue_waves=queue_waves,
        model=model,
        model_sha256=compute_model_sha256(model),
    )


__all__ = [
    "CHORA_MODEL_SCHEMA_URI",
    "DEFAULT_ARRIVAL_RATE_HZ",
    "DEFAULT_HOLD_JITTER_SIGMA",
    "DEFAULT_HORIZON_NS",
    "DEFAULT_MASTER_SEED",
    "DEFAULT_MAX_WORKTREES_REF",
    "DEFAULT_TRAJECTORIES",
    "FlockTuningRecommendation",
    "MAX_FLOCK_TIMEOUT_MS",
    "WORKTREE_FLOCK_MODEL_ID",
    "build_worktree_flock_model",
    "tune_worktree_flock_bounds",
]
