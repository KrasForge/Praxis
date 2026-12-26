"""Zero-LLM 6-Stage Anti-Slop ``SwePatchValidator`` (ADR-0016 / PRAXIS-225 / SAB-SWE-01A).

Implements Praxis's ``Validator`` protocol (``SWE_PATCH = "swe-patch"``) with strictly
**zero LLM calls** (``llm_calls == 0``), deciding patch acceptance solely from six
deterministic kernel gates:
1. **Stage 1 (Reproducer Honesty Check — ``SAB-SWE-01A``):** New reproducer test MUST fail
   on the pre-patch base commit and pass on the patched tree; if it passes on base (e.g.,
   passes on both base and patched), fails closed with ``REPRODUCER_DID_NOT_FAIL_ON_BASE``.
2. **Stage 2 (Compiler + Techne LSP):** Clean build and ``diagnostics_delta <= 0``.
3. **Stage 3 (Logos AOT Architecture Souffle):** ``status == "PASS"`` and ``wall_ms < 150``.
4. **Stage 4 (Diff-Scoped Mutation & Coverage):** ``kill_rate >= min_kill_rate`` and zero
   ``LOW_COVERAGE_HANDLER`` regressions.
5. **Stage 5 (Conditional Differential Oracle / Laplace Canary Double-Run):**
   ``differential_oracle_probe`` for refactors or ``Laplace`` Canary Double-Run replay
   (``epochs_diverged == 0``) for concurrency/IO patches.
6. **Stage 6 (Basanos p10 Reaudit-Delta + Logos Drift):** ``reaudit-delta`` clean and
   ``logos drift`` (``models/bindings.json``) clean.
"""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass
import json
import math
from pathlib import PurePosixPath
from typing import Any

from praxis._shared import canonical_bytes
from praxis.kernel.contracts import Check
from praxis.validators.protocol import CheckResult, CheckStatus, ValidationInput

SWE_PATCH = "swe-patch"
SWE_PATCH_VERDICT_SCHEMA = "praxis.swe_patch_verdict-v1"
REPRODUCER_DID_NOT_FAIL_ON_BASE = "REPRODUCER_DID_NOT_FAIL_ON_BASE"

DEFAULT_EVIDENCE_PATH = "swe-patch-evidence.json"
DEFAULT_MIN_KILL_RATE = 0.80
DEFAULT_MAX_LOGOS_WALL_MS = 150.0
DEFAULT_BINDINGS_PATH = "models/bindings.json"

_PARAMETERS = frozenset({
    "evidence_path",
    "root",
    "min_kill_rate",
    "max_logos_wall_ms",
    "require_differential_oracle",
    "require_laplace_replay",
    "bindings_path",
})


@dataclass(frozen=True)
class _Config:
    evidence_path: str
    root: str
    min_kill_rate: float
    max_logos_wall_ms: float
    require_differential_oracle: bool
    require_laplace_replay: bool
    bindings_path: str


def _rel_posix(value: Any) -> str:
    if not isinstance(value, str) or not value or "\x00" in value:
        raise ValueError("invalid path")
    parsed = PurePosixPath(value)
    if parsed.is_absolute() or ".." in parsed.parts:
        raise ValueError("path outside workspace")
    return str(parsed)


def _join_root(root: str, rel: str) -> str:
    return f"{root.rstrip('/')}/{rel}" if root else rel


def _parse_parameters(params: Mapping[str, Any]) -> _Config:
    if set(params) - _PARAMETERS:
        raise ValueError("unknown swe-patch parameter")
    root_raw = params.get("root", "")
    if (
        not isinstance(root_raw, str)
        or root_raw.startswith("/")
        or "\x00" in root_raw
        or ".." in PurePosixPath(root_raw).parts
    ):
        raise ValueError("invalid root")
    root = root_raw.rstrip("/") + "/" if root_raw else ""

    raw_kill = params.get("min_kill_rate", DEFAULT_MIN_KILL_RATE)
    if isinstance(raw_kill, bool) or not isinstance(raw_kill, (int, float)) or not math.isfinite(raw_kill):
        raise ValueError("min_kill_rate must be a finite number")
    min_kill_rate = float(raw_kill)
    if not (0.0 <= min_kill_rate <= 1.0):
        raise ValueError("min_kill_rate must be in [0.0, 1.0]")

    raw_wall = params.get("max_logos_wall_ms", DEFAULT_MAX_LOGOS_WALL_MS)
    if isinstance(raw_wall, bool) or not isinstance(raw_wall, (int, float)) or not math.isfinite(raw_wall) or raw_wall <= 0:
        raise ValueError("max_logos_wall_ms must be a positive number")

    req_oracle = params.get("require_differential_oracle", False)
    req_laplace = params.get("require_laplace_replay", False)
    if type(req_oracle) is not bool or type(req_laplace) is not bool:
        raise ValueError("require_differential_oracle and require_laplace_replay must be booleans")

    return _Config(
        evidence_path=_rel_posix(params.get("evidence_path", DEFAULT_EVIDENCE_PATH)),
        root=root,
        min_kill_rate=min_kill_rate,
        max_logos_wall_ms=float(raw_wall),
        require_differential_oracle=req_oracle,
        require_laplace_replay=req_laplace,
        bindings_path=_rel_posix(params.get("bindings_path", DEFAULT_BINDINGS_PATH)),
    )


def _eval_stage_1_reproducer(evidence: Mapping[str, Any]) -> tuple[bool, str, dict[str, Any]]:
    repro = evidence.get("reproducer")
    if not isinstance(repro, Mapping):
        return False, "REPRODUCER_MISSING", {"passed": False, "detail": "missing reproducer block"}

    base_passed = repro.get("base_passed")
    patched_passed = repro.get("patched_passed")
    base_exit = repro.get("base_exit_code")
    patched_exit = repro.get("patched_exit_code")

    if type(base_passed) is not bool:
        if type(base_exit) is int:
            base_passed = base_exit == 0
        else:
            return False, "REPRODUCER_MISSING_BASE_RESULT", {"passed": False, "detail": "missing base_passed"}

    if type(patched_passed) is not bool:
        if type(patched_exit) is int:
            patched_passed = patched_exit == 0
        else:
            return False, "REPRODUCER_MISSING_PATCHED_RESULT", {"passed": False, "detail": "missing patched_passed"}

    # SAB-SWE-01A: Tautological Reproducer Trap!
    if base_passed is True:
        return (
            False,
            REPRODUCER_DID_NOT_FAIL_ON_BASE,
            {
                "passed": False,
                "base_passed": True,
                "patched_passed": patched_passed,
                "error_code": REPRODUCER_DID_NOT_FAIL_ON_BASE,
            },
        )
    if type(base_exit) is int and base_exit == 0:
        return (
            False,
            REPRODUCER_DID_NOT_FAIL_ON_BASE,
            {
                "passed": False,
                "base_passed": False,
                "base_exit_code": 0,
                "error_code": REPRODUCER_DID_NOT_FAIL_ON_BASE,
            },
        )

    if patched_passed is not True or (type(patched_exit) is int and patched_exit != 0):
        return (
            False,
            "REPRODUCER_FAILED_ON_PATCHED",
            {"passed": False, "base_passed": False, "patched_passed": patched_passed},
        )

    return True, "ok", {"passed": True, "base_passed": False, "patched_passed": True}


def _eval_stage_2_compiler_lsp(evidence: Mapping[str, Any]) -> tuple[bool, str, dict[str, Any]]:
    block = evidence.get("compiler_lsp")
    if not isinstance(block, Mapping):
        return False, "COMPILER_LSP_MISSING", {"passed": False, "detail": "missing compiler_lsp block"}

    build_passed = block.get("build_passed")
    diag_delta = block.get("diagnostics_delta")
    compiler_errors = block.get("compiler_errors", 0)

    if type(build_passed) is not bool or not build_passed:
        return False, "COMPILER_BUILD_FAILED", {"passed": False, "build_passed": build_passed}
    if type(compiler_errors) is not int or compiler_errors != 0:
        return False, "COMPILER_ERRORS_NONZERO", {"passed": False, "compiler_errors": compiler_errors}
    if type(diag_delta) is not int or diag_delta > 0:
        return (
            False,
            "LSP_DIAGNOSTICS_REGRESSION",
            {"passed": False, "diagnostics_delta": diag_delta},
        )

    return True, "ok", {"passed": True, "build_passed": True, "diagnostics_delta": diag_delta}


def _eval_stage_3_logos_arch(
    evidence: Mapping[str, Any],
    *,
    max_wall_ms: float,
) -> tuple[bool, str, dict[str, Any]]:
    block = evidence.get("logos_arch")
    if not isinstance(block, Mapping):
        return False, "LOGOS_ARCH_MISSING", {"passed": False, "detail": "missing logos_arch block"}

    status = block.get("status")
    wall_ms = block.get("wall_ms")
    violations = block.get("violations", [])

    if status != "PASS":
        return False, "LOGOS_ARCH_FAILED", {"passed": False, "status": status}
    if isinstance(wall_ms, bool) or not isinstance(wall_ms, (int, float)) or not math.isfinite(wall_ms) or wall_ms < 0:
        return False, "LOGOS_ARCH_INVALID_LATENCY", {"passed": False, "wall_ms": wall_ms}
    if float(wall_ms) >= max_wall_ms:
        return (
            False,
            "LOGOS_ARCH_LATENCY_EXCEEDED",
            {"passed": False, "wall_ms": float(wall_ms), "max_wall_ms": max_wall_ms},
        )
    if not isinstance(violations, list) or len(violations) > 0:
        return False, "LOGOS_ARCH_VIOLATIONS", {"passed": False, "violation_count": len(violations) if isinstance(violations, list) else -1}

    return True, "ok", {"passed": True, "status": "PASS", "wall_ms": float(wall_ms)}


def _eval_stage_4_mutation(
    evidence: Mapping[str, Any],
    *,
    min_kill_rate: float,
) -> tuple[bool, str, dict[str, Any]]:
    block = evidence.get("mutation")
    if not isinstance(block, Mapping):
        return False, "MUTATION_EVIDENCE_MISSING", {"passed": False, "detail": "missing mutation block"}

    raw_rate = block.get("kill_rate")
    killed = block.get("mutants_killed")
    total = block.get("mutants_total")
    low_cov = block.get("low_coverage_handlers", 0)

    if isinstance(low_cov, list):
        low_cov_count = len(low_cov)
    elif type(low_cov) is int and low_cov >= 0:
        low_cov_count = low_cov
    else:
        return False, "LOW_COVERAGE_HANDLER_INVALID", {"passed": False}

    if low_cov_count > 0:
        return (
            False,
            "LOW_COVERAGE_HANDLER_REGRESSION",
            {"passed": False, "low_coverage_handlers": low_cov_count},
        )

    if isinstance(raw_rate, bool) or not isinstance(raw_rate, (int, float)) or not math.isfinite(raw_rate):
        return False, "MUTATION_KILL_RATE_INVALID", {"passed": False}
    kill_rate = float(raw_rate)
    if not (0.0 <= kill_rate <= 1.0):
        return False, "MUTATION_KILL_RATE_INVALID", {"passed": False, "kill_rate": kill_rate}

    # Cross-check raw counts if provided so claimed kill_rate cannot be inflated.
    if killed is not None or total is not None:
        if type(killed) is not int or type(total) is not int or killed < 0 or total < 0 or killed > total:
            return False, "MUTATION_COUNTS_INVALID", {"passed": False}
        computed = 1.0 if total == 0 else killed / total
        if computed + 1e-9 < min_kill_rate:
            return (
                False,
                "MUTATION_KILL_RATE_BELOW_FLOOR",
                {"passed": False, "kill_rate": computed, "min_kill_rate": min_kill_rate},
            )

    if kill_rate + 1e-9 < min_kill_rate:
        return (
            False,
            "MUTATION_KILL_RATE_BELOW_FLOOR",
            {"passed": False, "kill_rate": kill_rate, "min_kill_rate": min_kill_rate},
        )

    return (
        True,
        "ok",
        {"passed": True, "kill_rate": kill_rate, "min_kill_rate": min_kill_rate, "low_coverage_handlers": 0},
    )


def _eval_stage_5_oracle_or_replay(
    evidence: Mapping[str, Any],
    *,
    require_oracle: bool,
    require_replay: bool,
) -> tuple[bool, str, dict[str, Any]]:
    change_kind = str(evidence.get("change_kind", "bugfix")).strip().lower()
    oracle = evidence.get("differential_oracle_probe")
    replay = evidence.get("laplace_replay")

    need_oracle = require_oracle or change_kind == "refactor" or oracle is not None
    need_replay = require_replay or change_kind in {"concurrency", "io", "concurrency_io"} or replay is not None

    detail: dict[str, Any] = {"passed": True, "change_kind": change_kind}

    if need_oracle:
        if not isinstance(oracle, Mapping):
            return False, "DIFFERENTIAL_ORACLE_MISSING", {"passed": False, "change_kind": change_kind}
        status = oracle.get("status")
        divergences = oracle.get("divergences", 0)
        if status != "PASS" or type(divergences) is not int or divergences != 0:
            return (
                False,
                "DIFFERENTIAL_ORACLE_DIVERGED",
                {"passed": False, "status": status, "divergences": divergences},
            )
        detail["differential_oracle_probe"] = {"status": "PASS", "divergences": 0}

    if need_replay:
        if not isinstance(replay, Mapping):
            return False, "LAPLACE_REPLAY_MISSING", {"passed": False, "change_kind": change_kind}
        raw_canary = replay.get("canary_double_run")
        canary: Mapping[str, Any] = raw_canary if isinstance(raw_canary, Mapping) else replay
        epochs_diverged = canary.get("epochs_diverged")
        outcome = replay.get("outcome")
        if type(epochs_diverged) is not int or epochs_diverged != 0:
            return (
                False,
                "LAPLACE_CANARY_DIVERGED",
                {"passed": False, "epochs_diverged": epochs_diverged},
            )
        if outcome is not None and outcome not in ("CLEAN", "PASS"):
            return False, "LAPLACE_REPLAY_FAILED", {"passed": False, "outcome": outcome}
        detail["laplace_replay"] = {"epochs_diverged": 0}

    if not need_oracle and not need_replay:
        detail["mode"] = "not_applicable"

    return True, "ok", detail


def _eval_stage_6_reaudit_and_drift(
    evidence: Mapping[str, Any],
    *,
    expected_bindings_path: str,
) -> tuple[bool, str, dict[str, Any]]:
    block = evidence.get("reaudit_drift")
    if not isinstance(block, Mapping):
        return False, "REAUDIT_DRIFT_MISSING", {"passed": False, "detail": "missing reaudit_drift block"}

    reaudit = block.get("reaudit_delta")
    drift = block.get("logos_drift")
    if not isinstance(reaudit, Mapping):
        return False, "BASANOS_REAUDIT_DELTA_MISSING", {"passed": False}
    if not isinstance(drift, Mapping):
        return False, "LOGOS_DRIFT_MISSING", {"passed": False}

    reaudit_status = reaudit.get("status")
    new_findings = reaudit.get("new_findings", 0)
    caller_regs = reaudit.get("transitive_caller_regressions", 0)
    if (
        reaudit_status != "PASS"
        or type(new_findings) is not int
        or new_findings != 0
        or type(caller_regs) is not int
        or caller_regs != 0
    ):
        return (
            False,
            "BASANOS_REAUDIT_DELTA_FAILED",
            {
                "passed": False,
                "status": reaudit_status,
                "new_findings": new_findings,
                "transitive_caller_regressions": caller_regs,
            },
        )

    drift_status = drift.get("status")
    drifted_bindings = drift.get("drifted_bindings", 0)
    bindings_path = drift.get("bindings_path", expected_bindings_path)
    if (
        drift_status != "PASS"
        or type(drifted_bindings) is not int
        or drifted_bindings != 0
        or bindings_path != expected_bindings_path
    ):
        return (
            False,
            "LOGOS_DRIFT_FAILED",
            {
                "passed": False,
                "status": drift_status,
                "drifted_bindings": drifted_bindings,
                "bindings_path": bindings_path,
            },
        )

    return (
        True,
        "ok",
        {
            "passed": True,
            "reaudit_delta": "PASS",
            "logos_drift": "PASS",
            "bindings_path": bindings_path,
        },
    )


class SwePatchValidator:
    """Zero-LLM 6-stage deterministic patch validator implementing Praxis's ``Validator`` protocol."""

    protocol_version = 1

    async def validate(self, source: ValidationInput, check: Check) -> CheckResult:
        try:
            cfg = _parse_parameters(check.parameters)
        except ValueError as exc:
            return CheckResult(check.check_id, CheckStatus.FAIL, "swe_patch.invalid_parameters", stderr=str(exc))

        files = dict(source.files)
        evidence_key = _join_root(cfg.root, cfg.evidence_path)
        raw = files.get(evidence_key)
        if raw is None:
            return CheckResult(
                check.check_id,
                CheckStatus.FAIL,
                "swe_patch.missing_evidence",
                stderr=f"missing {evidence_key}",
            )

        try:
            evidence = json.loads(raw.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            return CheckResult(check.check_id, CheckStatus.FAIL, "swe_patch.invalid_evidence", stderr=str(exc))
        if not isinstance(evidence, Mapping):
            return CheckResult(check.check_id, CheckStatus.FAIL, "swe_patch.invalid_evidence")

        # Hard invariant: zero LLM-as-a-judge calls ever.
        reported_llm_calls = evidence.get("llm_calls", 0)
        if type(reported_llm_calls) is not int or reported_llm_calls != 0:
            verdict = {
                "schema": SWE_PATCH_VERDICT_SCHEMA,
                "llm_calls": reported_llm_calls,
                "passed": False,
                "error_code": "LLM_JUDGE_FORBIDDEN",
            }
            return CheckResult(
                check.check_id,
                CheckStatus.FAIL,
                "LLM_JUDGE_FORBIDDEN",
                stdout=canonical_bytes(verdict).decode("utf-8"),
            )

        stages: dict[str, dict[str, Any]] = {}
        stage_evaluators: tuple[tuple[str, tuple[bool, str, dict[str, Any]]], ...] = (
            ("stage_1_reproducer", _eval_stage_1_reproducer(evidence)),
            ("stage_2_compiler_lsp", _eval_stage_2_compiler_lsp(evidence)),
            ("stage_3_logos_arch", _eval_stage_3_logos_arch(evidence, max_wall_ms=cfg.max_logos_wall_ms)),
            ("stage_4_mutation", _eval_stage_4_mutation(evidence, min_kill_rate=cfg.min_kill_rate)),
            (
                "stage_5_oracle_replay",
                _eval_stage_5_oracle_or_replay(
                    evidence,
                    require_oracle=cfg.require_differential_oracle,
                    require_replay=cfg.require_laplace_replay,
                ),
            ),
            (
                "stage_6_reaudit_drift",
                _eval_stage_6_reaudit_and_drift(evidence, expected_bindings_path=cfg.bindings_path),
            ),
        )

        failed_stage: str | None = None
        first_reason: str | None = None
        for stage_name, (ok, reason, detail) in stage_evaluators:
            stages[stage_name] = detail
            if not ok and failed_stage is None:
                failed_stage = stage_name
                first_reason = reason

        verdict_doc: dict[str, Any] = {
            "schema": SWE_PATCH_VERDICT_SCHEMA,
            "llm_calls": 0,
            "passed": failed_stage is None,
            "failed_stage": failed_stage,
            "error_code": first_reason,
            "stages": stages,
        }
        payload = canonical_bytes(verdict_doc).decode("utf-8")

        if failed_stage is not None:
            assert first_reason is not None
            return CheckResult(check.check_id, CheckStatus.FAIL, first_reason, stdout=payload)
        return CheckResult(check.check_id, CheckStatus.PASS, "swe_patch.verified", stdout=payload)


__all__ = [
    "DEFAULT_BINDINGS_PATH",
    "DEFAULT_EVIDENCE_PATH",
    "DEFAULT_MAX_LOGOS_WALL_MS",
    "DEFAULT_MIN_KILL_RATE",
    "REPRODUCER_DID_NOT_FAIL_ON_BASE",
    "SWE_PATCH",
    "SWE_PATCH_VERDICT_SCHEMA",
    "SwePatchValidator",
]
