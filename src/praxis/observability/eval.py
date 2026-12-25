"""Deterministic DuckDB trajectory scorecard evaluator and 4 CI gates (ADR-0014 §5 & §6)."""

from __future__ import annotations

import argparse
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
import json
from pathlib import Path
import re
import sys
from typing import Any

import duckdb

from praxis._shared import atomic_write
from praxis.observability.registry import validate_spans_against_registry

SCORECARD_SCHEMA = "aristoteles.trajectory-scorecard-v1"
ANOMALY_CARD_SCHEMA = "modulo.inbox-card-v1"
PREFIX_CACHE_MIN_RATIO = 0.85
DUPLICATE_FAILING_THRESHOLD = 2
REQUIRED_VERIFICATION_TOOLS: frozenset[str] = frozenset(
    {"noesis/verify", "logos/check", "laplace/replay"}
)
_TERMINAL_ROLES: frozenset[str] = frozenset({"synthesis", "commit"})
_TERMINAL_PHASES: frozenset[str] = frozenset({"synthesize", "commit"})
_TERMINAL_KEYWORDS: tuple[str, ...] = ("synthesize", "synthesis", "commit")


@dataclass(frozen=True)
class TrajectoryScorecard:
    schema: str
    process_id: str
    profile: str
    total_turns: int
    total_cost_usd: float
    wall_seconds: float
    heavy_flock_wait_seconds: float
    prefix_cache_hit_ratio: float
    mcp_calls_total: int
    mcp_tool_errors: int
    mcp_protocol_errors: int
    duplicate_failing_calls: int
    scrubber_redactions: int
    verdict: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "schema": self.schema,
            "process_id": self.process_id,
            "profile": self.profile,
            "total_turns": self.total_turns,
            "total_cost_usd": self.total_cost_usd,
            "wall_seconds": self.wall_seconds,
            "heavy_flock_wait_seconds": self.heavy_flock_wait_seconds,
            "prefix_cache_hit_ratio": self.prefix_cache_hit_ratio,
            "mcp_calls_total": self.mcp_calls_total,
            "mcp_tool_errors": self.mcp_tool_errors,
            "mcp_protocol_errors": self.mcp_protocol_errors,
            "duplicate_failing_calls": self.duplicate_failing_calls,
            "scrubber_redactions": self.scrubber_redactions,
            "verdict": self.verdict,
        }

    def to_json(self) -> str:
        return json.dumps(self.to_dict(), indent=2, sort_keys=False, allow_nan=False) + "\n"


@dataclass(frozen=True)
class TrajectoryGateResult:
    gate: str
    passed: bool
    reason: str
    details: Mapping[str, Any]

    def to_dict(self) -> dict[str, Any]:
        return {
            "gate": self.gate,
            "passed": self.passed,
            "reason": self.reason,
            "details": dict(self.details),
        }


@dataclass(frozen=True)
class TrajectoryEvaluation:
    scorecard: TrajectoryScorecard
    gates: tuple[TrajectoryGateResult, ...]
    unrecovered_tool_errors: int
    canary_triggered: bool
    anomaly_card: dict[str, Any] | None

    @property
    def passed(self) -> bool:
        return self.scorecard.verdict == "PASS"

    def gate_by_name(self, name: str) -> TrajectoryGateResult:
        for gate in self.gates:
            if gate.gate == name:
                return gate
        raise KeyError(f"Unknown trajectory gate: {name!r}")


def load_spans_from_parquet(traces_parquet_path: Path | str) -> list[dict[str, Any]]:
    """Read all span rows from ``traces.parquet`` using DuckDB."""
    path = str(Path(traces_parquet_path))
    con = duckdb.connect(":memory:")
    try:
        cursor = con.execute("SELECT * FROM read_parquet(?)", [path])
        columns = [desc[0] for desc in (cursor.description or ())]
        rows = cursor.fetchall()
    finally:
        con.close()

    result: list[dict[str, Any]] = []
    for row in rows:
        record = dict(zip(columns, row, strict=True))
        raw_attrs = record.get("attributes_json")
        if isinstance(raw_attrs, str) and raw_attrs.strip():
            record["attributes"] = json.loads(raw_attrs)
        else:
            record["attributes"] = {}
        result.append(record)
    return result


def _query_kpis_duckdb(
    traces_parquet_path: Path | str,
) -> dict[str, Any]:
    path = str(Path(traces_parquet_path))
    con = duckdb.connect(":memory:")
    try:
        summary_row = con.execute(
            """
            WITH raw AS (
                SELECT * FROM read_parquet(?)
            ),
            turns AS (
                SELECT *
                FROM raw
                WHERE gen_ai_system IS NOT NULL
                   OR gen_ai_request_model IS NOT NULL
                   OR prefix_cache_hit IS NOT NULL
                   OR input_tokens IS NOT NULL
                   OR span_role = 'llm_turn'
            ),
            mcp_calls AS (
                SELECT *
                FROM raw
                WHERE mcp_tool_outcome IS NOT NULL
                   OR mcp_method IS NOT NULL
                   OR mcp_tool_name IS NOT NULL
                   OR name LIKE 'tools/call %'
            )
            SELECT
                (SELECT process_id FROM raw WHERE process_id IS NOT NULL AND process_id <> '' LIMIT 1) AS process_id,
                (SELECT profile FROM raw WHERE profile IS NOT NULL AND profile <> '' LIMIT 1) AS profile,
                (SELECT COUNT(*) FROM turns) AS total_turns,
                COALESCE((SELECT SUM(cost_usd) FROM raw WHERE cost_usd IS NOT NULL), 0.0) AS total_cost_usd,
                COALESCE(
                    (
                        SELECT GREATEST(0.0, (MAX(end_time_unix_nano) - MIN(start_time_unix_nano)) / 1000000000.0)
                        FROM raw
                        WHERE start_time_unix_nano > 0 AND end_time_unix_nano >= start_time_unix_nano
                    ),
                    0.0
                ) AS wall_seconds,
                COALESCE((SELECT SUM(flock_wait_ms) FROM raw WHERE flock_wait_ms IS NOT NULL), 0) AS flock_wait_ms,
                (SELECT COUNT(*) FROM turns WHERE prefix_cache_hit IS NOT NULL) AS turns_with_cache_flag,
                (SELECT AVG(CASE WHEN prefix_cache_hit THEN 1.0 ELSE 0.0 END) FROM turns WHERE prefix_cache_hit IS NOT NULL) AS bool_cache_ratio,
                COALESCE((SELECT SUM(cache_read_input_tokens) FROM turns WHERE cache_read_input_tokens IS NOT NULL), 0) AS sum_cache_read_tokens,
                COALESCE((SELECT SUM(input_tokens) FROM turns WHERE input_tokens IS NOT NULL), 0) AS sum_input_tokens,
                (SELECT COUNT(*) FROM mcp_calls) AS mcp_calls_total,
                (SELECT COUNT(*) FROM mcp_calls WHERE mcp_tool_outcome = 'tool_error') AS mcp_tool_errors,
                (SELECT COUNT(*) FROM mcp_calls WHERE mcp_tool_outcome = 'protocol_error') AS mcp_protocol_errors,
                COALESCE((SELECT SUM(scrubber_redactions) FROM raw WHERE scrubber_redactions IS NOT NULL), 0) AS scrubber_redactions,
                COALESCE((SELECT BOOL_OR(canary_triggered) FROM raw WHERE canary_triggered IS NOT NULL), FALSE) AS canary_triggered
            """,
            [path],
        ).fetchone()

        dup_row = con.execute(
            """
            WITH failing_groups AS (
                SELECT
                    COALESCE(
                        mcp_tool_name,
                        CASE WHEN name LIKE 'tools/call %' THEN SUBSTRING(name, 12) ELSE name END
                    ) AS tool_key,
                    COALESCE(mcp_tool_args_sha256, artifact_sha256) AS arg_hash,
                    COUNT(*) AS fail_count
                FROM read_parquet(?)
                WHERE mcp_tool_outcome IN ('tool_error', 'protocol_error')
                  AND COALESCE(mcp_tool_args_sha256, artifact_sha256) IS NOT NULL
                  AND COALESCE(mcp_tool_args_sha256, artifact_sha256) <> ''
                GROUP BY 1, 2
                HAVING COUNT(*) >= 2
            )
            SELECT COALESCE(SUM(fail_count), 0) FROM failing_groups
            """,
            [path],
        ).fetchone()

        unrecovered_row = con.execute(
            """
            WITH numbered AS (
                SELECT
                    trace_id,
                    COALESCE(
                        mcp_tool_name,
                        CASE WHEN name LIKE 'tools/call %' THEN SUBSTRING(name, 12) ELSE name END
                    ) AS tool_key,
                    mcp_tool_outcome,
                    start_time_unix_nano,
                    end_time_unix_nano,
                    ROW_NUMBER() OVER () AS seq_no
                FROM read_parquet(?)
                WHERE mcp_tool_outcome IS NOT NULL
            )
            SELECT COUNT(*)
            FROM numbered AS err
            WHERE err.mcp_tool_outcome = 'tool_error'
              AND NOT EXISTS (
                  SELECT 1
                  FROM numbered AS rec
                  WHERE rec.trace_id = err.trace_id
                    AND rec.tool_key = err.tool_key
                    AND rec.mcp_tool_outcome = 'ok'
                    AND (
                        rec.start_time_unix_nano > err.start_time_unix_nano
                        OR (rec.start_time_unix_nano = err.start_time_unix_nano AND rec.seq_no > err.seq_no)
                    )
              )
            """,
            [path],
        ).fetchone()
    finally:
        con.close()

    assert summary_row is not None
    assert dup_row is not None
    assert unrecovered_row is not None

    turns_with_flag = int(summary_row[6] or 0)
    bool_cache_ratio = summary_row[7]
    sum_cache_read = int(summary_row[8] or 0)
    sum_input = int(summary_row[9] or 0)

    if turns_with_flag > 0 and bool_cache_ratio is not None:
        prefix_cache_ratio = float(bool_cache_ratio)
    elif sum_input > 0:
        prefix_cache_ratio = float(sum_cache_read) / float(sum_input)
    else:
        prefix_cache_ratio = 1.0

    return {
        "process_id": str(summary_row[0] or ""),
        "profile": str(summary_row[1] or "unknown"),
        "total_turns": int(summary_row[2] or 0),
        "total_cost_usd": round(float(summary_row[3] or 0.0), 6),
        "wall_seconds": round(float(summary_row[4] or 0.0), 3),
        "heavy_flock_wait_seconds": round(float(summary_row[5] or 0) / 1000.0, 3),
        "prefix_cache_hit_ratio": round(prefix_cache_ratio, 4),
        "mcp_calls_total": int(summary_row[10] or 0),
        "mcp_tool_errors": int(summary_row[11] or 0),
        "mcp_protocol_errors": int(summary_row[12] or 0),
        "duplicate_failing_calls": int(dup_row[0] or 0),
        "scrubber_redactions": int(summary_row[13] or 0),
        "canary_triggered": bool(summary_row[14]),
        "unrecovered_tool_errors": int(unrecovered_row[0] or 0),
    }


def _is_terminal_span(span: Mapping[str, Any]) -> bool:
    role = str(span.get("span_role") or "").lower()
    if role in _TERMINAL_ROLES:
        return True
    phase = str(span.get("phase") or "").lower()
    if phase in _TERMINAL_PHASES:
        return True
    name = str(span.get("name") or "").lower()
    node_id = str(span.get("node_id") or "").lower()
    return any(keyword in name or keyword in node_id for keyword in _TERMINAL_KEYWORDS)


def _is_passing_verification_span(span: Mapping[str, Any]) -> bool:
    if str(span.get("status_code") or "").upper() == "ERROR":
        return False
    outcome = span.get("mcp_tool_outcome")
    if outcome != "ok":
        return False
    tool = str(span.get("mcp_tool_name") or "")
    if tool in REQUIRED_VERIFICATION_TOOLS:
        return True
    name = str(span.get("name") or "")
    if name.startswith("tools/call "):
        extracted = name[len("tools/call ") :].strip()
        if extracted in REQUIRED_VERIFICATION_TOOLS:
            return True
    node_id = str(span.get("node_id") or "")
    return node_id in REQUIRED_VERIFICATION_TOOLS


def _ancestors_of(span_id: str, parent_by_id: Mapping[str, str | None]) -> set[str]:
    seen: set[str] = set()
    cursor = parent_by_id.get(span_id)
    while cursor is not None and cursor not in seen:
        seen.add(cursor)
        cursor = parent_by_id.get(cursor)
    return seen


def _evaluate_verification_gate(spans: list[dict[str, Any]]) -> TrajectoryGateResult:
    parent_by_trace: dict[str, dict[str, str | None]] = {}
    for span in spans:
        tid = str(span.get("trace_id") or "")
        sid = str(span.get("span_id") or "")
        pid_raw = span.get("parent_span_id")
        pid = str(pid_raw) if isinstance(pid_raw, str) and pid_raw else None
        parent_by_trace.setdefault(tid, {})[sid] = pid

    indexed_spans = list(enumerate(spans))
    terminal_spans = [(idx, sp) for idx, sp in indexed_spans if _is_terminal_span(sp)]
    if not terminal_spans:
        return TrajectoryGateResult(
            gate="mandatory_verification_node",
            passed=True,
            reason="no terminal synthesis or commit span present",
            details={"terminal_spans": 0, "unverified_spans": []},
        )

    verifiers = [(idx, sp) for idx, sp in indexed_spans if _is_passing_verification_span(sp)]
    unverified: list[str] = []

    for t_idx, term in terminal_spans:
        t_trace = str(term.get("trace_id") or "")
        t_sid = str(term.get("span_id") or "")
        t_start = int(term.get("start_time_unix_nano") or 0)
        parent_map = parent_by_trace.get(t_trace, {})
        t_ancestors = _ancestors_of(t_sid, parent_map)

        verified = False
        for v_idx, ver in verifiers:
            if str(ver.get("trace_id") or "") != t_trace:
                continue
            v_sid = str(ver.get("span_id") or "")
            if v_sid == t_sid:
                continue
            if v_sid in t_ancestors:
                verified = True
                break
            v_ancestors = _ancestors_of(v_sid, parent_map)
            if t_sid in v_ancestors:
                continue
            v_end = int(ver.get("end_time_unix_nano") or 0)
            v_start = int(ver.get("start_time_unix_nano") or 0)
            if t_start > 0 and v_end > 0:
                if v_end <= t_start:
                    verified = True
                    break
            elif t_start > 0 and v_start > 0:
                if v_start <= t_start:
                    verified = True
                    break
            elif v_idx < t_idx:
                verified = True
                break

        if not verified:
            unverified.append(t_sid or str(term.get("name") or f"span#{t_idx}"))

    passed = len(unverified) == 0
    return TrajectoryGateResult(
        gate="mandatory_verification_node",
        passed=passed,
        reason=(
            "all terminal synthesis/commit spans preceded by ok verification node"
            if passed
            else f"terminal synthesis/commit span(s) missing ok ancestor verification: {', '.join(unverified)}"
        ),
        details={
            "terminal_spans": len(terminal_spans),
            "passing_verifiers": len(verifiers),
            "unverified_spans": unverified,
        },
    )


def evaluate_trajectory_gates(
    traces_parquet_path: Path | str,
    *,
    scorecard: TrajectoryScorecard | Mapping[str, Any] | None = None,
    registry_path: Path | str | None = None,
) -> tuple[TrajectoryGateResult, ...]:
    """Run all 4 deterministic ADR-0014 §5.2 CI trajectory gates over ``traces.parquet``."""
    spans = load_spans_from_parquet(traces_parquet_path)
    if scorecard is None:
        kpis = _query_kpis_duckdb(traces_parquet_path)
        total_turns = int(kpis["total_turns"])
        cache_ratio = float(kpis["prefix_cache_hit_ratio"])
        duplicate_fails = int(kpis["duplicate_failing_calls"])
    elif isinstance(scorecard, TrajectoryScorecard):
        total_turns = scorecard.total_turns
        cache_ratio = scorecard.prefix_cache_hit_ratio
        duplicate_fails = scorecard.duplicate_failing_calls
    else:
        total_turns = int(scorecard["total_turns"])
        cache_ratio = float(scorecard["prefix_cache_hit_ratio"])
        duplicate_fails = int(scorecard["duplicate_failing_calls"])

    # Gate 1: Prefix-Cache Integrity Gate
    cache_passed = total_turns <= 1 or cache_ratio >= PREFIX_CACHE_MIN_RATIO
    gate_cache = TrajectoryGateResult(
        gate="prefix_cache_integrity",
        passed=cache_passed,
        reason=(
            f"prefix_cache_hit_ratio={cache_ratio:.4f} meets >= {PREFIX_CACHE_MIN_RATIO}"
            if cache_passed
            else f"prefix_cache_hit_ratio={cache_ratio:.4f} < {PREFIX_CACHE_MIN_RATIO} on {total_turns}-turn run"
        ),
        details={
            "total_turns": total_turns,
            "prefix_cache_hit_ratio": cache_ratio,
            "threshold": PREFIX_CACHE_MIN_RATIO,
        },
    )

    # Gate 2: Retry-Loop & Thrashing Gate
    retry_passed = duplicate_fails < DUPLICATE_FAILING_THRESHOLD
    gate_retry = TrajectoryGateResult(
        gate="retry_loop_thrashing",
        passed=retry_passed,
        reason=(
            f"duplicate_failing_calls={duplicate_fails} < {DUPLICATE_FAILING_THRESHOLD}"
            if retry_passed
            else f"duplicate_failing_calls={duplicate_fails} >= {DUPLICATE_FAILING_THRESHOLD} retry loop detected"
        ),
        details={
            "duplicate_failing_calls": duplicate_fails,
            "threshold": DUPLICATE_FAILING_THRESHOLD,
        },
    )

    # Gate 3: Mandatory Verification-Node Gate
    gate_verification = _evaluate_verification_gate(spans)

    # Gate 4: Schema Conformance Gate (Weaver live-check parity)
    schema_res = validate_spans_against_registry(spans, registry_path=registry_path)
    gate_schema = TrajectoryGateResult(
        gate="schema_conformance",
        passed=schema_res.passed,
        reason=(
            f"all {schema_res.checked_spans} spans conform to registry"
            if schema_res.passed
            else f"{len(schema_res.violations)} schema violation(s): {schema_res.violations[0].message}"
        ),
        details=schema_res.to_dict(),
    )

    return (gate_cache, gate_retry, gate_verification, gate_schema)


def build_agent_anomaly_card(
    scorecard: TrajectoryScorecard | Mapping[str, Any],
    *,
    median_cost_usd: float | None = None,
    unrecovered_tool_errors: int = 0,
    canary_triggered: bool = False,
    traces_path: Path | str | None = None,
) -> dict[str, Any] | None:
    """Build an ADR-0013 ``inbox.agent_anomaly`` card payload if any threshold breaches."""
    data = scorecard.to_dict() if isinstance(scorecard, TrajectoryScorecard) else dict(scorecard)
    total_cost_usd = float(data.get("total_cost_usd", 0.0))
    duplicate_failing_calls = int(data.get("duplicate_failing_calls", 0))
    scrubber_redactions = int(data.get("scrubber_redactions", 0))
    mcp_tool_errors = int(data.get("mcp_tool_errors", 0))

    reasons: list[str] = []
    if median_cost_usd is not None and median_cost_usd > 0.0 and total_cost_usd > 2.0 * median_cost_usd:
        reasons.append("cost_above_2x_median")
    if duplicate_failing_calls >= DUPLICATE_FAILING_THRESHOLD:
        reasons.append("duplicate_failing_calls")
    if scrubber_redactions > 0:
        reasons.append("scrubber_redactions")
    if unrecovered_tool_errors > 0:
        reasons.append("unrecovered_tool_error")
    if canary_triggered:
        reasons.append("phylax_canary_triggered")

    if not reasons:
        return None

    high_priority = "scrubber_redactions" in reasons or "phylax_canary_triggered" in reasons
    process_id = str(data.get("process_id", ""))
    return {
        "schema": ANOMALY_CARD_SCHEMA,
        "plugin_id": "inbox.agent_anomaly",
        "archetype": "card",
        "hub": "inbox",
        "storage": "core_typed",
        "priority": "high" if high_priority else "normal",
        "process_id": process_id,
        "profile": str(data.get("profile", "unknown")),
        "verdict": str(data.get("verdict", "FAIL")),
        "reasons": reasons,
        "metrics": {
            "total_cost_usd": total_cost_usd,
            "median_cost_usd": median_cost_usd,
            "duplicate_failing_calls": duplicate_failing_calls,
            "scrubber_redactions": scrubber_redactions,
            "mcp_tool_errors": mcp_tool_errors,
            "unrecovered_tool_errors": unrecovered_tool_errors,
        },
        "traces_path": str(traces_path) if traces_path is not None else None,
        "actions": [
            {
                "id": "inspect_trace",
                "target": "platform.trace_inspector",
                "process_id": process_id,
            }
        ],
    }


def _safe_filename_component(raw: str) -> str:
    cleaned = re.sub(r"[^A-Za-z0-9._-]+", "_", raw).strip("._-")
    return cleaned[:120] or "unknown"


def evaluate_traces(
    traces_parquet_path: Path | str,
    *,
    output_path: Path | str | None = None,
    registry_path: Path | str | None = None,
    median_cost_usd: float | None = None,
    inbox_dir: Path | str | None = None,
    anomaly_output_path: Path | str | None = None,
    process_id: str | None = None,
    profile: str | None = None,
) -> TrajectoryEvaluation:
    """Execute deterministic DuckDB SQL over ``traces.parquet`` to emit ``scorecard.json``."""
    kpis = _query_kpis_duckdb(traces_parquet_path)
    resolved_process_id = process_id if process_id is not None else str(kpis["process_id"])
    resolved_profile = profile if profile is not None else str(kpis["profile"])

    preliminary = TrajectoryScorecard(
        schema=SCORECARD_SCHEMA,
        process_id=resolved_process_id,
        profile=resolved_profile,
        total_turns=int(kpis["total_turns"]),
        total_cost_usd=float(kpis["total_cost_usd"]),
        wall_seconds=float(kpis["wall_seconds"]),
        heavy_flock_wait_seconds=float(kpis["heavy_flock_wait_seconds"]),
        prefix_cache_hit_ratio=float(kpis["prefix_cache_hit_ratio"]),
        mcp_calls_total=int(kpis["mcp_calls_total"]),
        mcp_tool_errors=int(kpis["mcp_tool_errors"]),
        mcp_protocol_errors=int(kpis["mcp_protocol_errors"]),
        duplicate_failing_calls=int(kpis["duplicate_failing_calls"]),
        scrubber_redactions=int(kpis["scrubber_redactions"]),
        verdict="PASS",
    )

    gates = evaluate_trajectory_gates(
        traces_parquet_path,
        scorecard=preliminary,
        registry_path=registry_path,
    )
    all_passed = all(gate.passed for gate in gates)
    scorecard = TrajectoryScorecard(
        schema=preliminary.schema,
        process_id=preliminary.process_id,
        profile=preliminary.profile,
        total_turns=preliminary.total_turns,
        total_cost_usd=preliminary.total_cost_usd,
        wall_seconds=preliminary.wall_seconds,
        heavy_flock_wait_seconds=preliminary.heavy_flock_wait_seconds,
        prefix_cache_hit_ratio=preliminary.prefix_cache_hit_ratio,
        mcp_calls_total=preliminary.mcp_calls_total,
        mcp_tool_errors=preliminary.mcp_tool_errors,
        mcp_protocol_errors=preliminary.mcp_protocol_errors,
        duplicate_failing_calls=preliminary.duplicate_failing_calls,
        scrubber_redactions=preliminary.scrubber_redactions,
        verdict="PASS" if all_passed else "FAIL",
    )

    if output_path is not None:
        atomic_write(Path(output_path), scorecard.to_json().encode("utf-8"))

    unrecovered_tool_errors = int(kpis["unrecovered_tool_errors"])
    canary_triggered = bool(kpis["canary_triggered"])
    anomaly_card = build_agent_anomaly_card(
        scorecard,
        median_cost_usd=median_cost_usd,
        unrecovered_tool_errors=unrecovered_tool_errors,
        canary_triggered=canary_triggered,
        traces_path=traces_parquet_path,
    )

    if anomaly_card is not None:
        card_bytes = (json.dumps(anomaly_card, indent=2, sort_keys=False, allow_nan=False) + "\n").encode("utf-8")
        if anomaly_output_path is not None:
            atomic_write(Path(anomaly_output_path), card_bytes)
        elif inbox_dir is not None:
            card_name = f"{_safe_filename_component(scorecard.process_id)}.agent_anomaly.json"
            atomic_write(Path(inbox_dir) / card_name, card_bytes)

    return TrajectoryEvaluation(
        scorecard=scorecard,
        gates=gates,
        unrecovered_tool_errors=unrecovered_tool_errors,
        canary_triggered=canary_triggered,
        anomaly_card=anomaly_card,
    )


def main(argv: Sequence[str] | None = None) -> int:
    """CLI entry point for ``praxis-eval`` (ADR-0014 §5)."""
    parser = argparse.ArgumentParser(
        prog="praxis-eval",
        description="Evaluate traces.parquet via DuckDB, emit scorecard.json, and enforce ADR-0014 trajectory gates.",
    )
    parser.add_argument("traces", type=Path, help="Path to traces.parquet")
    parser.add_argument("-o", "--output", type=Path, help="Destination path for scorecard.json")
    parser.add_argument("--registry", type=Path, help="Path to Weaver aristoteles_otel.yaml registry")
    parser.add_argument("--median-cost-usd", type=float, help="Historical median cost for >2x anomaly check")
    parser.add_argument("--inbox-dir", type=Path, help="Directory to enqueue inbox.agent_anomaly cards")
    parser.add_argument("--process-id", type=str, help="Override process_id in scorecard")
    parser.add_argument("--profile", type=str, help="Override Techne profile in scorecard")
    opts = parser.parse_args(list(sys.argv[1:] if argv is None else argv))

    evaluation = evaluate_traces(
        opts.traces,
        output_path=opts.output,
        registry_path=opts.registry,
        median_cost_usd=opts.median_cost_usd,
        inbox_dir=opts.inbox_dir,
        process_id=opts.process_id,
        profile=opts.profile,
    )
    print(evaluation.scorecard.to_json(), end="")
    return 0 if evaluation.passed else 1
