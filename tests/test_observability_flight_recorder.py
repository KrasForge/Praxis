"""ADR-0014 (PRAXIS-210): OTLP-to-Parquet flight recorder, Weaver registry, and DuckDB trajectory evaluation."""

from __future__ import annotations

from http.server import BaseHTTPRequestHandler, HTTPServer
import json
from pathlib import Path
import stat
import threading
from typing import Any
from urllib.error import HTTPError
from urllib.request import ProxyHandler, Request, build_opener

import duckdb
import pytest

from praxis._shared import sha256_hex
from praxis.observability.eval import (
    SCORECARD_SCHEMA,
    build_agent_anomaly_card,
    evaluate_traces,
    evaluate_trajectory_gates,
    main as eval_cli_main,
)
from praxis.observability.flight_recorder import (
    ContentPolicyError,
    FlightSpan,
    OtlpFlightRecorder,
    SPAN_KIND_CLIENT,
    SPAN_KIND_INTERNAL,
    SPAN_KIND_SERVER,
    extract_mcp_trace_context,
    inject_mcp_trace_context,
    parse_traceparent_str,
    root_trace_context,
    write_spans_parquet,
)
from praxis.observability.registry import (
    default_registry_path,
    load_otel_registry,
    validate_spans_against_registry,
)

EXPECTED_SCORECARD_KEYS = {
    "schema",
    "process_id",
    "profile",
    "total_turns",
    "total_cost_usd",
    "wall_seconds",
    "heavy_flock_wait_seconds",
    "prefix_cache_hit_ratio",
    "mcp_calls_total",
    "mcp_tool_errors",
    "mcp_protocol_errors",
    "duplicate_failing_calls",
    "scrubber_redactions",
    "verdict",
}


class _MockOtlpHandler(BaseHTTPRequestHandler):
    def do_POST(self) -> None:
        length = int(self.headers.get("Content-Length", "0"))
        body = self.rfile.read(length)
        self.server.received.append((self.path, json.loads(body.decode("utf-8"))))  # type: ignore[attr-defined]
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.end_headers()
        self.wfile.write(b'{"partialSuccess": {}}')

    def log_message(self, format: str, *args: Any) -> None:
        return


@pytest.fixture
def mock_remote_otlp():
    httpd = HTTPServer(("127.0.0.1", 0), _MockOtlpHandler)
    httpd.received = []  # type: ignore[attr-defined]
    thread = threading.Thread(target=httpd.serve_forever, daemon=True)
    thread.start()
    yield httpd
    httpd.shutdown()
    httpd.server_close()


def _post_otlp(url: str, spans: list[FlightSpan], service: str = "techne") -> tuple[int, dict[str, Any]]:
    body = {
        "resourceSpans": [
            {
                "resource": {
                    "attributes": [{"key": "service.name", "value": {"stringValue": service}}]
                },
                "scopeSpans": [
                    {
                        "scope": {"name": "techne.praxis-harness"},
                        "spans": [span.to_otlp() for span in spans],
                    }
                ],
            }
        ]
    }
    opener = build_opener(ProxyHandler({}))
    req = Request(
        url,
        json.dumps(body).encode("utf-8"),
        {"Content-Type": "application/json"},
        method="POST",
    )
    try:
        with opener.open(req, timeout=5.0) as resp:
            return resp.status, json.loads(resp.read().decode("utf-8"))
    except HTTPError as err:
        return err.code, json.loads(err.read().decode("utf-8"))


def _base_time() -> int:
    return 1_750_000_000_000_000_000


def _build_healthy_run_spans(
    process_id: str,
    *,
    custody: str = "public_reference",
    verification_tool: str = "noesis/verify",
) -> list[FlightSpan]:
    root = root_trace_context(process_id)
    t0 = _base_time()
    sec = 1_000_000_000

    root_span = FlightSpan(
        trace_id=root.trace_id,
        span_id=root.span_id,
        parent_span_id=None,
        name="praxis/process",
        kind=SPAN_KIND_SERVER,
        start_time_unix_nano=t0,
        end_time_unix_nano=t0 + 20 * sec,
        tracestate=root.tracestate,
        attributes={
            "aristoteles.praxis.process_id": process_id,
            "aristoteles.praxis.node_id": "root",
            "aristoteles.praxis.attempt_id": 1,
            "aristoteles.praxis.span_role": "root",
            "aristoteles.techne.profile": "epistemic-researcher",
            "aristoteles.custody.class": custody,
        },
    )

    spans: list[FlightSpan] = [root_span]
    # 7 LLM turns: 6/7 (~0.8571 >= 0.85) cache hits, 0.06 USD each = 0.42 USD
    for idx in range(7):
        turn_ctx = root.child(seed=f"turn-{idx}")
        hit = idx > 0
        spans.append(
            FlightSpan(
                trace_id=turn_ctx.trace_id,
                span_id=turn_ctx.span_id,
                parent_span_id=root.span_id,
                name=f"techne/turn/{idx}",
                kind=SPAN_KIND_INTERNAL,
                start_time_unix_nano=t0 + (idx + 1) * sec,
                end_time_unix_nano=t0 + (idx + 2) * sec,
                tracestate=turn_ctx.tracestate,
                attributes={
                    "gen_ai.system": "techne.model",
                    "gen_ai.request.model": "claude-sonnet-4-20250514",
                    "gen_ai.usage.input_tokens": 4000,
                    "gen_ai.usage.output_tokens": 300,
                    "gen_ai.usage.cache_read_input_tokens": 3800 if hit else 0,
                    "gen_ai.response.finish_reasons": ["tool_calls" if idx < 6 else "stop"],
                    "aristoteles.praxis.process_id": process_id,
                    "aristoteles.praxis.node_id": "r2b_adversarial_counter_hunt",
                    "aristoteles.praxis.attempt_id": 1,
                    "aristoteles.praxis.span_role": "llm_turn",
                    "aristoteles.techne.profile": "epistemic-researcher",
                    "aristoteles.techne.phase": "acquire_and_falsify",
                    "aristoteles.techne.prefix_cache_hit": hit,
                    "aristoteles.techne.scrubber_redactions": 0,
                    "aristoteles.custody.class": custody,
                    "aristoteles.artifact.sha256": sha256_hex(f"turn-{idx}".encode()),
                    "aristoteles.usage.cost_usd": 0.06,
                },
            )
        )

    # First MCP call: transient tool_error on chora/personalized_pagerank (recovered on next call!)
    mcp_err_ctx = root.child(seed="mcp-err")
    spans.append(
        FlightSpan(
            trace_id=mcp_err_ctx.trace_id,
            span_id=mcp_err_ctx.span_id,
            parent_span_id=root.span_id,
            name="tools/call chora/personalized_pagerank",
            kind=SPAN_KIND_CLIENT,
            start_time_unix_nano=t0 + 9 * sec,
            end_time_unix_nano=t0 + 10 * sec,
            tracestate=mcp_err_ctx.tracestate,
            attributes={
                "mcp.method": "tools/call",
                "mcp.tool.name": "chora/personalized_pagerank",
                "mcp.tool.outcome": "tool_error",
                "mcp.tool.args_sha256": sha256_hex(b'{"seed":"a"}'),
                "aristoteles.praxis.process_id": process_id,
                "aristoteles.praxis.node_id": "r2b_adversarial_counter_hunt",
                "aristoteles.praxis.span_role": "mcp_call",
                "aristoteles.techne.spill_bytes": 4096,
                "aristoteles.oikos.flock_wait_ms": 500,
                "aristoteles.custody.class": custody,
                "aristoteles.artifact.sha256": sha256_hex(b"err-out"),
            },
        )
    )

    # Second MCP call: recovery succeeds with different args
    mcp_ok_ctx = root.child(seed="mcp-ok")
    spans.append(
        FlightSpan(
            trace_id=mcp_ok_ctx.trace_id,
            span_id=mcp_ok_ctx.span_id,
            parent_span_id=root.span_id,
            name="tools/call chora/personalized_pagerank",
            kind=SPAN_KIND_CLIENT,
            start_time_unix_nano=t0 + 11 * sec,
            end_time_unix_nano=t0 + 12 * sec,
            tracestate=mcp_ok_ctx.tracestate,
            attributes={
                "mcp.method": "tools/call",
                "mcp.tool.name": "chora/personalized_pagerank",
                "mcp.tool.outcome": "ok",
                "mcp.tool.args_sha256": sha256_hex(b'{"seed":"b"}'),
                "aristoteles.praxis.process_id": process_id,
                "aristoteles.praxis.node_id": "r2b_adversarial_counter_hunt",
                "aristoteles.praxis.span_role": "mcp_call",
                "aristoteles.techne.spill_bytes": 2500,
                "aristoteles.oikos.flock_wait_ms": 700,
                "aristoteles.custody.class": custody,
                "aristoteles.artifact.sha256": sha256_hex(b"ok-out"),
            },
        )
    )

    # Verification node span before terminal synthesis
    verify_ctx = root.child(seed="verify")
    spans.append(
        FlightSpan(
            trace_id=verify_ctx.trace_id,
            span_id=verify_ctx.span_id,
            parent_span_id=root.span_id,
            name=f"tools/call {verification_tool}",
            kind=SPAN_KIND_CLIENT,
            start_time_unix_nano=t0 + 13 * sec,
            end_time_unix_nano=t0 + 15 * sec,
            tracestate=verify_ctx.tracestate,
            attributes={
                "mcp.method": "tools/call",
                "mcp.tool.name": verification_tool,
                "mcp.tool.outcome": "ok",
                "mcp.tool.args_sha256": sha256_hex(b'{"claim":"verified"}'),
                "aristoteles.praxis.process_id": process_id,
                "aristoteles.praxis.node_id": "verify_claims",
                "aristoteles.praxis.span_role": "verification",
                "aristoteles.custody.class": custody,
                "aristoteles.artifact.sha256": sha256_hex(b"verify-receipt"),
            },
        )
    )

    # Terminal synthesis span after verification
    synth_ctx = root.child(seed="synthesize")
    spans.append(
        FlightSpan(
            trace_id=synth_ctx.trace_id,
            span_id=synth_ctx.span_id,
            parent_span_id=root.span_id,
            name="praxis/synthesize",
            kind=SPAN_KIND_INTERNAL,
            start_time_unix_nano=t0 + 16 * sec,
            end_time_unix_nano=t0 + 19 * sec,
            tracestate=synth_ctx.tracestate,
            attributes={
                "aristoteles.praxis.process_id": process_id,
                "aristoteles.praxis.node_id": "final_synthesis",
                "aristoteles.praxis.span_role": "synthesis",
                "aristoteles.techne.phase": "synthesize",
                "aristoteles.custody.class": custody,
                "aristoteles.artifact.sha256": sha256_hex(b"final-report"),
            },
        )
    )

    return spans


def test_w3c_traceparent_root_and_mcp_meta_roundtrip() -> None:
    root = root_trace_context("proc_01JFX9TEST")
    assert root.traceparent.startswith("00-")
    assert len(root.traceparent) == 55
    assert root.traceparent.endswith("-01")
    assert root.tracestate == "aristoteles=proc:proc_01JFX9TEST"

    child = root.child(seed="noesis-verify")
    assert child.trace_id == root.trace_id
    assert child.span_id != root.span_id
    assert child.tracestate == root.tracestate

    injected = inject_mcp_trace_context({"name": "noesis/verify", "_meta": {"progressToken": "p1"}}, child)
    assert injected["name"] == "noesis/verify"
    assert injected["_meta"]["progressToken"] == "p1"
    assert injected["_meta"]["traceparent"] == child.traceparent
    assert injected["_meta"]["tracestate"] == child.tracestate

    extracted = extract_mcp_trace_context(injected)
    assert extracted == child
    assert extract_mcp_trace_context({"_meta": {"traceparent": "00-" + "0" * 32 + "-" + child.span_id + "-01"}}) is None
    assert parse_traceparent_str("invalid") is None


def test_live_otlp_http_to_zstd_parquet_and_duckdb_scorecard_roundtrip(tmp_path: Path) -> None:
    process_id = "proc_01JFX9ROUNDTRIP"
    run_dir = tmp_path / ".praxis" / "runs" / process_id
    spans = _build_healthy_run_spans(process_id)

    with OtlpFlightRecorder(process_id, run_dir=run_dir, environ={}) as recorder:
        status, body = _post_otlp(recorder.traces_url, spans)
        assert status == 200
        assert body == {"partialSuccess": {}}
        assert recorder.received_count == len(spans)

    traces_path = run_dir / "traces.parquet"
    assert traces_path.is_file()
    assert stat.S_IMODE(traces_path.stat().st_mode) == 0o600

    # Verify zstd compression and row count directly in DuckDB
    con = duckdb.connect(":memory:")
    try:
        compressions = {row[0] for row in con.execute("SELECT compression FROM parquet_metadata(?)", [str(traces_path)]).fetchall()}
        row_count = con.execute("SELECT COUNT(*) FROM read_parquet(?)", [str(traces_path)]).fetchone()
    finally:
        con.close()
    assert compressions == {"ZSTD"}
    assert row_count is not None and row_count[0] == len(spans)

    scorecard_path = run_dir / "scorecard.json"
    evaluation = evaluate_traces(traces_path, output_path=scorecard_path, median_cost_usd=0.35)
    assert scorecard_path.is_file()

    written = json.loads(scorecard_path.read_text(encoding="utf-8"))
    assert set(written.keys()) == EXPECTED_SCORECARD_KEYS
    assert written["schema"] == SCORECARD_SCHEMA
    assert written["process_id"] == process_id
    assert written["profile"] == "epistemic-researcher"
    assert written["total_turns"] == 7
    assert written["total_cost_usd"] == pytest.approx(0.42)
    assert written["wall_seconds"] == pytest.approx(20.0)
    assert written["heavy_flock_wait_seconds"] == pytest.approx(1.2)
    assert written["prefix_cache_hit_ratio"] == pytest.approx(6 / 7, abs=1e-4)
    assert written["mcp_calls_total"] == 3
    assert written["mcp_tool_errors"] == 1
    assert written["mcp_protocol_errors"] == 0
    assert written["duplicate_failing_calls"] == 0
    assert written["scrubber_redactions"] == 0
    assert written["verdict"] == "PASS"

    assert evaluation.passed
    assert all(gate.passed for gate in evaluation.gates)
    assert evaluation.unrecovered_tool_errors == 0
    assert evaluation.anomaly_card is None


def test_mandatory_sabotage_tool_error_retry_loop_fails_gate_and_enqueues_anomaly_card(tmp_path: Path) -> None:
    """PRAXIS-210 Sabotage Test: identical failing MCP tool+args >= 2 times flags retry loop & anomaly card."""
    process_id = "proc_01JFX9SABOTAGE"
    run_dir = tmp_path / ".praxis" / "runs" / process_id
    spans = _build_healthy_run_spans(process_id)
    root = root_trace_context(process_id)
    t0 = _base_time()
    sec = 1_000_000_000

    repeated_args_hash = sha256_hex(b'{"query":"broken_identical_payload"}')
    for retry_idx in range(3):
        loop_ctx = root.child(seed=f"retry-loop-{retry_idx}")
        spans.append(
            FlightSpan(
                trace_id=loop_ctx.trace_id,
                span_id=loop_ctx.span_id,
                parent_span_id=root.span_id,
                name="tools/call chora/subgraph_query",
                kind=SPAN_KIND_CLIENT,
                start_time_unix_nano=t0 + (21 + retry_idx) * sec,
                end_time_unix_nano=t0 + (22 + retry_idx) * sec,
                tracestate=loop_ctx.tracestate,
                attributes={
                    "mcp.method": "tools/call",
                    "mcp.tool.name": "chora/subgraph_query",
                    "mcp.tool.outcome": "tool_error",
                    "mcp.tool.args_sha256": repeated_args_hash,
                    "aristoteles.praxis.process_id": process_id,
                    "aristoteles.praxis.node_id": "r2b_adversarial_counter_hunt",
                    "aristoteles.praxis.attempt_id": retry_idx + 1,
                    "aristoteles.praxis.span_role": "mcp_call",
                    "aristoteles.custody.class": "public_reference",
                    "aristoteles.artifact.sha256": sha256_hex(f"loop-err-{retry_idx}".encode()),
                },
            )
        )

    with OtlpFlightRecorder(process_id, run_dir=run_dir, environ={}) as recorder:
        status, _ = _post_otlp(recorder.traces_url, spans)
        assert status == 200

    scorecard_path = run_dir / "scorecard.json"
    evaluation = evaluate_traces(run_dir / "traces.parquet", output_path=scorecard_path)
    scorecard_doc = json.loads(scorecard_path.read_text(encoding="utf-8"))

    assert scorecard_doc["duplicate_failing_calls"] == 3
    assert scorecard_doc["duplicate_failing_calls"] >= 2
    assert scorecard_doc["verdict"] == "FAIL"
    assert not evaluation.passed

    retry_gate = evaluation.gate_by_name("retry_loop_thrashing")
    assert not retry_gate.passed
    assert evaluation.gate_by_name("prefix_cache_integrity").passed
    assert evaluation.gate_by_name("mandatory_verification_node").passed
    assert evaluation.gate_by_name("schema_conformance").passed

    assert evaluation.anomaly_card is not None
    assert evaluation.anomaly_card["plugin_id"] == "inbox.agent_anomaly"
    assert evaluation.anomaly_card["archetype"] == "card"
    assert evaluation.anomaly_card["hub"] == "inbox"
    assert evaluation.anomaly_card["process_id"] == process_id
    assert "duplicate_failing_calls" in evaluation.anomaly_card["reasons"]
    assert "unrecovered_tool_error" in evaluation.anomaly_card["reasons"]


def test_obs_inv_01_rejects_plaintext_prompt_and_completion_and_strip_mode_hides_secrets(tmp_path: Path) -> None:
    process_id = "proc_01JFX9OBSIN01"
    root = root_trace_context(process_id)
    secret_text = "TOP_SECRET_API_TOKEN_sk_live_999888777"

    forbidden_prompt_span = FlightSpan(
        trace_id=root.trace_id,
        span_id=root.span_id,
        name="techne/turn/0",
        attributes={
            "aristoteles.praxis.process_id": process_id,
            "aristoteles.custody.class": "public_reference",
            "gen_ai.prompt": f"Analyze {secret_text}",
        },
    )
    forbidden_completion_span = FlightSpan(
        trace_id=root.trace_id,
        span_id=root.child(seed="c1").span_id,
        parent_span_id=root.span_id,
        name="techne/turn/1",
        attributes={
            "aristoteles.praxis.process_id": process_id,
            "aristoteles.custody.class": "public_reference",
            "gen_ai.completion": f"Completion leaking {secret_text}",
        },
    )

    # Strict default rejects both direct record_span and HTTP /v1/traces
    strict_dir = tmp_path / "strict"
    with OtlpFlightRecorder(process_id, run_dir=strict_dir, environ={}) as recorder:
        with pytest.raises(ContentPolicyError) as exc_info:
            recorder.record_span(forbidden_prompt_span)
        assert exc_info.value.forbidden_keys == ("gen_ai.prompt",)

        status, body = _post_otlp(recorder.traces_url, [forbidden_completion_span])
        assert status == 400
        assert body["error"] == "obs_inv_01_violation"
        assert body["forbidden_attributes"] == ["gen_ai.completion"]
        assert recorder.received_count == 0
        assert recorder.rejected_count == 2

    # Non-strict strip mode strips plaintext and stores only digest + byte length
    strip_dir = tmp_path / "strip"
    with OtlpFlightRecorder(
        process_id,
        run_dir=strip_dir,
        environ={},
        strict_content_policy=False,
    ) as strip_recorder:
        recorded = strip_recorder.record_span(forbidden_prompt_span)
        assert "gen_ai.prompt" not in recorded.attributes
        assert "aristoteles.artifact.sha256" in recorded.attributes
        assert recorded.attributes["aristoteles.techne.spill_bytes"] > 0

    raw_parquet_bytes = (strip_dir / "traces.parquet").read_bytes()
    assert secret_text.encode("utf-8") not in raw_parquet_bytes


def test_obs_inv_02_custody_routing_blocks_airgap_private_tlp_and_writes_0600_local_only(
    tmp_path: Path,
    mock_remote_otlp: HTTPServer,
) -> None:
    process_id = "proc_01JFX9CUSTODY"
    run_dir = tmp_path / ".praxis" / "runs" / process_id
    remote_url = f"http://127.0.0.1:{mock_remote_otlp.server_port}"
    root = root_trace_context(process_id)

    custody_cases = [
        ("engagement_airgap", False),
        ("owner_private", False),
        ("tlp_restricted", False),
        (None, False),  # fail-closed when custody class is absent
        ("public_reference", True),
        ("topical_corpus", True),
    ]

    with OtlpFlightRecorder(
        process_id,
        run_dir=run_dir,
        environ={"OTEL_EXPORTER_OTLP_ENDPOINT": remote_url},
    ) as recorder:
        for idx, (custody, _) in enumerate(custody_cases):
            ctx = root if idx == 0 else root.child(seed=f"custody-{idx}")
            attrs: dict[str, Any] = {
                "aristoteles.praxis.process_id": process_id,
                "aristoteles.praxis.node_id": f"node_{idx}",
            }
            if custody is not None:
                attrs["aristoteles.custody.class"] = custody
            recorder.record_span(
                FlightSpan(
                    trace_id=ctx.trace_id,
                    span_id=ctx.span_id,
                    parent_span_id=None if idx == 0 else root.span_id,
                    name=f"span/{custody or 'missing'}",
                    attributes=attrs,
                )
            )

        assert recorder.forwarded_count == 2
        assert recorder.dropped_remote_count == 4

    # Verify local parquet exists with 0600 permissions and contains all 6 spans
    traces_path = run_dir / "traces.parquet"
    assert traces_path.is_file()
    assert stat.S_IMODE(traces_path.stat().st_mode) == 0o600

    # Verify remote mock collector NEVER received any restricted or untagged span
    forwarded_names: list[str] = []
    for path, payload in mock_remote_otlp.received:  # type: ignore[attr-defined]
        assert path == "/v1/traces"
        for rs in payload["resourceSpans"]:
            for ss in rs["scopeSpans"]:
                for sp in ss["spans"]:
                    forwarded_names.append(sp["name"])
    assert forwarded_names == ["span/public_reference", "span/topical_corpus"]


def test_ci_gate_1_prefix_cache_integrity_fails_below_85_on_multiturn_and_passes_single_turn(tmp_path: Path) -> None:
    # Multi-turn run with 2/4 = 0.50 < 0.85 -> FAIL
    pid = "proc_01JFX9CACHE"
    root = root_trace_context(pid)
    t0 = _base_time()
    sec = 1_000_000_000
    spans = [
        FlightSpan(
            trace_id=root.trace_id,
            span_id=root.span_id,
            name="praxis/process",
            start_time_unix_nano=t0,
            end_time_unix_nano=t0 + 10 * sec,
            attributes={
                "aristoteles.praxis.process_id": pid,
                "aristoteles.custody.class": "public_reference",
            },
        )
    ]
    for idx, hit in enumerate((False, True, False, True)):
        ctx = root.child(seed=f"cache-turn-{idx}")
        spans.append(
            FlightSpan(
                trace_id=ctx.trace_id,
                span_id=ctx.span_id,
                parent_span_id=root.span_id,
                name=f"techne/turn/{idx}",
                start_time_unix_nano=t0 + (idx + 1) * sec,
                end_time_unix_nano=t0 + (idx + 2) * sec,
                attributes={
                    "gen_ai.system": "techne.model",
                    "gen_ai.request.model": "claude-sonnet-4-20250514",
                    "gen_ai.usage.input_tokens": 1000,
                    "gen_ai.usage.output_tokens": 100,
                    "gen_ai.usage.cache_read_input_tokens": 900 if hit else 0,
                    "aristoteles.praxis.process_id": pid,
                    "aristoteles.techne.prefix_cache_hit": hit,
                    "aristoteles.custody.class": "public_reference",
                },
            )
        )
    multi_path = write_spans_parquet(spans, tmp_path / "multi.parquet")
    multi_eval = evaluate_traces(multi_path)
    assert not multi_eval.gate_by_name("prefix_cache_integrity").passed
    assert multi_eval.scorecard.prefix_cache_hit_ratio == pytest.approx(0.5)
    assert multi_eval.scorecard.verdict == "FAIL"

    # Single-turn cold run -> PASSES Gate 1
    single_path = write_spans_parquet(spans[:2], tmp_path / "single.parquet")
    single_eval = evaluate_traces(single_path)
    assert single_eval.gate_by_name("prefix_cache_integrity").passed
    assert single_eval.scorecard.verdict == "PASS"


@pytest.mark.parametrize("tool_name", ["noesis/verify", "logos/check", "laplace/replay"])
def test_ci_gate_3_mandatory_verification_node_passes_for_each_canonical_verifier(
    tmp_path: Path,
    tool_name: str,
) -> None:
    pid = f"proc_ver_{tool_name.replace('/', '_')}"
    spans = _build_healthy_run_spans(pid, verification_tool=tool_name)
    path = write_spans_parquet(spans, tmp_path / f"{pid}.parquet")
    gates = evaluate_trajectory_gates(path)
    ver_gate = next(g for g in gates if g.gate == "mandatory_verification_node")
    assert ver_gate.passed


def test_ci_gate_3_mandatory_verification_node_fails_without_ok_ancestor(tmp_path: Path) -> None:
    pid = "proc_01JFX9UNVERIFIED"
    root = root_trace_context(pid)
    t0 = _base_time()
    sec = 1_000_000_000

    # Case 1: synthesis span with NO verification span at all
    no_verifier_spans = [
        FlightSpan(
            trace_id=root.trace_id,
            span_id=root.span_id,
            name="praxis/process",
            start_time_unix_nano=t0,
            end_time_unix_nano=t0 + 5 * sec,
            attributes={
                "aristoteles.praxis.process_id": pid,
                "aristoteles.custody.class": "public_reference",
            },
        ),
        FlightSpan(
            trace_id=root.trace_id,
            span_id=root.child(seed="commit").span_id,
            parent_span_id=root.span_id,
            name="praxis/commit",
            start_time_unix_nano=t0 + 2 * sec,
            end_time_unix_nano=t0 + 4 * sec,
            attributes={
                "aristoteles.praxis.process_id": pid,
                "aristoteles.praxis.span_role": "commit",
                "aristoteles.custody.class": "public_reference",
            },
        ),
    ]
    eval_no_ver = evaluate_traces(write_spans_parquet(no_verifier_spans, tmp_path / "no_ver.parquet"))
    assert not eval_no_ver.gate_by_name("mandatory_verification_node").passed
    assert eval_no_ver.scorecard.verdict == "FAIL"

    # Case 2: verification span returned abstain (not ok)
    abstain_ver_spans = [
        *no_verifier_spans[:1],
        FlightSpan(
            trace_id=root.trace_id,
            span_id=root.child(seed="ver-abstain").span_id,
            parent_span_id=root.span_id,
            name="tools/call noesis/verify",
            start_time_unix_nano=t0 + 1 * sec,
            end_time_unix_nano=t0 + 2 * sec,
            attributes={
                "mcp.method": "tools/call",
                "mcp.tool.name": "noesis/verify",
                "mcp.tool.outcome": "abstain",
                "aristoteles.praxis.process_id": pid,
                "aristoteles.custody.class": "public_reference",
            },
        ),
        no_verifier_spans[1],
    ]
    eval_abstain = evaluate_traces(write_spans_parquet(abstain_ver_spans, tmp_path / "abstain.parquet"))
    assert not eval_abstain.gate_by_name("mandatory_verification_node").passed

    # Case 3: verification span returned ok AFTER commit finished
    late_ver_spans = [
        *no_verifier_spans,
        FlightSpan(
            trace_id=root.trace_id,
            span_id=root.child(seed="ver-late").span_id,
            parent_span_id=root.span_id,
            name="tools/call logos/check",
            start_time_unix_nano=t0 + 5 * sec,
            end_time_unix_nano=t0 + 6 * sec,
            attributes={
                "mcp.method": "tools/call",
                "mcp.tool.name": "logos/check",
                "mcp.tool.outcome": "ok",
                "aristoteles.praxis.process_id": pid,
                "aristoteles.custody.class": "public_reference",
            },
        ),
    ]
    eval_late = evaluate_traces(write_spans_parquet(late_ver_spans, tmp_path / "late.parquet"))
    assert not eval_late.gate_by_name("mandatory_verification_node").passed


def test_weaver_registry_and_ci_gate_4_schema_conformance(tmp_path: Path) -> None:
    registry = load_otel_registry(default_registry_path())
    assert "gen_ai.system" in registry.attributes
    assert "mcp.tool.outcome" in registry.attributes
    assert "aristoteles.custody.class" in registry.attributes
    assert "gen_ai.prompt" in registry.forbidden
    assert "gen_ai.completion" in registry.forbidden

    pid = "proc_01JFX9SCHEMA"
    root = root_trace_context(pid)
    valid_span = FlightSpan(
        trace_id=root.trace_id,
        span_id=root.span_id,
        name="techne/turn/0",
        attributes={
            "gen_ai.system": "anthropic",
            "gen_ai.request.model": "claude-sonnet-4-20250514",
            "gen_ai.usage.input_tokens": 512,
            "gen_ai.usage.output_tokens": 64,
            "gen_ai.usage.cache_read_input_tokens": 400,
            "gen_ai.response.finish_reasons": ["stop"],
            "aristoteles.praxis.process_id": pid,
            "aristoteles.techne.prefix_cache_hit": True,
            "aristoteles.custody.class": "public_reference",
        },
    )
    ok_res = validate_spans_against_registry([valid_span], default_registry_path())
    assert ok_res.passed
    assert ok_res.checked_spans == 1

    # 1. Unregistered attribute
    bad_unreg = FlightSpan(
        trace_id=root.trace_id,
        span_id=root.span_id,
        name="bad/unreg",
        attributes={
            "aristoteles.praxis.process_id": pid,
            "aristoteles.custody.class": "public_reference",
            "custom.unregistered.field": "nope",
        },
    )
    unreg_res = validate_spans_against_registry([bad_unreg], default_registry_path())
    assert not unreg_res.passed
    assert any(v.code == "unregistered_attribute" for v in unreg_res.violations)

    # 2. Wrong types (including Python bool-is-int trap and string instead of string[])
    bad_types = FlightSpan(
        trace_id=root.trace_id,
        span_id=root.span_id,
        name="bad/types",
        attributes={
            "aristoteles.praxis.process_id": pid,
            "aristoteles.custody.class": "public_reference",
            "gen_ai.usage.input_tokens": True,
            "gen_ai.response.finish_reasons": "stop",
            "aristoteles.techne.prefix_cache_hit": "yes",
        },
    )
    type_res = validate_spans_against_registry([bad_types], default_registry_path())
    assert not type_res.passed
    assert sum(1 for v in type_res.violations if v.code == "invalid_attribute_type") == 3

    # 3. Invalid closed enum
    bad_enum = FlightSpan(
        trace_id=root.trace_id,
        span_id=root.span_id,
        name="tools/call noesis/verify",
        attributes={
            "aristoteles.praxis.process_id": pid,
            "aristoteles.custody.class": "nonexistent_custody",
            "mcp.tool.outcome": "half_ok",
        },
    )
    enum_res = validate_spans_against_registry([bad_enum], default_registry_path())
    assert not enum_res.passed
    assert sum(1 for v in enum_res.violations if v.code == "invalid_enum_value") == 2

    # 4. Forbidden plaintext attribute
    bad_plaintext = FlightSpan(
        trace_id=root.trace_id,
        span_id=root.span_id,
        name="bad/plaintext",
        attributes={
            "aristoteles.praxis.process_id": pid,
            "aristoteles.custody.class": "public_reference",
            "gen_ai.prompt": "raw secret prompt",
        },
    )
    plain_res = validate_spans_against_registry([bad_plaintext], default_registry_path())
    assert not plain_res.passed
    assert any(v.code == "forbidden_attribute" for v in plain_res.violations)

    # 5. Broken W3C traceparent link (fragmented trace_id across same process_id)
    other_root = root_trace_context("proc_other")
    broken_link_spans = [
        valid_span,
        FlightSpan(
            trace_id=other_root.trace_id,
            span_id=other_root.span_id,
            name="tools/call noesis/verify",
            attributes={
                "aristoteles.praxis.process_id": pid,
                "aristoteles.custody.class": "public_reference",
                "mcp.tool.outcome": "ok",
            },
        ),
    ]
    link_res = validate_spans_against_registry(broken_link_spans, default_registry_path())
    assert not link_res.passed
    assert any(v.code == "broken_trace_link" for v in link_res.violations)

    # Verify Gate 4 fails when evaluated over Parquet with an unregistered attribute
    parquet_bad = write_spans_parquet([bad_unreg], tmp_path / "bad_schema.parquet")
    bad_eval = evaluate_traces(parquet_bad)
    assert not bad_eval.gate_by_name("schema_conformance").passed
    assert bad_eval.scorecard.verdict == "FAIL"


def test_scrubber_escalation_and_anomaly_card_thresholds(tmp_path: Path) -> None:
    process_id = "proc_01JFX9SCRUBBER"
    root = root_trace_context(process_id)
    run_dir = tmp_path / process_id

    with OtlpFlightRecorder(process_id, run_dir=run_dir, environ={}) as recorder:
        recorded = recorder.record_span(
            FlightSpan(
                trace_id=root.trace_id,
                span_id=root.span_id,
                name="techne/turn/0",
                status_code="OK",
                attributes={
                    "gen_ai.system": "anthropic",
                    "gen_ai.request.model": "claude-sonnet-4-20250514",
                    "gen_ai.usage.input_tokens": 1000,
                    "gen_ai.usage.output_tokens": 200,
                    "aristoteles.praxis.process_id": process_id,
                    "aristoteles.techne.profile": "security-auditor",
                    "aristoteles.techne.scrubber_redactions": 1,
                    "aristoteles.custody.class": "engagement_airgap",
                    "aristoteles.usage.cost_usd": 1.50,
                },
            )
        )
        # ADR-0014 §3.3: scrubber_redactions > 0 escalates span.status to ERROR
        assert recorded.status_code == "ERROR"

    evaluation = evaluate_traces(run_dir / "traces.parquet", median_cost_usd=0.50)
    assert evaluation.scorecard.scrubber_redactions == 1
    assert evaluation.anomaly_card is not None
    assert evaluation.anomaly_card["plugin_id"] == "inbox.agent_anomaly"
    assert evaluation.anomaly_card["priority"] == "high"
    assert "scrubber_redactions" in evaluation.anomaly_card["reasons"]
    assert "cost_above_2x_median" in evaluation.anomaly_card["reasons"]

    # Direct build_agent_anomaly_card check: no breach -> None
    clean_card = build_agent_anomaly_card(
        {
            "process_id": "proc_clean",
            "profile": "epistemic-researcher",
            "total_cost_usd": 0.40,
            "duplicate_failing_calls": 0,
            "scrubber_redactions": 0,
            "mcp_tool_errors": 0,
            "verdict": "PASS",
        },
        median_cost_usd=0.35,
    )
    assert clean_card is None


def test_registry_enforces_required_attributes_and_mcp_outcome() -> None:
    pid = "proc_01JFX9REQUIRED"
    root = root_trace_context(pid)
    missing_custody = FlightSpan(
        trace_id=root.trace_id,
        span_id=root.span_id,
        name="praxis/process",
        attributes={"aristoteles.praxis.process_id": pid},
    )
    missing_mcp_outcome = FlightSpan(
        trace_id=root.trace_id,
        span_id=root.child(seed="mcp-no-outcome").span_id,
        parent_span_id=root.span_id,
        name="tools/call noesis/verify",
        attributes={
            "aristoteles.praxis.process_id": pid,
            "aristoteles.custody.class": "public_reference",
            "mcp.method": "tools/call",
            "mcp.tool.name": "noesis/verify",
        },
    )
    res = validate_spans_against_registry([missing_custody, missing_mcp_outcome], default_registry_path())
    assert not res.passed
    missing_attrs = {v.attribute for v in res.violations if v.code == "missing_required_attribute"}
    assert missing_attrs == {"aristoteles.custody.class", "mcp.tool.outcome"}


def test_recorder_finalize_inbox_enqueuing_and_praxis_eval_cli(
    tmp_path: Path,
    mock_remote_otlp: HTTPServer,
    capsys: pytest.CaptureFixture[str],
) -> None:
    # Verify remote endpoint with trailing /v1/traces does not double path
    pid_ok = "proc_01JFX9CLI_OK"
    run_ok = tmp_path / "runs" / pid_ok
    inbox_dir = tmp_path / "inbox"
    remote_with_suffix = f"http://127.0.0.1:{mock_remote_otlp.server_port}/v1/traces"

    recorder_ok = OtlpFlightRecorder(
        pid_ok,
        run_dir=run_ok,
        environ={"OTEL_EXPORTER_OTLP_ENDPOINT": remote_with_suffix},
    ).start()
    for span in _build_healthy_run_spans(pid_ok):
        recorder_ok.record_span(span)
    eval_ok = recorder_ok.finalize(inbox_dir=inbox_dir, median_cost_usd=0.35)
    assert eval_ok.passed
    assert (run_ok / "scorecard.json").is_file()
    assert not inbox_dir.exists()
    assert all(path == "/v1/traces" for path, _ in mock_remote_otlp.received)  # type: ignore[attr-defined]

    rc_ok = eval_cli_main([str(run_ok / "traces.parquet"), "-o", str(tmp_path / "cli_ok.json")])
    assert rc_ok == 0
    out_ok = json.loads(capsys.readouterr().out)
    assert out_ok["verdict"] == "PASS"

    # Failing run with retry loop -> CLI exits 1 and writes inbox.agent_anomaly card to inbox_dir
    pid_fail = "proc_01JFX9CLI_FAIL"
    run_fail = tmp_path / "runs" / pid_fail
    spans_fail = _build_healthy_run_spans(pid_fail)
    root_fail = root_trace_context(pid_fail)
    t0 = _base_time()
    sec = 1_000_000_000
    args_hash = sha256_hex(b'{"q":"same"}')
    for idx in range(2):
        ctx = root_fail.child(seed=f"cli-retry-{idx}")
        spans_fail.append(
            FlightSpan(
                trace_id=ctx.trace_id,
                span_id=ctx.span_id,
                parent_span_id=root_fail.span_id,
                name="tools/call chora/query",
                kind=SPAN_KIND_CLIENT,
                start_time_unix_nano=t0 + (21 + idx) * sec,
                end_time_unix_nano=t0 + (22 + idx) * sec,
                attributes={
                    "mcp.method": "tools/call",
                    "mcp.tool.name": "chora/query",
                    "mcp.tool.outcome": "tool_error",
                    "mcp.tool.args_sha256": args_hash,
                    "aristoteles.praxis.process_id": pid_fail,
                    "aristoteles.praxis.span_role": "mcp_call",
                    "aristoteles.custody.class": "public_reference",
                },
            )
        )
    traces_fail = write_spans_parquet(spans_fail, run_fail / "traces.parquet")
    rc_fail = eval_cli_main(
        [
            str(traces_fail),
            "-o",
            str(run_fail / "scorecard.json"),
            "--inbox-dir",
            str(inbox_dir),
        ]
    )
    assert rc_fail == 1
    out_fail = json.loads(capsys.readouterr().out)
    assert out_fail["verdict"] == "FAIL"
    assert out_fail["duplicate_failing_calls"] == 2

    card_path = inbox_dir / f"{pid_fail}.agent_anomaly.json"
    assert card_path.is_file()
    card = json.loads(card_path.read_text(encoding="utf-8"))
    assert card["plugin_id"] == "inbox.agent_anomaly"
    assert card["process_id"] == pid_fail
    assert "duplicate_failing_calls" in card["reasons"]
