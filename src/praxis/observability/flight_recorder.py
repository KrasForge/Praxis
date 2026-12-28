"""Zero-daemon OTLP-to-Parquet Flight Recorder and W3C traceparent/MCP propagation (ADR-0014).

Implements Tier 1 local observability for Praxis:
- W3C ``traceparent`` / ``tracestate`` root generation per ``process_id`` and MCP 2026-07-28
  ``params._meta`` injection / extraction helpers.
- Embedded loopback OTLP/HTTP JSON receiver (``/v1/traces``) plus direct in-process
  ``record_span(...)`` API flushing buffered spans to zstd-compressed ``traces.parquet``
  with ``0600`` permissions.
- ``OBS-INV-01`` (Zero-Content-by-Default): rejects (or strips in non-strict mode) forbidden
  plaintext attributes such as ``gen_ai.prompt`` and ``gen_ai.completion``.
- ``OBS-INV-02`` (Custody-Tagged Routing): spans tagged ``engagement_airgap``, ``owner_private``,
  or ``tlp_restricted`` (or missing an allowlisted custody class) never leave the local ``0600``
  ``traces.parquet``; optional Tier 2 fan-out to ``OTEL_EXPORTER_OTLP_ENDPOINT`` forwards only
  ``public_reference`` and ``topical_corpus`` spans.
"""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass, field
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import logging
import os
from pathlib import Path
import re
import secrets
import tempfile
import threading
import time
from typing import TYPE_CHECKING, Any
from urllib.request import ProxyHandler, Request, build_opener

import duckdb

from praxis._shared import canonical_bytes, sha256_hex

if TYPE_CHECKING:
    from praxis.observability.eval import TrajectoryEvaluation

logger = logging.getLogger("praxis.observability.flight_recorder")

_TRACEPARENT_RE = re.compile(r"^00-([0-9a-f]{32})-([0-9a-f]{16})-([0-9a-f]{2})$")
_LOWER_HEX_32 = re.compile(r"^[0-9a-f]{32}$")
_LOWER_HEX_16 = re.compile(r"^[0-9a-f]{16}$")

FORBIDDEN_CONTENT_ATTRIBUTES: frozenset[str] = frozenset(
    {
        "gen_ai.prompt",
        "gen_ai.completion",
        "gen_ai.input.messages",
        "gen_ai.output.messages",
        "gen_ai.system_instructions",
        "mcp.tool.arguments",
        "mcp.tool.result",
        "mcp.tool.output",
        "aristoteles.mev.contract_address",
        "aristoteles.mev.alpha_params",
        "aristoteles.mev.private_key",
        "aristoteles.morphe.nda_pdk_name",
        "aristoteles.morphe.proprietary_rtl_source",
        "aristoteles.life.journal_title",
        "aristoteles.life.raw_prompt_snippet",
        "aristoteles.oikos.raw_file_path",
        "aristoteles.career.employer_name",
        "aristoteles.career.apply_url",
        "aristoteles.career.candidate_pii",
        "aristoteles.career.screening_answer_text",
        "aristoteles.career.cover_letter_body",
    }
)

RESTRICTED_CUSTODY_CLASSES: frozenset[str] = frozenset(
    {"engagement_airgap", "owner_private", "tlp_restricted", "pdk_nda_airgap", "personal_vault"}
)
FORWARDABLE_CUSTODY_CLASSES: frozenset[str] = frozenset(
    {"public_reference", "topical_corpus"}
)

SPAN_KIND_INTERNAL = 1
SPAN_KIND_SERVER = 2
SPAN_KIND_CLIENT = 3


class ContentPolicyError(ValueError):
    """Raised when a span violates OBS-INV-01 (Zero-Content-by-Default)."""

    def __init__(self, forbidden_keys: tuple[str, ...]) -> None:
        self.forbidden_keys = forbidden_keys
        joined = ", ".join(forbidden_keys)
        super().__init__(f"OBS-INV-01 violation: forbidden plaintext telemetry attribute(s): {joined}")


def _derive_nonzero_hex(seed: str, width: int) -> str:
    digest = sha256_hex(seed.encode("utf-8"))[:width]
    if digest == "0" * width:
        return "1".rjust(width, "0")
    return digest


def _sanitize_tracestate_value(raw: str) -> str:
    cleaned = "".join(ch if 0x20 <= ord(ch) <= 0x7E and ch not in (",", "=") else "_" for ch in raw)
    return cleaned[:128] or "unknown"


@dataclass(frozen=True)
class W3CTraceContext:
    trace_id: str
    span_id: str
    sampled: bool = True
    tracestate: str = ""

    def __post_init__(self) -> None:
        if not (_LOWER_HEX_32.fullmatch(self.trace_id) and self.trace_id != "0" * 32):
            raise ValueError(f"Invalid W3C trace_id: {self.trace_id!r}")
        if not (_LOWER_HEX_16.fullmatch(self.span_id) and self.span_id != "0" * 16):
            raise ValueError(f"Invalid W3C span_id: {self.span_id!r}")

    @property
    def traceparent(self) -> str:
        return f"00-{self.trace_id}-{self.span_id}-{'01' if self.sampled else '00'}"

    def child(self, *, span_id: str | None = None, seed: str | None = None) -> W3CTraceContext:
        if span_id is not None:
            next_span = span_id
        elif seed is not None:
            next_span = _derive_nonzero_hex(f"{self.trace_id}:{self.span_id}:{seed}", 16)
        else:
            next_span = secrets.token_hex(8)
            while next_span == "0" * 16:
                next_span = secrets.token_hex(8)
        return W3CTraceContext(
            trace_id=self.trace_id,
            span_id=next_span,
            sampled=self.sampled,
            tracestate=self.tracestate,
        )


def root_trace_context(
    process_id: str,
    *,
    sampled: bool = True,
    tracestate: str | None = None,
) -> W3CTraceContext:
    """Create a W3C ``traceparent`` and ``tracestate`` root context for a ``process_id``."""
    if not process_id or not process_id.strip():
        raise ValueError("process_id must be a non-empty string")
    trace_id = _derive_nonzero_hex(f"praxis:{process_id}", 32)
    span_id = _derive_nonzero_hex(f"{trace_id}:process:{process_id}", 16)
    state = (
        f"aristoteles=proc:{_sanitize_tracestate_value(process_id)}"
        if tracestate is None
        else tracestate
    )
    return W3CTraceContext(trace_id=trace_id, span_id=span_id, sampled=sampled, tracestate=state)


def parse_traceparent_str(value: str, tracestate: str = "") -> W3CTraceContext | None:
    """Parse a W3C ``traceparent`` string, returning ``None`` on malformed inputs."""
    if not isinstance(value, str):
        return None
    match = _TRACEPARENT_RE.fullmatch(value.strip())
    if match is None:
        return None
    trace_id, span_id, flags = match.group(1), match.group(2), match.group(3)
    if trace_id == "0" * 32 or span_id == "0" * 16:
        return None
    return W3CTraceContext(
        trace_id=trace_id,
        span_id=span_id,
        sampled=bool(int(flags, 16) & 1),
        tracestate=tracestate,
    )


def inject_mcp_trace_context(
    params: Mapping[str, Any] | None,
    context: W3CTraceContext,
) -> dict[str, Any]:
    """Inject W3C ``traceparent`` and ``tracestate`` into MCP 2026-07-28 ``params._meta``."""
    result: dict[str, Any] = dict(params) if params is not None else {}
    raw_meta = result.get("_meta")
    meta: dict[str, Any] = dict(raw_meta) if isinstance(raw_meta, Mapping) else {}
    meta["traceparent"] = context.traceparent
    if context.tracestate:
        meta["tracestate"] = context.tracestate
    result["_meta"] = meta
    return result


def extract_mcp_trace_context(params: Mapping[str, Any] | None) -> W3CTraceContext | None:
    """Extract W3C ``traceparent`` and ``tracestate`` from MCP 2026-07-28 ``params._meta``."""
    if not isinstance(params, Mapping):
        return None
    meta = params.get("_meta")
    if not isinstance(meta, Mapping):
        return None
    traceparent = meta.get("traceparent")
    if not isinstance(traceparent, str):
        return None
    raw_state = meta.get("tracestate", "")
    tracestate = raw_state if isinstance(raw_state, str) else ""
    return parse_traceparent_str(traceparent, tracestate=tracestate)


def _encode_otlp_any_value(value: Any) -> dict[str, Any]:
    if isinstance(value, bool):
        return {"boolValue": value}
    if isinstance(value, int):
        return {"intValue": str(value)}
    if isinstance(value, float):
        return {"doubleValue": value}
    if isinstance(value, str):
        return {"stringValue": value}
    if isinstance(value, (list, tuple)):
        return {"arrayValue": {"values": [_encode_otlp_any_value(item) for item in value]}}
    return {"stringValue": json.dumps(value, sort_keys=True)}


def _decode_otlp_any_value(value: Mapping[str, Any]) -> Any:
    if "stringValue" in value:
        return str(value["stringValue"])
    if "boolValue" in value:
        return bool(value["boolValue"])
    if "intValue" in value:
        raw = value["intValue"]
        if isinstance(raw, bool):
            return raw
        if isinstance(raw, int):
            return raw
        if isinstance(raw, str):
            try:
                return int(raw)
            except ValueError:
                return raw
    if "doubleValue" in value:
        raw_d = value["doubleValue"]
        if isinstance(raw_d, (int, float)) and not isinstance(raw_d, bool):
            return float(raw_d)
    if "arrayValue" in value and isinstance(value["arrayValue"], Mapping):
        raw_values = value["arrayValue"].get("values", [])
        if isinstance(raw_values, list):
            return [
                _decode_otlp_any_value(item) if isinstance(item, Mapping) else item
                for item in raw_values
            ]
    return value


def _normalize_status_code(raw: Any) -> str:
    if isinstance(raw, str):
        upper = raw.upper()
        if upper in ("UNSET", "OK", "ERROR"):
            return upper
        if upper == "STATUS_CODE_ERROR":
            return "ERROR"
        if upper == "STATUS_CODE_OK":
            return "OK"
        return "UNSET"
    if isinstance(raw, int) and not isinstance(raw, bool):
        return {1: "OK", 2: "ERROR"}.get(raw, "UNSET")
    return "UNSET"


def _status_code_to_otlp(code: str) -> int:
    return {"UNSET": 0, "OK": 1, "ERROR": 2}.get(code, 0)


def sanitize_span_attributes(
    attributes: Mapping[str, Any],
    *,
    strict_content_policy: bool = True,
) -> dict[str, Any]:
    """Enforce OBS-INV-01 on span attributes.

    When ``strict_content_policy=True``, raises :class:`ContentPolicyError` on any forbidden
    plaintext attribute. When ``False``, strips forbidden attributes and records their SHA-256
    digest and byte size if absent.
    """
    forbidden_found = tuple(sorted(key for key in attributes if key in FORBIDDEN_CONTENT_ATTRIBUTES))
    if forbidden_found and strict_content_policy:
        raise ContentPolicyError(forbidden_found)

    cleaned: dict[str, Any] = {}
    stripped_payload: dict[str, Any] = {}
    for key, value in attributes.items():
        if key in FORBIDDEN_CONTENT_ATTRIBUTES:
            stripped_payload[key] = value
        else:
            cleaned[str(key)] = value

    if stripped_payload:
        encoded = canonical_bytes(stripped_payload)
        cleaned.setdefault("aristoteles.artifact.sha256", sha256_hex(encoded))
        cleaned.setdefault("aristoteles.techne.spill_bytes", len(encoded))
        prior_violations = cleaned.get("aristoteles.oikos.otlp_schema_violation_count")
        base_count = prior_violations if type(prior_violations) is int and prior_violations >= 0 else 0
        cleaned["aristoteles.oikos.otlp_schema_violation_count"] = base_count + len(stripped_payload)

    return cleaned


@dataclass(frozen=True)
class FlightSpan:
    trace_id: str
    span_id: str
    name: str
    parent_span_id: str | None = None
    kind: int = SPAN_KIND_INTERNAL
    start_time_unix_nano: int = field(default_factory=time.time_ns)
    end_time_unix_nano: int = 0
    status_code: str = "OK"
    status_message: str = ""
    service_name: str = "praxis"
    tracestate: str = ""
    sampled: bool = True
    attributes: dict[str, Any] = field(default_factory=dict)

    def __post_init__(self) -> None:
        if self.end_time_unix_nano == 0:
            object.__setattr__(self, "end_time_unix_nano", self.start_time_unix_nano)

    @property
    def traceparent(self) -> str:
        return f"00-{self.trace_id}-{self.span_id}-{'01' if self.sampled else '00'}"

    @property
    def duration_ms(self) -> float:
        delta = self.end_time_unix_nano - self.start_time_unix_nano
        return max(0.0, delta / 1_000_000.0)

    def to_otlp(self) -> dict[str, Any]:
        payload: dict[str, Any] = {
            "traceId": self.trace_id,
            "spanId": self.span_id,
            "name": self.name,
            "kind": self.kind,
            "startTimeUnixNano": str(self.start_time_unix_nano),
            "endTimeUnixNano": str(self.end_time_unix_nano),
            "attributes": [
                {"key": key, "value": _encode_otlp_any_value(value)}
                for key, value in sorted(self.attributes.items())
            ],
            "status": (
                {"code": _status_code_to_otlp(self.status_code), "message": self.status_message}
                if self.status_message
                else {"code": _status_code_to_otlp(self.status_code)}
            ),
        }
        if self.parent_span_id:
            payload["parentSpanId"] = self.parent_span_id
        if self.tracestate:
            payload["traceState"] = self.tracestate
        return payload

    def to_dict(self) -> dict[str, Any]:
        return {
            "trace_id": self.trace_id,
            "span_id": self.span_id,
            "parent_span_id": self.parent_span_id,
            "traceparent": self.traceparent,
            "tracestate": self.tracestate,
            "name": self.name,
            "kind": self.kind,
            "start_time_unix_nano": self.start_time_unix_nano,
            "end_time_unix_nano": self.end_time_unix_nano,
            "duration_ms": self.duration_ms,
            "status_code": self.status_code,
            "status_message": self.status_message,
            "service_name": self.service_name,
            "attributes": dict(self.attributes),
        }


def _coerce_int_attr(value: Any) -> int | None:
    return value if type(value) is int else None


def _coerce_float_attr(value: Any) -> float | None:
    if isinstance(value, (int, float)) and not isinstance(value, bool):
        return float(value)
    return None


def _coerce_bool_attr(value: Any) -> bool | None:
    return value if type(value) is bool else None


def _coerce_str_attr(value: Any) -> str | None:
    return value if isinstance(value, str) else None


def _parse_time_ns(raw: Any, default: int) -> int:
    if isinstance(raw, int) and not isinstance(raw, bool):
        return raw
    if isinstance(raw, str) and raw.isdigit():
        return int(raw)
    return default


def _normalize_span_input(
    span: FlightSpan | Mapping[str, Any],
    *,
    default_service: str,
    default_process_id: str,
    strict_content_policy: bool,
) -> FlightSpan:
    if isinstance(span, FlightSpan):
        raw_attrs: Mapping[str, Any] = span.attributes
        cleaned_attrs = sanitize_span_attributes(raw_attrs, strict_content_policy=strict_content_policy)
        if "aristoteles.praxis.process_id" not in cleaned_attrs and default_process_id:
            cleaned_attrs["aristoteles.praxis.process_id"] = default_process_id
        status_code = _normalize_status_code(span.status_code)
        status_message = span.status_message
        if _should_escalate_error(cleaned_attrs):
            status_code = "ERROR"
            if not status_message:
                status_message = "scrubber_or_canary_escalation"
        return FlightSpan(
            trace_id=span.trace_id,
            span_id=span.span_id,
            parent_span_id=span.parent_span_id,
            name=span.name,
            kind=span.kind,
            start_time_unix_nano=span.start_time_unix_nano,
            end_time_unix_nano=span.end_time_unix_nano,
            status_code=status_code,
            status_message=status_message,
            service_name=span.service_name or default_service,
            tracestate=span.tracestate,
            sampled=span.sampled,
            attributes=cleaned_attrs,
        )

    raw_attr_field = span.get("attributes", {})
    decoded_attrs: dict[str, Any] = {}
    if isinstance(raw_attr_field, Mapping):
        decoded_attrs = {str(k): v for k, v in raw_attr_field.items()}
    elif isinstance(raw_attr_field, list):
        for entry in raw_attr_field:
            if isinstance(entry, Mapping) and "key" in entry and isinstance(entry.get("value"), Mapping):
                decoded_attrs[str(entry["key"])] = _decode_otlp_any_value(entry["value"])

    # Also enforce OBS-INV-01 over any span events attributes if provided.
    raw_events = span.get("events")
    if isinstance(raw_events, list):
        for event in raw_events:
            if not isinstance(event, Mapping):
                continue
            ev_attrs = event.get("attributes")
            ev_keys: list[str] = []
            if isinstance(ev_attrs, Mapping):
                ev_keys = [str(k) for k in ev_attrs if str(k) in FORBIDDEN_CONTENT_ATTRIBUTES]
            elif isinstance(ev_attrs, list):
                ev_keys = [
                    str(item["key"])
                    for item in ev_attrs
                    if isinstance(item, Mapping) and str(item.get("key", "")) in FORBIDDEN_CONTENT_ATTRIBUTES
                ]
            if ev_keys and strict_content_policy:
                raise ContentPolicyError(tuple(sorted(set(ev_keys))))

    cleaned_attrs = sanitize_span_attributes(decoded_attrs, strict_content_policy=strict_content_policy)
    if "aristoteles.praxis.process_id" not in cleaned_attrs and default_process_id:
        cleaned_attrs["aristoteles.praxis.process_id"] = default_process_id

    now_ns = time.time_ns()
    start_ns = _parse_time_ns(span.get("start_time_unix_nano", span.get("startTimeUnixNano")), now_ns)
    end_ns = _parse_time_ns(span.get("end_time_unix_nano", span.get("endTimeUnixNano")), start_ns)

    raw_status = span.get("status")
    if isinstance(raw_status, Mapping):
        status_code = _normalize_status_code(raw_status.get("code", "UNSET"))
        status_message = str(raw_status.get("message", ""))
    else:
        status_code = _normalize_status_code(span.get("status_code", "OK"))
        status_message = str(span.get("status_message", ""))

    if _should_escalate_error(cleaned_attrs):
        status_code = "ERROR"
        if not status_message:
            status_message = "scrubber_or_canary_escalation"

    parent_raw = span.get("parent_span_id", span.get("parentSpanId"))
    parent_span_id = str(parent_raw) if isinstance(parent_raw, str) and parent_raw else None
    trace_id = str(span.get("trace_id", span.get("traceId", "")))
    span_id = str(span.get("span_id", span.get("spanId", "")))
    tracestate = str(span.get("tracestate", span.get("traceState", "")))
    sampled = bool(span.get("sampled", True))

    return FlightSpan(
        trace_id=trace_id,
        span_id=span_id,
        parent_span_id=parent_span_id,
        name=str(span.get("name", "")),
        kind=int(span.get("kind", SPAN_KIND_INTERNAL)),
        start_time_unix_nano=start_ns,
        end_time_unix_nano=end_ns,
        status_code=status_code,
        status_message=status_message,
        service_name=str(span.get("service_name", default_service)),
        tracestate=tracestate,
        sampled=sampled,
        attributes=cleaned_attrs,
    )


def _should_escalate_error(attributes: Mapping[str, Any]) -> bool:
    redactions = attributes.get("aristoteles.techne.scrubber_redactions")
    canary = attributes.get("aristoteles.phylax.canary_triggered")
    return (type(redactions) is int and redactions > 0) or (canary is True)


def is_custody_forwardable(attributes: Mapping[str, Any]) -> bool:
    """Return True iff OBS-INV-02 permits forwarding this span to a remote OTLP collector."""
    custody = attributes.get("aristoteles.custody.class")
    return isinstance(custody, str) and custody in FORWARDABLE_CUSTODY_CLASSES


_PARQUET_COLUMNS_DDL = """
CREATE TABLE spans (
    trace_id VARCHAR,
    span_id VARCHAR,
    parent_span_id VARCHAR,
    traceparent VARCHAR,
    tracestate VARCHAR,
    name VARCHAR,
    kind INTEGER,
    start_time_unix_nano BIGINT,
    end_time_unix_nano BIGINT,
    duration_ms DOUBLE,
    status_code VARCHAR,
    status_message VARCHAR,
    service_name VARCHAR,
    process_id VARCHAR,
    node_id VARCHAR,
    attempt_id INTEGER,
    profile VARCHAR,
    phase VARCHAR,
    span_role VARCHAR,
    custody_class VARCHAR,
    gen_ai_system VARCHAR,
    gen_ai_request_model VARCHAR,
    input_tokens BIGINT,
    output_tokens BIGINT,
    cache_read_input_tokens BIGINT,
    prefix_cache_hit BOOLEAN,
    cost_usd DOUBLE,
    mcp_method VARCHAR,
    mcp_tool_name VARCHAR,
    mcp_tool_outcome VARCHAR,
    mcp_tool_args_sha256 VARCHAR,
    artifact_sha256 VARCHAR,
    spill_bytes BIGINT,
    scrubber_redactions INTEGER,
    flock_wait_ms BIGINT,
    canary_triggered BOOLEAN,
    attributes_json VARCHAR
)
"""


def _span_to_row(span: FlightSpan) -> tuple[Any, ...]:
    attrs = span.attributes
    return (
        span.trace_id,
        span.span_id,
        span.parent_span_id,
        span.traceparent,
        span.tracestate,
        span.name,
        span.kind,
        span.start_time_unix_nano,
        span.end_time_unix_nano,
        span.duration_ms,
        span.status_code,
        span.status_message,
        span.service_name,
        _coerce_str_attr(attrs.get("aristoteles.praxis.process_id")),
        _coerce_str_attr(attrs.get("aristoteles.praxis.node_id")),
        _coerce_int_attr(attrs.get("aristoteles.praxis.attempt_id")),
        _coerce_str_attr(attrs.get("aristoteles.techne.profile")),
        _coerce_str_attr(attrs.get("aristoteles.techne.phase")),
        _coerce_str_attr(attrs.get("aristoteles.praxis.span_role")),
        _coerce_str_attr(attrs.get("aristoteles.custody.class")),
        _coerce_str_attr(attrs.get("gen_ai.system")),
        _coerce_str_attr(attrs.get("gen_ai.request.model")),
        _coerce_int_attr(attrs.get("gen_ai.usage.input_tokens")),
        _coerce_int_attr(attrs.get("gen_ai.usage.output_tokens")),
        _coerce_int_attr(attrs.get("gen_ai.usage.cache_read_input_tokens")),
        _coerce_bool_attr(attrs.get("aristoteles.techne.prefix_cache_hit")),
        _coerce_float_attr(attrs.get("aristoteles.usage.cost_usd")),
        _coerce_str_attr(attrs.get("mcp.method")),
        _coerce_str_attr(attrs.get("mcp.tool.name")),
        _coerce_str_attr(attrs.get("mcp.tool.outcome")),
        _coerce_str_attr(attrs.get("mcp.tool.args_sha256")),
        _coerce_str_attr(attrs.get("aristoteles.artifact.sha256")),
        _coerce_int_attr(attrs.get("aristoteles.techne.spill_bytes")),
        _coerce_int_attr(attrs.get("aristoteles.techne.scrubber_redactions")),
        _coerce_int_attr(
            attrs.get(
                "aristoteles.oikos.heavy_solver_flock_wait_ms",
                attrs.get("aristoteles.oikos.flock_wait_ms"),
            )
        ),
        _coerce_bool_attr(attrs.get("aristoteles.phylax.canary_triggered")),
        json.dumps(attrs, sort_keys=True, allow_nan=False),
    )


def write_spans_parquet(spans: list[FlightSpan], dest: Path) -> Path:
    """Atomically write ``spans`` into a zstd-compressed Parquet file with ``0600`` permissions."""
    dest.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(dir=dest.parent, prefix=".traces-", suffix=".parquet")
    os.close(fd)
    tmp_path = Path(tmp_name)
    try:
        con = duckdb.connect(":memory:")
        try:
            con.execute(_PARQUET_COLUMNS_DDL)
            if spans:
                placeholders = ", ".join("?" for _ in range(37))
                con.executemany(
                    f"INSERT INTO spans VALUES ({placeholders})",
                    [_span_to_row(span) for span in spans],
                )
            escaped_path = str(tmp_path).replace("'", "''")
            con.execute(f"COPY spans TO '{escaped_path}' (FORMAT PARQUET, COMPRESSION ZSTD)")
        finally:
            con.close()
        os.chmod(tmp_path, 0o600)
        os.replace(tmp_path, dest)
        os.chmod(dest, 0o600)
    finally:
        tmp_path.unlink(missing_ok=True)
    return dest


class _OtlpHTTPServer(ThreadingHTTPServer):
    allow_reuse_address = True
    daemon_threads = True

    def __init__(self, server_address: tuple[str, int], recorder: OtlpFlightRecorder) -> None:
        self.recorder = recorder
        super().__init__(server_address, _OtlpRequestHandler)


class _OtlpRequestHandler(BaseHTTPRequestHandler):
    server: _OtlpHTTPServer

    def do_POST(self) -> None:
        if self.path.rstrip("/") != "/v1/traces":
            self._write_json(404, {"error": "not_found"})
            return
        try:
            length = int(self.headers.get("Content-Length", "0"))
        except ValueError:
            self._write_json(400, {"error": "invalid_content_length"})
            return
        raw_body = self.rfile.read(max(0, length))
        try:
            payload = json.loads(raw_body.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError):
            self._write_json(400, {"error": "invalid_json"})
            return
        if not isinstance(payload, Mapping):
            self._write_json(400, {"error": "invalid_otlp_payload"})
            return
        try:
            self.server.recorder.ingest_otlp_payload(payload)
        except ContentPolicyError as exc:
            self._write_json(
                400,
                {
                    "error": "obs_inv_01_violation",
                    "forbidden_attributes": list(exc.forbidden_keys),
                },
            )
            return
        self._write_json(200, {"partialSuccess": {}})

    def _write_json(self, status: int, body: Mapping[str, Any]) -> None:
        encoded = json.dumps(body, sort_keys=True).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(encoded)))
        self.end_headers()
        self.wfile.write(encoded)

    def log_message(self, format: str, *args: Any) -> None:
        return


class OtlpFlightRecorder:
    """Zero-daemon embedded OTLP/HTTP-to-Parquet flight recorder for a Praxis run."""

    def __init__(
        self,
        process_id: str,
        run_dir: Path | str | None = None,
        *,
        base_dir: Path | str = Path(".praxis/runs"),
        remote_endpoint: str | None = None,
        environ: Mapping[str, str] | None = None,
        strict_content_policy: bool = True,
        service_name: str = "praxis",
        host: str = "127.0.0.1",
        port: int = 0,
        remote_timeout: float = 5.0,
    ) -> None:
        self.process_id = process_id
        self.root_context = root_trace_context(process_id)
        self.run_dir = Path(run_dir) if run_dir is not None else Path(base_dir) / process_id
        self.traces_path = self.run_dir / "traces.parquet"
        self.strict_content_policy = strict_content_policy
        self.service_name = service_name
        self._host = host
        self._port = port
        self._remote_timeout = remote_timeout

        env = os.environ if environ is None else environ
        raw_remote = (
            remote_endpoint
            if remote_endpoint is not None
            else env.get("OTEL_EXPORTER_OTLP_ENDPOINT", "")
        ).strip()
        if raw_remote and raw_remote.startswith(("http://", "https://")):
            self.remote_endpoint: str | None = raw_remote.rstrip("/")
        else:
            self.remote_endpoint = None

        self._lock = threading.Lock()
        self._spans: list[FlightSpan] = []
        self._server: _OtlpHTTPServer | None = None
        self._thread: threading.Thread | None = None
        self._opener = build_opener(ProxyHandler({}))

        self.received_count = 0
        self.rejected_count = 0
        self.forwarded_count = 0
        self.dropped_remote_count = 0

    @property
    def host(self) -> str:
        if self._server is not None:
            return str(self._server.server_address[0])
        return self._host

    @property
    def port(self) -> int:
        if self._server is not None:
            return int(self._server.server_address[1])
        return self._port

    @property
    def endpoint(self) -> str:
        return f"http://{self.host}:{self.port}"

    @property
    def traces_url(self) -> str:
        return f"{self.endpoint}/v1/traces"

    @property
    def spans(self) -> tuple[FlightSpan, ...]:
        with self._lock:
            return tuple(self._spans)

    def start(self) -> OtlpFlightRecorder:
        if self._server is not None:
            return self
        self._server = _OtlpHTTPServer((self._host, self._port), self)
        self._thread = threading.Thread(
            target=self._server.serve_forever,
            name=f"praxis-otlp-{self.process_id}",
            daemon=True,
        )
        self._thread.start()
        return self

    def stop(self, *, flush: bool = True) -> Path | None:
        if self._server is not None:
            self._server.shutdown()
            self._server.server_close()
            self._server = None
        if self._thread is not None:
            self._thread.join(timeout=5.0)
            self._thread = None
        if flush:
            return self.flush()
        return None

    def __enter__(self) -> OtlpFlightRecorder:
        return self.start()

    def __exit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        self.stop(flush=True)

    def record_span(self, span: FlightSpan | Mapping[str, Any]) -> FlightSpan:
        """Record a single span in-process, enforcing OBS-INV-01 and OBS-INV-02."""
        try:
            normalized = _normalize_span_input(
                span,
                default_service=self.service_name,
                default_process_id=self.process_id,
                strict_content_policy=self.strict_content_policy,
            )
        except ContentPolicyError:
            with self._lock:
                self.rejected_count += 1
            raise

        with self._lock:
            self._spans.append(normalized)
            self.received_count += 1

        self._maybe_forward_remote([normalized])
        return normalized

    def ingest_otlp_payload(self, payload: Mapping[str, Any]) -> list[FlightSpan]:
        """Parse and ingest a standard OTLP/HTTP JSON ``resourceSpans`` payload."""
        raw_resource_spans = payload.get("resourceSpans", [])
        if not isinstance(raw_resource_spans, list):
            return []

        batch: list[FlightSpan] = []
        try:
            for resource_block in raw_resource_spans:
                if not isinstance(resource_block, Mapping):
                    continue
                svc_name = self.service_name
                resource = resource_block.get("resource")
                if isinstance(resource, Mapping) and isinstance(resource.get("attributes"), list):
                    for attr in resource["attributes"]:
                        if (
                            isinstance(attr, Mapping)
                            and attr.get("key") == "service.name"
                            and isinstance(attr.get("value"), Mapping)
                            and "stringValue" in attr["value"]
                        ):
                            svc_name = str(attr["value"]["stringValue"])
                scope_spans = resource_block.get("scopeSpans", [])
                if not isinstance(scope_spans, list):
                    continue
                for scope_block in scope_spans:
                    if not isinstance(scope_block, Mapping):
                        continue
                    raw_spans = scope_block.get("spans", [])
                    if not isinstance(raw_spans, list):
                        continue
                    for raw_span in raw_spans:
                        if not isinstance(raw_span, Mapping):
                            continue
                        batch.append(
                            _normalize_span_input(
                                raw_span,
                                default_service=svc_name,
                                default_process_id=self.process_id,
                                strict_content_policy=self.strict_content_policy,
                            )
                        )
        except ContentPolicyError:
            with self._lock:
                self.rejected_count += 1
            raise

        if not batch:
            return []

        with self._lock:
            self._spans.extend(batch)
            self.received_count += len(batch)

        self._maybe_forward_remote(batch)
        return batch

    def _maybe_forward_remote(self, batch: list[FlightSpan]) -> None:
        if self.remote_endpoint is None:
            return
        eligible: list[FlightSpan] = []
        blocked = 0
        for span in batch:
            if is_custody_forwardable(span.attributes):
                eligible.append(span)
            else:
                blocked += 1

        if blocked:
            with self._lock:
                self.dropped_remote_count += blocked

        if not eligible:
            return

        otlp_body = {
            "resourceSpans": [
                {
                    "resource": {
                        "attributes": [
                            {"key": "service.name", "value": {"stringValue": self.service_name}}
                        ]
                    },
                    "scopeSpans": [
                        {
                            "scope": {"name": "praxis.observability.flight_recorder"},
                            "spans": [span.to_otlp() for span in eligible],
                        }
                    ],
                }
            ]
        }
        url = (
            self.remote_endpoint
            if self.remote_endpoint.endswith("/v1/traces")
            else f"{self.remote_endpoint}/v1/traces"
        )
        request = Request(
            url,
            json.dumps(otlp_body).encode("utf-8"),
            {"Content-Type": "application/json"},
            method="POST",
        )
        try:
            with self._opener.open(request, timeout=self._remote_timeout) as response:
                response.read(65536)
            with self._lock:
                self.forwarded_count += len(eligible)
        except Exception as exc:
            logger.warning("Tier 2 OTLP fan-out failed (%s): %s", url, type(exc).__name__)

    def flush(self) -> Path:
        """Flush all buffered spans to zstd-compressed ``traces.parquet`` (mode ``0600``)."""
        with self._lock:
            snapshot = list(self._spans)
        return write_spans_parquet(snapshot, self.traces_path)

    def finalize(
        self,
        *,
        scorecard_path: Path | str | None = None,
        registry_path: Path | str | None = None,
        median_cost_usd: float | None = None,
        inbox_dir: Path | str | None = None,
        anomaly_output_path: Path | str | None = None,
        profile: str | None = None,
    ) -> TrajectoryEvaluation:
        """Stop the recorder, flush ``traces.parquet``, and emit ``scorecard.json`` via DuckDB."""
        from praxis.observability.eval import evaluate_traces

        self.stop(flush=True)
        resolved_scorecard = (
            self.run_dir / "scorecard.json" if scorecard_path is None else Path(scorecard_path)
        )
        return evaluate_traces(
            self.traces_path,
            output_path=resolved_scorecard,
            registry_path=registry_path,
            median_cost_usd=median_cost_usd,
            inbox_dir=inbox_dir,
            anomaly_output_path=anomaly_output_path,
            process_id=self.process_id,
            profile=profile,
        )
