"""Canonical OTel Weaver semantic-convention loader and live-check validator (ADR-0014).

Loads ``registry/aristoteles_otel.yaml`` and validates spans deterministically, mirroring
``weaver registry live-check``:
- rejects any attribute marked forbidden under ``registry.aristoteles.forbidden`` (OBS-INV-01),
- rejects any unregistered attribute,
- rejects wrong runtime value types or invalid closed-enum values,
- rejects malformed or broken W3C ``traceparent`` / ``trace_id`` / ``span_id`` / ``parent_span_id`` links.
"""

from __future__ import annotations

from collections.abc import Iterable, Mapping
from dataclasses import dataclass
import json
import math
from pathlib import Path
import re
from typing import Any

import yaml

_TRACE_ID_RE = re.compile(r"^[0-9a-f]{32}$")
_SPAN_ID_RE = re.compile(r"^[0-9a-f]{16}$")
_TRACEPARENT_RE = re.compile(r"^00-([0-9a-f]{32})-([0-9a-f]{16})-([0-9a-f]{2})$")
_FORBIDDEN_GROUP_ID = "registry.aristoteles.forbidden"
_FINISH_REASONS_ALLOWED = frozenset({"stop", "tool_calls", "length", "content_filter"})


def default_registry_path() -> Path:
    """Resolve ``registry/aristoteles_otel.yaml`` across checkout and installed wheels."""
    candidates = (
        Path(__file__).resolve().parents[3] / "registry" / "aristoteles_otel.yaml",
        Path(__file__).resolve().parent / "_registry" / "aristoteles_otel.yaml",
        Path.cwd() / "registry" / "aristoteles_otel.yaml",
    )
    for candidate in candidates:
        if candidate.is_file():
            return candidate
    raise FileNotFoundError("Cannot locate registry/aristoteles_otel.yaml")


@dataclass(frozen=True)
class AttributeSpec:
    key: str
    attr_type: str
    brief: str
    requirement_level: str = "recommended"
    enum_values: frozenset[str] = frozenset()
    allow_custom_values: bool = True


@dataclass(frozen=True)
class OtelRegistry:
    source_path: Path
    attributes: Mapping[str, AttributeSpec]
    forbidden: Mapping[str, str]


@dataclass(frozen=True)
class SchemaViolation:
    code: str
    span_id: str
    attribute: str | None
    message: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "code": self.code,
            "span_id": self.span_id,
            "attribute": self.attribute,
            "message": self.message,
        }


@dataclass(frozen=True)
class RegistryValidationResult:
    passed: bool
    checked_spans: int
    checked_attributes: int
    violations: tuple[SchemaViolation, ...]

    def to_dict(self) -> dict[str, Any]:
        return {
            "passed": self.passed,
            "checked_spans": self.checked_spans,
            "checked_attributes": self.checked_attributes,
            "violations": [item.to_dict() for item in self.violations],
        }


def _parse_attribute_type(raw_type: Any) -> tuple[str, frozenset[str], bool]:
    if isinstance(raw_type, str):
        normalized = "boolean" if raw_type == "bool" else raw_type
        return normalized, frozenset(), True
    if isinstance(raw_type, Mapping):
        members = raw_type.get("members", [])
        values: list[str] = []
        if isinstance(members, list):
            for member in members:
                if isinstance(member, Mapping) and "value" in member:
                    values.append(str(member["value"]))
        allow_custom = bool(raw_type.get("allow_custom_values", True))
        return "string", frozenset(values), allow_custom
    raise ValueError(f"Unsupported Weaver attribute type definition: {raw_type!r}")


def load_otel_registry(registry_path: Path | str | None = None) -> OtelRegistry:
    path = default_registry_path() if registry_path is None else Path(registry_path)
    doc = yaml.safe_load(path.read_text(encoding="utf-8"))
    if not isinstance(doc, Mapping) or not isinstance(doc.get("groups"), list):
        raise ValueError(f"Invalid Weaver semantic-convention registry: {path}")

    attributes: dict[str, AttributeSpec] = {}
    forbidden: dict[str, str] = {}
    for group in doc["groups"]:
        if not isinstance(group, Mapping):
            continue
        group_id = str(group.get("id", ""))
        raw_attrs = group.get("attributes", [])
        if not isinstance(raw_attrs, list):
            continue
        for entry in raw_attrs:
            if not isinstance(entry, Mapping) or "id" not in entry:
                continue
            key = str(entry["id"])
            brief = str(entry.get("brief", ""))
            deprecated_reason = str(entry.get("deprecated", ""))
            is_forbidden = (
                group_id == _FORBIDDEN_GROUP_ID
                or "forbidden" in deprecated_reason.lower()
                or str(entry.get("stability", "")).lower() == "forbidden"
            )
            if is_forbidden:
                forbidden[key] = deprecated_reason or brief or "Forbidden attribute"
                continue
            attr_type, enum_values, allow_custom = _parse_attribute_type(entry.get("type", "string"))
            attributes[key] = AttributeSpec(
                key=key,
                attr_type=attr_type,
                brief=brief,
                requirement_level=str(entry.get("requirement_level", "recommended")),
                enum_values=enum_values,
                allow_custom_values=allow_custom,
            )
    return OtelRegistry(source_path=path, attributes=attributes, forbidden=forbidden)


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
        return raw
    if "doubleValue" in value:
        raw_double = value["doubleValue"]
        if isinstance(raw_double, (int, float)) and not isinstance(raw_double, bool):
            return float(raw_double)
        return raw_double
    if "arrayValue" in value and isinstance(value["arrayValue"], Mapping):
        raw_values = value["arrayValue"].get("values", [])
        if isinstance(raw_values, list):
            return [
                _decode_otlp_any_value(item) if isinstance(item, Mapping) else item
                for item in raw_values
            ]
    return value


def _extract_attributes(raw_span: Mapping[str, Any]) -> dict[str, Any]:
    if "attributes" in raw_span:
        raw_attrs = raw_span["attributes"]
        if isinstance(raw_attrs, Mapping):
            return {str(k): v for k, v in raw_attrs.items()}
        if isinstance(raw_attrs, list):
            decoded: dict[str, Any] = {}
            for entry in raw_attrs:
                if isinstance(entry, Mapping) and "key" in entry and isinstance(entry.get("value"), Mapping):
                    decoded[str(entry["key"])] = _decode_otlp_any_value(entry["value"])
            return decoded
    raw_json = raw_span.get("attributes_json")
    if isinstance(raw_json, str) and raw_json.strip():
        parsed = json.loads(raw_json)
        if isinstance(parsed, Mapping):
            return {str(k): v for k, v in parsed.items()}
    return {}


def _coerce_span_mapping(span: Any) -> Mapping[str, Any]:
    if isinstance(span, Mapping):
        return span
    if hasattr(span, "to_dict") and callable(span.to_dict):
        mapped = span.to_dict()
        if isinstance(mapped, Mapping):
            return mapped
    raise TypeError(f"Unsupported span representation: {type(span).__name__}")


def _is_valid_trace_id(value: Any) -> bool:
    return isinstance(value, str) and bool(_TRACE_ID_RE.fullmatch(value)) and value != "0" * 32


def _is_valid_span_id(value: Any) -> bool:
    return isinstance(value, str) and bool(_SPAN_ID_RE.fullmatch(value)) and value != "0" * 16


def _validate_value_type(spec: AttributeSpec, value: Any) -> str | None:
    expected = spec.attr_type
    if expected == "string":
        if not isinstance(value, str):
            return f"expected string, got {type(value).__name__}"
        if spec.enum_values and not spec.allow_custom_values and value not in spec.enum_values:
            allowed = ", ".join(sorted(spec.enum_values))
            return f"value {value!r} not in allowed enum ({allowed})"
        return None
    if expected == "int":
        if type(value) is not int:
            return f"expected int, got {type(value).__name__}"
        return None
    if expected == "double":
        if not isinstance(value, (int, float)) or isinstance(value, bool) or not math.isfinite(value):
            return f"expected finite double, got {type(value).__name__}"
        return None
    if expected == "boolean":
        if type(value) is not bool:
            return f"expected boolean, got {type(value).__name__}"
        return None
    if expected == "string[]":
        if not isinstance(value, (list, tuple)) or not all(isinstance(item, str) for item in value):
            return f"expected string[], got {type(value).__name__}"
        if spec.key == "gen_ai.response.finish_reasons":
            invalid = [item for item in value if item not in _FINISH_REASONS_ALLOWED]
            if invalid:
                return f"invalid finish_reasons values: {invalid!r}"
        return None
    return f"unsupported registry type {expected!r}"


def validate_spans_against_registry(
    spans: Iterable[Any],
    registry_path: Path | str | None = None,
) -> RegistryValidationResult:
    """Validate spans against ``registry/aristoteles_otel.yaml`` (Weaver live-check parity)."""
    registry = load_otel_registry(registry_path)
    violations: list[SchemaViolation] = []
    checked_spans = 0
    checked_attributes = 0

    trace_spans: dict[str, dict[str, str | None]] = {}
    process_traces: dict[str, set[str]] = {}

    for raw in spans:
        span = _coerce_span_mapping(raw)
        checked_spans += 1

        trace_id = span.get("trace_id", span.get("traceId"))
        span_id = span.get("span_id", span.get("spanId"))
        parent_span_id = span.get("parent_span_id", span.get("parentSpanId"))
        if parent_span_id == "":
            parent_span_id = None
        span_label = str(span_id) if span_id else f"<span#{checked_spans}>"

        valid_trace = _is_valid_trace_id(trace_id)
        valid_span = _is_valid_span_id(span_id)
        if not valid_trace:
            violations.append(
                SchemaViolation(
                    code="invalid_traceparent",
                    span_id=span_label,
                    attribute=None,
                    message=f"Invalid or missing W3C trace_id: {trace_id!r}",
                )
            )
        if not valid_span:
            violations.append(
                SchemaViolation(
                    code="invalid_traceparent",
                    span_id=span_label,
                    attribute=None,
                    message=f"Invalid or missing W3C span_id: {span_id!r}",
                )
            )

        if "traceparent" in span:
            traceparent = span["traceparent"]
            match = _TRACEPARENT_RE.fullmatch(traceparent) if isinstance(traceparent, str) else None
            if (
                match is None
                or match.group(1) == "0" * 32
                or match.group(2) == "0" * 16
                or (valid_trace and match.group(1) != trace_id)
                or (valid_span and match.group(2) != span_id)
            ):
                violations.append(
                    SchemaViolation(
                        code="invalid_traceparent",
                        span_id=span_label,
                        attribute=None,
                        message=f"Invalid or mismatched W3C traceparent: {traceparent!r}",
                    )
                )

        if parent_span_id is not None:
            if not _is_valid_span_id(parent_span_id):
                violations.append(
                    SchemaViolation(
                        code="invalid_traceparent",
                        span_id=span_label,
                        attribute=None,
                        message=f"Invalid W3C parent_span_id: {parent_span_id!r}",
                    )
                )
            elif valid_span and parent_span_id == span_id:
                violations.append(
                    SchemaViolation(
                        code="invalid_traceparent",
                        span_id=span_label,
                        attribute=None,
                        message=f"Span {span_id!r} cannot be its own parent_span_id",
                    )
                )

        if valid_trace and valid_span:
            assert isinstance(trace_id, str)
            assert isinstance(span_id, str)
            trace_spans.setdefault(trace_id, {})[span_id] = (
                parent_span_id if isinstance(parent_span_id, str) and _is_valid_span_id(parent_span_id) else None
            )

        attributes = _extract_attributes(span)
        proc_id = attributes.get("aristoteles.praxis.process_id") or span.get("process_id")
        if isinstance(proc_id, str) and proc_id and valid_trace:
            assert isinstance(trace_id, str)
            process_traces.setdefault(proc_id, set()).add(trace_id)

        if not isinstance(attributes.get("aristoteles.praxis.process_id"), str) or not str(
            attributes.get("aristoteles.praxis.process_id")
        ).strip():
            violations.append(
                SchemaViolation(
                    code="missing_required_attribute",
                    span_id=span_label,
                    attribute="aristoteles.praxis.process_id",
                    message="Missing required attribute 'aristoteles.praxis.process_id'",
                )
            )
        if "aristoteles.custody.class" not in attributes:
            violations.append(
                SchemaViolation(
                    code="missing_required_attribute",
                    span_id=span_label,
                    attribute="aristoteles.custody.class",
                    message="Missing required attribute 'aristoteles.custody.class'",
                )
            )
        is_mcp_span = (
            "mcp.method" in attributes
            or "mcp.tool.name" in attributes
            or "mcp.tool.args_sha256" in attributes
            or str(span.get("name") or "").startswith("tools/call ")
            or attributes.get("aristoteles.praxis.span_role") == "mcp_call"
        )
        if is_mcp_span and "mcp.tool.outcome" not in attributes:
            violations.append(
                SchemaViolation(
                    code="missing_required_attribute",
                    span_id=span_label,
                    attribute="mcp.tool.outcome",
                    message="MCP tool span missing required attribute 'mcp.tool.outcome'",
                )
            )

        for key, value in attributes.items():
            checked_attributes += 1
            if key in registry.forbidden:
                violations.append(
                    SchemaViolation(
                        code="forbidden_attribute",
                        span_id=span_label,
                        attribute=key,
                        message=f"Forbidden plaintext attribute {key!r}: {registry.forbidden[key]}",
                    )
                )
                continue
            spec = registry.attributes.get(key)
            if spec is None:
                violations.append(
                    SchemaViolation(
                        code="unregistered_attribute",
                        span_id=span_label,
                        attribute=key,
                        message=f"Unregistered attribute {key!r} not in {registry.source_path.name}",
                    )
                )
                continue
            err = _validate_value_type(spec, value)
            if err is not None:
                code = "invalid_enum_value" if "enum" in err or "finish_reasons" in err else "invalid_attribute_type"
                violations.append(
                    SchemaViolation(
                        code=code,
                        span_id=span_label,
                        attribute=key,
                        message=f"Attribute {key!r}: {err}",
                    )
                )

    for proc_id, trace_ids in process_traces.items():
        if len(trace_ids) > 1:
            violations.append(
                SchemaViolation(
                    code="broken_trace_link",
                    span_id=proc_id,
                    attribute="aristoteles.praxis.process_id",
                    message=(
                        f"Process {proc_id!r} fragmented across {len(trace_ids)} distinct W3C trace_ids "
                        "(missing traceparent propagation)"
                    ),
                )
            )

    for trace_id, span_parents in trace_spans.items():
        known_ids = set(span_parents)
        unlinked = [sid for sid, pid in span_parents.items() if pid is None or pid not in known_ids]
        if len(unlinked) > 1:
            for sid in unlinked[1:]:
                violations.append(
                    SchemaViolation(
                        code="broken_trace_link",
                        span_id=sid,
                        attribute=None,
                        message=(
                            f"Trace {trace_id} has disconnected span {sid!r} with missing or unlinked "
                            f"parent_span_id ({span_parents[sid]!r})"
                        ),
                    )
                )
        for sid in known_ids:
            seen: set[str] = {sid}
            cursor = span_parents[sid]
            while cursor is not None and cursor in span_parents:
                if cursor in seen:
                    violations.append(
                        SchemaViolation(
                            code="broken_trace_link",
                            span_id=sid,
                            attribute=None,
                            message=f"Cycle detected in parent_span_id chain for trace {trace_id}",
                        )
                    )
                    break
                seen.add(cursor)
                cursor = span_parents[cursor]

    return RegistryValidationResult(
        passed=len(violations) == 0,
        checked_spans=checked_spans,
        checked_attributes=checked_attributes,
        violations=tuple(violations),
    )
