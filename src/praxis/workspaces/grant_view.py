"""Phase-scoped ``GrantView`` filesystem permission enforcement (ADR-0016 / PRAXIS-221 / SAB-SWE-01B).

Enforces strict read-only filesystem views during ``orient``, ``plan``, and ``p1``--``p4``
DAG phases: any write, delete, or rename attempt under ``src/`` (or any disallowed path)
raises :class:`GrantViewDeniedError` (``status_code=403``) and emits a zero-content
ADR-0014 OTLP violation event containing only hashed path digests (never raw filesystem paths).
Write-enabled phases (``implement``, ``p5``, ``p6``) allow scoped writes confined to
declared relative prefixes.
"""

from __future__ import annotations

from collections.abc import Callable, Iterable
from dataclasses import dataclass
from pathlib import Path, PurePosixPath
import time
from typing import Any

from praxis._shared import sha256_hex

READ_ONLY_PHASES: frozenset[str] = frozenset({
    "orient",
    "plan",
    "p0",
    "p1",
    "p2",
    "p3",
    "p4",
    "scope",
    "research",
})

WRITE_ENABLED_PHASES: frozenset[str] = frozenset({
    "implement",
    "p5",
    "p6",
    "p9",
    "patch",
    "fix",
})

_ALLOWED_CUSTODY_CLASSES: frozenset[str] = frozenset({
    "public_reference",
    "topical_corpus",
    "engagement_airgap",
    "owner_private",
    "tlp_restricted",
    "pdk_nda_airgap",
    "personal_vault",
})


def _derive_nonzero_hex(seed: str, width: int) -> str:
    digest = sha256_hex(seed.encode("utf-8"))[:width]
    return "1".rjust(width, "0") if digest == "0" * width else digest


def _normalize_scope(raw: str) -> str:
    cleaned = raw.strip().removesuffix("/**").rstrip("/")
    if cleaned in ("", ".", "**"):
        return "."
    parsed = PurePosixPath(cleaned)
    if parsed.is_absolute() or ".." in parsed.parts or "\x00" in cleaned:
        raise ValueError(f"invalid GrantView scope: {raw!r}")
    return str(parsed)


def _scope_covers(scope: str, rel_posix: str) -> bool:
    if scope == ".":
        return True
    return rel_posix == scope or rel_posix.startswith(scope + "/")


def _encode_otlp_attr(key: str, value: Any) -> dict[str, Any]:
    if isinstance(value, bool):
        return {"key": key, "value": {"boolValue": value}}
    if isinstance(value, int):
        return {"key": key, "value": {"intValue": str(value)}}
    if isinstance(value, float):
        return {"key": key, "value": {"doubleValue": value}}
    return {"key": key, "value": {"stringValue": str(value)}}


@dataclass(frozen=True)
class GrantViewViolationEvent:
    """Zero-content ADR-0014 OTLP violation event emitted on ``GrantView`` 403 denials.

    Conforms to ``registry/aristoteles_otel.yaml`` (OBS-INV-01): never emits raw host paths,
    file contents, or prompts—only content-addressed ``aristoteles.artifact.sha256``.
    """

    trace_id: str
    span_id: str
    name: str
    status_code: str
    status_message: str
    timestamp_unix_nano: int
    process_id: str
    node_id: str
    phase: str
    operation: str
    path_sha256: str
    custody_class: str
    parent_span_id: str | None = None
    http_status: int = 403

    @property
    def traceparent(self) -> str:
        return f"00-{self.trace_id}-{self.span_id}-01"

    @property
    def attributes(self) -> dict[str, Any]:
        return {
            "aristoteles.praxis.process_id": self.process_id,
            "aristoteles.praxis.node_id": self.node_id,
            "aristoteles.praxis.span_role": "node",
            "aristoteles.techne.phase": self.phase,
            "aristoteles.custody.class": self.custody_class,
            "aristoteles.artifact.sha256": self.path_sha256,
            "aristoteles.phylax.canary_triggered": True,
        }

    def to_otlp_span(self) -> dict[str, Any]:
        payload: dict[str, Any] = {
            "traceId": self.trace_id,
            "spanId": self.span_id,
            "name": self.name,
            "kind": 1,
            "startTimeUnixNano": str(self.timestamp_unix_nano),
            "endTimeUnixNano": str(self.timestamp_unix_nano),
            "attributes": [_encode_otlp_attr(k, v) for k, v in sorted(self.attributes.items())],
            "status": {"code": 2, "message": self.status_message},
        }
        if self.parent_span_id is not None:
            payload["parentSpanId"] = self.parent_span_id
        return payload

    def to_dict(self) -> dict[str, Any]:
        return {
            "trace_id": self.trace_id,
            "span_id": self.span_id,
            "parent_span_id": self.parent_span_id,
            "traceparent": self.traceparent,
            "name": self.name,
            "kind": 1,
            "start_time_unix_nano": self.timestamp_unix_nano,
            "end_time_unix_nano": self.timestamp_unix_nano,
            "status_code": self.status_code,
            "status_message": self.status_message,
            "service_name": "praxis",
            "attributes": self.attributes,
        }


class GrantViewDeniedError(PermissionError):
    """Raised with ``status_code=403`` when a phase violates its ``GrantView`` permissions."""

    code = "grant_view_denied"

    def __init__(
        self,
        *,
        phase: str,
        operation: str,
        path_sha256: str,
        violation_event: GrantViewViolationEvent,
        status_code: int = 403,
        reason: str = "phase_write_denied",
    ) -> None:
        self.status_code = status_code
        self.phase = phase
        self.operation = operation
        self.path_sha256 = path_sha256
        self.violation_event = violation_event
        self.reason = reason
        super().__init__(
            f"HTTP {status_code} {self.code} ({reason}): "
            f"operation={operation!r} denied in phase={phase!r} (path_sha256={path_sha256[:16]})"
        )


class GrantView:
    """Phase-scoped filesystem view enforcing read-only vs. scoped-write guarantees."""

    def __init__(
        self,
        root: Path,
        *,
        phase: str,
        process_id: str = "proc_grant_view",
        node_id: str | None = None,
        custody_class: str = "owner_private",
        writable_scopes: Iterable[str] | None = None,
        event_sink: Callable[[GrantViewViolationEvent], Any] | None = None,
        trace_id: str | None = None,
        parent_span_id: str | None = None,
    ) -> None:
        if not isinstance(phase, str) or not phase.strip():
            raise ValueError("phase must be a non-empty string")
        if custody_class not in _ALLOWED_CUSTODY_CLASSES:
            raise ValueError(f"unsupported custody_class: {custody_class!r}")
        if not isinstance(process_id, str) or not process_id.strip():
            raise ValueError("process_id must be a non-empty string")

        self.root = root.resolve()
        self.phase = phase.strip().lower()
        self.process_id = process_id
        self.node_id = node_id or f"node_{self.phase}"
        self.custody_class = custody_class
        self._event_sink = event_sink
        self._trace_id = trace_id or _derive_nonzero_hex(f"praxis:{process_id}", 32)
        self._parent_span_id = parent_span_id
        self._counter = 0
        self.violations: list[GrantViewViolationEvent] = []

        # Fail closed: any phase not explicitly write-enabled is strictly read-only.
        self.read_only = self.phase not in WRITE_ENABLED_PHASES
        if self.read_only:
            self.writable_scopes: frozenset[str] = frozenset()
        elif writable_scopes is None:
            self.writable_scopes = frozenset({"."})
        else:
            self.writable_scopes = frozenset(_normalize_scope(s) for s in writable_scopes)

    def _normalize_relative(self, rel_path: str | Path) -> tuple[str, Path]:
        raw = rel_path.as_posix() if isinstance(rel_path, Path) else str(rel_path)
        if not raw or "\x00" in raw:
            raise ValueError("invalid relative path")
        candidate_posix = PurePosixPath(raw)
        if candidate_posix.is_absolute():
            candidate_path = Path(raw).resolve()
            if not candidate_path.is_relative_to(self.root):
                raise ValueError("path outside GrantView root")
            rel = candidate_path.relative_to(self.root).as_posix()
            return rel, candidate_path
        if ".." in candidate_posix.parts:
            raise ValueError("path traversal outside GrantView root")
        resolved = (self.root / candidate_posix).resolve()
        if not resolved.is_relative_to(self.root):
            raise ValueError("symlink escape outside GrantView root")
        rel = resolved.relative_to(self.root).as_posix()
        return rel, resolved

    def _emit_denial(self, *, rel_posix: str, operation: str, reason: str) -> GrantViewDeniedError:
        self._counter += 1
        now_ns = time.time_ns()
        path_sha256 = sha256_hex(f"{operation}:{rel_posix}".encode("utf-8"))
        span_id = _derive_nonzero_hex(
            f"{self._trace_id}:grant_view:{self.node_id}:{self._counter}:{path_sha256}",
            16,
        )
        parent_id = (
            self._parent_span_id
            if self._parent_span_id is not None
            else (self.violations[0].span_id if self.violations else None)
        )
        event = GrantViewViolationEvent(
            trace_id=self._trace_id,
            span_id=span_id,
            name="praxis.grant_view.denied",
            status_code="ERROR",
            status_message=f"403 {reason}",
            timestamp_unix_nano=now_ns,
            process_id=self.process_id,
            node_id=self.node_id,
            phase=self.phase,
            operation=operation,
            path_sha256=path_sha256,
            custody_class=self.custody_class,
            parent_span_id=parent_id,
            http_status=403,
        )
        self.violations.append(event)
        if self._event_sink is not None:
            self._event_sink(event)
        return GrantViewDeniedError(
            phase=self.phase,
            operation=operation,
            path_sha256=path_sha256,
            violation_event=event,
            status_code=403,
            reason=reason,
        )

    def check_write(self, rel_path: str | Path, *, operation: str = "write") -> Path:
        """Verify write permission for ``rel_path``, raising 403 + emitting OTLP event on denial."""
        rel_posix, resolved = self._normalize_relative(rel_path)
        if self.read_only:
            raise self._emit_denial(
                rel_posix=rel_posix,
                operation=operation,
                reason="read_only_phase_violation",
            )
        if not any(_scope_covers(scope, rel_posix) for scope in self.writable_scopes):
            raise self._emit_denial(
                rel_posix=rel_posix,
                operation=operation,
                reason="write_outside_granted_scope",
            )
        return resolved

    def read_bytes(self, rel_path: str | Path) -> bytes:
        _, resolved = self._normalize_relative(rel_path)
        return resolved.read_bytes()

    def read_text(self, rel_path: str | Path, encoding: str = "utf-8") -> str:
        _, resolved = self._normalize_relative(rel_path)
        return resolved.read_text(encoding=encoding)

    def exists(self, rel_path: str | Path) -> bool:
        _, resolved = self._normalize_relative(rel_path)
        return resolved.exists()

    def list_dir(self, rel_path: str | Path = ".") -> tuple[str, ...]:
        _, resolved = self._normalize_relative(rel_path)
        if not resolved.is_dir():
            raise NotADirectoryError(str(rel_path))
        return tuple(sorted(entry.name for entry in resolved.iterdir()))

    def write_bytes(self, rel_path: str | Path, data: bytes) -> Path:
        resolved = self.check_write(rel_path, operation="write")
        resolved.parent.mkdir(parents=True, exist_ok=True)
        resolved.write_bytes(data)
        return resolved

    def write_text(self, rel_path: str | Path, text: str, encoding: str = "utf-8") -> Path:
        resolved = self.check_write(rel_path, operation="write")
        resolved.parent.mkdir(parents=True, exist_ok=True)
        resolved.write_text(text, encoding=encoding)
        return resolved

    def delete(self, rel_path: str | Path) -> None:
        resolved = self.check_write(rel_path, operation="delete")
        resolved.unlink()

    def rename(self, src: str | Path, dst: str | Path) -> Path:
        src_resolved = self.check_write(src, operation="rename")
        dst_resolved = self.check_write(dst, operation="rename")
        dst_resolved.parent.mkdir(parents=True, exist_ok=True)
        src_resolved.rename(dst_resolved)
        return dst_resolved


__all__ = [
    "GrantView",
    "GrantViewDeniedError",
    "GrantViewViolationEvent",
    "READ_ONLY_PHASES",
    "WRITE_ENABLED_PHASES",
]
