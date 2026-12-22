"""W3C trace context and spans for the HTTP edges, with a small OTLP exporter. Standard library only.

This is telemetry about requests, and separate from ``tracing.TraceContext``, which is derived from
process IDs, journaled and checked. Nothing here is ever written to the journal, a spec, a dispatch or
a digest: the context lives in a ``ContextVar``, which asyncio tasks and ``to_thread`` inherit, and
travels between services only as the ``traceparent`` header. Work that a restart queued again therefore
starts without its caller's trace.

A span has a method, a route pattern, a peer and a status code. Never a query string, a body, a header
or an identifier.

Spans are exported only when ``OTEL_EXPORTER_OTLP_ENDPOINT`` is set (OTLP/HTTP with JSON, to
``<endpoint>/v1/traces``), by a thread of its own. A full queue or a collector that is down loses spans
and nothing else.
"""

import atexit
from collections.abc import Awaitable, Callable, Iterator, Mapping
from contextlib import contextmanager
from contextvars import ContextVar
from dataclasses import dataclass, field
import json
import logging
import os
import queue
import re
import secrets
import threading
import time
from typing import Any
from urllib.request import ProxyHandler, Request, build_opener

logger = logging.getLogger("praxis.spans")
_HEADER = re.compile(r"([0-9a-f]{2})-([0-9a-f]{32})-([0-9a-f]{16})-([0-9a-f]{2})")
SERVER, CLIENT = 2, 3
QUEUE_SIZE, BATCH_SIZE, BATCH_SECONDS, EXPORT_TIMEOUT = 2048, 256, 2.0, 5.0


@dataclass(frozen=True)
class SpanContext:
    trace_id: str
    span_id: str
    sampled: bool = True

    @property
    def traceparent(self) -> str:
        return f"00-{self.trace_id}-{self.span_id}-{int(self.sampled):02x}"


def parse_traceparent(values: list[bytes]) -> SpanContext | None:
    """The caller's context, or None for anything but exactly one well-formed version 00 header."""
    if len(values) != 1 or len(values[0]) != 55:
        return None
    match = _HEADER.fullmatch(values[0].decode("latin-1"))
    if match is None or match[1] != "00" or not int(match[2], 16) or not int(match[3], 16):
        return None
    return SpanContext(match[2], match[3], bool(int(match[4], 16) & 1))


@dataclass
class Span:
    name: str
    kind: int
    context: SpanContext
    parent_id: str | None
    attributes: dict[str, str | int] = field(default_factory=dict)
    error: bool = False
    started: int = field(default_factory=time.time_ns)
    ended: int = 0

    def to_otlp(self) -> dict[str, Any]:
        return {
            "traceId": self.context.trace_id, "spanId": self.context.span_id,
            **({} if self.parent_id is None else {"parentSpanId": self.parent_id}),
            "name": self.name, "kind": self.kind,
            "startTimeUnixNano": str(self.started), "endTimeUnixNano": str(self.ended),
            "attributes": [
                {"key": key, "value": {"intValue": str(value)} if isinstance(value, int) else {"stringValue": value}}
                for key, value in self.attributes.items()
            ],
            "status": {"code": 2} if self.error else {},
        }


class Exporter:
    def __init__(self, endpoint: str, service: str):
        self.url = endpoint.rstrip("/") + "/v1/traces"
        self.service = service
        self.queue: queue.Queue[Span] = queue.Queue(QUEUE_SIZE)
        self.stopping = threading.Event()
        self.failing = False
        self.opener = build_opener(ProxyHandler({}))
        self.thread = threading.Thread(target=self._run, name="spans", daemon=True)
        self.thread.start()
        atexit.register(self.close)

    def add(self, span: Span) -> None:
        try:
            self.queue.put_nowait(span)
        except queue.Full:
            pass

    def close(self) -> None:
        """Send what is queued, for at most one export timeout."""
        self.stopping.set()
        self.thread.join(EXPORT_TIMEOUT)

    def _batch(self) -> list[Span]:
        spans: list[Span] = []
        until = time.monotonic() + BATCH_SECONDS
        while len(spans) < BATCH_SIZE:
            left = 0.0 if self.stopping.is_set() else until - time.monotonic()
            try:
                spans.append(self.queue.get(timeout=min(left, 0.2)) if left > 0 else self.queue.get_nowait())
            except queue.Empty:
                if left <= 0:
                    break
        return spans

    def _run(self) -> None:
        while True:
            spans = self._batch()
            if spans:
                self._send(spans)
            elif self.stopping.is_set():
                return

    def _send(self, spans: list[Span]) -> None:
        body = {"resourceSpans": [{
            "resource": {"attributes": [{"key": "service.name", "value": {"stringValue": self.service}}]},
            "scopeSpans": [{"scope": {"name": "praxis.spans"}, "spans": [span.to_otlp() for span in spans]}],
        }]}
        try:
            request = Request(self.url, json.dumps(body).encode(), {"Content-Type": "application/json"}, method="POST")
            with self.opener.open(request, timeout=EXPORT_TIMEOUT) as response:
                response.read(65536)
            self.failing = False
        except Exception as exc:
            if not self.failing:
                logger.warning("spans are being dropped, the collector does not take them: %s", type(exc).__name__)
            self.failing = True


_current: ContextVar[SpanContext | None] = ContextVar("praxis_span", default=None)
_exporter: Exporter | None = None


def configure(service: str, environ: Mapping[str, str] = os.environ) -> None:
    """Export from now on, if the environment names a collector. Called once by a serving process."""
    global _exporter
    endpoint = environ.get("OTEL_EXPORTER_OTLP_ENDPOINT", "").strip()
    if endpoint and _exporter is None:
        if not endpoint.startswith(("http://", "https://")):
            logger.warning("OTEL_EXPORTER_OTLP_ENDPOINT is not an http(s) address; no spans are exported")
            return
        _exporter = Exporter(endpoint, environ.get("OTEL_SERVICE_NAME", "").strip() or service)


def current() -> SpanContext | None:
    return _current.get()


@contextmanager
def _span(name: str, kind: int, parent: SpanContext | None, attributes: dict[str, str | int]) -> Iterator[Span]:
    context = SpanContext(
        parent.trace_id if parent else secrets.token_hex(16), secrets.token_hex(8), parent.sampled if parent else True)
    span = Span(name, kind, context, parent.span_id if parent else None, attributes)
    token = _current.set(context)
    try:
        yield span
    except BaseException:
        span.error = True
        raise
    finally:
        _current.reset(token)
        span.ended = time.time_ns()
        if _exporter is not None and context.sampled:
            _exporter.add(span)


@contextmanager
def client_span(method: str, host: str, port: int | None = None) -> Iterator[Span | None]:
    """One outgoing call. Without a request to belong to there is no span, and nothing to forward."""
    parent = _current.get()
    if parent is None:
        yield None
        return
    peer: dict[str, str | int] = {"http.request.method": method, "server.address": host}
    if port is not None:
        peer["server.port"] = port
    with _span(method, CLIENT, parent, peer) as span:
        yield span


def finish(span: Span | None, status: int) -> None:
    if span is not None:
        span.attributes["http.response.status_code"] = status
        span.error = status >= (500 if span.kind == SERVER else 400)


@contextmanager
def untraced() -> Iterator[None]:
    """For calls that repeat until something happens, such as polling."""
    token = _current.set(None)
    try:
        yield
    finally:
        _current.reset(token)


App = Callable[[dict[str, Any], Any, Any], Awaitable[None]]


class ServerSpans:
    """ASGI middleware: one server span per request, a child of the caller's when it sent a valid header.

    ``route`` turns a finished request's scope into a pattern without identifiers. Paths in ``quiet``
    (probes, scrapes, heartbeats) get a span only when the caller is tracing.
    """

    def __init__(self, app: App, route: Callable[[dict[str, Any]], str], quiet: frozenset[str] = frozenset()):
        self.app, self.route, self.quiet = app, route, quiet

    async def __call__(self, scope: dict[str, Any], receive: Any, send: Any) -> None:
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return
        parent = parse_traceparent([v for k, v in scope.get("headers", []) if k.lower() == b"traceparent"])
        if parent is None and scope.get("path") in self.quiet:
            await self.app(scope, receive, send)
            return
        method = scope["method"] if scope["method"] in _METHODS else "_OTHER"
        with _span(method, SERVER, parent, {"http.request.method": method}) as span:
            async def noting(message: dict[str, Any]) -> None:
                if message["type"] == "http.response.start":
                    finish(span, message["status"])
                await send(message)
            try:
                await self.app(scope, receive, noting)
            finally:
                route = self.route(scope)
                span.name = f"{method} {route}"
                span.attributes["http.route"] = route


_METHODS = frozenset({"GET", "HEAD", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"})


def pattern(words: frozenset[str]) -> Callable[[dict[str, Any]], str]:
    """A route function for fixed APIs: every path segment that is not a known word becomes ``{id}``."""
    def route(scope: dict[str, Any]) -> str:
        segments = str(scope.get("path", "")).strip("/").split("/")[:8]
        return "/" + "/".join(s if s in words else "{id}" for s in segments if s)
    return route
