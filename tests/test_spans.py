"""W3C trace context at the HTTP edges: what comes in, what goes out, and what must never notice it."""

import asyncio
from http.server import BaseHTTPRequestHandler, HTTPServer
import json
import socket
import threading
import time

import pytest

from praxis.host.app import build_host
from praxis.observability import spans
from praxis.transport.http import HTTPTransport, TransportError

from test_host_effects import MODULO
from test_host_remote import DISPATCH, REGISTRATION, SPEC, ASGIJSON, HostWorker, host_config, types, worker_config

TRACE, CALLER = "4bf92f3577b34da6a3ce929d0e0e4736", "00f067aa0ba902b7"
PARENT = f"00-{TRACE}-{CALLER}-01"


class Collected:
    def __init__(self):
        self.spans = []

    def add(self, span):
        self.spans.append(span)


@pytest.fixture
def collected(monkeypatch):
    found = Collected()
    monkeypatch.setattr(spans, "_exporter", found)
    return found.spans


async def post(app, path, data, headers=(), token=MODULO, method="POST"):
    sent = []

    async def receive():
        return {"type": "http.request", "body": json.dumps(data).encode()}

    async def send(message):
        sent.append(message)
    await app({"type": "http", "method": method, "path": path, "query_string": b"q=private",
               "headers": [(b"authorization", b"Bearer " + token.encode()), (b"x-praxis-on-behalf-of", b"alice"), *headers]},
              receive, send)
    return sent[0]["status"], json.loads(sent[1]["body"])


@pytest.mark.parametrize("header", [
    b"", b"garbage", PARENT.encode()[:-1], PARENT.encode() + b"-extra", b"x" * 100_000, PARENT.upper().encode(),
    b"ff" + PARENT.encode()[2:], b"01" + PARENT.encode()[2:], f"00-{'0' * 32}-{CALLER}-01".encode(), f"00-{TRACE}-{'0' * 16}-01".encode(),
    b"\xff" * 55,
])
def test_a_header_that_is_not_valid_starts_a_new_trace(header):
    assert spans.parse_traceparent([header]) is None


def test_a_valid_header_is_continued_and_two_are_ambiguous():
    assert spans.parse_traceparent([PARENT.encode()]) == spans.SpanContext(TRACE, CALLER, True)
    assert spans.parse_traceparent([PARENT[:-1].encode() + b"0"]).sampled is False
    assert spans.parse_traceparent([PARENT.encode()] * 2) is None and spans.parse_traceparent([]) is None


def test_one_server_span_per_request_with_nothing_private(tmp_path, collected):
    async def go():
        host = build_host(host_config(tmp_path), environ={"PRAXIS_DISPATCH_TOKEN": DISPATCH})
        secret = {"objective": "private objective", "executor": "fake"}
        status, body = await post(host.app, "/v1/processes", secret, [(b"traceparent", PARENT.encode())])
        assert status == 202
        await host.kernel.tasks[body["process_id"]]
        await post(host.app, f"/v1/processes/{body['process_id']}", {}, method="GET")
        await post(host.app, "/v1/private-path/x", {}, [(b"traceparent", b"bad")])
        await post(host.app, "/v1/health", {}, method="GET")                                    # a probe: no span
        host.close()
        return body["process_id"]
    pid = asyncio.run(go())
    first, second, third = collected
    assert (first.name, first.context.trace_id, first.parent_id) == ("POST /v1/processes", TRACE, CALLER)
    assert first.attributes == {"http.request.method": "POST", "http.response.status_code": 202, "http.route": "/v1/processes"}
    assert second.name == "GET /v1/processes/{id}" and second.parent_id is None and second.context.trace_id != TRACE
    assert third.name == "POST /v1/{id}/{id}" and third.context.trace_id not in (TRACE, second.context.trace_id)
    exported = json.dumps([s.to_otlp() for s in collected])
    assert not any(word in exported for word in ("private", "alice", MODULO, pid))


def test_a_remote_dispatch_belongs_to_the_submission_and_polls_do_not_appear(tmp_path, collected):
    seen = []

    async def go():
        holder = {}

        class Transport:          # what HTTPTransport does, over the worker's ASGI app
            async def request(self, method, path, body=None):
                with spans.client_span(method, "worker"):
                    context = spans.current()
                    seen.append((body["operation"], context and context.traceparent))
                return await holder["node"].request(method, path, body)
        host = build_host(host_config(tmp_path), environ={"PRAXIS_DISPATCH_TOKEN": DISPATCH}, remote_transports={"worker-1": Transport()})
        worker = HostWorker(worker_config(tmp_path), {"PRAXIS_WORKER_TOKEN": REGISTRATION}, registry=ASGIJSON(host.app, REGISTRATION))
        await worker.register()
        holder["node"] = ASGIJSON(worker.app(), DISPATCH)
        await worker.heartbeat()
        _, body = await post(host.app, "/v1/processes", SPEC, [(b"traceparent", PARENT.encode())])
        outcome = await asyncio.wait_for(host.remote.tasks[body["process_id"]], 30)
        journal = "".join(e.event.to_json() for e in host.store.read_events())
        await worker.stop()
        host.close()
        return outcome, journal
    outcome, journal = asyncio.run(go())
    assert outcome.status.value == "completed"
    server, client = [s for s in collected if s.context.trace_id == TRACE]
    assert (server.kind, client.kind, client.parent_id) == (spans.SERVER, spans.CLIENT, server.context.span_id)
    assert [parent for operation, parent in seen if operation == "dispatch"] == [client.context.traceparent]
    assert {parent for operation, parent in seen if operation == "poll"} == {None}
    assert TRACE not in journal and client.context.span_id not in journal


def test_a_trace_changes_neither_idempotency_nor_what_is_recorded(tmp_path):
    async def go(directory, headers):
        host = build_host(host_config(tmp_path / directory), environ={"PRAXIS_DISPATCH_TOKEN": DISPATCH})
        spec = {"objective": "same", "executor": "fake"}
        answers = [await post(host.app, "/v1/processes", spec, [(b"idempotency-key", b"k"), *h]) for h in headers]
        pid = answers[0][1]["process_id"]
        await host.kernel.tasks[pid]
        created = next(e.event for e in host.store.read_events(pid) if e.event.type == "process.created")
        recorded = types(host, pid), created.payload, host.kernel.processes[pid].spec.to_json()
        host.close()
        return answers, recorded
    traced = [[(b"traceparent", PARENT.encode())], [(b"traceparent", b"00-" + b"a" * 32 + PARENT.encode()[35:])], []]
    answers, recorded = asyncio.run(go("traced", traced))
    assert [a[1]["duplicate"] for a in answers] == [False, True, True]
    assert recorded == asyncio.run(go("plain", [[], [], []]))[1]


class Recorder(BaseHTTPRequestHandler):
    def do_POST(self):
        body = self.rfile.read(int(self.headers["content-length"]))
        self.server.requests.append((self.path, dict(self.headers), body))
        self.send_response(self.server.status)
        self.end_headers()
        self.wfile.write(b"{}")

    def log_message(self, *args):
        pass


@pytest.fixture
def server():
    httpd = HTTPServer(("127.0.0.1", 0), Recorder)
    httpd.requests, httpd.status = [], 200
    threading.Thread(target=httpd.serve_forever, daemon=True).start()
    yield httpd
    httpd.shutdown()
    httpd.server_close()


def test_the_transport_forwards_its_own_span_and_only_inside_a_request(server, collected):
    transport = HTTPTransport(f"http://127.0.0.1:{server.server_port}")

    async def go():
        await transport.request("POST", "/outside", {})
        with spans._span("GET /x", spans.SERVER, spans.SpanContext(TRACE, CALLER), {}):
            await transport.request("POST", "/inside", {})
            server.status = 503
            with pytest.raises(TransportError):
                await transport.request("POST", "/failing", {})
    asyncio.run(go())
    outside, inside, failing = ({k.lower(): v for k, v in headers.items()} for _, headers, _ in server.requests)
    good, bad, parent = collected
    assert "traceparent" not in outside and outside["user-agent"].startswith("praxis/")
    assert inside["traceparent"] == good.context.traceparent and good.parent_id == parent.context.span_id
    assert good.attributes["http.response.status_code"] == 200 and not good.error
    assert failing["traceparent"] == bad.context.traceparent and bad.error and bad.attributes["http.response.status_code"] == 503


def test_an_unsampled_trace_is_forwarded_but_not_exported(server, collected):
    async def go():
        with spans._span("GET /x", spans.SERVER, spans.SpanContext(TRACE, CALLER, False), {}):
            await HTTPTransport(f"http://127.0.0.1:{server.server_port}").request("POST", "/x", {})
    asyncio.run(go())
    header = {k.lower(): v for k, v in server.requests[0][1].items()}["traceparent"]
    assert header.startswith(f"00-{TRACE}-") and header.endswith("-00") and not collected


def test_the_exporter_speaks_otlp_json(server):
    exporter = spans.Exporter(f"http://127.0.0.1:{server.server_port}/", "praxis")
    span = spans.Span("GET /x", spans.SERVER, spans.SpanContext(TRACE, CALLER), None, {"http.response.status_code": 200}, ended=5)
    exporter.add(span)
    exporter.close()
    (path, headers, body), = server.requests
    resource, = json.loads(body)["resourceSpans"]
    assert path == "/v1/traces" and headers["Content-Type"] == "application/json"
    assert resource["resource"]["attributes"] == [{"key": "service.name", "value": {"stringValue": "praxis"}}]
    sent, = resource["scopeSpans"][0]["spans"]
    assert (sent["traceId"], sent["spanId"], sent["kind"], sent["endTimeUnixNano"]) == (TRACE, CALLER, 2, "5")
    assert sent["attributes"] == [{"key": "http.response.status_code", "value": {"intValue": "200"}}]


def test_a_missing_or_hanging_collector_costs_a_request_nothing(monkeypatch):
    monkeypatch.setattr(spans, "EXPORT_TIMEOUT", 0.3)
    with socket.create_server(("127.0.0.1", 0)) as hanging:          # accepts, never answers
        for port in (1, hanging.getsockname()[1]):
            exporter = spans.Exporter(f"http://127.0.0.1:{port}", "praxis")
            began = time.monotonic()
            for _ in range(spans.QUEUE_SIZE * 2):
                exporter.add(spans.Span("x", spans.SERVER, spans.SpanContext(TRACE, CALLER), None))
            assert time.monotonic() - began < 0.5
            exporter.close()


def test_nothing_is_exported_without_an_endpoint(monkeypatch):
    monkeypatch.setattr(spans, "_exporter", None)
    spans.configure("praxis", {})
    spans.configure("praxis", {"OTEL_EXPORTER_OTLP_ENDPOINT": "alloy:4318"})
    assert spans._exporter is None
