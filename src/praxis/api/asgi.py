import asyncio
from collections.abc import AsyncGenerator, Awaitable, Callable
import json
from typing import Any
from urllib.parse import parse_qs

from praxis.api.auth import Actor, SecurityHooks
from praxis.api.service import APIError, ControlPlane
from praxis.kernel.events import Event
from praxis.kernel.parsing import load_value
from praxis.observability.redaction import RedactionPolicy
from praxis.storage.protocol import StoredEvent

Receive = Callable[[], Awaitable[dict[str, Any]]]
Send = Callable[[dict[str, Any]], Awaitable[None]]


def _classify(method: str, segs: list[str]) -> tuple[str, str | None]:
    pid = segs[2] if len(segs) >= 3 and segs[:2] == ["v1", "processes"] else None
    if segs == ["v1", "health"]:
        return "health", pid
    if method == "POST" and segs == ["v1", "processes"]:
        return "submit", pid
    if segs == ["v1", "gates"] or (segs[:2] == ["v1", "graphs"] and segs[3:4] == ["gates"]):
        return "gates", pid
    if segs[:2] == ["v1", "graphs"]:
        return ("submit" if method == "POST" else "graph"), pid
    if segs == ["v1", "events"] and method == "POST":
        return "submit", pid
    if segs[:2] in (["v1", "workflows"], ["v1", "triggers"]):
        return ("workflows" if method == "GET" else "submit"), pid
    if segs in (["v1", "events"], ["v1", "receipt-key"], ["v1", "quota"]):
        return segs[1], pid
    if segs[:2] == ["v1", "effects"]:
        return "approvals", pid
    return ("inspect" if len(segs) < 4 else segs[3]), pid


def _stream_params(scope: dict[str, Any], headers: dict[bytes, bytes]) -> tuple[int, dict[str, list[str]]]:
    query = parse_qs(scope.get("query_string", b"").decode())
    return int(query.get("after", [headers.get(b"last-event-id", b"0").decode()])[0]), query


_MAX_REASON = 1000
# Closed request schemas: an unknown field is an error, never silently ignored.
_ROUTE_FIELDS: dict[str, frozenset[str]] = {
    "control": frozenset({"operation", "attempt_id", "signal", "policy", "retry", "mode", "reason"}),
    "approvals": frozenset({"effect_id", "version", "approved", "attempt_id", "actor", "reason"}),
    "interventions": frozenset({"kind", "content", "actor", "reason", "attempt_id"}),
    "materialize": frozenset({"reason"}),
    "effect_operation": frozenset({"attempt_id", "version", "reason"}),
    "decision": frozenset({"envelope", "reason"}),
    "gate": frozenset({"approved", "digest", "reason"}),
    "event": frozenset({"envelope"}),
    "workflow": frozenset({"source", "digest"}),
    "workflow_run": frozenset({"digest", "inputs"}),
}


def _route_schema(method: str, segs: list[str]) -> str | None:
    if method != "POST":
        return None
    if len(segs) == 4 and segs[:2] == ["v1", "processes"] and segs[3] in ("control", "approvals", "interventions"):
        return segs[3]
    if len(segs) == 5 and segs[:2] == ["v1", "processes"] and segs[3:] == ["plan", "materialize"]:
        return "materialize"
    if len(segs) == 6 and segs[:2] == ["v1", "processes"] and segs[3] == "effects":
        return "effect_operation"
    if len(segs) == 4 and segs[:2] == ["v1", "effects"] and segs[3] == "decision":
        return "decision"
    if len(segs) == 5 and segs[:2] == ["v1", "graphs"] and segs[3] == "gates":
        return "gate"
    if segs == ["v1", "events"]:
        return "event"
    if segs == ["v1", "workflows"]:
        return "workflow"
    if len(segs) == 5 and segs[:2] == ["v1", "workflows"] and segs[4] == "runs":
        return "workflow_run"
    return None


def validate_request(method: str, segs: list[str], data: dict[str, Any]) -> None:
    """Reject unknown fields and malformed reasons before any handler can mutate state."""
    schema = _route_schema(method, segs)
    if schema is not None:
        unknown = set(data) - _ROUTE_FIELDS[schema]
        if unknown:
            raise APIError(422, "unknown_request_field", {"fields": sorted(unknown)})
    if "reason" in data:
        reason = data["reason"]
        if not isinstance(reason, str) or not reason.strip() or len(reason) > _MAX_REASON or "\x00" in reason:
            raise APIError(422, "invalid_reason")


def parse_json_object(raw: bytes) -> dict[str, Any]:
    """Strict JSON: no duplicate keys, no NaN/Infinity, bounded nesting."""
    try:
        parsed = load_value(raw.decode("utf-8"))
    except (UnicodeError, ValueError):
        raise APIError(422, "invalid_request") from None
    if not isinstance(parsed, dict):
        raise APIError(422, "object_request_required")
    return parsed


async def _read_json(receive: Receive) -> dict[str, Any] | None:
    buf = bytearray()
    while True:
        msg = await receive()
        if msg["type"] == "http.disconnect":
            return None
        buf.extend(msg.get("body", b""))
        if len(buf) > 1024 * 1024:
            raise APIError(413, "request_too_large")
        if not msg.get("more_body", False):
            break
    return parse_json_object(bytes(buf)) if buf else {}


class Application:
    def __init__(self, service: ControlPlane, security: SecurityHooks = SecurityHooks(), redaction: RedactionPolicy | None = None):
        self.service, self.security = service, security
        self.redaction = redaction if redaction is not None else RedactionPolicy()

    def _authorize(self, headers: dict[bytes, bytes], action: str, identity: str | None) -> Actor:
        try:
            actor = self.security.authenticate({k.decode(): v.decode() for k, v in headers.items()})
        except Exception:
            actor = None
        if not isinstance(actor, Actor):
            raise APIError(401, "authentication_required")
        try:
            permitted = self.security.authorize(actor, action, identity) is True
        except Exception:
            permitted = False
        if not permitted:
            raise APIError(403, "action_denied")
        return actor

    def _audit(self, actor: Actor, action: str, identity: str | None, data: dict[str, Any], resp: dict[str, Any]) -> None:
        audit_id = resp.get("process_id", identity)
        if not isinstance(audit_id, str) or (proc := self.service.kernel.processes.get(audit_id)) is None:
            return
        self.service.kernel.events.append(Event(
            audit_id, "api.action",
            {"actor": actor.identity, "action": action, "reason": data.get("reason", "API request"), "attempt_id": proc.attempt_id},
            parent_id=proc.parent_id,
        ))

    async def __call__(self, scope: dict[str, Any], receive: Receive, send: Send) -> None:
        if scope["type"] == "lifespan":
            while True:
                kind = (await receive())["type"]
                if kind == "lifespan.startup":
                    await send({"type": "lifespan.startup.complete"})
                elif kind == "lifespan.shutdown":
                    await send({"type": "lifespan.shutdown.complete"})
                    return
        if scope["type"] != "http":
            return
        try:
            method, path = scope["method"], scope["path"]
            segs = path.strip("/").split("/")
            headers = {k.lower(): v for k, v in scope.get("headers", [])}
            action, identity = _classify(method, segs)
            actor = self._authorize(headers, action, identity)
            if method == "GET" and len(segs) == 4 and segs[:2] == ["v1", "processes"] and segs[3] == "events":
                after, query = _stream_params(scope, headers)
                tree = query.get("tree", ["false"])[0] == "true"
                self.service.events(segs[2], tree=tree, after=after)
                await self.stream_response(segs[2], tree, after, receive, send)
                return
            if method == "GET" and segs == ["v1", "effects", "events"]:
                after, _ = _stream_params(scope, headers)
                self.service.effect_events(actor.identity, after)
                await self.stream_events(self.service.stream_effects(actor.identity, after), receive, send)
                return
            if method == "GET" and segs == ["v1", "events"]:
                after, _ = _stream_params(scope, headers)
                self.service.all_events(actor.identity, after)
                await self.stream_events(self.service.stream_all(actor.identity, after), receive, send)
                return
            data = await _read_json(receive)
            if data is None:
                return
            validate_request(method, segs, data)
            if "actor" in data and data["actor"] != actor.identity:
                raise APIError(403, "actor_identity_mismatch")
            if method == "POST" and len(segs) == 4 and segs[3] in ("approvals", "interventions"):
                data["actor"] = actor.identity
            raw_key = headers.get(b"idempotency-key")
            status, resp = await self.route(method, path, data, None if raw_key is None else raw_key.decode(), actor)
            if method == "POST":
                self._audit(actor, action, identity, data, resp)
        except APIError as exc:
            status, resp = exc.status, exc.to_dict()
        except (ValueError, TypeError, UnicodeError, RecursionError):
            status, resp = 422, APIError(422, "invalid_request").to_dict()
        payload = json.dumps(self.redaction.clean(resp), allow_nan=False).encode()
        await send({"type": "http.response.start", "status": status, "headers": [
            (b"content-type", b"application/json"), (b"content-length", str(len(payload)).encode()),
        ]})
        await send({"type": "http.response.body", "body": payload})

    async def route(self, method: str, path: str, data: dict[str, Any], key: str | None, actor: Actor) -> tuple[int, dict[str, Any]]:
        match (method, path.strip("/").split("/")):
            case ("GET", ["v1", "health"]):
                return 200, self.service.health.snapshot()
            case ("POST", ["v1", "processes"]):
                res = self.service.submit(data, key, actor=actor.identity)
                return (200 if res["duplicate"] else 202), res
            case ("POST", ["v1", "graphs"]):
                res = await self.service.submit_graph(data, key, actor.identity)
                return (200 if res["duplicate"] else 202), res
            case ("GET", ["v1", "graphs", graph_id]):
                return 200, self.service.inspect_graph(graph_id, actor.identity)
            case ("GET", ["v1", "workflows"]):
                return 200, self.service.list_workflows(actor.identity)
            case ("POST", ["v1", "workflows"]):
                res = self.service.install_workflow(data, actor.identity)
                return (200 if res["duplicate"] else 201), res
            case ("GET", ["v1", "workflows", name, version]):
                return 200, self.service.inspect_workflow(name, version, actor.identity)
            case ("DELETE", ["v1", "workflows", name, version]):
                return 200, self.service.remove_workflow(name, version, actor.identity)
            case ("POST", ["v1", "workflows", name, version, "runs"]):
                res = await self.service.run_workflow(name, version, data, key, actor.identity)
                return (200 if res["duplicate"] else 202), res
            case (_, ["v1", "triggers", *rest]):
                return await self.service.triggers_call(method, rest, data, actor)
            case ("POST", ["v1", "events"]):
                res = await self.service.receive_event(data, actor)
                return (200 if res["duplicate"] else 202), res
            case ("GET", ["v1", "gates"]):
                return 200, self.service.gates(actor.identity)
            case ("POST", ["v1", "graphs", graph_id, "gates", node]):
                return 200, await self.service.decide_gate(graph_id, node, data, actor.identity)
            case ("GET", ["v1", "quota"]):
                return 200, self.service.quota_status(actor.identity)
            case ("GET", ["v1", "receipt-key"]):
                return 200, self.service.receipt_key()
            case ("GET", ["v1", "processes", pid, "receipt"]):
                return 200, self.service.receipt(pid)
            case ("GET", ["v1", "effects", "pending"]):
                return 200, self.service.pending_effects(actor.identity)
            case ("POST", ["v1", "effects", effect_id, "decision"]):
                return await self.service.decide_effect(effect_id, data, actor.identity)
            case ("GET", ["v1", "processes", pid]):
                return 200, self.service.inspect(pid)
            case ("GET", ["v1", "processes", pid, "tree"]):
                return 200, self.service.inspect_tree(pid)
            case ("GET", ["v1", "processes", pid, "approvals"]):
                return 200, self.service.pending_approvals(pid, actor.identity)
            case ("POST", ["v1", "processes", pid, "control"]):
                return 200, await self.service.control(pid, data)
            case ("POST", ["v1", "processes", pid, "approvals"]):
                return 200, self.service.resolve_approval(pid, data)
            case ("POST", ["v1", "processes", pid, "interventions"]):
                return 200, await self.service.intervene(pid, data)
            case ("POST", ["v1", "processes", pid, "plan", "materialize"]):
                return 200, await self.service.materialize_plan(pid, actor.identity)
            case ("POST", ["v1", "processes", pid, "effects", effect_id, op]):
                return await self.service.effect_operation(pid, effect_id, op, data, actor.identity)
            case _:
                raise APIError(404, "route_not_found")

    async def stream_response(self, process_id: str, tree: bool, after: int, receive: Receive, send: Send) -> None:
        await self.stream_events(self.service.stream(process_id, tree=tree, after=after), receive, send)

    async def stream_events(self, iterator: AsyncGenerator[StoredEvent, None], receive: Receive, send: Send) -> None:
        await send({"type": "http.response.start", "status": 200, "headers": [
            (b"content-type", b"text/event-stream"), (b"cache-control", b"no-cache"),
        ]})

        async def wait_disconnect() -> None:
            while (await receive())["type"] != "http.disconnect":
                pass

        disc = asyncio.create_task(wait_disconnect())
        nxt: asyncio.Future[StoredEvent] | None = None
        try:
            while True:
                nxt = asyncio.ensure_future(anext(iterator))
                done, _ = await asyncio.wait({nxt, disc}, return_when=asyncio.FIRST_COMPLETED)
                if disc in done:
                    break
                try:
                    entry = nxt.result()
                except StopAsyncIteration:
                    break
                nxt = None
                cleaned = self.redaction.clean({"cursor": entry.cursor, "event": json.loads(entry.event.to_json())})
                chunk = f"id: {entry.cursor}\nevent: praxis\ndata: {json.dumps(cleaned)}\n\n".encode()
                await send({"type": "http.response.body", "body": chunk, "more_body": True})
        finally:
            tasks: list[asyncio.Future[Any]] = [disc] + ([nxt] if nxt is not None else [])
            for t in tasks:
                t.cancel()
            await asyncio.gather(*tasks, return_exceptions=True)
            await iterator.aclose()
        await send({"type": "http.response.body", "body": b"", "more_body": False})
