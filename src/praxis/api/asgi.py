"""Small ASGI JSON API, compatible with standard ASGI deployment servers."""

import asyncio
import json
from urllib.parse import parse_qs
from collections.abc import AsyncGenerator, Awaitable, Callable
from typing import Any

from praxis.api.auth import Actor, SecurityHooks
from praxis.api.service import APIError, ControlPlane
from praxis.kernel.events import Event
from praxis.storage.protocol import StoredEvent
from praxis.observability.redaction import RedactionPolicy

Receive = Callable[[], Awaitable[dict[str, Any]]]
Send = Callable[[dict[str, Any]], Awaitable[None]]


class Application:
    def __init__(self, service: ControlPlane, security: SecurityHooks = SecurityHooks(),
                 redaction: RedactionPolicy | None = None):
        self.service = service
        self.security = security
        self.redaction = redaction or RedactionPolicy()

    async def __call__(self, scope: dict[str, Any], receive: Receive, send: Send) -> None:
        if scope["type"] == "lifespan":
            while True:
                message = await receive()
                if message["type"] == "lifespan.startup":
                    await send({"type": "lifespan.startup.complete"})
                elif message["type"] == "lifespan.shutdown":
                    await send({"type": "lifespan.shutdown.complete"})
                    return
        if scope["type"] != "http":
            return
        try:
            parts = scope["path"].strip("/").split("/")
            headers = {key.lower(): value for key, value in scope.get("headers", [])}
            action = ("health" if parts == ["v1", "health"] else "submit" if scope["method"] == "POST" and parts == ["v1", "processes"] else
                      "approvals" if parts[:2] == ["v1", "effects"] else "inspect" if len(parts) < 4 else parts[3])
            identity = parts[2] if len(parts) >= 3 and parts[:2] == ["v1", "processes"] else None
            try:
                actor = self.security.authenticate({k.decode(): v.decode() for k, v in headers.items()})
            except Exception:
                actor = None
            if not isinstance(actor, Actor):
                raise APIError(401, "authentication_required")
            try:
                allowed = self.security.authorize(actor, action, identity) is True
            except Exception:
                allowed = False
            if not allowed:
                raise APIError(403, "action_denied")
            if scope["method"] == "GET" and len(parts) == 4 and parts[:2] == ["v1", "processes"] and parts[3] == "events":
                headers = {key.lower(): value for key, value in scope.get("headers", [])}
                query = parse_qs(scope.get("query_string", b"").decode())
                after = int(query.get("after", [headers.get(b"last-event-id", b"0").decode()])[0])
                tree = query.get("tree", ["false"])[0] == "true"
                self.service.events(parts[2], tree=tree, after=after)
                await self.stream_response(parts[2], tree, after, receive, send)
                return
            if scope["method"] == "GET" and parts == ["v1", "effects", "events"]:
                query = parse_qs(scope.get("query_string", b"").decode())
                after = int(query.get("after", [headers.get(b"last-event-id", b"0").decode()])[0])
                self.service.effect_events(actor.identity, after)  # validates before the stream opens
                await self.stream_events(self.service.stream_effects(actor.identity, after), receive, send)
                return
            body = bytearray()
            while True:
                message = await receive()
                if message["type"] == "http.disconnect":
                    return
                body.extend(message.get("body", b""))
                if len(body) > 1048576:
                    raise APIError(413, "request_too_large")
                if not message.get("more_body", False):
                    break
            headers = {key.lower(): value for key, value in scope.get("headers", [])}
            data = json.loads(body) if body else {}
            if not isinstance(data, dict):
                raise APIError(422, "object_request_required")
            if "actor" in data and data["actor"] != actor.identity:
                raise APIError(403, "actor_identity_mismatch")
            if len(parts) == 4 and parts[3] in {"approvals", "interventions"} and scope["method"] == "POST":
                data["actor"] = actor.identity
            key = headers.get(b"idempotency-key")
            status, response = await self.route(scope["method"], scope["path"], data,
                                                None if key is None else key.decode(), actor)
            if scope["method"] == "POST":
                audit_id = response.get("process_id", identity)
                if audit_id in self.service.kernel.processes:
                    process = self.service.kernel.processes[audit_id]
                    self.service.kernel.events.append(Event(audit_id, "api.action", {
                        "actor": actor.identity, "action": action,
                        "reason": data.get("reason", "API request"), "attempt_id": process.attempt_id,
                    }, parent_id=process.parent_id))
        except APIError as exc:
            status, response = exc.status, exc.to_dict()
        except (ValueError, TypeError, UnicodeError, RecursionError):
            status, response = 422, APIError(422, "invalid_request").to_dict()
        raw = json.dumps(self.redaction.clean(response), allow_nan=False).encode()
        await send({"type": "http.response.start", "status": status,
                    "headers": [(b"content-type", b"application/json"), (b"content-length", str(len(raw)).encode())]})
        await send({"type": "http.response.body", "body": raw})

    async def route(self, method: str, path: str, data: dict[str, Any], key: str | None, actor: Actor) -> tuple[int, dict[str, Any]]:
        if method == "GET" and path == "/v1/health":
            return 200, self.service.health.snapshot()
        if method == "POST" and path == "/v1/processes":
            result = self.service.submit(data, key, actor=actor.identity)
            return (200 if result["duplicate"] else 202), result
        parts = path.strip("/").split("/")
        if method == "GET" and parts == ["v1", "effects", "pending"]:
            return 200, self.service.pending_effects(actor.identity)
        if method == "POST" and len(parts) == 4 and parts[:2] == ["v1", "effects"] and parts[3] == "decision":
            return await self.service.decide_effect(parts[2], data, actor.identity)
        if method == "POST" and len(parts) == 4 and parts[:2] == ["v1", "processes"] and parts[3] == "control":
            return 200, await self.service.control(parts[2], data)
        if len(parts) == 4 and parts[:2] == ["v1", "processes"]:
            if parts[3] == "approvals":
                if method == "GET":
                    return 200, self.service.pending_approvals(parts[2], actor.identity)
                if method == "POST":
                    return 200, self.service.resolve_approval(parts[2], data)
            if parts[3] == "interventions" and method == "POST":
                return 200, await self.service.intervene(parts[2], data)
        if method == "POST" and parts[:2] == ["v1", "processes"] and parts[3:] == ["plan", "materialize"] \
                and len(parts) == 5:
            return 200, await self.service.materialize_plan(parts[2], actor.identity)
        if method == "POST" and len(parts) == 6 and parts[:2] == ["v1", "processes"] and parts[3] == "effects":
            return await self.service.effect_operation(parts[2], parts[4], parts[5], data)
        if method == "GET" and len(parts) in (3, 4) and parts[:2] == ["v1", "processes"]:
            if len(parts) == 3:
                return 200, self.service.inspect(parts[2])
            if parts[3] == "tree":
                return 200, self.service.inspect_tree(parts[2])
        raise APIError(404, "route_not_found")

    async def stream_response(self, process_id: str, tree: bool, after: int,
                              receive: Receive, send: Send) -> None:
        await self.stream_events(self.service.stream(process_id, tree=tree, after=after), receive, send)

    async def stream_events(self, iterator: AsyncGenerator[StoredEvent, None], receive: Receive, send: Send) -> None:
        await send({"type": "http.response.start", "status": 200,
                    "headers": [(b"content-type", b"text/event-stream"), (b"cache-control", b"no-cache")]})
        async def disconnected() -> None:
            while (await receive())["type"] != "http.disconnect":
                pass
        disconnect = asyncio.create_task(disconnected())
        pending: asyncio.Future[StoredEvent] | None = None
        try:
            while True:
                pending = asyncio.ensure_future(anext(iterator))
                done, _ = await asyncio.wait({pending, disconnect}, return_when=asyncio.FIRST_COMPLETED)
                if disconnect in done:
                    break
                try:
                    entry = pending.result()
                except StopAsyncIteration:
                    break
                data = json.dumps(self.redaction.clean({"cursor": entry.cursor, "event": json.loads(entry.event.to_json())}))
                await send({"type": "http.response.body", "body": f"id: {entry.cursor}\nevent: praxis\ndata: {data}\n\n".encode(),
                            "more_body": True})
        finally:
            disconnect.cancel()
            if pending is not None:
                pending.cancel()
                await asyncio.gather(pending, return_exceptions=True)
            await asyncio.gather(disconnect, return_exceptions=True)
            await iterator.aclose()
        await send({"type": "http.response.body", "body": b"", "more_body": False})
