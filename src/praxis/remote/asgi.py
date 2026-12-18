import json
from typing import Any, Protocol

from praxis.api.asgi import Receive, Send
from praxis.kernel.parsing import load_value
from praxis.remote.workers import WorkerError

_MAX_BODY = 16 * 1024 * 1024


class WorkerRPC(Protocol):
    async def rpc(self, data: dict[str, Any], credential: str) -> dict[str, Any]: ...


class WorkerApplication:
    def __init__(self, node: WorkerRPC):
        self.node = node

    async def __call__(self, scope: dict[str, Any], receive: Receive, send: Send) -> None:
        if scope["type"] != "http":
            return
        try:
            if scope["method"] != "POST" or scope["path"] != "/v1/worker":
                raise WorkerError("worker_route_not_found")
            # Authenticate the header's shape before buffering or parsing up to 16 MiB of body.
            headers = {k.lower(): v for k, v in scope.get("headers", [])}
            try:
                cred = headers.get(b"authorization", b"").decode("ascii")
            except UnicodeError:
                raise WorkerError("worker_unauthorized") from None
            if not cred.startswith("Bearer ") or len(cred) <= len("Bearer ") or not cred[7:].strip():
                raise WorkerError("worker_unauthorized")
            body = bytearray()
            while True:
                msg = await receive()
                if msg["type"] == "http.disconnect":
                    return
                body.extend(msg.get("body", b""))
                if len(body) > _MAX_BODY:
                    raise WorkerError("worker_request_too_large")
                if not msg.get("more_body", False):
                    break
            data = load_value(bytes(body).decode("utf-8"))
            if not isinstance(data, dict):
                raise ValueError("object required")
            response = await self.node.rpc(data, cred)
            status = 200
        except WorkerError as exc:
            status = 403 if "unauthorized" in exc.code else 409
            response = {"error": {"code": exc.code}}
        except (ValueError, TypeError, KeyError, UnicodeError, RecursionError):
            status, response = 422, {"error": {"code": "invalid_worker_request"}}
        raw = json.dumps(response).encode()
        await send({"type": "http.response.start", "status": status, "headers": [(b"content-type", b"application/json")]})
        await send({"type": "http.response.body", "body": raw})
