"""Minimal in-process ASGI caller for acceptance checks."""

import json
from typing import Any


async def call(
    app: Any, method: str, path: str, token: str,
    data: dict[str, Any] | None = None, headers: tuple[tuple[bytes, bytes], ...] = (),
) -> tuple[int, dict[str, Any]]:
    sent: list[dict[str, Any]] = []

    async def receive() -> dict[str, Any]:
        return {"type": "http.request", "body": json.dumps(data or {}).encode()}

    async def send(msg: dict[str, Any]) -> None:
        sent.append(msg)

    raw = [(b"authorization", b"Bearer " + token.encode()), *headers]
    await app({"type": "http", "method": method, "path": path, "headers": raw}, receive, send)
    return sent[0]["status"], json.loads(sent[1]["body"])
