"""Serves an ASGI app on a loopback port, so tests can use real clients and real processes."""

import asyncio
from contextlib import asynccontextmanager


@asynccontextmanager
async def serving(app, ssl_context=None, host="127.0.0.1", port=0):
    async def handle(reader, writer):
        try:
            head = (await reader.readuntil(b"\r\n\r\n")).decode("latin-1").split("\r\n")
            method, target, _ = head[0].split(" ")
            headers = [(k.strip().lower().encode(), v.strip().encode()) for k, _, v in (line.partition(":") for line in head[1:] if line)]
            body = await reader.readexactly(int(dict(headers).get(b"content-length", b"0")))
            path, _, query = target.partition("?")
            sent = False

            async def receive():
                nonlocal sent
                if not sent:
                    sent = True
                    return {"type": "http.request", "body": body}
                await reader.read(1)
                return {"type": "http.disconnect"}

            async def send(message):
                if message["type"] == "http.response.start":
                    lines = [f"HTTP/1.1 {message['status']} x".encode()]
                    lines += [k + b": " + v for k, v in message.get("headers", [])]
                    writer.write(b"\r\n".join([*lines, b"connection: close", b"", b""]))
                else:
                    writer.write(message.get("body", b""))
                await writer.drain()

            await app({"type": "http", "method": method, "path": path, "query_string": query.encode(), "headers": headers}, receive, send)
        except (OSError, asyncio.IncompleteReadError):
            pass
        finally:
            writer.close()

    server = await asyncio.start_server(handle, host, port, ssl=ssl_context, limit=1 << 20)
    try:
        yield server.sockets[0].getsockname()[1]
    finally:
        server.close()
