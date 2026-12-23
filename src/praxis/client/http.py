import asyncio
from collections.abc import AsyncIterator, Generator
import json
import ssl
from typing import Any
from urllib.error import HTTPError, URLError
from urllib.request import BaseHandler, HTTPSHandler, Request, build_opener

from praxis.client import ClientAPIError, Response
from praxis.kernel.parsing import load_object
from praxis.transport.http import HTTPTransport, NoRedirect, TransportError


class _SSEFrames:
    def __init__(self, limit: int):
        self._limit = limit
        self._lines: list[str] = []
        self._used = 0

    def push(self, chunk: bytes) -> dict[str, Any] | None:
        self._used += len(chunk)
        if self._used > self._limit:
            raise TransportError("event_too_large")
        stripped = chunk.decode("utf-8").rstrip("\r\n")
        if stripped:
            if stripped.startswith("data:"):
                self._lines.append(stripped[5:].lstrip(" "))
            return None
        doc = load_object("\n".join(self._lines)) if self._lines else None
        self._lines.clear()
        self._used = 0
        return doc

    def eof(self) -> None:
        if self._lines:
            raise TransportError("truncated_event_stream")


class ClientHTTPTransport:
    def __init__(
        self,
        base_url: str,
        *,
        headers: dict[str, str] | None = None,
        timeout: float = 15,
        max_bytes: int = 1048576,
        ssl_context: ssl.SSLContext | None = None,
    ):
        cfg = HTTPTransport(base_url, headers=headers, timeout=timeout, max_bytes=max_bytes, ssl_context=ssl_context)
        self.base_url = cfg.base_url
        self.headers = cfg.headers
        self.timeout = cfg.timeout
        self.max_bytes = cfg.max_bytes
        self.ssl_context = cfg.ssl_context

    def _open_conn(
        self,
        method: str,
        path: str,
        body: dict[str, Any] | None,
        extra: dict[str, str] | None,
    ) -> Any:
        if not isinstance(path, str) or not path.startswith("/") or path.startswith("//"):
            raise TransportError("invalid_transport_path")
        payload = None if body is None else json.dumps(body, allow_nan=False).encode("utf-8")
        hdrs = {**self.headers, "Content-Type": "application/json", **(extra or {})}
        req = Request(f"{self.base_url}{path}", data=payload, headers=hdrs, method=method)
        handlers: list[BaseHandler] = [NoRedirect()]
        if self.ssl_context is not None:
            handlers.append(HTTPSHandler(context=self.ssl_context))
        try:
            return build_opener(*handlers).open(req, timeout=self.timeout)
        except HTTPError as err:
            return err
        except (URLError, TimeoutError, OSError, ssl.SSLError):
            raise TransportError("transport_unavailable") from None

    def _fetch_json(
        self,
        method: str,
        path: str,
        body: dict[str, Any] | None,
        headers: dict[str, str] | None,
    ) -> Response:
        try:
            with self._open_conn(method, path, body, headers) as conn:
                payload = conn.read(self.max_bytes + 1)
                if len(payload) > self.max_bytes:
                    raise TransportError("response_too_large")
                return Response(conn.status, load_object(payload.decode("utf-8")))
        except (TransportError, ClientAPIError):
            raise
        except (ValueError, UnicodeError):
            raise TransportError("invalid_response") from None
        except (TimeoutError, OSError):
            raise TransportError("transport_unavailable") from None

    async def request(
        self,
        method: str,
        path: str,
        body: dict[str, Any] | None = None,
        headers: dict[str, str] | None = None,
    ) -> Response:
        return await asyncio.to_thread(self._fetch_json, method, path, body, headers)

    async def stream(self, path: str) -> AsyncIterator[dict[str, Any]]:
        source = read_events(self, path)
        try:
            while (item := await asyncio.to_thread(next, source, None)) is not None:
                yield item
        finally:
            source.close()


def read_events(transport: ClientHTTPTransport, path: str) -> Generator[dict[str, Any], None, None]:
    conn = transport._open_conn("GET", path, None, {"Accept": "text/event-stream"})
    try:
        if conn.status >= 400:
            raise ClientAPIError(conn.status, "event_stream_rejected")
        ctype = (conn.headers or {}).get("Content-Type", "")
        if not ctype.startswith("text/event-stream"):
            raise TransportError("invalid_event_stream")
        parser = _SSEFrames(transport.max_bytes)
        while chunk := conn.readline(transport.max_bytes + 1):
            event_doc = parser.push(chunk)
            if event_doc is not None:
                yield event_doc
        parser.eof()
    except (TransportError, ClientAPIError):
        raise
    except (ValueError, UnicodeError):
        raise TransportError("invalid_event_stream") from None
    except (TimeoutError, OSError):
        raise TransportError("transport_unavailable") from None
    finally:
        conn.close()
