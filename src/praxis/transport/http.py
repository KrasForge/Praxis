import asyncio
import json
import math
import ssl
from typing import Any, Protocol
from urllib.error import HTTPError, URLError
from urllib.parse import urlsplit
from urllib.request import BaseHandler, HTTPRedirectHandler, HTTPSHandler, Request, build_opener

from praxis import __version__
from praxis.observability.spans import Span, client_span, current, finish


class TransportError(OSError):
    def __init__(self, code: str, status: int | None = None):
        self.code = code
        self.status = status
        super().__init__(code)


class JSONTransport(Protocol):
    async def request(self, method: str, path: str, body: dict[str, Any] | None = None) -> dict[str, Any]: ...


class NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, req: Any, fp: Any, code: int, msg: str, headers: Any, newurl: str) -> None:
        raise TransportError("redirect_rejected", code)


class HTTPTransport:
    def __init__(
        self,
        base_url: str,
        *,
        headers: dict[str, str] | None = None,
        timeout: float = 15,
        max_bytes: int = 1048576,
        ssl_context: ssl.SSLContext | None = None,
    ):
        if not isinstance(base_url, str):
            raise ValueError("invalid transport origin")
        origin = urlsplit(base_url)
        if (
            origin.scheme not in ("http", "https")
            or not origin.hostname
            or origin.username
            or origin.password
            or origin.query
            or origin.fragment
        ):
            raise ValueError("invalid transport origin")
        if (
            isinstance(timeout, bool)
            or not isinstance(timeout, (int, float))
            or not math.isfinite(timeout)
            or timeout <= 0
            or type(max_bytes) is not int
            or max_bytes < 1
        ):
            raise ValueError("positive transport bounds required")
        if ssl_context is not None and origin.scheme != "https":
            raise ValueError("TLS context requires an https origin")
        self.base_url = base_url.rstrip("/")
        self.headers = dict(headers) if headers else {}
        self.timeout = timeout
        self.max_bytes = max_bytes
        # Optional context for custom CA roots and mutual TLS client certificates.
        self.ssl_context = ssl_context

    async def request(self, method: str, path: str, body: dict[str, Any] | None = None) -> dict[str, Any]:
        if not isinstance(path, str) or not path.startswith("/") or path.startswith("//") or urlsplit(path).scheme:
            raise TransportError("invalid_transport_path")
        # to_thread copies the context, so the call belongs to the request that caused it.
        return await asyncio.to_thread(self._traced, method, path, body)

    def _traced(self, method: str, path: str, body: dict[str, Any] | None) -> dict[str, Any]:
        origin = urlsplit(self.base_url)
        with client_span(method, origin.hostname or "", origin.port) as span:
            return self._exchange(method, path, body, span)

    def _exchange(self, method: str, path: str, body: dict[str, Any] | None, span: Span | None = None) -> dict[str, Any]:
        # Without a name of its own this is "Python-urllib", which firewalls (Noesis' too) refuse as a bot.
        req_headers = {"User-Agent": f"praxis/{__version__}", **self.headers, "Content-Type": "application/json", "Accept": "application/json"}
        context = current()
        if context is not None:
            req_headers["traceparent"] = context.traceparent
        handlers: list[BaseHandler] = [NoRedirect()]
        if self.ssl_context is not None:
            handlers.append(HTTPSHandler(context=self.ssl_context))
        opener = build_opener(*handlers)
        try:
            payload = None if body is None else json.dumps(body, allow_nan=False).encode("utf-8")
            req = Request(f"{self.base_url}{path}", data=payload, headers=req_headers, method=method)
            # Keep reading inside the SSL error handler because TLS 1.3 surfaces client-cert rejections on read.
            with opener.open(req, timeout=self.timeout) as resp:
                finish(span, resp.status)
                raw = resp.read(self.max_bytes + 1)
            if len(raw) > self.max_bytes:
                raise TransportError("response_too_large")
            decoded = json.loads(raw)
            if not isinstance(decoded, dict):
                raise ValueError("object response required")
            return decoded
        except TransportError:
            raise
        except HTTPError as exc:
            status = exc.code
            finish(span, status)
            exc.close()
            raise TransportError("http_error", status) from None
        except (URLError, TimeoutError, ConnectionError, ssl.SSLError) as exc:
            raise TransportError("transport_unavailable") from exc
        except (ValueError, UnicodeError):
            raise TransportError("invalid_response") from None
