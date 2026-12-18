import asyncio
from collections.abc import Callable
import ssl
from typing import Protocol
from urllib.error import HTTPError, URLError
from urllib.parse import urlsplit
from urllib.request import BaseHandler, HTTPSHandler, Request, build_opener

from praxis._shared import sha256_hex
from praxis.effects import _client_rejection_reason, _keyed_path, _require_abs_path
from praxis.kernel.effect_service import EffectReceipt
from praxis.kernel.effects import Effect, EffectKind
from praxis.transport.http import NoRedirect, TransportError
from praxis.validators.policy import VerificationReport
from praxis.workspaces.local import LocalWorkspaces
from praxis.workspaces.protocol import WorkspaceError


class ArtifactSource(Protocol):
    def read(self, effect: Effect) -> bytes: ...


class ObjectStore(Protocol):
    async def put(self, path: str, content: bytes, media_type: str) -> None: ...
    async def get(self, path: str) -> bytes | None: ...


class SnapshotArtifacts:
    def __init__(self, workspaces: LocalWorkspaces, verification: Callable[[str], VerificationReport | None]):
        self.workspaces = workspaces
        self.verification = verification

    def read(self, effect: Effect) -> bytes:
        snapshot_id, _, rel_path = effect.payload["artifact_ref"].partition(":")
        report = self.verification(effect.process_id)
        if report is None or report.approved is not True or report.snapshot_id != snapshot_id or not rel_path:
            raise PermissionError("artifact_not_verified")
        try:
            snap = self.workspaces.load_snapshot(effect.process_id, snapshot_id)
        except WorkspaceError:
            raise PermissionError("artifact_snapshot_missing") from None

        blob_digest = dict(snap.files).get(rel_path)
        if blob_digest is None:
            raise PermissionError("artifact_not_in_snapshot")
        raw_blob = (self.workspaces.root / "blobs" / blob_digest).read_bytes()
        if sha256_hex(raw_blob) != blob_digest:
            raise PermissionError("artifact_blob_corrupt")

        _, payload_bytes = raw_blob.split(b"\n", 1)
        meta = effect.payload.get("metadata")
        expected_sha = meta.get("sha256") if isinstance(meta, dict) else None
        if sha256_hex(payload_bytes) != expected_sha:
            raise PermissionError("artifact_digest_mismatch")
        return payload_bytes


class HTTPObjectStore:
    def __init__(
        self,
        base_url: str,
        *,
        headers: dict[str, str] | None = None,
        timeout: float = 30,
        max_bytes: int = 104857600,
        ssl_context: ssl.SSLContext | None = None,
    ):
        if not isinstance(base_url, str):
            raise ValueError("invalid object store origin")
        origin = urlsplit(base_url)
        if (
            origin.scheme not in ("http", "https")
            or not origin.hostname
            or origin.username
            or origin.password
            or origin.query
            or origin.fragment
        ):
            raise ValueError("invalid object store origin")
        if ssl_context is not None and origin.scheme != "https":
            raise ValueError("TLS context requires an https origin")
        self.base_url = base_url.rstrip("/")
        self.headers = dict(headers) if headers else {}
        self.timeout = timeout
        self.max_bytes = max_bytes
        self.ssl_context = ssl_context

    async def put(self, path: str, content: bytes, media_type: str) -> None:
        await asyncio.to_thread(self._exchange, "PUT", path, content, media_type)

    async def get(self, path: str) -> bytes | None:
        return await asyncio.to_thread(self._exchange, "GET", path, None, None)

    def _exchange(
        self,
        method: str,
        path: str,
        content: bytes | None,
        media_type: str | None,
    ) -> bytes | None:
        req_headers = dict(self.headers)
        if media_type is not None:
            req_headers["Content-Type"] = media_type
        handlers: list[BaseHandler] = [NoRedirect()]
        if self.ssl_context is not None:
            handlers.append(HTTPSHandler(context=self.ssl_context))
        req = Request(f"{self.base_url}{path}", data=content, headers=req_headers, method=method)
        try:
            with build_opener(*handlers).open(req, timeout=self.timeout) as resp:
                data = resp.read(self.max_bytes + 1)
        except TransportError:
            raise
        except HTTPError as exc:
            status = exc.code
            exc.close()
            if method == "GET" and status == 404:
                return None
            raise TransportError("http_error", status) from None
        except (URLError, TimeoutError, ConnectionError, ssl.SSLError) as exc:
            raise TransportError("transport_unavailable") from exc
        if len(data) > self.max_bytes:
            raise TransportError("response_too_large")
        return bytes(data)


class ArtifactPublishAdapter:
    kind = EffectKind.ARTIFACT_PUBLISH

    def __init__(
        self,
        store: ObjectStore,
        source: ArtifactSource,
        expected: Callable[[str], str | None],
        *,
        prefix: str = "/artifacts",
    ):
        self.store = store
        self.source = source
        self.expected = expected
        self.prefix = _require_abs_path(prefix, "artifact prefix must be absolute").rstrip("/")

    async def apply(self, effect: Effect) -> EffectReceipt:
        try:
            body = self.source.read(effect)
        except PermissionError as exc:
            return EffectReceipt(False, str(exc))
        digest = sha256_hex(body)
        try:
            await self.store.put(
                _keyed_path(self.prefix, effect.idempotency_key),
                body,
                effect.payload["media_type"],
            )
        except TransportError as exc:
            reason = _client_rejection_reason(exc.status)
            if reason is not None:
                return EffectReceipt(False, reason)
            raise
        return EffectReceipt(True, "published", digest)

    async def lookup(self, idempotency_key: str) -> EffectReceipt | None:
        try:
            body = await self.store.get(_keyed_path(self.prefix, idempotency_key))
        except TransportError:
            return None
        if body is None:
            return EffectReceipt(False, "not_published")
        digest = sha256_hex(body)
        if digest != self.expected(idempotency_key):
            return None
        return EffectReceipt(True, "published", digest)
