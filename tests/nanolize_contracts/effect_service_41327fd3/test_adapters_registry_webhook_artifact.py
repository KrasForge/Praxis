"""Behavioral contract tests for effect adapter registry, WebhookMessageAdapter, and artifact adapters."""

import asyncio
import hashlib
import ssl
from dataclasses import replace
from typing import Any

import pytest

from praxis.effects import IRREVERSIBLE, reconcilable, require_reconcilable
from praxis.effects.artifact import ArtifactPublishAdapter, HTTPObjectStore, SnapshotArtifacts
from praxis.effects.git import GitCommitAdapter
from praxis.effects.webhook import WebhookMessageAdapter
from praxis.kernel.authority import Authority
from praxis.kernel.capabilities import Resource
from praxis.kernel.effect_service import EffectReceipt, EffectService
from praxis.kernel.effects import Effect, EffectKind, EffectStatus, artifact_publish, message_send
from praxis.kernel.process import Process
from praxis.kernel.spec import ProcessSpec
from praxis.storage.sqlite import SQLiteStore
from praxis.transport.http import TransportError
from praxis.validators.policy import VerificationReport
from praxis.workspaces.local import LocalWorkspaces


class MemoryTransport:
    def __init__(self, handler: Any):
        self.handler = handler
        self.requests: list[tuple[str, str, dict[str, Any] | None]] = []

    async def request(
        self, method: str, path: str, body: dict[str, Any] | None = None
    ) -> dict[str, Any]:
        self.requests.append((method, path, body))
        return self.handler(method, path, body)


class MemoryObjectStore:
    def __init__(
        self,
        *,
        put_error: Exception | None = None,
        get_error: Exception | None = None,
        lose_after_put: bool = False,
    ):
        self.objects: dict[str, bytes] = {}
        self.puts: list[tuple[str, bytes, str]] = []
        self.gets: list[str] = []
        self.put_error = put_error
        self.get_error = get_error
        self.lose_after_put = lose_after_put

    async def put(self, path: str, content: bytes, media_type: str) -> None:
        self.puts.append((path, content, media_type))
        if self.put_error is not None:
            raise self.put_error
        self.objects[path] = content
        if self.lose_after_put:
            raise TransportError("transport_unavailable")

    async def get(self, path: str) -> bytes | None:
        self.gets.append(path)
        if self.get_error is not None:
            raise self.get_error
        return self.objects.get(path)


class StaticSource:
    def __init__(self, result: bytes | Exception):
        self.result = result

    def read(self, effect: Effect) -> bytes:
        if isinstance(self.result, Exception):
            raise self.result
        return self.result


def artifact_with_sha(process_id: str, attempt_id: str, ref: str, sha256: str | None) -> Effect:
    base = artifact_publish(process_id, attempt_id, "bucket", ref, "application/octet-stream")
    if sha256 is None:
        return base
    payload = dict(base.payload)
    payload["metadata"] = {"sha256": sha256}
    return replace(base, payload=payload)


def test_irreversible_kinds_reconcilable_and_require_reconcilable(tmp_path):
    class ApplyOnly:
        async def apply(self, effect: Effect) -> EffectReceipt:
            return EffectReceipt(True, "ok")

    class LookupOnly:
        async def lookup(self, idempotency_key: str) -> EffectReceipt | None:
            return None

    class Both:
        async def apply(self, effect: Effect) -> EffectReceipt:
            return EffectReceipt(True, "ok")

        async def lookup(self, idempotency_key: str) -> EffectReceipt | None:
            return EffectReceipt(True, "ok")

    assert IRREVERSIBLE == frozenset({EffectKind.MESSAGE_SEND, EffectKind.ARTIFACT_PUBLISH})
    assert EffectKind.FILE_WRITE not in IRREVERSIBLE
    assert EffectKind.GIT_COMMIT not in IRREVERSIBLE
    assert EffectKind.EXTERNAL not in IRREVERSIBLE

    transport = MemoryTransport(lambda m, p, b: {})
    webhook = WebhookMessageAdapter(transport)
    artifact = ArtifactPublishAdapter(MemoryObjectStore(), StaticSource(b""), lambda _: None)
    git_adapter = GitCommitAdapter({"repo": str(tmp_path)})

    assert reconcilable(webhook) is True
    assert reconcilable(artifact) is True
    assert reconcilable(git_adapter) is True
    assert reconcilable(Both()) is True
    assert reconcilable(ApplyOnly()) is False
    assert reconcilable(LookupOnly()) is False  # type: ignore[arg-type]
    assert reconcilable(object()) is False  # type: ignore[arg-type]

    # Empty registry and reversible kinds without lookup are accepted.
    assert require_reconcilable({}) is None
    assert (
        require_reconcilable(
            {
                EffectKind.FILE_WRITE: ApplyOnly(),
                EffectKind.GIT_COMMIT: ApplyOnly(),
                EffectKind.EXTERNAL: ApplyOnly(),
                EffectKind.MESSAGE_SEND: webhook,
                EffectKind.ARTIFACT_PUBLISH: artifact,
            }
        )
        is None
    )

    with pytest.raises(ValueError, match="effect adapter for message_send must implement lookup"):
        require_reconcilable({EffectKind.MESSAGE_SEND: ApplyOnly()})
    with pytest.raises(ValueError, match="effect adapter for artifact_publish must implement lookup"):
        require_reconcilable({EffectKind.ARTIFACT_PUBLISH: ApplyOnly()})


def test_webhook_adapter_paths_encoding_error_classification_and_reconciliation(tmp_path):
    dummy = MemoryTransport(lambda m, p, b: {})
    for bad in ("", "messages", "//messages"):
        with pytest.raises(ValueError, match="webhook paths must be absolute"):
            WebhookMessageAdapter(dummy, send_path=bad)
        with pytest.raises(ValueError, match="webhook paths must be absolute"):
            WebhookMessageAdapter(dummy, status_path=bad)

    async def exercise():
        # Custom paths with trailing slash normalization and URL-encoded idempotency key.
        transport = MemoryTransport(lambda m, p, b: {"id": "msg-42"} if m == "POST" else {"delivered": True, "id": "msg-42"})
        adapter = WebhookMessageAdapter(transport, send_path="/v1/send", status_path="/v1/status/")
        effect = replace(
            message_send("p1", "a1", "ops-room", "deploy ready"),
            idempotency_key="k/1?x=2#frag space",
        )
        receipt = await adapter.apply(effect)
        assert receipt == EffectReceipt(True, "delivered", "msg-42")
        assert transport.requests[0] == (
            "POST",
            "/v1/send",
            {
                "destination": "ops-room",
                "text": "deploy ready",
                "idempotency_key": "k/1?x=2#frag space",
                "process_id": "p1",
            },
        )

        found = await adapter.lookup("k/1?x=2#frag space")
        assert found == EffectReceipt(True, "delivered", "msg-42")
        assert transport.requests[1] == ("GET", "/v1/status/k%2F1%3Fx%3D2%23frag%20space", None)

        # Root status_path "/" produces "/<key>" without double slash.
        root_transport = MemoryTransport(lambda m, p, b: {"delivered": True})
        root_adapter = WebhookMessageAdapter(root_transport, status_path="/")
        assert (await root_adapter.lookup("abc")) == EffectReceipt(True, "delivered", None)
        assert root_transport.requests == [("GET", "/abc", None)]

        # Non-string, empty, or missing id normalizes external_id to None.
        for payload in ({}, {"id": ""}, {"id": None}, {"id": 123}):
            no_id_adapter = WebhookMessageAdapter(MemoryTransport(lambda m, p, b, resp=payload: resp))
            res = await no_id_adapter.apply(message_send("p1", "a1", "ops", "hi"))
            assert res == EffectReceipt(True, "delivered", None)

        # Deterministic 4xx refusals (excluding 408 and 429) become failed receipts.
        for code in (400, 401, 403, 404, 409, 422, 499):
            def fail_code(m: str, p: str, b: Any, status: int = code) -> dict[str, Any]:
                raise TransportError("http_error", status)

            res = await WebhookMessageAdapter(MemoryTransport(fail_code)).apply(
                message_send("p1", "a1", "ops", "hi")
            )
            assert res == EffectReceipt(False, f"rejected_{code}", None)

        # Transient 408, 429, 5xx, and transport-level errors re-raise TransportError.
        for code in (408, 429, 500, 502, 503, None):
            def transient(m: str, p: str, b: Any, status: int | None = code) -> dict[str, Any]:
                raise TransportError("http_error" if status is not None else "transport_unavailable", status)

            with pytest.raises(TransportError) as exc_info:
                await WebhookMessageAdapter(MemoryTransport(transient)).apply(
                    message_send("p1", "a1", "ops", "hi")
                )
            assert exc_info.value.status == code

        # Lookup edge cases: 404 -> not_delivered; non-404 error -> None; delivered != True -> None.
        def not_found(m: str, p: str, b: Any) -> dict[str, Any]:
            raise TransportError("http_error", 404)

        assert (await WebhookMessageAdapter(MemoryTransport(not_found)).lookup("k")) == EffectReceipt(
            False, "not_delivered", None
        )

        for code in (400, 429, 500, None):
            def lookup_err(m: str, p: str, b: Any, status: int | None = code) -> dict[str, Any]:
                raise TransportError("err", status)

            assert (await WebhookMessageAdapter(MemoryTransport(lookup_err)).lookup("k")) is None

        for uncertain_body in ({}, {"delivered": False}, {"delivered": 1}, {"delivered": "true"}):
            assert (
                await WebhookMessageAdapter(
                    MemoryTransport(lambda m, p, b, resp=uncertain_body: resp)
                ).lookup("k")
            ) is None

        # End-to-end with EffectService: lost POST response leaves APPLYING, reconcile resolves without resend.
        delivered: dict[str, dict[str, Any]] = {}
        post_count = 0

        def flaky_receiver(method: str, path: str, body: dict[str, Any] | None) -> dict[str, Any]:
            nonlocal post_count
            if method == "POST":
                assert body is not None
                post_count += 1
                delivered[body["idempotency_key"]] = body
                raise TransportError("transport_unavailable")
            key = path.rsplit("/", 1)[1]
            if key in delivered:
                return {"delivered": True, "id": "srv-7"}
            raise TransportError("http_error", 404)

        store = SQLiteStore(tmp_path / "webhook.db")
        try:
            proc = Process(ProcessSpec("work", "fake"))
            store.save(proc)
            authority = Authority()
            authority.configure_process(proc.process_id)
            authority.issue(proc.process_id, Resource.EFFECT, frozenset({"stage", "approve"}), "ops")
            authority.issue(proc.process_id, Resource.EFFECT, frozenset({"apply"}), "message:ops")
            svc = EffectService(
                store,
                authority,
                {EffectKind.MESSAGE_SEND: WebhookMessageAdapter(MemoryTransport(flaky_receiver))},
            )
            eff = svc.stage(message_send(proc.process_id, proc.attempt_id, "ops", "alert"))
            app = svc.approve(eff.effect_id, eff.version)
            assert (await svc.apply(app.effect_id, app.version)) == EffectReceipt(False, "application_uncertain")
            assert [e.effect_id for e in svc.in_flight()] == [eff.effect_id]
            rec = await svc.reconcile(eff.effect_id)
            assert rec == EffectReceipt(True, "delivered", "srv-7")
            assert svc.load(eff.effect_id).status == EffectStatus.APPLIED
            assert post_count == 1
        finally:
            store.close()

    asyncio.run(exercise())


def test_snapshot_artifacts_integrity_and_immutability(tmp_path):
    workspaces = LocalWorkspaces(tmp_path / "ws")
    handle = workspaces.create("proc-1")
    ws_dir = workspaces.path_for(handle, "proc-1")
    nested_dir = ws_dir / "nested" / "dir"
    nested_dir.mkdir(parents=True)
    binary_bytes = b"\x00line1\nline2\xff\xfe"
    (nested_dir / "payload.bin").write_bytes(binary_bytes)
    (ws_dir / "empty.bin").write_bytes(b"")
    snap = workspaces.snapshot(handle)

    # Mutate live workspace after snapshot: SnapshotArtifacts must still return snapshotted bytes.
    (nested_dir / "payload.bin").write_bytes(b"mutated-after-snapshot")

    bin_sha = hashlib.sha256(binary_bytes).hexdigest()
    empty_sha = hashlib.sha256(b"").hexdigest()
    approved = VerificationReport(snap.snapshot_id, True, (), (), (), (), True)
    unapproved = VerificationReport(snap.snapshot_id, False, (), ("c1",), (), (), True)
    wrong_snap = VerificationReport("other-snap", True, (), (), (), (), True)

    source = SnapshotArtifacts(workspaces, lambda pid: approved if pid == "proc-1" else None)

    eff_bin = artifact_with_sha("proc-1", "a1", f"{snap.snapshot_id}:nested/dir/payload.bin", bin_sha)
    assert source.read(eff_bin) == binary_bytes

    eff_empty = artifact_with_sha("proc-1", "a1", f"{snap.snapshot_id}:empty.bin", empty_sha)
    assert source.read(eff_empty) == b""

    # Verification failures -> PermissionError("artifact_not_verified").
    with pytest.raises(PermissionError, match="artifact_not_verified"):
        SnapshotArtifacts(workspaces, lambda _: None).read(eff_bin)
    with pytest.raises(PermissionError, match="artifact_not_verified"):
        SnapshotArtifacts(workspaces, lambda _: unapproved).read(eff_bin)
    with pytest.raises(PermissionError, match="artifact_not_verified"):
        SnapshotArtifacts(workspaces, lambda _: wrong_snap).read(eff_bin)
    with pytest.raises(PermissionError, match="artifact_not_verified"):
        source.read(artifact_with_sha("proc-1", "a1", f"{snap.snapshot_id}:", bin_sha))
    with pytest.raises(PermissionError, match="artifact_not_verified"):
        source.read(artifact_with_sha("proc-1", "a1", snap.snapshot_id, bin_sha))

    # Missing snapshot -> PermissionError("artifact_snapshot_missing").
    missing_report = VerificationReport("0" * 64, True, (), (), (), (), True)
    with pytest.raises(PermissionError, match="artifact_snapshot_missing"):
        SnapshotArtifacts(workspaces, lambda _: missing_report).read(
            artifact_with_sha("proc-1", "a1", f"{'0' * 64}:empty.bin", empty_sha)
        )

    # Path absent from snapshot -> PermissionError("artifact_not_in_snapshot").
    with pytest.raises(PermissionError, match="artifact_not_in_snapshot"):
        source.read(artifact_with_sha("proc-1", "a1", f"{snap.snapshot_id}:nope.bin", bin_sha))

    # Missing metadata sha256 or mismatched digest -> PermissionError("artifact_digest_mismatch").
    with pytest.raises(PermissionError, match="artifact_digest_mismatch"):
        source.read(artifact_with_sha("proc-1", "a1", f"{snap.snapshot_id}:empty.bin", None))
    with pytest.raises(PermissionError, match="artifact_digest_mismatch"):
        source.read(artifact_with_sha("proc-1", "a1", f"{snap.snapshot_id}:empty.bin", "f" * 64))


def test_http_object_store_origin_and_tls_validation():
    for invalid in (
        "",
        "ftp://example.com",
        "file:///tmp/bucket",
        "http:///no-host",
        "https://",
        "http://user@example.com",
        "http://user:pass@example.com",
        "http://example.com?query=1",
    ):
        with pytest.raises(ValueError, match="invalid object store origin"):
            HTTPObjectStore(invalid)

    ctx = ssl.create_default_context()
    with pytest.raises(ValueError, match="TLS context requires an https origin"):
        HTTPObjectStore("http://127.0.0.1:9000", ssl_context=ctx)

    http_store = HTTPObjectStore(
        "http://127.0.0.1:9000/",
        headers={"Authorization": "Bearer tok"},
        timeout=5.0,
        max_bytes=1024,
    )
    assert isinstance(http_store, HTTPObjectStore)
    assert callable(http_store.put)
    assert callable(http_store.get)

    https_store = HTTPObjectStore("https://127.0.0.1:9443", ssl_context=ctx)
    assert isinstance(https_store, HTTPObjectStore)


def test_artifact_publish_adapter_edge_cases_and_service_reconciliation(tmp_path):
    for bad_prefix in ("", "artifacts", "//artifacts"):
        with pytest.raises(ValueError, match="artifact prefix must be absolute"):
            ArtifactPublishAdapter(MemoryObjectStore(), StaticSource(b""), lambda _: None, prefix=bad_prefix)

    async def exercise():
        # Empty bytes upload, custom prefix with trailing slash, percent-encoded idempotency key.
        obj_store = MemoryObjectStore()
        empty_digest = hashlib.sha256(b"").hexdigest()
        expected: dict[str, str] = {}
        adapter = ArtifactPublishAdapter(obj_store, StaticSource(b""), expected.get, prefix="/v2/blobs/")
        eff = replace(
            artifact_publish("p1", "a1", "bucket", "snap:empty.bin", "application/octet-stream"),
            idempotency_key="dir/key?a=1",
        )
        expected[eff.idempotency_key] = empty_digest

        receipt = await adapter.apply(eff)
        assert receipt == EffectReceipt(True, "published", empty_digest)
        assert obj_store.puts == [("/v2/blobs/dir%2Fkey%3Fa%3D1", b"", "application/octet-stream")]
        assert (await adapter.lookup(eff.idempotency_key)) == EffectReceipt(True, "published", empty_digest)
        assert obj_store.gets == ["/v2/blobs/dir%2Fkey%3Fa%3D1"]

        # Root prefix "/" produces "/<key>" without double slash.
        root_store = MemoryObjectStore()
        root_adapter = ArtifactPublishAdapter(root_store, StaticSource(b"x"), lambda _: hashlib.sha256(b"x").hexdigest(), prefix="/")
        root_eff = replace(
            artifact_publish("p1", "a1", "bucket", "snap:x", "text/plain"),
            idempotency_key="key1",
        )
        assert (await root_adapter.apply(root_eff)) == EffectReceipt(
            True, "published", hashlib.sha256(b"x").hexdigest()
        )
        assert root_store.puts == [("/key1", b"x", "text/plain")]

        # Source PermissionError turns into deterministic failed receipt without PUT.
        no_put_store = MemoryObjectStore()
        denied_adapter = ArtifactPublishAdapter(
            no_put_store, StaticSource(PermissionError("artifact_not_verified")), lambda _: None
        )
        assert (await denied_adapter.apply(eff)) == EffectReceipt(False, "artifact_not_verified", None)
        assert no_put_store.puts == []

        # 4xx refusals (not 408/429) -> failed receipt; 408/429/5xx/None -> re-raises TransportError.
        for code in (400, 403, 404, 422):
            bad_store = MemoryObjectStore(put_error=TransportError("http_error", code))
            res = await ArtifactPublishAdapter(bad_store, StaticSource(b"ok"), lambda _: None).apply(eff)
            assert res == EffectReceipt(False, f"rejected_{code}", None)

        for code in (408, 429, 500, 503, None):
            flaky_store = MemoryObjectStore(
                put_error=TransportError("http_error" if code is not None else "transport_unavailable", code)
            )
            with pytest.raises(TransportError) as exc_info:
                await ArtifactPublishAdapter(flaky_store, StaticSource(b"ok"), lambda _: None).apply(eff)
            assert exc_info.value.status == code

        # Lookup outcomes: missing -> not_published; transport error -> None; digest mismatch / expected None -> None.
        assert (await adapter.lookup("absent-key")) == EffectReceipt(False, "not_published", None)

        err_store = MemoryObjectStore(get_error=TransportError("http_error", 503))
        assert (await ArtifactPublishAdapter(err_store, StaticSource(b"ok"), lambda _: None).lookup("k")) is None

        foreign_store = MemoryObjectStore()
        foreign_store.objects["/artifacts/k1"] = b"other-bytes"
        assert (
            await ArtifactPublishAdapter(foreign_store, StaticSource(b""), lambda _: "0" * 64).lookup("k1")
        ) is None
        assert (
            await ArtifactPublishAdapter(foreign_store, StaticSource(b""), lambda _: None).lookup("k1")
        ) is None

        # End-to-end: EffectService + SnapshotArtifacts + ArtifactPublishAdapter crash + reconcile.
        ws = LocalWorkspaces(tmp_path / "e2e_ws")
        store_db = SQLiteStore(tmp_path / "e2e_art.db")
        try:
            proc = Process(ProcessSpec("build", "fake"))
            store_db.save(proc)
            handle = ws.create(proc.process_id)
            artifact_bytes = b"release-wheel-content"
            (ws.path_for(handle, proc.process_id) / "dist.whl").write_bytes(artifact_bytes)
            snap = ws.snapshot(handle)
            sha = hashlib.sha256(artifact_bytes).hexdigest()
            report = VerificationReport(snap.snapshot_id, True, (), (), (), (), True)

            authority = Authority()
            authority.configure_process(proc.process_id)
            authority.issue(proc.process_id, Resource.EFFECT, frozenset({"stage", "approve"}), "releases")
            authority.issue(proc.process_id, Resource.EFFECT, frozenset({"apply"}), "artifact:releases")

            remote = MemoryObjectStore(lose_after_put=True)
            snap_source = SnapshotArtifacts(ws, lambda pid: report if pid == proc.process_id else None)
            effect_raw = artifact_with_sha(proc.process_id, proc.attempt_id, f"{snap.snapshot_id}:dist.whl", sha)
            effect_raw = replace(effect_raw, target="releases", authority=artifact_publish(
                proc.process_id, proc.attempt_id, "releases", f"{snap.snapshot_id}:dist.whl", "application/octet-stream"
            ).authority)

            pub_adapter = ArtifactPublishAdapter(
                remote,
                snap_source,
                lambda key: sha if key == effect_raw.idempotency_key else None,
            )
            svc = EffectService(store_db, authority, {EffectKind.ARTIFACT_PUBLISH: pub_adapter})
            staged = svc.stage(effect_raw)
            approved = svc.approve(staged.effect_id, staged.version)

            uncertain = await svc.apply(approved.effect_id, approved.version)
            assert uncertain == EffectReceipt(False, "application_uncertain", None)
            assert [e.effect_id for e in svc.in_flight()] == [staged.effect_id]

            reconciled = await svc.reconcile(staged.effect_id)
            assert reconciled == EffectReceipt(True, "published", sha)
            assert svc.load(staged.effect_id).status == EffectStatus.APPLIED
            assert svc.receipt(staged.effect_id) == reconciled
            assert len(remote.puts) == 1
        finally:
            store_db.close()

    asyncio.run(exercise())
