"""Behavioral coverage tests for effects adapters, CLI, compatibility, HTTP transport, and client SDK."""

from __future__ import annotations

import asyncio
import hashlib
import json
import runpy
import shutil
import socket
import ssl
import subprocess
import sys
import threading
import warnings
from collections.abc import Iterator
from contextlib import contextmanager
from dataclasses import replace
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any

import pytest

from praxis import __version__
from praxis.cli import main as cli_main
from praxis.client import Client, ClientAPIError, Response, process_path
from praxis.client.http import ClientHTTPTransport
from praxis.compatibility import (
    CompatibilityError,
    PraxisDeprecationWarning,
    negotiate,
    warn_deprecated,
)
from praxis.effects.artifact import ArtifactPublishAdapter, HTTPObjectStore, SnapshotArtifacts
from praxis.effects.git import GitCommitAdapter, GitError
from praxis.effects.webhook import WebhookMessageAdapter
from praxis.executors.fake import FakeExecutor
from praxis.executors.outcomes import Outcome, OutcomeStatus
from praxis.executors.protocol import ControlResult, ExecutionRequest
from praxis.kernel.authority import Authority
from praxis.kernel.effects import artifact_publish, git_commit, message_send
from praxis.kernel.events import Event
from praxis.kernel.lifecycle import State
from praxis.kernel.results import ProcessResult
from praxis.kernel.runtime import Kernel
from praxis.kernel.spec import ProcessSpec
from praxis.storage.sqlite import SQLiteStore
from praxis.transport.http import HTTPTransport, TransportError
from praxis.validators.policy import VerificationReport
from praxis.workspaces.local import LocalWorkspaces
from praxis.workspaces.transaction import CanonicalDirectory


@contextmanager
def serve_http(
    handler_cls: type[BaseHTTPRequestHandler],
    *,
    ssl_context: ssl.SSLContext | None = None,
) -> Iterator[str]:
    server = ThreadingHTTPServer(("127.0.0.1", 0), handler_cls)
    if ssl_context is not None:
        server.socket = ssl_context.wrap_socket(server.socket, server_side=True)
    thread = threading.Thread(target=server.serve_forever, kwargs={"poll_interval": 0.01}, daemon=True)
    thread.start()
    scheme = "https" if ssl_context is not None else "http"
    try:
        yield f"{scheme}://127.0.0.1:{server.server_port}"
    finally:
        server.shutdown()
        server.server_close()
        thread.join()


def unused_localhost_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind(("127.0.0.1", 0))
        return int(sock.getsockname()[1])


def mint_local_tls(tmp_path: Path) -> tuple[ssl.SSLContext, ssl.SSLContext]:
    """Mint a fast EC CA + localhost server certificate for local HTTPS tests."""
    leaf_ext = (
        "basicConstraints=critical,CA:FALSE\n"
        "keyUsage=critical,digitalSignature\n"
        "extendedKeyUsage=serverAuth\n"
        "subjectAltName=IP:127.0.0.1\n"
        "subjectKeyIdentifier=hash\n"
        "authorityKeyIdentifier=keyid\n"
    )
    (tmp_path / "server.cnf").write_text(leaf_ext)

    def openssl(*args: str) -> None:
        subprocess.run(["openssl", *args], cwd=tmp_path, check=True, capture_output=True, text=True)

    openssl(
        "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1",
        "-nodes", "-days", "1", "-subj", "/CN=praxis-test-ca",
        "-addext", "basicConstraints=critical,CA:TRUE",
        "-addext", "keyUsage=critical,keyCertSign,cRLSign",
        "-keyout", "ca.key", "-out", "ca.pem",
    )
    openssl(
        "req", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1",
        "-nodes", "-subj", "/CN=127.0.0.1", "-keyout", "server.key", "-out", "server.csr",
    )
    openssl(
        "x509", "-req", "-in", "server.csr", "-CA", "ca.pem", "-CAkey", "ca.key",
        "-CAcreateserial", "-days", "1", "-out", "server.pem", "-extfile", "server.cnf",
    )
    server_ctx = ssl.create_default_context(ssl.Purpose.CLIENT_AUTH)
    server_ctx.load_cert_chain(tmp_path / "server.pem", tmp_path / "server.key")
    client_ctx = ssl.create_default_context(cafile=str(tmp_path / "ca.pem"))
    return server_ctx, client_ctx


def _artifact_effect_with_sha(process_id: str, ref: str, sha256: str | None) -> Any:
    base = artifact_publish(process_id, "attempt-1", "bucket", ref, "application/octet-stream")
    payload = dict(base.payload)
    if sha256 is not None:
        payload["metadata"] = {"sha256": sha256}
    return replace(base, payload=payload)


# ---------------------------------------------------------------------------
# effects/artifact.py: SnapshotArtifacts, HTTPObjectStore, ArtifactPublishAdapter
# ---------------------------------------------------------------------------


def test_snapshot_artifacts_reads_verified_bytes_and_enforces_integrity(tmp_path: Path) -> None:
    workspaces = LocalWorkspaces(tmp_path / "ws")
    handle = workspaces.create("proc-1")
    content = b"verified-payload-bytes"
    (workspaces.path_for(handle, "proc-1") / "out.bin").write_bytes(content)
    snap = workspaces.snapshot(handle)
    digest = hashlib.sha256(content).hexdigest()

    approved = VerificationReport(snap.snapshot_id, True, (), (), (), (), True)
    unapproved = VerificationReport(snap.snapshot_id, False, (), ("c1",), (), (), True)
    other_snap = VerificationReport("other-snap", True, (), (), (), (), True)

    valid_effect = _artifact_effect_with_sha("proc-1", f"{snap.snapshot_id}:out.bin", digest)

    # Happy path
    source = SnapshotArtifacts(workspaces, lambda pid: approved if pid == "proc-1" else None)
    assert source.read(valid_effect) == content

    # Unverified cases: missing report, unapproved report, mismatched snapshot, empty path
    with pytest.raises(PermissionError, match="artifact_not_verified"):
        SnapshotArtifacts(workspaces, lambda _: None).read(valid_effect)
    with pytest.raises(PermissionError, match="artifact_not_verified"):
        SnapshotArtifacts(workspaces, lambda _: unapproved).read(valid_effect)
    with pytest.raises(PermissionError, match="artifact_not_verified"):
        SnapshotArtifacts(workspaces, lambda _: other_snap).read(valid_effect)
    no_path = _artifact_effect_with_sha("proc-1", f"{snap.snapshot_id}:", digest)
    with pytest.raises(PermissionError, match="artifact_not_verified"):
        source.read(no_path)

    # Snapshot missing from disk -> artifact_snapshot_missing
    missing_report = VerificationReport("deadbeef", True, (), (), (), (), True)
    missing_effect = _artifact_effect_with_sha("proc-1", "deadbeef:out.bin", digest)
    with pytest.raises(PermissionError, match="artifact_snapshot_missing"):
        SnapshotArtifacts(workspaces, lambda _: missing_report).read(missing_effect)

    # File not present in snapshot -> artifact_not_in_snapshot
    not_in_snap = _artifact_effect_with_sha("proc-1", f"{snap.snapshot_id}:absent.bin", digest)
    with pytest.raises(PermissionError, match="artifact_not_in_snapshot"):
        source.read(not_in_snap)

    # Wrong expected digest in metadata -> artifact_digest_mismatch
    bad_digest = _artifact_effect_with_sha("proc-1", f"{snap.snapshot_id}:out.bin", "0" * 64)
    with pytest.raises(PermissionError, match="artifact_digest_mismatch"):
        source.read(bad_digest)

    # TOCTOU defense-in-depth: blob tampered between load_snapshot and read_bytes -> artifact_blob_corrupt
    file_blob_digest = dict(snap.files)["out.bin"]

    class TamperingWorkspaces(LocalWorkspaces):
        def load_snapshot(self, workspace_id: str, snapshot_id: str) -> Any:
            loaded = super().load_snapshot(workspace_id, snapshot_id)
            (self.root / "blobs" / file_blob_digest).write_bytes(b"corrupted-after-load")
            return loaded

    tampered = SnapshotArtifacts(TamperingWorkspaces(tmp_path / "ws"), lambda _: approved)
    with pytest.raises(PermissionError, match="artifact_blob_corrupt"):
        tampered.read(valid_effect)


@pytest.mark.parametrize(
    "origin",
    [
        "ftp://127.0.0.1:9000",
        "http:///no-host",
        "http://user@127.0.0.1:9000",
        "http://127.0.0.1:9000?k=v",
    ],
)
def test_http_object_store_rejects_invalid_origin_and_http_tls(origin: str) -> None:
    with pytest.raises(ValueError, match="invalid object store origin"):
        HTTPObjectStore(origin)
    with pytest.raises(ValueError, match="TLS context requires an https origin"):
        HTTPObjectStore("http://127.0.0.1:9000", ssl_context=ssl.create_default_context())


def test_http_object_store_put_get_errors_and_size_cap() -> None:
    objects: dict[str, bytes] = {}
    seen_headers: list[dict[str, str]] = []

    class ObjectHandler(BaseHTTPRequestHandler):
        def log_message(self, *args: Any) -> None:
            pass

        def do_PUT(self) -> None:
            seen_headers.append(dict(self.headers.items()))
            if self.path == "/fail-404":
                self.send_response(404)
                self.end_headers()
                return
            length = int(self.headers.get("Content-Length", "0"))
            objects[self.path] = self.rfile.read(length)
            self.send_response(201)
            self.end_headers()

        def do_GET(self) -> None:
            if self.path == "/redirect":
                self.send_response(302)
                self.send_header("Location", "/other")
                self.end_headers()
                return
            if self.path == "/boom":
                self.send_response(500)
                self.end_headers()
                return
            if self.path == "/huge":
                self.send_response(200)
                self.end_headers()
                self.wfile.write(b"x" * 64)
                return
            if self.path not in objects:
                self.send_response(404)
                self.end_headers()
                return
            self.send_response(200)
            self.end_headers()
            self.wfile.write(objects[self.path])

    with serve_http(ObjectHandler) as base:
        store = HTTPObjectStore(base, headers={"X-Token": "tok"}, max_bytes=32, timeout=5)

        async def exercise() -> None:
            assert await store.get("/artifacts/missing") is None
            await store.put("/artifacts/k1", b"hello-bytes", "application/octet-stream")
            assert await store.get("/artifacts/k1") == b"hello-bytes"
            assert seen_headers[0]["Content-Type"] == "application/octet-stream"
            assert seen_headers[0]["X-Token"] == "tok"

            with pytest.raises(TransportError) as err_put:
                await store.put("/fail-404", b"x", "text/plain")
            assert (err_put.value.code, err_put.value.status) == ("http_error", 404)

            with pytest.raises(TransportError) as err_get:
                await store.get("/boom")
            assert (err_get.value.code, err_get.value.status) == ("http_error", 500)

            with pytest.raises(TransportError, match="response_too_large"):
                await store.get("/huge")

            with pytest.raises(TransportError, match="redirect_rejected"):
                await store.get("/redirect")

        asyncio.run(exercise())

    dead_store = HTTPObjectStore(f"http://127.0.0.1:{unused_localhost_port()}", timeout=1)
    with pytest.raises(TransportError, match="transport_unavailable"):
        asyncio.run(dead_store.get("/artifacts/any"))


@pytest.mark.skipif(shutil.which("openssl") is None, reason="openssl required for local TLS test")
def test_http_object_store_supports_https_ssl_context(tmp_path: Path) -> None:
    server_ctx, client_ctx = mint_local_tls(tmp_path)
    stored: dict[str, bytes] = {}

    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *args: Any) -> None:
            pass

        def do_PUT(self) -> None:
            length = int(self.headers.get("Content-Length", "0"))
            stored[self.path] = self.rfile.read(length)
            self.send_response(200)
            self.end_headers()

        def do_GET(self) -> None:
            self.send_response(200)
            self.end_headers()
            self.wfile.write(stored[self.path])

    with serve_http(Handler, ssl_context=server_ctx) as base:
        store = HTTPObjectStore(base, ssl_context=client_ctx)

        async def exercise() -> None:
            await store.put("/artifacts/tls", b"secret-bytes", "application/octet-stream")
            assert await store.get("/artifacts/tls") == b"secret-bytes"

        asyncio.run(exercise())


def test_artifact_publish_adapter_prefix_validation_and_error_handling() -> None:
    class StubStore:
        def __init__(self, put_err: Exception | None = None, get_err: Exception | None = None) -> None:
            self.put_err = put_err
            self.get_err = get_err

        async def put(self, path: str, content: bytes, media_type: str) -> None:
            if self.put_err is not None:
                raise self.put_err

        async def get(self, path: str) -> bytes | None:
            if self.get_err is not None:
                raise self.get_err
            return None

    class StaticSource:
        def read(self, effect: Any) -> bytes:
            return b"payload"

    for bad_prefix in ("artifacts", "//artifacts"):
        with pytest.raises(ValueError, match="artifact prefix must be absolute"):
            ArtifactPublishAdapter(StubStore(), StaticSource(), lambda _: None, prefix=bad_prefix)

    effect = artifact_publish("p", "a", "bucket", "snap:out", "application/octet-stream")

    # 4xx refusal (not 408/429) -> deterministic failed receipt
    rejected_adapter = ArtifactPublishAdapter(
        StubStore(put_err=TransportError("http_error", 422)), StaticSource(), lambda _: None
    )
    receipt = asyncio.run(rejected_adapter.apply(effect))
    assert not receipt.applied and receipt.reason == "rejected_422"

    # 408 / 429 / 500 -> uncertain, re-raises TransportError
    for status in (408, 429, 503):
        retryable = ArtifactPublishAdapter(
            StubStore(put_err=TransportError("http_error", status)), StaticSource(), lambda _: None
        )
        with pytest.raises(TransportError) as err:
            asyncio.run(retryable.apply(effect))
        assert err.value.status == status

    # Transport failure during lookup -> returns None (uncertain)
    offline_lookup = ArtifactPublishAdapter(
        StubStore(get_err=TransportError("transport_unavailable")), StaticSource(), lambda _: None
    )
    assert asyncio.run(offline_lookup.lookup(effect.idempotency_key)) is None


# ---------------------------------------------------------------------------
# effects/git.py: GitCommitAdapter edge cases
# ---------------------------------------------------------------------------


def test_git_adapter_validation_timeout_and_command_failure(tmp_path: Path) -> None:
    with pytest.raises(ValueError, match="at least one repository required"):
        GitCommitAdapter({})

    # Non-git directory: rev-parse returns "", expected_head matches "", git add fails -> GitError
    not_a_repo = tmp_path / "not_a_repo"
    not_a_repo.mkdir()
    bad_repo_adapter = GitCommitAdapter({"broken": str(not_a_repo)})
    with pytest.raises(GitError, match="git add failed"):
        asyncio.run(bad_repo_adapter.apply(git_commit("p", "a", "broken", "msg", "")))

    # Hanging git binary exceeds timeout -> kills process and raises GitError("git_timeout")
    slow_git = tmp_path / "slow-git.sh"
    slow_git.write_text("#!/bin/sh\nexec sleep 5\n")
    slow_git.chmod(0o755)
    slow_adapter = GitCommitAdapter({"slow": str(not_a_repo)}, timeout=0.05, git=str(slow_git))
    with pytest.raises(GitError, match="git_timeout"):
        asyncio.run(slow_adapter.apply(git_commit("p", "a", "slow", "msg", "")))


# ---------------------------------------------------------------------------
# effects/webhook.py: WebhookMessageAdapter edge cases
# ---------------------------------------------------------------------------


def test_webhook_adapter_path_validation_and_uncertain_lookups() -> None:
    class StubTransport:
        def __init__(self, handler: Any) -> None:
            self.handler = handler

        async def request(self, method: str, path: str, body: dict[str, Any] | None = None) -> dict[str, Any]:
            return self.handler(method, path, body)

    dummy = StubTransport(lambda *a: {})
    with pytest.raises(ValueError, match="webhook paths must be absolute"):
        WebhookMessageAdapter(dummy, send_path="messages")
    with pytest.raises(ValueError, match="webhook paths must be absolute"):
        WebhookMessageAdapter(dummy, status_path="//messages")

    # Lookup transport failure other than 404 -> uncertain (None)
    def server_err(method: str, path: str, body: Any) -> dict[str, Any]:
        raise TransportError("http_error", 503)

    assert asyncio.run(WebhookMessageAdapter(StubTransport(server_err)).lookup("k1")) is None

    # Lookup returning delivered != True -> uncertain (None)
    pending = WebhookMessageAdapter(StubTransport(lambda m, p, b: {"delivered": False}))
    assert asyncio.run(pending.lookup("k2")) is None

    # Successful apply with missing/empty id -> external_id is None
    no_id = WebhookMessageAdapter(StubTransport(lambda m, p, b: {"id": ""}))
    receipt = asyncio.run(no_id.apply(message_send("p", "a", "ops", "hello")))
    assert receipt.applied and receipt.external_id is None

    # Transient 429 on apply re-raises rather than returning failed receipt
    def rate_limited(method: str, path: str, body: Any) -> dict[str, Any]:
        raise TransportError("http_error", 429)

    with pytest.raises(TransportError) as err:
        asyncio.run(WebhookMessageAdapter(StubTransport(rate_limited)).apply(message_send("p", "a", "ops", "hi")))
    assert err.value.status == 429


# ---------------------------------------------------------------------------
# cli.py & __main__.py
# ---------------------------------------------------------------------------


class _FileWriterExecutor(FakeExecutor):
    async def start(self, request: ExecutionRequest) -> ControlResult:
        (request.workspace_path / "artifact.txt").write_text("data")
        return await super().start(request)


def test_cli_main_and_dunder_main_in_process(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    # Default argv (reads sys.argv)
    monkeypatch.setattr(sys, "argv", ["praxis"])
    assert cli_main() == 0

    # Explicit empty argv
    assert cli_main([]) == 0

    # --version prints package version and exits 0
    with pytest.raises(SystemExit) as ver_exit:
        cli_main(["--version"])
    assert ver_exit.value.code == 0
    assert f"praxis {__version__}" in capsys.readouterr().out

    # Running python -m praxis in-process via runpy executes __main__.py
    monkeypatch.setattr(sys, "argv", ["praxis"])
    with pytest.raises(SystemExit) as main_exit:
        runpy.run_module("praxis", run_name="__main__")
    assert main_exit.value.code == 0


def test_cli_retention_reports_applies_and_validates_arguments(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    db_path = tmp_path / "runtime.db"
    ws_root = tmp_path / "workspaces"

    # Invalid RetentionPolicy -> parser.error -> SystemExit(2)
    with pytest.raises(SystemExit) as bad_policy:
        cli_main(["retention", "--db", str(db_path), "--workspaces", str(ws_root), "--workspace-days", "-1"])
    assert bad_policy.value.code == 2
    assert "workspace_days" in capsys.readouterr().err

    # Non-existent --db / --workspaces -> parser.error -> SystemExit(2)
    with pytest.raises(SystemExit) as missing_paths:
        cli_main(["retention", "--db", str(db_path), "--workspaces", str(ws_root)])
    assert missing_paths.value.code == 2
    assert "--db and --workspaces" in capsys.readouterr().err

    # Create real store & workspaces with one completed process (removable at 0 days)
    # and one active/created process (kept as active_process), plus canonical revisions.
    store = SQLiteStore(db_path)
    workspaces = LocalWorkspaces(ws_root)
    kernel = Kernel(
        store,
        workspaces,
        {"writer": _FileWriterExecutor()},
        retain_workspaces=True,
        authority=Authority(execution_defaults=frozenset({"writer"})),
    )

    async def prepare() -> None:
        done = kernel.create(ProcessSpec("done", "writer"))
        kernel.start(done.process_id)
        await kernel.tasks[done.process_id]
        # Active process: created workspace but not terminal
        active = kernel.create(ProcessSpec("active", "writer"))
        workspaces.create(active.process_id)

    try:
        asyncio.run(prepare())
    finally:
        store.close()

    canonical = CanonicalDirectory(tmp_path / "canonical")

    # 1) Empty policy -> nothing removed, nothing kept -> "would remove nothing, 0 bytes"
    assert cli_main(["retention", "--db", str(db_path), "--workspaces", str(ws_root)]) == 0
    assert "would remove nothing, 0 bytes" in capsys.readouterr().out

    # 2) Dry-run with --workspace-days 0 and --canonical -> removes completed workspace + old rev, keeps active
    assert cli_main([
        "retention", "--db", str(db_path), "--workspaces", str(ws_root),
        "--canonical", str(canonical.root),
        "--workspace-days", "0", "--canonical-revisions", "0",
    ]) == 0
    dry_out = capsys.readouterr().out
    assert "would remove" in dry_out
    assert "workspace(s)" in dry_out
    assert "kept " in dry_out

    # 3) --json output
    assert cli_main([
        "retention", "--db", str(db_path), "--workspaces", str(ws_root),
        "--workspace-days", "0", "--json",
    ]) == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload["dry_run"] is True
    assert payload["removed"] and payload["kept"]

    # 4) --apply actually removes and prints "removed ..."
    assert cli_main([
        "retention", "--db", str(db_path), "--workspaces", str(ws_root),
        "--canonical", str(canonical.root),
        "--workspace-days", "0", "--canonical-revisions", "0", "--apply",
    ]) == 0
    apply_out = capsys.readouterr().out
    assert apply_out.startswith("removed ")


# ---------------------------------------------------------------------------
# compatibility.py
# ---------------------------------------------------------------------------


def test_compatibility_negotiate_and_warn_deprecated() -> None:
    assert negotiate("process_spec", [1, 2]) == 1
    assert negotiate("event", (1,)) == 1

    for bad_component, bad_offer in [
        ("unknown_component", [1]),
        ("event", []),
        ("event", [0]),
        ("event", [True]),
        ("event", "1"),
    ]:
        with pytest.raises(CompatibilityError, match="invalid_version_offer"):
            negotiate(bad_component, bad_offer)  # type: ignore[arg-type]

    with pytest.raises(CompatibilityError, match="incompatible_version"):
        negotiate("event", [99])

    with warnings.catch_warnings(record=True) as caught:
        warnings.simplefilter("always")
        warn_deprecated("v0.old", replacement="v1.new", removal="2.0.0")
    assert len(caught) == 1
    assert caught[0].category is PraxisDeprecationWarning
    assert "deprecated:v0.old; replacement:v1.new; removal:2.0.0" in str(caught[0].message)

    with pytest.raises(ValueError, match="invalid_deprecation_notice"):
        warn_deprecated("bad value with spaces!", replacement="v1", removal="2.0")


# ---------------------------------------------------------------------------
# transport/http.py: HTTPTransport
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "origin",
    [
        "ftp://127.0.0.1:8080",
        "http:///missing-host",
        "http://user@127.0.0.1:8080",
        "http://user:pass@127.0.0.1:8080",
        "http://127.0.0.1:8080?q=1",
        "http://127.0.0.1:8080#frag",
    ],
)
def test_http_transport_rejects_invalid_origin(origin: str) -> None:
    with pytest.raises(ValueError, match="invalid transport origin"):
        HTTPTransport(origin)


@pytest.mark.parametrize(
    "kwargs",
    [
        {"timeout": 0},
        {"timeout": -1},
        {"timeout": float("nan")},
        {"timeout": float("inf")},
        {"max_bytes": 0},
        {"max_bytes": True},
        {"max_bytes": 1.5},
    ],
)
def test_http_transport_rejects_invalid_bounds(kwargs: dict[str, Any]) -> None:
    with pytest.raises(ValueError, match="positive transport bounds required"):
        HTTPTransport("http://127.0.0.1:8080", **kwargs)


def test_http_transport_rejects_invalid_paths_and_handles_errors() -> None:
    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *args: Any) -> None:
            pass

        def do_GET(self) -> None:
            if self.path == "/error":
                self.send_response(502)
                self.end_headers()
                return
            self.send_response(200)
            self.end_headers()
            if self.path == "/list":
                self.wfile.write(b"[1, 2, 3]")
            elif self.path == "/bad-json":
                self.wfile.write(b"{not-json")
            elif self.path == "/bad-utf8":
                self.wfile.write(b"\xff\xfe")
            else:
                self.wfile.write(b'{"ok": true}')

    with serve_http(Handler) as base:
        transport = HTTPTransport(base, timeout=5, max_bytes=1024)

        async def exercise() -> None:
            for bad_path in ("relative", "//evil.example/x", "http://evil.example/x"):
                with pytest.raises(TransportError, match="invalid_transport_path"):
                    await transport.request("GET", bad_path)

            with pytest.raises(TransportError) as http_err:
                await transport.request("GET", "/error")
            assert (http_err.value.code, http_err.value.status) == ("http_error", 502)

            for path in ("/list", "/bad-json", "/bad-utf8"):
                with pytest.raises(TransportError, match="invalid_response"):
                    await transport.request("GET", path)

        asyncio.run(exercise())


@pytest.mark.skipif(shutil.which("openssl") is None, reason="openssl required for local TLS test")
def test_http_transport_https_and_unreachable_server(tmp_path: Path) -> None:
    server_ctx, client_ctx = mint_local_tls(tmp_path)

    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *args: Any) -> None:
            pass

        def do_GET(self) -> None:
            self.send_response(200)
            self.end_headers()
            self.wfile.write(b'{"tls": true}')

    with serve_http(Handler, ssl_context=server_ctx) as base:
        transport = HTTPTransport(base, ssl_context=client_ctx)
        assert asyncio.run(transport.request("GET", "/")) == {"tls": True}

    with pytest.raises(ValueError, match="TLS context requires an https origin"):
        HTTPTransport("http://127.0.0.1:80", ssl_context=client_ctx)

    dead = HTTPTransport(f"http://127.0.0.1:{unused_localhost_port()}", timeout=1)
    with pytest.raises(TransportError, match="transport_unavailable"):
        asyncio.run(dead.request("GET", "/"))


# ---------------------------------------------------------------------------
# client/__init__.py: Client & process_path validation
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("bad_id", ["", "a/b", ".", "..", 123])
def test_process_path_rejects_invalid_identity(bad_id: Any) -> None:
    with pytest.raises(ValueError, match="invalid_process_identity"):
        process_path(bad_id)


def test_client_validates_all_api_responses_and_event_streams() -> None:
    class StubClientTransport:
        def __init__(
            self,
            response: Response | None = None,
            stream_items: list[dict[str, Any]] | None = None,
        ) -> None:
            self.response = response or Response(200, {})
            self.stream_items = stream_items or []
            self.calls: list[tuple[str, str, Any, Any]] = []

        async def request(
            self,
            method: str,
            path: str,
            body: dict[str, Any] | None = None,
            headers: dict[str, str] | None = None,
        ) -> Response:
            self.calls.append((method, path, body, headers))
            return self.response

        async def stream(self, path: str) -> Any:
            self.calls.append(("STREAM", path, None, None))
            for item in self.stream_items:
                yield item

    spec = ProcessSpec("task", "fake")

    async def exercise() -> None:
        # submit: bad process_id / bad duplicate type / missing key
        for bad_body in [
            {"process_id": 123, "state": "queued", "duplicate": False},
            {"process_id": "p1", "state": "queued", "duplicate": 1},
            {"process_id": "p1", "state": "not-a-state", "duplicate": False},
        ]:
            with pytest.raises(TransportError, match="invalid_api_response"):
                await Client(StubClientTransport(Response(200, bad_body))).submit(spec)

        # inspect: mismatched process_id, bad attempt_id, mismatched result identity, missing keys
        wrong_result = json.loads(
            ProcessResult("other", "a1", State.FAILED, Outcome(OutcomeStatus.FAILED, "err")).to_json()
        )
        for bad_body in [
            {"process_id": "other", "attempt_id": "a1", "state": "running", "result": None},
            {"process_id": "p1", "attempt_id": 42, "state": "running", "result": None},
            {"process_id": "p1", "attempt_id": "a1", "state": "failed", "result": wrong_result},
            {"process_id": "p1"},
        ]:
            with pytest.raises(TransportError, match="invalid_api_response"):
                await Client(StubClientTransport(Response(200, bad_body))).inspect("p1")

        # control: mismatched process_id, non-dict control, missing keys
        for bad_body in [
            {"process_id": "other", "attempt_id": "a1", "control": {}},
            {"process_id": "p1", "attempt_id": "a1", "control": "not-dict"},
            {"process_id": "p1"},
        ]:
            with pytest.raises(TransportError, match="invalid_api_response"):
                await Client(StubClientTransport(Response(200, bad_body))).control("p1", "a1", "cancel")

        # apply_effect & reconcile_effect: valid + malformed responses
        good_effect_body = {
            "process_id": "p1",
            "attempt_id": "a1",
            "effect": {"effect_id": "e1", "status": "applied"},
            "receipt": {"applied": True, "reason": "delivered", "external_id": "ext-1"},
        }
        applied = await Client(StubClientTransport(Response(200, good_effect_body))).apply_effect("p1", "a1", "e1", 1)
        assert applied.applied and applied.external_id == "ext-1"
        reconciled = await Client(StubClientTransport(Response(200, good_effect_body))).reconcile_effect("p1", "a1", "e1")
        assert reconciled.reason == "delivered"

        for bad_body in [
            {**good_effect_body, "process_id": "other"},
            {**good_effect_body, "effect": {"effect_id": "wrong"}},
            {**good_effect_body, "receipt": {"applied": "yes", "reason": "ok"}},
            {"process_id": "p1"},
        ]:
            with pytest.raises(TransportError, match="invalid_api_response"):
                await Client(StubClientTransport(Response(200, bad_body))).apply_effect("p1", "a1", "e1", 1)

        # materialize_plan: valid + malformed responses
        good_plan = {"process_id": "p1", "graph_id": "g1", "nodes": {"a": "p2"}, "duplicate": False}
        assert await Client(StubClientTransport(Response(200, good_plan))).materialize_plan("p1") == good_plan
        for bad_body in [
            {**good_plan, "process_id": "other"},
            {**good_plan, "nodes": []},
            {**good_plan, "graph_id": 9},
            {**good_plan, "duplicate": 0},
            {"process_id": "p1"},
        ]:
            with pytest.raises(TransportError, match="invalid_api_response"):
                await Client(StubClientTransport(Response(200, bad_body))).materialize_plan("p1")

        # events: invalid cursor arguments
        for bad_after in (-1, True, "0"):
            with pytest.raises(ValueError, match="invalid_event_cursor"):
                async for _ in Client(StubClientTransport()).events("p1", after=bad_after):  # type: ignore[arg-type]
                    pass

        # events: invalid stream items (non-int cursor, non-monotonic cursor, foreign process when tree=False, missing key)
        ev_p1 = json.loads(Event("p1", "process.created").to_json())
        ev_other = json.loads(Event("p2", "process.created").to_json())
        for bad_stream in [
            [{"cursor": True, "event": ev_p1}],
            [{"cursor": 2, "event": ev_p1}, {"cursor": 2, "event": ev_p1}],
            [{"cursor": 1, "event": ev_other}],
            [{"cursor": 1}],
        ]:
            with pytest.raises(TransportError, match="invalid_event_stream"):
                async for _ in Client(StubClientTransport(stream_items=bad_stream)).events("p1"):
                    pass

        # events with tree=True accepts child process events
        tree_events = [
            e async for e in Client(
                StubClientTransport(stream_items=[{"cursor": 1, "event": ev_other}])
            ).events("p1", tree=True)
        ]
        assert len(tree_events) == 1 and tree_events[0].event.process_id == "p2"

    asyncio.run(exercise())


# ---------------------------------------------------------------------------
# client/http.py: ClientHTTPTransport
# ---------------------------------------------------------------------------


def test_client_http_transport_request_and_sse_error_paths() -> None:
    unblock = threading.Event()

    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *args: Any) -> None:
            pass

        def do_POST(self) -> None:
            length = int(self.headers.get("Content-Length", "0"))
            raw = self.rfile.read(length)
            self.send_response(201)
            self.send_header("Content-Type", "application/json")
            self.end_headers()
            self.wfile.write(raw)

        def do_GET(self) -> None:
            if self.path == "/api-error":
                self.send_response(404)
                self.send_header("Content-Type", "application/json")
                self.end_headers()
                self.wfile.write(b'{"error":{"code":"not_found"}}')
                return
            if self.path == "/too-large":
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.end_headers()
                self.wfile.write(b'{"data":"' + b"x" * 200 + b'"}')
                return
            if self.path == "/bad-json":
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.end_headers()
                self.wfile.write(b"not-json")
                return
            if self.path == "/bad-utf8":
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.end_headers()
                self.wfile.write(b"\xff\xfe")
                return
            if self.path == "/stall-body":
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", "50")
                self.end_headers()
                self.wfile.flush()
                unblock.wait(timeout=2)
                return
            if self.path == "/sse-forbidden":
                self.send_response(403)
                self.send_header("Content-Type", "application/json")
                self.end_headers()
                self.wfile.write(b'{"error":{"code":"forbidden"}}')
                return
            if self.path == "/sse-wrong-ct":
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.end_headers()
                self.wfile.write(b"{}")
                return
            if self.path == "/sse-rich":
                self.send_response(200)
                self.send_header("Content-Type", "text/event-stream")
                self.end_headers()
                # Leading blank line (empty frame), comment, event field, then valid data
                self.wfile.write(b'\n: keepalive\nevent: update\ndata: {"cursor": 1}\n\n')
                return
            if self.path == "/sse-truncated":
                self.send_response(200)
                self.send_header("Content-Type", "text/event-stream")
                self.end_headers()
                self.wfile.write(b'data: {"cursor": 1}\n')
                return
            if self.path == "/sse-too-large":
                self.send_response(200)
                self.send_header("Content-Type", "text/event-stream")
                self.end_headers()
                self.wfile.write(b'data: {"x":"' + b"a" * 200 + b'"}\n\n')
                return
            if self.path == "/sse-bad-json":
                self.send_response(200)
                self.send_header("Content-Type", "text/event-stream")
                self.end_headers()
                self.wfile.write(b"data: {broken\n\n")
                return
            if self.path == "/sse-stall":
                self.send_response(200)
                self.send_header("Content-Type", "text/event-stream")
                self.end_headers()
                self.wfile.flush()
                unblock.wait(timeout=2)
                return
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.end_headers()
            self.wfile.write(b'{"ok":true}')

    with serve_http(Handler) as base:
        transport = ClientHTTPTransport(base, max_bytes=64, timeout=0.05)

        async def exercise() -> None:
            # Invalid paths rejected before opening socket
            for bad_path in ("no-slash", "//evil.example/x"):
                with pytest.raises(TransportError, match="invalid_transport_path"):
                    await transport.request("GET", bad_path)

            # POST with JSON body
            created = await transport.request("POST", "/echo", {"hello": "world"})
            assert (created.status, created.body) == (201, {"hello": "world"})

            # 404 HTTPError returned as Response (not raised as TransportError)
            missing = await transport.request("GET", "/api-error")
            assert missing.status == 404 and missing.body == {"error": {"code": "not_found"}}

            # Response size limit
            with pytest.raises(TransportError, match="response_too_large"):
                await transport.request("GET", "/too-large")

            # Invalid JSON and invalid UTF-8
            with pytest.raises(TransportError, match="invalid_response"):
                await transport.request("GET", "/bad-json")
            with pytest.raises(TransportError, match="invalid_response"):
                await transport.request("GET", "/bad-utf8")

            # Body read timeout after headers -> transport_unavailable
            with pytest.raises(TransportError, match="transport_unavailable"):
                await transport.request("GET", "/stall-body")

            # SSE 4xx -> ClientAPIError
            with pytest.raises(ClientAPIError) as api_err:
                async for _ in transport.stream("/sse-forbidden"):
                    pass
            assert (api_err.value.status, api_err.value.code) == (403, "event_stream_rejected")

            # SSE wrong Content-Type -> TransportError("invalid_event_stream")
            with pytest.raises(TransportError, match="invalid_event_stream"):
                async for _ in transport.stream("/sse-wrong-ct"):
                    pass

            # SSE with blank lines, comments, and non-data fields
            items = [item async for item in transport.stream("/sse-rich")]
            assert items == [{"cursor": 1}]

            # SSE truncated before blank terminator -> truncated_event_stream
            with pytest.raises(TransportError, match="truncated_event_stream"):
                async for _ in transport.stream("/sse-truncated"):
                    pass

            # SSE frame exceeding max_bytes -> event_too_large
            with pytest.raises(TransportError, match="event_too_large"):
                async for _ in transport.stream("/sse-too-large"):
                    pass

            # SSE invalid JSON frame -> invalid_event_stream
            with pytest.raises(TransportError, match="invalid_event_stream"):
                async for _ in transport.stream("/sse-bad-json"):
                    pass

            # SSE readline timeout -> transport_unavailable
            with pytest.raises(TransportError, match="transport_unavailable"):
                async for _ in transport.stream("/sse-stall"):
                    pass

        try:
            asyncio.run(exercise())
        finally:
            unblock.set()

    # Unreachable server -> transport_unavailable
    dead = ClientHTTPTransport(f"http://127.0.0.1:{unused_localhost_port()}", timeout=1)
    with pytest.raises(TransportError, match="transport_unavailable"):
        asyncio.run(dead.request("GET", "/"))


@pytest.mark.skipif(shutil.which("openssl") is None, reason="openssl required for local TLS test")
def test_client_http_transport_supports_https_ssl_context(tmp_path: Path) -> None:
    server_ctx, client_ctx = mint_local_tls(tmp_path)

    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *args: Any) -> None:
            pass

        def do_GET(self) -> None:
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.end_headers()
            self.wfile.write(b'{"secure": true}')

    with serve_http(Handler, ssl_context=server_ctx) as base:
        reply = asyncio.run(ClientHTTPTransport(base, ssl_context=client_ctx).request("GET", "/"))
        assert (reply.status, reply.body) == (200, {"secure": True})
