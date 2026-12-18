"""Deterministic behavioral scenarios for effect adapter registry, webhook, artifact, and git adapters."""

import asyncio
import hashlib
import ssl
from dataclasses import replace
from pathlib import Path
from typing import Any

from praxis.effects import IRREVERSIBLE, reconcilable, require_reconcilable
from praxis.effects.artifact import ArtifactPublishAdapter, HTTPObjectStore, SnapshotArtifacts
from praxis.effects.git import GitCommitAdapter
from praxis.effects.webhook import WebhookMessageAdapter
from praxis.kernel.effect_service import EffectReceipt
from praxis.kernel.effects import Effect, EffectKind, artifact_publish, git_commit, message_send
from praxis.transport.http import TransportError
from praxis.validators.policy import VerificationReport
from praxis.workspaces.local import LocalWorkspaces


class RecordingTransport:
    def __init__(self, handler: Any):
        self.handler = handler
        self.calls: list[tuple[str, str, dict[str, Any] | None]] = []

    async def request(
        self, method: str, path: str, body: dict[str, Any] | None = None
    ) -> dict[str, Any]:
        self.calls.append((method, path, body))
        return self.handler(method, path, body)


class InMemoryObjects:
    def __init__(self, put_error: Exception | None = None, get_error: Exception | None = None):
        self.objects: dict[str, bytes] = {}
        self.puts: list[tuple[str, bytes, str]] = []
        self.gets: list[str] = []
        self.put_error = put_error
        self.get_error = get_error

    async def put(self, path: str, content: bytes, media_type: str) -> None:
        self.puts.append((path, content, media_type))
        if self.put_error is not None:
            raise self.put_error
        self.objects[path] = content

    async def get(self, path: str) -> bytes | None:
        self.gets.append(path)
        if self.get_error is not None:
            raise self.get_error
        return self.objects.get(path)


class FixedSource:
    def __init__(self, value: bytes | Exception):
        self.value = value

    def read(self, effect: Effect) -> bytes:
        if isinstance(self.value, Exception):
            raise self.value
        return self.value


class ApplyOnlyAdapter:
    async def apply(self, effect: Effect) -> EffectReceipt:
        return EffectReceipt(True, "ok")


def receipt_tuple(receipt: EffectReceipt | None) -> tuple[bool, str, str | None] | None:
    if receipt is None:
        return None
    return (receipt.applied, receipt.reason, receipt.external_id)


def init_empty_repo(path: Path) -> Path:
    (path / ".git" / "objects").mkdir(parents=True)
    (path / ".git" / "refs" / "heads").mkdir(parents=True)
    (path / ".git" / "HEAD").write_text("ref: refs/heads/main\n", encoding="utf-8", newline="\n")
    return path


def scenario_irreversible_kinds_and_reconcilable_flags(tmp_path):
    webhook = WebhookMessageAdapter(RecordingTransport(lambda m, p, b: {}))
    artifact = ArtifactPublishAdapter(InMemoryObjects(), FixedSource(b""), lambda _: None)
    git_adapter = GitCommitAdapter({"repo": str(tmp_path)})
    return (
        tuple(sorted(kind.value for kind in IRREVERSIBLE)),
        reconcilable(webhook),
        reconcilable(artifact),
        reconcilable(git_adapter),
        reconcilable(ApplyOnlyAdapter()),
    )


def scenario_require_reconcilable_rejects_artifact_without_lookup():
    return require_reconcilable({EffectKind.ARTIFACT_PUBLISH: ApplyOnlyAdapter()})


def scenario_require_reconcilable_allows_git_without_lookup():
    return require_reconcilable({EffectKind.GIT_COMMIT: ApplyOnlyAdapter()})


def scenario_webhook_custom_paths_and_percent_encoding():
    async def exercise():
        transport = RecordingTransport(
            lambda m, p, b: {"id": "m-9"} if m == "POST" else {"delivered": True, "id": "m-9"}
        )
        adapter = WebhookMessageAdapter(transport, send_path="/hook/send", status_path="/hook/status/")
        eff = replace(
            message_send("p1", "a1", "alerts", "hello"),
            effect_id="e1",
            idempotency_key="a/b?c=1#d e",
        )
        applied = await adapter.apply(eff)
        looked = await adapter.lookup("a/b?c=1#d e")
        return (receipt_tuple(applied), receipt_tuple(looked), tuple(transport.calls))

    return asyncio.run(exercise())


def scenario_webhook_status_code_classification():
    async def exercise():
        eff = replace(message_send("p1", "a1", "ops", "hi"), effect_id="e1", idempotency_key="k1")
        results = []
        for code in (400, 404, 408, 422, 429, 500, None):
            def handler(m: str, p: str, b: Any, status: int | None = code) -> dict[str, Any]:
                raise TransportError("http_error" if status is not None else "transport_unavailable", status)

            adapter = WebhookMessageAdapter(RecordingTransport(handler))
            try:
                rec = await adapter.apply(eff)
                results.append((code, "receipt", receipt_tuple(rec)))
            except TransportError as exc:
                results.append((code, "error", (exc.code, exc.status)))
        return tuple(results)

    return asyncio.run(exercise())


def scenario_webhook_lookup_edge_responses():
    async def exercise():
        outcomes = []
        for body in (
            {"delivered": True, "id": "ok-1"},
            {"delivered": True, "id": ""},
            {"delivered": True, "id": 7},
            {"delivered": False},
            {"delivered": 1},
            {},
        ):
            adapter = WebhookMessageAdapter(RecordingTransport(lambda m, p, b, resp=body: resp))
            outcomes.append(receipt_tuple(await adapter.lookup("k1")))

        def not_found(m: str, p: str, b: Any) -> dict[str, Any]:
            raise TransportError("http_error", 404)

        def server_err(m: str, p: str, b: Any) -> dict[str, Any]:
            raise TransportError("http_error", 503)

        outcomes.append(receipt_tuple(await WebhookMessageAdapter(RecordingTransport(not_found)).lookup("k1")))
        outcomes.append(receipt_tuple(await WebhookMessageAdapter(RecordingTransport(server_err)).lookup("k1")))
        return tuple(outcomes)

    return asyncio.run(exercise())


def scenario_webhook_relative_send_path_error():
    return WebhookMessageAdapter(RecordingTransport(lambda m, p, b: {}), send_path="messages")


def scenario_webhook_protocol_relative_status_path_error():
    return WebhookMessageAdapter(RecordingTransport(lambda m, p, b: {}), status_path="//messages")


def scenario_artifact_empty_bytes_and_root_prefix():
    async def exercise():
        store = InMemoryObjects()
        digest = hashlib.sha256(b"").hexdigest()
        adapter = ArtifactPublishAdapter(store, FixedSource(b""), lambda k: digest, prefix="/")
        eff = replace(
            artifact_publish("p1", "a1", "bucket", "snap:empty", "application/octet-stream"),
            effect_id="e1",
            idempotency_key="dir/k?1",
        )
        applied = await adapter.apply(eff)
        looked = await adapter.lookup("dir/k?1")
        missing = await adapter.lookup("other")
        return (
            receipt_tuple(applied),
            receipt_tuple(looked),
            receipt_tuple(missing),
            tuple(store.puts),
            tuple(store.gets),
        )

    return asyncio.run(exercise())


def scenario_artifact_status_classification_and_foreign_bytes():
    async def exercise():
        eff = replace(
            artifact_publish("p1", "a1", "bucket", "snap:out", "text/plain"),
            effect_id="e1",
            idempotency_key="k1",
        )
        statuses = []
        for code in (400, 408, 422, 429, 502):
            store = InMemoryObjects(put_error=TransportError("http_error", code))
            adapter = ArtifactPublishAdapter(store, FixedSource(b"data"), lambda _: None)
            try:
                rec = await adapter.apply(eff)
                statuses.append((code, "receipt", receipt_tuple(rec)))
            except TransportError as exc:
                statuses.append((code, "error", (exc.code, exc.status)))

        denied = await ArtifactPublishAdapter(
            InMemoryObjects(), FixedSource(PermissionError("artifact_not_verified")), lambda _: None
        ).apply(eff)

        foreign_store = InMemoryObjects()
        foreign_store.objects["/artifacts/k1"] = b"foreign"
        foreign_lookup = await ArtifactPublishAdapter(
            foreign_store, FixedSource(b""), lambda _: hashlib.sha256(b"ours").hexdigest()
        ).lookup("k1")

        offline_lookup = await ArtifactPublishAdapter(
            InMemoryObjects(get_error=TransportError("transport_unavailable")), FixedSource(b""), lambda _: None
        ).lookup("k1")

        return (tuple(statuses), receipt_tuple(denied), receipt_tuple(foreign_lookup), receipt_tuple(offline_lookup))

    return asyncio.run(exercise())


def scenario_artifact_relative_prefix_error():
    return ArtifactPublishAdapter(InMemoryObjects(), FixedSource(b""), lambda _: None, prefix="artifacts")


def scenario_snapshot_artifacts_verified_and_errors(tmp_path):
    workspaces = LocalWorkspaces(tmp_path / "ws")
    handle = workspaces.create("proc-1")
    ws_dir = workspaces.path_for(handle, "proc-1")
    content = b"verified-bytes\x00\nend"
    (ws_dir / "file.bin").write_bytes(content)
    snap = workspaces.snapshot(handle)
    (ws_dir / "file.bin").write_bytes(b"changed-live")
    sha = hashlib.sha256(content).hexdigest()
    report = VerificationReport(snap.snapshot_id, True, (), (), (), (), True)
    source = SnapshotArtifacts(workspaces, lambda pid: report if pid == "proc-1" else None)

    def make_art(ref: str, digest: str | None) -> Effect:
        base = artifact_publish("proc-1", "a1", "bucket", ref, "application/octet-stream")
        if digest is None:
            return base
        payload = dict(base.payload)
        payload["metadata"] = {"sha256": digest}
        return replace(base, payload=payload)

    good = source.read(make_art(f"{snap.snapshot_id}:file.bin", sha))
    errors = []
    for eff in (
        make_art(f"{snap.snapshot_id}:", sha),
        make_art(f"{snap.snapshot_id}:missing.bin", sha),
        make_art(f"{snap.snapshot_id}:file.bin", "0" * 64),
    ):
        try:
            source.read(eff)
            errors.append("ok")
        except PermissionError as exc:
            errors.append(str(exc))
    return (good, tuple(errors))


def scenario_http_object_store_invalid_scheme_error():
    return HTTPObjectStore("ftp://127.0.0.1:9000")


def scenario_http_object_store_http_tls_error():
    return HTTPObjectStore("http://127.0.0.1:9000", ssl_context=ssl.create_default_context())


def scenario_git_adapter_empty_repositories_error():
    return GitCommitAdapter({})


def scenario_git_adapter_commit_refusals_and_lookup_shape(tmp_path):
    async def exercise():
        repo = init_empty_repo(tmp_path / "repo")
        adapter = GitCommitAdapter({"main": str(repo)})

        empty_lookup = await adapter.lookup("k-missing")
        unknown_repo = await adapter.apply(
            replace(git_commit("p1", "a1", "other", "m", ""), effect_id="e0", idempotency_key="k0")
        )
        bad_head = await adapter.apply(
            replace(git_commit("p1", "a1", "main", "m", "0" * 40), effect_id="e1", idempotency_key="k1")
        )
        clean_tree = await adapter.apply(
            replace(git_commit("p1", "a1", "main", "m", ""), effect_id="e2", idempotency_key="k2")
        )

        (repo / "data.txt").write_text("v1\n", encoding="utf-8", newline="\n")
        committed = await adapter.apply(
            replace(git_commit("p1", "a1", "main", "initial", ""), effect_id="e3", idempotency_key="k3")
        )
        found = await adapter.lookup("k3")
        clean_after = await adapter.apply(
            replace(
                git_commit("p1", "a1", "main", "noop", committed.external_id or ""),
                effect_id="e4",
                idempotency_key="k4",
            )
        )
        return (
            receipt_tuple(empty_lookup),
            receipt_tuple(unknown_repo),
            receipt_tuple(bad_head),
            receipt_tuple(clean_tree),
            (
                committed.applied,
                committed.reason,
                len(committed.external_id or ""),
                found == committed,
            ),
            receipt_tuple(clean_after),
        )

    return asyncio.run(exercise())
