"""Behavioral coverage tests for praxis.api and praxis.remote."""

import asyncio
import base64
import json
from pathlib import Path
from typing import Any

import pytest

from praxis.api.asgi import Application
from praxis.api.auth import Actor, SecurityHooks
from praxis.api.service import APIError, ControlPlane
from praxis.executors.fake import FakeExecutor
from praxis.executors.features import ExecutorFeatures
from praxis.executors.outcomes import Outcome, OutcomeStatus
from praxis.executors.protocol import ControlResult, ExecutionRequest
from praxis.kernel.authority import Authority
from praxis.kernel.capabilities import Resource
from praxis.kernel.effect_service import EffectPolicy, EffectService
from praxis.kernel.effects import message_send
from praxis.kernel.lifecycle import State
from praxis.kernel.lineage import Lineage
from praxis.kernel.process import ProcessRecords
from praxis.kernel.runtime import Kernel
from praxis.kernel.spec import ProcessSpec
from praxis.remote.asgi import WorkerApplication
from praxis.remote.bundle import WorkspaceBundle
from praxis.remote.delegation import ChildDelegation, DelegationError
from praxis.remote.dispatch import Dispatch
from praxis.remote.heartbeat import Heartbeats, RegistryRPC, WorkerCapabilities
from praxis.remote.node import WorkerNode
from praxis.remote.placement import DistributedScheduler, WorkerPlacement, WorkerPlacementPolicy
from praxis.remote.recovery import OrphanRecovery
from praxis.remote.secrets import WorkerSecrets
from praxis.remote.workers import Worker, WorkerError, WorkerRegistry
from praxis.storage.memory import MemoryStore
from praxis.storage.sqlite import SQLiteStore
from praxis.workspaces.local import LocalWorkspaces


def _trusted_hooks(identity: str = "operator") -> SecurityHooks:
    return SecurityHooks(
        authenticate=lambda headers: Actor(identity),
        authorize=lambda actor, action, process: True,
    )


def _make_kernel(tmp_path: Path, *, records: Any | None = None, executor: Any | None = None) -> Kernel:
    return Kernel(
        MemoryStore() if records is None else records,
        LocalWorkspaces(tmp_path / "ws"),
        {"fake": FakeExecutor() if executor is None else executor},
        authority=Authority(execution_defaults=frozenset({"fake"})),
    )


async def _asgi_request(
    app: Any,
    method: str,
    path: str,
    chunks: list[dict[str, Any]] | None = None,
    *,
    headers: tuple[tuple[bytes, bytes], ...] = (),
    scope_type: str = "http",
    query_string: bytes = b"",
) -> list[dict[str, Any]]:
    messages = list(chunks) if chunks is not None else [{"type": "http.request", "body": b"{}"}]
    sent: list[dict[str, Any]] = []

    async def receive() -> dict[str, Any]:
        return messages.pop(0)

    async def send(message: dict[str, Any]) -> None:
        sent.append(message)

    scope: dict[str, Any] = {"type": scope_type}
    if scope_type == "http":
        scope.update({"method": method, "path": path, "headers": headers, "query_string": query_string})
    await app(scope, receive, send)
    return sent


def _dispatch_for(
    worker_id: str = "w",
    generation: int = 1,
    process_id: str = "p",
    attempt_id: str = "a",
    executor: str = "fake",
    *,
    spec: ProcessSpec | None = None,
    bundle: WorkspaceBundle | None = None,
) -> Dispatch:
    process_spec = spec or ProcessSpec("task", executor)
    workspace_bundle = bundle or WorkspaceBundle(())
    lineage = Lineage(process_id, attempt_id)
    return Dispatch(
        worker_id=worker_id,
        generation=generation,
        process_id=process_id,
        attempt_id=attempt_id,
        executor=executor,
        spec_json=process_spec.to_json(),
        workspace_json=workspace_bundle.to_json(),
        lineage_json=lineage.to_json(),
    )


# ---------------------------------------------------------------------------
# praxis.api.auth & praxis.api.asgi
# ---------------------------------------------------------------------------


def test_actor_rejects_empty_and_non_string_identity():
    for invalid in ("", "   ", 123, None):
        with pytest.raises(ValueError, match="authenticated actor identity required"):
            Actor(invalid)  # type: ignore[arg-type]


def test_api_asgi_lifespan_non_http_and_auth_hook_exceptions(tmp_path):
    async def exercise():
        app = Application(ControlPlane(_make_kernel(tmp_path)), _trusted_hooks())
        # Lifespan protocol ignores unknown events and acknowledges startup & shutdown.
        sent = await _asgi_request(
            app,
            "",
            "",
            chunks=[
                {"type": "lifespan.startup"},
                {"type": "lifespan.noop"},
                {"type": "lifespan.shutdown"},
            ],
            scope_type="lifespan",
        )
        assert [m["type"] for m in sent] == ["lifespan.startup.complete", "lifespan.shutdown.complete"]

        # Non-HTTP, non-lifespan scopes (e.g., websocket) return silently.
        ws_sent = await _asgi_request(app, "", "", chunks=[], scope_type="websocket")
        assert ws_sent == []

        # Authenticator exception fails closed with 401.
        def broken_auth(_headers):
            raise RuntimeError("auth backend down")

        auth_app = Application(
            ControlPlane(_make_kernel(tmp_path / "a")),
            SecurityHooks(authenticate=broken_auth, authorize=lambda a, act, p: True),
        )
        res = await _asgi_request(auth_app, "GET", "/v1/health")
        assert res[0]["status"] == 401
        assert json.loads(res[1]["body"])["error"]["code"] == "authentication_required"

        # Authorizer exception fails closed with 403.
        def broken_authz(_actor, _action, _identity):
            raise RuntimeError("policy engine down")

        authz_app = Application(
            ControlPlane(_make_kernel(tmp_path / "b")),
            SecurityHooks(authenticate=lambda h: Actor("op"), authorize=broken_authz),
        )
        res = await _asgi_request(authz_app, "GET", "/v1/health")
        assert res[0]["status"] == 403
        assert json.loads(res[1]["body"])["error"]["code"] == "action_denied"

    asyncio.run(exercise())


def test_api_asgi_body_bounds_disconnect_streaming_chunks_and_routing_edges(tmp_path):
    async def exercise():
        kernel = _make_kernel(tmp_path)

        class CustomControlPlane(ControlPlane):
            async def decide_effect(self, effect_id: str, data: dict[str, Any], actor: str) -> tuple[int, dict[str, Any]]:
                return 200, {"effect_id": effect_id, "decided": True, "actor": actor}

        app = Application(CustomControlPlane(kernel), _trusted_hooks("alice"))

        # Client disconnects mid-request body: no HTTP response sent.
        disconnected = await _asgi_request(
            app,
            "POST",
            "/v1/processes",
            chunks=[{"type": "http.disconnect"}],
        )
        assert disconnected == []

        # Oversized body (> 1 MiB) rejected with 413.
        too_large = await _asgi_request(
            app,
            "POST",
            "/v1/processes",
            chunks=[{"type": "http.request", "body": b"x" * (1048576 + 1), "more_body": False}],
        )
        assert too_large[0]["status"] == 413
        assert json.loads(too_large[1]["body"])["error"]["code"] == "request_too_large"

        # Multi-chunk body concatenated across more_body=True frames.
        chunked = await _asgi_request(
            app,
            "POST",
            "/v1/processes",
            chunks=[
                {"type": "http.request", "body": b'{"objective": "chunked", ', "more_body": True},
                {"type": "http.request", "body": b'"executor": "fake"}', "more_body": False},
            ],
        )
        assert chunked[0]["status"] == 202
        pid = json.loads(chunked[1]["body"])["process_id"]
        await kernel.tasks[pid]

        # Non-object JSON body rejected with 422 object_request_required.
        non_obj = await _asgi_request(
            app,
            "POST",
            "/v1/processes",
            chunks=[{"type": "http.request", "body": b"[1, 2, 3]"}],
        )
        assert non_obj[0]["status"] == 422
        assert json.loads(non_obj[1]["body"])["error"]["code"] == "object_request_required"

        # Malformed JSON triggers 422 invalid_request.
        bad_json = await _asgi_request(
            app,
            "POST",
            "/v1/processes",
            chunks=[{"type": "http.request", "body": b"{not-json"}],
        )
        assert bad_json[0]["status"] == 422
        assert json.loads(bad_json[1]["body"])["error"]["code"] == "invalid_request"

        # POST route whose response has no process_id in kernel.processes skips api.action audit append.
        before_audit = [e for e in kernel.events if e.type == "api.action"]
        decided = await _asgi_request(app, "POST", "/v1/effects/eff-1/decision")
        assert decided[0]["status"] == 200
        assert json.loads(decided[1]["body"])["decided"] is True
        assert len([e for e in kernel.events if e.type == "api.action"]) == len(before_audit)

        # Unmatched HTTP methods / subpaths return 404 route_not_found.
        for method, path in [
            ("DELETE", f"/v1/processes/{pid}/approvals"),
            ("GET", f"/v1/processes/{pid}/unknown"),
            ("GET", "/v1/unknown"),
        ]:
            missing = await _asgi_request(app, method, path)
            assert missing[0]["status"] == 404
            assert json.loads(missing[1]["body"])["error"]["code"] == "route_not_found"

    asyncio.run(exercise())


# ---------------------------------------------------------------------------
# praxis.api.service
# ---------------------------------------------------------------------------


def test_control_plane_submission_store_tree_and_event_validation(tmp_path):
    async def exercise():
        # Non-ProcessStore (ProcessRecords) kernel rejects durable idempotency & event queries.
        mem_kernel = _make_kernel(tmp_path / "rec", records=ProcessRecords(tmp_path / "records"))
        mem_service = ControlPlane(mem_kernel)
        with pytest.raises(APIError) as exc:
            mem_service.submit({"objective": "task", "executor": "fake"}, idempotency_key="")
        assert exc.value.status == 422 and exc.value.code == "invalid_idempotency_key"

        with pytest.raises(APIError) as exc:
            mem_service.submit({"objective": "task", "executor": "fake"}, idempotency_key="k" * 201)
        assert exc.value.status == 422 and exc.value.code == "invalid_idempotency_key"

        with pytest.raises(APIError) as exc:
            mem_service.submit({"objective": "task", "executor": "fake"}, idempotency_key="k1")
        assert exc.value.status == 503 and exc.value.code == "durable_submission_unavailable"

        # Submitting a spec asserting capabilities is rejected by kernel.create -> 422 submission_rejected.
        with pytest.raises(APIError) as exc:
            mem_service.submit({"objective": "task", "executor": "fake", "capabilities": [{"resource": "secret"}]})
        assert exc.value.status == 422 and exc.value.code == "submission_rejected"

        submitted = mem_service.submit({"objective": "task", "executor": "fake"})
        pid = submitted["process_id"]
        await mem_kernel.tasks[pid]

        with pytest.raises(APIError) as exc:
            mem_service.events(pid, after=-1)
        assert exc.value.status == 422 and exc.value.code == "invalid_event_cursor"

        with pytest.raises(APIError) as exc:
            mem_service.events(pid)
        assert exc.value.status == 503 and exc.value.code == "event_store_unavailable"

        with pytest.raises(APIError) as exc:
            mem_service.effect_events("op", after=-1)
        assert exc.value.status == 422 and exc.value.code == "invalid_event_cursor"

        with pytest.raises(APIError) as exc:
            mem_service.effect_events("op", after=0)
        assert exc.value.status == 503 and exc.value.code == "event_store_unavailable"

        # Durable store: idempotency scan skips unrelated events and cursor-ahead fails with 409.
        durable_kernel = _make_kernel(tmp_path / "durable")
        durable_service = ControlPlane(durable_kernel)
        first = durable_service.submit({"objective": "first", "executor": "fake"}, idempotency_key="key-a")
        second = durable_service.submit({"objective": "second", "executor": "fake"}, idempotency_key="key-b")
        await asyncio.gather(*durable_kernel.tasks.values())
        assert first["process_id"] != second["process_id"]

        with pytest.raises(APIError) as exc:
            durable_service.events(first["process_id"], after=999999)
        assert exc.value.status == 409 and exc.value.code == "event_cursor_ahead"

        # Corrupt cyclic process tree fails with 500 process_tree_corrupt.
        durable_kernel.processes[first["process_id"]].parent_id = second["process_id"]
        durable_kernel.processes[second["process_id"]].parent_id = first["process_id"]
        with pytest.raises(APIError) as exc:
            durable_service.inspect_tree(first["process_id"])
        assert exc.value.status == 500 and exc.value.code == "process_tree_corrupt"

    asyncio.run(exercise())


def test_control_plane_control_retry_effects_plan_and_signal_intervention(tmp_path):
    async def exercise():
        store = SQLiteStore(tmp_path / "db")
        try:
            authority = Authority(execution_defaults=frozenset({"fake"}))
            kernel = Kernel(
                store,
                LocalWorkspaces(tmp_path / "ws"),
                {"fake": FakeExecutor(Outcome(OutcomeStatus.FAILED, "transient", retryable=True))},
                authority=authority,
            )
            no_effects = ControlPlane(kernel)
            submitted = no_effects.submit({"objective": "work", "executor": "fake"})
            pid = submitted["process_id"]
            await kernel.tasks[pid]
            attempt = kernel.processes[pid].attempt_id

            # Unknown control operation -> 422.
            with pytest.raises(APIError) as exc:
                await no_effects.control(pid, {"operation": "teleport", "attempt_id": attempt})
            assert exc.value.status == 422 and exc.value.code == "unknown_control_operation"

            # Invalid retryable_reasons -> 409 control_rejected and audited api.control event.
            with pytest.raises(APIError) as exc:
                await no_effects.control(
                    pid,
                    {"operation": "retry", "attempt_id": attempt, "retry": {"retryable_reasons": [123]}},
                )
            assert exc.value.status == 409 and exc.value.code == "control_rejected"

            # Valid retryable_reasons list is converted to frozenset and starts a fresh attempt.
            kernel.executors["fake"] = FakeExecutor()
            retried = await no_effects.control(
                pid,
                {"operation": "retry", "attempt_id": attempt, "retry": {"retryable_reasons": ["transient"]}},
            )
            assert retried["control"]["applied"] is True
            await kernel.tasks[pid]

            # Effect-dependent endpoints return 503 when EffectService is not configured.
            with pytest.raises(APIError) as exc:
                no_effects.pending_approvals(pid)
            assert exc.value.status == 503 and exc.value.code == "effect_service_unavailable"

            with pytest.raises(APIError) as exc:
                no_effects.pending_effects("op")
            assert exc.value.status == 503 and exc.value.code == "effect_service_unavailable"

            with pytest.raises(APIError) as exc:
                no_effects.resolve_approval(pid, {})
            assert exc.value.status == 503 and exc.value.code == "effect_service_unavailable"

            with pytest.raises(APIError) as exc:
                await no_effects.effect_operation(pid, "e1", "apply", {})
            assert exc.value.status == 503 and exc.value.code == "effect_service_unavailable"

            # Base ControlPlane defaults for decide_effect & materialize_plan.
            with pytest.raises(APIError) as exc:
                await no_effects.decide_effect("e1", {}, "op")
            assert exc.value.status == 503 and exc.value.code == "signed_decisions_unavailable"

            with pytest.raises(APIError) as exc:
                await no_effects.materialize_plan(pid, "op")
            assert exc.value.status == 404 and exc.value.code == "route_not_found"

            # Configured EffectService error branches.
            effects = EffectService(store, authority)
            service = ControlPlane(kernel, effects)
            p1 = kernel.create(ProcessSpec("p1", "fake"))
            p2 = kernel.create(ProcessSpec("p2", "fake"))
            authority.issue(p1.process_id, Resource.EFFECT, frozenset({"stage"}), "chan")
            authority.issue(p1.process_id, Resource.EFFECT, frozenset({"apply"}), "message:chan")
            authority.issue(p2.process_id, Resource.EFFECT, frozenset({"approve"}), "chan")
            staged = effects.stage(message_send(p1.process_id, p1.attempt_id, "chan", "hello"))
            effects.apply_policy(staged.effect_id, staged.version, EffectPolicy.HUMAN, actor=p2.process_id, reason="check")

            # resolve_approval: wrong process_id -> 409 stale_effect_process.
            with pytest.raises(APIError) as exc:
                service.resolve_approval(
                    p2.process_id,
                    {
                        "effect_id": staged.effect_id,
                        "attempt_id": p2.attempt_id,
                        "version": staged.version,
                        "approved": True,
                        "actor": p2.process_id,
                        "reason": "ok",
                    },
                )
            assert exc.value.status == 409 and exc.value.code == "stale_effect_process"

            # resolve_approval: wrong attempt_id -> 409 stale_process_attempt.
            with pytest.raises(APIError) as exc:
                service.resolve_approval(
                    p1.process_id,
                    {
                        "effect_id": staged.effect_id,
                        "attempt_id": "stale",
                        "version": staged.version,
                        "approved": True,
                        "actor": p2.process_id,
                        "reason": "ok",
                    },
                )
            assert exc.value.status == 409 and exc.value.code == "stale_process_attempt"

            # resolve_approval: blank reason -> 409 approval_rejected.
            with pytest.raises(APIError) as exc:
                service.resolve_approval(
                    p1.process_id,
                    {
                        "effect_id": staged.effect_id,
                        "attempt_id": p1.attempt_id,
                        "version": staged.version,
                        "approved": True,
                        "actor": p2.process_id,
                        "reason": "   ",
                    },
                )
            assert exc.value.status == 409 and exc.value.code == "approval_rejected"

            # effect_operation error branches.
            with pytest.raises(APIError) as exc:
                await service.effect_operation(p1.process_id, staged.effect_id, "delete", {})
            assert exc.value.status == 404 and exc.value.code == "route_not_found"

            with pytest.raises(APIError) as exc:
                await service.effect_operation(p1.process_id, "missing-effect", "apply", {"attempt_id": p1.attempt_id, "version": 1})
            assert exc.value.status == 404 and exc.value.code == "effect_not_found"

            with pytest.raises(APIError) as exc:
                await service.effect_operation(p2.process_id, staged.effect_id, "apply", {"attempt_id": p2.attempt_id, "version": 1})
            assert exc.value.status == 404 and exc.value.code == "effect_not_found"

            with pytest.raises(APIError) as exc:
                await service.effect_operation(p1.process_id, staged.effect_id, "apply", {"attempt_id": p1.attempt_id, "version": "1"})
            assert exc.value.status == 422 and exc.value.code == "effect_version_required"

            # Interventions: invalid kind/fields -> 422; signal kind dispatches control signal.
            with pytest.raises(APIError) as exc:
                await service.intervene(
                    p1.process_id,
                    {"attempt_id": p1.attempt_id, "kind": "unknown", "content": "x", "actor": "op", "reason": "why"},
                )
            assert exc.value.status == 422 and exc.value.code == "invalid_intervention"

            signal_res = await service.intervene(
                p1.process_id,
                {"attempt_id": p1.attempt_id, "kind": "signal", "content": "interrupt", "actor": "op", "reason": "pause"},
            )
            assert signal_res["recorded"] is True
            assert signal_res["control"]["process_id"] == p1.process_id
        finally:
            store.close()

    asyncio.run(exercise())


# ---------------------------------------------------------------------------
# praxis.remote.asgi
# ---------------------------------------------------------------------------


def test_worker_asgi_protocol_bounds_and_validation():
    class EchoNode:
        async def rpc(self, data: dict[str, Any], credential: str) -> dict[str, Any]:
            return {"echo": data, "cred": credential}

    async def exercise():
        app = WorkerApplication(EchoNode())

        # Non-HTTP scope ignored.
        assert await _asgi_request(app, "", "", chunks=[], scope_type="lifespan") == []

        # Wrong path or method -> 409 worker_route_not_found.
        wrong_route = await _asgi_request(app, "GET", "/v1/worker")
        assert wrong_route[0]["status"] == 409
        assert json.loads(wrong_route[1]["body"]) == {"error": {"code": "worker_route_not_found"}}

        # Disconnect mid-body returns silently.
        auth = ((b"authorization", b"Bearer tok"),)
        assert await _asgi_request(app, "POST", "/v1/worker", chunks=[{"type": "http.disconnect"}], headers=auth) == []
        # Without a bearer credential the request is refused before the body is read.
        refused = await _asgi_request(app, "POST", "/v1/worker", chunks=[])
        assert refused[0]["status"] == 403

        # Body exceeding 16 MiB rejected with 409 worker_request_too_large.
        oversized = await _asgi_request(
            app,
            "POST",
            "/v1/worker",
            chunks=[{"type": "http.request", "body": b"a" * (16 * 1024 * 1024 + 1)}],
            headers=auth,
        )
        assert oversized[0]["status"] == 409
        assert json.loads(oversized[1]["body"]) == {"error": {"code": "worker_request_too_large"}}

        # Multi-chunk body concatenated properly.
        chunked = await _asgi_request(
            app,
            "POST",
            "/v1/worker",
            chunks=[
                {"type": "http.request", "body": b'{"op":', "more_body": True},
                {"type": "http.request", "body": b'"ping"}', "more_body": False},
            ],
            headers=((b"authorization", b"Bearer tok"),),
        )
        assert chunked[0]["status"] == 200
        assert json.loads(chunked[1]["body"]) == {"echo": {"op": "ping"}, "cred": "Bearer tok"}

        # Non-object JSON body -> 422 invalid_worker_request.
        non_obj = await _asgi_request(
            app,
            "POST",
            "/v1/worker",
            chunks=[{"type": "http.request", "body": b"[1, 2]"}],
            headers=auth,
        )
        assert non_obj[0]["status"] == 422
        assert json.loads(non_obj[1]["body"]) == {"error": {"code": "invalid_worker_request"}}

    asyncio.run(exercise())


# ---------------------------------------------------------------------------
# praxis.remote.bundle
# ---------------------------------------------------------------------------


def test_workspace_bundle_validation_and_restore_replaces_subdirectories(tmp_path):
    # Not a tuple or too many entries.
    with pytest.raises(ValueError, match="workspace_bundle_too_large"):
        WorkspaceBundle([])  # type: ignore[arg-type]

    # Malformed entry shape.
    with pytest.raises(ValueError, match="invalid_bundle_entry"):
        WorkspaceBundle((("a", "YQ=="),))  # type: ignore[arg-type]

    # Invalid paths: empty, backslash, NUL, absolute, traversal, dot, non-normalized, duplicate.
    for bad_entries in [
        (("", None, 0o755),),
        (("a\\b", None, 0o755),),
        (("a\x00b", None, 0o755),),
        (("/etc/passwd", None, 0o755),),
        (("../escape", None, 0o755),),
        ((".", None, 0o755),),
        (("a//b", None, 0o755),),
        (("dup", "", 0o644), ("dup", "", 0o644)),
    ]:
        with pytest.raises(ValueError, match="invalid_bundle_path"):
            WorkspaceBundle(bad_entries)

    # Invalid file mode.
    for bad_mode in (True, -1, 0o1000):
        with pytest.raises(ValueError, match="invalid_bundle_mode"):
            WorkspaceBundle((("file.txt", "", bad_mode),))

    # Non-string file content.
    with pytest.raises(ValueError, match="invalid_bundle_content"):
        WorkspaceBundle((("file.txt", 123, 0o644),))  # type: ignore[arg-type]

    # Total decoded content > 8 MiB.
    big_b64 = base64.b64encode(b"x" * (4 * 1024 * 1024 + 1)).decode()
    with pytest.raises(ValueError, match="workspace_bundle_too_large"):
        WorkspaceBundle((("a", big_b64, 0o644), ("b", big_b64, 0o644)))

    # File-directory conflict.
    with pytest.raises(ValueError, match="bundle_file_directory_conflict"):
        WorkspaceBundle((("a", "", 0o644), ("a/b", "", 0o644)))

    # Malformed JSON envelopes.
    for raw in ("[]", "{}", '{"entries": [], "extra": 1}', '{"entries": "bad"}'):
        with pytest.raises(ValueError, match="invalid_workspace_bundle"):
            WorkspaceBundle.from_json(raw)

    # Restore clears pre-existing subdirectories via shutil.rmtree before writing new files.
    provider = LocalWorkspaces(tmp_path / "ws")
    handle = provider.create("p1")
    root = provider.path_for(handle, "p1")
    stale_dir = root / "stale_dir"
    stale_dir.mkdir()
    (stale_dir / "old.txt").write_text("old")
    (root / "old_root.txt").write_text("stale")

    bundle = WorkspaceBundle(
        (
            ("sub", None, 0o755),
            ("sub/fresh.txt", base64.b64encode(b"new").decode(), 0o644),
        )
    )
    bundle.restore(provider, handle)
    assert not stale_dir.exists()
    assert not (root / "old_root.txt").exists()
    assert (root / "sub").is_dir()
    assert (root / "sub" / "fresh.txt").read_text() == "new"


# ---------------------------------------------------------------------------
# praxis.remote.dispatch
# ---------------------------------------------------------------------------


def test_dispatch_validation_and_from_json_errors():
    valid = _dispatch_for()

    # Empty identity field.
    with pytest.raises(ValueError, match="invalid_dispatch_identity"):
        _dispatch_for(worker_id="")

    # Spec asserting capabilities cannot be dispatched.
    with pytest.raises(ValueError, match="dispatch_cannot_assert_authority"):
        _dispatch_for(spec=ProcessSpec("task", "fake", capabilities=[{"resource": "secret"}]))

    # Malformed JSON or missing fields wrap in ValueError("invalid_dispatch").
    for bad in ("{bad", "[]", json.dumps({"worker_id": "w"})):
        with pytest.raises(ValueError, match="invalid_dispatch"):
            Dispatch.from_json(bad)

    assert Dispatch.from_json(valid.to_json()) == valid


# ---------------------------------------------------------------------------
# praxis.remote.workers & praxis.remote.heartbeat
# ---------------------------------------------------------------------------


def test_worker_and_registry_validation_and_corruption_guards(tmp_path):
    # Worker dataclass validation.
    with pytest.raises(WorkerError, match="invalid_worker_identity"):
        Worker("   ", "owner", "boot")
    with pytest.raises(WorkerError, match="invalid_worker_generation"):
        Worker("w", "owner", "boot", generation=0)
    with pytest.raises(WorkerError, match="invalid_worker_record"):
        Worker.from_json("{bad-json")
    with pytest.raises(WorkerError, match="invalid_worker_record"):
        Worker.from_json(json.dumps({"worker_id": "w"}))

    store = SQLiteStore(tmp_path / "workers.db")
    try:
        mode = {"auth": "owner-a"}

        def auth(cred: str, _wid: str) -> str | None:
            if cred == "boom":
                raise RuntimeError("auth failure")
            return mode["auth"] if cred == "ok" else "owner-b"

        registry = WorkerRegistry(store, auth)

        # Auth callback exception -> worker_unauthorized.
        with pytest.raises(WorkerError, match="worker_unauthorized"):
            registry.register("w1", "boot1", 1, "boom")

        # replace_generation for nonexistent worker -> worker_not_found.
        with pytest.raises(WorkerError, match="worker_not_found"):
            registry.register("w1", "boot1", 1, "ok", replace_generation=1)

        # load nonexistent worker -> worker_not_found.
        with pytest.raises(WorkerError, match="worker_not_found"):
            registry.load("missing")

        # Register w1 under owner-a, then try registering under owner-b -> worker_owner_mismatch.
        w1 = registry.register("w1", "boot1", 1, "ok")
        assert w1.generation == 1
        with pytest.raises(WorkerError, match="worker_owner_mismatch"):
            registry.register("w1", "boot2", 1, "other", replace_generation=1)

        # Corrupt DB row where key != stored worker_id -> worker_identity_corrupt.
        corrupt = Worker("different-id", "owner-a", "boot1").to_json()
        with store._transaction() as conn:
            conn.execute("UPDATE workers SET body=? WHERE id=?", (corrupt, "w1"))
        with pytest.raises(WorkerError, match="worker_identity_corrupt"):
            registry.load("w1")
    finally:
        store.close()


def test_worker_capabilities_heartbeats_saturation_race_and_registry_rpc(tmp_path):
    # WorkerCapabilities validation.
    with pytest.raises(WorkerError, match="invalid_worker_executors"):
        WorkerCapabilities((), frozenset({"local"}), 1)
    with pytest.raises(WorkerError, match="duplicate_worker_executor"):
        WorkerCapabilities((ExecutorFeatures("a"), ExecutorFeatures("a")), frozenset({"local"}), 1)
    with pytest.raises(WorkerError, match="invalid_worker_workspaces"):
        WorkerCapabilities((ExecutorFeatures("a"),), frozenset(), 1)
    with pytest.raises(WorkerError, match="invalid_worker_capacity_version"):
        WorkerCapabilities((ExecutorFeatures("a"),), frozenset({"local"}), -1)
    with pytest.raises(WorkerError, match="invalid_worker_features"):
        WorkerCapabilities((ExecutorFeatures("a"),), frozenset({"local"}), 1, features=frozenset({"bogus"}))

    # from_json rejects non-list capability arrays & malformed payloads.
    with pytest.raises(WorkerError, match="invalid_worker_capabilities"):
        WorkerCapabilities.from_json(json.dumps({"executors": "not-list", "workspaces": [], "features": []}))

    store = SQLiteStore(tmp_path / "hb.db")
    try:
        triggers = {"replace_during_auth": False}
        registry_holder: list[WorkerRegistry] = []

        def auth(cred: str, worker_id: str) -> str | None:
            if cred == "raise":
                raise RuntimeError("transient auth error")
            if cred == "race" and triggers["replace_during_auth"]:
                triggers["replace_during_auth"] = False
                registry_holder[0].register(worker_id, "boot-2", 1, "good", replace_generation=1)
            return "owner" if cred in {"good", "race"} else None

        registry = WorkerRegistry(store, auth)
        registry_holder.append(registry)

        with pytest.raises(WorkerError, match="invalid_heartbeat_ttl"):
            Heartbeats(registry, ttl_seconds=0)
        with pytest.raises(WorkerError, match="invalid_heartbeat_ttl"):
            Heartbeats(registry, ttl_seconds=float("inf"))

        clock = [100.0]
        heartbeats = Heartbeats(registry, ttl_seconds=30, clock=lambda: clock[0])
        registry.register("w1", "boot-1", 1, "good")
        caps_zero = WorkerCapabilities((ExecutorFeatures("fake"),), frozenset({"local"}), capacity=0)

        # Auth exception during heartbeat -> worker_unauthorized.
        with pytest.raises(WorkerError, match="worker_unauthorized"):
            heartbeats.heartbeat("w1", 1, 1, caps_zero, "raise")

        # Invalid sequence (< 1 or bool) -> invalid_heartbeat_sequence.
        with pytest.raises(WorkerError, match="invalid_heartbeat_sequence"):
            heartbeats.heartbeat("w1", 1, 0, caps_zero, "good")

        # Saturated worker (capacity=0) is skipped by available() unless include_saturated=True.
        heartbeats.heartbeat("w1", 1, 1, caps_zero, "good")
        assert heartbeats.available() == {}
        assert "w1" in heartbeats.available(include_saturated=True)

        # TOCTOU guard: worker generation bumped after initial load fails inside BEGIN IMMEDIATE.
        triggers["replace_during_auth"] = True
        with pytest.raises(WorkerError, match="stale_worker_generation"):
            heartbeats.heartbeat("w1", 1, 2, caps_zero, "race")

        # RegistryRPC rejects unsupported operation.
        rpc = RegistryRPC(heartbeats)
        with pytest.raises(WorkerError, match="unsupported_registry_operation"):
            asyncio.run(rpc.rpc({"operation": "drain"}, "good"))
    finally:
        store.close()


# ---------------------------------------------------------------------------
# praxis.remote.secrets
# ---------------------------------------------------------------------------


def test_worker_secrets_handles_missing_authority_and_invalid_provider_values(tmp_path):
    class BadProvider:
        def __init__(self, value: Any):
            self.value = value

        def resolve(self, _name: str) -> Any:
            return self.value

    spec = ProcessSpec("task", "fake")
    no_auth_req = ExecutionRequest("p", "a", spec, "ws-1", tmp_path, authority_json=None)
    secrets = WorkerSecrets(BadProvider("good-secret"))
    assert secrets.granted(no_auth_req) == ()
    assert secrets.environment(no_auth_req, {"API_KEY": "prod-key"}) == {}

    from praxis.kernel.capabilities import Capability, Resource as Res
    auth_json = json.dumps([json.loads(Capability(Res.SECRET, frozenset({"read"}), "prod-key", "kernel", "p").to_json())])
    auth_req = ExecutionRequest("p", "a", spec, "ws-1", tmp_path, authority_json=auth_json)
    for bad_value in ("", "has\x00null", "x" * 65537, 12345):
        with pytest.raises(ValueError, match="invalid_secret_value"):
            WorkerSecrets(BadProvider(bad_value)).environment(auth_req, {"API_KEY": "prod-key"})


# ---------------------------------------------------------------------------
# praxis.remote.node
# ---------------------------------------------------------------------------


def test_worker_node_rpc_error_paths_idempotent_reply_cancel_and_run_failures(tmp_path):
    class ControlledExecutor(FakeExecutor):
        def __init__(self, *, cancel_applied: bool = False, fail_start: bool = False):
            super().__init__()
            self.cancel_applied = cancel_applied
            self.fail_start = fail_start
            self.release = asyncio.Event()
            self.started_event = asyncio.Event()
            self.requester = None

        def bind_kernel_requests(self, requester):
            self.requester = requester

        async def start(self, request: ExecutionRequest) -> ControlResult:
            self.requests[request.attempt_id] = request
            if self.fail_start:
                raise RuntimeError("executor start exploded")
            self.started_event.set()
            return ControlResult(True, True, "started")

        async def collect_result(self, attempt_id: str) -> Outcome:
            await self.release.wait()
            return Outcome(OutcomeStatus.COMPLETED, "done")

        async def cancel(self, attempt_id: str) -> ControlResult:
            return ControlResult(True, self.cancel_applied, "ignored_cancel")

    async def exercise():
        worker = Worker("w", "owner", "boot", generation=1)
        store = SQLiteStore(tmp_path / "node.db")
        try:
            ws = LocalWorkspaces(tmp_path / "ws")
            controlled = ControlledExecutor(cancel_applied=False)
            exploding = ControlledExecutor(fail_start=True)

            def auth(token: str) -> bool:
                if token == "boom":
                    raise RuntimeError("verifier crash")
                return token == "ok"

            node = WorkerNode(worker, store, ws, {"ctrl": controlled, "boom": exploding}, auth)

            # Auth exception -> dispatch_unauthorized.
            with pytest.raises(WorkerError, match="dispatch_unauthorized"):
                await node.rpc({"operation": "poll"}, "boom")

            # Unsupported operation.
            with pytest.raises(WorkerError, match="unsupported_worker_operation"):
                await node.rpc({"operation": "unknown"}, "ok")

            # Dispatch with wrong worker/generation -> stale_worker_generation.
            wrong_gen = _dispatch_for(worker_id="w", generation=2, executor="ctrl")
            with pytest.raises(WorkerError, match="stale_worker_generation"):
                await node.rpc({"operation": "dispatch", "dispatch": json.loads(wrong_gen.to_json())}, "ok")

            # Dispatch for unavailable executor -> remote_executor_unavailable.
            missing_exec = _dispatch_for(worker_id="w", generation=1, process_id="p0", attempt_id="a0", executor="nope")
            with pytest.raises(WorkerError, match="remote_executor_unavailable"):
                await node.rpc({"operation": "dispatch", "dispatch": json.loads(missing_exec.to_json())}, "ok")

            # Poll errors: invalid cursor & unknown execution.
            with pytest.raises(WorkerError, match="invalid_remote_cursor"):
                await node.rpc({"operation": "poll", "execution_id": "x", "after": -1}, "ok")
            with pytest.raises(WorkerError, match="remote_execution_not_found"):
                await node.rpc({"operation": "poll", "execution_id": "missing"}, "ok")

            # Reply & cancel for unknown execution.
            with pytest.raises(WorkerError, match="remote_execution_not_found"):
                await node.rpc({"operation": "reply", "execution_id": "missing"}, "ok")
            with pytest.raises(WorkerError, match="remote_execution_not_found"):
                await node.rpc({"operation": "cancel", "execution_id": "missing"}, "ok")

            # Start a running job to test report_usage, request, duplicate reply, and unapplied cancel.
            d_ctrl = _dispatch_for(worker_id="w", generation=1, process_id="p1", attempt_id="a1", executor="ctrl")
            res = await node.rpc({"operation": "dispatch", "dispatch": json.loads(d_ctrl.to_json())}, "ok")
            assert res["accepted"] is True
            await controlled.started_event.wait()

            # report_usage invalid identity.
            with pytest.raises(WorkerError, match="invalid_usage_identity"):
                node.report_usage("a1", "", {"tokens": 1})

            # request errors: unknown attempt & invalid kind/body.
            with pytest.raises(WorkerError, match="remote_attempt_not_running"):
                await node.request("unknown-attempt", "spawn", {})
            with pytest.raises(WorkerError, match="invalid_kernel_request"):
                await node.request("a1", "unsupported", {})

            # reply validation: invalid request_id / non-dict reply.
            with pytest.raises(WorkerError, match="invalid_kernel_reply"):
                await node.rpc(
                    {
                        "operation": "reply",
                        "execution_id": d_ctrl.execution_id,
                        "attempt_id": "a1",
                        "generation": 1,
                        "request_id": 123,
                        "reply": "not-a-dict",
                    },
                    "ok",
                )

            # Duplicate reply arriving while future is already resolved before coroutine pops pending.
            req_task = asyncio.create_task(node.request("a1", "spawn", {"objective": "sub"}))
            while not node.pending:
                await asyncio.sleep(0)
            req_id = next(iter(node.pending))
            reply_payload = {
                "operation": "reply",
                "execution_id": d_ctrl.execution_id,
                "attempt_id": "a1",
                "generation": 1,
                "request_id": req_id,
                "reply": {"ok": True},
            }
            first_reply = await node.rpc(reply_payload, "ok")
            second_reply = await node.rpc(reply_payload, "ok")
            assert first_reply == {"accepted": True}
            assert second_reply == {"accepted": True}
            assert await req_task == {"ok": True}

            # cancel with stale attempt/generation -> stale_remote_control.
            with pytest.raises(WorkerError, match="stale_remote_control"):
                await node.rpc(
                    {
                        "operation": "cancel",
                        "execution_id": d_ctrl.execution_id,
                        "attempt_id": "wrong",
                        "generation": 1,
                    },
                    "ok",
                )

            # cancel where executor returns applied=False does not wait for task completion.
            cancel_res = await node.rpc(
                {
                    "operation": "cancel",
                    "execution_id": d_ctrl.execution_id,
                    "attempt_id": "a1",
                    "generation": 1,
                },
                "ok",
            )
            assert cancel_res["applied"] is False

            # Simulate worker restart while job is still unfinished -> cancel reports orphaned.
            restarted = WorkerNode(worker, store, ws, {"ctrl": controlled}, auth)
            orphan_cancel = await restarted.rpc(
                {
                    "operation": "cancel",
                    "execution_id": d_ctrl.execution_id,
                    "attempt_id": "a1",
                    "generation": 1,
                },
                "ok",
            )
            assert orphan_cancel == {"supported": True, "applied": False, "reason": "remote_execution_orphaned"}

            # Finish original job cleanly.
            controlled.release.set()
            await node.tasks[d_ctrl.execution_id]

            # Executor start exception -> recorded as FAILED remote_executor_error.
            d_boom = _dispatch_for(worker_id="w", generation=1, process_id="p2", attempt_id="a2", executor="boom")
            await node.rpc({"operation": "dispatch", "dispatch": json.loads(d_boom.to_json())}, "ok")
            await node.tasks[d_boom.execution_id]
            polled = await node.rpc({"operation": "poll", "execution_id": d_boom.execution_id}, "ok")
            assert polled["result"]["outcome"]["status"] == "failed"
            assert polled["result"]["outcome"]["reason"] == "remote_executor_error"

            # Workspace creation failure leaves handle=None and still completes cleanly without cleanup crash.
            class BrokenWorkspaces(LocalWorkspaces):
                def create(self, process_id: str):
                    raise OSError("disk full")

            broken_node = WorkerNode(worker, store, BrokenWorkspaces(tmp_path / "broken_ws"), {"ctrl": controlled}, auth)
            d_ws = _dispatch_for(worker_id="w", generation=1, process_id="p3", attempt_id="a3", executor="ctrl")
            await broken_node.rpc({"operation": "dispatch", "dispatch": json.loads(d_ws.to_json())}, "ok")
            await broken_node.tasks[d_ws.execution_id]
            polled_ws = await broken_node.rpc({"operation": "poll", "execution_id": d_ws.execution_id}, "ok")
            assert polled_ws["result"]["outcome"]["reason"] == "remote_executor_error"
        finally:
            store.close()

    asyncio.run(exercise())


# ---------------------------------------------------------------------------
# praxis.remote.placement & praxis.remote.delegation
# ---------------------------------------------------------------------------


def test_placement_guards_and_scheduler_setup_failure(tmp_path):
    async def exercise():
        store = SQLiteStore(tmp_path / "place.db")
        other_store = SQLiteStore(tmp_path / "other.db")
        try:
            registry = WorkerRegistry(store, lambda cred, wid: "owner")
            heartbeats = Heartbeats(registry, ttl_seconds=60)
            registry.register("w1", "boot", 1, "cred")
            heartbeats.heartbeat(
                "w1",
                1,
                1,
                WorkerCapabilities((ExecutorFeatures("fake"),), frozenset({"local"}), 2),
                "cred",
            )
            placement = WorkerPlacement(heartbeats)
            kernel = Kernel(
                store,
                LocalWorkspaces(tmp_path / "ws"),
                {},
                authority=Authority(execution_defaults=frozenset({"fake"})),
            )
            policy = WorkerPlacementPolicy("fake")

            # Non-pending process cannot be reserved.
            p_run = kernel.create(ProcessSpec("running", "fake"))
            kernel._move(p_run, State.RUNNING)
            with pytest.raises(WorkerError, match="placement_requires_pending_process"):
                placement.reserve(p_run, policy)

            # Duplicate reservation for the same (process_id, attempt_id) is rejected.
            p_dup = kernel.create(ProcessSpec("dup", "fake"))
            reserved = placement.reserve(p_dup, policy)
            with pytest.raises(WorkerError, match="attempt_already_placed"):
                placement.reserve(p_dup, policy)
            placement.finish(reserved)

            # DistributedScheduler requires kernel and placement to share a store.
            other_kernel = Kernel(other_store, LocalWorkspaces(tmp_path / "ws2"), {})
            with pytest.raises(ValueError, match="kernel and placement must share a durable store"):
                DistributedScheduler(other_kernel, placement, lambda _w: None)  # type: ignore[arg-type]

            # Setup failure inside DistributedScheduler.run releases placement and fails the process retryably.
            def broken_transport(_worker):
                raise RuntimeError("transport misconfigured")

            scheduler = DistributedScheduler(kernel, placement, broken_transport)
            p_fail = kernel.create(ProcessSpec("setup-fail", "fake"))
            outcome = await scheduler.run(p_fail.process_id, policy)
            assert outcome.status == OutcomeStatus.UNAVAILABLE
            assert outcome.reason == "remote_placement_setup_failed"
            assert outcome.retryable is True
            assert kernel.processes[p_fail.process_id].state == State.FAILED
        finally:
            store.close()
            other_store.close()

    asyncio.run(exercise())


def test_child_delegation_validation_and_cancellation_propagates_to_child(tmp_path):
    class SlowExecutor(FakeExecutor):
        def __init__(self):
            super().__init__()
            self.started = asyncio.Event()
            self.cancelled = asyncio.Event()
            self.tasks: dict[str, asyncio.Task[Outcome]] = {}

        @property
        def descriptor(self):
            return ExecutorFeatures("slow", frozenset({"cancel", "resource_reporting"}))

        async def start(self, request: ExecutionRequest) -> ControlResult:
            self.requests[request.attempt_id] = request
            self.started.set()

            async def wait_forever() -> Outcome:
                try:
                    await asyncio.Future()
                except asyncio.CancelledError:
                    self.cancelled.set()
                    return Outcome(OutcomeStatus.CANCELLED, "cancelled")
                return Outcome(OutcomeStatus.COMPLETED, "unreachable")

            self.tasks[request.attempt_id] = asyncio.create_task(wait_forever())
            return ControlResult(True, True, "started")

        async def collect_result(self, attempt_id: str) -> Outcome:
            return await asyncio.shield(self.tasks[attempt_id])

        async def cancel(self, attempt_id: str) -> ControlResult:
            self.tasks[attempt_id].cancel()
            await self.tasks[attempt_id]
            return ControlResult(True, True, "cancelled")

    async def exercise():
        store = SQLiteStore(tmp_path / "del.db")
        node_store = SQLiteStore(tmp_path / "node.db")
        try:
            registry = WorkerRegistry(store, lambda cred, wid: "owner")
            heartbeats = Heartbeats(registry, ttl_seconds=60)
            registry.register("w1", "boot", 1, "cred")
            slow = SlowExecutor()
            heartbeats.heartbeat(
                "w1",
                1,
                1,
                WorkerCapabilities((slow.descriptor,), frozenset({"local"}), 4),
                "cred",
            )
            kernel = Kernel(
                store,
                LocalWorkspaces(tmp_path / "controller"),
                {},
                authority=Authority(execution_defaults=frozenset({"slow"})),
            )
            worker = registry.load("w1")
            node = WorkerNode(worker, node_store, LocalWorkspaces(tmp_path / "worker"), {"slow": slow}, lambda c: True)

            class InProcTransport:
                async def request(self, _method, _path, body=None):
                    return await node.rpc(body, "cred")

            policy = WorkerPlacementPolicy("slow", required_features=frozenset({"cancel"}))
            scheduler = DistributedScheduler(kernel, WorkerPlacement(heartbeats), lambda _w: InProcTransport())
            delegation = ChildDelegation(scheduler, lambda _cid: policy)

            parent = kernel.create(ProcessSpec("parent", "slow", budget={"tokens": 100}))

            # Unsupported kind.
            with pytest.raises(DelegationError, match="unsupported_request"):
                await delegation.handle(parent.process_id, parent.attempt_id, "other", {})

            # Requester not running (still PENDING).
            with pytest.raises(DelegationError, match="requester_not_running"):
                await delegation.handle(parent.process_id, parent.attempt_id, "spawn", {"objective": "child"})

            kernel._move(parent, State.RUNNING)

            # Invalid child spec: blank objective or non-dict inputs.
            with pytest.raises(DelegationError, match="invalid_child_spec"):
                await delegation.handle(parent.process_id, parent.attempt_id, "spawn", {"objective": "  "})
            with pytest.raises(DelegationError, match="invalid_child_spec"):
                await delegation.handle(parent.process_id, parent.attempt_id, "spawn", {"objective": "ok", "inputs": []})

            # Invalid capabilities shapes & contents.
            for bad_caps in [
                "not-a-list",
                ["not-a-dict"],
                [{"resource": "bogus", "actions": ["read"], "scope": "*"}],
                [{"resource": "network", "actions": 123, "scope": "*"}],
                [{"resource": "network", "actions": [], "scope": "*"}],
                [{"resource": "network", "actions": ["connect"], "scope": 123}],
            ]:
                with pytest.raises(DelegationError, match="invalid_capabilities"):
                    await delegation.handle(
                        parent.process_id,
                        parent.attempt_id,
                        "spawn",
                        {"objective": "child", "capabilities": bad_caps},
                    )

            # Cancellation of the delegation coroutine cancels the spawned child tree.
            task = asyncio.create_task(
                delegation.handle(parent.process_id, parent.attempt_id, "spawn", {"objective": "long child"})
            )
            await asyncio.wait_for(slow.started.wait(), 5)
            children = [p for p in kernel.processes.values() if p.parent_id == parent.process_id]
            assert len(children) == 1
            child_id = children[0].process_id
            task.cancel()
            with pytest.raises(asyncio.CancelledError):
                await task
            assert kernel.processes[child_id].state == State.CANCELLED
        finally:
            store.close()
            node_store.close()

    asyncio.run(exercise())


# ---------------------------------------------------------------------------
# praxis.remote.recovery
# ---------------------------------------------------------------------------


def test_orphan_recovery_detect_and_relocate_edge_branches(tmp_path):
    class GateExecutor(FakeExecutor):
        def __init__(self):
            super().__init__()
            self.started = asyncio.Event()
            self.release = asyncio.Event()

        async def start(self, request: ExecutionRequest) -> ControlResult:
            self.requests[request.attempt_id] = request
            self.started.set()
            return ControlResult(True, True, "started")

        async def collect_result(self, attempt_id: str) -> Outcome:
            await self.release.wait()
            return Outcome(OutcomeStatus.COMPLETED, "finished")

    async def exercise():
        store = SQLiteStore(tmp_path / "rec.db")
        worker_a_store = SQLiteStore(tmp_path / "wa.db")
        worker_b_store = SQLiteStore(tmp_path / "wb.db")
        try:
            registry = WorkerRegistry(store, lambda cred, wid: "owner")
            clock = [100.0]
            heartbeats = Heartbeats(registry, ttl_seconds=10, clock=lambda: clock[0])
            caps = WorkerCapabilities((ExecutorFeatures("fake"),), frozenset({"local"}), 5)
            for wid in ("a", "b"):
                registry.register(wid, "boot", 1, "cred")
                heartbeats.heartbeat(wid, 1, 1, caps, "cred")

            placement = WorkerPlacement(heartbeats)
            ws = LocalWorkspaces(tmp_path / "controller")
            kernel = Kernel(store, ws, {}, authority=Authority(execution_defaults=frozenset({"fake"})))

            gate_a = GateExecutor()
            node_a = WorkerNode(registry.load("a"), worker_a_store, LocalWorkspaces(tmp_path / "wa"), {"fake": gate_a}, lambda c: True)
            node_b = WorkerNode(registry.load("b"), worker_b_store, LocalWorkspaces(tmp_path / "wb"), {"fake": FakeExecutor()}, lambda c: True)
            nodes = {"a": node_a, "b": node_b}

            class Transport:
                def __init__(self, worker):
                    self.node = nodes[worker.worker_id]

                async def request(self, _method, _path, body=None):
                    return await self.node.rpc(body, "cred")

            scheduler = DistributedScheduler(kernel, placement, Transport)
            recovery = OrphanRecovery(scheduler)

            # 1) Live process on worker 'a': while healthy, detect() skips it ([50, 51]).
            p_live = kernel.create(ProcessSpec("live", "fake"))
            run_task = asyncio.create_task(
                scheduler.run(p_live.process_id, WorkerPlacementPolicy("fake", allowed_workers=frozenset({"a"})))
            )
            await asyncio.wait_for(gate_a.started.wait(), 5)
            assert recovery.detect() == ()

            # Relocate before orphaned -> process_not_orphaned.
            async def always_stopped(_rec):
                return True

            with pytest.raises(WorkerError, match="process_not_orphaned"):
                await recovery.relocate(p_live.process_id, WorkerPlacementPolicy("fake"), always_stopped)

            # 2) Expire worker 'a' while p_live is still running: detect() records orphan,
            # fences live RemoteExecutor ([57, 58]), and skips _fail_orphan because task is running ([60, 62]).
            clock[0] += 11
            heartbeats.heartbeat("b", 1, 2, caps, "cred")
            detected = recovery.detect()
            assert len(detected) == 1 and detected[0].process_id == p_live.process_id
            # Second detect() reuses existing RecoveryRecord ([53, 56]).
            detected_again = recovery.detect()
            assert detected_again == detected

            # Relocate awaits the live task ([111, 112]) while it winds down, then relocates onto 'b'.
            async def confirm_and_finish(_rec):
                gate_a.release.set()
                return True

            relocated_live = await recovery.relocate(
                p_live.process_id,
                WorkerPlacementPolicy("fake", allowed_workers=frozenset({"b"})),
                confirm_and_finish,
            )
            await run_task
            assert relocated_live.status == OutcomeStatus.COMPLETED
            assert kernel.processes[p_live.process_id].state == State.COMPLETED

            # 2b) If an orphaned process transitions to a non-FAILED terminal state (e.g., CANCELLED)
            # before relocation completes, relocate refuses with orphan_no_longer_recoverable ([115, 116]).
            p_cancelled = kernel.create(ProcessSpec("cancelled-orphan", "fake"))
            placement.reserve(p_cancelled, WorkerPlacementPolicy("fake", allowed_workers=frozenset({"b"})))
            kernel._move(p_cancelled, State.RUNNING)
            clock[0] += 11
            blocker_cancel = asyncio.create_task(asyncio.sleep(10))
            kernel.tasks[p_cancelled.process_id] = blocker_cancel
            try:
                assert any(r.process_id == p_cancelled.process_id for r in recovery.detect())
            finally:
                blocker_cancel.cancel()
                await asyncio.gather(blocker_cancel, return_exceptions=True)
            kernel._move(p_cancelled, State.CANCELLED)
            heartbeats.heartbeat("b", 1, 3, caps, "cred")
            with pytest.raises(WorkerError, match="orphan_no_longer_recoverable"):
                await recovery.relocate(
                    p_cancelled.process_id,
                    WorkerPlacementPolicy("fake", allowed_workers=frozenset({"b"})),
                    always_stopped,
                )

            # 3) Stale assignment whose attempt_id != process.attempt_id is skipped by detect() ([47, 48]).
            p_stale = kernel.create(ProcessSpec("stale-attempt", "fake"))
            old_attempt = p_stale.attempt_id
            placement.reserve(p_stale, WorkerPlacementPolicy("fake", allowed_workers=frozenset({"b"})))
            p_stale.attempt_id = old_attempt + "-next"
            clock[0] += 11
            heartbeats.heartbeat("b", 1, 4, caps, "cred")
            assert all(r.process_id != p_stale.process_id for r in recovery.detect())

            # 4) Orphan with a child process, no worker.dispatch_pending event ([120, 125]),
            # and controller restart leaving process RUNNING with orphan record already present ([113, 114]).
            p_parent = kernel.create(ProcessSpec("parent", "fake"))
            p_child = kernel.create(ProcessSpec("child", "fake"), parent_id=p_parent.process_id)
            placement.reserve(p_parent, WorkerPlacementPolicy("fake", allowed_workers=frozenset({"b"})))
            kernel._move(p_parent, State.RUNNING)
            # Record orphan via detect() while simulating a live unfinished task so detect() does not _fail_orphan yet.
            clock[0] += 11
            blocker = asyncio.create_task(asyncio.sleep(10))
            kernel.tasks[p_parent.process_id] = blocker
            try:
                assert any(r.process_id == p_parent.process_id for r in recovery.detect())
            finally:
                blocker.cancel()
                await asyncio.gather(blocker, return_exceptions=True)

            # Restart controller: p_parent is recovered as RUNNING with no live task, orphan record already persisted.
            heartbeats.heartbeat("b", 1, 5, caps, "cred")
            recovered_kernel = Kernel(store, ws, {})
            recovered_kernel.recover_records()
            recovered_scheduler = DistributedScheduler(recovered_kernel, placement, Transport)
            recovered_recovery = OrphanRecovery(recovered_scheduler)
            assert p_child.process_id in recovered_kernel.processes

            relocated = await recovered_recovery.relocate(
                p_parent.process_id,
                WorkerPlacementPolicy("fake", allowed_workers=frozenset({"b"})),
                always_stopped,
            )
            assert relocated.status == OutcomeStatus.COMPLETED
            assert recovered_kernel.processes[p_parent.process_id].state == State.COMPLETED
        finally:
            store.close()
            worker_a_store.close()
            worker_b_store.close()

    asyncio.run(exercise())
