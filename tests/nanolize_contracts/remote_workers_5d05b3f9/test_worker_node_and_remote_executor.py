import asyncio
import json

import pytest

from praxis.executors.fake import FakeExecutor
from praxis.executors.features import ExecutorFeatures
from praxis.executors.outcomes import Outcome, OutcomeStatus
from praxis.executors.protocol import ControlResult, ExecutionRequest
from praxis.executors.remote import RemoteExecutor
from praxis.kernel.authority import Authority
from praxis.kernel.capabilities import Resource
from praxis.kernel.lineage import Lineage
from praxis.kernel.spec import ProcessSpec
from praxis.observability.redaction import REDACTED, RedactionPolicy
from praxis.remote.asgi import WorkerApplication
from praxis.remote.bundle import WorkspaceBundle
from praxis.remote.dispatch import Dispatch
from praxis.remote.node import WorkerNode
from praxis.remote.secrets import WorkerSecrets
from praxis.remote.workers import Worker, WorkerError
from praxis.storage.sqlite import SQLiteStore
from praxis.transport.http import TransportError
from praxis.workspaces.local import LocalWorkspaces


def make_dispatch(
    worker: Worker,
    process_id: str,
    attempt_id: str,
    executor: str,
    *,
    objective: str = "task",
    workspace_json: str | None = None,
    authority_json: str | None = None,
) -> Dispatch:
    return Dispatch(
        worker.worker_id,
        worker.generation,
        process_id,
        attempt_id,
        executor,
        ProcessSpec(objective, executor).to_json(),
        workspace_json or WorkspaceBundle(()).to_json(),
        Lineage(process_id, attempt_id).to_json(),
        authority_json=authority_json,
    )


def test_worker_node_auth_dispatch_dedup_conflict_and_poll_cursor_pagination(tmp_path):
    class WritingMeteredExecutor(FakeExecutor):
        def __init__(self):
            super().__init__()
            self.reporter = None
            self.start_count = 0

        def bind_usage_reporter(self, reporter):
            self.reporter = reporter

        async def start(self, request: ExecutionRequest) -> ControlResult:
            self.start_count += 1
            self.requests[request.attempt_id] = request
            (request.workspace_path / "out.txt").write_text("worker-output", encoding="utf-8")
            self.reporter(request.attempt_id, "step-1", {"tokens": 12, "tool_calls": 1})
            return ControlResult(True, True, "started")

        async def collect_result(self, attempt_id: str) -> Outcome:
            return Outcome(OutcomeStatus.COMPLETED, "written", stdout="ok")

    class RefusingExecutor(FakeExecutor):
        async def start(self, request: ExecutionRequest) -> ControlResult:
            return ControlResult(True, False, "custom_refusal")

    async def exercise():
        worker = Worker("w1", "ops", "boot-1", generation=1)
        store = SQLiteStore(tmp_path / "node.db")
        worker_ws = LocalWorkspaces(tmp_path / "worker_ws")
        writer = WritingMeteredExecutor()
        refuser = RefusingExecutor()

        def auth(credential: str):
            if credential == "raise":
                raise RuntimeError("auth crash")
            if credential == "truthy-str":
                return "yes"
            if credential == "truthy-int":
                return 1
            return credential == "valid"

        try:
            node = WorkerNode(worker, store, worker_ws, {"writer": writer, "refuse": refuser}, auth)

            # Authentication requires literal True.
            for bad_cred in ("", "wrong", "truthy-str", "truthy-int", "raise"):
                with pytest.raises(WorkerError) as caught:
                    await node.rpc({"operation": "poll", "execution_id": "x"}, bad_cred)
                assert caught.value.code == "dispatch_unauthorized"

            # Unsupported operation & unknown executions.
            with pytest.raises(WorkerError) as caught:
                await node.rpc({"operation": "nope"}, "valid")
            assert caught.value.code == "unsupported_worker_operation"

            for op in ("poll", "reply", "cancel"):
                with pytest.raises(WorkerError) as caught:
                    await node.rpc({"operation": op, "execution_id": "missing"}, "valid")
                assert caught.value.code == "remote_execution_not_found"

            for bad_after in (-1, True, "0"):
                with pytest.raises(WorkerError) as caught:
                    await node.rpc({"operation": "poll", "execution_id": "missing", "after": bad_after}, "valid")
                assert caught.value.code == "invalid_remote_cursor"

            # Stale worker_id / generation & unknown executor.
            wrong_worker = make_dispatch(Worker("other", "ops", "boot-1"), "p0", "a0", "writer")
            wrong_gen = make_dispatch(Worker("w1", "ops", "boot-2", generation=2), "p0", "a0", "writer")
            for stale in (wrong_worker, wrong_gen):
                with pytest.raises(WorkerError) as caught:
                    await node.rpc({"operation": "dispatch", "dispatch": json.loads(stale.to_json())}, "valid")
                assert caught.value.code == "stale_worker_generation"

            missing_exec = make_dispatch(worker, "p0", "a0", "absent")
            with pytest.raises(WorkerError) as caught:
                await node.rpc({"operation": "dispatch", "dispatch": json.loads(missing_exec.to_json())}, "valid")
            assert caught.value.code == "remote_executor_unavailable"

            # First dispatch, identical duplicate, and conflicting digest.
            dispatch = make_dispatch(worker, "p1", "a1", "writer", objective="first")
            first = await node.rpc({"operation": "dispatch", "dispatch": json.loads(dispatch.to_json())}, "valid")
            assert first == {"accepted": True, "duplicate": False, "execution_id": dispatch.execution_id}

            dup = await node.rpc({"operation": "dispatch", "dispatch": json.loads(dispatch.to_json())}, "valid")
            assert dup == {"accepted": True, "duplicate": True, "execution_id": dispatch.execution_id}

            conflicting = make_dispatch(worker, "p1", "a1", "writer", objective="changed")
            with pytest.raises(WorkerError) as caught:
                await node.rpc({"operation": "dispatch", "dispatch": json.loads(conflicting.to_json())}, "valid")
            assert caught.value.code == "dispatch_identity_conflict"

            # Poll until result is persisted.
            full_poll = await node.rpc({"operation": "poll", "execution_id": dispatch.execution_id, "after": 0}, "valid")
            while full_poll["result"] is None:
                await asyncio.sleep(0.01)
                full_poll = await node.rpc(
                    {"operation": "poll", "execution_id": dispatch.execution_id, "after": 0},
                    "valid",
                )

            assert writer.start_count == 1
            assert full_poll["orphaned"] is False
            assert full_poll["result"]["outcome"]["status"] == "completed"
            assert full_poll["result"]["outcome"]["reason"] == "written"
            event_types = [entry["event"]["type"] for entry in full_poll["events"]]
            assert event_types == ["worker.execution_started", "worker.usage", "worker.execution_completed"]

            # Cursor pagination returns strictly newer events.
            first_cursor = full_poll["events"][0]["cursor"]
            last_cursor = full_poll["events"][-1]["cursor"]
            partial = await node.rpc(
                {"operation": "poll", "execution_id": dispatch.execution_id, "after": first_cursor},
                "valid",
            )
            assert [entry["event"]["type"] for entry in partial["events"]] == [
                "worker.usage",
                "worker.execution_completed",
            ]
            tail = await node.rpc(
                {"operation": "poll", "execution_id": dispatch.execution_id, "after": last_cursor},
                "valid",
            )
            assert tail["events"] == []

            # Restoring the returned workspace bundle yields the file written by the executor.
            restored_ws = LocalWorkspaces(tmp_path / "verify_ws")
            verify_handle = restored_ws.create("p1")
            WorkspaceBundle.from_json(json.dumps(full_poll["result"]["workspace"])).restore(restored_ws, verify_handle)
            assert (restored_ws.path_for(verify_handle, "p1") / "out.txt").read_text(encoding="utf-8") == "worker-output"

            # Cancel on terminal job returns already_terminal.
            term_cancel = await node.rpc(
                {"operation": "cancel", "execution_id": dispatch.execution_id, "attempt_id": "a1", "generation": 1},
                "valid",
            )
            assert term_cancel == {"supported": True, "applied": False, "reason": "already_terminal"}

            # Executor refusing start records UNAVAILABLE outcome with refusal reason.
            refuse_dispatch = make_dispatch(worker, "p2", "a2", "refuse")
            await node.rpc({"operation": "dispatch", "dispatch": json.loads(refuse_dispatch.to_json())}, "valid")
            refuse_poll = await node.rpc({"operation": "poll", "execution_id": refuse_dispatch.execution_id}, "valid")
            while refuse_poll["result"] is None:
                await asyncio.sleep(0.01)
                refuse_poll = await node.rpc({"operation": "poll", "execution_id": refuse_dispatch.execution_id}, "valid")
            assert refuse_poll["result"]["outcome"]["status"] == "unavailable"
            assert refuse_poll["result"]["outcome"]["reason"] == "custom_refusal"
        finally:
            store.close()

    asyncio.run(exercise())


def test_worker_node_usage_validation_requests_reply_fencing_and_orphan_restart(tmp_path):
    secret_val = "tok_live_secret_value_999"

    class SecretProvider:
        def resolve(self, name: str) -> str:
            return { "svc/key": secret_val }[name]

    class GatedExecutor(FakeExecutor):
        def __init__(self):
            super().__init__()
            self.started = asyncio.Event()
            self.release = asyncio.Event()
            self.secret_resolver = None
            self.seen_env: dict[str, str] = {}

        def bind_secrets(self, resolver):
            self.secret_resolver = resolver

        async def start(self, request: ExecutionRequest) -> ControlResult:
            self.requests[request.attempt_id] = request
            self.seen_env = self.secret_resolver(request, {"API_TOKEN": "svc/key"})
            self.started.set()
            return ControlResult(True, True, "started")

        async def collect_result(self, attempt_id: str) -> Outcome:
            await self.release.wait()
            return Outcome(OutcomeStatus.COMPLETED, "done", stdout=f"leaked={self.seen_env.get('API_TOKEN', '')}")

    async def exercise():
        worker = Worker("w1", "ops", "boot-1", generation=1)
        store = SQLiteStore(tmp_path / "node2.db")
        worker_ws = LocalWorkspaces(tmp_path / "worker_ws2")
        redaction = RedactionPolicy()
        secrets = WorkerSecrets(SecretProvider(), redaction=redaction)
        gated = GatedExecutor()

        try:
            node = WorkerNode(
                worker,
                store,
                worker_ws,
                {"gated": gated, "fast": FakeExecutor()},
                lambda token: token == "ok",
                secrets=secrets,
            )

            # Usage & request fail when attempt is not running.
            with pytest.raises(WorkerError) as caught:
                node.report_usage("absent", "u1", {"tokens": 1})
            assert caught.value.code == "remote_attempt_not_running"
            with pytest.raises(WorkerError) as caught:
                await node.request("absent", "spawn", {})
            assert caught.value.code == "remote_attempt_not_running"

            # Start a fast job first so we have a second valid execution_id for cross-execution reply fencing.
            fast_dispatch = make_dispatch(worker, "p-fast", "a-fast", "fast")
            await node.rpc({"operation": "dispatch", "dispatch": json.loads(fast_dispatch.to_json())}, "ok")
            fast_poll = await node.rpc({"operation": "poll", "execution_id": fast_dispatch.execution_id}, "ok")
            while fast_poll["result"] is None:
                await asyncio.sleep(0.01)
                fast_poll = await node.rpc({"operation": "poll", "execution_id": fast_dispatch.execution_id}, "ok")

            authority = Authority()
            authority.configure_process("p-gated")
            grant = authority.issue("p-gated", Resource.SECRET, frozenset({"read"}), "svc/key")
            auth_json = json.dumps([json.loads(grant.to_json())], sort_keys=True)
            gated_dispatch = make_dispatch(worker, "p-gated", "a-gated", "gated", authority_json=auth_json)
            await node.rpc({"operation": "dispatch", "dispatch": json.loads(gated_dispatch.to_json())}, "ok")
            await asyncio.wait_for(gated.started.wait(), 5)
            assert gated.seen_env == {"API_TOKEN": secret_val}

            # Usage identity and value validation boundaries.
            node.report_usage("a-gated", "u" * 200, {})
            node.report_usage("a-gated", "u-zero", {"tokens": 0, "tool_calls": 2})

            for bad_id in ("", "u" * 201, 123):
                with pytest.raises(WorkerError) as caught:
                    node.report_usage("a-gated", bad_id, {"tokens": 1})
                assert caught.value.code == "invalid_usage_identity"

            for bad_values in ("bad", {"unknown": 1}, {"tokens": -1}, {"tokens": True}, {"tokens": 1.5}):
                with pytest.raises(WorkerError) as caught:
                    node.report_usage("a-gated", "u-bad", bad_values)
                assert caught.value.code == "invalid_usage_values"

            # Kernel request validation.
            with pytest.raises(WorkerError) as caught:
                await node.request("a-gated", "delete", {})
            assert caught.value.code == "invalid_kernel_request"
            with pytest.raises(WorkerError) as caught:
                await node.request("a-gated", "spawn", "not-a-dict")
            assert caught.value.code == "invalid_kernel_request"

            # Start a kernel request containing the secret and verify scrubbing + reply routing.
            req_task = asyncio.create_task(
                node.request("a-gated", "spawn", {"objective": f"use {secret_val}"})
            )
            req_event = None
            while req_event is None:
                polled = await node.rpc({"operation": "poll", "execution_id": gated_dispatch.execution_id}, "ok")
                req_event = next(
                    (entry["event"] for entry in polled["events"] if entry["event"]["type"] == "worker.request"),
                    None,
                )
                if req_event is None:
                    await asyncio.sleep(0.01)

            assert req_event["payload"]["body"] == {"objective": f"use {REDACTED}"}
            request_id = req_event["payload"]["request_id"]

            # Reply targeting a DIFFERENT execution_id must not satisfy this pending request.
            wrong_exec_reply = await node.rpc(
                {
                    "operation": "reply",
                    "execution_id": fast_dispatch.execution_id,
                    "attempt_id": "a-fast",
                    "generation": 1,
                    "request_id": request_id,
                    "reply": {"hijacked": True},
                },
                "ok",
            )
            assert wrong_exec_reply == {"accepted": False, "reason": "request_not_pending"}

            # Stale generation / attempt and malformed reply payload rejected.
            for bad_control in (
                {"attempt_id": "wrong", "generation": 1},
                {"attempt_id": "a-gated", "generation": 2},
            ):
                with pytest.raises(WorkerError) as caught:
                    await node.rpc(
                        {
                            "operation": "reply",
                            "execution_id": gated_dispatch.execution_id,
                            "request_id": request_id,
                            "reply": {},
                            **bad_control,
                        },
                        "ok",
                    )
                assert caught.value.code == "stale_remote_control"

            with pytest.raises(WorkerError) as caught:
                await node.rpc(
                    {
                        "operation": "reply",
                        "execution_id": gated_dispatch.execution_id,
                        "attempt_id": "a-gated",
                        "generation": 1,
                        "request_id": request_id,
                        "reply": "not-a-dict",
                    },
                    "ok",
                )
            assert caught.value.code == "invalid_kernel_reply"

            # Valid reply resolves the request; a late duplicate after completion is not pending.
            accepted = await node.rpc(
                {
                    "operation": "reply",
                    "execution_id": gated_dispatch.execution_id,
                    "attempt_id": "a-gated",
                    "generation": 1,
                    "request_id": request_id,
                    "reply": {"child_id": "c1", "state": "completed"},
                },
                "ok",
            )
            assert accepted == {"accepted": True}
            assert await req_task == {"child_id": "c1", "state": "completed"}

            late_reply = await node.rpc(
                {
                    "operation": "reply",
                    "execution_id": gated_dispatch.execution_id,
                    "attempt_id": "a-gated",
                    "generation": 1,
                    "request_id": request_id,
                    "reply": {"child_id": "c1"},
                },
                "ok",
            )
            assert late_reply == {"accepted": False, "reason": "request_not_pending"}

            # Simulated worker restart before completion reports orphaned=True and rejects cancel as orphaned.
            restarted = WorkerNode(worker, store, worker_ws, {"gated": gated}, lambda token: token == "ok")
            orphan_poll = await restarted.rpc({"operation": "poll", "execution_id": gated_dispatch.execution_id}, "ok")
            assert orphan_poll["orphaned"] is True
            assert orphan_poll["result"] is None
            orphan_cancel = await restarted.rpc(
                {
                    "operation": "cancel",
                    "execution_id": gated_dispatch.execution_id,
                    "attempt_id": "a-gated",
                    "generation": 1,
                },
                "ok",
            )
            assert orphan_cancel == {"supported": True, "applied": False, "reason": "remote_execution_orphaned"}

            # Release the running job and verify durable completion with redacted stdout.
            gated.release.set()
            done_poll = await restarted.rpc({"operation": "poll", "execution_id": gated_dispatch.execution_id}, "ok")
            while done_poll["result"] is None:
                await asyncio.sleep(0.01)
                done_poll = await restarted.rpc({"operation": "poll", "execution_id": gated_dispatch.execution_id}, "ok")
            assert done_poll["orphaned"] is False
            assert done_poll["result"]["outcome"]["stdout"] == f"leaked={REDACTED}"
            assert secret_val not in json.dumps(done_poll)
        finally:
            store.close()

    asyncio.run(exercise())


def test_remote_executor_descriptor_start_reconnect_caching_cancel_and_commit_allowed(tmp_path):
    class EchoWorkspaceExecutor(FakeExecutor):
        async def start(self, request: ExecutionRequest) -> ControlResult:
            self.requests[request.attempt_id] = request
            seed = (request.workspace_path / "in.txt").read_text(encoding="utf-8")
            (request.workspace_path / "out.txt").write_text(seed + ":done", encoding="utf-8")
            return ControlResult(True, True, "started")

        async def collect_result(self, attempt_id: str) -> Outcome:
            return Outcome(OutcomeStatus.COMPLETED, "completed", stdout="hello")

    class FlakyASGITransport:
        def __init__(self, app: WorkerApplication):
            self.app = app
            self.poll_calls = 0
            self.fail_next_poll = True

        async def request(self, method: str, path: str, body=None):
            if body and body.get("operation") == "poll":
                self.poll_calls += 1
                if self.fail_next_poll:
                    self.fail_next_poll = False
                    raise TransportError("transient_network_drop")
            sent: list[dict] = []

            async def receive() -> dict:
                return {"type": "http.request", "body": json.dumps(body).encode()}

            async def send(message: dict) -> None:
                sent.append(message)

            await self.app(
                {"type": "http", "method": method, "path": path, "headers": [(b"authorization", b"Bearer k")]},
                receive,
                send,
            )
            if sent[0]["status"] != 200:
                raise TransportError("http_error", sent[0]["status"])
            return json.loads(sent[1]["body"])

    async def exercise():
        worker = Worker("w1", "ops", "boot-1")
        store = SQLiteStore(tmp_path / "rem.db")
        try:
            worker_ws = LocalWorkspaces(tmp_path / "worker_ws")
            controller_ws = LocalWorkspaces(tmp_path / "controller_ws")
            node = WorkerNode(
                worker,
                store,
                worker_ws,
                {"echo": EchoWorkspaceExecutor()},
                lambda token: token == "Bearer k",
            )
            transport = FlakyASGITransport(WorkerApplication(node))

            # Descriptor filters features to streaming + supported subset (cancel, resource_reporting).
            plain = RemoteExecutor(worker, "echo", controller_ws, transport)
            assert plain.descriptor == ExecutorFeatures("remote", frozenset({"streaming"}))
            assert await plain.cancel("anything") == ControlResult(False, False, "cancel_unavailable")

            sunk_events = []
            adapter = RemoteExecutor(
                worker,
                "echo",
                controller_ws,
                transport,
                event_sink=sunk_events.append,
                features=frozenset({"cancel", "resource_reporting", "checkpoint", "bogus"}),
            )
            assert adapter.descriptor == ExecutorFeatures(
                "remote", frozenset({"streaming", "cancel", "resource_reporting"})
            )

            # Unknown attempt responses before start.
            assert await adapter.reconnect("unknown") == ControlResult(True, False, "attempt_not_found")
            assert await adapter.collect_result("unknown") == Outcome(OutcomeStatus.UNAVAILABLE, "attempt_not_found")
            assert adapter.commit_allowed("unknown") is False

            handle = controller_ws.create("p1")
            ws_path = controller_ws.path_for(handle, "p1")
            (ws_path / "in.txt").write_text("seed-data", encoding="utf-8")

            req = ExecutionRequest("p1", "a1", ProcessSpec("run", "remote"), handle.workspace_id, ws_path)
            started = await adapter.start(req)
            assert started == ControlResult(True, True, "started")
            assert [event.type for event in sunk_events] == ["worker.dispatch_pending"]

            # Repeating start with identical request reconnects without emitting a duplicate pending event.
            dup_start = await adapter.start(req)
            assert dup_start == ControlResult(True, True, "duplicate")
            assert [event.type for event in sunk_events] == ["worker.dispatch_pending"]

            # Repeating start with same attempt_id but different request fails with identity_conflict.
            conflicting_req = ExecutionRequest("p1", "a1", ProcessSpec("other", "remote"), handle.workspace_id, ws_path)
            assert await adapter.start(conflicting_req) == ControlResult(True, False, "identity_conflict")

            # Transient poll TransportError yields PARTIAL and commit_allowed stays False.
            first_collect = await adapter.collect_result("a1")
            assert first_collect == Outcome(OutcomeStatus.PARTIAL, "remote_transport_unavailable")
            assert adapter.commit_allowed("a1") is False

            # Retrying collect_result completes, restores workspace, and enables commit_allowed.
            second_collect = await adapter.collect_result("a1")
            assert second_collect == Outcome(OutcomeStatus.COMPLETED, "completed", stdout="hello")
            assert (ws_path / "out.txt").read_text(encoding="utf-8") == "seed-data:done"
            assert adapter.commit_allowed("a1") is True
            assert [event.type for event in sunk_events] == [
                "worker.dispatch_pending",
                "worker.execution_started",
                "worker.execution_completed",
            ]

            # Subsequent collect_result returns cached outcome without sending any new poll RPC.
            polls_before_cached = transport.poll_calls
            cached = await adapter.collect_result("a1")
            assert cached == second_collect
            assert transport.poll_calls == polls_before_cached
        finally:
            store.close()

    asyncio.run(exercise())
