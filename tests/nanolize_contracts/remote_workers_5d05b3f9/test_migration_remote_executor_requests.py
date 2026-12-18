import asyncio
import json

from praxis.executors.outcomes import Outcome, OutcomeStatus
from praxis.executors.protocol import ExecutionRequest
from praxis.executors.remote import RemoteExecutor
from praxis.kernel.events import Event
from praxis.kernel.spec import ProcessSpec
from praxis.observability.tracing import TraceContext
from praxis.remote.dispatch import Dispatch
from praxis.remote.workers import Worker
from praxis.transport.http import TransportError
from praxis.workspaces.local import LocalWorkspaces


def dispatch_from_body(body: dict) -> Dispatch:
    return Dispatch.from_json(json.dumps(body["dispatch"]))


def worker_event(worker: Worker, dispatch: Dispatch, event_type: str, extra: dict, cursor: int) -> dict:
    expected_trace = json.loads(
        TraceContext.from_json(dispatch.trace_json).child("worker", dispatch.execution_id).to_json()
    )
    payload = {
        "attempt_id": dispatch.attempt_id,
        "worker_id": worker.worker_id,
        "generation": worker.generation,
        "lineage": dispatch.lineage_json,
        "trace": expected_trace,
        **extra,
    }
    event = Event(dispatch.process_id, event_type, payload, parent_id=dispatch.parent_id)
    return {"cursor": cursor, "event": json.loads(event.to_json())}


def poll_reply(worker: Worker, dispatch: Dispatch, events=(), result=None, *, orphaned: bool = False) -> dict:
    return {
        "execution_id": dispatch.execution_id,
        "process_id": dispatch.process_id,
        "attempt_id": dispatch.attempt_id,
        "generation": worker.generation,
        "events": list(events),
        "result": result,
        "orphaned": orphaned,
    }


def test_remote_executor_worker_requests_dedup_cancellation_fencing_and_reply_failure(tmp_path):
    async def exercise():
        worker = Worker("w1", "owner", "gen-1")
        ws = LocalWorkspaces(tmp_path / "ws")

        # Case A: duplicate request_id is deduplicated; pending handler task gets CancelledError when result arrives.
        handle = ws.create("p")
        path = ws.path_for(handle, "p")
        handler_calls = 0
        handler_started = asyncio.Event()
        handler_cancelled = False
        poll_count = 0

        async def slow_handler(process_id, attempt_id, kind, body):
            nonlocal handler_calls, handler_cancelled
            handler_calls += 1
            handler_started.set()
            try:
                await asyncio.Future()
            except asyncio.CancelledError:
                handler_cancelled = True
                raise

        dispatch_box: dict[str, Dispatch] = {}

        class DedupCancelTransport:
            async def request(self, method, endpoint, body=None):
                nonlocal poll_count
                if body["operation"] == "dispatch":
                    dispatch = dispatch_from_body(body)
                    dispatch_box["d"] = dispatch
                    return {"accepted": True, "execution_id": dispatch.execution_id}
                poll_count += 1
                dispatch = dispatch_box["d"]
                if poll_count == 1:
                    return poll_reply(worker, dispatch, events=[
                        worker_event(worker, dispatch, "worker.request", {"request_id": "r1", "kind": "k", "body": {}}, 1),
                        worker_event(worker, dispatch, "worker.request", {"request_id": "r1", "kind": "k", "body": {}}, 2),
                    ])
                await handler_started.wait()
                return poll_reply(worker, dispatch, result={
                    "outcome": json.loads(Outcome(OutcomeStatus.COMPLETED, "done").to_json()),
                    "workspace": None,
                })

        adapter = RemoteExecutor(worker, "fake", ws, DedupCancelTransport())
        adapter.request_handler = slow_handler
        req = ExecutionRequest("p", "req-cancel", ProcessSpec("t", "fake"), handle.workspace_id, path)
        assert (await adapter.start(req)).applied
        outcome = await adapter.collect_result("req-cancel")
        await asyncio.sleep(0)
        assert outcome == Outcome(OutcomeStatus.COMPLETED, "done")
        assert handler_calls == 1
        assert handler_cancelled is True

        # Case B1: fenced generation skips sending a reply to a worker.request event.
        fenced_replies: list[dict] = []
        fenced_flag = False
        fenced_handler_ran = asyncio.Event()
        fenced_polls = 0
        fenced_box: dict[str, Dispatch] = {}

        async def fence_handler(process_id, attempt_id, kind, body):
            nonlocal fenced_flag
            fenced_flag = True
            fenced_handler_ran.set()
            return {"ok": True}

        class FencedReplyTransport:
            async def request(self, method, endpoint, body=None):
                nonlocal fenced_polls
                if body["operation"] == "dispatch":
                    dispatch = dispatch_from_body(body)
                    fenced_box["d"] = dispatch
                    return {"accepted": True, "execution_id": dispatch.execution_id}
                if body["operation"] == "reply":
                    fenced_replies.append(body)
                    raise TransportError("reply link dropped")
                fenced_polls += 1
                dispatch = fenced_box["d"]
                if fenced_polls == 1:
                    return poll_reply(worker, dispatch, events=[
                        worker_event(worker, dispatch, "worker.request", {"request_id": "r-fenced", "kind": "k", "body": {}}, 1),
                    ])
                await fenced_handler_ran.wait()
                return poll_reply(worker, dispatch)

        adapter_fenced = RemoteExecutor(worker, "fake", ws, FencedReplyTransport())
        adapter_fenced.request_handler = fence_handler
        adapter_fenced.generation_current = lambda: not fenced_flag
        handle_fenced = ws.create("p")
        req_fenced = ExecutionRequest(
            "p", "req-fenced", ProcessSpec("t", "fake"),
            handle_fenced.workspace_id, ws.path_for(handle_fenced, "p"),
        )
        assert (await adapter_fenced.start(req_fenced)).applied
        outcome_fenced = await adapter_fenced.collect_result("req-fenced")
        await asyncio.sleep(0)
        assert outcome_fenced == Outcome(OutcomeStatus.PARTIAL, "remote_generation_fenced")
        assert fenced_handler_ran.is_set()
        assert fenced_replies == []

        # Case B2: unfenced default handler sends unsupported_request and swallows TransportError on reply.
        sent_replies: list[dict] = []
        reply_attempted = asyncio.Event()
        drop_polls = 0
        drop_box: dict[str, Dispatch] = {}

        class ReplyFailTransport:
            async def request(self, method, endpoint, body=None):
                nonlocal drop_polls
                if body["operation"] == "dispatch":
                    dispatch = dispatch_from_body(body)
                    drop_box["d"] = dispatch
                    return {"accepted": True, "execution_id": dispatch.execution_id}
                if body["operation"] == "reply":
                    sent_replies.append(body)
                    reply_attempted.set()
                    raise TransportError("reply link dropped")
                drop_polls += 1
                dispatch = drop_box["d"]
                if drop_polls == 1:
                    return poll_reply(worker, dispatch, events=[
                        worker_event(worker, dispatch, "worker.request", {"request_id": "r-drop", "kind": "k", "body": {}}, 1),
                    ])
                await reply_attempted.wait()
                return poll_reply(worker, dispatch, result={
                    "outcome": json.loads(Outcome(OutcomeStatus.COMPLETED, "done").to_json()),
                    "workspace": None,
                })

        adapter_b = RemoteExecutor(worker, "fake", ws, ReplyFailTransport())
        handle_b = ws.create("p")
        req_b = ExecutionRequest(
            "p", "req-b", ProcessSpec("t", "fake"),
            handle_b.workspace_id, ws.path_for(handle_b, "p"),
        )
        assert (await adapter_b.start(req_b)).applied
        outcome_b = await adapter_b.collect_result("req-b")
        await asyncio.sleep(0)
        assert outcome_b == Outcome(OutcomeStatus.COMPLETED, "done")
        assert len(sent_replies) == 1
        assert sent_replies[0]["request_id"] == "r-drop"
        assert sent_replies[0]["reply"] == {"error": "unsupported_request"}

    asyncio.run(exercise())
