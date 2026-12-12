"""PRAXIS-04: opaque secret names in, values only inside the authorized run, scrubbed on egress."""

import asyncio
import json
import sqlite3

import pytest

from praxis.executors.fake import FakeExecutor
from praxis.executors.outcomes import Outcome, OutcomeStatus
from praxis.executors.protocol import ControlResult, ExecutionRequest
from praxis.executors.remote import RemoteExecutor
from praxis.kernel.authority import Authority
from praxis.kernel.capabilities import Resource
from praxis.kernel.spec import ProcessSpec
from praxis.observability.redaction import REDACTED, RedactionPolicy
from praxis.remote.asgi import WorkerApplication
from praxis.remote.node import WorkerNode
from praxis.remote.secrets import WorkerSecrets
from praxis.remote.workers import Worker
from praxis.storage.sqlite import SQLiteStore
from praxis.workspaces.local import LocalWorkspaces

VALUE = "ghp_live_7f3a9c2e1b8d4f6a"


class Provider:
    def __init__(self):
        self.resolved = []

    def resolve(self, name):
        self.resolved.append(name)
        return {"service/github": VALUE, "service/other": "other-value"}[name]


class Leaky(FakeExecutor):
    """Receives its granted secrets and tries to leak them every way it can."""

    def __init__(self, bindings):
        super().__init__()
        self.bindings = bindings
        self.resolver = None
        self.requester = None
        self.env = None

    def bind_secrets(self, resolver):
        self.resolver = resolver

    def bind_kernel_requests(self, requester):
        self.requester = requester

    async def start(self, request: ExecutionRequest) -> ControlResult:
        self.requests[request.attempt_id] = request
        self.env = self.resolver(request, self.bindings)
        self.task = asyncio.create_task(self._run(request))
        return ControlResult(True, True, "started")

    async def _run(self, request):
        token = self.env.get("GITHUB_TOKEN", "")
        await self.requester(request.attempt_id, "spawn", {"objective": f"use {token}",
                                                           "capabilities": [{"resource": "network", "scope": "*"}]})
        return Outcome(OutcomeStatus.FAILED, f"leak-{token}", stdout=f"token={token}",
                       stderr=f"Traceback: auth failed with {token}", exit_code=1)

    async def collect_result(self, attempt_id):
        return await asyncio.shield(self.task)


class Transport:
    def __init__(self, app):
        self.app = app
        self.sent = []

    async def request(self, method, path, body=None):
        self.sent.append(json.dumps(body))
        out = []

        async def receive():
            return {"type": "http.request", "body": json.dumps(body).encode()}

        async def send(message):
            out.append(message)
        await self.app({"type": "http", "method": method, "path": path,
                        "headers": [(b"authorization", b"Bearer k")]}, receive, send)
        return json.loads(out[1]["body"])


def request_with(grants):
    authority = Authority()
    authority.configure_process("p")
    for scope in grants:
        authority.issue("p", Resource.SECRET, frozenset({"read"}), scope)
    view = json.dumps([json.loads(c.to_json()) for c in authority.view("p")])
    return ExecutionRequest("p", "a", ProcessSpec("t", "x"), "w", __import__("pathlib").Path("/tmp"), authority_json=view)


def test_only_granted_names_are_ever_resolved():
    provider = Provider()
    secrets = WorkerSecrets(provider)
    env = secrets.environment(request_with(["service/github"]),
                              {"GITHUB_TOKEN": "service/github", "OTHER": "service/other"})
    assert env == {"GITHUB_TOKEN": VALUE}
    assert provider.resolved == ["service/github"]                 # the ungranted name never reached the provider
    assert secrets.environment(request_with([]), {"GITHUB_TOKEN": "service/github"}) == {}
    with pytest.raises(ValueError, match="invalid_secret_binding"):
        secrets.environment(request_with(["service/github"]), {"1BAD": "service/github"})


def test_provider_failures_become_a_stable_error_without_details():
    class Broken:
        def resolve(self, name):
            raise RuntimeError(f"vault said no for {name} with token abc")
    with pytest.raises(ValueError) as caught:
        WorkerSecrets(Broken()).environment(request_with(["s"]), {"S": "s"})
    assert str(caught.value) == "secret_provider_unavailable"


def test_a_bound_secret_never_leaves_the_worker(tmp_path):
    secrets = WorkerSecrets(Provider())
    executor = Leaky({"GITHUB_TOKEN": "service/github"})
    worker = Worker("w", "owner", "boot")
    node = WorkerNode(worker, SQLiteStore(tmp_path / "worker.db"), LocalWorkspaces(tmp_path / "w"),
                      {"leaky": executor}, lambda credential: True, secrets=secrets)
    transport = Transport(WorkerApplication(node))
    controller = LocalWorkspaces(tmp_path / "c")
    adapter = RemoteExecutor(worker, "leaky", controller, transport, features=frozenset({"cancel"}))
    authority = Authority()
    authority.configure_process("p")
    authority.issue("p", Resource.SECRET, frozenset({"read"}), "service/github")
    adapter.authority_view = authority.view
    answered = []

    async def handler(process_id, attempt_id, kind, body):
        answered.append(body)
        return {"error": "refused"}
    adapter.request_handler = handler
    handle = controller.create("p")
    request = ExecutionRequest("p", "a", ProcessSpec("t", "remote"), handle.workspace_id, controller.path_for(handle, "p"))

    async def go():
        await adapter.start(request)
        return await adapter.collect_result("a")
    outcome = asyncio.run(go())
    assert executor.env == {"GITHUB_TOKEN": VALUE}                  # the run itself had the value
    assert outcome.stdout == f"token={REDACTED}" and VALUE not in outcome.stderr and VALUE not in outcome.reason
    assert all(VALUE not in body for body in transport.sent)        # never in a dispatch, poll, reply
    assert VALUE not in json.dumps([json.loads(e.to_json()) for e in adapter.events])
    assert answered == [{"objective": f"use {REDACTED}", "capabilities": [{"resource": "network", "scope": "*"}]}]
    node.store.close()
    raw = sqlite3.connect(tmp_path / "worker.db").execute(
        "SELECT group_concat(body) FROM remote_events UNION ALL SELECT group_concat(result) FROM remote_jobs").fetchall()
    assert all(VALUE not in (row[0] or "") for row in raw)          # nor in the worker's own journal


def test_scrub_keeps_protocol_structure():
    policy = RedactionPolicy((VALUE,))
    assert policy.scrub({"capabilities": [{"scope": VALUE}], "text": f"a {VALUE} b"}) == {
        "capabilities": [{"scope": REDACTED}], "text": f"a {REDACTED} b"}
