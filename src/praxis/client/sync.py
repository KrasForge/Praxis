"""``Client`` without an event loop, for scripts and the command line."""

from collections.abc import AsyncIterator, Coroutine, Iterator
import ssl
from typing import Any, Literal, TypeVar

from praxis.client import Client, ControlReceipt, EffectApplication, ProcessView, Response, Submission
from praxis.client.http import ClientHTTPTransport, read_events
from praxis.kernel.spec import ProcessSpec
from praxis.storage.protocol import StoredEvent

_T = TypeVar("_T")


class _Blocking:
    """A transport that never yields to a loop, so its callers can be driven with a single ``send``."""

    def __init__(self, transport: ClientHTTPTransport):
        self.http = transport

    async def request(
        self, method: str, path: str, body: dict[str, Any] | None = None, headers: dict[str, str] | None = None
    ) -> Response:
        return self.http._fetch_json(method, path, body, headers)

    async def stream(self, path: str) -> AsyncIterator[dict[str, Any]]:
        for item in read_events(self.http, path):
            yield item


def _run(call: Coroutine[Any, Any, _T]) -> _T:
    try:
        call.send(None)
    except StopIteration as done:
        return done.value  # type: ignore[no-any-return]
    call.close()
    raise RuntimeError("a synchronous client cannot wait on an event loop")


class SyncClient:
    def __init__(
        self,
        base_url: str,
        *,
        headers: dict[str, str] | None = None,
        timeout: float = 15,
        max_bytes: int = 1048576,
        ssl_context: ssl.SSLContext | None = None,
    ):
        self._client = Client(_Blocking(ClientHTTPTransport(
            base_url, headers=headers, timeout=timeout, max_bytes=max_bytes, ssl_context=ssl_context,
        )))

    def submit(self, spec: ProcessSpec, *, idempotency_key: str | None = None) -> Submission:
        return _run(self._client.submit(spec, idempotency_key=idempotency_key))

    def submit_graph(self, document: dict[str, Any], *, idempotency_key: str | None = None) -> dict[str, Any]:
        return _run(self._client.submit_graph(document, idempotency_key=idempotency_key))

    def graph(self, graph_id: str) -> dict[str, Any]:
        return _run(self._client.graph(graph_id))

    def install_workflow(self, source: str, *, digest: str | None = None) -> dict[str, Any]:
        return _run(self._client.install_workflow(source, digest=digest))

    def workflows(self) -> list[dict[str, Any]]:
        return _run(self._client.workflows())

    def run_workflow(
        self, name: str, version: str, digest: str, inputs: dict[str, Any], *, idempotency_key: str | None = None
    ) -> dict[str, Any]:
        return _run(self._client.run_workflow(name, version, digest, inputs, idempotency_key=idempotency_key))

    def gates(self) -> list[dict[str, Any]]:
        return _run(self._client.gates())

    def decide_gate(self, graph_id: str, node: str, digest: str, *, approved: bool, reason: str) -> dict[str, Any]:
        return _run(self._client.decide_gate(graph_id, node, digest, approved=approved, reason=reason))

    def inspect(self, process_id: str) -> ProcessView:
        return _run(self._client.inspect(process_id))

    def control(
        self,
        process_id: str,
        attempt_id: str,
        operation: Literal["suspend", "resume", "signal", "cancel", "retry", "quota_resume"],
        *,
        signal: str | None = None,
        policy: Literal["self", "tree"] = "self",
        retry: dict[str, Any] | None = None,
        mode: Literal["floor", "local"] | None = None,
    ) -> ControlReceipt:
        return _run(self._client.control(process_id, attempt_id, operation, signal=signal, policy=policy, retry=retry, mode=mode))

    def receipt(self, process_id: str) -> dict[str, Any]:
        return _run(self._client.receipt(process_id))

    def receipt_key(self) -> dict[str, Any]:
        return _run(self._client.receipt_key())

    def materialize_plan(self, process_id: str) -> dict[str, Any]:
        return _run(self._client.materialize_plan(process_id))

    def approve_effect(
        self, process_id: str, attempt_id: str, effect_id: str, version: int, *, reason: str, approved: bool = True
    ) -> dict[str, Any]:
        return _run(self._client.approve_effect(process_id, attempt_id, effect_id, version, reason=reason, approved=approved))

    def apply_effect(self, process_id: str, attempt_id: str, effect_id: str, version: int) -> EffectApplication:
        return _run(self._client.apply_effect(process_id, attempt_id, effect_id, version))

    def reconcile_effect(self, process_id: str, attempt_id: str, effect_id: str) -> EffectApplication:
        return _run(self._client.reconcile_effect(process_id, attempt_id, effect_id))

    def compensate_effect(
        self, process_id: str, attempt_id: str, effect_id: str, version: int, *, reason: str
    ) -> EffectApplication:
        return _run(self._client.compensate_effect(process_id, attempt_id, effect_id, version, reason=reason))

    def claim_lease(self, worker_id: str, worker_generation: int, executors: list[str]) -> dict[str, Any] | None:
        return _run(self._client.claim_lease(worker_id, worker_generation, executors))

    def renew_lease(self, worker_id: str, worker_generation: int, process_id: str, generation: int) -> float:
        return _run(self._client.renew_lease(worker_id, worker_generation, process_id, generation))

    def complete_lease(
        self, worker_id: str, worker_generation: int, process_id: str, generation: int, result: dict[str, Any]
    ) -> bool:
        return _run(self._client.complete_lease(worker_id, worker_generation, process_id, generation, result))

    def events(self, process_id: str, *, after: int = 0, tree: bool = False) -> Iterator[StoredEvent]:
        return self._drain(self._client.events(process_id, after=after, tree=tree))

    def all_events(self, *, after: int = 0) -> Iterator[StoredEvent]:
        return self._drain(self._client.all_events(after=after))

    @staticmethod
    def _drain(source: Any) -> Iterator[StoredEvent]:
        try:
            while True:
                try:
                    yield _run(source.__anext__())
                except StopAsyncIteration:
                    return
        finally:
            _run(source.aclose())
