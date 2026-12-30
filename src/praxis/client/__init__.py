from collections.abc import AsyncIterator, Callable
from dataclasses import dataclass
import json
from typing import Any, Literal, Protocol, TypeVar
from urllib.parse import quote

from praxis.kernel.events import Event
from praxis.kernel.lifecycle import State
from praxis.kernel.results import ProcessResult
from praxis.kernel.spec import ProcessSpec
from praxis.storage.protocol import StoredEvent
from praxis.transport.http import TransportError

_T = TypeVar("_T")


class ClientAPIError(ValueError):
    def __init__(self, status: int, code: str):
        self.status = status
        self.code = code
        super().__init__(code)


@dataclass(frozen=True)
class Response:
    status: int
    body: dict[str, Any]


class ClientTransport(Protocol):
    async def request(
        self,
        method: str,
        path: str,
        body: dict[str, Any] | None = None,
        headers: dict[str, str] | None = None,
    ) -> Response: ...

    def stream(self, path: str) -> AsyncIterator[dict[str, Any]]: ...


@dataclass(frozen=True)
class Submission:
    process_id: str
    state: State
    duplicate: bool


@dataclass(frozen=True)
class ProcessView:
    process_id: str
    attempt_id: str
    state: State
    result: ProcessResult | None
    data: dict[str, Any]


@dataclass(frozen=True)
class ControlReceipt:
    process_id: str
    attempt_id: str
    control: dict[str, Any]


@dataclass(frozen=True)
class EffectApplication:
    process_id: str
    attempt_id: str
    effect: dict[str, Any]
    applied: bool
    reason: str
    external_id: str | None


def process_path(identity: str) -> str:
    if not isinstance(identity, str) or not identity or "/" in identity or identity in (".", ".."):
        raise ValueError("invalid_process_identity")
    return f"/v1/processes/{quote(identity, safe='')}"


def _field(obj: dict[str, Any], key: str, kind: type[_T]) -> _T:
    val: Any = obj[key]
    if not (type(val) is kind if kind in (bool, int) else isinstance(val, kind)):
        raise ValueError
    return val  # type: ignore[no-any-return]


class Client:
    def __init__(self, transport: ClientTransport):
        self.transport = transport

    async def _call(
        self,
        method: str,
        path: str,
        body: dict[str, Any] | None = None,
        headers: dict[str, str] | None = None,
        *,
        process_id: str | None = None,
        parse: Callable[[dict[str, Any]], _T],
    ) -> _T:
        resp = await self.transport.request(method, path, body, headers)
        if resp.status >= 400:
            err = resp.body.get("error") if isinstance(resp.body, dict) else None
            code = err.get("code") if isinstance(err, dict) else None
            raise ClientAPIError(resp.status, code if isinstance(code, str) else "api_error")
        try:
            if not isinstance(resp.body, dict):
                raise ValueError
            if process_id is not None and resp.body["process_id"] != process_id:
                raise ValueError
            return parse(resp.body)
        except (KeyError, TypeError, ValueError):
            raise TransportError("invalid_api_response") from None

    async def submit(self, spec: ProcessSpec, *, idempotency_key: str | None = None) -> Submission:
        hdrs = None if idempotency_key is None else {"Idempotency-Key": idempotency_key}
        return await self._call(
            "POST",
            "/v1/processes",
            json.loads(spec.to_json()),
            hdrs,
            parse=lambda d: Submission(_field(d, "process_id", str), State(d["state"]), _field(d, "duplicate", bool)),
        )

    async def inspect(self, process_id: str) -> ProcessView:
        def parse(d: dict[str, Any]) -> ProcessView:
            att = _field(d, "attempt_id", str)
            raw = d["result"]
            res = None if raw is None else ProcessResult.from_json(json.dumps(raw, allow_nan=False))
            if res is not None and (res.process_id != process_id or res.attempt_id != att):
                raise ValueError
            return ProcessView(process_id, att, State(d["state"]), res, d)

        return await self._call("GET", process_path(process_id), process_id=process_id, parse=parse)

    async def control(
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
        payload = {
            "attempt_id": attempt_id,
            "operation": operation,
            "signal": signal,
            "policy": policy,
            "retry": {} if retry is None else retry,
            **({} if mode is None else {"mode": mode}),
        }
        return await self._call(
            "POST",
            f"{process_path(process_id)}/control",
            payload,
            process_id=process_id,
            parse=lambda d: ControlReceipt(process_id, _field(d, "attempt_id", str), _field(d, "control", dict)),
        )

    async def apply_effect(self, process_id: str, attempt_id: str, effect_id: str, version: int) -> EffectApplication:
        return await self._effect_call(process_id, effect_id, "apply", {"attempt_id": attempt_id, "version": version})

    async def reconcile_effect(self, process_id: str, attempt_id: str, effect_id: str) -> EffectApplication:
        return await self._effect_call(process_id, effect_id, "reconcile", {"attempt_id": attempt_id})

    async def compensate_effect(
        self, process_id: str, attempt_id: str, effect_id: str, version: int, *, reason: str
    ) -> EffectApplication:
        body = {"attempt_id": attempt_id, "version": version, "reason": reason}
        return await self._effect_call(process_id, effect_id, "compensate", body)

    async def approve_effect(
        self, process_id: str, attempt_id: str, effect_id: str, version: int, *, reason: str, approved: bool = True
    ) -> dict[str, Any]:
        """Decide a pending effect; ``approved=False`` denies it. Returns the effect as decided."""
        def parse(d: dict[str, Any]) -> dict[str, Any]:
            effect = _field(d, "effect", dict)
            if effect.get("effect_id") != effect_id:
                raise ValueError
            return effect

        body = {"effect_id": effect_id, "version": version, "approved": approved, "attempt_id": attempt_id, "reason": reason}
        return await self._call("POST", f"{process_path(process_id)}/approvals", body, parse=parse)

    async def submit_graph(self, document: dict[str, Any], *, idempotency_key: str | None = None) -> dict[str, Any]:
        def parse(d: dict[str, Any]) -> dict[str, Any]:
            _field(d, "graph_id", str)
            _field(d, "nodes", dict)
            _field(d, "duplicate", bool)
            return d

        hdrs = None if idempotency_key is None else {"Idempotency-Key": idempotency_key}
        return await self._call("POST", "/v1/graphs", document, hdrs, parse=parse)

    async def graph(self, graph_id: str) -> dict[str, Any]:
        def parse(d: dict[str, Any]) -> dict[str, Any]:
            if d["graph_id"] != graph_id:
                raise ValueError
            _field(d, "nodes", dict)
            return d

        return await self._call("GET", f"/v1/graphs/{quote(graph_id, safe='')}", parse=parse)

    async def install_workflow(self, source: str, *, digest: str | None = None) -> dict[str, Any]:
        def parse(d: dict[str, Any]) -> dict[str, Any]:
            for key in ("name", "version", "digest"):
                _field(d, key, str)
            return d

        body = {"source": source, **({} if digest is None else {"digest": digest})}
        return await self._call("POST", "/v1/workflows", body, parse=parse)

    async def workflows(self) -> list[dict[str, Any]]:
        return await self._call("GET", "/v1/workflows", parse=lambda d: _field(d, "workflows", list))

    async def run_workflow(
        self, name: str, version: str, digest: str, inputs: dict[str, Any], *, idempotency_key: str | None = None
    ) -> dict[str, Any]:
        def parse(d: dict[str, Any]) -> dict[str, Any]:
            _field(d, "graph_id", str)
            _field(d, "nodes", dict)
            return d

        path = f"/v1/workflows/{quote(name, safe='')}/{quote(version, safe='')}/runs"
        hdrs = None if idempotency_key is None else {"Idempotency-Key": idempotency_key}
        return await self._call("POST", path, {"digest": digest, "inputs": inputs}, hdrs, parse=parse)

    async def gates(self) -> list[dict[str, Any]]:
        return await self._call("GET", "/v1/gates", parse=lambda d: _field(d, "gates", list))

    async def decide_gate(self, graph_id: str, node: str, digest: str, *, approved: bool, reason: str) -> dict[str, Any]:
        path = f"/v1/graphs/{quote(graph_id, safe='')}/gates/{quote(node, safe='')}"
        return await self._call(
            "POST", path, {"approved": approved, "digest": digest, "reason": reason}, parse=lambda d: d,
        )

    async def receipt(self, process_id: str) -> dict[str, Any]:
        """The signed receipt. ``praxis.kernel.receipts.verify`` checks it against a public key you trust."""
        return await self._call("GET", f"{process_path(process_id)}/receipt", process_id=process_id, parse=dict)

    async def receipt_key(self) -> dict[str, Any]:
        return await self._call("GET", "/v1/receipt-key", parse=dict)

    async def claim_lease(self, worker_id: str, worker_generation: int, executors: list[str]) -> dict[str, Any] | None:
        """Take the oldest work for one of these executors. Needs the credential of a registered worker."""
        body = {
            "operation": "claim", "worker_id": worker_id, "worker_generation": worker_generation,
            "executors": executors, "protocol_version": 1,
        }

        def parse(d: dict[str, Any]) -> dict[str, Any] | None:
            if d["lease"] is None:
                return None
            lease = _field(d, "lease", dict)
            _field(lease, "process_id", str)
            _field(lease, "generation", int)
            return lease

        return await self._call("POST", "/v1/worker", body, parse=parse)

    async def renew_lease(self, worker_id: str, worker_generation: int, process_id: str, generation: int) -> float:
        body = {
            "operation": "renew", "worker_id": worker_id, "worker_generation": worker_generation,
            "process_id": process_id, "generation": generation,
        }
        return await self._call("POST", "/v1/worker", body, parse=lambda d: float(d["expires_at"]))

    async def complete_lease(
        self, worker_id: str, worker_generation: int, process_id: str, generation: int, result: dict[str, Any]
    ) -> bool:
        """Hand in ``outcome`` and ``workspace``. A lease that was lost raises ``stale_generation`` (409)."""
        body = {
            "operation": "complete", "worker_id": worker_id, "worker_generation": worker_generation,
            "process_id": process_id, "generation": generation, "result": result,
        }
        return await self._call("POST", "/v1/worker", body, parse=lambda d: _field(d, "accepted", bool))

    async def _effect_call(
        self,
        process_id: str,
        effect_id: str,
        op: str,
        payload: dict[str, Any],
    ) -> EffectApplication:
        def parse(d: dict[str, Any]) -> EffectApplication:
            eff = _field(d, "effect", dict)
            rec = _field(d, "receipt", dict)
            if eff.get("effect_id") != effect_id:
                raise ValueError
            return EffectApplication(
                process_id,
                _field(d, "attempt_id", str),
                eff,
                _field(rec, "applied", bool),
                _field(rec, "reason", str),
                rec.get("external_id"),
            )

        url = f"{process_path(process_id)}/effects/{quote(effect_id, safe='')}/{op}"
        return await self._call("POST", url, payload, process_id=process_id, parse=parse)

    async def materialize_plan(self, process_id: str) -> dict[str, Any]:
        def parse(d: dict[str, Any]) -> dict[str, Any]:
            _field(d, "nodes", dict)
            _field(d, "graph_id", str)
            _field(d, "duplicate", bool)
            return d

        return await self._call(
            "POST",
            f"{process_path(process_id)}/plan/materialize",
            {},
            process_id=process_id,
            parse=parse,
        )

    async def events(self, process_id: str, *, after: int = 0, tree: bool = False) -> AsyncIterator[StoredEvent]:
        url = f"{process_path(process_id)}/events?after={after}&tree={'true' if tree else 'false'}"
        async for entry in self._events(url, after, None if tree else process_id):
            yield entry

    async def all_events(self, *, after: int = 0) -> AsyncIterator[StoredEvent]:
        """Every event the caller may see. The stream has no end; go on from the last cursor after a break."""
        async for entry in self._events(f"/v1/events?after={after}", after, None):
            yield entry

    async def _events(self, url: str, after: int, only: str | None) -> AsyncIterator[StoredEvent]:
        if type(after) is not int or after < 0:
            raise ValueError("invalid_event_cursor")
        seen = after
        async for item in self.transport.stream(url):
            try:
                if not isinstance(item, dict):
                    raise ValueError
                cur = _field(item, "cursor", int)
                ev = Event.from_json(json.dumps(item["event"], allow_nan=False))
                if cur <= seen or (only is not None and ev.process_id != only):
                    raise ValueError
            except (KeyError, TypeError, ValueError):
                raise TransportError("invalid_event_stream") from None
            seen = cur
            yield StoredEvent(cur, ev)
