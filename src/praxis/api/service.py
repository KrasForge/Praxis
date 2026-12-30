import asyncio
from collections import deque
from collections.abc import AsyncGenerator
from dataclasses import asdict
import json
from typing import Any

from praxis._shared import sha256_hex
from praxis.api.auth import Actor
from praxis.kernel.effect_service import EffectReceipt, EffectService
from praxis.kernel.effects import Effect
from praxis.kernel.events import Event
from praxis.kernel.graph_document import GraphDocumentError
from praxis.kernel.graph_service import GraphService, approver_matches
from praxis.kernel.lifecycle import TERMINAL
from praxis.kernel.planning import PlanningError
from praxis.kernel.receipts import ReceiptSigner, process_receipt
from praxis.kernel.retry import RetryPolicy
from praxis.kernel.runtime import CancellationPolicy, Kernel, ProcessSignal, _subtree_process_ids
from praxis.kernel.spec import ProcessSpec, SpecError
from praxis.observability.health import RuntimeHealth
from praxis.storage.protocol import ProcessStore, StoredEvent
from praxis.workflows.document import WorkflowError
from praxis.workflows.store import WorkflowService, WorkflowStoreError

_UNAVAILABLE_REASONS = frozenset({"effect_adapter_unavailable", "reconciliation_unavailable", "compensation_unavailable"})
_STREAM_POLL_SECONDS = 0.05
_MAX_IDEMPOTENCY_KEY_LEN = 200


class APIError(ValueError):
    def __init__(self, status: int, code: str, details: dict[str, Any] | None = None):
        self.status = status
        self.code = code
        self.details = details or {}
        super().__init__(code)

    def to_dict(self) -> dict[str, Any]:
        return {"error": {"code": self.code, "details": self.details}}


def receipt_dict(receipt: EffectReceipt) -> dict[str, Any]:
    return {"applied": receipt.applied, "reason": receipt.reason, "external_id": receipt.external_id}


def _require_store(kernel: Kernel, error_code: str) -> ProcessStore:
    if not isinstance(kernel.records, ProcessStore):
        raise APIError(503, error_code)
    return kernel.records


def _validate_cursor(after: Any) -> int:
    if type(after) is not int or after < 0:
        raise APIError(422, "invalid_event_cursor")
    return after


def _latest_effects(history: tuple[Event, ...]) -> list[dict[str, Any]]:
    by_id: dict[str, dict[str, Any]] = {}
    for ev in history:
        if ev.type.startswith("effect.") and "effect" in ev.payload:
            decoded = json.loads(ev.payload["effect"])
            by_id[decoded["effect_id"]] = decoded
    return list(by_id.values())


def _parse_retry_policy(raw_options: Any) -> RetryPolicy:
    opts = dict(raw_options)
    if "retryable_reasons" in opts:
        reasons = opts["retryable_reasons"]
        if not isinstance(reasons, list) or any(not isinstance(item, str) for item in reasons):
            raise ValueError("invalid retry reasons")
        opts["retryable_reasons"] = frozenset(reasons)
    return RetryPolicy(**opts)


class ControlPlane:
    graphs: GraphService | None = None
    workflows: WorkflowService | None = None
    receipts: ReceiptSigner | None = None

    def __init__(
        self,
        kernel: Kernel,
        effects: EffectService | None = None,
        health: RuntimeHealth | None = None,
    ):
        self.kernel = kernel
        self.effects = effects
        self.health = health if health is not None else RuntimeHealth(kernel, effects=effects)
        self.operation_locks: dict[str, asyncio.Lock] = {}

    def _require_effects(self) -> EffectService:
        if self.effects is None:
            raise APIError(503, "effect_service_unavailable")
        return self.effects

    def _history(self, process_id: str) -> tuple[Event, ...]:
        if isinstance(self.kernel.records, ProcessStore):
            return tuple(entry.event for entry in self.kernel.records.read_events(process_id))
        return tuple(ev for ev in self.kernel.events if ev.process_id == process_id)

    def _find_duplicate(self, store: ProcessStore, scoped_key: str, spec: ProcessSpec) -> dict[str, Any] | None:
        for entry in store.read_events():
            ev = entry.event
            if ev.type == "process.created" and ev.payload.get("submission_key") == scoped_key:
                prior = store.load(ev.process_id)
                if prior.spec.to_json() != spec.to_json():
                    raise APIError(409, "submission_idempotency_conflict")
                return {"process_id": prior.process_id, "state": prior.state.value, "duplicate": True}
        return None

    def submit(
        self,
        data: dict[str, Any],
        idempotency_key: str | None = None,
        *,
        actor: str = "kernel",
    ) -> dict[str, Any]:
        try:
            spec = ProcessSpec.from_json(json.dumps(data, allow_nan=False))
        except (SpecError, ValueError, TypeError) as exc:
            details = exc.to_dict() if isinstance(exc, SpecError) else {}
            raise APIError(422, "invalid_process_spec", details) from None

        scoped_key = self._scoped_key(idempotency_key, actor)
        if scoped_key is not None:
            store = _require_store(self.kernel, "durable_submission_unavailable")
            duplicate = self._find_duplicate(store, scoped_key, spec)
            if duplicate is not None:
                return duplicate

        try:
            proc = self.kernel.create(spec, submission_key=scoped_key, submission_actor=actor)
        except ValueError:
            raise APIError(422, "submission_rejected") from None
        self.start_process(proc.process_id)
        return {"process_id": proc.process_id, "state": proc.state.value, "duplicate": False}

    @staticmethod
    def _scoped_key(idempotency_key: Any, actor: str) -> str | None:
        if idempotency_key is None:
            return None
        if not isinstance(idempotency_key, str) or not idempotency_key or len(idempotency_key) > _MAX_IDEMPOTENCY_KEY_LEN:
            raise APIError(422, "invalid_idempotency_key")
        return sha256_hex(f"{actor}\0{idempotency_key}".encode())

    def _may_decide_gate(self, actor: str, gate: dict[str, Any], owner: str) -> bool:
        """The people a gate names, or everyone who may read the run when it names nobody."""
        if gate["approvers"]:
            return any(approver_matches(rule, actor) for rule in gate["approvers"])
        return self.may_read(actor, owner)

    def gates(self, actor: str) -> dict[str, Any]:
        entries = [] if self.graphs is None else self.graphs.gates()
        return {"gates": [gate for gate in entries if self._may_decide_gate(actor, gate, gate["process_id"])]}

    async def decide_gate(self, graph_id: str, node: str, data: dict[str, Any], actor: str) -> dict[str, Any]:
        gate = None if self.graphs is None else self.graphs.gate(graph_id, node)
        if self.graphs is None or gate is None or not (
            self._may_decide_gate(actor, gate, gate["process_id"]) or self.may_read(actor, gate["process_id"])
        ):
            raise APIError(404, "gate_not_found")
        if not self._may_decide_gate(actor, gate, gate["process_id"]):
            raise APIError(403, "approver_not_authorized")
        approved, digest = data.get("approved"), data.get("digest")
        if type(approved) is not bool or not isinstance(digest, str):
            raise APIError(422, "invalid_gate_decision")
        try:
            return await self.graphs.decide_gate(
                graph_id, node, actor, approved, data.get("reason", "approved" if approved else "refused"), digest,
            )
        except PlanningError as exc:
            raise APIError(exc.status, exc.code) from None

    async def submit_graph(self, data: dict[str, Any], idempotency_key: str | None, actor: str) -> dict[str, Any]:
        if self.graphs is None:
            raise APIError(404, "route_not_found")
        key = self._scoped_key(idempotency_key, actor)
        try:
            record = self.graphs.admit(data, actor, key)
        except GraphDocumentError as exc:
            raise APIError(422, exc.code, {"path": exc.path}) from None
        except PlanningError as exc:
            raise APIError(exc.status, exc.code) from None
        started = await self.graphs.advance(record["owner"])
        return {
            "graph_id": record["graph_id"], "nodes": record["nodes"], "started": started, "duplicate": record["duplicate"],
        }

    async def triggers_call(self, method: str, rest: list[str], data: dict[str, Any], actor: Actor) -> tuple[int, dict[str, Any]]:
        """Triggers need a host that keeps running; the plain control plane has none."""
        raise APIError(404, "route_not_found")

    async def receive_event(self, data: dict[str, Any], actor: Actor) -> dict[str, Any]:
        raise APIError(404, "route_not_found")

    def _workflows(self) -> WorkflowService:
        if self.workflows is None or self.graphs is None:
            raise APIError(404, "route_not_found")
        return self.workflows

    def list_workflows(self, actor: str) -> dict[str, Any]:
        return {"workflows": self._workflows().list(actor)}

    def install_workflow(self, data: dict[str, Any], actor: str) -> dict[str, Any]:
        service = self._workflows()
        source, digest = data.get("source"), data.get("digest")
        if not isinstance(source, str) or (digest is not None and not isinstance(digest, str)):
            raise APIError(422, "invalid_workflow")
        try:
            return service.install(actor, source, digest)
        except WorkflowError as exc:
            raise APIError(422, exc.code, {"path": exc.path}) from None
        except WorkflowStoreError as exc:
            raise APIError(exc.status, exc.code) from None

    def inspect_workflow(self, name: str, version: str, actor: str) -> dict[str, Any]:
        try:
            return self._workflows().inspect(actor, name, version)
        except WorkflowStoreError as exc:
            raise APIError(exc.status, exc.code) from None

    def remove_workflow(self, name: str, version: str, actor: str) -> dict[str, Any]:
        try:
            self._workflows().remove(actor, name, version)
        except WorkflowStoreError as exc:
            raise APIError(exc.status, exc.code) from None
        return {"name": name, "version": version, "removed": True}

    async def run_workflow(self, name: str, version: str, data: dict[str, Any], key: str | None, actor: str) -> dict[str, Any]:
        digest, inputs = data.get("digest"), data.get("inputs", {})
        if not isinstance(digest, str) or not isinstance(inputs, dict):
            raise APIError(422, "invalid_workflow_run")
        try:
            document = self._workflows().load(actor, name, version, digest).compile(inputs)
        except WorkflowError as exc:
            raise APIError(422, exc.code, {"path": exc.path}) from None
        except WorkflowStoreError as exc:
            raise APIError(exc.status, exc.code) from None
        return await self.submit_graph(document, key, actor)

    def inspect_graph(self, graph_id: str, actor: str | None) -> dict[str, Any]:
        owner = None if self.graphs is None else self.graphs.owner_of(graph_id)
        # The same answer for a graph that is missing and one that belongs to someone else.
        if self.graphs is None or owner is None or not self.may_read(actor, owner):
            raise APIError(404, "graph_not_found")
        return self.graphs.inspect(graph_id)

    def receipt(self, process_id: str) -> dict[str, Any]:
        proc = self.kernel.processes.get(process_id)
        if proc is None:
            raise APIError(404, "process_not_found")
        if self.receipts is None:
            raise APIError(503, "receipts_unavailable")
        if proc.state not in TERMINAL or process_id not in self.kernel.results:
            raise APIError(409, "process_not_terminal")
        return process_receipt(self.kernel, process_id, self._history(process_id), self.receipts)

    def receipt_key(self) -> dict[str, Any]:
        if self.receipts is None:
            raise APIError(503, "receipts_unavailable")
        return self.receipts.describe()

    def start_process(self, process_id: str) -> "asyncio.Future[Any]":
        self.kernel.start(process_id)
        return self.kernel.tasks[process_id]

    def inspect(self, process_id: str) -> dict[str, Any]:
        proc = self.kernel.processes.get(process_id)
        if proc is None:
            raise APIError(404, "process_not_found")
        history = self._history(process_id)
        result = (
            json.loads(self.kernel.result(process_id).to_json())
            if proc.state in TERMINAL and process_id in self.kernel.results
            else None
        )
        report = self.kernel.verification.get(process_id)
        return {
            "process_id": process_id,
            "attempt_id": proc.attempt_id,
            "state": proc.state.value,
            "parent_id": proc.parent_id,
            "children": sorted(p.process_id for p in self.kernel.processes.values() if p.parent_id == process_id),
            "spec": json.loads(proc.spec.to_json()),
            "result": result,
            "verification": None if report is None else json.loads(json.dumps(asdict(report))),
            "effects": _latest_effects(history),
            "usage": self.kernel.usage.total(process_id),
            "quota": None if (park := self.kernel.parked.get(process_id)) is None else park.view(),
            "blocking_reason": self.health.blocking_reason(process_id),
            "last_event": None if not history else json.loads(history[-1].to_json()),
            "recovery": next((ev.payload for ev in reversed(history) if ev.type == "process.recovery"), None),
        }

    def inspect_tree(self, process_id: str) -> dict[str, Any]:
        queue = deque([process_id])
        visited: set[str] = set()
        nodes: list[dict[str, Any]] = []
        while queue:
            pid = queue.popleft()
            if pid in visited:
                raise APIError(500, "process_tree_corrupt")
            visited.add(pid)
            node = self.inspect(pid)
            nodes.append(node)
            queue.extend(node["children"])
        return {"root": process_id, "processes": nodes}

    def _scope(self, process_id: str, tree: bool) -> set[str]:
        if process_id not in self.kernel.processes:
            raise APIError(404, "process_not_found")
        return _subtree_process_ids(self.kernel.processes, process_id) if tree else {process_id}

    def events(self, process_id: str, *, tree: bool = False, after: int = 0) -> tuple[StoredEvent, ...]:
        scope = self._scope(process_id, tree)
        cursor = _validate_cursor(after)
        store = _require_store(self.kernel, "event_store_unavailable")
        if cursor > store.max_cursor():
            raise APIError(409, "event_cursor_ahead")
        if not tree:
            return store.read_events(process_id, after=cursor)
        return tuple(entry for entry in store.read_events(after=cursor) if entry.event.process_id in scope)

    async def stream(
        self,
        process_id: str,
        *,
        tree: bool = False,
        after: int = 0,
    ) -> AsyncGenerator[StoredEvent, None]:
        cursor = after
        processes = self.kernel.processes
        while True:
            # Sample terminal state before draining so events written by the final
            # transition are always delivered before the stream ends.
            done = all(processes[pid].state in TERMINAL for pid in self._scope(process_id, tree))
            for entry in self.events(process_id, tree=tree, after=cursor):
                cursor = entry.cursor
                yield entry
            if done:
                return
            await asyncio.sleep(_STREAM_POLL_SECONDS)

    def may_read(self, actor: str | None, process_id: str) -> bool:
        return True

    def all_events(self, actor: str | None, after: int = 0) -> tuple[tuple[StoredEvent, ...], int]:
        """The events after ``after`` that this caller may see, and the cursor to go on from."""
        cursor = _validate_cursor(after)
        store = _require_store(self.kernel, "event_store_unavailable")
        if cursor > store.max_cursor():
            raise APIError(409, "event_cursor_ahead")
        entries = store.read_events(after=cursor)
        visible: dict[str, bool] = {}
        for entry in entries:
            pid = entry.event.process_id
            if pid not in visible:
                visible[pid] = self.may_read(actor, pid)
        return tuple(e for e in entries if visible[e.event.process_id]), entries[-1].cursor if entries else cursor

    async def stream_all(self, actor: str | None, after: int = 0) -> AsyncGenerator[StoredEvent, None]:
        cursor = after
        while True:
            batch, cursor = self.all_events(actor, cursor)
            for entry in batch:
                yield entry
            await asyncio.sleep(_STREAM_POLL_SECONDS)

    async def _run_control_op(self, process_id: str, operation: Any, data: dict[str, Any]) -> dict[str, Any]:
        if operation in ("suspend", "resume", "signal"):
            target_signal = data.get("signal") if operation == "signal" else operation
            return asdict(await self.kernel.signal(process_id, ProcessSignal(target_signal)))
        if operation == "cancel":
            policy = CancellationPolicy(data.get("policy", "self"))
            results = await self.kernel.cancel(process_id, policy)
            return {pid: asdict(ctrl) for pid, ctrl in results.items()}
        if operation == "retry":
            retry_policy = _parse_retry_policy(data.get("retry", {}))
            attempt = await self.kernel.retry(process_id, retry_policy, start=False)
            self.start_process(process_id)
            return {"supported": True, "applied": True, "attempt_id": attempt}
        if operation == "quota_resume":
            return asdict(self.kernel.wake(process_id, data.get("mode", "")))
        raise APIError(422, "unknown_control_operation")

    def quota_status(self, actor: str | None) -> dict[str, Any]:
        """What is left of the subscription pools, and which of the caller's processes wait for one."""
        status = None if self.health.workers is None else self.health.workers.quota_status()
        parked = [
            {"process_id": pid, "attempt_id": park.attempt_id, **park.view()}
            for pid, park in self.kernel.parked.items() if self.may_read(actor, pid)
        ]
        return {**(status or {"pools": []}), "available": status is not None, "parked": parked}

    async def control(self, process_id: str, data: dict[str, Any]) -> dict[str, Any]:
        self.inspect(process_id)
        async with self.operation_locks.setdefault(process_id, asyncio.Lock()):
            proc = self.kernel.processes[process_id]
            operation = data.get("operation")

            def record_control(payload: dict[str, Any]) -> None:
                self.kernel.events.append(Event(process_id, "api.control", payload, parent_id=proc.parent_id))

            try:
                if data.get("attempt_id") != proc.attempt_id:
                    raise APIError(409, "stale_process_attempt")
                if operation == "retry" and self.graphs is not None and "skipped" in self.graphs.holds.get(process_id, {}):
                    raise APIError(409, "node_was_skipped")  # a second attempt would not ask its condition or gate again
                outcome = await self._run_control_op(process_id, operation, data)
            except APIError as exc:
                record_control({"operation": operation, "applied": False, "code": exc.code})
                raise
            except (ValueError, TypeError, PermissionError):
                record_control({"operation": operation, "applied": False, "code": "control_rejected"})
                raise APIError(409, "control_rejected") from None
            record_control({"operation": operation, "attempt_id": proc.attempt_id, "response": outcome})
            return {"process_id": process_id, "attempt_id": proc.attempt_id, "control": outcome}

    def _visible_pending(self, actor: str | None, family: set[str] | None = None) -> list[dict[str, Any]]:
        svc = self._require_effects()
        return [
            json.loads(eff.to_json())
            for eff in svc.pending()
            if (family is None or eff.process_id in family) and self.may_see(actor, eff)
        ]

    def pending_approvals(self, process_id: str, actor: str | None = None) -> dict[str, Any]:
        family = {node["process_id"] for node in self.inspect_tree(process_id)["processes"]}
        return {"approvals": self._visible_pending(actor, family)}

    def pending_effects(self, actor: str | None) -> dict[str, Any]:
        return {"effects": self._visible_pending(actor)}

    def effect_events(self, actor: str | None, after: int = 0) -> tuple[tuple[StoredEvent, ...], int]:
        cursor = _validate_cursor(after)
        store = _require_store(self.kernel, "event_store_unavailable")
        entries = store.read_events(after=cursor)
        visible = tuple(
            entry
            for entry in entries
            if entry.event.type.startswith("effect.")
            and "effect" in entry.event.payload
            and self.may_see(actor, Effect.from_json(entry.event.payload["effect"]))
        )
        next_cursor = entries[-1].cursor if entries else cursor
        return visible, next_cursor

    async def stream_effects(self, actor: str | None, after: int = 0) -> AsyncGenerator[StoredEvent, None]:
        cursor = after
        while True:
            batch, cursor = self.effect_events(actor, cursor)
            for entry in batch:
                yield entry
            await asyncio.sleep(_STREAM_POLL_SECONDS)

    async def decide_effect(self, effect_id: str, data: dict[str, Any], actor: str) -> tuple[int, dict[str, Any]]:
        raise APIError(503, "signed_decisions_unavailable")

    def may_see(self, actor: str | None, effect: Effect) -> bool:
        return True

    def resolve_approval(self, process_id: str, data: dict[str, Any]) -> dict[str, Any]:
        self.inspect(process_id)
        svc = self._require_effects()
        try:
            effect = svc.load(data["effect_id"])
            proc = self.kernel.processes[process_id]
            if effect.process_id != process_id or effect.attempt_id != proc.attempt_id:
                raise APIError(409, "stale_effect_process")
            if data.get("attempt_id") != proc.attempt_id:
                raise APIError(409, "stale_process_attempt")
            actor = data["actor"]
            reason = data["reason"]
            if not isinstance(actor, str) or not actor or not isinstance(reason, str) or not reason.strip():
                raise ValueError("actor and reason required")
            updated = svc.resolve_approval(
                effect.effect_id,
                data["version"],
                data["approved"],
                actor=actor,
                reason=reason,
                expires_at=self.approval_expiry(effect),
            )
            return {
                "effect": json.loads(updated.to_json()),
                "approvals": [asdict(rec) for rec in svc.approvals(effect.effect_id)],
            }
        except APIError:
            raise
        except (ValueError, TypeError, KeyError, PermissionError):
            raise APIError(409, "approval_rejected") from None

    async def materialize_plan(self, process_id: str, actor: str) -> dict[str, Any]:
        self.inspect(process_id)
        raise APIError(404, "route_not_found")

    def approval_expiry(self, effect: Effect) -> str | None:
        return None

    def compensation_actor(self, effect: Effect, actor: str) -> str:
        return actor

    async def effect_operation(
        self,
        process_id: str,
        effect_id: str,
        operation: str,
        data: dict[str, Any],
        actor: str = "kernel",
    ) -> tuple[int, dict[str, Any]]:
        self.inspect(process_id)
        svc = self._require_effects()
        if operation not in ("apply", "reconcile", "compensate"):
            raise APIError(404, "route_not_found")
        async with self.operation_locks.setdefault(process_id, asyncio.Lock()):
            try:
                effect = svc.load(effect_id)
            except ValueError:
                raise APIError(404, "effect_not_found") from None
            proc = self.kernel.processes[process_id]
            if effect.process_id != process_id:
                raise APIError(404, "effect_not_found")
            if data.get("attempt_id") != proc.attempt_id or effect.attempt_id != proc.attempt_id:
                raise APIError(409, "stale_process_attempt")
            version = data.get("version")
            if operation != "reconcile" and type(version) is not int:
                raise APIError(422, "effect_version_required")
            if operation == "apply":
                receipt = await svc.apply(effect_id, data["version"])
            elif operation == "compensate":
                if "reason" not in data:
                    raise APIError(422, "reason_required")
                try:
                    receipt = await svc.compensate(
                        effect_id, data["version"], actor=self.compensation_actor(effect, actor), reason=data["reason"],
                    )
                except PermissionError:
                    raise APIError(403, "approver_not_authorized") from None
            else:
                receipt = await svc.reconcile(effect_id)
            latest = svc.load(effect_id)
            settled = receipt.applied or (operation != "compensate" and latest.status.value in ("applied", "failed"))
            status = 200 if settled else (503 if receipt.reason in _UNAVAILABLE_REASONS else 409)
            body: dict[str, Any] = {
                "process_id": process_id,
                "attempt_id": proc.attempt_id,
                "effect": json.loads(latest.to_json()),
                "receipt": receipt_dict(receipt),
            }
            if status >= 400:
                body["error"] = {"code": receipt.reason, "details": {}}
            return status, body

    async def intervene(self, process_id: str, data: dict[str, Any]) -> dict[str, Any]:
        self.inspect(process_id)
        proc = self.kernel.processes[process_id]
        if data.get("attempt_id") != proc.attempt_id or proc.state in TERMINAL:
            raise APIError(409, "stale_intervention")
        kind = data.get("kind")
        content = data.get("content")
        actor = data.get("actor")
        reason = data.get("reason")
        if kind not in ("instruction", "signal") or any(
            not isinstance(field, str) or not field.strip() for field in (content, actor, reason)
        ):
            raise APIError(422, "invalid_intervention")
        control_result = (
            await self.control(
                process_id,
                {"operation": "signal", "signal": content, "attempt_id": proc.attempt_id},
            )
            if kind == "signal"
            else None
        )
        ev = Event(
            process_id,
            "process.intervention",
            {
                "kind": kind,
                "content": content,
                "actor": actor,
                "reason": reason,
                "attempt_id": proc.attempt_id,
                "control": control_result,
            },
            parent_id=proc.parent_id,
        )
        self.kernel.events.append(ev)
        return {"event_id": ev.event_id, "recorded": True, "control": control_result}
