"""Control-plane operations over a single kernel owner."""

import asyncio
import hashlib
import json
from collections.abc import AsyncGenerator
from dataclasses import asdict
from typing import Any

from praxis.observability.health import RuntimeHealth
from praxis.kernel.lifecycle import TERMINAL
from praxis.kernel.effect_service import EffectReceipt, EffectService
from praxis.kernel.effects import Effect
from praxis.kernel.events import Event
from praxis.kernel.retry import RetryPolicy
from praxis.kernel.runtime import CancellationPolicy, Kernel, ProcessSignal
from praxis.kernel.spec import ProcessSpec, SpecError
from praxis.storage.protocol import ProcessStore, StoredEvent


class APIError(ValueError):
    def __init__(self, status: int, code: str, details: dict[str, Any] | None = None):
        self.status = status
        self.code = code
        self.details = details or {}
        super().__init__(code)

    def to_dict(self) -> dict[str, Any]:
        return {"error": {"code": self.code, "details": self.details}}


EFFECT_STATUS = {"effect_adapter_unavailable": 503, "reconciliation_unavailable": 503,
                 "application_uncertain": 409, "effect_not_approved_or_stale": 409}


def receipt_dict(receipt: EffectReceipt) -> dict[str, Any]:
    return {"applied": receipt.applied, "reason": receipt.reason, "external_id": receipt.external_id}


class ControlPlane:
    def __init__(self, kernel: Kernel, effects: EffectService | None = None,
                 health: RuntimeHealth | None = None):
        self.effects = effects
        self.kernel = kernel
        self.health = health or RuntimeHealth(kernel, effects=effects)
        self.operation_locks: dict[str, asyncio.Lock] = {}

    def submit(self, data: dict[str, Any], idempotency_key: str | None = None, *, actor: str = "kernel") -> dict[str, Any]:
        try:
            spec = ProcessSpec.from_json(json.dumps(data, allow_nan=False))
        except (SpecError, ValueError, TypeError) as exc:
            raise APIError(422, "invalid_process_spec", exc.to_dict() if isinstance(exc, SpecError) else {}) from None
        if idempotency_key is not None:
            if not idempotency_key or len(idempotency_key) > 200:
                raise APIError(422, "invalid_idempotency_key")
            idempotency_key = hashlib.sha256((actor + "\0" + idempotency_key).encode()).hexdigest()
            if not isinstance(self.kernel.records, ProcessStore):
                raise APIError(503, "durable_submission_unavailable")
            for stored in self.kernel.records.read_events():
                event = stored.event
                if event.type == "process.created" and event.payload.get("submission_key") == idempotency_key:
                    previous = self.kernel.records.load(event.process_id)
                    if previous.spec.to_json() != spec.to_json():
                        raise APIError(409, "submission_idempotency_conflict")
                    return {"process_id": previous.process_id, "state": previous.state.value, "duplicate": True}
        try:
            process = self.kernel.create(spec, submission_key=idempotency_key, submission_actor=actor)
        except ValueError:
            raise APIError(422, "submission_rejected") from None
        self.start_process(process.process_id)
        return {"process_id": process.process_id, "state": process.state.value, "duplicate": False}

    def start_process(self, process_id: str) -> None:
        """Deployments place some executors elsewhere (remote workers); the kernel runs the rest."""
        self.kernel.start(process_id)

    def inspect(self, process_id: str) -> dict[str, Any]:
        process = self.kernel.processes.get(process_id)
        if process is None:
            raise APIError(404, "process_not_found")
        history = (tuple(entry.event for entry in self.kernel.records.read_events(process_id))
                   if isinstance(self.kernel.records, ProcessStore) else
                   tuple(e for e in self.kernel.events if e.process_id == process_id))
        effects = {}
        for event in history:
            if event.type.startswith("effect.") and "effect" in event.payload:
                effect = json.loads(event.payload["effect"])
                effects[effect["effect_id"]] = effect
        result = None
        if process.state in TERMINAL and process_id in self.kernel.results:
            result = json.loads(self.kernel.result(process_id).to_json())
        report = self.kernel.verification.get(process_id)
        return {"process_id": process_id, "attempt_id": process.attempt_id, "state": process.state.value,
                "parent_id": process.parent_id, "children": sorted(p.process_id for p in self.kernel.processes.values()
                    if p.parent_id == process_id), "spec": json.loads(process.spec.to_json()),
                "result": result, "verification": None if report is None else json.loads(json.dumps(asdict(report))),
                "effects": list(effects.values()), "usage": self.kernel.usage.total(process_id),
                "blocking_reason": self.health.blocking_reason(process_id),
                "last_event": None if not history else json.loads(history[-1].to_json()),
                "recovery": next((e.payload for e in reversed(history) if e.type == "process.recovery"), None)}

    def inspect_tree(self, process_id: str) -> dict[str, Any]:
        pending = [process_id]
        processes = []
        seen = set()
        while pending:
            identity = pending.pop(0)
            if identity in seen:
                raise APIError(500, "process_tree_corrupt")
            seen.add(identity)
            process = self.inspect(identity)
            processes.append(process)
            pending.extend(process["children"])
        return {"root": process_id, "processes": processes}

    def events(self, process_id: str, *, tree: bool = False, after: int = 0) -> tuple[StoredEvent, ...]:
        self.inspect(process_id)
        if type(after) is not int or after < 0:
            raise APIError(422, "invalid_event_cursor")
        if not isinstance(self.kernel.records, ProcessStore):
            raise APIError(503, "event_store_unavailable")
        history = self.kernel.records.read_events()
        if after > max((entry.cursor for entry in history), default=0):
            raise APIError(409, "event_cursor_ahead")
        family = {process_id}
        if tree:
            family.update(p["process_id"] for p in self.inspect_tree(process_id)["processes"])
        return tuple(entry for entry in history if entry.cursor > after and entry.event.process_id in family)

    async def stream(self, process_id: str, *, tree: bool = False, after: int = 0) -> AsyncGenerator[StoredEvent, None]:
        while True:
            batch = self.events(process_id, tree=tree, after=after)
            for entry in batch:
                after = entry.cursor
                yield entry
            family = self.inspect_tree(process_id)["processes"] if tree else [self.inspect(process_id)]
            if all(p["state"] in {state.value for state in TERMINAL} for p in family):
                return
            await asyncio.sleep(0.05)

    async def control(self, process_id: str, data: dict[str, Any]) -> dict[str, Any]:
        self.inspect(process_id)
        async with self.operation_locks.setdefault(process_id, asyncio.Lock()):
            process = self.kernel.processes[process_id]
            operation = data.get("operation")
            try:
                if data.get("attempt_id") != process.attempt_id:
                    raise APIError(409, "stale_process_attempt")
                if operation in {"suspend", "resume", "signal"}:
                    signal = ProcessSignal(data.get("signal") if operation == "signal" else operation)
                    response = asdict(await self.kernel.signal(process_id, signal))
                elif operation == "cancel":
                    controls = await self.kernel.cancel(process_id, CancellationPolicy(data.get("policy", "self")))
                    response = {identity: asdict(control) for identity, control in controls.items()}
                elif operation == "retry":
                    options = dict(data.get("retry", {}))
                    if "retryable_reasons" in options:
                        reasons = options["retryable_reasons"]
                        if not isinstance(reasons, list) or any(not isinstance(v, str) for v in reasons):
                            raise ValueError("invalid retry reasons")
                        options["retryable_reasons"] = frozenset(reasons)
                    attempt = await self.kernel.retry(process_id, RetryPolicy(**options))
                    response = {"supported": True, "applied": True, "attempt_id": attempt}
                else:
                    raise APIError(422, "unknown_control_operation")
            except APIError as exc:
                self.kernel.events.append(Event(process_id, "api.control", {
                    "operation": operation, "applied": False, "code": exc.code}, parent_id=process.parent_id))
                raise
            except (ValueError, TypeError, PermissionError):
                self.kernel.events.append(Event(process_id, "api.control", {
                    "operation": operation, "applied": False, "code": "control_rejected"}, parent_id=process.parent_id))
                raise APIError(409, "control_rejected") from None
            self.kernel.events.append(Event(process_id, "api.control", {
                "operation": operation, "attempt_id": process.attempt_id, "response": response}, parent_id=process.parent_id))
            return {"process_id": process_id, "attempt_id": process.attempt_id, "control": response}

    def pending_approvals(self, process_id: str, actor: str | None = None) -> dict[str, Any]:
        family = {p["process_id"] for p in self.inspect_tree(process_id)["processes"]}
        if self.effects is None:
            raise APIError(503, "effect_service_unavailable")
        return {"approvals": [json.loads(effect.to_json()) for effect in self.effects.pending()
                              if effect.process_id in family and self.may_see(actor, effect)]}

    def pending_effects(self, actor: str | None) -> dict[str, Any]:
        """Every effect awaiting a decision that ``actor`` may see, across processes (PRAXIS-02)."""
        if self.effects is None:
            raise APIError(503, "effect_service_unavailable")
        return {"effects": [json.loads(effect.to_json()) for effect in self.effects.pending()
                            if self.may_see(actor, effect)]}

    def effect_events(self, actor: str | None, after: int = 0) -> tuple[tuple[StoredEvent, ...], int]:
        """Journaled ``effect.*`` events after ``after`` whose effect ``actor`` may see, and the cursor
        to resume from (the last journal entry read, visible or not)."""
        if type(after) is not int or after < 0:
            raise APIError(422, "invalid_event_cursor")
        if not isinstance(self.kernel.records, ProcessStore):
            raise APIError(503, "event_store_unavailable")
        entries = self.kernel.records.read_events(after=after)
        visible = tuple(entry for entry in entries if entry.event.type.startswith("effect.")
                        and "effect" in entry.event.payload
                        and self.may_see(actor, Effect.from_json(entry.event.payload["effect"])))
        return visible, (entries[-1].cursor if entries else after)

    async def stream_effects(self, actor: str | None, after: int = 0) -> AsyncGenerator[StoredEvent, None]:
        while True:
            batch, after = self.effect_events(actor, after)
            for entry in batch:
                yield entry
            await asyncio.sleep(0.05)

    async def decide_effect(self, effect_id: str, data: dict[str, Any], actor: str) -> tuple[int, dict[str, Any]]:
        raise APIError(503, "signed_decisions_unavailable")

    def may_see(self, actor: str | None, effect: Effect) -> bool:
        """Deployments narrow what a caller who does not own the process sees."""
        return True

    def resolve_approval(self, process_id: str, data: dict[str, Any]) -> dict[str, Any]:
        self.inspect(process_id)
        if self.effects is None:
            raise APIError(503, "effect_service_unavailable")
        try:
            effect = self.effects.load(data["effect_id"])
            process = self.kernel.processes[process_id]
            if effect.process_id != process_id or effect.attempt_id != process.attempt_id:
                raise APIError(409, "stale_effect_process")
            if data.get("attempt_id") != process.attempt_id:
                raise APIError(409, "stale_process_attempt")
            actor, reason = data["actor"], data["reason"]
            if not isinstance(actor, str) or not actor or not isinstance(reason, str) or not reason.strip():
                raise ValueError("actor and reason required")
            updated = self.effects.resolve_approval(effect.effect_id, data["version"], data["approved"],
                                                    actor=actor, reason=reason,
                                                    expires_at=self.approval_expiry(effect))
            return {"effect": json.loads(updated.to_json()),
                    "approvals": [asdict(record) for record in self.effects.approvals(effect.effect_id)]}
        except APIError:
            raise
        except (ValueError, TypeError, KeyError, PermissionError):
            raise APIError(409, "approval_rejected") from None

    async def materialize_plan(self, process_id: str, actor: str) -> dict[str, Any]:
        """Deployments that run plans override this (ADR 0003)."""
        self.inspect(process_id)
        raise APIError(404, "route_not_found")

    def approval_expiry(self, effect: Effect) -> str | None:
        """Deployments set an expiry for approvals; the default is none."""
        return None

    async def effect_operation(self, process_id: str, effect_id: str, operation: str,
                               data: dict[str, Any]) -> tuple[int, dict[str, Any]]:
        """Apply an approved effect or reconcile an uncertain one (ADR 0001)."""
        self.inspect(process_id)
        if self.effects is None:
            raise APIError(503, "effect_service_unavailable")
        if operation not in {"apply", "reconcile"}:
            raise APIError(404, "route_not_found")
        async with self.operation_locks.setdefault(process_id, asyncio.Lock()):
            try:
                effect = self.effects.load(effect_id)
            except ValueError:
                raise APIError(404, "effect_not_found") from None
            process = self.kernel.processes[process_id]
            if effect.process_id != process_id:
                raise APIError(404, "effect_not_found")
            if data.get("attempt_id") != process.attempt_id or effect.attempt_id != process.attempt_id:
                raise APIError(409, "stale_process_attempt")
            if operation == "apply":
                version = data.get("version")
                if type(version) is not int:
                    raise APIError(422, "effect_version_required")
                receipt = await self.effects.apply(effect_id, version)
            else:
                receipt = await self.effects.reconcile(effect_id)
            current = self.effects.load(effect_id)
            status = 200 if receipt.applied or current.status.value in {"applied", "failed"} else \
                EFFECT_STATUS.get(receipt.reason, 409)
            body = {"process_id": process_id, "attempt_id": process.attempt_id,
                    "effect": json.loads(current.to_json()), "receipt": receipt_dict(receipt)}
            if status >= 400:
                body["error"] = {"code": receipt.reason, "details": {}}
            return status, body

    async def intervene(self, process_id: str, data: dict[str, Any]) -> dict[str, Any]:
        self.inspect(process_id)
        process = self.kernel.processes[process_id]
        if data.get("attempt_id") != process.attempt_id or process.state in TERMINAL:
            raise APIError(409, "stale_intervention")
        kind, content = data.get("kind"), data.get("content")
        actor, reason = data.get("actor"), data.get("reason")
        if kind not in {"instruction", "signal"} or any(not isinstance(v, str) or not v.strip()
                                                        for v in (content, actor, reason)):
            raise APIError(422, "invalid_intervention")
        response = None
        if kind == "signal":
            response = await self.control(process_id, {"operation": "signal", "signal": content,
                                                       "attempt_id": process.attempt_id})
        event = Event(process_id, "process.intervention", {"kind": kind, "content": content,
                      "actor": actor, "reason": reason, "attempt_id": process.attempt_id,
                      "control": response}, parent_id=process.parent_id)
        self.kernel.events.append(event)
        return {"event_id": event.event_id, "recorded": True, "control": response}
