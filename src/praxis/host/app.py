import asyncio
from collections.abc import Awaitable, Callable, Iterable, Mapping
from dataclasses import dataclass, field, replace
import fcntl
import hashlib
import json
import logging
import os
from pathlib import Path
import re
import signal
import ssl
from typing import Any

from praxis._shared import client_ssl_context, read_secret_token
from praxis.api.asgi import Application, Receive, Send, parse_json_object
from praxis.api.auth import Actor
from praxis.api.service import _UNAVAILABLE_REASONS, APIError, ControlPlane, receipt_dict
from praxis.effects import require_reconcilable
from praxis.executors.egress import EgressGrants
from praxis.executors.fake import FakeExecutor
from praxis.executors.local import LocalProcessExecutor
from praxis.executors.outcomes import Outcome, OutcomeStatus
from praxis.executors.protocol import Executor, GenerationSource
from praxis.executors.remote import RemoteExecutor
from praxis.host import decisions
from praxis.host.auth import HostSecurity
from praxis.host.config import (
    BASANOS_VALIDATOR, CLIENT_ID, HostConfig, HostConfigError, LimitsConfig, LogosConfig, NoesisConfig, RemoteValidatorConfig, ServerConfig, load_host_config,
)
from praxis.host.effects import HostEffects, build_adapters
from praxis.host.heavy_lock import HeavyLock, HeavyLockedValidator, HeavySlotAborted, trigger_heavy_override
from praxis.host.limits import Limiter, Rejection
from praxis.host.publisher import TARGET, PublicationWorker, Publisher, result_payload
from praxis.host.remote import RemoteRuntime, build_remote
from praxis.host.triggers import MAX_HOOK_BYTES, TriggerService
from praxis.kernel.authority import Authority
from praxis.kernel.capabilities import Resource
from praxis.kernel.effect_service import EffectAdapter, EffectService
from praxis.kernel.effects import Effect, EffectKind, EffectStatus
from praxis.kernel.events import Event
from praxis.kernel.graph_service import GraphService
from praxis.kernel.lifecycle import TERMINAL, State
from praxis.kernel.planning import PlanMaterializer, PlanningError
from praxis.kernel.receipts import ReceiptSigner
from praxis.kernel.runtime import Kernel
from praxis.knowledge.context import ContextProvider, ContextRequest, ContextResponse
from praxis.knowledge.noesis import NoesisContextProvider
from praxis.knowledge.policy import PublicationService
from praxis.knowledge.publication import NoesisExporter, NoesisMemoryExporter
from praxis.observability.redaction import RedactionPolicy
from praxis.observability.spans import ServerSpans, pattern
from praxis.remote.asgi import WorkerApplication
from praxis.storage.graphs import GraphStore
from praxis.storage.sqlite import SQLiteStore
from praxis.transport.http import HTTPTransport, JSONTransport
from praxis.validators.basanos import BASANOS_AUDIT, BasanosValidator
from praxis.validators.command import CommandValidator
from praxis.validators.laplace import LAPLACE_REPLAY, LaplaceReplayValidator
from praxis.validators.logos import LOGOS_PROOF, LogosValidator
from praxis.validators.career import CAREER_BUNDLE, CareerBundleValidator
from praxis.validators.mev import MEV_SIM, MevSimValidator
from praxis.validators.morphe import MORPHE_SIGNOFF, MorpheValidator
from praxis.validators.oikos_ops import OIKOS_OPS, OikosOpsValidator
from praxis.validators.proof_gate import PROOF_GATE, ProofGateValidator
from praxis.validators.replay_gate import REPLAY_GATE, ReplayGateValidator
from praxis.validators.sim_gate import SIM_GATE, SimGateValidator
from praxis.validators.swe_patch import SWE_PATCH, SwePatchValidator
from praxis.validators.noesis import (
    COMPOSE_RELEASE,
    NOESIS_BUNDLE,
    NOESIS_KG_BUNDLE,
    NOESIS_WIKI_BUNDLE,
    NoesisBundleValidator,
)
from praxis.validators.plan import AllowedGrant, PlanValidator
from praxis.validators.protocol import Validator
from praxis.validators.remote import RemoteValidator
from praxis.workflows.store import WorkflowService
from praxis.workspaces.local import LocalWorkspaces
from praxis.workspaces.retention import RetentionPolicy, RetentionReport, sweep

logger = logging.getLogger("praxis.host")
PUBLISH_METADATA = "praxis_host"
ROUTE_WORDS = frozenset({
    "metrics", "v1", "health", "worker", "processes", "tree", "events", "control", "approvals", "interventions",
    "publication", "plan", "materialize", "effects", "apply", "reconcile", "pending", "decision",
    "compensate", "graphs", "gates", "workflows", "runs", "triggers", "enabled", "fire", "hooks", "receipt", "receipt-key",
    "quota",
})
QUIET_PATHS = frozenset({"/metrics", "/v1/health", "/v1/worker"})
PUBLICATION_STATUS = {"accepted": 200, "duplicate": 200, "rejected": 409, "unavailable": 503}
_CN_RE = re.compile(r"(?:^|[,/;\s])CN=([^,/;\"']+)", re.IGNORECASE)


def _extract_client_cn(raw: str | None) -> str | None:
    if not isinstance(raw, str):
        return None
    text = raw.strip().strip('"').strip("'")
    if not text:
        return None
    if CLIENT_ID.fullmatch(text):
        return text
    match = _CN_RE.search(text)
    if match:
        cn = match.group(1).strip()
        if CLIENT_ID.fullmatch(cn):
            return cn
    return None


def _mtls_client_identity(scope: Mapping[str, Any], headers: Mapping[str, str], *, trust_upstream: bool) -> str | None:
    direct = scope.get("mtls_client")
    if isinstance(direct, str):
        return _extract_client_cn(direct)
    tls_ext = scope.get("extensions", {}).get("tls") if isinstance(scope.get("extensions"), Mapping) else None
    if isinstance(tls_ext, Mapping):
        for key in ("client_cert_cn", "client_cert_name"):
            found = _extract_client_cn(tls_ext.get(key))
            if found is not None:
                return found
    ssl_obj = scope.get("ssl_object")
    if ssl_obj is not None and hasattr(ssl_obj, "getpeercert"):
        peer = ssl_obj.getpeercert()
        if isinstance(peer, Mapping):
            for rdn in peer.get("subject", ()):
                for attr, value in rdn:
                    if attr == "commonName":
                        found = _extract_client_cn(value)
                        if found is not None:
                            return found
    if trust_upstream:
        for header in ("x-client-cert-cn", "x-ssl-client-cn", "x-ssl-client-s-dn", "x-forwarded-client-cert"):
            found = _extract_client_cn(headers.get(header))
            if found is not None:
                return found
    return None


class HostControlPlane(ControlPlane):
    remote: RemoteRuntime | None = None
    triggers: TriggerService | None = None
    heavy_lock: HeavyLock | None = None

    def __init__(
        self,
        kernel: Kernel,
        effects: EffectService,
        config: HostConfig,
        publisher: Publisher | None,
        policy: HostEffects | None = None,
        planning: PlanMaterializer | None = None,
        owner: Callable[[str], str | None] | None = None,
        heavy_lock: HeavyLock | None = None,
    ):
        super().__init__(kernel, effects)
        self.config, self.publisher, self.policy, self.planning, self.owner = config, publisher, policy, planning, owner
        self.heavy_lock = heavy_lock
        self._heavy_tasks: dict[str, asyncio.Task[Outcome]] = {}

    def start_process(self, process_id: str) -> "asyncio.Future[Any]":
        proc = self.kernel.processes[process_id]
        executor = proc.spec.executor
        if self.remote is not None and executor in self.remote.config.executors:
            return self.remote.start(process_id, executor)
        if self.heavy_lock is not None:
            override = trigger_heavy_override(proc.spec.metadata)
            if override is True or (override is None and self.heavy_lock.matches(executor)):
                return self._start_heavy(process_id, executor)
        return super().start_process(process_id)

    def _start_heavy(self, process_id: str, executor: str) -> "asyncio.Task[Outcome]":
        if process_id in self._heavy_tasks:
            return self._heavy_tasks[process_id]
        task = asyncio.get_running_loop().create_task(self._run_heavy(process_id, executor))
        self._heavy_tasks[process_id] = task
        task.add_done_callback(lambda done: self._heavy_tasks.pop(process_id, None) if self._heavy_tasks.get(process_id) is done else None)
        return task

    async def _run_heavy(self, process_id: str, executor: str) -> Outcome:
        assert self.heavy_lock is not None
        proc = self.kernel.processes[process_id]
        if proc.state in TERMINAL:
            return self.kernel.results.get(process_id, Outcome(OutcomeStatus.CANCELLED, "cancelled"))
        try:
            async with self.heavy_lock.process_slot(
                process_id, note=f"praxis:{executor}", stop_waiting=lambda: proc.state in TERMINAL,
            ):
                if proc.state in TERMINAL:
                    return self.kernel.results.get(process_id, Outcome(OutcomeStatus.CANCELLED, "cancelled"))
                self.kernel.start(process_id)
                return await asyncio.shield(self.kernel.tasks[process_id])
        except HeavySlotAborted:
            return self.kernel.results.get(process_id, Outcome(OutcomeStatus.CANCELLED, "cancelled"))
        except TimeoutError:
            if proc.state in TERMINAL:
                return self.kernel.results.get(process_id, Outcome(OutcomeStatus.CANCELLED, "cancelled"))
            outcome = Outcome(OutcomeStatus.UNAVAILABLE, "heavy_slot_busy", retryable=True)
            self.kernel.results[process_id] = outcome
            self.kernel._move(proc, State.FAILED)
            self.kernel.budgets.release(process_id)
            self.kernel.events.append(Event(process_id, "process.outcome", json.loads(outcome.to_json()), parent_id=proc.parent_id))
            return outcome

    async def materialize_plan(self, process_id: str, actor: str) -> dict[str, Any]:
        self.inspect(process_id)
        if self.planning is None:
            raise APIError(404, "route_not_found")
        try:
            async with self.operation_locks.setdefault(process_id, asyncio.Lock()):
                owner = None if self.owner is None else self.owner(process_id)
                result = self.planning.materialize(process_id, actor, owner)
                started = await self.planning.advance(process_id)
        except PlanningError as exc:
            raise APIError(exc.status, exc.code) from None
        return {"process_id": process_id, **result, "started": started}

    async def decide_effect(self, effect_id: str, data: dict[str, Any], actor: str) -> tuple[int, dict[str, Any]]:
        if not self.config.decision_signers or self.effects is None:
            raise APIError(503, "signed_decisions_unavailable")
        effects = self.effects
        try:
            signed = decisions.authenticate(data.get("envelope"), self.config.decision_signers)
        except decisions.DecisionError as exc:
            raise APIError(exc.status, exc.code) from None
        key = signed.fields["idempotencyKey"]
        store = self.kernel.records
        try:
            owner_id = effects.load(effect_id).process_id
        except ValueError:
            owner_id = None
        # Same lock as effect_operation(): decisions and applies of one process never interleave.
        lock_key = "decision:" + effect_id if owner_id is None else owner_id
        async with self.operation_locks.setdefault(lock_key, asyncio.Lock()):
            with store._transaction() as conn:  # type: ignore[union-attr]
                conn.execute(
                    "CREATE TABLE IF NOT EXISTS host_effect_decisions "
                    "(idempotency_key TEXT PRIMARY KEY, effect_id TEXT NOT NULL, statement_digest TEXT NOT NULL, "
                    "status INTEGER NOT NULL, response TEXT NOT NULL)"
                )
                row = conn.execute(
                    "SELECT effect_id, statement_digest, status, response FROM host_effect_decisions WHERE idempotency_key=?",
                    (key,),
                ).fetchone()
            if row is not None:
                if row[0] != effect_id or row[1] != signed.statement_digest:
                    raise APIError(409, "decision_idempotency_conflict")
                return int(row[2]), json.loads(row[3])
            try:
                effect = effects.load(effect_id)
            except ValueError:
                raise APIError(404, "effect_not_found") from None
            proc = self.kernel.processes.get(effect.process_id)
            if proc is None or proc.attempt_id != effect.attempt_id:
                raise APIError(409, "stale_process_attempt")
            settled = effect.status is not EffectStatus.PROPOSED
            if not settled:
                try:
                    decision = decisions.bind(signed, effect)
                    effect = effects.resolve_approval(
                        effect_id, effect.version, decision.approved,
                        actor=decision.actor, reason=decision.reason, expires_at=self.approval_expiry(effect),
                    )
                except decisions.DecisionError as exc:
                    raise APIError(exc.status, exc.code) from None
                except PermissionError:
                    raise APIError(403, "approver_not_authorized") from None
                except (ValueError, TypeError, KeyError):
                    raise APIError(409, "approval_rejected") from None
            else:
                # A crash after the decision committed but before its response was stored:
                # replay only if this exact decision is the one on record.
                try:
                    decision = decisions.bind(signed, effect, revision=False)
                except decisions.DecisionError as exc:
                    raise APIError(exc.status, exc.code) from None
                label = "approved" if decision.approved else "denied"
                recorded = {r.actor for r in effects.approvals(effect_id) if r.decision == label}
                rejected = effect.status is EffectStatus.REJECTED
                if decision.actor not in recorded or decision.approved == rejected:
                    raise APIError(409, "effect_already_decided")
            receipt = None
            if effect.status in (EffectStatus.APPROVED, EffectStatus.APPLYING):
                receipt = await effects.apply(effect_id, effect.version)
            current = effects.load(effect_id)
            body: dict[str, Any] = {
                "process_id": current.process_id,
                "effect": json.loads(current.to_json()),
                "receipt": None if receipt is None else receipt_dict(receipt),
                "decision": {
                    "decision_id": signed.fields["decisionId"],
                    "idempotency_key": key,
                    "actor": f"{signed.signer.client}/{signed.fields['actor']}",
                    "outcome": signed.fields["outcome"],
                },
            }
            final = current.status in {EffectStatus.APPLIED, EffectStatus.REJECTED, EffectStatus.FAILED, EffectStatus.COMPENSATED}
            if not final:
                reason = "application_uncertain" if receipt is None else receipt.reason
                status = 503 if reason in _UNAVAILABLE_REASONS else 409
                body["error"] = {"code": reason, "details": {}}
                return status, body
            with store._transaction() as conn:  # type: ignore[union-attr]
                conn.execute(
                    "INSERT INTO host_effect_decisions VALUES (?,?,?,?,?)",
                    (key, effect_id, signed.statement_digest, 200, json.dumps(body)),
                )
            return 200, body

    async def triggers_call(self, method: str, rest: list[str], data: dict[str, Any], actor: Actor) -> tuple[int, dict[str, Any]]:
        if self.triggers is None:
            raise APIError(404, "route_not_found")
        owner = actor.identity
        match (method, rest):
            case ("GET", []):
                return 200, self.triggers.listing(owner)
            case ("POST", []):
                return 201, self.triggers.create(owner, data)
            case ("GET", [trigger_id]):
                return 200, self.triggers.history(owner, trigger_id)
            case ("DELETE", [trigger_id]):
                return 200, self.triggers.remove(owner, trigger_id)
            case ("POST", [trigger_id, "enabled"]) if set(data) == {"enabled"}:
                return 200, self.triggers.switch(owner, trigger_id, data["enabled"])
            case _:
                raise APIError(404, "route_not_found")

    async def receive_event(self, data: dict[str, Any], actor: Actor) -> dict[str, Any]:
        if self.triggers is None:
            raise APIError(404, "route_not_found")
        who = dict(actor.attributes)
        return await self.triggers.receive(who["client"], who.get("principal"), data.get("envelope"))

    def approval_expiry(self, effect: Effect) -> str | None:
        return None if self.policy is None else self.policy.expires_at(effect)

    def compensation_actor(self, effect: Effect, actor: str) -> str:
        """Where the policy approved without a human, it also lets a publisher undo the effect."""
        rule = None if self.policy is None else self.policy.rule(effect)
        if rule is None or rule.policy != "auto":
            return actor
        # Without its proofs an "auto" rule asked people; then they decide about undoing it, too.
        by_policy = any(r.actor == effect.process_id and r.decision == "approved" for r in self._require_effects().approvals(effect.effect_id))
        return effect.process_id if by_policy else actor

    def may_read(self, actor: str | None, process_id: str) -> bool:
        if not isinstance(actor, str) or not actor:
            return False
        client = self.config.client(actor.split("/", 1)[0])
        if client is not None and "admin" in client.roles:
            return True
        owner = None if self.owner is None else self.owner(process_id)
        return bool(owner) and (actor == owner or ("/" not in actor and str(owner).startswith(actor + "/")))

    def may_see(self, actor: str | None, effect: Effect) -> bool:
        # Fail closed: an anonymous caller, or an effect with no recorded owner, is visible
        # only to administrators and configured approvers.
        if not isinstance(actor, str) or not actor:
            return False
        if self.may_read(actor, effect.process_id):
            return True
        return self.policy is not None and self.policy.may_decide(actor, effect)

    def submit(self, data: dict[str, Any], idempotency_key: str | None = None, *, actor: str = "kernel") -> dict[str, Any]:
        resp = super().submit(data, idempotency_key, actor=actor)
        if resp["duplicate"] or self.publisher is None or self.config.noesis is None or self.config.noesis.publication != "auto":
            return resp
        client = self.config.client(actor.split("/", 1)[0])
        req = self.kernel.processes[resp["process_id"]].spec.metadata.get(PUBLISH_METADATA, {})
        if client is not None and client.roles & {"publish", "admin"} and isinstance(req, dict) and req.get("publish") is True:
            self.publisher.grant(resp["process_id"])
        return resp


class SwappableTransport:
    def __init__(self, current: JSONTransport):
        self.current = current

    async def request(self, method: str, path: str, body: dict[str, Any] | None = None) -> dict[str, Any]:
        return await self.current.request(method, path, body)


class DomainScopedProvider:
    def __init__(self, provider: ContextProvider, domains: frozenset[str] | None):
        self.provider, self.domains = provider, domains

    async def query(self, request: ContextRequest) -> ContextResponse:
        if self.domains is not None and dict(request.filters).get("domain") not in self.domains:
            return ContextResponse("unavailable", reason="noesis_domain_not_allowed")
        return await self.provider.query(request)


class HostApplication:
    def __init__(
        self,
        app: Application,
        security: HostSecurity,
        publisher: Publisher | None,
        worker: PublicationWorker | None,
        limiter: Limiter | None = None,
    ):
        self.app, self.security, self.publisher, self.worker, self.limiter = app, security, publisher, worker, limiter
        self.worker_task: asyncio.Task[None] | None = None
        self.reloader: Callable[[], None] | None = None
        self.retention: Callable[[], object] | None = None
        self.recovery: list[Callable[[], Awaitable[None]]] = []
        self.retention_interval: float | None = None
        self.retention_task: asyncio.Task[None] | None = None
        self.background: set[asyncio.Task[None]] = set()
        self.workers: Application | WorkerApplication | None = None
        self.workers_port: int | None = None  # where the worker API went, when it has a listener of its own
        self.remote: RemoteRuntime | None = None
        self.triggers: TriggerService | None = None
        self.trigger_task: asyncio.Task[None] | None = None
        self._sighup = False
        self.spans = ServerSpans(self.handle, pattern(ROUTE_WORDS), QUIET_PATHS)

    async def __call__(self, scope: dict[str, Any], receive: Receive, send: Send) -> None:
        await self.spans(scope, receive, send)

    async def handle(self, scope: dict[str, Any], receive: Receive, send: Send) -> None:
        if scope["type"] == "lifespan":
            await self.lifespan(receive, send)
        elif scope["type"] == "http" and self.limiter is not None:
            await self.limited(scope, receive, send, self.limiter)
        else:
            await self.route(scope, receive, send)

    async def route(self, scope: dict[str, Any], receive: Receive, send: Send) -> None:
        parts = scope.get("path", "").strip("/").split("/") if scope["type"] == "http" else []
        if parts == ["v1", "worker"] and self.workers is not None:
            await self.workers(scope, receive, send)
        elif parts == ["v1", "worker"] and self.workers_port is not None:
            moved = APIError(421, "worker_api_moved", {"port": self.workers_port})
            await self.respond(send, moved.status, moved.to_dict())
        elif len(parts) == 4 and parts[:2] == ["v1", "processes"] and parts[3] == "publication":
            await self.publication(scope, parts[2], receive, send)
        elif parts == ["metrics"]:
            await self.metrics(scope, send)
        elif len(parts) == 4 and parts[:2] == ["v1", "triggers"] and parts[3] == "fire" and self.triggers is not None:
            await self.declarative_trigger(scope, parts[2], receive, send, self.triggers)
        elif len(parts) == 3 and parts[:2] == ["v1", "hooks"] and self.triggers is not None:
            if self.security.config.trigger_rule(parts[2]) is not None:
                await self.declarative_trigger(scope, parts[2], receive, send, self.triggers)
            else:
                await self.hook(scope, parts[2], receive, send, self.triggers)
        else:
            await self.app(scope, receive, send)

    def actor(self, scope: dict[str, Any]) -> Actor | None:
        try:
            headers = {k.decode().lower(): v.decode() for k, v in scope.get("headers", [])}
            actor = self.security.authenticate(headers)
        except Exception:
            return None
        return actor if isinstance(actor, Actor) else None

    async def limited(self, scope: dict[str, Any], receive: Receive, send: Send, limiter: Limiter) -> None:
        actor = self.actor(scope)
        client = None if actor is None else self.security.client_of(actor)
        if actor is None or client is None or (limiter.config.exempt_admin and "admin" in client.roles):
            await self.route(scope, receive, send)
            return
        parts = scope.get("path", "").strip("/").split("/")
        submit = scope["method"] == "POST" and (
            parts in (["v1", "processes"], ["v1", "graphs"])
            or (parts[:2] == ["v1", "workflows"] and parts[4:] == ["runs"])
            or (len(parts) == 4 and parts[:2] == ["v1", "triggers"] and parts[3] == "fire")
        )
        stream = scope["method"] == "GET" and (
            (len(parts) == 4 and parts[:2] == ["v1", "processes"] and parts[3] == "events")
            or parts in (["v1", "effects", "events"], ["v1", "events"])
        )
        rejection = limiter.admit(actor.identity, client.id, submit=submit)
        if rejection is None and stream:
            rejection = limiter.open_stream(actor.identity, client.id)
            if rejection is None:
                try:
                    await self.route(scope, receive, send)
                finally:
                    limiter.close_stream(actor.identity, client.id)
                return
        if rejection is not None:
            logger.warning("%s: %s", rejection.code, actor.identity)
            await self.respond(send, rejection.status, APIError(rejection.status, rejection.code).to_dict(), rejection)
            return
        timeout = limiter.config.request_timeout_seconds
        if timeout is None:
            await self.route(scope, receive, send)
        else:
            await self.with_deadline(scope, receive, send, timeout, limiter)

    async def with_deadline(self, scope: dict[str, Any], receive: Receive, send: Send, timeout: float, limiter: Limiter) -> None:
        started = abandoned = False

        async def guarded(msg: dict[str, Any]) -> None:
            nonlocal started
            if not abandoned:
                started = True
                await send(msg)

        task = asyncio.create_task(self.route(scope, receive, guarded))
        done, _ = await asyncio.wait({task}, timeout=timeout)
        if task in done or started:
            await task
            return
        abandoned = True
        self.background.add(task)
        task.add_done_callback(self.finished)
        limiter.rejections["request_timeout"] += 1
        await self.respond(send, 503, APIError(503, "request_timeout").to_dict())

    def finished(self, task: asyncio.Task[None]) -> None:
        self.background.discard(task)
        if not task.cancelled() and task.exception() is not None:
            logger.error("abandoned request failed", exc_info=task.exception())

    async def declarative_trigger(
        self, scope: dict[str, Any], trigger_id: str, receive: Receive, send: Send, triggers: TriggerService
    ) -> None:
        """Fire a declarative ``webhook_mtls`` trigger with mTLS/client-identity verification."""
        try:
            if scope["method"] != "POST":
                raise APIError(405, "method_not_allowed")
            raw = bytearray()
            while True:
                msg = await receive()
                if msg["type"] == "http.disconnect":
                    return
                raw.extend(msg.get("body", b""))
                if len(raw) > MAX_HOOK_BYTES:
                    raise APIError(413, "request_too_large")
                if not msg.get("more_body", False):
                    break
            try:
                headers = {k.decode().lower(): v.decode() for k, v in scope.get("headers", [])}
            except UnicodeError:
                raise APIError(422, "invalid_request") from None
            mtls_client = _mtls_client_identity(
                scope, headers, trust_upstream=self.security.config.server.tls_terminated_upstream,
            )
            bearer_actor = self.actor(scope)
            bearer_client = None if bearer_actor is None else dict(bearer_actor.attributes).get("client")
            principal = None if bearer_actor is None else dict(bearer_actor.attributes).get("principal")
            if mtls_client is not None and bearer_client is not None and mtls_client != bearer_client:
                raise APIError(403, "client_identity_mismatch")
            client_id = mtls_client if mtls_client is not None else bearer_client
            payload = parse_json_object(bytes(raw)) if raw else {}
            response = await triggers.fire_declarative(trigger_id, client_id, principal, payload)
            status = 200 if response["duplicate"] else 202
        except APIError as exc:
            status, response = exc.status, exc.to_dict()
        await self.respond(send, status, response)

    async def hook(self, scope: dict[str, Any], trigger_id: str, receive: Receive, send: Send, triggers: TriggerService) -> None:
        """A webhook has no client token: the secret or signature of the trigger is what lets it in."""
        try:
            if scope["method"] != "POST":
                raise APIError(405, "method_not_allowed")
            raw = bytearray()
            while True:
                msg = await receive()
                if msg["type"] == "http.disconnect":
                    return
                raw.extend(msg.get("body", b""))
                if len(raw) > MAX_HOOK_BYTES:
                    raise APIError(413, "request_too_large")
                if not msg.get("more_body", False):
                    break
            try:
                headers = {k.decode().lower(): v.decode() for k, v in scope.get("headers", [])}
            except UnicodeError:
                raise APIError(422, "invalid_request") from None
            response = await triggers.hook(trigger_id, headers, bytes(raw))
            status = 200 if response["duplicate"] else 202
        except APIError as exc:
            status, response = exc.status, exc.to_dict()
        await self.respond(send, status, response)

    async def metrics(self, scope: dict[str, Any], send: Send) -> None:
        """Prometheus text for a client with the ``health`` role. The catalog has no identifying labels."""
        actor = self.actor(scope)
        error = (
            APIError(401, "authentication_required") if actor is None
            else APIError(403, "action_denied") if not self.security.authorize(actor, "metrics", None)
            else APIError(405, "method_not_allowed") if scope["method"] != "GET"
            else None
        )
        if error is not None:
            await self.respond(send, error.status, error.to_dict())
            return
        collector = self.security.kernel.metrics.refresh()
        if self.remote is not None:
            collector.emit("praxis_dispatch_queue_pending", len(self.remote.waiting))
            collector.emit("praxis_dispatch_running", self.remote.running)
        raw = collector.render().encode()
        await send({"type": "http.response.start", "status": 200, "headers": [
            (b"content-type", b"text/plain; version=0.0.4; charset=utf-8"), (b"content-length", str(len(raw)).encode()),
        ]})
        await send({"type": "http.response.body", "body": raw})

    async def respond(self, send: Send, status: int, response: dict[str, Any], rejection: Rejection | None = None) -> None:
        raw = json.dumps(self.app.redaction.clean(response), allow_nan=False).encode()
        headers = [(b"content-type", b"application/json"), (b"content-length", str(len(raw)).encode())]
        if rejection is not None and rejection.retry_after is not None:
            headers.append((b"retry-after", str(rejection.retry_after).encode()))
        await send({"type": "http.response.start", "status": status, "headers": headers})
        await send({"type": "http.response.body", "body": raw})

    async def lifespan(self, receive: Receive, send: Send) -> None:
        while True:
            msg = await receive()
            if msg["type"] == "lifespan.startup":
                for recover in self.recovery:
                    try:
                        await recover()
                    except Exception:
                        logger.exception("startup recovery step failed")
                if self.worker is not None:
                    self.worker_task = asyncio.create_task(self.worker.run())
                if self.triggers is not None:
                    self.trigger_task = asyncio.create_task(self.triggers.run())
                if self.retention is not None and self.retention_interval is not None:
                    self.retention_task = asyncio.create_task(self.sweep_periodically(self.retention, self.retention_interval))
                if self.reloader is not None:
                    try:
                        asyncio.get_running_loop().add_signal_handler(signal.SIGHUP, self.reloader)
                        self._sighup = True
                    except (NotImplementedError, RuntimeError, ValueError, AttributeError):
                        logger.warning("SIGHUP reload unavailable in this server; restart to reload")
                await send({"type": "lifespan.startup.complete"})
            elif msg["type"] == "lifespan.shutdown":
                await self.shutdown()
                await send({"type": "lifespan.shutdown.complete"})
                return

    @staticmethod
    async def sweep_periodically(run: Callable[[], object], interval: float) -> None:
        while True:
            await asyncio.sleep(interval)
            try:
                # Retention walks the filesystem and the store: keep it off the event loop.
                await asyncio.to_thread(run)
            except Exception:
                logger.exception("retention sweep failed")

    async def shutdown(self) -> None:
        if self.triggers is not None and self.trigger_task is not None:
            self.triggers.stop()
            await asyncio.gather(self.trigger_task, return_exceptions=True)
            self.trigger_task = None
        if self.retention_task is not None:
            self.retention_task.cancel()
            await asyncio.gather(self.retention_task, return_exceptions=True)
            self.retention_task = None
        if self._sighup:
            asyncio.get_running_loop().remove_signal_handler(signal.SIGHUP)
            self._sighup = False
        if self.worker is not None and self.worker_task is not None:
            self.worker.stop()
            await asyncio.gather(self.worker_task, return_exceptions=True)
            self.worker_task = None
        abandoned = list(self.background)
        for task in abandoned:
            task.cancel()
        await asyncio.gather(*abandoned, return_exceptions=True)
        self.background.clear()

    async def publication(self, scope: dict[str, Any], process_id: str, receive: Receive, send: Send) -> None:
        try:
            actor = self.actor(scope)
            if actor is None:
                raise APIError(401, "authentication_required")
            if not self.security.authorize(actor, "publication", process_id):
                raise APIError(403, "action_denied")
            if self.publisher is None:
                raise APIError(404, "route_not_found")
            if scope["method"] != "POST":
                raise APIError(405, "method_not_allowed")
            proc = self.publisher.kernel.processes.get(process_id)
            if proc is None:
                raise APIError(404, "process_not_found")
            if proc.state not in TERMINAL:
                raise APIError(409, "process_not_terminal")
            receipt = await self.publisher.request(process_id, actor.identity)
            status = PUBLICATION_STATUS[receipt.status]
            response = {"process_id": process_id, "attempt_id": proc.attempt_id, "target": TARGET, "publication": result_payload(receipt)}
        except APIError as exc:
            status, response = exc.status, exc.to_dict()
        await self.respond(send, status, response)


def restart_key(config: HostConfig) -> tuple[Any, ...]:
    noesis = config.noesis
    return (
        config.data_dir, config.executors, config.server.host, config.server.port, config.server.tls,
        config.server.tls_client_ca is not None, config.server.tls_terminated_upstream, config.limits,
        config.retention, config.effects, config.remote, config.validators, config.sandbox,
        None if config.worker_server is None else (
            config.worker_server.host, config.worker_server.port, config.worker_server.tls,
            config.worker_server.tls_client_ca is not None, config.worker_server.tls_terminated_upstream,
        ),
        None if noesis is None else (
            noesis.base_url, noesis.ingest_path, noesis.publication, noesis.memory_path, noesis.receipt_key_env,
        ),
        None if config.logos is None else (config.logos.base_url, config.logos.path),
        config.basanos,
        config.laplace,
        config.heavy_lock,
    )


@dataclass
class Listener:
    """The TLS state of a running listener. New handshakes get ``current``; open connections stay."""

    context: ssl.SSLContext
    connections: Callable[[], Iterable[asyncio.BaseTransport]]
    current: ssl.SSLContext | None = None

    def renew(self, server: ServerConfig, fresh: ssl.SSLContext) -> int:
        assert server.tls_certfile is not None
        self.context.load_cert_chain(server.tls_certfile, server.tls_keyfile)
        self.current = fresh
        self.context.sni_callback = self._select
        return 0 if server.tls_client_ca is None else close_untrusted(self.connections(), fresh)

    def _select(self, connection: ssl.SSLObject, name: str | None, context: ssl.SSLContext) -> None:
        if self.current is not None:
            connection.context = self.current


@dataclass
class Host:
    config: HostConfig
    store: SQLiteStore
    kernel: Kernel
    authority: Authority
    security: HostSecurity
    app: HostApplication
    control: HostControlPlane
    redaction: RedactionPolicy
    publisher: Publisher | None = None
    worker: PublicationWorker | None = None
    context_providers: dict[str, ContextProvider] = field(default_factory=dict)
    noesis_transport: SwappableTransport | None = None
    rebuild_noesis: bool = True
    config_path: Path | None = None
    environ: Mapping[str, str] = field(default_factory=lambda: os.environ)
    server_ssl: ssl.SSLContext | None = None
    current_ssl: ssl.SSLContext | None = None
    connections: Callable[[], Iterable[asyncio.BaseTransport]] | None = None
    lock: Any = None
    remote: RemoteRuntime | None = None
    live: dict[str, HostConfig] = field(default_factory=dict)
    # Set when workers have a listener of their own; clients then find no worker API on theirs.
    worker_app: WorkerApplication | None = None
    worker_listener: Listener | None = None
    logos_transport: SwappableTransport | None = None
    rebuild_logos: bool = True
    heavy_lock: HeavyLock | None = None

    def close(self) -> None:
        self.store.close()
        release_controller(self.lock)
        self.lock = None

    def sweep(self, *, apply: bool) -> RetentionReport:
        return retention_sweep(self.config, self.store, self.kernel.workspaces, apply=apply, journal=self.kernel.events)

    def reload(self, config: HostConfig | None = None) -> list[str]:
        if config is None:
            if self.config_path is None:
                raise HostConfigError("reload", "host was not started from a config file")
            config = load_host_config(self.config_path)
        if restart_key(config) != restart_key(self.config):
            raise HostConfigError(
                "reload",
                "data_dir, executors, bind, TLS mode, limits, sandbox, retention, effect adapters, validators, remote workers and "
                "Noesis origin/publication/memory/receipt-key, Logos origin and Laplace changes require a restart",
            )
        changes: list[str] = []
        transport = token = proofs = None
        if config.logos is not None and self.logos_transport is not None and self.rebuild_logos:
            proofs = logos_transport(config.logos, self.environ, self.redaction)
        if config.noesis is not None and self.noesis_transport is not None and self.rebuild_noesis:
            token = noesis_token(config.noesis, self.environ)
            transport = noesis_http_transport(config.noesis, token)
        fresh = server_ssl_context(config) if self.server_ssl is not None and config.server.tls_certfile is not None else None
        worker_server = config.worker_server
        worker_fresh = (
            listener_ssl_context(worker_server)
            if self.worker_listener is not None and worker_server is not None and worker_server.tls else None
        )
        if self.server_ssl is not None and fresh is not None and config.server.tls_certfile is not None:
            self.server_ssl.load_cert_chain(config.server.tls_certfile, config.server.tls_keyfile)
            self.current_ssl = fresh
            self.server_ssl.sni_callback = self._select_context
            changes.append("server certificate")
            if config.server.tls_client_ca is not None and self.connections is not None:
                closed = close_untrusted(self.connections(), fresh)
                if closed:
                    changes.append(f"closed {closed} connection(s) from removed client CAs")
        if self.worker_listener is not None and worker_server is not None and worker_fresh is not None:
            closed = self.worker_listener.renew(worker_server, worker_fresh)
            changes.append("worker server certificate")
            if closed:
                changes.append(f"closed {closed} worker connection(s) from removed client CAs")
        if transport is not None and token is not None and self.noesis_transport is not None:
            self.redaction.register(token)
            self.noesis_transport.current = transport
            changes.append("noesis credentials")
        if proofs is not None and self.logos_transport is not None:
            self.logos_transport.current = proofs
            changes.append("logos credentials")
        if config.clients != self.config.clients:
            changes.append("clients")
        if config.effect_policy != self.config.effect_policy:
            changes.append("effect policy")
        new_domains = None if config.noesis is None else config.noesis.context_domains
        scoped = self.context_providers.get("noesis")
        if isinstance(scoped, DomainScopedProvider) and scoped.domains != new_domains:
            scoped.domains = new_domains
            changes.append("context domains")
        if config.planning != self.config.planning:
            changes.append("planning allowlist")
        if config.authority != self.config.authority:
            changes.append("authority ceiling")
        if (config.triggers, config.trigger_rules, config.event_signers) != (
            self.config.triggers, self.config.trigger_rules, self.config.event_signers,
        ):
            changes.append("triggers")
        self.security.config = self.control.config = self.config = config
        self.live["config"] = config
        if self.control.policy is not None:
            self.control.policy.config = config
        logger.info("host configuration reloaded: %s", ", ".join(changes) or "no changes")
        return changes

    def _select_context(self, connection: ssl.SSLObject, name: str | None, context: ssl.SSLContext) -> None:
        if self.current_ssl is not None:
            connection.context = self.current_ssl

    def reload_from_signal(self) -> None:
        try:
            self.reload()
        except Exception as exc:
            logger.error("host configuration reload rejected; keeping the running configuration: %s", exc)


class ControllerLocked(RuntimeError):
    code = "controller_locked"


def acquire_controller(data_dir: Path) -> Any:
    handle = (data_dir / "controller.lock").open("a")
    try:
        fcntl.flock(handle, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except BlockingIOError:
        handle.close()
        raise ControllerLocked(f"another controller holds {data_dir}; one controller owns one store") from None
    return handle


def release_controller(handle: Any) -> None:
    if handle is not None and not handle.closed:
        fcntl.flock(handle, fcntl.LOCK_UN)
        handle.close()


def controller_running(data_dir: Path) -> bool:
    if not (data_dir / "controller.lock").exists():
        return False
    try:
        release_controller(acquire_controller(data_dir))
    except ControllerLocked:
        return True
    return False


def server_ssl_context(config: HostConfig) -> ssl.SSLContext:
    return listener_ssl_context(config.server)


def listener_ssl_context(srv: ServerConfig) -> ssl.SSLContext:
    assert srv.tls_certfile is not None
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    ctx.load_cert_chain(srv.tls_certfile, srv.tls_keyfile)
    if srv.tls_client_ca is not None:
        ctx.load_verify_locations(cafile=srv.tls_client_ca)
        ctx.verify_mode = ssl.CERT_REQUIRED
    return ctx


def _trust_anchor(conn: Any) -> bytes | None:
    """DER of the CA that anchored the peer's verified chain, when the runtime exposes it."""
    chain_of = getattr(conn, "get_verified_chain", None)
    if chain_of is None:
        return None
    try:
        chain = chain_of()
    except (ssl.SSLError, ValueError):
        return None
    if not chain:
        return None
    anchor = chain[-1]
    if isinstance(anchor, bytes):
        return anchor
    public = getattr(anchor, "public_bytes", None)
    return public() if callable(public) else None


def close_untrusted(transports: Iterable[asyncio.BaseTransport], context: ssl.SSLContext) -> int:
    # Compare certificate fingerprints: a removed CA re-issued under the same subject DN
    # must not keep its clients connected.
    trusted_fp = {hashlib.sha256(der).hexdigest() for der in context.get_ca_certs(binary_form=True)}
    trusted_dn = {tuple(tuple(p) for p in ca["subject"]) for ca in context.get_ca_certs()}
    closed = 0
    for tr in list(transports):
        conn = tr.get_extra_info("ssl_object")
        if conn is None:
            continue
        anchor = _trust_anchor(conn)
        if anchor is not None:
            untrusted = hashlib.sha256(anchor).hexdigest() not in trusted_fp
        else:
            peer = conn.getpeercert()
            untrusted = bool(peer) and "issuer" in peer and tuple(tuple(p) for p in peer["issuer"]) not in trusted_dn
        if untrusted:
            tr.close()
            closed += 1
    return closed


def noesis_token(config: NoesisConfig, environ: Mapping[str, str]) -> str:
    token = read_secret_token(config.token_env, config.token_file, environ, "noesis credential")
    assert token is not None
    return token


def noesis_ssl_context(config: NoesisConfig) -> ssl.SSLContext | None:
    if not config.base_url.startswith("https://"):
        return None
    return client_ssl_context(config.ca_file, config.client_certfile, config.client_keyfile)


class ValidatorTransport:
    """Reads the credential and the certificates for every call, so renewed files count at once."""

    def __init__(self, config: RemoteValidatorConfig, environ: Mapping[str, str], redaction: RedactionPolicy):
        self.config, self.environ, self.redaction = config, environ, redaction
        self.build()

    def build(self) -> HTTPTransport:
        entry = self.config
        token = read_secret_token(entry.token_env, entry.token_file, self.environ, f"credential of validator {entry.name}")
        assert token is not None  # the configuration requires one of the two
        self.redaction.register(token)
        tls = entry.base_url.startswith("https")
        return HTTPTransport(
            entry.base_url, headers={"Authorization": f"Bearer {token}"}, timeout=entry.timeout_seconds,
            ssl_context=client_ssl_context(entry.ca_file, entry.client_certfile, entry.client_keyfile) if tls else None,
        )

    async def request(self, method: str, path: str, body: dict[str, Any] | None = None) -> dict[str, Any]:
        return await self.build().request(method, path, body)


def noesis_http_transport(config: NoesisConfig, token: str) -> HTTPTransport:
    return HTTPTransport(
        config.base_url, headers={"Authorization": "Bearer " + token},
        timeout=config.timeout_seconds, ssl_context=noesis_ssl_context(config),
    )


def logos_transport(config: LogosConfig, environ: Mapping[str, str], redaction: RedactionPolicy) -> HTTPTransport:
    token = read_secret_token(config.token_env, config.token_file, environ, "logos credential")
    assert token is not None
    redaction.register(token)
    context = client_ssl_context(config.ca_file, config.client_certfile, config.client_keyfile) if config.base_url.startswith("https://") else None
    return HTTPTransport(config.base_url, headers={"Authorization": "Bearer " + token}, timeout=config.timeout_seconds, ssl_context=context)


def retention_sweep(
    config: HostConfig,
    store: SQLiteStore,
    workspaces: LocalWorkspaces,
    *,
    apply: bool,
    journal: list[Any] | None = None,
) -> RetentionReport:
    ret = config.retention
    report = sweep(
        store, workspaces, RetentionPolicy(ret.workspace_days, ret.canonical_revisions),
        canonical=[Path(r) for r in ret.canonical_roots], dry_run=not apply, journal=journal,
    )
    if apply:
        logger.info("retention removed %d item(s), %d bytes; kept %d", len(report.removed), report.removed_bytes, len(report.kept))
    return report


def allowlist(config: HostConfig) -> tuple[AllowedGrant, ...]:
    return tuple((Resource(e.resource), e.actions, e.scope) for e in config.planning.grant_allowlist)


def build_host(
    config: HostConfig,
    *,
    environ: Mapping[str, str] | None = None,
    executors: Mapping[str, Executor] | None = None,
    noesis_transport: JSONTransport | None = None,
    config_path: Path | None = None,
    effect_adapters: Mapping[EffectKind, EffectAdapter] | None = None,
    remote_transports: Mapping[str, JSONTransport] | None = None,
    redaction: RedactionPolicy | None = None,
    logos: JSONTransport | None = None,
    basanos: JSONTransport | None = None,
) -> Host:
    env = os.environ if environ is None else environ
    root = Path(config.data_dir).resolve()
    root.mkdir(mode=0o700, parents=True, exist_ok=True)
    lock = acquire_controller(root)
    try:
        return _build_host(
            config, root, lock, env, executors, noesis_transport, config_path, effect_adapters, remote_transports, redaction, logos, basanos,
        )
    except BaseException:
        release_controller(lock)
        raise


def _build_host(
    config: HostConfig,
    root: Path,
    lock: Any,
    env: Mapping[str, str],
    executors: Mapping[str, Executor] | None,
    noesis_transport: JSONTransport | None,
    config_path: Path | None,
    effect_adapters: Mapping[EffectKind, EffectAdapter] | None,
    remote_transports: Mapping[str, JSONTransport] | None = None,
    redaction: RedactionPolicy | None = None,
    logos: JSONTransport | None = None,
    basanos: JSONTransport | None = None,
) -> Host:
    workspaces = LocalWorkspaces(root / "workspaces")
    authority = Authority()
    registry: dict[str, Executor] = {}
    if "fake" in config.executors:
        registry["fake"] = FakeExecutor()
    if "local" in config.executors:
        registry["local"] = LocalProcessExecutor(workspaces, limits=config.sandbox, egress=EgressGrants(authority))
    for name, ex in (executors or {}).items():
        if name in registry:
            raise ValueError(f"executor {name!r} is already configured")
        registry[name] = ex
    remote_names = frozenset() if config.remote is None else config.remote.names
    authority.execution_defaults = frozenset(registry) | remote_names
    store = SQLiteStore(root / "runtime.db")
    redaction = RedactionPolicy() if redaction is None else redaction
    if config.remote is not None and (dispatch := env.get(config.remote.dispatch_token_env)):
        redaction.register(dispatch)
    providers: dict[str, ContextProvider] = {}
    transport: SwappableTransport | None = None
    if config.noesis is not None:
        if noesis_transport is None:
            token = noesis_token(config.noesis, env)
            redaction.register(token)
            transport = SwappableTransport(noesis_http_transport(config.noesis, token))
        else:
            transport = SwappableTransport(noesis_transport)
        providers["noesis"] = DomainScopedProvider(NoesisContextProvider(transport), config.noesis.context_domains)
    live: dict[str, HostConfig] = {"config": config}
    heavy_lock = (
        None
        if config.heavy_lock is None
        else HeavyLock(
            Path(config.heavy_lock.lock_file),
            slots=config.heavy_lock.slots,
            wait_seconds=config.heavy_lock.wait_seconds,
            services=config.heavy_lock.services,
        )
    )

    kernel_ref: dict[str, Kernel] = {}

    def _bypass_heavy_validator(process_id: str) -> bool:
        k = kernel_ref.get("kernel")
        if k is None or process_id not in k.processes:
            return False
        return trigger_heavy_override(k.processes[process_id].spec.metadata) is False

    def _guard_validator(name: str, validator: Validator, *, base_url: str | None = None) -> Validator:
        if heavy_lock is not None and heavy_lock.matches(name, base_url=base_url):
            return HeavyLockedValidator(validator, heavy_lock, name, bypass=_bypass_heavy_validator)
        return validator

    noesis_validator = NoesisBundleValidator(CommandValidator(authority))
    basanos_validator = BasanosValidator()
    mev_sim_validator = MevSimValidator()
    morphe_validator = MorpheValidator()
    oikos_ops_validator = OikosOpsValidator()
    sim_gate_validator = SimGateValidator(
        cache_dir=root / "sim_gate_cache",
        artifacts_dir=root / ".praxis" / "artifacts",
    )
    proof_gate_validator = ProofGateValidator(
        cache_dir=root / "proof_gate_cache",
        artifacts_dir=root / ".praxis" / "artifacts",
    )
    replay_gate_validator = ReplayGateValidator(
        cache_dir=root / "replay_gate_cache",
        artifacts_dir=root / ".praxis" / "artifacts",
    )
    swe_patch_validator = SwePatchValidator()
    validators: dict[str, Validator] = {
        "plan": PlanValidator(lambda: frozenset(registry) | remote_names, lambda pid: kernel.budgets.limits.get(pid), lambda: allowlist(live["config"])),
        NOESIS_BUNDLE: noesis_validator,
        COMPOSE_RELEASE: noesis_validator,
        NOESIS_KG_BUNDLE: noesis_validator,
        NOESIS_WIKI_BUNDLE: noesis_validator,
        BASANOS_AUDIT: _guard_validator(BASANOS_AUDIT, basanos_validator),
        BASANOS_VALIDATOR: _guard_validator(BASANOS_VALIDATOR, basanos_validator),
        MEV_SIM: _guard_validator(MEV_SIM, mev_sim_validator),
        MORPHE_SIGNOFF: _guard_validator(MORPHE_SIGNOFF, morphe_validator),
        OIKOS_OPS: _guard_validator(OIKOS_OPS, oikos_ops_validator),
        SIM_GATE: _guard_validator(SIM_GATE, sim_gate_validator),
        PROOF_GATE: _guard_validator(PROOF_GATE, proof_gate_validator),
        REPLAY_GATE: _guard_validator(REPLAY_GATE, replay_gate_validator),
        SWE_PATCH: _guard_validator(SWE_PATCH, swe_patch_validator),
        CAREER_BUNDLE: CareerBundleValidator(config.career_gate_key),
        **{
            entry.name: _guard_validator(
                entry.name, RemoteValidator(ValidatorTransport(entry, env, redaction), entry.path), base_url=entry.base_url,
            )
            for entry in config.validators
        },
    }
    proofs: SwappableTransport | None = None
    if config.logos is not None:
        proofs = SwappableTransport(logos_transport(config.logos, env, redaction) if logos is None else logos)
        validators[LOGOS_PROOF] = _guard_validator(
            LOGOS_PROOF, LogosValidator(proofs, config.logos.path), base_url=config.logos.base_url,
        )
    if config.basanos is not None:
        basanos_cfg = RemoteValidatorConfig(
            BASANOS_VALIDATOR,
            config.basanos.base_url,
            config.basanos.path,
            config.basanos.token_env,
            config.basanos.token_file,
            config.basanos.ca_file,
            config.basanos.client_certfile,
            config.basanos.client_keyfile,
            config.basanos.timeout_seconds,
        )
        basanos_tx: JSONTransport = ValidatorTransport(basanos_cfg, env, redaction) if basanos is None else basanos
        validators[BASANOS_VALIDATOR] = _guard_validator(
            BASANOS_VALIDATOR, RemoteValidator(basanos_tx, config.basanos.path), base_url=config.basanos.base_url,
        )
    if config.laplace is not None:
        lap = config.laplace
        validators[LAPLACE_REPLAY] = _guard_validator(
            LAPLACE_REPLAY,
            LaplaceReplayValidator(
                lap.command, timeout=lap.timeout_seconds, allow_build=lap.allow_build, limits=config.sandbox,
            ),
        )
    kernel = Kernel(
        store, workspaces, registry, authority=authority, context_providers=providers,
        validators=validators,
    )
    kernel_ref["kernel"] = kernel
    if heavy_lock is not None:
        def _on_pause(pid: str, reason: str) -> None:
            if heavy_lock.release_for(pid, reason=reason):
                proc = kernel.processes.get(pid)
                if proc is not None:
                    kernel.events.append(Event(pid, "heavy_lock.released", {"reason": reason}, parent_id=proc.parent_id))

        async def _before_resume(pid: str) -> bool:
            proc = kernel.processes.get(pid)
            if proc is None:
                return True
            exec_name = proc.spec.executor
            override = trigger_heavy_override(proc.spec.metadata)
            needs = heavy_lock.was_reclaimed(pid) or override is True or (override is None and heavy_lock.matches(exec_name))
            if not needs:
                return True
            try:
                await heavy_lock.acquire_for(
                    pid,
                    note=heavy_lock.note_for(pid, f"praxis:{exec_name}"),
                    stop_waiting=lambda: proc.state in TERMINAL,
                )
            except (TimeoutError, HeavySlotAborted):
                return False
            kernel.events.append(Event(pid, "heavy_lock.reacquired", {"executor": exec_name}, parent_id=proc.parent_id))
            return True

        kernel.on_pause = _on_pause
        kernel.before_resume = _before_resume
    kernel.recover_records()
    in_process = {name for name, ex in registry.items() if not isinstance(ex, (RemoteExecutor, GenerationSource))}
    for pid in kernel.settle_interrupted(in_process):
        logger.warning("process %s was running when the host stopped; it failed and can be retried if that is safe", pid)
    security = HostSecurity(config, kernel)
    policy = HostEffects(kernel, config, security.owner)
    effects = EffectService(store, authority, approvers=policy)
    policy.service = effects
    adapters = build_adapters(config, kernel, lambda: effects, env, redaction)
    for kind, adapter in (effect_adapters or {}).items():
        if kind in adapters:
            raise ValueError(f"effect adapter for {kind.value} is already configured")
        adapters[kind] = adapter
    require_reconcilable(adapters)
    effects.adapters = adapters
    kernel.proposal_sink = policy
    for pid, proposed in kernel.proposals():
        policy.propose(pid, proposed)
    for eff in effects.in_flight():
        logger.warning("effect %s of process %s is uncertain; reconcile it, it is never retried", eff.effect_id, eff.process_id)
    publisher = worker = None
    if config.noesis is not None and transport is not None and config.noesis.publication != "off":
        exporter = NoesisExporter(transport, config.noesis.ingest_path)
        receipt_key = None
        if config.noesis.receipt_key_env:
            secret = env.get(config.noesis.receipt_key_env, "")
            if not secret:
                raise ValueError(f"{config.noesis.receipt_key_env} must hold the Noesis receipt key")
            redaction.register(secret)
            receipt_key = secret.encode()
        memory = NoesisMemoryExporter(transport, config.noesis.memory_path) if receipt_key else None
        publisher = Publisher(kernel, store, authority, PublicationService(
            store, authority, exporter, target=TARGET, memory=memory, receipt_key=receipt_key,
        ))
        if config.noesis.publication == "auto":
            worker = PublicationWorker(publisher)
    planning = PlanMaterializer(kernel, GraphStore(store), lambda: allowlist(live["config"]))
    control = HostControlPlane(kernel, effects, config, publisher, policy, planning, security.owner, heavy_lock=heavy_lock)
    remote = None if config.remote is None else build_remote(config.remote, kernel, store, env, remote_transports, heavy_lock=heavy_lock)
    control.remote = remote
    planning.start = control.start_process
    graphs = GraphService(
        kernel, planning.graphs, root / "canonical", lambda: live["config"].authority,
        remote_executors=lambda: remote_names, start=control.start_process,
    )
    control.workflows = WorkflowService(store, lambda: live["config"].authority)
    control.graphs, control.receipts = graphs, ReceiptSigner.at(root / "receipt.key")
    triggers = TriggerService(store, graphs, control.workflows, lambda: live["config"], ReceiptSigner.at(root / "hook.key").seed)
    control.triggers = triggers
    if remote is not None:
        control.health.workers = remote.heartbeats
    lim = config.limits
    limited = lim != replace(LimitsConfig(), exempt_admin=lim.exempt_admin)
    app = HostApplication(Application(control, security.hooks(), redaction), security, publisher, worker, Limiter(lim) if limited else None)
    host = Host(
        config, store, kernel, authority, security, app, control, redaction,
        publisher, worker, providers, transport, noesis_transport is None, config_path, env,
    )
    host.live, host.lock, host.remote = live, lock, remote
    host.logos_transport, host.rebuild_logos = proofs, logos is None
    host.heavy_lock = heavy_lock
    if remote is not None:
        app.remote = remote
        if config.worker_server is None:
            app.workers = remote.app
        else:
            host.worker_app = remote.app
            app.workers_port = config.worker_server.port
        app.recovery.append(remote.resume)
    app.recovery.append(planning.recover)
    app.recovery.append(graphs.recover)
    app.triggers = triggers
    if config_path is not None:
        app.reloader = host.reload_from_signal
    if config.retention.enabled and config.retention.interval_hours is not None:
        app.retention = lambda: host.sweep(apply=True)
        app.retention_interval = config.retention.interval_hours * 3600
    return host


def create_app() -> HostApplication:
    path = os.environ.get("PRAXIS_HOST_CONFIG")
    if not path:
        raise ValueError("PRAXIS_HOST_CONFIG must name the host TOML file")
    return build_host(load_host_config(Path(path)), config_path=Path(path)).app
