"""Events, schedules and webhooks that start installed workflows (PRAXIS-304).

An event, the record that it was seen and the runs it starts are written in one transaction. The identity of
an event decides whether it is new, so sending it again after any crash cannot start its runs twice.
"""

import asyncio
from collections import deque
from collections.abc import Callable
from contextlib import suppress
import copy
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
import hashlib
import hmac
import json
import logging
from pathlib import Path
import sqlite3
import time
from typing import Any

from praxis._shared import canonical_bytes, fresh_uuid, sha256_hex
from praxis.api.service import APIError
from praxis.host.auth import PRINCIPAL
from praxis.host.config import DeclarativeTriggerConfig, HostConfig
from praxis.host.decisions import DecisionError, open_envelope
from praxis.kernel.grants import AuthorityGrant, GrantError
from praxis.kernel.graph_document import FIELD, GraphDocumentError
from praxis.kernel.graph_service import GraphService, _value_at, same_value
from praxis.kernel.lifecycle import TERMINAL
from praxis.kernel.parsing import load_object
from praxis.kernel.planning import PlanningError
from praxis.storage.sqlite import SQLiteStore
from praxis.workflows.cron import Schedule, ScheduleError
from praxis.workflows.document import NAME, Workflow, WorkflowError
from praxis.workflows.store import WorkflowService, WorkflowStoreError

logger = logging.getLogger("praxis.host.triggers")
EVENT_FORMAT = "praxis.event.v1"
EVENT_FIELDS = frozenset({"format", "event_id", "type", "owner", "occurred_at", "cause", "data"})
TRIGGER_FIELDS = frozenset({"name", "kind", "workflow", "inputs", "filter", "authority", "enabled", "event", "cron", "webhook"})
MISSED = frozenset({"skip", "once", "all"})
AUTH = frozenset({"secret", "signature"})
MAX_FILTERS = 16
MAX_HOOK_BYTES = 256 * 1024
MAX_EVENT_ID = 200
ON_TIME = 60.0  # a scheduled run that starts within this many seconds was not missed
LOOK_BACK = timedelta(days=7)
MAX_CAUGHT_UP = 24
LONGEST_SLEEP = 30.0
HISTORY = 100
LEAST = AuthorityGrant(fs_stage_write=frozenset({"."}))

_TABLES = (
    "CREATE TABLE IF NOT EXISTS triggers (id TEXT PRIMARY KEY, owner TEXT NOT NULL, name TEXT NOT NULL, kind TEXT NOT NULL, "
    "body TEXT NOT NULL, enabled INTEGER NOT NULL, next_due REAL, created_at REAL NOT NULL, UNIQUE (owner, name))",
    "CREATE TABLE IF NOT EXISTS trigger_events (owner TEXT NOT NULL, source TEXT NOT NULL, event_id TEXT NOT NULL, "
    "digest TEXT NOT NULL, type TEXT NOT NULL, depth INTEGER NOT NULL, at REAL NOT NULL, PRIMARY KEY (owner, source, event_id))",
    "CREATE TABLE IF NOT EXISTS trigger_runs (trigger_id TEXT NOT NULL, owner TEXT NOT NULL, source TEXT NOT NULL, "
    "event_id TEXT NOT NULL, graph_id TEXT, refused TEXT, depth INTEGER NOT NULL, at REAL NOT NULL, "
    "finished INTEGER NOT NULL DEFAULT 0, PRIMARY KEY (trigger_id, source, event_id))",
    "CREATE INDEX IF NOT EXISTS trigger_runs_owner ON trigger_runs (owner, at)",
    "CREATE INDEX IF NOT EXISTS trigger_runs_graph ON trigger_runs (graph_id)",
    "CREATE TABLE IF NOT EXISTS trigger_refusals (scope TEXT NOT NULL, code TEXT NOT NULL, count INTEGER NOT NULL, "
    "last_event TEXT NOT NULL, at REAL NOT NULL, PRIMARY KEY (scope, code))",
)


@dataclass(frozen=True)
class Trigger:
    id: str
    owner: str
    kind: str
    body: dict[str, Any]
    enabled: bool
    next_due: float | None

    @property
    def grant(self) -> AuthorityGrant:
        return AuthorityGrant.from_dict(self.body["authority"])

    def schedule(self) -> Schedule:
        return Schedule.parse(self.body["cron"]["schedule"], self.body["cron"]["time_zone"])

    def matches(self, event: dict[str, Any]) -> bool:
        for rule in self.body["filter"]:
            try:
                if not same_value(_value_at(event, rule["field"]), rule["equals"]):
                    return False
            except ValueError:
                return False
        return True

    def inputs(self, event: dict[str, Any]) -> dict[str, Any]:
        values = {}
        for name, source in self.body["inputs"].items():
            if "value" in source:
                values[name] = source["value"]
                continue
            try:
                values[name] = _value_at(event, source["event"])
            except ValueError:
                raise WorkflowError("event_field_missing", f"inputs.{name}") from None
        return values

    def view(self) -> dict[str, Any]:
        due = None if self.next_due is None else _iso(self.next_due)
        return {"id": self.id, "enabled": self.enabled, "next_due": due, **self.body}


def _iso(at: float) -> str:
    return datetime.fromtimestamp(at, timezone.utc).isoformat()


def _closed(value: Any, path: str, allowed: frozenset[str], required: frozenset[str]) -> dict[str, Any]:
    if not isinstance(value, dict):
        raise APIError(422, "invalid_trigger", {"path": path})
    wrong = sorted(set(value) - allowed) or sorted(required - set(value))
    if wrong:
        raise APIError(422, "unknown_field" if set(value) - allowed else "missing_field", {"path": f"{path}.{wrong[0]}".lstrip(".")})
    return value


class TriggerService:
    def __init__(
        self, store: SQLiteStore, graphs: GraphService, workflows: WorkflowService, config: Callable[[], HostConfig], key: bytes,
        clock: Callable[[], float] = time.time,
    ):
        self.store, self.graphs, self.workflows, self.config, self.key, self.clock = store, graphs, workflows, config, key, clock
        self.wake = asyncio.Event()
        self.stopping = False
        self.unwritten: dict[tuple[str, str], tuple[int, float]] = {}
        workflows.in_use = self._uses
        with store._transaction() as conn:
            for statement in _TABLES:
                conn.execute(statement)

    # -- the triggers of an owner

    def _uses(self, owner: str, name: str, version: str) -> bool:
        return any((t.body["workflow"]["name"], t.body["workflow"]["version"]) == (name, version) for t in self._of(owner))

    def _select(self, where: str, args: tuple[Any, ...]) -> list[Trigger]:
        with self.store._transaction() as conn:
            rows = conn.execute(
                f"SELECT id, owner, kind, body, enabled, next_due FROM triggers WHERE {where} ORDER BY created_at, id", args
            ).fetchall()
        return [Trigger(r[0], r[1], r[2], json.loads(r[3]), bool(r[4]), r[5]) for r in rows]

    def _of(self, owner: str) -> list[Trigger]:
        return self._select("owner=?", (owner,))

    def _own(self, owner: str, trigger_id: str) -> Trigger:
        found = self._select("owner=? AND id=?", (owner, trigger_id))
        if not found:
            raise APIError(404, "trigger_not_found")
        return found[0]

    def _next(self, schedule: Schedule) -> float | None:
        due = schedule.after(datetime.fromtimestamp(self.clock(), timezone.utc))
        return None if due is None else due.timestamp()

    def _workflow(self, owner: str, body: dict[str, Any]) -> Workflow:
        ref = body["workflow"]
        return self.workflows.load(owner, ref["name"], ref["version"], ref["digest"])

    def _parsed(self, owner: str, data: dict[str, Any]) -> dict[str, Any]:
        _closed(data, "", TRIGGER_FIELDS, frozenset({"name", "kind", "workflow"}))
        kind = data["kind"]
        if kind not in ("event", "cron", "webhook"):
            raise APIError(422, "invalid_trigger", {"path": "kind"})
        if not isinstance(data["name"], str) or NAME.fullmatch(data["name"]) is None:
            raise APIError(422, "invalid_trigger", {"path": "name"})
        other = next((k for k in ("event", "cron", "webhook") if (k in data) != (k == kind)), None)
        if other is not None:
            raise APIError(422, "invalid_trigger", {"path": other})
        settings = {
            "event": frozenset({"type"}), "cron": frozenset({"schedule", "time_zone", "missed"}), "webhook": frozenset({"auth"}),
        }[kind]
        own = _closed(data[kind], kind, settings, settings)
        if kind == "event":
            client = owner.split("/", 1)[0]
            if not any(s.client == client and own["type"] in s.types for s in self.config().event_signers):
                raise APIError(422, "unknown_event_type", {"path": "event.type"})
        elif kind == "webhook" and own["auth"] not in AUTH:
            raise APIError(422, "invalid_trigger", {"path": "webhook.auth"})
        elif kind == "cron":
            if own["missed"] not in MISSED:
                raise APIError(422, "invalid_trigger", {"path": "cron.missed"})
            try:
                Schedule.parse(own["schedule"], own["time_zone"])
            except ScheduleError as exc:
                raise APIError(422, str(exc), {"path": "cron"}) from None
        ref = _closed(data["workflow"], "workflow", frozenset({"name", "version", "digest"}), frozenset({"name", "version", "digest"}))
        if any(not isinstance(v, str) for v in ref.values()):
            raise APIError(422, "invalid_trigger", {"path": "workflow"})
        filters = data.get("filter", [])
        if not isinstance(filters, list) or len(filters) > MAX_FILTERS:
            raise APIError(422, "invalid_trigger", {"path": "filter"})
        for i, rule in enumerate(filters):
            keys = frozenset({"field", "equals"})
            _closed(rule, f"filter[{i}]", keys, keys)
            if not isinstance(rule["field"], str) or FIELD.fullmatch(rule["field"]) is None or not isinstance(rule["equals"], (str, int, bool)):
                raise APIError(422, "invalid_trigger", {"path": f"filter[{i}]"})
        return {
            "name": data["name"], "kind": kind, kind: own, "workflow": ref, "filter": filters,
            "inputs": data.get("inputs", {}), "authority": data.get("authority", LEAST.to_dict()),
        }

    def _check(self, owner: str, body: dict[str, Any]) -> None:
        """What can be known before the first event: the inputs fit, and nothing is above what the trigger may do."""
        try:
            grant = self.config().authority.delegate(AuthorityGrant.from_dict(body["authority"]))
        except GrantError as exc:
            raise APIError(422, exc.code, {"path": f"authority.{exc.field}"}) from None
        body["authority"] = grant.to_dict()
        try:
            workflow = self._workflow(owner, body)
            workflow.check(grant)
            specs = {spec.name: spec for spec in workflow.inputs}
            inputs = body["inputs"]
            if not isinstance(inputs, dict):
                raise WorkflowError("invalid_trigger", "inputs")
            for name, source in inputs.items():
                if name not in specs:
                    raise WorkflowError("unknown_input", f"inputs.{name}")
                if not isinstance(source, dict) or len(source) != 1 or not source.keys() <= {"event", "value"}:
                    raise WorkflowError("invalid_trigger", f"inputs.{name}")
                if "value" in source:
                    specs[name].check(source["value"])
                elif not isinstance(source["event"], str) or FIELD.fullmatch(source["event"]) is None:
                    raise WorkflowError("invalid_trigger", f"inputs.{name}")
            missing = sorted(name for name, spec in specs.items() if spec.required and name not in inputs)
            if missing:
                raise WorkflowError("missing_input", f"inputs.{missing[0]}")
        except WorkflowError as exc:
            raise APIError(422, exc.code, {"path": exc.path}) from None
        except WorkflowStoreError as exc:
            raise APIError(exc.status, exc.code) from None

    def create(self, owner: str, data: dict[str, Any]) -> dict[str, Any]:
        body = self._parsed(owner, data)
        self._check(owner, body)
        enabled = data.get("enabled", True)
        if type(enabled) is not bool:
            raise APIError(422, "invalid_trigger", {"path": "enabled"})
        trigger = Trigger(fresh_uuid(), owner, body["kind"], body, enabled, None)
        due = self._next(trigger.schedule()) if enabled and trigger.kind == "cron" else None
        with self.store._transaction() as conn:
            conn.execute("BEGIN IMMEDIATE")
            names = [row[0] for row in conn.execute("SELECT name FROM triggers WHERE owner=?", (owner,))]
            if body["name"] in names:
                raise APIError(409, "trigger_name_in_use")
            if len(names) >= self.config().triggers.max_triggers:
                raise APIError(409, "too_many_triggers")
            conn.execute("INSERT INTO triggers VALUES (?,?,?,?,?,?,?,?)", (
                trigger.id, owner, body["name"], trigger.kind, json.dumps(body), int(enabled), due, self.clock(),
            ))
        self.wake.set()
        view = self._own(owner, trigger.id).view()
        if trigger.kind != "webhook":
            return view
        # Shown here and nowhere else. The name keeps it clear of the redaction, which blanks every "secret".
        header = "X-Praxis-Hook-Secret" if trigger.body["webhook"]["auth"] == "secret" else "X-Hub-Signature-256"
        return {**view, "hook": {"path": f"/v1/hooks/{trigger.id}", "header": header, "value": self.secret(trigger.id)}}

    def switch(self, owner: str, trigger_id: str, enabled: Any) -> dict[str, Any]:
        trigger = self._own(owner, trigger_id)
        if type(enabled) is not bool:
            raise APIError(422, "invalid_trigger", {"path": "enabled"})
        if enabled:
            self._check(owner, trigger.body)
        # What a trigger would have done while it was off is not made up for.
        due = self._next(trigger.schedule()) if enabled and trigger.kind == "cron" else None
        if enabled != trigger.enabled:
            with self.store._transaction() as conn:
                conn.execute("UPDATE triggers SET enabled=?, next_due=? WHERE id=?", (int(enabled), due, trigger_id))
            self.wake.set()
        return self._own(owner, trigger_id).view()

    def remove(self, owner: str, trigger_id: str) -> dict[str, Any]:
        self._own(owner, trigger_id)
        with self.store._transaction() as conn:
            conn.execute("DELETE FROM triggers WHERE id=?", (trigger_id,))
        return {"id": trigger_id, "removed": True}

    def listing(self, owner: str) -> dict[str, Any]:
        self._write_refusals()
        return {"triggers": [t.view() for t in self._of(owner)], "refusals": self._refusals(owner)}

    def history(self, owner: str, trigger_id: str) -> dict[str, Any]:
        trigger = self._own(owner, trigger_id)
        self._write_refusals()
        with self.store._transaction() as conn:
            rows = conn.execute(
                "SELECT event_id, graph_id, refused, depth, at FROM trigger_runs WHERE trigger_id=? ORDER BY at DESC, event_id LIMIT ?",
                (trigger_id, HISTORY),
            ).fetchall()
        runs = [{"event_id": r[0], "graph_id": r[1], "refused": r[2], "depth": r[3], "at": _iso(r[4])} for r in rows]
        return {**trigger.view(), "runs": runs, "refusals": self._refusals(trigger_id)}

    # -- what was refused

    def _refuse(self, scope: str, error: APIError, event_id: str = "") -> APIError:
        """Record a refusal: a counter per sender and reason, so that a flood fills no disk."""
        now = self.clock()
        count, written = self.unwritten.get((scope, error.code), (0, 0.0))
        if now - written < 1.0:
            self.unwritten[scope, error.code] = (count + 1, written)
            return error
        with self.store._transaction() as conn:
            conn.execute(
                "INSERT INTO trigger_refusals VALUES (?,?,?,?,?) ON CONFLICT (scope, code) DO UPDATE SET "
                "count = count + excluded.count, last_event = excluded.last_event, at = excluded.at",
                (scope, error.code, count + 1, event_id[:MAX_EVENT_ID], now),
            )
        self.unwritten[scope, error.code] = (0, now)
        return error

    def _write_refusals(self) -> None:
        with self.store._transaction() as conn:
            for (scope, code), (count, written) in self.unwritten.items():
                if count:
                    conn.execute("UPDATE trigger_refusals SET count = count + ? WHERE scope=? AND code=?", (count, scope, code))
                    self.unwritten[scope, code] = (0, written)

    def _refusals(self, scope: str) -> list[dict[str, Any]]:
        with self.store._transaction() as conn:
            rows = conn.execute("SELECT code, count, last_event, at FROM trigger_refusals WHERE scope=? ORDER BY at DESC", (scope,)).fetchall()
        return [{"code": r[0], "count": r[1], "last_event_id": r[2], "at": _iso(r[3])} for r in rows]

    # -- starting work

    def _depth(self, conn: sqlite3.Connection, owner: str, cause: str | None) -> int:
        if cause is None:
            return 0
        started_by = self.graphs.owner_of(cause)
        if started_by is None or self.graphs.actor_of(cause) != owner:
            raise APIError(422, "event_cause_unknown")
        row = conn.execute("SELECT depth FROM trigger_runs WHERE graph_id=?", (cause,)).fetchone()
        depth = 1 if row is None else int(row[0]) + 1
        if depth >= self.config().triggers.max_depth:
            raise APIError(409, "trigger_chain_too_deep")
        return depth

    def _limit(self, conn: sqlite3.Connection, owner: str) -> None:
        limits = self.config().triggers
        recent = conn.execute("SELECT COUNT(*) FROM trigger_runs WHERE owner=? AND at>?", (owner, self.clock() - 60)).fetchone()[0]
        if recent >= limits.runs_per_minute:
            raise APIError(429, "trigger_rate_limited")
        active = 0
        kernel = self.graphs.kernel
        for (graph_id,) in conn.execute(
            "SELECT graph_id FROM trigger_runs WHERE owner=? AND finished=0 AND graph_id IS NOT NULL", (owner,)
        ).fetchall():
            pids = self.graphs.graphs.load(graph_id).nodes
            if all(kernel.processes[pid].state in TERMINAL for pid in pids):
                conn.execute("UPDATE trigger_runs SET finished=1 WHERE graph_id=?", (graph_id,))
            active += sum(pid in kernel.tasks and kernel.processes[pid].state not in TERMINAL for pid in pids)
        if active >= limits.max_active:
            raise APIError(429, "too_many_active_runs")

    def _may_start(self, owner: str) -> bool:
        client = self.config().client(owner.split("/", 1)[0])
        return client is not None and bool(client.roles & {"submit", "admin"})

    def _start(self, trigger: Trigger, event: dict[str, Any]) -> dict[str, Any]:
        """One run, or why there is none. It never gets more than its trigger, whatever the event says."""
        try:
            if not self._may_start(trigger.owner):
                raise APIError(403, "owner_not_authorized")
            document = self._workflow(trigger.owner, trigger.body).compile(trigger.inputs(event))
            return self.graphs.admit(document, trigger.owner, within=trigger.grant)
        except (WorkflowError, WorkflowStoreError, GraphDocumentError, GrantError, PlanningError, APIError) as exc:
            return {"refused": exc.code}

    def _fire(
        self, owner: str, source: str, event: dict[str, Any], digest: str, triggers: list[Trigger], cause: str | None = None
    ) -> dict[str, Any]:
        event_id, admitted = event["event_id"], []
        try:
            with self.store._transaction() as conn:
                conn.execute("BEGIN IMMEDIATE")
                seen = conn.execute(
                    "SELECT digest FROM trigger_events WHERE owner=? AND source=? AND event_id=?", (owner, source, event_id)
                ).fetchone()
                if seen is not None:
                    if seen[0] != digest:
                        raise APIError(409, "event_conflict")
                    rows = conn.execute(
                        "SELECT trigger_id, graph_id, refused FROM trigger_runs WHERE owner=? AND source=? AND event_id=?",
                        (owner, source, event_id),
                    ).fetchall()
                    return {"event_id": event_id, "duplicate": True, "runs": [
                        {"trigger_id": r[0], "graph_id": r[1], "refused": r[2]} for r in rows
                    ]}
                depth = self._depth(conn, owner, cause)
                matching = [t for t in triggers if t.matches(event)]
                if matching:
                    self._limit(conn, owner)
                now = self.clock()
                conn.execute("INSERT INTO trigger_events VALUES (?,?,?,?,?,?,?)", (owner, source, event_id, digest, event["type"], depth, now))
                runs = []
                for trigger in matching:
                    result = self._start(trigger, event)
                    if "graph_id" in result:
                        admitted.append(result)
                    run = {"trigger_id": trigger.id, "graph_id": result.get("graph_id"), "refused": result.get("refused")}
                    runs.append(run)
                    conn.execute(
                        "INSERT INTO trigger_runs (trigger_id, owner, source, event_id, graph_id, refused, depth, at) VALUES (?,?,?,?,?,?,?,?)",
                        (trigger.id, owner, source, event_id, run["graph_id"], run["refused"], depth, now),
                    )
        except BaseException:
            # The store took everything back, so the memory of the kernel must, too.
            self.graphs.kernel.forget(pid for record in admitted for pid in record["nodes"].values())
            raise
        return {"event_id": event_id, "duplicate": False, "runs": runs}

    async def _advance(self, result: dict[str, Any]) -> dict[str, Any]:
        for run in result["runs"]:
            owner = None if run["graph_id"] is None else self.graphs.owner_of(run["graph_id"])
            if owner is not None:
                await self.graphs.advance(owner)
        return result

    async def receive(self, client: str, principal: str | None, envelope: Any) -> dict[str, Any]:
        """A signed event over an authenticated connection. The signature binds the owner, the type and the content."""
        event_id, scope = "", client
        try:
            try:
                signer, statement = open_envelope(envelope, [s for s in self.config().event_signers if s.client == client])
            except DecisionError as exc:
                raise APIError(exc.status, exc.code.replace("decision", "event")) from None
            try:
                event = load_object(statement)
            except ValueError:
                raise APIError(422, "invalid_event") from None
            if set(event) != EVENT_FIELDS or event["format"] != EVENT_FORMAT or not isinstance(event["data"], dict) or any(
                not isinstance(event[k], str) for k in ("event_id", "type", "owner", "occurred_at")
            ) or not 1 <= len(event["event_id"]) <= MAX_EVENT_ID or not (event["cause"] is None or isinstance(event["cause"], str)):
                raise APIError(422, "invalid_event")
            event_id = event["event_id"]
            if PRINCIPAL.fullmatch(event["owner"]) is None or (principal is not None and principal != event["owner"]):
                raise APIError(403, "event_owner_not_allowed")
            scope = owner = f"{client}/{event['owner']}"
            if event["type"] not in getattr(signer, "types", ()):
                raise APIError(422, "unknown_event_type")
            triggers = [t for t in self._of(owner) if t.enabled and t.kind == "event" and t.body["event"]["type"] == event["type"]]
            result = self._fire(owner, "event", event, sha256_hex(statement.encode()), triggers, event["cause"])
        except APIError as exc:
            raise self._refuse(scope, exc, event_id) from None
        return await self._advance(result)

    # -- webhooks

    def secret(self, trigger_id: str) -> str:
        return hmac.new(self.key, b"hook\0" + trigger_id.encode(), hashlib.sha256).hexdigest()

    def _opens(self, trigger: Trigger, headers: dict[str, str], raw: bytes) -> bool:
        secret = self.secret(trigger.id)
        if trigger.body["webhook"]["auth"] == "secret":
            return hmac.compare_digest(headers.get("x-praxis-hook-secret", "").encode(), secret.encode())
        signature = "sha256=" + hmac.new(secret.encode(), raw, hashlib.sha256).hexdigest()
        return hmac.compare_digest(headers.get("x-hub-signature-256", "").encode(), signature.encode())

    async def hook(self, trigger_id: str, headers: dict[str, str], raw: bytes) -> dict[str, Any]:
        found = self._select("id=? AND kind='webhook'", (trigger_id,))
        # One answer for a wrong address, a wrong secret and a trigger that is off.
        if not found:
            raise APIError(404, "hook_not_found")
        trigger = found[0]
        if not self._opens(trigger, headers, raw):
            self._refuse(trigger.id, APIError(403, "hook_secret_invalid"))
            raise APIError(404, "hook_not_found")
        if not trigger.enabled:
            raise APIError(404, "hook_not_found")
        event_id = next((headers[h] for h in ("x-event-id", "x-github-delivery", "idempotency-key") if headers.get(h)), fresh_uuid())
        try:
            if len(event_id) > MAX_EVENT_ID:
                raise APIError(422, "invalid_event")
            try:
                data = load_object(raw.decode("utf-8")) if raw else {}
            except ValueError:
                raise APIError(422, "invalid_event") from None
            event = {"event_id": event_id, "type": "webhook", "data": data}
            result = self._fire(trigger.owner, f"hook:{trigger.id}", event, sha256_hex(raw), [trigger])
        except APIError as exc:
            raise self._refuse(trigger.id, exc, event_id) from None
        await self._advance(result)
        # Who sends a webhook is told that it arrived, and nothing about the runs of the owner.
        return {"event_id": event_id, "duplicate": result["duplicate"]}

    # -- declarative host.toml triggers (PRAXIS-201)

    @staticmethod
    def _load_graph_template(rule: DeclarativeTriggerConfig, payload: dict[str, Any], event_id: str) -> dict[str, Any]:
        path = Path(rule.graph_template)
        try:
            raw = path.read_text(encoding="utf-8")
        except OSError:
            raise APIError(503, "graph_template_unavailable", {"trigger_id": rule.id}) from None
        try:
            template = load_object(raw)
        except ValueError:
            raise APIError(422, "invalid_graph_template", {"trigger_id": rule.id}) from None
        document = copy.deepcopy(template)
        nodes = document.get("nodes")
        if not isinstance(nodes, list):
            raise APIError(422, "invalid_graph_template", {"trigger_id": rule.id})
        trigger_meta = {"id": rule.id, "event_id": event_id, "heavy": rule.heavy}
        for node in nodes:
            if isinstance(node, dict) and isinstance(node.get("spec"), dict):
                spec = node["spec"]
                inputs = spec.get("inputs")
                spec["inputs"] = {**(inputs if isinstance(inputs, dict) else {}), "trigger_event": copy.deepcopy(payload)}
                metadata = spec.get("metadata")
                spec["metadata"] = {**(metadata if isinstance(metadata, dict) else {}), "praxis_trigger": trigger_meta}
        return document

    async def fire_declarative(
        self,
        trigger_id: str,
        client_id: str | None,
        principal: str | None,
        payload: dict[str, Any],
    ) -> dict[str, Any]:
        """Fire a host.toml declarative ``webhook_mtls`` trigger with ``event_id`` deduplication."""
        rule = self.config().trigger_rule(trigger_id)
        if rule is None:
            raise APIError(404, "trigger_not_found")
        scope = f"rule:{rule.id}"
        event_id = ""
        admitted_nodes: list[str] = []
        try:
            if client_id is None or client_id != rule.allowed_client:
                raise APIError(403, "client_not_authorized")
            if not isinstance(payload, dict):
                raise APIError(422, "invalid_event")
            if rule.event_type is not None:
                seen_type = payload.get("type") if "type" in payload else payload.get("event_type")
                if seen_type != rule.event_type:
                    raise APIError(422, "event_type_mismatch")
            try:
                raw_event_id = _value_at(payload, rule.idempotency_field)
            except ValueError:
                raise APIError(422, "missing_idempotency_field", {"field": rule.idempotency_field}) from None
            if not isinstance(raw_event_id, str) or not 1 <= len(raw_event_id) <= MAX_EVENT_ID:
                raise APIError(422, "invalid_idempotency_field", {"field": rule.idempotency_field})
            event_id = raw_event_id
            owner = rule.owner if rule.owner is not None else (f"{client_id}/{principal}" if principal is not None else client_id)
            if not self._may_start(owner):
                raise APIError(403, "owner_not_authorized")
            source = f"declarative:{rule.id}"
            digest = sha256_hex(canonical_bytes(payload))
            event_type = rule.event_type or (
                payload["type"] if isinstance(payload.get("type"), str) else "webhook_mtls"
            )
            with self.store._transaction() as conn:
                conn.execute("BEGIN IMMEDIATE")
                seen = conn.execute(
                    "SELECT digest FROM trigger_events WHERE owner=? AND source=? AND event_id=?",
                    (owner, source, event_id),
                ).fetchone()
                if seen is not None:
                    if seen[0] != digest:
                        raise APIError(409, "event_conflict")
                    row = conn.execute(
                        "SELECT graph_id, refused FROM trigger_runs WHERE trigger_id=? AND source=? AND event_id=?",
                        (rule.id, source, event_id),
                    ).fetchone()
                    graph_id = None if row is None else row[0]
                    owner_pid = None if graph_id is None else self.graphs.owner_of(graph_id)
                    existing = None if owner_pid is None else self.graphs.materialized(owner_pid)
                    nodes = {} if existing is None else dict(existing.get("nodes", {}))
                    return {
                        "trigger_id": rule.id,
                        "event_id": event_id,
                        "duplicate": True,
                        "graph_id": graph_id,
                        "process_id": owner_pid,
                        "nodes": nodes,
                        "heavy": rule.heavy,
                    }
                self._limit(conn, owner)
                document = self._load_graph_template(rule, payload, event_id)
                try:
                    record = self.graphs.admit(document, owner)
                except GraphDocumentError as exc:
                    raise APIError(422, exc.code, {"path": exc.path}) from None
                except PlanningError as exc:
                    raise APIError(exc.status, exc.code) from None
                admitted_nodes.extend(record["nodes"].values())
                now = self.clock()
                conn.execute(
                    "INSERT INTO trigger_events VALUES (?,?,?,?,?,?,?)",
                    (owner, source, event_id, digest, event_type, 0, now),
                )
                conn.execute(
                    "INSERT INTO trigger_runs (trigger_id, owner, source, event_id, graph_id, refused, depth, at) VALUES (?,?,?,?,?,?,?,?)",
                    (rule.id, owner, source, event_id, record["graph_id"], None, 0, now),
                )
        except APIError as exc:
            if admitted_nodes:
                self.graphs.kernel.forget(admitted_nodes)
            raise self._refuse(scope, exc, event_id) from None
        except BaseException:
            if admitted_nodes:
                self.graphs.kernel.forget(admitted_nodes)
            raise
        await self.graphs.advance(record["owner"])
        return {
            "trigger_id": rule.id,
            "event_id": event_id,
            "duplicate": False,
            "graph_id": record["graph_id"],
            "process_id": record["owner"],
            "nodes": dict(record["nodes"]),
            "heavy": rule.heavy,
        }

    # -- schedules

    async def tick(self) -> None:
        """Start what is due. A crash in between is harmless: the instant is the identity of the event."""
        now = self.clock()
        for trigger in self._select("kind='cron' AND enabled=1 AND next_due IS NOT NULL AND next_due<=?", (now,)):
            schedule, missed = trigger.schedule(), trigger.body["cron"]["missed"]
            end = datetime.fromtimestamp(now, timezone.utc)
            assert trigger.next_due is not None
            start = max(datetime.fromtimestamp(trigger.next_due, timezone.utc) - timedelta(seconds=1), end - LOOK_BACK)
            due = deque(schedule.between(start, end), maxlen=MAX_CAUGHT_UP if missed == "all" else 1)
            if missed == "skip" and due and now - due[-1].timestamp() > ON_TIME:
                due.clear()
            try:
                for instant in due:
                    event = {"event_id": instant.isoformat(), "type": "cron", "data": {"scheduled_at": instant.isoformat()}}
                    digest = sha256_hex(canonical_bytes(event))
                    await self._advance(self._fire(trigger.owner, f"cron:{trigger.id}", event, digest, [trigger]))
            except APIError as exc:
                self._refuse(trigger.id, exc, instant.isoformat())
                continue  # over a limit: the next tick tries again
            following = self._next(schedule)
            with self.store._transaction() as conn:
                conn.execute("UPDATE triggers SET next_due=? WHERE id=? AND enabled=1", (following, trigger.id))

    async def run(self) -> None:
        while not self.stopping:
            self.wake.clear()
            try:
                await self.tick()
            except Exception:
                logger.exception("scheduled triggers failed; trying again")
            with self.store._transaction() as conn:
                row = conn.execute("SELECT MIN(next_due) FROM triggers WHERE kind='cron' AND enabled=1").fetchone()
            left = LONGEST_SLEEP if row[0] is None else min(LONGEST_SLEEP, max(1.0, row[0] - self.clock()))
            with suppress(asyncio.TimeoutError):
                await asyncio.wait_for(self.wake.wait(), left)

    def stop(self) -> None:
        self.stopping = True
        self.wake.set()
