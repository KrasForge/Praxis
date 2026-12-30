"""Admits a version 2 graph and starts its nodes as their prerequisites are approved."""

import asyncio
from collections.abc import Callable
import json
import os
from pathlib import Path
import shutil
import time
from typing import Any

from praxis._shared import canonical_bytes, sha256_hex
from praxis.kernel.capabilities import Resource
from praxis.kernel.events import Event
from praxis.kernel.grants import AuthorityGrant
from praxis.kernel.graph import Dependency, ProcessGraph
from praxis.kernel.graph_document import GraphDocument, GraphDocumentError, parse_graph
from praxis.kernel.lifecycle import State
from praxis.kernel.parsing import load_value
from praxis.kernel.planning import PlanMaterializer, PlanningError
from praxis.kernel.runtime import Kernel
from praxis.storage.graphs import GraphStore
from praxis.workspaces.protocol import WorkspaceError
from praxis.workspaces.transaction import CanonicalDirectory

# Limits and mounts are applied by the sandbox of this host; a worker elsewhere never hears of them.
_LOCAL_ONLY = ("fs_read", "cpu_sec", "mem_mb")
_HOLD_EVENTS = {"graph.held": "held", "graph.gate_decided": "decided", "graph.skipped": "skipped"}
_MAX_CONDITION_BYTES = 1024 * 1024
_LONGEST_TIMER = 3600.0


class _Missing(ValueError):
    pass


def _value_at(document: Any, field: str) -> Any:
    for part in field.split("."):
        if not isinstance(document, dict) or part not in document:
            raise _Missing(field)
        document = document[part]
    return document


def same_value(found: Any, wanted: Any) -> bool:
    """Equal and of one type: ``true`` is not 1."""
    return type(found) is type(wanted) and bool(found == wanted)


def approver_matches(rule: str, actor: str) -> bool:
    return rule == actor or (rule.endswith("/*") and actor.startswith(rule[:-1]) and len(actor) > len(rule) - 1)


class GraphService(PlanMaterializer):
    record_event = "graph.admitted"

    def __init__(
        self,
        kernel: Kernel,
        graphs: GraphStore,
        canonical_root: Path,
        ceiling: Callable[[], AuthorityGrant],
        *,
        remote_executors: Callable[[], frozenset[str]] = frozenset,
        start: Any = None,
    ):
        super().__init__(kernel, graphs, tuple, start)
        self.canonical_root, self.ceiling, self.remote_executors = canonical_root, ceiling, remote_executors
        self.clock: Callable[[], float] = time.time
        self.timers: dict[str, asyncio.TimerHandle] = {}
        self.holds: dict[str, dict[str, dict[str, Any]]] = {}
        for ev in kernel.events:
            if ev.type in _HOLD_EVENTS:
                self.holds.setdefault(ev.process_id, {})[_HOLD_EVENTS[ev.type]] = dict(ev.payload)

    def _prior(self, key: str | None, digest: str) -> dict[str, Any] | None:
        if key is None:
            return None
        for ev in self.kernel.events:
            if ev.type == self.record_event and ev.payload.get("submission_key") == key:
                if ev.payload["document_sha256"] != digest:
                    raise PlanningError(409, "submission_idempotency_conflict")
                return dict(ev.payload)
        return None

    def _check(self, document: GraphDocument, grants: dict[str, AuthorityGrant]) -> None:
        known = self.kernel.executors.keys() | self.remote_executors()
        for node in document.nodes:
            if node.spec.executor not in known:
                raise GraphDocumentError("unknown_executor", f"nodes.{node.node_id}.spec.executor")
            if node.spec.executor in self.remote_executors():
                asked = next((f for f in _LOCAL_ONLY if getattr(node.authority, f)), None)
                if asked is not None:
                    raise GraphDocumentError("authority_unenforceable", f"nodes.{node.node_id}.authority.{asked}")

    def admit(
        self, raw: Any, actor: str, submission_key: str | None = None, *, within: AuthorityGrant | None = None
    ) -> dict[str, Any]:
        """``within`` narrows the ceiling of the host, for work that a trigger starts."""
        document = parse_graph(raw)
        digest = sha256_hex(canonical_bytes(raw))
        prior = self._prior(submission_key, digest)
        if prior is not None:
            return {**prior, "duplicate": True}
        ceiling = self.ceiling()
        grants = document.grants(ceiling if within is None else ceiling.delegate(within))
        self._check(document, grants)
        node_ids: dict[str, str] = {}
        try:
            record = self._store(document, grants, node_ids, {
                "actor": actor, "document_sha256": digest, "submission_key": submission_key,
            })
        except BaseException:
            self.kernel.forget(node_ids.values())
            raise
        return {**record, "duplicate": False}

    def _store(
        self, document: GraphDocument, grants: dict[str, AuthorityGrant], node_ids: dict[str, str], record: dict[str, Any]
    ) -> dict[str, Any]:
        # All or nothing on disk: a crash in between leaves no half-admitted graph behind.
        with self.graphs.store._transaction() as conn:
            conn.execute("BEGIN IMMEDIATE")
            placeholder = ProcessGraph(frozenset(n.node_id for n in document.nodes), document.dependencies)
            for node in document.nodes:
                canonical = CanonicalDirectory(self.canonical_root / placeholder.graph_id / node.node_id)
                pid = self.kernel.create(
                    node.spec, submission_actor=record["actor"], canonical=canonical, grant=grants[node.node_id],
                ).process_id
                node_ids[node.node_id] = pid
                self._issue(pid, grants[node.node_id], canonical)
            graph = ProcessGraph(
                frozenset(node_ids.values()),
                tuple(Dependency(node_ids[d.prerequisite], node_ids[d.dependent], d.requirement, d.on_failure) for d in document.dependencies),
                graph_id=placeholder.graph_id,
            )
            owner = node_ids[placeholder.topological()[0]]
            self.graphs.create(graph, owner)
            record = {
                **record, "graph_id": graph.graph_id, "owner": owner, "nodes": node_ids,
                "grants": {name: grant.to_dict() for name, grant in grants.items()},
            }
            rules = {node.node_id: node.rules for node in document.nodes if node.rules}
            if rules:
                record["rules"] = rules
            self.kernel.events.append(Event(owner, self.record_event, record))
        return record

    def _issue(self, pid: str, grant: AuthorityGrant, canonical: CanonicalDirectory) -> None:
        issue = self.kernel.authority.issue
        issue(pid, Resource.WORKSPACE, frozenset({"commit"}), pid)
        issue(pid, Resource.FILESYSTEM, frozenset({"read", "write"}), str(canonical.root))
        for resource, action, scopes in (
            (Resource.FILESYSTEM, "read", grant.fs_read), (Resource.NETWORK, "connect", grant.net_egress_fqdns),
            (Resource.MCP, "call", grant.mcp_scopes), (Resource.SECRET, "read", grant.secret_handles),
        ):
            for scope in sorted(scopes):
                issue(pid, resource, frozenset({action}), scope)

    def _note(self, pid: str, kind: str, payload: dict[str, Any]) -> dict[str, Any]:
        event_type = next(t for t, name in _HOLD_EVENTS.items() if name == kind)
        parent = self.kernel.processes[pid].parent_id
        self.kernel.events.append(Event(pid, event_type, payload, parent_id=parent, event_id=f"graph:{pid}:{kind}"))
        self.holds.setdefault(pid, {})[kind] = payload
        if kind == "held":
            self.kernel.release_process_slot(pid, "modulo_gate")
        return payload

    def _skip(self, pid: str, reason: str) -> bool:
        if "skipped" not in self.holds.get(pid, {}):
            self._note(pid, "skipped", {"reason": reason})
        return False

    def admits(self, process_id: str, node: str, states: dict[str, State]) -> bool | None:
        record = self.materialized(process_id) or {}
        ids: dict[str, str] = record.get("nodes", {})
        name = next((key for key, pid in ids.items() if pid == node), "")
        rules = record.get("rules", {}).get(name)
        if rules is None:
            return True
        if "when" in rules and (reason := self._unmet(rules["when"], record, states)) is not None:
            return self._skip(node, reason)
        if "hold" in rules:
            go = self._held(process_id, node, name, record, rules["hold"])
            if go is not True:
                return go
        try:
            self._deliver(node, rules.get("receives", []), record, states)
        except (OSError, ValueError, WorkspaceError):
            return self._skip(node, "input_unavailable")
        return True

    def _output(self, graph_id: str, source: str, path: str) -> Path:
        # By its place: after a restart the kernel no longer holds the directory of a completed process.
        root = CanonicalDirectory.open(self.canonical_root / graph_id / source).path
        file = root / path
        if file.is_symlink() or not file.is_file() or not file.resolve().is_relative_to(root):
            raise ValueError("output unavailable")
        return file

    def _unmet(self, rule: dict[str, Any], record: dict[str, Any], states: dict[str, State]) -> str | None:
        """Why the condition does not hold. What cannot be read does not hold either."""
        if states[record["nodes"][rule["from"]]] is not State.COMPLETED:
            return "condition_unreadable"
        try:
            file = self._output(record["graph_id"], rule["from"], rule["path"])
            if file.stat().st_size > _MAX_CONDITION_BYTES:
                return "condition_unreadable"
            found = _value_at(load_value(file.read_text(encoding="utf-8")), rule["field"])
        except (OSError, ValueError, WorkspaceError):
            return "condition_unreadable"
        return None if same_value(found, rule["equals"]) else "condition_not_met"

    def _deliver(
        self, node: str, entries: list[dict[str, str]], record: dict[str, Any], states: dict[str, State]
    ) -> None:
        """Copy the files into the tree that the workspace of the node starts from. A crash in between repeats it."""
        for entry in entries:
            if states[record["nodes"][entry["from"]]] is not State.COMPLETED:
                continue  # only a dependency that asks for less than success gets here
            target = self.kernel.canonical_targets[node].path / entry["as"]
            target.parent.mkdir(parents=True, exist_ok=True)
            partial = target.with_name(target.name + ".partial")
            shutil.copy2(self._output(record["graph_id"], entry["from"], entry["path"]), partial, follow_symlinks=False)
            os.replace(partial, target)

    def _held(
        self, owner: str, node: str, name: str, record: dict[str, Any], hold: dict[str, Any]
    ) -> bool | None:
        known = self.holds.get(node, {})
        if "decided" in known:
            return True if known["decided"]["approved"] is True else self._skip(node, "gate_refused")
        held = known.get("held")
        if held is None:
            now = self.clock()
            gate = hold.get("approval")
            wait = hold["delay_seconds"] if gate is None else gate.get("expires_seconds")
            held = {
                "graph_id": record["graph_id"], "node": name, "kind": "delay" if gate is None else "approval",
                "until": None if wait is None else now + wait,
            }
            if gate is not None:
                held.update(prompt=gate["prompt"], approvers=gate["approvers"])
                held["digest"] = sha256_hex(canonical_bytes({**held, "process_id": node, "document_sha256": record["document_sha256"]}))
            self._note(node, "held", held)
        if held["until"] is None:
            return None
        left = held["until"] - self.clock()
        if left <= 0:
            return True if held["kind"] == "delay" else self._skip(node, "gate_expired")
        if (timer := self.timers.pop(node, None)) is not None:
            timer.cancel()
        # The clock of the wall decides, so a long wait is looked at again now and then.
        self.timers[node] = asyncio.get_running_loop().call_later(min(left, _LONGEST_TIMER), self._enqueue_advance, owner)
        return None

    def gates(self) -> list[dict[str, Any]]:
        """The gates that wait for a person now."""
        return [
            {**known["held"], "process_id": pid} for pid, known in self.holds.items()
            if self._open(pid, known)
        ]

    def _open(self, pid: str, known: dict[str, dict[str, Any]]) -> bool:
        held = known.get("held")
        return (
            held is not None and held["kind"] == "approval" and "decided" not in known
            and self.kernel.processes[pid].state is State.PENDING and pid not in self.kernel.tasks
            and (held["until"] is None or held["until"] > self.clock())
        )

    def gate(self, graph_id: str, node: str) -> dict[str, Any] | None:
        """The gate of a node, open or decided, once the node has reached it."""
        for pid, known in self.holds.items():
            held = known.get("held", {})
            if held.get("kind") == "approval" and (held["graph_id"], held["node"]) == (graph_id, node):
                return {**held, "process_id": pid}
        return None

    async def decide_gate(self, graph_id: str, node: str, actor: str, approved: bool, reason: str, digest: str) -> dict[str, Any]:
        owner, gate = self.owner_of(graph_id), self.gate(graph_id, node)
        if owner is None or gate is None:
            raise PlanningError(404, "gate_not_found")
        pid = str(gate["process_id"])
        known = self.holds[pid]
        if gate["digest"] != digest:
            raise PlanningError(409, "gate_digest_mismatch")
        decision = {"graph_id": graph_id, "node": node, "actor": actor, "approved": approved, "reason": reason, "digest": digest}
        if "decided" in known:
            if (known["decided"]["actor"], known["decided"]["approved"]) != (actor, approved):
                raise PlanningError(409, "gate_already_decided")
            decision = known["decided"]
        elif not self._open(pid, known):
            raise PlanningError(409, "gate_not_open")
        else:
            self._note(pid, "decided", decision)
        return {**decision, "process_id": pid, "started": await self.advance(owner)}

    def owner_of(self, graph_id: str) -> str | None:
        return next(
            (ev.process_id for ev in self.kernel.events if ev.type == self.record_event and ev.payload["graph_id"] == graph_id), None
        )

    def actor_of(self, graph_id: str) -> str | None:
        owner = self.owner_of(graph_id)
        record = None if owner is None else self.materialized(owner)
        return None if record is None else str(record["actor"])

    def inspect(self, graph_id: str) -> dict[str, Any]:
        owner = self.owner_of(graph_id)
        record = None if owner is None else self.materialized(owner)
        if record is None:
            raise PlanningError(404, "graph_not_found")
        graph = self.graphs.load(graph_id)
        states = {pid: self.kernel.processes[pid].state for pid in graph.nodes}

        def describe(pid: str) -> dict[str, Any]:
            view: dict[str, Any] = {
                "process_id": pid, "state": states[pid].value, "readiness": graph.resolve(pid, states).state,
            }
            known = self.holds.get(pid, {})
            if view["readiness"] == "runnable" and "held" in known:
                view["readiness"] = "held"
            park = self.kernel.parked.get(pid)
            return {**view, **({"hold": known} if known else {}), **({"quota": park.view()} if park else {})}

        return {
            "graph_id": graph_id, "owner": owner,
            "nodes": {name: describe(pid) for name, pid in record["nodes"].items()},
            "dependencies": json.loads(graph.to_json())["edges"],
        }
