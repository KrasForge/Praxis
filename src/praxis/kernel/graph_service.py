"""Admits a version 2 graph and starts its nodes as their prerequisites are approved."""

from collections.abc import Callable
import json
from pathlib import Path
from typing import Any

from praxis._shared import canonical_bytes, sha256_hex
from praxis.kernel.capabilities import Resource
from praxis.kernel.events import Event
from praxis.kernel.grants import AuthorityGrant
from praxis.kernel.graph import Dependency, ProcessGraph
from praxis.kernel.graph_document import GraphDocument, GraphDocumentError, parse_graph
from praxis.kernel.planning import PlanMaterializer, PlanningError
from praxis.kernel.runtime import Kernel
from praxis.storage.graphs import GraphStore
from praxis.workspaces.transaction import CanonicalDirectory

# Limits and mounts are applied by the sandbox of this host; a worker elsewhere never hears of them.
_LOCAL_ONLY = ("fs_read", "cpu_sec", "mem_mb")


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

    def admit(self, raw: Any, actor: str, submission_key: str | None = None) -> dict[str, Any]:
        document = parse_graph(raw)
        digest = sha256_hex(canonical_bytes(raw))
        prior = self._prior(submission_key, digest)
        if prior is not None:
            return {**prior, "duplicate": True}
        grants = document.grants(self.ceiling())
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

    def owner_of(self, graph_id: str) -> str | None:
        return next(
            (ev.process_id for ev in self.kernel.events if ev.type == self.record_event and ev.payload["graph_id"] == graph_id), None
        )

    def inspect(self, graph_id: str) -> dict[str, Any]:
        owner = self.owner_of(graph_id)
        record = None if owner is None else self.materialized(owner)
        if record is None:
            raise PlanningError(404, "graph_not_found")
        graph = self.graphs.load(graph_id)
        states = {pid: self.kernel.processes[pid].state for pid in graph.nodes}
        return {
            "graph_id": graph_id, "owner": owner,
            "nodes": {
                name: {"process_id": pid, "state": states[pid].value, "readiness": graph.resolve(pid, states).state}
                for name, pid in record["nodes"].items()
            },
            "dependencies": json.loads(graph.to_json())["edges"],
        }
