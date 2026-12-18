from dataclasses import replace
import sqlite3

from praxis.kernel.events import Event
from praxis.kernel.graph import Dependency, ProcessGraph
from praxis.storage.protocol import StoreConflict, StoreError
from praxis.storage.sqlite import SQLiteStore


class GraphStore:
    def __init__(self, store: SQLiteStore):
        self.store = store
        with store._transaction() as conn:
            conn.execute(
                "CREATE TABLE IF NOT EXISTS graphs "
                "(id TEXT PRIMARY KEY, owner_id TEXT NOT NULL REFERENCES processes(id), version INTEGER NOT NULL, body TEXT NOT NULL)"
            )

    def _record_mutation(self, conn: sqlite3.Connection, graph: ProcessGraph, owner_id: str, operation: str) -> None:
        row = conn.execute("SELECT parent_id FROM processes WHERE id = ?", (owner_id,)).fetchone()
        ev = Event(
            owner_id, "graph.mutated",
            {"graph_id": graph.graph_id, "version": graph.version, "operation": operation, "graph": graph.to_json()},
            parent_id=None if row is None else row[0],
            event_id=f"graph:{graph.graph_id}:{graph.version}",
        )
        conn.execute("INSERT INTO events (event_id, process_id, body) VALUES (?, ?, ?)", (ev.event_id, owner_id, ev.to_json()))

    def create(self, graph: ProcessGraph, owner_id: str) -> None:
        if graph.version != 0:
            raise StoreError("initial_graph_version_must_be_zero")
        with self.store._transaction() as conn:
            conn.execute("BEGIN IMMEDIATE")
            existing = {pid for (pid,) in conn.execute("SELECT id FROM processes")}
            if owner_id not in existing or not graph.nodes <= existing:
                raise StoreError("missing_graph_process")
            conn.execute("INSERT INTO graphs (id, owner_id, version, body) VALUES (?, ?, ?, ?)", (graph.graph_id, owner_id, 0, graph.to_json()))
            self._record_mutation(conn, graph, owner_id, "created")

    def load(self, graph_id: str) -> ProcessGraph:
        with self.store._transaction() as conn:
            row = conn.execute("SELECT body FROM graphs WHERE id = ?", (graph_id,)).fetchone()
            if row is None:
                raise StoreError("graph_not_found")
            return ProcessGraph.from_json(row[0])

    def mutate(
        self, graph_id: str, expected_version: int, operation: str, *, node: str | None = None, edge: Dependency | None = None
    ) -> ProcessGraph:
        with self.store._transaction() as conn:
            conn.execute("BEGIN IMMEDIATE")
            row = conn.execute("SELECT owner_id, version, body FROM graphs WHERE id = ?", (graph_id,)).fetchone()
            if row is None:
                raise StoreError("graph_not_found")
            owner_id, stored_version, raw = row
            if type(expected_version) is not int or stored_version != expected_version:
                raise StoreConflict("stale_graph_version")
            current = ProcessGraph.from_json(raw)
            nodes, edges = set(current.nodes), list(current.edges)
            if operation == "add_node" and node is not None and edge is None:
                if node in nodes or conn.execute("SELECT 1 FROM processes WHERE id = ?", (node,)).fetchone() is None:
                    raise StoreError("invalid_new_graph_node")
                nodes.add(node)
            elif operation == "remove_node" and node is not None and edge is None:
                if node not in nodes:
                    raise StoreError("missing_graph_node")
                nodes.remove(node)
                edges = [d for d in edges if d.prerequisite != node and d.dependent != node]
            elif operation == "add_edge" and edge is not None and node is None:
                edges.append(edge)
            elif operation == "remove_edge" and edge is not None and node is None:
                if edge not in edges:
                    raise StoreError("missing_graph_edge")
                edges.remove(edge)
            else:
                raise StoreError("invalid_graph_mutation")
            nxt = replace(current, nodes=frozenset(nodes), edges=tuple(edges), version=current.version + 1)
            conn.execute("UPDATE graphs SET version = ?, body = ? WHERE id = ?", (nxt.version, nxt.to_json(), graph_id))
            self._record_mutation(conn, nxt, owner_id, operation)
            return nxt
