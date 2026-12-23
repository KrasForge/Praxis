"""The document ``praxis.process-graph`` version 2: closed, and refused with a stable code."""

from dataclasses import dataclass
import json
from typing import Any

from praxis.kernel.contracts import Contract
from praxis.kernel.grants import AuthorityGrant, GrantError
from praxis.kernel.graph import Dependency, DependencyFailure, ProcessGraph, Requirement
from praxis.kernel.plan import _NODE_KEY_RE as NODE_ID
from praxis.kernel.spec import ProcessSpec, SpecError

SCHEMA = "praxis.process-graph"
VERSION = 2
MAX_NODES = 256
TOP = frozenset({"schema", "schema_version", "nodes", "dependencies"})
NODE = frozenset({"node_id", "spec", "authority", "delegated_by"})
DEPENDENCY = frozenset({"prerequisite", "dependent", "requirement", "on_failure"})


class GraphDocumentError(ValueError):
    def __init__(self, code: str, path: str):
        self.code, self.path = code, path
        super().__init__(f"{code}: {path}")


@dataclass(frozen=True)
class GraphNode:
    node_id: str
    spec: ProcessSpec
    authority: AuthorityGrant
    delegated_by: str | None = None


@dataclass(frozen=True)
class GraphDocument:
    nodes: tuple[GraphNode, ...]
    dependencies: tuple[Dependency, ...] = ()

    def grants(self, ceiling: AuthorityGrant) -> dict[str, AuthorityGrant]:
        """The grant of every node: below the host's ceiling, and below the node that delegated it."""
        by_id = {node.node_id: node for node in self.nodes}
        done: dict[str, AuthorityGrant] = {}
        for node in self.nodes:
            chain: list[GraphNode] = []
            current: GraphNode | None = node
            while current is not None and current.node_id not in done:
                if current in chain:
                    raise GraphDocumentError("delegation_cycle", f"nodes.{node.node_id}.delegated_by")
                chain.append(current)
                current = None if current.delegated_by is None else by_id[current.delegated_by]
            for entry in reversed(chain):
                above = ceiling if entry.delegated_by is None else done[entry.delegated_by]
                try:
                    done[entry.node_id] = above.delegate(entry.authority)
                except GrantError as exc:
                    raise GraphDocumentError(exc.code, f"nodes.{entry.node_id}.authority.{exc.field}") from None
        return done


def _closed(value: Any, path: str, allowed: frozenset[str], required: frozenset[str]) -> dict[str, Any]:
    if not isinstance(value, dict):
        raise GraphDocumentError("expected_object", path)
    if set(value) - allowed:
        raise GraphDocumentError("unknown_field", f"{path}.{min(map(str, set(value) - allowed))}")
    if required - set(value):
        raise GraphDocumentError("missing_field", f"{path}.{min(required - set(value))}")
    return value


def _node(raw: Any, path: str) -> GraphNode:
    entry = _closed(raw, path, NODE, frozenset({"node_id", "spec", "authority"}))
    node_id, delegated_by = entry["node_id"], entry.get("delegated_by")
    if not isinstance(node_id, str) or NODE_ID.fullmatch(node_id) is None:
        raise GraphDocumentError("invalid_node_id", f"{path}.node_id")
    if delegated_by is not None and not isinstance(delegated_by, str):
        raise GraphDocumentError("unknown_node", f"{path}.delegated_by")
    if not isinstance(entry["spec"], dict):
        raise GraphDocumentError("expected_object", f"{path}.spec")
    if entry["spec"].get("capabilities", []) != []:
        raise GraphDocumentError("authority_in_spec", f"{path}.spec.capabilities")
    try:
        spec = ProcessSpec.from_json(json.dumps(entry["spec"], allow_nan=False))
    except SpecError as exc:
        raise GraphDocumentError("invalid_spec", f"{path}.spec.{exc.field}") from None
    except (ValueError, TypeError, RecursionError):
        raise GraphDocumentError("invalid_spec", f"{path}.spec") from None
    if not Contract.from_json(json.dumps(spec.contract)).decides:
        raise GraphDocumentError("contract_required", f"{path}.spec.contract")
    try:
        authority = AuthorityGrant.from_dict(entry["authority"])
    except GrantError as exc:
        raise GraphDocumentError(exc.code, f"{path}.authority.{exc.field}") from None
    return GraphNode(node_id, spec, authority, delegated_by)


def _dependency(raw: Any, path: str) -> Dependency:
    entry = _closed(raw, path, DEPENDENCY, frozenset({"prerequisite", "dependent"}))
    try:
        return Dependency(
            entry["prerequisite"], entry["dependent"],
            Requirement(entry.get("requirement", Requirement.SUCCESS.value)),
            DependencyFailure(entry.get("on_failure", DependencyFailure.BLOCK.value)),
        )
    except (ValueError, TypeError):
        raise GraphDocumentError("invalid_dependency", path) from None


def parse_graph(raw: Any) -> GraphDocument:
    doc = _closed(raw, "graph", TOP, frozenset({"schema", "schema_version", "nodes"}))
    if doc["schema"] != SCHEMA:
        raise GraphDocumentError("unknown_schema", "graph.schema")
    if type(doc["schema_version"]) is not int or doc["schema_version"] != VERSION:
        raise GraphDocumentError("unsupported_version", "graph.schema_version")
    if not isinstance(doc["nodes"], list) or not 1 <= len(doc["nodes"]) <= MAX_NODES:
        raise GraphDocumentError("invalid_nodes", "graph.nodes")
    nodes = tuple(_node(entry, f"nodes[{i}]") for i, entry in enumerate(doc["nodes"]))
    known = {node.node_id for node in nodes}
    if len(known) != len(nodes):
        raise GraphDocumentError("duplicate_node", "graph.nodes")
    for i, node in enumerate(nodes):
        if node.delegated_by is not None and node.delegated_by not in known:
            raise GraphDocumentError("unknown_node", f"nodes[{i}].delegated_by")
    edges = doc.get("dependencies", [])
    if not isinstance(edges, list):
        raise GraphDocumentError("invalid_dependency", "graph.dependencies")
    dependencies = tuple(_dependency(entry, f"dependencies[{i}]") for i, entry in enumerate(edges))
    for i, dep in enumerate(dependencies):
        if dep.prerequisite not in known or dep.dependent not in known:
            raise GraphDocumentError("unknown_node", f"dependencies[{i}]")
    try:
        ProcessGraph(frozenset(known), dependencies)
    except ValueError as exc:
        code = "dependency_cycle" if "cycle" in str(exc) else "invalid_dependency"
        raise GraphDocumentError(code, "graph.dependencies") from None
    return GraphDocument(nodes, dependencies)
