"""The document ``praxis.process-graph`` version 2: closed, and refused with a stable code."""

from dataclasses import dataclass
import json
import re
from typing import Any

from praxis._shared import is_rel_posix
from praxis.kernel.contracts import Contract
from praxis.kernel.grants import AuthorityGrant, GrantError
from praxis.kernel.graph import Dependency, DependencyFailure, ProcessGraph, Requirement
from praxis.kernel.plan import _NODE_KEY_RE as NODE_ID
from praxis.kernel.spec import ProcessSpec, SpecError

SCHEMA = "praxis.process-graph"
VERSION = 2
MAX_NODES = 256
TOP = frozenset({"schema", "schema_version", "nodes", "dependencies"})
NODE = frozenset({"node_id", "spec", "authority", "delegated_by", "receives", "when", "hold"})
RECEIVE = frozenset({"from", "path", "as"})
WHEN = frozenset({"from", "path", "field", "equals"})
DELAY = frozenset({"delay_seconds"})
APPROVAL = frozenset({"approval"})
GATE = frozenset({"prompt", "approvers", "expires_seconds"})
MAX_RECEIVES = 32
MAX_HOLD_SECONDS = 366 * 24 * 3600
MAX_PROMPT = 2000
FIELD = re.compile(r"[A-Za-z0-9_-]{1,64}(\.[A-Za-z0-9_-]{1,64}){0,7}")
APPROVER = re.compile(r"[a-z0-9][a-z0-9._-]{0,63}(/([A-Za-z0-9][A-Za-z0-9._@+-]{0,127}|\*))?")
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
    receives: tuple[dict[str, str], ...] = ()  # files of finished nodes that lie in this workspace at the start
    when: dict[str, Any] | None = None  # a value in the output of a finished node; otherwise the node is skipped
    hold: dict[str, Any] | None = None  # time to pass, or a person to agree, before the node starts

    @property
    def rules(self) -> dict[str, Any]:
        found = {"receives": list(self.receives), "when": self.when, "hold": self.hold}
        return {name: value for name, value in found.items() if value}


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


def _output(entry: dict[str, Any], path: str) -> None:
    if not isinstance(entry["from"], str) or not isinstance(entry["path"], str) or not is_rel_posix(entry["path"]):
        raise GraphDocumentError("invalid_output_reference", path)


def _receives(raw: Any, path: str) -> tuple[dict[str, str], ...]:
    if not isinstance(raw, list) or len(raw) > MAX_RECEIVES:
        raise GraphDocumentError("invalid_output_reference", path)
    entries = []
    for i, item in enumerate(raw):
        entry = {"as": None, **_closed(item, f"{path}[{i}]", RECEIVE, frozenset({"from", "path"}))}
        _output(entry, f"{path}[{i}]")
        entry["as"] = entry["path"] if entry["as"] is None else entry["as"]
        if not isinstance(entry["as"], str) or not is_rel_posix(entry["as"]) or entry["as"].split("/")[0] == ".praxis":
            raise GraphDocumentError("invalid_output_reference", f"{path}[{i}].as")
        entries.append(entry)
    targets = [entry["as"] for entry in entries]
    if len(set(targets)) != len(targets) or any(a != b and b.startswith(a + "/") for a in targets for b in targets):
        raise GraphDocumentError("invalid_output_reference", path)
    return tuple(entries)


def _when(raw: Any, path: str) -> dict[str, Any]:
    entry = _closed(raw, path, WHEN, WHEN)
    _output(entry, path)
    if not isinstance(entry["field"], str) or FIELD.fullmatch(entry["field"]) is None:
        raise GraphDocumentError("invalid_condition", f"{path}.field")
    if not isinstance(entry["equals"], (str, int, bool)):
        raise GraphDocumentError("invalid_condition", f"{path}.equals")
    return entry


def _seconds(value: Any, path: str) -> int:
    if type(value) is not int or not 1 <= value <= MAX_HOLD_SECONDS:
        raise GraphDocumentError("invalid_hold", path)
    return value


def _hold(raw: Any, path: str) -> dict[str, Any]:
    if isinstance(raw, dict) and "delay_seconds" in raw:
        entry = _closed(raw, path, DELAY, DELAY)
        return {"delay_seconds": _seconds(entry["delay_seconds"], f"{path}.delay_seconds")}
    entry = _closed(raw, path, APPROVAL, APPROVAL)
    path = f"{path}.approval"
    gate = _closed(entry["approval"], path, GATE, frozenset({"prompt"}))
    prompt, approvers = gate["prompt"], gate.get("approvers", [])
    if not isinstance(prompt, str) or not prompt.strip() or "\x00" in prompt or len(prompt) > MAX_PROMPT:
        raise GraphDocumentError("invalid_hold", f"{path}.prompt")
    if not isinstance(approvers, list) or any(not isinstance(a, str) or APPROVER.fullmatch(a) is None for a in approvers):
        raise GraphDocumentError("invalid_hold", f"{path}.approvers")
    result: dict[str, Any] = {"prompt": prompt, "approvers": approvers}
    if "expires_seconds" in gate:
        result["expires_seconds"] = _seconds(gate["expires_seconds"], f"{path}.expires_seconds")
    return {"approval": result}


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
    return GraphNode(
        node_id, spec, authority, delegated_by,
        _receives(entry.get("receives", []), f"{path}.receives"),
        None if entry.get("when") is None else _when(entry["when"], f"{path}.when"),
        None if entry.get("hold") is None else _hold(entry["hold"], f"{path}.hold"),
    )


def _check_references(nodes: tuple[GraphNode, ...], dependencies: tuple[Dependency, ...]) -> None:
    """A node reads only what a direct prerequisite had to deliver."""
    direct = {(d.prerequisite, d.dependent) for d in dependencies}
    promised = {n.node_id: Contract.from_json(json.dumps(n.spec.contract)).required_outputs for n in nodes}
    for i, node in enumerate(nodes):
        found = [(f"nodes[{i}].receives[{j}]", entry) for j, entry in enumerate(node.receives)]
        for path, entry in [*found, *([] if node.when is None else [(f"nodes[{i}].when", node.when)])]:
            if (entry["from"], node.node_id) not in direct:
                raise GraphDocumentError("dependency_required", f"{path}.from")
            if entry["path"] not in promised[entry["from"]]:
                raise GraphDocumentError("output_not_promised", f"{path}.path")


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
    _check_references(nodes, dependencies)
    return GraphDocument(nodes, dependencies)
