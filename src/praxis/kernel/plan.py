from collections.abc import Collection
from dataclasses import dataclass
import json
import re
from typing import Any

from praxis._shared import dump_json
from praxis.kernel.capabilities import ACTIONS, Resource, normalize_scope, scope_contains
from praxis.kernel.graph import Dependency, DependencyFailure, ProcessGraph, Requirement
from praxis.kernel.parsing import load_object
from praxis.kernel.spec import ProcessSpec, SpecError

SCHEMA = "praxis.plan"
PLAN_FILE = "plan.json"
_MAX_PLAN_NODES = 256
_NODE_KEY_RE = re.compile(r"[a-z0-9][a-z0-9_-]{0,63}")
_REQUESTABLE_RESOURCES = frozenset({Resource.FILESYSTEM, Resource.NETWORK, Resource.SECRET, Resource.EFFECT})

_TOP_ALLOWED = frozenset({"schema", "schema_version", "nodes", "dependencies", "requested_grants"})
_TOP_REQUIRED = frozenset({"schema", "schema_version", "nodes"})
_NODE_FIELDS = frozenset({"key", "spec"})
_DEP_ALLOWED = frozenset({"prerequisite", "dependent", "requirement", "on_failure"})
_DEP_REQUIRED = frozenset({"prerequisite", "dependent"})
_GRANT_FIELDS = frozenset({"node", "resource", "actions", "scope"})


class PlanError(ValueError):
    code = "invalid_plan"

    def __init__(self, field: str, reason: str):
        self.field = field
        self.reason = reason
        super().__init__(f"{self.code}: {field}: {reason}")


@dataclass(frozen=True)
class GrantRequest:
    node: str
    resource: Resource
    actions: frozenset[str]
    scope: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "node": self.node,
            "resource": self.resource.value,
            "actions": sorted(self.actions),
            "scope": self.scope,
        }

    def permitted_by(self, allowlist: Collection[tuple[Resource, frozenset[str], str]]) -> bool:
        for res, allowed_actions, allowed_scope in allowlist:
            if res == self.resource and self.actions <= allowed_actions and scope_contains(res, allowed_scope, self.scope):
                return True
        return False


def _export_spec(spec: ProcessSpec) -> dict[str, Any]:
    encoded: dict[str, Any] = json.loads(spec.to_json())
    encoded.pop("capabilities", None)
    return encoded


@dataclass(frozen=True)
class Plan:
    nodes: tuple[tuple[str, ProcessSpec], ...]
    dependencies: tuple[Dependency, ...] = ()
    requested_grants: tuple[GrantRequest, ...] = ()
    schema_version: int = 1

    def __post_init__(self) -> None:
        if type(self.schema_version) is not int or self.schema_version != 1:
            raise PlanError("schema_version", "unsupported_version")

    @property
    def keys(self) -> frozenset[str]:
        return frozenset(name for name, _ in self.nodes)

    def graph(self) -> ProcessGraph:
        return ProcessGraph(self.keys, self.dependencies)

    def to_dict(self) -> dict[str, Any]:
        return {
            "schema": SCHEMA,
            "schema_version": self.schema_version,
            "nodes": [{"key": name, "spec": _export_spec(spec)} for name, spec in self.nodes],
            "dependencies": [
                {
                    "prerequisite": dep.prerequisite,
                    "dependent": dep.dependent,
                    "requirement": dep.requirement.value,
                    "on_failure": dep.on_failure.value,
                }
                for dep in self.dependencies
            ],
            "requested_grants": [req.to_dict() for req in self.requested_grants],
        }

    def to_json(self) -> str:
        return dump_json(self.to_dict())

    @classmethod
    def from_json(cls, raw: str) -> "Plan":
        return parse_plan(raw)


def _require_closed_object(
    path: str,
    value: Any,
    *,
    allowed: frozenset[str],
    required: frozenset[str],
) -> dict[str, Any]:
    if not isinstance(value, dict):
        raise PlanError(path, "expected_object")
    keys = value.keys()
    if keys - allowed:
        raise PlanError(path, "unknown_field")
    if required - keys:
        raise PlanError(path, "missing_field")
    return value


def _parse_nodes(raw_nodes: Any) -> tuple[tuple[str, ProcessSpec], ...]:
    if not isinstance(raw_nodes, list) or not (1 <= len(raw_nodes) <= _MAX_PLAN_NODES):
        raise PlanError("nodes", f"expected 1..{_MAX_PLAN_NODES} nodes")
    entries: list[tuple[str, ProcessSpec]] = []
    for idx, raw_entry in enumerate(raw_nodes):
        path = f"nodes[{idx}]"
        entry = _require_closed_object(path, raw_entry, allowed=_NODE_FIELDS, required=_NODE_FIELDS)
        node_key = entry["key"]
        if not isinstance(node_key, str) or _NODE_KEY_RE.fullmatch(node_key) is None:
            raise PlanError(f"{path}.key", "expected_lowercase_key")
        raw_spec = entry["spec"]
        if not isinstance(raw_spec, dict):
            raise PlanError(f"{path}.spec", "expected_object")
        if raw_spec.get("capabilities", []) != []:
            raise PlanError(f"{path}.spec.capabilities", "authority_in_spec")
        try:
            spec = ProcessSpec.from_json(json.dumps(raw_spec))
        except SpecError as err:
            raise PlanError(f"{path}.spec", f"{err.field}: {err.reason}") from None
        entries.append((node_key, spec))
    if len({key for key, _ in entries}) != len(entries):
        raise PlanError("nodes", "duplicate_key")
    return tuple(entries)


def _parse_dependencies(raw_deps: Any) -> tuple[Dependency, ...]:
    if not isinstance(raw_deps, list):
        raise PlanError("dependencies", "expected_array")
    parsed: list[Dependency] = []
    for idx, raw_dep in enumerate(raw_deps):
        path = f"dependencies[{idx}]"
        entry = _require_closed_object(path, raw_dep, allowed=_DEP_ALLOWED, required=_DEP_REQUIRED)
        try:
            req = Requirement(entry.get("requirement", Requirement.SUCCESS.value))
            policy = DependencyFailure(entry.get("on_failure", DependencyFailure.BLOCK.value))
            parsed.append(Dependency(entry["prerequisite"], entry["dependent"], req, policy))
        except (ValueError, TypeError):
            raise PlanError(path, "invalid_dependency") from None
    return tuple(parsed)


def _parse_grants(raw_grants: Any, known_nodes: frozenset[str]) -> tuple[GrantRequest, ...]:
    if not isinstance(raw_grants, list):
        raise PlanError("requested_grants", "expected_array")
    parsed: list[GrantRequest] = []
    for idx, raw_grant in enumerate(raw_grants):
        path = f"requested_grants[{idx}]"
        entry = _require_closed_object(path, raw_grant, allowed=_GRANT_FIELDS, required=_GRANT_FIELDS)
        try:
            resource = Resource(entry["resource"])
            raw_actions = entry["actions"]
            if resource not in _REQUESTABLE_RESOURCES or not isinstance(raw_actions, list) or not raw_actions:
                raise ValueError("invalid grant")
            action_set = frozenset(raw_actions)
            if len(action_set) != len(raw_actions) or not action_set <= ACTIONS[resource]:
                raise ValueError("invalid grant actions")
            normalized_scope = normalize_scope(resource, entry["scope"])
        except (ValueError, TypeError, OSError, UnicodeError, RuntimeError):
            raise PlanError(path, "invalid_grant_request") from None
        target_node = entry["node"]
        if not isinstance(target_node, str) or target_node not in known_nodes:
            raise PlanError(f"{path}.node", "unknown_node")
        parsed.append(GrantRequest(target_node, resource, action_set, normalized_scope))
    return tuple(parsed)


def parse_plan(raw: str) -> Plan:
    try:
        doc = load_object(raw)
    except ValueError:
        raise PlanError("plan", "invalid_json") from None
    _require_closed_object("plan", doc, allowed=_TOP_ALLOWED, required=_TOP_REQUIRED)
    if doc["schema"] != SCHEMA:
        raise PlanError("schema", "unknown_schema")
    if type(doc["schema_version"]) is not int or doc["schema_version"] != 1:
        raise PlanError("schema_version", "unsupported_version")
    nodes = _parse_nodes(doc["nodes"])
    dependencies = _parse_dependencies(doc.get("dependencies", []))
    grants = _parse_grants(doc.get("requested_grants", []), frozenset(name for name, _ in nodes))
    plan = Plan(nodes, dependencies, grants)
    try:
        plan.graph()
    except ValueError as err:
        reason = "dependency_cycle" if "cycle" in str(err) else "invalid_graph"
        raise PlanError("dependencies", reason) from None
    return plan
