from collections.abc import Mapping
from dataclasses import asdict, dataclass, field
from enum import Enum
import heapq
import json
from typing import Any

from praxis._shared import dump_json, ensure_int, ensure_v1, fresh_uuid
from praxis.kernel.lifecycle import TERMINAL, State


class Requirement(str, Enum):
    SUCCESS = "success"
    TERMINAL = "terminal"


class DependencyFailure(str, Enum):
    BLOCK = "block"
    FAIL = "fail"
    CONTINUE = "continue"


def _nonempty_str(val: Any) -> bool:
    return isinstance(val, str) and bool(val)


@dataclass(frozen=True)
class Dependency:
    prerequisite: str
    dependent: str
    requirement: Requirement = Requirement.SUCCESS
    on_failure: DependencyFailure = DependencyFailure.BLOCK

    def __post_init__(self) -> None:
        if not (_nonempty_str(self.prerequisite) and _nonempty_str(self.dependent)):
            raise ValueError("dependency identities required")
        if self.prerequisite == self.dependent:
            raise ValueError("self dependency")
        if not isinstance(self.requirement, Requirement) or not isinstance(self.on_failure, DependencyFailure):
            raise ValueError("invalid dependency policy")


@dataclass(frozen=True)
class Resolution:
    state: str
    prerequisites: tuple[str, ...]


def _parse_dependency(raw: Any) -> Dependency:
    if not isinstance(raw, dict):
        raise ValueError("edge must be an object")
    parsed = dict(raw)
    parsed["requirement"] = Requirement(parsed.get("requirement", Requirement.SUCCESS.value))
    parsed["on_failure"] = DependencyFailure(parsed.get("on_failure", DependencyFailure.BLOCK.value))
    return Dependency(**parsed)


@dataclass(frozen=True)
class ProcessGraph:
    nodes: frozenset[str]
    edges: tuple[Dependency, ...] = ()
    graph_id: str = field(default_factory=fresh_uuid)
    version: int = 0
    schema_version: int = 1

    def __post_init__(self) -> None:
        if not isinstance(self.nodes, frozenset) or not all(_nonempty_str(nid) for nid in self.nodes):
            raise ValueError("invalid graph nodes")
        if not isinstance(self.edges, tuple) or not all(isinstance(dep, Dependency) for dep in self.edges):
            raise ValueError("invalid graph edges")
        seen_pairs: set[tuple[str, str]] = set()
        for dep in self.edges:
            if dep.prerequisite not in self.nodes or dep.dependent not in self.nodes:
                raise ValueError("missing dependency node")
            pair = (dep.prerequisite, dep.dependent)
            if pair in seen_pairs:
                raise ValueError("duplicate dependency edge")
            seen_pairs.add(pair)
        ensure_int(self.version, "invalid graph version", minimum=0)
        ensure_v1(self.schema_version, "invalid graph version")
        if not _nonempty_str(self.graph_id):
            raise ValueError("graph identity required")
        self.topological()

    def topological(self) -> tuple[str, ...]:
        in_degree = {nid: 0 for nid in self.nodes}
        dependents: dict[str, list[str]] = {nid: [] for nid in self.nodes}
        for dep in self.edges:
            in_degree[dep.dependent] += 1
            dependents[dep.prerequisite].append(dep.dependent)
        heap = [nid for nid, deg in in_degree.items() if deg == 0]
        heapq.heapify(heap)
        ordered: list[str] = []
        while heap:
            current = heapq.heappop(heap)
            ordered.append(current)
            for nxt in dependents[current]:
                in_degree[nxt] -= 1
                if in_degree[nxt] == 0:
                    heapq.heappush(heap, nxt)
        if len(ordered) != len(self.nodes):
            raise ValueError("dependency_cycle")
        return tuple(ordered)

    def resolve(self, node: str, states: Mapping[str, State]) -> "Resolution":
        if node not in self.nodes or not self.nodes <= states.keys():
            raise ValueError("missing or invalid graph state")
        if not all(isinstance(states[nid], State) for nid in self.nodes):
            raise ValueError("missing or invalid graph state")
        node_state = states[node]
        if node_state in TERMINAL:
            return Resolution("finished", ())
        if node_state is not State.PENDING:
            return Resolution("active", ())

        failed_deps: list[str] = []
        blocking_deps: list[str] = []
        for dep in self.edges:
            if dep.dependent != node:
                continue
            prereq_state = states[dep.prerequisite]
            if prereq_state not in TERMINAL:
                blocking_deps.append(dep.prerequisite)
            elif dep.requirement is Requirement.SUCCESS and prereq_state is not State.COMPLETED:
                if dep.on_failure is DependencyFailure.FAIL:
                    failed_deps.append(dep.prerequisite)
                elif dep.on_failure is DependencyFailure.BLOCK:
                    blocking_deps.append(dep.prerequisite)

        if failed_deps:
            return Resolution("failed", tuple(sorted(failed_deps)))
        if blocking_deps:
            return Resolution("blocked", tuple(sorted(blocking_deps)))
        return Resolution("runnable", ())

    def to_json(self) -> str:
        payload = asdict(self)
        payload["nodes"] = sorted(self.nodes)
        return dump_json(payload)

    @classmethod
    def from_json(cls, raw: str) -> "ProcessGraph":
        try:
            doc = json.loads(raw)
            if not isinstance(doc, dict):
                raise ValueError("graph must be an object")
            raw_nodes = doc["nodes"]
            if not isinstance(raw_nodes, list) or len(set(raw_nodes)) != len(raw_nodes):
                raise ValueError("invalid nodes")
            raw_edges = doc.get("edges", [])
            if not isinstance(raw_edges, list):
                raise ValueError("invalid edges")
            doc["nodes"] = frozenset(raw_nodes)
            doc["edges"] = tuple(_parse_dependency(item) for item in raw_edges)
            return cls(**doc)
        except (TypeError, ValueError, KeyError, AttributeError) as exc:
            raise ValueError("invalid process graph") from exc
