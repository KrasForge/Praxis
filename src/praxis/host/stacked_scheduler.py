"""CPG-Topological Stacked-Diff Scheduler (ADR-0016 / PRAXIS-224).

Topologically orders multi-issue engineering waves along ``basanos.facts-v1`` dependency
edges using level-by-level Kahn's algorithm with deterministic tie-breaking and fail-closed
cycle detection, ensuring leaf schemas and traits verify and land before downstream callers
dispatch.
"""

from __future__ import annotations

from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass
from typing import Any

from praxis.kernel.graph import Dependency, ProcessGraph

BASANOS_FACTS_SCHEMA = "basanos.facts-v1"

# Dependency edge kinds where `source` depends on `target` (so `target` must land first).
CALLER_TO_CALLEE_KINDS: frozenset[str] = frozenset({
    "calls",
    "imports",
    "uses",
    "uses_schema",
    "implements",
    "inherits",
    "references",
    "depends_on",
})


class DependencyCycleError(ValueError):
    """Raised when ``basanos.facts-v1`` or issue dependency edges form a cycle."""

    code = "cpg_dependency_cycle"

    def __init__(self, cycle_nodes: Sequence[str]) -> None:
        self.cycle_nodes = tuple(sorted(set(cycle_nodes)))
        joined = ", ".join(self.cycle_nodes)
        super().__init__(f"{self.code}: cycle detected among issues: {joined}")


@dataclass(frozen=True)
class IssueNode:
    """An issue unit scheduled across stacked-diff waves."""

    issue_id: str
    symbols: tuple[str, ...] = ()
    files: tuple[str, ...] = ()
    priority: int = 0
    layer: str = ""

    def __post_init__(self) -> None:
        if not isinstance(self.issue_id, str) or not self.issue_id.strip():
            raise ValueError("issue_id must be a non-empty string")


@dataclass(frozen=True)
class CpgFactEdge:
    """A ``basanos.facts-v1`` dependency edge (``source`` depends on ``target``)."""

    source: str
    target: str
    kind: str = "depends_on"

    def __post_init__(self) -> None:
        if not isinstance(self.source, str) or not self.source.strip():
            raise ValueError("edge source must be a non-empty string")
        if not isinstance(self.target, str) or not self.target.strip():
            raise ValueError("edge target must be a non-empty string")
        if not isinstance(self.kind, str) or not self.kind.strip():
            raise ValueError("edge kind must be a non-empty string")


@dataclass(frozen=True)
class StackedWave:
    """A parallelizable batch of mutually independent issues at topological depth ``wave_index``."""

    wave_index: int
    issues: tuple[str, ...]


@dataclass(frozen=True)
class StackedSchedule:
    """Deterministic multi-wave schedule produced from CPG dependency facts."""

    waves: tuple[StackedWave, ...]
    flat_order: tuple[str, ...]
    edges: tuple[tuple[str, str], ...]  # (prerequisite_issue, dependent_issue)

    def wave_of(self, issue_id: str) -> int:
        for wave in self.waves:
            if issue_id in wave.issues:
                return wave.wave_index
        raise KeyError(issue_id)

    def to_process_graph(self, *, graph_id: str | None = None) -> ProcessGraph:
        deps = tuple(Dependency(prereq, dep) for prereq, dep in self.edges)
        nodes = frozenset(self.flat_order)
        if graph_id is None:
            return ProcessGraph(nodes=nodes, edges=deps)
        return ProcessGraph(nodes=nodes, edges=deps, graph_id=graph_id)

    def to_dict(self) -> dict[str, Any]:
        return {
            "waves": [{"wave_index": w.wave_index, "issues": list(w.issues)} for w in self.waves],
            "flat_order": list(self.flat_order),
            "edges": [{"prerequisite": pre, "dependent": dep} for pre, dep in self.edges],
        }


def parse_basanos_facts_edges(facts_doc: Mapping[str, Any]) -> tuple[CpgFactEdge, ...]:
    """Parse dependency edges from a ``basanos.facts-v1`` JSON/dict payload."""
    schema = facts_doc.get("schema")
    if schema is not None and schema != BASANOS_FACTS_SCHEMA:
        raise ValueError(f"unsupported facts schema: {schema!r} (expected {BASANOS_FACTS_SCHEMA!r})")

    raw_edges = facts_doc.get("edges")
    if raw_edges is None:
        raw_edges = facts_doc.get("facts")
    if not isinstance(raw_edges, list):
        raise ValueError("basanos.facts-v1 requires an 'edges' or 'facts' list")

    parsed: list[CpgFactEdge] = []
    for idx, item in enumerate(raw_edges):
        if not isinstance(item, Mapping):
            raise ValueError(f"facts edge[{idx}] must be an object")
        source = item.get("source") or item.get("caller") or item.get("from") or item.get("dependent")
        target = item.get("target") or item.get("callee") or item.get("to") or item.get("prerequisite")
        kind = item.get("kind") or item.get("relation") or "depends_on"
        if not isinstance(source, str) or not isinstance(target, str) or not isinstance(kind, str):
            raise ValueError(f"facts edge[{idx}] missing valid source/target/kind")
        parsed.append(CpgFactEdge(source=source.strip(), target=target.strip(), kind=kind.strip().lower()))
    return tuple(parsed)


class StackedDiffScheduler:
    """Orders multi-issue engineering waves along ``basanos.facts-v1`` CPG edges."""

    def schedule(
        self,
        issues: Sequence[IssueNode | str],
        *,
        facts: Mapping[str, Any] | Sequence[CpgFactEdge] = (),
        prerequisite_edges: Iterable[tuple[str, str]] = (),
    ) -> StackedSchedule:
        """Compute deterministic stacked-diff waves via Kahn's algorithm.

        Parameters
        ----------
        issues:
            Issue nodes (or bare issue IDs) to schedule.
        facts:
            Either a ``basanos.facts-v1`` mapping or sequence of :class:`CpgFactEdge`
            where ``edge.source`` calls/imports/uses ``edge.target`` (so the issue owning
            ``edge.target`` is scheduled in an earlier wave than the issue owning ``edge.source``).
        prerequisite_edges:
            Optional direct ``(prerequisite_issue_id, dependent_issue_id)`` edges.
        """
        node_map: dict[str, IssueNode] = {}
        entity_to_issues: dict[str, set[str]] = {}

        for raw in issues:
            node = IssueNode(raw) if isinstance(raw, str) else raw
            if node.issue_id in node_map:
                raise ValueError(f"duplicate issue_id: {node.issue_id!r}")
            node_map[node.issue_id] = node
            entity_to_issues.setdefault(node.issue_id, set()).add(node.issue_id)
            for sym in node.symbols:
                entity_to_issues.setdefault(sym, set()).add(node.issue_id)
            for filepath in node.files:
                entity_to_issues.setdefault(filepath, set()).add(node.issue_id)

        if not node_map:
            return StackedSchedule(waves=(), flat_order=(), edges=())

        fact_edges: tuple[CpgFactEdge, ...] = (
            parse_basanos_facts_edges(facts) if isinstance(facts, Mapping) else tuple(facts)
        )

        # Normalized directed issue edges: (prerequisite_issue, dependent_issue)
        issue_edges: set[tuple[str, str]] = set()
        for prereq, dep in prerequisite_edges:
            if prereq not in node_map or dep not in node_map:
                raise ValueError(f"prerequisite edge references unknown issue: ({prereq!r}, {dep!r})")
            if prereq == dep:
                raise DependencyCycleError([prereq])
            issue_edges.add((prereq, dep))

        for edge in fact_edges:
            src_issues = entity_to_issues.get(edge.source, set())
            dst_issues = entity_to_issues.get(edge.target, set())
            if not src_issues or not dst_issues:
                continue
            if edge.kind == "provides_to":
                # Reverse direction: source provides to target => source lands before target.
                pairs = [(s, t) for s in src_issues for t in dst_issues if s != t]
            else:
                # Caller/dependent -> callee/prerequisite => target lands before source.
                pairs = [(t, s) for s in src_issues for t in dst_issues if s != t]
            for prereq, dep in pairs:
                issue_edges.add((prereq, dep))

        in_degree: dict[str, int] = {iid: 0 for iid in node_map}
        dependents: dict[str, list[str]] = {iid: [] for iid in node_map}
        for prereq, dep in sorted(issue_edges):
            in_degree[dep] += 1
            dependents[prereq].append(dep)

        def _sort_key(issue_id: str) -> tuple[int, str]:
            return (node_map[issue_id].priority, issue_id)

        ready = sorted((iid for iid, deg in in_degree.items() if deg == 0), key=_sort_key)
        waves: list[StackedWave] = []
        flat_order: list[str] = []
        wave_idx = 0

        while ready:
            current_wave = tuple(ready)
            waves.append(StackedWave(wave_index=wave_idx, issues=current_wave))
            flat_order.extend(current_wave)
            wave_idx += 1

            next_ready: list[str] = []
            for iid in current_wave:
                for nxt in dependents[iid]:
                    in_degree[nxt] -= 1
                    if in_degree[nxt] == 0:
                        next_ready.append(nxt)
            ready = sorted(next_ready, key=_sort_key)

        if len(flat_order) != len(node_map):
            remaining = [iid for iid, deg in in_degree.items() if deg > 0]
            raise DependencyCycleError(remaining)

        return StackedSchedule(
            waves=tuple(waves),
            flat_order=tuple(flat_order),
            edges=tuple(sorted(issue_edges)),
        )


__all__ = [
    "BASANOS_FACTS_SCHEMA",
    "CALLER_TO_CALLEE_KINDS",
    "CpgFactEdge",
    "DependencyCycleError",
    "IssueNode",
    "StackedDiffScheduler",
    "StackedSchedule",
    "StackedWave",
    "parse_basanos_facts_edges",
]
