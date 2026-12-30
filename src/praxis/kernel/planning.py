import asyncio
from collections.abc import Callable, Collection
import json
from typing import Any

from praxis._shared import sha256_hex
from praxis.kernel.contracts import Contract
from praxis.kernel.events import Event
from praxis.kernel.graph import Dependency, ProcessGraph
from praxis.kernel.lifecycle import State
from praxis.kernel.plan import PLAN_FILE, Plan, PlanError, parse_plan
from praxis.kernel.runtime import Kernel
from praxis.storage.graphs import GraphStore
from praxis.validators.plan import AllowedGrant
from praxis.workspaces.protocol import WorkspaceError

_PLAN_VALIDATOR = "plan"


class PlanningError(ValueError):
    def __init__(self, status: int, code: str):
        self.status = status
        self.code = code
        super().__init__(code)


def _contract_requires_plan_check(contract_obj: dict[str, Any]) -> bool:
    contract = Contract.from_json(json.dumps(contract_obj))
    if PLAN_FILE not in contract.required_outputs:
        return False
    return any(chk.validator == _PLAN_VALIDATOR and chk.required for chk in (*contract.invariants, *contract.validators))


def _load_plan_from_snapshot(kernel: Kernel, process_id: str, snapshot_id: str) -> Plan:
    snapshot = kernel.workspaces.load_snapshot(process_id, snapshot_id)
    digest = next((h for rel_path, h in snapshot.files if rel_path == PLAN_FILE), None)
    if digest is None:
        raise KeyError(PLAN_FILE)
    blob = (kernel.workspaces.root / "blobs" / digest).read_bytes()
    if sha256_hex(blob) != digest:
        raise WorkspaceError("corrupt plan blob")
    _, body = blob.split(b"\n", 1)
    return parse_plan(body.decode())


class PlanMaterializer:
    record_event = "plan.materialized"

    def __init__(
        self,
        kernel: Kernel,
        graphs: GraphStore,
        allowlist: Callable[[], Collection[AllowedGrant]],
        start: "Callable[[str], asyncio.Future[Any]] | None" = None,
    ):
        self.kernel = kernel
        self.graphs = graphs
        self.allowlist = allowlist
        # Hosts inject their start_process so plan nodes reach remote placement too.
        self.start: Callable[[str], asyncio.Future[Any]] = self._start_local if start is None else start
        self.launched: dict[str, asyncio.Future[Any]] = {}
        self.background: set[asyncio.Task[None]] = set()

    def _start_local(self, process_id: str) -> "asyncio.Future[Any]":
        self.kernel.start(process_id)
        return self.kernel.tasks[process_id]

    def verified_plan(self, process_id: str) -> Plan:
        process = self.kernel.processes.get(process_id)
        if process is None:
            raise PlanningError(404, "process_not_found")
        report = self.kernel.verification.get(process_id)
        if process.state is not State.COMPLETED or report is None or report.approved is not True:
            raise PlanningError(409, "plan_not_verified")
        if not _contract_requires_plan_check(process.spec.contract):
            raise PlanningError(409, "plan_not_validated")
        try:
            return _load_plan_from_snapshot(self.kernel, process_id, report.snapshot_id)
        except (WorkspaceError, KeyError, OSError, UnicodeError, PlanError, ValueError):
            raise PlanningError(409, "plan_unavailable") from None

    def materialized(self, process_id: str) -> dict[str, Any] | None:
        for ev in reversed(self.kernel.events):
            if ev.process_id == process_id and ev.type == self.record_event:
                return dict(ev.payload)
        return None

    def _apply_grants(
        self,
        plan: Plan,
        node_ids: dict[str, str],
    ) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
        permitted = tuple(self.allowlist())
        granted: list[dict[str, Any]] = []
        denied: list[dict[str, Any]] = []
        for req in plan.requested_grants:
            entry = req.to_dict()
            if req.permitted_by(permitted):
                self.kernel.authority.issue(node_ids[req.node], req.resource, req.actions, req.scope)
                granted.append(entry)
            else:
                denied.append(entry)
        return granted, denied

    def materialize(self, process_id: str, actor: str, owner: str | None) -> dict[str, Any]:
        prior = self.materialized(process_id)
        if prior is not None:
            return {**prior, "duplicate": True}

        plan = self.verified_plan(process_id)
        planner = self.kernel.processes[process_id]
        # Terminal planning processes cannot spawn children, so nodes become root processes linked via GraphStore.
        node_ids = {
            key: self.kernel.create(spec, submission_actor=owner or None).process_id
            for key, spec in plan.nodes
        }
        remapped_edges = tuple(
            Dependency(node_ids[dep.prerequisite], node_ids[dep.dependent], dep.requirement, dep.on_failure)
            for dep in plan.dependencies
        )
        graph = ProcessGraph(frozenset(node_ids.values()), remapped_edges)
        self.graphs.create(graph, process_id)

        issued, refused = self._apply_grants(plan, node_ids)
        record = {
            "actor": actor,
            "attempt_id": planner.attempt_id,
            "graph_id": graph.graph_id,
            "nodes": node_ids,
            "grants_issued": issued,
            "grants_refused": refused,
        }
        self.kernel.events.append(Event(process_id, "plan.materialized", record, parent_id=planner.parent_id))
        return {**record, "duplicate": False}

    def graph_of(self, process_id: str) -> ProcessGraph | None:
        record = self.materialized(process_id)
        return None if record is None else self.graphs.load(str(record["graph_id"]))

    def _enqueue_advance(self, process_id: str) -> None:
        task = asyncio.get_running_loop().create_task(self._advance_safely(process_id))
        self.background.add(task)
        task.add_done_callback(self.background.discard)

    async def _advance_safely(self, process_id: str) -> None:
        try:
            await self.advance(process_id)
        except Exception:
            pass

    def admits(self, process_id: str, node: str, states: dict[str, State]) -> bool | None:
        """Whether a runnable node starts now (True), never (False) or later (None)."""
        return True

    async def advance(self, process_id: str) -> list[str]:
        graph = self.graph_of(process_id)
        if graph is None:
            return []
        states = {nid: self.kernel.processes[nid].state for nid in graph.nodes}
        started: list[str] = []
        for nid in graph.topological():
            if nid in self.kernel.tasks or nid in self.launched or states[nid] is not State.PENDING and nid not in self.kernel.parked:
                continue
            if nid in self.kernel.parked:
                self._launch(process_id, nid)  # it had started before the host did: it waits for its reset, then goes on
                continue
            verdict = graph.resolve(nid, states)
            go = self.admits(process_id, nid, states) if verdict.state == "runnable" else None
            if go is False:
                await self.kernel.cancel(nid)
                states[nid] = self.kernel.processes[nid].state
            elif go:
                self._launch(process_id, nid)
                started.append(nid)
            elif verdict.state == "failed":
                await self.kernel.cancel(nid)
                states[nid] = self.kernel.processes[nid].state
        return started

    def _launch(self, process_id: str, nid: str) -> None:
        launched = self.start(nid)
        self.launched[nid] = launched
        launched.add_done_callback(self._done_cb(process_id, nid))

    def _done_cb(self, pid: str, nid: str) -> Any:
        def done(_task: Any) -> None:
            self.launched.pop(nid, None)
            self._enqueue_advance(pid)

        return done

    async def recover(self) -> None:
        roots = sorted({ev.process_id for ev in self.kernel.events if ev.type == self.record_event})
        for pid in roots:
            await self.advance(pid)
