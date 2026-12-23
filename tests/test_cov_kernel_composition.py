"""Behavioral coverage tests for kernel composition modules."""

import asyncio
import json
import shutil
from datetime import datetime, timedelta, timezone
from uuid import uuid4

import pytest

from praxis.evaluators.protocol import Evaluation, FakeEvaluator
from praxis.evaluators.selection import SelectionPolicy
from praxis.executors.fake import FakeExecutor
from praxis.executors.features import ExecutorFeatures
from praxis.executors.outcomes import Outcome, OutcomeStatus
from praxis.executors.protocol import ControlResult, ExecutionRequest
from praxis.kernel.allocation import BudgetExceeded, BudgetManager
from praxis.kernel.authority import Authority, AuthorizationError
from praxis.kernel.budgets import ResourceBudget
from praxis.kernel.candidates import Candidate, CandidateGroup, CandidateState
from praxis.kernel.capabilities import Resource
from praxis.kernel.claims import Claim
from praxis.kernel.contracts import Check, Contract
from praxis.kernel.graph import Dependency, ProcessGraph, Resolution
from praxis.kernel.joins import ChildFailurePolicy, JoinPolicy, join_children
from praxis.kernel.lifecycle import State
from praxis.kernel.lineage import Lineage
from praxis.kernel.plan import Plan, PlanError, parse_plan
from praxis.kernel.planning import PlanMaterializer, PlanningError
from praxis.kernel.process import Process, ProcessRecords
from praxis.kernel.provenance import ProvenanceError, ProvenanceQueries
from praxis.kernel.queue import SchedulerQueue
from praxis.kernel.references import Availability, Reference, ReferenceKind
from praxis.kernel.retry import RetryPolicy
from praxis.kernel.runtime import Kernel
from praxis.kernel.scheduler import PlacementPolicy, Scheduler
from praxis.kernel.spec import ProcessSpec
from praxis.kernel.speculation import Speculation
from praxis.kernel.supervisor import DelegationRequest, Supervisor
from praxis.kernel.tournament import Entrant, run_tournament
from praxis.kernel.usage import UsageLedger
from praxis.storage.graphs import GraphStore
from praxis.storage.sqlite import SQLiteStore
from praxis.validators.plan import PlanValidator
from praxis.validators.protocol import CheckResult, CheckStatus, FakeValidator
from praxis.workspaces.local import LocalWorkspaces
from praxis.workspaces.transaction import CanonicalDirectory


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------


class ScriptedExecutor(FakeExecutor):
    """Fake executor returning a per-call sequence of outcomes with optional delay/files."""

    def __init__(
        self,
        outcomes: list[Outcome] | None = None,
        *,
        name: str = "scripted",
        files: dict[str, str] | None = None,
        gate: asyncio.Event | None = None,
        wait_until: datetime | None = None,
    ):
        super().__init__()
        self._name = name
        self._outcomes = list(outcomes) if outcomes is not None else [Outcome(OutcomeStatus.COMPLETED, "ok")]
        self._files = dict(files or {})
        self._gate = gate
        self._wait_until = wait_until
        self.calls = 0

    @property
    def descriptor(self) -> ExecutorFeatures:
        return ExecutorFeatures(self._name, frozenset({"cancel"}))

    async def start(self, request: ExecutionRequest) -> ControlResult:
        self.requests[request.attempt_id] = request
        for rel, content in self._files.items():
            path = request.workspace_path / rel
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(content)
        index = min(self.calls, len(self._outcomes) - 1)
        self.calls += 1
        self.results[request.attempt_id] = self._outcomes[index]
        return ControlResult(True, True, "started")

    async def collect_result(self, attempt_id: str) -> Outcome:
        if self._gate is not None:
            await self._gate.wait()
        if self._wait_until is not None:
            while datetime.now(timezone.utc) <= self._wait_until:
                await asyncio.sleep(0.005)
        return self.results[attempt_id]


# ---------------------------------------------------------------------------
# allocation.py
# ---------------------------------------------------------------------------


def test_budget_manager_rejects_duplicate_and_unknown_parent():
    ledger = UsageLedger([])
    manager = BudgetManager(ledger)
    ledger.register("root")
    manager.allocate("root", ResourceBudget(tokens=100))

    with pytest.raises(ValueError, match="duplicate allocation"):
        manager.allocate("root", ResourceBudget(tokens=50))

    with pytest.raises(ValueError, match="unknown parent budget"):
        manager.allocate("orphan", ResourceBudget(tokens=10), parent_id="missing")


def test_budget_manager_check_enforces_ancestor_limit_after_measured_overshoot():
    ledger = UsageLedger([])
    manager = BudgetManager(ledger)
    ledger.register("parent")
    ledger.register("child", parent_id="parent")
    manager.allocate("parent", ResourceBudget(tokens=100))
    manager.allocate("child", ResourceBudget(tokens=60), parent_id="parent")

    # Parent's actual measured usage overshoots its unreserved headroom (80 recorded on parent).
    ledger.record("parent", "a-parent", "u-parent", {"tokens": 80})

    # Child still has 60 remaining locally, but 30 more tokens would breach parent's 100 limit.
    assert manager.remaining("child", "tokens") == 60
    with pytest.raises(BudgetExceeded, match="tokens"):
        manager.check("child", {"tokens": 30})
    # Within the remaining 20 of parent's limit is still allowed.
    manager.check("child", {"tokens": 20})

    # Invalid resource names, negative values, or booleans are rejected.
    with pytest.raises(ValueError, match="invalid usage"):
        manager.check("child", {"unknown_resource": 1})
    with pytest.raises(ValueError, match="invalid usage"):
        manager.check("child", {"tokens": -1})
    with pytest.raises(ValueError, match="invalid usage"):
        manager.check("child", {"tokens": True})


def test_budget_manager_reactivate_rejects_when_parent_headroom_reallocated():
    ledger = UsageLedger([])
    manager = BudgetManager(ledger)
    ledger.register("parent")
    ledger.register("c1", parent_id="parent")
    ledger.register("c2", parent_id="parent")

    manager.allocate("parent", ResourceBudget(tokens=100))
    manager.allocate("c1", ResourceBudget(tokens=60), parent_id="parent")
    manager.release("c1")
    manager.allocate("c2", ResourceBudget(tokens=70), parent_id="parent")

    assert manager.remaining("parent", "tokens") == 30
    with pytest.raises(BudgetExceeded, match="retry_allocation_exceeds_parent"):
        manager.reactivate("c1")
    assert "c1" not in manager.active


# ---------------------------------------------------------------------------
# budgets.py
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("version", [0, 2, True, "1"])
def test_resource_budget_rejects_unsupported_schema_version(version):
    with pytest.raises(ValueError, match="unsupported budget version"):
        ResourceBudget(schema_version=version)


def test_resource_budget_from_json_rejects_non_object():
    with pytest.raises(ValueError, match="invalid resource budget"):
        ResourceBudget.from_json("[1, 2, 3]")


# ---------------------------------------------------------------------------
# candidates.py
# ---------------------------------------------------------------------------


def test_candidate_and_group_validation_and_deserialization():
    with pytest.raises(ValueError, match="candidate identity required"):
        Candidate("", "proc-1")
    with pytest.raises(ValueError, match="candidate identity required"):
        Candidate("cand-1", "")

    cand = Candidate("cand-1", "proc-1")
    with pytest.raises(ValueError, match="group identity and objective required"):
        CandidateGroup("   ", "objective", (cand,))
    with pytest.raises(ValueError, match="group identity and objective required"):
        CandidateGroup("parent", "  ", (cand,))
    with pytest.raises(ValueError, match="candidates required"):
        CandidateGroup("parent", "objective", ())
    with pytest.raises(ValueError, match="candidates required"):
        CandidateGroup("parent", "objective", [cand])  # type: ignore[arg-type]
    with pytest.raises(ValueError, match="candidates required"):
        CandidateGroup("parent", "objective", ("not-a-candidate",))  # type: ignore[arg-type]
    with pytest.raises(ValueError, match="invalid group state"):
        CandidateGroup("parent", "objective", (cand,), state="pending")  # type: ignore[arg-type]
    with pytest.raises(ValueError, match="selection requires selected state"):
        CandidateGroup("parent", "objective", (cand,), state=CandidateState.PENDING, selected_id="cand-1")
    with pytest.raises(ValueError, match="unsupported candidate version"):
        CandidateGroup("parent", "objective", (cand,), schema_version=2)

    with pytest.raises(ValueError, match="invalid candidate group"):
        CandidateGroup.from_json("{not json")
    with pytest.raises(ValueError, match="invalid candidate group"):
        CandidateGroup.from_json(json.dumps({"parent_id": "p"}))


# ---------------------------------------------------------------------------
# claims.py
# ---------------------------------------------------------------------------


def test_claim_validation_and_from_json_errors():
    with pytest.raises(ValueError, match="claim statement and provenance required"):
        Claim("   ", "p1", "a1")
    with pytest.raises(ValueError, match="claim statement and provenance required"):
        Claim("stmt", "", "a1")

    with pytest.raises(ValueError, match="invalid claim evidence references"):
        Claim("stmt", "p1", "a1", supporting=("ref-1", "ref-1"))
    with pytest.raises(ValueError, match="invalid claim evidence references"):
        Claim("stmt", "p1", "a1", contradicting=["ref-1"])  # type: ignore[arg-type]

    for bad_conf in (-0.1, 1.1, float("nan"), float("inf"), True):
        with pytest.raises(ValueError, match="confidence must be between zero and one"):
            Claim("stmt", "p1", "a1", confidence=bad_conf)

    with pytest.raises(ValueError, match="unsupported claim version"):
        Claim("stmt", "p1", "a1", schema_version=2)

    bad_payload = json.dumps({
        "statement": "fact",
        "process_id": "p1",
        "attempt_id": "a1",
        "supporting": "not-a-list",
    })
    with pytest.raises(ValueError, match="invalid claim"):
        Claim.from_json(bad_payload)
    with pytest.raises(ValueError, match="invalid claim"):
        Claim.from_json("{bad json")


# ---------------------------------------------------------------------------
# graph.py
# ---------------------------------------------------------------------------


def test_dependency_and_process_graph_validation_and_resolution():
    with pytest.raises(ValueError, match="dependency identities required"):
        Dependency("", "b")
    with pytest.raises(ValueError, match="self dependency"):
        Dependency("a", "a")
    with pytest.raises(ValueError, match="invalid dependency policy"):
        Dependency("a", "b", requirement="success")  # type: ignore[arg-type]
    with pytest.raises(ValueError, match="invalid dependency policy"):
        Dependency("a", "b", on_failure="block")  # type: ignore[arg-type]

    edge = Dependency("a", "b")
    with pytest.raises(ValueError, match="invalid graph nodes"):
        ProcessGraph({"a", "b"})  # type: ignore[arg-type]
    with pytest.raises(ValueError, match="invalid graph nodes"):
        ProcessGraph(frozenset({""}))
    with pytest.raises(ValueError, match="invalid graph edges"):
        ProcessGraph(frozenset({"a", "b"}), edges=[edge])  # type: ignore[arg-type]
    with pytest.raises(ValueError, match="invalid graph edges"):
        ProcessGraph(frozenset({"a", "b"}), edges=("bad",))  # type: ignore[arg-type]
    with pytest.raises(ValueError, match="invalid graph version"):
        ProcessGraph(frozenset({"a"}), version=-1)
    with pytest.raises(ValueError, match="invalid graph version"):
        ProcessGraph(frozenset({"a"}), schema_version=2)
    with pytest.raises(ValueError, match="graph identity required"):
        ProcessGraph(frozenset({"a"}), graph_id="")

    graph = ProcessGraph(frozenset({"a", "b"}), (edge,))
    with pytest.raises(ValueError, match="missing or invalid graph state"):
        graph.resolve("unknown", {"a": State.PENDING, "b": State.PENDING})
    with pytest.raises(ValueError, match="missing or invalid graph state"):
        graph.resolve("a", {"a": State.PENDING})
    with pytest.raises(ValueError, match="missing or invalid graph state"):
        graph.resolve("a", {"a": "pending", "b": State.PENDING})  # type: ignore[dict-item]

    assert graph.resolve("a", {"a": State.COMPLETED, "b": State.PENDING}) == Resolution("finished", ())
    assert graph.resolve("a", {"a": State.RUNNING, "b": State.PENDING}) == Resolution("active", ())

    with pytest.raises(ValueError, match="invalid process graph"):
        ProcessGraph.from_json(json.dumps({"nodes": ["a", "a"]}))
    with pytest.raises(ValueError, match="invalid process graph"):
        ProcessGraph.from_json("{bad json")


# ---------------------------------------------------------------------------
# joins.py
# ---------------------------------------------------------------------------


def test_join_children_input_validation_and_exhausted_retry_loop(tmp_path):
    async def exercise():
        gate = asyncio.Event()
        fast_fail = ScriptedExecutor([Outcome(OutcomeStatus.FAILED, "permanent")], name="fast_fail")
        slow_ok = ScriptedExecutor([Outcome(OutcomeStatus.COMPLETED, "ok")], name="slow_ok", gate=gate)
        kernel = Kernel(
            ProcessRecords(tmp_path / "records"),
            LocalWorkspaces(tmp_path / "ws"),
            {"fast_fail": fast_fail, "slow_ok": slow_ok},
            authority=Authority(execution_defaults=frozenset({"fast_fail", "slow_ok"})),
        )
        parent = kernel.create(ProcessSpec("parent", "slow_ok"))
        other = kernel.create(ProcessSpec("other", "slow_ok"))
        unstarted = kernel.create(ProcessSpec("unstarted", "slow_ok"), parent.process_id)

        with pytest.raises(ValueError, match="unique children required"):
            await join_children(kernel, parent.process_id, ())
        with pytest.raises(ValueError, match="unique children required"):
            await join_children(kernel, parent.process_id, (unstarted.process_id, unstarted.process_id))
        with pytest.raises(ValueError, match="typed join policies required"):
            await join_children(kernel, parent.process_id, (unstarted.process_id,), policy="all")  # type: ignore[arg-type]
        with pytest.raises(ValueError, match="typed join policies required"):
            await join_children(
                kernel, parent.process_id, (unstarted.process_id,), failure_policy="continue"  # type: ignore[arg-type]
            )
        with pytest.raises(ValueError, match="invalid join quorum"):
            await join_children(kernel, parent.process_id, (unstarted.process_id,), policy=JoinPolicy.QUORUM, quorum=0)
        with pytest.raises(ValueError, match="invalid join quorum"):
            await join_children(
                kernel, parent.process_id, (unstarted.process_id,), policy=JoinPolicy.QUORUM, quorum=True
            )
        with pytest.raises(ValueError, match="quorum only applies to quorum joins"):
            await join_children(kernel, parent.process_id, (unstarted.process_id,), policy=JoinPolicy.ALL, quorum=1)
        with pytest.raises(ValueError, match="join requires direct children"):
            await join_children(kernel, parent.process_id, (other.process_id,))
        with pytest.raises(ValueError, match="child has not started"):
            await join_children(kernel, parent.process_id, (unstarted.process_id,))

        # Child c1 fails permanently (RetryError -> marked exhausted); c2 finishes later,
        # forcing a second loop iteration where c1 is skipped via `if outcome.process_id in exhausted`.
        c1 = kernel.spawn(parent.process_id, ProcessSpec("fail", "fast_fail"))
        c2 = kernel.spawn(parent.process_id, ProcessSpec("slow", "slow_ok"))
        await kernel.tasks[c1]

        async def release_c2():
            await asyncio.sleep(0.01)
            gate.set()

        releaser = asyncio.create_task(release_c2())
        report = await join_children(
            kernel,
            parent.process_id,
            (c1, c2),
            policy=JoinPolicy.ANY,
            failure_policy=ChildFailurePolicy.RETRY,
            retry_policy=RetryPolicy(max_attempts=2, retryable_reasons=frozenset({"transient"})),
        )
        await releaser
        assert report.status == "completed"
        states = {outcome.process_id: outcome.state for outcome in report.outcomes}
        assert states == {c1: State.FAILED, c2: State.COMPLETED}

    asyncio.run(exercise())


# ---------------------------------------------------------------------------
# lineage.py
# ---------------------------------------------------------------------------


def test_lineage_validation_and_from_json_errors():
    with pytest.raises(ValueError, match="process and attempt lineage required"):
        Lineage("", "a1")
    with pytest.raises(ValueError, match="invalid lineage identity"):
        Lineage("p1", "a1", invocation_id="")
    with pytest.raises(ValueError, match="invalid lineage links"):
        Lineage("p1", "a1", caused_by=["e1"])  # type: ignore[arg-type]
    with pytest.raises(ValueError, match="invalid lineage links"):
        Lineage("p1", "a1", artifact_ids=("",))
    with pytest.raises(ValueError, match="unsupported lineage version"):
        Lineage("p1", "a1", schema_version=2)

    proc = Process(ProcessSpec("work", "fake"))
    with pytest.raises(ValueError, match="broken_process_attempt_lineage"):
        Lineage("other-proc", proc.attempt_id).validate(proc, ())
    with pytest.raises(ValueError, match="broken_process_attempt_lineage"):
        Lineage(proc.process_id, "unknown-attempt").validate(proc, ())
    with pytest.raises(ValueError, match="missing_executor_invocation"):
        Lineage(proc.process_id, proc.attempt_id, invocation_id="inv-1").validate(proc, ())

    with pytest.raises(ValueError, match="invalid lineage"):
        Lineage.from_json(json.dumps({"process_id": "p", "attempt_id": "a", "caused_by": "not-list"}))
    with pytest.raises(ValueError, match="invalid lineage"):
        Lineage.from_json("{bad json")


# ---------------------------------------------------------------------------
# plan.py
# ---------------------------------------------------------------------------


def test_parse_plan_rejects_non_object_spec_and_invalid_dependency():
    with pytest.raises(PlanError) as exc_ver:
        Plan((("a", ProcessSpec("a", "fake")),), schema_version=2)
    assert (exc_ver.value.field, exc_ver.value.reason) == ("schema_version", "unsupported_version")

    missing_nodes = json.dumps({"schema": "praxis.plan", "schema_version": 1})
    with pytest.raises(PlanError) as exc_missing:
        parse_plan(missing_nodes)
    assert (exc_missing.value.field, exc_missing.value.reason) == ("plan", "missing_field")

    non_obj_node = json.dumps({"schema": "praxis.plan", "schema_version": 1, "nodes": ["not-a-dict"]})
    with pytest.raises(PlanError) as exc_node:
        parse_plan(non_obj_node)
    assert (exc_node.value.field, exc_node.value.reason) == ("nodes[0]", "expected_object")

    bad_spec = json.dumps({
        "schema": "praxis.plan",
        "schema_version": 1,
        "nodes": [{"key": "a", "spec": "not-a-dict"}],
    })
    with pytest.raises(PlanError) as exc_spec:
        parse_plan(bad_spec)
    assert (exc_spec.value.field, exc_spec.value.reason) == ("nodes[0].spec", "expected_object")

    bad_deps_type = json.dumps({
        "schema": "praxis.plan",
        "schema_version": 1,
        "nodes": [{"key": "a", "spec": {"objective": "a", "executor": "fake"}}],
        "dependencies": "not-a-list",
    })
    with pytest.raises(PlanError) as exc_deps_type:
        parse_plan(bad_deps_type)
    assert (exc_deps_type.value.field, exc_deps_type.value.reason) == ("dependencies", "expected_array")

    bad_dep = json.dumps({
        "schema": "praxis.plan",
        "schema_version": 1,
        "nodes": [{"key": "a", "spec": {"objective": "a", "executor": "fake"}}],
        "dependencies": [{"prerequisite": "a", "dependent": "a"}],
    })
    with pytest.raises(PlanError) as exc_dep:
        parse_plan(bad_dep)
    assert (exc_dep.value.field, exc_dep.value.reason) == ("dependencies[0]", "invalid_dependency")

    bad_grants_type = json.dumps({
        "schema": "praxis.plan",
        "schema_version": 1,
        "nodes": [{"key": "a", "spec": {"objective": "a", "executor": "fake"}}],
        "requested_grants": "not-a-list",
    })
    with pytest.raises(PlanError) as exc_grants_type:
        parse_plan(bad_grants_type)
    assert (exc_grants_type.value.field, exc_grants_type.value.reason) == ("requested_grants", "expected_array")


# ---------------------------------------------------------------------------
# planning.py
# ---------------------------------------------------------------------------


def test_plan_materializer_errors_corrupt_blob_and_background_advance(tmp_path):
    async def exercise():
        plan_doc = json.dumps({
            "schema": "praxis.plan",
            "schema_version": 1,
            "nodes": [
                {"key": "step1", "spec": {"objective": "step1", "executor": "step", "contract": {"required_outputs": ["out"]}}},
                {"key": "step2", "spec": {"objective": "step2", "executor": "step", "contract": {"required_outputs": ["out"]}}},
            ],
            "dependencies": [{"prerequisite": "step1", "dependent": "step2"}],
        })
        store = SQLiteStore(tmp_path / "runtime.db")
        try:
            graphs = GraphStore(store)
            planner_exec = ScriptedExecutor(name="planner", files={"plan.json": plan_doc})
            step_exec = ScriptedExecutor(name="step", files={"out": "done"})
            validators = {
                "plan": PlanValidator(lambda: ("planner", "step"), lambda _: None, lambda: ()),
            }
            kernel = Kernel(
                store,
                LocalWorkspaces(tmp_path / "ws"),
                {"planner": planner_exec, "step": step_exec},
                authority=Authority(execution_defaults=frozenset({"planner", "step"})),
                validators=validators,
            )
            materializer = PlanMaterializer(kernel, graphs, lambda: ())

            # Missing process -> 404 process_not_found
            with pytest.raises(PlanningError) as not_found:
                materializer.verified_plan("no-such-process")
            assert (not_found.value.status, not_found.value.code) == (404, "process_not_found")

            # Unmaterialized process -> advance returns []
            assert await materializer.advance("no-such-process") == []

            # Run a valid planning process.
            plan_contract = json.loads(
                Contract(required_outputs=("plan.json",), validators=(Check("plan", "plan"),)).to_json()
            )
            plan_proc = kernel.create(ProcessSpec("make plan", "planner", contract=plan_contract))
            kernel.start(plan_proc.process_id)
            await kernel.tasks[plan_proc.process_id]
            assert kernel.processes[plan_proc.process_id].state == State.COMPLETED

            # Materialize, then make graphs.load fail while step1 finishes so _advance_quietly
            # catches and suppresses the background advance exception cleanly.
            mat = materializer.materialize(plan_proc.process_id, "actor", "owner")
            assert mat["duplicate"] is False

            original_load = graphs.load
            load_calls = 0

            def flaky_load(graph_id: str) -> ProcessGraph:
                nonlocal load_calls
                load_calls += 1
                if load_calls >= 2:
                    raise RuntimeError("transient store error")
                return original_load(graph_id)

            graphs.load = flaky_load  # type: ignore[method-assign]
            started = await materializer.advance(plan_proc.process_id)
            assert started == [mat["nodes"]["step1"]]
            await kernel.tasks[started[0]]
            # Let the background _advance_quietly task run and swallow the RuntimeError.
            while materializer.background:
                await asyncio.gather(*list(materializer.background))
            assert load_calls >= 2

            # Simulate concurrent TOCTOU corruption of the plan blob between load_snapshot and read_bytes:
            # verified_plan independently re-hashes the blob and refuses with 409 plan_unavailable.
            report = kernel.verification[plan_proc.process_id]
            snapshot = kernel.workspaces.load_snapshot(plan_proc.process_id, report.snapshot_id)
            digest = dict(snapshot.files)["plan.json"]
            blob_path = kernel.workspaces.root / "blobs" / digest
            orig_load_snapshot = kernel.workspaces.load_snapshot

            def corrupt_after_load(workspace_id: str, snapshot_id: str):
                loaded = orig_load_snapshot(workspace_id, snapshot_id)
                blob_path.write_bytes(b"corrupted-plan-blob")
                return loaded

            kernel.workspaces.load_snapshot = corrupt_after_load  # type: ignore[method-assign]
            with pytest.raises(PlanningError) as corrupt:
                materializer.verified_plan(plan_proc.process_id)
            assert (corrupt.value.status, corrupt.value.code) == (409, "plan_unavailable")
        finally:
            store.close()

    asyncio.run(exercise())


# ---------------------------------------------------------------------------
# provenance.py
# ---------------------------------------------------------------------------


def test_provenance_integrity_checks_and_non_tree_sequence(tmp_path):
    async def exercise():
        db_path = tmp_path / "prov.db"
        store = SQLiteStore(db_path)
        try:
            kernel = Kernel(
                store,
                LocalWorkspaces(tmp_path / "ws"),
                {"fake": FakeExecutor()},
                authority=Authority(execution_defaults=frozenset({"fake"})),
                validators={"fake": FakeValidator()},
            )
            parent = kernel.create(ProcessSpec("parent", "fake"))
            child_id = kernel.spawn(
                parent.process_id,
                ProcessSpec("child", "fake", contract=json.loads(Contract(validators=(Check("c", "fake"),)).to_json())),
            )
            await kernel.join(parent.process_id, [child_id])
        finally:
            store.close()

        # 1. Unknown process + tree=False returns only the target process's events.
        reopened = SQLiteStore(db_path)
        try:
            queries = ProvenanceQueries(reopened)
            with pytest.raises(ProvenanceError, match="process_not_found"):
                queries.ancestors("missing-proc")

            only_parent = queries.causal_sequence(parent.process_id, tree=False)
            assert all(entry.event.process_id == parent.process_id for entry in only_parent)

            # 2. Causal order violation: rewrite executor.invoked lineage to cite a later cursor.
            events = reopened.read_events()
            invoked = next(e for e in events if e.event.type == "executor.invoked")
            later = events[-1]
            assert later.cursor > invoked.cursor
            orig_body = reopened.connection.execute(
                "SELECT body FROM events WHERE event_id = ?", (invoked.event.event_id,)
            ).fetchone()[0]
            orig_doc = json.loads(orig_body)
            bad_lineage = Lineage(
                invoked.event.process_id,
                invoked.event.payload["attempt_id"],
                caused_by=(later.event.event_id,),
                invocation_id=invoked.event.payload["invocation_id"],
            )
            bad_order_doc = {**orig_doc, "payload": {**orig_doc["payload"], "lineage": bad_lineage.to_json()}}
            reopened.connection.execute(
                "UPDATE events SET body = ? WHERE event_id = ?",
                (json.dumps(bad_order_doc, sort_keys=True), invoked.event.event_id),
            )
            reopened.connection.commit()
            with pytest.raises(ProvenanceError, match="broken_causal_lineage"):
                queries.causal_sequence(parent.process_id)

            # 3. Missing required lineage on executor.invoked.
            no_lineage_doc = {**orig_doc, "payload": {k: v for k, v in orig_doc["payload"].items() if k != "lineage"}}
            reopened.connection.execute(
                "UPDATE events SET body = ? WHERE event_id = ?",
                (json.dumps(no_lineage_doc, sort_keys=True), invoked.event.event_id),
            )
            reopened.connection.commit()
            with pytest.raises(ProvenanceError, match="missing_required_lineage"):
                queries.causal_sequence(parent.process_id)

            # 4. Event parent_id mismatch.
            bad_parent_doc = {**orig_doc, "parent_id": "wrong-parent"}
            reopened.connection.execute(
                "UPDATE events SET body = ? WHERE event_id = ?",
                (json.dumps(bad_parent_doc, sort_keys=True), invoked.event.event_id),
            )
            reopened.connection.commit()
            with pytest.raises(ProvenanceError, match="event_parent_mismatch"):
                queries.causal_sequence(parent.process_id)

            # Restore original invoked event before testing missing process.created.
            reopened.connection.execute(
                "UPDATE events SET body = ? WHERE event_id = ?",
                (orig_body, invoked.event.event_id),
            )
            reopened.connection.commit()

            # 5. Missing process.created event.
            child_created = next(e for e in events if e.event.type == "process.created" and e.event.process_id == child_id)
            reopened.connection.execute("DELETE FROM events WHERE event_id = ?", (child_created.event.event_id,))
            reopened.connection.commit()
            with pytest.raises(ProvenanceError, match="missing_process_creation"):
                queries.causal_sequence(parent.process_id)

            # 6. Broken parent lineage (stored process body points to unknown parent UUID).
            child_body = reopened.connection.execute("SELECT body FROM processes WHERE id = ?", (child_id,)).fetchone()[0]
            broken_child = {**json.loads(child_body), "parent_id": str(uuid4())}
            reopened.connection.execute(
                "UPDATE processes SET body = ? WHERE id = ?",
                (json.dumps(broken_child, sort_keys=True), child_id),
            )
            reopened.connection.commit()
            with pytest.raises(ProvenanceError, match="broken_parent_lineage"):
                queries.ancestors(child_id)
        finally:
            reopened.close()

    asyncio.run(exercise())


# ---------------------------------------------------------------------------
# queue.py
# ---------------------------------------------------------------------------


def test_scheduler_queue_validation_remove_and_starvation_errors():
    now = datetime(2026, 1, 1, 12, 0, tzinfo=timezone.utc)
    queue = SchedulerQueue(clock=lambda: now)
    proc = Process(ProcessSpec("job", "fake"))

    entry = queue.enqueue(proc)
    assert entry.process_id == proc.process_id
    with pytest.raises(ValueError, match="process is not newly runnable"):
        queue.enqueue(proc)

    removed = queue.remove(proc.process_id)
    assert removed == entry
    assert queue.pop() is None

    proc.move(State.RUNNING)
    with pytest.raises(ValueError, match="process is not newly runnable"):
        queue.enqueue(proc)

    naive_queue = SchedulerQueue(clock=lambda: datetime(2026, 1, 1, 12, 0))
    fresh = Process(ProcessSpec("fresh", "fake"))
    with pytest.raises(ValueError, match="queue clock requires timezone"):
        naive_queue.enqueue(fresh)

    with pytest.raises(ValueError, match="invalid starvation threshold"):
        queue.starved(after_seconds=-0.1)


# ---------------------------------------------------------------------------
# references.py
# ---------------------------------------------------------------------------


def test_reference_validation_non_sha_id_and_from_json_errors():
    with pytest.raises(ValueError, match="reference identity, type, and provenance required"):
        Reference("   ", ReferenceKind.ARTIFACT, "text/plain", "p1", "a1")
    with pytest.raises(ValueError, match="invalid reference kind or availability"):
        Reference("ref-1", "artifact", "text/plain", "p1", "a1")  # type: ignore[arg-type]
    with pytest.raises(ValueError, match="invalid reference kind or availability"):
        Reference("ref-1", ReferenceKind.ARTIFACT, "text/plain", "p1", "a1", availability="present")  # type: ignore[arg-type]
    with pytest.raises(ValueError, match="unsupported reference version"):
        Reference("ref-1", ReferenceKind.ARTIFACT, "text/plain", "p1", "a1", schema_version=2)
    with pytest.raises(ValueError, match="invalid reference URI"):
        Reference("ref-1", ReferenceKind.ARTIFACT, "text/plain", "p1", "a1", uri="")
    with pytest.raises(ValueError, match="invalid content address"):
        Reference("sha256:not-a-valid-digest", ReferenceKind.ARTIFACT, "text/plain", "p1", "a1")

    # Non-sha256 reference_id is allowed and round-trips cleanly.
    named = Reference("artifact-42", ReferenceKind.EVIDENCE, "application/json", "p1", "a1", uri="file:///a.json")
    assert Reference.from_json(named.to_json()) == named
    assert named.availability == Availability.PRESENT

    with pytest.raises(ValueError, match="invalid reference"):
        Reference.from_json("{bad json")
    with pytest.raises(ValueError, match="invalid reference"):
        Reference.from_json(json.dumps({"reference_id": "x"}))


# ---------------------------------------------------------------------------
# scheduler.py
# ---------------------------------------------------------------------------


def test_scheduler_validation_stale_entry_and_deadline_paths(tmp_path):
    async def exercise():
        with pytest.raises(ValueError, match="explicit unique executor candidates required"):
            PlacementPolicy(())
        with pytest.raises(ValueError, match="explicit unique executor candidates required"):
            PlacementPolicy(("ok", "ok"))

        blocker = ScriptedExecutor(name="blocker")
        fail_slow = ScriptedExecutor(
            [Outcome(OutcomeStatus.UNAVAILABLE, "offline")],
            name="fail_slow",
        )
        down1 = FakeExecutor(Outcome(OutcomeStatus.UNAVAILABLE, "down1"))
        down2 = FakeExecutor(Outcome(OutcomeStatus.UNAVAILABLE, "down2"))
        ok_exec = FakeExecutor()
        kernel = Kernel(
            ProcessRecords(tmp_path / "records"),
            LocalWorkspaces(tmp_path / "ws"),
            {"blocker": blocker, "fail_slow": fail_slow, "ok": ok_exec, "down1": down1, "down2": down2},
            authority=Authority(execution_defaults=frozenset({"blocker", "fail_slow", "ok", "down1", "down2"})),
        )

        with pytest.raises(ValueError, match="positive concurrency limits required"):
            Scheduler(kernel, concurrency=0)
        with pytest.raises(ValueError, match="positive concurrency limits required"):
            Scheduler(kernel, concurrency=True)
        with pytest.raises(ValueError, match="positive concurrency limits required"):
            Scheduler(kernel, concurrency=1, executor_limits={"ok": 0})

        scheduler = Scheduler(kernel, concurrency=1)

        # 1. Stale queue entry: cancelled before drain runs.
        stale = kernel.create(ProcessSpec("stale", "ok"))
        scheduler.enqueue(stale.process_id)
        await kernel.cancel(stale.process_id)
        stale_outcomes = await scheduler.drain()
        assert stale_outcomes[0].reason == "stale_queue_entry"

        # 2. Deadline already expired at pop time (decision.expired == True).
        past = (datetime.now(timezone.utc) - timedelta(seconds=5)).isoformat()
        expired_at_pop = kernel.create(ProcessSpec("past", "ok", deadline=past))
        scheduler.enqueue(expired_at_pop.process_id)
        expired_outcomes = await scheduler.drain()
        assert expired_outcomes[0].reason == "deadline_expired"
        assert kernel.processes[expired_at_pop.process_id].state == State.FAILED

        # 3. Future deadline still valid when slot is acquired -> runs and completes.
        future = (datetime.now(timezone.utc) + timedelta(seconds=60)).isoformat()
        on_time = kernel.create(ProcessSpec("on_time", "ok", deadline=future))
        scheduler.enqueue(on_time.process_id)
        ok_outcomes = await scheduler.drain()
        assert ok_outcomes[0].status == OutcomeStatus.COMPLETED
        assert kernel.processes[on_time.process_id].state == State.COMPLETED

        # 4. Deadline valid at pop time, but expires while waiting for a slot (PENDING -> FAILED).
        # The clock starts here, not before the steps above: a slow machine may take longer for those.
        wait_deadline = blocker._wait_until = datetime.now(timezone.utc) + timedelta(milliseconds=300)
        p_block = kernel.create(ProcessSpec("block", "blocker", priority=10))
        p_late = kernel.create(ProcessSpec("late", "ok", priority=1, deadline=wait_deadline.isoformat()))
        scheduler.enqueue(p_block.process_id)
        scheduler.enqueue(p_late.process_id)
        outcomes_wait = await scheduler.drain()
        assert outcomes_wait[0].status == OutcomeStatus.COMPLETED
        assert outcomes_wait[1].reason == "deadline_expired"
        assert kernel.processes[p_late.process_id].state == State.FAILED

        # 5. Deadline expires during fallback from fail_slow -> ok, calling _fail when state is FAILED.
        fallback_deadline = fail_slow._wait_until = datetime.now(timezone.utc) + timedelta(milliseconds=300)
        p_fallback = kernel.create(ProcessSpec("fb", "fail_slow", deadline=fallback_deadline.isoformat()))
        scheduler.enqueue(p_fallback.process_id, PlacementPolicy(("fail_slow", "ok")))
        outcomes_fb = await scheduler.drain()
        assert outcomes_fb[0].reason == "deadline_expired"
        assert kernel.processes[p_fallback.process_id].state == State.FAILED
        assert any(
            e.process_id == p_fallback.process_id and e.type == "scheduler.blocked" and e.payload["reason"] == "deadline_expired"
            for e in kernel.events
        )

        # 6. All compatible executors unavailable -> exhausts loop without break and returns final outcome.
        p_all_down = kernel.create(ProcessSpec("all_down", "down1"))
        scheduler.enqueue(p_all_down.process_id, PlacementPolicy(("down1", "down2")))
        outcomes_down = await scheduler.drain()
        assert outcomes_down[0] == Outcome(OutcomeStatus.UNAVAILABLE, "down2")
        assert kernel.processes[p_all_down.process_id].state == State.FAILED

    asyncio.run(exercise())


# ---------------------------------------------------------------------------
# speculation.py
# ---------------------------------------------------------------------------


def test_speculation_validation_rollback_and_commit_guards(tmp_path):
    async def exercise():
        db_path = tmp_path / "spec.db"
        store = SQLiteStore(db_path)
        try:
            authority = Authority(execution_defaults=frozenset({"fake"}))
            kernel = Kernel(store, LocalWorkspaces(tmp_path / "ws"), {"fake": FakeExecutor()}, authority=authority)
            spec = Speculation(kernel)
            parent = kernel.create(ProcessSpec("parent", "fake", budget={"wall_milliseconds": 20_000}))

            # 1. Empty specs or blank objective rejected.
            with pytest.raises(ValueError, match="candidate specs and common objective required"):
                spec.fork(parent.process_id, "obj", ())
            with pytest.raises(ValueError, match="candidate specs and common objective required"):
                spec.fork(parent.process_id, "   ", (ProcessSpec("a", "fake", budget={"wall_milliseconds": 1000}),))

            # 2. Fork failure on second child cancels first child and releases its budget.
            bad_second = ProcessSpec(
                "b", "fake", budget={"wall_milliseconds": 1000}, capabilities=[{"resource": "secret"}]
            )
            with pytest.raises(ValueError, match="capability issuance is not configured"):
                spec.fork(
                    parent.process_id,
                    "obj",
                    (ProcessSpec("a", "fake", budget={"wall_milliseconds": 1000}), bad_second),
                )
            assert kernel.budgets.remaining(parent.process_id, "wall_milliseconds") == 20_000
            cancelled_children = [p for p in kernel.processes.values() if p.parent_id == parent.process_id]
            assert len(cancelled_children) == 1 and cancelled_children[0].state == State.CANCELLED

            # 3. Non-canonical group: collect, double collect error, cancel_losers before select,
            # unknown eligible candidate, select, double select error, commit without transaction.
            group = spec.fork(
                parent.process_id,
                "compare",
                (
                    ProcessSpec("a", "fake", budget={"wall_milliseconds": 2000}),
                    ProcessSpec("b", "fake", budget={"wall_milliseconds": 2000}),
                ),
            )
            with pytest.raises(ValueError, match="selection_required"):
                await spec.cancel_losers(group.group_id)

            evaluating = await spec.collect(group.group_id)
            assert evaluating.state == CandidateState.EVALUATING
            with pytest.raises(ValueError, match="group_not_running"):
                await spec.collect(group.group_id)

            c_ids = tuple(c.candidate_id for c in group.candidates)
            judge = FakeEvaluator(Evaluation("judge", "ok", ((c_ids[0], 10.0), (c_ids[1], 1.0))))
            with pytest.raises(ValueError, match="unknown_eligible_candidate"):
                await spec.select(
                    group.group_id,
                    SelectionPolicy("score", frozenset({c_ids[0], "ghost"}), frozenset({"judge"}), 1),
                    (judge,),
                    "{}",
                )

            selection = await spec.select(
                group.group_id,
                SelectionPolicy("score", frozenset(c_ids), frozenset({"judge"}), 1),
                (judge,),
                "{}",
            )
            assert selection.status == "selected" and selection.winners == (c_ids[0],)

            with pytest.raises(ValueError, match="group_not_evaluating"):
                await spec.select(
                    group.group_id,
                    SelectionPolicy("score", frozenset(c_ids), frozenset({"judge"}), 1),
                    (judge,),
                    "{}",
                )

            # Commit selected without canonical target (transaction is None branch).
            winner_proc = group.candidates[0].process_id
            authority.issue(winner_proc, Resource.WORKSPACE, frozenset({"commit"}), winner_proc)
            spec.commit_selected(group.group_id, c_ids[0])
            assert winner_proc not in kernel.deferred_commits
            assert any(e.process_id == winner_proc and e.type == "candidate.released" for e in kernel.events)

            # 4. Canonical group where staged transaction handle is unavailable -> refused at commit.
            canonical = CanonicalDirectory(tmp_path / "canonical")
            (canonical.path / "seed").write_text("baseline")
            seeded = {"required_outputs": ["seed"]}
            canon_group = spec.fork(
                parent.process_id,
                "canon-compare",
                (
                    ProcessSpec("c1", "fake", contract=seeded, budget={"wall_milliseconds": 2000}),
                    ProcessSpec("c2", "fake", contract=seeded, budget={"wall_milliseconds": 2000}),
                ),
                canonical=canonical,
            )
            for cand in canon_group.candidates:
                authority.issue(cand.process_id, Resource.FILESYSTEM, frozenset({"read", "write"}), str(canonical.root))
                authority.issue(cand.process_id, Resource.WORKSPACE, frozenset({"commit"}), cand.process_id)
            await spec.collect(canon_group.group_id)
            canon_ids = tuple(c.candidate_id for c in canon_group.candidates)
            canon_judge = FakeEvaluator(Evaluation("judge", "ok", ((canon_ids[0], 9.0), (canon_ids[1], 1.0))))
            sel2 = await spec.select(
                canon_group.group_id,
                SelectionPolicy("score", frozenset(canon_ids), frozenset({"judge"}), 1),
                (canon_judge,),
                "{}",
            )
            assert sel2.status == "selected"
            canon_winner_proc = canon_group.candidates[0].process_id
            kernel.staged_transactions.pop(canon_winner_proc, None)
            with pytest.raises(ValueError, match="staged_transaction_unavailable"):
                spec.commit_selected(canon_group.group_id, canon_ids[0])
        finally:
            store.close()

        # 5. Remove canonical directory out-of-band so recovery marks the staged transaction abandoned.
        shutil.rmtree(canonical.root)
        abandoned_store = SQLiteStore(db_path)
        try:
            abandoned_kernel = Kernel(
                abandoned_store,
                LocalWorkspaces(tmp_path / "ws"),
                {"fake": FakeExecutor()},
                authority=Authority(execution_defaults=frozenset({"fake"})),
            )
            abandoned_kernel.recover_records()
            abandoned_spec = Speculation(abandoned_kernel)
            abandoned_spec.recover_groups()
            with pytest.raises(ValueError, match="staged_transaction_abandoned"):
                abandoned_spec.commit_selected(canon_group.group_id, canon_ids[0])
        finally:
            abandoned_store.close()

        # 6. Recovered selected group without verification record -> candidate_not_verified.
        reopened = SQLiteStore(db_path)
        try:
            result_events = [e for e in reopened.read_events() if e.event.type == "process.result"]
            for entry in result_events:
                reopened.connection.execute("DELETE FROM events WHERE event_id = ?", (entry.event.event_id,))
            reopened.connection.commit()
            recovered_kernel = Kernel(
                reopened,
                LocalWorkspaces(tmp_path / "ws"),
                {"fake": FakeExecutor()},
                authority=Authority(execution_defaults=frozenset({"fake"})),
            )
            recovered_kernel.recover_records()
            recovered_spec = Speculation(recovered_kernel)
            recovered_spec.recover_groups()
            with pytest.raises(ValueError, match="candidate_not_verified"):
                recovered_spec.commit_selected(group.group_id, c_ids[0])
        finally:
            reopened.close()

    asyncio.run(exercise())


# ---------------------------------------------------------------------------
# supervisor.py
# ---------------------------------------------------------------------------


def test_supervisor_validation_and_fork_setup_rollback(tmp_path):
    async def exercise():
        authority = Authority(execution_defaults=frozenset({"fake"}))
        kernel = Kernel(
            ProcessRecords(tmp_path / "records"),
            LocalWorkspaces(tmp_path / "ws"),
            {"fake": FakeExecutor()},
            authority=authority,
        )
        with pytest.raises(ValueError, match="supervisor process not found"):
            Supervisor(kernel, "missing")

        parent = kernel.create(ProcessSpec("parent", "fake", budget={"tokens": 100}))
        supervisor = Supervisor(kernel, parent.process_id)

        with pytest.raises(ValueError, match="fork requires candidates"):
            supervisor.fork(())
        with pytest.raises(ValueError, match="one explicit delegation set per child required"):
            supervisor.fork((ProcessSpec("a", "fake"), ProcessSpec("b", "fake")), delegations=((),))

        # Delegation failure on the second child rolls back both children and releases their budgets.
        bad_delegation = DelegationRequest("unknown-cap", frozenset({"read"}), str(tmp_path))
        with pytest.raises(AuthorizationError):
            supervisor.fork(
                (ProcessSpec("a", "fake", budget={"tokens": 30}), ProcessSpec("b", "fake", budget={"tokens": 30})),
                delegations=((), (bad_delegation,)),
            )

        monitored = supervisor.monitor()
        assert len(monitored) == 2
        assert all(status.state == State.CANCELLED for status in monitored)
        assert all(status.outcome is not None and status.outcome.reason == "fork_setup_failed" for status in monitored)
        assert kernel.budgets.remaining(parent.process_id, "tokens") == 100
        assert any(e.process_id == parent.process_id and e.type == "supervisor.fork_failed" for e in kernel.events)

    asyncio.run(exercise())


# ---------------------------------------------------------------------------
# tournament.py
# ---------------------------------------------------------------------------


def test_tournament_entrant_validation_and_run_without_prepare(tmp_path):
    with pytest.raises(ValueError, match="entrant name and executor required"):
        Entrant("", "model-a")
    with pytest.raises(ValueError, match="entrant name and executor required"):
        Entrant("a", "   ")

    async def exercise():
        store = SQLiteStore(tmp_path / "tourney.db")
        try:
            class AlwaysFailValidator:
                protocol_version = 1

                async def validate(self, source, check):
                    return CheckResult(check.check_id, CheckStatus.FAIL, "rejected")

            executors = {
                "m1": ScriptedExecutor(name="m1", files={"answer.md": "a"}),
                "m2": ScriptedExecutor(name="m2", files={"answer.md": "b"}),
            }
            kernel = Kernel(
                store,
                LocalWorkspaces(tmp_path / "ws"),
                executors,
                authority=Authority(execution_defaults=frozenset({"m1", "m2"})),
                validators={"strict": AlwaysFailValidator()},
            )
            parent = kernel.create(ProcessSpec("root", "m1", budget={"wall_milliseconds": 10_000}))
            contract = json.loads(Contract(required_outputs=("answer.md",), validators=(Check("v", "strict"),)).to_json())
            base = ProcessSpec("solve", "m1", contract=contract)
            entrants = (Entrant("first", "m1"), Entrant("second", "m2"))
            result = await run_tournament(
                Speculation(kernel),
                parent.process_id,
                base,
                entrants,
                (FakeEvaluator(Evaluation("judge", "ok")),),
                prepare=None,
            )
            assert result.winner is None
            assert len(result.entrants) == 2
            assert all(e["approved"] is False and e["selected"] is False for e in result.entrants)
        finally:
            store.close()

    asyncio.run(exercise())


# ---------------------------------------------------------------------------
# usage.py
# ---------------------------------------------------------------------------


def test_usage_ledger_validation_errors():
    ledger = UsageLedger([])
    ledger.register("root")

    with pytest.raises(ValueError, match="invalid usage lineage"):
        ledger.register("root")
    with pytest.raises(ValueError, match="invalid usage lineage"):
        ledger.register("child", parent_id="missing")

    with pytest.raises(ValueError, match="usage identity required"):
        ledger.record("unknown", "a1", "u1", {"tokens": 1})
    with pytest.raises(ValueError, match="usage identity required"):
        ledger.record("root", "", "u1", {"tokens": 1})
    with pytest.raises(ValueError, match="usage identity required"):
        ledger.record("root", "a1", "", {"tokens": 1})

    with pytest.raises(ValueError, match="invalid resource usage"):
        ledger.record("root", "a1", "u1", {"bogus": 1})
    with pytest.raises(ValueError, match="invalid resource usage"):
        ledger.record("root", "a1", "u2", {"tokens": -1})
    with pytest.raises(ValueError, match="invalid resource usage"):
        ledger.record("root", "a1", "u3", {"tokens": True})

    with pytest.raises(ValueError, match="unknown process"):
        ledger.total("unknown")
