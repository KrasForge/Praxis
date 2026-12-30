import asyncio
from collections.abc import Awaitable, Callable, Collection, Iterable, Mapping
import contextlib
from dataclasses import asdict, dataclass, replace
from enum import Enum
import json
from pathlib import Path
import time
from typing import Any, Protocol

from praxis._shared import check_nonneg_metrics, fresh_uuid, sha256_hex
from praxis.compatibility import negotiate
from praxis.executors.outcomes import Outcome, OutcomeStatus
from praxis.executors.protocol import CommitGuard, ControlResult, ExecutionRequest, Executor, GenerationSource
from praxis.kernel.allocation import BudgetExceeded, BudgetManager
from praxis.kernel.authority import Authority, AuthorizationError
from praxis.kernel.budgets import RESOURCES, ResourceBudget
from praxis.kernel.capabilities import Capability, Resource
from praxis.kernel.contracts import Contract
from praxis.kernel.effects import Effect
from praxis.kernel.events import Event
from praxis.kernel.grants import AuthorityGrant, path_covers
from praxis.kernel.lifecycle import TERMINAL, State
from praxis.kernel.lineage import Lineage
from praxis.kernel.process import Process, ProcessRecords
from praxis.kernel.proposals import ProposalError, proposals_from_files, published
from praxis.kernel.results import ProcessResult
from praxis.kernel.retry import RetryError, RetryPolicy
from praxis.kernel.spec import ProcessSpec
from praxis.kernel.usage import MEASURES, UsageLedger
from praxis.knowledge.context import ContextProvider, ContextResponse, bound_response
from praxis.knowledge.dependencies import ContextDependency, RequiredContextUnavailable
from praxis.knowledge.memory import MemoryProposalError
from praxis.knowledge.memory import proposals_from_files as memory_proposals
from praxis.observability.runtime import RuntimeMetrics
from praxis.observability.tracing import TraceContext, process_context
from praxis.quota import parking
from praxis.remote.bundle import WorkspaceBundle
from praxis.storage.generations import GenerationLedger
from praxis.storage.journal import EventJournal
from praxis.storage.protocol import ProcessStore, StoreConflict, StoredEvent
from praxis.storage.sqlite import SQLiteStore
from praxis.validators.policy import VerificationReport, evaluate, retryable_failure
from praxis.validators.protocol import CheckResult, CheckStatus, ValidationInput, Validator
from praxis.workspaces.local import LocalWorkspaces
from praxis.workspaces.protocol import Snapshot, WorkspaceError, WorkspaceHandle
from praxis.workspaces.quarantine import quarantine_output
from praxis.workspaces.transaction import CanonicalDirectory, WorkspaceTransaction, staged_transactions

_CONTEXT_TIMEOUT = 15
_NON_WALL_RESOURCES = RESOURCES - {"wall_milliseconds"}
_REMOTE_SETTLED = frozenset({"worker.execution_completed", "worker.execution_fenced"})
_PAUSE_EVENTS = frozenset({
    "process.paused",
    "worker.paused",
    "harness.paused",
    "graph.held",
    "effect.waiting_approval",
})
_PAUSE_STATES_OR_REASONS = frozenset({
    "suspended",
    "effect_release",
    "modulo_gate",
    "waiting_approval",
    "harness_paused",
})


class ProcessSignal(str, Enum):
    SUSPEND = "suspend"
    RESUME = "resume"
    TERMINATE = "terminate"
    INTERRUPT = "interrupt"


class CancellationPolicy(str, Enum):
    SELF = "self"
    TREE = "tree"


class ProposalSink(Protocol):
    # Must be idempotent: recovery may re-deliver previously proposed effects.
    def propose(self, process_id: str, effects: tuple[Effect, ...]) -> None: ...


@dataclass(frozen=True)
class ChildOutcome:
    process_id: str
    state: State
    outcome: Outcome


def _extract_snapshot_files(blobs_dir: Path, snapshot: Snapshot) -> tuple[tuple[str, bytes], ...]:
    extracted: list[tuple[str, bytes]] = []
    for rel_path, digest in snapshot.files:
        if rel_path.endswith("/"):
            continue
        blob = (blobs_dir / digest).read_bytes()
        if sha256_hex(blob) != digest:
            raise ValueError("corrupt verification snapshot")
        extracted.append((rel_path, blob.split(b"\n", 1)[1]))
    return tuple(extracted)


def _staged_outside(grant: AuthorityGrant, before: Snapshot | None, after: Snapshot) -> list[str]:
    """Paths the output added, changed or removed although ``fs_stage_write`` does not cover them."""
    old, new = dict(() if before is None else before.files), dict(after.files)
    changed = {p for p in old.keys() | new.keys() if old.get(p) != new.get(p) and published(p)}
    return sorted(
        p for p in changed
        if not grant.may_stage(p.rstrip("/"))
        and not (p.endswith("/") and any(path_covers(p.rstrip("/"), scope) for scope in grant.fs_stage_write))
    )


def _subtree_process_ids(processes: Mapping[str, Process], root_id: str) -> set[str]:
    by_parent: dict[str, list[str]] = {}
    for proc in processes.values():
        if proc.parent_id is not None:
            by_parent.setdefault(proc.parent_id, []).append(proc.process_id)
    members = {root_id}
    frontier = [root_id]
    while frontier:
        for child_id in by_parent.get(frontier.pop(), ()):
            if child_id not in members:
                members.add(child_id)
                frontier.append(child_id)
    return members


def _replay_blocker(events: Iterable[Event], family: set[str]) -> str | None:
    pending_remote: set[tuple[str, Any]] = set()
    settled_remote: set[tuple[str, Any]] = set()
    unsafe_effect = False
    for ev in events:
        if ev.type in _REMOTE_SETTLED:
            settled_remote.add((ev.process_id, ev.payload.get("attempt_id")))
        if ev.process_id not in family:
            continue
        if ev.type == "worker.dispatch_pending":
            pending_remote.add((ev.process_id, ev.payload.get("attempt_id")))
        elif ev.type == "workspace.committed" or (
            ev.type in ("effect.applying", "effect.applied") and ev.payload.get("replay_safe") is not True
        ):
            unsafe_effect = True
    if pending_remote - settled_remote:
        return "unsafe_remote_replay"
    return "unsafe_effect_replay" if unsafe_effect else None


class Kernel:
    def __init__(
        self,
        records: ProcessRecords | ProcessStore,
        workspaces: LocalWorkspaces,
        executors: dict[str, Executor],
        *,
        retain_workspaces: bool = False,
        authority: Authority | None = None,
        validators: dict[str, Validator] | None = None,
        context_providers: dict[str, ContextProvider] | None = None,
        proposal_sink: ProposalSink | None = None,
    ):
        negotiate("workspace", [workspaces.protocol_version])
        for executor in executors.values():
            negotiate("executor", [executor.descriptor.protocol_version])

        self.records = records
        self.workspaces = workspaces
        self.executors: dict[str, Executor] = dict(executors)
        self.validators: dict[str, Validator] = dict(validators or {})
        self.context_providers: dict[str, ContextProvider] = dict(context_providers or {})
        self.retain_workspaces = retain_workspaces
        self.proposal_sink = proposal_sink

        self.assignments: dict[str, str] = {}
        self.invocations: dict[str, tuple[str, str]] = {}
        self.verification: dict[str, VerificationReport] = {}
        self.canonical_targets: dict[str, CanonicalDirectory] = {}
        self.deferred_commits: set[str] = set()
        self.grants: dict[str, AuthorityGrant] = {}
        self.generations = GenerationLedger(records) if isinstance(records, SQLiteStore) else None
        self.generation: dict[str, int] = {}
        self.lost_canonical: set[str] = set()
        self.staged_transactions: dict[str, WorkspaceTransaction] = {}
        self.abandoned_transactions: dict[str, str] = {}
        self.memory_proposed: dict[str, tuple[dict[str, Any], ...] | MemoryProposalError] = {}
        self.proposed: dict[str, tuple[Effect, ...] | ProposalError] = {}
        self.processes: dict[str, Process] = {}
        self.tasks: dict[str, asyncio.Task[Outcome]] = {}
        self.results: dict[str, Outcome] = {}
        self.handles: dict[str, WorkspaceHandle] = {}
        self.started: dict[str, asyncio.Event] = {}
        self.locks: dict[str, asyncio.Lock] = {}
        # Quota parking (praxis.quota): only a runtime that also wakes the process again adds it to `parkable`.
        self.checkpoints: parking.Checkpoints | None = None
        self.parkable: set[str] = set()
        self.parked: dict[str, parking.Park] = {}
        self.unparked: dict[str, parking.Park] = {}
        self.on_pause: Callable[[str, str], None] | None = None
        self.before_resume: Callable[[str], Awaitable[bool]] | None = None

        self.authority = authority if authority is not None else Authority()
        if isinstance(records, ProcessStore):
            self.authority.events = EventJournal(records)
        self.events = self.authority.events
        self.usage = UsageLedger(self.events)
        self.budgets = BudgetManager(self.usage)
        self.metrics = RuntimeMetrics(
            lambda after: records.read_events(after=after)
            if isinstance(records, ProcessStore)
            else tuple(StoredEvent(i + 1, ev) for i, ev in enumerate(self.events) if i >= after),
            lambda pid: self.processes[pid].spec.executor,
        )

    def _durable_events(self, process_id: str | None = None) -> tuple[Event, ...]:
        if isinstance(self.records, ProcessStore):
            return tuple(entry.event for entry in self.records.read_events(process_id))
        return tuple(self.events)

    def release_process_slot(self, process_id: str, reason: str) -> None:
        """Notify slot managers (e.g. HeavyLock) immediately when a run pauses or reaches a human gate."""
        if self.on_pause is not None:
            self.on_pause(process_id, reason)

    def _emit(self, process: Process, event_type: str, payload: dict[str, Any]) -> Event:
        ev = Event(process.process_id, event_type, payload, parent_id=process.parent_id)
        self.events.append(ev)
        reason = payload.get("reason")
        state = payload.get("state")
        if (
            event_type in _PAUSE_EVENTS
            or (isinstance(reason, str) and reason in _PAUSE_STATES_OR_REASONS)
            or (isinstance(state, str) and state in _PAUSE_STATES_OR_REASONS)
        ):
            pause_reason = reason if isinstance(reason, str) and reason in _PAUSE_STATES_OR_REASONS else (
                state if isinstance(state, str) and state in _PAUSE_STATES_OR_REASONS else event_type
            )
            self.release_process_slot(process.process_id, pause_reason)
        return ev

    def _latest_event_id(self, process_id: str) -> str | None:
        return next((ev.event_id for ev in reversed(self.events) if ev.process_id == process_id), None)

    def _trace_for(self, process_id: str) -> TraceContext:
        return process_context(process_id, lambda pid: self.processes[pid].parent_id)

    def _persist(self, process: Process, event: Event) -> None:
        if isinstance(self.records, ProcessStore):
            self.records.save(process, (event,))
            if isinstance(self.events, EventJournal):
                # The process record and event were written in one durable transaction.
                self.events.record(event)
                return
        else:
            self.records.save(process)
        self.events.append(event)

    def _move(self, process: Process, state: State) -> None:
        process.move(state)
        self._persist(process, Event(process.process_id, "process.state", {"state": state.value}, parent_id=process.parent_id))
        if state is State.SUSPENDED or state in TERMINAL:
            self.release_process_slot(process.process_id, state.value)

    def executor_name(self, process: Process) -> str:
        return self.assignments.get(process.process_id, process.spec.executor)

    def create(
        self,
        spec: ProcessSpec,
        parent_id: str | None = None,
        *,
        canonical: CanonicalDirectory | None = None,
        submission_key: str | None = None,
        submission_actor: str | None = None,
        grant: AuthorityGrant | None = None,
    ) -> Process:
        if parent_id is not None and self.processes[parent_id].state in TERMINAL:
            raise ValueError("terminal parent cannot spawn")
        if spec.capabilities:
            raise ValueError("capability issuance is not configured")
        if canonical is not None and not Contract.from_json(json.dumps(spec.contract)).decides:
            raise ValueError("contract_required")

        process = Process(ProcessSpec.from_json(spec.to_json()), parent_id=parent_id)
        pid = process.process_id
        self.budgets.allocate(pid, ResourceBudget.from_json(json.dumps(spec.budget)), parent_id)

        meta: dict[str, Any] = {}
        if submission_key is not None:
            meta["submission_key"] = submission_key
        if submission_actor is not None:
            meta["actor"] = submission_actor
        if canonical is not None:
            meta["canonical_root"] = str(canonical.root)
        if grant is not None:
            meta["grant"] = grant.to_dict()
        self._persist(process, Event(pid, "process.created", meta, parent_id=parent_id))

        self.authority.configure_process(pid, parent_id)
        self.usage.register(pid, parent_id)
        self.processes[pid] = process
        if canonical is not None:
            self.canonical_targets[pid] = canonical
        if grant is not None:
            self.grants[pid] = grant
        self.started[pid] = asyncio.Event()
        self.locks[pid] = asyncio.Lock()
        return process

    def forget(self, process_ids: Iterable[str]) -> None:
        """Drop processes whose creation the store rolled back. They must never have been started."""
        gone = set(process_ids)
        if any(pid in self.tasks for pid in gone):
            raise ValueError("process already started")
        for table in (
            self.processes, self.canonical_targets, self.grants, self.started, self.locks, self.authority.parents,
            self.usage.parents, self.usage._children, self.budgets.parents, self.budgets._children, self.budgets.limits,
        ):
            for pid in gone:
                table.pop(pid, None)
        self.budgets.active -= gone
        self.authority.grants = {cid: cap for cid, cap in self.authority.grants.items() if cap.recipient not in gone}
        self.events[:] = [ev for ev in self.events if ev.process_id not in gone]

    def start(self, process_id: str) -> None:
        process = self.processes[process_id]
        if process.state is not State.PENDING or process_id in self.tasks:
            raise ValueError("process already started")
        self.tasks[process_id] = asyncio.create_task(self._run(process))

    def spawn(self, parent_id: str, spec: ProcessSpec) -> str:
        child = self.create(spec, parent_id)
        self.start(child.process_id)
        return child.process_id

    def _preflight_failure(self, process: Process, executor: Executor | None) -> Outcome | None:
        if executor is None:
            return Outcome(OutcomeStatus.UNAVAILABLE, "executor_not_found")
        pid = process.process_id
        if pid in self.lost_canonical:
            return Outcome(OutcomeStatus.FAILED, "canonical_unavailable")
        wall_left = self.budgets.remaining(pid, "wall_milliseconds")
        if wall_left == 0:
            return Outcome(OutcomeStatus.BUDGET_EXHAUSTED, "wall_budget_exhausted")
        features = executor.descriptor.features
        if wall_left is not None and "cancel" not in features:
            return Outcome(OutcomeStatus.UNAVAILABLE, "budget_cancellation_unavailable")
        limits = self.budgets.limits[pid]
        if "resource_reporting" not in features and any(getattr(limits, dim) is not None for dim in _NON_WALL_RESOURCES):
            return Outcome(OutcomeStatus.UNAVAILABLE, "budget_measurement_unavailable")
        return None

    async def _invoke_executor(
        self, process: Process, executor: Executor, exec_spec: ProcessSpec, handle: WorkspaceHandle
    ) -> Outcome:
        pid = process.process_id
        base_req = ExecutionRequest(pid, process.attempt_id, exec_spec, handle.workspace_id, self.workspaces.path_for(handle, pid))
        self._move(process, State.RUNNING)

        inv_id = fresh_uuid()
        prior = self._latest_event_id(pid)
        trace = self._trace_for(pid).child("attempt", process.attempt_id).child("executor", inv_id)
        inv_lineage = Lineage(pid, process.attempt_id, () if prior is None else (prior,), invocation_id=inv_id)
        inv_ev = self._emit(
            process,
            "executor.invoked",
            {
                "trace": json.loads(trace.to_json()),
                "invocation_id": inv_id,
                "executor": self.executor_name(process),
                "attempt_id": process.attempt_id,
                "lineage": inv_lineage.to_json(),
            },
        )
        self.invocations[pid] = (inv_id, inv_ev.event_id)
        req_lineage = Lineage(pid, process.attempt_id, (inv_ev.event_id,), invocation_id=inv_id)
        request = replace(base_req, parent_id=process.parent_id, trace_json=trace.to_json(), lineage_json=req_lineage.to_json())
        if pid in self.grants:
            request = replace(request, grant_json=self.grants[pid].to_json())
        if self.generations is not None and not isinstance(executor, GenerationSource):
            self.generation[pid] = self.generations.issue(pid, process.attempt_id, self.executor_name(process))

        ctrl = await executor.start(request)
        self.started[pid].set()
        if not ctrl.applied:
            return Outcome(OutcomeStatus.UNAVAILABLE, ctrl.reason)

        wall_left = self.budgets.remaining(pid, "wall_milliseconds")
        try:
            if wall_left == 0:
                raise TimeoutError()
            return await asyncio.wait_for(executor.collect_result(process.attempt_id), None if wall_left is None else wall_left / 1000)
        except TimeoutError:
            await executor.cancel(process.attempt_id)
            return Outcome(OutcomeStatus.BUDGET_EXHAUSTED, "wall_budget_exhausted")

    def _fenced(self, process: Process, executor: Executor | None) -> bool:
        """Whether someone else was given this process after the work that is now to be committed."""
        if isinstance(executor, CommitGuard) and not executor.commit_allowed(process.attempt_id):
            return True
        if self.generations is None or executor is None:
            return False
        held = (
            executor.generation_of(process.attempt_id) if isinstance(executor, GenerationSource)
            else self.generation.get(process.process_id)
        )
        current = self.generations.current(process.process_id)
        return current is None or (current.generation, current.attempt_id) != (held, process.attempt_id)

    def _quarantine(self, process: Process, handle: WorkspaceHandle, report: VerificationReport, reason: str) -> None:
        try:
            quarantine_output(self.workspaces, handle, process.attempt_id, report, reason)
        except (OSError, ValueError):
            self._emit(process, "workspace.quarantine_failed", {"attempt_id": process.attempt_id})
            return
        self._emit(process, "workspace.quarantined", {
            "attempt_id": process.attempt_id, "snapshot_id": report.snapshot_id, "reason": reason,
        })

    async def _verify_and_transact(
        self, process: Process, executor: Executor | None, outcome: Outcome, handle: WorkspaceHandle | None, tx: WorkspaceTransaction | None
    ) -> tuple[Outcome, bool]:
        pid = process.process_id
        approved = False
        rollback_attempted = False
        try:
            if outcome.status is OutcomeStatus.COMPLETED and handle is not None:
                report = await self._verify(process, handle)
                approved = report.approved
                contract = Contract.from_json(json.dumps(process.spec.contract))
                grant = self.grants.get(pid)
                if not approved:
                    retryable = retryable_failure(contract, report)
                    self._quarantine(process, handle, report, "retryable_failed" if retryable else "rejected")
                    if retryable:
                        outcome = Outcome(OutcomeStatus.UNAVAILABLE, "retryable_failed", outcome.stdout, outcome.stderr, retryable=True)
                elif self._fenced(process, executor):
                    approved = False
                    outcome = Outcome(OutcomeStatus.PARTIAL, "remote_generation_fenced")
                    self.metrics.collector.emit("praxis_stale_generation_rejections_total", 1)
                elif tx is not None and not contract.decides:
                    approved = False
                    outcome = Outcome(OutcomeStatus.FAILED, "contract_required")
                elif grant is not None and (outside := _staged_outside(
                    grant, None if tx is None else tx.baseline, self.workspaces.load_snapshot(handle.workspace_id, report.snapshot_id)
                )):
                    approved = False
                    outcome = Outcome(OutcomeStatus.FAILED, "stage_write_denied", stderr="\n".join(outside[:20]))
                    self._quarantine(process, handle, report, "stage_write_denied")
                if approved and tx is not None:
                    if pid in self.deferred_commits:
                        self.staged_transactions[pid] = tx
                        self._emit(process, "transaction.staged", {**tx.record(report.snapshot_id), "attempt_id": process.attempt_id})
                    else:
                        self.authority.require(pid, Resource.WORKSPACE, "commit", pid)
                        self.authority.require(pid, Resource.FILESYSTEM, "write", str(tx.canonical.root))
                        self.events.append(tx.commit(report))
            if not approved and tx is not None:
                rollback_attempted = True
                self.events.append(tx.rollback())
        except Exception:
            approved = False
            outcome = Outcome(OutcomeStatus.FAILED, "verification_or_commit_error")
            if tx is not None and not tx.committed:
                try:
                    if rollback_attempted:
                        raise WorkspaceError("rollback_failed")
                    self.events.append(tx.rollback())
                except Exception:
                    # Never roll back twice; the workspace stays as it is and the process still settles.
                    self._emit(process, "workspace.rollback_failed", {"attempt_id": process.attempt_id})
        return outcome, approved

    async def _run(self, process: Process) -> Outcome:
        pid = process.process_id
        t_start = time.monotonic()
        handle: WorkspaceHandle | None = None
        tx: WorkspaceTransaction | None = None
        executor: Executor | None = None

        try:
            exec_name = self.executor_name(process)
            self.authority.require(pid, Resource.EXECUTOR, "execute", exec_name)
            self.authority.require(pid, Resource.WORKSPACE, "create", pid)
            resolved_ctx = await self._resolve_context(process)
            exec_spec = (
                replace(process.spec, context=[], inputs={**process.spec.inputs, "praxis.context": resolved_ctx})
                if process.spec.context
                else process.spec
            )
            woken = self.unparked.pop(pid, None)
            if woken is not None or parking.METADATA in exec_spec.metadata:
                metadata = {k: v for k, v in exec_spec.metadata.items() if k != parking.METADATA}  # the host's word alone
                exec_spec = replace(exec_spec, metadata=metadata)
            exec_spec = ProcessSpec.from_json(exec_spec.to_json())
            executor = self.executors.get(exec_name)
            preflight = self._preflight_failure(process, executor)
            if preflight is not None:
                outcome = preflight
            else:
                assert executor is not None
                handle = self.workspaces.create(pid, retain=self.retain_workspaces or pid in self.deferred_commits)
                self.handles[pid] = handle
                canonical = self.canonical_targets.get(pid)
                if canonical is not None:
                    self.authority.require(pid, Resource.FILESYSTEM, "read", str(canonical.root))
                    tx = WorkspaceTransaction(self.workspaces, handle, canonical)
                if woken is not None:
                    exec_spec = replace(exec_spec, metadata={
                        **exec_spec.metadata, parking.METADATA: self._restore_parked(process, woken, handle, tx),
                    })
                outcome = await self._invoke_executor(process, executor, exec_spec, handle)
        except RequiredContextUnavailable:
            outcome = Outcome(OutcomeStatus.UNAVAILABLE, "required_context_unavailable")
        except AuthorizationError:
            outcome = Outcome(OutcomeStatus.FAILED, "capability_denied")
        except Exception:
            outcome = Outcome(OutcomeStatus.FAILED, "executor_error")

        self.started[pid].set()
        verified = False
        try:
            wall_usage = {"wall_milliseconds": int((time.monotonic() - t_start) * 1000)}
            try:
                self.budgets.check(pid, wall_usage)
            except BudgetExceeded:
                outcome = Outcome(OutcomeStatus.BUDGET_EXHAUSTED, "wall_budget_exhausted")
            self.usage.record(pid, process.attempt_id, f"{process.attempt_id}:wall", wall_usage)
            if handle is not None and await self._park(process, outcome, handle, tx):
                return outcome
            outcome, verified = await self._verify_and_transact(process, executor, outcome, handle, tx)
        except Exception:
            outcome, verified = Outcome(OutcomeStatus.FAILED, "verification_or_commit_error"), False

        if self.generations is not None and pid in self.generation:
            try:
                self.generations.settle(pid, self.generation[pid])
            except StoreConflict:
                pass  # someone else holds the process by now; the fence above already refused this result
        self.results[pid] = outcome
        try:
            self._emit(process, "process.outcome", json.loads(outcome.to_json()))
        finally:
            # Whatever failed above, the process never stays RUNNING.
            async with self.locks[pid]:
                if process.state not in TERMINAL:
                    self._move(process, outcome.process_state(verified=verified))
        try:
            self._emit(process, "process.result", {"result": self.result(pid).to_json()})
            self._release_proposals(process)
            self._release_memory(process)
        finally:
            try:
                if handle is not None and self.authority.authorize(pid, Resource.WORKSPACE, "destroy", pid).allowed:
                    self.workspaces.cleanup(handle)
            except (OSError, WorkspaceError):
                self._emit(process, "workspace.cleanup_failed", {"attempt_id": process.attempt_id})
            self.budgets.release(pid)
            self._drop_checkpoint(pid)
        return outcome

    def _drop_checkpoint(self, process_id: str) -> None:
        if self.checkpoints is not None:
            with contextlib.suppress(OSError):
                self.checkpoints.drop(process_id)

    async def _park(self, process: Process, outcome: Outcome, handle: WorkspaceHandle, tx: WorkspaceTransaction | None) -> bool:
        """Suspend work whose subscription pools are used up. Its workspace is kept; its sandbox is not."""
        pid = process.process_id
        if self.checkpoints is None or pid not in self.parkable:
            return False
        park = parking.requested(outcome, process.attempt_id, time.time())
        if park is None:
            return False
        try:
            self.checkpoints.save(pid, WorkspaceBundle.capture(self.workspaces, handle))
            park.workspace = True
        except (OSError, ValueError):
            pass  # too large to keep: it starts afresh at the reset, which still loses less than failing
        async with self.locks[pid]:
            if process.state is not State.RUNNING:
                self.checkpoints.drop(pid)
                return False
            if tx is not None:
                park.baseline = tx.baseline.snapshot_id
                self.events.append(tx.rollback())
            self._emit(process, "process.quota_parked", park.payload())
            self.parked[pid] = park
            self._move(process, State.SUSPENDED)
        if self.generations is not None and pid in self.generation:
            with contextlib.suppress(StoreConflict):
                self.generations.settle(pid, self.generation[pid])
        try:
            self.workspaces.cleanup(handle)
        except (OSError, WorkspaceError):
            self._emit(process, "workspace.cleanup_failed", {"attempt_id": process.attempt_id})
        return True

    def _restore_parked(
        self, process: Process, park: parking.Park, handle: WorkspaceHandle, tx: WorkspaceTransaction | None
    ) -> dict[str, Any]:
        """Put the parked workspace back, unless the canonical one has moved on since: then the work starts afresh."""
        pid, reason = process.process_id, "restored"
        if not park.workspace or self.checkpoints is None:
            reason = "not_kept"
        elif (None if tx is None else tx.baseline.snapshot_id) != park.baseline:
            reason = "stale_baseline"
        else:
            try:
                bundle = self.checkpoints.load(pid)
            except (OSError, ValueError):
                reason = "unreadable"
            else:
                bundle.restore(self.workspaces, handle)
        self._emit(process, "process.quota_checkpoint", {"attempt_id": process.attempt_id, "workspace": reason})
        return {"resume": reason == "restored", "override": park.mode}

    async def unpark(self, process_id: str) -> bool:
        """Give a parked process a new attempt that continues where it stopped. False if it is no longer parked."""
        process = self.processes[process_id]
        async with self.locks[process_id]:
            park = self.parked.pop(process_id, None)
            if park is None or process.state is not State.SUSPENDED:
                return False
            process.new_attempt(parked=True)
            self._persist(process, Event(process_id, "process.quota_resumed", {
                **park.payload(), "previous_attempt_id": park.attempt_id, "attempt_id": process.attempt_id, "mode": park.mode,
            }, parent_id=process.parent_id))
            self._new_attempt_state(process_id)
            self.unparked[process_id] = park
            return True

    def wake(self, process_id: str, mode: str) -> ControlResult:
        """The operator does not wait for the reset: spend the interactive reserve, or use the local model."""
        process, park = self.processes[process_id], self.parked.get(process_id)
        if mode not in parking.MODES:
            raise ValueError("unknown quota override")
        if park is None:
            ctrl = ControlResult(True, False, "invalid_process_state")
        else:
            park.mode = mode
            park.woken.set()
            ctrl = ControlResult(True, True, "quota_resuming")
        self._record_control(process, "quota_resume", ctrl)
        return ctrl

    def _new_attempt_state(self, process_id: str) -> None:
        """Per-attempt state from the attempt before must not leak into the new one."""
        self.tasks.pop(process_id, None)
        for table in (self.verification, self.assignments, self.results, self.handles, self.invocations):
            table.pop(process_id, None)
        self.started[process_id] = asyncio.Event()

    def _recover_parked(self) -> None:
        for pid, process in self.processes.items():
            if process.state in TERMINAL:
                continue
            last = next((ev for ev in reversed(self.events) if ev.process_id == pid
                         and ev.type in ("process.quota_parked", "process.quota_resumed", "executor.invoked")), None)
            if last is None or last.type == "executor.invoked" or last.payload["attempt_id"] != process.attempt_id:
                continue
            park = parking.Park.from_payload(last.payload)
            if last.type == "process.quota_resumed":
                park.mode = last.payload["mode"]
                if process.state is State.PENDING:  # it had not been dispatched again yet
                    self.unparked[pid] = park
                continue
            if process.state is State.RUNNING:  # the host ended between the two records
                self._move(process, State.SUSPENDED)
            self.parked[pid] = park

    async def join(self, parent_id: str, child_ids: list[str]) -> tuple[ChildOutcome, ...]:
        if len(set(child_ids)) != len(child_ids):
            raise ValueError("duplicate child identity")
        for cid in child_ids:
            if self.processes[cid].parent_id != parent_id:
                raise ValueError("join requires direct child")
            if cid not in self.tasks:
                raise ValueError("child has not started")
        outcomes = await asyncio.gather(*(asyncio.shield(self.tasks[cid]) for cid in child_ids))
        return tuple(ChildOutcome(cid, self.processes[cid].state, outcome) for cid, outcome in zip(child_ids, outcomes))

    def _record_control(self, process: Process, operation: str, ctrl: ControlResult) -> None:
        self._emit(process, "process.control", {"operation": operation, "supported": ctrl.supported, "applied": ctrl.applied, "reason": ctrl.reason})

    async def signal(self, process_id: str, signal: ProcessSignal) -> ControlResult:
        if not isinstance(signal, ProcessSignal):
            raise ValueError("typed process signal required")
        process = self.processes[process_id]
        if process_id in self.tasks:
            await self.started[process_id].wait()
        async with self.locks[process_id]:
            exec_name = self.executor_name(process)
            verdict = self.authority.authorize(process_id, Resource.EXECUTOR, "control", exec_name)
            if not verdict.allowed:
                ctrl = ControlResult(True, False, verdict.reason)
                self._record_control(process, signal.value, ctrl)
                return ctrl
            needed = State.SUSPENDED if signal is ProcessSignal.RESUME else State.RUNNING
            if process_id in self.parked:
                ctrl = ControlResult(True, False, parking.REASON)
            elif process.state is not needed:
                ctrl = ControlResult(True, False, "invalid_process_state")
            else:
                reacquired = False
                if signal is ProcessSignal.RESUME and self.before_resume is not None:
                    reacquired = await self.before_resume(process_id)
                    if not reacquired:
                        ctrl = ControlResult(True, False, "heavy_slot_busy")
                        self._record_control(process, signal.value, ctrl)
                        return ctrl
                ctrl = await self.executors[exec_name].signal(process.attempt_id, signal.value)
                if ctrl.applied and signal in (ProcessSignal.SUSPEND, ProcessSignal.RESUME):
                    self._move(process, State.SUSPENDED if signal is ProcessSignal.SUSPEND else State.RUNNING)
                elif not ctrl.applied and reacquired:
                    self.release_process_slot(process_id, "suspended")
            self._record_control(process, signal.value, ctrl)
            return ctrl

    async def cancel(
        self,
        process_id: str,
        policy: CancellationPolicy = CancellationPolicy.SELF,
    ) -> dict[str, ControlResult]:
        if not isinstance(policy, CancellationPolicy):
            raise ValueError("typed cancellation policy required")
        process = self.processes[process_id]
        exec_name = self.executor_name(process)
        verdict = self.authority.authorize(process_id, Resource.EXECUTOR, "control", exec_name)
        if not verdict.allowed:
            ctrl = ControlResult(True, False, verdict.reason)
            self._record_control(process, "cancel", ctrl)
            return {process_id: ctrl}

        outcomes: dict[str, ControlResult] = {}
        if policy is CancellationPolicy.TREE:
            for child_id in [proc.process_id for proc in self.processes.values() if proc.parent_id == process_id]:
                outcomes.update(await self.cancel(child_id, policy))

        if process_id in self.tasks:
            await self.started[process_id].wait()
        async with self.locks[process_id]:
            if process.state in TERMINAL:
                ctrl = ControlResult(True, False, "already_terminal")
            elif process.state is State.PENDING or process_id in self.parked:
                park = self.parked.pop(process_id, None)
                self.unparked.pop(process_id, None)
                self.results[process_id] = Outcome(OutcomeStatus.CANCELLED, "cancelled")
                self._move(process, State.CANCELLED)
                self.budgets.release(process_id)
                self._drop_checkpoint(process_id)
                if park is not None:
                    park.woken.set()
                ctrl = ControlResult(True, True, "cancelled")
            else:
                ctrl = await self.executors[exec_name].cancel(process.attempt_id)
            self._record_control(process, "cancel", ctrl)
            outcomes[process_id] = ctrl

        if ctrl.applied and process_id in self.tasks:
            await asyncio.shield(self.tasks[process_id])
        return outcomes

    def _stage_verified_proposals(self, process: Process, snapshot_id: str, files: tuple[tuple[str, bytes], ...]) -> None:
        pid = process.process_id
        try:
            by_path = dict(files)
            self.proposed[pid] = tuple(
                prop.to_effect(pid, process.attempt_id, snapshot_id, by_path) for prop in proposals_from_files(files)
            )
        except ProposalError as exc:
            self.proposed[pid] = exc
        except ValueError:
            self.proposed[pid] = ProposalError(".praxis/effects/", "invalid_effect")
        try:
            self.memory_proposed[pid] = memory_proposals(files)
        except MemoryProposalError as exc:
            self.memory_proposed[pid] = exc
        if not Contract.from_json(json.dumps(process.spec.contract)).decides:
            # Nothing was verified, so nothing may leave the workspace (PRAXIS-INV-01).
            if self.proposed[pid] and not isinstance(self.proposed[pid], ProposalError):
                self.proposed[pid] = ProposalError(".praxis/effects/", "contract_required")
            if self.memory_proposed[pid] and not isinstance(self.memory_proposed[pid], MemoryProposalError):
                self.memory_proposed[pid] = MemoryProposalError(".praxis/memory/", "contract_required")

    async def _verify(self, process: Process, handle: WorkspaceHandle) -> VerificationReport:
        pid = process.process_id
        self.authority.require(pid, Resource.WORKSPACE, "snapshot", pid)
        snapshot = self.workspaces.snapshot(handle)
        files = _extract_snapshot_files(self.workspaces.root / "blobs", snapshot)
        source = ValidationInput(pid, process.attempt_id, snapshot.snapshot_id, files)
        contract = Contract.from_json(json.dumps(process.spec.contract))

        check_results: list[CheckResult] = []
        checks = (*contract.invariants, *contract.validators)
        if checks:
            inv_id, inv_event_id = self.invocations[pid]
            inv_trace = self._trace_for(pid).child("attempt", process.attempt_id).child("executor", inv_id)
        for check in checks:
            validator = self.validators.get(check.validator)
            if validator is None:
                res = CheckResult(check.check_id, CheckStatus.UNAVAILABLE, "validator_unavailable")
            else:
                try:
                    res = await validator.validate(source, check)
                    if res.check_id != check.check_id:
                        raise ValueError("validator identity mismatch")
                except Exception:
                    res = CheckResult(check.check_id, CheckStatus.ERROR, "validator_error")
            check_results.append(res)
            val_run_id = fresh_uuid()
            payload = json.loads(res.to_json())
            payload["trace"] = json.loads(inv_trace.child("validator", val_run_id).to_json())
            payload["lineage"] = Lineage(
                pid, process.attempt_id, (inv_event_id,), invocation_id=inv_id, validator_run_id=val_run_id
            ).to_json()
            self._emit(process, "contract.checked", payload)

        report = evaluate(contract, source, tuple(check_results))
        self.verification[pid] = report
        self.proposed.pop(pid, None)
        self.memory_proposed.pop(pid, None)
        if report.approved:
            self._stage_verified_proposals(process, snapshot.snapshot_id, source.files)
        self._emit(
            process,
            "contract.evaluated",
            {
                "approved": report.approved,
                "snapshot_id": report.snapshot_id,
                "missing_outputs": list(report.missing_outputs),
                "required_failures": list(report.required_failures),
                "advisory_failures": list(report.advisory_failures),
                "artifacts": [
                    {"path": path, "sha256": sha256_hex(content), "bytes": len(content)}
                    for path, content in files if path in contract.required_outputs
                ],
            },
        )
        return report

    def _release_staged(
        self,
        process: Process,
        bucket: dict[str, Any],
        prefix: str,
        error_type: type[Exception],
        payload_key: str,
        encode: Callable[[Any], list[Any]],
    ) -> Any:
        staged = bucket.pop(process.process_id, None)
        if staged is None or process.state is not State.COMPLETED:
            return None
        report = self.verification.get(process.process_id)
        snap_id = None if report is None else report.snapshot_id
        if isinstance(staged, error_type):
            self._emit(
                process,
                f"{prefix}.proposals_rejected",
                {
                    "attempt_id": process.attempt_id,
                    "snapshot_id": snap_id,
                    "path": getattr(staged, "path", None),
                    "reason": getattr(staged, "reason", str(staged)),
                },
            )
            return None
        if not staged:
            return None
        self._emit(
            process,
            f"{prefix}.proposed",
            {"attempt_id": process.attempt_id, "snapshot_id": snap_id, payload_key: encode(staged)},
        )
        return staged

    def _release_memory(self, process: Process) -> None:
        self._release_staged(process, self.memory_proposed, "memory", MemoryProposalError, "proposals", list)

    def _release_proposals(self, process: Process) -> None:
        effects = self._release_staged(
            process, self.proposed, "effects", ProposalError, "effects", lambda items: [eff.to_json() for eff in items]
        )
        if effects and self.proposal_sink is not None:
            try:
                self.proposal_sink.propose(process.process_id, effects)
            except Exception:
                self._emit(process, "effects.staging_failed", {"attempt_id": process.attempt_id})

    def proposals(self) -> tuple[tuple[str, tuple[Effect, ...]], ...]:
        collected: dict[str, tuple[Effect, ...]] = {}
        for ev in self.events:
            if ev.type != "effects.proposed":
                continue
            proc = self.processes.get(ev.process_id)
            if proc is None or proc.state is not State.COMPLETED or ev.payload.get("attempt_id") != proc.attempt_id:
                continue
            collected[ev.process_id] = tuple(Effect.from_json(raw) for raw in ev.payload["effects"])
        return tuple(collected.items())

    async def retry(self, process_id: str, policy: RetryPolicy, *, start: bool = True) -> str:
        process = self.processes[process_id]
        self.authority.require(process_id, Resource.EXECUTOR, "control", self.executor_name(process))
        async with self.locks[process_id]:
            if process.state is not State.FAILED:
                raise RetryError("process_not_failed")
            outcome = self.results.get(process_id)
            if outcome is None or outcome.status is OutcomeStatus.COMPLETED or not (
                outcome.retryable or outcome.reason in policy.retryable_reasons
            ):
                raise RetryError("outcome_not_retryable")
            attempt_count = process.counted_attempts
            if attempt_count >= policy.max_attempts:
                raise RetryError("retry_exhausted")
            blocker = _replay_blocker(self._durable_events(), _subtree_process_ids(self.processes, process_id))
            if blocker is not None:
                raise RetryError(blocker)
            if policy.backoff_seconds:
                await asyncio.sleep(policy.backoff_seconds * (2 ** (attempt_count - 1)))
            self.budgets.reactivate(process_id)
            prior_attempt = process.attempt_id
            process.new_attempt()
            self._persist(
                process,
                Event(
                    process_id,
                    "process.retry",
                    {
                        "previous_attempt_id": prior_attempt,
                        "attempt_id": process.attempt_id,
                        "attempt_number": attempt_count + 1,
                        "backoff_seconds": policy.backoff_seconds,
                    },
                    parent_id=process.parent_id,
                ),
            )
            self._new_attempt_state(process_id)
            if start:
                self.start(process_id)
            return process.attempt_id

    def _replay_journal_event(self, ev: Event) -> None:
        kind = ev.type
        if kind == "candidate.isolated":
            self.deferred_commits.add(ev.process_id)
        elif kind == "process.created":
            if isinstance(ev.payload.get("grant"), dict):
                self.grants[ev.process_id] = AuthorityGrant.from_dict(ev.payload["grant"])
            root = ev.payload.get("canonical_root")
            if isinstance(root, str) and self.processes[ev.process_id].state is not State.COMPLETED:
                try:
                    self.canonical_targets[ev.process_id] = CanonicalDirectory.open(Path(root))
                except (OSError, WorkspaceError):
                    self.lost_canonical.add(ev.process_id)  # never made anew: that would hide the loss
        elif kind == "candidate.released":
            self.deferred_commits.discard(ev.process_id)
        elif kind in ("capability.issued", "capability.delegated"):
            raw_cap = ev.payload.get("capability")
            if isinstance(raw_cap, str):
                cap = Capability.from_json(raw_cap)
                if cap.recipient != ev.process_id:
                    raise ValueError("corrupt capability provenance")
                self.authority.grants[cap.capability_id] = cap
        elif kind == "capability.revoked":
            self.authority.revoked.add(ev.payload["capability_id"])
        elif kind == "usage.recorded":
            self.usage.record(ev.process_id, ev.payload["attempt_id"], ev.payload["usage_id"], ev.payload["values"], emit=False)
        elif kind == "process.result":
            res = ProcessResult.from_json(ev.payload["result"])
            if res.verification is not None:
                self.verification[res.process_id] = res.verification
        elif kind == "process.outcome":
            self.results[ev.process_id] = Outcome.from_json(json.dumps(ev.payload))

    def _restore_staged_transaction(self, process_id: str, record: dict[str, object]) -> None:
        proc = self.processes.get(process_id)
        snap_id, ws_id = str(record.get("snapshot_id")), str(record.get("workspace_id"))
        reason: str | None = None
        canonical: CanonicalDirectory | None = None
        handle: WorkspaceHandle | None = None
        baseline_snap: Snapshot | None = None

        report = self.verification.get(process_id)
        if proc is None or proc.state is not State.COMPLETED or record.get("attempt_id") != proc.attempt_id:
            reason = "process_not_completed"
        elif report is None or report.approved is not True or report.snapshot_id != snap_id:
            reason = "verification_unavailable"
        else:
            try:
                canonical = CanonicalDirectory.open(Path(str(record["canonical_root"])))
            except (WorkspaceError, OSError, KeyError):
                reason = "canonical_missing"
            else:
                if canonical.revision != record.get("baseline_revision"):
                    reason = "stale_baseline"

        if reason is None:
            try:
                handle = WorkspaceHandle(ws_id, process_id, "local")
                staged_snap = self.workspaces.snapshot(handle)
            except WorkspaceError:
                staged_snap = None
            if staged_snap is None:
                reason = "snapshot_missing"
            elif staged_snap.snapshot_id != snap_id:
                reason = "snapshot_mismatch"
            else:
                try:
                    baseline_snap = self.workspaces.load_snapshot(ws_id, str(record.get("baseline_snapshot_id")))
                except WorkspaceError:
                    reason = "baseline_missing"

        if reason is not None:
            self.abandoned_transactions[process_id] = reason
            self.events.append(
                Event(
                    process_id,
                    "transaction.abandoned",
                    {"reason": reason, "workspace_id": ws_id, "snapshot_id": snap_id},
                    parent_id=None if proc is None else proc.parent_id,
                )
            )
            return

        assert proc is not None and canonical is not None and handle is not None and baseline_snap is not None
        baseline_rev = str(record["baseline_revision"])
        self.handles[process_id] = handle
        self.canonical_targets[process_id] = canonical
        self.staged_transactions[process_id] = WorkspaceTransaction.resume(
            self.workspaces, handle, canonical, baseline_rev, baseline_snap
        )
        self._emit(proc, "transaction.recovered", {"workspace_id": ws_id, "snapshot_id": snap_id, "baseline_revision": baseline_rev})

    def recover_records(self) -> None:
        if not isinstance(self.records, ProcessStore):
            raise ValueError("recovery requires a process store")
        if self.tasks:
            raise ValueError("cannot recover over running work")

        loaded = {pid: self.records.load(pid) for pid in self.records.list_processes()}
        self.processes = loaded
        parent_map = {pid: proc.parent_id for pid, proc in loaded.items()}
        children_map: dict[str, list[str]] = {pid: [] for pid in loaded}
        for pid, parent_id in parent_map.items():
            if parent_id is not None and parent_id in children_map:
                children_map[parent_id].append(pid)

        self.authority.parents = dict(parent_map)
        self.usage.parents = dict(parent_map)
        self.usage._children = {pid: list(kids) for pid, kids in children_map.items()}
        self.budgets.parents = dict(parent_map)
        self.budgets._children = {pid: list(kids) for pid, kids in children_map.items()}
        self.budgets.limits = {pid: ResourceBudget.from_json(json.dumps(proc.spec.budget)) for pid, proc in loaded.items()}
        self.budgets.active = {pid for pid, proc in loaded.items() if proc.state not in TERMINAL}
        for pid in loaded:
            self.started[pid] = asyncio.Event()
            self.locks[pid] = asyncio.Lock()

        self.events[:] = [entry.event for entry in self.records.read_events()]
        for ev in list(self.events):
            self._replay_journal_event(ev)

        self._recover_parked()
        self._recover_commits()
        pending, abandoned = staged_transactions(self.events)
        self.abandoned_transactions = abandoned
        for pid, record in pending.items():
            self._restore_staged_transaction(pid, record)

    def settle_interrupted(self, executors: Collection[str]) -> tuple[str, ...]:
        """Fail work that these executors ran inside a process that is gone, so that its owner can retry it.

        Call it after ``recover_records`` and only for executors that cannot outlive their kernel: a remote
        worker may still be at work. Whether a retry is safe is decided there, from the journal.
        """
        if self.tasks:
            raise ValueError("cannot settle over running work")
        interrupted = [
            proc for proc in self.processes.values()
            if proc.state in (State.RUNNING, State.SUSPENDED) and proc.spec.executor in executors
            and proc.process_id not in self.parked
        ]
        for proc in interrupted:
            pid = proc.process_id
            outcome: Outcome | None = None
            dispatched = False
            for ev in self._durable_events(pid):
                if ev.type == "process.retry":
                    outcome, dispatched = None, False
                elif ev.type == "process.outcome":
                    outcome = Outcome.from_json(json.dumps(ev.payload))
                elif ev.type == "worker.dispatch_pending":
                    dispatched = True
            if dispatched:
                continue  # placed on a worker by an earlier configuration
            # An outcome that was journaled before the end stays, unless it needs the verdict that was lost.
            journaled = outcome is not None and outcome.status is not OutcomeStatus.COMPLETED
            if outcome is None or not journaled:
                executor = self.executors.get(proc.spec.executor)
                is_local = proc.spec.executor == "local" or (executor is not None and executor.descriptor.name == "local")
                reason = "local_host_restarted" if is_local else "host_restarted"
                outcome = Outcome(OutcomeStatus.UNAVAILABLE, reason, retryable=True)
            self.verification.pop(pid, None)  # of an earlier attempt
            if self.generations is not None:
                self.generations.tombstone(pid)
            self.results[pid] = outcome
            if not journaled:
                self._emit(proc, "process.outcome", json.loads(outcome.to_json()))
            self._move(proc, outcome.process_state(verified=False))
            self._emit(proc, "process.result", {"result": self.result(pid).to_json()})
            self.budgets.release(pid)
        return tuple(proc.process_id for proc in interrupted if proc.state in TERMINAL)

    def _recover_commits(self) -> None:
        """Journal a publication that a crash separated from its event, so that it blocks a second one."""
        known = {ev.event_id for ev in self.events}
        for pid, canonical in self.canonical_targets.items():
            try:
                receipt = WorkspaceTransaction.receipt_of(canonical)
            except (OSError, ValueError):
                continue
            if receipt is not None and receipt.process_id == pid and receipt.event_id not in known:
                self.events.append(receipt)

    def report_usage(self, process_id: str, attempt_id: str, usage_id: str, values: dict[str, int]) -> None:
        process = self.processes[process_id]
        if process.attempt_id != attempt_id or process.state not in (State.RUNNING, State.SUSPENDED):
            raise ValueError("usage report from inactive attempt")
        check_nonneg_metrics(values, MEASURES, "invalid resource usage")
        if usage_id not in self.usage.entries:
            self.budgets.check(process_id, {dim: amount for dim, amount in values.items() if dim in RESOURCES})
        self.usage.record(process_id, attempt_id, usage_id, values)

    def result(self, process_id: str) -> ProcessResult:
        process = self.processes[process_id]
        latest_effects: dict[str, Effect] = {}
        for ev in self._durable_events(process_id):
            if ev.process_id == process_id and ev.type.startswith("effect.") and "effect" in ev.payload:
                eff = Effect.from_json(ev.payload["effect"])
                latest_effects[eff.effect_id] = eff
        return ProcessResult(
            process_id,
            process.attempt_id,
            process.state,
            self.results[process_id],
            verification=self.verification.get(process_id),
            effects=tuple(latest_effects.values()),
            usage=self.usage.total(process_id),
        )

    async def _resolve_context(self, process: Process) -> dict[str, object]:
        resolved: dict[str, object] = {}
        for raw_dep in process.spec.context:
            dep = ContextDependency.from_dict(raw_dep)
            provider = self.context_providers.get(dep.provider)
            if provider is None:
                resp = ContextResponse("unavailable", reason="provider_not_found")
            else:
                try:
                    resp = bound_response(dep.request, await asyncio.wait_for(provider.query(dep.request), _CONTEXT_TIMEOUT))
                except Exception:
                    resp = ContextResponse("unavailable", reason="context_provider_error")
            prior = self._latest_event_id(process.process_id)
            resp_payload = json.loads(json.dumps(asdict(resp)))
            lineage = Lineage(process.process_id, process.attempt_id, () if prior is None else (prior,))
            self._emit(
                process,
                "context.resolved",
                {"context_id": dep.context_id, "provider": dep.provider, "required": dep.required, "response": resp_payload, "lineage": lineage.to_json()},
            )
            resolved[dep.context_id] = resp_payload
            if dep.required and (resp.status == "unavailable" or not resp.items):
                raise RequiredContextUnavailable(dep.context_id)
        return resolved
