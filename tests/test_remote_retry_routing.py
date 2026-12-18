"""Issue #323: retries and materialized plans route through start_process()."""

import asyncio

from praxis.executors.fake import FakeExecutor
from praxis.executors.outcomes import Outcome, OutcomeStatus
from praxis.host.app import build_host
from praxis.kernel.authority import Authority
from praxis.kernel.lifecycle import State
from praxis.kernel.retry import RetryPolicy
from praxis.kernel.runtime import Kernel
from praxis.kernel.spec import ProcessSpec
from praxis.storage.memory import MemoryStore
from praxis.storage.migrations import migrate
from praxis.storage.protocol import StoreError
from praxis.validators.plan import PlanValidator
from praxis.workspaces.local import LocalWorkspaces

from test_host_effects import MODULO, call
from test_host_remote import DISPATCH, SPEC, host_config


def test_control_retry_of_a_remote_process_goes_back_through_placement(tmp_path):
    async def go():
        host = build_host(host_config(tmp_path), environ={"PRAXIS_DISPATCH_TOKEN": DISPATCH})
        status, body = await call(host.app, "POST", "/v1/processes", MODULO, SPEC, user="alice")
        pid = body["process_id"]
        first_task = host.remote.tasks[pid]
        first = await asyncio.wait_for(first_task, 10)
        assert first.reason == "no_compatible_worker"
        assert pid not in host.remote.tasks  # finished tasks are pruned
        attempt = host.kernel.processes[pid].attempt_id
        status, resp = await call(host.app, "POST", f"/v1/processes/{pid}/control", MODULO,
                                  {"operation": "retry", "attempt_id": attempt}, user="alice")
        assert status == 200, resp
        second_task = host.remote.tasks[pid]
        assert second_task is not first_task
        second = await asyncio.wait_for(second_task, 10)
        # The kernel never tried to run the remote executor name locally.
        assert second.reason == "no_compatible_worker" and second.reason != "executor_not_found"
        assert host.kernel.processes[pid].attempt_id != attempt
        host.close()
    asyncio.run(go())


def test_remote_run_does_not_fail_an_already_cancelled_process(tmp_path):
    async def go():
        host = build_host(host_config(tmp_path), environ={"PRAXIS_DISPATCH_TOKEN": DISPATCH})
        from praxis.kernel.spec import ProcessSpec as Spec
        proc = host.kernel.create(Spec.from_json(__import__("json").dumps(SPEC)))
        await host.kernel.cancel(proc.process_id)
        assert proc.state is State.CANCELLED
        outcome = await host.remote.run(proc.process_id, "remote")
        assert outcome.status is OutcomeStatus.CANCELLED
        assert proc.state is State.CANCELLED
        host.close()
    asyncio.run(go())


def test_host_plan_validator_accepts_remote_executors(tmp_path):
    host = build_host(host_config(tmp_path), environ={"PRAXIS_DISPATCH_TOKEN": DISPATCH})
    validator = host.kernel.validators["plan"]
    assert isinstance(validator, PlanValidator)
    assert "remote" in validator.executors() and "fake" in validator.executors()
    assert host.control.planning is not None and host.control.planning.start == host.control.start_process
    host.close()


def test_retry_clears_stale_per_attempt_state(tmp_path):
    async def go():
        fake = FakeExecutor(Outcome(OutcomeStatus.FAILED, "boom", retryable=True))
        kernel = Kernel(MemoryStore(), LocalWorkspaces(tmp_path), {"fake": fake},
                        authority=Authority(execution_defaults=frozenset({"fake"})))
        proc = kernel.create(ProcessSpec("t", "fake"))
        pid = proc.process_id
        kernel.start(pid)
        await kernel.tasks[pid]
        assert proc.state is State.FAILED
        kernel.verification[pid] = object()  # type: ignore[assignment]
        kernel.assignments[pid] = "fake"
        kernel.invocations[pid] = ("i", "e")
        kernel.handles[pid] = object()  # type: ignore[assignment]
        await kernel.retry(pid, RetryPolicy(max_attempts=3), start=False)
        for table in (kernel.verification, kernel.assignments, kernel.results, kernel.handles, kernel.invocations):
            assert pid not in table
    asyncio.run(go())


def test_migrate_does_not_mask_store_errors(tmp_path):
    import sqlite3
    conn = sqlite3.connect(tmp_path / "db")
    conn.execute("PRAGMA user_version = 1000")
    try:
        migrate(conn)
    except StoreError as exc:
        assert str(exc) == "unsupported_store_version"
    else:
        raise AssertionError("expected StoreError")
    finally:
        conn.close()
