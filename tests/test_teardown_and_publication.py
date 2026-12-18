"""Issue #325: retention protects active snapshots, teardown is safe, publication replays are frozen, decisions lock per process."""

import asyncio
import json
import stat

import pytest

from praxis.executors.outcomes import OutcomeStatus
from praxis.kernel.effects import artifact_publish
from praxis.kernel.events import Event
from praxis.kernel.lifecycle import State
from praxis.kernel.process import Process
from praxis.kernel.spec import ProcessSpec
from praxis.knowledge.publication import PublicationResult
from praxis.workspaces import retention as retention_module
from praxis.workspaces.local import LocalWorkspaces
from praxis.workspaces.retention import RetentionPolicy, sweep

from test_retention import LATER, boot, run


def manifests(tmp_path):
    return {p.name for p in (tmp_path / "workspaces" / "snapshots").iterdir()}


@pytest.mark.parametrize("latest", ["effect.proposed", "effect.approved", "effect.applying"])
def test_snapshot_of_an_active_artifact_publish_effect_survives(tmp_path, latest):
    async def go():
        kernel, store, workspaces = boot(tmp_path)
        done = await run(kernel, "artifact")
        snap = workspaces.snapshot(kernel.handles[done]).snapshot_id
        proc = kernel.processes[done]
        effect = artifact_publish(done, proc.attempt_id, "bucket", f"{snap}:answer", "text/plain")
        kernel.events.append(Event(done, latest, {"effect_id": effect.effect_id, "effect": effect.to_json()}))
        sweep(store, workspaces, RetentionPolicy(workspace_days=0), now=LATER, dry_run=False)
        assert snap in manifests(tmp_path)
        # Once the effect settles, the snapshot is no longer pinned.
        kernel.events.append(Event(done, "effect.applied", {"effect_id": effect.effect_id, "effect": effect.to_json()}))
        sweep(store, workspaces, RetentionPolicy(workspace_days=0), now=LATER, dry_run=False)
        assert snap not in manifests(tmp_path)
        store.close()
    asyncio.run(go())


def test_snapshot_of_an_unmaterialized_verified_plan_survives(tmp_path, monkeypatch):
    async def go():
        kernel, store, workspaces = boot(tmp_path)
        done = await run(kernel, "plan")
        snap = workspaces.snapshot(kernel.handles[done]).snapshot_id
        kernel.events.append(Event(done, "contract.evaluated", {"approved": True, "snapshot_id": snap}))
        monkeypatch.setattr(retention_module, "_awaits_materialization", lambda proc: proc.process_id == done)
        sweep(store, workspaces, RetentionPolicy(workspace_days=0), now=LATER, dry_run=False)
        assert snap in manifests(tmp_path)
        kernel.events.append(Event(done, "plan.materialized", {"graph_id": "g"}))
        sweep(store, workspaces, RetentionPolicy(workspace_days=0), now=LATER, dry_run=False)
        assert snap not in manifests(tmp_path)
        store.close()
    asyncio.run(go())


def test_awaits_materialization_requires_a_completed_plan_contract():
    contract = {"required_outputs": ["plan.json"], "validators": [{"check_id": "p", "validator": "plan"}]}
    planner = Process(ProcessSpec("plan", "fake", contract=contract))
    assert not retention_module._awaits_materialization(planner)  # still pending
    planner.move(State.RUNNING)
    planner.move(State.COMPLETED)
    assert retention_module._awaits_materialization(planner)
    plain = Process(ProcessSpec("plain", "fake"))
    plain.move(State.RUNNING)
    plain.move(State.COMPLETED)
    assert not retention_module._awaits_materialization(plain)


def test_destroy_removes_workload_created_read_only_directories(tmp_path):
    workspaces = LocalWorkspaces(tmp_path / "ws")
    handle = workspaces.create("p")
    root = workspaces.path_for(handle, "p")
    locked = root / "a" / "b"
    locked.mkdir(parents=True)
    (locked / "f").write_text("x")
    locked.chmod(0o500)
    (root / "a").chmod(0o500)
    root.chmod(0o500)
    workspaces.destroy(handle)
    assert not root.exists()


def test_destroy_does_not_chmod_through_symlinks(tmp_path):
    outside = tmp_path / "outside"
    outside.mkdir()
    outside.chmod(0o500)
    workspaces = LocalWorkspaces(tmp_path / "ws")
    handle = workspaces.create("p")
    root = workspaces.path_for(handle, "p")
    (root / "link").symlink_to(outside)
    workspaces.destroy(handle)
    assert stat.S_IMODE(outside.stat().st_mode) == 0o500
    outside.chmod(0o700)


def test_a_failing_rollback_runs_once_and_the_process_still_settles(tmp_path, monkeypatch):
    from praxis.workspaces import transaction as tx_module
    from praxis.workspaces.transaction import CanonicalDirectory, WorkspaceTransaction

    calls = []

    def broken_rollback(self):
        calls.append(1)
        raise OSError("disk gone")

    monkeypatch.setattr(WorkspaceTransaction, "rollback", broken_rollback)

    async def go():
        kernel, store, _ = boot(tmp_path)
        canonical = CanonicalDirectory(tmp_path / "canonical")
        from praxis.kernel.capabilities import Resource
        proc = kernel.create(ProcessSpec("t", "writer", contract={"required_outputs": ["missing"]}), canonical=canonical)
        kernel.authority.issue(proc.process_id, Resource.FILESYSTEM, frozenset({"read", "write"}), str(canonical.root))
        kernel.start(proc.process_id)
        outcome = await asyncio.wait_for(kernel.tasks[proc.process_id], 10)
        assert proc.state in (State.FAILED, State.COMPLETED) and proc.state is not State.RUNNING
        assert outcome.status is OutcomeStatus.FAILED
        assert calls == [1]
        assert any(e.type == "workspace.rollback_failed" for e in kernel.events)
        store.close()
    assert tx_module is not None
    asyncio.run(go())


def test_publisher_publishes_the_frozen_journal_result(tmp_path, monkeypatch):
    from test_host import Noesis
    from test_host_operations import data
    from praxis.host.app import build_host
    from praxis.host.config import parse_host_config

    async def go():
        cfg = data(tmp_path, noesis={"base_url": "https://noesis.example", "token_env": "T", "publication": "manual"})
        host = build_host(parse_host_config(cfg), noesis_transport=Noesis())
        proc = host.kernel.create(ProcessSpec("t", "fake"))
        host.kernel.start(proc.process_id)
        await host.kernel.tasks[proc.process_id]
        seen = []

        async def capture(result, lineage=()):
            seen.append((result, lineage))
            return PublicationResult("accepted", "ok", "doc")

        monkeypatch.setattr(host.publisher.service, "publish", capture)
        monkeypatch.setattr(host.kernel, "result", lambda pid: (_ for _ in ()).throw(AssertionError("live result used")))
        receipt = await host.publisher.publish(proc.process_id)
        assert receipt.status == "accepted"
        frozen = [e for e in host.store.read_events(proc.process_id) if e.event.type == "process.result"][-1]
        assert json.loads(seen[0][0].to_json()) == json.loads(frozen.event.payload["result"])
        assert seen[0][1][-1].type == "process.result"
        host.close()
    asyncio.run(go())


def test_memory_claim_in_progress_is_not_resent(tmp_path):
    from praxis.kernel.authority import Authority
    from praxis.knowledge.policy import PublicationService
    from praxis.storage.sqlite import SQLiteStore

    store = SQLiteStore(tmp_path / "db")
    service = PublicationService(store, Authority(), exporter=None, target="noesis")
    assert service._claim_memory("k", "d") is None
    assert service._claim_memory("k", "d") == "in_progress"
    assert service._claim_memory("k", "other") == "conflict"
    store.close()


def test_decide_effect_locks_per_process_and_replays_a_settled_rejection(tmp_path):
    from test_cov_host_runtime import decide, envelope, staged
    from test_host_signed_decisions import Sender

    async def go():
        host, _, effect = await staged(tmp_path, Sender())
        signed = envelope(effect, outcome="REJECT", key="idem-reject")
        status, body = await decide(host, effect, signed)
        assert status == 200 and body["effect"]["status"] == "rejected"
        assert effect.process_id in host.control.operation_locks
        assert "decision:" + effect.effect_id not in host.control.operation_locks
        # Simulate a crash after the rejection committed but before the response was stored.
        with host.store._transaction() as conn:
            conn.execute("DELETE FROM host_effect_decisions")
        status, replay = await decide(host, effect, signed)
        assert status == 200 and replay["effect"]["status"] == "rejected"
        host.close()
    asyncio.run(go())
