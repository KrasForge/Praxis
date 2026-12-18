"""Public contract tests for RetentionError, DAY_SECONDS, RetentionPolicy, and workspace sweeps."""

from datetime import datetime, timezone
import json
from pathlib import Path
import shutil

import pytest

from praxis.kernel.events import Event
from praxis.kernel.lifecycle import State
from praxis.kernel.process import Process
from praxis.kernel.spec import ProcessSpec
from praxis.storage.journal import EventJournal
from praxis.storage.memory import MemoryStore
from praxis.storage.protocol import ProcessStore
from praxis.storage.sqlite import SQLiteStore
from praxis.workspaces.local import LocalWorkspaces
from praxis.workspaces.retention import DAY_SECONDS, RetentionError, RetentionPolicy, sweep
from praxis.workspaces.transaction import CanonicalDirectory, WorkspaceTransaction
from praxis.validators.policy import VerificationReport

BASE_EPOCH = 1_700_000_000.0


def iso_at(epoch: float) -> str:
    return datetime.fromtimestamp(epoch, timezone.utc).isoformat()


def pid_for(index: int) -> str:
    return f"00000000-0000-4000-8000-{index:012d}"


def save_process(
    store: ProcessStore,
    index: int,
    state: State,
    *,
    created_at: float = BASE_EPOCH,
    terminal_at: float | None = None,
    extra_events: tuple[Event, ...] = (),
) -> Process:
    proc = Process(ProcessSpec("task", "fake"), process_id=pid_for(index))
    if state == State.RUNNING:
        proc.move(State.RUNNING)
    elif state == State.SUSPENDED:
        proc.move(State.RUNNING)
        proc.move(State.SUSPENDED)
    elif state == State.COMPLETED:
        proc.move(State.RUNNING)
        proc.move(State.COMPLETED)
    elif state == State.FAILED:
        proc.move(State.FAILED)
    elif state == State.CANCELLED:
        proc.move(State.CANCELLED)

    events: list[Event] = [
        Event(proc.process_id, "process.created", {}, event_id=f"ev-create-{index}", timestamp=iso_at(created_at))
    ]
    if terminal_at is not None:
        events.append(
            Event(
                proc.process_id,
                "process.state",
                {"state": state.value},
                event_id=f"ev-term-{index}",
                timestamp=iso_at(terminal_at),
            )
        )
    events.extend(extra_events)
    store.save(proc, tuple(events))
    return proc


def test_day_seconds_retention_error_and_policy_boundaries() -> None:
    assert DAY_SECONDS == 86_400
    assert isinstance(DAY_SECONDS, int)
    assert issubclass(RetentionError, ValueError)
    assert RetentionError.code == "invalid_retention_policy"

    default_policy = RetentionPolicy()
    assert default_policy.workspace_days is None
    assert default_policy.canonical_revisions is None
    assert default_policy == RetentionPolicy(None, None)

    min_policy = RetentionPolicy(workspace_days=0, canonical_revisions=0)
    max_policy = RetentionPolicy(workspace_days=36_500, canonical_revisions=36_500)
    assert (min_policy.workspace_days, min_policy.canonical_revisions) == (0, 0)
    assert (max_policy.workspace_days, max_policy.canonical_revisions) == (36_500, 36_500)
    assert {min_policy: "min", max_policy: "max"}[RetentionPolicy(0, 0)] == "min"

    for bad in (-1, -100, 36_501, True, False, 0.0, 1.5, "7"):
        with pytest.raises(RetentionError, match=r"^workspace_days must be an integer from 0 to 36500$") as ws_exc:
            RetentionPolicy(workspace_days=bad)  # type: ignore[arg-type]
        assert isinstance(ws_exc.value, ValueError)
        assert ws_exc.value.code == "invalid_retention_policy"

        with pytest.raises(
            RetentionError,
            match=r"^canonical_revisions must be an integer from 0 to 36500$",
        ) as rev_exc:
            RetentionPolicy(canonical_revisions=bad)  # type: ignore[arg-type]
        assert isinstance(rev_exc.value, ValueError)
        assert rev_exc.value.code == "invalid_retention_policy"


def test_disabled_and_selective_policies_only_run_enabled_parts(tmp_path: Path) -> None:
    store = MemoryStore()
    workspaces = LocalWorkspaces(tmp_path / "workspaces")
    canonical = CanonicalDirectory(tmp_path / "canonical")
    other = LocalWorkspaces(tmp_path / "other")

    proc = save_process(store, 1, State.COMPLETED, terminal_at=BASE_EPOCH)
    handle = workspaces.create(proc.process_id)
    (workspaces.path_for(handle, proc.process_id) / "data.bin").write_bytes(b"abcdef")
    workspaces.snapshot(handle)

    pub_handle = other.create("pub")
    tx = WorkspaceTransaction(other, pub_handle, canonical)
    (other.path_for(pub_handle, "pub") / "f.txt").write_text("v1", encoding="utf-8", newline="\n")
    snap = other.snapshot(pub_handle)
    tx.commit(VerificationReport(snap.snapshot_id, True, (), (), (), (), True))

    later = BASE_EPOCH + 10 * DAY_SECONDS
    missing_canon = tmp_path / "does_not_exist"

    # Both None: dry run changes nothing and writes no audit report.
    dry_empty = sweep(store, workspaces, RetentionPolicy(), canonical=[canonical.root, missing_canon], now=later)
    assert dry_empty.dry_run is True
    assert dry_empty.swept_at == iso_at(later)
    assert dry_empty.removed == ()
    assert dry_empty.kept == ()
    assert dry_empty.removed_bytes == 0
    assert not (workspaces.root / "retention").exists()

    # Both None with dry_run=False still writes an empty audit JSON, removes nothing.
    applied_empty = sweep(
        store,
        workspaces,
        RetentionPolicy(),
        canonical=[canonical.root, missing_canon],
        dry_run=False,
        now=later,
    )
    assert applied_empty.dry_run is False
    assert applied_empty.removed == ()
    assert applied_empty.kept == ()
    audit_path = workspaces.root / "retention" / f"{int(later * 1000)}.json"
    assert audit_path.is_file()
    assert audit_path.read_text(encoding="utf-8") == applied_empty.to_json()
    assert (workspaces.data / handle.workspace_id).is_dir()
    assert len(list(canonical.versions.iterdir())) == 2

    # workspace_days enabled, canonical_revisions disabled: canonical paths (even missing) are untouched.
    ws_only = sweep(
        store,
        workspaces,
        RetentionPolicy(workspace_days=0, canonical_revisions=None),
        canonical=[canonical.root, missing_canon],
        dry_run=True,
        now=later,
    )
    assert any(item.kind == "workspace" for item in ws_only.removed)
    assert not any(item.kind == "revision" for item in ws_only.removed)
    assert not any(item.reason == "canonical_missing" for item in ws_only.kept)

    # canonical_revisions enabled, workspace_days disabled: workspaces and snapshots are untouched.
    rev_only = sweep(
        store,
        workspaces,
        RetentionPolicy(workspace_days=None, canonical_revisions=0),
        canonical=[canonical.root],
        dry_run=True,
        now=later,
    )
    assert [item.kind for item in rev_only.removed] == ["revision"]
    assert rev_only.kept == ()


def test_workspace_cutoff_exact_boundary_all_lifecycle_states_and_nested_bytes(tmp_path: Path) -> None:
    store = SQLiteStore(tmp_path / "runtime.db")
    workspaces = LocalWorkspaces(tmp_path / "workspaces")
    try:
        term_completed = save_process(store, 1, State.COMPLETED, terminal_at=BASE_EPOCH)
        term_failed = save_process(store, 2, State.FAILED, terminal_at=BASE_EPOCH)
        term_cancelled = save_process(store, 3, State.CANCELLED, terminal_at=BASE_EPOCH)
        act_pending = save_process(store, 4, State.PENDING, created_at=BASE_EPOCH)
        act_running = save_process(store, 5, State.RUNNING, created_at=BASE_EPOCH)
        act_suspended = save_process(store, 6, State.SUSPENDED, created_at=BASE_EPOCH)

        handles = {}
        for idx, proc in enumerate(
            (term_completed, term_failed, term_cancelled, act_pending, act_running, act_suspended),
            start=1,
        ):
            h = workspaces.create(proc.process_id)
            ws_dir = workspaces.path_for(h, proc.process_id)
            sub = ws_dir / "nested"
            sub.mkdir()
            (ws_dir / "root.bin").write_bytes(b"x" * idx)
            (sub / "child.bin").write_bytes(b"y" * (idx * 10))
            handles[proc.process_id] = h

        policy = RetentionPolicy(workspace_days=3)

        # One second before exact cutoff -> all 3 terminal workspaces are still within retention.
        just_before = BASE_EPOCH + 3 * DAY_SECONDS - 1.0
        before_report = sweep(store, workspaces, policy, dry_run=False, now=just_before)
        assert before_report.removed == ()
        kept_map = {item.process_id: item.reason for item in before_report.kept if item.kind == "workspace"}
        assert kept_map == {
            term_completed.process_id: "within_retention",
            term_failed.process_id: "within_retention",
            term_cancelled.process_id: "within_retention",
            act_pending.process_id: "process_active",
            act_running.process_id: "process_active",
            act_suspended.process_id: "process_active",
        }

        # Exact cutoff (terminal_at == now - workspace_days * DAY_SECONDS) -> all 3 terminal workspaces removed.
        exact_cutoff = BASE_EPOCH + 3 * DAY_SECONDS
        at_cutoff = sweep(store, workspaces, policy, dry_run=False, now=exact_cutoff)
        removed_ws = {item.process_id: item for item in at_cutoff.removed if item.kind == "workspace"}
        assert set(removed_ws) == {
            term_completed.process_id,
            term_failed.process_id,
            term_cancelled.process_id,
        }
        assert removed_ws[term_completed.process_id].bytes == 11
        assert removed_ws[term_failed.process_id].bytes == 22
        assert removed_ws[term_cancelled.process_id].bytes == 33
        assert all(item.reason == "terminal_expired" for item in removed_ws.values())
        assert at_cutoff.removed_bytes == 66

        # Non-terminal workspaces remain on disk; terminal ones and records are gone.
        for proc in (term_completed, term_failed, term_cancelled):
            ws_id = handles[proc.process_id].workspace_id
            assert not (workspaces.data / ws_id).exists()
            assert not (workspaces.records / f"{ws_id}.json").exists()
            ev_list = [e.event for e in store.read_events(proc.process_id) if e.event.type == "retention.removed"]
            assert len(ev_list) == 1
            assert ev_list[0].payload == {
                "kind": "workspace",
                "identity": ws_id,
                "reason": "terminal_expired",
                "bytes": removed_ws[proc.process_id].bytes,
            }

        for proc in (act_pending, act_running, act_suspended):
            assert (workspaces.data / handles[proc.process_id].workspace_id).is_dir()

        # Validate report.to_json() deterministic schema and contents.
        parsed = json.loads(at_cutoff.to_json())
        assert list(parsed.keys()) == ["dry_run", "kept", "removed", "removed_bytes", "swept_at"]
        assert parsed["dry_run"] is False
        assert parsed["removed_bytes"] == 66
        assert parsed["swept_at"] == iso_at(exact_cutoff)
        assert len(parsed["removed"]) == 3
    finally:
        store.close()


def test_workspace_uncertain_effects_staged_lifecycle_and_journal_idempotency(tmp_path: Path) -> None:
    store = MemoryStore()
    workspaces = LocalWorkspaces(tmp_path / "workspaces")
    later = BASE_EPOCH + 10 * DAY_SECONDS

    # 1. Process with two concurrent uncertain effects -> must resolve BOTH before removal.
    p_eff = save_process(
        store,
        10,
        State.COMPLETED,
        terminal_at=BASE_EPOCH,
        extra_events=(
            Event(pid_for(10), "effect.applying", {"effect_id": "e1"}, event_id="ev-e1-a", timestamp=iso_at(BASE_EPOCH)),
            Event(pid_for(10), "effect.applying", {"effect_id": "e2"}, event_id="ev-e2-a", timestamp=iso_at(BASE_EPOCH)),
        ),
    )
    h_eff = workspaces.create(p_eff.process_id)
    (workspaces.path_for(h_eff, p_eff.process_id) / "out.txt").write_bytes(b"hello")

    # 2. Process with staged transaction -> abandoned -> re-staged -> released.
    p_stg = save_process(
        store,
        11,
        State.COMPLETED,
        terminal_at=BASE_EPOCH,
        extra_events=(
            Event(
                pid_for(11),
                "transaction.staged",
                {"workspace_id": "placeholder"},
                event_id="ev-stg-init",
                timestamp=iso_at(BASE_EPOCH),
            ),
        ),
    )
    h_stg = workspaces.create(p_stg.process_id)
    (workspaces.path_for(h_stg, p_stg.process_id) / "stage.txt").write_bytes(b"12345678")
    journal = EventJournal(store)
    journal.append(
        Event(
            p_stg.process_id,
            "transaction.staged",
            {"workspace_id": h_stg.workspace_id},
            event_id="ev-stg-1",
            timestamp=iso_at(BASE_EPOCH + 1),
        )
    )

    policy = RetentionPolicy(workspace_days=0)

    # First sweep: both kept for their respective reasons.
    r1 = sweep(store, workspaces, policy, dry_run=False, now=later, journal=journal)
    assert r1.removed == ()
    assert {(i.process_id, i.reason) for i in r1.kept} == {
        (p_eff.process_id, "uncertain_effect"),
        (p_stg.process_id, "staged_transaction"),
    }

    # Resolving only e1 keeps p_eff uncertain; abandoning then re-staging keeps p_stg staged.
    journal.append(Event(p_eff.process_id, "effect.applied", {"effect_id": "e1"}, event_id="ev-e1-done", timestamp=iso_at(BASE_EPOCH + 2)))
    journal.append(Event(p_stg.process_id, "transaction.abandoned", {"reason": "stale"}, event_id="ev-stg-ab", timestamp=iso_at(BASE_EPOCH + 2)))
    journal.append(
        Event(
            p_stg.process_id,
            "transaction.staged",
            {"workspace_id": h_stg.workspace_id},
            event_id="ev-stg-2",
            timestamp=iso_at(BASE_EPOCH + 3),
        )
    )
    r2 = sweep(store, workspaces, policy, dry_run=False, now=later + 1, journal=journal)
    assert r2.removed == ()
    assert {(i.process_id, i.reason) for i in r2.kept} == {
        (p_eff.process_id, "uncertain_effect"),
        (p_stg.process_id, "staged_transaction"),
    }

    # Resolve e2 and release staged candidate; verify dry-run -> apply -> repeat apply sequence with custom list sink.
    journal.append(Event(p_eff.process_id, "effect.failed", {"effect_id": "e2"}, event_id="ev-e2-done", timestamp=iso_at(BASE_EPOCH + 4)))
    journal.append(Event(p_stg.process_id, "candidate.released", {}, event_id="ev-stg-rel", timestamp=iso_at(BASE_EPOCH + 4)))

    custom_sink: list[Event] = []
    preview = sweep(store, workspaces, policy, dry_run=True, now=later + 2, journal=custom_sink)
    assert preview.dry_run is True
    assert {i.identity for i in preview.removed} == {h_eff.workspace_id, h_stg.workspace_id}
    assert preview.removed_bytes == 13
    assert custom_sink == []
    assert (workspaces.data / h_eff.workspace_id).is_dir()
    assert (workspaces.data / h_stg.workspace_id).is_dir()

    applied = sweep(store, workspaces, policy, dry_run=False, now=later + 3, journal=custom_sink)
    assert applied.dry_run is False
    assert {i.identity for i in applied.removed} == {h_eff.workspace_id, h_stg.workspace_id}
    assert applied.removed_bytes == 13
    assert len(custom_sink) == 2
    assert {e.process_id for e in custom_sink} == {p_eff.process_id, p_stg.process_id}
    assert all(e.type == "retention.removed" for e in custom_sink)
    assert not (workspaces.data / h_eff.workspace_id).exists()
    assert not (workspaces.data / h_stg.workspace_id).exists()

    # Repeated sweep is idempotent: removes nothing, appends no duplicate events.
    repeat = sweep(store, workspaces, policy, dry_run=False, now=later + 4, journal=custom_sink)
    assert repeat.removed == ()
    assert repeat.kept == ()
    assert repeat.removed_bytes == 0
    assert len(custom_sink) == 2


def test_corrupt_records_retried_timestamp_missing_terminal_event_and_orphans(tmp_path: Path) -> None:
    store = MemoryStore()
    workspaces = LocalWorkspaces(tmp_path / "workspaces")

    # 1. Multiple corrupt workspace records.
    (workspaces.records / "bad-json.json").write_text("{broken", encoding="utf-8", newline="\n")
    (workspaces.records / "bad-list.json").write_text("[]", encoding="utf-8", newline="\n")
    (workspaces.records / "missing-key.json").write_text("{}", encoding="utf-8", newline="\n")
    (workspaces.records / "non-str-owner.json").write_text(json.dumps({"process_id": 99}), encoding="utf-8", newline="\n")

    # 2. Retried process: old failure (BASE_EPOCH), then retry and recent completion (BASE_EPOCH + 5 days).
    p_retry = Process(ProcessSpec("retry-job", "fake"), process_id=pid_for(20))
    p_retry.move(State.FAILED)
    p_retry.new_attempt()
    p_retry.move(State.RUNNING)
    p_retry.move(State.COMPLETED)
    store.save(
        p_retry,
        (
            Event(p_retry.process_id, "process.created", {}, event_id="ev-r-0", timestamp=iso_at(BASE_EPOCH)),
            Event(p_retry.process_id, "process.state", {"state": "failed"}, event_id="ev-r-1", timestamp=iso_at(BASE_EPOCH)),
            Event(
                p_retry.process_id,
                "process.state",
                {"state": "completed"},
                event_id="ev-r-2",
                timestamp=iso_at(BASE_EPOCH + 5 * DAY_SECONDS),
            ),
        ),
    )
    h_retry = workspaces.create(p_retry.process_id)
    (workspaces.path_for(h_retry, p_retry.process_id) / "note.txt").write_bytes(b"ok")

    # 3. Completed process with NO process.state event at all.
    p_no_ev = save_process(store, 21, State.COMPLETED, terminal_at=None)
    h_no_ev = workspaces.create(p_no_ev.process_id)

    # 4. Expired process whose directory was deleted externally (orphaned record -> unlinked, 0 bytes).
    p_orphan = save_process(store, 22, State.COMPLETED, terminal_at=BASE_EPOCH)
    h_orphan = workspaces.create(p_orphan.process_id)
    shutil.rmtree(workspaces.data / h_orphan.workspace_id)

    # At BASE_EPOCH + 6 days with workspace_days=3 (cutoff = BASE_EPOCH + 3 days):
    # - p_retry completed at +5 days -> within_retention
    # - p_no_ev has no terminal event -> defaults to clock -> within_retention
    # - p_orphan completed at BASE_EPOCH -> expired -> orphaned record unlinked with 0 bytes
    r_day3 = sweep(store, workspaces, RetentionPolicy(workspace_days=3), dry_run=False, now=BASE_EPOCH + 6 * DAY_SECONDS)
    kept_reasons = {(item.identity, item.reason, item.process_id) for item in r_day3.kept}
    assert ("bad-json", "unreadable_record", None) in kept_reasons
    assert ("bad-list", "unreadable_record", None) in kept_reasons
    assert ("missing-key", "unreadable_record", None) in kept_reasons
    assert ("non-str-owner", "unreadable_record", None) in kept_reasons
    assert (h_retry.workspace_id, "within_retention", p_retry.process_id) in kept_reasons
    assert (h_no_ev.workspace_id, "within_retention", p_no_ev.process_id) in kept_reasons

    assert len(r_day3.removed) == 1
    assert r_day3.removed[0].identity == h_orphan.workspace_id
    assert r_day3.removed[0].bytes == 0
    assert not (workspaces.records / f"{h_orphan.workspace_id}.json").exists()

    # With workspace_days=0 and dry_run=False:
    # - p_no_ev fails still_expired (no terminal process.state event) -> kept as process_active!
    # - p_retry is expired at BASE_EPOCH + 8 days -> removed!
    r_day0 = sweep(store, workspaces, RetentionPolicy(workspace_days=0), dry_run=False, now=BASE_EPOCH + 8 * DAY_SECONDS)
    assert [(i.identity, i.reason) for i in r_day0.removed] == [(h_retry.workspace_id, "terminal_expired")]
    assert (h_no_ev.workspace_id, "process_active") in {(i.identity, i.reason) for i in r_day0.kept}
    assert (workspaces.data / h_no_ev.workspace_id).is_dir()
