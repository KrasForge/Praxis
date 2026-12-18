"""Deterministic input scenarios for praxis.workspaces.retention."""

from datetime import datetime, timezone
from pathlib import Path
import shutil
import time

from praxis.executors.protocol import Checkpoint
from praxis.kernel.events import Event
from praxis.kernel.lifecycle import State
from praxis.kernel.process import Process
from praxis.kernel.spec import ProcessSpec
from praxis.storage.journal import EventJournal
from praxis.storage.memory import MemoryStore
from praxis.storage.protocol import StoredCheckpoint
from praxis.validators.policy import VerificationReport
from praxis.workspaces.local import LocalWorkspaces
from praxis.workspaces.protocol import WorkspaceError
from praxis.workspaces.retention import DAY_SECONDS, RetentionPolicy, sweep
from praxis.workspaces.transaction import CanonicalDirectory, WorkspaceTransaction

BASE_EPOCH = 1_700_000_000.0
FUTURE_EPOCH = 4_000_000_000.0


def iso_at(epoch: float) -> str:
    return datetime.fromtimestamp(epoch, timezone.utc).isoformat()


def pid_for(index: int) -> str:
    return f"00000000-0000-4000-8000-{index:012d}"


def save_process(
    store: MemoryStore,
    index: int,
    state: State,
    *,
    created_at: float = BASE_EPOCH,
    terminal_at: float | None = None,
    extra_events: tuple[Event, ...] = (),
) -> Process:
    proc = Process(ProcessSpec("job", "fake"), process_id=pid_for(index))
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
        Event(proc.process_id, "process.created", {}, event_id=f"ev-c-{index}", timestamp=iso_at(created_at))
    ]
    if terminal_at is not None:
        events.append(
            Event(
                proc.process_id,
                "process.state",
                {"state": state.value},
                event_id=f"ev-t-{index}",
                timestamp=iso_at(terminal_at),
            )
        )
    events.extend(extra_events)
    store.save(proc, tuple(events))
    return proc


def summarize_report(
    report,
    identity_map: dict[str, str] | None = None,
    *,
    include_bytes: bool = True,
) -> dict[str, object]:
    mapping = identity_map or {}
    if include_bytes:
        removed = sorted(
            (item.kind, mapping.get(item.identity, item.identity), item.reason, item.process_id, item.bytes)
            for item in report.removed
        )
        kept = sorted(
            (item.kind, mapping.get(item.identity, item.identity), item.reason, item.process_id, item.bytes)
            for item in report.kept
        )
        return {
            "dry_run": report.dry_run,
            "swept_at": report.swept_at,
            "removed_bytes": report.removed_bytes,
            "removed": removed,
            "kept": kept,
        }
    removed_no_bytes = sorted(
        (item.kind, mapping.get(item.identity, item.identity), item.reason, item.process_id)
        for item in report.removed
    )
    kept_no_bytes = sorted(
        (item.kind, mapping.get(item.identity, item.identity), item.reason, item.process_id)
        for item in report.kept
    )
    return {
        "dry_run": report.dry_run,
        "swept_at": report.swept_at,
        "removed": removed_no_bytes,
        "kept": kept_no_bytes,
    }


def scenario_day_seconds_value():
    return DAY_SECONDS


def scenario_policy_default_and_extreme_bounds():
    default = RetentionPolicy()
    edges = RetentionPolicy(workspace_days=0, canonical_revisions=36_500)
    upper = RetentionPolicy(workspace_days=36_500, canonical_revisions=0)
    return {
        "default": (default.workspace_days, default.canonical_revisions),
        "edges": (edges.workspace_days, edges.canonical_revisions),
        "upper": (upper.workspace_days, upper.canonical_revisions),
        "equal": RetentionPolicy(7, 3) == RetentionPolicy(workspace_days=7, canonical_revisions=3),
    }


def scenario_policy_negative_workspace_days():
    return RetentionPolicy(workspace_days=-1)


def scenario_policy_above_max_workspace_days():
    return RetentionPolicy(workspace_days=36_501)


def scenario_policy_bool_workspace_days():
    return RetentionPolicy(workspace_days=True)  # type: ignore[arg-type]


def scenario_policy_negative_canonical_revisions():
    return RetentionPolicy(canonical_revisions=-1)


def scenario_policy_above_max_canonical_revisions():
    return RetentionPolicy(canonical_revisions=36_501)


def scenario_policy_float_canonical_revisions():
    return RetentionPolicy(canonical_revisions=1.0)  # type: ignore[arg-type]


def scenario_empty_policy_dry_and_applied(tmp_path):
    store = MemoryStore()
    ws_root = tmp_path / "workspaces"
    workspaces = LocalWorkspaces(ws_root)
    proc = save_process(store, 1, State.COMPLETED, terminal_at=BASE_EPOCH)
    handle = workspaces.create(proc.process_id)
    (workspaces.path_for(handle, proc.process_id) / "f.bin").write_bytes(b"1234")

    dry = sweep(store, workspaces, RetentionPolicy(), dry_run=True, now=BASE_EPOCH + DAY_SECONDS)
    audit_after_dry = (ws_root / "retention").exists()

    applied = sweep(store, workspaces, RetentionPolicy(), dry_run=False, now=BASE_EPOCH + DAY_SECONDS)
    audit_files = sorted(p.name for p in (ws_root / "retention").iterdir())
    workspace_intact = (
        workspaces.path_for(handle, proc.process_id).is_dir()
        and workspaces.inspect(handle).handle == handle
    )
    return {
        "dry": summarize_report(dry),
        "audit_after_dry": audit_after_dry,
        "applied": summarize_report(applied),
        "audit_files": audit_files,
        "workspace_intact": workspace_intact,
    }


def scenario_workspace_cutoff_before_and_at_boundary(tmp_path):
    store = MemoryStore()
    workspaces = LocalWorkspaces(tmp_path / "workspaces")
    proc = save_process(store, 1, State.COMPLETED, terminal_at=BASE_EPOCH)
    handle = workspaces.create(proc.process_id)
    (workspaces.path_for(handle, proc.process_id) / "data.bin").write_bytes(b"abcdefghi")

    id_map = {handle.workspace_id: "ws-1"}
    policy = RetentionPolicy(workspace_days=2)
    before = sweep(store, workspaces, policy, dry_run=False, now=BASE_EPOCH + 2 * DAY_SECONDS - 1.0)
    exact = sweep(store, workspaces, policy, dry_run=False, now=BASE_EPOCH + 2 * DAY_SECONDS)
    journal_events = [
        (e.event.type, {**e.event.payload, "identity": id_map.get(str(e.event.payload["identity"]), "other")})
        for e in store.read_events(proc.process_id)
        if e.event.type == "retention.removed"
    ]
    return {
        "before": summarize_report(before, id_map),
        "exact": summarize_report(exact, id_map),
        "journal_events": journal_events,
    }


def scenario_workspace_all_keep_reasons(tmp_path):
    store = MemoryStore()
    workspaces = LocalWorkspaces(tmp_path / "workspaces")

    h_unowned = workspaces.create("unknown-owner")
    p_pending = save_process(store, 1, State.PENDING)
    h_pending = workspaces.create(p_pending.process_id)
    p_running = save_process(store, 2, State.RUNNING)
    h_running = workspaces.create(p_running.process_id)
    p_suspended = save_process(store, 3, State.SUSPENDED)
    h_suspended = workspaces.create(p_suspended.process_id)

    p_staged = save_process(store, 4, State.COMPLETED, terminal_at=BASE_EPOCH)
    h_staged = workspaces.create(p_staged.process_id)
    EventJournal(store).append(
        Event(
            p_staged.process_id,
            "transaction.staged",
            {"workspace_id": h_staged.workspace_id},
            event_id="ev-s4",
            timestamp=iso_at(BASE_EPOCH + 1),
        )
    )

    p_uncertain = save_process(
        store,
        5,
        State.COMPLETED,
        terminal_at=BASE_EPOCH,
        extra_events=(
            Event(pid_for(5), "effect.applying", {"effect_id": "eff-1"}, event_id="ev-e5", timestamp=iso_at(BASE_EPOCH + 1)),
        ),
    )
    h_uncertain = workspaces.create(p_uncertain.process_id)

    p_fresh = save_process(store, 6, State.COMPLETED, terminal_at=BASE_EPOCH + 5 * DAY_SECONDS)
    h_fresh = workspaces.create(p_fresh.process_id)

    id_map = {
        h_unowned.workspace_id: "ws-unowned",
        h_pending.workspace_id: "ws-pending",
        h_running.workspace_id: "ws-running",
        h_suspended.workspace_id: "ws-suspended",
        h_staged.workspace_id: "ws-staged",
        h_uncertain.workspace_id: "ws-uncertain",
        h_fresh.workspace_id: "ws-fresh",
    }
    report = sweep(
        store,
        workspaces,
        RetentionPolicy(workspace_days=2),
        dry_run=True,
        now=BASE_EPOCH + 6 * DAY_SECONDS,
    )
    return summarize_report(report, id_map)


def scenario_uncertain_effect_partial_then_full_resolution(tmp_path):
    store = MemoryStore()
    workspaces = LocalWorkspaces(tmp_path / "workspaces")
    proc = save_process(
        store,
        1,
        State.FAILED,
        terminal_at=BASE_EPOCH,
        extra_events=(
            Event(pid_for(1), "effect.applying", {"effect_id": "e1"}, event_id="ev-1", timestamp=iso_at(BASE_EPOCH)),
            Event(pid_for(1), "effect.applying", {"effect_id": "e2"}, event_id="ev-2", timestamp=iso_at(BASE_EPOCH)),
        ),
    )
    handle = workspaces.create(proc.process_id)
    (workspaces.path_for(handle, proc.process_id) / "a.bin").write_bytes(b"12345")
    id_map = {handle.workspace_id: "ws-eff"}
    journal = EventJournal(store)
    policy = RetentionPolicy(workspace_days=0)
    later = BASE_EPOCH + 5 * DAY_SECONDS

    step1 = sweep(store, workspaces, policy, dry_run=False, now=later, journal=journal)
    journal.append(Event(proc.process_id, "effect.applied", {"effect_id": "e1"}, event_id="ev-3", timestamp=iso_at(BASE_EPOCH + 1)))
    step2 = sweep(store, workspaces, policy, dry_run=False, now=later + 1, journal=journal)
    journal.append(Event(proc.process_id, "effect.failed", {"effect_id": "e2"}, event_id="ev-4", timestamp=iso_at(BASE_EPOCH + 2)))
    step3_dry = sweep(store, workspaces, policy, dry_run=True, now=later + 2, journal=journal)
    step4_apply = sweep(store, workspaces, policy, dry_run=False, now=later + 3, journal=journal)
    step5_repeat = sweep(store, workspaces, policy, dry_run=False, now=later + 4, journal=journal)

    return {
        "both_applying": summarize_report(step1, id_map),
        "one_applying": summarize_report(step2, id_map),
        "resolved_dry": summarize_report(step3_dry, id_map),
        "resolved_apply": summarize_report(step4_apply, id_map),
        "repeat_apply": summarize_report(step5_repeat, id_map),
        "journal_removal_count": sum(1 for e in journal if e.type == "retention.removed"),
    }


def scenario_staged_abandon_restage_release_sequence(tmp_path):
    store = MemoryStore()
    workspaces = LocalWorkspaces(tmp_path / "workspaces")
    proc = save_process(store, 2, State.CANCELLED, terminal_at=BASE_EPOCH)
    handle = workspaces.create(proc.process_id)
    (workspaces.path_for(handle, proc.process_id) / "b.bin").write_bytes(b"xy")
    id_map = {handle.workspace_id: "ws-stg"}
    journal = EventJournal(store)
    policy = RetentionPolicy(workspace_days=0)
    later = BASE_EPOCH + 5 * DAY_SECONDS

    journal.append(Event(proc.process_id, "transaction.staged", {"workspace_id": handle.workspace_id}, event_id="ev-s1", timestamp=iso_at(BASE_EPOCH + 1)))
    s1 = sweep(store, workspaces, policy, dry_run=False, now=later, journal=journal)

    journal.append(Event(proc.process_id, "transaction.abandoned", {"reason": "stale"}, event_id="ev-s2", timestamp=iso_at(BASE_EPOCH + 2)))
    journal.append(Event(proc.process_id, "transaction.staged", {"workspace_id": handle.workspace_id}, event_id="ev-s3", timestamp=iso_at(BASE_EPOCH + 3)))
    s2 = sweep(store, workspaces, policy, dry_run=False, now=later + 1, journal=journal)

    journal.append(Event(proc.process_id, "candidate.released", {}, event_id="ev-s4", timestamp=iso_at(BASE_EPOCH + 4)))
    s3 = sweep(store, workspaces, policy, dry_run=False, now=later + 2, journal=journal)

    return {
        "staged": summarize_report(s1, id_map),
        "restaged": summarize_report(s2, id_map),
        "released": summarize_report(s3, id_map),
    }


def scenario_orphaned_and_symlink_workspace_handling(tmp_path):
    store = MemoryStore()
    workspaces = LocalWorkspaces(tmp_path / "workspaces")
    p_orphan = save_process(store, 1, State.COMPLETED, terminal_at=BASE_EPOCH)
    p_sym = save_process(store, 2, State.COMPLETED, terminal_at=BASE_EPOCH)
    h_orphan = workspaces.create(p_orphan.process_id)
    h_sym = workspaces.create(p_sym.process_id)

    orphan_path = workspaces.path_for(h_orphan, p_orphan.process_id)
    sym_path = workspaces.path_for(h_sym, p_sym.process_id)
    shutil.rmtree(orphan_path)
    decoy = tmp_path / "decoy.txt"
    decoy.write_bytes(b"decoy")
    shutil.rmtree(sym_path)
    sym_path.symlink_to(decoy)

    id_map = {h_orphan.workspace_id: "ws-orphan", h_sym.workspace_id: "ws-sym"}
    report = sweep(store, workspaces, RetentionPolicy(workspace_days=0), dry_run=False, now=BASE_EPOCH + DAY_SECONDS)
    repeat = sweep(
        store,
        workspaces,
        RetentionPolicy(workspace_days=0),
        dry_run=False,
        now=BASE_EPOCH + DAY_SECONDS + 1,
    )
    try:
        workspaces.inspect(h_orphan)
        orphan_inspectable = True
    except WorkspaceError:
        orphan_inspectable = False
    return {
        "report": summarize_report(report, id_map),
        "repeat": summarize_report(repeat, id_map),
        "orphan_inspectable": orphan_inspectable,
        "symlink_preserved": sym_path.is_symlink(),
    }


def scenario_shared_blob_and_long_running_process_boundary(tmp_path):
    store = MemoryStore()
    workspaces = LocalWorkspaces(tmp_path / "workspaces")

    h_a = workspaces.create("maker")
    for name, data in (("shared.bin", b"shared"), ("only_a.bin", b"aaa")):
        f = workspaces.path_for(h_a, "maker") / name
        f.write_bytes(data)
        f.chmod(0o600)
    snap_a = workspaces.snapshot(h_a)
    workspaces.destroy(h_a)

    h_b = workspaces.create("maker")
    for name, data in (("shared.bin", b"shared"), ("only_b.bin", b"bbbb")):
        f = workspaces.path_for(h_b, "maker") / name
        f.write_bytes(data)
        f.chmod(0o600)
    snap_b = workspaces.snapshot(h_b)
    workspaces.destroy(h_b)

    # Pin snap_b via a checkpoint so its manifest and shared/unique blobs survive while snap_a expires.
    p_ckpt = save_process(
        store,
        3,
        State.COMPLETED,
        created_at=FUTURE_EPOCH - 10 * DAY_SECONDS,
        terminal_at=FUTURE_EPOCH - 10 * DAY_SECONDS,
    )
    store.save_checkpoint(
        StoredCheckpoint(
            Checkpoint("fake", p_ckpt.process_id, p_ckpt.attempt_id, b"state", 1),
            snap_b.snapshot_id,
        )
    )

    id_map = {
        snap_a.snapshot_id: "snap-a",
        snap_b.snapshot_id: "snap-b",
        dict(snap_a.files)["shared.bin"]: "blob-shared",
        dict(snap_a.files)["only_a.bin"]: "blob-a",
        dict(snap_b.files)["only_b.bin"]: "blob-b",
    }
    policy = RetentionPolicy(workspace_days=5)
    sweep_now = FUTURE_EPOCH

    save_process(store, 1, State.RUNNING, created_at=FUTURE_EPOCH - 4 * DAY_SECONDS)
    young_active_dry = sweep(store, workspaces, policy, dry_run=True, now=sweep_now)

    p_old = save_process(store, 2, State.RUNNING, created_at=FUTURE_EPOCH - 5 * DAY_SECONDS)
    old_active_blocked = sweep(store, workspaces, policy, dry_run=False, now=sweep_now)

    p_old.move(State.COMPLETED)
    store.save(
        p_old,
        (
            Event(
                p_old.process_id,
                "process.state",
                {"state": "completed"},
                event_id="ev-done",
                timestamp=iso_at(FUTURE_EPOCH - DAY_SECONDS),
            ),
        ),
    )
    after_done_apply = sweep(store, workspaces, policy, dry_run=False, now=sweep_now + 1)

    try:
        workspaces.load_snapshot(h_a.workspace_id, snap_a.snapshot_id)
        snap_a_loadable = True
    except WorkspaceError:
        snap_a_loadable = False
    snap_b_loadable = workspaces.load_snapshot(h_b.workspace_id, snap_b.snapshot_id) == snap_b

    return {
        "young_active_dry": summarize_report(young_active_dry, id_map, include_bytes=False),
        "old_active_blocked": summarize_report(old_active_blocked, id_map, include_bytes=False),
        "after_done_apply": summarize_report(after_done_apply, id_map, include_bytes=False),
        "snap_a_loadable": snap_a_loadable,
        "snap_b_loadable": snap_b_loadable,
    }


def scenario_canonical_multi_root_pin_unpin_sequence(tmp_path):
    store = MemoryStore()
    workspaces = LocalWorkspaces(tmp_path / "workspaces")
    other = LocalWorkspaces(tmp_path / "other")
    p_owner = save_process(store, 1, State.COMPLETED, terminal_at=BASE_EPOCH)

    canon_a_root = (tmp_path / "canon_a").resolve()
    canon_b_root = (tmp_path / "canon_b").resolve()
    canon_a = CanonicalDirectory(canon_a_root)
    canon_b = CanonicalDirectory(canon_b_root)
    missing = tmp_path / "missing_canon"
    init_a = canon_a.revision
    init_a_path = canon_a.path
    init_b = canon_b.revision
    init_b_path = canon_b.path

    def publish(canon: CanonicalDirectory, owner_id: str, text: str) -> tuple[str, Path]:
        time.sleep(0.01)
        h = other.create(owner_id)
        tx = WorkspaceTransaction(other, h, canon)
        (other.path_for(h, owner_id) / "f.txt").write_text(text, encoding="utf-8", newline="\n")
        s = other.snapshot(h)
        ev = tx.commit(VerificationReport(s.snapshot_id, True, (), (), (), (), True))
        return str(ev.payload["revision"]), canon.path

    a1, a1_path = publish(canon_a, p_owner.process_id, "one")
    h_pin = other.create(p_owner.process_id)
    tx_pin = WorkspaceTransaction(other, h_pin, canon_a)
    snap_pin = other.snapshot(h_pin)
    staged_payload = tx_pin.record(snap_pin.snapshot_id)

    a2, a2_path = publish(canon_a, p_owner.process_id, "two")
    a3, a3_path = publish(canon_a, p_owner.process_id, "thr")
    b1, b1_path = publish(canon_b, "external", "bx")
    b2, b2_path = publish(canon_b, "external", "by")

    journal = EventJournal(store)
    journal.append(
        Event(
            p_owner.process_id,
            "transaction.staged",
            staged_payload,
            event_id="ev-pin-a1",
            timestamp=iso_at(BASE_EPOCH + 400),
        )
    )

    id_map = {
        init_a: "a0",
        a1: "a1",
        a2: "a2",
        a3: "a3",
        init_b: "b0",
        b1: "b1",
        b2: "b2",
        str(missing): "<missing>",
    }

    r1 = sweep(
        store,
        workspaces,
        RetentionPolicy(canonical_revisions=1),
        canonical=[canon_a_root, canon_b_root, missing],
        dry_run=False,
        now=BASE_EPOCH + 500,
        journal=journal,
    )
    r2 = sweep(
        store,
        workspaces,
        RetentionPolicy(canonical_revisions=0),
        canonical=[canon_a_root, canon_b_root],
        dry_run=False,
        now=BASE_EPOCH + 501,
        journal=journal,
    )
    journal.append(Event(p_owner.process_id, "workspace.committed", {}, event_id="ev-unpin", timestamp=iso_at(BASE_EPOCH + 502)))
    r3 = sweep(
        store,
        workspaces,
        RetentionPolicy(canonical_revisions=0),
        canonical=[canon_a_root],
        dry_run=False,
        now=BASE_EPOCH + 503,
        journal=journal,
    )

    return {
        "keep_1": summarize_report(r1, id_map, include_bytes=False),
        "keep_0_pinned": summarize_report(r2, id_map, include_bytes=False),
        "keep_0_unpinned": summarize_report(r3, id_map, include_bytes=False),
        "journaled_revs": sorted(id_map[str(e.payload["identity"])] for e in journal if e.type == "retention.removed"),
        "removed_paths_exist": [
            init_a_path.exists(),
            a1_path.exists(),
            a2_path.exists(),
            init_b_path.exists(),
            b1_path.exists(),
        ],
        "active_paths_intact": [
            canon_a.path == a3_path and a3_path.is_dir(),
            canon_b.path == b2_path and b2_path.is_dir(),
        ],
    }


def scenario_report_json_serialization(tmp_path):
    store = MemoryStore()
    workspaces = LocalWorkspaces(tmp_path / "workspaces")
    proc = save_process(store, 9, State.COMPLETED, terminal_at=BASE_EPOCH)
    handle = workspaces.create(proc.process_id)
    (workspaces.path_for(handle, proc.process_id) / "item.bin").write_bytes(b"1234567")

    report = sweep(
        store,
        workspaces,
        RetentionPolicy(workspace_days=0),
        dry_run=False,
        now=BASE_EPOCH + 123.456,
    )
    raw = report.to_json().replace(handle.workspace_id, "<ws>")
    return raw
