"""Deterministic input scenarios for praxis.cli.main."""

import sys

from praxis.cli import main
from praxis.kernel.events import Event
from praxis.kernel.lifecycle import State
from praxis.kernel.process import Process
from praxis.kernel.spec import ProcessSpec
from praxis.storage.sqlite import SQLiteStore
from praxis.validators.policy import VerificationReport
from praxis.workspaces.local import LocalWorkspaces
from praxis.workspaces.protocol import WorkspaceError
from praxis.workspaces.transaction import CanonicalDirectory, WorkspaceTransaction

OLD_ISO = "2020-01-01T00:00:00+00:00"


def scenario_empty_argv():
    return main([])


def scenario_sys_argv_default_empty():
    saved = sys.argv
    try:
        sys.argv = ["praxis"]
        return main()
    finally:
        sys.argv = saved


def scenario_version_flag():
    return main(["--version"])


def scenario_unknown_top_level_argument():
    return main(["unknown"])


def scenario_retention_negative_workspace_days(tmp_path):
    return main([
        "retention",
        "--db",
        str(tmp_path / "runtime.db"),
        "--workspaces",
        str(tmp_path / "workspaces"),
        "--workspace-days",
        "-1",
    ])


def scenario_retention_excessive_canonical_revisions(tmp_path):
    return main([
        "retention",
        "--db",
        str(tmp_path / "runtime.db"),
        "--workspaces",
        str(tmp_path / "workspaces"),
        "--canonical-revisions",
        "36501",
    ])


def scenario_retention_missing_db_and_workspaces(tmp_path):
    return main([
        "retention",
        "--db",
        str(tmp_path / "missing.db"),
        "--workspaces",
        str(tmp_path / "missing_ws"),
    ])


def scenario_retention_db_is_directory(tmp_path):
    fake_db = tmp_path / "db_dir"
    fake_db.mkdir()
    ws_root = tmp_path / "workspaces"
    LocalWorkspaces(ws_root)
    return main(["retention", "--db", str(fake_db), "--workspaces", str(ws_root)])


def scenario_retention_workspaces_is_file(tmp_path):
    db_path = tmp_path / "runtime.db"
    store = SQLiteStore(db_path)
    store.close()
    fake_ws = tmp_path / "ws_file"
    fake_ws.write_text("x", encoding="utf-8", newline="\n")
    return main(["retention", "--db", str(db_path), "--workspaces", str(fake_ws)])


def scenario_retention_empty_policy_dry_and_apply(tmp_path):
    db_path = tmp_path / "runtime.db"
    ws_root = tmp_path / "workspaces"
    store = SQLiteStore(db_path)
    store.close()
    LocalWorkspaces(ws_root)

    rc_dry = main(["retention", "--db", str(db_path), "--workspaces", str(ws_root)])
    audit_after_dry = (ws_root / "retention").exists()
    rc_apply = main(["retention", "--db", str(db_path), "--workspaces", str(ws_root), "--apply"])
    audit_count = len(list((ws_root / "retention").glob("*.json")))
    return {
        "rc_dry": rc_dry,
        "audit_after_dry": audit_after_dry,
        "rc_apply": rc_apply,
        "audit_count": audit_count,
    }


def scenario_retention_dry_apply_repeat_sequence(tmp_path):
    db_path = tmp_path / "runtime.db"
    ws_root = tmp_path / "workspaces"
    store = SQLiteStore(db_path)
    workspaces = LocalWorkspaces(ws_root)
    other = LocalWorkspaces(tmp_path / "other")

    proc = Process(ProcessSpec("job", "fake"), process_id="00000000-0000-4000-8000-000000000201")
    proc.move(State.RUNNING)
    proc.move(State.COMPLETED)
    store.save(
        proc,
        (
            Event(proc.process_id, "process.created", {}, event_id="ev-sc-1", timestamp=OLD_ISO),
            Event(proc.process_id, "process.state", {"state": "completed"}, event_id="ev-sc-2", timestamp=OLD_ISO),
        ),
    )
    ws_done = workspaces.create(proc.process_id)
    ws_done_path = workspaces.path_for(ws_done, proc.process_id)
    (ws_done_path / "out.bin").write_bytes(b"hello-world")
    workspaces.create("unowned-1")
    workspaces.create("unowned-2")
    store.close()

    canonical_root = tmp_path / "canonical"
    canonical = CanonicalDirectory(canonical_root)
    superseded_canonical_path = canonical.path
    pub = other.create("pub")
    tx = WorkspaceTransaction(other, pub, canonical)
    (other.path_for(pub, "pub") / "f.txt").write_text("v1", encoding="utf-8", newline="\n")
    snap = other.snapshot(pub)
    tx.commit(VerificationReport(snap.snapshot_id, True, (), (), (), (), True))
    active_canonical_path = canonical.path

    missing_canon = tmp_path / "missing_canon"
    args = [
        "retention",
        "--db",
        str(db_path),
        "--workspaces",
        str(ws_root),
        "--canonical",
        str(canonical_root),
        "--canonical",
        str(missing_canon),
        "--workspace-days",
        "0",
        "--canonical-revisions",
        "0",
    ]
    rc_dry = main(args)
    exists_after_dry = ws_done_path.is_dir() and workspaces.inspect(ws_done).handle == ws_done
    rc_apply = main([*args, "--apply"])
    try:
        workspaces.inspect(ws_done)
        inspect_after_apply = True
    except WorkspaceError:
        inspect_after_apply = False
    exists_after_apply = ws_done_path.exists() or inspect_after_apply
    rc_repeat = main([*args, "--apply"])

    check_store = SQLiteStore(db_path)
    try:
        journaled = [
            (e.event.type, e.event.payload["kind"], e.event.payload["reason"], e.event.payload["bytes"])
            for e in check_store.read_events(proc.process_id)
            if e.event.type == "retention.removed"
        ]
    finally:
        check_store.close()

    return {
        "rc_dry": rc_dry,
        "exists_after_dry": exists_after_dry,
        "rc_apply": rc_apply,
        "exists_after_apply": exists_after_apply,
        "rc_repeat": rc_repeat,
        "superseded_canonical_exists": superseded_canonical_path.exists(),
        "active_canonical_exists": canonical.path == active_canonical_path and active_canonical_path.is_dir(),
        "journaled": journaled,
    }


def scenario_retention_sys_argv_dispatch(tmp_path):
    db_path = tmp_path / "runtime.db"
    ws_root = tmp_path / "workspaces"
    store = SQLiteStore(db_path)
    workspaces = LocalWorkspaces(ws_root)
    workspaces.create("unowned-only")
    store.close()

    saved = sys.argv
    try:
        sys.argv = [
            "praxis",
            "retention",
            "--db",
            str(db_path),
            "--workspaces",
            str(ws_root),
            "--workspace-days",
            "0",
        ]
        return main(None)
    finally:
        sys.argv = saved
