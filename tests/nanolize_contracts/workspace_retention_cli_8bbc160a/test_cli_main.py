"""Public contract tests for praxis.cli.main and the retention CLI subcommand."""

from datetime import datetime
import json
from pathlib import Path
import sys

import pytest

from praxis import __version__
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


def test_cli_root_options_help_errors_and_sys_argv(capsys: pytest.CaptureFixture[str]) -> None:
    assert main([]) == 0
    captured = capsys.readouterr()
    assert captured.out == ""
    assert captured.err == ""

    with pytest.raises(SystemExit) as ver_exc:
        main(["--version"])
    assert ver_exc.value.code == 0
    ver_io = capsys.readouterr()
    assert ver_io.out == f"praxis {__version__}\n"
    assert ver_io.err == ""

    with pytest.raises(SystemExit) as help_exc:
        main(["--help"])
    assert help_exc.value.code == 0
    help_out = capsys.readouterr().out
    assert "Praxis execution runtime" in help_out
    assert "--version" in help_out
    assert "retention" in help_out

    with pytest.raises(SystemExit) as bad_exc:
        main(["unknown-subcommand"])
    assert bad_exc.value.code == 2
    bad_io = capsys.readouterr()
    assert bad_io.out == ""
    assert bad_io.err.strip() != ""

    with pytest.raises(SystemExit) as ret_help_exc:
        main(["retention", "--help"])
    assert ret_help_exc.value.code == 0
    ret_help = capsys.readouterr().out
    for token in (
        "praxis retention",
        "--db",
        "--workspaces",
        "--canonical",
        "--workspace-days",
        "--canonical-revisions",
        "--apply",
        "--json",
    ):
        assert token in ret_help

    saved_argv = sys.argv
    try:
        sys.argv = ["praxis"]
        assert main(None) == 0
        assert capsys.readouterr().out == ""

        sys.argv = ["praxis", "--version"]
        with pytest.raises(SystemExit) as argv_ver_exc:
            main()
        assert argv_ver_exc.value.code == 0
        assert capsys.readouterr().out == f"praxis {__version__}\n"
    finally:
        sys.argv = saved_argv


def test_cli_retention_validation_errors(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    db_path = tmp_path / "runtime.db"
    ws_root = tmp_path / "workspaces"

    # Missing required options.
    with pytest.raises(SystemExit) as missing_args:
        main(["retention"])
    assert missing_args.value.code == 2
    err = capsys.readouterr().err
    assert "--db" in err and "--workspaces" in err

    # Policy bounds are validated before path existence checks.
    for flag, value, expected in (
        ("--workspace-days", "-1", "workspace_days must be an integer from 0 to 36500"),
        ("--workspace-days", "36501", "workspace_days must be an integer from 0 to 36500"),
        ("--canonical-revisions", "-1", "canonical_revisions must be an integer from 0 to 36500"),
        ("--canonical-revisions", "36501", "canonical_revisions must be an integer from 0 to 36500"),
    ):
        with pytest.raises(SystemExit) as policy_exc:
            main(["retention", "--db", str(db_path), "--workspaces", str(ws_root), flag, value])
        assert policy_exc.value.code == 2
        assert expected in capsys.readouterr().err

    # Non-integer option values fail argument parsing.
    with pytest.raises(SystemExit) as non_int_exc:
        main(["retention", "--db", str(db_path), "--workspaces", str(ws_root), "--workspace-days", "seven"])
    assert non_int_exc.value.code == 2
    non_int_io = capsys.readouterr()
    assert non_int_io.out == ""
    assert non_int_io.err.strip() != ""

    # Missing both paths, missing only --db, missing only --workspaces, or wrong path kinds.
    store = SQLiteStore(db_path)
    store.close()
    LocalWorkspaces(ws_root)
    ws_dir = ws_root
    a_dir = tmp_path / "a_dir"
    a_dir.mkdir()
    a_file = tmp_path / "a_file"
    a_file.write_text("not a dir", encoding="utf-8", newline="\n")

    bad_pairs = [
        (tmp_path / "no.db", tmp_path / "no_ws"),
        (tmp_path / "no.db", ws_dir),
        (db_path, tmp_path / "no_ws"),
        (a_dir, ws_dir),
        (db_path, a_file),
    ]
    for candidate_db, candidate_ws in bad_pairs:
        with pytest.raises(SystemExit) as path_exc:
            main(["retention", "--db", str(candidate_db), "--workspaces", str(candidate_ws)])
        assert path_exc.value.code == 2
        assert "--db and --workspaces must name an existing database and workspace root" in capsys.readouterr().err


def test_cli_retention_formatting_repeatable_canonical_and_apply_sequence(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    db_path = tmp_path / "runtime.db"
    ws_root = tmp_path / "workspaces"
    store = SQLiteStore(db_path)
    workspaces = LocalWorkspaces(ws_root)
    other = LocalWorkspaces(tmp_path / "other")

    proc = Process(ProcessSpec("job", "fake"), process_id="00000000-0000-4000-8000-000000000101")
    proc.move(State.RUNNING)
    proc.move(State.COMPLETED)
    store.save(
        proc,
        (
            Event(proc.process_id, "process.created", {}, event_id="ev-cli-1", timestamp=OLD_ISO),
            Event(proc.process_id, "process.state", {"state": "completed"}, event_id="ev-cli-2", timestamp=OLD_ISO),
        ),
    )

    ws_done = workspaces.create(proc.process_id)
    ws_done_path = workspaces.path_for(ws_done, proc.process_id)
    done_file = ws_done_path / "result.bin"
    done_file.write_bytes(b"0123456789a")  # 11 bytes
    done_file.chmod(0o600)
    snap = workspaces.snapshot(ws_done)

    # Two unowned workspaces to verify kept-reason count aggregation.
    workspaces.create("stranger-1")
    workspaces.create("stranger-2")
    store.close()

    # Two valid canonical directories (each with 1 superseded empty initial revision) + 1 missing root.
    canon_1_root = tmp_path / "canon_1"
    canon_2_root = tmp_path / "canon_2"
    canon_1 = CanonicalDirectory(canon_1_root)
    canon_2 = CanonicalDirectory(canon_2_root)
    old_canon_1_path = canon_1.path
    old_canon_2_path = canon_2.path
    missing_canon = tmp_path / "missing_canon"
    for canon in (canon_1, canon_2):
        h = other.create("pub")
        tx = WorkspaceTransaction(other, h, canon)
        (other.path_for(h, "pub") / "f.txt").write_text("v1", encoding="utf-8", newline="\n")
        s = other.snapshot(h)
        tx.commit(VerificationReport(s.snapshot_id, True, (), (), (), (), True))
    new_canon_1_path = canon_1.path
    new_canon_2_path = canon_2.path

    # 1. Empty policy -> "would remove nothing, 0 bytes", no audit file.
    assert main(["retention", "--db", str(db_path), "--workspaces", str(ws_root)]) == 0
    assert capsys.readouterr().out == "would remove nothing, 0 bytes\n"
    assert not (ws_root / "retention").exists()

    base_args = [
        "retention",
        "--db",
        str(db_path),
        "--workspaces",
        str(ws_root),
        "--canonical",
        str(canon_1_root),
        "--canonical",
        str(canon_2_root),
        "--canonical",
        str(missing_canon),
        "--workspace-days",
        "0",
        "--canonical-revisions",
        "0",
    ]

    # 2. Dry-run text output: sorted kinds summary + sorted aggregated kept reasons.
    assert main(base_args) == 0
    dry_lines = capsys.readouterr().out.splitlines()
    assert workspaces.path_for(ws_done, proc.process_id).is_dir()
    assert workspaces.inspect(ws_done).handle == ws_done
    assert workspaces.load_snapshot(ws_done.workspace_id, snap.snapshot_id) == snap
    assert old_canon_1_path.is_dir()
    assert old_canon_2_path.is_dir()
    assert not (ws_root / "retention").exists()

    # 3. Dry-run JSON output via sys.argv fallback (main(None)).
    saved_argv = sys.argv
    try:
        sys.argv = ["praxis", *base_args, "--json"]
        assert main() == 0
    finally:
        sys.argv = saved_argv
    dry_json = json.loads(capsys.readouterr().out)
    assert dry_json["dry_run"] is True
    expected_bytes = dry_json["removed_bytes"]
    assert expected_bytes == sum(item["bytes"] for item in dry_json["removed"])
    assert expected_bytes > 11
    ws_removed = [item for item in dry_json["removed"] if item["kind"] == "workspace"]
    assert len(ws_removed) == 1
    assert ws_removed[0]["identity"] == ws_done.workspace_id
    assert ws_removed[0]["reason"] == "terminal_expired"
    assert ws_removed[0]["process_id"] == proc.process_id
    assert ws_removed[0]["bytes"] == 11
    snap_removed = [item for item in dry_json["removed"] if item["kind"] == "snapshot"]
    assert len(snap_removed) == 1
    assert snap_removed[0]["identity"] == snap.snapshot_id
    assert snap_removed[0]["bytes"] > 0
    blob_removed = [item for item in dry_json["removed"] if item["kind"] == "blob"]
    assert len(blob_removed) == 1
    assert blob_removed[0]["bytes"] > 0
    assert sorted(item["kind"] for item in dry_json["removed"]) == [
        "blob",
        "revision",
        "revision",
        "snapshot",
        "workspace",
    ]
    assert sorted(item["reason"] for item in dry_json["kept"]) == [
        "canonical_missing",
        "unowned",
        "unowned",
    ]
    assert dry_lines == [
        f"would remove 1 blob(s), 2 revision(s), 1 snapshot(s), 1 workspace(s), {expected_bytes} bytes",
        "kept 1: canonical_missing",
        "kept 2: unowned",
    ]
    parsed_swept_at = datetime.fromisoformat(dry_json["swept_at"])
    assert parsed_swept_at.utcoffset() is not None
    assert not (ws_root / "retention").exists()

    # 4. --apply removes items, prints "removed ...", writes audit file, journals event in SQLite.
    assert main([*base_args, "--apply"]) == 0
    apply_lines = capsys.readouterr().out.splitlines()
    assert apply_lines == [
        f"removed 1 blob(s), 2 revision(s), 1 snapshot(s), 1 workspace(s), {expected_bytes} bytes",
        "kept 1: canonical_missing",
        "kept 2: unowned",
    ]
    assert not ws_done_path.exists()
    with pytest.raises(WorkspaceError):
        workspaces.inspect(ws_done)
    with pytest.raises(WorkspaceError):
        workspaces.load_snapshot(ws_done.workspace_id, snap.snapshot_id)
    assert not old_canon_1_path.exists()
    assert not old_canon_2_path.exists()
    assert canon_1.path == new_canon_1_path
    assert canon_2.path == new_canon_2_path
    assert (canon_1.path / "f.txt").read_text(encoding="utf-8") == "v1"
    assert (canon_2.path / "f.txt").read_text(encoding="utf-8") == "v1"
    assert not missing_canon.exists()
    assert len(list((ws_root / "retention").glob("*.json"))) == 1

    # 5. Repeated --apply --json removes nothing and writes no duplicate retention.removed event.
    assert main([*base_args, "--apply", "--json"]) == 0
    repeat_json = json.loads(capsys.readouterr().out)
    assert repeat_json["dry_run"] is False
    assert repeat_json["removed"] == []
    assert repeat_json["removed_bytes"] == 0
    assert sorted(item["reason"] for item in repeat_json["kept"]) == [
        "canonical_missing",
        "unowned",
        "unowned",
    ]

    verify_store = SQLiteStore(db_path)
    try:
        removed_events = [
            e.event
            for e in verify_store.read_events(proc.process_id)
            if e.event.type == "retention.removed"
        ]
        assert len(removed_events) == 1
        assert removed_events[0].payload == {
            "kind": "workspace",
            "identity": ws_done.workspace_id,
            "reason": "terminal_expired",
            "bytes": 11,
        }
    finally:
        verify_store.close()
