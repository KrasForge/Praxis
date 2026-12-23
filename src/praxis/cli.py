import argparse
from collections import Counter
from collections.abc import Sequence
from pathlib import Path
import sys

from praxis import __version__
from praxis.commands import add_commands, execute


def _build_retention_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="praxis retention",
        description=(
            "Remove expired workspaces, snapshots and canonical revisions. "
            "Reports only, unless --apply is given."
        ),
    )
    parser.add_argument("--db", type=Path, required=True, help="SQLite runtime database")
    parser.add_argument("--workspaces", type=Path, required=True, help="LocalWorkspaces root")
    parser.add_argument("--canonical", type=Path, action="append", default=[], help="canonical directory to prune (repeatable)")
    parser.add_argument("--workspace-days", type=int, help="keep terminal workspaces and unreferenced snapshots this long")
    parser.add_argument("--canonical-revisions", type=int, help="superseded canonical revisions to keep besides the current one")
    parser.add_argument("--apply", action="store_true", help="remove and journal (stop the controller first); without it nothing changes")
    parser.add_argument("--json", action="store_true", help="print the full report as JSON")
    return parser


def _run_retention(argv: Sequence[str]) -> int:
    parser = _build_retention_parser()
    opts = parser.parse_args(argv)

    from praxis.storage.sqlite import SQLiteStore
    from praxis.workspaces.local import LocalWorkspaces
    from praxis.workspaces.retention import RetentionError, RetentionPolicy, sweep

    try:
        policy = RetentionPolicy(opts.workspace_days, opts.canonical_revisions)
    except RetentionError as exc:
        parser.error(str(exc))
    if not opts.db.is_file() or not opts.workspaces.is_dir():
        parser.error("--db and --workspaces must name an existing database and workspace root")

    store = SQLiteStore(opts.db)
    try:
        report = sweep(
            store,
            LocalWorkspaces(opts.workspaces),
            policy,
            canonical=opts.canonical,
            dry_run=not opts.apply,
        )
    finally:
        store.close()

    if opts.json:
        print(report.to_json())
        return 0

    removed_counts = Counter(item.kind for item in report.removed)
    summary = ", ".join(f"{count} {kind}(s)" for kind, count in sorted(removed_counts.items())) or "nothing"
    action = "removed" if opts.apply else "would remove"
    print(f"{action} {summary}, {report.removed_bytes} bytes")
    kept_counts = Counter(item.reason for item in report.kept)
    for reason, count in sorted(kept_counts.items()):
        print(f"kept {count}: {reason}")
    return 0


def main(argv: Sequence[str] | None = None) -> int:
    args = list(sys.argv[1:] if argv is None else argv)
    if args[:1] == ["retention"]:
        return _run_retention(args[1:])
    parser = argparse.ArgumentParser(
        prog="praxis",
        description="Praxis execution runtime",
    )
    parser.add_argument("--version", action="version", version=f"praxis {__version__}")
    commands = parser.add_subparsers(dest="command", metavar="command")
    add_commands(commands)
    commands.add_parser("retention", help="remove expired workspaces, snapshots and canonical revisions", add_help=False)
    opts = parser.parse_args(args)
    return 0 if opts.command is None else execute(opts)
