"""The commands of ``praxis`` that make, run, submit, watch and check work."""

import argparse
import asyncio
import json
import os
from pathlib import Path
import shutil
import sqlite3
import subprocess
import sys
import tempfile
from typing import Any

from praxis._shared import client_ssl_context
from praxis.client import ClientAPIError
from praxis.client.sync import SyncClient
from praxis.executors.isolation import LinuxIsolation
from praxis.executors.limits import SandboxLimits
from praxis.kernel.graph_document import SCHEMA as GRAPH_SCHEMA
from praxis.kernel.lifecycle import State
from praxis.kernel.parsing import load_object
from praxis.kernel.spec import ProcessSpec
from praxis.transport.http import TransportError

CONFIG = "praxis.toml"
TOKEN = "praxis.token"


class CommandError(Exception):
    pass


def add_commands(sub: Any) -> None:
    init = sub.add_parser("init", help="write a host configuration for this machine")
    init.add_argument("directory", type=Path, nargs="?", default=Path("."))
    init.set_defaults(run=_init)
    run = sub.add_parser("run", help="run one process specification here, without a host")
    run.add_argument("spec", type=Path, help="JSON file, or - for standard input")
    run.add_argument("--data-dir", type=Path, help="keep journal and workspaces here; without it they are temporary")
    run.add_argument("--canonical", type=Path, help="publish approved output to this canonical directory")
    run.set_defaults(run=_run)
    submit = sub.add_parser("submit", help="submit a process specification or a version 2 graph to a host")
    submit.add_argument("document", type=Path, help="JSON file, or - for standard input")
    submit.add_argument("--key", help="idempotency key: the same key never starts the work twice")
    submit.set_defaults(run=_submit)
    events = sub.add_parser("events", help="print events as JSON lines")
    events.add_argument("process_id", nargs="?", help="without it: every event you may see, without end")
    events.add_argument("--after", type=int, default=0, help="go on after this cursor")
    events.add_argument("--tree", action="store_true", help="include child processes")
    events.set_defaults(run=_events)
    inspect = sub.add_parser("inspect", help="print a process")
    inspect.add_argument("process_id")
    inspect.add_argument("--receipt", action="store_true", help="print the signed receipt instead")
    inspect.set_defaults(run=_inspect)
    doctor = sub.add_parser("doctor", help="check what this machine offers for isolation and, if given, a store")
    doctor.add_argument("--data-dir", type=Path, help="also check the runtime database in this directory")
    doctor.set_defaults(run=_doctor)
    workflow = sub.add_parser("workflow", help="check, compile, install or run a workflow.toml")
    actions = workflow.add_subparsers(dest="action", metavar="action", required=True)
    lint = actions.add_parser("lint", help="check workflow files; needs no host")
    lint.add_argument("files", type=Path, nargs="+")
    lint.add_argument("--config", type=Path, help="host configuration whose [authority] is the ceiling")
    lint.add_argument("--json", action="store_true", help="print one JSON object per file")
    lint.set_defaults(run=_workflow_lint)
    build = actions.add_parser("compile", help="print the version 2 graph for these inputs; needs no host")
    build.set_defaults(run=_workflow_compile)
    install = actions.add_parser("install", help="install a workflow on a host")
    install.add_argument("file", type=Path)
    install.set_defaults(run=_workflow_install)
    start = actions.add_parser("run", help="run the installed version of this file on a host")
    start.add_argument("--key", help="idempotency key: the same key never starts the work twice")
    start.set_defaults(run=_workflow_run)
    for command in (build, start):
        command.add_argument("file", type=Path)
        command.add_argument("--inputs", type=Path, help="JSON object with the inputs, or - for standard input")
    for command in (submit, events, inspect, install, start):
        command.add_argument("--url", default=os.environ.get("PRAXIS_URL"), help="origin of the host (or PRAXIS_URL)")
        command.add_argument("--token-file", type=Path, help="file with the client token (or PRAXIS_TOKEN)")
        command.add_argument("--ca-file", help="CA that signed the certificate of the host")


def execute(args: argparse.Namespace) -> int:
    try:
        code: int = args.run(args)
        return code
    except ClientAPIError as exc:
        print(f"praxis: refused by the host: {exc.code} ({exc.status})", file=sys.stderr)
    except (CommandError, TransportError, OSError, ValueError) as exc:
        print(f"praxis: {exc}", file=sys.stderr)
    except KeyboardInterrupt:
        return 130
    return 2


def _print(value: Any) -> None:
    print(json.dumps(value, indent=2, sort_keys=True))


def _document(path: Path) -> dict[str, Any]:
    raw = sys.stdin.read() if str(path) == "-" else path.read_text(encoding="utf-8")
    try:
        return load_object(raw)
    except ValueError:
        raise CommandError(f"{path}: expected one JSON object") from None


def _client(args: argparse.Namespace) -> SyncClient:
    if not args.url:
        raise CommandError("give --url or set PRAXIS_URL")
    token = args.token_file.read_text(encoding="utf-8").strip() if args.token_file else os.environ.get("PRAXIS_TOKEN", "")
    if not token:
        raise CommandError("give --token-file or set PRAXIS_TOKEN")
    tls = client_ssl_context(args.ca_file, None, None) if args.url.startswith("https://") else None
    return SyncClient(args.url, headers={"Authorization": f"Bearer {token}"}, ssl_context=tls)


def _init(args: argparse.Namespace) -> int:
    from praxis.host.auth import new_token

    root = args.directory.resolve()
    config, secret = root / CONFIG, root / TOKEN
    existing = [str(p) for p in (config, secret) if p.exists()]
    if existing:
        raise CommandError("already there, not changed: " + ", ".join(existing))
    root.mkdir(parents=True, exist_ok=True)
    token, digest = new_token()
    descriptor = os.open(secret, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(descriptor, "w", encoding="utf-8") as handle:
        handle.write(token + "\n")
    config.write_text(
        f"data_dir = {json.dumps(str(root / 'data'))}\nexecutors = [\"local\"]\n\n"
        "[server]\nhost = \"127.0.0.1\"\nport = 8443\n\n"
        f"[[clients]]\nid = \"local\"\ntoken_sha256 = \"{digest}\"\n"
        'roles = ["submit", "read", "control", "approve", "publish", "health"]\n',
        encoding="utf-8",
    )
    print(f"wrote {config} and {secret} (keep the second one out of version control)")
    print(f"start it with: uv run --with uvicorn python -m praxis.host serve --config {config}")
    return 0


def _run(args: argparse.Namespace) -> int:
    spec = ProcessSpec.from_json(json.dumps(_document(args.spec)))
    if args.data_dir is not None:
        args.data_dir.mkdir(mode=0o700, parents=True, exist_ok=True)
        return asyncio.run(_run_here(spec, args.data_dir.resolve(), args.canonical))
    with tempfile.TemporaryDirectory(prefix="praxis-run-") as scratch:
        return asyncio.run(_run_here(spec, Path(scratch).resolve(), args.canonical))


async def _run_here(spec: ProcessSpec, root: Path, target: Path | None) -> int:
    from praxis.executors.fake import FakeExecutor
    from praxis.executors.local import LocalProcessExecutor
    from praxis.host.app import acquire_controller, release_controller
    from praxis.kernel.authority import Authority
    from praxis.kernel.capabilities import Resource
    from praxis.kernel.runtime import Kernel
    from praxis.storage.sqlite import SQLiteStore
    from praxis.validators.command import CommandValidator
    from praxis.workspaces.local import LocalWorkspaces
    from praxis.workspaces.transaction import CanonicalDirectory

    try:
        lock = acquire_controller(root)
    except RuntimeError as exc:
        raise CommandError(str(exc)) from None
    store = SQLiteStore(root / "runtime.db")
    try:
        workspaces = LocalWorkspaces(root / "workspaces")
        authority = Authority(execution_defaults=frozenset({"local", "fake"}))
        kernel = Kernel(
            store, workspaces, {"local": LocalProcessExecutor(workspaces), "fake": FakeExecutor()},
            authority=authority, validators={"command": CommandValidator(authority)},
        )
        kernel.recover_records()
        canonical = None if target is None else CanonicalDirectory(target.resolve())
        process = kernel.create(spec, canonical=canonical)
        pid = process.process_id
        authority.issue(pid, Resource.EXECUTOR, frozenset({"execute"}), "validator.command")
        if canonical is not None:
            authority.issue(pid, Resource.FILESYSTEM, frozenset({"read", "write"}), str(canonical.root))
            authority.issue(pid, Resource.WORKSPACE, frozenset({"commit"}), pid)
        kernel.start(pid)
        await kernel.tasks[pid]
        _print(json.loads(kernel.result(pid).to_json()))
        return 0 if process.state is State.COMPLETED else 1
    finally:
        store.close()
        release_controller(lock)


def _submit(args: argparse.Namespace) -> int:
    document, client = _document(args.document), _client(args)
    if document.get("schema") == GRAPH_SCHEMA:
        _print(client.submit_graph(document, idempotency_key=args.key))
    else:
        done = client.submit(ProcessSpec.from_json(json.dumps(document)), idempotency_key=args.key)
        _print({"process_id": done.process_id, "state": done.state.value, "duplicate": done.duplicate})
    return 0


def _workflow(path: Path) -> Any:
    from praxis.workflows.document import WorkflowError, parse_workflow

    try:
        return parse_workflow(path.read_bytes())
    except WorkflowError as exc:
        raise CommandError(f"{path}: {exc}") from None


def _workflow_lint(args: argparse.Namespace) -> int:
    from praxis.host.config import load_host_config
    from praxis.workflows.document import WorkflowError, parse_workflow

    ceiling = None if args.config is None else load_host_config(args.config).authority
    failed = False
    for path in args.files:
        found: dict[str, Any] = {"file": str(path), "ok": True}
        try:
            workflow = parse_workflow(path.read_bytes())
            workflow.check(ceiling)
            found.update(name=workflow.name, version=workflow.version, digest=workflow.digest)
        except WorkflowError as exc:
            found.update(ok=False, code=exc.code, path=exc.path)
            failed = True
        if args.json:
            print(json.dumps(found, sort_keys=True))
        else:
            print(f"ok       {path}" if found["ok"] else f"problem  {path}: {found['code']}: {found['path']}")
    return 1 if failed else 0


def _workflow_compile(args: argparse.Namespace) -> int:
    from praxis.workflows.document import WorkflowError

    try:
        _print(_workflow(args.file).compile({} if args.inputs is None else _document(args.inputs)))
    except WorkflowError as exc:
        raise CommandError(f"{args.file}: {exc}") from None
    return 0


def _workflow_install(args: argparse.Namespace) -> int:
    workflow = _workflow(args.file)
    _print(_client(args).install_workflow(args.file.read_text(encoding="utf-8"), digest=workflow.digest))
    return 0


def _workflow_run(args: argparse.Namespace) -> int:
    workflow = _workflow(args.file)
    inputs = {} if args.inputs is None else _document(args.inputs)
    _print(_client(args).run_workflow(workflow.name, workflow.version, workflow.digest, inputs, idempotency_key=args.key))
    return 0


def _events(args: argparse.Namespace) -> int:
    client = _client(args)
    source = (
        client.all_events(after=args.after) if args.process_id is None
        else client.events(args.process_id, after=args.after, tree=args.tree)
    )
    for entry in source:
        print(json.dumps({"cursor": entry.cursor, "event": json.loads(entry.event.to_json())}), flush=True)
    return 0


def _inspect(args: argparse.Namespace) -> int:
    client = _client(args)
    _print(client.receipt(args.process_id) if args.receipt else client.inspect(args.process_id).data)
    return 0


def _sandbox_works() -> str:
    """Start a real sandbox under the real limits: an installed bwrap may still be forbidden by the system."""
    with tempfile.TemporaryDirectory(prefix="praxis-doctor-") as scratch:
        workspace = Path(scratch).resolve()
        command = [*SandboxLimits().command(), *LinuxIsolation().command([sys.executable, "-I", "-c", "print('ok')"], workspace)]
        done = subprocess.run(command, capture_output=True, text=True, timeout=30, env={}, check=False)
    if done.returncode != 0 or done.stdout.strip() != "ok":
        raise CommandError((done.stderr.strip().splitlines() or ["it does not start"])[-1])
    return "a limited sandbox starts"


def _tool(name: str) -> str:
    found = shutil.which(name)
    if found is None:
        raise CommandError("not found")
    return found


def _database(path: Path) -> str:
    if not path.is_file():
        raise CommandError(f"no database at {path}")
    connection = sqlite3.connect(f"{path.as_uri()}?mode=ro", uri=True)  # a check must not migrate
    try:
        state = connection.execute("PRAGMA integrity_check").fetchone()[0]
        version = connection.execute("PRAGMA user_version").fetchone()[0]
    finally:
        connection.close()
    if state != "ok":
        raise CommandError(str(state).splitlines()[0])
    return f"intact, layout {version}"


def _doctor(args: argparse.Namespace) -> int:
    checks: list[tuple[str, Any]] = [
        ("bwrap", lambda: _tool("bwrap")), ("prlimit", lambda: _tool("prlimit")), ("sandbox", _sandbox_works),
        ("git", lambda: _tool("git")),
    ]
    if args.data_dir is not None:
        checks.append(("store", lambda: _database(args.data_dir.resolve() / "runtime.db")))
    failed = False
    for name, check in checks:
        try:
            print(f"ok       {name}: {check()}")
        except (CommandError, OSError, ValueError, sqlite3.Error, subprocess.SubprocessError) as exc:
            failed = True
            print(f"problem  {name}: {exc}")
    return 1 if failed else 0
