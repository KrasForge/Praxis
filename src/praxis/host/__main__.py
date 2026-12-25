import argparse
import asyncio
from collections.abc import Sequence
import contextlib
import importlib
import logging
import os
from pathlib import Path
import ssl
import sys
from typing import Any

from praxis.host.auth import new_token
from praxis.host.config import HostConfigError, load_host_config
from praxis.observability import spans
from praxis.observability.redaction import RedactingLogFilter, RedactionPolicy


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="python -m praxis.host", description="Praxis host for Modulo and Noesis")
    sub = parser.add_subparsers(dest="command", required=True)
    sub.add_parser("token", help="generate a client token and the digest for the config").add_argument("--client", required=True)
    for name in ("check", "serve", "worker"):
        sub.add_parser(name).add_argument("--config", type=Path, required=True)
    ret_p = sub.add_parser("retention")
    ret_p.add_argument("--config", type=Path, required=True)
    ret_p.add_argument("--apply", action="store_true")
    args = parser.parse_args(argv)
    if args.command == "worker":
        return run_worker(args.config)
    if args.command == "token":
        value, digest = new_token()
        print(f"token for {args.client} (give to the client once; it is not stored):\n  {value}", file=sys.stderr)
        print(f'[[clients]]\nid = "{args.client}"\ntoken_sha256 = "{digest}"\nroles = ["submit", "read"]')
        return 0
    try:
        config = load_host_config(args.config)
    except HostConfigError as exc:
        print(exc, file=sys.stderr)
        return 2
    files = [
        name for s in (config.server, config.worker_server) if s is not None
        for name in (s.tls_certfile, s.tls_keyfile, s.tls_client_ca)
    ]
    if config.noesis is not None:
        files += [config.noesis.token_file, config.noesis.ca_file, config.noesis.client_certfile, config.noesis.client_keyfile]
    if config.basanos is not None:
        files += [config.basanos.token_file, config.basanos.ca_file, config.basanos.client_certfile, config.basanos.client_keyfile]
    for e in config.effects:
        files += [e.token_file, e.ca_file, e.client_certfile, e.client_keyfile]
    for w in () if config.remote is None else config.remote.workers:
        files += [w.ca_file, w.client_certfile, w.client_keyfile]
    missing = [n for n in dict.fromkeys(files) if n is not None and not Path(n).is_file()]
    missing += [p for e in config.effects for _, p in e.repositories if not Path(p).is_dir()]
    if missing:
        print("missing files: " + ", ".join(missing), file=sys.stderr)
        return 2
    if args.command == "retention":
        if not config.retention.enabled:
            print("no [retention] policy: set workspace_days or canonical_revisions", file=sys.stderr)
            return 2
        from praxis.host.app import ControllerLocked, acquire_controller, release_controller, retention_sweep
        from praxis.storage.sqlite import SQLiteStore
        from praxis.workspaces.local import LocalWorkspaces
        root = Path(config.data_dir).resolve()
        if not (root / "runtime.db").is_file():
            print(f"no runtime database under {root}", file=sys.stderr)
            return 2
        try:
            lock = acquire_controller(root) if args.apply else None
        except ControllerLocked as exc:
            print(f"{exc}; stop it before --apply", file=sys.stderr)
            return 2
        store = SQLiteStore(root / "runtime.db")
        try:
            report = retention_sweep(config, store, LocalWorkspaces(root / "workspaces"), apply=args.apply)
        finally:
            store.close()
            release_controller(lock)
        print(report.to_json())
        return 0
    if args.command == "check":
        tls = (
            "mutual TLS" if config.server.tls_client_ca else "TLS" if config.server.tls
            else "TLS terminated upstream" if config.server.tls_terminated_upstream else "loopback only"
        )
        pub = "disabled" if config.noesis is None else config.noesis.publication
        domains = "" if config.noesis is None or config.noesis.context_domains is None else f", context domains {', '.join(sorted(config.noesis.context_domains))}"
        effs = f", {len(config.effect_policy)} effect rule(s), adapters for {', '.join(e.kind for e in config.effects) or 'no kinds'}"
        from praxis.host.app import controller_running
        running = controller_running(Path(config.data_dir).resolve())
        print(f"ok: {len(config.clients)} client(s), {tls}, Noesis publication {pub}{domains}{effs}, controller {'running' if running else 'not running'}")
        return 0
    try:
        uvicorn = importlib.import_module("uvicorn")
    except ImportError:
        print("serve requires an ASGI server: uv run --with uvicorn python -m praxis.host serve ...", file=sys.stderr)
        return 2
    from praxis.host.app import ControllerLocked, Listener, build_host
    redaction = RedactionPolicy()
    _install_logging(redaction)
    try:
        host = build_host(config, config_path=args.config, redaction=redaction)
    except ControllerLocked as exc:
        print(exc, file=sys.stderr)
        return 2
    spans.configure("praxis")
    srv = config.server
    settings = _uvicorn_config(uvicorn, host.app, srv, lifespan="on", proxy_headers=srv.tls_terminated_upstream)
    settings.load()
    host.server_ssl = settings.ssl
    inst = uvicorn.Server(settings)
    host.connections = lambda: _transports(inst)
    workers = None
    if config.worker_server is not None:
        listener = _uvicorn_config(uvicorn, host.worker_app, config.worker_server, lifespan="off")
        listener.load()
        workers = uvicorn.Server(listener)
        if listener.ssl is not None:
            host.worker_listener = Listener(listener.ssl, lambda: _transports(workers))
    try:
        if workers is None:
            inst.run()
        else:
            asyncio.run(_serve_both(inst, workers))
    finally:
        host.close()
    return 0


def _transports(server: Any) -> list[Any]:
    found = [getattr(c, "transport", None) for c in server.server_state.connections]
    return [transport for transport in found if transport is not None]


async def _serve_both(clients: Any, workers: Any) -> None:
    """One process, two listeners. ``clients`` owns signals and recovery; ``workers`` opens after recovery."""
    workers.capture_signals = contextlib.nullcontext
    main_task = asyncio.create_task(clients.serve())
    while not clients.started and not main_task.done():
        await asyncio.sleep(0.05)
    if main_task.done():
        await main_task
        return
    side = asyncio.create_task(workers.serve())
    done, _ = await asyncio.wait({main_task, side}, return_when=asyncio.FIRST_COMPLETED)
    # Neither runs without the other: a host that lost its worker listener should be restarted.
    clients.should_exit = workers.should_exit = True
    await asyncio.gather(main_task, side)


def run_worker(path: Path) -> int:
    from praxis.host.remote import HostWorker, RemoteConfigError, load_worker_config
    uvicorn: Any = None
    try:
        config = load_worker_config(path)
        if not config.lease:
            uvicorn = importlib.import_module("uvicorn")
        node = HostWorker(config, os.environ)
    except ImportError:
        print("worker requires an ASGI server: uv run --with uvicorn python -m praxis.host worker ...", file=sys.stderr)
        return 2
    except RemoteConfigError as exc:
        print(exc, file=sys.stderr)
        return 2
    _install_logging(node.redaction)

    async def serve() -> None:
        await node.register()
        node.start_heartbeats()
        if config.lease:
            try:
                await node.run_leases()
            finally:
                await node.stop()
            return
        settings = _uvicorn_config(uvicorn, node.app(), config.server, lifespan="off")
        try:
            await uvicorn.Server(settings).serve()
        finally:
            await node.stop()

    asyncio.run(serve())
    return 0


def _install_logging(redaction: RedactionPolicy) -> logging.Handler:
    """Every praxis log line passes through the host's redaction policy before it is written."""
    handler = logging.StreamHandler()
    handler.setFormatter(logging.Formatter("%(levelname)s:     %(name)s: %(message)s"))
    handler.addFilter(RedactingLogFilter(redaction))
    plog = logging.getLogger("praxis")
    plog.addHandler(handler)
    plog.setLevel(logging.INFO)
    plog.propagate = False
    return handler


def _uvicorn_config(uvicorn: Any, app: Any, srv: Any, *, lifespan: str, proxy_headers: bool = False) -> Any:
    ca = srv.tls_client_ca
    return uvicorn.Config(
        app, host=srv.host, port=srv.port, lifespan=lifespan, server_header=False, proxy_headers=proxy_headers,
        ssl_certfile=srv.tls_certfile, ssl_keyfile=srv.tls_keyfile, ssl_ca_certs=ca,
        ssl_cert_reqs=ssl.CERT_REQUIRED if ca else ssl.CERT_NONE,
    )


if __name__ == "__main__":
    raise SystemExit(main())
