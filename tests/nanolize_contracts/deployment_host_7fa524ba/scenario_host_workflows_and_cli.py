"""Deterministic stateful workflow scenarios for security, effects, publication, remote workers, and CLI."""

import asyncio
import hashlib
import json
from pathlib import Path
from typing import Any

from praxis.executors.fake import FakeExecutor
from praxis.host.__main__ import main
from praxis.host.app import ControllerLocked, build_host, controller_running, noesis_ssl_context
from praxis.host.auth import HostSecurity, token_digest
from praxis.host.config import NoesisConfig, parse_host_config
from praxis.host.effects import HostEffects
from praxis.host.publisher import PublicationWorker, Publisher
from praxis.host.remote import (
    HostWorker,
    parse_remote,
    parse_worker_config,
)
from praxis.kernel.authority import Authority
from praxis.kernel.capabilities import Resource
from praxis.kernel.effects import file_write, message_send
from praxis.kernel.runtime import Kernel
from praxis.kernel.spec import ProcessSpec
from praxis.knowledge.policy import PublicationService
from praxis.knowledge.publication import NoesisExporter
from praxis.storage.sqlite import SQLiteStore
from praxis.transport.http import TransportError
from praxis.workspaces.local import LocalWorkspaces

MODULO_TOK = "m" * 40
MODULO_TOK_2 = "n" * 40
OPS_TOK = "o" * 40
REVIEW_TOK = "v" * 40
OTHER_TOK = "x" * 40
REG_TOK = "r" * 32
DISP_TOK = "d" * 32


class StubExporterTransport:
    def __init__(self) -> None:
        self.count = 0
        self.fail: Exception | None = None

    async def request(self, method: str, path: str, body: dict[str, Any] | None = None) -> dict[str, Any]:
        if self.fail is not None:
            raise self.fail
        self.count += 1
        return {**(body or {}), "ingested_at": 1}


async def invoke_asgi(
    app: Any,
    method: str,
    path: str,
    token: str | None = None,
    data: dict[str, Any] | None = None,
) -> tuple[int, dict[str, Any]]:
    sent: list[dict[str, Any]] = []
    headers = [(b"authorization", b"Bearer " + token.encode("utf-8"))] if token else []
    payload = json.dumps(data or {}).encode("utf-8")

    async def receive() -> dict[str, Any]:
        return {"type": "http.request", "body": payload}

    async def send(message: dict[str, Any]) -> None:
        sent.append(message)

    await app(
        {"type": "http", "method": method, "path": path, "query_string": b"", "headers": headers},
        receive,
        send,
    )
    return sent[0]["status"], json.loads(sent[1]["body"])


def scenario_security_rotation_delegation_and_tree_ownership(tmp_path: Path) -> dict[str, Any]:
    cfg = parse_host_config(
        {
            "data_dir": str(tmp_path / "data"),
            "clients": [
                {
                    "id": "modulo",
                    "token_sha256": [token_digest(MODULO_TOK), token_digest(MODULO_TOK_2)],
                    "roles": ["submit", "read", "publish"],
                    "delegate": True,
                },
                {"id": "ops", "token_sha256": token_digest(OPS_TOK), "roles": ["admin"]},
                {
                    "id": "review",
                    "token_sha256": token_digest(REVIEW_TOK),
                    "roles": ["read", "approve"],
                    "delegate": True,
                },
            ],
            "effect_policy": [
                {"kind": "message_send", "target": "ops", "policy": "human", "approvers": ["review/bob"]}
            ],
        }
    )
    store = SQLiteStore(tmp_path / "runtime.db")
    try:
        kernel = Kernel(store, LocalWorkspaces(tmp_path / "ws"), {"fake": FakeExecutor()})
        sec = HostSecurity(cfg, kernel)
        svc = sec.authenticate({"authorization": f"bearer {MODULO_TOK_2}"})
        alice = sec.authenticate({"authorization": f"Bearer {MODULO_TOK}", "x-praxis-on-behalf-of": "alice"})
        bob = sec.authenticate({"authorization": f"Bearer {MODULO_TOK}", "x-praxis-on-behalf-of": "bob"})
        reviewer = sec.authenticate({"authorization": f"Bearer {REVIEW_TOK}", "x-praxis-on-behalf-of": "bob"})
        admin = sec.authenticate({"authorization": f"Bearer {OPS_TOK}"})

        spec = ProcessSpec("work", "fake")
        root = kernel.create(spec, submission_actor="modulo/alice")
        child = kernel.create(spec, parent_id=root.process_id)
        orphan = kernel.create(spec)
        return {
            "svc_id": None if svc is None else svc.identity,
            "alice_id": None if alice is None else alice.identity,
            "child_owner": sec.owner(child.process_id),
            "orphan_owner": sec.owner(orphan.process_id),
            "alice_reads_child": alice is not None and sec.authorize(alice, "inspect", child.process_id),
            "bob_reads_child": bob is not None and sec.authorize(bob, "inspect", child.process_id),
            "svc_reads_child": svc is not None and sec.authorize(svc, "inspect", child.process_id),
            "alice_reads_orphan": alice is not None and sec.authorize(alice, "inspect", orphan.process_id),
            "admin_reads_orphan": admin is not None and sec.authorize(admin, "inspect", orphan.process_id),
            "reviewer_approves_child": reviewer is not None and sec.authorize(reviewer, "approvals", child.process_id),
            "reviewer_reads_child": reviewer is not None and sec.authorize(reviewer, "inspect", child.process_id),
        }
    finally:
        store.close()


def scenario_host_effects_policy_matrix_and_replay(tmp_path: Path) -> dict[str, Any]:
    cfg = parse_host_config(
        {
            "data_dir": str(tmp_path / "data"),
            "clients": [{"id": "ops", "token_sha256": token_digest(OPS_TOK), "roles": ["admin"]}],
            "effect_policy": [
                {"kind": "file_write", "target": "/srv/auto/*", "policy": "auto"},
                {"kind": "file_write", "target": "/srv/auto/deny", "policy": "deny"},
                {
                    "kind": "message_send",
                    "target": "ops",
                    "policy": "human",
                    "approvers": ["review/bob", "modulo/alice"],
                    "separate_submitter": True,
                },
            ],
        }
    )
    host = build_host(cfg)
    try:
        proc = host.kernel.create(ProcessSpec("work", "fake"), submission_actor="modulo/alice")
        eff_auto = file_write(proc.process_id, proc.attempt_id, "/srv/auto/ok.txt", b"x")
        eff_deny = file_write(proc.process_id, proc.attempt_id, "/srv/auto/deny", b"x")
        eff_none = file_write(proc.process_id, proc.attempt_id, "/tmp/other", b"x")
        eff_human = message_send(proc.process_id, proc.attempt_id, "ops", "hello")

        host.authority.issue(proc.process_id, Resource.EFFECT, frozenset({"stage"}), eff_deny.target)
        host.authority.issue(proc.process_id, Resource.FILESYSTEM, frozenset({"write"}), eff_deny.target)

        policy = host.control.policy
        effects = host.control.effects
        if policy is None or effects is None:
            return {"wired": False}
        policy.propose(proc.process_id, (eff_auto, eff_deny, eff_none, eff_human))
        first_versions = [
            effects.load(e.effect_id).version for e in (eff_auto, eff_deny, eff_none, eff_human)
        ]
        policy.propose(proc.process_id, (eff_auto, eff_deny, eff_none, eff_human))
        second_versions = [
            effects.load(e.effect_id).version for e in (eff_auto, eff_deny, eff_none, eff_human)
        ]
        return {
            "statuses": [effects.load(e.effect_id).status.value for e in (eff_auto, eff_deny, eff_none, eff_human)],
            "deny_reason": effects.approvals(eff_deny.effect_id)[0].reason,
            "versions_stable_on_replay": first_versions == second_versions,
            "bob_may_decide": policy.may_decide("review/bob", eff_human),
            "alice_may_decide": policy.may_decide("modulo/alice", eff_human),
        }
    finally:
        host.close()


def scenario_host_effects_unattached_propose_raises(tmp_path: Path) -> None:
    cfg = parse_host_config(
        {
            "data_dir": str(tmp_path / "data"),
            "clients": [{"id": "ops", "token_sha256": token_digest(OPS_TOK), "roles": ["admin"]}],
        }
    )
    store = SQLiteStore(tmp_path / "runtime.db")
    try:
        kernel = Kernel(store, LocalWorkspaces(tmp_path / "ws"), {"fake": FakeExecutor()})
        proc = kernel.create(ProcessSpec("work", "fake"))
        unattached = HostEffects(kernel, cfg, lambda pid: None)
        unattached.propose(proc.process_id, (message_send(proc.process_id, proc.attempt_id, "ops", "x"),))
    finally:
        store.close()


def scenario_publication_worker_scan_drain_and_cursor_persistence(tmp_path: Path) -> dict[str, Any]:
    async def run() -> dict[str, Any]:
        store = SQLiteStore(tmp_path / "runtime.db")
        try:
            authority = Authority(execution_defaults=frozenset({"fake"}))
            kernel = Kernel(store, LocalWorkspaces(tmp_path / "ws"), {"fake": FakeExecutor()}, authority=authority)
            transport = StubExporterTransport()
            service = PublicationService(
                store, authority, NoesisExporter(transport, "/documents/ingest"), target="noesis"
            )
            publisher = Publisher(kernel, store, authority, service)

            granted = kernel.create(ProcessSpec("pub-granted", "fake"))
            ungranted = kernel.create(ProcessSpec("pub-skipped", "fake"))
            before_grant = publisher.authorize(granted.process_id)
            publisher.grant(granted.process_id)
            after_grant = publisher.authorize(granted.process_id)

            for pid in (granted.process_id, ungranted.process_id):
                kernel.start(pid)
                await kernel.tasks[pid]

            now = [100.0]
            worker = PublicationWorker(publisher, interval=2.0, max_backoff=3.0, clock=lambda: now[0], max_attempts=3)
            initial_cursor = worker.cursor()
            scanned_first = worker.scan()
            scanned_second = worker.scan()
            pending_before_drain = len(worker.pending())
            drained = [r.status for _, r in await worker.drain()]
            pending_after_drain = len(worker.pending())

            restarted = PublicationWorker(publisher, interval=2.0, max_backoff=3.0, clock=lambda: now[0], max_attempts=3)
            cursor_persisted = restarted.cursor() == worker.cursor() and restarted.cursor() > initial_cursor
            after_restart_run = await restarted.run_once()

            replay = await publisher.request(granted.process_id, "modulo/alice")
            return {
                "authorize_before_after": (before_grant, after_grant),
                "scanned": (scanned_first, scanned_second),
                "pending_counts": (pending_before_drain, pending_after_drain),
                "drained_statuses": drained,
                "cursor_persisted": cursor_persisted,
                "after_restart_empty": after_restart_run == [],
                "replay_status": replay.status,
                "exported_count": transport.count,
                "dead_letters": restarted.dead_letters(),
            }
        finally:
            store.close()

    return asyncio.run(run())


def scenario_publication_worker_invalid_max_attempts_raises(tmp_path: Path) -> None:
    store = SQLiteStore(tmp_path / "runtime.db")
    try:
        authority = Authority(execution_defaults=frozenset({"fake"}))
        kernel = Kernel(store, LocalWorkspaces(tmp_path / "ws"), {"fake": FakeExecutor()}, authority=authority)
        transport = StubExporterTransport()
        service = PublicationService(
            store, authority, NoesisExporter(transport, "/documents/ingest"), target="noesis"
        )
        publisher = Publisher(kernel, store, authority, service)
        PublicationWorker(publisher, max_attempts=0)
    finally:
        store.close()


def scenario_remote_and_worker_config_normalization(tmp_path: Path) -> dict[str, Any]:
    rc = parse_remote(
        {
            "executors": ["remote-b", "remote-a"],
            "dispatch_token_env": "PRAXIS_DISPATCH_TOKEN",
            "heartbeat_ttl_seconds": 45,
            "workers": [{"id": "w1", "url": "http://127.0.0.1:9443/", "token_sha256": "0" * 64}],
        },
        frozenset({"fake"}),
    )
    wc = parse_worker_config(
        {
            "worker_id": "w1",
            "data_dir": str(tmp_path / "w"),
            "registry_url": "http://127.0.0.1:8443/",
            "registration_token_env": "PRAXIS_WORKER_TOKEN",
            "dispatch_token_sha256": "1" * 64,
            "executors": {"z": "local", "a": "fake"},
            "capacity": 4,
        }
    )
    w1 = rc.worker("w1")
    return {
        "remote_executors": sorted(rc.executors),
        "remote_ttl": rc.heartbeat_ttl_seconds,
        "remote_worker_url": None if w1 is None else w1.url,
        "worker_executors": wc.executors,
        "worker_registry_url": wc.registry_url,
        "worker_server": (wc.server.host, wc.server.port),
    }


def scenario_host_worker_generation_replacement_and_revocation(tmp_path: Path) -> dict[str, Any]:
    async def run() -> dict[str, Any]:
        wc = parse_worker_config(
            {
                "worker_id": "worker-1",
                "data_dir": str(tmp_path / "worker"),
                "registry_url": "http://127.0.0.1:8443",
                "registration_token_env": "PRAXIS_WORKER_TOKEN",
                "dispatch_token_sha256": hashlib.sha256(DISP_TOK.encode("utf-8")).hexdigest(),
                "executors": {"remote": "fake"},
                "capacity": 3,
            }
        )

        class StubReg:
            def __init__(self) -> None:
                self.gen = 0
                self.err: TransportError | None = None
                self.replace_seen: list[int | None] = []
                self.calls = 0

            async def request(self, method: str, path: str, body: dict[str, Any] | None = None) -> dict[str, Any]:
                self.calls += 1
                payload = body or {}
                if payload.get("operation") == "register":
                    self.replace_seen.append(payload.get("replace_generation"))
                    self.gen += 1
                    return {
                        "worker": {
                            "worker_id": payload["worker_id"],
                            "principal": f"worker:{payload['worker_id']}",
                            "generation": self.gen,
                            "incarnation": payload["incarnation"],
                            "protocol_version": 1,
                        }
                    }
                if self.err is not None:
                    raise self.err
                return {"ok": True}

        reg = StubReg()
        w1 = HostWorker(wc, {"PRAXIS_WORKER_TOKEN": REG_TOK}, registry=reg)
        w2 = HostWorker(wc, {"PRAXIS_WORKER_TOKEN": REG_TOK}, registry=reg)
        try:
            reg1 = await w1.register()
            cap_active = w1.capabilities().capacity
            hb_ok = await w1.heartbeat()
            reg.err = TransportError("http_error", 500)
            hb_500 = await w1.heartbeat()
            reg.err = TransportError("http_error", 409)
            hb_409 = await w1.heartbeat()
            cap_revoked = w1.capabilities().capacity
            calls_at_revoke = reg.calls
            hb_after = await w1.heartbeat()
            short_circuited = reg.calls == calls_at_revoke

            reg.err = None
            reg2 = await w2.register()
            return {
                "generations": (reg1.generation, reg2.generation),
                "replace_seen": reg.replace_seen,
                "capacities": (cap_active, cap_revoked),
                "heartbeats": (hb_ok, hb_500, hb_409, hb_after),
                "short_circuited_after_revoke": short_circuited,
            }
        finally:
            for item in (w1, w2):
                if item.node is not None:
                    item.node.store.close()

    return asyncio.run(run())


def scenario_controller_lock_and_ssl_http_context(tmp_path: Path) -> dict[str, Any]:
    data_dir = tmp_path / "data"
    before = controller_running(data_dir)
    cfg = parse_host_config(
        {
            "data_dir": str(data_dir),
            "clients": [{"id": "ops", "token_sha256": token_digest(OPS_TOK), "roles": ["admin"]}],
        }
    )
    host = build_host(cfg)
    try:
        during = controller_running(data_dir)
        try:
            build_host(cfg)
            second_error = None
        except ControllerLocked as exc:
            second_error = exc.code
    finally:
        host.close()
    after = controller_running(data_dir)
    http_ssl = noesis_ssl_context(NoesisConfig("http://127.0.0.1:8000", token_env="T"))
    return {
        "running_sequence": (before, during, after),
        "second_error": second_error,
        "http_ssl_is_none": http_ssl is None,
    }


def scenario_publication_route_errors_and_cli_check_exit_codes(tmp_path: Path) -> dict[str, Any]:
    async def run_http() -> list[tuple[int, str]]:
        host = build_host(
            parse_host_config(
                {
                    "data_dir": str(tmp_path / "http_data"),
                    "clients": [
                        {
                            "id": "modulo",
                            "token_sha256": token_digest(MODULO_TOK),
                            "roles": ["submit", "read", "publish"],
                        },
                        {"id": "other", "token_sha256": token_digest(OTHER_TOK), "roles": ["submit", "read"]},
                    ],
                    "noesis": {
                        "base_url": "https://noesis.example",
                        "token_env": "NOESIS_TOKEN",
                        "publication": "manual",
                    },
                }
            ),
            noesis_transport=StubExporterTransport(),
        )
        try:
            results = []
            for method, path, tok in (
                ("POST", "/v1/processes/missing/publication", None),
                ("POST", "/v1/processes/missing/publication", OTHER_TOK),
                ("GET", "/v1/processes/missing/publication", MODULO_TOK),
                ("POST", "/v1/processes/missing/publication", MODULO_TOK),
            ):
                status, body = await invoke_asgi(host.app, method, path, tok)
                results.append((status, body["error"]["code"]))
            return results
        finally:
            host.close()

    http_codes = asyncio.run(run_http())

    cfg_path = tmp_path / "host.toml"
    cfg_path.write_text(
        f'data_dir = "{tmp_path / "cli_data"}"\n'
        '[[clients]]\n'
        'id = "ops"\n'
        f'token_sha256 = "{token_digest(OPS_TOK)}"\n'
        'roles = ["admin"]\n',
        encoding="utf-8",
    )
    check_rc = main(["check", "--config", str(cfg_path)])
    retention_no_policy_rc = main(["retention", "--config", str(cfg_path)])
    return {
        "http_errors": http_codes,
        "check_rc": check_rc,
        "retention_no_policy_rc": retention_no_policy_rc,
    }
