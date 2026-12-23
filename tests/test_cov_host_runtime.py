"""Behavioral coverage tests for praxis.host.app, praxis.host.remote, and praxis.host.__main__."""

import asyncio
import base64
from dataclasses import replace
import hashlib
import importlib
import json
import logging
import runpy
import shutil
import ssl
import subprocess
import sys
import types
from pathlib import Path
from typing import Any

import pytest

from praxis.api.service import APIError
from praxis.executors.fake import FakeExecutor
from praxis.host import __main__ as host_main
from praxis.host.__main__ import main
from praxis.host.app import (
    HostApplication,
    build_host,
    controller_running,
    create_app,
    noesis_ssl_context,
)
from praxis.host.auth import token_digest
from praxis.host.config import HostConfigError, parse_host_config
from praxis.host.limits import Limiter
from praxis.host.remote import (
    HostWorker,
    RemoteConfigError,
    _client_ssl,
    _digest,
    build_remote,
    load_worker_config,
    parse_remote,
    parse_worker_config,
)
from praxis.kernel import ed25519
from praxis.kernel.effects import Effect, EffectKind
from praxis.kernel.spec import ProcessSpec
from praxis.observability.redaction import RedactionPolicy
from praxis.remote.workers import Worker
from praxis.transport.http import HTTPTransport, TransportError

from test_host import MODULO, OPS, OTHER, Noesis, call
from test_host_controller import Transport, mint, server_settings
from test_host_effects import REVIEW, Sender
from test_host_remote import ASGIJSON, DISPATCH, REGISTRATION
from test_host_signed_decisions import SEED, config as signed_config, decide, envelope, staged


# ---------------------------------------------------------------- helpers


def _basic_data(tmp_path: Path, **extra: Any) -> dict[str, Any]:
    data: dict[str, Any] = {
        "data_dir": str(tmp_path / "data"),
        "clients": [
            {"id": "modulo", "token_sha256": token_digest(MODULO), "delegate": True,
             "roles": ["submit", "read", "control", "approve", "publish"]},
            {"id": "ops", "token_sha256": token_digest(OPS), "roles": ["admin"]},
            {"id": "other", "token_sha256": token_digest(OTHER), "roles": ["submit", "read"]},
        ],
    }
    data.update(extra)
    return data


def _openssl(*args: str, cwd: Path) -> None:
    subprocess.run(["openssl", *args], cwd=cwd, check=True, capture_output=True)


def _mint_client_and_ca(tmp_path: Path) -> tuple[Path, Path, Path]:
    _openssl(
        "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "1", "-subj", "/CN=test-ca",
        "-addext", "basicConstraints=critical,CA:TRUE", "-addext", "keyUsage=critical,keyCertSign,cRLSign",
        "-keyout", "ca.key", "-out", "ca.pem", cwd=tmp_path,
    )
    (tmp_path / "client.cnf").write_text(
        "basicConstraints=critical,CA:FALSE\n"
        "keyUsage=critical,digitalSignature,keyEncipherment\n"
        "extendedKeyUsage=clientAuth\n"
        "subjectKeyIdentifier=hash\n"
        "authorityKeyIdentifier=keyid\n"
    )
    _openssl("req", "-newkey", "rsa:2048", "-nodes", "-subj", "/CN=client",
             "-keyout", "client.key", "-out", "client.csr", cwd=tmp_path)
    _openssl("x509", "-req", "-in", "client.csr", "-CA", "ca.pem", "-CAkey", "ca.key",
             "-CAcreateserial", "-days", "1", "-out", "client.pem", "-extfile", "client.cnf", cwd=tmp_path)
    return tmp_path / "ca.pem", tmp_path / "client.pem", tmp_path / "client.key"


def _make_envelope_for_fields(
    *,
    effect_id: str,
    version: int,
    process_id: str,
    attempt_id: str,
    digest: str,
    actor: str = "bob",
    outcome: str = "APPROVE",
    key: str = "idem-1",
    comment: str = "Approved",
) -> dict[str, Any]:
    key_id = hashlib.sha256(ed25519.SPKI_PREFIX + ed25519.public_key(SEED)).hexdigest()
    fields = [
        "modulo.approval.decision.v1", key_id, "decision-x", effect_id, str(version),
        process_id, attempt_id, "praxis-effect", "0" * 64, digest,
        "0" * 64, "0" * 64, "1", actor, outcome, comment, hashlib.sha256(comment.encode()).hexdigest(),
        "2026-12-12T12:00:00.000Z", key,
    ]
    statement = json.dumps(fields, ensure_ascii=False, separators=(",", ":"))
    return {
        "formatVersion": 1,
        "algorithm": "Ed25519",
        "keyId": key_id,
        "statement": statement,
        "signature": base64.b64encode(ed25519.sign(SEED, statement.encode())).decode(),
    }


# ---------------------------------------------------------------- praxis.host.app


def test_materialize_plan_returns_404_when_planning_disabled(tmp_path):
    async def go():
        host = build_host(parse_host_config(_basic_data(tmp_path)))
        try:
            process = host.kernel.create(ProcessSpec("plan", "fake"), submission_actor="modulo/alice")
            host.control.planning = None
            with pytest.raises(APIError) as exc:
                await host.control.materialize_plan(process.process_id, "modulo/alice")
            assert (exc.value.status, exc.value.code) == (404, "route_not_found")
        finally:
            host.close()
    asyncio.run(go())


def test_decide_effect_unavailable_without_signers(tmp_path):
    async def go():
        host = build_host(parse_host_config(_basic_data(tmp_path)))
        try:
            status, body = await call(host.app, "POST", "/v1/effects/ef-1/decision", MODULO, {"envelope": {}})
            assert (status, body["error"]["code"]) == (503, "signed_decisions_unavailable")
        finally:
            host.close()
    asyncio.run(go())


def test_decide_effect_missing_effect_and_stale_attempt(tmp_path):
    async def go():
        sender = Sender()
        host, process_id, effect = await staged(tmp_path, sender)
        try:
            missing_env = _make_envelope_for_fields(
                effect_id="ef-does-not-exist", version=1, process_id=process_id,
                attempt_id=effect.attempt_id, digest="a" * 64, key="idem-missing",
            )
            status, body = await call(
                host.app, "POST", "/v1/effects/ef-does-not-exist/decision", REVIEW,
                {"envelope": missing_env}, headers=((b"x-praxis-on-behalf-of", b"bob"),),
            )
            assert (status, body["error"]["code"]) == (404, "effect_not_found")

            # Simulate a process retry advancing attempt_id while an older effect still exists.
            host.kernel.processes[process_id].attempt_id = "new-attempt"
            status, body = await decide(host, effect, envelope(effect, key="idem-stale"))
            assert (status, body["error"]["code"]) == (409, "stale_process_attempt")
        finally:
            host.close()
    asyncio.run(go())


def test_decide_effect_rejected_state_and_settled_bind_mismatch(tmp_path):
    async def go():
        # Case 1: a REJECTED effect is settled; a contrary decision at the new version is refused
        # as already decided rather than reaching resolve_approval.
        host1, _, effect1 = await staged(tmp_path / "one", Sender())
        try:
            status, body = await decide(host1, effect1, envelope(effect1, outcome="REJECT", key="idem-rej-1"))
            assert status == 200 and body["effect"]["status"] == "rejected"
            rejected_effect = Effect.from_json(json.dumps(body["effect"]))
            assert rejected_effect.version == effect1.version + 1
            status, body = await decide(
                host1, rejected_effect, envelope(rejected_effect, outcome="APPROVE", key="idem-rej-2"),
            )
            assert (status, body["error"]["code"]) == (409, "effect_already_decided")
        finally:
            host1.close()

        # Case 2: once APPLIED (settled=True), a mismatched digest under a fresh key hits bind(revision=False) error.
        host2, _, effect2 = await staged(tmp_path / "two", Sender())
        try:
            status, _ = await decide(host2, effect2, envelope(effect2, key="idem-ok"))
            assert status == 200
            bad_env = envelope(effect2, digest="f" * 64, key="idem-mismatch")
            status, body = await decide(host2, effect2, bad_env)
            assert (status, body["error"]["code"]) == (409, "decision_evidenceDigest_mismatch")
        finally:
            host2.close()
    asyncio.run(go())


def test_may_see_fails_closed_for_none_actor_and_unknown_owner_but_admits_admin(tmp_path):
    async def go():
        host, _, effect = await staged(tmp_path, Sender())
        try:
            assert host.control.may_see(None, effect) is False
            # Add an admin client and verify admin visibility.
            cfg = signed_config(tmp_path)
            host.control.config = parse_host_config({
                "data_dir": cfg.data_dir,
                "executors": ["local"],
                "clients": [
                    {"id": "modulo", "token_sha256": token_digest(MODULO), "delegate": True,
                     "roles": ["submit", "read", "control", "approve", "publish", "health"]},
                    {"id": "ops", "token_sha256": token_digest(OPS), "roles": ["admin"]},
                ],
            })
            assert host.control.may_see("ops", effect) is True
            orphan = replace(effect, process_id="unknown-proc")
            assert host.control.may_see("other/user", orphan) is False
            assert host.control.may_see("ops", orphan) is True
        finally:
            host.close()
    asyncio.run(go())


def test_actor_returns_none_when_authenticator_raises(tmp_path, monkeypatch):
    async def go():
        host = build_host(
            parse_host_config(_basic_data(
                tmp_path,
                noesis={"base_url": "https://noesis.example", "token_env": "T", "publication": "manual"},
            )),
            noesis_transport=Noesis(),
        )
        try:
            def broken_auth(headers: dict[str, str]):
                raise RuntimeError("auth backend failure")

            monkeypatch.setattr(host.security, "authenticate", broken_auth)
            assert host.app.actor({"headers": [(b"authorization", b"Bearer " + MODULO.encode())]}) is None
            status, body = await call(host.app, "POST", "/v1/processes/p1/publication", MODULO)
            assert (status, body["error"]["code"]) == (401, "authentication_required")
        finally:
            host.close()
    asyncio.run(go())


def test_with_deadline_fast_request_succeeds_and_abandoned_failure_logs(tmp_path, caplog):
    async def go():
        host = build_host(
            parse_host_config(_basic_data(tmp_path, limits={"request_timeout_seconds": 0.5})),
            noesis_transport=Noesis(),
        )
        try:
            # Fast request completes before deadline: exercises guarded send + task in done path.
            status, body = await call(host.app, "GET", "/v1/processes/missing", MODULO)
            assert status == 404 and body["error"]["code"] == "process_not_found"

            # Slow request exceeds deadline, then raises: finished() logs the exception.
            host.app.limiter = Limiter(parse_host_config(
                _basic_data(tmp_path, limits={"request_timeout_seconds": 0.02}),
            ).limits)
            failed = asyncio.Event()

            class FailingSlow:
                redaction = RedactionPolicy()

                async def __call__(self, scope, receive, send):
                    await asyncio.sleep(0.08)
                    failed.set()
                    raise RuntimeError("boom after deadline")

            host.app.app = FailingSlow()
            with caplog.at_level(logging.ERROR, logger="praxis.host"):
                status, body = await call(host.app, "GET", "/v1/processes/x", MODULO)
                assert status == 503 and body["error"]["code"] == "request_timeout"
                await asyncio.wait_for(failed.wait(), 1.0)
                for _ in range(50):
                    if not host.app.background:
                        break
                    await asyncio.sleep(0.01)
            assert host.app.background == set()
            assert any("abandoned request failed" in rec.getMessage() for rec in caplog.records)
        finally:
            host.close()
    asyncio.run(go())


def test_lifespan_handles_recovery_error_sighup_unavailable_and_unknown_messages(tmp_path, monkeypatch, caplog):
    async def go():
        host = build_host(parse_host_config(_basic_data(tmp_path)))
        try:
            async def bad_recovery() -> None:
                raise RuntimeError("recovery exploded")

            host.app.recovery.append(bad_recovery)
            host.app.reloader = host.reload_from_signal
            loop = asyncio.get_running_loop()
            monkeypatch.setattr(
                loop,
                "add_signal_handler",
                lambda *a, **kw: (_ for _ in ()).throw(NotImplementedError("no signals")),
            )
            messages = iter([
                {"type": "lifespan.startup"},
                {"type": "lifespan.ignored"},
                {"type": "lifespan.shutdown"},
            ])
            sent: list[str] = []

            async def receive():
                return next(messages)

            async def send(msg):
                sent.append(msg["type"])

            with caplog.at_level(logging.WARNING, logger="praxis.host"):
                await host.app({"type": "lifespan"}, receive, send)
            assert sent == ["lifespan.startup.complete", "lifespan.shutdown.complete"]
            assert host.app._sighup is False
            assert any("startup recovery step failed" in rec.getMessage() for rec in caplog.records)
            assert any("SIGHUP reload unavailable" in rec.getMessage() for rec in caplog.records)
        finally:
            host.close()
    asyncio.run(go())


def test_sweep_periodically_continues_after_exception(caplog):
    async def go():
        calls = 0
        done = asyncio.Event()

        def flaky() -> None:
            nonlocal calls
            calls += 1
            if calls == 1:
                raise RuntimeError("disk hiccup")
            done.set()

        with caplog.at_level(logging.ERROR, logger="praxis.host"):
            task = asyncio.create_task(HostApplication.sweep_periodically(flaky, 0.01))
            try:
                await asyncio.wait_for(done.wait(), 1.0)
            finally:
                task.cancel()
                await asyncio.gather(task, return_exceptions=True)
        assert calls >= 2
        assert any("retention sweep failed" in rec.getMessage() for rec in caplog.records)
    asyncio.run(go())


def test_publication_route_validation_errors(tmp_path):
    async def go():
        host = build_host(
            parse_host_config(_basic_data(
                tmp_path,
                noesis={"base_url": "https://noesis.example", "token_env": "T", "publication": "manual"},
            )),
            noesis_transport=Noesis(),
        )
        try:
            # Unauthenticated -> 401
            status, body = await call(host.app, "POST", "/v1/processes/any/publication")
            assert (status, body["error"]["code"]) == (401, "authentication_required")

            # Missing process -> 404
            status, body = await call(host.app, "POST", "/v1/processes/missing/publication", OPS)
            assert (status, body["error"]["code"]) == (404, "process_not_found")

            # Non-terminal process -> 409
            pending = host.kernel.create(ProcessSpec("not done yet", "fake"), submission_actor="ops")
            status, body = await call(host.app, "POST", f"/v1/processes/{pending.process_id}/publication", OPS)
            assert (status, body["error"]["code"]) == (409, "process_not_terminal")
        finally:
            host.close()
    asyncio.run(go())


def test_reload_errors_optional_policy_and_select_context_guard(tmp_path):
    host = build_host(parse_host_config(_basic_data(tmp_path)))
    try:
        with pytest.raises(HostConfigError) as exc:
            host.reload()
        assert exc.value.field == "reload"

        # Reload succeeds when control.policy is None.
        host.control.policy = None
        new_cfg = parse_host_config(_basic_data(tmp_path))
        assert host.reload(new_cfg) == []

        # _select_context does nothing when current_ssl is None.
        sentinel = object()
        fake_conn = types.SimpleNamespace(context=sentinel)
        host.current_ssl = None
        host._select_context(fake_conn, "localhost", None)  # type: ignore[arg-type]
        assert fake_conn.context is sentinel
    finally:
        host.close()


@pytest.mark.skipif(shutil.which("openssl") is None, reason="openssl CLI required to mint test certificates")
def test_reload_mtls_closes_removed_ca_connections_and_keeps_trusted_ones(tmp_path):
    mint(tmp_path)
    cfg = parse_host_config(_basic_data(tmp_path, server=server_settings(tmp_path, "both.pem")))
    host = build_host(cfg)
    try:
        live = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        live.load_cert_chain(tmp_path / "server.pem", tmp_path / "server.key")
        live.load_verify_locations(tmp_path / "both.pem")
        live.verify_mode = ssl.CERT_REQUIRED
        host.server_ssl = live

        kept = Transport("ca1")
        removed = Transport("ca2")
        host.connections = lambda: [kept, removed]

        changes = host.reload(parse_host_config(_basic_data(tmp_path, server=server_settings(tmp_path, "ca1.pem"))))
        assert "server certificate" in changes
        assert "closed 1 connection(s) from removed client CAs" in changes
        assert removed.closed and not kept.closed

        # Reloading again with only trusted connections open closes 0 connections.
        host.connections = lambda: [kept]
        changes2 = host.reload(parse_host_config(_basic_data(tmp_path, server=server_settings(tmp_path, "ca1.pem"))))
        assert changes2 == ["server certificate"]
        assert not kept.closed
    finally:
        host.close()


def test_controller_running_false_without_lock_and_noesis_http_ssl_none(tmp_path):
    assert controller_running(tmp_path / "empty-dir") is False
    cfg = parse_host_config(_basic_data(
        tmp_path,
        noesis={"base_url": "http://127.0.0.1:8000", "token_env": "NOESIS_TOKEN"},
    ))
    assert cfg.noesis is not None
    assert noesis_ssl_context(cfg.noesis) is None


def test_build_host_extra_executors_duplicate_errors_and_receipt_key(tmp_path):
    # Extra custom executor registers cleanly.
    custom = FakeExecutor()
    host = build_host(parse_host_config(_basic_data(tmp_path / "ok")), executors={"custom": custom})
    try:
        assert host.kernel.executors["custom"] is custom
        assert "custom" in host.authority.execution_defaults
    finally:
        host.close()

    # Duplicate executor raises ValueError and releases controller lock.
    dup_dir = tmp_path / "dup-exec"
    with pytest.raises(ValueError, match="already configured"):
        build_host(parse_host_config(_basic_data(dup_dir)), executors={"fake": FakeExecutor()})
    assert controller_running(dup_dir / "data") is False

    # Duplicate effect adapter raises ValueError and releases controller lock.
    dup_eff_dir = tmp_path / "dup-eff"
    eff_cfg = parse_host_config(_basic_data(
        dup_eff_dir,
        effects=[{
            "kind": "message_send",
            "adapter": "webhook",
            "base_url": "http://127.0.0.1:9000",
        }],
    ))
    with pytest.raises(ValueError, match="effect adapter for message_send is already configured"):
        build_host(eff_cfg, effect_adapters={EffectKind.MESSAGE_SEND: Sender()})
    assert controller_running(dup_eff_dir / "data") is False

    # Noesis receipt_key_env missing raises ValueError; present configures memory exporter + redaction.
    rk_dir = tmp_path / "rk"
    rk_cfg = parse_host_config(_basic_data(
        rk_dir,
        noesis={
            "base_url": "https://noesis.example",
            "token_env": "NOESIS_TOKEN",
            "publication": "manual",
            "receipt_key_env": "NOESIS_RECEIPT_KEY",
        },
    ))
    with pytest.raises(ValueError, match="NOESIS_RECEIPT_KEY"):
        build_host(rk_cfg, noesis_transport=Noesis(), environ={})
    assert controller_running(rk_dir / "data") is False

    secret = "rk_" + "s" * 32
    host_rk = build_host(rk_cfg, noesis_transport=Noesis(), environ={"NOESIS_RECEIPT_KEY": secret})
    try:
        assert host_rk.publisher is not None
        assert host_rk.publisher.service.memory is not None
        assert host_rk.redaction.clean(f"leak {secret}") == "leak [REDACTED]"
    finally:
        host_rk.close()


def test_create_app_env_validation_and_factory(tmp_path, monkeypatch):
    monkeypatch.delenv("PRAXIS_HOST_CONFIG", raising=False)
    with pytest.raises(ValueError, match="PRAXIS_HOST_CONFIG"):
        create_app()

    toml_path = tmp_path / "host.toml"
    toml_path.write_text(
        f'data_dir = "{tmp_path / "data"}"\n'
        "[[clients]]\n"
        'id = "ops"\n'
        f'token_sha256 = "{token_digest(OPS)}"\n'
        'roles = ["admin"]\n'
    )
    monkeypatch.setenv("PRAXIS_HOST_CONFIG", str(toml_path))
    app = create_app()
    assert isinstance(app, HostApplication)
    assert app.reloader is not None
    host = app.reloader.__self__  # type: ignore[attr-defined]
    try:
        assert host.config_path == toml_path
    finally:
        host.close()


# ---------------------------------------------------------------- praxis.host.remote


def _valid_remote(**overrides: Any) -> dict[str, Any]:
    base: dict[str, Any] = {
        "executors": ["remote"],
        "dispatch_token_env": "PRAXIS_DISPATCH_TOKEN",
        "heartbeat_ttl_seconds": 30,
        "workers": [{
            "id": "worker-1",
            "url": "http://127.0.0.1:9443",
            "token_sha256": hashlib.sha256(REGISTRATION.encode()).hexdigest(),
        }],
    }
    base.update(overrides)
    return base


@pytest.mark.parametrize("payload,match", [
    ("not-a-dict", "remote:"),
    ({**_valid_remote(), "extra": 1}, "remote:"),
    (_valid_remote(executors=[]), "remote.executors"),
    (_valid_remote(executors=["dup", "dup"]), "remote.executors"),
    (_valid_remote(executors=["BadName"]), "remote.executors"),
    (_valid_remote(dispatch_token_env="bad-env"), "remote.dispatch_token_env"),
    (_valid_remote(heartbeat_ttl_seconds=True), "remote.heartbeat_ttl_seconds"),
    (_valid_remote(heartbeat_ttl_seconds=0), "remote.heartbeat_ttl_seconds"),
    (_valid_remote(heartbeat_ttl_seconds=3601), "remote.heartbeat_ttl_seconds"),
    (_valid_remote(workers=[]), "remote.workers"),
    (_valid_remote(workers=["not-a-dict"]), "remote.workers\\[0\\]"),
    (_valid_remote(workers=[{"id": "w1", "url": "http://127.0.0.1:9443"}]), "remote.workers\\[0\\]"),
    (_valid_remote(workers=[{"id": "BadId", "url": "http://127.0.0.1:9443", "token_sha256": "0" * 64}]), "id"),
    (_valid_remote(workers=[{"id": "w1", "url": "http://127.0.0.1:9443", "token_sha256": "short"}]), "token_sha256"),
    (_valid_remote(workers=[{"id": "w1", "url": "ftp://127.0.0.1:9443", "token_sha256": "0" * 64}]), "origin"),
    (_valid_remote(workers=[{"id": "w1", "url": "https://w.example/path", "token_sha256": "0" * 64}]), "origin"),
    (_valid_remote(workers=[{
        "id": "w1", "url": "https://w.example", "token_sha256": "0" * 64, "ca_file": "relative.pem",
    }]), "absolute path"),
    (_valid_remote(workers=[{
        "id": "w1", "url": "https://w.example", "token_sha256": "0" * 64, "client_certfile": "/tmp/c.pem",
    }]), "client_certfile and client_keyfile go together"),
    (_valid_remote(workers=[{
        "id": "w1", "url": "http://127.0.0.1:9443", "token_sha256": "0" * 64, "ca_file": "/tmp/ca.pem",
    }]), "TLS files require an https url"),
    (_valid_remote(workers=[
        {"id": "w1", "url": "http://127.0.0.1:9443", "token_sha256": "0" * 64},
        {"id": "w1", "url": "http://127.0.0.1:9444", "token_sha256": "1" * 64},
    ]), "duplicate worker id"),
])
def test_parse_remote_validation_errors(payload, match):
    with pytest.raises(RemoteConfigError, match=match):
        parse_remote(payload, frozenset({"fake"}))


def _valid_worker_data(tmp_path: Path, **overrides: Any) -> dict[str, Any]:
    base: dict[str, Any] = {
        "worker_id": "worker-1",
        "data_dir": str(tmp_path / "worker"),
        "registry_url": "http://127.0.0.1:8443",
        "registration_token_env": "PRAXIS_WORKER_TOKEN",
        "dispatch_token_sha256": hashlib.sha256(DISPATCH.encode()).hexdigest(),
        "executors": {"remote": "local"},
    }
    base.update(overrides)
    return base


@pytest.mark.parametrize("overrides,match", [
    ({"surprise": 1}, "unknown key"),
    ({"worker_id": "BadWorker"}, "worker_id"),
    ({"data_dir": None}, "data_dir: required"),
    ({"data_dir": "relative/dir"}, "absolute path"),
    ({"registration_token_env": "not-valid"}, "registration_token_env"),
    ({"dispatch_token_sha256": "not-a-digest"}, "dispatch_token_sha256"),
    ({"capacity": True}, "capacity"),
    ({"capacity": 257}, "capacity"),
    ({"heartbeat_seconds": True}, "heartbeat_seconds"),
    ({"heartbeat_seconds": 0.01}, "heartbeat_seconds"),
    ({"server": {"host": "127.0.0.1", "unknown": 1}}, "server:"),
    ({"server": {"port": True}}, "server.port"),
    ({"server": {"port": 70000}}, "server.port"),
    ({"server": {"tls_certfile": "/tmp/c.pem"}}, "tls_certfile and tls_keyfile go together"),
])
def test_parse_worker_config_validation_errors(tmp_path, overrides, match):
    with pytest.raises(RemoteConfigError, match=match):
        parse_worker_config(_valid_worker_data(tmp_path, **overrides))


def test_load_worker_config_valid_invalid_and_missing(tmp_path):
    missing = tmp_path / "nope.toml"
    with pytest.raises(RemoteConfigError, match=str(missing)):
        load_worker_config(missing)

    broken = tmp_path / "broken.toml"
    broken.write_text("worker_id = [")
    with pytest.raises(RemoteConfigError, match=str(broken)):
        load_worker_config(broken)

    good = tmp_path / "worker.toml"
    good.write_text(
        'worker_id = "worker-1"\n'
        f'data_dir = "{tmp_path / "wdata"}"\n'
        'registry_url = "http://127.0.0.1:8443"\n'
        'registration_token_env = "PRAXIS_WORKER_TOKEN"\n'
        f'dispatch_token_sha256 = "{hashlib.sha256(DISPATCH.encode()).hexdigest()}"\n'
        'executors = { remote = "fake" }\n'
    )
    parsed = load_worker_config(good)
    assert parsed.worker_id == "worker-1" and parsed.executors == (("remote", "fake"),)


@pytest.mark.skipif(shutil.which("openssl") is None, reason="openssl CLI required to mint test certificates")
def test_remote_digest_client_ssl_and_transport_builder(tmp_path):
    assert _digest("Basic abc") is None
    assert _digest("Bearer token") == hashlib.sha256(b"token").hexdigest()

    ca_pem, client_pem, client_key = _mint_client_and_ca(tmp_path)
    ctx_ca_only = _client_ssl(str(ca_pem), None, None)
    assert ctx_ca_only.minimum_version == ssl.TLSVersion.TLSv1_2
    ctx_mtls = _client_ssl(str(ca_pem), str(client_pem), str(client_key))
    assert ctx_mtls.minimum_version == ssl.TLSVersion.TLSv1_2

    host = build_host(parse_host_config(_basic_data(tmp_path / "host")))
    try:
        rc = parse_remote({
            "executors": ["remote"],
            "dispatch_token_env": "PRAXIS_DISPATCH_TOKEN",
            "workers": [
                {"id": "w-http", "url": "http://127.0.0.1:9443", "token_sha256": "0" * 64},
                {
                    "id": "w-https", "url": "https://worker.internal:9443", "token_sha256": "1" * 64,
                    "ca_file": str(ca_pem), "client_certfile": str(client_pem), "client_keyfile": str(client_key),
                },
            ],
        }, frozenset({"fake"}))
        runtime = build_remote(rc, host.kernel, host.store, {"PRAXIS_DISPATCH_TOKEN": DISPATCH})

        http_t = runtime.scheduler.transports(Worker("w-http", "worker:w-http", "inc1"))
        assert isinstance(http_t, HTTPTransport)
        assert http_t.base_url == "http://127.0.0.1:9443"
        assert http_t.ssl_context is None
        assert http_t.headers["Authorization"] == "Bearer " + DISPATCH

        https_t = runtime.scheduler.transports(Worker("w-https", "worker:w-https", "inc2"))
        assert isinstance(https_t, HTTPTransport)
        assert https_t.base_url == "https://worker.internal:9443"
        assert https_t.ssl_context is not None

        with pytest.raises(RemoteConfigError, match="unknown_worker"):
            runtime.scheduler.transports(Worker("w-missing", "worker:w-missing", "inc3"))
    finally:
        host.close()


@pytest.mark.skipif(shutil.which("openssl") is None, reason="openssl CLI required to mint test certificates")
def test_host_worker_default_http_and_https_registry_transports(tmp_path):
    ca_pem, client_pem, client_key = _mint_client_and_ca(tmp_path)

    http_worker = HostWorker(
        parse_worker_config(_valid_worker_data(tmp_path / "w1", executors={"sim": "fake"})),
        {"PRAXIS_WORKER_TOKEN": REGISTRATION},
    )
    assert isinstance(http_worker.registry, HTTPTransport)
    assert http_worker.registry.ssl_context is None
    assert isinstance(http_worker.executors["sim"], FakeExecutor)

    https_worker = HostWorker(
        parse_worker_config(_valid_worker_data(
            tmp_path / "w2",
            registry_url="https://praxis.internal:8443",
            registry_ca_file=str(ca_pem),
            registry_client_certfile=str(client_pem),
            registry_client_keyfile=str(client_key),
        )),
        {"PRAXIS_WORKER_TOKEN": REGISTRATION},
    )
    assert isinstance(https_worker.registry, HTTPTransport)
    assert https_worker.registry.ssl_context is not None


def test_host_worker_reregistration_mismatch_heartbeats_and_revocation(tmp_path):
    class StubRegistry:
        def __init__(self) -> None:
            self.requests: list[dict[str, Any]] = []
            self.register_override: dict[str, Any] | None = None
            self.heartbeat_error: TransportError | None = None
            self.generation = 0

        async def request(self, method: str, path: str, body: dict[str, Any] | None = None) -> dict[str, Any]:
            assert method == "POST" and path == "/v1/worker" and body is not None
            self.requests.append(body)
            if body["operation"] == "register":
                if self.register_override is not None:
                    return self.register_override
                self.generation += 1
                return {"worker": {
                    "worker_id": body["worker_id"],
                    "principal": f"worker:{body['worker_id']}",
                    "generation": self.generation,
                    "incarnation": body["incarnation"],
                    "protocol_version": 1,
                }}
            if self.heartbeat_error is not None:
                raise self.heartbeat_error
            return {"ok": True}

    async def go():
        cfg = parse_worker_config(_valid_worker_data(tmp_path, heartbeat_seconds=0.05))
        reg = StubRegistry()
        w1 = HostWorker(cfg, {"PRAXIS_WORKER_TOKEN": REGISTRATION}, registry=reg)
        # Before register(), heartbeat() and app() refuse.
        with pytest.raises(RuntimeError, match="worker_not_registered"):
            await w1.heartbeat()
        with pytest.raises(RuntimeError, match="worker_not_registered"):
            w1.app()

        # Mismatched identity from registry is rejected.
        reg.register_override = {"worker": {
            "worker_id": "other-worker",
            "principal": "worker:other-worker",
            "generation": 1,
            "incarnation": "wrong",
            "protocol_version": 1,
        }}
        with pytest.raises(RemoteConfigError, match="registry_identity_mismatch"):
            await w1.register()
        reg.register_override = None

        # First real registration persists generation.json.
        registered = await w1.register()
        try:
            assert registered.generation == 1
            assert json.loads(w1.state_file.read_text()) == {"worker_id": "worker-1", "generation": 1}

            # Transient 503 during heartbeat does not revoke the worker.
            reg.heartbeat_error = TransportError("unavailable", 503)
            assert await w1.heartbeat() is True
            assert not w1.revoked

            # Background heartbeat task ticks and stops cleanly on stop().
            reg.heartbeat_error = None
            before = len(reg.requests)
            w1.start_heartbeats()
            for _ in range(50):
                if len(reg.requests) > before:
                    break
                await asyncio.sleep(0.01)
            assert len(reg.requests) > before
            await w1.stop()
            assert w1.revoked is True
            assert w1.capabilities().capacity == 0
            # Already-revoked heartbeat returns False without hitting registry.
            count_at_stop = len(reg.requests)
            assert await w1.heartbeat() is False
            assert len(reg.requests) == count_at_stop
        finally:
            assert w1.node is not None
            w1.node.store.close()

        # Second worker on the same data_dir sends replace_generation=1 and exits run_heartbeats on 409.
        w2 = HostWorker(cfg, {"PRAXIS_WORKER_TOKEN": REGISTRATION}, registry=reg)
        registered2 = await w2.register()
        try:
            assert registered2.generation == 2
            assert [r for r in reg.requests if r["operation"] == "register"][-1]["replace_generation"] == 1
            reg.heartbeat_error = TransportError("generation_replaced", 409)
            await w2.run_heartbeats()
            assert w2.revoked is True
        finally:
            assert w2.node is not None
            w2.node.store.close()

    asyncio.run(go())


# ---------------------------------------------------------------- praxis.host.__main__


def test_cli_token_prints_digest_and_toml(capsys):
    assert main(["token", "--client", "modulo"]) == 0
    captured = capsys.readouterr()
    token_line = captured.err.strip().splitlines()[-1].strip()
    assert token_line.startswith("praxis_")
    digest = token_digest(token_line)
    assert 'id = "modulo"' in captured.out
    assert f'token_sha256 = "{digest}"' in captured.out


def test_cli_config_error_and_missing_files_checks(tmp_path, capsys):
    # Invalid / missing config file returns 2.
    assert main(["check", "--config", str(tmp_path / "missing.toml")]) == 2
    assert capsys.readouterr().err

    # Config with noesis, effects (git_commit + http), and remote workers: missing files reported.
    noesis_tok = tmp_path / "noesis.tok"
    eff_tok = tmp_path / "eff.tok"
    repo_dir = tmp_path / "repo"
    worker_ca = tmp_path / "worker-ca.pem"
    cfg_path = tmp_path / "host.toml"
    cfg_path.write_text(
        f'data_dir = "{tmp_path / "data"}"\n'
        "[[clients]]\n"
        'id = "ops"\n'
        f'token_sha256 = "{token_digest(OPS)}"\n'
        'roles = ["admin"]\n'
        "[noesis]\n"
        'base_url = "https://noesis.example"\n'
        f'token_file = "{noesis_tok}"\n'
        'context_domains = ["docs"]\n'
        "[[effects]]\n"
        'kind = "message_send"\n'
        'adapter = "webhook"\n'
        'base_url = "https://hooks.example"\n'
        f'token_file = "{eff_tok}"\n'
        "[[effects]]\n"
        'kind = "git_commit"\n'
        'adapter = "git"\n'
        f'repositories = {{ main = "{repo_dir}" }}\n'
        "[remote]\n"
        'executors = ["remote"]\n'
        'dispatch_token_env = "PRAXIS_DISPATCH_TOKEN"\n'
        "[[remote.workers]]\n"
        'id = "worker-1"\n'
        'url = "https://worker.internal:9443"\n'
        f'token_sha256 = "{hashlib.sha256(REGISTRATION.encode()).hexdigest()}"\n'
        f'ca_file = "{worker_ca}"\n'
    )
    assert main(["check", "--config", str(cfg_path)]) == 2
    err = capsys.readouterr().err
    for missing in (noesis_tok, eff_tok, repo_dir, worker_ca):
        assert str(missing) in err

    # Creating all referenced files & repo directory makes check succeed.
    noesis_tok.write_text("nn_" + "t" * 32)
    eff_tok.write_text("ef_" + "t" * 32)
    worker_ca.write_text("placeholder")
    repo_dir.mkdir()
    assert main(["check", "--config", str(cfg_path)]) == 0
    out = capsys.readouterr().out
    assert "ok: 1 client(s)" in out
    assert "context domains docs" in out
    assert "controller not running" in out


def test_cli_retention_without_policy_returns_2(tmp_path, capsys):
    cfg_path = tmp_path / "host.toml"
    cfg_path.write_text(
        f'data_dir = "{tmp_path / "data"}"\n'
        "[[clients]]\n"
        'id = "ops"\n'
        f'token_sha256 = "{token_digest(OPS)}"\n'
        'roles = ["admin"]\n'
    )
    assert main(["retention", "--config", str(cfg_path)]) == 2
    assert "no [retention] policy" in capsys.readouterr().err


def test_cli_serve_missing_uvicorn_locked_and_runs_cleanly(tmp_path, monkeypatch, capsys):
    cfg_path = tmp_path / "host.toml"
    cfg_path.write_text(
        f'data_dir = "{tmp_path / "data"}"\n'
        "[[clients]]\n"
        'id = "ops"\n'
        f'token_sha256 = "{token_digest(OPS)}"\n'
        'roles = ["admin"]\n'
    )

    real_import = importlib.import_module

    def missing_uvicorn(name: str, *args: Any, **kwargs: Any) -> Any:
        if name == "uvicorn":
            raise ImportError("No module named 'uvicorn'")
        return real_import(name, *args, **kwargs)

    monkeypatch.setattr(importlib, "import_module", missing_uvicorn)
    assert main(["serve", "--config", str(cfg_path)]) == 2
    assert "uvicorn" in capsys.readouterr().err

    # Prepare a fake uvicorn module that exercises Config.load(), host.server_ssl, host.connections(), and Server.run().
    observed: dict[str, Any] = {}
    sentinel_ssl = object()
    sentinel_transport = object()

    class FakeConfig:
        def __init__(self, app: Any, **kwargs: Any) -> None:
            self.app = app
            self.kwargs = kwargs
            self.ssl: Any = None
            self.loaded = False

        def load(self) -> None:
            self.loaded = True
            self.ssl = sentinel_ssl

    class FakeServer:
        def __init__(self, settings: FakeConfig) -> None:
            self.settings = settings
            self.server_state = types.SimpleNamespace(connections=[
                types.SimpleNamespace(transport=sentinel_transport),
                types.SimpleNamespace(transport=None),
            ])

        def run(self) -> None:
            host = self.settings.app.reloader.__self__
            observed["host_ssl"] = host.server_ssl
            observed["connections"] = host.connections()
            observed["loaded"] = self.settings.loaded
            observed["kwargs"] = self.settings.kwargs
            observed["running_during_serve"] = controller_running(tmp_path / "data")

    fake_uvicorn = types.SimpleNamespace(Config=FakeConfig, Server=FakeServer)
    monkeypatch.setattr(
        importlib,
        "import_module",
        lambda name, *a, **kw: fake_uvicorn if name == "uvicorn" else real_import(name, *a, **kw),
    )

    praxis_logger = logging.getLogger("praxis")
    initial_handlers = list(praxis_logger.handlers)
    initial_level = praxis_logger.level
    initial_propagate = praxis_logger.propagate
    try:
        # Locked controller refuses serve with exit code 2.
        existing = build_host(parse_host_config(_basic_data(tmp_path)))
        try:
            assert main(["serve", "--config", str(cfg_path)]) == 2
            assert "another controller holds" in capsys.readouterr().err
        finally:
            existing.close()

        # Unlocked controller serves, wires SSL & connections, and closes cleanly on exit.
        assert main(["serve", "--config", str(cfg_path)]) == 0
        assert observed["loaded"] is True
        assert observed["host_ssl"] is sentinel_ssl
        assert observed["connections"] == [sentinel_transport]
        assert observed["kwargs"]["lifespan"] == "on"
        assert observed["kwargs"]["ssl_cert_reqs"] == ssl.CERT_NONE
        assert observed["running_during_serve"] is True
        assert controller_running(tmp_path / "data") is False
    finally:
        for h in list(praxis_logger.handlers):
            if h not in initial_handlers:
                praxis_logger.removeHandler(h)
        praxis_logger.setLevel(initial_level)
        praxis_logger.propagate = initial_propagate


def test_cli_worker_missing_uvicorn_bad_config_and_runs_cleanly(tmp_path, monkeypatch, capsys):
    worker_toml = tmp_path / "worker.toml"
    worker_toml.write_text(
        'worker_id = "worker-1"\n'
        f'data_dir = "{tmp_path / "wdata"}"\n'
        'registry_url = "http://127.0.0.1:8443"\n'
        'registration_token_env = "PRAXIS_WORKER_TOKEN"\n'
        f'dispatch_token_sha256 = "{hashlib.sha256(DISPATCH.encode()).hexdigest()}"\n'
        'executors = { remote = "fake" }\n'
        "heartbeat_seconds = 0.05\n"
    )

    real_import = importlib.import_module
    monkeypatch.setattr(
        importlib,
        "import_module",
        lambda name, *a, **kw: (_ for _ in ()).throw(ImportError("no uvicorn")) if name == "uvicorn" else real_import(name, *a, **kw),
    )
    assert main(["worker", "--config", str(worker_toml)]) == 2
    assert "uvicorn" in capsys.readouterr().err

    # Inject fake uvicorn for the remaining worker CLI tests.
    observed: dict[str, Any] = {}

    class FakeConfig:
        def __init__(self, app: Any, **kwargs: Any) -> None:
            self.app = app
            self.kwargs = kwargs

    class FakeServer:
        def __init__(self, settings: FakeConfig) -> None:
            self.settings = settings

        async def serve(self) -> None:
            await asyncio.sleep(0.02)
            observed["kwargs"] = self.settings.kwargs
            observed["worker_id"] = self.settings.app.node.worker.worker_id
            # Close the worker's SQLiteStore cleanly before returning.
            self.settings.app.node.store.close()

    fake_uvicorn = types.SimpleNamespace(Config=FakeConfig, Server=FakeServer)
    monkeypatch.setattr(
        importlib,
        "import_module",
        lambda name, *a, **kw: fake_uvicorn if name == "uvicorn" else real_import(name, *a, **kw),
    )

    # Missing registration token env triggers RemoteConfigError -> exit code 2.
    monkeypatch.delenv("PRAXIS_WORKER_TOKEN", raising=False)
    assert main(["worker", "--config", str(worker_toml)]) == 2
    assert "PRAXIS_WORKER_TOKEN" in capsys.readouterr().err

    # Valid env + in-process host registry: worker registers, heartbeats, serves, and stops cleanly.
    host = build_host(
        parse_host_config({
            "data_dir": str(tmp_path / "host"),
            "executors": ["fake"],
            "clients": [{"id": "ops", "token_sha256": token_digest(OPS), "roles": ["admin"]}],
            "remote": {
                "executors": ["remote"],
                "dispatch_token_env": "PRAXIS_DISPATCH_TOKEN",
                "workers": [{
                    "id": "worker-1",
                    "url": "http://127.0.0.1:9443",
                    "token_sha256": hashlib.sha256(REGISTRATION.encode()).hexdigest(),
                }],
            },
        }),
        environ={"PRAXIS_DISPATCH_TOKEN": DISPATCH},
    )
    try:
        bridge = ASGIJSON(host.app, REGISTRATION)

        async def routed_request(self: HTTPTransport, method: str, path: str, body: Any = None) -> dict[str, Any]:
            return await bridge.request(method, path, body)

        monkeypatch.setattr(HTTPTransport, "request", routed_request)
        monkeypatch.setenv("PRAXIS_WORKER_TOKEN", REGISTRATION)
        praxis_logger = logging.getLogger("praxis")
        saved = (list(praxis_logger.handlers), praxis_logger.level, praxis_logger.propagate)
        try:
            assert main(["worker", "--config", str(worker_toml)]) == 0
            # The worker's log handler redacts its registration token.
            from praxis.observability.redaction import RedactingLogFilter
            added = [h for h in praxis_logger.handlers if h not in saved[0]]
            assert added and any(isinstance(f, RedactingLogFilter) for h in added for f in h.filters)
        finally:
            for h in list(praxis_logger.handlers):
                if h not in saved[0]:
                    praxis_logger.removeHandler(h)
            praxis_logger.setLevel(saved[1])
            praxis_logger.propagate = saved[2]
        assert observed["worker_id"] == "worker-1"
        assert observed["kwargs"]["lifespan"] == "off"
        assert observed["kwargs"]["host"] == "127.0.0.1"
        assert observed["kwargs"]["port"] == 9443
        assert host.remote is not None
        assert host.remote.registry.load("worker-1").worker_id == "worker-1"
    finally:
        host.close()


def test_cli_module_entrypoint_invokes_main(monkeypatch, capsys):
    monkeypatch.setattr(sys, "argv", ["praxis.host", "token", "--client", "entry"])
    assert host_main.__file__ is not None
    with pytest.raises(SystemExit) as exited:
        runpy.run_path(host_main.__file__, run_name="__main__")
    assert exited.value.code == 0
    assert 'id = "entry"' in capsys.readouterr().out
