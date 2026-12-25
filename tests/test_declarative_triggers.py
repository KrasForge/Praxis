"""Declarative [[triggers]] config with webhook_mtls & event_id deduplication (PRAXIS-201)."""

import asyncio
import json
import sys
import time
from pathlib import Path
from typing import Any

import pytest

from praxis.host.app import build_host
from praxis.host.auth import token_digest
from praxis.host.config import HostConfigError, load_host_config, parse_host_config
from praxis.host.heavy_lock import HeavyLock
from test_host_effects import MODULO, REVIEW
from test_host_v2 import settle


def write_graph_template(path: Path, *, sleep_s: float = 0.0, executor: str = "local") -> Path:
    code = (
        "import json, sys, time\n"
        f"time.sleep({sleep_s})\n"
        "from pathlib import Path\n"
        "Path('proposal_receipt.json').write_text(json.dumps({'ok': True}))\n"
    )
    doc = {
        "schema": "praxis.process-graph",
        "schema_version": 2,
        "nodes": [
            {
                "node_id": "extract_and_propose",
                "authority": {"fs_stage_write": ["proposal_receipt.json"]},
                "spec": {
                    "objective": "Extract locator.v1 spans and stage filing proposal",
                    "executor": executor,
                    "inputs": {"argv": [sys.executable, "-c", code]},
                    "contract": {"required_outputs": ["proposal_receipt.json"]},
                },
            }
        ],
    }
    path.write_text(json.dumps(doc), encoding="utf-8")
    return path


async def fire_http(
    app: Any,
    path: str,
    payload: dict[str, Any] | bytes,
    *,
    method: str = "POST",
    headers: dict[str, str] | None = None,
    scope_extra: dict[str, Any] | None = None,
) -> tuple[int, dict[str, Any]]:
    raw = payload if isinstance(payload, bytes) else json.dumps(payload).encode("utf-8")
    sent: list[dict[str, Any]] = []

    async def receive() -> dict[str, Any]:
        return {"type": "http.request", "body": raw, "more_body": False}

    async def send(msg: dict[str, Any]) -> None:
        sent.append(msg)

    hdr_pairs = [(k.lower().encode(), v.encode()) for k, v in (headers or {}).items()]
    scope: dict[str, Any] = {
        "type": "http",
        "method": method,
        "path": path,
        "headers": hdr_pairs,
        **(scope_extra or {}),
    }
    await app(scope, receive, send)
    return int(sent[0]["status"]), json.loads(sent[1]["body"])


def base_clients() -> list[dict[str, Any]]:
    return [
        {
            "id": "modulo",
            "token_sha256": token_digest(MODULO),
            "delegate": True,
            "roles": ["submit", "read", "control", "approve"],
        },
        {
            "id": "review",
            "token_sha256": token_digest(REVIEW),
            "delegate": True,
            "roles": ["submit", "read"],
        },
    ]


def test_toml_parses_declarative_triggers_array_and_trigger_limits(tmp_path):
    template = write_graph_template(tmp_path / "capture_triage.v2.json")
    toml_path = tmp_path / "host.toml"
    toml_path.write_text(
        f"""
data_dir = "{tmp_path / 'data'}"
executors = ["local"]

[[clients]]
id = "modulo"
token_sha256 = "{token_digest(MODULO)}"
roles = ["submit", "read"]
delegate = true

[trigger_limits]
runs_per_minute = 45
max_active = 10

[[triggers]]
id = "modulo_capture_triage"
kind = "webhook_mtls"
allowed_client = "modulo"
graph_template = "{template}"
idempotency_field = "event_id"
heavy = false
event_type = "modulo.capture.created"
""",
        encoding="utf-8",
    )
    cfg = load_host_config(toml_path)
    assert cfg.triggers.runs_per_minute == 45
    assert cfg.triggers.max_active == 10
    assert len(cfg.trigger_rules) == 1
    rule = cfg.trigger_rule("modulo_capture_triage")
    assert rule is not None
    assert rule.kind == "webhook_mtls"
    assert rule.allowed_client == "modulo"
    assert rule.graph_template == str(template)
    assert rule.idempotency_field == "event_id"
    assert rule.heavy is False
    assert rule.event_type == "modulo.capture.created"


def test_toml_parses_backward_compatible_triggers_limits_with_trigger_rules(tmp_path):
    template = write_graph_template(tmp_path / "capture_triage.v2.json")
    toml_path = tmp_path / "host.toml"
    toml_path.write_text(
        f"""
data_dir = "{tmp_path / 'data'}"
executors = ["local"]

[[clients]]
id = "modulo"
token_sha256 = "{token_digest(MODULO)}"
roles = ["submit", "read"]

[triggers]
runs_per_minute = 25
max_active = 5

[[trigger_rules]]
id = "modulo_heavy_audit"
kind = "webhook_mtls"
allowed_client = "modulo"
graph_template = "{template}"
heavy = true
owner = "modulo/alice"
""",
        encoding="utf-8",
    )
    cfg = load_host_config(toml_path)
    assert cfg.triggers.runs_per_minute == 25
    assert cfg.triggers.max_active == 5
    rule = cfg.trigger_rule("modulo_heavy_audit")
    assert rule is not None
    assert rule.heavy is True
    assert rule.idempotency_field == "event_id"
    assert rule.owner == "modulo/alice"


@pytest.mark.parametrize(
    "extra,field",
    [
        ({"triggers": {"runs_per_minute": 10}, "trigger_limits": {"runs_per_minute": 5}}, "trigger_limits"),
        (
            {
                "triggers": [{"id": "a", "kind": "webhook_mtls", "allowed_client": "modulo", "graph_template": "/t.json"}],
                "trigger_rules": [{"id": "b", "kind": "webhook_mtls", "allowed_client": "modulo", "graph_template": "/t.json"}],
            },
            "trigger_rules",
        ),
        ({"triggers": "invalid"}, "triggers"),
        ({"triggers": [{"id": "BadId", "kind": "webhook_mtls", "allowed_client": "modulo", "graph_template": "/t.json"}]}, "triggers[0].id"),
        ({"triggers": [{"id": "a", "kind": "unknown", "allowed_client": "modulo", "graph_template": "/t.json"}]}, "triggers[0].kind"),
        ({"triggers": [{"id": "a", "kind": "webhook_mtls", "allowed_client": "BAD", "graph_template": "/t.json"}]}, "triggers[0].allowed_client"),
        ({"triggers": [{"id": "a", "kind": "webhook_mtls", "allowed_client": "modulo"}]}, "triggers[0].graph_template"),
        ({"triggers": [{"id": "a", "kind": "webhook_mtls", "allowed_client": "modulo", "graph_template": "/t.json", "idempotency_field": "a..b"}]}, "triggers[0].idempotency_field"),
        ({"triggers": [{"id": "a", "kind": "webhook_mtls", "allowed_client": "modulo", "graph_template": "/t.json", "heavy": "no"}]}, "triggers[0].heavy"),
        ({"triggers": [{"id": "a", "kind": "webhook_mtls", "allowed_client": "modulo", "graph_template": "/t.json", "owner": "modulo/*"}]}, "triggers[0].owner"),
        ({"triggers": [{"id": "a", "kind": "webhook_mtls", "allowed_client": "modulo", "graph_template": "/t.json", "event_type": "bad"}]}, "triggers[0].event_type"),
        (
            {
                "triggers": [
                    {"id": "dup", "kind": "webhook_mtls", "allowed_client": "modulo", "graph_template": "/t.json"},
                    {"id": "dup", "kind": "webhook_mtls", "allowed_client": "modulo", "graph_template": "/t.json"},
                ]
            },
            "triggers",
        ),
    ],
)
def test_invalid_declarative_trigger_configs_are_rejected(tmp_path, extra, field):
    with pytest.raises(HostConfigError) as caught:
        parse_host_config({"data_dir": str(tmp_path / "data"), "clients": base_clients(), **extra})
    assert caught.value.field == field


def test_webhook_mtls_enforces_allowed_client_and_deduplicates_across_restarts(tmp_path):
    template = write_graph_template(tmp_path / "capture_triage.v2.json")

    def make_cfg():
        return parse_host_config(
            {
                "data_dir": str(tmp_path / "data"),
                "executors": ["local"],
                "clients": base_clients(),
                "triggers": [
                    {
                        "id": "modulo_capture_triage",
                        "kind": "webhook_mtls",
                        "allowed_client": "modulo",
                        "graph_template": str(template),
                        "idempotency_field": "event_id",
                        "heavy": False,
                        "event_type": "modulo.capture.created",
                    }
                ],
            }
        )

    async def exercise():
        host = build_host(make_cfg())
        payload = {"event_id": "evt-001", "type": "modulo.capture.created", "item_id": "cap-42"}
        mtls_modulo = {"extensions": {"tls": {"client_cert_name": "CN=modulo,O=Oikos"}}}
        mtls_stranger = {"extensions": {"tls": {"client_cert_name": "CN=review,O=Oikos"}}}

        # 1. Missing client identity -> 403 fail closed
        status, err = await fire_http(host.app, "/v1/triggers/modulo_capture_triage/fire", payload)
        assert status == 403 and err["error"]["code"] == "client_not_authorized"

        # 2. Wrong mTLS client CN -> 403 fail closed
        status, err = await fire_http(host.app, "/v1/triggers/modulo_capture_triage/fire", payload, scope_extra=mtls_stranger)
        assert status == 403 and err["error"]["code"] == "client_not_authorized"

        # 3. Wrong bearer client -> 403 fail closed
        status, err = await fire_http(
            host.app, "/v1/triggers/modulo_capture_triage/fire", payload, headers={"Authorization": f"Bearer {REVIEW}"}
        )
        assert status == 403 and err["error"]["code"] == "client_not_authorized"

        # 4. Spoofed upstream header ignored when tls_terminated_upstream=False -> 403 fail closed
        status, err = await fire_http(
            host.app, "/v1/triggers/modulo_capture_triage/fire", payload, headers={"X-Client-Cert-CN": "modulo"}
        )
        assert status == 403 and err["error"]["code"] == "client_not_authorized"

        # 5. Mismatched mTLS CN and Bearer client -> 403 fail closed
        status, err = await fire_http(
            host.app,
            "/v1/triggers/modulo_capture_triage/fire",
            payload,
            headers={"Authorization": f"Bearer {REVIEW}"},
            scope_extra=mtls_modulo,
        )
        assert status == 403 and err["error"]["code"] == "client_identity_mismatch"
        assert host.kernel.processes == {}

        # 6. Wrong event_type -> 422
        status, err = await fire_http(
            host.app, "/v1/triggers/modulo_capture_triage/fire", {"event_id": "evt-bad", "type": "modulo.other.event"}, scope_extra=mtls_modulo
        )
        assert status == 422 and err["error"]["code"] == "event_type_mismatch"

        # 7. Missing idempotency_field -> 422
        status, err = await fire_http(
            host.app, "/v1/triggers/modulo_capture_triage/fire", {"type": "modulo.capture.created"}, scope_extra=mtls_modulo
        )
        assert status == 422 and err["error"]["code"] == "missing_idempotency_field"

        # 8. Valid delivery via mTLS -> 202 and starts graph once
        status, first = await fire_http(host.app, "/v1/triggers/modulo_capture_triage/fire", payload, scope_extra=mtls_modulo)
        assert status == 202
        assert first["duplicate"] is False
        assert first["trigger_id"] == "modulo_capture_triage"
        assert first["event_id"] == "evt-001"
        assert first["heavy"] is False
        assert first["process_id"] in host.kernel.processes
        proc = host.kernel.processes[first["process_id"]]
        assert proc.spec.inputs["trigger_event"] == payload
        assert proc.spec.metadata["praxis_trigger"] == {"id": "modulo_capture_triage", "event_id": "evt-001", "heavy": False}
        await settle(host, set(host.kernel.processes))
        assert host.kernel.processes[first["process_id"]].state.value == "completed"

        # 9. Retry via /v1/hooks/<id> with identical event_id -> 200 duplicate, exact same process_id!
        status, retry = await fire_http(host.app, "/v1/hooks/modulo_capture_triage", payload, scope_extra=mtls_modulo)
        assert status == 200
        assert retry["duplicate"] is True
        assert retry["process_id"] == first["process_id"]
        assert retry["graph_id"] == first["graph_id"]
        assert len(host.kernel.processes) == 1

        # 10. Conflicting payload with same event_id -> 409 event_conflict
        status, conflict = await fire_http(
            host.app,
            "/v1/triggers/modulo_capture_triage/fire",
            {**payload, "item_id": "tampered"},
            scope_extra=mtls_modulo,
        )
        assert status == 409 and conflict["error"]["code"] == "event_conflict"
        host.close()

        # 11. Restart host: SQLite deduplication still returns the original process_id!
        host2 = build_host(make_cfg())
        status, after_restart = await fire_http(host2.app, "/v1/triggers/modulo_capture_triage/fire", payload, scope_extra=mtls_modulo)
        assert status == 200
        assert after_restart["duplicate"] is True
        assert after_restart["process_id"] == first["process_id"]
        assert after_restart["graph_id"] == first["graph_id"]
        assert len(host2.kernel.processes) == 1
        host2.close()

    asyncio.run(exercise())


def test_nested_idempotency_field_and_trusted_upstream_mtls_and_reload(tmp_path):
    template = write_graph_template(tmp_path / "t.v2.json")
    cfg1 = parse_host_config(
        {
            "data_dir": str(tmp_path / "data"),
            "executors": ["local"],
            "server": {"host": "127.0.0.1", "port": 8443, "tls_terminated_upstream": True},
            "clients": base_clients(),
            "triggers": [
                {
                    "id": "custom_nested",
                    "kind": "webhook_mtls",
                    "allowed_client": "modulo",
                    "graph_template": str(template),
                    "idempotency_field": "meta.delivery_id",
                    "heavy": False,
                }
            ],
        }
    )

    async def exercise():
        host = build_host(cfg1)
        try:
            body = {"meta": {"delivery_id": "deliv-99"}, "note": "hello"}
            status, first = await fire_http(
                host.app,
                "/v1/triggers/custom_nested/fire",
                body,
                headers={"X-Client-Cert-CN": "modulo"},
            )
            assert status == 202 and first["event_id"] == "deliv-99"
            status, dup = await fire_http(
                host.app,
                "/v1/triggers/custom_nested/fire",
                body,
                headers={"X-Client-Cert-CN": "modulo"},
            )
            assert status == 200 and dup["duplicate"] is True and dup["process_id"] == first["process_id"]
            await settle(host, set(host.kernel.processes))

            # Reloading trigger_rules works live without restart
            cfg2 = parse_host_config(
                {
                    "data_dir": str(tmp_path / "data"),
                    "executors": ["local"],
                    "server": {"host": "127.0.0.1", "port": 8443, "tls_terminated_upstream": True},
                    "clients": base_clients(),
                    "triggers": [
                        {
                            "id": "added_after_reload",
                            "kind": "webhook_mtls",
                            "allowed_client": "modulo",
                            "graph_template": str(template),
                        }
                    ],
                }
            )
            changes = host.reload(cfg2)
            assert "triggers" in changes
            status, resp = await fire_http(
                host.app,
                "/v1/triggers/added_after_reload/fire",
                {"event_id": "evt-reload-1"},
                headers={"Authorization": f"Bearer {MODULO}"},
            )
            assert status == 202 and resp["trigger_id"] == "added_after_reload"
            await settle(host, set(host.kernel.processes))
        finally:
            host.close()

    asyncio.run(exercise())


def test_heavy_false_bypasses_flock_while_heavy_true_acquires_flock(tmp_path):
    light_tpl = write_graph_template(tmp_path / "light.v2.json")
    heavy_tpl = write_graph_template(tmp_path / "heavy.v2.json")
    lock_file = tmp_path / "locks" / "heavy_solver.flock"

    cfg = parse_host_config(
        {
            "data_dir": str(tmp_path / "data"),
            "executors": ["local"],
            "clients": base_clients(),
            "heavy_lock": {"lock_file": str(lock_file), "slots": 1, "wait_seconds": 0.15},
            "triggers": [
                {
                    "id": "light_triage",
                    "kind": "webhook_mtls",
                    "allowed_client": "modulo",
                    "graph_template": str(light_tpl),
                    "heavy": False,
                },
                {
                    "id": "heavy_job",
                    "kind": "webhook_mtls",
                    "allowed_client": "modulo",
                    "graph_template": str(heavy_tpl),
                    "heavy": True,
                },
            ],
        }
    )

    async def exercise():
        host = build_host(cfg)
        ext_lock = HeavyLock(lock_file, slots=1, wait_seconds=0.1)
        held = ext_lock.acquire_nowait("external-solver")
        assert held is not None
        try:
            # heavy = false MUST bypass heavy_solver.flock and complete immediately!
            t0 = time.monotonic()
            status, light_resp = await fire_http(
                host.app,
                "/v1/triggers/light_triage/fire",
                {"event_id": "light-1"},
                headers={"Authorization": f"Bearer {MODULO}"},
            )
            assert status == 202 and light_resp["heavy"] is False
            await settle(host, [light_resp["process_id"]])
            assert host.kernel.processes[light_resp["process_id"]].state.value == "completed"
            assert time.monotonic() - t0 < 2.0

            # heavy = true MUST attempt heavy_solver.flock and fail heavy_slot_busy while external holds it!
            status, heavy_busy = await fire_http(
                host.app,
                "/v1/triggers/heavy_job/fire",
                {"event_id": "heavy-busy"},
                headers={"Authorization": f"Bearer {MODULO}"},
            )
            assert status == 202 and heavy_busy["heavy"] is True
            pid_busy = heavy_busy["process_id"]
            while host.kernel.processes[pid_busy].state.value in ("pending", "running"):
                await asyncio.sleep(0.01)
            assert host.kernel.processes[pid_busy].state.value == "failed"
            assert host.kernel.results[pid_busy].reason == "heavy_slot_busy"
        finally:
            ext_lock.release(held[1])

        # Once external holder releases heavy_solver.flock, heavy = true acquires slot and succeeds!
        status, heavy_ok = await fire_http(
            host.app,
            "/v1/triggers/heavy_job/fire",
            {"event_id": "heavy-ok"},
            headers={"Authorization": f"Bearer {MODULO}"},
        )
        assert status == 202
        pid_ok = heavy_ok["process_id"]
        await settle(host, [pid_ok])
        assert host.kernel.processes[pid_ok].state.value == "completed"
        host.close()

    asyncio.run(exercise())
