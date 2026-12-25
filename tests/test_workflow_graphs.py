"""Canonical ProcessGraph v2 templates and Basanos validator registration (#368)."""

import asyncio
from contextlib import contextmanager
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
from pathlib import Path
import sys
from threading import Thread
import time

import pytest

from praxis.executors.fake import FakeExecutor
from praxis.host.app import build_host
from praxis.host.auth import token_digest
from praxis.host.config import (
    BASANOS_DEFAULT_PATH,
    BASANOS_DEFAULT_PORT,
    BASANOS_VALIDATOR,
    HostConfigError,
    parse_host_config,
)
from praxis.host.heavy_lock import DEFAULT_HEAVY_SERVICES, HeavyLock, HeavyLockedValidator
from praxis.kernel.contracts import Check
from praxis.kernel.grants import AuthorityGrant
from praxis.kernel.graph_document import parse_graph
from praxis.validators.protocol import CheckStatus, ValidationInput
from test_host_effects import MODULO, call, host_config

ROOT = Path(__file__).resolve().parents[1]
GRAPHS_DIR = ROOT / "examples" / "graphs"
SCHEMA_PATH = ROOT / "schemas" / "praxis.process-graph-v2.json"

EXPECTED_TEMPLATES = (
    "capture_triage.v2.json",
    "deep_research.v2.json",
    "ledger_reconcile.v2.json",
    "review_week.v2.json",
    "dr_drill.v2.json",
    "fab_release.v2.json",
    "rotate_trust.v2.json",
    "sentinel.v2.json",
)

WIDE_CEILING = AuthorityGrant(
    fs_read=frozenset(),
    fs_stage_write=frozenset({"."}),
    net_egress_fqdns=frozenset({
        "api.openalex.org",
        "api.crossref.org",
        "sdw-wsrest.ecb.europa.eu",
        "ec.europa.eu",
        "eur-lex.europa.eu",
        "www.gesetze-im-internet.de",
    }),
    mcp_scopes=frozenset({"*"}),
    secret_handles=frozenset({"oikos/restic-repo-key", "oikos/sphragis-custody"}),
    cpu_sec=3600,
    mem_mb=16384,
)


def _check_closed_schema(raw: dict) -> None:
    schema = json.loads(SCHEMA_PATH.read_text(encoding="utf-8"))
    top_props = set(schema["properties"])
    assert set(raw) <= top_props
    assert set(schema["required"]) <= set(raw)
    assert raw["schema"] == schema["properties"]["schema"]["const"]
    assert raw["schema_version"] == schema["properties"]["schema_version"]["const"]
    node_schema = schema["properties"]["nodes"]["items"]
    node_props = set(node_schema["properties"])
    node_req = set(node_schema["required"])
    spec_props = set(node_schema["properties"]["spec"]["properties"])
    spec_req = set(node_schema["properties"]["spec"]["required"])
    auth_props = set(node_schema["properties"]["authority"]["properties"])
    for node in raw["nodes"]:
        assert set(node) <= node_props
        assert node_req <= set(node)
        assert set(node["spec"]) <= spec_props
        assert spec_req <= set(node["spec"])
        assert set(node["authority"]) <= auth_props
    dep_props = set(schema["properties"]["dependencies"]["items"]["properties"])
    dep_req = set(schema["properties"]["dependencies"]["items"]["required"])
    for dep in raw.get("dependencies", []):
        assert set(dep) <= dep_props
        assert dep_req <= set(dep)


def test_all_canonical_templates_exist():
    found = sorted(p.name for p in GRAPHS_DIR.glob("*.v2.json"))
    assert found == sorted(EXPECTED_TEMPLATES)


@pytest.mark.parametrize("filename", EXPECTED_TEMPLATES)
def test_canonical_template_passes_kernel_graph_loader_and_admits(tmp_path, filename):
    raw = json.loads((GRAPHS_DIR / filename).read_text(encoding="utf-8"))
    _check_closed_schema(raw)

    doc = parse_graph(raw)
    assert len(doc.nodes) >= 1
    grants = doc.grants(WIDE_CEILING)
    assert set(grants) == {n.node_id for n in doc.nodes}

    cfg = host_config(
        tmp_path,
        authority=WIDE_CEILING.to_dict(),
    )
    host = build_host(cfg, executors={"techne_leased": FakeExecutor()})
    try:
        record = host.control.graphs.admit(raw, "modulo/alice")
        assert record["duplicate"] is False
        assert set(record["nodes"]) == {n.node_id for n in doc.nodes}
    finally:
        host.close()


def test_template_domain_invariants():
    capture = parse_graph(json.loads((GRAPHS_DIR / "capture_triage.v2.json").read_text(encoding="utf-8")))
    assert capture.nodes[0].node_id == "extract_and_propose"
    assert capture.nodes[0].spec.executor == "techne_leased"
    assert capture.nodes[0].spec.metadata["harness"]["profile"] == "epistemic-researcher"
    assert "modulo/stage_draft" in capture.nodes[0].authority.mcp_scopes

    ledger = parse_graph(json.loads((GRAPHS_DIR / "ledger_reconcile.v2.json").read_text(encoding="utf-8")))
    assert all(not n.authority.net_egress_fqdns for n in ledger.nodes)

    fab = parse_graph(json.loads((GRAPHS_DIR / "fab_release.v2.json").read_text(encoding="utf-8")))
    finalize = next(n for n in fab.nodes if n.node_id == "finalize_release")
    assert finalize.hold is not None and "approval" in finalize.hold

    rotate = parse_graph(json.loads((GRAPHS_DIR / "rotate_trust.v2.json").read_text(encoding="utf-8")))
    apply_node = next(n for n in rotate.nodes if n.node_id == "apply_rotation")
    verify_node = next(n for n in rotate.nodes if n.node_id == "verify_trust")
    assert apply_node.hold is not None and "approval" in apply_node.hold
    assert any(v["validator"] == "logos-proof" for v in verify_node.spec.contract["validators"])

    sentinel = parse_graph(json.loads((GRAPHS_DIR / "sentinel.v2.json").read_text(encoding="utf-8")))
    triage = next(n for n in sentinel.nodes if n.node_id == "triage_material_change")
    assert triage.when is not None and triage.when["field"] == "material_change"
    assert any(v["validator"] == BASANOS_VALIDATOR for v in triage.spec.contract["validators"])

    research = parse_graph(json.loads((GRAPHS_DIR / "deep_research.v2.json").read_text(encoding="utf-8")))
    by_id = {n.node_id: n for n in research.nodes}
    assert set(by_id) == {"r0_r1_primary_acquire", "r2b_adversarial_counter_hunt", "r3_r5_triangulate_and_compose"}
    acquire = by_id["r0_r1_primary_acquire"]
    assert acquire.spec.metadata["harness"]["profile"] == "epistemic-researcher"
    assert acquire.authority.net_egress_fqdns == frozenset({
        "api.openalex.org",
        "api.crossref.org",
        "sdw-wsrest.ecb.europa.eu",
        "ec.europa.eu",
        "eur-lex.europa.eu",
        "www.gesetze-im-internet.de",
    })
    critic = by_id["r2b_adversarial_counter_hunt"]
    assert critic.spec.metadata["harness"]["task_class"] == "epistemic_critic"
    assert any(v["validator"] == "noesis-bundle" for v in critic.spec.contract["validators"])
    compose = by_id["r3_r5_triangulate_and_compose"]
    assert compose.authority.net_egress_fqdns == frozenset()
    assert set(compose.spec.contract["required_outputs"]) >= {
        "final.bundle.json",
        "dossier.composition.json",
        "citations.lock.json",
        "release/dossier.pdf",
    }
    compose_validators = {v["validator"] for v in compose.spec.contract["validators"]}
    assert {"noesis-bundle", "compose-release"} <= compose_validators
    dep_edges = {(d.prerequisite, d.dependent) for d in research.dependencies}
    assert dep_edges == {
        ("r0_r1_primary_acquire", "r2b_adversarial_counter_hunt"),
        ("r0_r1_primary_acquire", "r3_r5_triangulate_and_compose"),
        ("r2b_adversarial_counter_hunt", "r3_r5_triangulate_and_compose"),
    }


@contextmanager
def mock_basanos_server(answer):
    seen = []

    class Handler(BaseHTTPRequestHandler):
        def do_POST(self):
            asked = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
            seen.append((self.path, self.headers.get("Authorization"), asked))
            status, body = answer(asked)
            raw = json.dumps(body).encode("utf-8")
            self.send_response(status)
            self.send_header("Content-Length", str(len(raw)))
            self.end_headers()
            self.wfile.write(raw)

        def log_message(self, *args):
            pass

    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    Thread(target=server.serve_forever, daemon=True).start()
    try:
        yield f"http://127.0.0.1:{server.server_port}", seen
    finally:
        server.shutdown()
        server.server_close()


def _verdict(asked, **change):
    return {
        "schema": "praxis.validation-result",
        "schema_version": 1,
        "process_id": asked["process_id"],
        "attempt_id": asked["attempt_id"],
        "snapshot_id": asked["snapshot_id"],
        "check_id": asked["check"]["check_id"],
        "status": "pass",
        "reason": "basanos.clean",
        "stdout": "0 high findings",
    } | change


def test_basanos_in_default_heavy_services_and_aliases(tmp_path):
    assert "BASANOS" in DEFAULT_HEAVY_SERVICES
    assert "AUDIT_CORE" in DEFAULT_HEAVY_SERVICES
    assert BASANOS_DEFAULT_PORT == 8350
    assert BASANOS_DEFAULT_PATH == "/v1/validate"

    lock_default = HeavyLock(tmp_path / "heavy_solver.flock")
    assert lock_default.matches("basanos")
    assert lock_default.matches("audit-core")

    lock_audit_only = HeavyLock(tmp_path / "heavy_solver.flock", services=["audit_core"])
    assert lock_audit_only.matches("basanos")


def test_basanos_config_validation(tmp_path):
    cfg = host_config(
        tmp_path,
        basanos={"base_url": "http://127.0.0.1:8350", "token_env": "PRAXIS_BASANOS_TOKEN"},
    )
    assert cfg.basanos is not None
    assert cfg.basanos.path == "/v1/validate"
    assert cfg.basanos.timeout_seconds == 120.0

    # Non-loopback http or missing mTLS certs rejected
    for bad in (
        {"basanos": {"base_url": "http://audit-core.internal:8350", "token_env": "T"}},
        {"basanos": {"base_url": "https://audit-core.internal:8350", "token_env": "T"}},
        {"basanos": {"base_url": "http://127.0.0.1:8350"}},
        {
            "basanos": {"base_url": "http://127.0.0.1:8350", "token_env": "T"},
            "validators": [{"name": "basanos", "base_url": "http://127.0.0.1:8350", "path": "/v1/validate", "token_env": "T"}],
        },
    ):
        with pytest.raises(HostConfigError):
            parse_host_config({
                "data_dir": str(tmp_path / "data"),
                "clients": [{"id": "modulo", "token_sha256": token_digest(MODULO), "roles": ["submit", "read"]}],
                **bad,
            })


def test_basanos_remote_validator_dispatch_and_heavy_lock_wrapping(tmp_path):
    token = "b" * 40
    lock_file = tmp_path / "locks" / "heavy_solver.flock"

    with mock_basanos_server(lambda asked: (200, _verdict(asked))) as (url, seen):
        cfg = host_config(
            tmp_path / "pass",
            basanos={"base_url": url, "token_env": "PRAXIS_BASANOS_TOKEN"},
            heavy_lock={"lock_file": str(lock_file), "slots": 1, "wait_seconds": 5.0},
        )
        host = build_host(cfg, environ={"PRAXIS_BASANOS_TOKEN": token})
        try:
            validator = host.kernel.validators[BASANOS_VALIDATOR]
            assert isinstance(validator, HeavyLockedValidator)

            async def run_pass():
                body = {
                    "objective": "assay contract",
                    "executor": "local",
                    "inputs": {"argv": [sys.executable, "-c", "open('report.json', 'w').write('{\"ok\":true}')"]},
                    "contract": {
                        "required_outputs": ["report.json"],
                        "validators": [{"check_id": "assay", "validator": "basanos"}],
                    },
                }
                status, created = await call(host.app, "POST", "/v1/processes", MODULO, body, user="alice")
                assert status == 202, created
                pid = created["process_id"]
                await host.kernel.tasks[pid]
                assert host.kernel.processes[pid].state.value == "completed"

            asyncio.run(run_pass())
        finally:
            host.close()

    assert len(seen) == 1
    path, auth, asked = seen[0]
    assert path == "/v1/validate"
    assert auth == f"Bearer {token}"
    assert asked["check"]["check_id"] == "assay"
    assert [f["path"] for f in asked["files"]] == ["report.json"]

    # Verify FAIL verdict rejects the process
    with mock_basanos_server(lambda asked: (200, _verdict(asked, status="fail", reason="critical_finding"))) as (url, _):
        cfg_fail = host_config(
            tmp_path / "fail",
            basanos={"base_url": url, "token_env": "PRAXIS_BASANOS_TOKEN"},
        )
        host_fail = build_host(cfg_fail, environ={"PRAXIS_BASANOS_TOKEN": token})
        try:
            res = asyncio.run(
                host_fail.kernel.validators[BASANOS_VALIDATOR].validate(
                    ValidationInput("p1", "a1", "s1", (("report.json", b"{}"),)),
                    Check("assay", "basanos"),
                )
            )
            assert res.status is CheckStatus.FAIL and res.reason == "critical_finding"
        finally:
            host_fail.close()


def test_basanos_heavy_lock_serializes_concurrent_calls(tmp_path):
    lock_file = tmp_path / "locks" / "heavy_solver.flock"
    active = 0
    max_active = 0
    intervals: list[tuple[float, float]] = []

    class SlowBasanosTransport:
        async def request(self, method: str, path: str, body=None):
            nonlocal active, max_active
            t0 = time.monotonic()
            active += 1
            max_active = max(max_active, active)
            try:
                await asyncio.sleep(0.1)
                return _verdict(body)
            finally:
                active -= 1
                intervals.append((t0, time.monotonic()))

    cfg = host_config(
        tmp_path,
        basanos={"base_url": "http://127.0.0.1:8350", "token_env": "PRAXIS_BASANOS_TOKEN"},
        heavy_lock={"lock_file": str(lock_file), "slots": 1, "wait_seconds": 5.0},
    )
    host = build_host(cfg, basanos=SlowBasanosTransport())
    try:
        validator = host.kernel.validators[BASANOS_VALIDATOR]
        assert isinstance(validator, HeavyLockedValidator)

        async def run_two():
            src = ValidationInput("p1", "a1", "s1", (("a.sol", b"pragma solidity ^0.8.0;"),))
            r1, r2 = await asyncio.gather(
                validator.validate(src, Check("c1", "basanos")),
                validator.validate(src, Check("c2", "basanos")),
            )
            assert r1.status is CheckStatus.PASS and r2.status is CheckStatus.PASS

        asyncio.run(run_two())
    finally:
        host.close()

    assert max_active == 1
    first, second = sorted(intervals, key=lambda pair: pair[0])
    assert first[1] <= second[0] + 1e-6
