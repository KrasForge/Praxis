"""Another service judges the snapshot, and only a fitting answer from it can approve."""

import asyncio
import base64
from contextlib import contextmanager
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import shutil
import ssl
import subprocess
import sys
from threading import Thread
import time

import pytest

from praxis.host.app import build_host
from praxis.host.auth import token_digest
from praxis.host.config import HostConfigError, parse_host_config
from praxis.kernel.contracts import Check
from praxis.validators.protocol import CheckStatus, ValidationInput
from praxis.validators.remote import RemoteValidator

CLIENT, TOKEN = "c" * 40, "t" * 40
CHECK = Check("fab", "morphe", parameters={"output": "build"})
SOURCE = ValidationInput("p", "a", "s", (("build/x", b"\x00x"),))


def verdict(asked, **change):
    return {"schema": "praxis.validation-result", "schema_version": 1, "process_id": asked["process_id"],
            "attempt_id": asked["attempt_id"], "snapshot_id": asked["snapshot_id"],
            "check_id": asked["check"]["check_id"], "status": "pass", "reason": "ok", "stdout": "fine"} | change


@contextmanager
def service(answer, tls=None):
    """`answer` gets the request and returns the status and the body."""
    seen = []

    class Handler(BaseHTTPRequestHandler):
        def do_POST(self):
            asked = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
            seen.append((self.path, self.headers["Authorization"], asked))
            status, body = answer(asked)
            raw = body if isinstance(body, bytes) else json.dumps(body).encode()
            try:
                self.send_response(status)
                self.send_header("Content-Length", str(len(raw)))
                self.end_headers()
                self.wfile.write(raw)
            except OSError:
                pass  # the caller gave up

        def log_message(self, *args):
            pass

    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    if tls is not None:
        server.socket = tls.wrap_socket(server.socket, server_side=True)
    Thread(target=server.serve_forever, daemon=True).start()
    try:
        yield f"http{'s' if tls else ''}://127.0.0.1:{server.server_port}", seen
    finally:
        server.shutdown()
        server.server_close()


def config(tmp_path, url, **change):
    entry = {"name": "morphe", "base_url": url, "path": "/v1/validate", "token_env": "MORPHE_TOKEN"} | change
    return parse_host_config({
        "data_dir": str(tmp_path / "data"), "executors": ["local"],
        "clients": [{"id": "modulo", "token_sha256": token_digest(CLIENT), "roles": ["submit", "read"]}],
        "validators": [{k: v for k, v in entry.items() if v is not None}],
    })


def validator(tmp_path, url, **change):
    host = build_host(config(tmp_path, url, **change), environ={"MORPHE_TOKEN": TOKEN})
    try:
        return host.kernel.validators["morphe"]
    finally:
        host.close()


def judge(found):
    return asyncio.run(found.validate(SOURCE, CHECK))


def test_the_question_and_its_answer(tmp_path):
    with service(lambda asked: (200, verdict(asked))) as (url, seen):
        result = judge(validator(tmp_path, url))
    assert (result.check_id, result.status, result.reason, result.stdout) == ("fab", CheckStatus.PASS, "ok", "fine")
    path, authorization, asked = seen[0]
    assert (path, authorization) == ("/v1/validate", f"Bearer {TOKEN}")
    assert asked["check"] == {"check_id": "fab", "parameters": {"output": "build"}}
    assert base64.b64decode(asked["files"][0]["content_base64"]) == b"\x00x"


def test_a_refusal_is_a_failure(tmp_path):
    with service(lambda asked: (200, verdict(asked, status="fail", reason="unsigned"))) as (url, _):
        result = judge(validator(tmp_path, url))
    assert (result.status, result.reason) == (CheckStatus.FAIL, "unsigned")


@pytest.mark.parametrize(("status", "expected"), [
    (500, CheckStatus.UNAVAILABLE), (503, CheckStatus.UNAVAILABLE), (429, CheckStatus.UNAVAILABLE),
    (302, CheckStatus.ERROR), (401, CheckStatus.ERROR), (422, CheckStatus.ERROR),
])
def test_an_http_error_never_passes(tmp_path, status, expected):
    with service(lambda asked: (status, verdict(asked))) as (url, _):
        assert judge(validator(tmp_path, url)).status is expected


def test_a_silent_or_missing_service_is_unavailable(tmp_path):
    def slow(asked):
        time.sleep(1)
        return 200, verdict(asked)

    with service(slow) as (url, _):
        result = judge(validator(tmp_path, url, timeout_seconds=0.2))
    assert (result.status, result.reason) == (CheckStatus.UNAVAILABLE, "remote_validator.transport_unavailable")
    assert judge(validator(tmp_path / "gone", url)).status is CheckStatus.UNAVAILABLE


@pytest.mark.parametrize("change", [
    {"snapshot_id": "other"}, {"process_id": "other"}, {"attempt_id": "other"}, {"check_id": "other"},
    {"schema": "x"}, {"schema_version": 2}, {"schema_version": True}, {"status": "unavailable"}, {"status": "ok"},
    {"status": None}, {"status": ["pass"]}, {"reason": ""}, {"reason": 1}, {"stdout": 1}, {"extra": 1},
])
def test_an_answer_to_another_question_never_passes(tmp_path, change):
    with service(lambda asked: (200, verdict(asked, **change))) as (url, _):
        result = judge(validator(tmp_path, url))
    assert (result.status, result.reason) == (CheckStatus.ERROR, "remote_validator.invalid_answer")


def test_a_snapshot_that_is_too_large_is_not_sent(tmp_path):
    with service(lambda asked: (200, verdict(asked))) as (url, seen):
        transport = validator(tmp_path, url).transport
        result = asyncio.run(RemoteValidator(transport, "/v1/validate", max_bytes=1).validate(SOURCE, CHECK))
    assert result.status is CheckStatus.ERROR and not seen


def run_process(tmp_path, url):
    async def exercise():
        host = build_host(config(tmp_path, url), environ={"MORPHE_TOKEN": TOKEN})
        messages = []
        body = json.dumps({
            "objective": "fabricate", "executor": "local",
            "inputs": {"argv": [sys.executable, "-c", "open('board.gbr', 'w').write('G04*')"]},
            "contract": {"required_outputs": ["board.gbr"], "validators": [{"check_id": "fab", "validator": "morphe"}]},
        }).encode()

        async def receive():
            return {"type": "http.request", "body": body}

        async def send(message):
            messages.append(message)

        await host.app({"type": "http", "method": "POST", "path": "/v1/processes",
                        "headers": [(b"authorization", b"Bearer " + CLIENT.encode())]}, receive, send)
        assert messages[0]["status"] == 202, messages
        process_id = json.loads(messages[1]["body"])["process_id"]
        await host.kernel.tasks[process_id]
        state = host.kernel.processes[process_id].state.value
        host.close()
        return state
    return asyncio.run(exercise())


@pytest.mark.parametrize(("answer", "state"), [
    (lambda asked: (200, verdict(asked)), "completed"),
    (lambda asked: (200, verdict(asked, status="fail")), "failed"),
    (lambda asked: (503, {}), "failed"),
])
def test_a_process_completes_only_with_the_verdict(tmp_path, answer, state):
    with service(answer) as (url, seen):
        assert run_process(tmp_path, url) == state
    assert [f["path"] for f in seen[0][2]["files"]] == ["board.gbr"]


@pytest.mark.skipif(shutil.which("openssl") is None, reason="openssl required for local TLS test")
def test_both_sides_show_a_certificate_and_a_renewed_one_counts(tmp_path):
    def openssl(*args):
        subprocess.run(["openssl", *args], cwd=tmp_path, check=True, capture_output=True)

    def issue(name, ca="ca"):
        (tmp_path / "leaf.cnf").write_text("subjectAltName=IP:127.0.0.1\nbasicConstraints=critical,CA:FALSE\n"
                                           "authorityKeyIdentifier=keyid\nsubjectKeyIdentifier=hash\n")
        openssl("req", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1", "-nodes", "-subj", "/CN=x",
                "-keyout", f"{name}.key", "-out", f"{name}.csr")
        openssl("x509", "-req", "-in", f"{name}.csr", "-CA", f"{ca}.pem", "-CAkey", f"{ca}.key", "-CAcreateserial",
                "-days", "1", "-out", f"{name}.pem", "-extfile", "leaf.cnf")

    for ca in ("ca", "stranger"):
        openssl("req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1", "-nodes", "-days", "1",
                "-subj", f"/CN={ca}", "-addext", "keyUsage=critical,keyCertSign", "-keyout", f"{ca}.key", "-out", f"{ca}.pem")
    issue("server")
    issue("client", "stranger")
    tls = ssl.create_default_context(ssl.Purpose.CLIENT_AUTH, cafile=str(tmp_path / "ca.pem"))
    tls.verify_mode = ssl.CERT_REQUIRED
    tls.load_cert_chain(tmp_path / "server.pem", tmp_path / "server.key")
    files = {"ca_file": "ca.pem", "client_certfile": "client.pem", "client_keyfile": "client.key"}
    with service(lambda asked: (200, verdict(asked)), tls) as (url, seen):
        found = validator(tmp_path, url, **{k: str(tmp_path / v) for k, v in files.items()})
        assert judge(found).status is CheckStatus.UNAVAILABLE and not seen
        issue("client")
        assert judge(found).status is CheckStatus.PASS


@pytest.mark.parametrize(("url", "change"), [
    ("http://morphe.morphe.svc:8250", {}),
    ("https://morphe.morphe.svc:8250", {}),
    ("https://morphe.morphe.svc:8250", {"ca_file": "/ca.pem"}),
    ("http://127.0.0.1:1", {"name": "plan"}),
    ("http://127.0.0.1:1", {"name": "logos-proof"}),
    ("http://127.0.0.1:1", {"name": "Morphe"}),
    ("http://127.0.0.1:1", {"token_env": None}),
    ("http://127.0.0.1:1", {"path": None}),
    ("http://127.0.0.1:1", {"required": False}),
])
def test_unsafe_configuration_is_refused(tmp_path, url, change):
    with pytest.raises(HostConfigError):
        config(tmp_path, url, **change)


def test_a_missing_credential_stops_the_host(tmp_path):
    with pytest.raises(ValueError, match="credential of validator morphe"):
        build_host(config(tmp_path, "http://127.0.0.1:1"), environ={})
