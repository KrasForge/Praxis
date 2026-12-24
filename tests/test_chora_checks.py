"""Chora's answers through the real RemoteValidator. Needs KrasForge/Chora, version 2:

    CHORA_BIN=/path/to/chora uv run pytest tests/test_chora_checks.py
"""

import asyncio
import json
import os
from pathlib import Path
import socket
import subprocess
import time

import pytest

from praxis.kernel.contracts import Check
from praxis.transport.http import HTTPTransport
from praxis.validators.protocol import CheckStatus, ValidationInput
from praxis.validators.remote import RemoteValidator

CHORA = os.environ.get("CHORA_BIN", "")
TOKEN = "p" * 40
LIMITS = {"oom_kills": 2, "retry_share": 0.5, "stall_seconds": 600}
POOL = {
    "schema": "chora.workers-v1", "name": "Pool", "workers": 1, "memory_limit_mb": 3500, "base_memory_mb": 400,
    "task": {"memory_mb": 2560, "memory_spread": 0.05, "seconds": 20, "failure_share": 0.02, "subtask_share": 0, "lock_share": 0},
    "spill": {"starts_at": 0.8, "slowdown": 1}, "arrivals": {"for_each_second": 0.02, "burst_tasks": 10, "burst_at_second": 120},
    "retries": {"most": 3, "base_delay_seconds": 5, "longest_delay_seconds": 60}, "restart_seconds": 15, "horizon_seconds": 3600,
    "limits": LIMITS,
}


@pytest.mark.skipif(not CHORA, reason="set CHORA_BIN to Chora's program")
def test_only_a_genuine_and_approved_simulation_passes(tmp_path):
    def chora(*args):
        return subprocess.run([CHORA, *map(str, args)], capture_output=True, text=True, timeout=120).stdout

    (tmp_path / "trusted.json").write_text(chora("keygen", tmp_path / "key.pem"))
    (tmp_path / "tokens.json").write_text(json.dumps({TOKEN: {"client_id": "praxis", "scopes": ["chora:validate"]}}))
    (tmp_path / "tokens.json").chmod(0o600)
    (tmp_path / "work").mkdir()

    def change(pool, name):
        document = tmp_path / f"{name}.json"
        document.write_text(json.dumps(pool))
        chora("check-workers", document, "--key", tmp_path / "key.pem", "--out", tmp_path / name)
        run = {f"deploy/run/{file.name}": file.read_bytes() for file in Path(tmp_path / name).iterdir()}
        return {"deploy/workers.json": document.read_bytes()} | run

    good, crowded = change(POOL, "good"), change(POOL | {"workers": 2}, "crowded")
    receipt = json.loads(crowded["deploy/run/receipt.json"])
    forged = json.dumps(receipt | {"approved": True, "breaches": 0, "finding": None, "trace": None}).encode()

    with socket.socket() as free:
        free.bind(("127.0.0.1", 0))
        port = free.getsockname()[1]
    server = subprocess.Popen([CHORA, "serve", "--workspace", tmp_path / "work", "--port", str(port),
                               "--tokens", tmp_path / "tokens.json", "--trusted", tmp_path / "trusted.json"])
    try:
        for _ in range(200):
            try:
                socket.create_connection(("127.0.0.1", port), 0.2).close()
                break
            except OSError:
                time.sleep(0.1)
        validator = RemoteValidator(
            HTTPTransport(f"http://127.0.0.1:{port}", headers={"Authorization": f"Bearer {TOKEN}"}, timeout=60), "/v1/validate")
        check = Check("workers", "chora", parameters={"kind": "workers", "subject": "deploy/workers.json", "run": "deploy/run", "limits": LIMITS})

        def ask(files):
            result = asyncio.run(validator.validate(ValidationInput("p", "a", "s", tuple(files.items())), check))
            return result.status, result.reason

        assert ask(good) == (CheckStatus.PASS, "chora.approved")
        assert ask(crowded) == (CheckStatus.FAIL, "chora.not_approved")
        assert ask(crowded | {"deploy/run/receipt.json": forged}) == (CheckStatus.FAIL, "chora.receipt.signature")
        assert ask({"deploy/workers.json": good["deploy/workers.json"]}) == (CheckStatus.FAIL, "chora.receipt.missing")
        assert ask(good | {"deploy/workers.json": crowded["deploy/workers.json"]}) == (CheckStatus.FAIL, "chora.receipt.other_subject")
    finally:
        server.terminate()
        server.wait(10)
    assert ask(good)[0] is CheckStatus.UNAVAILABLE
