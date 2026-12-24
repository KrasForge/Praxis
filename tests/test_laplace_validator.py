"""Whether a program of the snapshot still fails, asked of Laplace.

LAPLACE_CHECK=/path/to/Laplace/tools/laplace-check also runs the last test against a real machine.
"""

import asyncio
import json
import os
import sys
import time

import pytest

from praxis.host.app import build_host
from praxis.host.config import HostConfigError, parse_host_config
from praxis.kernel.contracts import Check
from praxis.validators.laplace import LaplaceReplayValidator
from praxis.validators.protocol import CheckStatus, ValidationInput
from test_host_effects import MODULO, call, host_config
from test_host_v2 import graph, node, settle

FAKE = '''
import hashlib, json, os, sys
args = sys.argv[1:]
cut = args.index("--")
options = dict(zip(args[:cut:2], args[1:cut:2]))
program = open(args[cut + 1], "rb").read()
first, last = map(int, options["--seeds"].split("-"))
bad, diverged = b"BUG" in program, int(b"DRIFT" in program)
runs = [{"seed": s, "ok": not bad and not diverged, "epochs_checked": 2, "epochs_diverged": diverged, "reason": None,
         "stop_reason": "x"} for s in range(first, last + 1)]
runs = runs[:1] if bad or diverged else runs
receipt = {"schema": "laplace.check-receipt-v1", "verdict": "fail" if bad or diverged else "pass",
           "program": {"name": "t", "sha256": hashlib.sha256(program).hexdigest()}, "args": args[cut + 2:],
           "beside": options["--beside"], "stop_after": int(options["--stop-after"]), "seeds": [first, last],
           "epochs_checked": 2 * len(runs), "epochs_diverged": diverged, "runs": runs}
code = int(bad or diverged)
EXTRA
print(json.dumps(receipt))
sys.exit(code)
'''


def fake(tmp_path, extra=""):
    script = tmp_path / "laplace-check.py"
    script.write_text(FAKE.replace("EXTRA", extra))
    return (sys.executable, str(script))


def ask(command, snapshot=(("bin/server", b"fine"),), options=None, **parameters):
    source = ValidationInput("p", "a", "s", tuple(snapshot))
    check = Check("replay", "laplace-replay", parameters={"target": "bin/server", **parameters})
    return asyncio.run(LaplaceReplayValidator(command, **(options or {})).validate(source, check))


def test_a_repaired_program_passes_with_its_receipt(tmp_path):
    result = ask(fake(tmp_path), args=["-v", "/in"], seeds=[3, 5], stop_after=20, beside=["noise"])
    assert (result.status, result.reason) == (CheckStatus.PASS, "laplace_replay_clean")
    receipt = json.loads(result.stdout)
    assert [r["seed"] for r in receipt["runs"]] == [3, 4, 5] and receipt["epochs_diverged"] == 0


@pytest.mark.parametrize("program,reason", [(b"BUG", "laplace_program_failed"), (b"DRIFT", "laplace_replay_diverged")])
def test_a_program_that_still_fails_or_diverges_fails(tmp_path, program, reason):
    result = ask(fake(tmp_path), [("bin/server", program)])
    assert (result.status, result.reason) == (CheckStatus.FAIL, reason)
    assert json.loads(result.stdout)["verdict"] == "fail"


@pytest.mark.parametrize("extra", [
    "receipt['program']['sha256'] = '0' * 64",
    "receipt['seeds'] = [1, 2]",
    "receipt['runs'].pop()",
    "receipt['runs'][0]['seed'] = 9",
    "receipt['runs'][1]['ok'] = False",
    "receipt['runs'][0]['epochs_checked'] = 0",
    "receipt['runs'][0]['epochs_diverged'] = 1",
    "del receipt['runs'][0]['ok']",
    "receipt['verdict'] = 'fail'",
    "receipt['schema'] = 'other'",
    "receipt['args'] = ['x']",
    "code = 1",
    "code = 2",
    "code = -9",
    "print('noise')",
    "receipt = []",
    "receipt = 'x' * 3_000_000",
])
def test_no_other_answer_passes(tmp_path, extra):
    assert ask(fake(tmp_path, extra)).status is not CheckStatus.PASS


@pytest.mark.parametrize("wrong", [
    {"target": "/bin/true"}, {"target": "../x"}, {"target": ""}, {"target": None}, {"unknown": 1}, {"args": ["a b"]}, {"args": ['"']},
    {"args": ["a,b"]}, {"args": "x"}, {"seeds": [2, 1]}, {"seeds": [0, 64]}, {"seeds": [True, 2]}, {"seeds": "1-4"},
    {"beside": ["noise exit"]}, {"stop_after": -1}, {"stop_after": True}, {"run_seconds": 0}, {"run_seconds": 601},
    {"files": {"../x": "/x"}}, {"files": {"x": "relative"}}, {"files": {"x": "/a/../b"}}, {"files": {"x": "/a:b"}}, {"build": "make"},
])
def test_wrong_parameters_reach_no_machine(tmp_path, wrong):
    marker = tmp_path / "ran"
    result = ask(fake(tmp_path, f"open({str(marker)!r}, 'w')"), options={"allow_build": True}, **wrong)
    assert (result.status, result.reason) == (CheckStatus.ERROR, "invalid_laplace_parameters") and not marker.exists()


def test_the_program_is_built_in_the_sandbox_from_the_snapshot(tmp_path):
    build = [sys.executable, "-c", "import os; os.makedirs('out'); open('out/server', 'wb').write(open('src', 'rb').read())"]
    files = [("src", b"fine")]
    command = fake(tmp_path)
    allowed = {"allow_build": True}
    assert ask(command, files, build=build, target="out/server").reason == "laplace_build_not_allowed"
    assert ask(command, files, allowed, build=build, target="out/server").status is CheckStatus.PASS
    assert ask(command, [("src", b"BUG")], allowed, build=build, target="out/server").reason == "laplace_program_failed"
    failed = ask(command, files, allowed, build=[sys.executable, "-c", "raise SystemExit('no such header')"])
    assert (failed.status, failed.reason) == (CheckStatus.FAIL, "laplace_build_failed") and "no such header" in failed.stderr
    slow = ask(command, files, allowed, build=[sys.executable, "-c", "import time; time.sleep(60)"], build_seconds=0.3)
    assert slow.status is CheckStatus.ERROR


def test_a_link_out_of_the_copy_is_no_program(tmp_path):
    outside = tmp_path / "outside"
    outside.write_bytes(b"fine")
    for code in (f"import os; os.symlink({str(outside)!r}, 'server')", f"import os; os.symlink({str(tmp_path)!r}, 'out')"):
        for target in ("server", "out/outside"):
            result = ask(fake(tmp_path), [("src", b"")], {"allow_build": True}, build=[sys.executable, "-c", code], target=target)
            assert (result.status, result.reason) == (CheckStatus.FAIL, "laplace_target_missing")
    assert ask(fake(tmp_path), [("x", b"")]).reason == "laplace_target_missing"


def test_files_go_into_the_machine_and_credentials_do_not(tmp_path, monkeypatch):
    monkeypatch.setenv("PRAXIS_SECRET", "s3cret")
    source = ValidationInput("p", "a", "s", (("bin/server", b"fine"), ("crash.bin", b"x")))
    extra = "receipt['saw'] = [options.get('--file', ''), sorted(os.environ)]"
    check = Check("c", "laplace-replay", parameters={"target": "bin/server", "files": {"crash.bin": "/in/crash.bin"}})
    result = asyncio.run(LaplaceReplayValidator(fake(tmp_path, extra)).validate(source, check))
    file, names = json.loads(result.stdout)["saw"]
    assert result.status is CheckStatus.PASS and file.endswith("/crash.bin:/in/crash.bin") and "PRAXIS_SECRET" not in names
    check = Check("c", "laplace-replay", parameters={"target": "bin/server", "files": {"missing": "/in"}})
    assert asyncio.run(LaplaceReplayValidator(fake(tmp_path)).validate(source, check)).reason == "laplace_target_missing"


def test_without_laplace_it_is_unavailable(tmp_path):
    result = ask(("/nonexistent/laplace-check",))
    assert (result.status, result.reason) == (CheckStatus.UNAVAILABLE, "laplace_unavailable")


def test_the_deadline_ends_the_whole_group(tmp_path):
    child = tmp_path / "child"
    extra = f"import subprocess, time; p = subprocess.Popen(['sleep', '60']); open({str(child)!r}, 'w').write(str(p.pid)); time.sleep(60)"
    began = time.monotonic()
    result = ask(fake(tmp_path, extra), options={"timeout": 1.0})
    assert (result.status, result.reason) == (CheckStatus.UNAVAILABLE, "laplace_deadline_exceeded")
    assert time.monotonic() - began < 10
    pid = int(child.read_text())
    for _ in range(100):
        try:
            with open(f"/proc/{pid}/stat") as f:
                if f.read().rsplit(")", 1)[1].split()[0] == "Z":
                    break
        except FileNotFoundError:
            break
        time.sleep(0.02)
    else:
        pytest.fail("the machine outlived its check")


def _config(tmp_path, **laplace):
    return parse_host_config({"data_dir": str(tmp_path), "clients": [
        {"id": "x", "token_sha256": ["0" * 64], "roles": ["read"]}], "laplace": laplace})


def test_the_host_table_is_closed(tmp_path):
    config = _config(tmp_path, command=["/opt/laplace/tools/laplace-check"]).laplace
    assert config.command == ("/opt/laplace/tools/laplace-check",) and config.allow_build is False
    for wrong in ({}, {"command": "x"}, {"command": []}, {"command": ["relative"]}, {"command": ["/x", 1]},
                  {"command": ["/x"], "timeout_seconds": 0}, {"command": ["/x"], "allow_build": 1}, {"command": ["/x"], "y": 1}):
        with pytest.raises(HostConfigError):
            _config(tmp_path, **wrong)


@pytest.mark.parametrize("program,state", [("BUG", "failed"), ("DRIFT", "failed"), ("fine", "completed")])
def test_only_a_program_that_holds_is_published(tmp_path, program, state):
    async def run():
        host = build_host(host_config(tmp_path, laplace={"command": list(fake(tmp_path))}))
        repair = node("repair", f"open('server', 'w').write({program!r})")
        repair["spec"]["contract"] = {"required_outputs": ["server"], "validators": [
            {"check_id": "replay", "validator": "laplace-replay", "parameters": {"target": "server"}}]}
        status, body = await call(host.app, "POST", "/v1/graphs", MODULO, graph(repair), user="alice")
        assert status == 202, body
        pid = body["nodes"]["repair"]
        await settle(host, [pid])
        canonical = tmp_path / "data/canonical" / body["graph_id"] / "repair"
        return host.kernel.processes[pid].state.value, list(canonical.rglob("server"))

    got, published = asyncio.run(run())
    assert got == state
    assert bool(published) == (state == "completed")


RACE = """
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
static volatile long n;
static pthread_mutex_t m = PTHREAD_MUTEX_INITIALIZER;
static void *add(void *a) {
    for (int i = 0; i < 20000; i++) {
        if (LOCKED) pthread_mutex_lock(&m);
        long seen = n;
        __asm__ volatile("" : "+r"(seen));
        n = seen + 1;
        if (LOCKED) pthread_mutex_unlock(&m);
    }
    return a;
}
int main(void) {
    pthread_t t[2];
    for (int i = 0; i < 2; i++) pthread_create(&t[i], 0, add, 0);
    for (int i = 0; i < 2; i++) pthread_join(t[i], 0);
    if (n != 40000) abort();
    return 0;
}
"""


@pytest.mark.skipif(not os.environ.get("LAPLACE_CHECK") or not os.path.exists("/usr/bin/gcc"), reason="needs LAPLACE_CHECK and gcc")
@pytest.mark.parametrize("locked,status,reason", [
    (0, CheckStatus.FAIL, "laplace_program_failed"), (1, CheckStatus.PASS, "laplace_replay_clean")])
def test_a_real_race_and_its_repair(locked, status, reason):
    result = ask((os.environ["LAPLACE_CHECK"],), [("race.c", RACE.encode())], {"allow_build": True},
                 build=["/bin/sh", "-c", f"export PATH; gcc -O1 -pthread -fuse-ld=bfd -DLOCKED={locked} race.c -o race"], target="race", seeds=[1, 3])
    assert (result.status, result.reason) == (status, reason), result
