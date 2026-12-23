"""Automated promotion needs a proof that holds and still speaks about the code as it is (LOGOS-009)."""

import asyncio
import base64
import hashlib
import json

import pytest

from praxis.host.app import build_host
from praxis.host.config import HostConfigError
from praxis.kernel.contracts import Check
from praxis.transport.http import TransportError
from praxis.validators.logos import LogosValidator
from praxis.validators.protocol import CheckStatus, ValidationInput

from test_host_effects import MODULO, by_kind, call, host_config, proposal, spec

RECEIPT = "sha256:" + "a" * 64
GOOD = {"id": "Fencing", "freshness": "FRESH", "status": "VERIFIED_BOUNDED", "receipt_id": RECEIPT}
LOGOS = {"base_url": "http://127.0.0.1:8300", "token_env": "PRAXIS_LOGOS_TOKEN"}
RULE = {"kind": "file_write", "target": "/tmp/praxis-*", "policy": "auto", "proofs": ["Fencing"], "escalate_to": ["modulo/*"]}
PARAMETERS = {"proofs": ["Fencing"], "repository": "Praxis"}
WRITE = {"1.json": proposal("file_write", "/tmp/praxis-out", {"content_base64": base64.b64encode(b"x").decode()})}


class Logos:
    def __init__(self, proof=None, error=None, reply=None):
        self.proof, self.error, self.reply, self.calls = proof or GOOD, error, reply, []

    async def request(self, method, path, body=None):
        self.calls.append((method, path, body))
        if self.error is not None:
            raise self.error
        return self.reply if self.reply is not None else {"jsonrpc": "2.0", "id": 1, "result": {"isError": False, "structuredContent": {"proofs": [self.proof]}}}


def ask(logos, files=(("src/a.py", b"a"),), **parameters):
    source = ValidationInput("p", "a", "s", tuple(files))
    return asyncio.run(LogosValidator(logos).validate(source, Check("proof", "logos-proof", parameters={**PARAMETERS, **parameters})))


def test_a_fresh_passing_proof_passes_and_logos_sees_the_snapshot():
    logos = Logos()
    result = ask(logos, files=[("repo/src/a.py", b"a"), ("notes", b"n")], root="repo/")
    assert (result.status, result.reason) == (CheckStatus.PASS, "logos_proofs_fresh")
    assert json.loads(result.stdout) == {"proofs": [GOOD]}
    (method, path, body), = logos.calls
    assert (method, path, body["params"]["name"]) == ("POST", "/mcp", "check_contract_drift")
    assert body["params"]["arguments"] == {"proofs": ["Fencing"], "observed": {"Praxis": {"src/a.py": "sha256:" + hashlib.sha256(b"a").hexdigest()}}}


@pytest.mark.parametrize(("change", "reason"), [
    ({"freshness": "STALE"}, "logos_proof_stale"), ({"freshness": "UNCHECKED"}, "logos_proof_stale"),
    ({"status": "UNKNOWN_OR_TIMEOUT"}, "logos_proof_not_passing"), ({"status": "REFUTED"}, "logos_proof_not_passing"),
    ({"receipt_id": None}, "logos_proof_not_passing"), ({"receipt_id": "x"}, "logos_proof_not_passing")])
def test_anything_less_fails(change, reason):
    result = ask(Logos({**GOOD, **change}))
    assert (result.status, result.reason) == (CheckStatus.FAIL, reason)


def test_a_bounded_proof_can_be_ruled_out():
    assert ask(Logos(), allow_bounded=False).status is CheckStatus.FAIL
    assert ask(Logos({**GOOD, "status": "PROVEN_UNBOUNDED"}), allow_bounded=False).status is CheckStatus.PASS


@pytest.mark.parametrize("logos", [
    Logos(error=TransportError("timeout")), Logos(reply={}), Logos(reply={"result": {"isError": True, "content": []}}), Logos(reply={"result": []}),
    Logos({**GOOD, "id": "Other"}), Logos({"id": "Fencing", "freshness": "FRESH"}), Logos({**GOOD, "status": 1})])
def test_without_a_usable_answer_it_is_unavailable(logos):
    assert ask(logos).status is CheckStatus.UNAVAILABLE


@pytest.mark.parametrize("wrong", [
    {"proofs": []}, {"proofs": "Fencing"}, {"proofs": ["../x"]}, {"proofs": ["a", "a"]}, {"proofs": [f"p{n}" for n in range(9)]},
    {"repository": None}, {"root": "/"}, {"root": "src"}, {"allow_bounded": 1}, {"other": 1}])
def test_wrong_parameters_are_an_error(wrong):
    logos = Logos()
    assert ask(logos, **wrong).status is CheckStatus.ERROR
    assert not logos.calls


def run(tmp_path, logos, *, required=False, parameters=PARAMETERS, check=True):
    """What becomes of an effect that a rule approves by itself when the proof is there."""
    async def exercise():
        host = build_host(host_config(tmp_path, [RULE], logos=LOGOS), environ={"PRAXIS_LOGOS_TOKEN": "t" * 40}, logos=logos)
        body = spec(WRITE)
        if check:
            body["contract"]["validators"] = [{"check_id": "proof", "validator": "logos-proof", "required": required, "parameters": parameters}]
        status, answer = await call(host.app, "POST", "/v1/processes", MODULO, body, user="alice")
        assert status == 202, answer
        pid = answer["process_id"]
        await host.kernel.tasks[pid]
        effect = by_kind(host, pid).get("file_write")
        _, waiting = await call(host.app, "GET", f"/v1/processes/{pid}/approvals", MODULO, user="alice")
        _, seen = await call(host.app, "GET", f"/v1/processes/{pid}", MODULO, user="alice")
        decided = None
        if waiting["approvals"]:
            one = waiting["approvals"][0]
            decision = {"effect_id": one["effect_id"], "version": one["version"], "attempt_id": one["attempt_id"], "approved": True, "reason": "read the counterexample"}
            decided, _ = await call(host.app, "POST", f"/v1/processes/{pid}/approvals", MODULO, decision, user="alice")
        state = host.kernel.processes[pid].state.value
        host.close()
        return state, effect and effect["status"], len(waiting["approvals"]), decided, seen
    return asyncio.run(exercise())


def test_with_a_proof_the_promotion_is_automatic(tmp_path):
    assert run(tmp_path, Logos())[:4] == ("completed", "approved", 0, None)


@pytest.mark.parametrize("logos", [
    Logos({**GOOD, "freshness": "STALE"}), Logos({**GOOD, "status": "UNKNOWN_OR_TIMEOUT"}), Logos(error=TransportError("down"))], ids=["stale", "timeout", "down"])
def test_without_one_a_person_decides(tmp_path, logos):
    state, effect, waiting, decided, seen = run(tmp_path, logos)
    assert (state, effect, waiting) == ("completed", "proposed", 1)
    assert decided == 200
    assert [r["check_id"] for r in seen["verification"]["results"]] == ["proof"]


def test_a_required_proof_stops_the_result_altogether(tmp_path):
    state, effect, waiting, _, _ = run(tmp_path, Logos({**GOOD, "freshness": "STALE"}), required=True)
    assert (effect, waiting) == (None, 0) and state != "completed"


def test_the_task_cannot_talk_its_way_around_the_rule(tmp_path):
    for n, more in enumerate([{"check": False}, {"parameters": {**PARAMETERS, "proofs": ["Other"]}}, {"parameters": {**PARAMETERS, "root": "decoy/"}}]):
        logos = Logos({**GOOD, "id": more.get("parameters", PARAMETERS)["proofs"][0]})
        assert run(tmp_path / str(n), logos, **more)[1:3] == ("proposed", 1), more


@pytest.mark.parametrize(("rule", "logos"), [
    (RULE, None), ({**RULE, "escalate_to": []}, LOGOS), ({**RULE, "proofs": []}, LOGOS), ({**RULE, "policy": "deny"}, LOGOS), ({**RULE, "proofs": [1]}, LOGOS),
    (RULE, {"base_url": "http://logos.internal", "token_env": "T"}), (RULE, {"base_url": "https://logos.internal"}), (RULE, {**LOGOS, "extra": 1})])
def test_configuration_is_strict(tmp_path, rule, logos):
    with pytest.raises(HostConfigError):
        host_config(tmp_path, [rule], **({} if logos is None else {"logos": logos}))


def test_configuration_defaults(tmp_path):
    config = host_config(tmp_path, [RULE], logos=LOGOS)
    assert (config.logos.path, config.logos.timeout_seconds) == ("/mcp", 120.0)
    assert config.approver("modulo/alice") and not config.approver("review/bob")
