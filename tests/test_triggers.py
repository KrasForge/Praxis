"""Events, schedules and webhooks that start workflows (PRAXIS-304)."""

import asyncio
import base64
from datetime import datetime, timedelta, timezone
import hashlib
import hmac
import json
import time

import pytest

from praxis.host.app import build_host
from praxis.host.auth import token_digest
from praxis.host.config import HostConfigError, parse_host_config
from praxis.kernel import ed25519
from praxis.workflows.cron import Schedule, ScheduleError
from test_host_effects import MODULO, REVIEW, call
from test_host_signed_decisions import OTHER, SEED, spki
from test_host_v2 import settle

CAPTURE = "modulo.capture.created"
FLOW = """workflow_api = "v1"
name = "echo"
version = "1.0.0"
[inputs.text]
type = "string"
[[nodes]]
id = "a"
objective = "Write the text"
inputs = ["text"]
argv = ["/usr/bin/python3", "-c", "import json, sys; open('out', 'w').write(json.load(sys.stdin)['text'])"]
contract = { required_outputs = ["out"] }
"""


def config(tmp_path, limits=None, roles=("submit", "read"), **extra):
    return parse_host_config({
        "data_dir": str(tmp_path / "data"), "executors": ["local"],
        "clients": [{"id": "modulo", "token_sha256": token_digest(MODULO), "delegate": True, "roles": list(roles)},
                    {"id": "review", "token_sha256": token_digest(REVIEW), "delegate": True, "roles": ["submit", "read"]}],
        "event_signers": [{"id": "outbox", "client": "modulo", "public_key": spki(SEED), "types": [CAPTURE, "modulo.gate.resolved"]}],
        "triggers": limits or {}, **extra,
    })


def signed(event_id="e1", *, seed=SEED, **change):
    event = {"format": "praxis.event.v1", "event_id": event_id, "type": CAPTURE, "owner": "alice",
             "occurred_at": "2026-12-01T00:00:00Z", "cause": None, "data": {"kind": "note", "text": "hi"}, **change}
    statement = json.dumps(event, sort_keys=True)
    key_id = hashlib.sha256(ed25519.SPKI_PREFIX + ed25519.public_key(seed)).hexdigest()
    return {"envelope": {"formatVersion": 1, "algorithm": "Ed25519", "keyId": key_id, "statement": statement,
                         "signature": base64.b64encode(ed25519.sign(seed, statement.encode())).decode()}}


async def install(host, user="alice", text=FLOW, token=MODULO):
    status, found = await call(host.app, "POST", "/v1/workflows", token, {"source": text}, user=user)
    assert status in (200, 201), found
    return {k: found[k] for k in ("name", "version", "digest")}


async def trigger(host, *, user="alice", expect=201, **change):
    body = {"name": "t", "kind": "event", "event": {"type": CAPTURE}, "workflow": await install(host, user),
            "inputs": {"text": {"event": "data.text"}}, **change}
    status, found = await call(host.app, "POST", "/v1/triggers", MODULO, {k: v for k, v in body.items() if v is not None}, user=user)
    assert status == expect, found
    return found


def cron(schedule="0 3 * * *", zone="Europe/Berlin", missed="once"):
    return {"kind": "cron", "event": None, "cron": {"schedule": schedule, "time_zone": zone, "missed": missed},
            "inputs": {"text": {"event": "data.scheduled_at"}}}


def runs(host):
    return [e.payload["graph_id"] for e in host.kernel.events if e.type == "graph.admitted"]


async def finish(host):
    await settle(host, set(host.kernel.processes))
    host.close()


def test_a_signed_event_starts_the_matching_triggers_once(tmp_path):
    async def go():
        host = build_host(config(tmp_path))
        mine = await trigger(host, filter=[{"field": "data.kind", "equals": "note"}])
        await trigger(host, name="other", filter=[{"field": "data.kind", "equals": "photo"}])
        await trigger(host, user="bob")
        status, first = await call(host.app, "POST", "/v1/events", MODULO, signed())
        assert (status, first["duplicate"], [r["trigger_id"] for r in first["runs"]]) == (202, False, [mine["id"]])
        status, again = await call(host.app, "POST", "/v1/events", MODULO, signed())
        assert (status, again["duplicate"], again["runs"]) == (200, True, first["runs"]) and len(runs(host)) == 1
        status, conflict = await call(host.app, "POST", "/v1/events", MODULO, signed(data={"kind": "note", "text": "other"}))
        assert (status, conflict["error"]["code"]) == (409, "event_conflict")
        graph_id = first["runs"][0]["graph_id"]
        await settle(host, set(host.kernel.processes))
        assert (tmp_path / "data/canonical" / graph_id / "a/current/out").read_text() == "hi"
        view = (await call(host.app, "GET", f"/v1/triggers/{mine['id']}", MODULO, user="alice"))[1]
        assert [(r["event_id"], r["graph_id"], r["refused"]) for r in view["runs"]] == [("e1", graph_id, None)]
        assert (await call(host.app, "GET", f"/v1/triggers/{mine['id']}", MODULO, user="bob"))[0] == 404
        listed = (await call(host.app, "GET", "/v1/triggers", MODULO, user="alice"))[1]
        assert [t["name"] for t in listed["triggers"]] == ["t", "other"]
        assert [(r["code"], r["count"], r["last_event_id"]) for r in listed["refusals"]] == [("event_conflict", 1, "e1")]
        assert (await call(host.app, "DELETE", "/v1/workflows/echo/1.0.0", MODULO, user="alice"))[1]["error"]["code"] == "workflow_in_use"
        assert (await call(host.app, "POST", f"/v1/triggers/{mine['id']}/enabled", MODULO, {"enabled": False}, user="alice"))[1]["enabled"] is False
        assert (await call(host.app, "POST", "/v1/events", MODULO, signed("e2")))[1]["runs"] == []
        assert (await call(host.app, "DELETE", f"/v1/triggers/{mine['id']}", MODULO, user="alice"))[0] == 200
        await finish(host)
    asyncio.run(go())


@pytest.mark.parametrize("body,token,user,code,scope", [
    (signed(seed=OTHER), MODULO, None, "event_signer_unknown", "modulo"),
    ({"envelope": {**signed()["envelope"], "statement": signed()["envelope"]["statement"].replace("alice", "carol")}}, MODULO, None, "event_signature_invalid", "modulo"),
    (signed(), REVIEW, None, "event_signer_unknown", "review"),
    (signed(owner="x/y"), MODULO, None, "event_owner_not_allowed", "modulo"),
    (signed(), MODULO, "bob", "event_owner_not_allowed", "modulo"),
    (signed(type="modulo.other.thing"), MODULO, None, "unknown_event_type", "modulo/alice"),
    (signed(extra=1), MODULO, None, "invalid_event", "modulo"),
    (signed(cause="nowhere"), MODULO, None, "event_cause_unknown", "modulo/alice"),
])
def test_a_wrong_event_starts_nothing_and_is_recorded(tmp_path, body, token, user, code, scope):
    async def go():
        host = build_host(config(tmp_path))
        await trigger(host)
        status, refused = await call(host.app, "POST", "/v1/events", token, body, user=user)
        assert status in (403, 422) and refused["error"]["code"] == code
        assert runs(host) == [] and [r["code"] for r in host.control.triggers._refusals(scope)] == [code]
        host.close()
    asyncio.run(go())


class Crash(BaseException):
    pass


class Dying:
    """The connection of the store. It dies before the nth statement, or before the commit."""

    def __init__(self, real, steps):
        self.real, self.left = real, steps

    def step(self):
        self.left -= 1
        if self.left < 0:
            raise Crash

    def execute(self, *args):
        self.step()
        return self.real.execute(*args)

    def __enter__(self):
        self.real.__enter__()
        return self

    def __exit__(self, kind, *rest):
        if kind is None:
            try:
                self.step()
            except Crash as crash:
                self.real.rollback()
                raise crash
        return self.real.__exit__(kind, *rest)

    def __getattr__(self, name):
        return getattr(self.real, name)


def test_a_host_killed_at_any_step_runs_an_event_exactly_once(tmp_path):
    async def go():
        host = build_host(config(tmp_path, {"runs_per_minute": 1000}))
        await trigger(host)
        steps, committed_before_crash = 0, 0
        while True:
            event = signed(f"e{steps}")
            real, dying = host.store.connection, Dying(host.store.connection, steps)
            host.store.connection = dying
            before = len(runs(host))
            crashed = False
            try:
                await host.control.triggers.receive("modulo", None, event["envelope"])
            except Crash:
                crashed = True
            dying.left = 10**9  # work that already runs is not what dies here
            for task in list(host.kernel.tasks.values()):
                await asyncio.gather(task, return_exceptions=True)
            host.store.connection = real
            host.close()
            host = build_host(config(tmp_path, {"runs_per_minute": 1000}))
            on_disk = len(runs(host)) - before
            assert on_disk in (0, 1)
            committed_before_crash += crashed and on_disk == 1
            await host.control.graphs.recover()
            result = await host.control.triggers.receive("modulo", None, event["envelope"])
            assert result["duplicate"] is (on_disk == 1) and len(result["runs"]) == 1 and len(runs(host)) == before + 1
            await settle(host, set(host.kernel.processes))
            assert host.kernel.processes[host.control.graphs.owner_of(result["runs"][0]["graph_id"])].state.value == "completed"
            if not crashed:
                break
            steps += 1 if steps < 40 else 7
        assert steps > 20 and committed_before_crash > 0
        host.close()
    asyncio.run(go())


def test_a_run_never_has_more_authority_than_its_trigger_and_the_trigger_than_its_owner(tmp_path):
    async def go():
        wide = FLOW.replace("1.0.0", "2.0.0") + 'authority = { fs_stage_write = ["."], net_egress_fqdns = ["a.example.org"] }\n'
        ceiling = {"fs_stage_write": ["."], "net_egress_fqdns": ["*.example.org"]}
        host = build_host(config(tmp_path, authority=ceiling))
        ref = await install(host, text=wide)
        assert (await trigger(host, workflow=ref, expect=422))["error"] == {
            "code": "authority_escalation", "details": {"path": "nodes.a.authority.net_egress_fqdns"}}
        assert (await trigger(host, workflow=ref, expect=422, authority={"net_egress_fqdns": ["other.org"]}))["error"]["code"] == "authority_escalation"
        made = await trigger(host, workflow=ref, authority=ceiling)
        host.close()
        host = build_host(config(tmp_path))  # the ceiling came down after the trigger was made
        result = (await call(host.app, "POST", "/v1/events", MODULO, signed()))[1]
        assert result["runs"] == [{"trigger_id": made["id"], "graph_id": None, "refused": "authority_escalation"}]
        assert host.kernel.processes == {}
        host.close()
        host = build_host(config(tmp_path, roles=("read",), authority=ceiling))  # the owner may not submit any more
        assert host.control.triggers._start(host.control.triggers._of("modulo/alice")[0], {})["refused"] == "owner_not_authorized"
        host.close()
    asyncio.run(go())


@pytest.mark.parametrize("change,code,path", [
    ({"extra": 1}, "unknown_field", "extra"),
    ({"event": {"type": "no.signer"}}, "unknown_event_type", "event.type"),
    ({"cron": {}}, "invalid_trigger", "cron"),
    ({"inputs": {}}, "missing_input", "inputs.text"),
    ({"inputs": {"text": {"value": 1}}}, "invalid_input", "inputs.text"),
    ({"inputs": {"text": {"event": "data..x"}}}, "invalid_trigger", "inputs.text"),
    ({"filter": [{"field": "type"}]}, "missing_field", "filter[0].equals"),
    ({**cron("61 * * * *")}, "invalid_schedule", "cron"),
    ({**cron("0 0 30 2 *")}, "schedule_never_runs", "cron"),
    ({**cron(zone="Mars/Base")}, "unknown_time_zone", "cron"),
])
def test_a_wrong_trigger_is_refused_with_the_field(tmp_path, change, code, path):
    async def go():
        host = build_host(config(tmp_path))
        assert (await trigger(host, expect=422, **change))["error"] == {"code": code, "details": {"path": path}}
        assert host.control.triggers._of("modulo/alice") == []
        host.close()
    asyncio.run(go())


def test_a_chain_of_runs_ends_at_the_fixed_depth(tmp_path):
    async def go():
        host = build_host(config(tmp_path, {"max_depth": 3}))
        await trigger(host)
        cause, depth = None, 0
        while True:
            status, result = await call(host.app, "POST", "/v1/events", MODULO, signed(f"e{depth}", cause=cause))
            if status != 202:
                break
            cause, depth = result["runs"][0]["graph_id"], depth + 1
        assert (depth, result["error"]["code"]) == (3, "trigger_chain_too_deep")
        await finish(host)
    asyncio.run(go())


def test_a_flood_of_one_owner_leaves_the_others_alone(tmp_path):
    async def go():
        host = build_host(config(tmp_path, {"runs_per_minute": 2}))
        await trigger(host)
        await trigger(host, user="bob")
        answers = [(await call(host.app, "POST", "/v1/events", MODULO, signed(f"e{i}")))[0] for i in range(4)]
        assert answers == [202, 202, 429, 429]
        assert (await call(host.app, "POST", "/v1/events", MODULO, signed("b", owner="bob")))[0] == 202
        host.control.triggers.clock = lambda: time.time() + 61
        assert (await call(host.app, "POST", "/v1/events", MODULO, signed("e2")))[0] == 202  # refused is not seen: sent again, it runs
        host.control.triggers.config = lambda: config(tmp_path, {"max_active": 1})
        slow = FLOW.replace("1.0.0", "3.0.0").replace("import json", "import time; time.sleep(5); import json")
        await trigger(host, name="slow", workflow=await install(host, text=slow))
        await settle(host, set(host.kernel.processes))
        assert (await call(host.app, "POST", "/v1/events", MODULO, signed("s1")))[0] == 202
        status, busy = await call(host.app, "POST", "/v1/events", MODULO, signed("s2"))
        assert (status, busy["error"]["code"]) == (429, "too_many_active_runs")
        for pid in list(host.kernel.processes):
            await host.kernel.cancel(pid)
        await finish(host)
    asyncio.run(go())


async def hook(host, trigger_id, raw=b"{}", **headers):
    sent = []

    async def receive():
        return {"type": "http.request", "body": raw}

    async def send(message):
        sent.append(message)
    pairs = [(k.replace("_", "-").encode(), v.encode()) for k, v in headers.items()]
    await host.app({"type": "http", "method": "POST", "path": f"/v1/hooks/{trigger_id}", "headers": pairs}, receive, send)
    return sent[0]["status"], json.loads(sent[1]["body"])


@pytest.mark.parametrize("auth", ["secret", "signature"])
def test_a_webhook_needs_its_secret_or_signature(tmp_path, auth):
    async def go():
        host = build_host(config(tmp_path))
        made = await trigger(host, kind="webhook", event=None, webhook={"auth": auth})
        raw = json.dumps({"text": "from outside"}).encode()

        def proof(key, body=raw):
            mac = "sha256=" + hmac.new(key.encode(), body, hashlib.sha256).hexdigest()
            return {"x_praxis_hook_secret": key} if auth == "secret" else {"x_hub_signature_256": mac}
        right = proof(made["hook"]["value"])
        assert (await hook(host, made["id"], raw))[0] == (await hook(host, made["id"], raw, **proof("0" * 64)))[0] == 404
        assert await hook(host, "nope", raw, **right) == await hook(host, made["id"], raw)
        assert runs(host) == []
        status, answer = await hook(host, made["id"], raw, x_event_id="d1", **right)
        assert (status, answer) == (202, {"event_id": "d1", "duplicate": False})
        assert (await hook(host, made["id"], raw, x_event_id="d1", **right))[0] == 200 and len(runs(host)) == 1
        if auth == "signature":
            assert (await hook(host, made["id"], raw + b" ", **right))[0] == 404
        assert (await hook(host, made["id"], b"x" * 300_000, **right))[0] == 413
        view = (await call(host.app, "GET", f"/v1/triggers/{made['id']}", MODULO, user="alice"))[1]
        assert made["hook"]["value"] not in json.dumps(view) and view["refusals"][0]["code"] == "hook_secret_invalid" and view["refusals"][0]["count"] >= 2
        await call(host.app, "POST", f"/v1/triggers/{made['id']}/enabled", MODULO, {"enabled": False}, user="alice")
        assert (await hook(host, made["id"], raw, **right))[0] == 404
        await finish(host)
    asyncio.run(go())


def at(*parts):
    return datetime(*parts, tzinfo=timezone.utc)


@pytest.mark.parametrize("schedule,start,expected", [
    # Berlin leaves out 02:00 to 03:00 on 29 March 2026: 02:30 runs at 03:30.
    ("30 2 * * *", at(2026, 3, 28, 12), [at(2026, 3, 29, 1, 30), at(2026, 3, 30, 0, 30)]),
    # It has 02:00 to 03:00 twice on 25 October 2026: 02:30 runs the first time only.
    ("30 2 * * *", at(2026, 10, 24, 12), [at(2026, 10, 25, 0, 30), at(2026, 10, 26, 1, 30)]),
    # Every hour stays every hour on both days.
    ("0 * * * *", at(2026, 3, 29, 0, 30), [at(2026, 3, 29, 1), at(2026, 3, 29, 2)]),
    ("0 * * * *", at(2026, 10, 24, 23, 30), [at(2026, 10, 25, 0), at(2026, 10, 25, 1), at(2026, 10, 25, 2)]),
    ("0 9 29 2 *", at(2026, 1, 1), [at(2028, 2, 29, 8)]),
    ("0 9 1 * 1", at(2026, 6, 1, 12), [at(2026, 6, 8, 7), at(2026, 6, 15, 7), at(2026, 6, 22, 7), at(2026, 6, 29, 7), at(2026, 7, 1, 7)]),
    ("*/20 8-9 * * 7", at(2026, 6, 6), [at(2026, 6, 7, 6), at(2026, 6, 7, 6, 20)]),
])
def test_schedules_follow_the_clock_of_their_zone(schedule, start, expected):
    found, parsed = [], Schedule.parse(schedule, "Europe/Berlin")
    for _ in expected:
        start = parsed.after(start)
        found.append(start)
    assert found == expected


@pytest.mark.parametrize("schedule", ["* * * *", "a * * * *", "5-1 * * * *", "*/0 * * * *", "* 24 * * *", "* * 0 * *", "², * * * *", "-1 * * * *"])
def test_a_wrong_schedule_is_refused(schedule):
    with pytest.raises(ScheduleError):
        Schedule.parse(schedule, "UTC")


@pytest.mark.parametrize("missed,late,expected", [
    ("once", timedelta(days=3, hours=1), 1), ("all", timedelta(days=3, hours=1), 4), ("skip", timedelta(days=3, hours=1), 0),
    ("skip", timedelta(seconds=20), 1), ("all", timedelta(days=60), 7),
])
def test_what_an_outage_missed_follows_the_rule(tmp_path, missed, late, expected):
    async def go():
        host = build_host(config(tmp_path))
        made = at(2026, 6, 1, 12)
        host.control.triggers.clock = made.timestamp
        found = await trigger(host, **cron(missed=missed))
        assert found["next_due"] == "2026-06-02T01:00:00+00:00"  # 03:00 in Berlin
        host.close()
        host = build_host(config(tmp_path))
        service = host.control.triggers
        now = at(2026, 6, 2, 1) + late
        service.clock = now.timestamp
        await service.tick()
        await service.tick()
        assert len(runs(host)) == expected
        assert datetime.fromisoformat(service.listing("modulo/alice")["triggers"][0]["next_due"]) > now
        await finish(host)
    asyncio.run(go())


def test_the_scheduler_runs_with_the_host_and_starts_an_instant_once(tmp_path):
    async def go():
        host = build_host(config(tmp_path))
        service = host.control.triggers
        base = at(2026, 6, 1, 12, 0).timestamp() + 59
        begin = time.monotonic()
        service.clock = lambda: base + time.monotonic() - begin
        inbox = asyncio.Queue()
        outbox = asyncio.Queue()
        server = asyncio.create_task(host.app({"type": "lifespan"}, inbox.get, outbox.put))
        await inbox.put({"type": "lifespan.startup"})
        await outbox.get()
        made = await trigger(host, **cron("* * * * *", "UTC"))  # made while the scheduler sleeps
        for _ in range(500):
            if runs(host):
                break
            await asyncio.sleep(0.01)
        assert len(runs(host)) == 1
        with host.store._transaction() as conn:  # as if the host had died before it noted the next time
            conn.execute("UPDATE triggers SET next_due=? WHERE id=?", (at(2026, 6, 1, 12, 1).timestamp(), made["id"]))
        await service.tick()
        assert len(runs(host)) == 1
        await inbox.put({"type": "lifespan.shutdown"})
        await outbox.get()
        await server
        await finish(host)
    asyncio.run(go())


@pytest.mark.parametrize("extra,field", [
    ({"triggers": {"max_depth": 0}}, "triggers.max_depth"), ({"triggers": {"x": 1}}, "triggers"),
    ({"event_signers": [{"id": "a", "client": "modulo", "public_key": spki(SEED)}]}, "event_signers[0].types"),
    ({"event_signers": [{"id": "a", "client": "modulo", "public_key": "x", "types": ["a.b"]}]}, "event_signers[0]"),
])
def test_the_configuration_is_closed(tmp_path, extra, field):
    with pytest.raises(HostConfigError) as caught:
        config(tmp_path, **({"limits": extra["triggers"]} if "triggers" in extra else {})) if "triggers" in extra else parse_host_config({
            "data_dir": str(tmp_path), "clients": [{"id": "modulo", "token_sha256": "0" * 64, "roles": ["submit"]}], **extra})
    assert caught.value.field == field
