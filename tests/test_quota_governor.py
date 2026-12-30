"""Subscription pools: policy, readings, waterfall, custody (SAB-QUOTA-01 and SAB-QUOTA-03)."""

import asyncio
import json
from pathlib import Path
import tomllib

import pytest

from praxis.quota import CustodyEgressDenied, Grant, Parked, PolicyError, QuotaGovernor, QuotaUnavailable, RouterPolicy
from praxis.quota.ledger import WINDOW_S, QuotaLedger
from praxis.quota.probes import ProbeError, agy_usage, claude_usage, limit_reached, reset_in
from praxis.quota.status import check_status

EXAMPLE = Path(__file__).parents[1] / "examples" / "praxis-subscription-router.toml"
NOW = 1798618200.0  # 2026-12-30 08:10 UTC


def policy(**governor):
    data = tomllib.loads(EXAMPLE.read_text())
    data["governor"].update(governor)
    return RouterPolicy.parse(data)


def iso(at):
    from datetime import datetime, timezone
    return datetime.fromtimestamp(at, timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def agy(gemini=100, partner=100, gemini_week=100, partner_week=100, reset=NOW + 3600):
    def bucket(name, window, left):
        return {"id": f"{name}-{window}", "window": window, "remaining_fraction": left / 100, "reset_time": iso(reset)}
    return json.dumps({"status": "SUCCESS", "command": {"data": {"groups": [
        {"name": "Gemini Models", "buckets": [bucket("gemini", "weekly", gemini_week), bucket("gemini", "5h", gemini)]},
        {"name": "Claude and GPT models", "buckets": [bucket("3p", "weekly", partner_week), bucket("3p", "5h", partner)]}]}}})


def claude(session=0, week=0):
    return json.dumps({"result": "You are using your subscription\n\n"
                       f"Current session: {session}% used · 13m of 5h · resets Dec 30, 11am (Europe/Berlin)\n"
                       f"Current week (all models): {week}% used · day 7 of 7 · resets Dec 30, 2pm (Europe/Berlin)\n"
                       "Current week (Fable): 40% used · resets Dec 30, 2pm (Europe/Berlin)"})


class Pools:
    """Stands in for the vendors' programs."""

    def __init__(self, claude_raw=None, agy_raw=None, local=False, **governor):
        self.now, self.raw, self.asked = NOW, {"claude_cli": claude_raw or claude(), "agy_cli": agy_raw or agy()}, []
        self.ledger = QuotaLedger(clock=lambda: self.now)
        self.governor = QuotaGovernor(policy(**governor), self.ledger, self.probe, local_ready=lambda pool: local, clock=lambda: self.now)

    async def probe(self, pool):
        self.asked.append(pool.id)
        raw = self.raw[pool.adapter]
        if isinstance(raw, Exception):
            raise raw
        return raw

    def route(self, *args, **kwargs):
        return asyncio.run(self.governor.route(*args, **kwargs))


def test_the_readings_of_both_programs():
    left = agy_usage(agy(84, 96, 70, 50))
    assert (left["gemini"].remaining_5h, left["gemini"].remaining_weekly) == (84, 70)
    assert left["gemini"].reset_5h == NOW + 3600 and left["3p"].remaining == 50
    session = claude_usage(claude(28, 25), NOW)
    assert (session.remaining_5h, session.remaining_weekly, session.remaining) == (72, 75, 72)
    assert session.reset_5h == NOW + 1 * 3600 + 50 * 60  # 11:00 in Berlin is 10:00 UTC
    for broken in ("", "{}", "[]", '{"command": {"data": {"groups": []}}}', agy(140)):
        with pytest.raises(ProbeError):
            agy_usage(broken)
    with pytest.raises(ProbeError):
        claude_usage('{"result": "You are not logged in"}', NOW)


@pytest.mark.parametrize("text, seconds", [
    ("You've hit your session limit · resets 11am (Europe/Berlin)", 110 * 60),
    ("You've hit your limit · resets 9:30am (Europe/Berlin)", 20 * 60),
    ("resets 9am (Europe/Berlin)", 86400 - 10 * 60),  # already past today
    ("limit reached|1798621800", 3600),
    ("RESOURCE_EXHAUSTED: resets in 2h14m", 2 * 3600 + 14 * 60),
    ("resets Jan 2, 9am (UTC)", 3 * 86400 + 50 * 60),
])
def test_the_reset_a_limit_names(text, seconds):
    assert reset_in(text, NOW) == NOW + seconds


def test_only_a_limit_is_a_limit():
    assert limit_reached("You've hit your weekly limit · resets 9am") and limit_reached("MODEL_QUOTA_EXHAUSTED")
    assert not limit_reached("API Error: 401 OAuth access token is invalid.") and reset_in("no time here", NOW) is None


def test_the_floor_protects_the_operator_and_work_spills_over():  # SAB-QUOTA-03
    pools = Pools(claude(81), agy(84))
    grant = pools.route("swe_plan_spec", "internal_eng")
    assert isinstance(grant, Grant) and (grant.pool.id, grant.tier, grant.spillover) == ("ultra_gemini", "deep", True)
    assert grant.model == "gemini-4-neon-high"
    assert Pools(claude(80), agy(84)).route("swe_plan_spec", "internal_eng").pool.id == "ultra_gemini"  # at the floor counts
    assert Pools(claude(10), agy(84)).route("swe_plan_spec", "internal_eng").pool.id == "claude_max"


def test_a_pool_below_the_soft_threshold_yields_to_a_fuller_sibling():
    assert Pools(claude(75), agy(84)).route("swe_plan_spec", "internal_eng").pool.id == "ultra_gemini"
    grant = Pools(claude(75), agy(26, 27)).route("swe_plan_spec", "internal_eng")
    assert (grant.pool.id, grant.spillover) == ("claude_max", False)  # nobody is fuller: first choice stays


def test_the_weekly_window_counts_too():
    assert Pools(claude(0, 81), agy(84)).route("swe_plan_spec", "internal_eng").pool.id == "ultra_gemini"


@pytest.mark.parametrize("enclave", ["personal_vault", "engagement_airgap", "pdk_nda_airgap", None, "unheard_of"])
def test_a_red_enclave_reaches_no_cloud_pool(enclave):  # SAB-QUOTA-01
    for pool in ("claude_max", "ultra_gemini", "ultra_partner"):
        pools = Pools(local=True)
        with pytest.raises(CustodyEgressDenied, match="CUSTODY_EGRESS_DENIED"):
            pools.route("swe_implement", enclave, pool=pool)
        assert pools.asked == []
    pools = Pools(local=True)
    if enclave in (None, "unheard_of"):
        with pytest.raises(CustodyEgressDenied):
            pools.route("swe_implement", enclave)
    else:
        assert pools.route("swe_implement", enclave).pool.id == "local_llama"
        assert pools.route("swe_implement", enclave, override="floor").pool.id == "local_llama"
        with pytest.raises(QuotaUnavailable, match="local_pool_unavailable"):
            Pools(local=False).route("swe_implement", enclave)
    assert pools.asked == []


def test_the_policy_can_name_an_enclave_for_work_without_one():
    assert Pools(default_enclave="internal_eng").route("swe_implement", None).pool.id == "ultra_gemini"


def test_all_pools_at_the_floor_park_until_the_first_reset():
    pools = Pools(claude(85), agy(20, 5, reset=NOW + 900))
    parked = pools.route("swe_plan_spec", "internal_eng")
    assert parked == Parked(NOW + 900 + 30, "ultra_gemini", "5h")
    assert pools.route("swe_plan_spec", "internal_eng", override="floor").pool.id == "claude_max"
    with pytest.raises(QuotaUnavailable, match="local_pool_unavailable"):
        pools.route("swe_plan_spec", "internal_eng", override="local")
    with pytest.raises(QuotaUnavailable, match="quota_exhausted"):
        Pools(claude(85), agy(20, 5), park_on_all_pools_at_floor=False).route("swe_plan_spec", "internal_eng")
    pools.now, pools.raw["agy_cli"] = NOW + 930, agy(100, 100, reset=NOW + 18000)
    assert pools.route("swe_plan_spec", "internal_eng").pool.id == "ultra_gemini"


def test_both_windows_at_the_floor_wait_for_the_later_reset():
    raw = json.loads(agy(10, 0, 15, 0))
    raw["command"]["data"]["groups"][0]["buckets"][0]["reset_time"] = iso(NOW + 90000)
    parked = Pools(agy_raw=json.dumps(raw)).route("swe_implement", "internal_eng", pool="ultra_gemini")
    assert parked == Parked(NOW + 90030, "ultra_gemini", "weekly")


def test_a_refused_turn_outranks_a_percentage_and_survives_a_restart(tmp_path):
    pools = Pools()
    pools.ledger = pools.governor.ledger = QuotaLedger(tmp_path / "quota.db", lambda: pools.now)
    assert pools.route("swe_implement", "internal_eng").pool.id == "ultra_gemini"
    gemini = pools.governor.policy.pools["ultra_gemini"]
    assert pools.governor.exhausted(gemini, "QUOTA_EXHAUSTED") == NOW + 3600  # the reading knew the reset
    assert pools.route("swe_implement", "internal_eng").pool.id == "claude_max"
    pools.governor.ledger = QuotaLedger(tmp_path / "quota.db", lambda: pools.now)
    assert pools.route("swe_implement", "internal_eng").pool.id == "claude_max"
    pools.now += 3601
    pools.raw["agy_cli"] = agy()
    assert pools.route("swe_implement", "internal_eng").pool.id == "ultra_gemini"


def test_no_reading_no_cloud_turn():
    pools = Pools(OSError("gone"), agy())
    assert pools.route("swe_plan_spec", "internal_eng").pool.id == "ultra_gemini"
    pools = Pools(OSError("gone"), "not json")
    with pytest.raises(QuotaUnavailable, match="quota_probe_failed"):
        pools.route("swe_plan_spec", "internal_eng")
    with pytest.raises(QuotaUnavailable, match="no_waterfall"):
        pools.route("unheard_of", "internal_eng")
    with pytest.raises(QuotaUnavailable, match="unknown_pool"):
        pools.route("swe_implement", "internal_eng", pool="unheard_of")


def test_a_reading_is_reused_for_a_minute_and_one_answer_covers_both_agy_pools():
    pools = Pools()
    pools.route("swe_implement", "internal_eng", pool="ultra_gemini")
    pools.route("swe_implement", "internal_eng", pool="ultra_partner")
    assert pools.asked == ["ultra_gemini"]
    pools.now += 61
    pools.route("swe_implement", "internal_eng", pool="ultra_partner")
    assert len(pools.asked) == 2


def test_the_ledger_estimates_when_claude_gives_no_figure():
    pools = Pools('{"result": "usage is not available"}')
    for _ in range(50):
        pools.ledger.record("claude_max", "claude-opus-5-5", turns=1)
    left = asyncio.run(pools.governor.headroom(pools.governor.policy.pools["claude_max"]))
    assert left.source == "estimate" and left.remaining_5h == pytest.approx(100 - 100 * 175 / 220)
    assert left.reset_5h == NOW + WINDOW_S
    pools.governor.exhausted(pools.governor.policy.pools["claude_max"], "resets in 1h")
    pools.now += 3601  # the vendor's reset starts a new window, although five hours are not over
    left = pools.ledger.estimate("claude_max", 220)
    assert left.remaining_5h == 100 and left.remaining_weekly < 100
    pools.ledger.record("claude_max", "sonnet", turns=10)
    assert pools.ledger.estimate("claude_max", 220).remaining_5h == pytest.approx(100 - 1000 / 197.5)  # learned: (220 + 175) / 2


def test_opus_gets_only_its_share_of_the_week():
    pools = Pools(claude(0, 70), agy(84))
    pools.ledger.record("claude_max", "opus", turns=10)
    assert pools.route("basanos_p4_lane_a", "internal_eng").pool.id == "ultra_partner"
    assert pools.route("swe_repair_compile", "internal_eng", pool="claude_max").model == "sonnet"


def test_the_status_is_numbers_and_names():
    pools = Pools(claude(28), agy(89, 0), local=True)
    status = check_status(json.loads(json.dumps(asyncio.run(pools.governor.status()))))
    by_id = {pool["id"]: pool for pool in status["pools"]}
    assert by_id["claude_max"]["remaining_5h_pct"] == 72 and by_id["ultra_partner"]["state"] == "exhausted"
    assert by_id["local_llama"] == {"id": "local_llama", "label": "Local Llama (Air-Gap)", "cloud": False, "state": "ready"}
    for change in ({"prompt": "text"}, {"state": "fine"}, {"remaining_5h_pct": 101}, {"id": "../x"}, {"label": ""}):
        with pytest.raises(ValueError, match="invalid_quota_status"):
            check_status({**status, "pools": [{**status["pools"][0], **change}]})
    with pytest.raises(ValueError):
        check_status({**status, "note": "text"})


@pytest.mark.parametrize("where, value", [
    (("governor", "billing_mode"), "metered"), (("governor", "allowed_cloud_enclaves"), ["internal_eng", "personal_vault"]),
    (("governor", "surprise"), 1), (("governor", "soft_spillover_threshold_pct"), 10), (("governor", "default_enclave"), "x"),
    (("pools", "claude_max", "api_key"), "k"), (("pools", "claude_max", "binary"), "claude"),
    (("pools", "ultra_gemini", "usage_group_key"), "other"), (("pools", "ultra_gemini", "usage_probe_cmd"), ["sh", "-c", "x"]),
    (("waterfalls", "swe_implement"), ["claude_max:huge"]), (("waterfalls", "swe_implement"), []),
    (("waterfalls", "red_airgap_any"), ["claude_max:fast"]),
])
def test_a_wrong_policy_is_refused(where, value):
    data = tomllib.loads(EXAMPLE.read_text())
    table = data
    for key in where[:-1]:
        table = table[key]
    table[where[-1]] = value
    with pytest.raises(PolicyError):
        RouterPolicy.parse(data)


def test_the_group_names_of_the_specification_work():
    data = tomllib.loads(EXAMPLE.read_text())
    data["pools"]["ultra_gemini"].update(usage_group_key="gemini_frontier", usage_probe_cmd=["agy", "usage", "--json"])
    data["pools"]["ultra_partner"]["usage_group_key"] = "partner_models"
    pools = RouterPolicy.parse(data).pools
    assert (pools["ultra_gemini"].usage_group, pools["ultra_partner"].usage_group) == ("gemini", "3p")
