"""PRAXIS-INV-03: the meet of two grants is a semilattice, and a child never holds more than its parent."""

import random

import pytest

from praxis.kernel.grants import AuthorityGrant, GrantError, mcp_covers, path_covers
from praxis.kernel.capabilities import Resource, scope_contains

PATHS = ["/", "/a", "/a/b", "/a/b/c", "/ab", "/z/y"]
STAGE = [".", "out", "out/x", "out/x/y", "outer", "doc"]
HOSTS = ["*.example.com", "api.example.com", "*.api.example.com", "v1.api.example.com", "example.com", "other.org"]
MCP = ["*", "notes", "notes/read", "notes/write", "mail/*", "mail/send"]
SECRETS = ["db", "db/main", "mail:key"]
SETS = {"fs_read": PATHS, "fs_stage_write": STAGE, "net_egress_fqdns": HOSTS, "mcp_scopes": MCP, "secret_handles": SECRETS}


def grant(rng):
    return AuthorityGrant(
        **{name: frozenset(rng.sample(pool, rng.randint(0, 3))) for name, pool in SETS.items()},
        **{name: rng.choice([None, 1, 5, 60, 1000]) for name in ("cpu_sec", "mem_mb")},
    )


def permits(held, name, item):
    """What a grant means, stated apart from how the meet is computed."""
    entries = getattr(held, name)
    if name in ("fs_read", "fs_stage_write"):
        return any(path_covers(e, item) for e in entries)
    if name == "net_egress_fqdns":
        return any(scope_contains(Resource.NETWORK, e, item) for e in entries)
    if name == "mcp_scopes":
        return any(mcp_covers(e, item) for e in entries)
    return item in entries


REQUESTS = {
    "fs_read": ["/a/b/c/d", "/a", "/ab/x", "/q"], "fs_stage_write": ["out/x/y/z", "out", "outer/k", "r"],
    "net_egress_fqdns": ["api.example.com", "v1.api.example.com", "example.com", "other.org", "evil.org"],
    "mcp_scopes": ["notes/read", "notes/other", "mail/send", "x/y"], "secret_handles": SECRETS,
}


def test_ten_thousand_generated_cases():
    rng = random.Random(20260)
    for _ in range(10_000):
        a, b, c = grant(rng), grant(rng), grant(rng)
        both = a & b
        assert both == b & a
        assert (a & b) & c == a & (b & c)
        assert a & a == a
        assert both <= a and both <= b
        assert (a <= b) == (both == a)
        name = rng.choice(list(REQUESTS))
        for item in REQUESTS[name]:
            assert permits(both, name, item) == (permits(a, name, item) and permits(b, name, item)), (a, b, name, item)
        try:
            child = a.delegate(b)
        except GrantError as exc:
            assert exc.code == "authority_escalation"
        else:
            assert child <= a


@pytest.mark.parametrize("field,wider", [
    ("fs_read", {"fs_read": ["/srv"]}), ("fs_stage_write", {"fs_stage_write": ["."]}),
    ("net_egress_fqdns", {"net_egress_fqdns": ["*.example.com"]}), ("mcp_scopes", {"mcp_scopes": ["*"]}),
    ("secret_handles", {"secret_handles": ["other"]}), ("cpu_sec", {"cpu_sec": 61}), ("mem_mb", {"mem_mb": 1025}),
])
def test_asking_for_more_is_refused_by_field(field, wider):
    parent = AuthorityGrant.from_dict({
        "fs_read": ["/srv/data"], "fs_stage_write": ["out/**"], "net_egress_fqdns": ["api.example.com"],
        "mcp_scopes": ["notes/read"], "secret_handles": ["db"], "cpu_sec": 60, "mem_mb": 1024,
    })
    with pytest.raises(GrantError) as caught:
        parent.delegate(AuthorityGrant.from_dict(wider))
    assert (caught.value.code, caught.value.field) == ("authority_escalation", field)


def test_an_unset_limit_inherits_the_parent():
    assert AuthorityGrant(cpu_sec=60).delegate(AuthorityGrant()).cpu_sec == 60


@pytest.mark.parametrize("raw", [
    {"fs_read": ["relative"]}, {"fs_read": ["/a/../b"]}, {"fs_read": ["/a/*"]}, {"fs_stage_write": ["/abs"]},
    {"fs_stage_write": ["../up"]}, {"mcp_scopes": ["a/b/c"]}, {"secret_handles": [""]}, {"cpu_sec": 0}, {"cpu_sec": True},
    {"mem_mb": "9"}, {"net_egress_fqdns": [3]}, {"more": 1}, [],
])
def test_malformed_grants_are_refused(raw):
    with pytest.raises(GrantError):
        AuthorityGrant.from_dict(raw)


def test_json_round_trip():
    held = AuthorityGrant.from_dict({"fs_read": ["/a", "/a/b"], "mcp_scopes": ["notes"], "cpu_sec": 3})
    assert held.fs_read == {"/a"} and held.mcp_scopes == {"notes/*"}
    assert AuthorityGrant.from_json(held.to_json()) == held
