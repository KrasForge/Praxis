"""Contract tests for host config, authentication/authorization, rate limits, and host effects."""

from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import pytest

from praxis.api.auth import Actor, SecurityHooks
from praxis.effects.artifact import ArtifactPublishAdapter
from praxis.effects.git import GitCommitAdapter
from praxis.effects.webhook import WebhookMessageAdapter
from praxis.executors.fake import FakeExecutor
from praxis.host.app import build_host
from praxis.host.auth import HostSecurity, new_token, token_digest
from praxis.host.config import (
    EffectAdapterConfig,
    EffectPolicyRule,
    HostConfigError,
    LimitsConfig,
    NoesisConfig,
    is_loopback,
    load_host_config,
    parse_host_config,
)
from praxis.host.effects import HostEffects, build_adapters
from praxis.host.limits import Limiter, TokenBuckets
from praxis.kernel.capabilities import Resource
from praxis.kernel.effect_service import EffectService
from praxis.kernel.effects import Effect, EffectAuthority, EffectKind, EffectStatus, file_write, message_send
from praxis.kernel.runtime import Kernel
from praxis.kernel.spec import ProcessSpec
from praxis.observability.redaction import RedactionPolicy
from praxis.storage.sqlite import SQLiteStore
from praxis.workspaces.local import LocalWorkspaces

DIGEST_A = "a" * 64
DIGEST_B = "b" * 64
DIGEST_C = "c" * 64
DIGEST_D = "d" * 64
DIGEST_E = "e" * 64


def base_config(tmp_path: Path, **overrides: Any) -> dict[str, Any]:
    data: dict[str, Any] = {
        "data_dir": str(tmp_path / "data"),
        "clients": [
            {
                "id": "modulo",
                "token_sha256": DIGEST_A,
                "roles": ["submit", "read", "control", "approve", "publish"],
                "delegate": True,
            }
        ],
    }
    data.update(overrides)
    return data


def test_is_loopback_and_effect_policy_rule_specificity_and_approvers() -> None:
    assert is_loopback("localhost") is True
    assert is_loopback("127.0.0.1") is True
    assert is_loopback("127.255.255.254") is True
    assert is_loopback("::1") is True
    assert is_loopback("LOCALHOST") is False
    assert is_loopback("0.0.0.0") is False
    assert is_loopback("::") is False
    assert is_loopback("10.0.0.1") is False
    assert is_loopback("") is False

    exact = EffectPolicyRule("file_write", "/srv/app/out.txt", "auto")
    long_prefix = EffectPolicyRule("file_write", "/srv/app/*", "human", approvers=("review/*", "ops/lead"))
    short_prefix = EffectPolicyRule("file_write", "/srv/*", "deny")
    catchall = EffectPolicyRule("file_write", "*", "deny")

    assert exact.matches("file_write", "/srv/app/out.txt") is True
    assert exact.matches("file_write", "/srv/app/other.txt") is False
    assert exact.matches("git_commit", "/srv/app/out.txt") is False
    assert long_prefix.matches("file_write", "/srv/app/out.txt") is True
    assert long_prefix.matches("file_write", "/srv/app/") is True
    assert long_prefix.matches("file_write", "/srv/other") is False
    assert catchall.matches("file_write", "anything") is True

    assert exact.specificity > long_prefix.specificity > short_prefix.specificity > catchall.specificity

    assert long_prefix.approver("review/alice") is True
    assert long_prefix.approver("ops/lead") is True
    assert long_prefix.approver("review/") is False
    assert long_prefix.approver("review") is False
    assert long_prefix.approver("review2/alice") is False
    assert long_prefix.approver("ops/other") is False


def test_config_boundaries_defaults_errors_and_load_host_config(tmp_path: Path) -> None:
    err = HostConfigError("server.port", "expected 1..65535")
    assert isinstance(err, ValueError)
    assert err.code == "invalid_host_config"
    assert err.field == "server.port"
    assert err.reason == "expected 1..65535"
    assert str(err) == "invalid_host_config: server.port: expected 1..65535"

    # Direct dataclass construction checks for public config types.
    assert LimitsConfig() == LimitsConfig(None, None, None, None, None, True)
    noesis_obj = NoesisConfig("https://noesis.example", token_env="TOK")
    assert noesis_obj.ingest_path == "/documents/ingest"
    assert noesis_obj.publication == "manual"
    adapter_obj = EffectAdapterConfig("git_commit", "git")
    assert adapter_obj.timeout_seconds == 30.0

    # Valid boundary extremes accepted.
    cfg = parse_host_config(
        {
            "data_dir": str(tmp_path / "data"),
            "executors": ["fake", "local"],
            "server": {"host": "::1", "port": 65535},
            "clients": [
                {
                    "id": "a" * 64,
                    "token_sha256": [DIGEST_A, DIGEST_B, DIGEST_C, DIGEST_D],
                    "roles": ["submit", "read"],
                }
            ],
            "noesis": {
                "base_url": "https://noesis.example/",
                "token_env": "NOESIS_TOKEN",
                "timeout_seconds": 300,
                "context_domains": ["docs", "ops"],
                "publication": "auto",
            },
            "limits": {
                "requests_per_minute": 1,
                "client_requests_per_minute": 1_000_000,
                "submit_per_minute": 1,
                "max_streams": 1_000_000,
                "request_timeout_seconds": 3600,
                "exempt_admin": False,
            },
            "retention": {
                "workspace_days": 0,
                "canonical_revisions": 36500,
                "canonical_roots": [str(tmp_path / "canon")],
                "interval_hours": 0.01,
            },
            "effect_policy": [
                {"kind": "file_write", "target": "*", "policy": "deny"},
                {"kind": "file_write", "target": "/srv/*", "policy": "auto", "expires_seconds": 31_536_000},
                {
                    "kind": "file_write",
                    "target": "/srv/exact",
                    "policy": "human",
                    "approvers": ["review/*"],
                    "expires_seconds": 1,
                    "separate_submitter": True,
                },
            ],
        }
    )
    assert cfg.server.port == 65535
    assert cfg.noesis is not None
    assert cfg.noesis.base_url == "https://noesis.example"
    assert cfg.noesis.context_domains == frozenset({"docs", "ops"})
    assert cfg.limits.exempt_admin is False
    assert cfg.retention.enabled is True
    assert cfg.effect_rule("file_write", "/srv/exact") is not None
    assert cfg.effect_rule("file_write", "/srv/exact").policy == "human"
    assert cfg.effect_rule("file_write", "/srv/other").policy == "auto"
    assert cfg.effect_rule("file_write", "/tmp/x").policy == "deny"
    assert cfg.effect_rule("git_commit", "repo") is None
    assert cfg.approver("review/alice") is True
    assert cfg.approver("other/alice") is False

    # Rejected boundary extremes and combinations.
    invalid_cases: list[tuple[dict[str, Any], str]] = [
        ({"server": {"port": 0}}, "server.port"),
        ({"server": {"port": 65536}}, "server.port"),
        ({"clients": [{"id": "a" * 65, "token_sha256": DIGEST_A, "roles": ["read"]}]}, "clients[0].id"),
        (
            {"clients": [{"id": "m", "token_sha256": [DIGEST_A, DIGEST_B, DIGEST_C, DIGEST_D, DIGEST_E], "roles": ["read"]}]},
            "clients[0].token_sha256",
        ),
        (
            {"clients": [{"id": "m", "token_sha256": [DIGEST_A, DIGEST_A], "roles": ["read"]}]},
            "clients[0].token_sha256",
        ),
        (
            {"clients": [{"id": "m", "token_sha256": "A" * 64, "roles": ["read"]}]},
            "clients[0].token_sha256",
        ),
        (
            {"noesis": {"base_url": "https://n.example", "token_env": "T", "token_file": "/t"}},
            "noesis.token_env",
        ),
        (
            {"noesis": {"base_url": "https://n.example", "token_env": "T", "timeout_seconds": 300.1}},
            "noesis.timeout_seconds",
        ),
        (
            {"noesis": {"base_url": "https://n.example", "token_env": "T", "context_domains": ["a/b"]}},
            "noesis.context_domains",
        ),
        ({"limits": {"requests_per_minute": 0}}, "limits.requests_per_minute"),
        ({"limits": {"requests_per_minute": 1_000_001}}, "limits.requests_per_minute"),
        ({"limits": {"max_streams": True}}, "limits.max_streams"),
        ({"limits": {"request_timeout_seconds": 3600.1}}, "limits.request_timeout_seconds"),
        ({"limits": {"exempt_admin": 0}}, "limits.exempt_admin"),
        ({"retention": {"workspace_days": -1}}, "retention.workspace_days"),
        ({"retention": {"canonical_revisions": 36501}}, "retention.canonical_revisions"),
        ({"retention": {"canonical_roots": ["/a"]}}, "retention.canonical_roots"),
        ({"retention": {"workspace_days": 1, "interval_hours": 0.009}}, "retention.interval_hours"),
        ({"retention": {"workspace_days": 1, "interval_hours": 8760.1}}, "retention.interval_hours"),
        ({"retention": {"interval_hours": 1}}, "retention.interval_hours"),
        (
            {"effect_policy": [{"kind": "message_send", "target": "ops", "policy": "auto"}]},
            "effect_policy[0].policy",
        ),
        (
            {"effect_policy": [{"kind": "artifact_publish", "target": "rel", "policy": "auto"}]},
            "effect_policy[0].policy",
        ),
        (
            {"effect_policy": [{"kind": "file_write", "target": "/a", "policy": "human"}]},
            "effect_policy[0].approvers",
        ),
        (
            {"effect_policy": [{"kind": "file_write", "target": "/a", "policy": "auto", "approvers": ["review/bob"]}]},
            "effect_policy[0].approvers",
        ),
        (
            {"effect_policy": [{"kind": "file_write", "target": "/a*b", "policy": "deny"}]},
            "effect_policy[0].target",
        ),
        (
            {"effect_policy": [{"kind": "file_write", "target": "/a", "policy": "auto", "expires_seconds": 31_536_001}]},
            "effect_policy[0].expires_seconds",
        ),
        (
            {
                "effect_policy": [
                    {"kind": "file_write", "target": "/a", "policy": "auto"},
                    {"kind": "file_write", "target": "/a", "policy": "deny"},
                ]
            },
            "effect_policy",
        ),
        (
            {
                "effects": [
                    {
                        "kind": "message_send",
                        "adapter": "webhook",
                        "base_url": "https://h.example",
                        "token_env": "TOK",
                        "token_file": "/t",
                    }
                ]
            },
            "effects[0].token_env",
        ),
        (
            {
                "effects": [
                    {"kind": "git_commit", "adapter": "git", "repositories": {"main": "relative/repo"}}
                ]
            },
            "effects[0].repositories.main",
        ),
    ]
    for overrides, expected_field in invalid_cases:
        with pytest.raises(HostConfigError) as exc:
            parse_host_config(base_config(tmp_path, **overrides))
        assert exc.value.field == expected_field

    # load_host_config reads valid TOML and maps missing/malformed files to HostConfigError("file", ...).
    toml_path = tmp_path / "host.toml"
    toml_path.write_text(
        f'data_dir = "{tmp_path / "data"}"\n'
        '[[clients]]\n'
        'id = "ops"\n'
        f'token_sha256 = "{DIGEST_A}"\n'
        'roles = ["admin"]\n',
        encoding="utf-8",
    )
    loaded = load_host_config(toml_path)
    assert loaded.clients[0].id == "ops"
    assert loaded.clients[0].roles == frozenset({"admin"})

    with pytest.raises(HostConfigError) as missing_exc:
        load_host_config(tmp_path / "missing.toml")
    assert missing_exc.value.field == "file"

    bad_toml = tmp_path / "bad.toml"
    bad_toml.write_text("clients = [\n", encoding="utf-8")
    with pytest.raises(HostConfigError) as bad_exc:
        load_host_config(bad_toml)
    assert bad_exc.value.field == "file"


def test_host_auth_tokens_rotation_delegation_roles_and_tree_ownership(tmp_path: Path) -> None:
    assert token_digest("") == "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
    assert token_digest("abc") == "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
    assert token_digest("café") == "850f7dc43910ff890f8879c0ed26fe697c93a067ad93a7d50f466a7028a9bf4e"

    tok1, dig1 = new_token()
    tok2, dig2 = new_token()
    assert tok1.startswith("praxis_")
    assert tok2.startswith("praxis_")
    assert tok1 != tok2
    assert dig1 == token_digest(tok1)
    assert dig2 == token_digest(tok2)

    admin_tok, admin_dig = new_token()
    reviewer_tok, reviewer_dig = new_token()
    plain_tok, plain_dig = new_token()

    cfg = parse_host_config(
        {
            "data_dir": str(tmp_path / "data"),
            "clients": [
                {
                    "id": "modulo",
                    "token_sha256": [dig1, dig2],
                    "roles": ["submit", "read", "control", "publish"],
                    "delegate": True,
                },
                {"id": "ops", "token_sha256": admin_dig, "roles": ["admin"]},
                {
                    "id": "review",
                    "token_sha256": reviewer_dig,
                    "roles": ["read", "approve"],
                    "delegate": True,
                },
                {"id": "plain", "token_sha256": plain_dig, "roles": ["read"], "delegate": False},
            ],
            "effect_policy": [
                {"kind": "message_send", "target": "ops", "policy": "human", "approvers": ["review/bob"]}
            ],
        }
    )
    store = SQLiteStore(tmp_path / "runtime.db")
    try:
        kernel = Kernel(store, LocalWorkspaces(tmp_path / "ws"), {"fake": FakeExecutor()})
        security = HostSecurity(cfg, kernel)
        hooks = security.hooks()
        assert isinstance(hooks, SecurityHooks)

        # Case-insensitive Bearer scheme and overlapping rotation tokens both authenticate.
        assert security.authenticate({}) is None
        assert security.authenticate({"authorization": "Basic abc"}) is None
        assert security.authenticate({"authorization": "Bearer "}) is None
        assert security.authenticate({"authorization": "Bearer wrong"}) is None

        svc_old = security.authenticate({"authorization": f"bearer {tok1}"})
        svc_new = security.authenticate({"authorization": f"BEARER {tok2}"})
        assert svc_old == Actor("modulo", (("client", "modulo"),))
        assert svc_new == svc_old
        assert security.client_of(svc_old) == cfg.clients[0]
        assert security.client_of(Actor("ghost", (("client", "ghost"),))) is None
        assert security.client_of(Actor("noattr", ())) is None

        # Delegation: max 128-char principal accepted, 129-char and leading punctuation rejected, non-delegate rejected.
        max_principal = "a" + "b._@+-" * 21 + "z"
        assert len(max_principal) == 128
        delegated_ok = security.authenticate(
            {"authorization": f"Bearer {tok1}", "x-praxis-on-behalf-of": max_principal}
        )
        assert delegated_ok == Actor(
            f"modulo/{max_principal}", (("client", "modulo"), ("principal", max_principal))
        )
        assert (
            security.authenticate({"authorization": f"Bearer {tok1}", "x-praxis-on-behalf-of": max_principal + "x"})
            is None
        )
        assert security.authenticate({"authorization": f"Bearer {tok1}", "x-praxis-on-behalf-of": ".alice"}) is None
        assert security.authenticate({"authorization": f"Bearer {plain_tok}", "x-praxis-on-behalf-of": "alice"}) is None

        alice = security.authenticate({"authorization": f"Bearer {tok1}", "x-praxis-on-behalf-of": "alice"})
        bob_modulo = security.authenticate({"authorization": f"Bearer {tok1}", "x-praxis-on-behalf-of": "bob"})
        reviewer_bob = security.authenticate({"authorization": f"Bearer {reviewer_tok}", "x-praxis-on-behalf-of": "bob"})
        reviewer_carol = security.authenticate(
            {"authorization": f"Bearer {reviewer_tok}", "x-praxis-on-behalf-of": "carol"}
        )
        admin = security.authenticate({"authorization": f"Bearer {admin_tok}"})
        plain = security.authenticate({"authorization": f"Bearer {plain_tok}"})
        assert alice is not None and bob_modulo is not None and reviewer_bob is not None
        assert reviewer_carol is not None and admin is not None and plain is not None

        # Multi-level process tree inherits root owner; non-API process has empty owner (admin-only).
        spec = ProcessSpec("work", "fake")
        root = kernel.create(spec, submission_actor="modulo/alice")
        child = kernel.create(spec, parent_id=root.process_id)
        grandchild = kernel.create(spec, parent_id=child.process_id)
        system_proc = kernel.create(spec)

        assert security.owner("missing-process") is None
        assert security.owner(root.process_id) == "modulo/alice"
        assert security.owner(child.process_id) == "modulo/alice"
        assert security.owner(grandchild.process_id) == "modulo/alice"
        assert security.owner(system_proc.process_id) == ""

        # Authorization matrix.
        assert security.authorize(alice, "unknown_action", None) is False
        assert security.authorize(alice, "health", None) is False
        assert security.authorize(admin, "health", None) is True
        assert security.authorize(alice, "submit", None) is True
        assert security.authorize(plain, "submit", None) is False
        assert security.authorize(plain, "inspect", "missing-process") is True  # lets API answer 404
        assert security.authorize(alice, "inspect", grandchild.process_id) is True
        assert security.authorize(bob_modulo, "inspect", grandchild.process_id) is False
        assert security.authorize(svc_old, "inspect", grandchild.process_id) is True
        assert security.authorize(plain, "inspect", grandchild.process_id) is False
        assert security.authorize(alice, "inspect", system_proc.process_id) is False
        assert security.authorize(svc_old, "inspect", system_proc.process_id) is False
        assert security.authorize(admin, "inspect", system_proc.process_id) is True
        # Configured approver can access approvals on foreign process; non-approver cannot.
        assert security.authorize(reviewer_bob, "approvals", grandchild.process_id) is True
        assert security.authorize(reviewer_carol, "approvals", grandchild.process_id) is False
        assert security.authorize(reviewer_bob, "inspect", grandchild.process_id) is False
    finally:
        store.close()


def test_token_buckets_and_limiter_sequences_with_deterministic_clock() -> None:
    now = [100.0]
    buckets = TokenBuckets(2, lambda: now[0])

    # Starts full with capacity 2 -> two immediate takes succeed, third waits 30s (rate = 2/60).
    assert buckets.take("alice") == 0.0
    assert buckets.take("alice") == 0.0
    assert buckets.take("alice") == pytest.approx(30.0)
    # Other key is independent.
    assert buckets.take("bob") == 0.0

    # Partial refill: after 15s, 0.5 tokens available -> need 0.5 more -> 15s wait.
    now[0] += 15.0
    assert buckets.take("alice") == pytest.approx(15.0)
    # After another 15s, 1.0 token available -> admitted.
    now[0] += 15.0
    assert buckets.take("alice") == 0.0

    # Cap at capacity even after a huge idle period.
    now[0] += 10_000.0
    assert buckets.take("alice") == 0.0
    assert buckets.take("alice") == 0.0
    assert buckets.take("alice") == pytest.approx(30.0)

    # Limiter: identity, shared client, submit-only, and stream counter lifecycle.
    now[0] = 500.0
    limiter = Limiter(
        LimitsConfig(
            requests_per_minute=2,
            client_requests_per_minute=3,
            submit_per_minute=1,
            max_streams=2,
        ),
        clock=lambda: now[0],
    )
    assert limiter.admit("modulo/alice", "modulo", submit=True) is None
    # Submit bucket exhausted for alice, but non-submit read still admitted.
    submit_rej = limiter.admit("modulo/alice", "modulo", submit=True)
    assert submit_rej is not None
    assert (submit_rej.status, submit_rej.code, submit_rej.retry_after) == (429, "rate_limited", 60)

    # Note: the failed submit already consumed 1 token from requests and client_requests;
    # bob uses client_requests's 3rd token, and the next bob request hits client_requests limit.
    assert limiter.admit("modulo/bob", "modulo", submit=False) is None
    client_rej = limiter.admit("modulo/bob", "modulo", submit=False)
    assert client_rej is not None
    assert (client_rej.status, client_rej.code, client_rej.retry_after) == (429, "rate_limited", 20)
    assert limiter.rejections["rate_limited"] == 2

    # Streams: open 2, 3rd rejected, close 1 -> open succeeds, extra closes never drive count negative.
    assert limiter.open_stream("modulo/alice") is None
    assert limiter.open_stream("modulo/alice") is None
    stream_rej = limiter.open_stream("modulo/alice")
    assert stream_rej is not None
    assert (stream_rej.status, stream_rej.code, stream_rej.retry_after) == (429, "stream_limited", 1)
    assert limiter.rejections["stream_limited"] == 1

    limiter.close_stream("modulo/alice")
    assert limiter.open_stream("modulo/alice") is None
    limiter.close_stream("modulo/alice")
    limiter.close_stream("modulo/alice")
    limiter.close_stream("modulo/alice")  # underflow guard removes key cleanly
    assert limiter.open_stream("modulo/alice") is None
    assert limiter.open_stream("modulo/alice") is None
    assert limiter.open_stream("modulo/alice") is not None


def test_host_effects_policy_decisions_propose_idempotency_and_adapters(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    repo.mkdir()
    tok_file = tmp_path / "artifact.tok"
    tok_file.write_text("art-tok-42\n", encoding="utf-8")

    cfg = parse_host_config(
        base_config(
            tmp_path,
            effects=[
                {"kind": "git_commit", "adapter": "git", "repositories": {"main": str(repo)}},
                {
                    "kind": "message_send",
                    "adapter": "webhook",
                    "base_url": "http://127.0.0.1:9001",
                    "token_env": "HOOK_TOK",
                },
                {
                    "kind": "artifact_publish",
                    "adapter": "http_put",
                    "base_url": "http://127.0.0.1:9002",
                    "token_file": str(tok_file),
                    "prefix": "/objs",
                },
            ],
            effect_policy=[
                {"kind": "file_write", "target": "/srv/auto/*", "policy": "auto", "expires_seconds": 120},
                {"kind": "file_write", "target": "/srv/auto/blocked", "policy": "deny"},
                {
                    "kind": "message_send",
                    "target": "ops",
                    "policy": "human",
                    "approvers": ["review/bob", "modulo/alice"],
                    "separate_submitter": True,
                },
                {
                    "kind": "message_send",
                    "target": "self-ok",
                    "policy": "human",
                    "approvers": ["modulo/alice"],
                    "separate_submitter": False,
                },
            ],
        )
    )
    store = SQLiteStore(tmp_path / "runtime.db")
    try:
        kernel = Kernel(store, LocalWorkspaces(tmp_path / "ws"), {"fake": FakeExecutor()})
        proc = kernel.create(ProcessSpec("work", "fake"), submission_actor="modulo/alice")
        host_effects = HostEffects(kernel, cfg, lambda pid: "modulo/alice" if pid == proc.process_id else None)

        eff_auto = file_write(proc.process_id, proc.attempt_id, "/srv/auto/out.txt", b"ok")
        eff_deny = file_write(proc.process_id, proc.attempt_id, "/srv/auto/blocked", b"no")
        eff_no_rule = file_write(proc.process_id, proc.attempt_id, "/tmp/unlisted", b"no")
        eff_human = message_send(proc.process_id, proc.attempt_id, "ops", "hi")
        eff_self = message_send(proc.process_id, proc.attempt_id, "self-ok", "hi")

        # Rule lookup and expires_at.
        assert host_effects.rule(eff_auto) is not None and host_effects.rule(eff_auto).policy == "auto"
        assert host_effects.rule(eff_deny) is not None and host_effects.rule(eff_deny).policy == "deny"
        assert host_effects.rule(eff_no_rule) is None
        expiry = host_effects.expires_at(eff_auto)
        assert expiry is not None
        assert datetime.fromisoformat(expiry) > datetime.now(timezone.utc)
        assert host_effects.expires_at(eff_human) is None
        assert host_effects.expires_at(eff_no_rule) is None

        # may_decide enforces policy == human, approver membership, and separate_submitter.
        assert host_effects.may_decide("review/bob", eff_auto) is False
        assert host_effects.may_decide("review/bob", eff_deny) is False
        assert host_effects.may_decide("review/bob", eff_no_rule) is False
        assert host_effects.may_decide("review/bob", eff_human) is True
        assert host_effects.may_decide("modulo/alice", eff_human) is False  # separate_submitter=True
        assert host_effects.may_decide("modulo/alice", eff_self) is True  # separate_submitter=False

        # propose requires service to be attached.
        with pytest.raises(RuntimeError, match="effect service not attached"):
            host_effects.propose(proc.process_id, (eff_auto,))

        service = EffectService(store, kernel.authority, approvers=host_effects)

        # build_adapters wires all three adapter kinds and artifact expected(key) lookup.
        redaction = RedactionPolicy()
        adapters = build_adapters(cfg, kernel, lambda: service, {"HOOK_TOK": "hook-secret-7"}, redaction)
        assert isinstance(adapters[EffectKind.GIT_COMMIT], GitCommitAdapter)
        assert isinstance(adapters[EffectKind.MESSAGE_SEND], WebhookMessageAdapter)
        artifact_adapter = adapters[EffectKind.ARTIFACT_PUBLISH]
        assert isinstance(artifact_adapter, ArtifactPublishAdapter)
        assert redaction.scrub("hook-secret-7 art-tok-42") == "[REDACTED] [REDACTED]"

        art_eff = Effect(
            proc.process_id,
            proc.attempt_id,
            EffectKind.ARTIFACT_PUBLISH,
            "releases",
            {"artifact_ref": "snap1:out.bin", "media_type": "application/octet-stream", "metadata": {"sha256": "f" * 64}},
            False,
            EffectAuthority(Resource.EFFECT, "apply", "artifact:releases"),
            idempotency_key="art-idem-1",
        )
        kernel.authority.issue(proc.process_id, Resource.EFFECT, frozenset({"stage"}), "releases")
        kernel.authority.issue(proc.process_id, Resource.EFFECT, frozenset({"apply"}), "artifact:releases")
        service.stage(art_eff)
        assert artifact_adapter.expected("art-idem-1") == "f" * 64
        assert artifact_adapter.expected("unknown-key") is None
    finally:
        store.close()

    # Use build_host to exercise wired HostEffects.propose across auto, deny, no_rule, human, and idempotent replay.
    host = build_host(cfg, environ={"HOOK_TOK": "hook-secret-7"})
    try:
        wired_policy = host.control.policy
        wired_effects = host.control.effects
        assert wired_policy is not None and wired_effects is not None
        hproc = host.kernel.create(ProcessSpec("work", "fake"), submission_actor="modulo/alice")
        heff_auto = file_write(hproc.process_id, hproc.attempt_id, "/srv/auto/out.txt", b"ok")
        heff_deny = file_write(hproc.process_id, hproc.attempt_id, "/srv/auto/blocked", b"no")
        heff_no_rule = file_write(hproc.process_id, hproc.attempt_id, "/tmp/unlisted", b"no")
        heff_human = message_send(hproc.process_id, hproc.attempt_id, "ops", "hi")

        # Pre-grant authority on the denied effect to prove policy:deny still rejects it explicitly.
        host.authority.issue(hproc.process_id, Resource.EFFECT, frozenset({"stage"}), heff_deny.target)
        host.authority.issue(hproc.process_id, Resource.FILESYSTEM, frozenset({"write"}), heff_deny.target)

        wired_policy.propose(hproc.process_id, (heff_auto, heff_deny, heff_no_rule, heff_human))
        assert wired_effects.load(heff_auto.effect_id).status == EffectStatus.APPROVED
        assert wired_effects.load(heff_deny.effect_id).status == EffectStatus.REJECTED
        assert wired_effects.approvals(heff_deny.effect_id)[0].reason == "policy:deny"
        assert wired_effects.load(heff_no_rule.effect_id).status == EffectStatus.REJECTED
        assert wired_effects.load(heff_human.effect_id).status == EffectStatus.PROPOSED
        assert heff_human.effect_id in {e.effect_id for e in wired_effects.pending()}

        before_versions = {
            e.effect_id: wired_effects.load(e.effect_id).version
            for e in (heff_auto, heff_deny, heff_no_rule, heff_human)
        }
        wired_policy.propose(hproc.process_id, (heff_auto, heff_deny, heff_no_rule, heff_human))
        after_versions = {
            e.effect_id: wired_effects.load(e.effect_id).version
            for e in (heff_auto, heff_deny, heff_no_rule, heff_human)
        }
        assert after_versions == before_versions
    finally:
        host.close()
