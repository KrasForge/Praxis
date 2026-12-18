"""Deterministic behavioral scenarios for host config, decisions, Ed25519, auth digests, and limits."""

import base64
import hashlib
import json
from dataclasses import replace
from pathlib import Path
from typing import Any

from praxis.host.auth import token_digest
from praxis.host.config import (
    EffectPolicyRule,
    LimitsConfig,
    is_loopback,
    load_host_config,
    parse_host_config,
)
from praxis.host.decisions import (
    FIELDS,
    FORMAT,
    MAX_STATEMENT,
    DecisionSigner,
    authenticate,
    bind,
    effect_digest,
    parse_signer,
    verify,
)
from praxis.host.limits import Limiter, TokenBuckets
from praxis.kernel import ed25519
from praxis.kernel.capabilities import Resource
from praxis.kernel.effects import Effect, EffectAuthority, EffectKind, EffectStatus

SEED_A = bytes.fromhex("9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60")
SEED_B = bytes.fromhex("4ccd089b28ff96da9db6c346ec114e0f5b8a319f35aba624da8cf6ed4fb8a6fb")
DIGEST_1 = "0" * 64
DIGEST_2 = "1" * 64


def fixed_effect(version: int = 0) -> Effect:
    return Effect(
        "proc-1",
        "att-1",
        EffectKind.MESSAGE_SEND,
        "ops",
        {"text": "deploy-v1", "metadata": {"z": 1, "a": 2}},
        False,
        EffectAuthority(Resource.EFFECT, "apply", "message:ops"),
        effect_id="eff-1",
        idempotency_key="idem-eff-1",
        version=version,
    )


def make_envelope(effect: Effect, seed: bytes, **overrides: str) -> dict[str, Any]:
    pub = ed25519.public_key(seed)
    key_id = hashlib.sha256(ed25519.SPKI_PREFIX + pub).hexdigest()
    comment = overrides.get("comment", "Approved")
    mapping = {
        "format": FORMAT,
        "keyId": key_id,
        "decisionId": "dec-100",
        "requestId": effect.effect_id,
        "requestRevision": str(effect.version),
        "runId": effect.process_id,
        "runAttempt": effect.attempt_id,
        "nodeId": "praxis-effect",
        "blueprintDigest": "0" * 64,
        "evidenceDigest": effect_digest(effect),
        "policyDigest": "0" * 64,
        "nonceDigest": "0" * 64,
        "checkpoint": "1",
        "actor": "bob",
        "outcome": "APPROVE",
        "comment": comment,
        "commentDigest": hashlib.sha256(comment.encode("utf-8")).hexdigest(),
        "decidedAt": "2026-12-16T12:00:00.000Z",
        "idempotencyKey": "idem-dec-1",
    }
    mapping.update(overrides)
    statement = json.dumps([mapping[name] for name in FIELDS], ensure_ascii=False, separators=(",", ":"))
    sig = base64.b64encode(ed25519.sign(seed, statement.encode("utf-8"))).decode("ascii")
    return {
        "formatVersion": 1,
        "algorithm": "Ed25519",
        "keyId": key_id,
        "statement": statement,
        "signature": sig,
    }


def scenario_loopback_host_variants() -> dict[str, bool]:
    hosts = ["localhost", "LOCALHOST", "127.0.0.1", "127.0.0.2", "::1", "0.0.0.0", "::", "10.0.0.1", ""]
    return {host: is_loopback(host) for host in hosts}


def scenario_effect_rule_matching_and_specificity() -> dict[str, Any]:
    rules = [
        EffectPolicyRule("file_write", "*", "deny"),
        EffectPolicyRule("file_write", "/srv/*", "auto"),
        EffectPolicyRule("file_write", "/srv/app/*", "human", approvers=("review/*", "ops/lead")),
        EffectPolicyRule("file_write", "/srv/app/config.json", "deny"),
    ]
    ordered = [r.target for r in sorted(rules, key=lambda r: r.specificity)]
    human = rules[2]
    return {
        "ordered_targets": ordered,
        "matches": {
            "exact": rules[3].matches("file_write", "/srv/app/config.json"),
            "prefix": human.matches("file_write", "/srv/app/data.txt"),
            "wrong_kind": human.matches("git_commit", "/srv/app/data.txt"),
        },
        "approvers": {
            "wildcard_ok": human.approver("review/alice"),
            "wildcard_empty_suffix": human.approver("review/"),
            "wildcard_bare": human.approver("review"),
            "exact_ok": human.approver("ops/lead"),
            "other": human.approver("ops/guest"),
        },
    }


def scenario_parse_host_config_normalized_defaults() -> dict[str, Any]:
    cfg = parse_host_config(
        {
            "data_dir": "/var/lib/praxis",
            "clients": [
                {"id": "modulo", "token_sha256": [DIGEST_1, DIGEST_2], "roles": ["read", "submit"], "delegate": True}
            ],
            "noesis": {
                "base_url": "https://noesis.example/",
                "token_env": "NOESIS_TOKEN",
                "context_domains": ["ops", "docs"],
            },
            "effect_policy": [
                {"kind": "file_write", "target": "/srv/*", "policy": "auto"},
                {"kind": "file_write", "target": "/srv/secret", "policy": "deny"},
            ],
        }
    )
    selected_secret = cfg.effect_rule("file_write", "/srv/secret")
    selected_other = cfg.effect_rule("file_write", "/srv/public")
    return {
        "executors": sorted(cfg.executors),
        "server": (cfg.server.host, cfg.server.port, cfg.server.tls, cfg.server.tls_terminated_upstream),
        "client_digests": len(cfg.clients[0].token_sha256),
        "client_roles": sorted(cfg.clients[0].roles),
        "noesis_base_url": None if cfg.noesis is None else cfg.noesis.base_url,
        "noesis_publication": None if cfg.noesis is None else cfg.noesis.publication,
        "noesis_domains": [] if cfg.noesis is None or cfg.noesis.context_domains is None else sorted(cfg.noesis.context_domains),
        "rule_secret": None if selected_secret is None else selected_secret.policy,
        "rule_other": None if selected_other is None else selected_other.policy,
        "rule_none": cfg.effect_rule("git_commit", "repo"),
    }


def scenario_parse_host_config_rejects_irreversible_auto() -> None:
    parse_host_config(
        {
            "data_dir": "/var/lib/praxis",
            "clients": [{"id": "m", "token_sha256": DIGEST_1, "roles": ["read"]}],
            "effect_policy": [{"kind": "message_send", "target": "ops", "policy": "auto"}],
        }
    )


def scenario_parse_host_config_rejects_non_loopback_plain_http() -> None:
    parse_host_config(
        {
            "data_dir": "/var/lib/praxis",
            "clients": [{"id": "m", "token_sha256": DIGEST_1, "roles": ["read"]}],
            "server": {"host": "0.0.0.0", "port": 8443},
        }
    )


def scenario_parse_host_config_rejects_duplicate_client_token() -> None:
    parse_host_config(
        {
            "data_dir": "/var/lib/praxis",
            "clients": [
                {"id": "c1", "token_sha256": DIGEST_1, "roles": ["read"]},
                {"id": "c2", "token_sha256": DIGEST_1, "roles": ["submit"]},
            ],
        }
    )


def scenario_load_host_config_invalid_toml(tmp_path: Path) -> None:
    bad = tmp_path / "broken.toml"
    bad.write_text("clients = [\n", encoding="utf-8")
    load_host_config(bad)


def scenario_ed25519_sign_verify_and_malleability() -> dict[str, Any]:
    pub = ed25519.public_key(SEED_A)
    sig = ed25519.sign(SEED_A, b"deterministic-message")
    malleated_s = sig[:32] + ed25519.L.to_bytes(32, "little")
    return {
        "pub_hex": pub.hex(),
        "sig_hex": sig.hex(),
        "valid": ed25519.verify(pub, b"deterministic-message", sig),
        "wrong_msg": ed25519.verify(pub, b"other-message", sig),
        "non_canonical_s": ed25519.verify(pub, b"deterministic-message", malleated_s),
        "short_key": ed25519.verify(pub[:-1], b"deterministic-message", sig),
    }


def scenario_ed25519_short_seed_raises() -> None:
    ed25519.public_key(b"too-short")


def scenario_decision_verify_approve_reject_and_revision_false() -> dict[str, Any]:
    eff = fixed_effect(version=1)
    signer = DecisionSigner("modulo-1", "review", ed25519.public_key(SEED_A))
    approve_dec = verify(make_envelope(eff, SEED_A, outcome="APPROVE", comment="   "), eff, (signer,))
    reject_dec = verify(make_envelope(eff, SEED_A, outcome="REJECT", comment="  nope  "), eff, (signer,))
    signed = authenticate(make_envelope(eff, SEED_A, outcome="APPROVE", comment="ok"), (signer,))
    advanced = replace(eff, version=2, status=EffectStatus.APPROVED)
    redriven = bind(signed, advanced, revision=False)
    return {
        "key_id": signer.key_id,
        "effect_digest": effect_digest(eff),
        "approve": (approve_dec.approved, approve_dec.actor, approve_dec.reason, approve_dec.idempotency_key),
        "reject": (reject_dec.approved, reject_dec.actor, reject_dec.reason),
        "redriven_actor": redriven.actor,
        "format": FORMAT,
        "max_statement": MAX_STATEMENT,
    }


def scenario_decision_unknown_signer_raises() -> None:
    eff = fixed_effect()
    known = DecisionSigner("s1", "review", ed25519.public_key(SEED_A))
    authenticate(make_envelope(eff, SEED_B), (known,))


def scenario_decision_revision_mismatch_raises() -> None:
    eff = fixed_effect(version=1)
    signer = DecisionSigner("s1", "review", ed25519.public_key(SEED_A))
    signed = authenticate(make_envelope(eff, SEED_A), (signer,))
    bind(signed, replace(eff, version=2, status=EffectStatus.APPROVED), revision=True)


def scenario_parse_signer_invalid_spki_raises() -> None:
    parse_signer(0, {"id": "s1", "client": "review", "public_key": base64.b64encode(b"short").decode("ascii")})


def scenario_token_digest_known_inputs() -> dict[str, str]:
    return {
        "empty": token_digest(""),
        "ascii": token_digest("praxis-sample-token"),
        "unicode": token_digest("café"),
    }


def scenario_token_buckets_burst_partial_refill_and_cap() -> list[float]:
    now = [0.0]
    buckets = TokenBuckets(2, lambda: now[0])
    results = [buckets.take("u1"), buckets.take("u1"), buckets.take("u1")]
    now[0] += 15.0
    results.append(buckets.take("u1"))
    now[0] += 15.0
    results.append(buckets.take("u1"))
    now[0] += 9999.0
    results.extend([buckets.take("u1"), buckets.take("u1"), buckets.take("u1")])
    return [round(v, 6) for v in results]


def scenario_limiter_identity_client_submit_and_stream_sequence() -> dict[str, Any]:
    now = [100.0]
    limiter = Limiter(
        LimitsConfig(
            requests_per_minute=3,
            client_requests_per_minute=2,
            submit_per_minute=1,
            max_streams=1,
        ),
        clock=lambda: now[0],
    )
    first_submit = limiter.admit("modulo/alice", "modulo", submit=True)
    second_submit = limiter.admit("modulo/alice", "modulo", submit=True)
    bob_read = limiter.admit("modulo/bob", "modulo", submit=False)
    s1 = limiter.open_stream("modulo/alice")
    s2 = limiter.open_stream("modulo/alice")
    limiter.close_stream("modulo/alice")
    limiter.close_stream("modulo/alice")
    s3 = limiter.open_stream("modulo/alice")
    return {
        "first_submit": first_submit,
        "second_submit": None if second_submit is None else (second_submit.status, second_submit.code, second_submit.retry_after),
        "bob_read": None if bob_read is None else (bob_read.status, bob_read.code, bob_read.retry_after),
        "stream_open_1": s1,
        "stream_open_2": None if s2 is None else (s2.status, s2.code, s2.retry_after),
        "stream_reopen_after_underflow": s3,
        "rejections": sorted(limiter.rejections.items()),
    }
