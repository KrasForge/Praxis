"""Behavioral tests for praxis.host core modules: config, effects, decisions, auth, limits, publisher."""

import asyncio
import base64
import hashlib
import json
import logging
import shutil
import ssl
import subprocess
from pathlib import Path

import pytest

from delivering import DELIVERS, DeliveringExecutor
from praxis.effects.artifact import ArtifactPublishAdapter
from praxis.effects.git import GitCommitAdapter
from praxis.effects.webhook import WebhookMessageAdapter
from praxis.executors.fake import FakeExecutor
from praxis.host.auth import HostSecurity, new_token, token_digest
from praxis.host.config import (
    EffectAdapterConfig,
    EffectPolicyRule,
    HostConfigError,
    is_loopback,
    parse_host_config,
)
from praxis.host.decisions import (
    FIELDS,
    FORMAT,
    MAX_STATEMENT,
    DecisionError,
    DecisionSigner,
    authenticate,
    bind,
    effect_digest,
    parse_signer,
    verify,
)
from praxis.host.effects import HostEffects, _credential, _ssl, build_adapters
from praxis.host.limits import Limiter, TokenBuckets
from praxis.host.publisher import PublicationWorker, Publisher
from praxis.kernel import ed25519
from praxis.kernel.capabilities import Resource
from praxis.kernel.effect_service import EffectService
from praxis.kernel.effects import EffectKind, artifact_publish, message_send
from praxis.kernel.runtime import Kernel
from praxis.kernel.spec import ProcessSpec
from praxis.knowledge.policy import PublicationService
from praxis.knowledge.publication import NoesisExporter
from praxis.observability.redaction import RedactionPolicy
from praxis.storage.sqlite import SQLiteStore
from praxis.transport.http import TransportError
from praxis.workspaces.local import LocalWorkspaces

SEED = bytes.fromhex("9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60")
BASE_DIGEST = "0" * 64
OTHER_DIGEST = "1" * 64


def _base_config(tmp_path: Path, **overrides) -> dict:
    data: dict = {
        "data_dir": str(tmp_path / "data"),
        "clients": [
            {"id": "modulo", "token_sha256": BASE_DIGEST, "roles": ["submit", "read", "approve"], "delegate": True},
        ],
    }
    data.update(overrides)
    return data


def _spki_b64(seed: bytes = SEED) -> str:
    return base64.b64encode(ed25519.SPKI_PREFIX + ed25519.public_key(seed)).decode()


def _sign_statement(statement: str, seed: bytes = SEED, *, key_id: str | None = None) -> dict:
    pub = ed25519.public_key(seed)
    kid = key_id if key_id is not None else hashlib.sha256(ed25519.SPKI_PREFIX + pub).hexdigest()
    sig = base64.b64encode(ed25519.sign(seed, statement.encode())).decode()
    return {
        "formatVersion": 1,
        "algorithm": "Ed25519",
        "keyId": kid,
        "statement": statement,
        "signature": sig,
    }


def _decision_fields(effect, seed: bytes = SEED, **overrides) -> list[str]:
    key_id = hashlib.sha256(ed25519.SPKI_PREFIX + ed25519.public_key(seed)).hexdigest()
    comment = overrides.get("comment", "Approved")
    mapping = {
        "format": FORMAT,
        "keyId": key_id,
        "decisionId": "dec-1",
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
        "commentDigest": hashlib.sha256(comment.encode()).hexdigest(),
        "decidedAt": "2026-12-16T12:00:00.000Z",
        "idempotencyKey": "idem-1",
    }
    mapping.update(overrides)
    return [mapping[name] for name in FIELDS]


# ---------------------------------------------------------------------------
# praxis.host.config
# ---------------------------------------------------------------------------


def test_config_is_loopback_and_approver_wildcard():
    assert is_loopback("localhost") is True
    assert is_loopback("127.0.0.1") is True
    assert is_loopback("::1") is True
    assert is_loopback("10.0.0.5") is False
    assert is_loopback("example.com") is False

    rule = EffectPolicyRule("message_send", "ops", "human", approvers=("review/*", "ops/lead"))
    assert rule.approver("review/bob") is True
    assert rule.approver("ops/lead") is True
    assert rule.approver("review/") is False
    assert rule.approver("review") is False
    assert rule.approver("other/bob") is False


@pytest.mark.parametrize("change,field", [
    # _closed non-mapping table
    ({"server": "127.0.0.1:8443"}, "server"),
    ({"limits": []}, "limits"),
    # _path invalid values
    ({"data_dir": "   "}, "data_dir"),
    ({"data_dir": "/tmp/bad\x00path"}, "data_dir"),
    ({"data_dir": 123}, "data_dir"),
    # _decision_signers
    ({"decision_signers": {"id": "s"}}, "decision_signers"),
    ({"decision_signers": [{"id": "bad", "client": "review", "public_key": "not-valid"}]}, "decision_signers[0]"),
    ({"decision_signers": [
        {"id": "dup", "client": "review", "public_key": _spki_b64(SEED)},
        {"id": "dup", "client": "other", "public_key": _spki_b64(bytes(range(32)))},
    ]}, "decision_signers"),
    ({"decision_signers": [
        {"id": "s1", "client": "review", "public_key": _spki_b64(SEED)},
        {"id": "s2", "client": "other", "public_key": _spki_b64(SEED)},
    ]}, "decision_signers"),
    # _remote
    ({"remote": {"executors": ["fake"], "dispatch_token_env": "TOK", "workers": []}}, "remote.executors"),
    # _planning
    ({"planning": {"grant_allowlist": {}}}, "planning.grant_allowlist"),
    ({"planning": {"grant_allowlist": [{"resource": "unknown", "actions": ["read"], "scope": "/tmp/a"}]}},
     "planning.grant_allowlist[0].resource"),
    ({"planning": {"grant_allowlist": [{"resource": "filesystem", "actions": ["delete"], "scope": "/tmp/a"}]}},
     "planning.grant_allowlist[0].actions"),
    ({"planning": {"grant_allowlist": [{"resource": "network", "actions": ["connect"], "scope": "*"}]}},
     "planning.grant_allowlist[0].scope"),
    ({"planning": {"grant_allowlist": [{"resource": "filesystem", "actions": ["read"], "scope": "/"}]}},
     "planning.grant_allowlist[0].scope"),
    ({"planning": {"grant_allowlist": [{"resource": "filesystem", "actions": ["read"], "scope": "relative"}]}},
     "planning.grant_allowlist[0].scope"),
    # _server
    ({"server": {"host": ""}}, "server.host"),
    ({"server": {"host": "127.0.0.1 extra"}}, "server.host"),
    ({"server": {"host": 123}}, "server.host"),
    ({"server": {"port": 0}}, "server.port"),
    ({"server": {"port": 65536}}, "server.port"),
    ({"server": {"port": True}}, "server.port"),
    ({"server": {"tls_terminated_upstream": "yes"}}, "server.tls_terminated_upstream"),
    ({"server": {"tls_certfile": "/c.pem", "tls_keyfile": "/k.pem", "tls_terminated_upstream": True}},
     "server.tls_terminated_upstream"),
    # _clients
    ({"clients": [{"id": "m", "token_sha256": BASE_DIGEST, "roles": ["read"], "delegate": "yes"}]},
     "clients[0].delegate"),
    ({"clients": [
        {"id": "dup", "token_sha256": BASE_DIGEST, "roles": ["read"]},
        {"id": "dup", "token_sha256": OTHER_DIGEST, "roles": ["read"]},
    ]}, "clients"),
    ({"clients": [
        {"id": "c1", "token_sha256": BASE_DIGEST, "roles": ["read"]},
        {"id": "c2", "token_sha256": BASE_DIGEST, "roles": ["read"]},
    ]}, "clients"),
    # _noesis
    ({"noesis": {"base_url": "ftp://127.0.0.1", "token_env": "T"}}, "noesis.base_url"),
    ({"noesis": {"base_url": "https://n.example?a=1", "token_env": "T"}}, "noesis.base_url"),
    ({"noesis": {"base_url": 42, "token_env": "T"}}, "noesis.base_url"),
    ({"noesis": {"base_url": "https://n.example", "token_env": "lower_env"}}, "noesis.token_env"),
    ({"noesis": {"base_url": "https://n.example", "token_env": "T", "ingest_path": "relative"}},
     "noesis.ingest_path"),
    ({"noesis": {"base_url": "https://n.example", "token_env": "T", "ingest_path": "//host/path"}},
     "noesis.ingest_path"),
    ({"noesis": {"base_url": "https://n.example", "token_env": "T", "timeout_seconds": 0}},
     "noesis.timeout_seconds"),
    ({"noesis": {"base_url": "https://n.example", "token_env": "T", "timeout_seconds": True}},
     "noesis.timeout_seconds"),
    ({"noesis": {"base_url": "https://n.example", "token_env": "T", "client_keyfile": "/k.pem"}},
     "noesis.client_keyfile"),
    ({"noesis": {"base_url": "http://127.0.0.1:8000", "token_env": "T", "ca_file": "/ca.pem"}},
     "noesis.base_url"),
    ({"noesis": {"base_url": "https://n.example", "token_env": "T", "memory_path": "memory"}},
     "noesis.memory_path"),
    ({"noesis": {"base_url": "https://n.example", "token_env": "T", "receipt_key_env": "bad-env"}},
     "noesis.receipt_key_env"),
    # _retention
    ({"retention": {"canonical_revisions": 2, "canonical_roots": "/a"}}, "retention.canonical_roots"),
    ({"retention": {"canonical_revisions": 2, "canonical_roots": ["/a", "/a"]}}, "retention.canonical_roots"),
    # _effects
    ({"effects": {}}, "effects"),
    ({"effects": [{"kind": "git_commit", "adapter": "git", "repositories": {"m": "/r"}, "timeout_seconds": 0}]},
     "effects[0].timeout_seconds"),
    ({"effects": [{"kind": "git_commit", "adapter": "git", "repositories": {}}]}, "effects[0].repositories"),
    ({"effects": [{"kind": "git_commit", "adapter": "git", "repositories": {"Bad": "/r"}}]},
     "effects[0].repositories"),
    ({"effects": [{"kind": "git_commit", "adapter": "git", "repositories": {"m": "/r"}, "author_name": "a\nb"}]},
     "effects[0].author_name"),
    ({"effects": [{"kind": "git_commit", "adapter": "git", "repositories": {"m": "/r"}, "author_email": " "}]},
     "effects[0].author_email"),
    ({"effects": [{"kind": "message_send", "adapter": "webhook", "base_url": "ftp://127.0.0.1"}]},
     "effects[0].base_url"),
    ({"effects": [{"kind": "message_send", "adapter": "webhook", "base_url": "https://h.example",
                   "token_env": "bad_env"}]}, "effects[0].token_env"),
    ({"effects": [{"kind": "message_send", "adapter": "webhook", "base_url": "https://h.example",
                   "client_keyfile": "/k.pem"}]}, "effects[0].client_keyfile"),
    ({"effects": [{"kind": "message_send", "adapter": "webhook", "base_url": "http://127.0.0.1:9000",
                   "ca_file": "/ca.pem"}]}, "effects[0].base_url"),
    ({"effects": [{"kind": "message_send", "adapter": "webhook", "base_url": "https://h.example",
                   "send_path": "messages"}]}, "effects[0].send_path"),
    ({"effects": [{"kind": "message_send", "adapter": "webhook", "base_url": "https://h.example",
                   "status_path": "//messages"}]}, "effects[0].status_path"),
    ({"effects": [{"kind": "artifact_publish", "adapter": "http_put", "base_url": "https://s.example",
                   "prefix": "artifacts"}]}, "effects[0].prefix"),
    ({"effects": [
        {"kind": "message_send", "adapter": "webhook", "base_url": "https://a.example"},
        {"kind": "message_send", "adapter": "webhook", "base_url": "https://b.example"},
    ]}, "effects"),
    # _effect_policy
    ({"effect_policy": {}}, "effect_policy"),
    ({"effect_policy": [{"kind": "file_write", "target": "/a", "policy": "sometimes"}]},
     "effect_policy[0].policy"),
    ({"effect_policy": [{"kind": "file_write", "target": "/a", "policy": "auto", "expires_seconds": 0}]},
     "effect_policy[0].expires_seconds"),
    ({"effect_policy": [{"kind": "file_write", "target": "/a", "policy": "auto", "expires_seconds": True}]},
     "effect_policy[0].expires_seconds"),
    ({"effect_policy": [{"kind": "file_write", "target": "/a", "policy": "auto", "separate_submitter": 1}]},
     "effect_policy[0].separate_submitter"),
])
def test_config_validation_rejects_invalid_fields(tmp_path, change, field):
    with pytest.raises(HostConfigError) as exc:
        parse_host_config(_base_config(tmp_path, **change))
    assert exc.value.field == field


def test_config_parses_full_effect_adapters_and_author_metadata(tmp_path):
    cfg = parse_host_config(_base_config(
        tmp_path,
        effects=[
            {
                "kind": "git_commit",
                "adapter": "git",
                "repositories": {"main": str(tmp_path / "repo")},
                "author_name": "Release Bot",
                "author_email": "bot@example.com",
                "timeout_seconds": 15,
            },
            {
                "kind": "message_send",
                "adapter": "webhook",
                "base_url": "https://hooks.example/",
                "token_env": "HOOK_TOKEN",
                "ca_file": "/etc/ssl/ca.pem",
                "client_certfile": "/etc/ssl/client.pem",
                "client_keyfile": "/etc/ssl/client.key",
                "send_path": "/v2/send",
                "status_path": "/v2/status",
            },
            {
                "kind": "artifact_publish",
                "adapter": "http_put",
                "base_url": "http://127.0.0.1:9000/",
                "token_file": "/run/secrets/art.tok",
                "prefix": "/v1/objects",
            },
        ],
    ))
    by_kind = {entry.kind: entry for entry in cfg.effects}
    assert by_kind["git_commit"].author_name == "Release Bot"
    assert by_kind["git_commit"].author_email == "bot@example.com"
    assert by_kind["message_send"].base_url == "https://hooks.example"
    assert by_kind["message_send"].send_path == "/v2/send"
    assert by_kind["message_send"].status_path == "/v2/status"
    assert by_kind["artifact_publish"].base_url == "http://127.0.0.1:9000"
    assert by_kind["artifact_publish"].prefix == "/v1/objects"

    # Also verify valid planning grant_allowlist and remote worker parsing.
    full = parse_host_config(_base_config(
        tmp_path,
        planning={"grant_allowlist": [
            {"resource": "filesystem", "actions": ["read", "write"], "scope": "/srv/work"},
            {"resource": "network", "actions": ["connect"], "scope": "*.example.com"},
        ]},
        remote={
            "executors": ["remote"],
            "dispatch_token_env": "PRAXIS_DISPATCH",
            "workers": [{"id": "w1", "url": "https://w1.internal:9443", "token_sha256": OTHER_DIGEST}],
        },
    ))
    assert len(full.planning.grant_allowlist) == 2
    assert full.planning.grant_allowlist[0].scope == "/srv/work"
    assert full.remote is not None and full.remote.executors == frozenset({"remote"})


# ---------------------------------------------------------------------------
# praxis.host.effects
# ---------------------------------------------------------------------------


def test_credential_reads_env_file_none_and_rejects_empty(tmp_path):
    env_entry = EffectAdapterConfig("message_send", "webhook", token_env="HOOK_TOK")
    assert _credential(env_entry, {"HOOK_TOK": "secret-1"}) == "secret-1"
    with pytest.raises(ValueError, match="empty or missing"):
        _credential(env_entry, {})
    with pytest.raises(ValueError, match="empty or missing"):
        _credential(env_entry, {"HOOK_TOK": ""})

    tok_file = tmp_path / "token.txt"
    tok_file.write_text("file-secret\n")
    file_entry = EffectAdapterConfig("artifact_publish", "http_put", token_file=str(tok_file))
    assert _credential(file_entry, {}) == "file-secret"

    empty_file = tmp_path / "empty.txt"
    empty_file.write_text("   \n")
    with pytest.raises(ValueError, match="empty or missing"):
        _credential(EffectAdapterConfig("artifact_publish", "http_put", token_file=str(empty_file)), {})

    none_entry = EffectAdapterConfig("git_commit", "git")
    assert _credential(none_entry, {}) is None


def test_ssl_helper_handles_none_http_https_and_client_cert(tmp_path):
    assert _ssl(EffectAdapterConfig("git_commit", "git")) is None
    assert _ssl(EffectAdapterConfig("message_send", "webhook", base_url="http://127.0.0.1:8080")) is None

    plain_https = _ssl(EffectAdapterConfig("message_send", "webhook", base_url="https://hooks.example"))
    assert isinstance(plain_https, ssl.SSLContext)
    assert plain_https.minimum_version == ssl.TLSVersion.TLSv1_2

    if shutil.which("openssl") is not None:
        cert = tmp_path / "client.pem"
        key = tmp_path / "client.key"
        subprocess.run(
            ["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "1",
             "-subj", "/CN=praxis-test", "-keyout", str(key), "-out", str(cert)],
            check=True,
            capture_output=True,
        )
        mtls = _ssl(EffectAdapterConfig(
            "message_send", "webhook", base_url="https://hooks.example",
            ca_file=str(cert), client_certfile=str(cert), client_keyfile=str(key),
        ))
        assert isinstance(mtls, ssl.SSLContext)
        assert mtls.minimum_version == ssl.TLSVersion.TLSv1_2


def test_build_adapters_wires_all_kinds_redacts_tokens_and_resolves_expected_sha256(tmp_path):
    token_file = tmp_path / "art.token"
    token_file.write_text("art_secret_token_999\n")
    cfg = parse_host_config(_base_config(
        tmp_path,
        effects=[
            {
                "kind": "git_commit",
                "adapter": "git",
                "repositories": {"main": str(tmp_path / "repo")},
                "author_name": "Praxis CI",
                "author_email": "ci@example.com",
            },
            {
                "kind": "message_send",
                "adapter": "webhook",
                "base_url": "https://hooks.example",
                "token_env": "HOOK_SECRET",
                "send_path": "/send",
                "status_path": "/status",
            },
            {
                "kind": "artifact_publish",
                "adapter": "http_put",
                "base_url": "http://127.0.0.1:9001",
                "token_file": str(token_file),
                "prefix": "/blobs",
            },
        ],
    ))
    store = SQLiteStore(tmp_path / "runtime.db")
    try:
        kernel = Kernel(store, LocalWorkspaces(tmp_path / "ws"), {"fake": FakeExecutor()})
        authority = kernel.authority
        service = EffectService(store, authority)
        redaction = RedactionPolicy()
        adapters = build_adapters(
            cfg,
            kernel,
            lambda: service,
            {"HOOK_SECRET": "hook_secret_token_123"},
            redaction,
        )
        assert isinstance(adapters[EffectKind.GIT_COMMIT], GitCommitAdapter)
        assert adapters[EffectKind.GIT_COMMIT].author == ("Praxis CI", "ci@example.com")
        assert isinstance(adapters[EffectKind.MESSAGE_SEND], WebhookMessageAdapter)
        assert adapters[EffectKind.MESSAGE_SEND].transport.headers["Authorization"] == "Bearer hook_secret_token_123"
        assert isinstance(adapters[EffectKind.ARTIFACT_PUBLISH], ArtifactPublishAdapter)
        assert adapters[EffectKind.ARTIFACT_PUBLISH].store.headers["Authorization"] == "Bearer art_secret_token_999"
        # Both credentials must be registered for redaction.
        assert "hook_secret_token_123" not in redaction.clean("leaked hook_secret_token_123")
        assert "art_secret_token_999" not in redaction.clean("leaked art_secret_token_999")

        # Exercise the expected() digest lookup callback for artifact_publish.
        art_adapter = adapters[EffectKind.ARTIFACT_PUBLISH]
        assert art_adapter.expected("missing-key") is None

        proc = kernel.create(ProcessSpec("ship", "fake"))
        authority.issue(proc.process_id, Resource.EFFECT, frozenset({"stage"}), "bucket")
        authority.issue(proc.process_id, Resource.EFFECT, frozenset({"apply"}), "artifact:bucket")
        with_digest = artifact_publish(proc.process_id, proc.attempt_id, "bucket", "snap:out.txt", "text/plain")
        with_digest.payload["metadata"] = {"sha256": "a" * 64}
        service.stage(with_digest)
        assert art_adapter.expected(with_digest.idempotency_key) == "a" * 64

        without_digest = artifact_publish(proc.process_id, proc.attempt_id, "bucket", "snap:other.txt", "text/plain")
        without_digest.payload["metadata"] = {"sha256": 12345}
        service.stage(without_digest)
        assert art_adapter.expected(without_digest.idempotency_key) is None
    finally:
        store.close()


def test_host_effects_propose_requires_attached_service(tmp_path):
    cfg = parse_host_config(_base_config(tmp_path))
    store = SQLiteStore(tmp_path / "runtime.db")
    try:
        kernel = Kernel(store, LocalWorkspaces(tmp_path / "ws"), {"fake": FakeExecutor()})
        host_effects = HostEffects(kernel, cfg, lambda _pid: None)
        with pytest.raises(RuntimeError, match="effect service not attached"):
            host_effects.propose("proc-1", ())
    finally:
        store.close()


# ---------------------------------------------------------------------------
# praxis.host.decisions
# ---------------------------------------------------------------------------


def test_decisions_authenticate_rejects_malformed_envelopes_signatures_and_statements():
    signer = DecisionSigner("modulo", "review", ed25519.public_key(SEED))
    signers = (signer,)
    effect = message_send("proc-1", "att-1", "ops", "hello")

    # Non-dict envelope
    with pytest.raises(DecisionError) as exc:
        authenticate("not-a-dict", signers)
    assert (exc.value.status, exc.value.code) == (422, "invalid_decision_envelope")

    # Invalid envelope structure fields
    bad_envelopes = [
        {"formatVersion": 2, "algorithm": "Ed25519", "keyId": signer.key_id, "statement": "[]", "signature": "AA=="},
        {"formatVersion": 1, "algorithm": "RSA", "keyId": signer.key_id, "statement": "[]", "signature": "AA=="},
        {"formatVersion": 1, "algorithm": "Ed25519", "keyId": 123, "statement": "[]", "signature": "AA=="},
        {"formatVersion": 1, "algorithm": "Ed25519", "keyId": signer.key_id, "statement": 123, "signature": "AA=="},
        {"formatVersion": 1, "algorithm": "Ed25519", "keyId": signer.key_id, "statement": "[]", "signature": 123},
    ]
    for env in bad_envelopes:
        with pytest.raises(DecisionError) as exc:
            authenticate(env, signers)
        assert (exc.value.status, exc.value.code) == (422, "invalid_decision_envelope")

    # Invalid base64 signature
    bad_b64 = _sign_statement("[]")
    bad_b64["signature"] = "not!valid!base64"
    with pytest.raises(DecisionError) as exc:
        authenticate(bad_b64, signers)
    assert (exc.value.status, exc.value.code) == (422, "invalid_decision_signature")

    # Oversized statement even with valid Ed25519 signature
    oversized = "x" * (MAX_STATEMENT + 1)
    with pytest.raises(DecisionError) as exc:
        authenticate(_sign_statement(oversized), signers)
    assert (exc.value.status, exc.value.code) == (403, "decision_signature_invalid")

    # Validly signed non-JSON statement
    with pytest.raises(DecisionError) as exc:
        authenticate(_sign_statement("{not-json"), signers)
    assert (exc.value.status, exc.value.code) == (422, "invalid_decision_statement")

    # Validly signed JSON with wrong shape / types
    for bad_json in (
        json.dumps({"not": "a list"}),
        json.dumps(["too", "short"]),
        json.dumps([1] + _decision_fields(effect)[1:]),
    ):
        with pytest.raises(DecisionError) as exc:
            authenticate(_sign_statement(bad_json), signers)
        assert (exc.value.status, exc.value.code) == (422, "invalid_decision_statement")

    # Validly signed 19-string array violating semantic statement invariants
    for overrides in (
        {"format": "wrong.format.v1"},
        {"keyId": "f" * 64},
        {"outcome": "MAYBE"},
        {"actor": ""},
        {"idempotencyKey": ""},
    ):
        stmt = json.dumps(_decision_fields(effect, **overrides), separators=(",", ":"))
        with pytest.raises(DecisionError) as exc:
            authenticate(_sign_statement(stmt), signers)
        assert (exc.value.status, exc.value.code) == (422, "invalid_decision_statement")


def test_decisions_verify_bind_and_parse_signer():
    signer = parse_signer(0, {"id": "modulo-1", "client": "review", "public_key": _spki_b64(SEED)})
    assert signer.id == "modulo-1" and signer.client == "review"
    effect = message_send("proc-1", "att-1", "ops", "hello")

    # Blank comment falls back to lowercase outcome in Decision.reason.
    stmt = json.dumps(_decision_fields(effect, comment="   "), separators=(",", ":"))
    decision = verify(_sign_statement(stmt), effect, (signer,))
    assert decision.approved is True
    assert decision.actor == "review/bob"
    assert decision.reason == "approve"
    assert decision.idempotency_key == "idem-1"

    # Binding mismatches for each field.
    for field_name, wrong in (
        ("requestId", "other-effect"),
        ("requestRevision", "99"),
        ("runId", "other-proc"),
        ("runAttempt", "other-att"),
        ("evidenceDigest", "f" * 64),
    ):
        bad_stmt = json.dumps(_decision_fields(effect, **{field_name: wrong}), separators=(",", ":"))
        with pytest.raises(DecisionError) as exc:
            verify(_sign_statement(bad_stmt), effect, (signer,))
        assert (exc.value.status, exc.value.code) == (409, f"decision_{field_name}_mismatch")

    # revision=False allows a moved requestRevision while preserving other bindings.
    moved_stmt = json.dumps(_decision_fields(effect, requestRevision="99"), separators=(",", ":"))
    signed_moved = authenticate(_sign_statement(moved_stmt), (signer,))
    rebound = bind(signed_moved, effect, revision=False)
    assert rebound.approved is True and rebound.actor == "review/bob"

    # parse_signer validation errors.
    for bad in (
        "not-a-dict",
        {"id": "s", "client": "c"},
        {"id": "s", "client": "c", "public_key": _spki_b64(), "extra": 1},
        {"id": "   ", "client": "c", "public_key": _spki_b64()},
        {"id": "s", "client": "", "public_key": _spki_b64()},
        {"id": "s", "client": "c", "public_key": 123},
        {"id": "s", "client": "c", "public_key": "not!base64"},
        {"id": "s", "client": "c", "public_key": base64.b64encode(b"short").decode()},
    ):
        with pytest.raises(ValueError):
            parse_signer(0, bad)


# ---------------------------------------------------------------------------
# praxis.host.auth
# ---------------------------------------------------------------------------


def test_new_token_format_uniqueness_and_child_process_inherits_root_owner(tmp_path):
    t1, d1 = new_token()
    t2, d2 = new_token()
    assert t1.startswith("praxis_") and d1 == token_digest(t1)
    assert t2.startswith("praxis_") and d2 == token_digest(t2)
    assert t1 != t2 and d1 != d2

    cfg = parse_host_config(_base_config(
        tmp_path,
        clients=[
            {"id": "modulo", "token_sha256": d1, "roles": ["submit", "read"], "delegate": True},
            {"id": "other", "token_sha256": d2, "roles": ["read"]},
        ],
    ))
    store = SQLiteStore(tmp_path / "runtime.db")
    try:
        kernel = Kernel(store, LocalWorkspaces(tmp_path / "ws"), {"fake": FakeExecutor()})
        root = kernel.create(ProcessSpec("root-work", "fake"), submission_actor="modulo/alice")
        child = kernel.create(ProcessSpec("child-work", "fake"), parent_id=root.process_id)
        grandchild = kernel.create(ProcessSpec("grandchild-work", "fake"), parent_id=child.process_id)

        security = HostSecurity(cfg, kernel)
        assert security.owner(grandchild.process_id) == "modulo/alice"
        assert security.owner(child.process_id) == "modulo/alice"

        alice = security.authenticate({"authorization": f"Bearer {t1}", "x-praxis-on-behalf-of": "alice"})
        bob = security.authenticate({"authorization": f"Bearer {t1}", "x-praxis-on-behalf-of": "bob"})
        other = security.authenticate({"authorization": f"Bearer {t2}"})
        assert alice is not None and bob is not None and other is not None
        assert security.authorize(alice, "inspect", grandchild.process_id) is True
        assert security.authorize(bob, "inspect", grandchild.process_id) is False
        assert security.authorize(other, "inspect", grandchild.process_id) is False
    finally:
        store.close()


# ---------------------------------------------------------------------------
# praxis.host.limits
# ---------------------------------------------------------------------------


def test_limits_stream_counter_keeps_remaining_streams_and_token_bucket_refills():
    now = [100.0]
    bucket = TokenBuckets(2, lambda: now[0])
    assert bucket.take("alice") == 0.0
    assert bucket.take("alice") == 0.0
    wait = bucket.take("alice")
    assert wait == pytest.approx(30.0)
    now[0] += 30.0
    assert bucket.take("alice") == 0.0

    from praxis.host.config import LimitsConfig
    limiter = Limiter(LimitsConfig(max_streams=2), clock=lambda: now[0])
    assert limiter.open_stream("modulo/alice") is None
    assert limiter.open_stream("modulo/alice") is None
    rejected = limiter.open_stream("modulo/alice")
    assert rejected is not None and rejected.code == "stream_limited"

    # Closing one of two concurrent streams decrements to 1 without deleting the key.
    limiter.close_stream("modulo/alice")
    assert limiter.streams["modulo/alice"] == 1
    assert limiter.open_stream("modulo/alice") is None
    assert limiter.streams["modulo/alice"] == 2

    limiter.close_stream("modulo/alice")
    limiter.close_stream("modulo/alice")
    assert "modulo/alice" not in limiter.streams


# ---------------------------------------------------------------------------
# praxis.host.publisher
# ---------------------------------------------------------------------------


class _NoesisStub:
    def __init__(self):
        self.calls = 0
        self.fail: Exception | None = None

    async def request(self, method, path, body=None):
        self.calls += 1
        if self.fail is not None:
            raise self.fail
        return {**body, "ingested_at": 1}


def test_publication_worker_validates_max_attempts_superseded_in_progress_and_loop_recovery(tmp_path, caplog):
    async def exercise():
        store = SQLiteStore(tmp_path / "runtime.db")
        try:
            kernel = Kernel(store, LocalWorkspaces(tmp_path / "ws"), {"fake": DeliveringExecutor()})
            authority = kernel.authority
            stub = _NoesisStub()
            service = PublicationService(store, authority, NoesisExporter(stub))
            publisher = Publisher(kernel, store, authority, service)

            # Invalid max_attempts values are rejected.
            for bad in (0, -1, True):
                with pytest.raises(ValueError, match="max_attempts"):
                    PublicationWorker(publisher, max_attempts=bad)

            now = [1000.0]
            worker = PublicationWorker(publisher, interval=0.005, clock=lambda: now[0], max_attempts=2)

            async def run_completed(objective: str):
                p = kernel.create(ProcessSpec(objective, "fake", contract=DELIVERS))
                authority.issue(p.process_id, Resource.EXECUTOR, frozenset({"execute"}), "fake")
                authority.issue(p.process_id, Resource.WORKSPACE, frozenset({"create", "snapshot", "destroy"}), p.process_id)
                publisher.grant(p.process_id)
                kernel.start(p.process_id)
                await kernel.tasks[p.process_id]
                assert kernel.processes[p.process_id].state.value == "completed"
                return p

            # 1. Superseded attempt in queue is forgotten without publishing.
            proc = await run_completed("work")
            assert worker.scan() == 1
            old_attempt = proc.attempt_id
            # Simulate a retry superseding the queued attempt_id before drain runs.
            kernel.processes[proc.process_id].attempt_id = old_attempt + "-retry"
            assert await worker.drain() == []
            assert worker.pending() == ()
            assert stub.calls == 0

            # 2. publication_in_progress left by a prior crash is logged for operator reconciliation
            #    and removed from the queue (not retried or dead-lettered).
            proc2 = await run_completed("crash-work")
            assert worker.scan() == 1

            stub.fail = RuntimeError("simulated mid-flight crash")
            with pytest.raises(RuntimeError, match="simulated mid-flight crash"):
                await worker.drain()
            # The row in publications now has receipt=NULL; next drain sees publication_in_progress.
            stub.fail = None
            with caplog.at_level(logging.ERROR, logger="praxis.host.publication"):
                done = await worker.drain()
            assert len(done) == 1
            assert done[0][0] == proc2.process_id
            assert done[0][1].status == "unavailable"
            assert done[0][1].reason == "publication_in_progress"
            assert worker.pending() == ()
            assert worker.dead_letters() == ()
            assert any("needs operator reconciliation" in rec.message for rec in caplog.records)

            # 3. Exhausting max_attempts moves the publication to dead-letter storage.
            proc3 = await run_completed("dead-letter-work")
            assert worker.scan() == 1
            stub.fail = TransportError("transport_unavailable")
            first = await worker.drain()
            assert first[0][1].status == "unavailable" and worker.pending()[0][2] == 1
            now[0] += 10.0
            second = await worker.drain()
            assert second[0][1].status == "unavailable"
            assert worker.pending() == ()
            assert worker.dead_letters() == ((proc3.process_id, proc3.attempt_id, 2, "noesis_transport_unavailable"),)

            # 4. Rejected publications are logged and removed from the queue without retrying.
            proc4 = await run_completed("rejected-work")
            assert worker.scan() == 1
            stub.fail = TransportError("http_error", status=400)
            with caplog.at_level(logging.WARNING, logger="praxis.host.publication"):
                rej = await worker.drain()
            assert rej[0][0] == proc4.process_id
            assert rej[0][1].status == "rejected"
            assert worker.pending() == ()
            assert any("rejected (noesis_http_error)" in rec.message for rec in caplog.records)
            stub.fail = None

            # 5. Worker.run() catches unexpected errors from run_once() and keeps running until stop().
            calls = 0
            original_run_once = worker.run_once

            async def flaky_run_once():
                nonlocal calls
                calls += 1
                if calls == 1:
                    raise RuntimeError("transient db error")
                worker.stop()
                return await original_run_once()

            worker.run_once = flaky_run_once  # type: ignore[method-assign]
            with caplog.at_level(logging.ERROR, logger="praxis.host.publication"):
                await asyncio.wait_for(worker.run(), timeout=2.0)
            assert calls == 2
            assert any("publication worker iteration failed" in rec.message for rec in caplog.records)
        finally:
            store.close()

    asyncio.run(exercise())
