"""Migrated public-interface tests for effect credentials and remote transport wiring."""

import hashlib
import ssl
from pathlib import Path
from typing import Any

import pytest

from praxis.effects.artifact import ArtifactPublishAdapter
from praxis.effects.git import GitCommitAdapter
from praxis.effects.webhook import WebhookMessageAdapter
from praxis.executors.fake import FakeExecutor
from praxis.host.app import build_host
from praxis.host.auth import token_digest
from praxis.host.config import parse_host_config
from praxis.host.effects import build_adapters
from praxis.host.remote import RemoteConfigError, build_remote, parse_remote
from praxis.kernel.effect_service import EffectService
from praxis.kernel.effects import EffectKind
from praxis.kernel.runtime import Kernel
from praxis.observability.redaction import RedactionPolicy
from praxis.remote.workers import Worker, WorkerError
from praxis.storage.sqlite import SQLiteStore
from praxis.transport.http import HTTPTransport
from praxis.workspaces.local import LocalWorkspaces

BASE_DIGEST = "0" * 64
DISPATCH_TOKEN = "d" * 48

CA_CERT_PEM = """\
-----BEGIN CERTIFICATE-----
MIIBgzCCASmgAwIBAgIUbWPC9Dvd27cjGRNWb90ClcVuFqkwCgYIKoZIzj0EAwIw
DjEMMAoGA1UEAwwDY2ExMCAXDTI2MTIxNjIxMDQzMFoYDzIxMjYxMTIyMjEwNDMw
WjAOMQwwCgYDVQQDDANjYTEwWTATBgcqhkjOPQIBBggqhkjOPQMBBwNCAASBVOBm
ldiSEBMbiZCDZ4V+9STsDOCFdRDQgcI5keDqnNHLLXC12oj9eRTXXL9eXz+EH+ZV
Oal4KuD0qHm8ApxCo2MwYTAdBgNVHQ4EFgQUuWAIcWR4OqaXfGm1bEty5u2Xv7Mw
HwYDVR0jBBgwFoAUuWAIcWR4OqaXfGm1bEty5u2Xv7MwDwYDVR0TAQH/BAUwAwEB
/zAOBgNVHQ8BAf8EBAMCAQYwCgYIKoZIzj0EAwIDSAAwRQIhAO52vSGw8gad+NJK
9GTTxkKl+lEacOMS665uvdL5vZzPAiAGcyldFD2xmfkfwGCoPUg096hIdSRZsh+3
WsK/Iim4lA==
-----END CERTIFICATE-----
"""

CLIENT_CERT_PEM = """\
-----BEGIN CERTIFICATE-----
MIIBuzCCAWCgAwIBAgIUVFyI6zXXKOGk+0adIrQfU9fAwWEwCgYIKoZIzj0EAwIw
DjEMMAoGA1UEAwwDY2ExMCAXDTI2MTIxNjIxMDQzMFoYDzIxMjYxMTIyMjEwNDMw
WjAWMRQwEgYDVQQDDAtwcmF4aXMtdGVzdDBZMBMGByqGSM49AgEGCCqGSM49AwEH
A0IABL2RqC0Dmom8gwOR07RT3/Po+ia5MMHQ8+wiWxSK7G/mJ0TQvclbmmnUxY1E
0eo7yRy5tLArO5c//A/mfPubA5GjgZEwgY4wDAYDVR0TAQH/BAIwADAOBgNVHQ8B
Af8EBAMCB4AwHQYDVR0lBBYwFAYIKwYBBQUHAwEGCCsGAQUFBwMCMB0GA1UdDgQW
BBTBy5IJpeiz2xquO4X8HJzPVsEkwzAfBgNVHSMEGDAWgBS5YAhxZHg6ppd8abVs
S3Lm7Ze/szAPBgNVHREECDAGhwR/AAABMAoGCCqGSM49BAMCA0kAMEYCIQCIGx8K
pYvugBRqJYrxa/2rJPWwSkSMaRdPsgEUJKaFbQIhANouYa/D8ToNn33rl1PBsCgC
BZRgfUotJw0C5pjCauqe
-----END CERTIFICATE-----
"""

CLIENT_KEY_PEM = """\
-----BEGIN EC PRIVATE KEY-----
MHcCAQEEIDWi8pHJFlRbo2XcxPPRLslH+TBsCEpuP4mj6MCjgFD6oAoGCCqGSM49
AwEHoUQDQgAEvZGoLQOaibyDA5HTtFPf8+j6JrkwwdDz7CJbFIrsb+YnRNC9yVua
adTFjUTR6jvJHLm0sCs7lz/8D+Z8+5sDkQ==
-----END EC PRIVATE KEY-----
"""


def base_host_data(tmp_path: Path, **overrides: Any) -> dict[str, Any]:
    data: dict[str, Any] = {
        "data_dir": str(tmp_path / "data"),
        "clients": [
            {
                "id": "modulo",
                "token_sha256": BASE_DIGEST,
                "roles": ["submit", "read", "approve"],
                "delegate": True,
            },
        ],
    }
    data.update(overrides)
    return data


def build_effect_adapters(
    tmp_path: Path,
    effects: list[dict[str, Any]],
    environ: dict[str, str],
) -> tuple[dict[EffectKind, Any], RedactionPolicy]:
    tmp_path.mkdir(parents=True, exist_ok=True)
    cfg = parse_host_config(base_host_data(tmp_path, effects=effects))
    store = SQLiteStore(tmp_path / "runtime.db")
    try:
        kernel = Kernel(store, LocalWorkspaces(tmp_path / "ws"), {"fake": FakeExecutor()})
        service = EffectService(store, kernel.authority)
        redaction = RedactionPolicy()
        adapters = build_adapters(cfg, kernel, lambda: service, environ, redaction)
        return adapters, redaction
    finally:
        store.close()


def test_effect_adapter_credentials_env_file_none_and_empty_rejected(tmp_path: Path) -> None:
    env_effect = [
        {
            "kind": "message_send",
            "adapter": "webhook",
            "base_url": "https://hooks.example",
            "token_env": "HOOK_TOK",
        }
    ]
    adapters, redaction = build_effect_adapters(tmp_path / "env_ok", env_effect, {"HOOK_TOK": "secret-1"})
    webhook = adapters[EffectKind.MESSAGE_SEND]
    assert isinstance(webhook, WebhookMessageAdapter)
    assert webhook.transport.headers == {"Authorization": "Bearer secret-1"}
    assert redaction.scrub("leak secret-1 end") == "leak [REDACTED] end"

    with pytest.raises(ValueError, match="empty or missing"):
        build_effect_adapters(tmp_path / "env_missing", env_effect, {})
    with pytest.raises(ValueError, match="empty or missing"):
        build_effect_adapters(tmp_path / "env_empty", env_effect, {"HOOK_TOK": ""})

    tok_file = tmp_path / "token.txt"
    tok_file.write_text("file-secret\n", encoding="utf-8")
    file_effect = [
        {
            "kind": "artifact_publish",
            "adapter": "http_put",
            "base_url": "http://127.0.0.1:9001",
            "token_file": str(tok_file),
        }
    ]
    adapters, redaction = build_effect_adapters(tmp_path / "file_ok", file_effect, {})
    artifact = adapters[EffectKind.ARTIFACT_PUBLISH]
    assert isinstance(artifact, ArtifactPublishAdapter)
    assert artifact.store.headers == {"Authorization": "Bearer file-secret"}
    assert redaction.scrub("leak file-secret end") == "leak [REDACTED] end"

    empty_file = tmp_path / "empty.txt"
    empty_file.write_text("   \n", encoding="utf-8")
    empty_file_effect = [
        {
            "kind": "artifact_publish",
            "adapter": "http_put",
            "base_url": "http://127.0.0.1:9001",
            "token_file": str(empty_file),
        }
    ]
    with pytest.raises(ValueError, match="empty or missing"):
        build_effect_adapters(tmp_path / "file_empty", empty_file_effect, {})

    repo = tmp_path / "repo"
    repo.mkdir()
    none_effects = [
        {"kind": "git_commit", "adapter": "git", "repositories": {"main": str(repo)}},
        {"kind": "message_send", "adapter": "webhook", "base_url": "http://127.0.0.1:8080"},
    ]
    adapters, _ = build_effect_adapters(tmp_path / "none_ok", none_effects, {})
    assert isinstance(adapters[EffectKind.GIT_COMMIT], GitCommitAdapter)
    assert isinstance(adapters[EffectKind.MESSAGE_SEND], WebhookMessageAdapter)
    assert adapters[EffectKind.MESSAGE_SEND].transport.headers == {}


def test_remote_bearer_auth_client_ssl_and_transport_builder(tmp_path: Path) -> None:
    ca_pem = tmp_path / "ca.pem"
    client_pem = tmp_path / "client.pem"
    client_key = tmp_path / "client.key"
    ca_pem.write_text(CA_CERT_PEM, encoding="utf-8")
    client_pem.write_text(CLIENT_CERT_PEM, encoding="utf-8")
    client_key.write_text(CLIENT_KEY_PEM, encoding="utf-8")

    host = build_host(
        parse_host_config(
            {
                "data_dir": str(tmp_path / "host"),
                "clients": [
                    {
                        "id": "ops",
                        "token_sha256": token_digest("o" * 40),
                        "roles": ["admin"],
                    }
                ],
            }
        )
    )
    try:
        rc = parse_remote(
            {
                "executors": ["remote"],
                "dispatch_token_env": "PRAXIS_DISPATCH_TOKEN",
                "workers": [
                    {
                        "id": "w-http",
                        "url": "http://127.0.0.1:9443",
                        "token_sha256": hashlib.sha256(b"token").hexdigest(),
                    },
                    {
                        "id": "w-https-ca",
                        "url": "https://worker-ca.internal:9443",
                        "token_sha256": "2" * 64,
                        "ca_file": str(ca_pem),
                    },
                    {
                        "id": "w-https",
                        "url": "https://worker.internal:9443",
                        "token_sha256": "1" * 64,
                        "ca_file": str(ca_pem),
                        "client_certfile": str(client_pem),
                        "client_keyfile": str(client_key),
                    },
                ],
            },
            frozenset({"fake"}),
        )
        runtime = build_remote(rc, host.kernel, host.store, {"PRAXIS_DISPATCH_TOKEN": DISPATCH_TOKEN})

        with pytest.raises(WorkerError, match="worker_unauthorized"):
            runtime.registry.register("w-http", "inc-bad-scheme", 1, "Basic abc")
        with pytest.raises(WorkerError, match="worker_unauthorized"):
            runtime.registry.register("w-http", "inc-bad-token", 1, "Bearer wrong")

        registered = runtime.registry.register("w-http", "inc1", 1, "Bearer token")
        assert registered.worker_id == "w-http"
        assert registered.principal == "worker:w-http"

        http_t = runtime.scheduler.transports(Worker("w-http", "worker:w-http", "inc1"))
        assert isinstance(http_t, HTTPTransport)
        assert http_t.base_url == "http://127.0.0.1:9443"
        assert http_t.ssl_context is None
        assert http_t.headers["Authorization"] == "Bearer " + DISPATCH_TOKEN

        https_ca_t = runtime.scheduler.transports(Worker("w-https-ca", "worker:w-https-ca", "inc-ca"))
        assert isinstance(https_ca_t, HTTPTransport)
        assert isinstance(https_ca_t.ssl_context, ssl.SSLContext)
        assert https_ca_t.ssl_context.minimum_version == ssl.TLSVersion.TLSv1_2

        https_t = runtime.scheduler.transports(Worker("w-https", "worker:w-https", "inc2"))
        assert isinstance(https_t, HTTPTransport)
        assert https_t.base_url == "https://worker.internal:9443"
        assert isinstance(https_t.ssl_context, ssl.SSLContext)
        assert https_t.ssl_context.minimum_version == ssl.TLSVersion.TLSv1_2

        with pytest.raises(RemoteConfigError, match="unknown_worker"):
            runtime.scheduler.transports(Worker("w-missing", "worker:w-missing", "inc3"))
    finally:
        host.close()
