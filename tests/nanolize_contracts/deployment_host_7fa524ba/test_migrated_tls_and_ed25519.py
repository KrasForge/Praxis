"""Migrated public-interface tests for adapter TLS contexts and Ed25519 edge cases."""

import ssl
from pathlib import Path
from typing import Any

import pytest

from praxis.effects.git import GitCommitAdapter
from praxis.effects.webhook import WebhookMessageAdapter
from praxis.executors.fake import FakeExecutor
from praxis.host.config import parse_host_config
from praxis.host.effects import build_adapters
from praxis.kernel import ed25519
from praxis.kernel.effect_service import EffectService
from praxis.kernel.effects import EffectKind
from praxis.kernel.runtime import Kernel
from praxis.observability.redaction import RedactionPolicy
from praxis.storage.sqlite import SQLiteStore
from praxis.workspaces.local import LocalWorkspaces

BASE_DIGEST = "0" * 64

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


def adapters_for(tmp_path: Path, effects: list[dict[str, Any]]) -> dict[EffectKind, Any]:
    tmp_path.mkdir(parents=True, exist_ok=True)
    cfg = parse_host_config(
        {
            "data_dir": str(tmp_path / "data"),
            "clients": [{"id": "modulo", "token_sha256": BASE_DIGEST, "roles": ["submit", "read"]}],
            "effects": effects,
        }
    )
    store = SQLiteStore(tmp_path / "runtime.db")
    try:
        kernel = Kernel(store, LocalWorkspaces(tmp_path / "ws"), {"fake": FakeExecutor()})
        service = EffectService(store, kernel.authority)
        return build_adapters(cfg, kernel, lambda: service, {}, RedactionPolicy())
    finally:
        store.close()


def test_effect_adapter_ssl_handles_git_http_https_and_mtls(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    repo.mkdir()
    git_adapters = adapters_for(
        tmp_path / "git",
        [{"kind": "git_commit", "adapter": "git", "repositories": {"main": str(repo)}}],
    )
    assert isinstance(git_adapters[EffectKind.GIT_COMMIT], GitCommitAdapter)

    http_adapters = adapters_for(
        tmp_path / "http",
        [{"kind": "message_send", "adapter": "webhook", "base_url": "http://127.0.0.1:8080"}],
    )
    http_webhook = http_adapters[EffectKind.MESSAGE_SEND]
    assert isinstance(http_webhook, WebhookMessageAdapter)
    assert http_webhook.transport.ssl_context is None

    https_adapters = adapters_for(
        tmp_path / "https",
        [{"kind": "message_send", "adapter": "webhook", "base_url": "https://hooks.example"}],
    )
    plain_https = https_adapters[EffectKind.MESSAGE_SEND].transport.ssl_context
    assert isinstance(plain_https, ssl.SSLContext)
    assert plain_https.minimum_version == ssl.TLSVersion.TLSv1_2

    ca_file = tmp_path / "ca.pem"
    cert_file = tmp_path / "client.pem"
    key_file = tmp_path / "client.key"
    ca_file.write_text(CA_CERT_PEM, encoding="utf-8")
    cert_file.write_text(CLIENT_CERT_PEM, encoding="utf-8")
    key_file.write_text(CLIENT_KEY_PEM, encoding="utf-8")

    mtls_adapters = adapters_for(
        tmp_path / "mtls",
        [
            {
                "kind": "message_send",
                "adapter": "webhook",
                "base_url": "https://hooks.example",
                "ca_file": str(ca_file),
                "client_certfile": str(cert_file),
                "client_keyfile": str(key_file),
            }
        ],
    )
    mtls = mtls_adapters[EffectKind.MESSAGE_SEND].transport.ssl_context
    assert isinstance(mtls, ssl.SSLContext)
    assert mtls.minimum_version == ssl.TLSVersion.TLSv1_2


def test_ed25519_identity_point_short_inputs_and_seed_length() -> None:
    # y = 1 gives x^2 = 0: sign=0 recovers x=0, sign=1 fails recovery.
    identity_even = (1).to_bytes(32, "little")
    identity_odd = (1 | (1 << 255)).to_bytes(32, "little")
    sig = b"\x00" * 64
    assert not ed25519.verify(identity_even, b"msg", sig)
    assert not ed25519.verify(identity_odd, b"msg", sig)
    assert not ed25519.verify(b"too-short", b"msg", sig)
    assert not ed25519.verify(identity_even, b"msg", b"too-short")
    with pytest.raises(ValueError, match="32 bytes"):
        ed25519.public_key(b"short")
