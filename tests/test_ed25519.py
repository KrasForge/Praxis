"""The stdlib Ed25519 verifier against RFC 8032 section 7.1 and Modulo's approval vectors."""

import base64
import json
from pathlib import Path

import pytest

from praxis.host.config import HostConfigError, parse_host_config
from praxis.host.decisions import DecisionError, authenticate, parse_signer
from praxis.kernel import ed25519

RFC8032 = [  # (secret seed, public key, message, signature), TEST 1, TEST 2, TEST 3
    ("9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60",
     "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a", "",
     "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e065224901555fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b"),
    ("4ccd089b28ff96da9db6c346ec114e0f5b8a319f35aba624da8cf6ed4fb8a6fb",
     "3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c", "72",
     "92a009a9f0d4cab8720e820b5f642540a2b27b5416503f8fb3762223ebdb69da085ac1e43e15996e458f3613d0f11d8c387b2eaeb4302aeeb00d291612bb0c00"),
    ("c5aa8df43f9f837bedb7442f31dcb7b166d38535076f094b85ce3a2e0b4458f7",
     "fc51cd8e6218a1a38da47ed00230f0580816ed13ba3303ac5deb911548908025", "af82",
     "6291d657deec24024827e69c3abe01a30ce548a284743a445e3680d7db5ac3ac18ff9b538d16f290ae67f760984dc6594a7c15e9716ed28dc027beceea1ec40a"),
]
VECTORS = json.loads((Path(__file__).parent / "fixtures" / "modulo" / "approval-vectors.json").read_text())


@pytest.mark.parametrize(("seed", "public", "message", "signature"), RFC8032)
def test_rfc8032_vectors(seed, public, message, signature):
    seed_b, public_b, message_b, signature_b = (bytes.fromhex(v) for v in (seed, public, message, signature))
    assert ed25519.public_key(seed_b) == public_b
    assert ed25519.sign(seed_b, message_b) == signature_b
    assert ed25519.verify(public_b, message_b, signature_b)
    assert not ed25519.verify(public_b, message_b + b"!", signature_b)
    flipped = bytearray(signature_b)
    flipped[5] ^= 1
    assert not ed25519.verify(public_b, message_b, bytes(flipped))


def test_malformed_inputs_are_rejected_not_raised():
    public = bytes.fromhex(RFC8032[0][1])
    assert not ed25519.verify(public[:31], b"", bytes(64))
    assert not ed25519.verify(public, b"", bytes(63))
    high_s = bytes(32) + (ed25519.L).to_bytes(32, "little")  # non-canonical S (malleability)
    assert not ed25519.verify(public, b"", high_s)
    assert not ed25519.verify(b"\xff" * 32, b"", bytes(64))


@pytest.mark.parametrize("vector", VECTORS, ids=lambda v: v["fields"]["outcome"])
def test_modulo_signed_decisions_verify(vector):
    envelope = vector["envelope"]
    signer = parse_signer(0, {"id": "modulo", "client": "review", "public_key": envelope["publicKey"]})
    assert signer.key_id == envelope["keyId"]
    signed = authenticate(envelope, (signer,))
    assert signed.fields["requestId"] == vector["fields"]["requestId"]
    assert envelope["statement"] == vector["canonical"]


def test_a_key_not_in_host_toml_is_refused_even_if_the_envelope_carries_it():
    envelope = VECTORS[0]["envelope"]
    other = parse_signer(0, {"id": "x", "client": "review", "public_key": base64.b64encode(
        ed25519.SPKI_PREFIX + ed25519.public_key(bytes(32))).decode()})
    with pytest.raises(DecisionError) as raised:
        authenticate(envelope, (other,))
    assert raised.value.code == "decision_signer_unknown"


def test_decision_signers_are_validated_in_host_toml(tmp_path):
    key = VECTORS[0]["envelope"]["publicKey"]
    base = {"data_dir": str(tmp_path), "clients": [{"id": "review", "token_sha256": "0" * 64, "roles": ["approve"]}]}
    config = parse_host_config({**base, "decision_signers": [{"id": "m", "client": "review", "public_key": key}]})
    assert config.decision_signers[0].key_id == VECTORS[0]["envelope"]["keyId"]
    for bad in ([{"id": "m", "client": "review", "public_key": "AAAA"}],
                [{"id": "m", "client": "review"}],
                [{"id": "m", "client": "review", "public_key": key}, {"id": "n", "client": "review", "public_key": key}]):
        with pytest.raises(HostConfigError):
            parse_host_config({**base, "decision_signers": bad})
