"""Contract tests for Ed25519 verification/signing and signed approval decisions."""

import base64
import hashlib
import json
from dataclasses import replace

import pytest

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
from praxis.kernel import ed25519
from praxis.kernel.capabilities import Resource
from praxis.kernel.effects import Effect, EffectAuthority, EffectKind, EffectStatus

SEED_1 = bytes.fromhex("9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60")
SEED_2 = bytes.fromhex("4ccd089b28ff96da9db6c346ec114e0f5b8a319f35aba624da8cf6ed4fb8a6fb")
SEED_3 = bytes.fromhex("c5aa8df43f9f837bedb7442f31dcb7b166d38535076f094b85ce3a2e0b4458f7")

RFC_VECTORS = [
    (
        SEED_1,
        b"",
        bytes.fromhex("d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a"),
        bytes.fromhex(
            "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e06522490155"
            "5fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b"
        ),
    ),
    (
        SEED_2,
        b"\x72",
        bytes.fromhex("3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c"),
        bytes.fromhex(
            "92a009a9f0d4cab8720e820b5f642540a2b27b5416503f8fb3762223ebdb69da"
            "085ac1e43e15996e458f3613d0f11d8c387b2eaeb4302aeeb00d291612bb0c00"
        ),
    ),
    (
        SEED_3,
        b"\xaf\x82",
        bytes.fromhex("fc51cd8e6218a1a38da47ed00230f0580816ed13ba3303ac5deb911548908025"),
        bytes.fromhex(
            "6291d657deec24024827e69c3abe01a30ce548a284743a445e3680d7db5ac3ac"
            "18ff9b538d16f290ae67f760984dc6594a7c15e9716ed28dc027beceea1ec40a"
        ),
    ),
]


def sample_effect(
    *,
    effect_id: str = "e1",
    process_id: str = "p1",
    attempt_id: str = "a1",
    target: str = "ops",
    payload: dict[str, object] | None = None,
    version: int = 0,
    status: EffectStatus = EffectStatus.PROPOSED,
    idempotency_key: str = "k1",
) -> Effect:
    body = {"text": "héllo", "metadata": {"b": 2, "a": 1}} if payload is None else dict(payload)
    return Effect(
        process_id,
        attempt_id,
        EffectKind.MESSAGE_SEND,
        target,
        body,
        False,
        EffectAuthority(Resource.EFFECT, "apply", f"message:{target}"),
        effect_id=effect_id,
        idempotency_key=idempotency_key,
        status=status,
        version=version,
    )


def make_spki_b64(seed: bytes) -> str:
    return base64.b64encode(ed25519.SPKI_PREFIX + ed25519.public_key(seed)).decode("ascii")


def make_signer(seed: bytes, signer_id: str = "modulo-1", client: str = "review") -> DecisionSigner:
    return DecisionSigner(signer_id, client, ed25519.public_key(seed))


def build_statement(effect: Effect, seed: bytes, **overrides: str) -> str:
    signer = make_signer(seed)
    comment = overrides.get("comment", "Looks good")
    values: dict[str, str] = {
        "format": FORMAT,
        "keyId": signer.key_id,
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
        "commentDigest": hashlib.sha256(comment.encode("utf-8")).hexdigest(),
        "decidedAt": "2026-12-16T12:00:00.000Z",
        "idempotencyKey": "idem-1",
    }
    values.update(overrides)
    return json.dumps([values[name] for name in FIELDS], ensure_ascii=False, separators=(",", ":"))


def sign_envelope(statement: str, seed: bytes, *, key_id: str | None = None) -> dict[str, object]:
    signer = make_signer(seed)
    sig = base64.b64encode(ed25519.sign(seed, statement.encode("utf-8"))).decode("ascii")
    return {
        "formatVersion": 1,
        "algorithm": "Ed25519",
        "keyId": signer.key_id if key_id is None else key_id,
        "statement": statement,
        "signature": sig,
    }


def test_ed25519_rfc8032_vectors_constants_and_determinism() -> None:
    assert ed25519.L == 2**252 + 27742317777372353535851937790883648493
    assert ed25519.SPKI_PREFIX == bytes.fromhex("302a300506032b6570032100")

    for seed, message, expected_pub, expected_sig in RFC_VECTORS:
        pub = ed25519.public_key(seed)
        sig = ed25519.sign(seed, message)
        assert pub == expected_pub
        assert sig == expected_sig
        assert ed25519.sign(seed, message) == sig
        assert ed25519.verify(pub, message, sig) is True


def test_ed25519_rejects_malleable_s_tampered_inputs_and_invalid_points() -> None:
    pub = ed25519.public_key(SEED_1)
    msg = b"praxis decision payload"
    sig = ed25519.sign(SEED_1, msg)
    assert ed25519.verify(pub, msg, sig) is True

    # Flip a bit in message, R, S, and public key.
    assert ed25519.verify(pub, b"praxis decision payloae", sig) is False
    bad_r = bytes([sig[0] ^ 1]) + sig[1:]
    bad_s = sig[:32] + bytes([sig[32] ^ 1]) + sig[33:]
    bad_pub = bytes([pub[0] ^ 1]) + pub[1:]
    assert ed25519.verify(pub, msg, bad_r) is False
    assert ed25519.verify(pub, msg, bad_s) is False
    assert ed25519.verify(bad_pub, msg, sig) is False

    # Non-canonical S >= L must be rejected (including exact boundary L and L + 1).
    s_int = int.from_bytes(sig[32:], "little")
    for non_canonical in (ed25519.L, ed25519.L + 1, s_int + ed25519.L, (1 << 256) - 1):
        malleated = sig[:32] + non_canonical.to_bytes(32, "little")
        assert ed25519.verify(pub, msg, malleated) is False

    # Wrong lengths for public key and signature.
    assert ed25519.verify(pub[:-1], msg, sig) is False
    assert ed25519.verify(pub + b"\x00", msg, sig) is False
    assert ed25519.verify(pub, msg, sig[:-1]) is False
    assert ed25519.verify(pub, msg, sig + b"\x00") is False

    # Field prime P = 2^255 - 19: y >= P cannot decompress.
    y_eq_p = (2**255 - 19).to_bytes(32, "little")
    assert ed25519.verify(y_eq_p, msg, sig) is False
    assert ed25519.verify(pub, msg, y_eq_p + sig[32:]) is False

    # Seed length edges for public_key.
    for bad_seed in (b"", b"\x00" * 31, b"\x00" * 33):
        with pytest.raises(ValueError, match="32 bytes"):
            ed25519.public_key(bad_seed)


def test_decisions_constants_error_and_effect_digest_canonicalization() -> None:
    assert FORMAT == "modulo.approval.decision.v1"
    assert MAX_STATEMENT == 32768
    assert len(FIELDS) == 19
    assert FIELDS[0] == "format"
    assert FIELDS[-1] == "idempotencyKey"

    err = DecisionError(409, "decision_requestId_mismatch")
    assert isinstance(err, ValueError)
    assert err.status == 409
    assert err.code == "decision_requestId_mismatch"
    assert str(err) == "decision_requestId_mismatch"

    base = sample_effect()
    expected = "a1fb7b2b84db1a0b8d3818d2d15c7f9dbe640bacb6e508408010f1f384ba256d"
    assert effect_digest(base) == expected

    # Key order in payload and non-content fields (version, status, idempotency_key) do not alter digest.
    reordered = sample_effect(
        payload={"metadata": {"a": 1, "b": 2}, "text": "héllo"},
        version=4,
        status=EffectStatus.APPROVED,
        idempotency_key="different-key",
    )
    assert effect_digest(reordered) == expected

    # Changing any bound field alters the digest.
    for variant in (
        sample_effect(effect_id="e2"),
        sample_effect(process_id="p2"),
        sample_effect(attempt_id="a2"),
        sample_effect(target="alerts"),
        sample_effect(payload={"text": "hello", "metadata": {"a": 1, "b": 2}}),
    ):
        assert effect_digest(variant) != expected


def test_parse_signer_valid_and_invalid_inputs() -> None:
    signer = parse_signer(0, {"id": "modulo-1", "client": "review", "public_key": make_spki_b64(SEED_1)})
    assert isinstance(signer, DecisionSigner)
    assert signer.id == "modulo-1"
    assert signer.client == "review"
    assert signer.public_key == ed25519.public_key(SEED_1)
    assert signer.key_id == hashlib.sha256(ed25519.SPKI_PREFIX + ed25519.public_key(SEED_1)).hexdigest()

    bad_spki_prefix = base64.b64encode(b"\x00" * 12 + ed25519.public_key(SEED_1)).decode("ascii")
    short_spki = base64.b64encode(ed25519.SPKI_PREFIX + ed25519.public_key(SEED_1)[:-1]).decode("ascii")
    long_spki = base64.b64encode(ed25519.SPKI_PREFIX + ed25519.public_key(SEED_1) + b"\x00").decode("ascii")

    invalid_cases = [
        ("not-a-dict", "decision_signers[2]"),
        ({"id": "s1", "client": "review"}, "decision_signers[2]"),
        ({"id": "s1", "client": "review", "public_key": make_spki_b64(SEED_1), "extra": 1}, "decision_signers[2]"),
        ({"id": "   ", "client": "review", "public_key": make_spki_b64(SEED_1)}, "decision_signers[2]"),
        ({"id": "s1", "client": "", "public_key": make_spki_b64(SEED_1)}, "decision_signers[2]"),
        ({"id": 123, "client": "review", "public_key": make_spki_b64(SEED_1)}, "decision_signers[2]"),
        ({"id": "s1", "client": "review", "public_key": "not!base64"}, "decision_signers[2].public_key"),
        ({"id": "s1", "client": "review", "public_key": bad_spki_prefix}, "decision_signers[2].public_key"),
        ({"id": "s1", "client": "review", "public_key": short_spki}, "decision_signers[2].public_key"),
        ({"id": "s1", "client": "review", "public_key": long_spki}, "decision_signers[2].public_key"),
    ]
    for data, expected_prefix in invalid_cases:
        with pytest.raises(ValueError, match=expected_prefix.replace("[", r"\[").replace("]", r"\]")):
            parse_signer(2, data)


def test_authenticate_enforces_envelope_signature_size_boundary_and_statement() -> None:
    eff = sample_effect()
    signer_1 = make_signer(SEED_1, "s1", "review")
    signer_2 = make_signer(SEED_2, "s2", "audit")
    signers = (signer_1, signer_2)

    valid_stmt = build_statement(eff, SEED_2, comment="Checked")
    signed = authenticate(sign_envelope(valid_stmt, SEED_2), signers)
    assert signed.signer == signer_2
    assert signed.fields["actor"] == "bob"
    assert signed.statement_digest == hashlib.sha256(valid_stmt.encode("utf-8")).hexdigest()

    # Exact MAX_STATEMENT byte boundary: accepted at MAX_STATEMENT, rejected at MAX_STATEMENT + 1.
    empty_comment_stmt = build_statement(eff, SEED_1, comment="")
    overhead = len(empty_comment_stmt.encode("utf-8"))
    exact_comment = "a" * (MAX_STATEMENT - overhead)
    exact_stmt = build_statement(eff, SEED_1, comment=exact_comment)
    assert len(exact_stmt.encode("utf-8")) == MAX_STATEMENT
    assert authenticate(sign_envelope(exact_stmt, SEED_1), signers).fields["comment"] == exact_comment

    over_stmt = build_statement(eff, SEED_1, comment=exact_comment + "x")
    assert len(over_stmt.encode("utf-8")) == MAX_STATEMENT + 1
    with pytest.raises(DecisionError) as over_exc:
        authenticate(sign_envelope(over_stmt, SEED_1), signers)
    assert (over_exc.value.status, over_exc.value.code) == (403, "decision_signature_invalid")

    # Multibyte UTF-8 pushes byte length past MAX_STATEMENT even when char count is below MAX_STATEMENT.
    utf8_comment = "é" * ((MAX_STATEMENT - overhead) // 2 + 1)
    utf8_stmt = build_statement(eff, SEED_1, comment=utf8_comment)
    assert len(utf8_stmt) < MAX_STATEMENT
    assert len(utf8_stmt.encode("utf-8")) > MAX_STATEMENT
    with pytest.raises(DecisionError) as utf8_exc:
        authenticate(sign_envelope(utf8_stmt, SEED_1), signers)
    assert (utf8_exc.value.status, utf8_exc.value.code) == (403, "decision_signature_invalid")

    # Envelope and signature failures.
    base_env = sign_envelope(build_statement(eff, SEED_1), SEED_1)
    error_cases: list[tuple[object, int, str]] = [
        (["not-dict"], 422, "invalid_decision_envelope"),
        ({**base_env, "algorithm": "RSA"}, 422, "invalid_decision_envelope"),
        ({**base_env, "formatVersion": 2}, 422, "invalid_decision_envelope"),
        ({**base_env, "statement": 123}, 422, "invalid_decision_envelope"),
        ({**base_env, "signature": None}, 422, "invalid_decision_envelope"),
        ({**base_env, "keyId": 42}, 422, "invalid_decision_envelope"),
        (sign_envelope(build_statement(eff, SEED_3), SEED_3), 403, "decision_signer_unknown"),
        ({**base_env, "signature": "%%%invalid%%%"}, 422, "invalid_decision_signature"),
        ({**base_env, "statement": base_env["statement"] + " "}, 403, "decision_signature_invalid"),
        (sign_envelope("{not json", SEED_1), 422, "invalid_decision_statement"),
        (sign_envelope(json.dumps({"not": "a list"}), SEED_1), 422, "invalid_decision_statement"),
        (sign_envelope(json.dumps(["short"] * (len(FIELDS) - 1)), SEED_1), 422, "invalid_decision_statement"),
        (sign_envelope(json.dumps(["x"] * (len(FIELDS) - 1) + [1]), SEED_1), 422, "invalid_decision_statement"),
        (sign_envelope(build_statement(eff, SEED_1, format="other.v1"), SEED_1), 422, "invalid_decision_statement"),
        (sign_envelope(build_statement(eff, SEED_1, keyId=signer_2.key_id), SEED_1), 422, "invalid_decision_statement"),
        (sign_envelope(build_statement(eff, SEED_1, outcome="ABSTAIN"), SEED_1), 422, "invalid_decision_statement"),
        (sign_envelope(build_statement(eff, SEED_1, actor=""), SEED_1), 422, "invalid_decision_statement"),
        (sign_envelope(build_statement(eff, SEED_1, idempotencyKey=""), SEED_1), 422, "invalid_decision_statement"),
    ]
    for envelope, expected_status, expected_code in error_cases:
        with pytest.raises(DecisionError) as exc:
            authenticate(envelope, signers)
        assert (exc.value.status, exc.value.code) == (expected_status, expected_code)


def test_bind_and_verify_check_effect_binding_revision_and_comment_defaults() -> None:
    eff = sample_effect(version=2)
    signer = make_signer(SEED_1, "modulo-1", "review")
    signers = (signer,)

    # APPROVE with whitespace-only comment falls back to "approve".
    approve_env = sign_envelope(build_statement(eff, SEED_1, outcome="APPROVE", comment="   \t "), SEED_1)
    approved = verify(approve_env, eff, signers)
    assert approved.approved is True
    assert approved.actor == "review/bob"
    assert approved.reason == "approve"
    assert approved.idempotency_key == "idem-1"
    assert approved.statement_digest == hashlib.sha256(str(approve_env["statement"]).encode("utf-8")).hexdigest()

    # REJECT with whitespace comment falls back to "reject"; non-empty comment is stripped.
    reject_blank = verify(
        sign_envelope(build_statement(eff, SEED_1, outcome="REJECT", comment=" "), SEED_1),
        eff,
        signers,
    )
    assert reject_blank.approved is False
    assert reject_blank.reason == "reject"

    trimmed = verify(
        sign_envelope(build_statement(eff, SEED_1, outcome="APPROVE", comment="  ship it  "), SEED_1),
        eff,
        signers,
    )
    assert trimmed.reason == "ship it"

    # revision=True rejects version mismatch; revision=False allows advanced version on same effect content.
    signed = authenticate(approve_env, signers)
    later = replace(eff, version=3, status=EffectStatus.APPROVED)
    with pytest.raises(DecisionError) as rev_exc:
        bind(signed, later, revision=True)
    assert (rev_exc.value.status, rev_exc.value.code) == (409, "decision_requestRevision_mismatch")

    redriven = bind(signed, later, revision=False)
    assert redriven.approved is True
    assert redriven.actor == "review/bob"

    # All other bound fields are still enforced even with revision=False.
    mismatches = [
        ({"requestId": "other-effect"}, "decision_requestId_mismatch"),
        ({"runId": "other-process"}, "decision_runId_mismatch"),
        ({"runAttempt": "other-attempt"}, "decision_runAttempt_mismatch"),
        ({"evidenceDigest": "f" * 64}, "decision_evidenceDigest_mismatch"),
    ]
    for overrides, expected_code in mismatches:
        bad_signed = authenticate(sign_envelope(build_statement(eff, SEED_1, **overrides), SEED_1), signers)
        with pytest.raises(DecisionError) as exc:
            bind(bad_signed, later, revision=False)
        assert (exc.value.status, exc.value.code) == (409, expected_code)
