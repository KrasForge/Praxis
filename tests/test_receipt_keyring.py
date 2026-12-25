"""Multi-key Ed25519 receipt verification ring & key-rotation sabotage tests (OIKOS-205)."""

import base64
import json

import pytest

from praxis.kernel import ed25519, receipts
from praxis.kernel.receipts import ReceiptSigner, TrustedKey, TrustedKeyRing, load_trusted_keys
from praxis.kernel.spec import ProcessSpec


def _make_receipt(signer: ReceiptSigner, issued_at: str, process_id: str = "proc-1") -> dict:
    doc = receipts.body(
        process_id=process_id,
        attempt_id="attempt-1",
        generation=1,
        spec=ProcessSpec("verify-work", "local"),
        state="completed",
        outcome={"status": "completed", "reason": "exit_zero"},
        verification={"approved": True, "snapshot_id": "snap-1"},
        artifacts=(("output.txt", "a" * 64, 42),),
        canonical_revision="rev-1",
        issued_at=issued_at,
    )
    return signer.sign(doc)


def test_key_ring_roundtrip_and_historical_rotation(tmp_path):
    old_signer = ReceiptSigner(b"\x11" * 32)
    new_signer = ReceiptSigner(b"\x22" * 32)

    ring = TrustedKeyRing((
        old_signer.trusted_key(retired_valid_until="2026-06-01T12:00:00Z"),
        new_signer.trusted_key(),
    ))
    ring_path = tmp_path / "trusted_keys.json"
    ring_path.write_text(ring.to_json(), encoding="utf-8")
    loaded = load_trusted_keys(ring_path)
    assert loaded == ring

    before = _make_receipt(old_signer, "2026-06-01T11:59:59+00:00")
    at_cutoff = _make_receipt(old_signer, "2026-06-01T12:00:00Z")
    after_cutoff = _make_receipt(old_signer, "2026-06-01T12:00:01Z")
    new_after = _make_receipt(new_signer, "2026-06-01T12:00:01Z")

    assert loaded.verify(before) is True
    assert loaded.verify(at_cutoff) is True
    assert loaded.verify(after_cutoff) is False
    assert loaded.verify(new_after) is True
    # receipts.verify accepts both raw bytes and TrustedKeyRing
    assert receipts.verify(before, loaded) is True
    assert receipts.verify(after_cutoff, loaded) is False
    assert receipts.verify(new_after, loaded) is True


def test_key_ring_accepts_spki_and_bare_keys_envelope(tmp_path):
    signer = ReceiptSigner(b"\x33" * 32)
    spki_b64 = base64.b64encode(ed25519.SPKI_PREFIX + signer.public_key).decode()
    path = tmp_path / "trusted_keys.json"
    path.write_text(
        json.dumps({"keys": [{"public_key": spki_b64, "retired_valid_until": "2026-07-01T00:00:00+00:00"}]}),
        encoding="utf-8",
    )
    ring = load_trusted_keys(path)
    assert ring.get(signer.key_id) is not None
    assert ring.verify(_make_receipt(signer, "2026-06-30T23:59:59Z")) is True
    assert ring.verify(_make_receipt(signer, "2026-07-01T00:00:00.000001Z")) is False


def test_sabotage_backdating_retired_receipt_fails_signature():
    """Editing issued_at on a post-retirement receipt to pre-date retired_valid_until fails verification."""
    old_signer = ReceiptSigner(b"\x44" * 32)
    ring = TrustedKeyRing((old_signer.trusted_key(retired_valid_until="2026-06-01T00:00:00Z"),))

    post_retirement = _make_receipt(old_signer, "2026-06-02T00:00:00Z")
    assert ring.verify(post_retirement) is False

    backdated = {**post_retirement, "issued_at": "2026-05-31T23:59:59Z"}
    assert ring.verify(backdated) is False


def test_sabotage_key_id_spoofing_to_active_key_fails():
    """Rewriting signature.key_id from a retired key to an active key must fail closed."""
    old_signer = ReceiptSigner(b"\x55" * 32)
    new_signer = ReceiptSigner(b"\x66" * 32)
    ring = TrustedKeyRing((
        old_signer.trusted_key(retired_valid_until="2026-06-01T00:00:00Z"),
        new_signer.trusted_key(),
    ))

    post_retirement = _make_receipt(old_signer, "2026-06-02T00:00:00Z")
    spoofed = {
        **post_retirement,
        "signature": {**post_retirement["signature"], "key_id": new_signer.key_id},
    }
    assert ring.verify(spoofed) is False


def test_sabotage_timezone_offset_bypass_and_naive_issued_at():
    """Timezone tricks cannot bypass retired_valid_until, and naive/malformed issued_at fails closed."""
    old_signer = ReceiptSigner(b"\x77" * 32)
    active_signer = ReceiptSigner(b"\x88" * 32)
    ring = TrustedKeyRing((
        old_signer.trusted_key(retired_valid_until="2026-06-01T12:00:00Z"),
        active_signer.trusted_key(),
    ))

    # 2026-06-01T11:30:00-01:00 == 2026-06-01T12:30:00Z (30 minutes AFTER cutoff!)
    offset_after = _make_receipt(old_signer, "2026-06-01T11:30:00-01:00")
    assert ring.verify(offset_after) is False

    # 2026-06-01T13:30:00+02:00 == 2026-06-01T11:30:00Z (30 minutes BEFORE cutoff)
    offset_before = _make_receipt(old_signer, "2026-06-01T13:30:00+02:00")
    assert ring.verify(offset_before) is True

    # Naive or malformed issued_at fails closed even on active or retired keys.
    for bad_ts in ("2026-05-01T00:00:00", "not-a-timestamp", ""):
        assert ring.verify(_make_receipt(old_signer, bad_ts)) is False
        assert ring.verify(_make_receipt(active_signer, bad_ts)) is False


def test_sabotage_unknown_key_refused():
    trusted = ReceiptSigner(b"\x99" * 32)
    rogue = ReceiptSigner(b"\xaa" * 32)
    ring = TrustedKeyRing((trusted.trusted_key(),))
    assert ring.verify(_make_receipt(rogue, "2026-06-01T00:00:00Z")) is False


def test_sabotage_malformed_trusted_keys_json_rejected_fail_closed():
    signer = ReceiptSigner(b"\xbb" * 32)
    pub_b64 = base64.b64encode(signer.public_key).decode()
    other = ReceiptSigner(b"\xcc" * 32)

    # Duplicate key_id trying to smuggle an active copy of a retired key
    with pytest.raises(ValueError, match="duplicate key_id"):
        TrustedKeyRing.from_dict({
            "keys": [
                {"public_key": pub_b64, "retired_valid_until": "2026-01-01T00:00:00Z"},
                {"public_key": pub_b64},
            ],
        })

    # Mismatched key_id
    with pytest.raises(ValueError, match="key_id"):
        TrustedKeyRing.from_dict({"keys": [{"key_id": other.key_id, "public_key": pub_b64}]})

    # Naive or non-UTC retired_valid_until
    for bad_cutoff in ("2026-06-01T00:00:00", "2026-06-01T02:00:00+02:00", "garbage", 12345):
        with pytest.raises(ValueError, match="retired_valid_until"):
            TrustedKeyRing.from_dict({"keys": [{"public_key": pub_b64, "retired_valid_until": bad_cutoff}]})

    # Small-order Ed25519 identity point (rejected)
    small_order_b64 = base64.b64encode((1).to_bytes(32, "little")).decode()
    with pytest.raises(ValueError, match="Ed25519"):
        TrustedKeyRing.from_dict({"keys": [{"public_key": small_order_b64}]})

    # Unknown fields, empty keys, wrong schema/version/algorithm
    for bad_doc in (
        {"keys": []},
        {"schema": "praxis.trusted-keys", "keys": [{"public_key": pub_b64}]},
        {"schema": "other", "schema_version": 1, "keys": [{"public_key": pub_b64}]},
        {"schema": "praxis.trusted-keys", "schema_version": 2, "keys": [{"public_key": pub_b64}]},
        {"keys": [{"public_key": pub_b64, "extra": True}]},
        {"keys": [{"algorithm": "rsa", "public_key": pub_b64}]},
        {"extra": 1, "keys": [{"public_key": pub_b64}]},
    ):
        with pytest.raises(ValueError):
            TrustedKeyRing.from_dict(bad_doc)

    # Duplicate JSON keys rejected by strict parser
    dup_json = (
        '{"keys": [{"public_key": "' + pub_b64 + '", '
        '"retired_valid_until": "2026-01-01T00:00:00Z", "retired_valid_until": null}]}'
    )
    with pytest.raises(ValueError):
        TrustedKeyRing.from_json(dup_json)

    # Direct TrustedKey construction also rejects naive datetime
    from datetime import datetime

    with pytest.raises(ValueError, match="retired_valid_until"):
        TrustedKey(signer.public_key, retired_valid_until=datetime(2026, 6, 1, 0, 0, 0))
