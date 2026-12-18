"""PRAXIS-02: signed reviewer decisions release a staged effect exactly once."""

import asyncio
import base64
import hashlib
import json

from praxis.host.app import build_host
from praxis.host.auth import token_digest
from praxis.host.decisions import effect_digest
from praxis.kernel import ed25519
from praxis.kernel.effects import Effect, EffectKind

from test_host_effects import MODULO, REVIEW, Sender, by_kind, call, host_config, submit

SEED = bytes.fromhex("9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60")
OTHER = bytes(range(32))
VIEWER = "v" * 40


def spki(seed):
    return base64.b64encode(ed25519.SPKI_PREFIX + ed25519.public_key(seed)).decode()


def config(tmp_path):
    base = host_config(tmp_path)
    data = {"data_dir": base.data_dir, "executors": ["local"],
            "clients": [{"id": "modulo", "token_sha256": token_digest(MODULO), "delegate": True,
                         "roles": ["submit", "read", "control", "approve", "publish", "health"]},
                        {"id": "review", "token_sha256": token_digest(REVIEW), "delegate": True, "roles": ["read", "approve"]},
                        {"id": "viewer", "token_sha256": token_digest(VIEWER), "delegate": True, "roles": ["read"]}],
            "effect_policy": [{"kind": "message_send", "target": "ops", "policy": "human",
                               "approvers": ["review/bob"], "separate_submitter": True}],
            "decision_signers": [{"id": "modulo-server", "client": "review", "public_key": spki(SEED)}]}
    from praxis.host.config import parse_host_config
    return parse_host_config(data)


PROPOSAL = {"1.json": json.dumps({"schema": "praxis.effect-proposal", "schema_version": 1, "kind": "message_send",
                                  "target": "ops", "payload": {"text": "shipped"}})}


def envelope(effect, *, seed=SEED, actor="bob", outcome="APPROVE", key="idem-1", comment="Looks right", digest=None):
    key_id = hashlib.sha256(ed25519.SPKI_PREFIX + ed25519.public_key(seed)).hexdigest()
    fields = ["modulo.approval.decision.v1", key_id, "decision-1", effect.effect_id, str(effect.version),
              effect.process_id, effect.attempt_id, "praxis-effect", "0" * 64, digest or effect_digest(effect),
              "0" * 64, "0" * 64, "1", actor, outcome, comment, hashlib.sha256(comment.encode()).hexdigest(),
              "2026-12-12T12:00:00.000Z", key]
    statement = json.dumps(fields, ensure_ascii=False, separators=(",", ":"))
    return {"formatVersion": 1, "algorithm": "Ed25519", "keyId": key_id, "statement": statement,
            "signature": base64.b64encode(ed25519.sign(seed, statement.encode())).decode()}


def staged(tmp_path, sender):
    async def go():
        host = build_host(config(tmp_path), effect_adapters={EffectKind.MESSAGE_SEND: sender})
        process_id = await submit(host, PROPOSAL)
        effect = Effect.from_json(json.dumps(by_kind(host, process_id)["message_send"]))
        return host, process_id, effect
    return go()


def decide(host, effect, body, token=REVIEW, user="bob"):
    return call(host.app, "POST", f"/v1/effects/{effect.effect_id}/decision", token, {"envelope": body}, user=user)


def test_a_signed_approval_applies_once_and_a_replay_returns_the_stored_receipt(tmp_path):
    async def go():
        sender = Sender()
        host, process_id, effect = await staged(tmp_path, sender)
        status, pending = await call(host.app, "GET", "/v1/effects/pending", REVIEW, user="bob")
        assert status == 200 and [e["effect_id"] for e in pending["effects"]] == [effect.effect_id]
        signed = envelope(effect)
        status, body = await decide(host, effect, signed)
        assert status == 200, body
        assert body["effect"]["status"] == "applied" and body["decision"]["actor"] == "review/bob"
        again = await decide(host, effect, signed)
        assert again == (200, body) and list(sender.sent.values()) == ["shipped"]          # executed once
        status, pending = await call(host.app, "GET", "/v1/effects/pending", REVIEW, user="bob")
        assert pending["effects"] == []
        events, _ = host.control.effect_events("review/bob", 0)
        assert [e.event.type for e in events][:2] == ["effect.proposed", "effect.approved"]
        host.close()
    asyncio.run(go())


def test_a_client_without_the_approve_role_is_refused_with_403(tmp_path):
    async def go():
        host, _, effect = await staged(tmp_path, Sender())
        status, body = await decide(host, effect, envelope(effect), token=VIEWER, user="bob")
        assert (status, body["error"]["code"]) == (403, "action_denied")
        status, _ = await call(host.app, "GET", "/v1/effects/pending", VIEWER, user="bob")
        assert status == 403
        host.close()
    asyncio.run(go())


def test_forged_rebound_or_unauthorized_decisions_are_refused_and_nothing_executes(tmp_path):
    async def go():
        sender = Sender()
        host, _, effect = await staged(tmp_path, sender)
        tampered = envelope(effect)
        tampered["statement"] = tampered["statement"].replace("Looks right", "Looks wrong")
        cases = [
            (tampered, 403, "decision_signature_invalid"),
            (envelope(effect, seed=OTHER), 403, "decision_signer_unknown"),
            (envelope(effect, digest="f" * 64), 409, "decision_evidenceDigest_mismatch"),
            (envelope(effect, actor="mallory", key="idem-m"), 403, "approver_not_authorized"),
        ]
        for body, status, code in cases:
            got_status, got = await decide(host, effect, body)
            assert (got_status, got["error"]["code"]) == (status, code), code
        assert sender.sent == {}
        await decide(host, effect, envelope(effect, key="idem-ok"))
        status, body = await decide(host, effect, envelope(effect, key="idem-ok", comment="different"))
        assert (status, body["error"]["code"]) == (409, "decision_idempotency_conflict")
        host.close()
    asyncio.run(go())


def test_a_crash_mid_effect_recovers_without_a_duplicate_side_effect(tmp_path):
    async def go():
        sender = Sender()
        sender.fail = True                                   # the send happens, then the connection drops
        host, process_id, effect = await staged(tmp_path, sender)
        signed = envelope(effect)
        status, body = await decide(host, effect, signed)
        assert body["effect"]["status"] == "applying" and body["receipt"]["reason"] == "application_uncertain"
        assert (status, body["error"]["code"]) == (409, "application_uncertain")  # never 200 while uncertain
        host.close()
        sender.fail = False
        restarted = build_host(config(tmp_path), effect_adapters={EffectKind.MESSAGE_SEND: sender})
        # The uncertain outcome was not stored: replaying re-drives the effect, which is never resent.
        status, body = await decide(restarted, effect, signed)
        assert status == 409 and body["effect"]["status"] == "applying" and len(sender.sent) == 1
        forged = envelope(effect, actor="mallory", key="idem-other")
        status, body = await decide(restarted, effect, forged)
        assert (status, body["error"]["code"]) == (409, "effect_already_decided")
        attempt = restarted.kernel.processes[process_id].attempt_id
        status, body = await call(restarted.app, "POST", f"/v1/processes/{process_id}/effects/{effect.effect_id}/reconcile",
                                  MODULO, {"attempt_id": attempt}, user="alice")
        assert body["effect"]["status"] == "applied" and len(sender.sent) == 1
        restarted.close()
    asyncio.run(go())


def test_a_rejection_is_recorded_and_never_executes(tmp_path):
    async def go():
        sender = Sender()
        host, _, effect = await staged(tmp_path, sender)
        status, body = await decide(host, effect, envelope(effect, outcome="REJECT", key="idem-r"))
        assert status == 200 and body["effect"]["status"] == "rejected" and body["receipt"] is None
        assert sender.sent == {}
        host.close()
    asyncio.run(go())


def test_the_effect_stream_resumes_from_a_cursor_and_hides_what_the_caller_may_not_see(tmp_path):
    async def go():
        host, _, effect = await staged(tmp_path, Sender())
        await decide(host, effect, envelope(effect))
        seen, cursor = host.control.effect_events("review/bob", 0)
        types = [e.event.type for e in seen]
        assert types == ["effect.proposed", "effect.approved", "effect.applying", "effect.applied"]
        resumed, _ = host.control.effect_events("review/bob", seen[1].cursor)
        assert [e.cursor for e in resumed] == [e.cursor for e in seen[2:]]           # no gap, no duplicate
        assert host.control.effect_events("review/bob", cursor)[0] == ()
        assert host.control.effect_events("review/carol", 0)[0] == ()               # not an approver, not the owner

        messages = []
        sent = asyncio.Event()

        async def receive():
            await sent.wait()
            return {"type": "http.disconnect"}

        async def send(message):
            messages.append(message)
            if sum(m.get("body", b"").count(b"event: praxis") for m in messages) >= 2:
                sent.set()
        scope = {"type": "http", "method": "GET", "path": "/v1/effects/events",
                 "query_string": f"after={seen[1].cursor}".encode(),
                 "headers": [(b"authorization", b"Bearer " + REVIEW.encode()), (b"x-praxis-on-behalf-of", b"bob")]}
        await asyncio.wait_for(host.app(scope, receive, send), 5)
        assert messages[0]["status"] == 200
        body = b"".join(m.get("body", b"") for m in messages[1:]).decode()
        assert f"id: {seen[2].cursor}" in body and f"id: {seen[1].cursor}\n" not in body
        host.close()
    asyncio.run(go())
