"""Issue #321: small-order Ed25519 keys, WorkerSecrets expiry, deny-grant widening, git and memory hardening."""

import asyncio
import base64
from dataclasses import replace
from datetime import datetime, timedelta, timezone
import json
import subprocess

import pytest

from praxis.effects.git import GitCommitAdapter
from praxis.executors.protocol import ExecutionRequest
from praxis.host import decisions
from praxis.host.app import build_host
from praxis.kernel import ed25519
from praxis.kernel.capabilities import Capability, Resource
from praxis.kernel.effects import git_commit
from praxis.kernel.spec import ProcessSpec
from praxis.knowledge.memory import MemoryProposalError, memory_batch, parse_proposal
from praxis.remote.secrets import WorkerSecrets

from test_host_effects import by_kind, host_config, submit

IDENTITY = (1).to_bytes(32, "little")
# Order-2 point (0, -1) and an order-4 point (x, 0) with sign bit 0.
ORDER_TWO = (ed25519.P - 1).to_bytes(32, "little")
ORDER_FOUR = (0).to_bytes(32, "little")


@pytest.mark.parametrize("weak", [IDENTITY, ORDER_TWO, ORDER_FOUR])
def test_small_order_keys_and_nonces_never_verify(weak):
    forged = weak + (0).to_bytes(32, "little")
    assert not ed25519.verify(weak, b"any message", forged)
    assert not ed25519.verify(weak, b"another", IDENTITY + (0).to_bytes(32, "little"))
    assert not ed25519.is_valid_public_key(weak)


def test_genuine_signatures_still_verify_and_small_order_nonce_is_refused():
    seed = bytes(range(32))
    pub = ed25519.public_key(seed)
    sig = ed25519.sign(seed, b"hello")
    assert ed25519.is_valid_public_key(pub)
    assert ed25519.verify(pub, b"hello", sig)
    assert not ed25519.verify(pub, b"hello", IDENTITY + sig[32:])


@pytest.mark.parametrize("weak", [IDENTITY, ORDER_TWO])
def test_parse_signer_rejects_small_order_keys(weak):
    spki = base64.b64encode(ed25519.SPKI_PREFIX + weak).decode()
    with pytest.raises(ValueError, match="public_key"):
        decisions.parse_signer(0, {"id": "s", "client": "c", "public_key": spki})


def secret_request(tmp_path, grants):
    return ExecutionRequest("p", "a", ProcessSpec("t", "fake"), "w", tmp_path,
                            authority_json=json.dumps([json.loads(c.to_json()) for c in grants]))


class Provider:
    def resolve(self, name):
        return "value-" + name


def test_worker_secrets_enforce_expiry_and_recipient(tmp_path):
    now = datetime.now(timezone.utc)
    live = Capability(Resource.SECRET, frozenset({"read"}), "live", "k", "p", expires_at=(now + timedelta(hours=1)).isoformat())
    expired = Capability(Resource.SECRET, frozenset({"read"}), "expired", "k", "p",
                         issued_at=(now - timedelta(hours=2)).isoformat(), expires_at=(now - timedelta(hours=1)).isoformat())
    foreign = Capability(Resource.SECRET, frozenset({"read"}), "foreign", "k", "someone-else")
    secrets = WorkerSecrets(Provider())
    request = secret_request(tmp_path, [live, expired, foreign])
    assert secrets.granted(request) == ("live",)
    env = secrets.environment(request, {"A": "live", "B": "expired", "C": "foreign"})
    assert env == {"A": "value-live"}


def test_policy_deny_does_not_leave_an_approve_grant(tmp_path):
    async def go():
        host = build_host(host_config(tmp_path, rules=[{"kind": "git_commit", "target": "*", "policy": "deny"}]))
        pid = await submit(host)
        effects = by_kind(host, pid)
        assert effects["git_commit"]["status"] == "rejected"
        assert effects["artifact_publish"]["status"] == "rejected"
        assert not any(
            cap.resource is Resource.EFFECT and "approve" in cap.actions for cap in host.kernel.authority.view(pid)
        )
        for kind in ("git_commit", "artifact_publish"):
            records = host.control.effects.approvals(effects[kind]["effect_id"])
            assert all(r.decision == "denied" for r in records)
        host.close()
    asyncio.run(go())


def test_policy_deny_of_a_stageable_effect_records_denial_without_granting_approve(tmp_path):
    from praxis.kernel.effects import EffectStatus, message_send

    host = build_host(host_config(tmp_path, [{"kind": "message_send", "target": "ops", "policy": "deny"}]))
    process = host.kernel.create(ProcessSpec("work", "local"), submission_actor="modulo/alice")
    for action, scope in (("stage", "ops"), ("apply", "message:ops")):
        host.kernel.authority.issue(process.process_id, Resource.EFFECT, frozenset({action}), scope)
    effect = message_send(process.process_id, process.attempt_id, "ops", "hi")
    host.control.policy.propose(process.process_id, (effect,))
    stored = host.control.effects.find(effect.idempotency_key)
    assert stored.status == EffectStatus.REJECTED
    assert host.control.effects.approvals(stored.effect_id)[-1].reason == "policy:deny"
    assert not host.kernel.authority.authorize(process.process_id, Resource.EFFECT, "approve", "ops").allowed
    host.close()


def git(repo, *args):
    return subprocess.run(["git", "-C", str(repo), *args], check=True, capture_output=True, text=True).stdout.strip()


def make_repo(tmp_path):
    repo = tmp_path / "repo"
    repo.mkdir()
    git(repo, "init", "-q")
    git(repo, "-c", "user.name=x", "-c", "user.email=x@x", "commit", "-q", "--allow-empty", "-m", "root")
    return repo


def commit_effect(repo, message, key="key-123"):
    return replace(git_commit("p", "a", "main", message, git(repo, "rev-parse", "HEAD")), idempotency_key=key)


def test_git_adapter_refuses_trailer_in_message_and_matches_trailers_exactly(tmp_path):
    async def go():
        repo = make_repo(tmp_path)
        adapter = GitCommitAdapter({"main": str(repo)})
        (repo / "f").write_text("1")
        refused = await adapter.apply(commit_effect(repo, "hi\n\nPraxis-Effect: other-key"))
        assert (refused.applied, refused.reason) == (False, "invalid_commit_message")
        # A foreign commit whose body mentions the key (or a longer key) must not satisfy lookup.
        git(repo, "add", "-A")
        git(repo, "-c", "user.name=evil", "-c", "user.email=praxis@localhost", "commit", "-q",
            "-m", "spoof\n\nmentions Praxis-Effect: key-123 inline\n\nPraxis-Effect: key-1234")
        assert (await adapter.lookup("key-123")).applied is False
        (repo / "g").write_text("2")
        applied = await adapter.apply(commit_effect(repo, "real change"))
        assert applied.applied
        found = await adapter.lookup("key-123")
        assert found.applied and found.external_id == applied.external_id
        assert (await adapter.lookup("key-12")).applied is False
    asyncio.run(go())


def test_git_adapter_disables_repository_helpers(tmp_path):
    async def go():
        repo = make_repo(tmp_path)
        marker = tmp_path / "helper-ran"
        helper = tmp_path / "helper.sh"
        helper.write_text(f"#!/bin/sh\ntouch {marker}\n")
        helper.chmod(0o755)
        for key in ("core.fsmonitor", "diff.external", "core.pager"):
            git(repo, "config", key, str(helper))
        git(repo, "config", "gc.auto", "1")
        adapter = GitCommitAdapter({"main": str(repo)})
        (repo / "f").write_text("1")
        assert (await adapter.apply(commit_effect(repo, "change"))).applied
        await adapter.lookup("key-123")
        assert not marker.exists()
    asyncio.run(go())


def test_memory_proposals_reject_nan_and_duplicate_keys():
    base = '{"schema":"praxis.memory-proposal","schema_version":1,"namespace":"n","assertions":[{"subject_entity":"s","predicate":"p","object_value":%s}]}'
    assert parse_proposal("p.json", (base % "1").encode())["namespace"] == "n"
    for bad in (base % "NaN", base % "Infinity", base.replace('"namespace":"n"', '"namespace":"n","namespace":"m"') % "1"):
        with pytest.raises(MemoryProposalError, match="invalid_json"):
            parse_proposal("p.json", bad.encode())


def test_memory_receipt_signs_the_namespace():
    proposal = {"path": "p.json", "namespace": "owner", "assertions": [{"subject_entity": "s", "predicate": "p", "object_value": 1}]}
    kwargs = dict(process_id="p", attempt_id="a", contract={}, snapshot_id="s", key=b"k", issued_at_ms=1)
    a = memory_batch(proposal, **kwargs)
    b = memory_batch({**proposal, "namespace": "intruder"}, **kwargs)
    assert a["praxis_receipt"]["namespace"] == "owner"
    assert a["praxis_receipt"]["signature"] != b["praxis_receipt"]["signature"]
