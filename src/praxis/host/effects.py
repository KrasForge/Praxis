from collections.abc import Callable, Mapping
from datetime import datetime, timedelta, timezone
import json
import logging
import ssl

from praxis._shared import client_ssl_context, read_secret_token

from praxis.effects import require_reconcilable
from praxis.effects.artifact import ArtifactPublishAdapter, HTTPObjectStore, SnapshotArtifacts
from praxis.effects.git import GitCommitAdapter
from praxis.effects.webhook import WebhookMessageAdapter
from praxis.host.config import EffectAdapterConfig, EffectPolicyRule, HostConfig
from praxis.kernel.capabilities import Resource
from praxis.kernel.contracts import Contract
from praxis.kernel.effect_service import EffectAdapter, EffectPolicy, EffectService
from praxis.kernel.effects import Effect, EffectKind, EffectStatus
from praxis.kernel.runtime import Kernel
from praxis.observability.redaction import RedactionPolicy
from praxis.transport.http import HTTPTransport
from praxis.validators.logos import proven

logger = logging.getLogger("praxis.host")


def _credential(entry: EffectAdapterConfig, environ: Mapping[str, str]) -> str | None:
    return read_secret_token(entry.token_env, entry.token_file, environ, f"credential for {entry.kind} effects")


def _ssl(entry: EffectAdapterConfig) -> ssl.SSLContext | None:
    if entry.base_url is None or not entry.base_url.startswith("https://"):
        return None
    return client_ssl_context(entry.ca_file, entry.client_certfile, entry.client_keyfile)


def build_adapters(
    config: HostConfig,
    kernel: Kernel,
    effects: Callable[[], EffectService],
    environ: Mapping[str, str],
    redaction: RedactionPolicy,
) -> dict[EffectKind, EffectAdapter]:
    adapters: dict[EffectKind, EffectAdapter] = {}
    for entry in config.effects:
        token = _credential(entry, environ)
        headers = {} if token is None else {"Authorization": "Bearer " + token}
        if token is not None:
            redaction.register(token)
        if entry.kind == "git_commit":
            adapters[EffectKind.GIT_COMMIT] = GitCommitAdapter(
                dict(entry.repositories), author_name=entry.author_name,
                author_email=entry.author_email, timeout=entry.timeout_seconds,
            )
        elif entry.kind == "message_send":
            assert entry.base_url is not None
            transport = HTTPTransport(entry.base_url, headers=headers, timeout=entry.timeout_seconds, ssl_context=_ssl(entry))
            adapters[EffectKind.MESSAGE_SEND] = WebhookMessageAdapter(
                transport, send_path=entry.send_path, status_path=entry.status_path,
            )
        else:
            assert entry.base_url is not None
            store = HTTPObjectStore(entry.base_url, headers=headers, timeout=entry.timeout_seconds, ssl_context=_ssl(entry))
            source = SnapshotArtifacts(kernel.workspaces, kernel.verification.get)

            def expected(key: str) -> str | None:
                eff = effects().find(key)
                digest = None if eff is None else eff.payload.get("metadata", {}).get("sha256")
                return digest if isinstance(digest, str) else None

            adapters[EffectKind.ARTIFACT_PUBLISH] = ArtifactPublishAdapter(store, source, expected, prefix=entry.prefix)
    require_reconcilable(adapters)
    return adapters


class HostEffects:
    def __init__(self, kernel: Kernel, config: HostConfig, owner: Callable[[str], str | None]):
        self.kernel, self.config, self.owner = kernel, config, owner
        self.service: EffectService | None = None

    def rule(self, effect: Effect) -> EffectPolicyRule | None:
        return self.config.effect_rule(effect.kind.value, effect.target)

    def expires_at(self, effect: Effect) -> str | None:
        rule = self.rule(effect)
        if rule is None or rule.expires_seconds is None:
            return None
        return (datetime.now(timezone.utc) + timedelta(seconds=rule.expires_seconds)).isoformat()

    def may_decide(self, actor: str, effect: Effect) -> bool:
        rule = self.rule(effect)
        # An effect of an "auto" rule waits for a decision only when its proofs were not there.
        if rule is None or rule.policy == "deny" or not rule.approver(actor):
            return False
        return not (rule.separate_submitter and self.owner(effect.process_id) == actor)

    def propose(self, process_id: str, effects: tuple[Effect, ...]) -> None:
        service = self.service
        if service is None:
            raise RuntimeError("effect service not attached")
        for effect in effects:
            rule = self.rule(effect)
            escalated = rule is not None and not set(rule.proofs) <= self._proven(process_id)
            if rule is not None and rule.policy != "deny":
                self._grant(effect, automatic=rule.policy == "auto" and not escalated)
            staged = service.stage(effect)
            if staged.status != EffectStatus.PROPOSED or staged.version != 0:
                continue
            if rule is None or rule.policy == "deny":
                service.reject_by_policy(
                    staged.effect_id, staged.version, actor=staged.process_id,
                    reason="policy:deny" if rule is not None else "policy:no_rule",
                )
            elif rule.policy == "auto" and not escalated:
                service.resolve_approval(
                    staged.effect_id, staged.version, True, actor=staged.process_id,
                    reason=f"policy:{rule.kind}:{rule.target}", expires_at=self.expires_at(staged),
                )
            else:
                service.apply_policy(
                    staged.effect_id, staged.version, EffectPolicy.HUMAN,
                    actor=staged.process_id, reason=("policy:proof_not_fresh:" if escalated else "policy:") + f"{rule.kind}:{rule.target}",
                )
                self.kernel.release_process_slot(process_id, "effect_release")

    def _proven(self, process_id: str) -> frozenset[str]:
        contract = Contract.from_json(json.dumps(self.kernel.processes[process_id].spec.contract))
        return proven(contract, self.kernel.verification.get(process_id))

    def _grant(self, effect: Effect, *, automatic: bool) -> None:
        needed = [
            (Resource.EFFECT, "stage", effect.target),
            (effect.authority.resource, effect.authority.action, effect.authority.scope),
        ]
        if automatic:
            needed.append((Resource.EFFECT, "approve", effect.target))
        for res, act, scope in needed:
            self._require(effect, res, act, scope)

    def _require(self, effect: Effect, resource: Resource, action: str, scope: str) -> None:
        auth = self.kernel.authority
        if not auth.authorize(effect.process_id, resource, action, scope).allowed:
            auth.issue(effect.process_id, resource, frozenset({action}), scope)
