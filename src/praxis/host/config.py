from collections.abc import Mapping
from dataclasses import dataclass
import ipaddress
from pathlib import Path
import re
import tomllib
from typing import Any
from urllib.parse import urlsplit

from praxis.executors.limits import SandboxLimits
from praxis.host.decisions import DecisionSigner, parse_signer
from praxis.host.heavy_lock import DEFAULT_HEAVY_SERVICES, DEFAULT_LOCK_FILENAME, normalize_service
from praxis.host.remote import RemoteConfig, RemoteConfigError, parse_remote
from praxis.kernel.grants import AuthorityGrant, GrantError

ROLES = frozenset({"submit", "read", "control", "approve", "publish", "health", "admin"})
EFFECT_ADAPTERS = {"git_commit": "git", "message_send": "webhook", "artifact_publish": "http_put"}
EFFECT_KINDS = frozenset({"file_write", "git_commit", "message_send", "artifact_publish"})
IRREVERSIBLE_KINDS = frozenset({"message_send", "artifact_publish"})
EFFECT_POLICIES = frozenset({"auto", "human", "deny"})
APPROVER = re.compile(r"[a-z0-9][a-z0-9._-]{0,63}(/([A-Za-z0-9][A-Za-z0-9._@+-]{0,127}|\*))?")
EXECUTORS = frozenset({"fake", "local"})
PUBLICATION_MODES = frozenset({"off", "manual", "auto"})
BUILTIN_VALIDATORS = frozenset({
    "plan",
    "noesis-bundle",
    "compose-release",
    "noesis-kg-bundle",
    "noesis-wiki-bundle",
    "logos-proof",
    "laplace-replay",
    "basanos-audit",
    "mev-sim",
    "morphe-signoff",
    "oikos-ops",
    "sim-gate",
    "proof-gate",
    "replay-gate",
    "swe-patch",
    "career-bundle",
})
BASANOS_VALIDATOR = "basanos"
BASANOS_AUDIT_VALIDATOR = "basanos-audit"
MEV_SIM_VALIDATOR = "mev-sim"
MORPHE_SIGNOFF_VALIDATOR = "morphe-signoff"
OIKOS_OPS_VALIDATOR = "oikos-ops"
SIM_GATE_VALIDATOR = "sim-gate"
PROOF_GATE_VALIDATOR = "proof-gate"
REPLAY_GATE_VALIDATOR = "replay-gate"
SWE_PATCH_VALIDATOR = "swe-patch"
BASANOS_DEFAULT_PATH = "/v1/validate"
BASANOS_DEFAULT_PORT = 8350
CLIENT_ID = re.compile(r"[a-z0-9][a-z0-9._-]{0,63}")
EVENT_TYPE = re.compile(r"[a-z][a-z0-9_-]{0,63}(\.[a-z][a-z0-9_-]{0,63}){1,7}")
DECLARATIVE_TRIGGER_KINDS = frozenset({"webhook_mtls"})
IDEMPOTENCY_FIELD = re.compile(r"[A-Za-z0-9_-]{1,64}(\.[A-Za-z0-9_-]{1,64}){0,7}")
OWNER_IDENTITY = re.compile(r"[a-z0-9][a-z0-9._-]{0,63}(/[A-Za-z0-9][A-Za-z0-9._@+-]{0,127})?")
DIGEST = re.compile(r"[0-9a-f]{64}")
ENV_NAME = re.compile(r"[A-Z_][A-Z0-9_]*")
GRANTABLE = {
    "filesystem": {"read", "write"},
    "network": {"connect"},
    "secret": {"read"},
    "effect": {"stage", "apply"},
}


class HostConfigError(ValueError):
    code = "invalid_host_config"

    def __init__(self, field: str, reason: str):
        self.field, self.reason = field, reason
        super().__init__(f"{self.code}: {field}: {reason}")


@dataclass(frozen=True)
class ClientConfig:
    id: str
    token_sha256: tuple[str, ...]
    roles: frozenset[str]
    delegate: bool = False


@dataclass(frozen=True)
class ServerConfig:
    host: str = "127.0.0.1"
    port: int = 8443
    tls_certfile: str | None = None
    tls_keyfile: str | None = None
    tls_client_ca: str | None = None
    tls_terminated_upstream: bool = False

    @property
    def tls(self) -> bool:
        return self.tls_certfile is not None


@dataclass(frozen=True)
class NoesisConfig:
    base_url: str
    token_env: str | None = None
    token_file: str | None = None
    ca_file: str | None = None
    client_certfile: str | None = None
    client_keyfile: str | None = None
    ingest_path: str = "/documents/ingest"
    publication: str = "manual"
    timeout_seconds: float = 15.0
    context_domains: frozenset[str] | None = None
    memory_path: str = "/memory/assertions"
    receipt_key_env: str | None = None


@dataclass(frozen=True)
class LogosConfig:
    base_url: str
    token_env: str | None = None
    token_file: str | None = None
    ca_file: str | None = None
    client_certfile: str | None = None
    client_keyfile: str | None = None
    path: str = "/mcp"
    timeout_seconds: float = 120.0


@dataclass(frozen=True)
class BasanosConfig:
    """Basanos ``audit-core`` (:8350) remote validator configuration."""

    base_url: str
    token_env: str | None = None
    token_file: str | None = None
    ca_file: str | None = None
    client_certfile: str | None = None
    client_keyfile: str | None = None
    path: str = BASANOS_DEFAULT_PATH
    timeout_seconds: float = 120.0


@dataclass(frozen=True)
class LaplaceConfig:
    """``command`` starts Laplace's ``laplace-check``; ``allow_build`` lets a check run a build command first."""

    command: tuple[str, ...]
    timeout_seconds: float = 900.0
    allow_build: bool = False


@dataclass(frozen=True)
class HeavyLockConfig:
    """Optional flock slot semaphore coordinating heavy solver runs with Oikos."""

    lock_file: str
    slots: int = 1
    wait_seconds: float = 300.0
    services: frozenset[str] = DEFAULT_HEAVY_SERVICES


@dataclass(frozen=True)
class LimitsConfig:
    requests_per_minute: int | None = None
    client_requests_per_minute: int | None = None
    submit_per_minute: int | None = None
    max_streams: int | None = None
    request_timeout_seconds: float | None = None
    exempt_admin: bool = True
    client_submit_per_minute: int | None = None
    client_max_streams: int | None = None


@dataclass(frozen=True)
class RetentionConfig:
    workspace_days: int | None = None
    canonical_revisions: int | None = None
    canonical_roots: tuple[str, ...] = ()
    interval_hours: float | None = None

    @property
    def enabled(self) -> bool:
        return self.workspace_days is not None or self.canonical_revisions is not None


@dataclass(frozen=True)
class EffectAdapterConfig:
    kind: str
    adapter: str
    repositories: tuple[tuple[str, str], ...] = ()
    author_name: str = "Praxis"
    author_email: str = "praxis@localhost"
    base_url: str | None = None
    send_path: str = "/messages"
    status_path: str = "/messages"
    prefix: str = "/artifacts"
    token_env: str | None = None
    token_file: str | None = None
    ca_file: str | None = None
    client_certfile: str | None = None
    client_keyfile: str | None = None
    timeout_seconds: float = 30.0


@dataclass(frozen=True)
class RemoteValidatorConfig:
    """A service that judges snapshots; contracts name it like a built-in validator."""

    name: str
    base_url: str
    path: str
    token_env: str | None = None
    token_file: str | None = None
    ca_file: str | None = None
    client_certfile: str | None = None
    client_keyfile: str | None = None
    timeout_seconds: float = 30.0


@dataclass(frozen=True)
class EffectPolicyRule:
    kind: str
    target: str
    policy: str
    approvers: tuple[str, ...] = ()
    expires_seconds: int | None = None
    separate_submitter: bool = False
    proofs: tuple[str, ...] = ()  # an automatic approval needs these from Logos, fresh and passing
    escalate_to: tuple[str, ...] = ()  # who decides when they are not

    def matches(self, kind: str, target: str) -> bool:
        if kind != self.kind:
            return False
        return target.startswith(self.target[:-1]) if self.target.endswith("*") else target == self.target

    @property
    def specificity(self) -> tuple[int, int]:
        return (0 if self.target.endswith("*") else 1, len(self.target))

    def approver(self, identity: str) -> bool:
        return any(
            p == identity or (p.endswith("/*") and identity.startswith(p[:-1]) and len(identity) > len(p) - 1)
            for p in (self.escalate_to if self.policy == "auto" else self.approvers)
        )


@dataclass(frozen=True)
class GrantAllowance:
    resource: str
    actions: frozenset[str]
    scope: str


@dataclass(frozen=True)
class PlanningConfig:
    grant_allowlist: tuple[GrantAllowance, ...] = ()


@dataclass(frozen=True)
class EventSigner(DecisionSigner):
    """A service whose signed events may start work for the people it acts for."""

    max_statement: int = 262144
    types: frozenset[str] = frozenset()


@dataclass(frozen=True)
class TriggersConfig:
    runs_per_minute: int = 30  # per owner
    max_active: int = 20  # processes at work per owner, started by triggers
    max_depth: int = 8  # events caused by runs caused by events ...
    max_triggers: int = 100  # per owner


@dataclass(frozen=True)
class DeclarativeTriggerConfig:
    """A host.toml declarative trigger rule (PRAXIS-201)."""

    id: str
    kind: str
    allowed_client: str
    graph_template: str
    idempotency_field: str = "event_id"
    heavy: bool = False
    owner: str | None = None
    event_type: str | None = None


@dataclass(frozen=True)
class HostConfig:
    data_dir: str
    clients: tuple[ClientConfig, ...]
    executors: frozenset[str] = frozenset({"fake"})
    server: ServerConfig = ServerConfig()
    noesis: NoesisConfig | None = None
    limits: LimitsConfig = LimitsConfig()
    retention: RetentionConfig = RetentionConfig()
    effects: tuple[EffectAdapterConfig, ...] = ()
    effect_policy: tuple[EffectPolicyRule, ...] = ()
    planning: PlanningConfig = PlanningConfig()
    decision_signers: tuple[DecisionSigner, ...] = ()
    remote: RemoteConfig | None = None
    validators: tuple[RemoteValidatorConfig, ...] = ()
    worker_server: ServerConfig | None = None
    sandbox: SandboxLimits = SandboxLimits()
    # The most that a node of a submitted graph may ask for. Without this table: writing its own output.
    authority: AuthorityGrant = AuthorityGrant(fs_stage_write=frozenset({"."}))
    logos: LogosConfig | None = None
    event_signers: tuple[EventSigner, ...] = ()
    triggers: TriggersConfig = TriggersConfig()
    laplace: LaplaceConfig | None = None
    heavy_lock: HeavyLockConfig | None = None
    trigger_rules: tuple[DeclarativeTriggerConfig, ...] = ()
    basanos: BasanosConfig | None = None
    # Ed25519 key of Noesis' career gate. Without it no application is ever accepted.
    career_gate_key: bytes | None = None

    def effect_rule(self, kind: str, target: str) -> EffectPolicyRule | None:
        return max((r for r in self.effect_policy if r.matches(kind, target)), key=lambda r: r.specificity, default=None)

    def approver(self, identity: str) -> bool:
        return any(r.approver(identity) for r in self.effect_policy)

    def client(self, identity: str) -> ClientConfig | None:
        return next((c for c in self.clients if c.id == identity), None)

    def trigger_rule(self, trigger_id: str) -> DeclarativeTriggerConfig | None:
        return next((r for r in self.trigger_rules if r.id == trigger_id), None)


def is_loopback(host: str) -> bool:
    if host == "localhost":
        return True
    try:
        return ipaddress.ip_address(host).is_loopback
    except ValueError:
        return False


def load_host_config(path: Path) -> HostConfig:
    try:
        with path.open("rb") as stream:
            data = tomllib.load(stream)
    except (OSError, ValueError) as exc:
        raise HostConfigError("file", "cannot read valid TOML") from exc
    return parse_host_config(data)


def parse_host_config(data: Mapping[str, Any]) -> HostConfig:
    _closed("root", data, {
        "data_dir", "executors", "server", "clients", "noesis", "limits", "retention",
        "effects", "effect_policy", "planning", "decision_signers", "remote", "validators", "logos", "basanos", "laplace",
        "worker_server", "sandbox", "authority", "event_signers", "triggers", "trigger_limits", "trigger_rules",
        "heavy_lock", "heavy_lock_file", "heavy_lock_dir", "heavy_slots", "heavy_services", "career",
    })
    data_dir = _path("data_dir", data.get("data_dir"))
    if data_dir is None:
        raise HostConfigError("data_dir", "required")
    executors = _unique_choice("executors", data.get("executors", ["fake"]), EXECUTORS)
    logos = None if "logos" not in data else _logos(data["logos"])
    basanos = None if "basanos" not in data else _basanos(data["basanos"])
    validators = _validators(data.get("validators", []))
    if basanos is not None and any(v.name == BASANOS_VALIDATOR for v in validators):
        raise HostConfigError("basanos", "already configured in validators")
    rules = _effect_policy(data.get("effect_policy", []))
    if logos is None and any(r.proofs for r in rules):
        raise HostConfigError("effect_policy", "proofs require [logos]")
    remote = _remote(data.get("remote"), executors)
    if "worker_server" in data and remote is None:
        raise HostConfigError("worker_server", "requires a remote table")
    server = _server(data.get("server", {}))
    worker_server = None if "worker_server" not in data else _server(data["worker_server"], "worker_server")
    if worker_server is not None and (worker_server.host, worker_server.port) == (server.host, server.port):
        raise HostConfigError("worker_server.port", "already used by server")
    trigger_limits, trigger_rules = _parse_triggers_and_rules(data)
    return HostConfig(
        data_dir,
        _clients(data.get("clients")),
        executors,
        server,
        None if "noesis" not in data else _noesis(data["noesis"]),
        _limits(data.get("limits", {})),
        _retention(data.get("retention", {})),
        _effects(data.get("effects", [])),
        rules,
        _planning(data.get("planning", {})),
        _decision_signers(data.get("decision_signers", [])),
        remote,
        validators,
        worker_server,
        _sandbox(data.get("sandbox", {})),
        _authority(data["authority"]) if "authority" in data else HostConfig.authority,
        logos,
        _event_signers(data.get("event_signers", [])),
        trigger_limits,
        None if "laplace" not in data else _laplace(data["laplace"]),
        _parse_heavy_lock(data),
        trigger_rules,
        basanos,
        _career_gate_key(data["career"]) if "career" in data else None,
    )


def _career_gate_key(data: Any) -> bytes:
    _closed("career", data, {"gate_public_key"})
    try:
        return parse_signer(0, {"id": "career-gate", "client": "noesis", "public_key": data.get("gate_public_key")}).public_key
    except ValueError:
        raise HostConfigError("career.gate_public_key", "expected a base64 Ed25519 SubjectPublicKeyInfo") from None


def _event_signers(data: Any) -> tuple[EventSigner, ...]:
    if not isinstance(data, list):
        raise HostConfigError("event_signers", "expected array of tables")
    signers = []
    for i, entry in enumerate(data):
        types = entry.get("types") if isinstance(entry, dict) else None
        if not isinstance(types, list) or not types or any(not isinstance(t, str) or not EVENT_TYPE.fullmatch(t) for t in types):
            raise HostConfigError(f"event_signers[{i}].types", "expected names such as modulo.capture.created")
        try:
            plain = parse_signer(i, {k: v for k, v in entry.items() if k != "types"})
        except ValueError as exc:
            raise HostConfigError(f"event_signers[{i}]", str(exc).replace("decision_signers", "event_signers")) from None
        signers.append(EventSigner(plain.id, plain.client, plain.public_key, types=frozenset(types)))
    if len({s.id for s in signers}) != len(signers) or len({s.key_id for s in signers}) != len(signers):
        raise HostConfigError("event_signers", "duplicate signer id or key")
    return tuple(signers)


def _triggers(data: Any, name: str = "triggers") -> TriggersConfig:
    limits = {"runs_per_minute": 10_000, "max_active": 10_000, "max_depth": 100, "max_triggers": 10_000}
    _closed(name, data, set(limits))
    return TriggersConfig(**{key: _int_range(f"{name}.{key}", value, 1, limits[key]) for key, value in data.items()})


def _parse_triggers_and_rules(data: Mapping[str, Any]) -> tuple[TriggersConfig, tuple[DeclarativeTriggerConfig, ...]]:
    if "triggers" in data:
        raw = data["triggers"]
        if isinstance(raw, Mapping):
            if "trigger_limits" in data:
                raise HostConfigError("trigger_limits", "cannot combine [trigger_limits] with [triggers] table")
            return _triggers(raw, "triggers"), _declarative_triggers(data.get("trigger_rules", []), "trigger_rules")
        if isinstance(raw, list):
            if "trigger_rules" in data:
                raise HostConfigError("trigger_rules", "cannot combine [[trigger_rules]] with [[triggers]] array")
            return _triggers(data.get("trigger_limits", {}), "trigger_limits"), _declarative_triggers(raw, "triggers")
        raise HostConfigError("triggers", "expected table or array of tables")
    return _triggers(data.get("trigger_limits", {}), "trigger_limits"), _declarative_triggers(data.get("trigger_rules", []), "trigger_rules")


def _declarative_triggers(data: Any, name: str = "triggers") -> tuple[DeclarativeTriggerConfig, ...]:
    if not isinstance(data, list):
        raise HostConfigError(name, "expected array of tables")
    allowed = {"id", "kind", "allowed_client", "graph_template", "idempotency_field", "heavy", "owner", "event_type"}
    entries: list[DeclarativeTriggerConfig] = []
    for i, item in enumerate(data):
        f = f"{name}[{i}]"
        _closed(f, item, allowed)
        tid = item.get("id")
        if not isinstance(tid, str) or not CLIENT_ID.fullmatch(tid):
            raise HostConfigError(f + ".id", "expected lowercase identifier")
        kind = item.get("kind")
        if kind not in DECLARATIVE_TRIGGER_KINDS:
            raise HostConfigError(f + ".kind", "expected one of " + ", ".join(sorted(DECLARATIVE_TRIGGER_KINDS)))
        allowed_client = item.get("allowed_client")
        if not isinstance(allowed_client, str) or not CLIENT_ID.fullmatch(allowed_client):
            raise HostConfigError(f + ".allowed_client", "expected lowercase client identifier")
        graph_template = _path(f + ".graph_template", item.get("graph_template"))
        if graph_template is None:
            raise HostConfigError(f + ".graph_template", "required")
        idem = item.get("idempotency_field", "event_id")
        if not isinstance(idem, str) or not IDEMPOTENCY_FIELD.fullmatch(idem):
            raise HostConfigError(f + ".idempotency_field", "expected field path such as event_id")
        heavy = _bool(f + ".heavy", item.get("heavy", False))
        owner = item.get("owner")
        if owner is not None and (not isinstance(owner, str) or not OWNER_IDENTITY.fullmatch(owner)):
            raise HostConfigError(f + ".owner", "expected client or client/principal")
        event_type = item.get("event_type")
        if event_type is not None and (not isinstance(event_type, str) or not EVENT_TYPE.fullmatch(event_type)):
            raise HostConfigError(f + ".event_type", "expected event type such as modulo.capture.created")
        entries.append(DeclarativeTriggerConfig(tid, kind, allowed_client, graph_template, idem, heavy, owner, event_type))
    if len({e.id for e in entries}) != len(entries):
        raise HostConfigError(name, "duplicate trigger id")
    return tuple(entries)


def _sandbox(data: Any) -> SandboxLimits:
    _closed("sandbox", data, {"cpu_seconds", "memory_mb", "open_files"})
    try:
        return SandboxLimits(**data)
    except ValueError:
        raise HostConfigError("sandbox", "expected cpu_seconds >= 1, memory_mb >= 64 and open_files >= 16") from None


def _authority(data: Any) -> AuthorityGrant:
    try:
        return AuthorityGrant.from_dict(dict(data) if isinstance(data, Mapping) else data)
    except GrantError as exc:
        raise HostConfigError(f"authority.{exc.field}", exc.code) from None


def _remote(data: Any, local: frozenset[str]) -> RemoteConfig | None:
    if data is None:
        return None
    try:
        return parse_remote(data, local)
    except RemoteConfigError as exc:
        name, _, reason = str(exc).partition(": ")
        raise HostConfigError(name, reason or "invalid") from None


def _decision_signers(data: Any) -> tuple[DecisionSigner, ...]:
    if not isinstance(data, list):
        raise HostConfigError("decision_signers", "expected array of tables")
    signers = []
    for i, entry in enumerate(data):
        try:
            signers.append(parse_signer(i, entry))
        except ValueError as exc:
            raise HostConfigError(f"decision_signers[{i}]", str(exc)) from None
    if len({s.id for s in signers}) != len(signers) or len({s.key_id for s in signers}) != len(signers):
        raise HostConfigError("decision_signers", "duplicate signer id or key")
    return tuple(signers)


def _server(data: Any, name: str = "server") -> ServerConfig:
    _closed(name, data, {"host", "port", "tls_certfile", "tls_keyfile", "tls_client_ca", "tls_terminated_upstream"})
    host = data.get("host", "127.0.0.1")
    if not isinstance(host, str) or not host or any(c.isspace() for c in host):
        raise HostConfigError(f"{name}.host", "expected host name or address")
    port = _int_range(f"{name}.port", data.get("port", 8443), 1, 65535)
    upstream = _bool(f"{name}.tls_terminated_upstream", data.get("tls_terminated_upstream", False))
    server = ServerConfig(
        host, port,
        _path(f"{name}.tls_certfile", data.get("tls_certfile")),
        _path(f"{name}.tls_keyfile", data.get("tls_keyfile")),
        _path(f"{name}.tls_client_ca", data.get("tls_client_ca")),
        upstream,
    )
    if (server.tls_certfile is None) != (server.tls_keyfile is None):
        raise HostConfigError(f"{name}.tls_keyfile", "certificate and key must be configured together")
    if server.tls_client_ca is not None and not server.tls:
        raise HostConfigError(f"{name}.tls_client_ca", "client verification requires server TLS")
    if server.tls and upstream:
        raise HostConfigError(f"{name}.tls_terminated_upstream", "conflicts with local TLS")
    if not server.tls and not upstream and not is_loopback(host):
        raise HostConfigError(f"{name}.host", "non-loopback binding requires TLS")
    return server


def _clients(data: Any) -> tuple[ClientConfig, ...]:
    if not isinstance(data, list) or not data:
        raise HostConfigError("clients", "at least one client required")
    clients = []
    for i, item in enumerate(data):
        f = f"clients[{i}]"
        _closed(f, item, {"id", "token_sha256", "roles", "delegate"})
        cid, raw_digest = item.get("id"), item.get("token_sha256")
        if not isinstance(cid, str) or not CLIENT_ID.fullmatch(cid):
            raise HostConfigError(f + ".id", "expected lowercase identifier")
        digests = [raw_digest] if isinstance(raw_digest, str) else raw_digest
        if (not isinstance(digests, list) or not 1 <= len(digests) <= 4 or len(set(digests)) != len(digests)
                or any(not isinstance(d, str) or not DIGEST.fullmatch(d) for d in digests)):
            raise HostConfigError(f + ".token_sha256", "expected 1-4 lowercase SHA-256 hex digests")
        roles = _unique_choice(f + ".roles", item.get("roles"), ROLES, kind="roles")
        clients.append(ClientConfig(cid, tuple(digests), roles, _bool(f + ".delegate", item.get("delegate", False))))
    if len({c.id for c in clients}) != len(clients):
        raise HostConfigError("clients", "duplicate client id")
    all_digests = [d for c in clients for d in c.token_sha256]
    if len(set(all_digests)) != len(all_digests):
        raise HostConfigError("clients", "duplicate client token")
    return tuple(clients)


def _noesis(data: Any) -> NoesisConfig:
    _closed("noesis", data, {
        "base_url", "token_env", "token_file", "ca_file", "client_certfile", "client_keyfile",
        "ingest_path", "publication", "timeout_seconds", "context_domains", "memory_path", "receipt_key_env",
    })
    base_url, scheme = _http_origin("noesis.base_url", data.get("base_url"), "non-loopback Noesis requires https")
    token_env = _opt_env("noesis.token_env", data.get("token_env"))
    token_file = _path("noesis.token_file", data.get("token_file"))
    if (token_env is None) == (token_file is None):
        raise HostConfigError("noesis.token_env", "configure exactly one of token_env or token_file")
    ingest_path = _abs_path("noesis.ingest_path", data.get("ingest_path", "/documents/ingest"))
    publication = data.get("publication", "manual")
    if publication not in PUBLICATION_MODES:
        raise HostConfigError("noesis.publication", "expected one of " + ", ".join(sorted(PUBLICATION_MODES)))
    timeout = _num_range("noesis.timeout_seconds", data.get("timeout_seconds", 15.0), 0, 300, strict_low=True)
    ca_file, client_cert, client_key = _client_tls("noesis", data, scheme)
    domains = data.get("context_domains")
    if domains is not None and (not isinstance(domains, list) or not domains or len(set(domains)) != len(domains)
                                or any(not isinstance(d, str) or not d.strip() or "/" in d for d in domains)):
        raise HostConfigError("noesis.context_domains", "expected unique nonempty domain names")
    memory_path = _abs_path("noesis.memory_path", data.get("memory_path", "/memory/assertions"))
    receipt_key_env = _opt_env("noesis.receipt_key_env", data.get("receipt_key_env"))
    return NoesisConfig(
        base_url, token_env, token_file, ca_file, client_cert, client_key,
        ingest_path, publication, timeout, None if domains is None else frozenset(domains), memory_path, receipt_key_env,
    )


def _logos(data: Any) -> LogosConfig:
    _closed("logos", data, {
        "base_url", "token_env", "token_file", "ca_file", "client_certfile", "client_keyfile", "path", "timeout_seconds",
    })
    base_url, scheme = _http_origin("logos.base_url", data.get("base_url"), "non-loopback Logos requires https")
    token_env = _opt_env("logos.token_env", data.get("token_env"))
    token_file = _path("logos.token_file", data.get("token_file"))
    if (token_env is None) == (token_file is None):
        raise HostConfigError("logos.token_env", "configure exactly one of token_env or token_file")
    path = _abs_path("logos.path", data.get("path", "/mcp"))
    timeout = _num_range("logos.timeout_seconds", data.get("timeout_seconds", 120.0), 0, 600, strict_low=True)
    ca_file, client_cert, client_key = _client_tls("logos", data, scheme)
    return LogosConfig(base_url, token_env, token_file, ca_file, client_cert, client_key, path, timeout)


def _basanos(data: Any) -> BasanosConfig:
    _closed("basanos", data, {
        "base_url", "token_env", "token_file", "ca_file", "client_certfile", "client_keyfile", "path", "timeout_seconds",
    })
    base_url, scheme = _http_origin("basanos.base_url", data.get("base_url"), "non-loopback Basanos requires https")
    token_env = _opt_env("basanos.token_env", data.get("token_env"))
    token_file = _path("basanos.token_file", data.get("token_file"))
    if (token_env is None) == (token_file is None):
        raise HostConfigError("basanos.token_env", "configure exactly one of token_env or token_file")
    path = _abs_path("basanos.path", data.get("path", BASANOS_DEFAULT_PATH))
    timeout = _num_range("basanos.timeout_seconds", data.get("timeout_seconds", 120.0), 0, 600, strict_low=True)
    ca_file, client_cert, client_key = _client_tls("basanos", data, scheme)
    if not is_loopback(urlsplit(base_url).hostname or "") and (client_cert is None or ca_file is None):
        raise HostConfigError("basanos.client_certfile", "non-loopback validator requires ca_file and a client certificate")
    return BasanosConfig(base_url, token_env, token_file, ca_file, client_cert, client_key, path, timeout)


def _laplace(data: Any) -> LaplaceConfig:
    _closed("laplace", data, {"command", "timeout_seconds", "allow_build"})
    command = data.get("command")
    if not isinstance(command, list) or not command or any(not isinstance(x, str) or not x or "\x00" in x for x in command):
        raise HostConfigError("laplace.command", "expected nonempty array of strings")
    _abs_path("laplace.command", command[0])
    return LaplaceConfig(
        tuple(command),
        _num_range("laplace.timeout_seconds", data.get("timeout_seconds", 900.0), 0, 7200, strict_low=True),
        _bool("laplace.allow_build", data.get("allow_build", False)),
    )


_HEAVY_TOP_KEYS = frozenset({"heavy_lock_file", "heavy_lock_dir", "heavy_slots", "heavy_services"})
_HEAVY_SERVICE_NAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,63}")


def _parse_heavy_lock(data: Mapping[str, Any]) -> HeavyLockConfig | None:
    top_present = _HEAVY_TOP_KEYS & set(data)
    if "heavy_lock" in data:
        if top_present:
            raise HostConfigError("heavy_lock", "cannot combine [heavy_lock] with top-level heavy_* keys")
        return _heavy_lock(data["heavy_lock"])
    if not top_present:
        return None
    table: dict[str, Any] = {}
    if "heavy_lock_file" in data:
        table["lock_file"] = data["heavy_lock_file"]
    if "heavy_lock_dir" in data:
        table["lock_dir"] = data["heavy_lock_dir"]
    if "heavy_slots" in data:
        table["slots"] = data["heavy_slots"]
    if "heavy_services" in data:
        table["services"] = data["heavy_services"]
    return _heavy_lock(table)


def _heavy_lock(data: Any) -> HeavyLockConfig:
    _closed("heavy_lock", data, {"lock_file", "lock_dir", "slots", "wait_seconds", "services"})
    lock_file = _path("heavy_lock.lock_file", data.get("lock_file"))
    lock_dir = _path("heavy_lock.lock_dir", data.get("lock_dir"))
    if (lock_file is None) == (lock_dir is None):
        raise HostConfigError("heavy_lock.lock_file", "configure exactly one of lock_file or lock_dir")
    resolved = lock_file if lock_file is not None else str(Path(lock_dir) / DEFAULT_LOCK_FILENAME)  # type: ignore[arg-type]
    slots = _int_range("heavy_lock.slots", data.get("slots", 1), 1, 64)
    wait_seconds = _num_range("heavy_lock.wait_seconds", data.get("wait_seconds", 300.0), 0, 86400)
    raw_services = data.get("services")
    if raw_services is None:
        services = DEFAULT_HEAVY_SERVICES
    else:
        if (
            not isinstance(raw_services, list)
            or not raw_services
            or any(not isinstance(item, str) or not _HEAVY_SERVICE_NAME.fullmatch(item) for item in raw_services)
        ):
            raise HostConfigError("heavy_lock.services", "expected nonempty list of service names")
        normalized = [normalize_service(item) for item in raw_services]
        if len(set(normalized)) != len(normalized):
            raise HostConfigError("heavy_lock.services", "duplicate service name")
        services = frozenset(normalized)
    return HeavyLockConfig(resolved, slots, wait_seconds, services)


def _limits(data: Any) -> LimitsConfig:
    _closed("limits", data, {
        "requests_per_minute", "client_requests_per_minute", "submit_per_minute",
        "max_streams", "request_timeout_seconds", "exempt_admin",
        "client_submit_per_minute", "client_max_streams",
    })
    counts = {
        k: None if data.get(k) is None else _int_range("limits." + k, data.get(k), 1, 1_000_000, "expected positive integer")
        for k in (
            "requests_per_minute", "client_requests_per_minute", "submit_per_minute", "max_streams",
            "client_submit_per_minute", "client_max_streams",
        )
    }
    raw_t = data.get("request_timeout_seconds")
    timeout = None if raw_t is None else _num_range("limits.request_timeout_seconds", raw_t, 0, 3600, strict_low=True)
    return LimitsConfig(**counts, request_timeout_seconds=timeout, exempt_admin=_bool("limits.exempt_admin", data.get("exempt_admin", True)))


def _retention(data: Any) -> RetentionConfig:
    _closed("retention", data, {"workspace_days", "canonical_revisions", "canonical_roots", "interval_hours"})
    counts = {
        k: None if data.get(k) is None else _int_range("retention." + k, data.get(k), 0, 36_500, "expected integer from 0 to 36500")
        for k in ("workspace_days", "canonical_revisions")
    }
    roots = data.get("canonical_roots", [])
    if not isinstance(roots, list) or len(set(roots)) != len(roots):
        raise HostConfigError("retention.canonical_roots", "expected unique paths")
    for root in roots:
        _path("retention.canonical_roots", root)
    if roots and counts["canonical_revisions"] is None:
        raise HostConfigError("retention.canonical_roots", "requires canonical_revisions")
    raw_iv = data.get("interval_hours")
    interval = None
    if raw_iv is not None:
        interval = _num_range("retention.interval_hours", raw_iv, 0.01, 8760, reason="expected 0.01 <= hours <= 8760")
        if counts["workspace_days"] is None and counts["canonical_revisions"] is None:
            raise HostConfigError("retention.interval_hours", "requires workspace_days or canonical_revisions")
    return RetentionConfig(counts["workspace_days"], counts["canonical_revisions"], tuple(roots), interval)


def _effects(data: Any) -> tuple[EffectAdapterConfig, ...]:
    if not isinstance(data, list):
        raise HostConfigError("effects", "expected array of tables")
    entries = []
    http_keys = {"base_url", "token_env", "token_file", "ca_file", "client_certfile", "client_keyfile"}
    for i, item in enumerate(data):
        f = f"effects[{i}]"
        kind = item.get("kind") if isinstance(item, Mapping) else None
        if kind not in EFFECT_ADAPTERS:
            raise HostConfigError(f + ".kind", "expected one of " + ", ".join(sorted(EFFECT_ADAPTERS)))
        allowed = {"kind", "adapter", "timeout_seconds"} | (
            {"repositories", "author_name", "author_email"} if kind == "git_commit"
            else http_keys | ({"send_path", "status_path"} if kind == "message_send" else {"prefix"})
        )
        _closed(f, item, allowed)
        if item.get("adapter") != EFFECT_ADAPTERS[kind]:
            raise HostConfigError(f + ".adapter", f"expected {EFFECT_ADAPTERS[kind]!r} for {kind}")
        vals: dict[str, Any] = {
            "timeout_seconds": _num_range(f + ".timeout_seconds", item.get("timeout_seconds", 30.0), 0, 300, strict_low=True)
        }
        if kind == "git_commit":
            repos = item.get("repositories")
            if not isinstance(repos, Mapping) or not repos or any(not isinstance(k, str) or not CLIENT_ID.fullmatch(k) for k in repos):
                raise HostConfigError(f + ".repositories", "expected table of lowercase names to paths")
            for name, path in repos.items():
                if _path(f"{f}.repositories.{name}", path) is None or not str(path).startswith("/"):
                    raise HostConfigError(f"{f}.repositories.{name}", "expected absolute path")
            vals["repositories"] = tuple(sorted(repos.items()))
            for k in ("author_name", "author_email"):
                if k in item:
                    if not isinstance(item[k], str) or not item[k].strip() or "\n" in item[k]:
                        raise HostConfigError(f"{f}.{k}", "expected single-line string")
                    vals[k] = item[k]
        else:
            base_url, scheme = _http_origin(f + ".base_url", item.get("base_url"), "non-loopback endpoint requires https")
            token_env = _opt_env(f + ".token_env", item.get("token_env"))
            token_file = _path(f + ".token_file", item.get("token_file"))
            if token_env is not None and token_file is not None:
                raise HostConfigError(f + ".token_env", "configure at most one of token_env or token_file")
            ca_file, cert, key = _client_tls(f, item, scheme)
            vals.update(base_url=base_url, token_env=token_env, token_file=token_file,
                        ca_file=ca_file, client_certfile=cert, client_keyfile=key)
            for k in ("send_path", "status_path", "prefix"):
                if k in item:
                    vals[k] = _abs_path(f"{f}.{k}", item[k])
        entries.append(EffectAdapterConfig(kind, item["adapter"], **vals))
    if len({e.kind for e in entries}) != len(entries):
        raise HostConfigError("effects", "one adapter per effect kind")
    return tuple(entries)


def _validators(data: Any) -> tuple[RemoteValidatorConfig, ...]:
    if not isinstance(data, list):
        raise HostConfigError("validators", "expected array of tables")
    entries: list[RemoteValidatorConfig] = []
    for i, item in enumerate(data):
        f = f"validators[{i}]"
        _closed(f, item, {
            "name", "base_url", "path", "token_env", "token_file", "ca_file", "client_certfile", "client_keyfile", "timeout_seconds",
        })
        name = item.get("name")
        if not isinstance(name, str) or not CLIENT_ID.fullmatch(name):
            raise HostConfigError(f + ".name", "expected lowercase name")
        if name in BUILTIN_VALIDATORS or any(e.name == name for e in entries):
            raise HostConfigError(f + ".name", "already in use")
        base_url, scheme = _http_origin(f + ".base_url", item.get("base_url"), "non-loopback validator requires https")
        token_env = _opt_env(f + ".token_env", item.get("token_env"))
        token_file = _path(f + ".token_file", item.get("token_file"))
        if (token_env is None) == (token_file is None):
            raise HostConfigError(f + ".token_env", "configure exactly one of token_env or token_file")
        ca_file, cert, key = _client_tls(f, item, scheme)
        # Whoever answers can approve work, so off this machine both sides show a certificate.
        if not is_loopback(urlsplit(base_url).hostname or "") and (cert is None or ca_file is None):
            raise HostConfigError(f + ".client_certfile", "non-loopback validator requires ca_file and a client certificate")
        entries.append(RemoteValidatorConfig(
            name, base_url, _abs_path(f + ".path", item.get("path")), token_env, token_file, ca_file, cert, key,
            _num_range(f + ".timeout_seconds", item.get("timeout_seconds", 30.0), 0, 300, strict_low=True),
        ))
    return tuple(entries)


def _effect_policy(data: Any) -> tuple[EffectPolicyRule, ...]:
    if not isinstance(data, list):
        raise HostConfigError("effect_policy", "expected array of tables")
    rules = []
    for i, item in enumerate(data):
        f = f"effect_policy[{i}]"
        _closed(f, item, {"kind", "target", "policy", "approvers", "expires_seconds", "separate_submitter", "proofs", "escalate_to"})
        kind, target, policy = item.get("kind"), item.get("target"), item.get("policy")
        if kind not in EFFECT_KINDS:
            raise HostConfigError(f + ".kind", "expected one of " + ", ".join(sorted(EFFECT_KINDS)))
        if (not isinstance(target, str) or not target or "\x00" in target
                or ("*" in target and (target.count("*") != 1 or not target.endswith("*")))):
            raise HostConfigError(f + ".target", "expected exact target, prefix* or *")
        if policy not in EFFECT_POLICIES:
            raise HostConfigError(f + ".policy", "expected one of " + ", ".join(sorted(EFFECT_POLICIES)))
        if policy == "auto" and kind in IRREVERSIBLE_KINDS:
            raise HostConfigError(f + ".policy", "irreversible effects cannot be approved automatically")
        approvers = item.get("approvers", [])
        if (not isinstance(approvers, list) or len(set(approvers)) != len(approvers)
                or any(not isinstance(a, str) or not APPROVER.fullmatch(a) for a in approvers)):
            raise HostConfigError(f + ".approvers", "expected unique client, client/user or client/* names")
        if policy == "human" and not approvers:
            raise HostConfigError(f + ".approvers", "human policy requires approvers")
        if policy != "human" and approvers:
            raise HostConfigError(f + ".approvers", "only human policy has approvers")
        proofs, escalate = item.get("proofs", []), item.get("escalate_to", [])
        if not isinstance(proofs, list) or len(set(map(str, proofs))) != len(proofs) or any(not isinstance(p, str) or not p for p in proofs):
            raise HostConfigError(f + ".proofs", "expected unique proof names")
        if proofs and policy != "auto":
            raise HostConfigError(f + ".proofs", "only auto policy depends on proofs")
        if (not isinstance(escalate, list) or len(set(map(str, escalate))) != len(escalate)
                or any(not isinstance(a, str) or not APPROVER.fullmatch(a) for a in escalate)):
            raise HostConfigError(f + ".escalate_to", "expected unique client, client/user or client/* names")
        if bool(escalate) != bool(proofs):
            raise HostConfigError(f + ".escalate_to", "proofs and escalate_to belong together")
        raw_exp = item.get("expires_seconds")
        expires = None if raw_exp is None else _int_range(f + ".expires_seconds", raw_exp, 1, 31_536_000)
        rules.append(EffectPolicyRule(kind, target, policy, tuple(approvers), expires,
                                      _bool(f + ".separate_submitter", item.get("separate_submitter", False)),
                                      tuple(proofs), tuple(escalate)))
    if len({(r.kind, r.target) for r in rules}) != len(rules):
        raise HostConfigError("effect_policy", "duplicate kind and target")
    return tuple(rules)


def _planning(data: Any) -> PlanningConfig:
    _closed("planning", data, {"grant_allowlist"})
    entries = data.get("grant_allowlist", [])
    if not isinstance(entries, list):
        raise HostConfigError("planning.grant_allowlist", "expected array of tables")
    allowances = []
    for i, item in enumerate(entries):
        f = f"planning.grant_allowlist[{i}]"
        _closed(f, item, {"resource", "actions", "scope"})
        resource, scope = item.get("resource"), item.get("scope")
        if resource not in GRANTABLE:
            raise HostConfigError(f + ".resource", "expected one of " + ", ".join(sorted(GRANTABLE)))
        actions = _unique_choice(f + ".actions", item.get("actions"), GRANTABLE[resource], kind="actions")
        if (not isinstance(scope, str) or not scope.strip() or "*" in scope.replace("*.", "", 1)
                or scope == "*" or "\x00" in scope):
            raise HostConfigError(f + ".scope", "expected a concrete scope, never *")
        if resource == "filesystem" and (not scope.startswith("/") or scope == "/"):
            raise HostConfigError(f + ".scope", "expected an absolute path below /")
        allowances.append(GrantAllowance(resource, actions, scope))
    return PlanningConfig(tuple(allowances))


def _closed(field: str, data: Any, allowed: set[str]) -> None:
    if not isinstance(data, Mapping):
        raise HostConfigError(field, "expected table")
    unknown = set(data) - allowed
    if unknown:
        raise HostConfigError(field, "unknown field " + sorted(unknown)[0])


def _path(field: str, value: Any) -> str | None:
    if value is None:
        return None
    if not isinstance(value, str) or not value.strip() or "\x00" in value:
        raise HostConfigError(field, "expected nonempty path")
    return value


def _bool(field: str, value: Any) -> bool:
    if type(value) is not bool:
        raise HostConfigError(field, "expected boolean")
    return value


def _int_range(field: str, value: Any, lo: int, hi: int, reason: str | None = None) -> int:
    if type(value) is not int or not lo <= value <= hi:
        raise HostConfigError(field, reason or f"expected {lo}..{hi}")
    return value


def _num_range(field: str, value: Any, lo: float, hi: float, *, strict_low: bool = False, reason: str | None = None) -> float:
    ok = type(value) in (int, float) and ((lo < value <= hi) if strict_low else (lo <= value <= hi))
    if not ok:
        raise HostConfigError(field, reason or f"expected {lo} < seconds <= {hi}")
    return float(value)


def _unique_choice(field: str, value: Any, allowed: set[str] | frozenset[str], *, kind: str = "names") -> frozenset[str]:
    if not isinstance(value, list) or not value or len(set(value)) != len(value) or any(x not in allowed for x in value):
        raise HostConfigError(field, f"expected unique {kind} from " + ", ".join(sorted(allowed)))
    return frozenset(value)


def _opt_env(field: str, value: Any) -> str | None:
    if value is not None and (not isinstance(value, str) or not ENV_NAME.fullmatch(value)):
        raise HostConfigError(field, "expected environment variable name")
    return value


def _abs_path(field: str, value: Any) -> str:
    if not isinstance(value, str) or not value.startswith("/") or value.startswith("//"):
        raise HostConfigError(field, "expected absolute path")
    return value


def _http_origin(field: str, value: Any, http_reason: str) -> tuple[str, str]:
    parsed = urlsplit(value) if isinstance(value, str) else None
    if (parsed is None or parsed.scheme not in {"http", "https"} or not parsed.hostname
            or parsed.username or parsed.password or parsed.query or parsed.fragment):
        raise HostConfigError(field, "expected http(s) origin")
    if parsed.scheme == "http" and not is_loopback(parsed.hostname):
        raise HostConfigError(field, http_reason)
    return str(value).rstrip("/"), parsed.scheme


def _client_tls(prefix: str, data: Mapping[str, Any], scheme: str) -> tuple[str | None, str | None, str | None]:
    ca = _path(f"{prefix}.ca_file", data.get("ca_file"))
    cert = _path(f"{prefix}.client_certfile", data.get("client_certfile"))
    key = _path(f"{prefix}.client_keyfile", data.get("client_keyfile"))
    if key is not None and cert is None:
        raise HostConfigError(f"{prefix}.client_keyfile", "requires client_certfile")
    if (ca is not None or cert is not None) and scheme != "https":
        raise HostConfigError(f"{prefix}.base_url", "TLS settings require https")
    return ca, cert, key
