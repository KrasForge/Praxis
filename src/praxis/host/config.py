"""Closed TOML schema for the Modulo/Noesis host; secrets are referenced, never stored."""

import ipaddress
import re
import tomllib
from collections.abc import Mapping
from dataclasses import dataclass
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

from praxis.host.decisions import DecisionSigner, parse_signer
from praxis.host.remote import RemoteConfig, RemoteConfigError, parse_remote

ROLES = frozenset({"submit", "read", "control", "approve", "publish", "health", "admin"})
EFFECT_ADAPTERS = {"git_commit": "git", "message_send": "webhook", "artifact_publish": "http_put"}
EFFECT_KINDS = frozenset({"file_write", "git_commit", "message_send", "artifact_publish"})
IRREVERSIBLE_KINDS = frozenset({"message_send", "artifact_publish"})
EFFECT_POLICIES = frozenset({"auto", "human", "deny"})
APPROVER = re.compile(r"[a-z0-9][a-z0-9._-]{0,63}(/([A-Za-z0-9][A-Za-z0-9._@+-]{0,127}|\*))?")
EXECUTORS = frozenset({"fake", "local"})
PUBLICATION_MODES = frozenset({"off", "manual", "auto"})
CLIENT_ID = re.compile(r"[a-z0-9][a-z0-9._-]{0,63}")
DIGEST = re.compile(r"[0-9a-f]{64}")


class HostConfigError(ValueError):
    code = "invalid_host_config"

    def __init__(self, field: str, reason: str):
        self.field = field
        self.reason = reason
        super().__init__(f"{self.code}: {field}: {reason}")


@dataclass(frozen=True)
class ClientConfig:
    id: str
    token_sha256: tuple[str, ...]  # several digests overlap during a rotation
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
    context_domains: frozenset[str] | None = None  # None: every domain the Noesis key can read
    memory_path: str = "/memory/assertions"
    receipt_key_env: str | None = None  # shared with Noesis (NOESIS_PRAXIS_RECEIPT_KEY); None: no memory publication


@dataclass(frozen=True)
class LimitsConfig:
    requests_per_minute: int | None = None
    client_requests_per_minute: int | None = None
    submit_per_minute: int | None = None
    max_streams: int | None = None
    request_timeout_seconds: float | None = None
    exempt_admin: bool = True


@dataclass(frozen=True)
class RetentionConfig:
    workspace_days: int | None = None
    canonical_revisions: int | None = None
    canonical_roots: tuple[str, ...] = ()
    interval_hours: float | None = None  # None: sweep only on demand

    @property
    def enabled(self) -> bool:
        return self.workspace_days is not None or self.canonical_revisions is not None


@dataclass(frozen=True)
class EffectAdapterConfig:
    """One ``[[effects]]`` entry. Credentials are referenced by environment or file."""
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
class EffectPolicyRule:
    """One ``[[effect_policy]]`` rule (ADR 0002). ``target`` is exact, ``prefix*`` or ``*``."""
    kind: str
    target: str
    policy: str
    approvers: tuple[str, ...] = ()
    expires_seconds: int | None = None
    separate_submitter: bool = False

    def matches(self, kind: str, target: str) -> bool:
        if kind != self.kind:
            return False
        if self.target.endswith("*"):
            return target.startswith(self.target[:-1])
        return target == self.target

    @property
    def specificity(self) -> tuple[int, int]:
        """Exact targets win over prefixes, and longer prefixes over shorter ones."""
        return (0 if self.target.endswith("*") else 1, len(self.target))

    def approver(self, identity: str) -> bool:
        for pattern in self.approvers:
            if pattern == identity:
                return True
            if pattern.endswith("/*") and identity.startswith(pattern[:-1]) and len(identity) > len(pattern) - 1:
                return True
        return False


@dataclass(frozen=True)
class GrantAllowance:
    """One ``[planning]`` allowlist entry: the most a plan may request for a node."""
    resource: str
    actions: frozenset[str]
    scope: str


@dataclass(frozen=True)
class PlanningConfig:
    grant_allowlist: tuple[GrantAllowance, ...] = ()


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

    def effect_rule(self, kind: str, target: str) -> EffectPolicyRule | None:
        """The most specific matching rule; None means deny."""
        matching = [rule for rule in self.effect_policy if rule.matches(kind, target)]
        return max(matching, key=lambda rule: rule.specificity, default=None)

    def approver(self, identity: str) -> bool:
        return any(rule.approver(identity) for rule in self.effect_policy)

    def client(self, identity: str) -> ClientConfig | None:
        return next((client for client in self.clients if client.id == identity), None)


def load_host_config(path: Path) -> HostConfig:
    try:
        with path.open("rb") as stream:
            data = tomllib.load(stream)
    except (OSError, ValueError) as exc:
        raise HostConfigError("file", "cannot read valid TOML") from exc
    return parse_host_config(data)


def parse_host_config(data: Mapping[str, Any]) -> HostConfig:
    _closed("root", data, {"data_dir", "executors", "server", "clients", "noesis", "limits", "retention",
                           "effects", "effect_policy", "planning", "decision_signers", "remote"})
    data_dir = _path("data_dir", data.get("data_dir"))
    if data_dir is None:
        raise HostConfigError("data_dir", "required")
    executors = data.get("executors", ["fake"])
    if (not isinstance(executors, list) or not executors or len(set(executors)) != len(executors)
            or any(name not in EXECUTORS for name in executors)):
        raise HostConfigError("executors", "expected unique names from " + ", ".join(sorted(EXECUTORS)))
    server = _server(data.get("server", {}))
    clients = _clients(data.get("clients"))
    noesis = None if "noesis" not in data else _noesis(data["noesis"])
    return HostConfig(data_dir, clients, frozenset(executors), server, noesis, _limits(data.get("limits", {})),
                      _retention(data.get("retention", {})), _effects(data.get("effects", [])),
                      _effect_policy(data.get("effect_policy", [])), _planning(data.get("planning", {})),
                      _decision_signers(data.get("decision_signers", [])), _remote(data.get("remote"), frozenset(executors)))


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
    for index, entry in enumerate(data):
        try:
            signers.append(parse_signer(index, entry))
        except ValueError as exc:
            raise HostConfigError(f"decision_signers[{index}]", str(exc)) from None
    if len({s.id for s in signers}) != len(signers) or len({s.key_id for s in signers}) != len(signers):
        raise HostConfigError("decision_signers", "duplicate signer id or key")
    return tuple(signers)


def is_loopback(host: str) -> bool:
    if host == "localhost":
        return True
    try:
        return ipaddress.ip_address(host).is_loopback
    except ValueError:
        return False


def _server(data: Any) -> ServerConfig:
    _closed("server", data, {"host", "port", "tls_certfile", "tls_keyfile", "tls_client_ca",
                             "tls_terminated_upstream"})
    host = data.get("host", "127.0.0.1")
    if not isinstance(host, str) or not host or any(c.isspace() for c in host):
        raise HostConfigError("server.host", "expected host name or address")
    port = data.get("port", 8443)
    if type(port) is not int or not 1 <= port <= 65535:
        raise HostConfigError("server.port", "expected 1..65535")
    upstream = data.get("tls_terminated_upstream", False)
    if type(upstream) is not bool:
        raise HostConfigError("server.tls_terminated_upstream", "expected boolean")
    server = ServerConfig(host, port, _path("server.tls_certfile", data.get("tls_certfile")),
                          _path("server.tls_keyfile", data.get("tls_keyfile")),
                          _path("server.tls_client_ca", data.get("tls_client_ca")), upstream)
    if (server.tls_certfile is None) != (server.tls_keyfile is None):
        raise HostConfigError("server.tls_keyfile", "certificate and key must be configured together")
    if server.tls_client_ca is not None and not server.tls:
        raise HostConfigError("server.tls_client_ca", "client verification requires server TLS")
    if server.tls and upstream:
        raise HostConfigError("server.tls_terminated_upstream", "conflicts with local TLS")
    if not server.tls and not upstream and not is_loopback(host):
        raise HostConfigError("server.host", "non-loopback binding requires TLS")
    return server


def _clients(data: Any) -> tuple[ClientConfig, ...]:
    if not isinstance(data, list) or not data:
        raise HostConfigError("clients", "at least one client required")
    clients = []
    for index, item in enumerate(data):
        field = f"clients[{index}]"
        _closed(field, item, {"id", "token_sha256", "roles", "delegate"})
        identity, digest, roles = item.get("id"), item.get("token_sha256"), item.get("roles")
        if not isinstance(identity, str) or not CLIENT_ID.fullmatch(identity):
            raise HostConfigError(field + ".id", "expected lowercase identifier")
        digests = [digest] if isinstance(digest, str) else digest
        if (not isinstance(digests, list) or not 1 <= len(digests) <= 4 or len(set(digests)) != len(digests)
                or any(not isinstance(d, str) or not DIGEST.fullmatch(d) for d in digests)):
            raise HostConfigError(field + ".token_sha256", "expected 1-4 lowercase SHA-256 hex digests")
        if (not isinstance(roles, list) or not roles or len(set(roles)) != len(roles)
                or any(role not in ROLES for role in roles)):
            raise HostConfigError(field + ".roles", "expected unique roles from " + ", ".join(sorted(ROLES)))
        delegate = item.get("delegate", False)
        if type(delegate) is not bool:
            raise HostConfigError(field + ".delegate", "expected boolean")
        clients.append(ClientConfig(identity, tuple(digests), frozenset(roles), delegate))
    if len({c.id for c in clients}) != len(clients):
        raise HostConfigError("clients", "duplicate client id")
    digests = [d for c in clients for d in c.token_sha256]
    if len(set(digests)) != len(digests):
        raise HostConfigError("clients", "duplicate client token")
    return tuple(clients)


def _noesis(data: Any) -> NoesisConfig:
    _closed("noesis", data, {"base_url", "token_env", "token_file", "ca_file", "client_certfile",
                             "client_keyfile", "ingest_path", "publication", "timeout_seconds",
                             "context_domains", "memory_path", "receipt_key_env"})
    base_url = data.get("base_url")
    parsed = urlsplit(base_url) if isinstance(base_url, str) else None
    if (parsed is None or parsed.scheme not in {"http", "https"} or not parsed.hostname
            or parsed.username or parsed.password or parsed.query or parsed.fragment):
        raise HostConfigError("noesis.base_url", "expected http(s) origin")
    if parsed.scheme == "http" and not is_loopback(parsed.hostname):
        raise HostConfigError("noesis.base_url", "non-loopback Noesis requires https")
    token_env, token_file = data.get("token_env"), _path("noesis.token_file", data.get("token_file"))
    if token_env is not None and (not isinstance(token_env, str) or not re.fullmatch(r"[A-Z_][A-Z0-9_]*", token_env)):
        raise HostConfigError("noesis.token_env", "expected environment variable name")
    if (token_env is None) == (token_file is None):
        raise HostConfigError("noesis.token_env", "configure exactly one of token_env or token_file")
    ingest_path = data.get("ingest_path", "/documents/ingest")
    if not isinstance(ingest_path, str) or not ingest_path.startswith("/") or ingest_path.startswith("//"):
        raise HostConfigError("noesis.ingest_path", "expected absolute path")
    publication = data.get("publication", "manual")
    if publication not in PUBLICATION_MODES:
        raise HostConfigError("noesis.publication", "expected one of " + ", ".join(sorted(PUBLICATION_MODES)))
    timeout = data.get("timeout_seconds", 15.0)
    if type(timeout) not in (int, float) or not 0 < timeout <= 300:
        raise HostConfigError("noesis.timeout_seconds", "expected 0 < seconds <= 300")
    client_cert = _path("noesis.client_certfile", data.get("client_certfile"))
    client_key = _path("noesis.client_keyfile", data.get("client_keyfile"))
    if client_key is not None and client_cert is None:
        raise HostConfigError("noesis.client_keyfile", "requires client_certfile")
    if (client_cert is not None or data.get("ca_file") is not None) and parsed.scheme != "https":
        raise HostConfigError("noesis.base_url", "TLS settings require https")
    domains = data.get("context_domains")
    if domains is not None and (not isinstance(domains, list) or not domains or len(set(domains)) != len(domains)
                                or any(not isinstance(d, str) or not d.strip() or "/" in d for d in domains)):
        raise HostConfigError("noesis.context_domains", "expected unique nonempty domain names")
    memory_path = data.get("memory_path", "/memory/assertions")
    if not isinstance(memory_path, str) or not memory_path.startswith("/") or memory_path.startswith("//"):
        raise HostConfigError("noesis.memory_path", "expected absolute path")
    receipt_key_env = data.get("receipt_key_env")
    if receipt_key_env is not None and (not isinstance(receipt_key_env, str)
                                        or not re.fullmatch(r"[A-Z_][A-Z0-9_]*", receipt_key_env)):
        raise HostConfigError("noesis.receipt_key_env", "expected environment variable name")
    return NoesisConfig(base_url.rstrip("/"), token_env, token_file, _path("noesis.ca_file", data.get("ca_file")),
                        client_cert, client_key, ingest_path, publication, float(timeout),
                        None if domains is None else frozenset(domains), memory_path, receipt_key_env)


def _limits(data: Any) -> LimitsConfig:
    _closed("limits", data, {"requests_per_minute", "client_requests_per_minute", "submit_per_minute",
                             "max_streams", "request_timeout_seconds", "exempt_admin"})
    counts = {}
    for key in ("requests_per_minute", "client_requests_per_minute", "submit_per_minute", "max_streams"):
        value = data.get(key)
        if value is not None and (type(value) is not int or not 1 <= value <= 1_000_000):
            raise HostConfigError("limits." + key, "expected positive integer")
        counts[key] = value
    timeout = data.get("request_timeout_seconds")
    if timeout is not None and (type(timeout) not in (int, float) or not 0 < timeout <= 3600):
        raise HostConfigError("limits.request_timeout_seconds", "expected 0 < seconds <= 3600")
    exempt = data.get("exempt_admin", True)
    if type(exempt) is not bool:
        raise HostConfigError("limits.exempt_admin", "expected boolean")
    return LimitsConfig(**counts, request_timeout_seconds=None if timeout is None else float(timeout),
                        exempt_admin=exempt)


def _retention(data: Any) -> RetentionConfig:
    _closed("retention", data, {"workspace_days", "canonical_revisions", "canonical_roots", "interval_hours"})
    counts = {}
    for key in ("workspace_days", "canonical_revisions"):
        value = data.get(key)
        if value is not None and (type(value) is not int or not 0 <= value <= 36_500):
            raise HostConfigError("retention." + key, "expected integer from 0 to 36500")
        counts[key] = value
    roots = data.get("canonical_roots", [])
    if not isinstance(roots, list) or len(set(roots)) != len(roots):
        raise HostConfigError("retention.canonical_roots", "expected unique paths")
    for root in roots:
        _path("retention.canonical_roots", root)
    if roots and counts["canonical_revisions"] is None:
        raise HostConfigError("retention.canonical_roots", "requires canonical_revisions")
    interval = data.get("interval_hours")
    if interval is not None:
        if type(interval) not in (int, float) or not 0.01 <= interval <= 8760:
            raise HostConfigError("retention.interval_hours", "expected 0.01 <= hours <= 8760")
        if counts["workspace_days"] is None and counts["canonical_revisions"] is None:
            raise HostConfigError("retention.interval_hours", "requires workspace_days or canonical_revisions")
    return RetentionConfig(counts["workspace_days"], counts["canonical_revisions"], tuple(roots),
                           None if interval is None else float(interval))


def _effects(data: Any) -> tuple[EffectAdapterConfig, ...]:
    if not isinstance(data, list):
        raise HostConfigError("effects", "expected array of tables")
    entries = []
    for index, item in enumerate(data):
        field = f"effects[{index}]"
        common = {"kind", "adapter", "timeout_seconds"}
        http = {"base_url", "token_env", "token_file", "ca_file", "client_certfile", "client_keyfile"}
        kind = item.get("kind") if isinstance(item, Mapping) else None
        if kind not in EFFECT_ADAPTERS:
            raise HostConfigError(field + ".kind", "expected one of " + ", ".join(sorted(EFFECT_ADAPTERS)))
        allowed = common | ({"repositories", "author_name", "author_email"} if kind == "git_commit" else
                            http | ({"send_path", "status_path"} if kind == "message_send" else {"prefix"}))
        _closed(field, item, allowed)
        if item.get("adapter") != EFFECT_ADAPTERS[kind]:
            raise HostConfigError(field + ".adapter", f"expected {EFFECT_ADAPTERS[kind]!r} for {kind}")
        timeout = item.get("timeout_seconds", 30.0)
        if type(timeout) not in (int, float) or not 0 < timeout <= 300:
            raise HostConfigError(field + ".timeout_seconds", "expected 0 < seconds <= 300")
        values: dict[str, Any] = {"timeout_seconds": float(timeout)}
        if kind == "git_commit":
            repositories = item.get("repositories")
            if (not isinstance(repositories, Mapping) or not repositories
                    or any(not isinstance(k, str) or not CLIENT_ID.fullmatch(k) for k in repositories)):
                raise HostConfigError(field + ".repositories", "expected table of lowercase names to paths")
            for name, path in repositories.items():
                if _path(f"{field}.repositories.{name}", path) is None or not str(path).startswith("/"):
                    raise HostConfigError(f"{field}.repositories.{name}", "expected absolute path")
            values["repositories"] = tuple(sorted(repositories.items()))
            for key in ("author_name", "author_email"):
                if key in item and (not isinstance(item[key], str) or not item[key].strip() or "\n" in item[key]):
                    raise HostConfigError(f"{field}.{key}", "expected single-line string")
                if key in item:
                    values[key] = item[key]
        else:
            base_url = item.get("base_url")
            parsed = urlsplit(base_url) if isinstance(base_url, str) else None
            if (parsed is None or parsed.scheme not in {"http", "https"} or not parsed.hostname
                    or parsed.username or parsed.password or parsed.query or parsed.fragment):
                raise HostConfigError(field + ".base_url", "expected http(s) origin")
            if parsed.scheme == "http" and not is_loopback(parsed.hostname):
                raise HostConfigError(field + ".base_url", "non-loopback endpoint requires https")
            values["base_url"] = base_url.rstrip("/")
            token_env = item.get("token_env")
            if token_env is not None and (not isinstance(token_env, str) or not re.fullmatch(r"[A-Z_][A-Z0-9_]*", token_env)):
                raise HostConfigError(field + ".token_env", "expected environment variable name")
            token_file = _path(field + ".token_file", item.get("token_file"))
            if token_env is not None and token_file is not None:
                raise HostConfigError(field + ".token_env", "configure at most one of token_env or token_file")
            values.update(token_env=token_env, token_file=token_file)
            for key in ("ca_file", "client_certfile", "client_keyfile"):
                values[key] = _path(f"{field}.{key}", item.get(key))
            if values["client_keyfile"] is not None and values["client_certfile"] is None:
                raise HostConfigError(field + ".client_keyfile", "requires client_certfile")
            if (values["ca_file"] or values["client_certfile"]) and parsed.scheme != "https":
                raise HostConfigError(field + ".base_url", "TLS settings require https")
            for key in ("send_path", "status_path", "prefix"):
                if key in item:
                    value = item[key]
                    if not isinstance(value, str) or not value.startswith("/") or value.startswith("//"):
                        raise HostConfigError(f"{field}.{key}", "expected absolute path")
                    values[key] = value
        entries.append(EffectAdapterConfig(kind, item["adapter"], **values))
    if len({entry.kind for entry in entries}) != len(entries):
        raise HostConfigError("effects", "one adapter per effect kind")
    return tuple(entries)


def _effect_policy(data: Any) -> tuple[EffectPolicyRule, ...]:
    if not isinstance(data, list):
        raise HostConfigError("effect_policy", "expected array of tables")
    rules = []
    for index, item in enumerate(data):
        field = f"effect_policy[{index}]"
        _closed(field, item, {"kind", "target", "policy", "approvers", "expires_seconds", "separate_submitter"})
        kind, target, policy = item.get("kind"), item.get("target"), item.get("policy")
        if kind not in EFFECT_KINDS:
            raise HostConfigError(field + ".kind", "expected one of " + ", ".join(sorted(EFFECT_KINDS)))
        if (not isinstance(target, str) or not target or "\x00" in target
                or ("*" in target and (target.count("*") != 1 or not target.endswith("*")))):
            raise HostConfigError(field + ".target", "expected exact target, prefix* or *")
        if policy not in EFFECT_POLICIES:
            raise HostConfigError(field + ".policy", "expected one of " + ", ".join(sorted(EFFECT_POLICIES)))
        if policy == "auto" and kind in IRREVERSIBLE_KINDS:
            raise HostConfigError(field + ".policy", "irreversible effects cannot be approved automatically")
        approvers = item.get("approvers", [])
        if (not isinstance(approvers, list) or len(set(approvers)) != len(approvers)
                or any(not isinstance(a, str) or not APPROVER.fullmatch(a) for a in approvers)):
            raise HostConfigError(field + ".approvers", "expected unique client, client/user or client/* names")
        if policy == "human" and not approvers:
            raise HostConfigError(field + ".approvers", "human policy requires approvers")
        if policy != "human" and approvers:
            raise HostConfigError(field + ".approvers", "only human policy has approvers")
        expires = item.get("expires_seconds")
        if expires is not None and (type(expires) is not int or not 1 <= expires <= 31_536_000):
            raise HostConfigError(field + ".expires_seconds", "expected 1..31536000")
        separate = item.get("separate_submitter", False)
        if type(separate) is not bool:
            raise HostConfigError(field + ".separate_submitter", "expected boolean")
        rules.append(EffectPolicyRule(kind, target, policy, tuple(approvers), expires, separate))
    if len({(rule.kind, rule.target) for rule in rules}) != len(rules):
        raise HostConfigError("effect_policy", "duplicate kind and target")
    return tuple(rules)


GRANTABLE = {"filesystem": {"read", "write"}, "network": {"connect"}, "secret": {"read"},
             "effect": {"stage", "apply"}}


def _planning(data: Any) -> PlanningConfig:
    _closed("planning", data, {"grant_allowlist"})
    entries = data.get("grant_allowlist", [])
    if not isinstance(entries, list):
        raise HostConfigError("planning.grant_allowlist", "expected array of tables")
    allowances = []
    for index, item in enumerate(entries):
        field = f"planning.grant_allowlist[{index}]"
        _closed(field, item, {"resource", "actions", "scope"})
        resource, actions, scope = item.get("resource"), item.get("actions"), item.get("scope")
        if resource not in GRANTABLE:
            raise HostConfigError(field + ".resource", "expected one of " + ", ".join(sorted(GRANTABLE)))
        if (not isinstance(actions, list) or not actions or len(set(actions)) != len(actions)
                or not set(actions) <= GRANTABLE[resource]):
            raise HostConfigError(field + ".actions", "expected unique actions from "
                                  + ", ".join(sorted(GRANTABLE[resource])))
        # A wildcard would hand every plan the host's whole authority for that resource.
        if not isinstance(scope, str) or not scope.strip() or "*" in scope.replace("*.", "", 1) \
                or scope == "*" or "\x00" in scope:
            raise HostConfigError(field + ".scope", "expected a concrete scope, never *")
        if resource == "filesystem" and (not scope.startswith("/") or scope == "/"):
            raise HostConfigError(field + ".scope", "expected an absolute path below /")
        allowances.append(GrantAllowance(resource, frozenset(actions), scope))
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
