"""Domain I v3.0 Gate G4 target selection & composite ranker (MEV-107).

Implements the exact Gate G4 composite priority score formula:

    S_target = 100 * I_airgap * I_solvency * (
        w_A * A_mech + w_L * L_depth + w_C * (1 - C_comp) + w_F * F_freq + w_P * P_prov
    )

with default configurable weights ``(0.30, 0.25, 0.25, 0.12, 0.08)``, multiplicative
hard vetoes for ``engagement_airgap`` clearance (``I_airgap == 0`` ->
``CUSTODY_BLOCKED_AUDIT_SCOPE`` drop, ``SAB-MEV-01``) and Gate G1/G3 numeraire
round-trip solvency (``I_solvency == 0`` -> dropped), emitting
``aristoteles.mev.targets.ranked-v1`` manifests and ADR-0014 zero-content
``aristoteles.mev.*`` OTLP attributes.
"""

from __future__ import annotations

from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass, field
import math
import time
from typing import Any

from praxis._shared import canonical_bytes, sha256_hex
from praxis.observability.flight_recorder import (
    ContentPolicyError,
    FlightSpan,
    SPAN_KIND_INTERNAL,
    W3CTraceContext,
    sanitize_span_attributes,
)

TARGETS_RANKED_SCHEMA = "aristoteles.mev.targets.ranked-v1"
CUSTODY_BLOCKED_AUDIT_SCOPE = "CUSTODY_BLOCKED_AUDIT_SCOPE"
SOLVENCY_VETO_DROPPED = "SOLVENCY_VETO_DROPPED"
HONEYPOT_VETO_DROPPED = "HONEYPOT_VETO_DROPPED"

ARCHETYPES: frozenset[str] = frozenset({
    "LT-01",
    "LT-02",
    "LT-03",
    "LT-04",
    "LT-05",
    "LT-06",
})

MEV_STAGES: frozenset[str] = frozenset({
    "g0",
    "g1",
    "g2",
    "g3",
    "g4",
    "target_select",
    "econ_assay",
    "alpha_compile",
    "mev_sim",
})

PROVENANCE_CONFIDENCE: Mapping[str, float] = {
    "verified_source": 1.0,
    "decompiled_bytecode": 0.45,
    "lifted_bytecode": 0.45,
    "degraded": 0.45,
}

DEFAULT_MIN_ACCESSIBLE_LIQUIDITY_USD = 25_000.0
DEFAULT_MAX_ACCESSIBLE_LIQUIDITY_USD = 15_000_000.0
DEFAULT_MAX_ROUNDTRIP_TAX_BPS = 350
DEFAULT_MAX_PROBE_GAS = 1_200_000


def _validate_unit_interval(name: str, value: float) -> float:
    if isinstance(value, bool) or not isinstance(value, (int, float)) or not math.isfinite(value):
        raise ValueError(f"{name} must be a finite number")
    numeric = float(value)
    if not 0.0 <= numeric <= 1.0:
        raise ValueError(f"{name} must be in [0.0, 1.0], got {numeric!r}")
    return numeric


def _normalize_sha256(value: str) -> str:
    cleaned = value.strip().lower()
    if cleaned.startswith("sha256:"):
        cleaned = cleaned[len("sha256:") :]
    if len(cleaned) != 64 or any(ch not in "0123456789abcdef" for ch in cleaned):
        raise ValueError(f"invalid SHA-256 digest: {value!r}")
    return cleaned


def hash_airgap_identifier(identifier: str) -> str:
    """Compute canonical lowercase SHA-256 digest for an air-gap identifier."""
    normalized = identifier.strip().lower()
    if not normalized:
        raise ValueError("air-gap identifier must be non-empty")
    return sha256_hex(normalized.encode("utf-8"))


@dataclass(frozen=True)
class TargetRankWeights:
    """Configurable Gate G4 factor weights ``(w_A, w_L, w_C, w_F, w_P)``."""

    asymmetry: float = 0.30
    liquidity: float = 0.25
    competition_scarcity: float = 0.25
    frequency: float = 0.12
    provenance: float = 0.08

    def __post_init__(self) -> None:
        values = (
            ("asymmetry", self.asymmetry),
            ("liquidity", self.liquidity),
            ("competition_scarcity", self.competition_scarcity),
            ("frequency", self.frequency),
            ("provenance", self.provenance),
        )
        for name, weight in values:
            _validate_unit_interval(f"weight.{name}", weight)
        total = sum(weight for _, weight in values)
        if not math.isclose(total, 1.0, rel_tol=0.0, abs_tol=1e-6):
            raise ValueError(f"Gate G4 weights must sum to 1.0, got {total:.8f}")

    def as_tuple(self) -> tuple[float, float, float, float, float]:
        return (
            self.asymmetry,
            self.liquidity,
            self.competition_scarcity,
            self.frequency,
            self.provenance,
        )

    def to_dict(self) -> dict[str, float]:
        return {
            "asymmetry": self.asymmetry,
            "liquidity": self.liquidity,
            "competition_scarcity": self.competition_scarcity,
            "frequency": self.frequency,
            "provenance": self.provenance,
        }


DEFAULT_TARGET_RANK_WEIGHTS = TargetRankWeights()


@dataclass(frozen=True)
class AirgapRegistry:
    """SHA-256 exclusion firewall for ``engagement_airgap`` client audit scopes (SAB-MEV-01)."""

    blocked_hashes: frozenset[str] = frozenset()

    def __post_init__(self) -> None:
        normalized = frozenset(_normalize_sha256(item) for item in self.blocked_hashes)
        object.__setattr__(self, "blocked_hashes", normalized)

    @classmethod
    def from_identifiers(
        cls,
        identifiers: Iterable[str] = (),
        *,
        prehashed: Iterable[str] = (),
    ) -> AirgapRegistry:
        hashed = {hash_airgap_identifier(item) for item in identifiers}
        hashed.update(_normalize_sha256(item) for item in prehashed)
        return cls(blocked_hashes=frozenset(hashed))

    @property
    def registry_sha256(self) -> str:
        if not self.blocked_hashes:
            return sha256_hex(b"")
        return sha256_hex("\n".join(sorted(self.blocked_hashes)).encode("utf-8"))

    def is_blocked(
        self,
        *,
        contract_address: str,
        bytecode_hash: str | None = None,
        deployer_address: str | None = None,
        repo_remote: str | None = None,
    ) -> bool:
        probes: list[str] = [hash_airgap_identifier(contract_address)]
        if bytecode_hash:
            try:
                probes.append(_normalize_sha256(bytecode_hash))
            except ValueError:
                probes.append(hash_airgap_identifier(bytecode_hash))
        if deployer_address:
            probes.append(hash_airgap_identifier(deployer_address))
        if repo_remote:
            probes.append(hash_airgap_identifier(repo_remote))
        return any(digest in self.blocked_hashes for digest in probes)


def compute_provenance_score(status: str) -> float:
    """Map provenance status to ``P_prov in [0, 1]`` (1.0 verified, 0.45 decompiled/lifted)."""
    normalized = status.strip().lower()
    if normalized not in PROVENANCE_CONFIDENCE:
        raise ValueError(f"unsupported provenance status: {status!r}")
    return PROVENANCE_CONFIDENCE[normalized]


def compute_liquidity_depth_score(
    bottleneck_liquidity_usd: float,
    *,
    min_liquidity_usd: float = DEFAULT_MIN_ACCESSIBLE_LIQUIDITY_USD,
    max_liquidity_usd: float = DEFAULT_MAX_ACCESSIBLE_LIQUIDITY_USD,
) -> float:
    """Log-scaled accessible reserve depth score ``L_depth in [0, 1]``."""
    if not math.isfinite(bottleneck_liquidity_usd) or bottleneck_liquidity_usd <= 0.0:
        return 0.0
    if min_liquidity_usd <= 0.0 or max_liquidity_usd <= min_liquidity_usd:
        raise ValueError("invalid liquidity band bounds")
    if bottleneck_liquidity_usd <= min_liquidity_usd:
        return 0.0
    if bottleneck_liquidity_usd >= max_liquidity_usd:
        return 1.0
    numerator = math.log10(bottleneck_liquidity_usd / min_liquidity_usd)
    denominator = math.log10(max_liquidity_usd / min_liquidity_usd)
    return max(0.0, min(1.0, numerator / denominator))


def compute_competition_density(
    *,
    trailing_14d_unique_searchers: int,
    median_bribe_ratio: float,
    top_of_block_concentration: float = 0.0,
) -> float:
    """Compute Gate G0 Competition Density ``C_comp in [0, 1]``.

    Penalizes short-tail pools with high historical builder-bribe capture ratios
    (e.g. 98% bribes in ``SAB-MEV-05``), multiple rival searchers, and high
    top-of-block bundle concentration.
    """
    if trailing_14d_unique_searchers < 0:
        raise ValueError("trailing_14d_unique_searchers must be >= 0")
    bribe = _validate_unit_interval("median_bribe_ratio", median_bribe_ratio)
    tob = _validate_unit_interval("top_of_block_concentration", top_of_block_concentration)
    searcher_pressure = min(1.0, math.log1p(trailing_14d_unique_searchers) / math.log1p(25))
    # Bribe capture dominates competition pressure; >= 0.90 median bribe ratios floor C_comp high.
    weighted = 0.65 * bribe + 0.20 * searcher_pressure + 0.15 * tob
    if bribe >= 0.90:
        weighted = max(weighted, bribe)
    return max(0.0, min(1.0, weighted))


def compute_asymmetry_score(
    fork_delta_ratio: float,
    *,
    archetype_specificity: float = 0.85,
) -> float:
    """Compute Mechanism Asymmetry ``A_mech in [0, 1]`` from Gate G2 ``fork-delta``."""
    delta = _validate_unit_interval("fork_delta_ratio", fork_delta_ratio)
    specificity = _validate_unit_interval("archetype_specificity", archetype_specificity)
    if delta == 0.0:
        delta_score = 0.10  # exact clone: routing only
    elif 0.01 <= delta <= 0.35:
        # Localized 1%-35% math/hook modifications receive peak asymmetry bonus
        delta_score = 0.85 + 0.15 * (1.0 - abs(delta - 0.18) / 0.18)
    elif delta < 0.01:
        delta_score = 0.40
    else:
        # Broadly bespoke contracts (>35% delta) retain solid but slightly lower template signal
        delta_score = max(0.45, 0.85 - 0.5 * (delta - 0.35))
    return max(0.0, min(1.0, 0.70 * delta_score + 0.30 * specificity))


def compute_g4_priority_score(
    *,
    asymmetry: float,
    liquidity: float,
    competition_density: float,
    frequency: float,
    provenance: float,
    airgap_clear: bool = True,
    solvency_clear: bool = True,
    weights: TargetRankWeights = DEFAULT_TARGET_RANK_WEIGHTS,
) -> float:
    """Compute exact Gate G4 composite target priority score ``S_target in [0, 100]``.

    Formula:
        S_target = 100 * I_airgap * I_solvency * (
            w_A * A_mech + w_L * L_depth + w_C * (1 - C_comp) + w_F * F_freq + w_P * P_prov
        )
    """
    a_mech = _validate_unit_interval("asymmetry", asymmetry)
    l_depth = _validate_unit_interval("liquidity", liquidity)
    c_comp = _validate_unit_interval("competition_density", competition_density)
    f_freq = _validate_unit_interval("frequency", frequency)
    p_prov = _validate_unit_interval("provenance", provenance)

    i_airgap = 1.0 if airgap_clear else 0.0
    i_solvency = 1.0 if solvency_clear else 0.0
    linear = (
        weights.asymmetry * a_mech
        + weights.liquidity * l_depth
        + weights.competition_scarcity * (1.0 - c_comp)
        + weights.frequency * f_freq
        + weights.provenance * p_prov
    )
    return 100.0 * i_airgap * i_solvency * linear


@dataclass(frozen=True)
class MevTargetCandidate:
    """Candidate tuple ``(target_contract, mechanism_archetype, entry_selector)`` entering G4."""

    target_id: str
    contract_address: str
    entry_selector: str
    entry_signature: str
    archetype: str
    # Provenance (Gate G2)
    provenance_status: str = "verified_source"
    fork_base: str = ""
    fork_delta_ratio: float = 0.14
    modified_functions: tuple[str, ...] = ()
    # Gate G1 revm probe
    roundtrip_numeraire: str = "0x4200000000000000000000000000000000000006"
    max_gas_observed: int = 350_000
    roundtrip_tax_bps: int = 0
    honeypot_flags: tuple[str, ...] = ()
    # Gate G3 CHORAVP1 routing
    flash_source: str = "morpho_blue_singleton"
    bottleneck_liquidity_usd: float = 250_000.0
    hops_to_numeraire: int = 2
    # Gate G0 competition density
    trailing_14d_unique_searchers: int = 1
    median_bribe_ratio: float = 0.15
    competition_density_c: float | None = None
    top_of_block_concentration: float = 0.0
    # Normalized factor overrides in [0, 1] (computed from raw metrics when omitted)
    asymmetry_score: float | None = None
    liquidity_score: float | None = None
    frequency_score: float = 0.65
    provenance_score: float | None = None
    # Explicit veto overrides & optional air-gap identifiers
    airgap_clear: bool = True
    solvency_clear: bool = True
    bytecode_hash: str | None = None
    deployer_address: str | None = None
    repo_remote: str | None = None

    def __post_init__(self) -> None:
        if not self.target_id.strip():
            raise ValueError("target_id must be non-empty")
        if not self.contract_address.strip():
            raise ValueError("contract_address must be non-empty")
        if self.archetype not in ARCHETYPES:
            raise ValueError(f"unknown archetype {self.archetype!r}; expected one of {sorted(ARCHETYPES)}")
        _validate_unit_interval("frequency_score", self.frequency_score)
        if self.asymmetry_score is not None:
            _validate_unit_interval("asymmetry_score", self.asymmetry_score)
        if self.liquidity_score is not None:
            _validate_unit_interval("liquidity_score", self.liquidity_score)
        if self.competition_density_c is not None:
            _validate_unit_interval("competition_density_c", self.competition_density_c)
        if self.provenance_score is not None:
            _validate_unit_interval("provenance_score", self.provenance_score)


@dataclass(frozen=True)
class RankedMevTarget:
    """Surviving ranked target with exact G4 score and factor breakdown."""

    candidate: MevTargetCandidate
    priority_score: float
    asymmetry: float
    liquidity: float
    competition_density: float
    frequency: float
    provenance: float

    def to_manifest_entry(self) -> dict[str, Any]:
        c = self.candidate
        return {
            "target_id": c.target_id,
            "contract_address": c.contract_address,
            "entry_selector": c.entry_selector,
            "entry_signature": c.entry_signature,
            "archetype": c.archetype,
            "provenance": {
                "status": c.provenance_status,
                "fork_base": c.fork_base,
                "fork_delta_ratio": c.fork_delta_ratio,
                "modified_functions": list(c.modified_functions),
            },
            "g1_probe": {
                "roundtrip_numeraire": c.roundtrip_numeraire,
                "max_gas_observed": c.max_gas_observed,
                "honeypot_flags": list(c.honeypot_flags),
            },
            "routing": {
                "flash_source": c.flash_source,
                "bottleneck_liquidity_usd": c.bottleneck_liquidity_usd,
                "hops_to_numeraire": c.hops_to_numeraire,
            },
            "competition": {
                "trailing_14d_unique_searchers": c.trailing_14d_unique_searchers,
                "median_bribe_ratio": c.median_bribe_ratio,
                "competition_density_c": round(self.competition_density, 6),
            },
            "priority_score": round(self.priority_score, 4),
        }


@dataclass(frozen=True)
class DroppedMevTarget:
    """Audit record for a candidate vetoed by Gate G0 air-gap or Gate G1/G3 solvency."""

    target_id: str
    gate: str
    reason: str
    priority_score: float = 0.0
    detail: str = ""


@dataclass(frozen=True)
class TargetRankingResult:
    """Complete output of ``rank_mev_targets`` including manifest, vetoes, and zero-content OTLP."""

    manifest: dict[str, Any]
    ranked: tuple[RankedMevTarget, ...]
    dropped: tuple[DroppedMevTarget, ...]
    telemetry_attributes: dict[str, Any]
    manifest_sha256: str = field(default="")


def mev_telemetry_attributes(
    *,
    stage: str,
    gate_status: str,
    status_code: str = "OK",
    candidates_in: int | None = None,
    candidates_out: int | None = None,
    archetype: str = "none",
    duration_ms: int | None = None,
    chain_id: int | None = None,
    dropped_airgap_count: int | None = None,
    dropped_solvency_count: int | None = None,
    verdict: str | None = None,
    slip_mode: str | None = None,
    revert_rate: float | None = None,
    flock_wait_ms: int | None = None,
    artifact_sha256: str | None = None,
    extra: Mapping[str, Any] | None = None,
) -> dict[str, Any]:
    """Construct strictly ADR-0014 zero-content ``aristoteles.mev.*`` OTLP attributes.

    Raises :class:`ContentPolicyError` if any forbidden plaintext attribute
    (e.g. ``aristoteles.mev.contract_address``, ``aristoteles.mev.alpha_params``,
    ``aristoteles.mev.private_key``) is supplied via ``extra``.
    """
    if stage not in MEV_STAGES:
        raise ValueError(f"invalid aristoteles.mev.stage: {stage!r}")
    if archetype != "none" and archetype not in ARCHETYPES:
        raise ValueError(f"invalid aristoteles.mev.archetype: {archetype!r}")

    attrs: dict[str, Any] = {
        "aristoteles.mev.stage": stage,
        "aristoteles.mev.gate_status": gate_status,
        "aristoteles.mev.status_code": status_code,
        "aristoteles.mev.archetype": archetype,
    }
    if candidates_in is not None:
        attrs["aristoteles.mev.candidates_in"] = int(candidates_in)
    if candidates_out is not None:
        attrs["aristoteles.mev.candidates_out"] = int(candidates_out)
    if duration_ms is not None:
        attrs["aristoteles.mev.duration_ms"] = max(0, int(duration_ms))
    if chain_id is not None:
        attrs["aristoteles.mev.chain_id"] = int(chain_id)
    if dropped_airgap_count is not None:
        attrs["aristoteles.mev.dropped_airgap_count"] = max(0, int(dropped_airgap_count))
    if dropped_solvency_count is not None:
        attrs["aristoteles.mev.dropped_solvency_count"] = max(0, int(dropped_solvency_count))
    if verdict is not None:
        attrs["aristoteles.mev.verdict"] = verdict
    if slip_mode is not None:
        attrs["aristoteles.mev.slip_mode"] = slip_mode
    if revert_rate is not None:
        attrs["aristoteles.mev.revert_rate"] = float(revert_rate)
    if flock_wait_ms is not None:
        attrs["aristoteles.oikos.flock_wait_ms"] = max(0, int(flock_wait_ms))
    if artifact_sha256 is not None:
        attrs["aristoteles.artifact.sha256"] = _normalize_sha256(artifact_sha256)
    if extra:
        for key, val in extra.items():
            attrs[str(key)] = val
    # Enforce OBS-INV-01 strictly (raises ContentPolicyError on any forbidden key).
    return sanitize_span_attributes(attrs, strict_content_policy=True)


def build_mev_span(
    *,
    trace_context: W3CTraceContext,
    process_id: str,
    name: str,
    stage: str,
    gate_status: str,
    custody_class: str = "owner_private",
    parent_span_id: str | None = None,
    status_code: str = "OK",
    node_id: str | None = None,
    candidates_in: int | None = None,
    candidates_out: int | None = None,
    archetype: str = "none",
    duration_ms: int = 0,
    chain_id: int | None = None,
    dropped_airgap_count: int | None = None,
    dropped_solvency_count: int | None = None,
    verdict: str | None = None,
    slip_mode: str | None = None,
    revert_rate: float | None = None,
    flock_wait_ms: int | None = None,
    artifact_sha256: str | None = None,
    extra: Mapping[str, Any] | None = None,
) -> FlightSpan:
    """Create a Weaver-compliant zero-content :class:`FlightSpan` for Domain I MEV."""
    mev_attrs = mev_telemetry_attributes(
        stage=stage,
        gate_status=gate_status,
        status_code=status_code,
        candidates_in=candidates_in,
        candidates_out=candidates_out,
        archetype=archetype,
        duration_ms=duration_ms,
        chain_id=chain_id,
        dropped_airgap_count=dropped_airgap_count,
        dropped_solvency_count=dropped_solvency_count,
        verdict=verdict,
        slip_mode=slip_mode,
        revert_rate=revert_rate,
        flock_wait_ms=flock_wait_ms,
        artifact_sha256=artifact_sha256,
        extra=extra,
    )
    span_attrs: dict[str, Any] = {
        "aristoteles.praxis.process_id": process_id,
        "aristoteles.custody.class": custody_class,
        "aristoteles.techne.profile": "mev-scout",
        **mev_attrs,
    }
    if node_id is not None:
        span_attrs["aristoteles.praxis.node_id"] = node_id

    now_ns = time.time_ns()
    start_ns = max(1, now_ns - max(0, int(duration_ms)) * 1_000_000)
    otel_status = "ERROR" if gate_status in {"failed", "custody_blocked_audit_scope"} else "OK"
    return FlightSpan(
        trace_id=trace_context.trace_id,
        span_id=trace_context.span_id,
        parent_span_id=parent_span_id,
        name=name,
        kind=SPAN_KIND_INTERNAL,
        start_time_unix_nano=start_ns,
        end_time_unix_nano=now_ns,
        status_code=otel_status,
        service_name="praxis.mev",
        tracestate=trace_context.tracestate,
        attributes=span_attrs,
    )


def _evaluate_solvency(
    candidate: MevTargetCandidate,
    *,
    min_accessible_liquidity_usd: float,
    max_roundtrip_tax_bps: int,
    max_probe_gas: int,
) -> tuple[bool, str, str]:
    if not candidate.solvency_clear:
        return False, "g1", SOLVENCY_VETO_DROPPED
    if candidate.honeypot_flags:
        return False, "g1", HONEYPOT_VETO_DROPPED
    if candidate.roundtrip_tax_bps > max_roundtrip_tax_bps:
        return False, "g1", HONEYPOT_VETO_DROPPED
    if candidate.max_gas_observed <= 0 or candidate.max_gas_observed > max_probe_gas:
        return False, "g1", HONEYPOT_VETO_DROPPED
    if not candidate.roundtrip_numeraire.strip():
        return False, "g1", SOLVENCY_VETO_DROPPED
    if not candidate.flash_source.strip():
        return False, "g3", SOLVENCY_VETO_DROPPED
    if candidate.hops_to_numeraire <= 0:
        return False, "g3", SOLVENCY_VETO_DROPPED
    if candidate.bottleneck_liquidity_usd < min_accessible_liquidity_usd:
        return False, "g3", SOLVENCY_VETO_DROPPED
    return True, "g4", ""


def rank_mev_targets(
    candidates: Sequence[MevTargetCandidate],
    *,
    chain_id: int,
    snapshot_block: int,
    airgap_registry: AirgapRegistry | None = None,
    weights: TargetRankWeights = DEFAULT_TARGET_RANK_WEIGHTS,
    min_accessible_liquidity_usd: float = DEFAULT_MIN_ACCESSIBLE_LIQUIDITY_USD,
    max_accessible_liquidity_usd: float = DEFAULT_MAX_ACCESSIBLE_LIQUIDITY_USD,
    max_roundtrip_tax_bps: int = DEFAULT_MAX_ROUNDTRIP_TAX_BPS,
    max_probe_gas: int = DEFAULT_MAX_PROBE_GAS,
    min_priority_score: float = 0.0,
) -> TargetRankingResult:
    """Run Gate G0 air-gap exclusion, Gate G1/G3 solvency veto, and Gate G4 ranking.

    Emits a canonical ``aristoteles.mev.targets.ranked-v1`` manifest alongside
    dropped audit records and zero-content ``aristoteles.mev.*`` telemetry attributes.
    """
    if chain_id <= 0:
        raise ValueError("chain_id must be a positive integer")
    if snapshot_block < 0:
        raise ValueError("snapshot_block must be >= 0")

    started = time.monotonic()
    registry = airgap_registry if airgap_registry is not None else AirgapRegistry()

    ranked_list: list[RankedMevTarget] = []
    dropped_list: list[DroppedMevTarget] = []
    dropped_airgap_count = 0
    dropped_solvency_count = 0

    for candidate in candidates:
        in_airgap = (not candidate.airgap_clear) or registry.is_blocked(
            contract_address=candidate.contract_address,
            bytecode_hash=candidate.bytecode_hash,
            deployer_address=candidate.deployer_address,
            repo_remote=candidate.repo_remote,
        )
        if in_airgap:
            dropped_airgap_count += 1
            dropped_list.append(
                DroppedMevTarget(
                    target_id=candidate.target_id,
                    gate="g0",
                    reason=CUSTODY_BLOCKED_AUDIT_SCOPE,
                    priority_score=0.0,
                    detail="Target matched engagement_airgap exclusion firewall (SAB-MEV-01)",
                )
            )
            continue

        solvent, veto_gate, veto_reason = _evaluate_solvency(
            candidate,
            min_accessible_liquidity_usd=min_accessible_liquidity_usd,
            max_roundtrip_tax_bps=max_roundtrip_tax_bps,
            max_probe_gas=max_probe_gas,
        )
        if not solvent:
            dropped_solvency_count += 1
            dropped_list.append(
                DroppedMevTarget(
                    target_id=candidate.target_id,
                    gate=veto_gate,
                    reason=veto_reason,
                    priority_score=0.0,
                    detail=f"Target failed {veto_gate.upper()} numeraire solvency or anti-honeypot check",
                )
            )
            continue

        a_mech = (
            candidate.asymmetry_score
            if candidate.asymmetry_score is not None
            else compute_asymmetry_score(candidate.fork_delta_ratio)
        )
        l_depth = (
            candidate.liquidity_score
            if candidate.liquidity_score is not None
            else compute_liquidity_depth_score(
                candidate.bottleneck_liquidity_usd,
                min_liquidity_usd=min_accessible_liquidity_usd,
                max_liquidity_usd=max_accessible_liquidity_usd,
            )
        )
        c_comp = (
            candidate.competition_density_c
            if candidate.competition_density_c is not None
            else compute_competition_density(
                trailing_14d_unique_searchers=candidate.trailing_14d_unique_searchers,
                median_bribe_ratio=candidate.median_bribe_ratio,
                top_of_block_concentration=candidate.top_of_block_concentration,
            )
        )
        f_freq = candidate.frequency_score
        p_prov = (
            candidate.provenance_score
            if candidate.provenance_score is not None
            else compute_provenance_score(candidate.provenance_status)
        )

        score = compute_g4_priority_score(
            asymmetry=a_mech,
            liquidity=l_depth,
            competition_density=c_comp,
            frequency=f_freq,
            provenance=p_prov,
            airgap_clear=True,
            solvency_clear=True,
            weights=weights,
        )
        if score < min_priority_score:
            dropped_list.append(
                DroppedMevTarget(
                    target_id=candidate.target_id,
                    gate="g4",
                    reason="BELOW_PRIORITY_FLOOR",
                    priority_score=round(score, 4),
                    detail=f"Priority score {score:.4f} below minimum floor {min_priority_score:.4f}",
                )
            )
            continue

        ranked_list.append(
            RankedMevTarget(
                candidate=candidate,
                priority_score=score,
                asymmetry=a_mech,
                liquidity=l_depth,
                competition_density=c_comp,
                frequency=f_freq,
                provenance=p_prov,
            )
        )

    ranked_list.sort(key=lambda item: (-item.priority_score, item.candidate.target_id))

    manifest: dict[str, Any] = {
        "schema": TARGETS_RANKED_SCHEMA,
        "chain_id": chain_id,
        "snapshot_block": snapshot_block,
        "airgap_registry_sha256": registry.registry_sha256,
        "candidates": [item.to_manifest_entry() for item in ranked_list],
    }
    manifest_digest = sha256_hex(canonical_bytes(manifest))
    elapsed_ms = int(round((time.monotonic() - started) * 1000.0))

    if ranked_list:
        gate_status = "passed"
        status_code = "OK"
    elif dropped_airgap_count > 0 and dropped_airgap_count == len(candidates):
        gate_status = "custody_blocked_audit_scope"
        status_code = CUSTODY_BLOCKED_AUDIT_SCOPE
    else:
        gate_status = "dropped"
        status_code = "NO_SURVIVING_CANDIDATES"

    archetype_attr = (
        ranked_list[0].candidate.archetype
        if len({item.candidate.archetype for item in ranked_list}) == 1 and ranked_list
        else "none"
    )
    telemetry = mev_telemetry_attributes(
        stage="target_select",
        gate_status=gate_status,
        status_code=status_code,
        candidates_in=len(candidates),
        candidates_out=len(ranked_list),
        archetype=archetype_attr,
        duration_ms=elapsed_ms,
        chain_id=chain_id,
        dropped_airgap_count=dropped_airgap_count,
        dropped_solvency_count=dropped_solvency_count,
        artifact_sha256=manifest_digest,
    )

    return TargetRankingResult(
        manifest=manifest,
        ranked=tuple(ranked_list),
        dropped=tuple(dropped_list),
        telemetry_attributes=telemetry,
        manifest_sha256=manifest_digest,
    )


__all__ = [
    "ARCHETYPES",
    "AirgapRegistry",
    "CUSTODY_BLOCKED_AUDIT_SCOPE",
    "ContentPolicyError",
    "DEFAULT_MAX_ACCESSIBLE_LIQUIDITY_USD",
    "DEFAULT_MAX_PROBE_GAS",
    "DEFAULT_MAX_ROUNDTRIP_TAX_BPS",
    "DEFAULT_MIN_ACCESSIBLE_LIQUIDITY_USD",
    "DEFAULT_TARGET_RANK_WEIGHTS",
    "DroppedMevTarget",
    "HONEYPOT_VETO_DROPPED",
    "MEV_STAGES",
    "MevTargetCandidate",
    "PROVENANCE_CONFIDENCE",
    "RankedMevTarget",
    "SOLVENCY_VETO_DROPPED",
    "TARGETS_RANKED_SCHEMA",
    "TargetRankWeights",
    "TargetRankingResult",
    "build_mev_span",
    "compute_asymmetry_score",
    "compute_competition_density",
    "compute_g4_priority_score",
    "compute_liquidity_depth_score",
    "compute_provenance_score",
    "hash_airgap_identifier",
    "mev_telemetry_attributes",
    "rank_mev_targets",
]
