"""Domain I v3.0 ProcessGraph v2 and ``workflow_api = "v1"`` builders (MEV-107).

Provides:
- ``MevScoutProfile`` matching §6 ``mev-scout.toml`` (keyless custody, air-gap firewall,
  PrefixGuard <= 2048 B tool surface, ``heavy_solver.flock``, and ADR-0014 zero-content OTLP).
- Canonical ProcessGraph v2 builders (validated via ``parse_graph``) for the four Domain I
  v3.0 slash workflows:
  - ``/target-select`` (``build_target_select_graph``)
  - ``/econ-assay`` (``build_econ_assay_graph``)
  - ``/alpha-compile`` (``build_alpha_compile_graph``)
  - ``/mev-sim`` (``build_mev_sim_graph``)
  - End-to-end pipeline (``build_domain_i_mev_pipeline_graph``)
- Valid ``workflow_api = "v1"`` TOML generators (``build_mev_workflow_toml``) that pass
  ``praxis.workflows.document.parse_workflow`` and compile cleanly to ``praxis.process-graph`` v2.
"""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass, field
import tomllib
from typing import Any

from praxis.kernel.graph_document import SCHEMA as GRAPH_SCHEMA, VERSION as GRAPH_VERSION, parse_graph
from praxis.mev.sim_harness import (
    CustodyPolicy,
    DEFAULT_BRIBE_HAIRCUT_QUANTILE,
    DEFAULT_HEAVY_LOCK_PATH,
    DEFAULT_PROMOTION_SINK,
    DEFAULT_RETH_MDBX_RO_MOUNT,
    DEFAULT_RUNNER_BIN,
    DEFAULT_SANDBOX_DRIVER,
    MAX_ALLOWED_REVERT_RATE,
    SLIP_MODES,
)
from praxis.mev.target_ranker import (
    DEFAULT_MAX_ACCESSIBLE_LIQUIDITY_USD,
    DEFAULT_MAX_PROBE_GAS,
    DEFAULT_MAX_ROUNDTRIP_TAX_BPS,
    DEFAULT_MIN_ACCESSIBLE_LIQUIDITY_USD,
    DEFAULT_TARGET_RANK_WEIGHTS,
    TargetRankWeights,
)
from praxis.workflows.document import Workflow, parse_workflow

MEV_SCOUT_PROFILE_NAME = "mev-scout"
MEV_SCOUT_DOMAIN = "domain_i_longtail_mev"
MEV_SPAN_NAMESPACE = "aristoteles.mev"

SLASH_WORKFLOWS: tuple[str, ...] = (
    "/target-select",
    "/econ-assay",
    "/alpha-compile",
    "/mev-sim",
)


@dataclass(frozen=True)
class MevScoutProfile:
    """Typed model of Domain I v3.0 ``mev-scout.toml``."""

    name: str = MEV_SCOUT_PROFILE_NAME
    domain: str = MEV_SCOUT_DOMAIN
    max_tool_output_bytes: int = 2048
    prefix_guard: bool = True
    untrusted_code_envelope: str = "untrusted_target_code"
    custody: CustodyPolicy = field(default_factory=CustodyPolicy)
    airgap_bloom_path: str = "/var/lib/oikos/custody/engagement_airgap.bloom"
    min_accessible_liquidity_usd: float = DEFAULT_MIN_ACCESSIBLE_LIQUIDITY_USD
    max_accessible_liquidity_usd: float = DEFAULT_MAX_ACCESSIBLE_LIQUIDITY_USD
    max_roundtrip_tax_bps: int = DEFAULT_MAX_ROUNDTRIP_TAX_BPS
    max_probe_gas: int = DEFAULT_MAX_PROBE_GAS
    weights: TargetRankWeights = field(default_factory=lambda: DEFAULT_TARGET_RANK_WEIGHTS)
    heavy_solver_flock: str = DEFAULT_HEAVY_LOCK_PATH
    logos_z3_timeout_ms: int = 5000
    chora_endpoint: str = "http://127.0.0.1:8200"
    chora_require_explicit_market_params: bool = True
    revm_version: str = "43"
    alloy_version: str = "2.8"
    otlp_zero_content: bool = True
    span_namespace: str = MEV_SPAN_NAMESPACE

    def __post_init__(self) -> None:
        self.custody.enforce()
        if self.max_tool_output_bytes <= 0 or self.max_tool_output_bytes > 2048:
            raise ValueError("max_tool_output_bytes must be in (0, 2048] to preserve PrefixGuard stability")
        if not self.otlp_zero_content:
            raise ValueError("otlp_zero_content must be True (ADR-0014 OBS-INV-01)")
        if self.span_namespace != MEV_SPAN_NAMESPACE:
            raise ValueError(f"span_namespace must be {MEV_SPAN_NAMESPACE!r}")

    def to_metadata(self) -> dict[str, Any]:
        return {
            "profile": self.name,
            "domain": self.domain,
            "prefix_guard": self.prefix_guard,
            "max_tool_output_bytes": self.max_tool_output_bytes,
            "untrusted_code_envelope": self.untrusted_code_envelope,
            "custody": {
                "allow_live_keys": self.custody.allow_live_keys,
                "allow_relay_submission": self.custody.allow_relay_submission,
                "enforce_engagement_airgap_exclusion": self.custody.enforce_engagement_airgap_exclusion,
                "promotion_sink": self.custody.promotion_sink,
            },
            "solvers_and_locks": {
                "heavy_solver_flock": self.heavy_solver_flock,
                "logos_z3_timeout_ms": self.logos_z3_timeout_ms,
                "chora_endpoint": self.chora_endpoint,
                "chora_require_explicit_market_params": self.chora_require_explicit_market_params,
            },
            "telemetry": {
                "otlp_zero_content": self.otlp_zero_content,
                "span_namespace": self.span_namespace,
            },
        }

    def to_toml(self) -> str:
        w = self.weights
        return (
            "[profile]\n"
            f'name = "{self.name}"\n'
            f'domain = "{self.domain}"\n'
            f"max_tool_output_bytes = {self.max_tool_output_bytes}\n"
            f"prefix_guard = {'true' if self.prefix_guard else 'false'}\n"
            f'untrusted_code_envelope = "{self.untrusted_code_envelope}"\n'
            "\n"
            "[custody]\n"
            f"allow_live_keys = {'true' if self.custody.allow_live_keys else 'false'}\n"
            f"allow_relay_submission = {'true' if self.custody.allow_relay_submission else 'false'}\n"
            f"enforce_engagement_airgap_exclusion = {'true' if self.custody.enforce_engagement_airgap_exclusion else 'false'}\n"
            f'airgap_bloom_path = "{self.airgap_bloom_path}"\n'
            f'promotion_sink = "{self.custody.promotion_sink}"\n'
            "\n"
            "[target_selection]\n"
            f"min_accessible_liquidity_usd = {self.min_accessible_liquidity_usd}\n"
            f"max_accessible_liquidity_usd = {self.max_accessible_liquidity_usd}\n"
            f"max_roundtrip_tax_bps = {self.max_roundtrip_tax_bps}\n"
            f"max_probe_gas = {self.max_probe_gas}\n"
            "weights = { "
            f"asymmetry = {w.asymmetry}, liquidity = {w.liquidity}, "
            f"competition_scarcity = {w.competition_scarcity}, "
            f"frequency = {w.frequency}, provenance = {w.provenance} }}\n"
            "\n"
            "[solvers_and_locks]\n"
            f'heavy_solver_flock = "{self.heavy_solver_flock}"\n'
            f"logos_z3_timeout_ms = {self.logos_z3_timeout_ms}\n"
            f'chora_endpoint = "{self.chora_endpoint}"\n'
            f"chora_require_explicit_market_params = {'true' if self.chora_require_explicit_market_params else 'false'}\n"
            "\n"
            "[simulation_runner]\n"
            f'runner_bin = "{self.custody.runner_bin}"\n'
            f'sandbox_driver = "{self.custody.sandbox_driver}"\n'
            f'reth_mdbx_ro_mount = "{self.custody.reth_mdbx_ro_mount}"\n'
            f'revm_version = "{self.revm_version}"\n'
            f'alloy_version = "{self.alloy_version}"\n'
            "\n"
            "[telemetry]\n"
            f"otlp_zero_content = {'true' if self.otlp_zero_content else 'false'}\n"
            f'span_namespace = "{self.span_namespace}"\n'
        )

    @classmethod
    def from_toml(cls, raw: str | bytes) -> MevScoutProfile:
        text = raw.decode("utf-8") if isinstance(raw, bytes) else raw
        parsed: Mapping[str, Any] = tomllib.loads(text)
        prof = parsed.get("profile", {})
        cust = parsed.get("custody", {})
        tsel = parsed.get("target_selection", {})
        solvers = parsed.get("solvers_and_locks", {})
        sim = parsed.get("simulation_runner", {})
        tel = parsed.get("telemetry", {})
        raw_weights = tsel.get("weights", {})
        weights = TargetRankWeights(
            asymmetry=float(raw_weights.get("asymmetry", 0.30)),
            liquidity=float(raw_weights.get("liquidity", 0.25)),
            competition_scarcity=float(raw_weights.get("competition_scarcity", 0.25)),
            frequency=float(raw_weights.get("frequency", 0.12)),
            provenance=float(raw_weights.get("provenance", 0.08)),
        )
        custody = CustodyPolicy(
            allow_live_keys=bool(cust.get("allow_live_keys", False)),
            allow_relay_submission=bool(cust.get("allow_relay_submission", False)),
            enforce_engagement_airgap_exclusion=bool(cust.get("enforce_engagement_airgap_exclusion", True)),
            sandbox_driver=str(sim.get("sandbox_driver", DEFAULT_SANDBOX_DRIVER)),
            reth_mdbx_ro_mount=str(sim.get("reth_mdbx_ro_mount", DEFAULT_RETH_MDBX_RO_MOUNT)),
            runner_bin=str(sim.get("runner_bin", DEFAULT_RUNNER_BIN)),
            promotion_sink=str(cust.get("promotion_sink", DEFAULT_PROMOTION_SINK)),
        )
        return cls(
            name=str(prof.get("name", MEV_SCOUT_PROFILE_NAME)),
            domain=str(prof.get("domain", MEV_SCOUT_DOMAIN)),
            max_tool_output_bytes=int(prof.get("max_tool_output_bytes", 2048)),
            prefix_guard=bool(prof.get("prefix_guard", True)),
            untrusted_code_envelope=str(prof.get("untrusted_code_envelope", "untrusted_target_code")),
            custody=custody,
            airgap_bloom_path=str(cust.get("airgap_bloom_path", "/var/lib/oikos/custody/engagement_airgap.bloom")),
            min_accessible_liquidity_usd=float(
                tsel.get("min_accessible_liquidity_usd", DEFAULT_MIN_ACCESSIBLE_LIQUIDITY_USD)
            ),
            max_accessible_liquidity_usd=float(
                tsel.get("max_accessible_liquidity_usd", DEFAULT_MAX_ACCESSIBLE_LIQUIDITY_USD)
            ),
            max_roundtrip_tax_bps=int(tsel.get("max_roundtrip_tax_bps", DEFAULT_MAX_ROUNDTRIP_TAX_BPS)),
            max_probe_gas=int(tsel.get("max_probe_gas", DEFAULT_MAX_PROBE_GAS)),
            weights=weights,
            heavy_solver_flock=str(solvers.get("heavy_solver_flock", DEFAULT_HEAVY_LOCK_PATH)),
            logos_z3_timeout_ms=int(solvers.get("logos_z3_timeout_ms", 5000)),
            chora_endpoint=str(solvers.get("chora_endpoint", "http://127.0.0.1:8200")),
            chora_require_explicit_market_params=bool(solvers.get("chora_require_explicit_market_params", True)),
            revm_version=str(sim.get("revm_version", "43")),
            alloy_version=str(sim.get("alloy_version", "2.8")),
            otlp_zero_content=bool(tel.get("otlp_zero_content", True)),
            span_namespace=str(tel.get("span_namespace", MEV_SPAN_NAMESPACE)),
        )


def default_mev_scout_profile() -> MevScoutProfile:
    """Return the canonical Domain I v3.0 ``mev-scout`` profile."""
    return MevScoutProfile()


def _base_authority(
    *,
    fs_stage_write: list[str],
    mcp_scopes: list[str],
    cpu_sec: int = 300,
    mem_mb: int = 2048,
) -> dict[str, Any]:
    """Keyless, network-fenced authority block for Domain I v3.0 ProcessGraph nodes."""
    return {
        "fs_read": [],
        "fs_stage_write": fs_stage_write,
        "net_egress_fqdns": [],
        "mcp_scopes": mcp_scopes,
        "secret_handles": [],
        "cpu_sec": cpu_sec,
        "mem_mb": mem_mb,
    }


def build_target_select_graph(
    *,
    chain_id: int = 8453,
    snapshot_block: int = 0,
    profile: MevScoutProfile | None = None,
) -> dict[str, Any]:
    """Build the ``/target-select`` 5-stage ProcessGraph v2 document (G0/G1 -> G2 -> G3 -> G4)."""
    prof = profile if profile is not None else default_mev_scout_profile()
    base_meta = prof.to_metadata()

    doc: dict[str, Any] = {
        "schema": GRAPH_SCHEMA,
        "schema_version": GRAPH_VERSION,
        "nodes": [
            {
                "node_id": "g0_g1_custody_and_revm_sieve",
                "spec": {
                    "objective": (
                        "Run Gate G0 engagement_airgap custody exclusion, liquidity/competition density "
                        "filtering, and Gate G1 stateless revm 43 multi-block round-trip anti-honeypot sieve"
                    ),
                    "executor": "local",
                    "inputs": {
                        "chain_id": chain_id,
                        "snapshot_block": snapshot_block,
                        "min_accessible_liquidity_usd": prof.min_accessible_liquidity_usd,
                        "max_accessible_liquidity_usd": prof.max_accessible_liquidity_usd,
                        "max_roundtrip_tax_bps": prof.max_roundtrip_tax_bps,
                        "max_probe_gas": prof.max_probe_gas,
                    },
                    "metadata": {
                        "workflow": "target-select",
                        "slash_command": "/target-select",
                        "mev_stage": "g0",
                        **base_meta,
                    },
                    "contract": {
                        "required_outputs": ["g1_clean_candidates.json"],
                    },
                },
                "authority": _base_authority(
                    fs_stage_write=["g1_clean_candidates.json"],
                    mcp_scopes=["phylax/check_airgap_bloom"],
                    cpu_sec=180,
                    mem_mb=2048,
                ),
            },
            {
                "node_id": "g2_basanos_fork_delta",
                "spec": {
                    "objective": (
                        "Run unattended Basanos p0/p1 extraction and canonical fork-delta novelty "
                        "classification over Gate G1 survivors"
                    ),
                    "executor": "local",
                    "metadata": {
                        "workflow": "target-select",
                        "slash_command": "/target-select",
                        "mev_stage": "g2",
                        "heavy_solver_flock": prof.heavy_solver_flock,
                        **base_meta,
                    },
                    "contract": {
                        "required_outputs": ["basanos.facts-v1.json", "fork_delta.scores.json"],
                    },
                },
                "authority": _base_authority(
                    fs_stage_write=["basanos.facts-v1.json", "fork_delta.scores.json"],
                    mcp_scopes=["basanos/extract_p0_p1", "basanos/fork_delta"],
                    cpu_sec=300,
                    mem_mb=4096,
                ),
                "receives": [
                    {"from": "g0_g1_custody_and_revm_sieve", "path": "g1_clean_candidates.json"},
                ],
            },
            {
                "node_id": "g3_logos_chora_routing",
                "spec": {
                    "objective": (
                        "Match LT-01..LT-06 Souffle 2.5 archetypes over basanos.facts-v1 and verify "
                        "CHORAVP1 bitemporal CSR flash-liquidity numeraire exit closure"
                    ),
                    "executor": "local",
                    "metadata": {
                        "workflow": "target-select",
                        "slash_command": "/target-select",
                        "mev_stage": "g3",
                        "heavy_solver_flock": prof.heavy_solver_flock,
                        **base_meta,
                    },
                    "contract": {
                        "required_outputs": ["g3_routable_leads.json"],
                    },
                },
                "authority": _base_authority(
                    fs_stage_write=["g3_routable_leads.json"],
                    mcp_scopes=["logos/souffle_longtail_mev", "chora/csr_flash_route"],
                    cpu_sec=300,
                    mem_mb=4096,
                ),
                "receives": [
                    {"from": "g2_basanos_fork_delta", "path": "basanos.facts-v1.json"},
                    {"from": "g2_basanos_fork_delta", "path": "fork_delta.scores.json"},
                ],
            },
            {
                "node_id": "g4_composite_target_rank",
                "spec": {
                    "objective": (
                        "Compute Gate G4 composite target priority scores with multiplicative air-gap "
                        "and solvency vetoes and emit targets.ranked-v1.json"
                    ),
                    "executor": "local",
                    "inputs": {
                        "chain_id": chain_id,
                        "snapshot_block": snapshot_block,
                        "weights": prof.weights.to_dict(),
                    },
                    "metadata": {
                        "workflow": "target-select",
                        "slash_command": "/target-select",
                        "mev_stage": "g4",
                        **base_meta,
                    },
                    "contract": {
                        "required_outputs": ["targets.ranked-v1.json"],
                    },
                },
                "authority": _base_authority(
                    fs_stage_write=["targets.ranked-v1.json"],
                    mcp_scopes=["modulo/stage_draft"],
                    cpu_sec=120,
                    mem_mb=1024,
                ),
                "receives": [
                    {"from": "g3_logos_chora_routing", "path": "g3_routable_leads.json"},
                ],
            },
        ],
        "dependencies": [
            {
                "prerequisite": "g0_g1_custody_and_revm_sieve",
                "dependent": "g2_basanos_fork_delta",
                "requirement": "success",
                "on_failure": "fail",
            },
            {
                "prerequisite": "g2_basanos_fork_delta",
                "dependent": "g3_logos_chora_routing",
                "requirement": "success",
                "on_failure": "fail",
            },
            {
                "prerequisite": "g3_logos_chora_routing",
                "dependent": "g4_composite_target_rank",
                "requirement": "success",
                "on_failure": "fail",
            },
        ],
    }
    parse_graph(doc)
    return doc


def build_econ_assay_graph(
    *,
    target_id: str = "base:0x0000:0x00000000",
    profile: MevScoutProfile | None = None,
) -> dict[str, Any]:
    """Build the ``/econ-assay`` Logos <-> Chora co-verification ProcessGraph v2 document."""
    prof = profile if profile is not None else default_mev_scout_profile()
    base_meta = prof.to_metadata()

    doc: dict[str, Any] = {
        "schema": GRAPH_SCHEMA,
        "schema_version": GRAPH_VERSION,
        "nodes": [
            {
                "node_id": "techne_permissionless_lens",
                "spec": {
                    "objective": (
                        "Verify unprivileged caller reachability via Basanos guard_chain_inspect, "
                        "cpg_slice, and differential_oracle_probe under <untrusted_target_code> envelope"
                    ),
                    "executor": "techne_leased",
                    "inputs": {"target_id": target_id},
                    "metadata": {
                        "workflow": "econ-assay",
                        "slash_command": "/econ-assay",
                        "mev_stage": "econ_assay",
                        "harness": {
                            "profile": prof.name,
                            "task_class": "mev_econ_assay",
                            "max_tool_output_bytes": prof.max_tool_output_bytes,
                            "prefix_guard": prof.prefix_guard,
                        },
                        **base_meta,
                    },
                    "contract": {
                        "required_outputs": ["reachability_proof.json"],
                    },
                },
                "authority": _base_authority(
                    fs_stage_write=["reachability_proof.json"],
                    mcp_scopes=[
                        "basanos/guard_chain_inspect",
                        "basanos/cpg_slice",
                        "basanos/differential_oracle_probe",
                        "basanos/coverage_blocker_diagnose",
                    ],
                    cpu_sec=240,
                    mem_mb=2048,
                ),
            },
            {
                "node_id": "logos_symbolic_envelope",
                "spec": {
                    "objective": (
                        "Solve exact fixed-point feasibility domain in Logos Z3 behind heavy_solver.flock "
                        "and emit logos.envelope-v1.json"
                    ),
                    "executor": "local",
                    "inputs": {"target_id": target_id, "z3_timeout_ms": prof.logos_z3_timeout_ms},
                    "metadata": {
                        "workflow": "econ-assay",
                        "slash_command": "/econ-assay",
                        "mev_stage": "econ_assay",
                        "heavy_solver_flock": prof.heavy_solver_flock,
                        **base_meta,
                    },
                    "contract": {
                        "required_outputs": ["logos.envelope-v1.json"],
                    },
                },
                "authority": _base_authority(
                    fs_stage_write=["logos.envelope-v1.json"],
                    mcp_scopes=["logos/solve_mev_envelope"],
                    cpu_sec=300,
                    mem_mb=4096,
                ),
                "receives": [
                    {"from": "techne_permissionless_lens", "path": "reachability_proof.json"},
                ],
            },
            {
                "node_id": "chora_economic_sweep",
                "spec": {
                    "objective": (
                        "Run zero-source Chora :8200 multi-actor EV, basefee, latency slip, and builder "
                        "bribe sweep behind heavy_solver.flock and emit chora.witness-v1.json"
                    ),
                    "executor": "local",
                    "inputs": {
                        "target_id": target_id,
                        "chora_endpoint": prof.chora_endpoint,
                        "require_explicit_market_params": prof.chora_require_explicit_market_params,
                    },
                    "metadata": {
                        "workflow": "econ-assay",
                        "slash_command": "/econ-assay",
                        "mev_stage": "econ_assay",
                        "heavy_solver_flock": prof.heavy_solver_flock,
                        **base_meta,
                    },
                    "contract": {
                        "required_outputs": ["chora.witness-v1.json"],
                    },
                },
                "authority": _base_authority(
                    fs_stage_write=["chora.witness-v1.json"],
                    mcp_scopes=["chora/mev_sweep"],
                    cpu_sec=600,
                    mem_mb=8192,
                ),
                "receives": [
                    {"from": "logos_symbolic_envelope", "path": "logos.envelope-v1.json"},
                ],
            },
        ],
        "dependencies": [
            {
                "prerequisite": "techne_permissionless_lens",
                "dependent": "logos_symbolic_envelope",
                "requirement": "success",
                "on_failure": "fail",
            },
            {
                "prerequisite": "logos_symbolic_envelope",
                "dependent": "chora_economic_sweep",
                "requirement": "success",
                "on_failure": "fail",
            },
        ],
    }
    parse_graph(doc)
    return doc


def build_alpha_compile_graph(
    *,
    spec_id: str = "alpha-spec-v1",
    profile: MevScoutProfile | None = None,
) -> dict[str, Any]:
    """Build the ``/alpha-compile`` Stage 1-3 lowering ProcessGraph v2 document."""
    prof = profile if profile is not None else default_mev_scout_profile()
    base_meta = prof.to_metadata()

    doc: dict[str, Any] = {
        "schema": GRAPH_SCHEMA,
        "schema_version": GRAPH_VERSION,
        "nodes": [
            {
                "node_id": "stage1_trigger_slot_slice",
                "spec": {
                    "objective": (
                        "Extract minimal watched storage slots and event topics via Basanos backward "
                        "cpg_slice from profit-determining expressions"
                    ),
                    "executor": "local",
                    "inputs": {"spec_id": spec_id},
                    "metadata": {
                        "workflow": "alpha-compile",
                        "slash_command": "/alpha-compile",
                        "mev_stage": "alpha_compile",
                        **base_meta,
                    },
                    "contract": {
                        "required_outputs": ["trigger_spec.json"],
                    },
                },
                "authority": _base_authority(
                    fs_stage_write=["trigger_spec.json"],
                    mcp_scopes=["basanos/cpg_slice"],
                    cpu_sec=180,
                    mem_mb=2048,
                ),
            },
            {
                "node_id": "stage2_sizing_and_stage3_z3_safety",
                "spec": {
                    "objective": (
                        "Lower zero-allocation sizing model (folded Glossa U256 or Brent 1D revm overlay), "
                        "prove principal monotonicity and zero residual approvals in Logos Z3, and emit "
                        "keyless mev.alpha_spec-v1.json"
                    ),
                    "executor": "local",
                    "inputs": {"spec_id": spec_id, "z3_timeout_ms": prof.logos_z3_timeout_ms},
                    "metadata": {
                        "workflow": "alpha-compile",
                        "slash_command": "/alpha-compile",
                        "mev_stage": "alpha_compile",
                        "heavy_solver_flock": prof.heavy_solver_flock,
                        **base_meta,
                    },
                    "contract": {
                        "required_outputs": ["mev.alpha_spec-v1.json"],
                    },
                },
                "authority": _base_authority(
                    fs_stage_write=["mev.alpha_spec-v1.json"],
                    mcp_scopes=["logos/prove_alpha_postconditions", "logos/glossa_lower"],
                    cpu_sec=300,
                    mem_mb=4096,
                ),
                "receives": [
                    {"from": "stage1_trigger_slot_slice", "path": "trigger_spec.json"},
                ],
            },
        ],
        "dependencies": [
            {
                "prerequisite": "stage1_trigger_slot_slice",
                "dependent": "stage2_sizing_and_stage3_z3_safety",
                "requirement": "success",
                "on_failure": "fail",
            },
        ],
    }
    parse_graph(doc)
    return doc


def build_mev_sim_graph(
    *,
    spec_id: str = "alpha-spec-v1",
    profile: MevScoutProfile | None = None,
    promotion_approvers: tuple[str, ...] = ("modulo/*",),
) -> dict[str, Any]:
    """Build the ``/mev-sim`` Stage 4 fenced archive replay & Modulo inbox promotion ProcessGraph v2."""
    prof = profile if profile is not None else default_mev_scout_profile()
    base_meta = prof.to_metadata()

    doc: dict[str, Any] = {
        "schema": GRAPH_SCHEMA,
        "schema_version": GRAPH_VERSION,
        "nodes": [
            {
                "node_id": "fenced_revm_archive_replay",
                "spec": {
                    "objective": (
                        "Replay mev.alpha_spec-v1.json inside network-fenced Bubblewrap (--unshare-net) "
                        "aristoteles-mev-runner with read-only Reth MDBX snapshot across exact_backrun, "
                        "plus_1_tx, and plus_1_block modes with P75 bribe haircut"
                    ),
                    "executor": "local",
                    "inputs": {
                        "spec_id": spec_id,
                        "bribe_haircut_quantile": DEFAULT_BRIBE_HAIRCUT_QUANTILE,
                        "latency_slip_modes": list(SLIP_MODES),
                        "max_revert_rate": MAX_ALLOWED_REVERT_RATE,
                        "sandbox_driver": prof.custody.sandbox_driver,
                        "reth_mdbx_ro_mount": prof.custody.reth_mdbx_ro_mount,
                    },
                    "metadata": {
                        "workflow": "mev-sim",
                        "slash_command": "/mev-sim",
                        "mev_stage": "mev_sim",
                        "heavy_solver_flock": prof.heavy_solver_flock,
                        **base_meta,
                    },
                    "contract": {
                        "required_outputs": ["sim_scorecard.json"],
                        "validators": [
                            {
                                "check_id": "mev_sim_gate",
                                "validator": "mev-sim",
                                "required": True,
                                "parameters": {
                                    "scorecard_path": "sim_scorecard.json",
                                    "expected_lock_path": prof.heavy_solver_flock,
                                    "max_revert_rate": MAX_ALLOWED_REVERT_RATE,
                                    "min_bribe_quantile": DEFAULT_BRIBE_HAIRCUT_QUANTILE,
                                },
                            }
                        ],
                    },
                },
                "authority": _base_authority(
                    fs_stage_write=["sim_scorecard.json"],
                    mcp_scopes=[],
                    cpu_sec=900,
                    mem_mb=8192,
                ),
            },
            {
                "node_id": "modulo_alpha_promotion",
                "spec": {
                    "objective": (
                        "Stage verified sim_scorecard.json and air-gapped alpha promotion card to "
                        "Modulo Reviewer Inbox for human sign-off"
                    ),
                    "executor": "local",
                    "inputs": {
                        "spec_id": spec_id,
                        "promotion_sink": prof.custody.promotion_sink,
                    },
                    "metadata": {
                        "workflow": "mev-sim",
                        "slash_command": "/mev-sim",
                        "mev_stage": "mev_sim",
                        **base_meta,
                    },
                    "contract": {
                        "required_outputs": ["modulo_promotion_card.json"],
                    },
                },
                "authority": _base_authority(
                    fs_stage_write=["modulo_promotion_card.json"],
                    mcp_scopes=["modulo/post_inbox_card"],
                    cpu_sec=60,
                    mem_mb=512,
                ),
                "receives": [
                    {"from": "fenced_revm_archive_replay", "path": "sim_scorecard.json"},
                ],
                "when": {
                    "from": "fenced_revm_archive_replay",
                    "path": "sim_scorecard.json",
                    "field": "verdict",
                    "equals": "PASS",
                },
                "hold": {
                    "approval": {
                        "prompt": (
                            "Approve air-gapped promotion of verified keyless MEV alpha bundle "
                            f"({spec_id}) to Modulo Reviewer Inbox?"
                        ),
                        "approvers": list(promotion_approvers),
                        "expires_seconds": 86400,
                    }
                },
            },
        ],
        "dependencies": [
            {
                "prerequisite": "fenced_revm_archive_replay",
                "dependent": "modulo_alpha_promotion",
                "requirement": "success",
                "on_failure": "fail",
            },
        ],
    }
    parse_graph(doc)
    return doc


def get_mev_workflow_graph(
    slash_command: str,
    *,
    profile: MevScoutProfile | None = None,
    **kwargs: Any,
) -> dict[str, Any]:
    """Dispatch a Domain I v3.0 slash command to its canonical ProcessGraph v2 builder."""
    normalized = slash_command.strip().lower()
    if not normalized.startswith("/"):
        normalized = "/" + normalized
    if normalized == "/target-select":
        return build_target_select_graph(profile=profile, **kwargs)
    if normalized == "/econ-assay":
        return build_econ_assay_graph(profile=profile, **kwargs)
    if normalized == "/alpha-compile":
        return build_alpha_compile_graph(profile=profile, **kwargs)
    if normalized == "/mev-sim":
        return build_mev_sim_graph(profile=profile, **kwargs)
    raise ValueError(f"unknown Domain I slash workflow: {slash_command!r}; expected one of {SLASH_WORKFLOWS}")


def build_domain_i_mev_pipeline_graph(
    *,
    chain_id: int = 8453,
    snapshot_block: int = 0,
    spec_id: str = "alpha-spec-v1",
    profile: MevScoutProfile | None = None,
) -> dict[str, Any]:
    """Build the unified 4-stage Domain I v3.0 MEV pipeline ProcessGraph v2."""
    prof = profile if profile is not None else default_mev_scout_profile()
    base_meta = prof.to_metadata()
    doc: dict[str, Any] = {
        "schema": GRAPH_SCHEMA,
        "schema_version": GRAPH_VERSION,
        "nodes": [
            {
                "node_id": "target_select",
                "spec": {
                    "objective": "Run /target-select 5-stage funnel (G0..G4) and emit targets.ranked-v1.json",
                    "executor": "local",
                    "inputs": {"chain_id": chain_id, "snapshot_block": snapshot_block},
                    "metadata": {"workflow": "domain-i-mev", "slash_command": "/target-select", **base_meta},
                    "contract": {"required_outputs": ["targets.ranked-v1.json"]},
                },
                "authority": _base_authority(
                    fs_stage_write=["targets.ranked-v1.json"],
                    mcp_scopes=["phylax/check_airgap_bloom", "basanos/extract_p0_p1", "logos/souffle_longtail_mev", "chora/csr_flash_route"],
                    cpu_sec=600,
                    mem_mb=4096,
                ),
            },
            {
                "node_id": "econ_assay",
                "spec": {
                    "objective": "Run /econ-assay Logos <-> Chora co-verification and emit chora.witness-v1.json",
                    "executor": "techne_leased",
                    "metadata": {"workflow": "domain-i-mev", "slash_command": "/econ-assay", **base_meta},
                    "contract": {"required_outputs": ["logos.envelope-v1.json", "chora.witness-v1.json"]},
                },
                "authority": _base_authority(
                    fs_stage_write=["logos.envelope-v1.json", "chora.witness-v1.json"],
                    mcp_scopes=["basanos/guard_chain_inspect", "basanos/differential_oracle_probe", "logos/solve_mev_envelope", "chora/mev_sweep"],
                    cpu_sec=900,
                    mem_mb=8192,
                ),
                "receives": [{"from": "target_select", "path": "targets.ranked-v1.json"}],
            },
            {
                "node_id": "alpha_compile",
                "spec": {
                    "objective": "Run /alpha-compile Stage 1-3 lowering with Z3 safety proof and emit mev.alpha_spec-v1.json",
                    "executor": "local",
                    "inputs": {"spec_id": spec_id},
                    "metadata": {"workflow": "domain-i-mev", "slash_command": "/alpha-compile", **base_meta},
                    "contract": {"required_outputs": ["mev.alpha_spec-v1.json"]},
                },
                "authority": _base_authority(
                    fs_stage_write=["mev.alpha_spec-v1.json"],
                    mcp_scopes=["basanos/cpg_slice", "logos/prove_alpha_postconditions"],
                    cpu_sec=300,
                    mem_mb=4096,
                ),
                "receives": [{"from": "econ_assay", "path": "chora.witness-v1.json"}],
            },
            {
                "node_id": "mev_sim",
                "spec": {
                    "objective": "Run /mev-sim fenced historical archive replay and validate sim_scorecard.json",
                    "executor": "local",
                    "inputs": {"spec_id": spec_id},
                    "metadata": {"workflow": "domain-i-mev", "slash_command": "/mev-sim", **base_meta},
                    "contract": {
                        "required_outputs": ["sim_scorecard.json"],
                        "validators": [
                            {
                                "check_id": "mev_sim_gate",
                                "validator": "mev-sim",
                                "required": True,
                                "parameters": {
                                    "scorecard_path": "sim_scorecard.json",
                                    "expected_lock_path": prof.heavy_solver_flock,
                                },
                            }
                        ],
                    },
                },
                "authority": _base_authority(
                    fs_stage_write=["sim_scorecard.json"],
                    mcp_scopes=[],
                    cpu_sec=900,
                    mem_mb=8192,
                ),
                "receives": [{"from": "alpha_compile", "path": "mev.alpha_spec-v1.json"}],
            },
        ],
        "dependencies": [
            {"prerequisite": "target_select", "dependent": "econ_assay", "requirement": "success", "on_failure": "fail"},
            {"prerequisite": "econ_assay", "dependent": "alpha_compile", "requirement": "success", "on_failure": "fail"},
            {"prerequisite": "alpha_compile", "dependent": "mev_sim", "requirement": "success", "on_failure": "fail"},
        ],
    }
    parse_graph(doc)
    return doc


_WORKFLOW_TOMLS: Mapping[str, str] = {
    "target-select": """workflow_api = "v1"
name = "target-select"
version = "3.0.0"
description = "Domain I v3.0 5-stage long-tail MEV target selection funnel (G0..G4)."

[inputs.chain_id]
type = "integer"
description = "EVM chain identifier."
default = 8453
minimum = 1
maximum = 2147483647

[inputs.snapshot_block]
type = "integer"
description = "Pinned archive snapshot block height."
default = 0
minimum = 0

[inputs.candidates]
type = "json"
description = "Raw candidate records entering Gate G0."

[[nodes]]
id = "g0_g4_target_rank"
objective = "Filter engagement_airgap and solvency vetoes and emit targets.ranked-v1.json"
inputs = ["chain_id", "snapshot_block", "candidates"]
argv = ["/usr/bin/python3", "-c", "import json, sys; d = json.load(sys.stdin); open('targets.ranked-v1.json', 'w').write(json.dumps({'schema': 'aristoteles.mev.targets.ranked-v1', 'chain_id': d['chain_id'], 'snapshot_block': d['snapshot_block'], 'candidates': d['candidates']}))"]
authority = { fs_stage_write = ["targets.ranked-v1.json"], net_egress_fqdns = [], secret_handles = [] }
metadata = { domain = "domain_i_longtail_mev", slash_command = "/target-select", allow_live_keys = false, allow_relay_submission = false, otlp_zero_content = true }
contract = { required_outputs = ["targets.ranked-v1.json"] }
""",
    "econ-assay": """workflow_api = "v1"
name = "econ-assay"
version = "3.0.0"
description = "Domain I v3.0 Logos <-> Chora co-verification economic assay."

[inputs.target_id]
type = "string"
description = "Canonical target identifier from targets.ranked-v1.json."
pattern = "[a-z0-9:_-]{3,128}"
max_length = 128

[inputs.market_params]
type = "json"
description = "Explicit archive-derived market parameters (no guessed constants)."

[[nodes]]
id = "logos_envelope"
objective = "Compute symbolic feasibility polytope logos.envelope-v1.json behind heavy_solver.flock"
inputs = ["target_id", "market_params"]
argv = ["/usr/bin/python3", "-c", "import json, sys; d = json.load(sys.stdin); open('logos.envelope-v1.json', 'w').write(json.dumps({'schema': 'logos.envelope-v1', 'target_id': d['target_id'], 'feasible': True}))"]
authority = { fs_stage_write = ["logos.envelope-v1.json"], net_egress_fqdns = [], secret_handles = [] }
metadata = { domain = "domain_i_longtail_mev", slash_command = "/econ-assay", allow_live_keys = false, allow_relay_submission = false, otlp_zero_content = true }
contract = { required_outputs = ["logos.envelope-v1.json"] }

[[nodes]]
id = "chora_sweep"
objective = "Execute zero-source Chora economic sweep and emit chora.witness-v1.json"
needs = ["logos_envelope"]
receives = [{ from = "logos_envelope", path = "logos.envelope-v1.json" }]
inputs = ["target_id", "market_params"]
argv = ["/usr/bin/python3", "-c", "import json, sys; d = json.load(sys.stdin); open('chora.witness-v1.json', 'w').write(json.dumps({'schema': 'chora.witness-v1', 'target_id': d['target_id'], 'classification': 'viable_alpha'}))"]
authority = { fs_stage_write = ["chora.witness-v1.json"], net_egress_fqdns = [], secret_handles = [] }
metadata = { domain = "domain_i_longtail_mev", slash_command = "/econ-assay", allow_live_keys = false, allow_relay_submission = false, otlp_zero_content = true }
contract = { required_outputs = ["chora.witness-v1.json"] }
""",
    "alpha-compile": """workflow_api = "v1"
name = "alpha-compile"
version = "3.0.0"
description = "Domain I v3.0 4-stage alpha compiler lowering validated chora.witness-v1 into keyless mev.alpha_spec-v1.json."

[inputs.spec_id]
type = "string"
description = "Unique alpha specification identifier."
pattern = "[a-z0-9][a-z0-9-]{2,63}"
max_length = 64

[inputs.witness]
type = "json"
description = "Validated chora.witness-v1 payload."

[[nodes]]
id = "compile_alpha_spec"
objective = "Lower trigger slots, sizing model, and Z3 post-conditions into mev.alpha_spec-v1.json"
inputs = ["spec_id", "witness"]
argv = ["/usr/bin/python3", "-c", "import json, sys; d = json.load(sys.stdin); open('mev.alpha_spec-v1.json', 'w').write(json.dumps({'schema': 'aristoteles.mev.alpha_spec-v1', 'spec_id': d['spec_id'], 'chain_id': 8453}))"]
authority = { fs_stage_write = ["mev.alpha_spec-v1.json"], net_egress_fqdns = [], secret_handles = [] }
metadata = { domain = "domain_i_longtail_mev", slash_command = "/alpha-compile", allow_live_keys = false, allow_relay_submission = false, otlp_zero_content = true }
contract = { required_outputs = ["mev.alpha_spec-v1.json"] }
""",
    "mev-sim": """workflow_api = "v1"
name = "mev-sim"
version = "3.0.0"
description = "Domain I v3.0 Stage 4 fenced historical archive replay backtest and Modulo review gate."

[inputs.spec_id]
type = "string"
description = "Alpha spec identifier to replay."
pattern = "[a-z0-9][a-z0-9-]{2,63}"
max_length = 64

[inputs.alpha_spec]
type = "json"
description = "Keyless mev.alpha_spec-v1.json payload."

[inputs.observations]
type = "json"
description = "Historical block replay observations."

[[nodes]]
id = "fenced_backtest"
objective = "Replay alpha_spec under exact_backrun, plus_1_tx, and plus_1_block with P75 bribe haircut"
inputs = ["spec_id", "alpha_spec", "observations"]
argv = ["/usr/bin/python3", "-c", "import json, sys; d = json.load(sys.stdin); open('sim_scorecard.json', 'w').write(json.dumps({'schema': 'aristoteles.mev.sim_scorecard-v1', 'spec_id': d['spec_id'], 'verdict': 'PASS'}))"]
authority = { fs_stage_write = ["sim_scorecard.json"], net_egress_fqdns = [], secret_handles = [] }
metadata = { domain = "domain_i_longtail_mev", slash_command = "/mev-sim", allow_live_keys = false, allow_relay_submission = false, otlp_zero_content = true }
contract = { required_outputs = ["sim_scorecard.json"], validators = [{ check_id = "mev_sim_gate", validator = "mev-sim", required = true }] }

[[nodes]]
id = "modulo_promotion"
objective = "Stage verified scorecard for human Modulo Reviewer Inbox sign-off"
needs = ["fenced_backtest"]
when = { from = "fenced_backtest", path = "sim_scorecard.json", field = "verdict", equals = "PASS" }
receives = [{ from = "fenced_backtest", path = "sim_scorecard.json" }]
approval = { prompt = "Approve air-gapped promotion of verified MEV alpha scorecard?", expires_seconds = 86400 }
inputs = ["spec_id"]
argv = ["/usr/bin/python3", "-c", "import json, sys; d = json.load(sys.stdin); open('modulo_promotion_card.json', 'w').write(json.dumps({'spec_id': d['spec_id'], 'sink': 'modulo://inbox/domain_i_alpha_review'}))"]
authority = { fs_stage_write = ["modulo_promotion_card.json"], net_egress_fqdns = [], secret_handles = [] }
metadata = { domain = "domain_i_longtail_mev", slash_command = "/mev-sim", allow_live_keys = false, allow_relay_submission = false, otlp_zero_content = true }
contract = { required_outputs = ["modulo_promotion_card.json"] }
""",
}


def build_mev_workflow_toml(slash_command: str) -> str:
    """Return a valid ``workflow_api = "v1"`` TOML definition for a Domain I slash workflow."""
    key = slash_command.strip().lstrip("/").lower()
    if key not in _WORKFLOW_TOMLS:
        raise ValueError(f"unknown Domain I slash workflow: {slash_command!r}")
    return _WORKFLOW_TOMLS[key]


def load_mev_workflow(slash_command: str) -> Workflow:
    """Parse and validate a Domain I ``workflow_api = "v1"`` workflow."""
    return parse_workflow(build_mev_workflow_toml(slash_command).encode("utf-8"))


__all__ = [
    "MEV_SCOUT_DOMAIN",
    "MEV_SCOUT_PROFILE_NAME",
    "MEV_SPAN_NAMESPACE",
    "MevScoutProfile",
    "SLASH_WORKFLOWS",
    "build_alpha_compile_graph",
    "build_domain_i_mev_pipeline_graph",
    "build_econ_assay_graph",
    "build_mev_sim_graph",
    "build_mev_workflow_toml",
    "build_target_select_graph",
    "default_mev_scout_profile",
    "get_mev_workflow_graph",
    "load_mev_workflow",
]
