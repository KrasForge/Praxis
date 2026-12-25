"""Domain IV (Hardware/EDA, ADR-0018) and Domains V & VI (Oikos Ops & Modulo Life OS, ADR-0019) workflows.

Provides:
- ``HardwareEdaProfile`` matching ADR-0018 §7 ``hardware-eda.toml``.
- ``SovereignOpsLifeProfile`` matching ADR-0019 §5 ``sovereign-ops-life.toml``.
- Canonical ProcessGraph v2 builders (validated via ``parse_graph``) for all 19 slash workflows:
  - Domain IV (9 hardware workflows with 3-tier escalation gates & Modulo Inbox pause nodes):
    ``/spec-hardware``, ``/rtl-synth``, ``/formal-rtl``, ``/hw-cosim``, ``/phys-place-route``,
    ``/physics-sweep``, ``/pcb-check``, ``/silicon-audit``, ``/fpga-bitstream``.
  - Domain V (5 Oikos Ops workflows with Ed25519 Modulo Inbox decision unblocking):
    ``/infra-plan``, ``/custody-verify``, ``/trajectory-audit``, ``/backup-drill``, ``/ops-triage``.
  - Domain VI (5 Modulo Life OS workflows with Ed25519 Modulo Inbox decision unblocking):
    ``/inbox-triage``, ``/plan-cycle``, ``/distill-session``, ``/vault-review``, ``/enclave-purge``.
- Valid ``workflow_api = "v1"`` TOML generators and loaders matching
  ``examples/workflows/hardware/`` and ``examples/workflows/ops_life/``.
- Ed25519 Modulo Reviewer Inbox decision envelope signing & verification helpers
  (``sign_modulo_inbox_decision``, ``verify_modulo_inbox_decision``) compatible with
  ``praxis.host.decisions``.
"""

from __future__ import annotations

import base64
from collections.abc import Mapping
from dataclasses import dataclass
import json
import tomllib
from typing import Any

from praxis._shared import sha256_hex
from praxis.host.decisions import (
    DecisionSigner,
    FIELDS as DECISION_FIELDS,
    FORMAT as DECISION_FORMAT,
    Signed,
    authenticate as authenticate_decision,
)
from praxis.kernel import ed25519
from praxis.kernel.graph_document import SCHEMA as GRAPH_SCHEMA, VERSION as GRAPH_VERSION, parse_graph
from praxis.validators.morphe import DEFAULT_HEAVY_LOCK_PATH, MORPHE_SIGNOFF
from praxis.validators.oikos_ops import OIKOS_OPS
from praxis.workflows.document import Workflow, parse_workflow

HARDWARE_EDA_PROFILE_NAME = "hardware-eda"
HARDWARE_EDA_DOMAIN = "domain_iv_hardware_eda"
MORPHE_SPAN_NAMESPACE = "aristoteles.morphe"

SOVEREIGN_OPS_LIFE_PROFILE_NAME = "sovereign-ops-life"
OIKOS_OPS_DOMAIN = "domain_v_oikos_ops"
MODULO_LIFE_DOMAIN = "domain_vi_modulo_life_os"
OIKOS_SPAN_NAMESPACE = "aristoteles.oikos"

DOMAIN_IV_SLASH_WORKFLOWS: tuple[str, ...] = (
    "/spec-hardware",
    "/rtl-synth",
    "/formal-rtl",
    "/hw-cosim",
    "/phys-place-route",
    "/physics-sweep",
    "/pcb-check",
    "/silicon-audit",
    "/fpga-bitstream",
)

DOMAIN_V_SLASH_WORKFLOWS: tuple[str, ...] = (
    "/infra-plan",
    "/custody-verify",
    "/trajectory-audit",
    "/backup-drill",
    "/ops-triage",
)

DOMAIN_VI_SLASH_WORKFLOWS: tuple[str, ...] = (
    "/inbox-triage",
    "/plan-cycle",
    "/distill-session",
    "/vault-review",
    "/enclave-purge",
)

ALL_DOMAINS_IV_VI_WORKFLOWS: tuple[str, ...] = (
    *DOMAIN_IV_SLASH_WORKFLOWS,
    *DOMAIN_V_SLASH_WORKFLOWS,
    *DOMAIN_VI_SLASH_WORKFLOWS,
)

HARDWARE_TIER_LABELS: Mapping[int, str] = {
    1: "tier_1_cycle_reproducer_rtl_patch",
    2: "tier_2_hardware_change_capsule",
    3: "tier_3_signoff_tapeout_release_gate",
}


@dataclass(frozen=True)
class HardwareEdaProfile:
    """Typed model of ADR-0018 §7 ``hardware-eda.toml``."""

    name: str = HARDWARE_EDA_PROFILE_NAME
    domain: str = HARDWARE_EDA_DOMAIN
    max_tool_output_bytes: int = 2048
    prefix_guard: bool = True
    untrusted_code_envelope: str = "untrusted_ip_rtl"
    pdk_nda_airgap: bool = False
    block_outbound_network_in_cells: bool = True
    datasheet_kb: str = "noesis://d008_datasheets_pdk"
    promotion_sink: str = "modulo://inbox/domain_iv_signoff"
    hdl_frontend: str = "slang_yosys"
    simulator: str = "verilator_5"
    formal_runner: str = "symbiyosys_bitwuzla_z3"
    asic_flow: str = "openroad_klayout_netgen"
    pcb_flow: str = "kicad_cli_9"
    heavy_solver_flock: str = DEFAULT_HEAVY_LOCK_PATH
    chora_endpoint: str = "http://127.0.0.1:8200"
    chora_require_explicit_physics_params: bool = True
    max_parallel_eda_worktrees: int = 4
    otlp_zero_content: bool = True
    span_namespace: str = MORPHE_SPAN_NAMESPACE

    def __post_init__(self) -> None:
        if self.max_tool_output_bytes <= 0 or self.max_tool_output_bytes > 2048:
            raise ValueError("max_tool_output_bytes must be in (0, 2048]")
        if not self.otlp_zero_content:
            raise ValueError("otlp_zero_content must be True (ADR-0014 OBS-INV-01)")
        if self.pdk_nda_airgap and not self.block_outbound_network_in_cells:
            raise ValueError("SAB-HW-06: pdk_nda_airgap requires block_outbound_network_in_cells = True")
        if self.max_parallel_eda_worktrees < 1 or self.max_parallel_eda_worktrees > 16:
            raise ValueError("max_parallel_eda_worktrees must be in [1, 16]")
        if not self.chora_require_explicit_physics_params:
            raise ValueError("SAB-HW-05: chora_require_explicit_physics_params must be True")

    @property
    def custody_mode(self) -> str:
        return "pdk_nda_airgap" if self.pdk_nda_airgap else "open_pdk_local"

    @property
    def tlp_level(self) -> str:
        return "TLP:RED" if self.pdk_nda_airgap else "TLP:AMBER"

    def to_metadata(self) -> dict[str, Any]:
        return {
            "profile": self.name,
            "domain": self.domain,
            "prefix_guard": self.prefix_guard,
            "max_tool_output_bytes": self.max_tool_output_bytes,
            "untrusted_code_envelope": self.untrusted_code_envelope,
            "custody": {
                "pdk_nda_airgap": self.pdk_nda_airgap,
                "custody_mode": self.custody_mode,
                "tlp_level": self.tlp_level,
                "block_outbound_network_in_cells": self.block_outbound_network_in_cells,
                "datasheet_kb": self.datasheet_kb,
                "promotion_sink": self.promotion_sink,
            },
            "solvers_and_locks": {
                "heavy_solver_flock": self.heavy_solver_flock,
                "chora_endpoint": self.chora_endpoint,
                "chora_require_explicit_physics_params": self.chora_require_explicit_physics_params,
                "max_parallel_eda_worktrees": self.max_parallel_eda_worktrees,
            },
            "telemetry": {
                "otlp_zero_content": self.otlp_zero_content,
                "span_namespace": self.span_namespace,
            },
        }

    def to_toml(self) -> str:
        return (
            "[profile]\n"
            f'name = "{self.name}"\n'
            f'domain = "{self.domain}"\n'
            f"max_tool_output_bytes = {self.max_tool_output_bytes}\n"
            f"prefix_guard = {'true' if self.prefix_guard else 'false'}\n"
            f'untrusted_code_envelope = "{self.untrusted_code_envelope}"\n'
            "\n"
            "[custody]\n"
            f"pdk_nda_airgap = {'true' if self.pdk_nda_airgap else 'false'}\n"
            f"block_outbound_network_in_cells = {'true' if self.block_outbound_network_in_cells else 'false'}\n"
            f'datasheet_kb = "{self.datasheet_kb}"\n'
            f'promotion_sink = "{self.promotion_sink}"\n'
            "\n"
            "[toolchains]\n"
            f'hdl_frontend = "{self.hdl_frontend}"\n'
            f'simulator = "{self.simulator}"\n'
            f'formal_runner = "{self.formal_runner}"\n'
            f'asic_flow = "{self.asic_flow}"\n'
            f'pcb_flow = "{self.pcb_flow}"\n'
            "\n"
            "[solvers_and_locks]\n"
            f'heavy_solver_flock = "{self.heavy_solver_flock}"\n'
            f'chora_endpoint = "{self.chora_endpoint}"\n'
            f"chora_require_explicit_physics_params = {'true' if self.chora_require_explicit_physics_params else 'false'}\n"
            f"max_parallel_eda_worktrees = {self.max_parallel_eda_worktrees}\n"
            "\n"
            "[telemetry]\n"
            f"otlp_zero_content = {'true' if self.otlp_zero_content else 'false'}\n"
            f'span_namespace = "{self.span_namespace}"\n'
        )

    @classmethod
    def from_toml(cls, raw: str | bytes) -> HardwareEdaProfile:
        text = raw.decode("utf-8") if isinstance(raw, bytes) else raw
        parsed: Mapping[str, Any] = tomllib.loads(text)
        prof = parsed.get("profile", {})
        cust = parsed.get("custody", {})
        tc = parsed.get("toolchains", {})
        solvers = parsed.get("solvers_and_locks", {})
        tel = parsed.get("telemetry", {})
        return cls(
            name=str(prof.get("name", HARDWARE_EDA_PROFILE_NAME)),
            domain=str(prof.get("domain", HARDWARE_EDA_DOMAIN)),
            max_tool_output_bytes=int(prof.get("max_tool_output_bytes", 2048)),
            prefix_guard=bool(prof.get("prefix_guard", True)),
            untrusted_code_envelope=str(prof.get("untrusted_code_envelope", "untrusted_ip_rtl")),
            pdk_nda_airgap=bool(cust.get("pdk_nda_airgap", False)),
            block_outbound_network_in_cells=bool(cust.get("block_outbound_network_in_cells", True)),
            datasheet_kb=str(cust.get("datasheet_kb", "noesis://d008_datasheets_pdk")),
            promotion_sink=str(cust.get("promotion_sink", "modulo://inbox/domain_iv_signoff")),
            hdl_frontend=str(tc.get("hdl_frontend", "slang_yosys")),
            simulator=str(tc.get("simulator", "verilator_5")),
            formal_runner=str(tc.get("formal_runner", "symbiyosys_bitwuzla_z3")),
            asic_flow=str(tc.get("asic_flow", "openroad_klayout_netgen")),
            pcb_flow=str(tc.get("pcb_flow", "kicad_cli_9")),
            heavy_solver_flock=str(solvers.get("heavy_solver_flock", DEFAULT_HEAVY_LOCK_PATH)),
            chora_endpoint=str(solvers.get("chora_endpoint", "http://127.0.0.1:8200")),
            chora_require_explicit_physics_params=bool(solvers.get("chora_require_explicit_physics_params", True)),
            max_parallel_eda_worktrees=int(solvers.get("max_parallel_eda_worktrees", 4)),
            otlp_zero_content=bool(tel.get("otlp_zero_content", True)),
            span_namespace=str(tel.get("span_namespace", MORPHE_SPAN_NAMESPACE)),
        )


@dataclass(frozen=True)
class SovereignOpsLifeProfile:
    """Typed model of ADR-0019 §5 ``sovereign-ops-life.toml``."""

    name: str = SOVEREIGN_OPS_LIFE_PROFILE_NAME
    domains: tuple[str, ...] = (OIKOS_OPS_DOMAIN, MODULO_LIFE_DOMAIN)
    max_tool_output_bytes: int = 2048
    prefix_guard: bool = True
    tier: str = "compact_16gb"
    heavy_solver_flock: str = DEFAULT_HEAVY_LOCK_PATH
    tetragon_policy_dir: str = "/etc/oikos/tetragon/policies.d"
    otlp_parquet_dir: str = "/var/lib/oikos/telemetry/traces.parquet"
    enforce_zero_content_spans: bool = True
    require_ed25519_inbox_receipts: bool = True
    personal_vault_allow_cloud_llm: bool = False
    chora_csr_projector_endpoint: str = "http://127.0.0.1:8200/choravp1"
    daily_review_budget_minutes: int = 20
    max_concurrent_deep_work_epics: int = 2
    enable_plugins: tuple[str, ...] = (
        "inbox.cross_domain",
        "life.planner",
        "life.journal",
        "life.ledger",
        "knowledge.chora_graph_explorer",
        "knowledge.spaced_review",
    )

    def __post_init__(self) -> None:
        if self.max_tool_output_bytes <= 0 or self.max_tool_output_bytes > 2048:
            raise ValueError("max_tool_output_bytes must be in (0, 2048]")
        if not self.enforce_zero_content_spans:
            raise ValueError("SAB-OPS-04: enforce_zero_content_spans must be True")
        if not self.require_ed25519_inbox_receipts:
            raise ValueError("MODULO-201: require_ed25519_inbox_receipts must be True")
        if self.personal_vault_allow_cloud_llm:
            raise ValueError("SAB-LIFE-02: personal_vault_allow_cloud_llm must be False")
        if not 1 <= self.max_concurrent_deep_work_epics <= 2:
            raise ValueError("max_concurrent_deep_work_epics must be in [1, 2]")

    def to_metadata(self) -> dict[str, Any]:
        return {
            "profile": self.name,
            "domains": list(self.domains),
            "prefix_guard": self.prefix_guard,
            "max_tool_output_bytes": self.max_tool_output_bytes,
            "oikos_host": {
                "tier": self.tier,
                "heavy_solver_flock": self.heavy_solver_flock,
                "tetragon_policy_dir": self.tetragon_policy_dir,
                "otlp_parquet_dir": self.otlp_parquet_dir,
                "enforce_zero_content_spans": self.enforce_zero_content_spans,
            },
            "modulo_custody": {
                "require_ed25519_inbox_receipts": self.require_ed25519_inbox_receipts,
                "personal_vault_allow_cloud_llm": self.personal_vault_allow_cloud_llm,
                "chora_csr_projector_endpoint": self.chora_csr_projector_endpoint,
            },
            "modulo_life_os": {
                "daily_review_budget_minutes": self.daily_review_budget_minutes,
                "max_concurrent_deep_work_epics": self.max_concurrent_deep_work_epics,
                "enable_plugins": list(self.enable_plugins),
            },
        }

    def to_toml(self) -> str:
        domains_toml = ", ".join(f'"{d}"' for d in self.domains)
        plugins_toml = ", ".join(f'"{p}"' for p in self.enable_plugins)
        return (
            "[profile]\n"
            f'name = "{self.name}"\n'
            f"domains = [{domains_toml}]\n"
            f"max_tool_output_bytes = {self.max_tool_output_bytes}\n"
            f"prefix_guard = {'true' if self.prefix_guard else 'false'}\n"
            "\n"
            "[oikos_host]\n"
            f'tier = "{self.tier}"\n'
            f'heavy_solver_flock = "{self.heavy_solver_flock}"\n'
            f'tetragon_policy_dir = "{self.tetragon_policy_dir}"\n'
            f'otlp_parquet_dir = "{self.otlp_parquet_dir}"\n'
            f"enforce_zero_content_spans = {'true' if self.enforce_zero_content_spans else 'false'}\n"
            "\n"
            "[modulo_custody]\n"
            f"require_ed25519_inbox_receipts = {'true' if self.require_ed25519_inbox_receipts else 'false'}\n"
            f"personal_vault_allow_cloud_llm = {'true' if self.personal_vault_allow_cloud_llm else 'false'}\n"
            f'chora_csr_projector_endpoint = "{self.chora_csr_projector_endpoint}"\n'
            "\n"
            "[modulo_life_os]\n"
            f"daily_review_budget_minutes = {self.daily_review_budget_minutes}\n"
            f"max_concurrent_deep_work_epics = {self.max_concurrent_deep_work_epics}\n"
            f"enable_plugins = [{plugins_toml}]\n"
        )

    @classmethod
    def from_toml(cls, raw: str | bytes) -> SovereignOpsLifeProfile:
        text = raw.decode("utf-8") if isinstance(raw, bytes) else raw
        parsed: Mapping[str, Any] = tomllib.loads(text)
        prof = parsed.get("profile", {})
        host = parsed.get("oikos_host", {})
        cust = parsed.get("modulo_custody", {})
        life = parsed.get("modulo_life_os", {})
        return cls(
            name=str(prof.get("name", SOVEREIGN_OPS_LIFE_PROFILE_NAME)),
            domains=tuple(str(x) for x in prof.get("domains", [OIKOS_OPS_DOMAIN, MODULO_LIFE_DOMAIN])),
            max_tool_output_bytes=int(prof.get("max_tool_output_bytes", 2048)),
            prefix_guard=bool(prof.get("prefix_guard", True)),
            tier=str(host.get("tier", "compact_16gb")),
            heavy_solver_flock=str(host.get("heavy_solver_flock", DEFAULT_HEAVY_LOCK_PATH)),
            tetragon_policy_dir=str(host.get("tetragon_policy_dir", "/etc/oikos/tetragon/policies.d")),
            otlp_parquet_dir=str(host.get("otlp_parquet_dir", "/var/lib/oikos/telemetry/traces.parquet")),
            enforce_zero_content_spans=bool(host.get("enforce_zero_content_spans", True)),
            require_ed25519_inbox_receipts=bool(cust.get("require_ed25519_inbox_receipts", True)),
            personal_vault_allow_cloud_llm=bool(cust.get("personal_vault_allow_cloud_llm", False)),
            chora_csr_projector_endpoint=str(cust.get("chora_csr_projector_endpoint", "http://127.0.0.1:8200/choravp1")),
            daily_review_budget_minutes=int(life.get("daily_review_budget_minutes", 20)),
            max_concurrent_deep_work_epics=int(life.get("max_concurrent_deep_work_epics", 2)),
            enable_plugins=tuple(
                str(x)
                for x in life.get(
                    "enable_plugins",
                    [
                        "inbox.cross_domain",
                        "life.planner",
                        "life.journal",
                        "life.ledger",
                        "knowledge.chora_graph_explorer",
                        "knowledge.spaced_review",
                    ],
                )
            ),
        )


def default_hardware_eda_profile(*, pdk_nda_airgap: bool = False) -> HardwareEdaProfile:
    """Return the canonical ADR-0018 ``hardware-eda`` profile."""
    return HardwareEdaProfile(pdk_nda_airgap=pdk_nda_airgap)


def default_sovereign_ops_life_profile() -> SovereignOpsLifeProfile:
    """Return the canonical ADR-0019 ``sovereign-ops-life`` profile."""
    return SovereignOpsLifeProfile()


def _fenced_authority(
    *,
    fs_stage_write: list[str],
    mcp_scopes: list[str],
    cpu_sec: int = 300,
    mem_mb: int = 2048,
) -> dict[str, Any]:
    return {
        "fs_read": [],
        "fs_stage_write": fs_stage_write,
        "net_egress_fqdns": [],
        "mcp_scopes": mcp_scopes,
        "secret_handles": [],
        "cpu_sec": cpu_sec,
        "mem_mb": mem_mb,
    }


def _validate_tier(tier: int) -> int:
    if type(tier) is not int or tier not in (1, 2, 3):
        raise ValueError(f"hardware escalation tier must be 1, 2, or 3 (got {tier!r})")
    return tier


def _modulo_pause_node(
    *,
    node_id: str,
    objective: str,
    prompt: str,
    prerequisite_id: str,
    received_paths: list[str],
    output_file: str,
    metadata: dict[str, Any],
    approvers: tuple[str, ...] = ("modulo/*",),
    expires_seconds: int = 86400,
) -> dict[str, Any]:
    return {
        "node_id": node_id,
        "spec": {
            "objective": objective,
            "executor": "local",
            "metadata": {
                **metadata,
                "modulo_inbox_gate": True,
                "require_ed25519_inbox_receipt": True,
            },
            "contract": {"required_outputs": [output_file]},
        },
        "authority": _fenced_authority(
            fs_stage_write=[output_file],
            mcp_scopes=["modulo/post_inbox_card"],
            cpu_sec=60,
            mem_mb=512,
        ),
        "receives": [{"from": prerequisite_id, "path": p} for p in received_paths],
        "hold": {
            "approval": {
                "prompt": prompt,
                "approvers": list(approvers),
                "expires_seconds": expires_seconds,
            }
        },
    }


# ---------------------------------------------------------------------------
# Ed25519 Modulo Reviewer Inbox Decision Unblocking (MODULO-201)
# ---------------------------------------------------------------------------


def sign_modulo_inbox_decision(
    *,
    seed: bytes,
    decision_id: str,
    request_id: str,
    run_id: str,
    node_id: str,
    actor: str,
    outcome: str = "APPROVE",
    comment: str = "",
    idempotency_key: str,
    evidence_digest: str = "",
    request_revision: str = "1",
    run_attempt: str = "1",
    blueprint_digest: str = "",
    policy_digest: str = "",
    nonce_digest: str = "",
    checkpoint: str = "modulo_inbox_gate",
    decided_at: str = "2026-12-25T21:00:00Z",
) -> dict[str, Any]:
    """Sign a canonical ``modulo.approval.decision.v1`` Ed25519 envelope for Modulo Inbox unblocking."""
    pub = ed25519.public_key(seed)
    key_id = sha256_hex(ed25519.SPKI_PREFIX + pub)
    field_values = {
        "format": DECISION_FORMAT,
        "keyId": key_id,
        "decisionId": decision_id,
        "requestId": request_id,
        "requestRevision": request_revision,
        "runId": run_id,
        "runAttempt": run_attempt,
        "nodeId": node_id,
        "blueprintDigest": blueprint_digest,
        "evidenceDigest": evidence_digest,
        "policyDigest": policy_digest,
        "nonceDigest": nonce_digest,
        "checkpoint": checkpoint,
        "actor": actor,
        "outcome": outcome,
        "comment": comment,
        "commentDigest": sha256_hex(comment.encode("utf-8")),
        "decidedAt": decided_at,
        "idempotencyKey": idempotency_key,
    }
    statement = json.dumps([field_values[k] for k in DECISION_FIELDS], separators=(",", ":"))
    sig = ed25519.sign(seed, statement.encode("utf-8"))
    return {
        "algorithm": "Ed25519",
        "formatVersion": 1,
        "keyId": key_id,
        "statement": statement,
        "signature": base64.b64encode(sig).decode("ascii"),
    }


def verify_modulo_inbox_decision(
    envelope: Mapping[str, Any],
    signers: tuple[DecisionSigner, ...],
) -> Signed:
    """Verify an Ed25519 Modulo Inbox decision envelope via ``praxis.host.decisions.authenticate``."""
    return authenticate_decision(dict(envelope), signers)


# ---------------------------------------------------------------------------
# Domain IV: 9 Hardware & EDA ProcessGraph v2 Builders (ADR-0018 §5)
# ---------------------------------------------------------------------------


def _hw_meta(prof: HardwareEdaProfile, slash: str, stage: str, tier: int) -> dict[str, Any]:
    return {
        "workflow": slash.lstrip("/"),
        "slash_command": slash,
        "morphe_stage": stage,
        "hardware_tier": tier,
        "tier_escalation_gate": HARDWARE_TIER_LABELS[tier],
        "heavy_solver_flock": prof.heavy_solver_flock,
        **prof.to_metadata(),
    }


def build_spec_hardware_graph(
    *,
    capsule_id: str = "hw_changes/2026-12-dma-iommu-v2",
    tier: int = 2,
    profile: HardwareEdaProfile | None = None,
) -> dict[str, Any]:
    """Build ``/spec-hardware`` ProcessGraph v2 (EARS capsule + SystemRDL + .sdc -> Modulo Inbox pause)."""
    tier = _validate_tier(tier)
    prof = profile if profile is not None else default_hardware_eda_profile()
    meta = _hw_meta(prof, "/spec-hardware", "spec_hardware", tier)

    nodes: list[dict[str, Any]] = [
        {
            "node_id": "compile_ears_and_systemrdl",
            "spec": {
                "objective": (
                    "Compile datasheet requirements via Noesis d008_datasheets_pdk into EARS spec.md, "
                    "canonical SystemRDL registers.rdl (RTL + Rust/C MMIO PAC headers), and constraints.sdc"
                ),
                "executor": "techne_leased",
                "inputs": {"capsule_id": capsule_id, "tier": tier, "datasheet_kb": prof.datasheet_kb},
                "metadata": meta,
                "contract": {
                    "required_outputs": ["spec.md", "registers.rdl", "constraints.sdc", "tasks.json"],
                },
            },
            "authority": _fenced_authority(
                fs_stage_write=["spec.md", "registers.rdl", "constraints.sdc", "tasks.json"],
                mcp_scopes=["noesis/datasheet_pin_errata_crosswalk", "morphe/systemrdl_lower"],
                cpu_sec=240,
                mem_mb=2048,
            ),
        },
        _modulo_pause_node(
            node_id="modulo_hardware_plan_signoff",
            objective="Pause at Modulo Reviewer Inbox for human plan & pinout/PPA delta sign-off",
            prompt=f"Approve Domain IV Tier {tier} hardware specification capsule ({capsule_id})?",
            prerequisite_id="compile_ears_and_systemrdl",
            received_paths=["spec.md", "registers.rdl", "constraints.sdc"],
            output_file="spec_hardware_approval.json",
            metadata=meta,
        ),
    ]
    doc: dict[str, Any] = {
        "schema": GRAPH_SCHEMA,
        "schema_version": GRAPH_VERSION,
        "nodes": nodes,
        "dependencies": [
            {
                "prerequisite": "compile_ears_and_systemrdl",
                "dependent": "modulo_hardware_plan_signoff",
                "requirement": "success",
                "on_failure": "fail",
            }
        ],
    }
    parse_graph(doc)
    return doc


def build_rtl_synth_graph(
    *,
    capsule_id: str = "hw_changes/2026-12-dma-iommu-v2",
    tier: int = 2,
    profile: HardwareEdaProfile | None = None,
) -> dict[str, Any]:
    """Build ``/rtl-synth`` ProcessGraph v2 (Slang/Verilator/Yosys/OpenSTA + Souffle CDC)."""
    tier = _validate_tier(tier)
    prof = profile if profile is not None else default_hardware_eda_profile()
    meta = _hw_meta(prof, "/rtl-synth", "rtl_synth", tier)

    nodes: list[dict[str, Any]] = [
        {
            "node_id": "rtl_lint_and_cdc_souffle",
            "spec": {
                "objective": (
                    "Run Verilator/Slang lint and Logos Souffle pack-hw-security-v1.dl CDC/async-reset "
                    "verification via rtl_hierarchy_and_ports and cdc_and_reset_graph_lens (SAB-HW-02)"
                ),
                "executor": "local",
                "inputs": {"capsule_id": capsule_id, "tier": tier, "hdl_frontend": prof.hdl_frontend},
                "metadata": meta,
                "contract": {"required_outputs": ["skeleton.rtl.json", "cdc_report.json"]},
            },
            "authority": _fenced_authority(
                fs_stage_write=["skeleton.rtl.json", "cdc_report.json"],
                mcp_scopes=["morphe/rtl_hierarchy_and_ports", "basanos/cdc_and_reset_graph_lens"],
                cpu_sec=300,
                mem_mb=4096,
            ),
        },
        {
            "node_id": "yosys_opensta_synthesis",
            "spec": {
                "objective": (
                    "Synthesize RTL in isolated worktree cell via Yosys + OpenSTA and extract "
                    "sub-2 KiB timing_critical_cone_slice PPA report"
                ),
                "executor": "local",
                "inputs": {"capsule_id": capsule_id, "tier": tier},
                "metadata": meta,
                "contract": {"required_outputs": ["synth_netlist.json", "timing_cone.json"]},
            },
            "authority": _fenced_authority(
                fs_stage_write=["synth_netlist.json", "timing_cone.json"],
                mcp_scopes=["morphe/timing_critical_cone_slice"],
                cpu_sec=600,
                mem_mb=4096,
            ),
            "receives": [{"from": "rtl_lint_and_cdc_souffle", "path": "cdc_report.json"}],
        },
    ]
    deps: list[dict[str, Any]] = [
        {
            "prerequisite": "rtl_lint_and_cdc_souffle",
            "dependent": "yosys_opensta_synthesis",
            "requirement": "success",
            "on_failure": "fail",
        }
    ]
    if tier >= 2:
        nodes.append(
            _modulo_pause_node(
                node_id="modulo_rtl_synth_review",
                objective="Pause at Modulo Reviewer Inbox for Tier 2/3 RTL synthesis PPA/CDC review",
                prompt=f"Approve Tier {tier} /rtl-synth PPA & CDC report for {capsule_id}?",
                prerequisite_id="yosys_opensta_synthesis",
                received_paths=["timing_cone.json"],
                output_file="rtl_synth_approval.json",
                metadata=meta,
            )
        )
        deps.append(
            {
                "prerequisite": "yosys_opensta_synthesis",
                "dependent": "modulo_rtl_synth_review",
                "requirement": "success",
                "on_failure": "fail",
            }
        )
    doc: dict[str, Any] = {
        "schema": GRAPH_SCHEMA,
        "schema_version": GRAPH_VERSION,
        "nodes": nodes,
        "dependencies": deps,
    }
    parse_graph(doc)
    return doc


def build_formal_rtl_graph(
    *,
    capsule_id: str = "hw_changes/2026-12-dma-iommu-v2",
    tier: int = 3,
    profile: HardwareEdaProfile | None = None,
) -> dict[str, Any]:
    """Build ``/formal-rtl`` ProcessGraph v2 (SymbiYosys/Z3/Bitwuzla + Lean 4 + LEC + cover vacuity gate)."""
    tier = _validate_tier(tier)
    prof = profile if profile is not None else default_hardware_eda_profile()
    meta = _hw_meta(prof, "/formal-rtl", "formal_rtl", tier)

    nodes: list[dict[str, Any]] = [
        {
            "node_id": "symbiyosys_sva_and_vacuity",
            "spec": {
                "objective": (
                    "Run bounded and inductive SVA proof via SymbiYosys/Z3/Bitwuzla behind heavy_solver.flock "
                    "with mandatory cover vacuity check (SAB-HW-01) and waveform_counterexample_slice"
                ),
                "executor": "local",
                "inputs": {"capsule_id": capsule_id, "tier": tier, "formal_runner": prof.formal_runner},
                "metadata": meta,
                "contract": {"required_outputs": ["formal_sva_receipt.json", "lec_receipt.json"]},
            },
            "authority": _fenced_authority(
                fs_stage_write=["formal_sva_receipt.json", "lec_receipt.json"],
                mcp_scopes=["logos/symbiyosys_prove", "morphe/waveform_counterexample_slice"],
                cpu_sec=900,
                mem_mb=5120,
            ),
        },
    ]
    deps: list[dict[str, Any]] = []
    if tier >= 2:
        nodes.append(
            _modulo_pause_node(
                node_id="modulo_formal_signoff",
                objective="Pause at Modulo Reviewer Inbox for formal proof & LEC sign-off",
                prompt=f"Approve Tier {tier} /formal-rtl SVA & LEC proof receipt for {capsule_id}?",
                prerequisite_id="symbiyosys_sva_and_vacuity",
                received_paths=["formal_sva_receipt.json", "lec_receipt.json"],
                output_file="formal_rtl_approval.json",
                metadata=meta,
            )
        )
        deps.append(
            {
                "prerequisite": "symbiyosys_sva_and_vacuity",
                "dependent": "modulo_formal_signoff",
                "requirement": "success",
                "on_failure": "fail",
            }
        )
    doc: dict[str, Any] = {
        "schema": GRAPH_SCHEMA,
        "schema_version": GRAPH_VERSION,
        "nodes": nodes,
        "dependencies": deps,
    }
    parse_graph(doc)
    return doc


def build_hw_cosim_graph(
    *,
    capsule_id: str = "hw_changes/2026-12-dma-iommu-v2",
    tier: int = 2,
    profile: HardwareEdaProfile | None = None,
) -> dict[str, Any]:
    """Build ``/hw-cosim`` ProcessGraph v2 (Verilator C++ + Laplace fault schedule + HDL mutation + SAB-HW-03)."""
    tier = _validate_tier(tier)
    prof = profile if profile is not None else default_hardware_eda_profile()
    meta = _hw_meta(prof, "/hw-cosim", "hw_cosim", tier)

    nodes: list[dict[str, Any]] = [
        {
            "node_id": "verilator_laplace_cosim",
            "spec": {
                "objective": (
                    "Co-simulate Verilator C++ RTL with Rust/C firmware binary under Laplace deterministic "
                    "IRQ/DMA/SEU fault schedules, verifying SystemRDL SHA-256 parity (SAB-HW-03) and HDL mutation kill-rate"
                ),
                "executor": "local",
                "inputs": {"capsule_id": capsule_id, "tier": tier, "simulator": prof.simulator},
                "metadata": meta,
                "contract": {"required_outputs": ["cosim_report.json", "firmware_mmio.json"]},
            },
            "authority": _fenced_authority(
                fs_stage_write=["cosim_report.json", "firmware_mmio.json"],
                mcp_scopes=["morphe/verilator_cosim", "laplace/fault_schedule_probe", "basanos/hdl_mutation"],
                cpu_sec=900,
                mem_mb=5120,
            ),
        },
    ]
    deps: list[dict[str, Any]] = []
    if tier >= 2:
        nodes.append(
            _modulo_pause_node(
                node_id="modulo_cosim_signoff",
                objective="Pause at Modulo Reviewer Inbox for HW/SW co-simulation sign-off",
                prompt=f"Approve Tier {tier} /hw-cosim firmware MMIO & fault-schedule report for {capsule_id}?",
                prerequisite_id="verilator_laplace_cosim",
                received_paths=["cosim_report.json", "firmware_mmio.json"],
                output_file="hw_cosim_approval.json",
                metadata=meta,
            )
        )
        deps.append(
            {
                "prerequisite": "verilator_laplace_cosim",
                "dependent": "modulo_cosim_signoff",
                "requirement": "success",
                "on_failure": "fail",
            }
        )
    doc: dict[str, Any] = {
        "schema": GRAPH_SCHEMA,
        "schema_version": GRAPH_VERSION,
        "nodes": nodes,
        "dependencies": deps,
    }
    parse_graph(doc)
    return doc


def build_phys_place_route_graph(
    *,
    capsule_id: str = "hw_changes/2026-12-dma-iommu-v2",
    tier: int = 3,
    profile: HardwareEdaProfile | None = None,
) -> dict[str, Any]:
    """Build ``/phys-place-route`` ProcessGraph v2 (OpenROAD/OpenSTA/KLayout/Netgen + MorpheValidator + Modulo pause)."""
    tier = _validate_tier(tier)
    prof = profile if profile is not None else default_hardware_eda_profile()
    meta = _hw_meta(prof, "/phys-place-route", "phys_place_route", tier)

    doc: dict[str, Any] = {
        "schema": GRAPH_SCHEMA,
        "schema_version": GRAPH_VERSION,
        "nodes": [
            {
                "node_id": "openroad_pnr_and_drc_lvs",
                "spec": {
                    "objective": (
                        "Execute floorplan, placement, CTS, routing, SPEF parasitic extraction, OpenSTA "
                        "multi-corner timing, and Magic/KLayout/Netgen DRC/LVS closure behind heavy_solver.flock"
                    ),
                    "executor": "local",
                    "inputs": {"capsule_id": capsule_id, "tier": tier, "asic_flow": prof.asic_flow},
                    "metadata": meta,
                    "contract": {
                        "required_outputs": ["morphe.signoff_receipt-v1.json"],
                        "validators": [
                            {
                                "check_id": "morphe_signoff_gate",
                                "validator": MORPHE_SIGNOFF,
                                "required": True,
                                "parameters": {
                                    "receipt_path": "morphe.signoff_receipt-v1.json",
                                    "expected_lock_path": prof.heavy_solver_flock,
                                    "require_pdk_nda_airgap": prof.pdk_nda_airgap,
                                },
                            }
                        ],
                    },
                },
                "authority": _fenced_authority(
                    fs_stage_write=["morphe.signoff_receipt-v1.json"],
                    mcp_scopes=["morphe/timing_critical_cone_slice", "morphe/drc_lvs_cluster_diagnose"],
                    cpu_sec=1800,
                    mem_mb=5120,
                ),
            },
            _modulo_pause_node(
                node_id="modulo_tapeout_signoff",
                objective="Pause at Modulo Reviewer Inbox for Tier 3 GDSII tapeout sign-off",
                prompt=f"Approve Domain IV Tier {tier} /phys-place-route GDSII sign-off ({capsule_id})?",
                prerequisite_id="openroad_pnr_and_drc_lvs",
                received_paths=["morphe.signoff_receipt-v1.json"],
                output_file="tapeout_signoff_card.json",
                metadata=meta,
            ),
        ],
        "dependencies": [
            {
                "prerequisite": "openroad_pnr_and_drc_lvs",
                "dependent": "modulo_tapeout_signoff",
                "requirement": "success",
                "on_failure": "fail",
            }
        ],
    }
    parse_graph(doc)
    return doc


def build_physics_sweep_graph(
    *,
    capsule_id: str = "hw_changes/2026-12-dma-iommu-v2",
    tier: int = 3,
    profile: HardwareEdaProfile | None = None,
) -> dict[str, Any]:
    """Build ``/physics-sweep`` ProcessGraph v2 (Logos envelope -> Chora :8200 thermal/PDN sweep -> STA derating)."""
    tier = _validate_tier(tier)
    prof = profile if profile is not None else default_hardware_eda_profile()
    meta = _hw_meta(prof, "/physics-sweep", "physics_sweep", tier)

    nodes: list[dict[str, Any]] = [
        {
            "node_id": "logos_switching_envelope",
            "spec": {
                "objective": "Compute worst-case RTL toggle/burst polytope logos.envelope-v1.json behind heavy_solver.flock",
                "executor": "local",
                "inputs": {"capsule_id": capsule_id, "tier": tier},
                "metadata": meta,
                "contract": {"required_outputs": ["logos.envelope-v1.json", "chora-physics.template.json"]},
            },
            "authority": _fenced_authority(
                fs_stage_write=["logos.envelope-v1.json", "chora-physics.template.json"],
                mcp_scopes=["logos/compute_switching_envelope", "morphe/extract_physics_template"],
                cpu_sec=600,
                mem_mb=5120,
            ),
        },
        {
            "node_id": "chora_thermal_pdn_sweep",
            "spec": {
                "objective": (
                    "Sweep RC thermal hot-spots and PDN transient droop in Chora :8200 with zero guessed "
                    "constants (SAB-HW-05) behind heavy_solver.flock and emit chora.witness-v1.json"
                ),
                "executor": "local",
                "inputs": {
                    "capsule_id": capsule_id,
                    "chora_endpoint": prof.chora_endpoint,
                    "require_explicit_params": prof.chora_require_explicit_physics_params,
                },
                "metadata": meta,
                "contract": {"required_outputs": ["chora.witness-v1.json"]},
            },
            "authority": _fenced_authority(
                fs_stage_write=["chora.witness-v1.json"],
                mcp_scopes=["chora/physics_sweep"],
                cpu_sec=900,
                mem_mb=5120,
            ),
            "receives": [
                {"from": "logos_switching_envelope", "path": "logos.envelope-v1.json"},
                {"from": "logos_switching_envelope", "path": "chora-physics.template.json"},
            ],
        },
    ]
    deps: list[dict[str, Any]] = [
        {
            "prerequisite": "logos_switching_envelope",
            "dependent": "chora_thermal_pdn_sweep",
            "requirement": "success",
            "on_failure": "fail",
        }
    ]
    if tier >= 2:
        nodes.append(
            _modulo_pause_node(
                node_id="modulo_physics_margin_signoff",
                objective="Pause at Modulo Reviewer Inbox for thermal/PDN guardband review",
                prompt=f"Approve Tier {tier} /physics-sweep thermal & PDN droop margins for {capsule_id}?",
                prerequisite_id="chora_thermal_pdn_sweep",
                received_paths=["chora.witness-v1.json"],
                output_file="physics_sweep_approval.json",
                metadata=meta,
            )
        )
        deps.append(
            {
                "prerequisite": "chora_thermal_pdn_sweep",
                "dependent": "modulo_physics_margin_signoff",
                "requirement": "success",
                "on_failure": "fail",
            }
        )
    doc: dict[str, Any] = {
        "schema": GRAPH_SCHEMA,
        "schema_version": GRAPH_VERSION,
        "nodes": nodes,
        "dependencies": deps,
    }
    parse_graph(doc)
    return doc


def build_pcb_check_graph(
    *,
    capsule_id: str = "hw_changes/2026-12-carrier-rev-b",
    tier: int = 2,
    profile: HardwareEdaProfile | None = None,
) -> dict[str, Any]:
    """Build ``/pcb-check`` ProcessGraph v2 (KiCad ERC/DRC + Noesis d008 + Clingo power-tree + BOM scan)."""
    tier = _validate_tier(tier)
    prof = profile if profile is not None else default_hardware_eda_profile()
    meta = _hw_meta(prof, "/pcb-check", "pcb_check", tier)

    doc: dict[str, Any] = {
        "schema": GRAPH_SCHEMA,
        "schema_version": GRAPH_VERSION,
        "nodes": [
            {
                "node_id": "kicad_erc_drc_and_clingo_power",
                "spec": {
                    "objective": (
                        "Run KiCad CLI 9 ERC/DRC, Noesis d008 datasheet_pin_errata_crosswalk, Logos Clingo "
                        "power-tree/level-shifter solver, and Basanos supply_chain BOM lifecycle check"
                    ),
                    "executor": "local",
                    "inputs": {"capsule_id": capsule_id, "tier": tier, "pcb_flow": prof.pcb_flow},
                    "metadata": meta,
                    "contract": {"required_outputs": ["pcb_check_report.json", "bom_lifecycle.json"]},
                },
                "authority": _fenced_authority(
                    fs_stage_write=["pcb_check_report.json", "bom_lifecycle.json"],
                    mcp_scopes=[
                        "morphe/drc_lvs_cluster_diagnose",
                        "noesis/datasheet_pin_errata_crosswalk",
                        "logos/clingo_power_tree",
                        "basanos/supply_chain_bom",
                    ],
                    cpu_sec=300,
                    mem_mb=2048,
                ),
            },
            _modulo_pause_node(
                node_id="modulo_pcb_fab_release",
                objective="Pause at Modulo Reviewer Inbox for PCB fabrication release sign-off",
                prompt=f"Approve Tier {tier} /pcb-check schematic/layout & BOM release for {capsule_id}?",
                prerequisite_id="kicad_erc_drc_and_clingo_power",
                received_paths=["pcb_check_report.json", "bom_lifecycle.json"],
                output_file="pcb_release_approval.json",
                metadata=meta,
            ),
        ],
        "dependencies": [
            {
                "prerequisite": "kicad_erc_drc_and_clingo_power",
                "dependent": "modulo_pcb_fab_release",
                "requirement": "success",
                "on_failure": "fail",
            }
        ],
    }
    parse_graph(doc)
    return doc


def build_silicon_audit_graph(
    *,
    capsule_id: str = "hw_changes/2026-12-aes-gcm-tile",
    tier: int = 3,
    profile: HardwareEdaProfile | None = None,
) -> dict[str, Any]:
    """Build ``/silicon-audit`` ProcessGraph v2 (Basanos hw_rtl p0-p10 + Souffle taint/trojan + Modulo sign-off)."""
    tier = _validate_tier(tier)
    prof = profile if profile is not None else default_hardware_eda_profile()
    meta = _hw_meta(prof, "/silicon-audit", "silicon_audit", tier)

    doc: dict[str, Any] = {
        "schema": GRAPH_SCHEMA,
        "schema_version": GRAPH_VERSION,
        "nodes": [
            {
                "node_id": "basanos_hw_rtl_p0_p10_audit",
                "spec": {
                    "objective": (
                        "Execute full Basanos hw_rtl p0-p10 blind multi-lane audit (privilege_mmio, "
                        "crypto_constant_time, cdc_reset_glitch, bus_dma_isolation, debug_jtag_lifecycle) "
                        "and Logos Souffle non-interference taint rules (SAB-HW-04)"
                    ),
                    "executor": "techne_leased",
                    "inputs": {"capsule_id": capsule_id, "tier": tier, "substrate": "hw_rtl"},
                    "metadata": meta,
                    "contract": {
                        "required_outputs": [
                            "phase-ledger.json",
                            "validated-findings.json",
                            "morphe.signoff_receipt-v1.json",
                        ],
                        "validators": [
                            {
                                "check_id": "morphe_security_signoff",
                                "validator": MORPHE_SIGNOFF,
                                "required": True,
                                "parameters": {
                                    "receipt_path": "morphe.signoff_receipt-v1.json",
                                    "expected_lock_path": prof.heavy_solver_flock,
                                    "require_pdk_nda_airgap": prof.pdk_nda_airgap,
                                },
                            }
                        ],
                    },
                },
                "authority": _fenced_authority(
                    fs_stage_write=[
                        "phase-ledger.json",
                        "validated-findings.json",
                        "morphe.signoff_receipt-v1.json",
                    ],
                    mcp_scopes=[
                        "morphe/rtl_hierarchy_and_ports",
                        "basanos/cdc_and_reset_graph_lens",
                        "logos/souffle_hw_security",
                    ],
                    cpu_sec=1800,
                    mem_mb=5120,
                ),
            },
            _modulo_pause_node(
                node_id="modulo_silicon_audit_signoff",
                objective="Pause at Modulo Reviewer Inbox for hardware security audit closure sign-off",
                prompt=f"Approve Tier {tier} /silicon-audit security capsule for {capsule_id}?",
                prerequisite_id="basanos_hw_rtl_p0_p10_audit",
                received_paths=["phase-ledger.json", "validated-findings.json", "morphe.signoff_receipt-v1.json"],
                output_file="silicon_audit_approval.json",
                metadata=meta,
            ),
        ],
        "dependencies": [
            {
                "prerequisite": "basanos_hw_rtl_p0_p10_audit",
                "dependent": "modulo_silicon_audit_signoff",
                "requirement": "success",
                "on_failure": "fail",
            }
        ],
    }
    parse_graph(doc)
    return doc


def build_fpga_bitstream_graph(
    *,
    capsule_id: str = "hw_changes/2026-12-ecp5-bridge",
    tier: int = 3,
    profile: HardwareEdaProfile | None = None,
) -> dict[str, Any]:
    """Build ``/fpga-bitstream`` ProcessGraph v2 (Yosys + nextpnr timing closure -> MorpheValidator -> Modulo pause)."""
    tier = _validate_tier(tier)
    prof = profile if profile is not None else default_hardware_eda_profile()
    meta = _hw_meta(prof, "/fpga-bitstream", "fpga_bitstream", tier)

    doc: dict[str, Any] = {
        "schema": GRAPH_SCHEMA,
        "schema_version": GRAPH_VERSION,
        "nodes": [
            {
                "node_id": "fpga_synth_pnr_pack",
                "spec": {
                    "objective": (
                        "Synthesize, place-and-route via Yosys + nextpnr inside hermetic Oikos cell, "
                        "verify f_max timing margin, and emit provenance-hashed bitstream signoff receipt"
                    ),
                    "executor": "local",
                    "inputs": {"capsule_id": capsule_id, "tier": tier},
                    "metadata": meta,
                    "contract": {
                        "required_outputs": ["morphe.signoff_receipt-v1.json", "bitstream_provenance.json"],
                        "validators": [
                            {
                                "check_id": "fpga_morphe_signoff",
                                "validator": MORPHE_SIGNOFF,
                                "required": True,
                                "parameters": {
                                    "receipt_path": "morphe.signoff_receipt-v1.json",
                                    "expected_lock_path": prof.heavy_solver_flock,
                                    "require_pdk_nda_airgap": prof.pdk_nda_airgap,
                                },
                            }
                        ],
                    },
                },
                "authority": _fenced_authority(
                    fs_stage_write=["morphe.signoff_receipt-v1.json", "bitstream_provenance.json"],
                    mcp_scopes=["morphe/timing_critical_cone_slice"],
                    cpu_sec=900,
                    mem_mb=5120,
                ),
            },
            _modulo_pause_node(
                node_id="modulo_bitstream_release",
                objective="Pause at Modulo Reviewer Inbox for reproducible FPGA bitstream sign-off",
                prompt=f"Approve Tier {tier} /fpga-bitstream provenance capsule for {capsule_id}?",
                prerequisite_id="fpga_synth_pnr_pack",
                received_paths=["morphe.signoff_receipt-v1.json", "bitstream_provenance.json"],
                output_file="fpga_bitstream_approval.json",
                metadata=meta,
            ),
        ],
        "dependencies": [
            {
                "prerequisite": "fpga_synth_pnr_pack",
                "dependent": "modulo_bitstream_release",
                "requirement": "success",
                "on_failure": "fail",
            }
        ],
    }
    parse_graph(doc)
    return doc


# ---------------------------------------------------------------------------
# Domains V & VI: 10 Oikos Ops & Modulo Life OS ProcessGraph v2 Builders (ADR-0019 §4)
# ---------------------------------------------------------------------------


def _ops_life_meta(prof: SovereignOpsLifeProfile, slash: str, domain: str, custody_tier: str) -> dict[str, Any]:
    return {
        "workflow": slash.lstrip("/"),
        "slash_command": slash,
        "domain": domain,
        "custody_tier": custody_tier,
        "modulo_inbox_unblock": "ed25519_signed_decision",
        "require_ed25519_inbox_receipt": prof.require_ed25519_inbox_receipts,
        **prof.to_metadata(),
    }


def build_infra_plan_graph(
    *,
    change_id: str = "oikos-2026-12-cgroup-tune",
    profile: SovereignOpsLifeProfile | None = None,
) -> dict[str, Any]:
    """Build ``/infra-plan`` ProcessGraph v2 (Basanos infra_policy + Logos diff + OikosOpsValidator + Ed25519 gate)."""
    prof = profile if profile is not None else default_sovereign_ops_life_profile()
    meta = _ops_life_meta(prof, "/infra-plan", OIKOS_OPS_DOMAIN, "internal_eng")

    doc: dict[str, Any] = {
        "schema": GRAPH_SCHEMA,
        "schema_version": GRAPH_VERSION,
        "nodes": [
            {
                "node_id": "verify_infra_policy_and_manifest",
                "spec": {
                    "objective": (
                        "Verify NixOS/systemd/nftables/RLS rollout via Basanos infra_policy and Logos "
                        "policy_reachability_diff, validating 4-slice cgroup sum <= physical RAM"
                    ),
                    "executor": "techne_leased",
                    "inputs": {"change_id": change_id, "host_tier": prof.tier},
                    "metadata": meta,
                    "contract": {
                        "required_outputs": ["oikos.host_manifest-v1.json", "policy_reachability_diff.json"],
                        "validators": [
                            {
                                "check_id": "oikos_host_manifest_gate",
                                "validator": OIKOS_OPS,
                                "required": True,
                                "parameters": {
                                    "manifest_path": "oikos.host_manifest-v1.json",
                                    "expected_lock_path": prof.heavy_solver_flock,
                                },
                            }
                        ],
                    },
                },
                "authority": _fenced_authority(
                    fs_stage_write=["oikos.host_manifest-v1.json", "policy_reachability_diff.json"],
                    mcp_scopes=["basanos/policy_reachability_diff", "oikos/oikos_slice_pressure_lens"],
                    cpu_sec=300,
                    mem_mb=2048,
                ),
            },
            _modulo_pause_node(
                node_id="modulo_ed25519_infra_actuation",
                objective="Await Ed25519-signed Modulo Reviewer Inbox decision before host mutation actuation",
                prompt=f"Sign Ed25519 Modulo Inbox approval to apply /infra-plan rollout ({change_id})?",
                prerequisite_id="verify_infra_policy_and_manifest",
                received_paths=["oikos.host_manifest-v1.json", "policy_reachability_diff.json"],
                output_file="infra_rollout_receipt.json",
                metadata=meta,
            ),
        ],
        "dependencies": [
            {
                "prerequisite": "verify_infra_policy_and_manifest",
                "dependent": "modulo_ed25519_infra_actuation",
                "requirement": "success",
                "on_failure": "fail",
            }
        ],
    }
    parse_graph(doc)
    return doc


def build_custody_verify_graph(
    *,
    audit_id: str = "custody-2026-12-verify",
    profile: SovereignOpsLifeProfile | None = None,
) -> dict[str, Any]:
    """Build ``/custody-verify`` ProcessGraph v2 (Tetragon + Basanos p3/p10 + RLS cross-tier audit + Ed25519 gate)."""
    prof = profile if profile is not None else default_sovereign_ops_life_profile()
    meta = _ops_life_meta(prof, "/custody-verify", OIKOS_OPS_DOMAIN, "internal_eng")

    doc: dict[str, Any] = {
        "schema": GRAPH_SCHEMA,
        "schema_version": GRAPH_VERSION,
        "nodes": [
            {
                "node_id": "tetragon_rls_cross_tier_probe",
                "spec": {
                    "objective": (
                        "Audit engagement_airgap, pdk_nda_airgap, and personal_vault isolation via "
                        "Basanos p3/p10 monitor_dryrun_replay, Logos Souffle, and Cilium Tetragon checks"
                    ),
                    "executor": "local",
                    "inputs": {"audit_id": audit_id, "tetragon_policy_dir": prof.tetragon_policy_dir},
                    "metadata": meta,
                    "contract": {
                        "required_outputs": ["oikos.host_manifest-v1.json", "custody_verify_report.json"],
                        "validators": [
                            {
                                "check_id": "oikos_custody_gate",
                                "validator": OIKOS_OPS,
                                "required": True,
                                "parameters": {"manifest_path": "oikos.host_manifest-v1.json"},
                            }
                        ],
                    },
                },
                "authority": _fenced_authority(
                    fs_stage_write=["oikos.host_manifest-v1.json", "custody_verify_report.json"],
                    mcp_scopes=["basanos/policy_reachability_diff", "oikos/tetragon_dryrun_replay"],
                    cpu_sec=300,
                    mem_mb=2048,
                ),
            },
            _modulo_pause_node(
                node_id="modulo_ed25519_custody_signoff",
                objective="Await Ed25519-signed Modulo Inbox confirmation of custody isolation certification",
                prompt=f"Sign Ed25519 Modulo Inbox receipt for /custody-verify audit ({audit_id})?",
                prerequisite_id="tetragon_rls_cross_tier_probe",
                received_paths=["custody_verify_report.json"],
                output_file="custody_certification.json",
                metadata=meta,
            ),
        ],
        "dependencies": [
            {
                "prerequisite": "tetragon_rls_cross_tier_probe",
                "dependent": "modulo_ed25519_custody_signoff",
                "requirement": "success",
                "on_failure": "fail",
            }
        ],
    }
    parse_graph(doc)
    return doc


def build_trajectory_audit_graph(
    *,
    window_id: str = "2026-W52",
    profile: SovereignOpsLifeProfile | None = None,
) -> dict[str, Any]:
    """Build ``/trajectory-audit`` ProcessGraph v2 (DuckDB traces.parquet + SAB-OPS-04 zero-content gate + Ed25519 gate)."""
    prof = profile if profile is not None else default_sovereign_ops_life_profile()
    meta = _ops_life_meta(prof, "/trajectory-audit", OIKOS_OPS_DOMAIN, "internal_eng")

    doc: dict[str, Any] = {
        "schema": GRAPH_SCHEMA,
        "schema_version": GRAPH_VERSION,
        "nodes": [
            {
                "node_id": "duckdb_otlp_scorecard_audit",
                "spec": {
                    "objective": (
                        "Query ADR-0014 zero-content traces.parquet via otlp_trajectory_anomaly_slice, "
                        "verify PrefixGuard hit rate and otlp_schema_violation_count == 0 (SAB-OPS-04)"
                    ),
                    "executor": "local",
                    "inputs": {"window_id": window_id, "otlp_parquet_dir": prof.otlp_parquet_dir},
                    "metadata": meta,
                    "contract": {
                        "required_outputs": ["scorecard.json", "trajectory_anomalies.json"],
                        "validators": [
                            {
                                "check_id": "oikos_otlp_zero_content_gate",
                                "validator": OIKOS_OPS,
                                "required": True,
                                "parameters": {
                                    "require_manifest": False,
                                    "scorecard_path": "scorecard.json",
                                    "require_zero_content_otlp": True,
                                },
                            }
                        ],
                    },
                },
                "authority": _fenced_authority(
                    fs_stage_write=["scorecard.json", "trajectory_anomalies.json"],
                    mcp_scopes=["oikos/otlp_trajectory_anomaly_slice"],
                    cpu_sec=240,
                    mem_mb=2048,
                ),
            },
            _modulo_pause_node(
                node_id="modulo_ed25519_scorecard_ack",
                objective="Await Ed25519-signed Modulo Inbox acknowledgment of trajectory scorecard",
                prompt=f"Sign Ed25519 Modulo Inbox review for /trajectory-audit ({window_id})?",
                prerequisite_id="duckdb_otlp_scorecard_audit",
                received_paths=["scorecard.json", "trajectory_anomalies.json"],
                output_file="trajectory_audit_decision.json",
                metadata=meta,
            ),
        ],
        "dependencies": [
            {
                "prerequisite": "duckdb_otlp_scorecard_audit",
                "dependent": "modulo_ed25519_scorecard_ack",
                "requirement": "success",
                "on_failure": "fail",
            }
        ],
    }
    parse_graph(doc)
    return doc


def build_backup_drill_graph(
    *,
    drill_id: str = "backup-drill-2026-12-25",
    profile: SovereignOpsLifeProfile | None = None,
) -> dict[str, Any]:
    """Build ``/backup-drill`` ProcessGraph v2 (ephemeral net_none clean-room restore + SAB-OPS-06 + Ed25519 gate)."""
    prof = profile if profile is not None else default_sovereign_ops_life_profile()
    meta = _ops_life_meta(prof, "/backup-drill", OIKOS_OPS_DOMAIN, "internal_eng")

    doc: dict[str, Any] = {
        "schema": GRAPH_SCHEMA,
        "schema_version": GRAPH_VERSION,
        "nodes": [
            {
                "node_id": "cleanroom_snapshot_restore_verify",
                "spec": {
                    "objective": (
                        "Execute clean-room Restic/PostgreSQL/DuckDB/Git-bundle restore in net_none "
                        "cell and verify SHA-256 chunk integrity against 64-byte bit-rot (SAB-OPS-06)"
                    ),
                    "executor": "local",
                    "inputs": {"drill_id": drill_id},
                    "metadata": meta,
                    "contract": {
                        "required_outputs": ["backup_drill_receipt.json"],
                        "validators": [
                            {
                                "check_id": "oikos_backup_drill_gate",
                                "validator": OIKOS_OPS,
                                "required": True,
                                "parameters": {
                                    "require_manifest": False,
                                    "backup_drill_path": "backup_drill_receipt.json",
                                    "require_backup_drill": True,
                                },
                            }
                        ],
                    },
                },
                "authority": _fenced_authority(
                    fs_stage_write=["backup_drill_receipt.json"],
                    mcp_scopes=["oikos/backup_restore_manifest_lens"],
                    cpu_sec=600,
                    mem_mb=3072,
                ),
            },
            _modulo_pause_node(
                node_id="modulo_ed25519_backup_certify",
                objective="Await Ed25519-signed Modulo Inbox certification of backup-drill receipt",
                prompt=f"Sign Ed25519 Modulo Inbox receipt for /backup-drill ({drill_id})?",
                prerequisite_id="cleanroom_snapshot_restore_verify",
                received_paths=["backup_drill_receipt.json"],
                output_file="backup_drill_certification.json",
                metadata=meta,
            ),
        ],
        "dependencies": [
            {
                "prerequisite": "cleanroom_snapshot_restore_verify",
                "dependent": "modulo_ed25519_backup_certify",
                "requirement": "success",
                "on_failure": "fail",
            }
        ],
    }
    parse_graph(doc)
    return doc


def build_ops_triage_graph(
    *,
    incident_id: str = "ops-triage-2026-12-25",
    profile: SovereignOpsLifeProfile | None = None,
) -> dict[str, Any]:
    """Build ``/ops-triage`` ProcessGraph v2 (read-only PSI/flock diagnosis -> Ed25519 Modulo Inbox actuation gate)."""
    prof = profile if profile is not None else default_sovereign_ops_life_profile()
    meta = _ops_life_meta(prof, "/ops-triage", OIKOS_OPS_DOMAIN, "internal_eng")

    doc: dict[str, Any] = {
        "schema": GRAPH_SCHEMA,
        "schema_version": GRAPH_VERSION,
        "nodes": [
            {
                "node_id": "readonly_psi_and_flock_diagnosis",
                "spec": {
                    "objective": (
                        "Run non-destructive oikos_slice_pressure_lens and Laplace crash/trace inspect "
                        "to diagnose PSI stalls or heavy_solver.flock contention"
                    ),
                    "executor": "techne_leased",
                    "inputs": {"incident_id": incident_id, "heavy_solver_flock": prof.heavy_solver_flock},
                    "metadata": meta,
                    "contract": {"required_outputs": ["ops_triage_diagnosis.json"]},
                },
                "authority": _fenced_authority(
                    fs_stage_write=["ops_triage_diagnosis.json"],
                    mcp_scopes=["oikos/oikos_slice_pressure_lens", "laplace/trace_inspect"],
                    cpu_sec=180,
                    mem_mb=1024,
                ),
            },
            _modulo_pause_node(
                node_id="modulo_ed25519_remediation_gate",
                objective="Await Ed25519-signed Modulo Inbox approval before any service restart or cgroup tuning",
                prompt=f"Sign Ed25519 Modulo Inbox approval to execute /ops-triage remediation ({incident_id})?",
                prerequisite_id="readonly_psi_and_flock_diagnosis",
                received_paths=["ops_triage_diagnosis.json"],
                output_file="ops_remediation_receipt.json",
                metadata=meta,
            ),
        ],
        "dependencies": [
            {
                "prerequisite": "readonly_psi_and_flock_diagnosis",
                "dependent": "modulo_ed25519_remediation_gate",
                "requirement": "success",
                "on_failure": "fail",
            }
        ],
    }
    parse_graph(doc)
    return doc


def build_inbox_triage_graph(
    *,
    batch_id: str = "inbox-2026-12-25",
    profile: SovereignOpsLifeProfile | None = None,
) -> dict[str, Any]:
    """Build ``/inbox-triage`` ProcessGraph v2 (Clingo blocker sort -> Ed25519 decision receipts unblocking graphs)."""
    prof = profile if profile is not None else default_sovereign_ops_life_profile()
    meta = _ops_life_meta(prof, "/inbox-triage", MODULO_LIFE_DOMAIN, "personal_vault")

    doc: dict[str, Any] = {
        "schema": GRAPH_SCHEMA,
        "schema_version": GRAPH_VERSION,
        "nodes": [
            {
                "node_id": "clingo_cross_domain_blocker_rank",
                "spec": {
                    "objective": (
                        "Batch, deduplicate, and blocker-rank pending Domains I-V human decisions "
                        "via @modulo/core and Logos Clingo dependency solver (MODULO-201)"
                    ),
                    "executor": "local",
                    "inputs": {"batch_id": batch_id},
                    "metadata": meta,
                    "contract": {"required_outputs": ["inbox_ranked_queue.json"]},
                },
                "authority": _fenced_authority(
                    fs_stage_write=["inbox_ranked_queue.json"],
                    mcp_scopes=["modulo/list_pending_inbox", "logos/clingo_blocker_sort"],
                    cpu_sec=180,
                    mem_mb=1024,
                ),
            },
            _modulo_pause_node(
                node_id="modulo_ed25519_batch_decision",
                objective="Sign Ed25519 Modulo Inbox decision receipts to deterministically unblock waiting Praxis graphs",
                prompt=f"Sign Ed25519 Modulo Reviewer Inbox batch decisions ({batch_id})?",
                prerequisite_id="clingo_cross_domain_blocker_rank",
                received_paths=["inbox_ranked_queue.json"],
                output_file="signed_inbox_decisions.json",
                metadata=meta,
            ),
        ],
        "dependencies": [
            {
                "prerequisite": "clingo_cross_domain_blocker_rank",
                "dependent": "modulo_ed25519_batch_decision",
                "requirement": "success",
                "on_failure": "fail",
            }
        ],
    }
    parse_graph(doc)
    return doc


def build_plan_cycle_graph(
    *,
    cycle_id: str = "2026-W52",
    profile: SovereignOpsLifeProfile | None = None,
) -> dict[str, Any]:
    """Build ``/plan-cycle`` ProcessGraph v2 (Clingo ASP schedule + Chora deadline risk -> Ed25519 commit gate)."""
    prof = profile if profile is not None else default_sovereign_ops_life_profile()
    meta = _ops_life_meta(prof, "/plan-cycle", MODULO_LIFE_DOMAIN, "personal_vault")

    doc: dict[str, Any] = {
        "schema": GRAPH_SCHEMA,
        "schema_version": GRAPH_VERSION,
        "nodes": [
            {
                "node_id": "clingo_schedule_and_chora_risk_sweep",
                "spec": {
                    "objective": (
                        "Solve conflict-free deep-work/sleep/WIP schedule in Logos Clingo (returning UNSAT core "
                        "if over-constrained, SAB-LIFE-05) and sweep milestone risk in Chora :8200"
                    ),
                    "executor": "local",
                    "inputs": {
                        "cycle_id": cycle_id,
                        "max_concurrent_epics": prof.max_concurrent_deep_work_epics,
                        "daily_review_budget_minutes": prof.daily_review_budget_minutes,
                    },
                    "metadata": meta,
                    "contract": {
                        "required_outputs": ["modulo.cycle_plan-v1.json"],
                        "validators": [
                            {
                                "check_id": "modulo_cycle_plan_gate",
                                "validator": OIKOS_OPS,
                                "required": True,
                                "parameters": {
                                    "require_manifest": False,
                                    "cycle_plan_path": "modulo.cycle_plan-v1.json",
                                },
                            }
                        ],
                    },
                },
                "authority": _fenced_authority(
                    fs_stage_write=["modulo.cycle_plan-v1.json"],
                    mcp_scopes=["logos/clingo_schedule", "chora/life_risk_sweep"],
                    cpu_sec=300,
                    mem_mb=2048,
                ),
            },
            _modulo_pause_node(
                node_id="modulo_ed25519_cycle_commit",
                objective="Await Ed25519-signed Modulo Inbox approval to commit solved cycle plan",
                prompt=f"Sign Ed25519 Modulo Inbox commitment for /plan-cycle ({cycle_id})?",
                prerequisite_id="clingo_schedule_and_chora_risk_sweep",
                received_paths=["modulo.cycle_plan-v1.json"],
                output_file="cycle_plan_commitment.json",
                metadata=meta,
            ),
        ],
        "dependencies": [
            {
                "prerequisite": "clingo_schedule_and_chora_risk_sweep",
                "dependent": "modulo_ed25519_cycle_commit",
                "requirement": "success",
                "on_failure": "fail",
            }
        ],
    }
    parse_graph(doc)
    return doc


def build_distill_session_graph(
    *,
    session_id: str = "session-2026-12-25",
    custody_tier: str = "personal_vault",
    profile: SovereignOpsLifeProfile | None = None,
) -> dict[str, Any]:
    """Build ``/distill-session`` ProcessGraph v2 (custody-preserving KG/review extraction + Ed25519 gate)."""
    prof = profile if profile is not None else default_sovereign_ops_life_profile()
    meta = _ops_life_meta(prof, "/distill-session", MODULO_LIFE_DOMAIN, custody_tier)

    doc: dict[str, Any] = {
        "schema": GRAPH_SCHEMA,
        "schema_version": GRAPH_VERSION,
        "nodes": [
            {
                "node_id": "extract_bitemporal_takeaways",
                "spec": {
                    "objective": (
                        "Distill atomic takeaways, FSRS review cards, and CHORAVP1 bitemporal edges "
                        "preserving source custody_tier verbatim with zero cloud egress on personal_vault (SAB-LIFE-02)"
                    ),
                    "executor": "techne_leased",
                    "inputs": {
                        "session_id": session_id,
                        "custody_tier": custody_tier,
                        "chora_csr_projector_endpoint": prof.chora_csr_projector_endpoint,
                    },
                    "metadata": meta,
                    "contract": {
                        "required_outputs": ["distilled_session.json", "vault_session.json"],
                        "validators": [
                            {
                                "check_id": "personal_vault_custody_gate",
                                "validator": OIKOS_OPS,
                                "required": True,
                                "parameters": {
                                    "require_manifest": False,
                                    "vault_session_path": "vault_session.json",
                                    "require_vault_policy": True,
                                },
                            }
                        ],
                    },
                },
                "authority": _fenced_authority(
                    fs_stage_write=["distilled_session.json", "vault_session.json"],
                    mcp_scopes=["noesis/link_provenance", "chora/choravp1_project"],
                    cpu_sec=240,
                    mem_mb=2048,
                ),
            },
            _modulo_pause_node(
                node_id="modulo_ed25519_distill_commit",
                objective="Await Ed25519-signed Modulo Inbox approval to persist distilled notes and KG edges",
                prompt=f"Sign Ed25519 Modulo Inbox approval to publish /distill-session ({session_id})?",
                prerequisite_id="extract_bitemporal_takeaways",
                received_paths=["distilled_session.json"],
                output_file="distill_commit_receipt.json",
                metadata=meta,
            ),
        ],
        "dependencies": [
            {
                "prerequisite": "extract_bitemporal_takeaways",
                "dependent": "modulo_ed25519_distill_commit",
                "requirement": "success",
                "on_failure": "fail",
            }
        ],
    }
    parse_graph(doc)
    return doc


def build_vault_review_graph(
    *,
    week_id: str = "2026-W52",
    profile: SovereignOpsLifeProfile | None = None,
) -> dict[str, Any]:
    """Build ``/vault-review`` ProcessGraph v2 (local-only personal_vault weekly review + SAB-LIFE-02 + Ed25519 gate)."""
    prof = profile if profile is not None else default_sovereign_ops_life_profile()
    meta = _ops_life_meta(prof, "/vault-review", MODULO_LIFE_DOMAIN, "personal_vault")

    doc: dict[str, Any] = {
        "schema": GRAPH_SCHEMA,
        "schema_version": GRAPH_VERSION,
        "nodes": [
            {
                "node_id": "local_personal_vault_retrospective",
                "spec": {
                    "objective": (
                        "Run local-only personal_vault weekly retrospective across life.journal, life.ledger, "
                        "knowledge.spaced_review, and Chora chora-life.template.json with zero cloud egress (SAB-LIFE-02)"
                    ),
                    "executor": "local",
                    "inputs": {
                        "week_id": week_id,
                        "daily_review_budget_minutes": prof.daily_review_budget_minutes,
                        "allow_cloud_llm": False,
                    },
                    "metadata": meta,
                    "contract": {
                        "required_outputs": ["vault_review_summary.json", "vault_session.json"],
                        "validators": [
                            {
                                "check_id": "vault_zero_cloud_egress_gate",
                                "validator": OIKOS_OPS,
                                "required": True,
                                "parameters": {
                                    "require_manifest": False,
                                    "vault_session_path": "vault_session.json",
                                    "require_vault_policy": True,
                                },
                            }
                        ],
                    },
                },
                "authority": _fenced_authority(
                    fs_stage_write=["vault_review_summary.json", "vault_session.json"],
                    mcp_scopes=["modulo/life_vault_local_query", "chora/life_risk_sweep"],
                    cpu_sec=240,
                    mem_mb=2048,
                ),
            },
            _modulo_pause_node(
                node_id="modulo_ed25519_vault_review_signoff",
                objective="Await Ed25519-signed Modulo Inbox acknowledgment of local personal_vault weekly review",
                prompt=f"Sign Ed25519 Modulo Inbox closure for local-only /vault-review ({week_id})?",
                prerequisite_id="local_personal_vault_retrospective",
                received_paths=["vault_review_summary.json"],
                output_file="vault_review_receipt.json",
                metadata=meta,
            ),
        ],
        "dependencies": [
            {
                "prerequisite": "local_personal_vault_retrospective",
                "dependent": "modulo_ed25519_vault_review_signoff",
                "requirement": "success",
                "on_failure": "fail",
            }
        ],
    }
    parse_graph(doc)
    return doc


def build_enclave_purge_graph(
    *,
    enclave_id: str = "enclave-2026-12-client-alpha",
    custody_tier: str = "engagement_airgap",
    profile: SovereignOpsLifeProfile | None = None,
) -> dict[str, Any]:
    """Build ``/enclave-purge`` ProcessGraph v2 (Ed25519 Modulo signed order -> cascading shred -> receipt gate)."""
    prof = profile if profile is not None else default_sovereign_ops_life_profile()
    meta = _ops_life_meta(prof, "/enclave-purge", MODULO_LIFE_DOMAIN, custody_tier)

    doc: dict[str, Any] = {
        "schema": GRAPH_SCHEMA,
        "schema_version": GRAPH_VERSION,
        "nodes": [
            {
                "node_id": "inventory_enclave_stores",
                "spec": {
                    "objective": (
                        "Inventory PostgreSQL RLS partitions, Noesis DuckDBs, and Praxis worktree bundles "
                        "scoped to the target enclave prior to cryptographic shredding (MODULO-208)"
                    ),
                    "executor": "local",
                    "inputs": {"enclave_id": enclave_id, "custody_tier": custody_tier},
                    "metadata": meta,
                    "contract": {"required_outputs": ["enclave_inventory.json"]},
                },
                "authority": _fenced_authority(
                    fs_stage_write=["enclave_inventory.json"],
                    mcp_scopes=["oikos/inventory_enclave", "noesis/inventory_enclave"],
                    cpu_sec=120,
                    mem_mb=1024,
                ),
            },
            {
                "node_id": "execute_cascading_cryptographic_shred",
                "spec": {
                    "objective": (
                        "Execute irreversible cascading cryptographic shred across PostgreSQL RLS, "
                        "Noesis DuckDB, and Praxis bundles and emit Ed25519-signed enclave_purge_receipt.json"
                    ),
                    "executor": "local",
                    "inputs": {"enclave_id": enclave_id, "custody_tier": custody_tier},
                    "metadata": {
                        **meta,
                        "modulo_inbox_gate": True,
                        "require_ed25519_inbox_receipt": True,
                    },
                    "contract": {
                        "required_outputs": ["enclave_purge_receipt.json"],
                        "validators": [
                            {
                                "check_id": "enclave_purge_ed25519_gate",
                                "validator": OIKOS_OPS,
                                "required": True,
                                "parameters": {
                                    "require_manifest": False,
                                    "purge_receipt_path": "enclave_purge_receipt.json",
                                    "require_purge_receipt": True,
                                },
                            }
                        ],
                    },
                },
                "authority": _fenced_authority(
                    fs_stage_write=["enclave_purge_receipt.json"],
                    mcp_scopes=["oikos/shred_enclave", "noesis/shred_enclave", "modulo/sign_purge_receipt"],
                    cpu_sec=300,
                    mem_mb=2048,
                ),
                "receives": [{"from": "inventory_enclave_stores", "path": "enclave_inventory.json"}],
                "hold": {
                    "approval": {
                        "prompt": (
                            f"Sign Ed25519 Modulo Inbox order to cryptographically shred {custody_tier} "
                            f"enclave ({enclave_id}) across PostgreSQL RLS, Noesis DuckDB, and Praxis?"
                        ),
                        "approvers": ["modulo/*"],
                        "expires_seconds": 86400,
                    }
                },
            },
        ],
        "dependencies": [
            {
                "prerequisite": "inventory_enclave_stores",
                "dependent": "execute_cascading_cryptographic_shred",
                "requirement": "success",
                "on_failure": "fail",
            }
        ],
    }
    parse_graph(doc)
    return doc


def get_domain_iv_vi_workflow_graph(
    slash_command: str,
    **kwargs: Any,
) -> dict[str, Any]:
    """Dispatch any of the 19 Domain IV / V / VI slash workflows to its ProcessGraph v2 builder."""
    normalized = slash_command.strip().lower()
    if not normalized.startswith("/"):
        normalized = "/" + normalized
    builders: Mapping[str, Any] = {
        "/spec-hardware": build_spec_hardware_graph,
        "/rtl-synth": build_rtl_synth_graph,
        "/formal-rtl": build_formal_rtl_graph,
        "/hw-cosim": build_hw_cosim_graph,
        "/phys-place-route": build_phys_place_route_graph,
        "/physics-sweep": build_physics_sweep_graph,
        "/pcb-check": build_pcb_check_graph,
        "/silicon-audit": build_silicon_audit_graph,
        "/fpga-bitstream": build_fpga_bitstream_graph,
        "/infra-plan": build_infra_plan_graph,
        "/custody-verify": build_custody_verify_graph,
        "/trajectory-audit": build_trajectory_audit_graph,
        "/backup-drill": build_backup_drill_graph,
        "/ops-triage": build_ops_triage_graph,
        "/inbox-triage": build_inbox_triage_graph,
        "/plan-cycle": build_plan_cycle_graph,
        "/distill-session": build_distill_session_graph,
        "/vault-review": build_vault_review_graph,
        "/enclave-purge": build_enclave_purge_graph,
    }
    builder = builders.get(normalized)
    if builder is None:
        raise ValueError(
            f"unknown Domain IV/V/VI slash workflow: {slash_command!r}; expected one of {ALL_DOMAINS_IV_VI_WORKFLOWS}"
        )
    result: dict[str, Any] = builder(**kwargs)
    return result


# ---------------------------------------------------------------------------
# Valid workflow_api = "v1" TOML definitions for all 19 workflows
# ---------------------------------------------------------------------------


def _hw_toml(
    *,
    name: str,
    description: str,
    stage: str,
    work_node_id: str,
    work_objective: str,
    output_file: str,
    default_tier: int,
    approval_prompt: str,
    validator: str | None = None,
) -> str:
    if validator is not None:
        contract_line = (
            f'contract = {{ required_outputs = ["{output_file}"], '
            f'validators = [{{ check_id = "{name.replace("-", "_")}_gate", validator = "{validator}", required = true }}] }}'
        )
    else:
        contract_line = f'contract = {{ required_outputs = ["{output_file}"] }}'
    return (
        'workflow_api = "v1"\n'
        f'name = "{name}"\n'
        'version = "1.0.0"\n'
        f'description = "{description}"\n'
        "\n"
        "[inputs.capsule_id]\n"
        'type = "string"\n'
        'description = "Hardware change capsule identifier (hw_changes/<id>)."\n'
        'pattern = "[a-z0-9][a-z0-9/_-]{2,63}"\n'
        "max_length = 64\n"
        "\n"
        "[inputs.tier]\n"
        'type = "integer"\n'
        'description = "Domain IV 3-tier hardware escalation level (1=patch, 2=capsule, 3=tapeout sign-off)."\n'
        f"default = {default_tier}\n"
        "minimum = 1\n"
        "maximum = 3\n"
        "\n"
        "[inputs.pdk_nda_airgap]\n"
        'type = "boolean"\n'
        'description = "Enable TLP:RED zero-egress foundry NDA PDK air-gap (SAB-HW-06)."\n'
        "default = false\n"
        "\n"
        "[[nodes]]\n"
        f'id = "{work_node_id}"\n'
        f'objective = "{work_objective}"\n'
        'inputs = ["capsule_id", "tier", "pdk_nda_airgap"]\n'
        f'argv = ["/usr/bin/python3", "-c", "import json, sys; d = json.load(sys.stdin); '
        f"open('{output_file}', 'w').write(json.dumps({{'capsule_id': d['capsule_id'], 'tier': d['tier'], 'stage': '{stage}', 'pdk_nda_airgap': d['pdk_nda_airgap']}}))\"]\n"
        f'authority = {{ fs_stage_write = ["{output_file}"], net_egress_fqdns = [], secret_handles = [] }}\n'
        f'metadata = {{ domain = "domain_iv_hardware_eda", slash_command = "/{name}", morphe_stage = "{stage}", '
        'otlp_zero_content = true, heavy_solver_flock = "/run/oikos/locks/heavy_solver.flock" }\n'
        f"{contract_line}\n"
        "\n"
        "[[nodes]]\n"
        'id = "modulo_inbox_signoff"\n'
        f'objective = "Pause at Modulo Reviewer Inbox for human Tier escalation sign-off on /{name}"\n'
        f'needs = ["{work_node_id}"]\n'
        f'receives = [{{ from = "{work_node_id}", path = "{output_file}" }}]\n'
        f'approval = {{ prompt = "{approval_prompt}", approvers = ["modulo/*"], expires_seconds = 86400 }}\n'
        'inputs = ["capsule_id", "tier"]\n'
        'argv = ["/usr/bin/python3", "-c", "import json, sys; d = json.load(sys.stdin); '
        "open('modulo_signoff_card.json', 'w').write(json.dumps({'capsule_id': d['capsule_id'], 'tier': d['tier'], 'sink': 'modulo://inbox/domain_iv_signoff'}))\"]\n"
        'authority = { fs_stage_write = ["modulo_signoff_card.json"], net_egress_fqdns = [], secret_handles = [] }\n'
        f'metadata = {{ domain = "domain_iv_hardware_eda", slash_command = "/{name}", morphe_stage = "{stage}", '
        'modulo_inbox_gate = true, require_ed25519_inbox_receipt = true, otlp_zero_content = true }\n'
        'contract = { required_outputs = ["modulo_signoff_card.json"] }\n'
    )


def _ops_life_toml(
    *,
    name: str,
    domain: str,
    custody_tier: str,
    description: str,
    work_node_id: str,
    work_objective: str,
    output_file: str,
    approval_prompt: str,
    validator_params: str | None = None,
) -> str:
    if validator_params is not None:
        contract_line = (
            f'contract = {{ required_outputs = ["{output_file}"], '
            f'validators = [{{ check_id = "{name.replace("-", "_")}_gate", validator = "{OIKOS_OPS}", '
            f'required = true, parameters = {{ {validator_params} }} }}] }}'
        )
    else:
        contract_line = f'contract = {{ required_outputs = ["{output_file}"] }}'
    return (
        'workflow_api = "v1"\n'
        f'name = "{name}"\n'
        'version = "1.0.0"\n'
        f'description = "{description}"\n'
        "\n"
        "[inputs.target_id]\n"
        'type = "string"\n'
        'description = "Target change, cycle, session, or enclave identifier."\n'
        'pattern = "[a-zA-Z0-9][a-zA-Z0-9/_-]{2,63}"\n'
        "max_length = 64\n"
        "\n"
        "[inputs.payload]\n"
        'type = "json"\n'
        'description = "Structured workflow input payload."\n'
        "default = {}\n"
        "\n"
        "[[nodes]]\n"
        f'id = "{work_node_id}"\n'
        f'objective = "{work_objective}"\n'
        'inputs = ["target_id", "payload"]\n'
        f'argv = ["/usr/bin/python3", "-c", "import json, sys; d = json.load(sys.stdin); '
        f"open('{output_file}', 'w').write(json.dumps({{'target_id': d['target_id'], 'custody_tier': '{custody_tier}', 'status': 'ready'}}))\"]\n"
        f'authority = {{ fs_stage_write = ["{output_file}"], net_egress_fqdns = [], secret_handles = [] }}\n'
        f'metadata = {{ domain = "{domain}", slash_command = "/{name}", custody_tier = "{custody_tier}", '
        'otlp_zero_content = true, require_ed25519_inbox_receipt = true }\n'
        f"{contract_line}\n"
        "\n"
        "[[nodes]]\n"
        'id = "modulo_ed25519_decision_gate"\n'
        f'objective = "Await Ed25519-signed Modulo Reviewer Inbox decision to unblock /{name}"\n'
        f'needs = ["{work_node_id}"]\n'
        f'receives = [{{ from = "{work_node_id}", path = "{output_file}" }}]\n'
        f'approval = {{ prompt = "{approval_prompt}", approvers = ["modulo/*"], expires_seconds = 86400 }}\n'
        'inputs = ["target_id"]\n'
        'argv = ["/usr/bin/python3", "-c", "import json, sys; d = json.load(sys.stdin); '
        "open('modulo_decision_receipt.json', 'w').write(json.dumps({'target_id': d['target_id'], 'unblocked_by': 'ed25519_modulo_inbox'}))\"]\n"
        'authority = { fs_stage_write = ["modulo_decision_receipt.json"], net_egress_fqdns = [], secret_handles = [] }\n'
        f'metadata = {{ domain = "{domain}", slash_command = "/{name}", custody_tier = "{custody_tier}", '
        'modulo_inbox_gate = true, require_ed25519_inbox_receipt = true, otlp_zero_content = true }\n'
        'contract = { required_outputs = ["modulo_decision_receipt.json"] }\n'
    )


_WORKFLOW_TOMLS: Mapping[str, str] = {
    # Domain IV: 9 Hardware & EDA workflows
    "spec-hardware": _hw_toml(
        name="spec-hardware",
        description="Domain IV /spec-hardware: compile datasheets into EARS capsule, SystemRDL, and SDC budgets.",
        stage="spec_hardware",
        work_node_id="compile_spec_and_rdl",
        work_objective="Compile EARS spec, SystemRDL registers.rdl, and constraints.sdc from Noesis d008 datasheets",
        output_file="spec_capsule.json",
        default_tier=2,
        approval_prompt="Approve Domain IV /spec-hardware EARS capsule, SystemRDL, and SDC pinout/PPA budget?",
    ),
    "rtl-synth": _hw_toml(
        name="rtl-synth",
        description="Domain IV /rtl-synth: lint, Souffle CDC verification, and Yosys/OpenSTA synthesis in isolated worktree.",
        stage="rtl_synth",
        work_node_id="rtl_lint_cdc_and_synth",
        work_objective="Run Slang/Verilator lint, Logos Souffle CDC check (SAB-HW-02), and Yosys/OpenSTA synthesis",
        output_file="rtl_synth_report.json",
        default_tier=2,
        approval_prompt="Approve Domain IV /rtl-synth CDC clearance and timing/area synthesis report?",
    ),
    "formal-rtl": _hw_toml(
        name="formal-rtl",
        description="Domain IV /formal-rtl: SymbiYosys/Z3/Bitwuzla SVA proof, cover vacuity gate (SAB-HW-01), and LEC.",
        stage="formal_rtl",
        work_node_id="formal_sva_and_lec",
        work_objective="Run SymbiYosys/Z3 bounded and inductive SVA proof with cover vacuity check and RTL-to-gate LEC",
        output_file="formal_rtl_receipt.json",
        default_tier=3,
        approval_prompt="Approve Domain IV /formal-rtl SVA induction, cover vacuity, and LEC receipt?",
    ),
    "hw-cosim": _hw_toml(
        name="hw-cosim",
        description="Domain IV /hw-cosim: Verilator C++ and Laplace deterministic HW/SW co-simulation with SystemRDL hash check.",
        stage="hw_cosim",
        work_node_id="verilator_laplace_cosim",
        work_objective="Run Verilator C++ firmware co-simulation under Laplace fault schedules and SystemRDL SHA-256 check",
        output_file="hw_cosim_report.json",
        default_tier=2,
        approval_prompt="Approve Domain IV /hw-cosim firmware MMIO parity and mutation kill-rate report?",
    ),
    "phys-place-route": _hw_toml(
        name="phys-place-route",
        description="Domain IV /phys-place-route: OpenROAD P&R, OpenSTA closure, Magic/KLayout DRC, and Netgen LVS.",
        stage="phys_place_route",
        work_node_id="openroad_pnr_closure",
        work_objective="Execute OpenROAD P&R, OpenSTA setup/hold closure, and DRC/LVS verification behind heavy_solver.flock",
        output_file="morphe.signoff_receipt-v1.json",
        default_tier=3,
        approval_prompt="Approve Domain IV Tier 3 /phys-place-route GDSII tapeout sign-off capsule?",
        validator=MORPHE_SIGNOFF,
    ),
    "physics-sweep": _hw_toml(
        name="physics-sweep",
        description="Domain IV /physics-sweep: Logos toggle envelope to Chora :8200 thermal RC and PDN droop sweep.",
        stage="physics_sweep",
        work_node_id="logos_chora_physics_sweep",
        work_objective="Compute logos.envelope-v1 and run zero-guess Chora :8200 thermal and PDN droop sweep (SAB-HW-05)",
        output_file="chora.witness-v1.json",
        default_tier=3,
        approval_prompt="Approve Domain IV /physics-sweep thermal junction and PDN droop guardbands?",
    ),
    "pcb-check": _hw_toml(
        name="pcb-check",
        description="Domain IV /pcb-check: KiCad CLI 9 ERC/DRC, Noesis d008 pin checks, Clingo power-tree, and BOM lifecycle.",
        stage="pcb_check",
        work_node_id="kicad_clingo_bom_verify",
        work_objective="Run KiCad ERC/DRC, datasheet pin crosswalk, Clingo rail sequencing, and BOM lifecycle scan",
        output_file="pcb_check_report.json",
        default_tier=2,
        approval_prompt="Approve Domain IV /pcb-check schematic/layout ERC/DRC and BOM fab release?",
    ),
    "silicon-audit": _hw_toml(
        name="silicon-audit",
        description="Domain IV /silicon-audit: Basanos hw_rtl p0-p10 hardware security audit for trojans and side-channel leaks.",
        stage="silicon_audit",
        work_node_id="basanos_hw_rtl_audit",
        work_objective="Run Basanos hw_rtl p0-p10 blind multi-lane audit and Souffle non-interference taint analysis",
        output_file="morphe.signoff_receipt-v1.json",
        default_tier=3,
        approval_prompt="Approve Domain IV /silicon-audit hardware security sign-off capsule?",
        validator=MORPHE_SIGNOFF,
    ),
    "fpga-bitstream": _hw_toml(
        name="fpga-bitstream",
        description="Domain IV /fpga-bitstream: reproducible Yosys + nextpnr FPGA bitstream closure and provenance signing.",
        stage="fpga_bitstream",
        work_node_id="fpga_bitstream_closure",
        work_objective="Synthesize, place-and-route, timing-close, and package reproducible FPGA bitstream capsule",
        output_file="morphe.signoff_receipt-v1.json",
        default_tier=3,
        approval_prompt="Approve Domain IV /fpga-bitstream timing closure and provenance-signed release?",
        validator=MORPHE_SIGNOFF,
    ),
    # Domain V: 5 Oikos Sovereign Ops workflows
    "infra-plan": _ops_life_toml(
        name="infra-plan",
        domain=OIKOS_OPS_DOMAIN,
        custody_tier="internal_eng",
        description="Domain V /infra-plan: verify NixOS/systemd/cgroup/RLS rollout with Basanos infra_policy and Ed25519 gate.",
        work_node_id="verify_host_manifest",
        work_objective="Verify host manifest 4-slice cgroup bounds and policy_reachability_diff",
        output_file="oikos.host_manifest-v1.json",
        approval_prompt="Sign Ed25519 Modulo Inbox decision to actuate verified /infra-plan host rollout?",
        validator_params='manifest_path = "oikos.host_manifest-v1.json"',
    ),
    "custody-verify": _ops_life_toml(
        name="custody-verify",
        domain=OIKOS_OPS_DOMAIN,
        custody_tier="internal_eng",
        description="Domain V /custody-verify: audit cross-tier data isolation and Cilium Tetragon policies.",
        work_node_id="audit_custody_isolation",
        work_objective="Verify engagement_airgap, pdk_nda_airgap, and personal_vault isolation and Tetragon rules",
        output_file="oikos.host_manifest-v1.json",
        approval_prompt="Sign Ed25519 Modulo Inbox certification for /custody-verify cross-tier audit?",
        validator_params='manifest_path = "oikos.host_manifest-v1.json"',
    ),
    "trajectory-audit": _ops_life_toml(
        name="trajectory-audit",
        domain=OIKOS_OPS_DOMAIN,
        custody_tier="internal_eng",
        description="Domain V /trajectory-audit: DuckDB analysis of ADR-0014 traces.parquet enforcing zero-content OTLP.",
        work_node_id="audit_otlp_scorecard",
        work_objective="Audit traces.parquet and verify otlp_schema_violation_count == 0 (SAB-OPS-04)",
        output_file="scorecard.json",
        approval_prompt="Sign Ed25519 Modulo Inbox review for /trajectory-audit zero-content scorecard?",
        validator_params='require_manifest = false, scorecard_path = "scorecard.json", require_zero_content_otlp = true',
    ),
    "backup-drill": _ops_life_toml(
        name="backup-drill",
        domain=OIKOS_OPS_DOMAIN,
        custody_tier="internal_eng",
        description="Domain V /backup-drill: clean-room net_none snapshot restore and cryptographic bit-rot verification.",
        work_node_id="cleanroom_backup_verify",
        work_objective="Restore Restic/PostgreSQL/DuckDB/Git bundles in net_none cell and verify SHA-256 integrity (SAB-OPS-06)",
        output_file="backup_drill_receipt.json",
        approval_prompt="Sign Ed25519 Modulo Inbox certification for /backup-drill cryptographic restore?",
        validator_params='require_manifest = false, backup_drill_path = "backup_drill_receipt.json", require_backup_drill = true',
    ),
    "ops-triage": _ops_life_toml(
        name="ops-triage",
        domain=OIKOS_OPS_DOMAIN,
        custody_tier="internal_eng",
        description="Domain V /ops-triage: read-only PSI/cgroup/flock pressure diagnosis gated by Ed25519 approval.",
        work_node_id="diagnose_slice_pressure",
        work_objective="Diagnose cgroup v2 PSI stalls and heavy_solver.flock contention via read-only lenses",
        output_file="ops_triage_report.json",
        approval_prompt="Sign Ed25519 Modulo Inbox approval before applying any /ops-triage host remediation?",
    ),
    # Domain VI: 5 Modulo Life OS workflows
    "inbox-triage": _ops_life_toml(
        name="inbox-triage",
        domain=MODULO_LIFE_DOMAIN,
        custody_tier="personal_vault",
        description="Domain VI /inbox-triage: Clingo blocker-ranking and Ed25519 signing of cross-domain decisions.",
        work_node_id="rank_inbox_blockers",
        work_objective="Deduplicate and Clingo blocker-rank pending Domains I-V Reviewer Inbox items (MODULO-201)",
        output_file="inbox_ranked_queue.json",
        approval_prompt="Sign Ed25519 Modulo Reviewer Inbox batch decisions to unblock paused Praxis graphs?",
    ),
    "plan-cycle": _ops_life_toml(
        name="plan-cycle",
        domain=MODULO_LIFE_DOMAIN,
        custody_tier="personal_vault",
        description="Domain VI /plan-cycle: Clingo ASP constraint schedule and Chora :8200 milestone risk sweep.",
        work_node_id="solve_cycle_plan",
        work_objective="Solve hard calendar/sleep/WIP constraints in Clingo and sweep milestone risk in Chora :8200",
        output_file="modulo.cycle_plan-v1.json",
        approval_prompt="Sign Ed25519 Modulo Inbox commitment for solved /plan-cycle schedule?",
        validator_params='require_manifest = false, cycle_plan_path = "modulo.cycle_plan-v1.json"',
    ),
    "distill-session": _ops_life_toml(
        name="distill-session",
        domain=MODULO_LIFE_DOMAIN,
        custody_tier="personal_vault",
        description="Domain VI /distill-session: custody-preserving takeaway, FSRS card, and CHORAVP1 KG extraction.",
        work_node_id="distill_bitemporal_session",
        work_objective="Extract atomic takeaways and CHORAVP1 edges with personal_vault zero-cloud-egress (SAB-LIFE-02)",
        output_file="vault_session.json",
        approval_prompt="Sign Ed25519 Modulo Inbox approval to persist distilled session into local vaults?",
        validator_params='require_manifest = false, vault_session_path = "vault_session.json", require_vault_policy = true',
    ),
    "vault-review": _ops_life_toml(
        name="vault-review",
        domain=MODULO_LIFE_DOMAIN,
        custody_tier="personal_vault",
        description="Domain VI /vault-review: local-only personal_vault weekly retrospective with zero cloud egress.",
        work_node_id="run_local_vault_review",
        work_objective="Run local-only personal_vault weekly retrospective across journal, ledger, and spaced review (SAB-LIFE-02)",
        output_file="vault_session.json",
        approval_prompt="Sign Ed25519 Modulo Inbox closure for local-only /vault-review?",
        validator_params='require_manifest = false, vault_session_path = "vault_session.json", require_vault_policy = true',
    ),
    "enclave-purge": _ops_life_toml(
        name="enclave-purge",
        domain=MODULO_LIFE_DOMAIN,
        custody_tier="engagement_airgap",
        description="Domain VI /enclave-purge: Ed25519-ordered cascading cryptographic shred across PG RLS, DuckDB, and Praxis.",
        work_node_id="cascading_enclave_shred",
        work_objective="Shred enclave across PostgreSQL RLS, Noesis DuckDB, and Praxis bundles with Ed25519 receipt (MODULO-208)",
        output_file="enclave_purge_receipt.json",
        approval_prompt="Sign Ed25519 Modulo Inbox order authorizing irreversible /enclave-purge shredding?",
        validator_params='require_manifest = false, purge_receipt_path = "enclave_purge_receipt.json", require_purge_receipt = true',
    ),
}


def build_domain_iv_vi_workflow_toml(slash_command: str) -> str:
    """Return a valid ``workflow_api = "v1"`` TOML definition for any of the 19 Domain IV/V/VI workflows."""
    key = slash_command.strip().lstrip("/").lower()
    if key not in _WORKFLOW_TOMLS:
        raise ValueError(f"unknown Domain IV/V/VI slash workflow: {slash_command!r}")
    return _WORKFLOW_TOMLS[key]


def load_domain_iv_vi_workflow(slash_command: str) -> Workflow:
    """Parse and validate any Domain IV/V/VI ``workflow_api = "v1"`` workflow."""
    return parse_workflow(build_domain_iv_vi_workflow_toml(slash_command).encode("utf-8"))


__all__ = [
    "ALL_DOMAINS_IV_VI_WORKFLOWS",
    "DOMAIN_IV_SLASH_WORKFLOWS",
    "DOMAIN_V_SLASH_WORKFLOWS",
    "DOMAIN_VI_SLASH_WORKFLOWS",
    "HARDWARE_EDA_DOMAIN",
    "HARDWARE_EDA_PROFILE_NAME",
    "HARDWARE_TIER_LABELS",
    "HardwareEdaProfile",
    "MODULO_LIFE_DOMAIN",
    "MORPHE_SPAN_NAMESPACE",
    "OIKOS_OPS_DOMAIN",
    "OIKOS_SPAN_NAMESPACE",
    "SOVEREIGN_OPS_LIFE_PROFILE_NAME",
    "SovereignOpsLifeProfile",
    "build_backup_drill_graph",
    "build_custody_verify_graph",
    "build_distill_session_graph",
    "build_domain_iv_vi_workflow_toml",
    "build_enclave_purge_graph",
    "build_formal_rtl_graph",
    "build_fpga_bitstream_graph",
    "build_hw_cosim_graph",
    "build_inbox_triage_graph",
    "build_infra_plan_graph",
    "build_ops_triage_graph",
    "build_pcb_check_graph",
    "build_phys_place_route_graph",
    "build_physics_sweep_graph",
    "build_plan_cycle_graph",
    "build_rtl_synth_graph",
    "build_silicon_audit_graph",
    "build_spec_hardware_graph",
    "build_trajectory_audit_graph",
    "build_vault_review_graph",
    "default_hardware_eda_profile",
    "default_sovereign_ops_life_profile",
    "get_domain_iv_vi_workflow_graph",
    "load_domain_iv_vi_workflow",
    "sign_modulo_inbox_decision",
    "verify_modulo_inbox_decision",
]
