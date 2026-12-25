"""ADR-0018 & ADR-0019 (KrasForge/Praxis#381): Domain IV Hardware/EDA & Domains V/VI Oikos Ops / Modulo Life OS."""

from __future__ import annotations

import asyncio
import base64
import copy
import json
from pathlib import Path
from typing import Any

import pytest

from praxis._shared import sha256_hex
from praxis.host.app import build_host
from praxis.host.auth import token_digest
from praxis.host.config import (
    BUILTIN_VALIDATORS,
    MORPHE_SIGNOFF_VALIDATOR,
    OIKOS_OPS_VALIDATOR,
    parse_host_config,
)
from praxis.host.decisions import DecisionError, DecisionSigner
from praxis.host.heavy_lock import HeavyLock, HeavyLockedValidator
from praxis.kernel import ed25519
from praxis.kernel.contracts import Check
from praxis.kernel.graph_document import parse_graph
from praxis.observability.flight_recorder import (
    ContentPolicyError,
    FORBIDDEN_CONTENT_ATTRIBUTES,
    FlightSpan,
    OtlpFlightRecorder,
    RESTRICTED_CUSTODY_CLASSES,
    is_custody_forwardable,
    root_trace_context,
)
from praxis.observability.registry import load_otel_registry, validate_spans_against_registry
from praxis.validators.morphe import (
    MORPHE_SIGNOFF,
    MORPHE_SIGNOFF_SCHEMA,
    MorpheValidator,
)
from praxis.validators.oikos_ops import (
    BACKUP_DRILL_RECEIPT_SCHEMA,
    CUSTODY_EGRESS_DENIED,
    CYCLE_PLAN_SCHEMA,
    ENCLAVE_PURGE_RECEIPT_SCHEMA,
    HOST_MANIFEST_SCHEMA,
    OIKOS_OPS,
    OikosOpsValidator,
    sign_enclave_purge_receipt,
)
from praxis.validators.protocol import CheckStatus, ValidationInput
from praxis.workflows.document import parse_workflow
from praxis.workflows_domains_iv_vi import (
    ALL_DOMAINS_IV_VI_WORKFLOWS,
    DOMAIN_IV_SLASH_WORKFLOWS,
    DOMAIN_V_SLASH_WORKFLOWS,
    DOMAIN_VI_SLASH_WORKFLOWS,
    HardwareEdaProfile,
    SovereignOpsLifeProfile,
    build_domain_iv_vi_workflow_toml,
    default_hardware_eda_profile,
    default_sovereign_ops_life_profile,
    get_domain_iv_vi_workflow_graph,
    load_domain_iv_vi_workflow,
    sign_modulo_inbox_decision,
    verify_modulo_inbox_decision,
)

ROOT = Path(__file__).resolve().parents[1]
HW_WORKFLOWS_DIR = ROOT / "examples" / "workflows" / "hardware"
OPS_LIFE_WORKFLOWS_DIR = ROOT / "examples" / "workflows" / "ops_life"
MODULO_TOKEN = "m" * 40


def _sample_registers_rdl() -> bytes:
    return b"addrmap dma_iommu_csr { reg { field {} en[0:0] = 0; } CTRL @ 0x00; };\n"


def _sample_morphe_receipt(
    *,
    rdl_bytes: bytes | None = None,
    tier: int = 3,
    custody_mode: str = "open_pdk_local",
    pdk: str = "sky130_fd_sc_hd",
) -> dict[str, Any]:
    raw_rdl = _sample_registers_rdl() if rdl_bytes is None else rdl_bytes
    rdl_sha = f"sha256:{sha256_hex(raw_rdl)}"
    receipt: dict[str, Any] = {
        "schema": MORPHE_SIGNOFF_SCHEMA,
        "capsule_id": "hw_changes/2026-12-dma-iommu-v2",
        "tier": tier,
        "pdk": pdk,
        "custody_mode": custody_mode,
        "artifacts": {
            "rtl_commit_sha": "8a4f21c9d0e112b34f56a7890c123d45e678f901",
            "systemrdl_sha256": rdl_sha,
            "gdsii_sha256": "sha256:" + "7" * 64,
        },
        "verification_gates": {
            "formal_sva_status": "proved_unbounded",
            "cover_vacuity_failures": 0,
            "cdc_souffle_violations": 0,
            "hdl_mutation_kill_rate": 0.91,
            "sta_worst_setup_slack_ns": 0.18,
            "sta_worst_hold_slack_ns": 0.09,
            "drc_violations": 0,
            "lvs_mismatches": 0,
            "chora_worst_droop_mv": 84.3,
            "chora_peak_junction_c": 111.6,
        },
        "heavy_lock": {
            "lock_file": "/run/oikos/locks/heavy_solver.flock",
            "acquired": True,
            "slot": 0,
            "aristoteles.oikos.heavy_solver_flock_wait_ms": 120,
        },
        "telemetry": {
            "aristoteles.morphe.stage": "phys_place_route",
            "aristoteles.morphe.slack_ns": 0.09,
            "aristoteles.morphe.cell_count": 4820,
            "aristoteles.morphe.drc_count": 0,
            "aristoteles.morphe.lvs_count": 0,
            "aristoteles.morphe.solver_runtime_ms": 14200,
            "aristoteles.morphe.custody_mode": custody_mode,
            "aristoteles.morphe.pdk_tier": (
                "commercial_nda_airgap" if custody_mode == "pdk_nda_airgap" else "open_pdk"
            ),
            "aristoteles.oikos.heavy_solver_flock_wait_ms": 120,
        },
        "modulo_inbox_approval_ref": "modulo://approvals/hw-2026-0094",
    }
    if custody_mode == "pdk_nda_airgap":
        receipt["custody"] = {
            "pdk_nda_airgap": True,
            "tlp_level": "TLP:RED",
            "network_egress_blocked": True,
            "outbound_sockets_allowed": False,
            "cloud_llm_egress_allowed": False,
            "net_egress_fqdns": [],
        }
        receipt["sandbox_command"] = ["bwrap", "--unshare-net", "--clearenv", "/usr/bin/openroad"]
    return receipt


def _sample_host_manifest(*, compact: bool = True) -> dict[str, Any]:
    if compact:
        return {
            "schema": HOST_MANIFEST_SCHEMA,
            "host_profile": "oikos_compact_16gb_noswap",
            "physical_ram_mib": 16384,
            "swap_enabled": False,
            "cgroup_slices": {
                "oikos-core.slice": {"memory_low_mib": 1024, "memory_max_mib": 1536},
                "modulo-plane.slice": {"memory_low_mib": 2560, "memory_max_mib": 3584},
                "praxis-cells.slice": {"memory_max_mib": 5120, "max_active_worktrees": 4},
                "oikos-solvers.slice": {
                    "memory_max_mib": 5120,
                    "flock_path": "/run/oikos/locks/heavy_solver.flock",
                    "max_concurrent_holders": 1,
                    "acquire_timeout_ms": 600000,
                },
            },
            "custody_zones": [
                {"tier": "engagement_airgap", "network": "none", "llm_egress": "blocked", "tlp_ceiling": "TLP:RED"},
                {"tier": "pdk_nda_airgap", "network": "none", "llm_egress": "blocked", "tlp_ceiling": "TLP:RED"},
                {
                    "tier": "personal_vault",
                    "network": "local_loopback_only",
                    "llm_egress": "local_weights_only",
                    "tlp_ceiling": "TLP:RED",
                },
                {
                    "tier": "internal_eng",
                    "network": "allowlisted_mirrors",
                    "llm_egress": "zero_retention_api_or_local",
                    "tlp_ceiling": "TLP:AMBER",
                },
            ],
        }
    return {
        "schema": HOST_MANIFEST_SCHEMA,
        "host_profile": "oikos_workstation_64gb",
        "physical_ram_mib": 65536,
        "swap_enabled": False,
        "cgroup_slices": {
            "oikos-core.slice": {"memory_low_mib": 2048, "memory_max_mib": 4096},
            "modulo-plane.slice": {"memory_low_mib": 6144, "memory_max_mib": 12288},
            "praxis-cells.slice": {"memory_max_mib": 24576, "max_active_worktrees": 12},
            "oikos-solvers.slice": {
                "memory_max_mib": 20480,
                "flock_path": "/run/oikos/locks/heavy_solver.flock",
                "max_concurrent_holders": 2,
                "acquire_timeout_ms": 600000,
            },
        },
    }


def _sample_cycle_plan() -> dict[str, Any]:
    return {
        "schema": CYCLE_PLAN_SCHEMA,
        "cycle_id": "2026-W52",
        "custody_tier": "personal_vault",
        "clingo_schedule_status": "OPTIMAL_SAT",
        "constraints_enforced": {
            "max_concurrent_epics": 2,
            "min_sleep_recovery_hours_per_day": 7.5,
            "deep_work_blocks_allocated": 10,
            "daily_review_cap_minutes": 20,
        },
        "active_epics": [
            {"epic_id": "WAVE1-CHORA-LOGOS", "allocated_hours": 16.0, "chora_p80_completion_prob": 0.89},
            {"epic_id": "BASANOS-WAVE-A", "allocated_hours": 12.0, "chora_p80_completion_prob": 0.84},
        ],
        "inbox_backlog_summary": {
            "pending_critical_signoffs": 2,
            "unblocked_praxis_graphs_on_clear": 3,
        },
    }


def _json_bytes(obj: Any) -> bytes:
    return json.dumps(obj, sort_keys=True).encode("utf-8")


def _vinput(process_id: str, files: dict[str, bytes]) -> ValidationInput:
    return ValidationInput(
        process_id=process_id,
        attempt_id="att-1",
        snapshot_id="snap-1",
        files=tuple(files.items()),
    )


# ---------------------------------------------------------------------------
# Deliverable 1: All 19 Domain IV & Domain V/VI ProcessGraphs, TOMLs & Profiles
# ---------------------------------------------------------------------------


def test_profiles_round_trip_and_fail_closed_invariants() -> None:
    hw_prof = default_hardware_eda_profile(pdk_nda_airgap=True)
    assert hw_prof.custody_mode == "pdk_nda_airgap"
    assert hw_prof.tlp_level == "TLP:RED"
    assert HardwareEdaProfile.from_toml(hw_prof.to_toml()) == hw_prof

    with pytest.raises(ValueError, match="SAB-HW-06"):
        HardwareEdaProfile(pdk_nda_airgap=True, block_outbound_network_in_cells=False)
    with pytest.raises(ValueError, match="SAB-HW-05"):
        HardwareEdaProfile(chora_require_explicit_physics_params=False)

    ops_prof = default_sovereign_ops_life_profile()
    assert SovereignOpsLifeProfile.from_toml(ops_prof.to_toml()) == ops_prof

    with pytest.raises(ValueError, match="SAB-LIFE-02"):
        SovereignOpsLifeProfile(personal_vault_allow_cloud_llm=True)
    with pytest.raises(ValueError, match="SAB-OPS-04"):
        SovereignOpsLifeProfile(enforce_zero_content_spans=False)


def test_all_9_domain_iv_hardware_workflows_graphs_tiers_and_tomls() -> None:
    assert len(DOMAIN_IV_SLASH_WORKFLOWS) == 9
    for slash in DOMAIN_IV_SLASH_WORKFLOWS:
        # ProcessGraph v2 builds and validates cleanly at Tier 1, 2, 3
        doc_t3 = get_domain_iv_vi_workflow_graph(slash, tier=3)
        parsed_t3 = parse_graph(doc_t3)
        assert len(parsed_t3.nodes) >= 2
        assert any(node.hold is not None and "approval" in node.hold for node in parsed_t3.nodes)
        assert all(node.spec.metadata["hardware_tier"] == 3 for node in parsed_t3.nodes)
        assert all(node.authority.net_egress_fqdns == frozenset() for node in parsed_t3.nodes)

        # Tier 1 escalation skips Modulo pause on local patch workflows (/rtl-synth, /formal-rtl, /hw-cosim, /physics-sweep)
        doc_t1 = get_domain_iv_vi_workflow_graph(slash, tier=1)
        parsed_t1 = parse_graph(doc_t1)
        assert all(node.spec.metadata["hardware_tier"] == 1 for node in parsed_t1.nodes)
        if slash in {"/rtl-synth", "/formal-rtl", "/hw-cosim", "/physics-sweep"}:
            assert all(node.hold is None for node in parsed_t1.nodes)

        # Invalid tier rejected
        with pytest.raises(ValueError, match="tier"):
            get_domain_iv_vi_workflow_graph(slash, tier=4)

        # workflow_api = "v1" TOML on disk matches generator and compiles cleanly
        name = slash.lstrip("/")
        toml_path = HW_WORKFLOWS_DIR / f"{name}.toml"
        assert toml_path.is_file(), f"Missing TOML file {toml_path}"
        disk_text = toml_path.read_text(encoding="utf-8")
        assert disk_text == build_domain_iv_vi_workflow_toml(slash)
        wf = parse_workflow(disk_text.encode("utf-8"))
        assert wf == load_domain_iv_vi_workflow(slash)
        compiled = wf.compile({"capsule_id": "hw_changes/2026-12-tile", "tier": 3, "pdk_nda_airgap": True})
        compiled_graph = parse_graph(compiled)
        assert any(node.hold is not None and "approval" in node.hold for node in compiled_graph.nodes)


def test_all_10_domain_v_vi_ops_life_workflows_graphs_and_tomls() -> None:
    ops_life = (*DOMAIN_V_SLASH_WORKFLOWS, *DOMAIN_VI_SLASH_WORKFLOWS)
    assert len(DOMAIN_V_SLASH_WORKFLOWS) == 5
    assert len(DOMAIN_VI_SLASH_WORKFLOWS) == 5
    assert len(ALL_DOMAINS_IV_VI_WORKFLOWS) == 19

    for slash in ops_life:
        doc = get_domain_iv_vi_workflow_graph(slash)
        parsed = parse_graph(doc)
        assert len(parsed.nodes) >= 2
        assert any(node.hold is not None and "approval" in node.hold for node in parsed.nodes)
        assert all(node.spec.metadata["require_ed25519_inbox_receipt"] is True for node in parsed.nodes)
        assert all(node.authority.net_egress_fqdns == frozenset() for node in parsed.nodes)

        name = slash.lstrip("/")
        toml_path = OPS_LIFE_WORKFLOWS_DIR / f"{name}.toml"
        assert toml_path.is_file(), f"Missing TOML file {toml_path}"
        disk_text = toml_path.read_text(encoding="utf-8")
        assert disk_text == build_domain_iv_vi_workflow_toml(slash)
        wf = parse_workflow(disk_text.encode("utf-8"))
        assert wf == load_domain_iv_vi_workflow(slash)
        compiled = wf.compile({"target_id": "target-2026-w52", "payload": {"ok": True}})
        compiled_graph = parse_graph(compiled)
        assert any(node.hold is not None and "approval" in node.hold for node in compiled_graph.nodes)


def test_ed25519_modulo_inbox_decision_unblocking_round_trip() -> None:
    seed = bytes(range(1, 33))
    pub = ed25519.public_key(seed)
    signer = DecisionSigner(id="modulo-owner", client="modulo", public_key=pub)

    envelope = sign_modulo_inbox_decision(
        seed=seed,
        decision_id="dec-2026-001",
        request_id="req-infra-plan-01",
        run_id="proc_infra_01",
        node_id="modulo_ed25519_infra_actuation",
        actor="owner",
        outcome="APPROVE",
        comment="Verified 4-slice manifest and policy diff",
        idempotency_key="idem-infra-01",
        evidence_digest=sha256_hex(b"manifest"),
    )
    signed = verify_modulo_inbox_decision(envelope, (signer,))
    assert signed.fields["outcome"] == "APPROVE"
    assert signed.fields["actor"] == "owner"
    assert signed.fields["nodeId"] == "modulo_ed25519_infra_actuation"

    # Tampering with statement fails Ed25519 verification
    tampered = dict(envelope)
    tampered["statement"] = envelope["statement"].replace("APPROVE", "REJECT")
    with pytest.raises(DecisionError) as exc_info:
        verify_modulo_inbox_decision(tampered, (signer,))
    assert exc_info.value.code == "decision_signature_invalid"


# ---------------------------------------------------------------------------
# Deliverable 2: MorpheValidator (SAB-HW-01, 02, 03, 05, 06 & MORPHE-109, 116)
# ---------------------------------------------------------------------------


def test_morphe_validator_passes_clean_tier3_signoff_receipt() -> None:
    rdl_bytes = _sample_registers_rdl()
    receipt = _sample_morphe_receipt(rdl_bytes=rdl_bytes)
    fw_manifest = {"systemrdl_sha256": f"sha256:{sha256_hex(rdl_bytes)}"}
    validator = MorpheValidator()
    source = _vinput(
        "proc_morphe_pass_01",
        {
            "morphe.signoff_receipt-v1.json": _json_bytes(receipt),
            "registers.rdl": rdl_bytes,
            "firmware_mmio.json": _json_bytes(fw_manifest),
        },
    )
    res = asyncio.run(validator.validate(source, Check("morphe_gate", MORPHE_SIGNOFF)))
    assert res.status is CheckStatus.PASS, res.stderr
    assert res.reason == "morphe_signoff_verified"
    payload = json.loads(res.stdout)
    assert payload["schema"] == "praxis.morphe-signoff-validation-v1"
    assert payload["telemetry"]["aristoteles.morphe.drc_count"] == 0
    assert payload["telemetry"]["aristoteles.morphe.lvs_count"] == 0


def test_morphe_validator_sab_hw_01_02_03_and_physical_bounds() -> None:
    validator = MorpheValidator()
    rdl_bytes = _sample_registers_rdl()

    # SAB-HW-01: Vacuous SVA pass sabotage (cover_vacuity_failures > 0)
    r_vac = _sample_morphe_receipt(rdl_bytes=rdl_bytes)
    r_vac["verification_gates"]["cover_vacuity_failures"] = 1
    res_vac = asyncio.run(
        validator.validate(
            _vinput("proc_hw01", {"morphe.signoff_receipt-v1.json": _json_bytes(r_vac)}),
            Check("hw01", MORPHE_SIGNOFF),
        )
    )
    assert res_vac.status is CheckStatus.FAIL
    assert res_vac.reason == "morphe_formal_vacuity_violation"
    assert "SAB-HW-01" in res_vac.stderr

    # SAB-HW-02: Unsynchronized multi-bit bus CDC sabotage
    r_cdc = _sample_morphe_receipt(rdl_bytes=rdl_bytes)
    r_cdc["verification_gates"]["cdc_souffle_violations"] = 3
    res_cdc = asyncio.run(
        validator.validate(
            _vinput("proc_hw02", {"morphe.signoff_receipt-v1.json": _json_bytes(r_cdc)}),
            Check("hw02", MORPHE_SIGNOFF),
        )
    )
    assert res_cdc.status is CheckStatus.FAIL
    assert res_cdc.reason == "morphe_cdc_violation"
    assert "SAB-HW-02" in res_cdc.stderr

    # SAB-HW-03: SystemRDL firmware offset drift sabotage
    r_rdl = _sample_morphe_receipt(rdl_bytes=rdl_bytes)
    drifted_fw = {"systemrdl_sha256": "sha256:" + "0" * 64}
    res_rdl = asyncio.run(
        validator.validate(
            _vinput(
                "proc_hw03",
                {
                    "morphe.signoff_receipt-v1.json": _json_bytes(r_rdl),
                    "registers.rdl": rdl_bytes,
                    "firmware_mmio.json": _json_bytes(drifted_fw),
                },
            ),
            Check("hw03", MORPHE_SIGNOFF),
        )
    )
    assert res_rdl.status is CheckStatus.FAIL
    assert res_rdl.reason == "morphe_systemrdl_drift"
    assert "SAB-HW-03" in res_rdl.stderr

    # Physical & Chora bounds failures (DRC, LVS, setup/hold slack, droop, junction temp, SAB-HW-05)
    for field_name, bad_value in [
        ("drc_violations", 2),
        ("lvs_mismatches", 1),
        ("sta_worst_setup_slack_ns", -0.05),
        ("sta_worst_hold_slack_ns", -0.01),
        ("chora_worst_droop_mv", 145.0),
        ("chora_peak_junction_c", 132.5),
        ("chora_peak_junction_c", None),
    ]:
        r_phys = _sample_morphe_receipt(rdl_bytes=rdl_bytes)
        r_phys["verification_gates"][field_name] = bad_value
        res_phys = asyncio.run(
            validator.validate(
                _vinput("proc_phys", {"morphe.signoff_receipt-v1.json": _json_bytes(r_phys)}),
                Check("phys", MORPHE_SIGNOFF),
            )
        )
        assert res_phys.status is CheckStatus.FAIL, f"Expected FAIL for {field_name}={bad_value!r}"
        assert res_phys.reason == "morphe_physical_signoff_failed"

    # MORPHE-109: missing heavy_solver.flock serialization evidence fails closed
    r_nolock = _sample_morphe_receipt(rdl_bytes=rdl_bytes)
    del r_nolock["heavy_lock"]
    res_nolock = asyncio.run(
        validator.validate(
            _vinput("proc_nolock", {"morphe.signoff_receipt-v1.json": _json_bytes(r_nolock)}),
            Check("nolock", MORPHE_SIGNOFF),
        )
    )
    assert res_nolock.status is CheckStatus.FAIL
    assert res_nolock.reason == "morphe_heavy_lock_violation"


def test_morphe_validator_sab_hw_06_pdk_nda_airgap_and_tlp_red() -> None:
    validator = MorpheValidator()
    rdl_bytes = _sample_registers_rdl()

    # Valid TLP:RED air-gapped NDA PDK passes
    r_airgap = _sample_morphe_receipt(rdl_bytes=rdl_bytes, custody_mode="pdk_nda_airgap", pdk="tsmc_n3_nda_internal")
    res_ok = asyncio.run(
        validator.validate(
            _vinput("proc_hw06_ok", {"morphe.signoff_receipt-v1.json": _json_bytes(r_airgap)}),
            Check("hw06_ok", MORPHE_SIGNOFF, parameters={"require_pdk_nda_airgap": True}),
        )
    )
    assert res_ok.status is CheckStatus.PASS, res_ok.stderr

    # SAB-HW-06: Attempt TLP:AMBER export under pdk_nda_airgap -> FAIL
    r_amber = copy.deepcopy(r_airgap)
    r_amber["custody"]["tlp_level"] = "TLP:AMBER"
    res_amber = asyncio.run(
        validator.validate(
            _vinput("proc_hw06_amber", {"morphe.signoff_receipt-v1.json": _json_bytes(r_amber)}),
            Check("hw06_amber", MORPHE_SIGNOFF),
        )
    )
    assert res_amber.status is CheckStatus.FAIL
    assert res_amber.reason == "morphe_airgap_violation"
    assert "TLP:RED" in res_amber.stderr

    # SAB-HW-06: Outbound network egress enabled -> FAIL
    r_egress = copy.deepcopy(r_airgap)
    r_egress["custody"]["outbound_sockets_allowed"] = True
    r_egress["custody"]["net_egress_fqdns"] = ["api.foundry.example"]
    res_egress = asyncio.run(
        validator.validate(
            _vinput("proc_hw06_egress", {"morphe.signoff_receipt-v1.json": _json_bytes(r_egress)}),
            Check("hw06_egress", MORPHE_SIGNOFF),
        )
    )
    assert res_egress.status is CheckStatus.FAIL
    assert res_egress.reason == "morphe_airgap_violation"

    # MORPHE-116: Leaking forbidden aristoteles.morphe.nda_pdk_name in telemetry -> FAIL
    r_leak = copy.deepcopy(r_airgap)
    r_leak["telemetry"]["aristoteles.morphe.nda_pdk_name"] = "tsmc_n3_nda_internal"
    res_leak = asyncio.run(
        validator.validate(
            _vinput("proc_hw06_leak", {"morphe.signoff_receipt-v1.json": _json_bytes(r_leak)}),
            Check("hw06_leak", MORPHE_SIGNOFF),
        )
    )
    assert res_leak.status is CheckStatus.FAIL
    assert res_leak.reason == "morphe_telemetry_violation"


# ---------------------------------------------------------------------------
# Deliverable 3: OikosOpsValidator (SAB-OPS-01, 04, 06, SAB-LIFE-02, 05, MODULO-208)
# ---------------------------------------------------------------------------


def test_oikos_ops_validator_manifest_slices_and_compact_noswap() -> None:
    ops_validator = OikosOpsValidator()

    # Valid compact 16 GB manifest passes (1536 + 3584 + 5120 + 5120 = 15360 <= 16384)
    manifest = _sample_host_manifest(compact=True)
    res_ok = asyncio.run(
        ops_validator.validate(
            _vinput("proc_ops_ok", {"oikos.host_manifest-v1.json": _json_bytes(manifest)}),
            Check("ops_ok", OIKOS_OPS),
        )
    )
    assert res_ok.status is CheckStatus.PASS, res_ok.stderr
    assert json.loads(res_ok.stdout)["total_slice_memory_max_mib"] == 15360

    # 4-slice sum > physical_ram_mib -> FAIL
    m_over = copy.deepcopy(manifest)
    m_over["cgroup_slices"]["praxis-cells.slice"]["memory_max_mib"] = 8192
    res_over = asyncio.run(
        ops_validator.validate(
            _vinput("proc_ops_over", {"oikos.host_manifest-v1.json": _json_bytes(m_over)}),
            Check("ops_over", OIKOS_OPS),
        )
    )
    assert res_over.status is CheckStatus.FAIL
    assert res_over.reason == "oikos_ops_manifest_invalid"
    assert "exceeds physical_ram_mib" in res_over.stderr

    # swap_enabled == True on compact 16 GB host -> FAIL
    m_swap = copy.deepcopy(manifest)
    m_swap["swap_enabled"] = True
    res_swap = asyncio.run(
        ops_validator.validate(
            _vinput("proc_ops_swap", {"oikos.host_manifest-v1.json": _json_bytes(m_swap)}),
            Check("ops_swap", OIKOS_OPS),
        )
    )
    assert res_swap.status is CheckStatus.FAIL
    assert res_swap.reason == "oikos_ops_manifest_invalid"
    assert "swap_enabled == false" in res_swap.stderr


def test_oikos_ops_sab_ops_01_heavy_solver_flock_serialization(tmp_path: Path) -> None:
    ops_validator = OikosOpsValidator()
    manifest = _sample_host_manifest(compact=True)

    async def _run_case() -> None:
        # Real HeavyLock serializes Logos TLC + Chora sweep on 1 slot without overlap
        lock = HeavyLock(tmp_path / "heavy_solver.flock", slots=1, wait_seconds=5.0, poll_seconds=0.01)
        timeline: list[dict[str, Any]] = []

        async def _run_solver(name: str, delay: float) -> None:
            async with lock.slot(note=f"oikos:{name}") as slot_idx:
                start = int(asyncio.get_running_loop().time() * 1000)
                await asyncio.sleep(delay)
                end = int(asyncio.get_running_loop().time() * 1000)
                timeline.append({"solver": name, "slot": slot_idx, "start_ms": start, "end_ms": end})

        await asyncio.gather(_run_solver("logos_tlc", 0.04), _run_solver("chora_physics_sweep", 0.04))
        assert len(timeline) == 2

        lock_ok = {
            "lock_file": "/run/oikos/locks/heavy_solver.flock",
            "acquired": True,
            "slot": 0,
            "aristoteles.oikos.heavy_solver_flock_wait_ms": 42,
            "oom_kills": 0,
            "runs": timeline,
        }
        res_ok = await ops_validator.validate(
            _vinput(
                "proc_ops01_ok",
                {
                    "oikos.host_manifest-v1.json": _json_bytes(manifest),
                    "heavy_solver_locks.json": _json_bytes(lock_ok),
                },
            ),
            Check("ops01_ok", OIKOS_OPS, parameters={"require_heavy_lock": True}),
        )
        assert res_ok.status is CheckStatus.PASS, res_ok.stderr

        # Overlapping solver runs on slot 0 -> FAIL (SAB-OPS-01)
        lock_overlap = copy.deepcopy(lock_ok)
        lock_overlap["runs"] = [
            {"solver": "logos_tlc", "slot": 0, "start_ms": 100, "end_ms": 250},
            {"solver": "chora_physics_sweep", "slot": 0, "start_ms": 200, "end_ms": 350},
        ]
        res_overlap = await ops_validator.validate(
            _vinput(
                "proc_ops01_overlap",
                {
                    "oikos.host_manifest-v1.json": _json_bytes(manifest),
                    "heavy_solver_locks.json": _json_bytes(lock_overlap),
                },
            ),
            Check("ops01_overlap", OIKOS_OPS, parameters={"require_heavy_lock": True}),
        )
        assert res_overlap.status is CheckStatus.FAIL
        assert res_overlap.reason == "oikos_ops_heavy_lock_violation"
        assert "SAB-OPS-01" in res_overlap.stderr

    asyncio.run(_run_case())


def test_oikos_ops_sab_ops_04_otlp_and_sab_ops_06_backup_bitrot() -> None:
    ops_validator = OikosOpsValidator()

    # SAB-OPS-04: zero-content scorecard passes with otlp_schema_violation_count == 0
    clean_scorecard = {"schema": "aristoteles.oikos.scorecard-v1", "otlp_schema_violation_count": 0}
    res_clean = asyncio.run(
        ops_validator.validate(
            _vinput("proc_ops04_ok", {"scorecard.json": _json_bytes(clean_scorecard)}),
            Check("ops04_ok", OIKOS_OPS, parameters={"require_manifest": False, "scorecard_path": "scorecard.json"}),
        )
    )
    assert res_clean.status is CheckStatus.PASS, res_clean.stderr

    # SAB-OPS-04: non-zero otlp_schema_violation_count -> FAIL
    bad_scorecard = {"schema": "aristoteles.oikos.scorecard-v1", "otlp_schema_violation_count": 2}
    res_bad_sc = asyncio.run(
        ops_validator.validate(
            _vinput("proc_ops04_bad", {"scorecard.json": _json_bytes(bad_scorecard)}),
            Check("ops04_bad", OIKOS_OPS, parameters={"require_manifest": False, "scorecard_path": "scorecard.json"}),
        )
    )
    assert res_bad_sc.status is CheckStatus.FAIL
    assert res_bad_sc.reason == "oikos_ops_otlp_violation"
    assert "SAB-OPS-04" in res_bad_sc.stderr

    # SAB-OPS-06: clean-room /backup-drill passes on intact chunk and rejects 64-byte bit-rot
    chunk_bytes = b"DUCKDB-BACKUP-CHUNK-" * 64  # 1280 bytes
    expected_sha = sha256_hex(chunk_bytes)
    drill_receipt = {
        "schema": BACKUP_DRILL_RECEIPT_SCHEMA,
        "net_none": True,
        "verdict": "PASS",
        "bit_rot_detected": False,
        "corrupted_bytes": 0,
        "chunks": [
            {
                "name": "noesis_duckdb_snapshot",
                "path": "chunks/noesis.duckdb.chunk",
                "expected_sha256": expected_sha,
                "actual_sha256": expected_sha,
            }
        ],
    }
    res_bk_ok = asyncio.run(
        ops_validator.validate(
            _vinput(
                "proc_ops06_ok",
                {
                    "backup_drill_receipt.json": _json_bytes(drill_receipt),
                    "chunks/noesis.duckdb.chunk": chunk_bytes,
                },
            ),
            Check(
                "ops06_ok",
                OIKOS_OPS,
                parameters={"require_manifest": False, "backup_drill_path": "backup_drill_receipt.json", "require_backup_drill": True},
            ),
        )
    )
    assert res_bk_ok.status is CheckStatus.PASS, res_bk_ok.stderr

    # Corrupt exactly 64 bytes in staging chunk -> cryptographic SHA-256 verification rejects it!
    corrupted_chunk = bytes(b ^ 0xFF for b in chunk_bytes[:64]) + chunk_bytes[64:]
    assert len(corrupted_chunk) == len(chunk_bytes)
    res_bk_rot = asyncio.run(
        ops_validator.validate(
            _vinput(
                "proc_ops06_rot",
                {
                    "backup_drill_receipt.json": _json_bytes(drill_receipt),
                    "chunks/noesis.duckdb.chunk": corrupted_chunk,
                },
            ),
            Check(
                "ops06_rot",
                OIKOS_OPS,
                parameters={"require_manifest": False, "backup_drill_path": "backup_drill_receipt.json", "require_backup_drill": True},
            ),
        )
    )
    assert res_bk_rot.status is CheckStatus.FAIL
    assert res_bk_rot.reason == "oikos_ops_backup_integrity_failed"
    assert "SAB-OPS-06" in res_bk_rot.stderr


def test_oikos_ops_sab_life_02_personal_vault_and_modulo_208_ed25519_purge() -> None:
    ops_validator = OikosOpsValidator()

    # SAB-LIFE-02: local-only personal_vault passes; cloud API egress fails with CUSTODY_EGRESS_DENIED
    vault_local = {
        "custody_tier": "personal_vault",
        "tlp_level": "TLP:RED",
        "llm_egress": "local_weights_only",
        "allow_cloud_llm": False,
        "net_egress_fqdns": [],
    }
    res_v_ok = asyncio.run(
        ops_validator.validate(
            _vinput(
                "proc_life02_ok",
                {
                    "vault_session.json": _json_bytes(vault_local),
                    "modulo.cycle_plan-v1.json": _json_bytes(_sample_cycle_plan()),
                },
            ),
            Check(
                "life02_ok",
                OIKOS_OPS,
                parameters={"require_manifest": False, "vault_session_path": "vault_session.json", "require_vault_policy": True},
            ),
        )
    )
    assert res_v_ok.status is CheckStatus.PASS, res_v_ok.stderr

    vault_cloud = copy.deepcopy(vault_local)
    vault_cloud["llm_egress"] = "anthropic"
    vault_cloud["allow_cloud_llm"] = True
    res_v_bad = asyncio.run(
        ops_validator.validate(
            _vinput("proc_life02_bad", {"vault_session.json": _json_bytes(vault_cloud)}),
            Check(
                "life02_bad",
                OIKOS_OPS,
                parameters={"require_manifest": False, "vault_session_path": "vault_session.json", "require_vault_policy": True},
            ),
        )
    )
    assert res_v_bad.status is CheckStatus.FAIL
    assert res_v_bad.reason == "oikos_ops_vault_egress_violation"
    assert CUSTODY_EGRESS_DENIED in res_v_bad.stderr

    # SAB-LIFE-05: UNSAT cycle plan rejected
    unsat_plan = copy.deepcopy(_sample_cycle_plan())
    unsat_plan["clingo_schedule_status"] = "UNSAT"
    res_unsat = asyncio.run(
        ops_validator.validate(
            _vinput("proc_life05", {"modulo.cycle_plan-v1.json": _json_bytes(unsat_plan)}),
            Check("life05", OIKOS_OPS, parameters={"require_manifest": False, "cycle_plan_path": "modulo.cycle_plan-v1.json"}),
        )
    )
    assert res_unsat.status is CheckStatus.FAIL
    assert "SAB-LIFE-05" in res_unsat.stderr

    # MODULO-208: Ed25519 signed /enclave-purge receipt verified against pinned public key
    seed = bytes(range(10, 42))
    pub_spki_b64 = base64.b64encode(ed25519.SPKI_PREFIX + ed25519.public_key(seed)).decode("ascii")
    purge_receipt = sign_enclave_purge_receipt(
        {
            "schema": ENCLAVE_PURGE_RECEIPT_SCHEMA,
            "enclave_id": "enclave-2026-12-client-alpha",
            "custody_tier": "engagement_airgap",
            "stores_purged": {
                "postgresql_rls": "shredded",
                "noesis_duckdb": "shredded",
                "praxis_bundles": "shredded",
            },
            "purged_at": "2026-12-25T22:00:00Z",
        },
        seed,
    )
    res_p_ok = asyncio.run(
        ops_validator.validate(
            _vinput("proc_purge_ok", {"enclave_purge_receipt.json": _json_bytes(purge_receipt)}),
            Check(
                "purge_ok",
                OIKOS_OPS,
                parameters={
                    "require_manifest": False,
                    "purge_receipt_path": "enclave_purge_receipt.json",
                    "require_purge_receipt": True,
                    "purge_public_key_b64": pub_spki_b64,
                },
            ),
        )
    )
    assert res_p_ok.status is CheckStatus.PASS, res_p_ok.stderr

    # Tampered purge receipt fails Ed25519 signature check
    tampered_purge = copy.deepcopy(purge_receipt)
    tampered_purge["enclave_id"] = "enclave-2026-12-other"
    res_p_bad = asyncio.run(
        ops_validator.validate(
            _vinput("proc_purge_bad", {"enclave_purge_receipt.json": _json_bytes(tampered_purge)}),
            Check(
                "purge_bad",
                OIKOS_OPS,
                parameters={
                    "require_manifest": False,
                    "purge_receipt_path": "enclave_purge_receipt.json",
                    "require_purge_receipt": True,
                    "purge_public_key_b64": pub_spki_b64,
                },
            ),
        )
    )
    assert res_p_bad.status is CheckStatus.FAIL
    assert res_p_bad.reason == "oikos_ops_purge_receipt_invalid"
    assert "MODULO-208" in res_p_bad.stderr


# ---------------------------------------------------------------------------
# Deliverable 4: Zero-Content Weaver OTel Registry & Flight Recorder
# ---------------------------------------------------------------------------


def test_weaver_otel_registry_morphe_oikos_and_forbidden_content_keys(tmp_path: Path) -> None:
    registry = load_otel_registry()

    expected_morphe_attrs = {
        "aristoteles.morphe.stage",
        "aristoteles.morphe.slack_ns",
        "aristoteles.morphe.cell_count",
        "aristoteles.morphe.drc_count",
        "aristoteles.morphe.lvs_count",
        "aristoteles.morphe.solver_runtime_ms",
        "aristoteles.morphe.custody_mode",
        "aristoteles.morphe.pdk_tier",
    }
    expected_oikos_attrs = {
        "aristoteles.oikos.heavy_solver_flock_wait_ms",
        "aristoteles.oikos.slice_name",
        "aristoteles.oikos.memory_usage_mib",
        "aristoteles.oikos.psi_some_avg10",
        "aristoteles.oikos.otlp_schema_violation_count",
    }
    expected_forbidden = {
        "aristoteles.morphe.nda_pdk_name",
        "aristoteles.morphe.proprietary_rtl_source",
        "aristoteles.life.journal_title",
        "aristoteles.life.raw_prompt_snippet",
        "aristoteles.oikos.raw_file_path",
    }

    assert expected_morphe_attrs <= set(registry.attributes)
    assert expected_oikos_attrs <= set(registry.attributes)
    assert expected_forbidden <= set(registry.forbidden)
    assert expected_forbidden <= FORBIDDEN_CONTENT_ATTRIBUTES

    # Restricted custody classes never forward remotely (OBS-INV-02)
    assert "pdk_nda_airgap" in RESTRICTED_CUSTODY_CLASSES
    assert "personal_vault" in RESTRICTED_CUSTODY_CLASSES
    assert not is_custody_forwardable({"aristoteles.custody.class": "pdk_nda_airgap"})
    assert not is_custody_forwardable({"aristoteles.custody.class": "personal_vault"})

    # Clean zero-content Morphe & Oikos spans pass Weaver validation
    proc_id = "proc_adr0018_0019_otel"
    root = root_trace_context(proc_id)
    child = root.child(seed="oikos-slice")
    spans = [
        FlightSpan(
            trace_id=root.trace_id,
            span_id=root.span_id,
            name="morphe/phys_place_route",
            attributes={
                "aristoteles.praxis.process_id": proc_id,
                "aristoteles.custody.class": "pdk_nda_airgap",
                "aristoteles.morphe.stage": "phys_place_route",
                "aristoteles.morphe.slack_ns": 0.14,
                "aristoteles.morphe.cell_count": 12400,
                "aristoteles.morphe.drc_count": 0,
                "aristoteles.morphe.lvs_count": 0,
                "aristoteles.morphe.solver_runtime_ms": 9800,
                "aristoteles.morphe.custody_mode": "pdk_nda_airgap",
                "aristoteles.morphe.pdk_tier": "commercial_nda_airgap",
            },
        ),
        FlightSpan(
            trace_id=child.trace_id,
            span_id=child.span_id,
            parent_span_id=root.span_id,
            name="oikos/slice_telemetry",
            attributes={
                "aristoteles.praxis.process_id": proc_id,
                "aristoteles.custody.class": "personal_vault",
                "aristoteles.oikos.heavy_solver_flock_wait_ms": 210,
                "aristoteles.oikos.slice_name": "oikos-solvers.slice",
                "aristoteles.oikos.memory_usage_mib": 4120,
                "aristoteles.oikos.psi_some_avg10": 1.25,
                "aristoteles.oikos.otlp_schema_violation_count": 0,
            },
        ),
    ]
    res = validate_spans_against_registry(spans)
    assert res.passed, [v.to_dict() for v in res.violations]

    # Strict OtlpFlightRecorder rejects every forbidden content key (OBS-INV-01 / SAB-OPS-04)
    strict_rec = OtlpFlightRecorder(proc_id, run_dir=tmp_path / "strict", environ={}, strict_content_policy=True)
    for forbidden_key in sorted(expected_forbidden):
        bad_span = FlightSpan(
            trace_id=root.trace_id,
            span_id=root.child(seed=forbidden_key).span_id,
            parent_span_id=root.span_id,
            name="sabotage/leak",
            attributes={
                "aristoteles.praxis.process_id": proc_id,
                "aristoteles.custody.class": "personal_vault",
                forbidden_key: "secret-content-value",
            },
        )
        with pytest.raises(ContentPolicyError) as exc_info:
            strict_rec.record_span(bad_span)
        assert forbidden_key in exc_info.value.forbidden_keys
        weaver_bad = validate_spans_against_registry([bad_span])
        assert not weaver_bad.passed
        assert any(v.code == "forbidden_attribute" and v.attribute == forbidden_key for v in weaver_bad.violations)

    # Non-strict scrubber drops forbidden keys and increments otlp_schema_violation_count (SAB-OPS-04)
    scrub_rec = OtlpFlightRecorder(proc_id, run_dir=tmp_path / "scrub", environ={}, strict_content_policy=False)
    scrubbed = scrub_rec.record_span(
        FlightSpan(
            trace_id=root.trace_id,
            span_id=root.span_id,
            name="sabotage/scrub",
            attributes={
                "aristoteles.praxis.process_id": proc_id,
                "aristoteles.custody.class": "personal_vault",
                "aristoteles.life.journal_title": "Private Q4 Journal",
                "aristoteles.oikos.raw_file_path": "/home/ik/private/ledger.db",
            },
        )
    )
    assert "aristoteles.life.journal_title" not in scrubbed.attributes
    assert "aristoteles.oikos.raw_file_path" not in scrubbed.attributes
    assert scrubbed.attributes["aristoteles.oikos.otlp_schema_violation_count"] == 2
    assert validate_spans_against_registry([scrubbed]).passed


# ---------------------------------------------------------------------------
# Host Registration & HeavyLock Wrapping
# ---------------------------------------------------------------------------


def test_host_registers_morphe_and_oikos_ops_validators_with_heavy_lock(tmp_path: Path) -> None:
    assert MORPHE_SIGNOFF_VALIDATOR in BUILTIN_VALIDATORS
    assert OIKOS_OPS_VALIDATOR in BUILTIN_VALIDATORS

    cfg = parse_host_config(
        {
            "data_dir": str(tmp_path / "host-data"),
            "clients": [{"id": "modulo", "token_sha256": token_digest(MODULO_TOKEN), "roles": ["admin"]}],
            "heavy_lock": {
                "lock_file": str(tmp_path / "heavy_solver.flock"),
                "slots": 1,
                "wait_seconds": 5.0,
            },
        }
    )
    host = build_host(cfg)
    try:
        assert MORPHE_SIGNOFF in host.kernel.validators
        assert OIKOS_OPS in host.kernel.validators
        assert isinstance(host.kernel.validators[MORPHE_SIGNOFF], HeavyLockedValidator)
        assert isinstance(host.kernel.validators[MORPHE_SIGNOFF].inner, MorpheValidator)
        assert isinstance(host.kernel.validators[OIKOS_OPS], OikosOpsValidator)
        assert host.heavy_lock is not None
        assert host.heavy_lock.matches(MORPHE_SIGNOFF)
    finally:
        host.close()
