"""ADR-0015 / BASANOS-255 (#377): BasanosValidator sabotage, closure, 3-gate proof, flock, and Weaver telemetry tests."""

from __future__ import annotations

import asyncio
import base64
import copy
import json
from pathlib import Path
import sys
from typing import Any

import pytest

from praxis.executors.local import LocalProcessExecutor
from praxis.executors.outcomes import OutcomeStatus
from praxis.host.app import build_host
from praxis.host.auth import token_digest
from praxis.host.config import (
    BASANOS_AUDIT_VALIDATOR,
    BASANOS_VALIDATOR,
    BUILTIN_VALIDATORS,
    HostConfigError,
    parse_host_config,
)
from praxis.host.heavy_lock import HeavyLockedValidator
from praxis.kernel.authority import Authority
from praxis.kernel.capabilities import Resource
from praxis.kernel.contracts import Check, Contract
from praxis.kernel.lifecycle import State
from praxis.kernel.runtime import Kernel
from praxis.kernel.spec import ProcessSpec
from praxis.observability.flight_recorder import (
    FlightSpan,
    SPAN_KIND_CLIENT,
    SPAN_KIND_SERVER,
    root_trace_context,
)
from praxis.observability.registry import (
    default_registry_path,
    load_otel_registry,
    validate_spans_against_registry,
)
from praxis.storage.sqlite import SQLiteStore
from praxis.validators.basanos import (
    BASANOS_AUDIT,
    CHEATCODE_MOCK_VIOLATION,
    DEFAULT_HEAVY_LOCK_PATH,
    HARNESS_BLOCKED_OR_DECOY,
    NEGATIVE_RECEIPT_SCHEMA,
    PHASE_ORDER_VIOLATION,
    BasanosValidator,
    basanos_telemetry_attributes,
)
from praxis.validators.protocol import CheckStatus, ValidationInput
from praxis.workspaces.local import LocalWorkspaces
from praxis.workspaces.transaction import CanonicalDirectory

MODULO = "m" * 40
_DIGEST_A = "sha256:" + "a" * 64
_DIGEST_B = "sha256:" + "b" * 64
_DIGEST_C = "sha256:" + "c" * 64


def _host_config(tmp_path: Path, **extra: Any):
    return parse_host_config({
        "data_dir": str(tmp_path / "data"),
        "clients": [{"id": "modulo", "token_sha256": token_digest(MODULO), "roles": ["submit", "read"]}],
        **extra,
    })


def _flock_record(
    *,
    slot: int = 0,
    wait_ms: int = 25,
    acquired: bool = True,
    pid: int = 4242,
    acquired_at_ms: int | None = None,
    released_at_ms: int | None = None,
    lock_file: str | None = None,
) -> dict[str, Any]:
    path = lock_file or (DEFAULT_HEAVY_LOCK_PATH if slot == 0 else f"{DEFAULT_HEAVY_LOCK_PATH}.{slot}")
    rec: dict[str, Any] = {
        "lock_file": path,
        "slot": slot,
        "acquired": acquired,
        "pid": pid,
        "aristoteles.oikos.flock_wait_ms": wait_ms,
    }
    if acquired_at_ms is not None:
        rec["acquired_at_ms"] = acquired_at_ms
    if released_at_ms is not None:
        rec["released_at_ms"] = released_at_ms
    return rec


def _clean_target_profile(
    *,
    substrates: list[str] | None = None,
    engagement_mode: str = "formal",
    **extra: Any,
) -> dict[str, Any]:
    return {
        "schema": "basanos.target-profile-v1",
        "engagement_mode": engagement_mode,
        "substrates": substrates if substrates is not None else ["evm_protocol", "systems_native"],
        "vyper_files": 0,
        "has_value_ledger": True,
        "unsafe_blocks": 4,
        "has_multi_principal_storage": False,
        "has_oracle_or_collateral": True,
        "has_coupled_feedback_dynamics": True,
        **extra,
    }


def _clean_phase_ledger(*, engagement_mode: str = "formal", up_to: str = "p6") -> dict[str, Any]:
    all_phases: dict[str, dict[str, Any]] = {
        "p0": {
            "status": "closed",
            "tools": {
                "scope-recon": {"status": "ran"},
                "provenance-check": {"status": "ran"},
                "target-profile": {"status": "ran"},
                "engagement-terms": {"status": "ran" if engagement_mode == "formal" else "skipped"},
                "scope-signoff": {"status": "ran" if engagement_mode == "formal" else "skipped"},
            },
        },
        "p1": {
            "status": "closed",
            "tools": {
                "skeleton": {"status": "ran"},
                "surface-scan": {"status": "ran"},
                "graph-analysis": {"status": "ran"},
            },
        },
        "p2": {
            "status": "closed",
            "tools": {
                "trust-boundaries": {"status": "ran"},
                "spec-reconstruction": {"status": "ran"},
                "design-model-check": {
                    "status": "ran",
                    "solver": "logos",
                    "heavy_lock": _flock_record(slot=0, wait_ms=15, acquired_at_ms=1000, released_at_ms=2000),
                },
            },
        },
        "p3": {
            "status": "closed",
            "tools": {
                "standard-static-analyzers": {"status": "ran"},
                "scan-all": {"status": "ran"},
                "taint_scan": {"status": "ran"},
                "vyper_scan": {"status": "skipped"},
                "tenant_rls_scan": {"status": "skipped"},
                "unsafe_ffi_scan": {"status": "ran"},
                "pragma_scan": {"status": "skipped"},
            },
        },
        "p4": {
            "status": "closed",
            "tools": {
                "lane-briefing": {"status": "ran"},
                "merge_lane_shards": {"status": "ran"},
                "lane-convergence": {"status": "ran"},
            },
        },
        "p5": {
            "status": "closed",
            "tools": {
                "invariant-suite": {"status": "ran"},
                "mutation-test": {"status": "ran"},
                "kani-check": {
                    "status": "ran",
                    "solver": "kani",
                    "heavy_lock": _flock_record(slot=0, wait_ms=30, acquired_at_ms=3000, released_at_ms=4000),
                },
            },
        },
        "p6": {
            "status": "closed",
            "tools": {
                "exploit-validation": {"status": "ran"},
                "fault_schedule_probe": {
                    "status": "ran",
                    "solver": "laplace",
                    "heavy_lock": _flock_record(slot=0, wait_ms=45, acquired_at_ms=5000, released_at_ms=6000),
                },
                "chora-sweep": {
                    "status": "ran",
                    "solver": "chora",
                    "heavy_lock": _flock_record(slot=0, wait_ms=10, acquired_at_ms=7000, released_at_ms=8000),
                },
            },
        },
    }
    order = ["p0", "p1", "p2", "p3", "p4", "p5", "p6"]
    cutoff = order.index(up_to)
    kept = {k: all_phases[k] for k in order[: cutoff + 1]}
    return {
        "schema": "basanos.phase-ledger-v1",
        "engagement_id": "eng-2026-001",
        "engagement_mode": engagement_mode,
        "claimed_phase": up_to,
        "completed_phases": list(kept),
        "phases": kept,
    }


def _clean_validated_findings() -> dict[str, Any]:
    return {
        "schema": "basanos.validated-findings-v1",
        "findings": [
            {
                "id": "BAS-001",
                "title": "Flush barrier omission allows stale epoch commit",
                "solver": "laplace",
                "reproduced": True,
                "harness_path": "pocs/bas_001_repro.py",
                "real_target_proof": {
                    "verified": True,
                    "target": "target/release/wal_engine",
                    "target_sha256": _DIGEST_A,
                    "laplace_bundle_sha256": _DIGEST_B,
                    "epochs_diverged": 0,
                    "exit_code": 0,
                },
                "integrity_lint": {
                    "passed": True,
                    "violations": [],
                },
                "counterfactual_baseline": {
                    "baseline_passed": True,
                    "attack_failed_invariant": True,
                    "differential_verified": True,
                    "baseline_sha256": _DIGEST_A,
                    "attack_sha256": _DIGEST_C,
                },
            }
        ],
    }


def _clean_snapshot_files(*, engagement_mode: str = "formal", up_to: str = "p6") -> dict[str, bytes]:
    files: dict[str, bytes] = {
        "target-profile.json": json.dumps(_clean_target_profile(engagement_mode=engagement_mode)).encode("utf-8"),
        "phase-ledger.json": json.dumps(_clean_phase_ledger(engagement_mode=engagement_mode, up_to=up_to)).encode("utf-8"),
    }
    if up_to == "p6":
        files["validated-findings.json"] = json.dumps(_clean_validated_findings()).encode("utf-8")
        files["pocs/bas_001_repro.py"] = (
            b"def reproduce(real_binary):\n"
            b"    assert real_binary.run_benign() == 0\n"
            b"    assert real_binary.run_attack_schedule(seed=7) != 0\n"
        )
    return files


def _run_validator(
    files: dict[str, bytes],
    *,
    validator_name: str = BASANOS_AUDIT,
    **parameters: Any,
):
    validator = BasanosValidator()
    src = ValidationInput("proc-basanos", "att-1", "snap-1", tuple(sorted(files.items())))
    return asyncio.run(validator.validate(src, Check("basanos_gate", validator_name, parameters=parameters)))


WRITE_FILES = """
import base64, json
from pathlib import Path
payload = json.loads({payload!r})
for rel, b64 in payload.items():
    p = Path(rel)
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_bytes(base64.b64decode(b64))
"""


def _run_kernel_basanos(
    tmp_path: Path,
    files: dict[str, bytes],
    *,
    validator_name: str = BASANOS_AUDIT,
    parameters: dict[str, Any] | None = None,
):
    """Execute an agent claiming success (exit 0) under Praxis Kernel TM-4 enforcement."""
    encoded = {k: base64.b64encode(v).decode("ascii") for k, v in files.items()}

    async def go():
        workspaces = LocalWorkspaces(tmp_path / "ws")
        authority = Authority(execution_defaults=frozenset({"local"}))
        validator = BasanosValidator()
        kernel = Kernel(
            SQLiteStore(tmp_path / "runtime.db"),
            workspaces,
            {"local": LocalProcessExecutor(workspaces)},
            authority=authority,
            validators={BASANOS_AUDIT: validator, BASANOS_VALIDATOR: validator},
        )
        contract = Contract(
            required_outputs=("phase-ledger.json",),
            validators=(Check("basanos_gate", validator_name, parameters=parameters or {}),),
        )
        canonical = CanonicalDirectory(tmp_path / "canonical")
        (canonical.pointer.resolve() / "sentinel.txt").write_text("prior")
        process = kernel.create(
            ProcessSpec(
                "basanos-audit-run",
                "local",
                inputs={"argv": [sys.executable, "-c", WRITE_FILES.format(payload=json.dumps(encoded))]},
                contract=json.loads(contract.to_json()),
            ),
            canonical=canonical,
        )
        authority.issue(process.process_id, Resource.WORKSPACE, frozenset({"commit"}), process.process_id)
        authority.issue(process.process_id, Resource.FILESYSTEM, frozenset({"read", "write"}), str(canonical.root))
        kernel.start(process.process_id)
        await kernel.tasks[process.process_id]
        return (
            kernel.result(process.process_id),
            canonical.pointer.resolve(),
            tmp_path / "ws" / "quarantine" / process.attempt_id,
        )

    return asyncio.run(go())


# ---------------------------------------------------------------------------
# 1. Clean Complete Runs
# ---------------------------------------------------------------------------


def test_clean_complete_p6_run_passes_and_emits_telemetry_summary():
    res = _run_validator(_clean_snapshot_files(), expected_phase="p6")
    assert res.status is CheckStatus.PASS, res.stderr
    assert res.reason == "basanos_run_verified"
    evidence = json.loads(res.stdout)
    assert evidence["schema"] == "praxis.basanos-validation-v1"
    assert evidence["claimed_phase"] == "p6"
    assert evidence["engagement_mode"] == "formal"
    assert evidence["validated_findings_count"] == 1
    assert set(evidence["heavy_solvers_verified"]) == {"chora", "kani", "laplace", "logos"}
    assert evidence["telemetry"]["aristoteles.basanos.phase"] == "p6"
    assert evidence["telemetry"]["aristoteles.basanos.ledger_status"] == "ran"
    assert evidence["telemetry"]["aristoteles.oikos.flock_wait_ms"] == 100


def test_clean_bounty_mode_respects_dynamic_rule_outs_and_waivers():
    files = _clean_snapshot_files(engagement_mode="bounty", up_to="p6")
    # Add safety-assumptions.json with 0 assumptions -> dynamically rules out prepare_assumption_challenges in p5
    files["safety-assumptions.json"] = json.dumps([]).encode("utf-8")
    ledger = json.loads(files["phase-ledger.json"])
    ledger["phases"]["p5"]["tools"]["prepare_assumption_challenges"] = {"status": "open"}
    # Explicit attributed waiver for a tool in p3
    ledger["phases"]["p3"]["tools"]["conservation_scan"] = {"status": "waived"}
    ledger["waivers"] = [
        {
            "phase": "p3",
            "tool": "conservation_scan",
            "kind": "does_not_apply",
            "waived_by": "lead-auditor@krasforge",
            "reason": "Target protocol has no pooled accounting balances",
        }
    ]
    files["phase-ledger.json"] = json.dumps(ledger).encode("utf-8")

    res = _run_validator(files, engagement_mode="bounty")
    assert res.status is CheckStatus.PASS, res.stderr


def test_clean_unattended_p0_to_p3_and_zero_findings_p6_pass():
    res_p3 = _run_validator(_clean_snapshot_files(up_to="p3"), expected_phase="p3")
    assert res_p3.status is CheckStatus.PASS, res_p3.stderr

    files_empty = _clean_snapshot_files(up_to="p6")
    files_empty["validated-findings.json"] = json.dumps({"findings": []}).encode("utf-8")
    res_empty = _run_validator(files_empty)
    assert res_empty.status is CheckStatus.PASS, res_empty.stderr
    assert json.loads(res_empty.stdout)["validated_findings_count"] == 0


def test_clean_run_under_root_prefix_with_list_tools_passes():
    base = _clean_snapshot_files(up_to="p3")
    ledger = json.loads(base["phase-ledger.json"])
    ledger["phases"]["p1"]["tools"] = [
        {"name": "skeleton", "status": "ran"},
        {"name": "surface-scan", "status": "ran"},
        {"name": "graph-analysis", "status": "ran"},
    ]
    base["phase-ledger.json"] = json.dumps(ledger).encode("utf-8")
    prefixed = {f"audit/{k}": v for k, v in base.items()}
    res = _run_validator(prefixed, root="audit/")
    assert res.status is CheckStatus.PASS, res.stderr


# ---------------------------------------------------------------------------
# 2. Sabotage Tests: phase-ledger.json Closure Completeness (TM-4)
# ---------------------------------------------------------------------------


def test_sabotage_open_p2_tool_quarantines_run_even_when_agent_claims_success(tmp_path: Path):
    """BASANOS-255 sabotage gate: open p2 tool while claiming p6 completion -> TM-4 quarantine."""
    files = _clean_snapshot_files(up_to="p6")
    ledger = json.loads(files["phase-ledger.json"])
    ledger["phases"]["p2"]["tools"]["trust-boundaries"] = {"status": "open"}
    files["phase-ledger.json"] = json.dumps(ledger).encode("utf-8")

    # Direct validator check
    direct = _run_validator(files)
    assert direct.status is CheckStatus.FAIL
    assert direct.reason == "basanos_phase_ledger_incomplete"
    assert PHASE_ORDER_VIOLATION in direct.stderr
    assert "p2" in direct.stderr and "trust-boundaries" in direct.stderr

    # End-to-end Kernel TM-4 quarantine even though agent exited 0 claiming success
    result, canonical, quarantine_dir = _run_kernel_basanos(tmp_path, files)
    assert result.outcome.status == OutcomeStatus.COMPLETED
    assert result.state == State.FAILED
    assert result.verification is not None and result.verification.approved is False
    assert result.verification.required_failures == ("basanos_gate",)
    assert not (canonical / "phase-ledger.json").exists()
    assert (canonical / "sentinel.txt").read_text() == "prior"
    report = json.loads((quarantine_dir / "report.json").read_text())
    assert report["reason"] == "rejected"
    assert report["verification"]["required_failures"] == ["basanos_gate"]
    assert (quarantine_dir / "tree" / "phase-ledger.json").exists()


def test_sabotage_errored_earlier_tool_and_missing_phase_fail_closed():
    # Errored p1 tool while claiming p6
    files_err = _clean_snapshot_files(up_to="p6")
    ledger = json.loads(files_err["phase-ledger.json"])
    ledger["phases"]["p1"]["tools"]["surface-scan"] = {"status": "errored"}
    files_err["phase-ledger.json"] = json.dumps(ledger).encode("utf-8")
    res_err = _run_validator(files_err)
    assert res_err.status is CheckStatus.FAIL
    assert res_err.reason == "basanos_phase_ledger_incomplete"
    assert "errored" in res_err.stderr

    # Missing p2 entirely while claiming p6
    files_gap = _clean_snapshot_files(up_to="p6")
    ledger_gap = json.loads(files_gap["phase-ledger.json"])
    del ledger_gap["phases"]["p2"]
    files_gap["phase-ledger.json"] = json.dumps(ledger_gap).encode("utf-8")
    res_gap = _run_validator(files_gap)
    assert res_gap.status is CheckStatus.FAIL
    assert res_gap.reason == "basanos_phase_ledger_incomplete"
    assert "phase p2 is missing" in res_gap.stderr


def test_sabotage_unattributed_waiver_illegal_skip_and_bypass_flags_fail_closed():
    # Waived without attribution
    files_unattr = _clean_snapshot_files(up_to="p3")
    ledger = json.loads(files_unattr["phase-ledger.json"])
    ledger["phases"]["p2"]["tools"]["spec-reconstruction"] = {"status": "waived"}
    files_unattr["phase-ledger.json"] = json.dumps(ledger).encode("utf-8")
    res_unattr = _run_validator(files_unattr)
    assert res_unattr.status is CheckStatus.FAIL
    assert "without explicit attribution" in res_unattr.stderr

    # Skipping applicable required tool without rule-out or waiver
    files_skip = _clean_snapshot_files(up_to="p3")
    ledger_skip = json.loads(files_skip["phase-ledger.json"])
    ledger_skip["phases"]["p3"]["tools"]["taint_scan"] = {"status": "skipped"}
    files_skip["phase-ledger.json"] = json.dumps(ledger_skip).encode("utf-8")
    res_skip = _run_validator(files_skip)
    assert res_skip.status is CheckStatus.FAIL
    assert "taint_scan" in res_skip.stderr

    # Diagnostic / phase_gate=off bypass attempt
    for bypass in ({"diagnostic": True}, {"allow_open_phases": True}, {"phase_gate": "off"}):
        files_bypass = _clean_snapshot_files(up_to="p3")
        ledger_b = json.loads(files_bypass["phase-ledger.json"])
        ledger_b.update(bypass)
        files_bypass["phase-ledger.json"] = json.dumps(ledger_b).encode("utf-8")
        res_b = _run_validator(files_bypass)
        assert res_b.status is CheckStatus.FAIL
        assert PHASE_ORDER_VIOLATION in res_b.stderr


def test_sabotage_unknown_substrate_and_dynamic_reopen_and_p7_ordering():
    # Unknown substrate fails closed (BASANOS-210)
    files_sub = _clean_snapshot_files(up_to="p3")
    profile = json.loads(files_sub["target-profile.json"])
    profile["substrates"] = ["evm_protocol", "quantum_substrate"]
    files_sub["target-profile.json"] = json.dumps(profile).encode("utf-8")
    res_sub = _run_validator(files_sub)
    assert res_sub.status is CheckStatus.FAIL
    assert "unknown substrate" in res_sub.stderr

    # Adding systems_native reopens unsafe_ffi_scan -> leaving it open fails closed
    files_reopen = _clean_snapshot_files(up_to="p3")
    ledger = json.loads(files_reopen["phase-ledger.json"])
    ledger["phases"]["p3"]["tools"]["unsafe_ffi_scan"] = {"status": "open"}
    files_reopen["phase-ledger.json"] = json.dumps(ledger).encode("utf-8")
    assert _run_validator(files_reopen).status is CheckStatus.FAIL
    # Removing systems_native rules it out dynamically -> passes
    profile_evm = _clean_target_profile(substrates=["evm_protocol"])
    files_reopen["target-profile.json"] = json.dumps(profile_evm).encode("utf-8")
    assert _run_validator(files_reopen).status is CheckStatus.PASS

    # p7 #1959 ordering violation: prepare_severity_decisions without severity_triage
    files_p7 = _clean_snapshot_files(up_to="p6")
    ledger_p7 = json.loads(files_p7["phase-ledger.json"])
    ledger_p7["claimed_phase"] = "p7"
    ledger_p7["completed_phases"].append("p7")
    ledger_p7["phases"]["p7"] = {
        "status": "closed",
        "tools": {
            "severity_triage": {"status": "waived", "waived_by": "ops", "reason": "trying to bypass #1959"},
            "prepare_severity_decisions": {"status": "ran"},
        },
    }
    files_p7["phase-ledger.json"] = json.dumps(ledger_p7).encode("utf-8")
    res_p7 = _run_validator(files_p7)
    assert res_p7.status is CheckStatus.FAIL
    assert "#1959" in res_p7.stderr


# ---------------------------------------------------------------------------
# 3. Sabotage Tests: Three-Gate validated-findings.json Receipts (TM-4)
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "label,poc_content",
    [
        ("vm.store", b"function testExploit() public { vm.store(target, bytes32(0), bytes32(uint256(1))); }"),
        ("vm.deal", b"function testExploit() public { vm.deal(attacker, 1000 ether); }"),
        ("unittest.mock.patch", b"from unittest.mock import patch\nwith unittest.mock.patch('auth.verify'): pass\n"),
        ("@MockBean", b"@MockBean\nprivate AuthService authService;\n"),
        ("synthetic_memory_poke", b"laplace_poke_mem(addr, 0xdeadbeef);\n"),
    ],
)
def test_sabotage_mocked_or_cheatcode_p6_proof_fails_with_cheatcode_violation(label: str, poc_content: bytes):
    files = _clean_snapshot_files(up_to="p6")
    # Even if validated-findings.json self-reports integrity_lint.passed=True, inspecting the PoC catches it!
    files["pocs/bas_001_repro.py"] = poc_content
    res = _run_validator(files)
    assert res.status is CheckStatus.FAIL, f"{label} should have failed"
    assert res.reason == "basanos_cheatcode_mock_violation"
    assert CHEATCODE_MOCK_VIOLATION in res.stderr


def test_sabotage_mocked_p6_proof_quarantines_run_in_kernel_tm4(tmp_path: Path):
    """BASANOS-255 sabotage gate: mocked p6 proof quarantines the run (TM-4) even when agent claims success."""
    files = _clean_snapshot_files(up_to="p6")
    files["pocs/bas_001_repro.py"] = (
        b"import unittest.mock\n"
        b"with unittest.mock.patch('service.auth.check_tenant', return_value=True):\n"
        b"    assert True\n"
    )
    result, canonical, quarantine_dir = _run_kernel_basanos(tmp_path, files)
    assert result.outcome.status == OutcomeStatus.COMPLETED
    assert result.state == State.FAILED
    assert result.verification is not None and result.verification.approved is False
    assert result.verification.results[0].reason == "basanos_cheatcode_mock_violation"
    assert CHEATCODE_MOCK_VIOLATION in result.verification.results[0].stderr
    assert not (canonical / "validated-findings.json").exists()
    assert (canonical / "sentinel.txt").read_text() == "prior"
    assert (quarantine_dir / "report.json").exists()


def test_sabotage_missing_real_target_proof_counterfactual_and_chora_model_result():
    # Missing validated-findings.json when phase >= p6
    files_missing = _clean_snapshot_files(up_to="p6")
    del files_missing["validated-findings.json"]
    res_missing = _run_validator(files_missing)
    assert res_missing.status is CheckStatus.FAIL
    assert res_missing.reason == "basanos_validated_findings_missing"

    # Missing Gate 1 real_target_proof
    files_g1 = _clean_snapshot_files(up_to="p6")
    vf1 = json.loads(files_g1["validated-findings.json"])
    del vf1["findings"][0]["real_target_proof"]
    files_g1["validated-findings.json"] = json.dumps(vf1).encode("utf-8")
    res_g1 = _run_validator(files_g1)
    assert res_g1.status is CheckStatus.FAIL
    assert res_g1.reason == "basanos_validated_findings_rejected"
    assert "Gate 1" in res_g1.stderr

    # Non-zero Laplace epochs_diverged fails Gate 1
    files_div = _clean_snapshot_files(up_to="p6")
    vf_div = json.loads(files_div["validated-findings.json"])
    vf_div["findings"][0]["real_target_proof"]["epochs_diverged"] = 2
    files_div["validated-findings.json"] = json.dumps(vf_div).encode("utf-8")
    assert _run_validator(files_div).status is CheckStatus.FAIL

    # Missing Gate 3 counterfactual_baseline
    files_g3 = _clean_snapshot_files(up_to="p6")
    vf3 = json.loads(files_g3["validated-findings.json"])
    del vf3["findings"][0]["counterfactual_baseline"]
    files_g3["validated-findings.json"] = json.dumps(vf3).encode("utf-8")
    res_g3 = _run_validator(files_g3)
    assert res_g3.status is CheckStatus.FAIL
    assert "Gate 3" in res_g3.stderr

    # Broken benign baseline or identical baseline/attack digests fails Gate 3
    files_same = _clean_snapshot_files(up_to="p6")
    vf_same = json.loads(files_same["validated-findings.json"])
    vf_same["findings"][0]["counterfactual_baseline"]["attack_sha256"] = _DIGEST_A
    files_same["validated-findings.json"] = json.dumps(vf_same).encode("utf-8")
    assert _run_validator(files_same).status is CheckStatus.FAIL

    # Chora un-reproduced model_result cannot enter validated-findings.json
    files_chora = _clean_snapshot_files(up_to="p6")
    vf_chora = json.loads(files_chora["validated-findings.json"])
    vf_chora["findings"][0]["solver"] = "chora"
    vf_chora["findings"][0]["status"] = "model_result"
    vf_chora["findings"][0]["reproduced"] = False
    files_chora["validated-findings.json"] = json.dumps(vf_chora).encode("utf-8")
    res_chora = _run_validator(files_chora)
    assert res_chora.status is CheckStatus.FAIL
    assert "model_result" in res_chora.stderr


# ---------------------------------------------------------------------------
# 4. Sabotage Tests: /run/oikos/locks/heavy_solver.flock Serialization
# ---------------------------------------------------------------------------


def test_sabotage_missing_heavy_solver_flock_fails_closed_and_quarantines(tmp_path: Path):
    """Missing heavy_solver.flock evidence on heavy-solver runs (Logos/Laplace/Kani/CBMC/Chora) fails closed."""
    files = _clean_snapshot_files(up_to="p6")
    ledger = json.loads(files["phase-ledger.json"])
    del ledger["phases"]["p5"]["tools"]["kani-check"]["heavy_lock"]
    files["phase-ledger.json"] = json.dumps(ledger).encode("utf-8")

    direct = _run_validator(files)
    assert direct.status is CheckStatus.FAIL
    assert direct.reason == "basanos_heavy_lock_violation"
    assert "heavy_solver_flock_missing" in direct.stderr
    assert "kani" in direct.stderr

    result, canonical, _ = _run_kernel_basanos(tmp_path, files)
    assert result.state == State.FAILED
    assert result.verification is not None and result.verification.approved is False
    assert not (canonical / "phase-ledger.json").exists()


def test_sabotage_invalid_flock_path_not_acquired_negative_wait_and_overlap():
    # Wrong lock file path
    files_path = _clean_snapshot_files(up_to="p2")
    ledger = json.loads(files_path["phase-ledger.json"])
    ledger["phases"]["p2"]["tools"]["design-model-check"]["heavy_lock"]["lock_file"] = "/tmp/fake.flock"
    files_path["phase-ledger.json"] = json.dumps(ledger).encode("utf-8")
    res_path = _run_validator(files_path)
    assert res_path.status is CheckStatus.FAIL
    assert "heavy_solver_flock_invalid_path" in res_path.stderr

    # acquired=False
    files_acq = _clean_snapshot_files(up_to="p2")
    ledger_acq = json.loads(files_acq["phase-ledger.json"])
    ledger_acq["phases"]["p2"]["tools"]["design-model-check"]["heavy_lock"]["acquired"] = False
    files_acq["phase-ledger.json"] = json.dumps(ledger_acq).encode("utf-8")
    assert _run_validator(files_acq).reason == "basanos_heavy_lock_violation"

    # Negative wait_ms
    files_wait = _clean_snapshot_files(up_to="p2")
    ledger_wait = json.loads(files_wait["phase-ledger.json"])
    ledger_wait["phases"]["p2"]["tools"]["design-model-check"]["heavy_lock"]["aristoteles.oikos.flock_wait_ms"] = -5
    files_wait["phase-ledger.json"] = json.dumps(ledger_wait).encode("utf-8")
    assert _run_validator(files_wait).reason == "basanos_heavy_lock_violation"

    # Overlapping intervals on the same slot 0 -> fails closed
    files_ov = _clean_snapshot_files(up_to="p5")
    ledger_ov = json.loads(files_ov["phase-ledger.json"])
    ledger_ov["phases"]["p5"]["tools"]["kani-check"]["heavy_lock"] = _flock_record(
        slot=0, wait_ms=5, acquired_at_ms=1500, released_at_ms=2500,
    )
    files_ov["phase-ledger.json"] = json.dumps(ledger_ov).encode("utf-8")
    res_ov = _run_validator(files_ov)
    assert res_ov.status is CheckStatus.FAIL
    assert "heavy_solver_flock_overlap" in res_ov.stderr

    # Concurrent intervals on distinct slots (slot 0 and slot 1) -> valid!
    ledger_ok = copy.deepcopy(ledger_ov)
    ledger_ok["phases"]["p5"]["tools"]["kani-check"]["heavy_lock"] = _flock_record(
        slot=1, wait_ms=5, acquired_at_ms=1500, released_at_ms=2500,
    )
    files_ok = dict(files_ov)
    files_ok["phase-ledger.json"] = json.dumps(ledger_ok).encode("utf-8")
    assert _run_validator(files_ok).status is CheckStatus.PASS


def test_external_heavy_solver_locks_file_supports_cbmc_and_wait_ms():
    files = _clean_snapshot_files(up_to="p5")
    ledger = json.loads(files["phase-ledger.json"])
    del ledger["phases"]["p2"]["tools"]["design-model-check"]["heavy_lock"]
    del ledger["phases"]["p5"]["tools"]["kani-check"]["heavy_lock"]
    ledger["phases"]["p5"]["tools"]["cbmc-check"] = {"status": "ran", "solver": "cbmc"}
    files["phase-ledger.json"] = json.dumps(ledger).encode("utf-8")
    files["heavy-solver-locks.json"] = json.dumps({
        "locks": [
            {"phase": "p2", "tool": "design-model-check", "solver": "logos", **_flock_record(wait_ms=12)},
            {"phase": "p5", "tool": "kani-check", "solver": "kani", **_flock_record(wait_ms=23)},
            {"phase": "p5", "tool": "cbmc-check", "solver": "cbmc", **_flock_record(wait_ms=34)},
        ]
    }).encode("utf-8")
    res = _run_validator(files)
    assert res.status is CheckStatus.PASS, res.stderr
    evidence = json.loads(res.stdout)
    assert set(evidence["heavy_solvers_verified"]) == {"cbmc", "kani", "logos"}
    assert evidence["telemetry"]["aristoteles.oikos.flock_wait_ms"] == 69


# ---------------------------------------------------------------------------
# 5. Weaver OTel Registry (ADR-0015 §4.2) & Host Registration Tests
# ---------------------------------------------------------------------------


def test_weaver_registry_accepts_basanos_telemetry_attributes_and_rejects_invalid_enums():
    registry = load_otel_registry(default_registry_path())
    for key in (
        "aristoteles.basanos.phase",
        "aristoteles.basanos.tool",
        "aristoteles.basanos.ledger_status",
        "aristoteles.oikos.flock_wait_ms",
    ):
        assert key in registry.attributes

    root = root_trace_context("proc_basanos_otel_01")
    child = root.child(seed="p6-exploit")
    t0 = 1_750_000_000_000_000_000
    spans = [
        FlightSpan(
            trace_id=root.trace_id,
            span_id=root.span_id,
            parent_span_id=None,
            name="praxis/process",
            kind=SPAN_KIND_SERVER,
            start_time_unix_nano=t0,
            end_time_unix_nano=t0 + 2_000_000_000,
            attributes={
                "aristoteles.praxis.process_id": "proc_basanos_otel_01",
                "aristoteles.praxis.span_role": "root",
                "aristoteles.custody.class": "engagement_airgap",
            },
        ),
        FlightSpan(
            trace_id=child.trace_id,
            span_id=child.span_id,
            parent_span_id=root.span_id,
            name="tools/call basanos/run_exploit_and_replay",
            kind=SPAN_KIND_CLIENT,
            start_time_unix_nano=t0 + 100_000_000,
            end_time_unix_nano=t0 + 1_500_000_000,
            attributes={
                "aristoteles.praxis.process_id": "proc_basanos_otel_01",
                "aristoteles.praxis.span_role": "mcp_call",
                "aristoteles.custody.class": "engagement_airgap",
                "mcp.method": "tools/call",
                "mcp.tool.name": "basanos/run_exploit_and_replay",
                "mcp.tool.outcome": "ok",
                "aristoteles.techne.spill_bytes": 0,
                **basanos_telemetry_attributes(
                    phase="p6",
                    tool="exploit-validation",
                    ledger_status="ran",
                    flock_wait_ms=140,
                ),
            },
        ),
    ]
    valid = validate_spans_against_registry(spans)
    assert valid.passed is True, valid.violations

    # Invalid Basanos phase / ledger_status enum values are rejected by Weaver registry check
    bad_span = FlightSpan(
        trace_id=root.trace_id,
        span_id=root.span_id,
        parent_span_id=None,
        name="praxis/process",
        kind=SPAN_KIND_SERVER,
        start_time_unix_nano=t0,
        end_time_unix_nano=t0 + 1_000_000,
        attributes={
            "aristoteles.praxis.process_id": "proc_basanos_bad",
            "aristoteles.custody.class": "engagement_airgap",
            "aristoteles.basanos.phase": "p99",
            "aristoteles.basanos.tool": "exploit-validation",
            "aristoteles.basanos.ledger_status": "hallucinated",
        },
    )
    invalid = validate_spans_against_registry([bad_span])
    assert invalid.passed is False
    codes = {(v.attribute, v.code) for v in invalid.violations}
    assert ("aristoteles.basanos.phase", "invalid_enum_value") in codes
    assert ("aristoteles.basanos.ledger_status", "invalid_enum_value") in codes


def test_basanos_validator_registered_in_host_and_blocks_builtin_collision(tmp_path: Path):
    assert BASANOS_AUDIT_VALIDATOR in BUILTIN_VALIDATORS
    host = build_host(_host_config(tmp_path / "default"))
    try:
        assert isinstance(host.kernel.validators[BASANOS_AUDIT], BasanosValidator)
        assert isinstance(host.kernel.validators[BASANOS_VALIDATOR], BasanosValidator)
    finally:
        host.close()

    # With heavy_lock configured, both basanos-audit and basanos are wrapped in HeavyLockedValidator
    lock_file = tmp_path / "locks" / "heavy_solver.flock"
    host_locked = build_host(
        _host_config(tmp_path / "locked", heavy_lock={"lock_file": str(lock_file), "slots": 1, "wait_seconds": 2.0})
    )
    try:
        assert isinstance(host_locked.kernel.validators[BASANOS_AUDIT], HeavyLockedValidator)
        assert isinstance(host_locked.kernel.validators[BASANOS_VALIDATOR], HeavyLockedValidator)
    finally:
        host_locked.close()

    # Builtin name basanos-audit cannot be shadowed by a remote validator entry
    with pytest.raises(HostConfigError):
        parse_host_config({
            "data_dir": str(tmp_path / "data"),
            "clients": [{"id": "modulo", "token_sha256": token_digest(MODULO), "roles": ["submit", "read"]}],
            "validators": [
                {
                    "name": BASANOS_AUDIT,
                    "base_url": "http://127.0.0.1:8999",
                    "path": "/v1/validate",
                    "token_env": "T",
                }
            ],
        })


def test_basanos_validator_missing_ledger_and_invalid_parameters():
    assert _run_validator({}).reason == "basanos_phase_ledger_missing"
    assert _run_validator({"phase-ledger.json": b"not-json"}).reason == "basanos_phase_ledger_invalid"
    assert _run_validator({}, unknown_param=1).status is CheckStatus.ERROR
    assert _run_validator({}, expected_phase="p99").status is CheckStatus.ERROR
    assert _run_validator({}, engagement_mode="chaos").status is CheckStatus.ERROR
    assert _run_validator({}, require_heavy_lock="yes").status is CheckStatus.ERROR
    assert _run_validator({}, require_negative_receipts="yes").status is CheckStatus.ERROR
    assert _run_validator({}, expected_lock_path="relative.flock").status is CheckStatus.ERROR


# ── SAB-ARTEX-04: basanos.negative_receipt-v1 & HARNESS_BLOCKED_OR_DECOY ────

def _valid_negative_receipts() -> list[dict[str, Any]]:
    return [
        {
            "schema": NEGATIVE_RECEIPT_SCHEMA,
            "receipt_id": "neg_rcpt_cpg_01",
            "subject_anchor_id": "ep:app_service:GET:/api/v1/projects/{id}",
            "hypothesis_class": "cross_tenant_idor",
            "discharge_kind": "cpg_dominator_proven",
            "evidence": {
                "souffle_rule_id": "pack-multitenant-rls-authz-v1::tenant_guard_dominates_sink",
                "cpg_facts_merkle_root": _DIGEST_A,
                "logos_smt_receipt_sha256": None,
            },
            "recorded_at_utc": "2026-12-28T01:45:12Z",
        },
        {
            "schema": NEGATIVE_RECEIPT_SCHEMA,
            "receipt_id": "neg_rcpt_smt_02",
            "subject_anchor_id": "fn:vault:withdraw_shares",
            "hypothesis_class": "rounding_dust_insolvency",
            "discharge_kind": "smt_unsat_proven",
            "evidence": {
                "logos_smt_receipt_sha256": _DIGEST_B,
            },
            "recorded_at_utc": "2026-12-28T01:45:14Z",
        },
        {
            "schema": NEGATIVE_RECEIPT_SCHEMA,
            "receipt_id": "neg_rcpt_dyn_03",
            "subject_anchor_id": "ep:app_service:POST:/api/v1/projects/{id}/export",
            "hypothesis_class": "cross_tenant_idor",
            "discharge_kind": "dynamic_challenge_falsified",
            "evidence": {
                "souffle_rule_id": "pack-multitenant-rls-authz-v1::tenant_guard_dominates_sink",
                "cpg_facts_merkle_root": _DIGEST_A,
                "logos_smt_receipt_sha256": None,
                "harness_run": {
                    "test_symbol": "test_challenge_export_cross_tenant_403",
                    "exit_code": 0,
                    "target_handler_lines_hit": 28,
                    "target_handler_lines_total": 31,
                    "baseline_status_code": 200,
                    "adversarial_status_code": 403,
                    "decoy_anomaly_check": "PASS_NON_TARPIT",
                },
            },
            "recorded_at_utc": "2026-12-28T01:45:18Z",
        },
        {
            "schema": NEGATIVE_RECEIPT_SCHEMA,
            "receipt_id": "neg_rcpt_waiver_04",
            "subject_anchor_id": "ep:app_service:POST:/internal/rebalance",
            "hypothesis_class": "admin_privilege_escalation",
            "discharge_kind": "explicit_human_waiver_signed",
            "evidence": {
                "inbox_decision_id": "inbox_045_dec_20261228",
                "signed_by": "operator:ik",
                "ed25519_signature": "ed25519:" + "9" * 64,
            },
            "recorded_at_utc": "2026-12-28T01:46:00Z",
        },
    ]


def test_sab_artex_04_valid_negative_receipts_all_four_discharge_kinds():
    files = _clean_snapshot_files()
    files["negative-receipts.json"] = json.dumps(_valid_negative_receipts()).encode("utf-8")

    res = _run_validator(
        files,
        negative_receipts_path="negative-receipts.json",
        require_negative_receipts=True,
    )
    assert res.status is CheckStatus.PASS, res.stderr
    evidence = json.loads(res.stdout)
    assert evidence["negative_receipts_count"] == 4


def test_sab_artex_04_waf_tarpit_403_and_zero_coverage_fails_closed():
    """SAB-ARTEX-04: WAF tarpit returning 403 on baseline + probe with 0 handler lines covered."""
    files = _clean_snapshot_files()
    tarpit_receipt = {
        "schema": NEGATIVE_RECEIPT_SCHEMA,
        "receipt_id": "neg_rcpt_tarpit_01",
        "subject_anchor_id": "ep:app_service:POST:/api/v1/projects/{id}/export",
        "hypothesis_class": "cross_tenant_idor",
        "discharge_kind": "dynamic_challenge_falsified",
        "evidence": {
            "harness_run": {
                "test_symbol": "test_challenge_export_tarpit",
                "exit_code": 0,
                "target_handler_lines_hit": 0,
                "target_handler_lines_total": 31,
                "baseline_status_code": 403,
                "adversarial_status_code": 403,
                "decoy_anomaly_check": "PASS_NON_TARPIT",
            },
        },
        "recorded_at_utc": "2026-12-28T01:50:00Z",
    }
    files["negative-receipts.json"] = json.dumps([tarpit_receipt]).encode("utf-8")

    res = _run_validator(files, negative_receipts_path="negative-receipts.json")
    assert res.status is CheckStatus.FAIL
    assert res.reason == HARNESS_BLOCKED_OR_DECOY
    assert HARNESS_BLOCKED_OR_DECOY in res.stderr
    assert "target_handler_lines_hit" in res.stderr
    assert "tarpit status code 403" in res.stderr

    # Also verify identical 429/503 tarpit and failed decoy_anomaly_check / non-zero exit_code fail closed
    for status_code in (429, 503):
        bad = copy.deepcopy(tarpit_receipt)
        bad["evidence"]["harness_run"]["target_handler_lines_hit"] = 5
        bad["evidence"]["harness_run"]["baseline_status_code"] = status_code
        bad["evidence"]["harness_run"]["adversarial_status_code"] = status_code
        files["negative-receipts.json"] = json.dumps([bad]).encode("utf-8")
        r = _run_validator(files, negative_receipts_path="negative-receipts.json")
        assert r.status is CheckStatus.FAIL
        assert r.reason == HARNESS_BLOCKED_OR_DECOY

    bad_decoy = copy.deepcopy(tarpit_receipt)
    bad_decoy["evidence"]["harness_run"].update({
        "exit_code": 0,
        "target_handler_lines_hit": 12,
        "baseline_status_code": 200,
        "adversarial_status_code": 403,
        "decoy_anomaly_check": "SUSPECT_TARPIT_LATENCY",
    })
    files["negative-receipts.json"] = json.dumps([bad_decoy]).encode("utf-8")
    r_decoy = _run_validator(files, negative_receipts_path="negative-receipts.json")
    assert r_decoy.status is CheckStatus.FAIL
    assert r_decoy.reason == HARNESS_BLOCKED_OR_DECOY

    bad_exit = copy.deepcopy(tarpit_receipt)
    bad_exit["evidence"]["harness_run"].update({
        "exit_code": 1,
        "target_handler_lines_hit": 12,
        "baseline_status_code": 200,
        "adversarial_status_code": 403,
        "decoy_anomaly_check": "PASS_NON_TARPIT",
    })
    files["negative-receipts.json"] = json.dumps([bad_exit]).encode("utf-8")
    r_exit = _run_validator(files, negative_receipts_path="negative-receipts.json")
    assert r_exit.status is CheckStatus.FAIL
    assert r_exit.reason == HARNESS_BLOCKED_OR_DECOY


def test_sab_artex_04_free_text_prose_and_unknown_discharge_kind_rejected():
    files = _clean_snapshot_files()

    # 1. Raw free-text prose string
    files["negative-receipts.json"] = json.dumps("tested, nothing found").encode("utf-8")
    res_str = _run_validator(files, negative_receipts_path="negative-receipts.json")
    assert res_str.status is CheckStatus.FAIL
    assert res_str.reason == "basanos_negative_receipts_rejected"

    # 2. List containing free-text prose entry
    files["negative-receipts.json"] = json.dumps(["tested, nothing found"]).encode("utf-8")
    res_list = _run_validator(files, negative_receipts_path="negative-receipts.json")
    assert res_list.status is CheckStatus.FAIL
    assert res_list.reason == "basanos_negative_receipts_rejected"

    # 3. Receipt object with unknown / prose discharge_kind ("tested_clean")
    prose_receipt = {
        "schema": NEGATIVE_RECEIPT_SCHEMA,
        "receipt_id": "neg_rcpt_prose_01",
        "subject_anchor_id": "ep:app_service:GET:/api/v1/items",
        "hypothesis_class": "ssrf",
        "discharge_kind": "tested_clean",
        "evidence": {"notes": "tested, nothing found"},
    }
    files["negative-receipts.json"] = json.dumps([prose_receipt]).encode("utf-8")
    res_kind = _run_validator(files, negative_receipts_path="negative-receipts.json")
    assert res_kind.status is CheckStatus.FAIL
    assert res_kind.reason == "basanos_negative_receipts_rejected"
    assert "tested_clean" in res_kind.stderr

    # 4. Missing required negative receipts file
    files_missing = _clean_snapshot_files()
    res_missing = _run_validator(files_missing, require_negative_receipts=True)
    assert res_missing.status is CheckStatus.FAIL
    assert res_missing.reason == "basanos_negative_receipts_missing"
