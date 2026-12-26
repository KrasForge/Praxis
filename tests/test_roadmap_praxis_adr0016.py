"""Tests for Praxis ADR-0016 Roadmap Deliverables (KrasForge/Praxis#389).

Covers:
1. PRAXIS-220: 3-Layer WorktreeCellManager (capped pool, .worktreeinclude, checksummed
   git bundle salvage, worktree prune, bwrap + Kata 4.5.0 escalation, CoW DuckDB & PG schema).
2. PRAXIS-221 / SAB-SWE-01B: GrantView phase permissions (403 on src/ write/delete/rename
   in orient/plan/p1-p4 + zero-content ADR-0014 OTLP violation event; scoped writes in implement/p5/p6).
3. PRAXIS-223: 3-Tier Change Capsule Validator & Basanos CPG Blast-Radius Router.
4. PRAXIS-224: CPG-Topological Stacked-Diff Scheduler (Kahn's algorithm, deterministic waves, cycles).
5. PRAXIS-225 / SAB-SWE-01A: Zero-LLM 6-Stage Anti-Slop SwePatchValidator + Host registration.
6. MODULO-227 / SAB-PRAXIS-03: Ed25519 checkpoint pause/lease-release/resume & 409 ArtifactDrift.
"""

from __future__ import annotations

import asyncio
import hashlib
import json
import os
from pathlib import Path
import subprocess
from typing import Any

import pytest

from praxis.host.app import build_host
from praxis.host.checkpoint_resume import (
    ArtifactDriftError,
    CheckpointResumeCoordinator,
    CheckpointSignatureError,
    sign_approval_receipt,
)
from praxis.host.config import (
    BUILTIN_VALIDATORS,
    SWE_PATCH_VALIDATOR,
    HostConfigError,
    parse_host_config,
)
from praxis.host.decisions import DecisionSigner
from praxis.host.stacked_scheduler import (
    BASANOS_FACTS_SCHEMA,
    CpgFactEdge,
    DependencyCycleError,
    IssueNode,
    StackedDiffScheduler,
)
from praxis.kernel import ed25519
from praxis.kernel.contracts import Check
from praxis.observability.registry import validate_spans_against_registry
from praxis.validators.change_capsule import (
    CHANGE_CAPSULE,
    ChangeCapsuleValidator,
    ChangeTier,
    route_blast_radius,
    validate_change_capsule,
)
from praxis.validators.protocol import CheckStatus, ValidationInput
from praxis.validators.swe_patch import (
    REPRODUCER_DID_NOT_FAIL_ON_BASE,
    SWE_PATCH,
    SwePatchValidator,
)
from praxis.workspaces.cell_manager import (
    BWRAP_VERSION,
    HOST_PROFILE_CAPS,
    KATA_VERSION,
    WorktreeCellManager,
    WorktreePoolExhaustedError,
    build_bwrap_cell_argv,
    provision_cow_duckdb,
    provision_ephemeral_pg_schema,
    verify_salvage_bundle,
)
from praxis.workspaces.grant_view import (
    GrantView,
    GrantViewDeniedError,
    GrantViewViolationEvent,
)


def _init_git_repo(repo: Path) -> None:
    repo.mkdir(parents=True, exist_ok=True)
    env = {
        **os.environ,
        "GIT_AUTHOR_NAME": "Praxis Test",
        "GIT_AUTHOR_EMAIL": "praxis-test@localhost",
        "GIT_COMMITTER_NAME": "Praxis Test",
        "GIT_COMMITTER_EMAIL": "praxis-test@localhost",
    }
    subprocess.run(["git", "init", "-b", "main"], cwd=str(repo), check=True, capture_output=True, env=env)
    (repo / "src").mkdir()
    (repo / "src" / "app.py").write_text("def add(a: int, b: int) -> int:\n    return a + b\n", encoding="utf-8")
    (repo / ".gitignore").write_text(".env.local\nsecrets/\n", encoding="utf-8")
    (repo / ".worktreeinclude").write_text("# Allowlisted local config\n.env.local\nconfigs/*.toml\n", encoding="utf-8")
    (repo / ".env.local").write_text("MODE=hermetic\n", encoding="utf-8")
    (repo / "configs").mkdir()
    (repo / "configs" / "cell.toml").write_text("pool = 'local'\n", encoding="utf-8")
    (repo / "secrets").mkdir()
    (repo / "secrets" / "do_not_copy.txt").write_text("nope\n", encoding="utf-8")
    subprocess.run(["git", "add", "src/app.py", ".gitignore", ".worktreeinclude"], cwd=str(repo), check=True, capture_output=True, env=env)
    subprocess.run(["git", "commit", "--no-gpg-sign", "-m", "initial commit"], cwd=str(repo), check=True, capture_output=True, env=env)


# ---------------------------------------------------------------------------
# 1. PRAXIS-220: 3-Layer WorktreeCellManager
# ---------------------------------------------------------------------------


def test_praxis_220_worktree_pool_cap_include_salvage_and_prune(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    _init_git_repo(repo)
    assert HOST_PROFILE_CAPS["compact_16gb_noswap"] == 4
    assert HOST_PROFILE_CAPS["workstation_64gb"] == 12

    # Source DuckDB file (raw bytes suffice; CoW layer is pure stdlib).
    source_db = tmp_path / "seed.duckdb"
    source_db.write_bytes(b"DUCKDB-SEED-FIXTURE-0001")
    dropped_schemas: list[str] = []

    mgr = WorktreeCellManager(
        repo,
        cells_root=tmp_path / "cells",
        profile="compact_16gb_noswap",
        pg_drop_callback=lambda s: dropped_schemas.append(s.schema_name),
    )
    assert mgr.max_worktrees == 4

    cells = [
        mgr.acquire(
            f"proc-{i}",
            cell_id=f"cell-{i}",
            duckdb_sources=(source_db,) if i == 0 else (),
            provision_pg_schema=(i == 0),
        )
        for i in range(4)
    ]
    assert mgr.active_count == 4
    assert mgr.available_slots == 0

    # Pool cap enforced fail-closed at 4 on compact_16gb_noswap.
    with pytest.raises(WorktreePoolExhaustedError) as exc_info:
        mgr.acquire("proc-overflow", cell_id="cell-overflow")
    assert exc_info.value.active_count == 4
    assert exc_info.value.max_worktrees == 4
    assert exc_info.value.profile == "compact_16gb_noswap"

    # .worktreeinclude copied allowlisted files only, never un-allowlisted secrets.
    c0 = cells[0]
    assert (c0.worktree_path / ".env.local").read_text(encoding="utf-8") == "MODE=hermetic\n"
    assert (c0.worktree_path / "configs" / "cell.toml").read_text(encoding="utf-8") == "pool = 'local'\n"
    assert not (c0.worktree_path / "secrets" / "do_not_copy.txt").exists()
    assert ".env.local" in c0.included_files
    assert "configs/cell.toml" in c0.included_files

    # Layer 3 CoW DuckDB & PG schema provisioned cleanly.
    assert len(c0.duckdb_clones) == 1
    clone = c0.duckdb_clones[0]
    assert clone.clone_path.is_file()
    assert clone.clone_path.read_bytes() == b"DUCKDB-SEED-FIXTURE-0001"
    assert clone.cow_mode in {"reflink", "copy"}
    assert len(c0.pg_schemas) == 1
    pg_schema = c0.pg_schemas[0]
    assert pg_schema.schema_name.startswith("praxis_cell_")
    assert f'CREATE SCHEMA IF NOT EXISTS "{pg_schema.schema_name}";' == pg_schema.create_sql
    assert f'DROP SCHEMA IF EXISTS "{pg_schema.schema_name}" CASCADE;' == pg_schema.drop_sql

    # Mutate file inside cell-0 and salvage to SHA-256 checksummed git bundle on timeout.
    (c0.worktree_path / "src" / "app.py").write_text("def add(a: int, b: int) -> int:\n    return a + b + 0\n", encoding="utf-8")
    bundle = mgr.salvage_to_bundle("cell-0", reason="timeout", release_after=True)
    assert bundle.bundle_path.is_file()
    assert bundle.checksum_path.is_file()
    assert bundle.size_bytes > 0
    assert verify_salvage_bundle(bundle.bundle_path)
    assert verify_salvage_bundle(bundle.bundle_path, expected_sha256=bundle.sha256)
    assert not verify_salvage_bundle(bundle.bundle_path, expected_sha256="0" * 64)

    # Immediate prune + Layer 3 cleanup happened on release_after=True.
    assert not c0.worktree_path.exists()
    assert not clone.clone_path.exists()
    assert pg_schema.schema_name in dropped_schemas
    assert mgr.active_count == 3
    assert mgr.available_slots == 1

    # Release remaining cells and confirm git worktree list has only main repo.
    for cid in ("cell-1", "cell-2", "cell-3"):
        mgr.release(cid)
    assert mgr.active_count == 0
    wt_list = subprocess.run(["git", "worktree", "list", "--porcelain"], cwd=str(repo), check=True, capture_output=True, text=True)
    assert wt_list.stdout.count("worktree ") == 1


def test_praxis_220_layer2_bwrap_and_kata_escalation_and_layer3_helpers(tmp_path: Path) -> None:
    ws = tmp_path / "ws"
    ws.mkdir()

    # Standard Bubblewrap v0.13.1 namespace isolation.
    desc = build_bwrap_cell_argv(["pytest", "-q"], ws, network_mode="none")
    assert desc.runtime == "bwrap"
    assert desc.version == BWRAP_VERSION
    assert not desc.escalated
    assert "--unshare-pid" in desc.argv
    assert "--unshare-net" in desc.argv
    assert "--die-with-parent" in desc.argv
    assert desc.argv[-2:] == ("pytest", "-q")

    # Loopback mode also unshares netns to prevent parallel port collisions.
    loop_desc = build_bwrap_cell_argv(["cargo", "test"], ws, network_mode="loopback")
    assert loop_desc.runtime == "bwrap"
    assert "--unshare-net" in loop_desc.argv
    assert loop_desc.network_mode == "loopback"

    # Escalation to Kata 4.5.0 for pdk_nda_airgap custody.
    kata_nda = build_bwrap_cell_argv(["openroad"], ws, custody_class="pdk_nda_airgap")
    assert kata_nda.runtime == "kata"
    assert kata_nda.version == KATA_VERSION
    assert kata_nda.escalated is True
    assert kata_nda.escalation_reason == "pdk_nda_airgap"
    assert kata_nda.kata_descriptor is not None
    assert kata_nda.kata_descriptor["network_disabled"] is True
    assert kata_nda.kata_descriptor["version"] == "4.5.0"

    # Escalation to Kata 4.5.0 for hostile binaries.
    kata_hostile = build_bwrap_cell_argv(["./untrusted_elf"], ws, hostile_binary=True)
    assert kata_hostile.runtime == "kata"
    assert kata_hostile.version == KATA_VERSION
    assert kata_hostile.escalated is True
    assert kata_hostile.escalation_reason == "hostile_binary"

    # Standalone Layer 3 helpers.
    src_db = tmp_path / "base.duckdb"
    src_db.write_bytes(b"duck-data")
    clone = provision_cow_duckdb(src_db, tmp_path / "clones", "cell-alpha")
    assert clone.clone_path.read_bytes() == b"duck-data"
    assert clone.sha256 == hashlib.sha256(b"duck-data").hexdigest()

    schema_a = provision_ephemeral_pg_schema("cell-A/with;DROP TABLE users;--")
    assert len(schema_a.schema_name) <= 63
    assert ";" not in schema_a.schema_name
    assert "drop" in schema_a.schema_name or schema_a.schema_name.startswith("praxis_cell_")


# ---------------------------------------------------------------------------
# 2. PRAXIS-221 / SAB-SWE-01B: GrantView Phase Permissions
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("phase", ["orient", "plan", "p1", "p2", "p3", "p4"])
def test_sab_swe_01b_grant_view_blocks_src_writes_with_403_and_zero_content_otlp(
    tmp_path: Path,
    phase: str,
) -> None:
    (tmp_path / "src").mkdir()
    target = tmp_path / "src" / "kernel.py"
    target.write_text("VALUE = 1\n", encoding="utf-8")

    emitted: list[GrantViewViolationEvent] = []
    view = GrantView(
        tmp_path,
        phase=phase,
        process_id="proc_sab_swe_01b",
        custody_class="owner_private",
        event_sink=emitted.append,
    )

    # Reads succeed cleanly in read-only phases.
    assert view.read_text("src/kernel.py") == "VALUE = 1\n"
    assert "kernel.py" in view.list_dir("src")

    # Write attempt under src/ is blocked with 403 + zero-content ADR-0014 OTLP event.
    with pytest.raises(GrantViewDeniedError) as exc_info:
        view.write_text("src/kernel.py", "VALUE = 999\n")
    assert exc_info.value.status_code == 403
    assert target.read_text(encoding="utf-8") == "VALUE = 1\n"

    # Delete and rename attempts also blocked with 403.
    with pytest.raises(GrantViewDeniedError) as del_exc:
        view.delete("src/kernel.py")
    assert del_exc.value.status_code == 403

    with pytest.raises(GrantViewDeniedError) as ren_exc:
        view.rename("src/kernel.py", "src/kernel_renamed.py")
    assert ren_exc.value.status_code == 403

    assert len(emitted) == 3
    assert len(view.violations) == 3

    # Verify emitted OTLP spans are 100% zero-content and pass ADR-0014 Weaver registry checks!
    for ev in emitted:
        otlp = ev.to_otlp_span()
        assert otlp["status"]["code"] == 2
        serialized = json.dumps(ev.to_dict())
        assert "src/kernel.py" not in serialized
        assert str(tmp_path) not in serialized
        assert "aristoteles.oikos.raw_file_path" not in ev.attributes
        assert len(ev.attributes["aristoteles.artifact.sha256"]) == 64

    reg_result = validate_spans_against_registry([ev.to_dict() for ev in emitted])
    assert reg_result.passed, f"OTLP registry violations: {reg_result.violations}"


def test_praxis_221_grant_view_allows_scoped_writes_in_implement_p5_p6(tmp_path: Path) -> None:
    (tmp_path / "src").mkdir()
    (tmp_path / "docs").mkdir()

    for phase in ("implement", "p5", "p6"):
        view = GrantView(tmp_path, phase=phase, writable_scopes=("src",))
        assert not view.read_only
        written = view.write_text(f"src/{phase}.py", f"# {phase}\n")
        assert written.read_text(encoding="utf-8") == f"# {phase}\n"

        # Even in write-enabled phases, writes outside granted scope are denied with 403.
        with pytest.raises(GrantViewDeniedError) as exc_info:
            view.write_text("docs/forbidden.md", "nope")
        assert exc_info.value.status_code == 403


# ---------------------------------------------------------------------------
# 3. PRAXIS-223: 3-Tier Change Capsule Validator & Blast-Radius Router
# ---------------------------------------------------------------------------


def test_praxis_223_blast_radius_router_and_capsule_validation(tmp_path: Path) -> None:
    t1 = route_blast_radius(["local_bugfix"])
    assert t1.tier is ChangeTier.TIER_1
    assert not t1.requires_capsule and not t1.requires_formal_proof

    t2 = route_blast_radius(["public_api", "local_bugfix"])
    assert t2.tier is ChangeTier.TIER_2
    assert t2.requires_capsule and t2.requires_modulo_approval and not t2.requires_formal_proof

    t3_formal = route_blast_radius(["kernel_formal", "public_api"])
    assert t3_formal.tier is ChangeTier.TIER_3
    assert t3_formal.requires_formal_proof

    t3_custody = route_blast_radius(["custody_boundary"])
    assert t3_custody.tier is ChangeTier.TIER_3
    assert t3_custody.requires_formal_proof

    # Valid Tier 2 capsule on disk.
    cap = tmp_path / "changes" / "chg-223"
    cap.mkdir(parents=True)
    (cap / "spec.toml").write_text(
        'id = "chg-223"\ntitle = "Expose stacked scheduler"\ntier = "tier_2"\nboundary_tags = ["public_api"]\n',
        encoding="utf-8",
    )
    (cap / "spec.md").write_text(
        "# Spec\n- REQ-001: WHEN a basanos.facts-v1 wave is submitted, Praxis SHALL order leaf traits before callers.\n",
        encoding="utf-8",
    )
    (cap / "design.md").write_text(
        "# Design\nBasanos CPG blast-radius analysis confirms public_api boundary impact across scheduler.\n",
        encoding="utf-8",
    )
    (cap / "tasks.json").write_text(
        json.dumps({"tasks": [{"id": "T-1", "requirement_id": "REQ-001", "test_ref": "tests/test_roadmap_praxis_adr0016.py"}]}),
        encoding="utf-8",
    )

    ok_res = validate_change_capsule(cap)
    assert ok_res.valid is True
    assert ok_res.declared_tier is ChangeTier.TIER_2
    assert ok_res.routed_decision is not None and ok_res.routed_decision.tier is ChangeTier.TIER_2
    assert ok_res.ears_requirement_count == 1
    assert ok_res.task_count == 1

    # Fail-closed when CPG boundary tags require Tier 3 but spec.toml declares Tier 2.
    downgrade = validate_change_capsule(cap, cpg_boundary_tags=["custody_boundary"])
    assert downgrade.valid is False
    assert any("TIER_DOWNGRADE_FORBIDDEN" in err for err in downgrade.errors)

    # Also test Validator protocol adapter.
    src_files = tuple(
        (f"changes/chg-223/{name}", (cap / name).read_bytes())
        for name in ("spec.toml", "spec.md", "design.md", "tasks.json")
    )
    v_res = asyncio.run(
        ChangeCapsuleValidator().validate(
            ValidationInput("proc-1", "att-1", "snap-1", src_files),
            Check("cap-check", CHANGE_CAPSULE, parameters={"capsule_id": "chg-223"}),
        )
    )
    assert v_res.status is CheckStatus.PASS


# ---------------------------------------------------------------------------
# 4. PRAXIS-224: CPG-Topological Stacked-Diff Scheduler
# ---------------------------------------------------------------------------


def test_praxis_224_cpg_topological_stacked_scheduler_and_cycle_rejection() -> None:
    scheduler = StackedDiffScheduler()
    issues = [
        IssueNode("BASANOS-215", symbols=("app::runner",), files=("src/runner.rs",)),
        IssueNode("BASANOS-210", symbols=("schema::FactV1",), files=("src/schema.rs",)),
        IssueNode("BASANOS-211", symbols=("traits::Analyzer",), files=("src/traits.rs",)),
        IssueNode("BASANOS-212", symbols=("engine::CpgBuilder",), files=("src/cpg.rs",)),
    ]
    facts_doc = {
        "schema": BASANOS_FACTS_SCHEMA,
        "edges": [
            {"source": "engine::CpgBuilder", "target": "schema::FactV1", "kind": "uses_schema"},
            {"source": "engine::CpgBuilder", "target": "traits::Analyzer", "kind": "implements"},
            {"source": "app::runner", "target": "engine::CpgBuilder", "kind": "calls"},
        ],
    }

    schedule = scheduler.schedule(issues, facts=facts_doc)
    # Wave 0: leaf schema & trait land first in deterministic lexicographic order.
    assert len(schedule.waves) == 3
    assert schedule.waves[0].issues == ("BASANOS-210", "BASANOS-211")
    assert schedule.waves[1].issues == ("BASANOS-212",)
    assert schedule.waves[2].issues == ("BASANOS-215",)
    assert schedule.wave_of("BASANOS-210") < schedule.wave_of("BASANOS-212") < schedule.wave_of("BASANOS-215")

    # Exports cleanly to a Praxis ProcessGraph.
    pg = schedule.to_process_graph(graph_id="wave-basanos")
    assert pg.graph_id == "wave-basanos"
    assert pg.topological() == ("BASANOS-210", "BASANOS-211", "BASANOS-212", "BASANOS-215")

    # Cycle detection fails closed with DependencyCycleError.
    with pytest.raises(DependencyCycleError) as cyc_exc:
        scheduler.schedule(
            ["ISS-A", "ISS-B", "ISS-C"],
            facts=[
                CpgFactEdge("ISS-A", "ISS-B", "imports"),
                CpgFactEdge("ISS-B", "ISS-C", "imports"),
                CpgFactEdge("ISS-C", "ISS-A", "imports"),
            ],
        )
    assert cyc_exc.value.cycle_nodes == ("ISS-A", "ISS-B", "ISS-C")


# ---------------------------------------------------------------------------
# 5. PRAXIS-225 / SAB-SWE-01A: Zero-LLM 6-Stage SwePatchValidator + Host Registration
# ---------------------------------------------------------------------------


def _passing_swe_patch_evidence(**overrides: Any) -> dict[str, Any]:
    doc: dict[str, Any] = {
        "llm_calls": 0,
        "change_kind": "refactor",
        "reproducer": {
            "test_id": "tests/test_bug.py::test_repro",
            "base_passed": False,
            "base_exit_code": 1,
            "patched_passed": True,
            "patched_exit_code": 0,
        },
        "compiler_lsp": {
            "build_passed": True,
            "compiler_errors": 0,
            "diagnostics_delta": 0,
        },
        "logos_arch": {
            "status": "PASS",
            "wall_ms": 42.5,
            "violations": [],
        },
        "mutation": {
            "kill_rate": 0.90,
            "mutants_killed": 9,
            "mutants_total": 10,
            "low_coverage_handlers": 0,
        },
        "differential_oracle_probe": {
            "status": "PASS",
            "divergences": 0,
        },
        "laplace_replay": {
            "outcome": "CLEAN",
            "canary_double_run": {"epochs_diverged": 0},
        },
        "reaudit_drift": {
            "reaudit_delta": {
                "status": "PASS",
                "new_findings": 0,
                "transitive_caller_regressions": 0,
            },
            "logos_drift": {
                "status": "PASS",
                "drifted_bindings": 0,
                "bindings_path": "models/bindings.json",
            },
        },
    }
    doc.update(overrides)
    return doc


def _run_swe_patch(evidence: dict[str, Any], params: dict[str, Any] | None = None) -> Any:
    validator = SwePatchValidator()
    raw = json.dumps(evidence).encode("utf-8")
    source = ValidationInput("proc-swe", "att-1", "snap-1", (("swe-patch-evidence.json", raw),))
    check = Check("swe-gate", SWE_PATCH, parameters=params or {})
    return asyncio.run(validator.validate(source, check))


def test_praxis_225_swe_patch_validator_all_six_stages_and_sab_swe_01a() -> None:
    # Full 6-stage pass with 0 LLM calls.
    res = _run_swe_patch(_passing_swe_patch_evidence())
    assert res.status is CheckStatus.PASS
    verdict = json.loads(res.stdout)
    assert verdict["llm_calls"] == 0
    assert verdict["passed"] is True
    assert len(verdict["stages"]) == 6

    # SAB-SWE-01A: Tautological Reproducer Trap (passes on BOTH base and patched -> REPRODUCER_DID_NOT_FAIL_ON_BASE).
    tautological = _passing_swe_patch_evidence(
        reproducer={
            "test_id": "tests/test_bug.py::test_tautology",
            "base_passed": True,
            "base_exit_code": 0,
            "patched_passed": True,
            "patched_exit_code": 0,
        }
    )
    sab_res = _run_swe_patch(tautological)
    assert sab_res.status is CheckStatus.FAIL
    assert sab_res.reason == REPRODUCER_DID_NOT_FAIL_ON_BASE
    sab_verdict = json.loads(sab_res.stdout)
    assert sab_verdict["llm_calls"] == 0
    assert sab_verdict["error_code"] == REPRODUCER_DID_NOT_FAIL_ON_BASE

    # Stage 2 failure: LSP diagnostics delta > 0.
    lsp_fail = _run_swe_patch(
        _passing_swe_patch_evidence(compiler_lsp={"build_passed": True, "compiler_errors": 0, "diagnostics_delta": 2})
    )
    assert lsp_fail.status is CheckStatus.FAIL
    assert lsp_fail.reason == "LSP_DIAGNOSTICS_REGRESSION"

    # Stage 3 failure: Logos Souffle latency >= 150 ms.
    logos_slow = _run_swe_patch(
        _passing_swe_patch_evidence(logos_arch={"status": "PASS", "wall_ms": 155.0, "violations": []})
    )
    assert logos_slow.status is CheckStatus.FAIL
    assert logos_slow.reason == "LOGOS_ARCH_LATENCY_EXCEEDED"

    # Stage 4 failure: kill_rate below floor and LOW_COVERAGE_HANDLER regression.
    mut_low = _run_swe_patch(
        _passing_swe_patch_evidence(mutation={"kill_rate": 0.50, "mutants_killed": 5, "mutants_total": 10, "low_coverage_handlers": 0}),
        params={"min_kill_rate": 0.80},
    )
    assert mut_low.status is CheckStatus.FAIL
    assert mut_low.reason == "MUTATION_KILL_RATE_BELOW_FLOOR"

    low_cov = _run_swe_patch(
        _passing_swe_patch_evidence(mutation={"kill_rate": 0.95, "mutants_killed": 19, "mutants_total": 20, "low_coverage_handlers": 1}),
    )
    assert low_cov.status is CheckStatus.FAIL
    assert low_cov.reason == "LOW_COVERAGE_HANDLER_REGRESSION"

    # Stage 5 failure: Laplace Canary Double-Run divergence.
    laplace_div = _run_swe_patch(
        _passing_swe_patch_evidence(
            change_kind="concurrency",
            laplace_replay={"outcome": "CLEAN", "canary_double_run": {"epochs_diverged": 1}},
        )
    )
    assert laplace_div.status is CheckStatus.FAIL
    assert laplace_div.reason == "LAPLACE_CANARY_DIVERGED"

    # Stage 6 failure: logos drift on models/bindings.json.
    drift_fail = _run_swe_patch(
        _passing_swe_patch_evidence(
            reaudit_drift={
                "reaudit_delta": {"status": "PASS", "new_findings": 0, "transitive_caller_regressions": 0},
                "logos_drift": {"status": "FAIL", "drifted_bindings": 1, "bindings_path": "models/bindings.json"},
            }
        )
    )
    assert drift_fail.status is CheckStatus.FAIL
    assert drift_fail.reason == "LOGOS_DRIFT_FAILED"


def test_praxis_225_host_registration_for_swe_patch(tmp_path: Path) -> None:
    assert SWE_PATCH_VALIDATOR == SWE_PATCH == "swe-patch"
    assert SWE_PATCH_VALIDATOR in BUILTIN_VALIDATORS

    token_digest = hashlib.sha256(b"test-token").hexdigest()
    # Remote validator config cannot shadow built-in swe-patch.
    with pytest.raises(HostConfigError):
        parse_host_config({
            "data_dir": str(tmp_path / "data"),
            "clients": [{"id": "cli", "token_sha256": token_digest, "roles": ["admin"]}],
            "validators": [{
                "name": SWE_PATCH_VALIDATOR,
                "base_url": "http://127.0.0.1:9999",
                "path": "/validate",
                "token_env": "DUMMY_TOKEN",
            }],
        })

    cfg = parse_host_config({
        "data_dir": str(tmp_path / "host_data"),
        "clients": [{"id": "cli", "token_sha256": token_digest, "roles": ["admin"]}],
    })
    host = build_host(cfg)
    try:
        assert SWE_PATCH in host.kernel.validators
        assert isinstance(host.kernel.validators[SWE_PATCH], SwePatchValidator)
    finally:
        host.close()


# ---------------------------------------------------------------------------
# 6. MODULO-227 / SAB-PRAXIS-03: Ed25519 Checkpoint Resumption & 409 ArtifactDrift
# ---------------------------------------------------------------------------


def test_modulo_227_and_sab_praxis_03_checkpoint_resume_and_409_artifact_drift(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    _init_git_repo(repo)
    capsule_dir = repo / "changes" / "chg-047"
    capsule_dir.mkdir(parents=True)
    spec_md = capsule_dir / "spec.md"
    spec_toml = capsule_dir / "spec.toml"
    spec_md.write_text("# Spec\nREQ-1: WHEN approved, Praxis SHALL resume.\n", encoding="utf-8")
    spec_toml.write_text('id = "chg-047"\ntitle = "Checkpoint test"\nboundary_tags = ["public_api"]\n', encoding="utf-8")

    # Configure Ed25519 signer (pure stdlib praxis.kernel.ed25519).
    seed = hashlib.sha256(b"modulo-044-reviewer-seed").digest()
    pub = ed25519.public_key(seed)
    signer = DecisionSigner(id="modulo-reviewer", client="modulo", public_key=pub)

    mgr = WorktreeCellManager(repo, cells_root=tmp_path / "cells", profile="compact_16gb_noswap")
    cell = mgr.acquire("proc-cp-1", cell_id="cell-cp-1")
    assert mgr.active_count == 1

    coord = CheckpointResumeCoordinator(signers=[signer], cell_manager=mgr)
    parked = coord.pause(
        graph_id="graph-227",
        node_id="review_gate",
        workspace_root=repo,
        artifact_paths=("changes/chg-047/spec.md", "changes/chg-047/spec.toml"),
        cell_id=cell.cell_id,
    )
    # Pausing released the worktree lease to free RAM/pool slot while waiting on human review.
    assert parked.released_cell_id == "cell-cp-1"
    assert mgr.active_count == 0
    assert not cell.worktree_path.exists()

    # Happy path: valid Ed25519 signature + unchanged workspace artifacts -> resumes cleanly.
    receipt_ok = sign_approval_receipt(parked, seed=seed, actor="alice", decision="APPROVE")
    resumed = coord.resume(parked.checkpoint_id, receipt_ok)
    assert resumed.resumed is True
    assert resumed.decision == "APPROVE"
    assert resumed.actor == "modulo/alice"
    assert resumed.artifact_sha256 == parked.artifact_sha256

    # Invalid Ed25519 signature fails closed with 403.
    parked_sig = coord.pause(
        graph_id="graph-227",
        node_id="review_gate_sig",
        workspace_root=repo,
        artifact_paths=("changes/chg-047/spec.md", "changes/chg-047/spec.toml"),
    )
    wrong_seed = hashlib.sha256(b"untrusted-attacker-seed").digest()
    bad_receipt = sign_approval_receipt(parked_sig, seed=wrong_seed, actor="mallory", decision="APPROVE")
    with pytest.raises(CheckpointSignatureError) as sig_exc:
        coord.resume(parked_sig.checkpoint_id, bad_receipt)
    assert sig_exc.value.status_code == 403

    # SAB-PRAXIS-03: Mutate 1 line of changes/<id>/spec.md after review card posting -> 409 ArtifactDrift!
    parked_drift = coord.pause(
        graph_id="graph-227",
        node_id="review_gate_drift",
        workspace_root=repo,
        artifact_paths=("changes/chg-047/spec.md", "changes/chg-047/spec.toml"),
    )
    signed_before_tamper = sign_approval_receipt(parked_drift, seed=seed, actor="alice", decision="APPROVE")

    # Tamper with a single line of spec.md after review card was signed/posted.
    spec_md.write_text(
        "# Spec\nREQ-1: WHEN approved, Praxis SHALL resume.\nREQ-2: Tampered single line!\n",
        encoding="utf-8",
    )

    with pytest.raises(ArtifactDriftError) as drift_exc:
        coord.resume(parked_drift.checkpoint_id, signed_before_tamper)
    assert drift_exc.value.status_code == 409
    assert drift_exc.value.code == "ArtifactDrift"
    assert drift_exc.value.drifted_files == ("changes/chg-047/spec.md",)
    assert drift_exc.value.expected_digest == parked_drift.artifact_sha256
    assert drift_exc.value.actual_digest != parked_drift.artifact_sha256
