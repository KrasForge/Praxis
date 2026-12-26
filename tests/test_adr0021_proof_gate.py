"""ADR-0021 / LOGOS-237 Praxis tests: memoized ProofGate validator, Stage 2/6 fencing, spill safety, and Host wiring."""

from __future__ import annotations

import asyncio
import json
from pathlib import Path
import sys
from typing import Any

import pytest

from praxis._shared import canonical_bytes, sha256_hex
from praxis.executors.fake import FakeExecutor
from praxis.executors.local import LocalProcessExecutor
from praxis.host.app import build_host
from praxis.host.auth import token_digest
from praxis.host.config import (
    BUILTIN_VALIDATORS,
    PROOF_GATE_VALIDATOR,
    HostConfigError,
    parse_host_config,
)
from praxis.host.heavy_lock import HeavyLockedValidator
from praxis.kernel.authority import Authority
from praxis.kernel.contracts import Check
from praxis.kernel.graph import Dependency, ProcessGraph
from praxis.kernel.runtime import Kernel
from praxis.kernel.spec import ProcessSpec
from praxis.storage.graphs import GraphStore
from praxis.storage.sqlite import SQLiteStore
from praxis.validators.proof_gate import (
    LOGOS_ARCH_VERDICT_SCHEMA,
    LOGOS_RECEIPT_SCHEMA,
    LOGOS_WITNESS_SCHEMA,
    MAX_SUMMARY_BYTES,
    PROOF_GATE,
    STANDARD_LEAN_AXIOMS,
    ProofGateValidator,
    audit_lean_axioms,
    compute_solver_digest,
    compute_spec_sha256,
    proof_gate_cache_key,
    verify_swe_patch_logos_stages,
)
from praxis.validators.protocol import CheckStatus, ValidationInput, Validator
from praxis.workspaces.local import LocalWorkspaces

IMAGE_SHA_A = "a" * 64
IMAGE_SHA_B = "b" * 64
SOLVER_BIN_A = "1" * 64
SOLVER_BIN_B = "2" * 64
PACK_BIN_SHA = "3" * 64
FACTS_MERKLE_ROOT = "4" * 64
MODULO_TOKEN = "praxis-adr0021-token-0123456789"

SAMPLE_SPEC_A = b"---- MODULE LeaseFencing ----\nInit == generation = 1\nNext == generation' = generation + 1\n===="
SAMPLE_SPEC_B = b"---- MODULE LeaseFencing ----\nInit == generation = 2\nNext == generation' = generation + 1\n===="
SAMPLE_BINDINGS = canonical_bytes({
    "schema": "logos.bindings-v1",
    "bindings": [{"spec": "LeaseFencing.tla", "target": "src/praxis/kernel/runtime.py", "digest": "c" * 64}],
})


def _passing_receipt(
    spec_bytes: bytes = SAMPLE_SPEC_A,
    *,
    verdict: str = "PROVEN_UNBOUNDED",
    image_sha: str = IMAGE_SHA_A,
    solver_digests: dict[str, str] | None = None,
    lean_axioms_used: list[str] | None = None,
    cover_obligations_satisfied: bool | int | None = True,
    bindings_bytes: bytes | None = None,
    extra: dict[str, Any] | None = None,
) -> dict[str, Any]:
    solvers = solver_digests or {"lean4": f"sha256:{SOLVER_BIN_A}", "z3": f"sha256:{SOLVER_BIN_A}"}
    receipt: dict[str, Any] = {
        "schema": LOGOS_RECEIPT_SCHEMA,
        "verdict": verdict,
        "logos_image_sha256": f"sha256:{image_sha}",
        "solver_digests": solvers,
        "input_sha256": f"sha256:{compute_spec_sha256(spec_bytes)}",
        "lean_axioms_used": sorted(STANDARD_LEAN_AXIOMS) if lean_axioms_used is None else lean_axioms_used,
        "heavy_flock_wait_ms": 12,
    }
    if cover_obligations_satisfied is not None:
        receipt["cover_obligations_satisfied"] = cover_obligations_satisfied
    if bindings_bytes is not None:
        receipt["bindings_sha256"] = f"sha256:{sha256_hex(bindings_bytes)}"
    if extra:
        receipt.update(extra)
    return receipt


def _arch_verdict(
    *,
    status: str = "PASS",
    violations: list[dict[str, Any]] | None = None,
    pack_id: str = "pack-modulo-custody-v1",
    pack_binary_sha256: str = PACK_BIN_SHA,
    facts_merkle_root: str = FACTS_MERKLE_ROOT,
) -> dict[str, Any]:
    return {
        "schema": LOGOS_ARCH_VERDICT_SCHEMA,
        "pack_id": pack_id,
        "pack_binary_sha256": f"sha256:{pack_binary_sha256}",
        "facts_merkle_root": f"sha256:{facts_merkle_root}",
        "status": status,
        "wall_ms": 88,
        "violations": [] if violations is None else violations,
    }


def _source(
    files: dict[str, bytes],
    *,
    pid: str = "proc-1",
    attempt: str = "att-1",
    snap: str = "snap-1",
) -> ValidationInput:
    return ValidationInput(pid, attempt, snap, tuple(sorted(files.items())))


# ---------------------------------------------------------------------------
# (1) Deterministic Crash-Recovery Memoization (0 re-invocations on resume)
# ---------------------------------------------------------------------------


def test_crash_recovery_resume_hits_cache_with_zero_reinvocations(tmp_path: Path) -> None:
    cache_dir = tmp_path / "proof_gate_cache"
    artifacts_dir = tmp_path / ".praxis" / "artifacts"
    solvers = {"lean4": f"sha256:{SOLVER_BIN_A}", "z3": f"sha256:{SOLVER_BIN_A}"}
    solver_digest = compute_solver_digest(solvers)
    check = Check("proof_fencing", PROOF_GATE)
    assert isinstance(ProofGateValidator(cache_dir=cache_dir, artifacts_dir=artifacts_dir), Validator)

    calls_before_crash = 0

    async def runner_v1(spec_raw: bytes, spec_sha: str) -> dict[str, Any]:
        nonlocal calls_before_crash
        calls_before_crash += 1
        assert spec_sha == compute_spec_sha256(spec_raw)
        return _passing_receipt(spec_raw, image_sha=IMAGE_SHA_A, solver_digests=solvers)

    # First run before crash: invokes solver once and persists verdict atomically to disk.
    v1 = ProofGateValidator(
        cache_dir=cache_dir,
        artifacts_dir=artifacts_dir,
        runner=runner_v1,
        logos_image_sha256=IMAGE_SHA_A,
        solver_digest=solver_digest,
    )
    src = _source({"logos.spec": SAMPLE_SPEC_A})
    res1 = asyncio.run(v1.validate(src, check))
    assert res1.status is CheckStatus.PASS
    assert res1.reason == "proof_gate_verified"
    env1 = json.loads(res1.stdout)
    assert env1["cache_hit"] is False
    assert env1["verdict"] == "PROVEN_UNBOUNDED"
    assert env1["cache_key"] == proof_gate_cache_key(IMAGE_SHA_A, solver_digest, compute_spec_sha256(SAMPLE_SPEC_A))
    assert v1.runner_invocations == 1
    assert calls_before_crash == 1
    assert len(res1.stdout.encode("utf-8")) < MAX_SUMMARY_BYTES

    # Simulate crash & restart: fresh validator instance over the same cache_dir.
    calls_after_crash = 0

    async def runner_v2(spec_raw: bytes, spec_sha: str) -> dict[str, Any]:
        nonlocal calls_after_crash
        calls_after_crash += 1
        raise AssertionError("solver runner must not be called on crash-recovery cache hit")

    v2 = ProofGateValidator(
        cache_dir=cache_dir,
        artifacts_dir=artifacts_dir,
        runner=runner_v2,
        logos_image_sha256=IMAGE_SHA_A,
        solver_digest=solver_digest,
    )
    res2 = asyncio.run(
        v2.validate(_source({"logos.spec": SAMPLE_SPEC_A}, attempt="att-2", snap="snap-2"), check)
    )
    assert res2.status is CheckStatus.PASS
    assert res2.reason == "proof_gate_verified"
    env2 = json.loads(res2.stdout)
    assert env2["cache_hit"] is True
    assert env2["cache_key"] == env1["cache_key"]
    assert env2["logos_image_sha256"] == IMAGE_SHA_A
    assert env2["solver_digest"] == solver_digest
    assert env2["spec_sha256"] == compute_spec_sha256(SAMPLE_SPEC_A)
    assert v2.runner_invocations == 0
    assert v2.cache_hits == 1
    assert calls_after_crash == 0


def test_process_graph_crash_recovery_reuses_proof_gate_cache(tmp_path: Path) -> None:
    """End-to-end ProcessGraph + SQLiteStore crash recovery hits ProofGate disk cache with 0 re-runs."""
    cache_dir = tmp_path / "proof_gate_cache"
    artifacts_dir = tmp_path / ".praxis" / "artifacts"
    ws_dir = tmp_path / "workspaces"
    db_path = tmp_path / "runtime.db"
    solvers = {"tlc": f"sha256:{SOLVER_BIN_A}"}
    solver_digest = compute_solver_digest(solvers)

    spec_text = SAMPLE_SPEC_A.decode("utf-8")
    write_spec_argv = [
        sys.executable,
        "-c",
        f"from pathlib import Path; Path('logos.spec').write_text({spec_text!r}, encoding='utf-8')",
    ]

    async def _run_scenario() -> None:
        calls_run1 = 0

        def runner_run1(spec_raw: bytes, spec_sha: str) -> dict[str, Any]:
            nonlocal calls_run1
            calls_run1 += 1
            return _passing_receipt(spec_raw, image_sha=IMAGE_SHA_A, solver_digests=solvers)

        ws1 = LocalWorkspaces(ws_dir)
        store1 = SQLiteStore(db_path)
        auth1 = Authority(execution_defaults=frozenset({"local", "fake"}))
        pg1 = ProofGateValidator(
            cache_dir=cache_dir,
            artifacts_dir=artifacts_dir,
            runner=runner_run1,
            logos_image_sha256=IMAGE_SHA_A,
            solver_digest=solver_digest,
        )
        k1 = Kernel(
            store1,
            ws1,
            {"local": LocalProcessExecutor(ws1), "fake": FakeExecutor()},
            authority=auth1,
            validators={PROOF_GATE: pg1},
        )
        spec_a = ProcessSpec(
            "run logos proof gate",
            "local",
            inputs={"argv": write_spec_argv},
            contract={
                "required_outputs": ["logos.spec"],
                "validators": [{"check_id": "proof_gate_a", "validator": PROOF_GATE}],
            },
        )
        node_a = k1.create(spec_a).process_id
        node_b = k1.create(ProcessSpec("downstream consumer", "fake")).process_id
        graph = ProcessGraph(frozenset({node_a, node_b}), (Dependency(node_a, node_b),))
        graphs1 = GraphStore(store1)
        graphs1.create(graph, node_a)

        k1.start(node_a)
        await k1.tasks[node_a]
        ver_a = k1.result(node_a).verification
        assert ver_a is not None and ver_a.approved
        assert pg1.runner_invocations == 1
        assert calls_run1 == 1
        assert json.loads(ver_a.results[0].stdout)["cache_hit"] is False
        store1.close()

        # Crash & recover from SQLiteStore with a fresh Kernel + fresh ProofGateValidator.
        calls_run2 = 0

        def runner_run2(spec_raw: bytes, spec_sha: str) -> dict[str, Any]:
            nonlocal calls_run2
            calls_run2 += 1
            return _passing_receipt(spec_raw, image_sha=IMAGE_SHA_A, solver_digests=solvers)

        ws2 = LocalWorkspaces(ws_dir)
        store2 = SQLiteStore(db_path)
        auth2 = Authority(execution_defaults=frozenset({"local", "fake"}))
        pg2 = ProofGateValidator(
            cache_dir=cache_dir,
            artifacts_dir=artifacts_dir,
            runner=runner_run2,
            logos_image_sha256=IMAGE_SHA_A,
            solver_digest=solver_digest,
        )
        k2 = Kernel(
            store2,
            ws2,
            {"local": LocalProcessExecutor(ws2), "fake": FakeExecutor()},
            authority=auth2,
            validators={PROOF_GATE: pg2},
        )
        k2.recover_records()
        graphs2 = GraphStore(store2)
        recovered_graph = graphs2.load(graph.graph_id)
        assert recovered_graph.resolve(node_b, {n: k2.processes[n].state for n in recovered_graph.nodes}).state == "runnable"

        # Re-evaluating an identical ProofGate node after recovery hits disk cache with 0 solver invocations.
        node_a_replay = k2.create(spec_a).process_id
        k2.start(node_a_replay)
        await k2.tasks[node_a_replay]
        ver_replay = k2.result(node_a_replay).verification
        assert ver_replay is not None and ver_replay.approved
        assert json.loads(ver_replay.results[0].stdout)["cache_hit"] is True
        assert pg2.runner_invocations == 0
        assert calls_run2 == 0

        # Finish downstream node B in recovered ProcessGraph.
        k2.start(node_b)
        await k2.tasks[node_b]
        assert k2.processes[node_b].state.value == "completed"
        store2.close()

    asyncio.run(_run_scenario())


# ---------------------------------------------------------------------------
# (2) Cache Invalidation on ANY (logos_image_sha256, solver_digest, spec_sha256) Mutation
# ---------------------------------------------------------------------------


def test_cache_invalidates_on_image_solver_or_spec_change(tmp_path: Path) -> None:
    cache_dir = tmp_path / "cache"
    artifacts_dir = tmp_path / ".praxis" / "artifacts"
    solvers_a = {"z3": f"sha256:{SOLVER_BIN_A}"}
    solvers_b = {"z3": f"sha256:{SOLVER_BIN_B}"}
    solver_digest_a = compute_solver_digest(solvers_a)
    solver_digest_b = compute_solver_digest(solvers_b)

    def _make_runner(img_sha: str, solvers: dict[str, str]):
        def _runner(spec_raw: bytes, spec_sha: str) -> dict[str, Any]:
            return _passing_receipt(spec_raw, image_sha=img_sha, solver_digests=solvers)

        return _runner

    validator = ProofGateValidator(
        cache_dir=cache_dir,
        artifacts_dir=artifacts_dir,
        runner=_make_runner(IMAGE_SHA_A, solvers_a),
        logos_image_sha256=IMAGE_SHA_A,
        solver_digest=solver_digest_a,
    )

    # 1. Baseline miss -> cached.
    r0 = asyncio.run(validator.validate(_source({"logos.spec": SAMPLE_SPEC_A}), Check("c0", PROOF_GATE)))
    assert r0.status is CheckStatus.PASS
    assert json.loads(r0.stdout)["cache_hit"] is False
    assert validator.runner_invocations == 1

    # 2. Identical 3-tuple -> cache hit.
    r1 = asyncio.run(validator.validate(_source({"logos.spec": SAMPLE_SPEC_A}), Check("c1", PROOF_GATE)))
    assert json.loads(r1.stdout)["cache_hit"] is True
    assert validator.runner_invocations == 1

    # 3. Mutate ONLY logos_image_sha256 -> cache miss!
    validator_img_b = ProofGateValidator(
        cache_dir=cache_dir,
        artifacts_dir=artifacts_dir,
        runner=_make_runner(IMAGE_SHA_B, solvers_a),
        logos_image_sha256=IMAGE_SHA_B,
        solver_digest=solver_digest_a,
    )
    r_img = asyncio.run(validator_img_b.validate(_source({"logos.spec": SAMPLE_SPEC_A}), Check("c_img", PROOF_GATE)))
    assert r_img.status is CheckStatus.PASS
    assert json.loads(r_img.stdout)["cache_hit"] is False
    assert json.loads(r_img.stdout)["logos_image_sha256"] == IMAGE_SHA_B
    assert validator_img_b.runner_invocations == 1

    # 4. Mutate ONLY solver_digest -> cache miss!
    validator_sol_b = ProofGateValidator(
        cache_dir=cache_dir,
        artifacts_dir=artifacts_dir,
        runner=_make_runner(IMAGE_SHA_A, solvers_b),
        logos_image_sha256=IMAGE_SHA_A,
        solver_digest=solver_digest_b,
    )
    r_sol = asyncio.run(validator_sol_b.validate(_source({"logos.spec": SAMPLE_SPEC_A}), Check("c_sol", PROOF_GATE)))
    assert r_sol.status is CheckStatus.PASS
    assert json.loads(r_sol.stdout)["cache_hit"] is False
    assert json.loads(r_sol.stdout)["solver_digest"] == solver_digest_b
    assert validator_sol_b.runner_invocations == 1

    # 5. Mutate ONLY spec_sha256 -> cache miss!
    assert compute_spec_sha256(SAMPLE_SPEC_B) != compute_spec_sha256(SAMPLE_SPEC_A)
    r_spec = asyncio.run(validator.validate(_source({"logos.spec": SAMPLE_SPEC_B}), Check("c_spec", PROOF_GATE)))
    assert r_spec.status is CheckStatus.PASS
    assert json.loads(r_spec.stdout)["cache_hit"] is False
    assert validator.runner_invocations == 2

    # 6. Corrupt cache entry on disk -> safely treated as miss and re-evaluated.
    key = proof_gate_cache_key(IMAGE_SHA_A, solver_digest_a, compute_spec_sha256(SAMPLE_SPEC_A))
    (cache_dir / f"{key}.json").write_text("{corrupt-json", encoding="utf-8")
    fresh = ProofGateValidator(
        cache_dir=cache_dir,
        artifacts_dir=artifacts_dir,
        runner=_make_runner(IMAGE_SHA_A, solvers_a),
        logos_image_sha256=IMAGE_SHA_A,
        solver_digest=solver_digest_a,
    )
    r_rec = asyncio.run(fresh.validate(_source({"logos.spec": SAMPLE_SPEC_A}), Check("c_rec", PROOF_GATE)))
    assert r_rec.status is CheckStatus.PASS
    assert json.loads(r_rec.stdout)["cache_hit"] is False
    assert fresh.runner_invocations == 1


# ---------------------------------------------------------------------------
# (3) Fail-Closed Axiom, Vacuity, Verdict & Forged-Axiom Enforcement
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("verdict", "expected_reason"),
    [
        ("VACUOUS_SPEC_ERROR", "proof_gate_vacuous_spec"),
        ("UNSOUND_AXIOM_ERROR", "proof_gate_unsound_axiom"),
        ("REFUTED", "proof_gate_refuted"),
        ("UNSAT", "proof_gate_unsat"),
        ("UNKNOWN_OR_TIMEOUT", "proof_gate_unknown_or_timeout"),
    ],
)
def test_fail_closed_rejected_receipt_verdicts(
    tmp_path: Path, verdict: str, expected_reason: str
) -> None:
    validator = ProofGateValidator(cache_dir=tmp_path / "cache", artifacts_dir=tmp_path / ".praxis" / "artifacts")
    receipt = _passing_receipt(SAMPLE_SPEC_A, verdict=verdict)
    src = _source({
        "logos.spec": SAMPLE_SPEC_A,
        "logos.receipt-v1.json": canonical_bytes(receipt),
    })
    res = asyncio.run(validator.validate(src, Check("rej", PROOF_GATE)))
    assert res.status is CheckStatus.FAIL
    assert res.reason == expected_reason
    env = json.loads(res.stdout)
    assert env["verdict"] == verdict
    assert len(res.stdout.encode("utf-8")) < MAX_SUMMARY_BYTES


@pytest.mark.parametrize(
    "forged_patch",
    [
        {"lean_axioms_used": ["propext", "Classical.choice", "Quot.sound", "fast_arith"]},
        {"lean_axioms_used": ["propext", "sorryAx"]},
        {"lean_axioms_used": ["sorry"]},
        {"lean_axioms_used": ["propext", "Lean.ofReduceBool"]},
        {"lean_axioms_used": ["propext", "Lean.trustCompiler"]},
        {"sorry_count": 1},
        {"has_sorry": True},
        {"custom_axioms": ["axiom_zero_latency"]},
    ],
)
def test_forged_axiom_or_sorry_rejected_even_when_claiming_proven_unbounded(
    tmp_path: Path, forged_patch: dict[str, Any]
) -> None:
    """SAB-LOGOS-02: Forged PROVEN_UNBOUNDED receipt with non-standard axioms or sorry MUST fail closed."""
    validator = ProofGateValidator(cache_dir=tmp_path / "cache", artifacts_dir=tmp_path / ".praxis" / "artifacts")
    forged_receipt = _passing_receipt(SAMPLE_SPEC_A, verdict="PROVEN_UNBOUNDED", extra=forged_patch)

    ok, forbidden, errs = audit_lean_axioms(forged_receipt)
    assert ok is False
    assert forbidden or errs

    # Even if a valid receipt was cached earlier, a forged workspace receipt MUST fail closed!
    good_receipt = _passing_receipt(SAMPLE_SPEC_A, verdict="PROVEN_UNBOUNDED")
    res_good = asyncio.run(
        validator.validate(
            _source({"logos.spec": SAMPLE_SPEC_A, "logos.receipt-v1.json": canonical_bytes(good_receipt)}),
            Check("good", PROOF_GATE),
        )
    )
    assert res_good.status is CheckStatus.PASS

    res_forged = asyncio.run(
        validator.validate(
            _source({"logos.spec": SAMPLE_SPEC_A, "logos.receipt-v1.json": canonical_bytes(forged_receipt)}),
            Check("forged", PROOF_GATE),
        )
    )
    assert res_forged.status is CheckStatus.FAIL
    assert res_forged.reason == "proof_gate_unsound_axiom"
    env = json.loads(res_forged.stdout)
    assert env["verdict"] == "UNSOUND_AXIOM_ERROR"
    assert len(res_forged.stdout.encode("utf-8")) < MAX_SUMMARY_BYTES


def test_vacuous_cover_obligations_and_bounded_policy_fail_closed(tmp_path: Path) -> None:
    """SAB-LOGOS-01: cover_obligations_satisfied=False or 0/N fails closed even if verdict claims PROVEN_UNBOUNDED."""
    validator = ProofGateValidator(cache_dir=tmp_path / "cache", artifacts_dir=tmp_path / ".praxis" / "artifacts")

    # Boolean False cover_obligations_satisfied fails closed.
    vacuous_bool = _passing_receipt(SAMPLE_SPEC_A, verdict="PROVEN_UNBOUNDED", cover_obligations_satisfied=False)
    r_vac1 = asyncio.run(
        validator.validate(
            _source({"logos.spec": SAMPLE_SPEC_A, "logos.receipt-v1.json": canonical_bytes(vacuous_bool)}),
            Check("vac1", PROOF_GATE),
        )
    )
    assert r_vac1.status is CheckStatus.FAIL
    assert r_vac1.reason == "proof_gate_vacuous_spec"
    assert json.loads(r_vac1.stdout)["verdict"] == "VACUOUS_SPEC_ERROR"

    # Zero covers hit when cover_obligations_total > 0 fails closed.
    vacuous_count = _passing_receipt(
        SAMPLE_SPEC_A,
        verdict="PROVEN_UNBOUNDED",
        cover_obligations_satisfied=0,
        extra={"cover_obligations_total": 4},
    )
    r_vac2 = asyncio.run(
        validator.validate(
            _source({"logos.spec": SAMPLE_SPEC_A, "logos.receipt-v1.json": canonical_bytes(vacuous_count)}),
            Check("vac2", PROOF_GATE),
        )
    )
    assert r_vac2.status is CheckStatus.FAIL
    assert r_vac2.reason == "proof_gate_vacuous_spec"

    # allow_bounded=False rejects VERIFIED_BOUNDED.
    bounded = _passing_receipt(SAMPLE_SPEC_A, verdict="VERIFIED_BOUNDED")
    r_bnd = asyncio.run(
        validator.validate(
            _source({"logos.spec": SAMPLE_SPEC_A, "logos.receipt-v1.json": canonical_bytes(bounded)}),
            Check("bnd", PROOF_GATE, parameters={"allow_bounded": False}),
        )
    )
    assert r_bnd.status is CheckStatus.FAIL
    assert r_bnd.reason == "proof_gate_bounded_disallowed"

    # Unknown parameter returns ERROR; transient runner failure returns retryable UNAVAILABLE.
    r_param = asyncio.run(
        validator.validate(_source({"logos.spec": SAMPLE_SPEC_A}), Check("badp", PROOF_GATE, parameters={"nope": 1}))
    )
    assert r_param.status is CheckStatus.ERROR
    assert r_param.reason == "invalid_proof_gate_parameters"

    attempts = 0

    def flaky_runner(spec_raw: bytes, spec_sha: str) -> dict[str, Any]:
        nonlocal attempts
        attempts += 1
        if attempts == 1:
            raise ConnectionError("logos :8300 unreachable")
        return _passing_receipt(spec_raw, image_sha=IMAGE_SHA_A)

    flaky = ProofGateValidator(
        cache_dir=tmp_path / "flaky_cache",
        artifacts_dir=tmp_path / ".praxis" / "artifacts",
        runner=flaky_runner,
        logos_image_sha256=IMAGE_SHA_A,
    )
    r_unavail = asyncio.run(flaky.validate(_source({"logos.spec": SAMPLE_SPEC_A}), Check("flaky", PROOF_GATE)))
    assert r_unavail.status is CheckStatus.UNAVAILABLE
    assert r_unavail.retryable is True
    r_retry = asyncio.run(flaky.validate(_source({"logos.spec": SAMPLE_SPEC_A}), Check("flaky", PROOF_GATE)))
    assert r_retry.status is CheckStatus.PASS
    assert attempts == 2


# ---------------------------------------------------------------------------
# (4) Stage 2 (check-arch) & Stage 6 (bindings.json drift) Fencing
# ---------------------------------------------------------------------------


def test_verify_swe_patch_logos_stages_helper(tmp_path: Path) -> None:
    artifacts_dir = tmp_path / ".praxis" / "artifacts"
    bindings_file = tmp_path / "models" / "bindings.json"
    bindings_file.parent.mkdir(parents=True, exist_ok=True)
    bindings_file.write_bytes(SAMPLE_BINDINGS)

    clean_arch = _arch_verdict(status="PASS", violations=[])
    matching_receipt = _passing_receipt(SAMPLE_SPEC_A, bindings_bytes=SAMPLE_BINDINGS)

    # 1. Clean Stage 2 + matching Stage 6 passes (both bytes and Path modes).
    ok_res = verify_swe_patch_logos_stages(
        arch_verdict=clean_arch,
        receipt=matching_receipt,
        bindings_path=bindings_file,
        artifacts_dir=artifacts_dir,
    )
    assert ok_res.passed is True
    assert ok_res.stage2_arch_passed is True
    assert ok_res.stage6_drift_passed is True
    assert ok_res.reason == "proof_gate_swe_patch_verified"
    assert ok_res.violations_count == 0
    assert ok_res.bindings_sha256_expected == sha256_hex(SAMPLE_BINDINGS)
    assert ok_res.bindings_sha256_actual == sha256_hex(SAMPLE_BINDINGS)

    # 2. Stage 2 violation (SAB-LOGOS-03: plugin #061 imports 'pg') fails closed.
    violated_arch = _arch_verdict(
        status="VIOLATION",
        violations=[
            {
                "rule_id": "MODULO-ARCH-001",
                "severity": "CRITICAL",
                "subject_id": "engineering.chora_sweep_dashboard",
                "plugin_number": 61,
                "file": "plugins/engineering/chora_sweep_dashboard/src/repo.ts",
                "line": 18,
                "message": "Stateless projector (#061) imports 'pg' directly.",
            }
        ],
    )
    res_s2 = verify_swe_patch_logos_stages(
        arch_verdict=violated_arch,
        receipt=matching_receipt,
        bindings_bytes=SAMPLE_BINDINGS,
        artifacts_dir=artifacts_dir,
    )
    assert res_s2.passed is False
    assert res_s2.stage2_arch_passed is False
    assert res_s2.reason == "proof_gate_arch_violation"
    assert res_s2.violations_count == 1
    assert len(canonical_bytes(res_s2.envelope)) < MAX_SUMMARY_BYTES

    # 3. Stage 2 forged status="PASS" with non-empty violations fails closed.
    forged_arch = _arch_verdict(
        status="PASS",
        violations=[{"rule_id": "MODULO-ARCH-004", "message": "Plugin #201 exceeds closed-world cap"}],
    )
    res_s2_forged = verify_swe_patch_logos_stages(
        arch_verdict=forged_arch,
        receipt=matching_receipt,
        bindings_bytes=SAMPLE_BINDINGS,
    )
    assert res_s2_forged.passed is False
    assert res_s2_forged.stage2_arch_passed is False
    assert res_s2_forged.reason == "proof_gate_arch_violation"

    # 4. Stage 6 bindings.json drift (1-byte mutation) fails closed.
    drifted_bindings = SAMPLE_BINDINGS + b" "
    res_drift = verify_swe_patch_logos_stages(
        arch_verdict=clean_arch,
        receipt=matching_receipt,
        bindings_bytes=drifted_bindings,
    )
    assert res_drift.passed is False
    assert res_drift.stage2_arch_passed is True
    assert res_drift.stage6_drift_passed is False
    assert res_drift.reason == "proof_gate_bindings_drift"
    assert res_drift.bindings_sha256_expected != res_drift.bindings_sha256_actual

    # 5. Stage 6 missing bindings.json fails closed.
    res_missing_b = verify_swe_patch_logos_stages(
        arch_verdict=clean_arch,
        receipt=matching_receipt,
        bindings_path=tmp_path / "models" / "missing.json",
    )
    assert res_missing_b.passed is False
    assert res_missing_b.reason == "proof_gate_bindings_missing"

    # 6. Stage 6 forged axiom in receipt fails closed.
    forged_rcpt = _passing_receipt(
        SAMPLE_SPEC_A,
        bindings_bytes=SAMPLE_BINDINGS,
        lean_axioms_used=["propext", "custom_unsound_ax"],
    )
    res_ax = verify_swe_patch_logos_stages(
        arch_verdict=clean_arch,
        receipt=forged_rcpt,
        bindings_bytes=SAMPLE_BINDINGS,
    )
    assert res_ax.passed is False
    assert res_ax.stage6_drift_passed is False
    assert res_ax.reason == "proof_gate_unsound_axiom"


def test_proof_gate_validator_stage2_and_stage6_fencing(tmp_path: Path) -> None:
    validator = ProofGateValidator(cache_dir=tmp_path / "cache", artifacts_dir=tmp_path / ".praxis" / "artifacts")
    clean_arch = _arch_verdict(status="PASS", violations=[])
    matching_receipt = _passing_receipt(SAMPLE_SPEC_A, bindings_bytes=SAMPLE_BINDINGS)
    swe_check = Check("swe_patch_logos", PROOF_GATE, parameters={"swe_patch_stages": True})

    # 1. Both Stage 2 and Stage 6 clean -> PASS.
    r_ok = asyncio.run(
        validator.validate(
            _source({
                "logos.spec": SAMPLE_SPEC_A,
                "logos.arch_verdict-v1.json": canonical_bytes(clean_arch),
                "logos.receipt-v1.json": canonical_bytes(matching_receipt),
                "models/bindings.json": SAMPLE_BINDINGS,
            }),
            swe_check,
        )
    )
    assert r_ok.status is CheckStatus.PASS
    assert r_ok.reason == "proof_gate_verified"
    env_ok = json.loads(r_ok.stdout)
    assert env_ok["stage2_arch_passed"] is True
    assert env_ok["stage6_drift_passed"] is True

    # 2. Mutate models/bindings.json after cache populated -> MUST NOT hit cache; fails closed with drift!
    r_drift = asyncio.run(
        validator.validate(
            _source({
                "logos.spec": SAMPLE_SPEC_A,
                "logos.arch_verdict-v1.json": canonical_bytes(clean_arch),
                "logos.receipt-v1.json": canonical_bytes(matching_receipt),
                "models/bindings.json": SAMPLE_BINDINGS + b"\n",
            }),
            swe_check,
        )
    )
    assert r_drift.status is CheckStatus.FAIL
    assert r_drift.reason == "proof_gate_bindings_drift"

    # 3. Stage 2 VIOLATION in workspace -> MUST NOT hit cache; fails closed with arch violation!
    bad_arch = _arch_verdict(
        status="VIOLATION",
        violations=[{"rule_id": "MODULO-ARCH-003", "severity": "CRITICAL", "message": "WASI ambient import"}],
    )
    r_arch = asyncio.run(
        validator.validate(
            _source({
                "logos.spec": SAMPLE_SPEC_A,
                "logos.arch_verdict-v1.json": canonical_bytes(bad_arch),
                "logos.receipt-v1.json": canonical_bytes(matching_receipt),
                "models/bindings.json": SAMPLE_BINDINGS,
            }),
            swe_check,
        )
    )
    assert r_arch.status is CheckStatus.FAIL
    assert r_arch.reason == "proof_gate_arch_violation"

    # 4. Standalone logos.arch_verdict-v1 DAG node (clean PASS vs VIOLATION).
    r_arch_only_pass = asyncio.run(
        validator.validate(
            _source({"logos.arch_verdict-v1.json": canonical_bytes(clean_arch)}),
            Check("arch_pass", PROOF_GATE),
        )
    )
    assert r_arch_only_pass.status is CheckStatus.PASS
    assert r_arch_only_pass.reason == "proof_gate_arch_clean"

    r_arch_only_fail = asyncio.run(
        validator.validate(
            _source({"logos.arch_verdict-v1.json": canonical_bytes(bad_arch)}),
            Check("arch_fail", PROOF_GATE),
        )
    )
    assert r_arch_only_fail.status is CheckStatus.FAIL
    assert r_arch_only_fail.reason == "proof_gate_arch_violation"


# ---------------------------------------------------------------------------
# (5) Sub-2 KiB (< 2,048 bytes) Spill-Safe Verdict Envelope
# ---------------------------------------------------------------------------


def test_sub_2kib_spill_safe_verdict_and_artifact_files(tmp_path: Path) -> None:
    artifacts_dir = tmp_path / ".praxis" / "artifacts"
    validator = ProofGateValidator(cache_dir=tmp_path / "cache", artifacts_dir=artifacts_dir)

    # 1. Large REFUTED witness counterexample (> 40 KiB) spills atomically to .praxis/artifacts/<sha256>.json.
    huge_witness = {
        "schema": LOGOS_WITNESS_SCHEMA,
        "witness_kind": "state_trace",
        "invariant_id": "inv_monotone_generation_fence",
        "severity": "CRITICAL",
        "state_trace": [
            {"step": i, "generation": i, "state": "S" * 96}
            for i in range(400)
        ],
    }
    refuted_receipt = _passing_receipt(
        SAMPLE_SPEC_A,
        verdict="REFUTED",
        extra={"witness": huge_witness},
    )
    assert len(canonical_bytes(refuted_receipt)) > 40_000

    res_ref = asyncio.run(
        validator.validate(
            _source({
                "logos.spec": SAMPLE_SPEC_A,
                "logos.receipt-v1.json": canonical_bytes(refuted_receipt),
            }),
            Check("spill_refuted", PROOF_GATE),
        )
    )
    assert res_ref.status is CheckStatus.FAIL
    assert res_ref.reason == "proof_gate_refuted"
    assert len(res_ref.stdout.encode("utf-8")) < MAX_SUMMARY_BYTES

    env_ref = json.loads(res_ref.stdout)
    assert env_ref["witness_summary"]["witness_kind"] == "state_trace"
    assert env_ref["witness_summary"]["step_count"] == 400
    assert "witness" not in env_ref
    spill = env_ref["artifact_spill"]
    assert spill["ref"] == f".praxis/artifacts/{spill['sha256']}.json"
    spill_file = artifacts_dir / f"{spill['sha256']}.json"
    assert spill_file.is_file()
    raw_spilled = spill_file.read_bytes()
    assert sha256_hex(raw_spilled) == spill["sha256"]
    assert spill["bytes"] == len(raw_spilled)
    assert len(json.loads(raw_spilled.decode("utf-8"))["witness"]["state_trace"]) == 400

    # 2. Large UNSAT minimal core (SAB-LOGOS-05) spills and stays strictly < 2,048 bytes.
    unsat_receipt = _passing_receipt(
        SAMPLE_SPEC_A,
        verdict="UNSAT",
        extra={"unsat_core_atoms": [f"hard_commitment_task_{i:04d}_overlaps_window" for i in range(300)]},
    )
    res_unsat = asyncio.run(
        validator.validate(
            _source({
                "logos.spec": SAMPLE_SPEC_A,
                "logos.receipt-v1.json": canonical_bytes(unsat_receipt),
            }),
            Check("spill_unsat", PROOF_GATE),
        )
    )
    assert res_unsat.status is CheckStatus.FAIL
    assert res_unsat.reason == "proof_gate_unsat"
    assert len(res_unsat.stdout.encode("utf-8")) < MAX_SUMMARY_BYTES
    env_unsat = json.loads(res_unsat.stdout)
    assert env_unsat["witness_summary"]["unsat_core_count"] == 300
    assert (artifacts_dir / f"{env_unsat['artifact_spill']['sha256']}.json").is_file()

    # 3. Massive arch_verdict with 250 violations spills and stays strictly < 2,048 bytes.
    many_violations = [
        {
            "rule_id": f"MODULO-ARCH-{(i % 4) + 1:03d}",
            "severity": "CRITICAL",
            "subject_id": f"plugin_{i:03d}_with_very_long_identifier_name",
            "file": f"plugins/domain/plugin_{i:03d}/src/index.ts",
            "line": i + 1,
            "message": "Forbidden ambient import " + ("x" * 120),
        }
        for i in range(250)
    ]
    huge_arch = _arch_verdict(status="VIOLATION", violations=many_violations)
    res_huge_arch = asyncio.run(
        validator.validate(
            _source({"logos.arch_verdict-v1.json": canonical_bytes(huge_arch)}),
            Check("spill_arch", PROOF_GATE),
        )
    )
    assert res_huge_arch.status is CheckStatus.FAIL
    assert res_huge_arch.reason == "proof_gate_arch_violation"
    assert len(res_huge_arch.stdout.encode("utf-8")) < MAX_SUMMARY_BYTES
    env_arch = json.loads(res_huge_arch.stdout)
    assert env_arch["violations_count"] == 250
    assert (artifacts_dir / f"{env_arch['artifact_spill']['sha256']}.json").is_file()


# ---------------------------------------------------------------------------
# (6) Host Registration & HeavyLock Wiring
# ---------------------------------------------------------------------------


def test_host_registers_proof_gate_validator(tmp_path: Path) -> None:
    assert PROOF_GATE_VALIDATOR == PROOF_GATE == "proof-gate"
    assert PROOF_GATE_VALIDATOR in BUILTIN_VALIDATORS

    # Remote validator config cannot shadow built-in proof-gate.
    with pytest.raises(HostConfigError):
        parse_host_config({
            "data_dir": str(tmp_path / "shadow"),
            "clients": [{"id": "modulo", "token_sha256": token_digest(MODULO_TOKEN), "roles": ["admin"]}],
            "validators": [{
                "name": PROOF_GATE_VALIDATOR,
                "base_url": "http://127.0.0.1:8300",
                "path": "/mcp",
                "token_env": "LOGOS_TOKEN",
            }],
        })

    # Host WITH heavy_lock wraps ProofGateValidator in HeavyLockedValidator (PROOF_GATE -> LOGOS).
    cfg_heavy = parse_host_config({
        "data_dir": str(tmp_path / "host-heavy"),
        "clients": [{"id": "modulo", "token_sha256": token_digest(MODULO_TOKEN), "roles": ["admin"]}],
        "heavy_lock": {
            "lock_file": str(tmp_path / "heavy_solver.flock"),
            "slots": 1,
            "wait_seconds": 5.0,
        },
    })
    host_heavy = build_host(cfg_heavy)
    try:
        assert PROOF_GATE in host_heavy.kernel.validators
        registered = host_heavy.kernel.validators[PROOF_GATE]
        assert isinstance(registered, HeavyLockedValidator)
        assert isinstance(registered.inner, ProofGateValidator)
        assert host_heavy.heavy_lock is not None
        assert host_heavy.heavy_lock.matches(PROOF_GATE)
    finally:
        host_heavy.close()

    # Host WITHOUT heavy_lock registers ProofGateValidator directly with persistent cache & spill dirs.
    cfg_plain = parse_host_config({
        "data_dir": str(tmp_path / "host-plain"),
        "clients": [{"id": "modulo", "token_sha256": token_digest(MODULO_TOKEN), "roles": ["admin"]}],
    })
    host_plain = build_host(cfg_plain)
    try:
        plain_reg = host_plain.kernel.validators[PROOF_GATE]
        assert isinstance(plain_reg, ProofGateValidator)
        assert plain_reg.cache.cache_dir == (tmp_path / "host-plain").resolve() / "proof_gate_cache"
        assert plain_reg.artifacts_dir == (tmp_path / "host-plain").resolve() / ".praxis" / "artifacts"
    finally:
        host_plain.close()
