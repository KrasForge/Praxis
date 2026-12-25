"""ADR-0017 / TECHNE-130 Praxis tests: memoized SimGate validator, DES flock tuning, and Host wiring."""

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
    SIM_GATE_VALIDATOR,
    HostConfigError,
    parse_host_config,
)
from praxis.host.heavy_lock import HeavyLockedValidator
from praxis.host.sim_tuning import (
    WORKTREE_FLOCK_MODEL_ID,
    build_worktree_flock_model,
    tune_worktree_flock_bounds,
)
from praxis.kernel.authority import Authority
from praxis.kernel.contracts import Check
from praxis.kernel.graph import Dependency, ProcessGraph
from praxis.kernel.runtime import Kernel
from praxis.kernel.spec import ProcessSpec
from praxis.storage.graphs import GraphStore
from praxis.storage.sqlite import SQLiteStore
from praxis.validators.protocol import CheckStatus, ValidationInput, Validator
from praxis.validators.sim_gate import (
    CHORA_MODEL_SCHEMA,
    CHORA_RECEIPT_SCHEMA,
    CHORA_WITNESS_SCHEMA,
    MAX_SUMMARY_BYTES,
    SIM_GATE,
    SimGateValidator,
    compute_model_sha256,
    compute_output_sha256,
    compute_provenance_merkle_root,
    extract_output_payload,
    sim_gate_cache_key,
)
from praxis.workspaces.local import LocalWorkspaces

BINARY_SHA_A = "a" * 64
BINARY_SHA_B = "b" * 64
MODULO_TOKEN = "praxis-adr0017-token-0123456789"


def _bound_model(
    *,
    max_worktrees: int = 12,
    solver_hold_ms_p95: float = 14200.0,
    flock_timeout_ms: int = 360000,
    master_seed: int = 20261225,
) -> dict[str, Any]:
    return build_worktree_flock_model(
        max_worktrees=max_worktrees,
        solver_hold_ms_p95=solver_hold_ms_p95,
        flock_timeout_ms=flock_timeout_ms,
        master_seed=master_seed,
    )


def _verified_receipt(
    model: dict[str, Any],
    *,
    binary_sha: str = BINARY_SHA_A,
    master_seed: int | None = None,
    quantiles: dict[str, float] | None = None,
    trajectories: list[dict[str, Any]] | None = None,
    witness: dict[str, Any] | None = None,
) -> dict[str, Any]:
    seed = model["determinism"]["master_seed"] if master_seed is None else master_seed
    receipt: dict[str, Any] = {
        "schema": CHORA_RECEIPT_SCHEMA,
        "status": "verified_envelope",
        "chora_binary_sha256": binary_sha,
        "model_sha256": compute_model_sha256(model),
        "input_provenance_merkle_root": compute_provenance_merkle_root(model["parameters"]),
        "master_seed": seed,
        "quantiles": quantiles or {"wait_ms_p50": 1820.0, "wait_ms_p95": 14110.0, "wait_ms_p99": 28900.0},
    }
    if trajectories is not None:
        receipt["trajectories"] = trajectories
    if witness is not None:
        receipt["witness"] = witness
    payload = extract_output_payload(receipt)
    receipt["output_sha256"] = compute_output_sha256(payload)
    return receipt


def _source(files: dict[str, bytes], *, pid: str = "proc-1", attempt: str = "att-1", snap: str = "snap-1") -> ValidationInput:
    return ValidationInput(pid, attempt, snap, tuple(sorted(files.items())))


# ---------------------------------------------------------------------------
# (a) Crash-recovery resume hitting (binary_sha256, model_sha256, master_seed)
#     cache with 0 re-computation
# ---------------------------------------------------------------------------


def test_crash_recovery_resume_hits_cache_with_zero_recomputation(tmp_path: Path) -> None:
    cache_dir = tmp_path / "sim_gate_cache"
    artifacts_dir = tmp_path / ".praxis" / "artifacts"
    model = _bound_model()
    check = Check("sim_envelope", SIM_GATE)
    assert isinstance(SimGateValidator(cache_dir=cache_dir, artifacts_dir=artifacts_dir), Validator)

    calls_before_crash = 0

    async def runner_v1(m: dict[str, Any], seed: int) -> dict[str, Any]:
        nonlocal calls_before_crash
        calls_before_crash += 1
        return _verified_receipt(m, binary_sha=BINARY_SHA_A, master_seed=seed)

    # First execution before crash: computes once and persists to disk cache.
    v1 = SimGateValidator(
        cache_dir=cache_dir,
        artifacts_dir=artifacts_dir,
        runner=runner_v1,
        chora_binary_sha256=BINARY_SHA_A,
    )
    src = _source({"chora.model-v1.json": canonical_bytes(model)})
    res1 = asyncio.run(v1.validate(src, check))
    assert res1.status is CheckStatus.PASS
    assert res1.reason == "sim_gate_verified_envelope"
    env1 = json.loads(res1.stdout)
    assert env1["cache_hit"] is False
    assert v1.runner_invocations == 1
    assert calls_before_crash == 1
    assert len(res1.stdout.encode("utf-8")) < MAX_SUMMARY_BYTES

    # Simulate crash & restart: brand new validator instance pointing to the same cache_dir.
    calls_after_crash = 0

    async def runner_v2(m: dict[str, Any], seed: int) -> dict[str, Any]:
        nonlocal calls_after_crash
        calls_after_crash += 1
        raise AssertionError("runner must not be called on crash-recovery cache hit")

    v2 = SimGateValidator(
        cache_dir=cache_dir,
        artifacts_dir=artifacts_dir,
        runner=runner_v2,
        chora_binary_sha256=BINARY_SHA_A,
    )
    res2 = asyncio.run(v2.validate(_source({"chora.model-v1.json": canonical_bytes(model)}, attempt="att-2", snap="snap-2"), check))
    assert res2.status is CheckStatus.PASS
    assert res2.reason == "sim_gate_verified_envelope"
    env2 = json.loads(res2.stdout)
    assert env2["cache_hit"] is True
    assert env2["cache_key"] == env1["cache_key"]
    assert env2["output_sha256"] == env1["output_sha256"]
    assert env2["input_provenance_merkle_root"] == env1["input_provenance_merkle_root"]
    assert v2.runner_invocations == 0
    assert v2.cache_hits == 1
    assert calls_after_crash == 0


def test_process_graph_crash_recovery_reuses_simgate_cache(tmp_path: Path) -> None:
    """End-to-end ProcessGraph + SQLiteStore crash recovery hits SimGate cache with 0 re-runs."""
    cache_dir = tmp_path / "sim_gate_cache"
    artifacts_dir = tmp_path / ".praxis" / "artifacts"
    ws_dir = tmp_path / "workspaces"
    db_path = tmp_path / "runtime.db"
    model = _bound_model()
    model_json = canonical_bytes(model).decode("utf-8")

    write_model_argv = [
        sys.executable,
        "-c",
        f"from pathlib import Path; Path('chora.model-v1.json').write_text({model_json!r})",
    ]

    async def _run_scenario() -> None:
        # Phase 1: Run SimGate node A inside a 2-node ProcessGraph (A -> B), then "crash" before B runs.
        calls_run1 = 0

        def runner_run1(m: dict[str, Any], seed: int) -> dict[str, Any]:
            nonlocal calls_run1
            calls_run1 += 1
            return _verified_receipt(m, binary_sha=BINARY_SHA_A, master_seed=seed)

        ws1 = LocalWorkspaces(ws_dir)
        store1 = SQLiteStore(db_path)
        auth1 = Authority(execution_defaults=frozenset({"local", "fake"}))
        sg1 = SimGateValidator(
            cache_dir=cache_dir,
            artifacts_dir=artifacts_dir,
            runner=runner_run1,
            chora_binary_sha256=BINARY_SHA_A,
        )
        k1 = Kernel(
            store1,
            ws1,
            {"local": LocalProcessExecutor(ws1), "fake": FakeExecutor()},
            authority=auth1,
            validators={SIM_GATE: sg1},
        )
        spec_a = ProcessSpec(
            "run chora sim gate",
            "local",
            inputs={"argv": write_model_argv},
            contract={
                "required_outputs": ["chora.model-v1.json"],
                "validators": [{"check_id": "sim_gate_a", "validator": SIM_GATE}],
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
        assert sg1.runner_invocations == 1
        assert calls_run1 == 1
        assert json.loads(ver_a.results[0].stdout)["cache_hit"] is False
        # Simulate host crash before node_b executes.
        store1.close()

        # Phase 2: Recover from SQLiteStore with a fresh Kernel + fresh SimGateValidator over same cache_dir.
        calls_run2 = 0

        def runner_run2(m: dict[str, Any], seed: int) -> dict[str, Any]:
            nonlocal calls_run2
            calls_run2 += 1
            return _verified_receipt(m, binary_sha=BINARY_SHA_A, master_seed=seed)

        ws2 = LocalWorkspaces(ws_dir)
        store2 = SQLiteStore(db_path)
        auth2 = Authority(execution_defaults=frozenset({"local", "fake"}))
        sg2 = SimGateValidator(
            cache_dir=cache_dir,
            artifacts_dir=artifacts_dir,
            runner=runner_run2,
            chora_binary_sha256=BINARY_SHA_A,
        )
        k2 = Kernel(
            store2,
            ws2,
            {"local": LocalProcessExecutor(ws2), "fake": FakeExecutor()},
            authority=auth2,
            validators={SIM_GATE: sg2},
        )
        k2.recover_records()
        graphs2 = GraphStore(store2)
        recovered_graph = graphs2.load(graph.graph_id)
        assert recovered_graph.resolve(node_b, {n: k2.processes[n].state for n in recovered_graph.nodes}).state == "runnable"

        # Re-evaluating an identical SimGate node after crash recovery hits the disk cache with 0 re-computation.
        node_a_replay = k2.create(spec_a).process_id
        k2.start(node_a_replay)
        await k2.tasks[node_a_replay]
        ver_replay = k2.result(node_a_replay).verification
        assert ver_replay is not None and ver_replay.approved
        replay_env = json.loads(ver_replay.results[0].stdout)
        assert replay_env["cache_hit"] is True
        assert sg2.runner_invocations == 0
        assert calls_run2 == 0

        # Finish downstream node B in recovered ProcessGraph.
        k2.start(node_b)
        await k2.tasks[node_b]
        assert k2.processes[node_b].state.value == "completed"
        store2.close()

    asyncio.run(_run_scenario())


# ---------------------------------------------------------------------------
# (b) Cache invalidation on ANY change to (binary_sha256, model_sha256, master_seed)
# ---------------------------------------------------------------------------


def test_cache_invalidates_on_binary_model_or_seed_change(tmp_path: Path) -> None:
    cache_dir = tmp_path / "cache"
    artifacts_dir = tmp_path / ".praxis" / "artifacts"
    model = _bound_model(master_seed=1001)
    model_bytes = canonical_bytes(model)

    def _make_runner(bin_sha: str):
        def _runner(m: dict[str, Any], seed: int) -> dict[str, Any]:
            return _verified_receipt(m, binary_sha=bin_sha, master_seed=seed)
        return _runner

    validator = SimGateValidator(
        cache_dir=cache_dir,
        artifacts_dir=artifacts_dir,
        runner=_make_runner(BINARY_SHA_A),
        chora_binary_sha256=BINARY_SHA_A,
    )

    # 1. Baseline miss -> cached.
    r0 = asyncio.run(validator.validate(_source({"chora.model-v1.json": model_bytes}), Check("c0", SIM_GATE)))
    assert r0.status is CheckStatus.PASS
    assert json.loads(r0.stdout)["cache_hit"] is False
    assert validator.runner_invocations == 1

    # 2. Same tuple -> cache hit.
    r1 = asyncio.run(validator.validate(_source({"chora.model-v1.json": model_bytes}), Check("c1", SIM_GATE)))
    assert json.loads(r1.stdout)["cache_hit"] is True
    assert validator.runner_invocations == 1

    # 3. Change ONLY master_seed (via check override, identical model_sha256 & binary_sha256) -> cache miss!
    r_seed = asyncio.run(
        validator.validate(
            _source({"chora.model-v1.json": model_bytes}),
            Check("c_seed", SIM_GATE, parameters={"master_seed": 2002}),
        )
    )
    assert r_seed.status is CheckStatus.PASS
    assert json.loads(r_seed.stdout)["cache_hit"] is False
    assert json.loads(r_seed.stdout)["master_seed"] == 2002
    assert validator.runner_invocations == 2

    # 4. Change ONLY chora_binary_sha256 (identical model_sha256 & master_seed) -> cache miss!
    validator_b = SimGateValidator(
        cache_dir=cache_dir,
        artifacts_dir=artifacts_dir,
        runner=_make_runner(BINARY_SHA_B),
        chora_binary_sha256=BINARY_SHA_B,
    )
    r_bin = asyncio.run(validator_b.validate(_source({"chora.model-v1.json": model_bytes}), Check("c_bin", SIM_GATE)))
    assert r_bin.status is CheckStatus.PASS
    assert json.loads(r_bin.stdout)["cache_hit"] is False
    assert json.loads(r_bin.stdout)["chora_binary_sha256"] == BINARY_SHA_B
    assert validator_b.runner_invocations == 1

    # 5. Change ONLY model_sha256 (mutate parameter, keep binary_sha256 & master_seed) -> cache miss!
    mutated_model = _bound_model(max_worktrees=16, master_seed=1001)
    assert compute_model_sha256(mutated_model) != compute_model_sha256(model)
    r_mod = asyncio.run(
        validator.validate(_source({"chora.model-v1.json": canonical_bytes(mutated_model)}), Check("c_mod", SIM_GATE))
    )
    assert r_mod.status is CheckStatus.PASS
    assert json.loads(r_mod.stdout)["cache_hit"] is False
    assert validator.runner_invocations == 3

    # 6. Corrupt cache file on disk -> safely treated as miss and re-computed.
    key = sim_gate_cache_key(BINARY_SHA_A, compute_model_sha256(model), 1001)
    (cache_dir / f"{key}.json").write_text("{corrupt-json", encoding="utf-8")
    fresh = SimGateValidator(
        cache_dir=cache_dir,
        artifacts_dir=artifacts_dir,
        runner=_make_runner(BINARY_SHA_A),
        chora_binary_sha256=BINARY_SHA_A,
    )
    r_corrupt = asyncio.run(fresh.validate(_source({"chora.model-v1.json": model_bytes}), Check("c_rec", SIM_GATE)))
    assert r_corrupt.status is CheckStatus.PASS
    assert json.loads(r_corrupt.stdout)["cache_hit"] is False
    assert fresh.runner_invocations == 1


# ---------------------------------------------------------------------------
# (c) Fail-closed provenance & receipt envelope checks
# ---------------------------------------------------------------------------


def test_fail_closed_preflight_unbound_and_caller_assumed(tmp_path: Path) -> None:
    called = 0

    def never_called(m: dict[str, Any], seed: int) -> dict[str, Any]:
        nonlocal called
        called += 1
        return _verified_receipt(m)

    validator = SimGateValidator(
        cache_dir=tmp_path / "cache",
        artifacts_dir=tmp_path / ".praxis" / "artifacts",
        runner=never_called,
        chora_binary_sha256=BINARY_SHA_A,
    )

    # Unbound parameter halts before trajectory 0 (0 runner calls).
    unbound_model = build_worktree_flock_model(max_worktrees=12, solver_hold_ms_p95=14200.0, flock_timeout_ms=None)
    r_unbound = asyncio.run(
        validator.validate(_source({"chora.model-v1.json": canonical_bytes(unbound_model)}), Check("u", SIM_GATE))
    )
    assert r_unbound.status is CheckStatus.FAIL
    assert r_unbound.reason == "sim_gate_needs_parameters"
    env_u = json.loads(r_unbound.stdout)
    assert env_u["status"] == "needs_parameters"
    assert env_u["missing_parameters"] == ["flock_timeout_ms"]
    assert called == 0
    assert validator.runner_invocations == 0

    # Disallowed caller_assumed when allow_caller_assumed == False halts before trajectory 0.
    assumed_model = _bound_model()
    assumed_model["parameters"]["flock_timeout_ms"]["source_kind"] = "caller_assumed"
    r_prov = asyncio.run(
        validator.validate(_source({"chora.model-v1.json": canonical_bytes(assumed_model)}), Check("p", SIM_GATE))
    )
    assert r_prov.status is CheckStatus.FAIL
    assert r_prov.reason == "sim_gate_provenance_rejected"
    assert json.loads(r_prov.stdout)["status"] == "provenance_rejected"
    assert called == 0

    # fp_contract != "off" rejected fail-closed (CHORA-INV-02).
    bad_fp = _bound_model()
    bad_fp["determinism"]["fp_contract"] = "fast"
    r_fp = asyncio.run(
        validator.validate(_source({"chora.model-v1.json": canonical_bytes(bad_fp)}), Check("fp", SIM_GATE))
    )
    assert r_fp.status is CheckStatus.FAIL
    assert r_fp.reason == "sim_gate_invalid_model"
    assert called == 0


@pytest.mark.parametrize(
    ("receipt_status", "expected_reason"),
    [
        ("needs_parameters", "sim_gate_needs_parameters"),
        ("provenance_rejected", "sim_gate_provenance_rejected"),
        ("invariant_violated", "sim_gate_invariant_violated"),
        ("budget_exceeded", "sim_gate_budget_exceeded"),
    ],
)
def test_fail_closed_rejected_receipt_statuses(
    tmp_path: Path, receipt_status: str, expected_reason: str
) -> None:
    model = _bound_model()
    receipt: dict[str, Any] = {
        "schema": CHORA_RECEIPT_SCHEMA,
        "status": receipt_status,
        "chora_binary_sha256": BINARY_SHA_A,
        "model_sha256": compute_model_sha256(model),
        "input_provenance_merkle_root": compute_provenance_merkle_root(model["parameters"]),
        "master_seed": model["determinism"]["master_seed"],
        "output_sha256": "0" * 64,
        "missing_parameters": ["flock_timeout_ms"] if receipt_status == "needs_parameters" else [],
    }
    validator = SimGateValidator(cache_dir=tmp_path / "cache", artifacts_dir=tmp_path / ".praxis" / "artifacts")
    src = _source({
        "chora.model-v1.json": canonical_bytes(model),
        "chora.receipt-v1.json": canonical_bytes(receipt),
    })
    res = asyncio.run(validator.validate(src, Check("chk", SIM_GATE)))
    assert res.status is CheckStatus.FAIL
    assert res.reason == expected_reason
    env = json.loads(res.stdout)
    assert env["status"] == receipt_status
    assert len(res.stdout.encode("utf-8")) < MAX_SUMMARY_BYTES


def test_verified_envelope_cryptographic_binding_and_tamper_detection(tmp_path: Path) -> None:
    model = _bound_model()
    good_receipt = _verified_receipt(model)
    validator = SimGateValidator(cache_dir=tmp_path / "cache", artifacts_dir=tmp_path / ".praxis" / "artifacts")

    # 1. Valid verified_envelope passes.
    res_ok = asyncio.run(
        validator.validate(
            _source({
                "chora.model-v1.json": canonical_bytes(model),
                "chora.receipt-v1.json": canonical_bytes(good_receipt),
            }),
            Check("ok", SIM_GATE),
        )
    )
    assert res_ok.status is CheckStatus.PASS
    assert res_ok.reason == "sim_gate_verified_envelope"

    # 2. Tamper output_sha256 -> fail closed (even with cache populated from step 1!).
    bad_out = dict(good_receipt, output_sha256="f" * 64)
    res_bad_out = asyncio.run(
        validator.validate(
            _source({
                "chora.model-v1.json": canonical_bytes(model),
                "chora.receipt-v1.json": canonical_bytes(bad_out),
            }),
            Check("bad_out", SIM_GATE),
        )
    )
    assert res_bad_out.status is CheckStatus.FAIL
    assert res_bad_out.reason == "sim_gate_output_digest_mismatch"

    # 3. Tamper input_provenance_merkle_root -> fail closed.
    bad_merkle = dict(good_receipt, input_provenance_merkle_root="e" * 64)
    res_bad_merkle = asyncio.run(
        validator.validate(
            _source({
                "chora.model-v1.json": canonical_bytes(model),
                "chora.receipt-v1.json": canonical_bytes(bad_merkle),
            }),
            Check("bad_merkle", SIM_GATE),
        )
    )
    assert res_bad_merkle.status is CheckStatus.FAIL
    assert res_bad_merkle.reason == "sim_gate_provenance_merkle_mismatch"

    # 4. Transient runner error returns UNAVAILABLE and is NOT cached.
    attempts = 0

    def flaky_runner(m: dict[str, Any], seed: int) -> dict[str, Any]:
        nonlocal attempts
        attempts += 1
        if attempts == 1:
            raise ConnectionError("chora :8200 unreachable")
        return _verified_receipt(m, binary_sha=BINARY_SHA_A, master_seed=seed)

    flaky_validator = SimGateValidator(
        cache_dir=tmp_path / "flaky_cache",
        artifacts_dir=tmp_path / ".praxis" / "artifacts",
        runner=flaky_runner,
        chora_binary_sha256=BINARY_SHA_A,
    )
    src_model = _source({"chora.model-v1.json": canonical_bytes(model)})
    r_err = asyncio.run(flaky_validator.validate(src_model, Check("flaky", SIM_GATE)))
    assert r_err.status is CheckStatus.UNAVAILABLE
    assert r_err.retryable is True
    r_retry = asyncio.run(flaky_validator.validate(src_model, Check("flaky", SIM_GATE)))
    assert r_retry.status is CheckStatus.PASS
    assert attempts == 2

    # 5. Unknown check parameter returns ERROR.
    r_bad_param = asyncio.run(
        validator.validate(src_model, Check("bad_param", SIM_GATE, parameters={"unknown_flag": True}))
    )
    assert r_bad_param.status is CheckStatus.ERROR
    assert r_bad_param.reason == "invalid_sim_gate_parameters"


# ---------------------------------------------------------------------------
# (d) Sub-2 KiB (< 2,048 bytes) spill-safe verdict envelope
# ---------------------------------------------------------------------------


def test_sub_2kib_spill_safe_verdict_and_artifact_file(tmp_path: Path) -> None:
    artifacts_dir = tmp_path / ".praxis" / "artifacts"
    model = _bound_model()

    # Build a large trajectory & witness payload (> 40 KiB) that MUST spill to .praxis/artifacts/<sha256>.json.
    large_trajectories = [
        {
            "trajectory_id": idx,
            "peak_queued_solvers": idx % 17,
            "observed_wait_ms": 1200.0 + idx * 3.5,
            "trace_note": "x" * 64,
        }
        for idx in range(400)
    ]
    large_receipt = _verified_receipt(model, trajectories=large_trajectories)
    assert len(canonical_bytes(large_receipt)) > 40_000

    validator = SimGateValidator(cache_dir=tmp_path / "cache", artifacts_dir=artifacts_dir)
    res = asyncio.run(
        validator.validate(
            _source({
                "chora.model-v1.json": canonical_bytes(model),
                "chora.receipt-v1.json": canonical_bytes(large_receipt),
            }),
            Check("spill_pass", SIM_GATE),
        )
    )
    assert res.status is CheckStatus.PASS
    encoded = res.stdout.encode("utf-8")
    assert len(encoded) < MAX_SUMMARY_BYTES

    env = json.loads(res.stdout)
    spill = env["artifact_spill"]
    assert spill["ref"] == f".praxis/artifacts/{spill['sha256']}.json"
    spill_file = artifacts_dir / f"{spill['sha256']}.json"
    assert spill_file.is_file()
    raw_spilled = spill_file.read_bytes()
    assert sha256_hex(raw_spilled) == spill["sha256"]
    assert spill["bytes"] == len(raw_spilled)
    spilled_doc = json.loads(raw_spilled.decode("utf-8"))
    assert len(spilled_doc["trajectories"]) == 400
    assert "trajectories" not in env

    # Failing invariant_violated receipt with huge witness event trace also stays strictly < 2,048 bytes.
    huge_witness = {
        "schema": CHORA_WITNESS_SCHEMA,
        "trajectory_id": 73,
        "invariant_id": "inv_zero_flock_starvation",
        "severity": "critical",
        "margin": -18400.0,
        "ordered_events": [
            {"ts_ns": i * 1_000_000, "event_id": f"ev-{i}", "payload": "w" * 80}
            for i in range(300)
        ],
    }
    violated_receipt: dict[str, Any] = {
        "schema": CHORA_RECEIPT_SCHEMA,
        "status": "invariant_violated",
        "chora_binary_sha256": BINARY_SHA_A,
        "model_sha256": compute_model_sha256(model),
        "input_provenance_merkle_root": compute_provenance_merkle_root(model["parameters"]),
        "master_seed": model["determinism"]["master_seed"],
        "witness": huge_witness,
    }
    violated_receipt["output_sha256"] = compute_output_sha256(extract_output_payload(violated_receipt))
    res_viol = asyncio.run(
        validator.validate(
            _source({
                "chora.model-v1.json": canonical_bytes(model),
                "chora.receipt-v1.json": canonical_bytes(violated_receipt),
            }),
            Check("spill_fail", SIM_GATE),
        )
    )
    assert res_viol.status is CheckStatus.FAIL
    assert res_viol.reason == "sim_gate_invariant_violated"
    assert len(res_viol.stdout.encode("utf-8")) < MAX_SUMMARY_BYTES
    env_viol = json.loads(res_viol.stdout)
    assert env_viol["witness_summary"]["trajectory_id"] == 73
    assert env_viol["witness_summary"]["event_count"] == 300
    assert (artifacts_dir / f"{env_viol['artifact_spill']['sha256']}.json").is_file()

    # Pathological 250 unbound parameters still compacts strictly below 2,048 bytes.
    giant_unbound = _bound_model()
    for i in range(250):
        giant_unbound["parameters"][f"missing_param_with_long_name_{i:03d}"] = {
            "type": "f64",
            "status": "unbound",
            "source_kind": "unbound",
        }
    res_many = asyncio.run(
        validator.validate(
            _source({"chora.model-v1.json": canonical_bytes(giant_unbound)}),
            Check("spill_many", SIM_GATE),
        )
    )
    assert res_many.status is CheckStatus.FAIL
    assert res_many.reason == "sim_gate_needs_parameters"
    assert len(res_many.stdout.encode("utf-8")) < MAX_SUMMARY_BYTES


# ---------------------------------------------------------------------------
# (e) DES praxis_worktree_flock_contention model builder & Host registration
# ---------------------------------------------------------------------------


def test_des_worktree_flock_contention_model_builder_and_tuner(tmp_path: Path) -> None:
    # Default §3.1 template leaves flock_timeout_ms unbound.
    template = build_worktree_flock_model(
        max_worktrees=12,
        solver_hold_ms_p95=14200.0,
        flock_timeout_ms=None,
    )
    assert template["schema"] == CHORA_MODEL_SCHEMA
    assert template["model_id"] == WORKTREE_FLOCK_MODEL_ID
    assert template["mode"] == "des_calendar"
    assert template["determinism"]["fp_contract"] == "off"
    assert template["determinism"]["reduction"] == "fixed_tree_4"
    assert template["provenance_policy"] == {"allow_caller_assumed": False, "halt_on_unbound": True}
    assert template["parameters"]["max_worktrees"]["source_kind"] == "ast_extracted"
    assert template["parameters"]["solver_hold_ms_p95"]["source_kind"] == "metron_attested"
    assert template["parameters"]["flock_timeout_ms"] == {
        "type": "u64",
        "status": "unbound",
        "source_kind": "unbound",
    }
    assert template["invariants"][0]["id"] == "inv_zero_flock_starvation"

    # Tuner computes concrete bounds from observed solver_hold_ms_p95.
    rec_fast = tune_worktree_flock_bounds(solver_hold_ms_p95=5000.0, heavy_slots=1, memory_budget_mb=16_384)
    rec_slow = tune_worktree_flock_bounds(solver_hold_ms_p95=25000.0, heavy_slots=1, memory_budget_mb=16_384)
    assert rec_fast.max_worktrees >= rec_slow.max_worktrees >= 1
    assert rec_slow.flock_timeout_ms >= 2 * 25000
    assert rec_fast.model["parameters"]["flock_timeout_ms"]["value"] == rec_fast.flock_timeout_ms
    assert rec_fast.model_sha256 == compute_model_sha256(rec_fast.model)
    assert rec_fast.heavy_lock_wait_seconds == rec_fast.flock_timeout_ms / 1000.0

    # Tuned model passes SimGateValidator with a valid verified_envelope receipt.
    receipt = _verified_receipt(rec_fast.model)
    validator = SimGateValidator(cache_dir=tmp_path / "cache", artifacts_dir=tmp_path / ".praxis" / "artifacts")
    res = asyncio.run(
        validator.validate(
            _source({
                "chora.model-v1.json": canonical_bytes(rec_fast.model),
                "chora.receipt-v1.json": canonical_bytes(receipt),
            }),
            Check("des_tune", SIM_GATE),
        )
    )
    assert res.status is CheckStatus.PASS


def test_host_registers_sim_gate_validator(tmp_path: Path) -> None:
    assert SIM_GATE_VALIDATOR == SIM_GATE
    assert SIM_GATE_VALIDATOR in BUILTIN_VALIDATORS

    # Remote validator config cannot shadow built-in sim-gate.
    with pytest.raises(HostConfigError):
        parse_host_config({
            "data_dir": str(tmp_path / "shadow"),
            "clients": [{"id": "modulo", "token_sha256": token_digest(MODULO_TOKEN), "roles": ["admin"]}],
            "validators": [{
                "name": SIM_GATE_VALIDATOR,
                "base_url": "http://127.0.0.1:8200",
                "path": "/v2/validate",
                "token_env": "CHORA_TOKEN",
            }],
        })

    # Host WITH heavy_lock wraps SimGateValidator in HeavyLockedValidator.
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
        assert SIM_GATE in host_heavy.kernel.validators
        registered = host_heavy.kernel.validators[SIM_GATE]
        assert isinstance(registered, HeavyLockedValidator)
        assert isinstance(registered.inner, SimGateValidator)
        assert host_heavy.heavy_lock is not None
        assert host_heavy.heavy_lock.matches(SIM_GATE)
    finally:
        host_heavy.close()

    # Host WITHOUT heavy_lock registers SimGateValidator directly with persistent cache & spill dirs.
    cfg_plain = parse_host_config({
        "data_dir": str(tmp_path / "host-plain"),
        "clients": [{"id": "modulo", "token_sha256": token_digest(MODULO_TOKEN), "roles": ["admin"]}],
    })
    host_plain = build_host(cfg_plain)
    try:
        plain_reg = host_plain.kernel.validators[SIM_GATE]
        assert isinstance(plain_reg, SimGateValidator)
        assert plain_reg.cache.cache_dir == (tmp_path / "host-plain").resolve() / "sim_gate_cache"
        assert plain_reg.artifacts_dir == (tmp_path / "host-plain").resolve() / ".praxis" / "artifacts"
    finally:
        host_plain.close()
