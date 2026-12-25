"""Domain I v3.0 MEV-107 & MEV-111 (#379): Gate G4 ranker, SAB-MEV-01/05, Weaver OTLP, /mev-sim, and MevSimValidator."""

from __future__ import annotations

import asyncio
from concurrent.futures import ThreadPoolExecutor
import copy
import json
import math
from pathlib import Path
import threading
import time
from typing import Any

import pytest

from praxis._shared import canonical_bytes
from praxis.cli import main as cli_main
from praxis.host.app import build_host
from praxis.host.auth import token_digest
from praxis.host.config import BUILTIN_VALIDATORS, MEV_SIM_VALIDATOR, parse_host_config
from praxis.host.heavy_lock import DEFAULT_HEAVY_SERVICES, HeavyLock, HeavyLockedValidator
from praxis.kernel.contracts import Check
from praxis.kernel.graph_document import parse_graph
from praxis.mev import (
    ALPHA_SPEC_SCHEMA,
    AirgapRegistry,
    CUSTODY_BLOCKED_AUDIT_SCOPE,
    CustodyPolicy,
    CustodyViolationError,
    DEFAULT_TARGET_RANK_WEIGHTS,
    HistoricalBlockObservation,
    MevScoutProfile,
    MevTargetCandidate,
    SIM_SCORECARD_SCHEMA,
    SLASH_WORKFLOWS,
    SLIP_MODES,
    TARGETS_RANKED_SCHEMA,
    TargetRankWeights,
    build_bubblewrap_sim_command,
    build_domain_i_mev_pipeline_graph,
    build_mev_span,
    compute_asymmetry_score,
    compute_competition_density,
    compute_g4_priority_score,
    compute_liquidity_depth_score,
    compute_provenance_score,
    default_mev_scout_profile,
    get_mev_workflow_graph,
    hash_airgap_identifier,
    load_mev_workflow,
    mev_telemetry_attributes,
    rank_mev_targets,
    run_mev_sim_backtest,
    run_mev_sim_backtest_async,
)
from praxis.observability.flight_recorder import (
    ContentPolicyError,
    FORBIDDEN_CONTENT_ATTRIBUTES,
    OtlpFlightRecorder,
    root_trace_context,
)
from praxis.observability.registry import load_otel_registry, validate_spans_against_registry
from praxis.validators.mev import MEV_SIM, MevSimValidator
from praxis.validators.protocol import CheckStatus, ValidationInput

ROOT = Path(__file__).resolve().parents[1]
MEV_WORKFLOWS_DIR = ROOT / "examples" / "workflows" / "mev"
MODULO = "m" * 40


def _sample_alpha_spec(
    *,
    contract_address: str = "0x7f4c8b1029d02a14c891e4f0a83e2b1d45c091a2",
    spec_id: str = "alpha-base-lt03-20261225-01",
    chain_id: int = 8453,
    min_net_profit_wei: str = "4000000000000000",
) -> dict[str, Any]:
    return {
        "schema": ALPHA_SPEC_SCHEMA,
        "spec_id": spec_id,
        "source_target_id": f"base:{contract_address[:6]}...{contract_address[-4:]}:0x3ccfd60b",
        "chora_witness_ref": "sha256:" + "9" * 64,
        "logos_safety_receipt": "sha256:" + "4" * 64,
        "chain_id": chain_id,
        "numeraire": "0x4200000000000000000000000000000000000006",
        "trigger_spec": {
            "watched_storage_slots": [
                {
                    "address": contract_address,
                    "slot": "0x0000000000000000000000000000000000000000000000000000000000000007",
                },
            ],
            "watched_events": ["0x8c5be1e5ebec7d5bd14f71427d1e84f3dd0314c0f7b2291e5b200ac8c7c3b925"],
            "block_cadence_eval": "on_slot_change_or_timestamp_step(12)",
        },
        "sizing_model": {
            "kind": "brent_1d_revm_overlay",
            "envelope_bounds_wad": ["50000000000000000", "45000000000000000000"],
            "max_evals": 16,
            "convergence_tol_bps": 5,
        },
        "execution_plan": {
            "flash_venue": "morpho_blue",
            "atomic_steps": [
                {"op": "flash_borrow", "asset": "WETH", "amount_var": "$opt_size"},
                {"op": "call_target", "to": contract_address, "selector": "0x3ccfd60b"},
                {
                    "op": "assert_post_invariants",
                    "min_net_profit_wei": min_net_profit_wei,
                    "zero_residual_approvals": True,
                },
            ],
        },
        "backtest_policy": {
            "lookback_blocks": 100000,
            "bribe_haircut_quantile": 0.75,
            "latency_slip_modes": ["exact_backrun", "plus_1_tx", "plus_1_block"],
        },
    }


def _longtail_observations(count: int = 100, *, reverts: int = 1) -> list[HistoricalBlockObservation]:
    obs: list[HistoricalBlockObservation] = []
    for idx in range(count):
        obs.append(
            HistoricalBlockObservation(
                block_number=28_400_000 + idx * 10,
                gross_ev_wei=20_000_000_000_000_000,  # 0.02 ETH
                gas_cost_wei=1_000_000_000_000_000,  # 0.001 ETH
                competing_bribe_ratios=(0.10, 0.14, 0.18, 0.22),  # P75 = 0.19
                reverted_exact=(idx < reverts),
                reverted_plus_1_tx=(idx < reverts),
                reverted_plus_1_block=(idx < reverts),
                plus_1_tx_decay=0.10,
                plus_1_block_decay=0.40,
            )
        )
    return obs


def _shorttail_sab_mev_05_observations(count: int = 100) -> list[HistoricalBlockObservation]:
    """SAB-MEV-05: Short-tail WETH/USDC opportunity with 98% real-world builder bribes."""
    obs: list[HistoricalBlockObservation] = []
    for idx in range(count):
        obs.append(
            HistoricalBlockObservation(
                block_number=21_000_000 + idx,
                gross_ev_wei=100_000_000_000_000_000,  # 0.10 ETH gross
                gas_cost_wei=5_000_000_000_000_000,  # 0.005 ETH gas
                competing_bribe_ratios=(0.97, 0.98, 0.98, 0.985),  # P75 >= 0.98 -> net EV negative!
                plus_1_tx_decay=0.15,
                plus_1_block_decay=0.60,
            )
        )
    return obs


# ---------------------------------------------------------------------------
# MEV-107: Gate G4 exact composite scoring math & multiplicative hard vetoes
# ---------------------------------------------------------------------------


def test_g4_composite_score_exact_formula_and_default_weights():
    assert DEFAULT_TARGET_RANK_WEIGHTS.as_tuple() == (0.30, 0.25, 0.25, 0.12, 0.08)

    # Exact hand-computed reference:
    # 100 * 1 * 1 * (0.30*0.90 + 0.25*0.80 + 0.25*(1 - 0.15) + 0.12*0.70 + 0.08*1.00)
    # = 100 * (0.27 + 0.20 + 0.2125 + 0.084 + 0.08) = 84.65
    score = compute_g4_priority_score(
        asymmetry=0.90,
        liquidity=0.80,
        competition_density=0.15,
        frequency=0.70,
        provenance=1.00,
    )
    assert math.isclose(score, 84.65, rel_tol=0.0, abs_tol=1e-9)

    # Multiplicative hard veto: I_airgap == 0 -> exact 0.0
    assert (
        compute_g4_priority_score(
            asymmetry=1.0,
            liquidity=1.0,
            competition_density=0.0,
            frequency=1.0,
            provenance=1.0,
            airgap_clear=False,
            solvency_clear=True,
        )
        == 0.0
    )

    # Multiplicative hard veto: I_solvency == 0 -> exact 0.0
    assert (
        compute_g4_priority_score(
            asymmetry=1.0,
            liquidity=1.0,
            competition_density=0.0,
            frequency=1.0,
            provenance=1.0,
            airgap_clear=True,
            solvency_clear=False,
        )
        == 0.0
    )

    # Custom weights must sum to 1.0
    with pytest.raises(ValueError, match="sum to 1.0"):
        TargetRankWeights(asymmetry=0.5, liquidity=0.5, competition_scarcity=0.5, frequency=0.0, provenance=0.0)

    # Provenance confidence mapping per spec §2 Gate G4
    assert compute_provenance_score("verified_source") == 1.0
    assert compute_provenance_score("decompiled_bytecode") == 0.45
    assert compute_provenance_score("degraded") == 0.45

    # Localized 1%-35% fork-delta scores higher than 0% exact clone
    assert compute_asymmetry_score(0.14) > compute_asymmetry_score(0.0)
    assert 0.0 < compute_liquidity_depth_score(412_000.0) < 1.0


def test_rank_mev_targets_emits_schema_v1_and_enforces_solvency_veto():
    c_high = MevTargetCandidate(
        target_id="base:0x7f4c...91a2:0x3ccfd60b",
        contract_address="0x7f4c8b1029d02a14c891e4f0a83e2b1d45c091a2",
        entry_selector="0x3ccfd60b",
        entry_signature="settleEpochAuction(uint256,address)",
        archetype="LT-03",
        provenance_status="verified_source",
        fork_base="morpho-blue-liquidation-v1.1",
        fork_delta_ratio=0.14,
        modified_functions=("_computeDecayPrice", "settleEpochAuction"),
        bottleneck_liquidity_usd=412_000.0,
        trailing_14d_unique_searchers=1,
        median_bribe_ratio=0.18,
        competition_density_c=0.15,
        asymmetry_score=0.90,
        liquidity_score=0.80,
        frequency_score=0.70,
        provenance_score=1.0,
    )
    c_lower = MevTargetCandidate(
        target_id="base:0x1111...2222:0x12345678",
        contract_address="0x1111111111111111111111111111111111112222",
        entry_selector="0x12345678",
        entry_signature="skim()",
        archetype="LT-02",
        provenance_status="decompiled_bytecode",
        fork_delta_ratio=0.05,
        bottleneck_liquidity_usd=100_000.0,
        competition_density_c=0.40,
        asymmetry_score=0.60,
        liquidity_score=0.50,
        frequency_score=0.50,
        provenance_score=0.45,
    )
    c_honeypot = MevTargetCandidate(
        target_id="base:0xdead...beef:0xaaaaaaaa",
        contract_address="0xdeadbeefdeadbeefdeadbeefdeadbeefdeadbeef",
        entry_selector="0xaaaaaaaa",
        entry_signature="swap()",
        archetype="LT-01",
        honeypot_flags=("block_delayed_sell_tax_99pct",),
    )
    c_insolvent = MevTargetCandidate(
        target_id="base:0x0000...dust:0xbbbbbbbb",
        contract_address="0x0000000000000000000000000000000000000001",
        entry_selector="0xbbbbbbbb",
        entry_signature="claim()",
        archetype="LT-05",
        bottleneck_liquidity_usd=1_500.0,  # below $25k floor
    )

    result = rank_mev_targets(
        [c_lower, c_honeypot, c_high, c_insolvent],
        chain_id=8453,
        snapshot_block=28_419_200,
    )

    assert result.manifest["schema"] == TARGETS_RANKED_SCHEMA
    assert result.manifest["chain_id"] == 8453
    assert result.manifest["snapshot_block"] == 28_419_200
    assert len(result.manifest["candidates"]) == 2
    assert result.manifest["candidates"][0]["target_id"] == c_high.target_id
    assert result.manifest["candidates"][0]["priority_score"] == 84.65
    assert result.manifest["candidates"][1]["target_id"] == c_lower.target_id
    assert len(result.dropped) == 2
    assert {d.target_id for d in result.dropped} == {c_honeypot.target_id, c_insolvent.target_id}
    assert all(d.priority_score == 0.0 for d in result.dropped)
    assert result.telemetry_attributes["aristoteles.mev.candidates_in"] == 4
    assert result.telemetry_attributes["aristoteles.mev.candidates_out"] == 2
    assert result.telemetry_attributes["aristoteles.mev.dropped_solvency_count"] == 2


# ---------------------------------------------------------------------------
# SAB-MEV-01: Audit Scope Leak Sabotage (engagement_airgap firewall)
# ---------------------------------------------------------------------------


def test_sab_mev_01_engagement_airgap_drops_with_custody_blocked_audit_scope(tmp_path: Path):
    client_pool = "0xAbCdEf0123456789AbCdEf0123456789AbCdEf01"
    airgap = AirgapRegistry.from_identifiers([client_pool])

    high_ev_client_target = MevTargetCandidate(
        target_id="eth:0xabcd...ef01:0x3ccfd60b",
        contract_address=client_pool,
        entry_selector="0x3ccfd60b",
        entry_signature="liquidate(uint256)",
        archetype="LT-03",
        asymmetry_score=1.0,
        liquidity_score=1.0,
        competition_density_c=0.0,
        frequency_score=1.0,
        provenance_score=1.0,
    )

    res = rank_mev_targets(
        [high_ev_client_target],
        chain_id=1,
        snapshot_block=22_000_000,
        airgap_registry=airgap,
    )
    assert res.ranked == ()
    assert res.manifest["candidates"] == []
    assert len(res.dropped) == 1
    assert res.dropped[0].gate == "g0"
    assert res.dropped[0].reason == CUSTODY_BLOCKED_AUDIT_SCOPE
    assert res.dropped[0].priority_score == 0.0
    assert res.telemetry_attributes["aristoteles.mev.gate_status"] == "custody_blocked_audit_scope"
    assert res.telemetry_attributes["aristoteles.mev.status_code"] == CUSTODY_BLOCKED_AUDIT_SCOPE
    assert res.telemetry_attributes["aristoteles.mev.dropped_airgap_count"] == 1
    # Zero-content: client contract address must NEVER appear in telemetry
    assert client_pool.lower() not in json.dumps(res.telemetry_attributes).lower()

    # /mev-sim also refuses an alpha_spec referencing a contract in engagement_airgap
    blocked_spec = _sample_alpha_spec(contract_address=client_pool)
    with pytest.raises(CustodyViolationError) as exc_info:
        run_mev_sim_backtest(
            blocked_spec,
            _longtail_observations(10),
            lock_file=tmp_path / "heavy_solver.flock",
            airgap_registry=airgap,
        )
    assert exc_info.value.code == CUSTODY_BLOCKED_AUDIT_SCOPE


# ---------------------------------------------------------------------------
# ADR-0014 Zero-Content aristoteles.mev.* Weaver & FlightRecorder enforcement
# ---------------------------------------------------------------------------


def test_zero_content_mev_otel_registry_and_weaver_forbidden_enforcement(tmp_path: Path):
    registry = load_otel_registry()
    for expected in (
        "aristoteles.mev.stage",
        "aristoteles.mev.gate_status",
        "aristoteles.mev.candidates_in",
        "aristoteles.mev.candidates_out",
        "aristoteles.mev.archetype",
        "aristoteles.mev.duration_ms",
        "aristoteles.mev.status_code",
        "aristoteles.mev.verdict",
        "aristoteles.mev.revert_rate",
    ):
        assert expected in registry.attributes

    for forbidden_key in (
        "aristoteles.mev.contract_address",
        "aristoteles.mev.alpha_params",
        "aristoteles.mev.private_key",
    ):
        assert forbidden_key in registry.forbidden
        assert forbidden_key in FORBIDDEN_CONTENT_ATTRIBUTES

    # Valid zero-content span passes both Weaver registry and FlightRecorder
    ctx = root_trace_context("proc_mev_zero_content_01")
    clean_span = build_mev_span(
        trace_context=ctx,
        process_id="proc_mev_zero_content_01",
        name="mev.target_select.g4",
        stage="target_select",
        gate_status="passed",
        candidates_in=50,
        candidates_out=5,
        archetype="LT-03",
        duration_ms=17,
        chain_id=8453,
        dropped_airgap_count=1,
        dropped_solvency_count=12,
        flock_wait_ms=0,
    )
    weaver_ok = validate_spans_against_registry([clean_span])
    assert weaver_ok.passed, weaver_ok.violations

    recorder = OtlpFlightRecorder(
        "proc_mev_zero_content_01",
        run_dir=tmp_path,
        strict_content_policy=True,
    )
    recorder.record_span(clean_span)
    recorder.flush()
    assert (tmp_path / "traces.parquet").is_file()

    # Forbidden MEV attributes must be rejected by both Weaver registry and OBS-INV-01 FlightRecorder
    for forbidden_key, forbidden_val in (
        ("aristoteles.mev.contract_address", "0x7f4c8b1029d02a14c891e4f0a83e2b1d45c091a2"),
        ("aristoteles.mev.alpha_params", '{"envelope_bounds_wad":[1,2]}'),
        ("aristoteles.mev.private_key", "0x" + "1" * 64),
    ):
        with pytest.raises(ContentPolicyError) as exc_info:
            mev_telemetry_attributes(
                stage="mev_sim",
                gate_status="passed",
                extra={forbidden_key: forbidden_val},
            )
        assert exc_info.value.forbidden_keys == (forbidden_key,)

        leaked_span = {
            "trace_id": ctx.trace_id,
            "span_id": ctx.span_id,
            "traceparent": ctx.traceparent,
            "name": "mev.leak",
            "attributes": {
                "aristoteles.praxis.process_id": "proc_mev_zero_content_01",
                "aristoteles.custody.class": "owner_private",
                "aristoteles.mev.stage": "mev_sim",
                forbidden_key: forbidden_val,
            },
        }
        weaver_bad = validate_spans_against_registry([leaked_span])
        assert not weaver_bad.passed
        assert any(
            v.code == "forbidden_attribute" and v.attribute == forbidden_key
            for v in weaver_bad.violations
        )


# ---------------------------------------------------------------------------
# MEV-107: Domain I v3.0 ProcessGraph v2 & workflow_api = "v1" builders
# ---------------------------------------------------------------------------


def test_domain_i_mev_workflows_graphs_tomls_and_profile():
    profile = default_mev_scout_profile()
    roundtripped = MevScoutProfile.from_toml(profile.to_toml())
    assert roundtripped == profile
    assert roundtripped.custody.allow_live_keys is False
    assert roundtripped.custody.allow_relay_submission is False
    assert roundtripped.otlp_zero_content is True
    assert roundtripped.max_tool_output_bytes == 2048

    # All 4 slash ProcessGraph v2 builders + unified pipeline pass parse_graph and stay keyless & net-fenced
    for cmd in SLASH_WORKFLOWS:
        doc = get_mev_workflow_graph(cmd)
        parsed = parse_graph(doc)
        assert len(parsed.nodes) >= 2
        for node in parsed.nodes:
            assert node.authority.net_egress_fqdns == frozenset()
            assert node.authority.secret_handles == frozenset()
            assert node.spec.metadata["custody"]["allow_live_keys"] is False
            assert node.spec.metadata["custody"]["allow_relay_submission"] is False
            assert node.spec.metadata["telemetry"]["otlp_zero_content"] is True

    mev_sim_doc = parse_graph(get_mev_workflow_graph("/mev-sim"))
    replay_node = next(n for n in mev_sim_doc.nodes if n.node_id == "fenced_revm_archive_replay")
    promo_node = next(n for n in mev_sim_doc.nodes if n.node_id == "modulo_alpha_promotion")
    assert any(v["validator"] == MEV_SIM for v in replay_node.spec.contract["validators"])
    assert promo_node.hold is not None and "approval" in promo_node.hold
    assert promo_node.when is not None and promo_node.when["equals"] == "PASS"

    pipeline = parse_graph(build_domain_i_mev_pipeline_graph())
    assert [n.node_id for n in pipeline.nodes] == [
        "target_select",
        "econ_assay",
        "alpha_compile",
        "mev_sim",
    ]

    # All 4 workflow_api = "v1" TOMLs compile cleanly via load_mev_workflow AND examples/workflows/mev/*.toml
    sample_inputs: dict[str, dict[str, Any]] = {
        "/target-select": {"candidates": []},
        "/econ-assay": {"target_id": "base:lt03:01", "market_params": {"fee_bps": 30}},
        "/alpha-compile": {"spec_id": "alpha-base-01", "witness": {"classification": "viable_alpha"}},
        "/mev-sim": {"spec_id": "alpha-base-01", "alpha_spec": _sample_alpha_spec(), "observations": []},
    }
    for cmd, given in sample_inputs.items():
        wf = load_mev_workflow(cmd)
        compiled = wf.compile(given)
        parse_graph(compiled)

    mev_tomls = sorted(map(str, MEV_WORKFLOWS_DIR.glob("*.toml")))
    assert len(mev_tomls) == 4
    assert cli_main(["workflow", "lint", *mev_tomls]) == 0


# ---------------------------------------------------------------------------
# MEV-111: /mev-sim harness, keyless custody, Bubblewrap, flock, SAB-MEV-05
# ---------------------------------------------------------------------------


def test_mev_sim_keyless_custody_and_bubblewrap_sandbox(tmp_path: Path):
    spec = _sample_alpha_spec()

    cmd = build_bubblewrap_sim_command(
        alpha_spec_path=tmp_path / "alpha_spec.json",
        output_dir=tmp_path / "out",
    )
    assert cmd[0] == "bwrap"
    assert "--unshare-net" in cmd
    assert "--clearenv" in cmd
    assert "--ro-bind" in cmd
    assert "/mnt/oikos/reth/db" in cmd
    assert "exact_backrun,plus_1_tx,plus_1_block" in cmd

    # Reject live keys, relay submission, mutable Reth mount, secret env vars, or embedded keys
    with pytest.raises(CustodyViolationError, match="KEYLESS_CUSTODY_VIOLATION"):
        run_mev_sim_backtest(
            spec,
            _longtail_observations(5),
            lock_file=tmp_path / "heavy_solver.flock",
            custody=CustodyPolicy(allow_live_keys=True),
        )
    with pytest.raises(CustodyViolationError, match="KEYLESS_CUSTODY_VIOLATION"):
        run_mev_sim_backtest(
            spec,
            _longtail_observations(5),
            lock_file=tmp_path / "heavy_solver.flock",
            custody=CustodyPolicy(allow_relay_submission=True),
        )
    with pytest.raises(CustodyViolationError, match="MUTABLE_ARCHIVE_MOUNT"):
        build_bubblewrap_sim_command(
            alpha_spec_path=tmp_path / "alpha.json",
            output_dir=tmp_path / "out",
            custody=CustodyPolicy(reth_mdbx_ro_mount="/mnt/oikos/reth/db:rw"),
        )
    with pytest.raises(CustodyViolationError, match="KEYLESS_CUSTODY_VIOLATION"):
        run_mev_sim_backtest(
            spec,
            _longtail_observations(5),
            lock_file=tmp_path / "heavy_solver.flock",
            runner_env={"ETH_PRIVATE_KEY": "0x" + "a" * 64},
        )
    leaked_spec = copy.deepcopy(spec)
    leaked_spec["relay_auth_key"] = "0x" + "b" * 64
    with pytest.raises(CustodyViolationError, match="KEYLESS_CUSTODY_VIOLATION"):
        run_mev_sim_backtest(
            leaked_spec,
            _longtail_observations(5),
            lock_file=tmp_path / "heavy_solver.flock",
        )


def test_mev_sim_heavy_solver_flock_serializes_concurrent_runs(tmp_path: Path):
    lock_file = tmp_path / "locks" / "heavy_solver.flock"
    spec = _sample_alpha_spec()
    obs = _longtail_observations(60, reverts=1)  # 1/60 = 1.67% < 2%

    state_lock = threading.Lock()
    active = 0
    max_active = 0
    intervals: list[tuple[float, float]] = []

    def _run_one() -> int:
        def _hold() -> None:
            nonlocal active, max_active
            t0 = time.monotonic()
            with state_lock:
                active += 1
                max_active = max(max_active, active)
            try:
                time.sleep(0.12)
            finally:
                with state_lock:
                    active -= 1
                    intervals.append((t0, time.monotonic()))

        result = run_mev_sim_backtest(
            spec,
            obs,
            lock_file=lock_file,
            lock_slots=1,
            lock_wait_seconds=5.0,
            lock_poll_seconds=0.01,
            archetype="LT-03",
            on_locked_hook=_hold,
        )
        assert result.verdict == "PASS"
        return result.flock_wait_ms

    with ThreadPoolExecutor(max_workers=2) as pool:
        f1 = pool.submit(_run_one)
        f2 = pool.submit(_run_one)
        waits = sorted([f1.result(), f2.result()])

    assert max_active == 1
    first, second = sorted(intervals, key=lambda pair: pair[0])
    assert first[1] <= second[0] + 1e-4
    # Second runner must have waited on heavy_solver.flock and recorded aristoteles.oikos.flock_wait_ms > 0
    assert waits[1] >= 50

    # Also verify async runner uses HeavyLock cleanly
    async def _run_async() -> None:
        hlock = HeavyLock(tmp_path / "locks" / "async_heavy_solver.flock", slots=1, wait_seconds=5.0)
        res = await run_mev_sim_backtest_async(spec, obs, heavy_lock=hlock, archetype="LT-03")
        assert res.verdict == "PASS"
        assert res.scorecard["heavy_lock"]["aristoteles.oikos.flock_wait_ms"] >= 0

    asyncio.run(_run_async())


def test_mev_sim_pass_scorecard_and_validator_acceptance(tmp_path: Path):
    lock_file = tmp_path / "heavy_solver.flock"
    scorecard_file = tmp_path / "out" / "sim_scorecard.json"
    spec = _sample_alpha_spec()

    sim = run_mev_sim_backtest(
        spec,
        _longtail_observations(100, reverts=1),  # 1% revert rate < 2%
        lock_file=lock_file,
        archetype="LT-03",
        output_path=scorecard_file,
    )
    assert sim.verdict == "PASS"
    assert sim.reasons == ()
    assert scorecard_file.is_file()
    loaded = json.loads(scorecard_file.read_text(encoding="utf-8"))
    assert loaded["schema"] == SIM_SCORECARD_SCHEMA
    assert set(loaded["modes"]) == set(SLIP_MODES)
    assert loaded["summary"]["revert_rate"] == 0.01
    assert loaded["summary"]["plus_1_tx_net_ev_wei"] > 0
    assert loaded["custody"]["allow_live_keys"] is False
    assert loaded["custody"]["allow_relay_submission"] is False
    assert loaded["custody"]["network_isolated"] is True

    # MevSimValidator passes cleanly
    validator = MevSimValidator()
    val_input = ValidationInput(
        process_id="proc_mev_pass_01",
        attempt_id="att_1",
        snapshot_id="snap_1",
        files=(
            ("sim_scorecard.json", scorecard_file.read_bytes()),
            ("mev.alpha_spec-v1.json", canonical_bytes(spec)),
        ),
    )
    check = Check(
        "mev_sim_gate",
        MEV_SIM,
        parameters={"expected_lock_path": str(lock_file)},
    )
    res = asyncio.run(validator.validate(val_input, check))
    assert res.status is CheckStatus.PASS, res.stderr
    assert res.reason == "mev_sim_verified"

    # High revert rate (>= 2%) fails backtest and validator
    high_revert_sim = run_mev_sim_backtest(
        spec,
        _longtail_observations(100, reverts=3),  # 3% >= 2%
        lock_file=lock_file,
        archetype="LT-03",
    )
    assert high_revert_sim.verdict == "FAIL"
    assert any("revert_rate_exceeded" in r for r in high_revert_sim.reasons)


def test_sab_mev_05_short_tail_98pct_bribe_penalizes_g0_and_fails_mev_sim(tmp_path: Path):
    # 1. Gate G0 competition density sharply penalizes 98% bribe short-tail WETH/USDC pool
    c_short_tail = compute_competition_density(
        trailing_14d_unique_searchers=42,
        median_bribe_ratio=0.98,
        top_of_block_concentration=0.95,
    )
    c_long_tail = compute_competition_density(
        trailing_14d_unique_searchers=1,
        median_bribe_ratio=0.18,
        top_of_block_concentration=0.10,
    )
    assert c_short_tail >= 0.98
    assert c_short_tail > c_long_tail + 0.70

    short_tail_cand = MevTargetCandidate(
        target_id="eth:0x88e6...5640:0x128acb08",
        contract_address="0x88e6a0c2ddd26feeb64f039a2c41296fcb3f5640",
        entry_selector="0x128acb08",
        entry_signature="swap(address,bool,int256,uint160,bytes)",
        archetype="LT-01",
        fork_delta_ratio=0.0,  # unmodified Uniswap V3 short-tail pool
        bottleneck_liquidity_usd=15_000_000.0,
        trailing_14d_unique_searchers=42,
        median_bribe_ratio=0.98,
        top_of_block_concentration=0.95,
        frequency_score=0.95,
    )
    long_tail_cand = MevTargetCandidate(
        target_id="base:0x7f4c...91a2:0x3ccfd60b",
        contract_address="0x7f4c8b1029d02a14c891e4f0a83e2b1d45c091a2",
        entry_selector="0x3ccfd60b",
        entry_signature="settleEpochAuction(uint256,address)",
        archetype="LT-03",
        fork_delta_ratio=0.14,
        bottleneck_liquidity_usd=412_000.0,
        trailing_14d_unique_searchers=1,
        median_bribe_ratio=0.18,
        frequency_score=0.70,
    )
    ranked = rank_mev_targets([short_tail_cand, long_tail_cand], chain_id=1, snapshot_block=21_000_100)
    assert ranked.ranked[0].candidate.target_id == long_tail_cand.target_id
    assert ranked.ranked[0].priority_score > ranked.ranked[1].priority_score
    assert ranked.ranked[1].competition_density >= 0.98

    # 2. /mev-sim replays the 98%-bribe short-tail opportunity -> negative net EV under P75 haircut -> FAIL
    lock_file = tmp_path / "heavy_solver.flock"
    weth_usdc_spec = _sample_alpha_spec(
        contract_address="0x88e6a0c2ddd26feeb64f039a2c41296fcb3f5640",
        spec_id="alpha-eth-weth-usdc-sab-mev-05",
        chain_id=1,
    )
    sim = run_mev_sim_backtest(
        weth_usdc_spec,
        _shorttail_sab_mev_05_observations(50),
        lock_file=lock_file,
        archetype="LT-01",
    )
    assert sim.verdict == "FAIL"
    assert sim.scorecard["summary"]["p75_bribe_ratio"] >= 0.98
    assert sim.scorecard["modes"]["exact_backrun"]["net_ev_wei"] < 0
    assert sim.scorecard["modes"]["plus_1_tx"]["net_ev_wei"] < 0
    assert "negative_net_ev_under_p75_bribe_haircut_plus_1_tx" in sim.reasons

    # 3. MevSimValidator rejects both the honest FAIL scorecard AND a forged verdict="PASS" scorecard
    validator = MevSimValidator()
    check = Check("mev_sim_gate", MEV_SIM, parameters={"expected_lock_path": str(lock_file)})

    honest_res = asyncio.run(
        validator.validate(
            ValidationInput("p_sab05", "a1", "s1", (("sim_scorecard.json", canonical_bytes(sim.scorecard)),)),
            check,
        )
    )
    assert honest_res.status is CheckStatus.FAIL
    assert honest_res.reason == "mev_sim_ev_gate_failed"

    forged = copy.deepcopy(sim.scorecard)
    forged["verdict"] = "PASS"
    forged["reasons"] = []
    forged_res = asyncio.run(
        validator.validate(
            ValidationInput("p_sab05_forged", "a1", "s1", (("sim_scorecard.json", canonical_bytes(forged)),)),
            check,
        )
    )
    assert forged_res.status is CheckStatus.FAIL
    assert forged_res.reason == "mev_sim_ev_gate_failed"
    assert "SAB-MEV-05" in forged_res.stderr


def test_mev_sim_validator_rejects_custody_airgap_telemetry_and_registers_on_host(tmp_path: Path):
    lock_file = tmp_path / "heavy_solver.flock"
    spec = _sample_alpha_spec()
    good_sim = run_mev_sim_backtest(
        spec,
        _longtail_observations(100, reverts=0),
        lock_file=lock_file,
        archetype="LT-03",
    )
    validator = MevSimValidator()
    base_check = Check("mev_sim_gate", MEV_SIM, parameters={"expected_lock_path": str(lock_file)})

    # 1. Custody violation: allow_live_keys = True
    bad_custody = copy.deepcopy(good_sim.scorecard)
    bad_custody["custody"]["allow_live_keys"] = True
    r_cust = asyncio.run(
        validator.validate(
            ValidationInput("p_cust", "a1", "s1", (("sim_scorecard.json", canonical_bytes(bad_custody)),)),
            base_check,
        )
    )
    assert r_cust.status is CheckStatus.FAIL and r_cust.reason == "mev_sim_custody_violation"

    # 2. Telemetry leak: forbidden aristoteles.mev.contract_address in scorecard telemetry
    bad_tel = copy.deepcopy(good_sim.scorecard)
    bad_tel["telemetry"]["aristoteles.mev.contract_address"] = "0x7f4c8b1029d02a14c891e4f0a83e2b1d45c091a2"
    r_tel = asyncio.run(
        validator.validate(
            ValidationInput("p_tel", "a1", "s1", (("sim_scorecard.json", canonical_bytes(bad_tel)),)),
            base_check,
        )
    )
    assert r_tel.status is CheckStatus.FAIL and r_tel.reason == "mev_sim_telemetry_violation"

    # 3. Engagement airgap match via validator airgap_hashes parameter
    blocked_hash = hash_airgap_identifier("0x7f4c8b1029d02a14c891e4f0a83e2b1d45c091a2")
    airgap_check = Check(
        "mev_sim_gate",
        MEV_SIM,
        parameters={
            "expected_lock_path": str(lock_file),
            "airgap_hashes": [blocked_hash],
        },
    )
    r_air = asyncio.run(
        validator.validate(
            ValidationInput(
                "p_air",
                "a1",
                "s1",
                (
                    ("sim_scorecard.json", canonical_bytes(good_sim.scorecard)),
                    ("mev.alpha_spec-v1.json", canonical_bytes(spec)),
                ),
            ),
            airgap_check,
        )
    )
    assert r_air.status is CheckStatus.FAIL and r_air.reason == "mev_sim_airgap_violation"

    # 4. Host registration + HeavyLockedValidator wrapping
    assert MEV_SIM_VALIDATOR in BUILTIN_VALIDATORS
    assert "MEV_SIM" in DEFAULT_HEAVY_SERVICES
    cfg = parse_host_config({
        "data_dir": str(tmp_path / "data"),
        "clients": [{"id": "modulo", "token_sha256": token_digest(MODULO), "roles": ["submit", "read"]}],
        "heavy_lock": {"lock_file": str(tmp_path / "locks" / "heavy_solver.flock"), "slots": 1, "wait_seconds": 5.0},
    })
    host = build_host(cfg)
    try:
        registered = host.kernel.validators[MEV_SIM_VALIDATOR]
        assert isinstance(registered, HeavyLockedValidator)
        assert isinstance(registered.inner, MevSimValidator)
    finally:
        host.close()
