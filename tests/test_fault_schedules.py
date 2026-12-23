"""PRAXIS-210: 1,000 seeded schedules, none with two publications or a lost, repeated or reordered event."""

from concurrent.futures import ProcessPoolExecutor
import multiprocessing

from fault_schedules import run_schedules

SCHEDULES, PARTS = 1000, 4


def test_a_thousand_schedules_of_partitions_crashes_and_torn_writes(tmp_path):
    with ProcessPoolExecutor(PARTS, mp_context=multiprocessing.get_context("spawn")) as pool:
        results = list(pool.map(run_schedules, [tmp_path] * PARTS, [range(n, SCHEDULES, PARTS) for n in range(PARTS)]))
    total = {key: sum(r[key] for r in results) for key in results[0]}
    # The schedules are only worth something if the faults really happened.
    assert total["crash"] > SCHEDULES and min(total["torn"], total["lost"], total["stale"]) > SCHEDULES / 4, total
