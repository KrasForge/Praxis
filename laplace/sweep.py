"""Runs the scenario under seeded faults: ``LAPLACE=~/Laplace python3 laplace/sweep.py --seeds 1-40 [--bug fence]``.

A run is a function of its seed. It passes when no node said VIOLATION, none crashed on its own, and the reader saw
every task published and the whole journal. Status 0: all passed; 1: some did not; with ``--bug`` the other way round.
"""

import argparse
from collections import Counter
import concurrent.futures
import os
from pathlib import Path
import re
import sys
import tempfile
import time

sys.path.insert(0, str(Path(__file__).resolve().parent))
from build import BUGS, build  # noqa: E402


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--seeds", default="1-40")
    parser.add_argument("--faults", type=int, default=14)
    parser.add_argument("--jobs", type=int, default=3, help="each takes about 500 MB")
    parser.add_argument("--timeout", type=int, default=120, help="seconds of computing for one run")
    parser.add_argument("--bug", choices=sorted(BUGS))
    parser.add_argument("--out", type=Path, help="keep the logs of the runs here")
    args = parser.parse_args()
    laplace = Path(os.environ.get("LAPLACE", "")).resolve()
    if not (laplace / "aether" / "sandbox.py").is_file():
        parser.error("LAPLACE must name a Laplace source tree with a built kernel")
    sys.path[:0] = [str(laplace), str(laplace / "tools")]
    from aether import sandbox, transcript
    first, last = map(int, args.seeds.split("-"))
    seen: Counter[str] = Counter()
    failed, started = [], time.monotonic()
    with tempfile.TemporaryDirectory(prefix="praxis-laplace-") as directory:
        scenario = sandbox.Scenario.load(str(build(Path(directory), args.bug)))

        def one(seed: int):
            steps = transcript.draw(scenario, seed, args.faults)
            # No time-travel recording: it would need far more memory, and the seed repeats the run anyway.
            return seed, steps, sandbox.run(scenario, seed, steps, timeout=args.timeout, more="norecord")

        with concurrent.futures.ThreadPoolExecutor(args.jobs) as pool:
            for seed, steps, run in pool.map(one, range(first, last + 1)):
                why = run.violation["text"] if run.violation else None
                if why is None and not all(re.search(x, run.text) for x in (r"n4\| complete events=", r"n1\| checked: ")):
                    why = "the work was not finished in time"
                seen.update(name for name, pattern in COUNTED.items() for _ in re.findall(pattern, run.text, re.M))
                if args.out:
                    args.out.mkdir(parents=True, exist_ok=True)
                    (args.out / f"{seed}.log").write_text(f"{steps}\n{run.text}")
                if why:
                    failed.append(seed)
                    print(f"seed {seed}: {why}", flush=True)
    total = last - first + 1
    print(f"{total - len(failed)} of {total} runs passed, {args.faults} faults each, {time.monotonic() - started:.0f} s; "
          + ", ".join(f"{name} {seen[name]}" for name in COUNTED))
    return int(not failed) if args.bug else int(bool(failed))


COUNTED = {
    "host starts": r"n1\| up cursor=", "worker registrations": r"n[23]\| registered", "claims": r"\| claimed gen=",
    "claims after a lost lease": r"\| claimed gen=(?!1$)\d+", "results refused": r"\| handed in gen=\d+ (?!completed)",
    "retries": r"\| retried task",
}

if __name__ == "__main__":
    raise SystemExit(main())
