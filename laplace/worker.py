"""Nodes 2 and 3: the real lease worker. Its executor takes two seconds of work and writes who did it."""

import asyncio
import os
import sys
import uuid

sys.path.insert(0, "/praxis")
from common import HOST, TOKEN, say  # noqa: E402

from praxis._shared import fsync_dir  # noqa: E402
from praxis.executors.fake import FakeExecutor  # noqa: E402
from praxis.executors.outcomes import Outcome, OutcomeStatus  # noqa: E402
from praxis.remote.lease_worker import LeaseWorker  # noqa: E402
from praxis.remote.workers import Worker  # noqa: E402
from praxis.transport.http import HTTPTransport, TransportError  # noqa: E402
from praxis.workspaces.local import LocalWorkspaces  # noqa: E402
from pathlib import Path  # noqa: E402


class Slow(FakeExecutor):
    generation = 0

    async def collect_result(self, attempt_id):
        request = self.requests[attempt_id]
        generation = self.generation
        await asyncio.sleep(2.5)
        (request.workspace_path / "output").write_text(f"{request.process_id} {generation}")
        return Outcome(OutcomeStatus.COMPLETED, "ok")


def remember(path, generation):
    fresh = path.with_suffix(".new")
    with fresh.open("w") as out:
        out.write(str(generation))
        out.flush()
        os.fsync(out.fileno())
    fresh.rename(path)
    fsync_dir(path.parent)


async def main():
    name = f"w{os.environ['NODE']}"
    host = HTTPTransport(HOST, headers={"Authorization": "Bearer " + TOKEN + name}, timeout=3)
    known = Path("/data/generation")
    while True:
        try:
            body = {"operation": "register", "worker_id": name, "incarnation": uuid.uuid4().hex, "protocol_version": 1}
            if known.exists():
                body["replace_generation"] = int(known.read_text())
            worker = Worker(**(await host.request("POST", "/v1/worker", body))["worker"])
            break
        except TransportError as exc:
            if exc.status == 409:  # the answer to an earlier registration was lost: take the next generation
                remember(known, int(known.read_text()) + 1 if known.exists() else 1)
            await asyncio.sleep(0.5)
    remember(known, worker.generation)
    say(f"registered generation={worker.generation}")
    executor = Slow()
    runner = LeaseWorker(worker, host, LocalWorkspaces(Path("/tmp/ws")), {"pool": executor})
    while True:
        try:
            lease = (await runner._call("claim", executors=["pool"], protocol_version=1))["lease"]
            if lease is None:
                await asyncio.sleep(0.4)
                continue
            executor = runner.executors["pool"] = Slow()
            executor.generation = lease["generation"]
            say(f"claimed gen={lease['generation']}")
            say(f"handed in gen={lease['generation']} {await runner.work(lease)}")
        except TransportError as exc:
            if exc.code == "stale_worker_generation":
                raise SystemExit(say("replaced") or 0) from None
            await asyncio.sleep(0.4)


asyncio.run(main())
