"""Node 4: follows every event through cuts and power losses, and compares what it saw with the whole journal."""

import asyncio
import os
from pathlib import Path
import sys

sys.path.insert(0, "/praxis")
from common import CLIENT, HOST, TASKS, say  # noqa: E402

from praxis.client import Client  # noqa: E402
from praxis.client.http import ClientHTTPTransport  # noqa: E402

SEEN = Path("/data/seen")


def load():
    """Whole lines only: the last one may be torn."""
    lines = SEEN.read_text().split("\n")[:-1] if SEEN.exists() else []
    return [(int(c), e, k) for c, e, k in (line.split(" ") for line in lines)]


async def main():
    client = Client(ClientHTTPTransport(HOST, headers={"Authorization": "Bearer " + CLIENT}, timeout=3))
    seen = load()
    fresh = Path("/data/seen.new")
    fresh.write_text("".join(f"{c} {e} {k}\n" for c, e, k in seen))
    with fresh.open("a") as out:
        os.fsync(out.fileno())
        fresh.rename(SEEN)
        folder = os.open("/data", os.O_RDONLY)
        os.fsync(folder)
        os.close(folder)
        say(f"reads after={seen[-1][0] if seen else 0}")
        while sum(kind == "workspace.committed" for _, _, kind in seen) < TASKS:
            try:
                async for item in client.all_events(after=seen[-1][0] if seen else 0):
                    if seen and item.cursor <= seen[-1][0]:
                        say(f"VIOLATION cursor: {item.cursor} after {seen[-1][0]}")
                    seen.append((item.cursor, item.event.event_id, item.event.type))
                    out.write(f"{item.cursor} {item.event.event_id} {item.event.type}\n")
                    out.flush()
                    os.fsync(out.fileno())
                    if sum(kind == "workspace.committed" for _, _, kind in seen) >= TASKS:
                        break
            except Exception as exc:
                if getattr(exc, "status", None) == 409:
                    say(f"VIOLATION journal: the host does not know cursor {seen[-1][0]}")
                await asyncio.sleep(0.5)
    while True:
        try:
            whole = []
            async for item in client.all_events(after=0):
                whole.append((item.cursor, item.event.event_id, item.event.type))
                if item.cursor >= seen[-1][0]:
                    break
            break
        except Exception:
            await asyncio.sleep(0.5)
    if whole != seen:
        say(f"VIOLATION events: read {len(seen)} and the journal has {len(whole)}")
    say(f"complete events={len(seen)}")


asyncio.run(main())
