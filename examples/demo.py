"""Offline examples: uv run python examples/demo.py. No provider calls or publication."""

import asyncio
import json
import sys
from collections.abc import AsyncIterator
from pathlib import Path
from tempfile import TemporaryDirectory
from types import SimpleNamespace
from typing import Any

from praxis.api.service import ControlPlane
from praxis.executors.claude import ClaudeExecutor
from praxis.executors.fake import FakeExecutor
from praxis.executors.local import LocalProcessExecutor
from praxis.kernel.authority import Authority
from praxis.kernel.capabilities import Resource
from praxis.kernel.graph import Dependency, ProcessGraph
from praxis.kernel.planning import PlanMaterializer
from praxis.kernel.runtime import Kernel
from praxis.kernel.spec import ProcessSpec
from praxis.knowledge.context import ContextRequest
from praxis.knowledge.noesis import NoesisContextProvider
from praxis.storage.graphs import GraphStore
from praxis.storage.sqlite import SQLiteStore
from praxis.validators.plan import PlanValidator
from praxis.workspaces.local import LocalWorkspaces
from praxis.workspaces.transaction import CanonicalDirectory


def _write(name: str, text: str) -> list[str]:
    return [sys.executable, "-c", f"from pathlib import Path; Path({name!r}).write_text({text!r})"]


def _approved(kernel: Kernel, pid: str) -> bool:
    v = kernel.result(pid).verification
    return v is not None and v.approved


class _Res(SimpleNamespace):
    pass


class _Noesis:
    async def request(self, method: str, path: str, body: dict[str, Any] | None = None) -> dict[str, Any]:
        return {"contract": "noesis-kb-v1", "domain": "docs", "as_of_ms": 1784700000000,
                "data": [{"id": "document-1", "title": "Evidence", "content": "source text"}]}


async def demo(root: Path) -> None:
    ws, store = LocalWorkspaces(root / "workspaces"), SQLiteStore(root / "runtime.db")
    auth = Authority(execution_defaults=frozenset({"local", "fake", "claude"}))

    async def query(**_kw: Any) -> AsyncIterator[_Res]:
        yield _Res(subtype="success", is_error=False, result="fixture agent answer")

    sdk = SimpleNamespace(query=query, ResultMessage=_Res, ClaudeAgentOptions=lambda **kw: kw)
    kernel = Kernel(store, ws, {"local": LocalProcessExecutor(ws), "fake": FakeExecutor(),
                                "claude": ClaudeExecutor(ws, auth, sdk, isolated_worker=True)}, authority=auth)

    async def run(pid: str) -> None:
        kernel.start(pid)
        await kernel.tasks[pid]

    canonical = CanonicalDirectory(root / "canonical")
    proc = kernel.create(ProcessSpec("write verified artifact", "local", inputs={"argv": _write("answer.txt", "verified output")},
                                     contract={"required_outputs": ["answer.txt"]}), canonical=canonical)
    auth.issue(proc.process_id, Resource.FILESYSTEM, frozenset({"read", "write"}), str(canonical.root))
    auth.issue(proc.process_id, Resource.WORKSPACE, frozenset({"commit"}), proc.process_id)
    await run(proc.process_id)
    assert _approved(kernel, proc.process_id) and (canonical.path / "answer.txt").read_text() == "verified output"
    print("local execution and verified commit: passed")

    a, b = kernel.create(ProcessSpec("prerequisite", "fake")).process_id, kernel.create(ProcessSpec("dependent", "fake")).process_id
    graph, graphs = ProcessGraph(frozenset({a, b}), (Dependency(a, b),)), GraphStore(store)
    graphs.create(graph, a)
    for pid in graph.topological():
        assert graph.resolve(pid, {n: kernel.processes[n].state for n in graph.nodes}).state == "runnable"
        await run(pid)
    print("persisted graph dependencies: passed")

    agent = kernel.create(ProcessSpec("fixture agent", "claude")).process_id
    await run(agent)
    assert kernel.result(agent).outcome.stdout == "fixture agent answer"
    print("agent adapter fixture: passed")

    ctx = await NoesisContextProvider(_Noesis()).query(ContextRequest("evidence", (("domain", "docs"),)))
    assert ctx.items[0].source_id == "document-1"
    print("Noesis contract fixture: passed")

    kernel.validators["plan"] = PlanValidator(lambda: kernel.executors, kernel.budgets.limits.get, lambda: ())
    step = {"executor": "local", "contract": {"required_outputs": ["out"]}, "inputs": {"argv": _write("out", "ok")}}
    plan = {"schema": "praxis.plan", "schema_version": 1,
            "nodes": [{"key": k, "spec": {"objective": k, **step}} for k in ("build", "check")],
            "dependencies": [{"prerequisite": "build", "dependent": "check"}]}
    planner = kernel.create(ProcessSpec(
        "plan the work", "local", inputs={"argv": _write("plan.json", json.dumps(plan))},
        contract={"required_outputs": ["plan.json"], "validators": [{"check_id": "plan", "validator": "plan"}]},
    )).process_id
    await run(planner)
    assert _approved(kernel, planner)
    planning = PlanMaterializer(kernel, graphs, lambda: ())
    nodes = planning.materialize(planner, "demo", None)["nodes"]
    await planning.advance(planner)
    await kernel.tasks[nodes["build"]]
    for _ in range(500):
        if nodes["check"] in kernel.tasks:
            break
        await asyncio.sleep(0.01)
    await kernel.tasks[nodes["check"]]
    assert all(kernel.processes[n].state.value == "completed" for n in nodes.values())
    print("verified plan materialized and run: passed")

    service = ControlPlane(kernel)
    assert service.inspect(proc.process_id)["result"]["verification"]["approved"] and service.events(proc.process_id)
    print("Modulo inspection contract: passed")

    store.close()
    reopened = SQLiteStore(root / "runtime.db")
    recovered = Kernel(reopened, ws, {"fake": FakeExecutor()})
    recovered.recover_records()
    assert _approved(recovered, proc.process_id)
    reopened.close()
    print("restart inspection: passed")


if __name__ == "__main__":
    with TemporaryDirectory(prefix="praxis-demo-") as directory:
        asyncio.run(demo(Path(directory)))
