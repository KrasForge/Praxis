"""Workflow files (KrasForge/Praxis#359): the closed format, the compiler, and runs through the host."""

import asyncio
import json
from pathlib import Path
import time

import pytest

from praxis._shared import canonical_bytes, sha256_hex
from praxis.cli import main
from praxis.host.app import build_host
from praxis.kernel.grants import AuthorityGrant
from praxis.kernel.graph_document import GraphDocumentError, parse_graph
from praxis.workflows.document import WorkflowError, parse_workflow
from test_host_effects import MODULO, REVIEW, call, host_config
from test_host_v2 import graph, node, settle

EXAMPLES = Path(__file__).resolve().parents[1] / "examples" / "workflows"
HEAD = 'workflow_api = "v1"\nname = "w"\nversion = "1.0.0"\n'
NODE = '[[nodes]]\nid = "a"\nobjective = "o"\nargv = ["/usr/bin/true"]\ncontract = { required_outputs = ["x"] }\n'


def example(name):
    return (EXAMPLES / name).read_text()


def source(inputs="", node=NODE, head=HEAD):
    return (head + inputs + node).encode()


@pytest.mark.parametrize("raw,code,path", [
    (b"\xff", "invalid_toml", "file"),
    (source(head=HEAD + "day = 2026-01-01\n"), "invalid_toml", "file"),
    (source(head=HEAD.replace("v1", "v2")), "unsupported_version", "workflow_api"),
    (source(head=HEAD + "extra = 1\n"), "unknown_field", "extra"),
    (source(head=HEAD.replace("1.0.0", "1")), "invalid_version", "version"),
    (source(head=HEAD.replace('"w"', '"../w"')), "invalid_name", "name"),
    (source(node=NODE + "extra = 1\n"), "unknown_field", "nodes[0].extra"),
    (source(node=NODE + NODE), "duplicate_node", "nodes"),
    (source(node=NODE.replace('{ required_outputs = ["x"] }', "{}")), "contract_required", "nodes[0].contract"),
    (source(node=NODE + 'needs = ["b"]\n'), "unknown_node", "dependencies[0]"),
    (source(node=NODE + 'needs = ["b"]\n' + NODE.replace('"a"', '"b"') + 'needs = ["a"]\n'), "dependency_cycle", "dependencies"),
    (source(node=NODE + "authority = { root = true }\n"), "unknown_field", "nodes[0].authority.root"),
    (source(node=NODE + 'authority = { fs_read = ["../x"] }\n'), "invalid_authority", "nodes[0].authority.fs_read"),
    (source(node=NODE + 'delay_seconds = 1\napproval = { prompt = "?" }\n'), "invalid_hold", "nodes[0].approval"),
    (source(node=NODE + 'with = { argv = ["sh"] }\n'), "reserved_field", "nodes[0].with"),
    (source(node=NODE + "metadata = { praxis_workflow = 1 }\n"), "reserved_field", "nodes[0].metadata"),
    (source(node=NODE + 'inputs = ["nope"]\n'), "unknown_input", "nodes[0].inputs"),
    (source('[inputs.argv]\ntype = "json"\n'), "invalid_input_name", "inputs.argv"),
    (source('[inputs.t]\ntype = "string"\nuse = ["argument"]\n'), "unchecked_use", "inputs.t.use"),
    (source('[inputs.t]\ntype = "json"\nuse = ["argument"]\n'), "unchecked_use", "inputs.t.use"),
    (source('[inputs.t]\ntype = "string"\npattern = "(a+)+"\n'), "invalid_constraint", "inputs.t.pattern"),
    (source('[inputs.t]\ntype = "string"\npattern = "a*a*a*a*"\n'), "invalid_constraint", "inputs.t.pattern"),
    (source('[inputs.t]\ntype = "string"\npattern = "a*"\nmax_length = 9999\n'), "invalid_constraint", "inputs.t.max_length"),
    (source('[inputs.t]\ntype = "integer"\ndefault = "x"\n'), "invalid_default", "inputs.t.default"),
    (source('[inputs.t]\ntype = "string"\n', NODE.replace('"/usr/bin/true"', '"/usr/bin/true", { input = "t" }')),
     "undeclared_use", "nodes[0].argv[1]"),
    (source('[inputs.t]\ntype = "string"\nchoices = ["/a"]\nuse = ["argument"]\n',
            NODE + 'authority = { fs_read = [{ input = "t" }] }\n'), "undeclared_use", "nodes[0].authority.fs_read[0]"),
    (source('[inputs.t]\ntype = "string"\nchoices = ["sh"]\nuse = ["argument"]\n', NODE.replace('"/usr/bin/true"', '{ input = "t" }')),
     "invalid_argv", "nodes[0].argv"),
])
def test_a_wrong_file_is_refused_with_a_code_and_the_path_of_the_field(raw, code, path):
    with pytest.raises(WorkflowError) as caught:
        parse_workflow(raw)
    assert (caught.value.code, caught.value.path) == (code, path)


def test_compiling_is_a_function_of_the_file_and_the_inputs():
    raw = example("triage.toml").encode()
    inputs = {"items": [{"title": "t", "level": 5}], "level": 3}
    digests = {sha256_hex(canonical_bytes(parse_workflow(raw).compile(given))) for given in (inputs, dict(reversed(inputs.items())), {"items": inputs["items"]})}
    assert len(digests) == 1
    assert digests != {sha256_hex(canonical_bytes(parse_workflow(raw).compile({**inputs, "level": 4})))}
    parse_graph(parse_workflow(raw).compile(inputs))


def test_an_input_is_data_unless_it_is_declared_and_checked():
    given = source(
        '[inputs.path]\ntype = "string"\npattern = "/srv/[a-z]+"\nuse = ["argument", "authority"]\n'
        '[inputs.text]\ntype = "string"\n',
        NODE.replace('"/usr/bin/true"', '"/usr/bin/true", { input = "path" }')
        + 'inputs = ["text"]\nauthority = { fs_read = [{ input = "path" }] }\n',
    )
    workflow = parse_workflow(given)
    hostile = "'; rm -rf / #"
    built = workflow.compile({"path": "/srv/data", "text": hostile})["nodes"][0]
    assert built["spec"]["inputs"]["argv"] == ["/usr/bin/true", "/srv/data"] and built["authority"]["fs_read"] == ["/srv/data"]
    assert json.loads(built["spec"]["inputs"]["stdin"]) == {"text": hostile}
    assert "rm -rf" not in json.dumps({**built, "spec": {**built["spec"], "inputs": built["spec"]["inputs"]["argv"]}})
    for path in ("/etc", "/srv/a/../../etc", "/srv/a\n", 1):
        with pytest.raises(WorkflowError, match="invalid_input: inputs.path"):
            workflow.compile({"path": path, "text": ""})
    for wrong, code in (({"text": ""}, "missing_input"), ({"path": "/srv/a", "text": "", "x": 1}, "unknown_input")):
        with pytest.raises(WorkflowError, match=code):
            workflow.compile(wrong)
    option = parse_workflow(source('[inputs.o]\ntype = "string"\npattern = "[-a-z]+"\nuse = ["argument"]\n',
                                   NODE.replace('"/usr/bin/true"', '"/usr/bin/true", { input = "o" }')))
    with pytest.raises(WorkflowError, match="input_looks_like_an_option"):
        option.compile({"o": "--exec"})


def test_authority_above_the_ceiling_is_refused_without_a_host(tmp_path, capsys):
    workflow = parse_workflow(source(node=NODE + 'authority = { net_egress_fqdns = ["example.org"] }\n'))
    workflow.check(AuthorityGrant(net_egress_fqdns=frozenset({"example.org"})))
    with pytest.raises(WorkflowError) as caught:
        workflow.check(AuthorityGrant())
    assert (caught.value.code, caught.value.path) == ("authority_escalation", "nodes.a.authority.net_egress_fqdns")


def test_lint_and_compile_on_the_command_line(tmp_path, capsys):
    files = sorted(map(str, EXAMPLES.glob("*.toml")))
    assert len(files) == 3 and main(["workflow", "lint", *files]) == 0
    bad, config = tmp_path / "bad.toml", tmp_path / "host.toml"
    bad.write_bytes(source(node=NODE + "extra = 1\n"))
    capsys.readouterr()
    assert main(["workflow", "lint", "--json", str(bad), files[0]]) == 1
    first, second = map(json.loads, capsys.readouterr().out.splitlines())
    assert (first["ok"], first["code"], first["path"]) == (False, "unknown_field", "nodes[0].extra") and second["ok"]
    config.write_text(f'data_dir = "{tmp_path}"\n[[clients]]\nid = "c"\ntoken_sha256 = "{"0" * 64}"\nroles = ["submit"]\n')
    wide = tmp_path / "wide.toml"
    wide.write_bytes(source(node=NODE + 'authority = { mcp_scopes = ["x/y"] }\n'))
    assert main(["workflow", "lint", str(wide)]) == 0 and main(["workflow", "lint", "--config", str(config), str(wide)]) == 1
    inputs = tmp_path / "inputs.json"
    inputs.write_text('{"items": []}')
    capsys.readouterr()
    assert main(["workflow", "compile", str(EXAMPLES / "triage.toml"), "--inputs", str(inputs)]) == 0
    assert json.loads(capsys.readouterr().out)["schema"] == "praxis.process-graph"
    assert main(["workflow", "compile", str(EXAMPLES / "triage.toml")]) == 2


@pytest.mark.parametrize("extra,code,path", [
    ({"receives": [{"from": "a", "path": "output"}]}, "dependency_required", "nodes[1].receives[0].from"),
    ({"when": {"from": "a", "path": "other", "field": "x", "equals": 1}}, "dependency_required", "nodes[1].when.from"),
    ({"receives": [{"from": "a", "path": "../x"}]}, "invalid_output_reference", "nodes[1].receives[0]"),
    ({"receives": [{"from": "a", "path": "x", "as": ".praxis/effects/1.json"}]}, "invalid_output_reference", "nodes[1].receives[0].as"),
    ({"receives": [{"from": "a", "path": "x"}, {"from": "a", "path": "y", "as": "x/y"}]}, "invalid_output_reference", "nodes[1].receives"),
    ({"hold": {"delay_seconds": 0}}, "invalid_hold", "nodes[1].hold.delay_seconds"),
    ({"hold": {"approval": {"prompt": "?", "approvers": ["*"]}}}, "invalid_hold", "nodes[1].hold.approval.approvers"),
])
def test_the_new_fields_of_a_graph_are_closed(extra, code, path):
    with pytest.raises(GraphDocumentError) as caught:
        parse_graph(graph(node("a"), node("b", **extra)))
    assert (caught.value.code, caught.value.path) == (code, path)
    if code == "dependency_required" and "when" in extra:
        with pytest.raises(GraphDocumentError, match="output_not_promised"):
            parse_graph(graph(node("a"), node("b", **extra), edges=[("a", "b")]))


async def installed(host, name, inputs, user="alice"):
    status, found = await call(host.app, "POST", "/v1/workflows", MODULO, {"source": example(name)}, user=user)
    assert status == 201, found
    status, run = await call(
        host.app, "POST", f"/v1/workflows/{found['name']}/{found['version']}/runs", MODULO,
        {"digest": found["digest"], "inputs": inputs}, user=user,
    )
    assert status == 202, run
    return found, run


def published(tmp_path, run, name, path):
    return (tmp_path / "data/canonical" / run["graph_id"] / name / "current" / path).read_text()


@pytest.mark.parametrize("level,ran,skipped,text", [(5, "urgent", "calm", "- fire\n"), (1, "calm", "urgent", "Nothing urgent.")])
def test_filter_branch_and_join(tmp_path, level, ran, skipped, text):
    async def run():
        host = build_host(host_config(tmp_path))
        _, body = await installed(host, "triage.toml", {"items": [{"title": "fire", "level": level}, {"title": "tea", "level": 0}]})
        await settle(host, body["nodes"].values())
        view = (await call(host.app, "GET", f"/v1/graphs/{body['graph_id']}", MODULO, user="alice"))[1]["nodes"]
        assert (view[ran]["state"], view[skipped]["state"], view["join"]["state"]) == ("completed", "cancelled", "completed")
        assert view[skipped]["hold"]["skipped"] == {"reason": "condition_not_met"}
        assert published(tmp_path, body, "join", "result.md") == text
        pid = view[skipped]["process_id"]
        status, refused = await call(host.app, "POST", f"/v1/processes/{pid}/control", MODULO, {
            "operation": "retry", "attempt_id": host.kernel.processes[pid].attempt_id, "retry": {"max_attempts": 3},
        }, user="alice")
        assert (status, refused["error"]["code"]) == (409, "node_was_skipped")
        host.close()
    asyncio.run(run())


RULES = [{"kind": "artifact_publish", "target": "notes/*", "policy": "human", "approvers": ["modulo/alice"]}]


async def until(check):
    for _ in range(1000):
        if check():
            return
        await asyncio.sleep(0.01)
    raise AssertionError("timed out")


def test_wait_for_time_and_for_a_person_across_restarts_and_propose_an_effect(tmp_path):
    async def run():
        host = build_host(host_config(tmp_path, RULES))
        graphs = host.control.graphs
        start = time.time()
        graphs.clock = lambda: start
        _, body = await installed(host, "note-change.toml", {"note_id": "7", "text": " new "})
        draft, propose = body["nodes"]["draft"], body["nodes"]["propose"]
        assert body["started"] == [] and graphs.timers
        host.close()

        host = build_host(host_config(tmp_path, RULES))  # the wait outlives the host
        graphs = host.control.graphs
        assert graphs.holds[draft]["held"]["until"] == start + 1
        graphs.clock = lambda: start + 0.5
        await graphs.recover()
        assert draft not in host.kernel.tasks
        graphs.clock = lambda: start + 1
        await graphs.recover()
        await until(lambda: "held" in graphs.holds.get(propose, {}))
        assert (await call(host.app, "GET", "/v1/gates", MODULO, user="bob"))[1] == {"gates": []}
        (gate,) = (await call(host.app, "GET", "/v1/gates", MODULO, user="alice"))[1]["gates"]
        assert gate["prompt"].startswith("Replace") and gate["node"] == "propose"
        path = f"/v1/graphs/{body['graph_id']}/gates/propose"
        yes = {"approved": True, "digest": gate["digest"]}
        assert (await call(host.app, "POST", path, MODULO, yes, user="bob"))[0] == 404
        assert (await call(host.app, "POST", path, MODULO, {**yes, "digest": "0"}, user="alice"))[0] == 409
        assert (await call(host.app, "POST", path, MODULO, {**yes, "extra": 1}, user="alice"))[0] == 422
        host.close()

        host = build_host(host_config(tmp_path, RULES))
        await host.control.graphs.recover()
        assert propose not in host.kernel.tasks
        status, done = await call(host.app, "POST", path, MODULO, yes, user="alice")
        assert (status, done["started"], done["actor"]) == (200, [propose], "modulo/alice")
        assert (await call(host.app, "POST", path, MODULO, yes, user="alice"))[0] == 200  # sent twice, decided once
        assert (await call(host.app, "POST", path, MODULO, {**yes, "approved": False}, user="alice"))[0] == 409
        await settle(host, [propose])
        assert published(tmp_path, body, "propose", "note.md") == "new\n"
        (effect,) = (await call(host.app, "GET", "/v1/effects/pending", MODULO, user="alice"))[1]["effects"]
        assert json.dumps(effect).count("notes/7") >= 1
        host.close()
    asyncio.run(run())


@pytest.mark.parametrize("ending", ["refused", "expired"])
def test_a_refused_or_lapsed_gate_ends_the_run(tmp_path, ending):
    async def run():
        host = build_host(host_config(tmp_path))
        gate = {"approval": {"prompt": "Go?", "approvers": ["review/bob"], "expires_seconds": 60}}
        document = graph(node("a", hold=gate), node("b"), edges=[("a", "b")])
        document["dependencies"][0]["on_failure"] = "fail"
        _, body = await call(host.app, "POST", "/v1/graphs", MODULO, document, user="alice")
        a, b = body["nodes"]["a"], body["nodes"]["b"]
        path = f"/v1/graphs/{body['graph_id']}/gates/a"
        (seen,) = (await call(host.app, "GET", "/v1/gates", REVIEW, user="bob"))[1]["gates"]
        answer = {"approved": False, "digest": seen["digest"], "reason": "no"}
        assert (await call(host.app, "POST", path, MODULO, answer, user="alice"))[0] == 403  # the owner is not asked
        if ending == "refused":
            assert (await call(host.app, "POST", path, REVIEW, answer, user="bob"))[0] == 200
        else:
            host.control.graphs.clock = lambda: time.time() + 61
            assert (await call(host.app, "POST", path, REVIEW, {**answer, "approved": True}, user="bob"))[0] == 409
            await host.control.graphs.recover()
        assert {host.kernel.processes[p].state.value for p in (a, b)} == {"cancelled"} and not host.kernel.tasks
        assert host.control.graphs.holds[a]["skipped"]["reason"] == f"gate_{ending}"
        host.close()
    asyncio.run(run())


def test_a_condition_is_exact_and_unreadable_means_no(tmp_path):
    async def run():
        host = build_host(host_config(tmp_path))
        for content, wanted, state in (("{\"x\": 1}", 1, "completed"), ("{\"x\": 1}", True, "cancelled"), ("{", 1, "cancelled"), ("[]", 1, "cancelled")):
            document = graph(
                node("a", f"open('output', 'w').write({content!r})"),
                node("b", when={"from": "a", "path": "output", "field": "x", "equals": wanted}), edges=[("a", "b")],
            )
            _, body = await call(host.app, "POST", "/v1/graphs", MODULO, document)
            await settle(host, body["nodes"].values())
            assert host.kernel.processes[body["nodes"]["b"]].state.value == state
        host.close()
    asyncio.run(run())


def test_installed_workflows_belong_to_their_owner_and_never_change(tmp_path):
    async def run():
        host = build_host(host_config(tmp_path))
        text = example("triage.toml")
        found, first = await installed(host, "triage.toml", {"items": []})
        assert (await call(host.app, "POST", "/v1/workflows", MODULO, {"source": text}, user="alice"))[1]["duplicate"] is True
        changed = {"source": text + "# x\n"}
        assert (await call(host.app, "POST", "/v1/workflows", MODULO, changed, user="alice"))[1]["error"]["code"] == "workflow_version_conflict"
        assert (await call(host.app, "POST", "/v1/workflows", MODULO, {**changed, "digest": "0" * 64}, user="bob"))[0] == 409
        base = "/v1/workflows/triage/1.0.0"
        assert (await call(host.app, "GET", base, MODULO, user="bob"))[0] == 404
        assert (await call(host.app, "GET", base, MODULO, user="alice"))[1]["source"] == text
        run_it = {"digest": "0" * 64, "inputs": {"items": []}}
        assert (await call(host.app, "POST", base + "/runs", MODULO, run_it, user="alice"))[0] == 409
        status, wrong = await call(host.app, "POST", base + "/runs", MODULO, {"digest": found["digest"]}, user="alice")
        assert (status, wrong["error"]) == (422, {"code": "missing_input", "details": {"path": "inputs.items"}})
        wide = {"source": source(node=NODE + 'authority = { mcp_scopes = ["x/y"] }\n').decode()}
        status, refused = await call(host.app, "POST", "/v1/workflows", MODULO, wide, user="alice")
        assert (status, refused["error"]["code"]) == (422, "authority_escalation")
        await settle(host, first["nodes"].values())
        host.close()
        host = build_host(host_config(tmp_path))
        (entry,) = (await call(host.app, "GET", "/v1/workflows", MODULO, user="alice"))[1]["workflows"]
        assert entry["digest"] == found["digest"] and [i["name"] for i in entry["inputs"]] == ["items", "level"]
        assert (await call(host.app, "DELETE", base, MODULO, user="alice"))[0] == 200
        assert (await call(host.app, "GET", base, MODULO, user="alice"))[0] == 404
        host.close()
    asyncio.run(run())
