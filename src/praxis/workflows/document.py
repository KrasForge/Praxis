"""``workflow.toml`` with ``workflow_api = "v1"``: a graph that people write, and that runs with other inputs each time.

The compiler is a function of the file and the inputs: no clock, no host, no randomness. An input reaches a node
as data on its standard input. Only an input that says so in ``use`` can become an argument or part of the
authority, and only after a closed check of its value.
"""

from collections.abc import Mapping
from dataclasses import dataclass, field
import json
import math
import re
import tomllib
from typing import Any

from praxis._shared import canonical_bytes, sha256_hex
from praxis.kernel.budgets import RESOURCES
from praxis.kernel.graph_document import (
    MAX_NODES, SCHEMA as GRAPH_SCHEMA, VERSION as GRAPH_VERSION, GraphDocument, GraphDocumentError, parse_graph,
)
from praxis.kernel.grants import _LIMITS, _SETS, AuthorityGrant, GrantError
from praxis.kernel.parsing import validate_json
from praxis.kernel.plan import _NODE_KEY_RE as NODE_ID

API = "v1"
MAX_BYTES = 512 * 1024
MAX_INPUTS = 64
MAX_INPUT_BYTES = 256 * 1024
TOP = frozenset({"workflow_api", "name", "version", "description", "inputs", "nodes"})
INPUT = frozenset({"type", "description", "default", "choices", "pattern", "max_length", "minimum", "maximum", "use"})
NODE = frozenset({
    "id", "objective", "executor", "argv", "inputs", "with", "environment", "metadata", "contract", "budget",
    "authority", "needs", "receives", "when", "delay_seconds", "approval",
})
NEED = frozenset({"node", "requirement", "on_failure"})
PLACEHOLDER = frozenset({"input"})
TYPES = frozenset({"string", "integer", "number", "boolean", "json"})
USES = frozenset({"argument", "authority"})
NAME = re.compile(r"[a-z0-9][a-z0-9-]{0,63}")
VERSION_RE = re.compile(r"(0|[1-9]\d{0,5})\.(0|[1-9]\d{0,5})\.(0|[1-9]\d{0,5})")
INPUT_NAME = re.compile(r"[a-z][a-z0-9_]{0,63}")
# A pattern is a row of characters and classes with counts. Without groups and with few open counts it cannot
# take the host hostage, whatever the value is.
_ATOM = r"(?:\[\^?\]?(?:\\.|[^\]\\\[])+\]|\\[dws./+*?()\[\]{}|^$\\-]|[A-Za-z0-9 _/:@,;=#%&~<>!\"'-]|\.)"
_COUNT = r"(?:\{\d{1,3}(?:,\d{0,3})?\}|[*+?])"
PATTERN = re.compile(f"(?:{_ATOM}{_COUNT}?){{1,64}}")
OPEN_COUNT = re.compile(r"\{\d{1,3},\d{0,3}\}|(?<!\\)[*+?]")
MAX_OPEN_COUNTS = 3
MAX_PATTERN_INPUT = 256
# These keys of an executor's inputs decide what runs; an input of a workflow can never have such a name.
COMMAND_KEYS = frozenset({"argv", "stdin", "timeout"})
METADATA = "praxis_workflow"


class WorkflowError(ValueError):
    def __init__(self, code: str, path: str):
        self.code, self.path = code, path
        super().__init__(f"{code}: {path}")


@dataclass(frozen=True)
class InputSpec:
    name: str
    type: str
    description: str = ""
    required: bool = True
    default: Any = None
    choices: tuple[Any, ...] = ()
    pattern: str | None = None
    max_length: int = 65536
    minimum: float | None = None
    maximum: float | None = None
    use: frozenset[str] = frozenset()

    def check(self, value: Any) -> Any:
        path = f"inputs.{self.name}"
        kinds: dict[str, tuple[type, ...]] = {
            "string": (str,), "integer": (int,), "number": (int, float), "boolean": (bool,),
        }
        if self.type == "json":
            try:
                validate_json(value)
            except ValueError:
                raise WorkflowError("invalid_input", path) from None
            return value
        if type(value) not in kinds[self.type] or (type(value) is float and not math.isfinite(value)):
            raise WorkflowError("invalid_input", path)
        if isinstance(value, str) and (
            len(value) > self.max_length or "\x00" in value
            or (self.pattern is not None and re.fullmatch(self.pattern, value) is None)
        ):
            raise WorkflowError("invalid_input", path)
        if self.choices and not any(type(c) is type(value) and c == value for c in self.choices):
            raise WorkflowError("invalid_input", path)
        if type(value) in (int, float) and (
            (self.minimum is not None and value < self.minimum) or (self.maximum is not None and value > self.maximum)
        ):
            raise WorkflowError("invalid_input", path)
        return value

    def as_text(self, value: Any, path: str) -> str:
        text = value if isinstance(value, str) else json.dumps(value)
        if text.startswith("-") and isinstance(value, str):
            raise WorkflowError("input_looks_like_an_option", path)
        return text

    def describe(self) -> dict[str, Any]:
        view: dict[str, Any] = {"name": self.name, "type": self.type, "description": self.description, "required": self.required}
        if not self.required:
            view["default"] = self.default
        for key in ("pattern", "minimum", "maximum"):
            if getattr(self, key) is not None:
                view[key] = getattr(self, key)
        if self.choices:
            view["choices"] = list(self.choices)
        if self.type == "string":
            view["max_length"] = self.max_length
        return view


@dataclass(frozen=True)
class Workflow:
    name: str
    version: str
    description: str
    inputs: tuple[InputSpec, ...]
    nodes: tuple[dict[str, Any], ...] = field(repr=False)
    digest: str = ""

    def describe(self) -> dict[str, Any]:
        return {
            "name": self.name, "version": self.version, "digest": self.digest, "description": self.description,
            "inputs": [spec.describe() for spec in self.inputs], "nodes": [node["id"] for node in self.nodes],
        }

    def values(self, given: Mapping[str, Any]) -> dict[str, Any]:
        known = {spec.name for spec in self.inputs}
        if set(given) - known:
            raise WorkflowError("unknown_input", f"inputs.{min(map(str, set(given) - known))}")
        values = {}
        for spec in self.inputs:
            if spec.name in given:
                values[spec.name] = spec.check(given[spec.name])
            elif spec.required:
                raise WorkflowError("missing_input", f"inputs.{spec.name}")
            else:
                values[spec.name] = spec.default
        if len(canonical_bytes(values)) > MAX_INPUT_BYTES:
            raise WorkflowError("inputs_too_large", "inputs")
        return values

    def compile(self, given: Mapping[str, Any]) -> dict[str, Any]:
        """The ``praxis.process-graph`` version 2 document for these inputs."""
        document = self._build(self.values(given))
        _checked(document)
        return document

    def check(self, ceiling: AuthorityGrant | None = None) -> None:
        """All that can be said without inputs: authority that comes from an input is judged when it is known."""
        document = _checked(self._build(None))
        if ceiling is not None:
            within(document, ceiling)

    def _build(self, values: Mapping[str, Any] | None) -> dict[str, Any]:
        specs = {spec.name: spec for spec in self.inputs}
        nodes, dependencies = [], []
        for i, raw in enumerate(self.nodes):
            built, needs = _compile_node(raw, f"nodes[{i}]", specs, values)
            built["spec"]["metadata"][METADATA] = {"name": self.name, "version": self.version, "digest": self.digest}
            nodes.append(built)
            dependencies.extend(needs)
        return {"schema": GRAPH_SCHEMA, "schema_version": GRAPH_VERSION, "nodes": nodes, "dependencies": dependencies}


def _checked(document: dict[str, Any]) -> GraphDocument:
    try:
        return parse_graph(document)
    except GraphDocumentError as exc:
        raise WorkflowError(exc.code, exc.path.replace(".spec.", ".").replace("graph.", "").replace(".node_id", ".id")) from None


def within(document: GraphDocument, ceiling: AuthorityGrant) -> None:
    try:
        document.grants(ceiling)
    except GraphDocumentError as exc:
        raise WorkflowError(exc.code, exc.path) from None


def _table(value: Any, path: str, allowed: frozenset[str], required: frozenset[str] = frozenset()) -> dict[str, Any]:
    if not isinstance(value, dict):
        raise WorkflowError("expected_table", path)
    prefix = f"{path}." if path else ""
    if set(value) - allowed:
        raise WorkflowError("unknown_field", f"{prefix}{min(set(value) - allowed)}")
    if required - set(value):
        raise WorkflowError("missing_field", f"{prefix}{min(required - set(value))}")
    return value


def _text(value: Any, path: str, limit: int = 4000) -> str:
    if not isinstance(value, str) or not value.strip() or "\x00" in value or len(value) > limit:
        raise WorkflowError("expected_text", path)
    return value


def _input(name: str, raw: Any) -> InputSpec:
    path = f"inputs.{name}"
    if INPUT_NAME.fullmatch(name) is None or name in COMMAND_KEYS:
        raise WorkflowError("invalid_input_name", path)
    entry = _table(raw, path, INPUT, frozenset({"type"}))
    kind = entry["type"]
    if kind not in TYPES:
        raise WorkflowError("invalid_type", f"{path}.type")
    use = entry.get("use", [])
    if not isinstance(use, list) or any(not isinstance(u, str) for u in use) or not set(use) <= USES:
        raise WorkflowError("invalid_use", f"{path}.use")
    for key, kinds in (("pattern", {"string"}), ("max_length", {"string"}), ("minimum", {"integer", "number"}),
                       ("maximum", {"integer", "number"}), ("choices", {"string", "integer"})):
        if key in entry and kind not in kinds:
            raise WorkflowError("invalid_constraint", f"{path}.{key}")
    if "pattern" in entry:
        pattern = _text(entry["pattern"], f"{path}.pattern", 300)
        try:
            simple = PATTERN.fullmatch(pattern) is not None and len(OPEN_COUNT.findall(pattern)) <= MAX_OPEN_COUNTS
            re.compile(pattern)
        except re.error:
            simple = False
        if not simple:
            raise WorkflowError("invalid_constraint", f"{path}.pattern")
    longest = MAX_PATTERN_INPUT if "pattern" in entry else MAX_INPUT_BYTES
    if "max_length" in entry and (type(entry["max_length"]) is not int or not 1 <= entry["max_length"] <= longest):
        raise WorkflowError("invalid_constraint", f"{path}.max_length")
    for key in ("minimum", "maximum"):
        if key in entry and (type(entry[key]) not in (int, float) or not math.isfinite(entry[key])):
            raise WorkflowError("invalid_constraint", f"{path}.{key}")
    choices = entry.get("choices", [])
    if "choices" in entry and (
        not isinstance(choices, list) or not choices or any(type(c) is not (str if kind == "string" else int) for c in choices)
    ):
        raise WorkflowError("invalid_constraint", f"{path}.choices")
    # Free text or free JSON never becomes a command, a path or a permission.
    if use and (kind == "json" or (kind == "string" and not choices and "pattern" not in entry)):
        raise WorkflowError("unchecked_use", f"{path}.use")
    if "authority" in use and kind != "string":
        raise WorkflowError("invalid_use", f"{path}.use")
    spec = InputSpec(
        name, kind, _text(entry["description"], f"{path}.description") if "description" in entry else "",
        "default" not in entry, None, tuple(choices), entry.get("pattern"), entry.get("max_length", min(longest, 65536)),
        entry.get("minimum"), entry.get("maximum"), frozenset(use),
    )
    if spec.required:
        return spec
    try:
        default = spec.check(entry["default"])
    except WorkflowError:
        raise WorkflowError("invalid_default", f"{path}.default") from None
    return InputSpec(**{**spec.__dict__, "default": default})


def _filled(
    value: Any, path: str, use: str, specs: Mapping[str, InputSpec], values: Mapping[str, Any] | None
) -> str | None:
    """A literal, or the text of the input that ``{input = "name"}`` names. Without values: None for the latter."""
    if isinstance(value, str):
        return value
    name = _table(value, path, PLACEHOLDER, PLACEHOLDER)["input"]
    if not isinstance(name, str) or name not in specs:
        raise WorkflowError("unknown_input", path)
    if use not in specs[name].use:
        raise WorkflowError("undeclared_use", path)
    return None if values is None else specs[name].as_text(values[name], path)


def _authority(raw: Any, path: str, specs: Mapping[str, InputSpec], values: Mapping[str, Any] | None) -> dict[str, Any]:
    entry = _table(raw, path, frozenset(_SETS) | frozenset(_LIMITS))
    result = dict(entry)
    for name in _SETS.keys() & entry.keys():
        if not isinstance(entry[name], list):
            raise WorkflowError("invalid_authority", f"{path}.{name}")
        filled = [_filled(v, f"{path}.{name}[{j}]", "authority", specs, values) for j, v in enumerate(entry[name])]
        result[name] = [v for v in filled if v is not None]
    try:
        AuthorityGrant.from_dict(result)
    except GrantError as exc:
        raise WorkflowError(exc.code, f"{path}.{exc.field}") from None
    return result


def _needs(raw: Any, path: str, node: str) -> list[dict[str, Any]]:
    if not isinstance(raw, list):
        raise WorkflowError("invalid_dependency", path)
    edges = []
    for j, item in enumerate(raw):
        entry = {"node": item} if isinstance(item, str) else _table(item, f"{path}[{j}]", NEED, frozenset({"node"}))
        if not isinstance(entry["node"], str):
            raise WorkflowError("invalid_dependency", f"{path}[{j}]")
        edges.append({
            "prerequisite": entry["node"], "dependent": node, "requirement": entry.get("requirement", "success"),
            # A run comes to an end: what can no longer start is cancelled, unless the file wants it to wait.
            "on_failure": entry.get("on_failure", "fail"),
        })
    return edges


def _compile_node(
    raw: Any, path: str, specs: Mapping[str, InputSpec], values: Mapping[str, Any] | None
) -> tuple[dict[str, Any], list[dict[str, Any]]]:
    entry = _table(raw, path, NODE, frozenset({"id", "objective", "contract"}))
    if not isinstance(entry["id"], str) or NODE_ID.fullmatch(entry["id"]) is None:
        raise WorkflowError("invalid_node_id", f"{path}.id")
    named = entry.get("inputs", [])
    if not isinstance(named, list) or len(set(map(str, named))) != len(named) or any(n not in specs for n in named):
        raise WorkflowError("unknown_input", f"{path}.inputs")
    given = {name: None if values is None else values[name] for name in named}
    fixed = entry.get("with", {})
    if not isinstance(fixed, dict) or COMMAND_KEYS & fixed.keys() or fixed.keys() & given.keys() or any(k.startswith("praxis.") for k in fixed):
        raise WorkflowError("reserved_field", f"{path}.with")
    inputs: dict[str, Any] = dict(fixed)
    if "argv" in entry:
        argv = entry["argv"]
        if not isinstance(argv, list) or not argv or not isinstance(argv[0], str) or not argv[0]:
            raise WorkflowError("invalid_argv", f"{path}.argv")
        filled = [_filled(v, f"{path}.argv[{j}]", "argument", specs, values) for j, v in enumerate(argv)]
        inputs["argv"] = ["" if v is None else v for v in filled]
        if given:
            inputs["stdin"] = canonical_bytes(given).decode()
    else:
        inputs.update(given)
    metadata = entry.get("metadata", {})
    if not isinstance(metadata, dict) or METADATA in metadata:
        raise WorkflowError("reserved_field", f"{path}.metadata")
    if not isinstance(entry.get("budget", {}), dict) or set(entry.get("budget", {})) - set(RESOURCES):
        raise WorkflowError("invalid_budget", f"{path}.budget")
    node: dict[str, Any] = {
        "node_id": entry["id"],
        "authority": _authority(entry.get("authority", {"fs_stage_write": ["."]}), f"{path}.authority", specs, values),
        "spec": {
            "objective": entry["objective"], "executor": entry.get("executor", "local"), "inputs": inputs,
            "contract": entry["contract"], "metadata": dict(metadata),
            **{key: entry[key] for key in ("environment", "budget") if key in entry},
        },
    }
    for key in ("receives", "when"):
        if key in entry:
            node[key] = entry[key]
    if "delay_seconds" in entry and "approval" in entry:
        raise WorkflowError("invalid_hold", f"{path}.approval")
    for key in ("delay_seconds", "approval"):
        if key in entry:
            node["hold"] = {key: entry[key]}
    return node, _needs(entry.get("needs", []), f"{path}.needs", entry["id"])


def parse_workflow(source: bytes) -> Workflow:
    if len(source) > MAX_BYTES:
        raise WorkflowError("workflow_too_large", "file")
    try:
        raw = tomllib.loads(source.decode("utf-8"))
        validate_json(raw)  # no dates, no infinities, bounded nesting
    except (ValueError, RecursionError):
        raise WorkflowError("invalid_toml", "file") from None
    if "workflow_api" in raw and raw["workflow_api"] != API:
        raise WorkflowError("unsupported_version", "workflow_api")
    data = _table(raw, "", TOP, frozenset({"workflow_api", "name", "version", "nodes"}))
    if not isinstance(data["name"], str) or NAME.fullmatch(data["name"]) is None:
        raise WorkflowError("invalid_name", "name")
    if not isinstance(data["version"], str) or VERSION_RE.fullmatch(data["version"]) is None:
        raise WorkflowError("invalid_version", "version")
    inputs = data.get("inputs", {})
    if not isinstance(inputs, dict) or len(inputs) > MAX_INPUTS:
        raise WorkflowError("invalid_inputs", "inputs")
    if not isinstance(data["nodes"], list) or not 1 <= len(data["nodes"]) <= MAX_NODES:
        raise WorkflowError("invalid_nodes", "nodes")
    workflow = Workflow(
        data["name"], data["version"], _text(data["description"], "description") if "description" in data else "",
        tuple(_input(name, spec) for name, spec in inputs.items()), tuple(data["nodes"]), sha256_hex(source),
    )
    workflow.check()
    return workflow
