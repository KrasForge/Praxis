"""Write the JSON Schemas of the version 2 documents from the code that reads them.

``python scripts/schemas.py`` rewrites ``schemas/``; ``--check`` only reports a difference.
"""

from dataclasses import MISSING, fields
import json
from pathlib import Path
import sys
from typing import Any

from praxis.kernel import graph_document, receipts
from praxis.kernel.effects import V2_STATUSES, Effect, EffectAuthority, EffectKind, EffectStatus
from praxis.kernel.capabilities import Resource
from praxis.kernel.grants import _LIMITS, _MAX_ENTRIES, _SETS, AuthorityGrant
from praxis.kernel.graph import DependencyFailure, Requirement
from praxis.kernel.lifecycle import TERMINAL
from praxis.executors.outcomes import OutcomeStatus
from praxis.kernel.spec import ProcessSpec
from praxis.validators.policy import VerificationReport

DIRECTORY = Path(__file__).resolve().parents[1] / "schemas"
DIALECT = "https://json-schema.org/draft/2020-12/schema"
Schema = dict[str, Any]
TEXT: Schema = {"type": "string", "minLength": 1}
DIGEST: Schema = {"type": "string", "pattern": "^[0-9a-f]{64}$"}
STRINGS: Schema = {"type": "array", "items": {"type": "string"}}
NATURAL: Schema = {"type": "integer", "minimum": 0}


def nullable(schema: Schema) -> Schema:
    return {"anyOf": [schema, {"type": "null"}]}


def closed(properties: dict[str, Schema], required: Any = None) -> Schema:
    return {
        "type": "object", "additionalProperties": False, "properties": dict(sorted(properties.items())),
        "required": sorted(properties if required is None else required),
    }


def of(model: Any, properties: dict[str, Schema]) -> Schema:
    """A closed object with exactly the fields of the dataclass, required where it has no default."""
    names = {f.name for f in fields(model)}
    if names != set(properties):
        raise SystemExit(f"{model.__name__}: schema and code differ in {sorted(names ^ set(properties))}")
    return closed(properties, {f.name for f in fields(model) if f.default is MISSING and f.default_factory is MISSING})


def enum(values: Any) -> Schema:
    return {"enum": sorted(v.value for v in values)}


def document(name: str, title: str, body: Schema) -> Schema:
    return {"$schema": DIALECT, "$id": f"https://github.com/KrasForge/Praxis/schemas/{name}", "title": title, **body}


def process_graph() -> Schema:
    spec = of(ProcessSpec, {
        "objective": TEXT, "executor": TEXT, "inputs": {"type": "object"},
        "environment": {"type": "object", "additionalProperties": {"type": "string"}},
        "capabilities": {"type": "array", "maxItems": 0}, "contract": {"type": "object", "minProperties": 1},
        "budget": {"type": "object"}, "priority": {"type": "integer"}, "deadline": nullable({"type": "string", "format": "date-time"}),
        "metadata": {"type": "object"}, "schema_version": {"const": 1}, "context": {"type": "array", "items": {"type": "object"}},
    })
    spec["required"] = sorted({*spec["required"], "contract"})  # a node always says what decides about its output
    authority = of(AuthorityGrant, {
        **{name: {"type": "array", "maxItems": _MAX_ENTRIES, "items": TEXT} for name in _SETS},
        **{name: nullable({"type": "integer", "minimum": 1, "maximum": 2**31 - 1}) for name in _LIMITS},
    })
    node_id: Schema = {"type": "string", "pattern": f"^(?:{graph_document.NODE_ID.pattern})$"}
    node = {"node_id": node_id, "spec": spec, "authority": authority, "delegated_by": nullable(node_id)}
    edge = {
        "prerequisite": node_id, "dependent": node_id, "requirement": enum(Requirement), "on_failure": enum(DependencyFailure),
    }
    top = {
        "schema": {"const": graph_document.SCHEMA}, "schema_version": {"const": graph_document.VERSION},
        "nodes": {"type": "array", "minItems": 1, "maxItems": graph_document.MAX_NODES, "items": closed(node, {"node_id", "spec", "authority"})},
        "dependencies": {"type": "array", "items": closed(edge, {"prerequisite", "dependent"})},
    }
    assert set(top) == graph_document.TOP and set(node) == graph_document.NODE and set(edge) == graph_document.DEPENDENCY
    return document("praxis.process-graph-v2.json", "Praxis process graph, version 2", closed(top, {"schema", "schema_version", "nodes"}))


def receipt() -> Schema:
    report = {"type": "object", "properties": {f.name: {} for f in sorted(fields(VerificationReport), key=lambda f: f.name)}}
    body = {
        "schema": {"const": receipts.SCHEMA}, "schema_version": {"const": receipts.VERSION},
        "process_id": TEXT, "attempt_id": TEXT, "generation": nullable({"type": "integer", "minimum": 1}),
        "spec_sha256": DIGEST, "contract_sha256": DIGEST, "state": enum(TERMINAL),
        "outcome": closed({"status": enum(OutcomeStatus), "reason": {"type": "string"}}), "verification": nullable(report),
        "artifacts": {"type": "array", "items": closed({"path": TEXT, "sha256": DIGEST, "bytes": NATURAL})},
        "canonical_revision": nullable(TEXT), "issued_at": {"type": "string", "format": "date-time"},
        "signature": closed({
            "algorithm": {"const": "ed25519"}, "key_id": {"type": "string", "pattern": "^sha256:[0-9a-f]{64}$"},
            "value": {"type": "string", "contentEncoding": "base64"},
        }),
    }
    assert set(body) == receipts.FIELDS
    return document("praxis.receipt-v2.json", "Praxis receipt, version 2", closed(body))


def effect() -> Schema:
    body = of(Effect, {
        "process_id": TEXT, "attempt_id": TEXT, "kind": enum(EffectKind), "target": TEXT, "payload": {"type": "object"},
        "reversible": {"type": "boolean"}, "authority": of(EffectAuthority, {"resource": enum(Resource), "action": TEXT, "scope": TEXT}),
        "effect_id": TEXT, "idempotency_key": TEXT, "status": enum(EffectStatus), "version": NATURAL, "schema_version": {"enum": [1, 2]},
    })
    body["required"] = sorted(body["properties"])  # every written effect carries all of them
    rule = {
        "if": {"properties": {"status": enum(V2_STATUSES)}},
        "then": {"properties": {"schema_version": {"const": 2}, "reversible": {"const": True}}},
    }
    return document("praxis.effect-v2.json", "Praxis effect, version 2 (reads version 1)", {**body, **rule})


def rendered() -> dict[str, str]:
    return {
        doc["$id"].rpartition("/")[2]: json.dumps(doc, indent=2) + "\n" for doc in (process_graph(), receipt(), effect())
    }


def stale() -> list[str]:
    return [name for name, text in rendered().items() if not (DIRECTORY / name).is_file() or (DIRECTORY / name).read_text() != text]


def main() -> int:
    if "--check" in sys.argv[1:]:
        old = stale()
        print("schemas differ from the code: " + ", ".join(old) if old else "schemas match the code")
        return 1 if old else 0
    DIRECTORY.mkdir(exist_ok=True)
    for name, text in rendered().items():
        (DIRECTORY / name).write_text(text)
        print(f"wrote schemas/{name}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
