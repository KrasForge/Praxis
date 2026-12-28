"""Write the JSON Schemas of the version 2 documents from the code that reads them.

``python scripts/schemas.py`` rewrites ``schemas/``; ``--check`` only reports a difference.
"""

from dataclasses import MISSING, fields
import json
from pathlib import Path
import sys
from typing import Any

from praxis.career import bundle as career_bundle, signoff
from praxis.kernel import graph_document, receipts
from praxis.kernel.effects import V2_STATUSES, Effect, EffectAuthority, EffectKind, EffectStatus
from praxis.kernel.capabilities import Resource
from praxis.kernel.grants import _LIMITS, _MAX_ENTRIES, _SETS, AuthorityGrant
from praxis.kernel.graph import DependencyFailure, Requirement
from praxis.kernel.lifecycle import TERMINAL
from praxis.executors.outcomes import OutcomeStatus
from praxis.kernel.spec import ProcessSpec
from praxis.validators.policy import VerificationReport
from praxis.kernel.budgets import RESOURCES
from praxis.workflows import document as workflow_document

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


def seconds() -> Schema:
    return {"type": "integer", "minimum": 1, "maximum": graph_document.MAX_HOLD_SECONDS}


def reading() -> dict[str, Schema]:
    """What a node takes from the output of another one, and the person it waits for."""
    node_id: Schema = {"type": "string", "pattern": f"^(?:{graph_document.NODE_ID.pattern})$"}
    receive = {"from": node_id, "path": TEXT, "as": TEXT}
    when = {
        "from": node_id, "path": TEXT, "field": {"type": "string", "pattern": f"^(?:{graph_document.FIELD.pattern})$"},
        "equals": {"type": ["string", "integer", "boolean"]},
    }
    gate = {
        "prompt": {**TEXT, "maxLength": graph_document.MAX_PROMPT},
        "approvers": {"type": "array", "items": {"type": "string", "pattern": f"^(?:{graph_document.APPROVER.pattern})$"}},
        "expires_seconds": seconds(),
    }
    assert set(receive) == graph_document.RECEIVE and set(when) == graph_document.WHEN and set(gate) == graph_document.GATE
    return {
        "receives": {"type": "array", "maxItems": graph_document.MAX_RECEIVES, "items": closed(receive, {"from", "path"})},
        "when": closed(when), "approval": closed(gate, {"prompt"}),
    }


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
    parts = reading()
    node.update(receives=parts["receives"], when=nullable(parts["when"]), hold=nullable({
        "oneOf": [closed({"delay_seconds": seconds()}), closed({"approval": parts["approval"]})],
    }))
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


def workflow() -> Schema:
    doc = workflow_document
    parts = reading()
    node_id: Schema = {"type": "string", "pattern": f"^(?:{graph_document.NODE_ID.pattern})$"}
    value: Schema = {"anyOf": [{"type": "string"}, closed({"input": TEXT})]}
    entry = {
        "type": {"enum": sorted(doc.TYPES)}, "description": TEXT, "default": {}, "choices": {"type": "array", "minItems": 1},
        "pattern": {"type": "string"}, "max_length": {"type": "integer", "minimum": 1, "maximum": doc.MAX_INPUT_BYTES},
        "minimum": {"type": "number"}, "maximum": {"type": "number"}, "use": {"type": "array", "items": {"enum": sorted(doc.USES)}},
    }
    need = {"node": node_id, "requirement": enum(Requirement), "on_failure": enum(DependencyFailure)}
    authority = closed({
        **{name: {"type": "array", "maxItems": _MAX_ENTRIES, "items": value} for name in _SETS},
        **{name: {"type": "integer", "minimum": 1, "maximum": 2**31 - 1} for name in _LIMITS},
    }, set())
    node = {
        "id": node_id, "objective": TEXT, "executor": TEXT, "argv": {"type": "array", "minItems": 1, "items": value},
        "inputs": STRINGS, "with": {"type": "object"}, "environment": {"type": "object", "additionalProperties": {"type": "string"}},
        "metadata": {"type": "object"}, "contract": {"type": "object", "minProperties": 1},
        "budget": closed({name: NATURAL for name in RESOURCES}, set()), "authority": authority,
        "needs": {"type": "array", "items": {"anyOf": [node_id, closed(need, {"node"})]}},
        "receives": parts["receives"], "when": parts["when"], "delay_seconds": seconds(), "approval": parts["approval"],
    }
    top = {
        "workflow_api": {"const": doc.API}, "name": {"type": "string", "pattern": f"^(?:{doc.NAME.pattern})$"},
        "version": {"type": "string", "pattern": f"^(?:{doc.VERSION_RE.pattern})$"}, "description": TEXT,
        "inputs": {
            "type": "object", "maxProperties": doc.MAX_INPUTS, "propertyNames": {"pattern": f"^(?:{doc.INPUT_NAME.pattern})$"},
            "additionalProperties": closed(entry, {"type"}),
        },
        "nodes": {
            "type": "array", "minItems": 1, "maxItems": graph_document.MAX_NODES, "items": closed(node, {"id", "objective", "contract"}),
        },
    }
    assert set(top) == doc.TOP and set(node) == doc.NODE and set(entry) == doc.INPUT and set(need) == doc.NEED
    return document("praxis.workflow-v1.json", "Praxis workflow file, version 1", closed(top, {"workflow_api", "name", "version", "nodes"}))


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


def career() -> list[Schema]:
    """The documents of ADR-0023. ``check_bundle`` and ``check_staged`` check more than a schema can say."""
    def text(most: int) -> Schema:
        return {**TEXT, "maxLength": most}

    def rows(items: Schema, most: int, least: int = 0) -> Schema:
        return {"type": "array", "minItems": least, "maxItems": most, "items": items}

    artifact: Schema = {"type": "string", "pattern": "^artifact://sha256:[0-9a-f]{64}$"}
    dossier: Schema = {"const": career_bundle.DOSSIER_KB}
    date: Schema = {"type": "string", "pattern": "^([0-9]{4}(-(0[1-9]|1[0-2]))?|Present)$"}
    claim = closed({"claim_id": text(128), "text": text(1200), "evidence_spans": rows(closed({
        "kb_id": dossier, "doc_sha256": DIGEST, "byte_start": NATURAL, "byte_end": {"type": "integer", "minimum": 1}}), 16, 1)})
    vacancy = {"metron_dataset": text(300), "vacancy_id": text(300), "role_title": text(300), "employer": text(300), "apply_url_sha256": DIGEST,
               "apply_url": {"type": "string", "pattern": "^https://", "maxLength": 2000}, "employer_d000_id": {"type": ["string", "null"]}}
    section = {"section": {"enum": sorted(career_bundle._HEADINGS["en"])}, "entry_note_id": text(300), "organization": text(300),
               "title": text(300), "date_range": closed({"start": date, "end": date}, ["start"]), "bullets": rows(claim, 12, 1)}
    bundle = closed({
        "schema": {"const": career_bundle.BUNDLE_SCHEMA}, "bundle_id": text(128), "custody_class": {"const": "owner_private"},
        "tlp": {"const": "TLP:AMBER"}, "vacancy": closed(vacancy, set(vacancy) - {"employer", "employer_d000_id"}),
        "template_profile": closed({
            "typst_cv_template": {"enum": sorted(career_bundle.CV_TEMPLATES)}, "locale": text(5), "max_cv_pages": {"enum": [1, 2]},
            "typst_cover_template": {"enum": sorted(career_bundle.COVER_TEMPLATES)}}),
        "tailored_cv_sections": rows(closed(section, ["section", "bullets"]), 40, 1),
        "cover_letter": closed({"salutation": text(120), "paragraphs": rows(claim, 8, 1)}),
        "screening_answers": rows(closed({"field_key": text(128), "question_label": text(1000), "answer_value": text(4000),
                                          "source": dossier, "evidence_doc_sha256": DIGEST}), 60),
    })
    special: dict[str, Schema] = {
        "schema": {"const": signoff.STAGED_SCHEMA}, "run_id": text(128), "ats_driver": TEXT, "wizard_steps": NATURAL,
        "unresolved_human_questions": STRINGS, "submit_interceptor_locked": {"const": True}}
    staged = closed({name: special.get(name, artifact if name in signoff._ARTIFACTS else DIGEST) for name in signoff._STAGED})
    receipt = closed({
        "schema": {"const": signoff.SUBMISSION_SCHEMA}, "run_id": text(128), "staged_sha256": DIGEST, "receipt_id": TEXT,
        "signed_by": TEXT, "submitted_at": TEXT, "confirmation_screenshot_artifact": artifact, "response_artifact": artifact,
        "follow_ups": rows({"type": "string", "format": "date"}, 2, 2)})
    return [document(f"{name}.json", title, body) for name, title, body in (
        (career_bundle.BUNDLE_SCHEMA, "Tailored application, every claim with its evidence", bundle),
        (signoff.STAGED_SCHEMA, "Application that waits for a signature", staged),
        (signoff.SUBMISSION_SCHEMA, "Proof that an application was sent", receipt))]


def rendered() -> dict[str, str]:
    return {
        doc["$id"].rpartition("/")[2]: json.dumps(doc, indent=2) + "\n" for doc in (process_graph(), workflow(), receipt(), effect(), *career())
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
