"""PRAXIS-204 (Domain III v2.2): compose-release contract verification & deep_research.v2.json."""

import asyncio
import copy
import hashlib
import json
from pathlib import Path
import sys

import pytest

from praxis._shared import canonical_bytes, sha256_hex
from praxis.executors.local import LocalProcessExecutor
from praxis.executors.outcomes import OutcomeStatus
from praxis.host.app import build_host
from praxis.host.auth import token_digest
from praxis.host.config import BUILTIN_VALIDATORS, HostConfigError, parse_host_config
from praxis.kernel.authority import Authority
from praxis.kernel.capabilities import Resource
from praxis.kernel.contracts import Check, Contract
from praxis.kernel.graph_document import parse_graph
from praxis.kernel.lifecycle import State
from praxis.kernel.runtime import Kernel
from praxis.kernel.spec import ProcessSpec
from praxis.storage.sqlite import SQLiteStore
from praxis.validators.noesis import COMPOSE_RELEASE, NOESIS_BUNDLE, NoesisBundleValidator, compose_release_errors
from praxis.validators.protocol import CheckStatus, ValidationInput
from praxis.workspaces.local import LocalWorkspaces
from praxis.workspaces.transaction import CanonicalDirectory
from test_host_effects import MODULO, host_config

ROOT = Path(__file__).resolve().parents[1]
DEEP_RESEARCH_GRAPH = ROOT / "examples" / "graphs" / "deep_research.v2.json"

ORIGIN_PDF_SHA = hashlib.sha256(b"primary-source-eurostat-2025").hexdigest()
FIG_SVG = b'<svg xmlns="http://www.w3.org/2000/svg"><rect width="10" height="10"/></svg>'
FIG_SVG_SHA = hashlib.sha256(FIG_SVG).hexdigest()
RELEASE_PDF = b"%PDF-1.4\n1 0 obj\n<<>>\nendobj\n%%EOF\n"
RELEASE_PDF_SHA = hashlib.sha256(RELEASE_PDF).hexdigest()


def _c14n(value: object) -> bytes:
    return json.dumps(value, ensure_ascii=False, allow_nan=False, sort_keys=True, separators=(",", ":")).encode()


def _digest_tag(value: object) -> str:
    return "sha256:" + hashlib.sha256(_c14n(value)).hexdigest()


def _evidence_bundle() -> dict:
    objects = [
        {
            "id": "answer:1",
            "type": "answer",
            "payload": {
                "statements": [
                    {
                        "text": "Annual inflation was 3.0 percent in 2025.",
                        "verdict": "supported",
                        "evidence_refs": ["evidence:doc42"],
                        "contradicting_evidence": [],
                    }
                ]
            },
            "references": ["evidence:doc42"],
        },
        {
            "id": "evidence:doc42",
            "type": "evidence",
            "payload": {
                "locator": {"cited": True, "document_id": "doc-42", "excerpt": "3.0 percent"},
                "origin_sha256": ORIGIN_PDF_SHA,
            },
            "references": [],
        },
    ]
    records = []
    for rec in objects:
        rec = {**rec, "sha256": _digest_tag({k: rec[k] for k in ("id", "type", "payload", "references")})}
        records.append(rec)
    records.sort(key=lambda r: r["id"])
    doc = {
        "contract": "noesis-evidence-bundle-v1",
        "created_at_ms": 0,
        "operation": {"type": "answer", "inputs": {}},
        "roots": [records[0]["id"]],
        "external_references": [],
        "completeness": {"status": "complete", "omissions": []},
        "manifest": {
            "canonicalization": "noesis-json-c14n-v1",
            "hash_algorithm": "sha256",
            "entries": [{"id": r["id"], "sha256": r["sha256"], "type": r["type"]} for r in records],
            "entry_count": len(records),
        },
        "objects": records,
    }
    doc["bundle_id"] = _digest_tag(
        {k: doc[k] for k in ("contract", "created_at_ms", "operation", "roots", "manifest", "external_references", "completeness")}
    )
    return doc


def _composition() -> dict:
    return {
        "schema": "composition.v1",
        "id": "eurozone-inflation-2025",
        "title": "Eurozone Inflation 2025 Dossier",
        "citations": {
            "c1": {"noesis_claim_id": "evidence:doc42"},
            "c_fig": {"noesis_claim_id": "evidence:doc42"},
        },
        "assets": {
            "fig-inflation": {
                "path": "figures/inflation.svg",
                "media_type": "image/svg+xml",
                "sha256": FIG_SVG_SHA,
            }
        },
        "blocks": [
            {
                "id": "sec-1",
                "type": "section",
                "role": "structural",
                "title": "Findings",
                "children": [
                    {
                        "id": "fact-1",
                        "type": "paragraph",
                        "role": "cited_fact",
                        "text": "Annual inflation stood at 3.0 percent.",
                        "cites": ["c1"],
                    },
                    {
                        "id": "quote-1",
                        "type": "quote",
                        "role": "quote",
                        "text": "3.0 percent",
                        "cites": ["c1"],
                    },
                    {
                        "id": "fig-1",
                        "type": "figure",
                        "role": "derived_figure",
                        "asset": "fig-inflation",
                        "caption": "Inflation trajectory",
                        "cites": ["c_fig"],
                    },
                    {
                        "id": "thesis-1",
                        "type": "paragraph",
                        "role": "author_thesis",
                        "text": "Disinflation remains uneven across services.",
                    },
                    {
                        "id": "open-1",
                        "type": "paragraph",
                        "role": "open_question",
                        "text": "Will energy base effects reverse in Q2?",
                    },
                ],
            }
        ],
    }


def _valid_release_files() -> dict[str, bytes | dict]:
    ev_bundle = _evidence_bundle()
    ev_raw = json.dumps(ev_bundle).encode()
    ev_sha = sha256_hex(ev_raw)
    comp = _composition()
    comp_raw = json.dumps(comp).encode()
    lock = {
        "schema": "citations.lock.v1",
        "entries": {
            "c1": {
                "claim_id": "evidence:doc42",
                "bundle_sha256": ev_sha,
                "origin_sha256": ORIGIN_PDF_SHA,
                "source_revision_id": "rev-2025-12",
                "claim_status": "supported",
                "as_of": "2025-12-31T00:00:00Z",
                "watermark": "wm-1",
                "locator": {"document_id": "doc-42", "cited": True},
            },
            "c_fig": {
                "claim_id": "evidence:doc42",
                "bundle_sha256": ev_bundle["bundle_id"],
                "origin_sha256": ORIGIN_PDF_SHA,
                "source_revision_id": "rev-2025-12",
                "claim_status": "supported",
                "as_of": "2025-12-31T00:00:00Z",
                "watermark": "wm-1",
                "locator": {"document_id": "doc-42", "cited": True},
            },
        },
    }
    lock_raw = json.dumps(lock).encode()
    manifest = {
        "schema": "compose-release.v1",
        "network_isolated": True,
        "deterministic_clock": True,
        "reproducible": True,
        "composition_sha256": sha256_hex(comp_raw),
        "citations_lock_sha256": sha256_hex(lock_raw),
        "artifacts": {
            "release/dossier.pdf": {
                "build_1_sha256": RELEASE_PDF_SHA,
                "build_2_sha256": RELEASE_PDF_SHA,
                "sha256": RELEASE_PDF_SHA,
            }
        },
    }
    return {
        "final.bundle.json": ev_raw,
        "dossier.composition.json": comp_raw,
        "citations.lock.json": lock_raw,
        "figures/inflation.svg": FIG_SVG,
        "release/dossier.pdf": RELEASE_PDF,
        "release/release-manifest.json": json.dumps(manifest).encode(),
    }


def _run(files: dict[str, bytes | dict], *, validator: str = NOESIS_BUNDLE, **params: object):
    encoded = tuple(
        sorted((k, v if isinstance(v, bytes) else json.dumps(v).encode()) for k, v in files.items())
    )
    return asyncio.run(
        NoesisBundleValidator().validate(
            ValidationInput("p", "a", "s", encoded),
            Check("compose_gate", validator, parameters=dict(params)),
        )
    )


def test_valid_compose_release_passes_under_noesis_bundle_and_compose_release_alias():
    files = _valid_release_files()
    # Auto-discovered when validator is noesis-bundle
    res_auto = _run(files, validator=NOESIS_BUNDLE)
    assert res_auto.status is CheckStatus.PASS
    assert res_auto.reason == "noesis_evidence_verified"
    assert "compose release" in res_auto.stdout

    # Explicit compose-release alias
    res_alias = _run(
        files,
        validator=COMPOSE_RELEASE,
        composition="dossier.composition.json",
        citations_lock="citations.lock.json",
        release_artifacts=["release/dossier.pdf"],
        require_double_build=True,
    )
    assert res_alias.status is CheckStatus.PASS
    assert res_alias.reason == "compose_release_verified"

    # Standalone compose-release without a .bundle.json file still verifies lock + composition + double-build
    without_bundle = {k: v for k, v in files.items() if k != "final.bundle.json"}
    res_standalone = _run(without_bundle, validator=COMPOSE_RELEASE)
    assert res_standalone.status is CheckStatus.PASS


def test_techne_build_manifest_v1_tree_digest_and_proof_files_pass_and_detect_tamper():
    proof = {
        "schema": "noesis-evidence.v1",
        "claim_id": "evidence:doc42",
        "status": "supported",
        "source": {"uri": "https://ec.europa.eu/eurostat/doc42", "revision_id": "rev-1", "as_of": "2025-12-31"},
        "locator": {"document_id": "doc-42", "cited": True},
        "excerpt": "3.0 percent",
        "watermark": "wm-1",
    }
    proof_raw = json.dumps(proof).encode()
    proof_sha = sha256_hex(proof_raw)
    comp_raw = json.dumps(_composition()).encode()
    lock = {
        "schema": "citations.lock.v1",
        "entries": {
            "c1": {"claim_id": "evidence:doc42", "bundle_sha256": proof_sha, "claim_status": "supported"},
            "c_fig": {"claim_id": "evidence:doc42", "bundle_sha256": proof_sha, "claim_status": "supported"},
        },
    }
    tree_sha = sha256_hex(canonical_bytes([["dossier.pdf", RELEASE_PDF_SHA]]))
    build_manifest = {
        "schema": "build-manifest.v1",
        "builder": "compose-build-v1",
        "composition_sha256": sha256_hex(comp_raw),
        "targets": {
            "pdf": {
                "tree_sha256": tree_sha,
                "files": {"dossier.pdf": RELEASE_PDF_SHA},
                "cached": False,
            }
        },
    }
    files: dict[str, bytes | dict] = {
        "dossier.composition.json": comp_raw,
        "citations.lock.json": lock,
        f".compose/bundles/{proof_sha}.json": proof_raw,
        "figures/inflation.svg": FIG_SVG,
        "release/pdf/dossier.pdf": RELEASE_PDF,
        "release/build-manifest.json": build_manifest,
    }
    assert _run(files, validator=COMPOSE_RELEASE).status is CheckStatus.PASS

    # Sabotage: tamper with the PDF bytes inside Techne build-manifest.v1 output
    tampered = dict(files)
    tampered["release/pdf/dossier.pdf"] = RELEASE_PDF + b"tampered"
    res = _run(tampered, validator=COMPOSE_RELEASE)
    assert res.status is CheckStatus.FAIL
    assert res.reason == "compose_release_rejected"
    assert "digest mismatch" in res.stderr


def test_mismatched_double_build_hashes_fail_closed():
    files = _valid_release_files()
    manifest = json.loads(files["release/release-manifest.json"])
    manifest["artifacts"]["release/dossier.pdf"]["build_2_sha256"] = "0" * 64
    files["release/release-manifest.json"] = json.dumps(manifest).encode()

    for validator in (NOESIS_BUNDLE, COMPOSE_RELEASE):
        res = _run(files, validator=validator)
        assert res.status is CheckStatus.FAIL
        assert res.reason == "compose_release_rejected"
        assert "double-build hash mismatch" in res.stderr

    # Also test top-level double-build mismatch via check parameters
    res_param = _run(
        {k: v for k, v in _valid_release_files().items() if k != "release/release-manifest.json"},
        validator=COMPOSE_RELEASE,
        build_1_sha256=RELEASE_PDF_SHA,
        build_2_sha256="f" * 64,
    )
    assert res_param.status is CheckStatus.FAIL
    assert "double-build hash mismatch" in res_param.stderr


def test_tampered_or_missing_on_disk_release_artifact_fails_closed():
    tampered = _valid_release_files()
    tampered["release/dossier.pdf"] = RELEASE_PDF + b"\n%tampered"
    res_tampered = _run(tampered, validator=COMPOSE_RELEASE)
    assert res_tampered.status is CheckStatus.FAIL
    assert res_tampered.reason == "compose_release_rejected"
    assert "release/dossier.pdf" in res_tampered.stderr

    missing = _valid_release_files()
    del missing["release/dossier.pdf"]
    res_missing = _run(missing, validator=COMPOSE_RELEASE)
    assert res_missing.status is CheckStatus.FAIL
    assert "missing release artifact" in res_missing.stderr


@pytest.mark.parametrize(
    "mutator, expected_text",
    [
        (lambda f: f.pop("citations.lock.json"), "citations lock is missing"),
        (lambda f: f.__setitem__("citations.lock.json", b"{not-json"), "not valid JSON"),
        (
            lambda f: f.__setitem__("citations.lock.json", json.dumps({"entries": {"c1": {"sha256": ORIGIN_PDF_SHA}}}).encode()),
            "schema or version",
        ),
        (
            lambda f: f.__setitem__("citations.lock.json", json.dumps({"schema": "citations.lock.v1", "entries": {}}).encode()),
            "no locked citations",
        ),
    ],
)
def test_missing_or_invalid_citations_lock_fails_closed(mutator, expected_text):
    files = _valid_release_files()
    mutator(files)
    res = _run(files, validator=COMPOSE_RELEASE)
    assert res.status is CheckStatus.FAIL
    assert res.reason == "compose_release_rejected"
    assert expected_text in res.stderr


@pytest.mark.parametrize("block_id", ["fact-1", "quote-1", "fig-1"])
def test_unlocked_citation_in_cited_fact_quote_or_derived_figure_fails_closed(block_id):
    files = _valid_release_files()
    comp = json.loads(files["dossier.composition.json"])
    comp["citations"]["c_unlocked"] = {"noesis_claim_id": "evidence:doc42"}
    for child in comp["blocks"][0]["children"]:
        if child["id"] == block_id:
            child["cites"] = ["c_unlocked"]
    comp_raw = json.dumps(comp).encode()
    files["dossier.composition.json"] = comp_raw
    manifest = json.loads(files["release/release-manifest.json"])
    manifest["composition_sha256"] = sha256_hex(comp_raw)
    files["release/release-manifest.json"] = json.dumps(manifest).encode()

    res = _run(files, validator=NOESIS_BUNDLE)
    assert res.status is CheckStatus.FAIL
    assert res.reason == "compose_release_rejected"
    assert "unlocked citation 'c_unlocked'" in res.stderr


@pytest.mark.parametrize("block_id", ["fact-1", "quote-1"])
def test_uncited_factual_block_fails_closed(block_id):
    files = _valid_release_files()
    comp = json.loads(files["dossier.composition.json"])
    for child in comp["blocks"][0]["children"]:
        if child["id"] == block_id:
            child["cites"] = []
    comp_raw = json.dumps(comp).encode()
    files["dossier.composition.json"] = comp_raw
    manifest = json.loads(files["release/release-manifest.json"])
    manifest["composition_sha256"] = sha256_hex(comp_raw)
    files["release/release-manifest.json"] = json.dumps(manifest).encode()

    res = _run(files, validator=COMPOSE_RELEASE)
    assert res.status is CheckStatus.FAIL
    assert "uncited factual block" in res.stderr


def test_retracted_or_digest_mismatched_citation_fails_closed():
    # Retracted citation status
    files_ret = _valid_release_files()
    lock = json.loads(files_ret["citations.lock.json"])
    lock["entries"]["c1"]["claim_status"] = "retracted"
    lock_raw = json.dumps(lock).encode()
    files_ret["citations.lock.json"] = lock_raw
    manifest = json.loads(files_ret["release/release-manifest.json"])
    manifest["citations_lock_sha256"] = sha256_hex(lock_raw)
    files_ret["release/release-manifest.json"] = json.dumps(manifest).encode()
    res_ret = _run(files_ret, validator=NOESIS_BUNDLE)
    assert res_ret.status is CheckStatus.FAIL
    assert "retracted" in res_ret.stderr

    # Digest mismatch against verified evidence bundle
    files_bad_sha = _valid_release_files()
    lock2 = json.loads(files_bad_sha["citations.lock.json"])
    lock2["entries"]["c1"]["bundle_sha256"] = "a" * 64
    lock2["entries"]["c1"]["origin_sha256"] = "b" * 64
    lock2_raw = json.dumps(lock2).encode()
    files_bad_sha["citations.lock.json"] = lock2_raw
    manifest2 = json.loads(files_bad_sha["release/release-manifest.json"])
    manifest2["citations_lock_sha256"] = sha256_hex(lock2_raw)
    files_bad_sha["release/release-manifest.json"] = json.dumps(manifest2).encode()
    res_bad = _run(files_bad_sha, validator=NOESIS_BUNDLE)
    assert res_bad.status is CheckStatus.FAIL
    assert "does not match any verified evidence bundle" in res_bad.stderr


@pytest.mark.parametrize("flag", ["network_isolated", "deterministic_clock", "reproducible"])
def test_reproducibility_metadata_flags_fail_closed_when_false(flag):
    files = _valid_release_files()
    manifest = json.loads(files["release/release-manifest.json"])
    manifest[flag] = False
    files["release/release-manifest.json"] = json.dumps(manifest).encode()

    res = _run(files, validator=COMPOSE_RELEASE)
    assert res.status is CheckStatus.FAIL
    assert f"{flag} must be true" in res.stderr


def test_missing_release_manifest_and_tampered_asset_fail_closed():
    no_manifest = _valid_release_files()
    del no_manifest["release/release-manifest.json"]
    res_no_manifest = _run(no_manifest, validator=COMPOSE_RELEASE)
    assert res_no_manifest.status is CheckStatus.FAIL
    assert "release manifest or double-build proof is missing" in res_no_manifest.stderr

    tampered_asset = _valid_release_files()
    tampered_asset["figures/inflation.svg"] = b"<svg>tampered</svg>"
    res_asset = _run(tampered_asset, validator=COMPOSE_RELEASE)
    assert res_asset.status is CheckStatus.FAIL
    assert "asset 'fig-inflation'" in res_asset.stderr


def test_invalid_compose_release_parameters_return_error():
    files = _valid_release_files()
    assert _run(files, validator=NOESIS_BUNDLE, compose_release="yes").status is CheckStatus.ERROR
    assert _run(files, validator=COMPOSE_RELEASE, compose_release=False).status is CheckStatus.ERROR
    assert _run(files, validator=COMPOSE_RELEASE, release_artifacts="release/dossier.pdf").status is CheckStatus.ERROR
    assert _run(files, validator=COMPOSE_RELEASE, require_double_build="yes").status is CheckStatus.ERROR
    # compose_release_errors helper works directly on bytes mapping
    raw_files = {k: (v if isinstance(v, bytes) else json.dumps(v).encode()) for k, v in files.items()}
    assert compose_release_errors(raw_files) == []


def test_compose_release_registered_in_host_and_blocks_remote_collision(tmp_path):
    assert COMPOSE_RELEASE in BUILTIN_VALIDATORS
    cfg = host_config(tmp_path)
    host = build_host(cfg)
    try:
        assert COMPOSE_RELEASE in host.kernel.validators
        assert isinstance(host.kernel.validators[COMPOSE_RELEASE], NoesisBundleValidator)
    finally:
        host.close()

    with pytest.raises(HostConfigError):
        parse_host_config({
            "data_dir": str(tmp_path / "data"),
            "clients": [{"id": "modulo", "token_sha256": token_digest(MODULO), "roles": ["submit", "read"]}],
            "validators": [
                {
                    "name": COMPOSE_RELEASE,
                    "base_url": "http://127.0.0.1:8999",
                    "path": "/v1/validate",
                    "token_env": "T",
                }
            ],
        })


WRITE_FILES = """
import base64, json
from pathlib import Path
payload = json.loads({payload!r})
for rel, b64 in payload.items():
    p = Path(rel)
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_bytes(base64.b64decode(b64))
"""


def _run_kernel_compose(tmp_path: Path, files: dict[str, bytes | dict]):
    import base64

    encoded = {
        k: base64.b64encode(v if isinstance(v, bytes) else json.dumps(v).encode()).decode()
        for k, v in files.items()
    }

    async def go():
        workspaces = LocalWorkspaces(tmp_path / "ws")
        authority = Authority(execution_defaults=frozenset({"local"}))
        validator = NoesisBundleValidator()
        kernel = Kernel(
            SQLiteStore(tmp_path / "runtime.db"),
            workspaces,
            {"local": LocalProcessExecutor(workspaces)},
            authority=authority,
            validators={NOESIS_BUNDLE: validator, COMPOSE_RELEASE: validator},
        )
        contract = Contract(
            required_outputs=("final.bundle.json", "dossier.composition.json", "citations.lock.json", "release/dossier.pdf"),
            validators=(
                Check("noesis_verdict_gate", NOESIS_BUNDLE, parameters={"bundles": ["final.bundle.json"]}),
                Check(
                    "compose_release_gate",
                    COMPOSE_RELEASE,
                    parameters={
                        "composition": "dossier.composition.json",
                        "citations_lock": "citations.lock.json",
                        "release_artifacts": ["release/dossier.pdf"],
                        "require_double_build": True,
                    },
                ),
            ),
        )
        canonical = CanonicalDirectory(tmp_path / "canonical")
        (canonical.pointer.resolve() / "sentinel.txt").write_text("prior")
        process = kernel.create(
            ProcessSpec(
                "compose-release",
                "local",
                inputs={"argv": [sys.executable, "-c", WRITE_FILES.format(payload=json.dumps(encoded))]},
                contract=json.loads(contract.to_json()),
            ),
            canonical=canonical,
        )
        authority.issue(process.process_id, Resource.WORKSPACE, frozenset({"commit"}), process.process_id)
        authority.issue(process.process_id, Resource.FILESYSTEM, frozenset({"read", "write"}), str(canonical.root))
        kernel.start(process.process_id)
        await kernel.tasks[process.process_id]
        return kernel.result(process.process_id), canonical.pointer.resolve()

    return asyncio.run(go())


def test_kernel_rejects_tampered_compose_release_and_commits_valid_one(tmp_path):
    bad = copy.deepcopy(_valid_release_files())
    bad["release/dossier.pdf"] = RELEASE_PDF + b"sabotage"
    res_bad, canon_bad = _run_kernel_compose(tmp_path / "bad", bad)
    assert res_bad.outcome.status == OutcomeStatus.COMPLETED
    assert res_bad.state == State.FAILED
    assert res_bad.verification is not None and res_bad.verification.approved is False
    assert not (canon_bad / "release" / "dossier.pdf").exists()

    res_ok, canon_ok = _run_kernel_compose(tmp_path / "ok", _valid_release_files())
    assert res_ok.state == State.COMPLETED
    assert res_ok.verification is not None and res_ok.verification.approved is True
    assert (canon_ok / "release" / "dossier.pdf").read_bytes() == RELEASE_PDF


def test_deep_research_v2_graph_parses_and_enforces_airgapped_compose_node():
    raw = json.loads(DEEP_RESEARCH_GRAPH.read_text(encoding="utf-8"))
    doc = parse_graph(raw)
    nodes = {n.node_id: n for n in doc.nodes}
    assert list(nodes) == [
        "r0_r1_primary_acquire",
        "r2b_adversarial_counter_hunt",
        "r3_r5_triangulate_and_compose",
    ]
    compose_node = nodes["r3_r5_triangulate_and_compose"]
    assert compose_node.authority.net_egress_fqdns == frozenset()
    assert compose_node.authority.may_stage("release/dossier.pdf")
    assert compose_node.authority.may_stage("citations.lock.json")
    assert compose_node.authority.may_stage("dossier.composition.json")
    assert compose_node.authority.may_stage("final.bundle.json")
