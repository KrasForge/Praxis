"""ADR-009 / PRAXIS-205: noesis-kg-bundle and noesis-wiki-bundle verification & TM-4 sabotage gates."""

import asyncio
import base64
import copy
import hashlib
import json
from pathlib import Path
import sys

import pytest

from praxis._shared import sha256_hex
from praxis.executors.local import LocalProcessExecutor
from praxis.executors.outcomes import OutcomeStatus
from praxis.host.app import build_host
from praxis.host.auth import token_digest
from praxis.host.config import BUILTIN_VALIDATORS, HostConfigError, parse_host_config
from praxis.kernel.authority import Authority
from praxis.kernel.capabilities import Resource
from praxis.kernel.contracts import Check, Contract
from praxis.kernel.lifecycle import State
from praxis.kernel.runtime import Kernel
from praxis.kernel.spec import ProcessSpec
from praxis.storage.sqlite import SQLiteStore
from praxis.validators.noesis import (
    NOESIS_KG_BUNDLE,
    NOESIS_WIKI_BUNDLE,
    NoesisBundleValidator,
    kg_bundle_errors,
    wiki_bundle_errors,
)
from praxis.validators.protocol import CheckStatus, ValidationInput
from praxis.workspaces.local import LocalWorkspaces
from praxis.workspaces.transaction import CanonicalDirectory
from test_host_effects import MODULO, host_config

SOURCE_DOC_TEXT = (
    "Uniswap v4 PoolManager settles net currency deltas via EIP-1153 transient storage — "
    "fee revenue totaled €42.5M in Q4 2026."
)
SOURCE_DOC_BYTES = SOURCE_DOC_TEXT.encode("utf-8")
SOURCE_DOC_SHA = sha256_hex(SOURCE_DOC_BYTES)

QUOTE_STANDARD = "PoolManager settles net currency deltas via EIP-1153 transient storage"
QUOTE_STANDARD_START = SOURCE_DOC_TEXT.index(QUOTE_STANDARD)
QUOTE_STANDARD_END = QUOTE_STANDARD_START + len(QUOTE_STANDARD)
QUOTE_STANDARD_SHA = sha256_hex(QUOTE_STANDARD.encode("utf-8"))

QUOTE_REVENUE = "fee revenue totaled €42.5M in Q4 2026"
QUOTE_REVENUE_START = SOURCE_DOC_TEXT.index(QUOTE_REVENUE)
QUOTE_REVENUE_END = QUOTE_REVENUE_START + len(QUOTE_REVENUE)
QUOTE_REVENUE_SHA = sha256_hex(QUOTE_REVENUE.encode("utf-8"))

PDF_ARTIFACT_SHA = hashlib.sha256(b"%PDF-1.7-uniswap-v4-whitepaper").hexdigest()
PDF_QUOTE_SHA = hashlib.sha256(b"Hook callback cycle creates reentrancy surface").hexdigest()
METRON_ARTIFACT_SHA = hashlib.sha256(b"metron-d380-parquet-snapshot").hexdigest()
METRON_ROW_SHA = hashlib.sha256(b'{"lei":"5493001KJTIIGC8Y1R12","revenue":42500000}').hexdigest()
KB_SNAPSHOT_SHA = hashlib.sha256(b"mev_hooks_2026-snapshot-v1").hexdigest()


def _valid_kg_bundle() -> dict:
    return {
        "schema": "noesis.kg-bundle.v1",
        "kb_id": "mev_hooks_2026",
        "custody_class": "topical_corpus",
        "entities": [
            {
                "entity_id": "ent_pool_mgr",
                "kb_id": "mev_hooks_2026",
                "entity_kind": "software_pkg",
                "canonical_name": "Uniswap v4 PoolManager",
                "wiki_slug": "Uniswap v4 PoolManager",
                "decimal_division": "005",
            },
            {
                "entity_id": "ent_eip1153",
                "kb_id": "mev_hooks_2026",
                "entity_kind": "statute",
                "canonical_name": "EIP-1153 Transient Storage",
                "wiki_slug": "EIP-1153 Transient Storage",
                "decimal_division": "005",
            },
            {
                "entity_id": "ent_reentrancy",
                "kb_id": "mev_hooks_2026",
                "entity_kind": "concept",
                "canonical_name": "Delta Accounting Reentrancy",
                "wiki_slug": "Delta Accounting Reentrancy",
                "decimal_division": "005",
            },
        ],
        "assertions": [
            {
                "assertion_id": "asrt_eip1153",
                "subject_id": "ent_pool_mgr",
                "predicate": "implements_standard",
                "object_entity_id": "ent_eip1153",
                "stance": "SUPPORTS",
                "derivation_kind": "EXTRACTED",
                "origin_cluster_id": "orig_v4_core",
            },
            {
                "assertion_id": "asrt_revenue",
                "subject_id": "ent_pool_mgr",
                "predicate": "quarterly_fee_revenue",
                "literal_num": 42.5,
                "unit_ucum": "MEUR",
                "ci_lower": 41.8,
                "ci_upper": 43.2,
                "stance": "SUPPORTS",
                "derivation_kind": "TABULAR_METRON",
                "origin_cluster_id": "orig_metron_d380",
            },
            {
                "assertion_id": "asrt_reentrancy",
                "subject_id": "ent_pool_mgr",
                "predicate": "known_risk_class",
                "object_entity_id": "ent_reentrancy",
                "stance": "REFUTES",
                "derivation_kind": "LOGOS_INFERRED",
                "logos_receipt_id": "lg_88a1f",
                "origin_cluster_id": "orig_logos_souffle",
            },
        ],
        "evidence_spans": [
            {
                "assertion_id": "asrt_eip1153",
                "span_id": "sp_01",
                "artifact_sha256": SOURCE_DOC_SHA,
                "locator_kind": "utf8_char_range",
                "start_offset": QUOTE_STANDARD_START,
                "end_offset": QUOTE_STANDARD_END,
                "quote_sha256": QUOTE_STANDARD_SHA,
            },
            {
                "assertion_id": "asrt_revenue",
                "span_id": "sp_02",
                "artifact_sha256": SOURCE_DOC_SHA,
                "locator_kind": "utf8_char_range",
                "start_offset": QUOTE_REVENUE_START,
                "end_offset": QUOTE_REVENUE_END,
                "quote_sha256": QUOTE_REVENUE_SHA,
            },
            {
                "assertion_id": "asrt_revenue",
                "span_id": "sp_03",
                "artifact_sha256": METRON_ARTIFACT_SHA,
                "locator_kind": "metron_row_key",
                "row_primary_key": "lei=5493001KJTIIGC8Y1R12;quarter=2026Q4",
                "quote_sha256": METRON_ROW_SHA,
            },
            {
                "assertion_id": "asrt_reentrancy",
                "span_id": "sp_04",
                "artifact_sha256": PDF_ARTIFACT_SHA,
                "locator_kind": "pdf_bbox",
                "start_offset": 12,
                "bbox_json": "[72.0, 140.5, 520.0, 210.25]",
                "quote_sha256": PDF_QUOTE_SHA,
            },
        ],
    }


def _managed_block(body: str, *, section: str = "facts", sha_override: str | None = None) -> str:
    digest = sha_override if sha_override is not None else sha256_hex(body.encode("utf-8"))
    return (
        f'<!-- noesis:managed:start section="{section}" sha256="{digest}" -->\n'
        f"{body}\n"
        f"<!-- noesis:managed:end -->"
    )


def _wiki_page(
    *,
    title: str,
    kb_id: str = "mev_hooks_2026",
    visibility: str = "public_garden",
    public_garden_blocked: bool | None = None,
    aliases: list[str] | None = None,
    extra_fm: dict[str, object] | None = None,
    human_notes: str = "",
    managed_blocks: list[str],
) -> bytes:
    fm_lines = [
        "---",
        "modulo_schema: noesis.wiki-page.v1",
        f"kb_id: {kb_id}",
        f"kb_snapshot_sha256: {KB_SNAPSHOT_SHA}",
    ]
    if visibility:
        fm_lines.append(f"visibility: {visibility}")
    if public_garden_blocked is not None:
        fm_lines.append(f"public_garden_blocked: {'true' if public_garden_blocked else 'false'}")
    if aliases is not None:
        fm_lines.append(f"aliases: {json.dumps(aliases)}")
    for k, v in (extra_fm or {}).items():
        fm_lines.append(f"{k}: {v}")
    fm_lines.append("---")
    parts = ["\n".join(fm_lines), f"# {title}"]
    if human_notes:
        parts.append(human_notes)
    parts.extend(managed_blocks)
    return ("\n\n".join(parts) + "\n").encode("utf-8")


def _valid_wiki_files(
    *,
    custody_class: str = "public_reference",
    visibility: str = "public_garden",
    public_garden_blocked: bool | None = None,
    allow_public_garden_export: bool | None = None,
) -> dict[str, bytes]:
    index_body = "\n".join([
        "## Entities",
        "* [[Uniswap v4 PoolManager]]",
        "* [[EIP-1153 Transient Storage]]",
        "* [[PoolManager.sol|PoolManager Alias]]",
    ])
    index_md = _wiki_page(
        title="KB: MEV Hooks — Index",
        visibility=visibility,
        public_garden_blocked=public_garden_blocked,
        extra_fm={"page_kind": "index"},
        managed_blocks=[_managed_block(index_body, section="index")],
    )

    pool_facts_body = "\n".join([
        "## Verified Relationships & Facts (As of 2026-12-25 UTC)",
        "",
        "* **Implements Standard:** [[EIP-1153 Transient Storage]] (`SUPPORTS` · 3 independent origins · `asrt_7f3a9c2e1d`)",
        "* **Known Risk Class:** [[Uniswap v4 PoolManager]] hook callback cycle (`SUPPORTS` · Receipt `lg_88a1f`)",
        "",
        "```noesis-evidence",
        "claim: PoolManager settles net currency deltas at the end of unlock via EIP-1153 transient storage.",
        "kb_id: mev_hooks_2026",
        "assertion_id: asrt_7f3a9c2e1d",
        "```",
        "",
        "```noesis-evidence",
        "claim: Hook callback cycle derived by Logos Souffle closure.",
        "kb_id: mev_hooks_2026",
        "assertion_id: asrt_reentrancy",
        "logos_receipt_id: lg_88a1f",
        "```",
        "",
        "## Contested Claims & Open Gaps",
        "* **Gas Overhead Benchmark vs. v3 Multi-Hop:** `ABSTAIN` (`reason: single_origin`).",
        "* **Fee Switch Activation Date:** `CONTRADICTED` (`SUPPORTS` vs. `REFUTES` across 2 filings).",
    ])
    pool_md = _wiki_page(
        title="Uniswap v4 PoolManager",
        visibility=visibility,
        public_garden_blocked=public_garden_blocked,
        aliases=["PoolManager.sol", "v4 Singleton PoolManager"],
        human_notes=(
            "## Operator Notes & Theses\n"
            "<!-- Human-owned section: never overwritten by wiki re-compilation -->\n"
            "Check transient-storage lock interactions for [[Basanos]] `pack-eip7702-v4hooks-v1`."
        ),
        managed_blocks=[_managed_block(pool_facts_body, section="facts")],
    )

    eip_facts_body = "\n".join([
        "## Verified Relationships & Facts",
        "",
        "* **Used By:** [[PoolManager.sol]] (`SUPPORTS` · 3 independent origins)",
        "",
        "```noesis-evidence",
        "claim: EIP-1153 transient storage is used by PoolManager.",
        "kb_id: mev_hooks_2026",
        "assertion_id: asrt_7f3a9c2e1d",
        "```",
    ])
    eip_md = _wiki_page(
        title="EIP-1153 Transient Storage",
        visibility=visibility,
        public_garden_blocked=public_garden_blocked,
        managed_blocks=[_managed_block(eip_facts_body, section="facts")],
    )

    manifest: dict[str, object] = {
        "schema": "noesis.wiki-bundle.v1",
        "kb_id": "mev_hooks_2026",
        "kb_snapshot_sha256": KB_SNAPSHOT_SHA,
        "custody_class": custody_class,
        "pages": [
            {"path": "wiki/Index.md", "title": "KB: MEV Hooks — Index", "sha256": sha256_hex(index_md)},
            {
                "path": "wiki/Uniswap v4 PoolManager.md",
                "title": "Uniswap v4 PoolManager",
                "aliases": ["PoolManager.sol", "v4 Singleton PoolManager"],
                "sha256": sha256_hex(pool_md),
            },
            {
                "path": "wiki/EIP-1153 Transient Storage.md",
                "title": "EIP-1153 Transient Storage",
                "sha256": sha256_hex(eip_md),
            },
        ],
    }
    if allow_public_garden_export is not None:
        manifest["allow_public_garden_export"] = allow_public_garden_export

    return {
        "wiki/manifest.json": json.dumps(manifest).encode("utf-8"),
        "wiki/Index.md": index_md,
        "wiki/Uniswap v4 PoolManager.md": pool_md,
        "wiki/EIP-1153 Transient Storage.md": eip_md,
    }


def _run_validator(files: dict[str, bytes | dict], *, validator: str, **params: object):
    encoded = tuple(
        sorted((k, v if isinstance(v, bytes) else json.dumps(v).encode("utf-8")) for k, v in files.items())
    )
    return asyncio.run(
        NoesisBundleValidator().validate(
            ValidationInput("p", "a", "s", encoded),
            Check("kg_wiki_gate", validator, parameters=dict(params)),
        )
    )


# ---------------------------------------------------------------------------
# noesis-kg-bundle: valid cases & sabotage gates
# ---------------------------------------------------------------------------


def test_valid_kg_bundle_passes_with_utf8_pdf_and_metron_locators():
    bundle = _valid_kg_bundle()
    files: dict[str, bytes | dict] = {
        "extract.kg.bundle.json": bundle,
        "captures/v4_spec.txt": SOURCE_DOC_BYTES,
    }
    assert kg_bundle_errors(bundle, files={"captures/v4_spec.txt": SOURCE_DOC_BYTES}) == []

    res = _run_validator(files, validator=NOESIS_KG_BUNDLE)
    assert res.status is CheckStatus.PASS
    assert res.reason == "noesis_kg_bundle_verified"

    # Also passes without raw source bytes when 64-hex digests and locator fields are well-formed
    assert kg_bundle_errors(bundle) == []


def test_kg_bundle_bad_quote_sha256_and_out_of_bounds_utf8_offset_fail_closed():
    # 1. Wrong quote_sha256 against available UTF-8 source text
    bad_quote = copy.deepcopy(_valid_kg_bundle())
    bad_quote["evidence_spans"][0]["quote_sha256"] = "0" * 64
    res_bad_quote = _run_validator(
        {"kg.bundle.json": bad_quote, "captures/v4_spec.txt": SOURCE_DOC_BYTES},
        validator=NOESIS_KG_BUNDLE,
    )
    assert res_bad_quote.status is CheckStatus.FAIL
    assert res_bad_quote.reason == "noesis_kg_bundle_rejected"
    assert "quote_sha256" in res_bad_quote.stderr

    # 2. Out-of-bounds UTF-8 end_offset
    oob = copy.deepcopy(_valid_kg_bundle())
    oob["evidence_spans"][0]["end_offset"] = len(SOURCE_DOC_TEXT) + 10
    res_oob = _run_validator(
        {"kg.bundle.json": oob, "captures/v4_spec.txt": SOURCE_DOC_BYTES},
        validator=NOESIS_KG_BUNDLE,
    )
    assert res_oob.status is CheckStatus.FAIL
    assert "out of bounds" in res_oob.stderr

    # 3. Inverted offsets (start_offset >= end_offset)
    inverted = copy.deepcopy(_valid_kg_bundle())
    inverted["evidence_spans"][0]["start_offset"] = 20
    inverted["evidence_spans"][0]["end_offset"] = 10
    errs = kg_bundle_errors(inverted)
    assert any("start_offset" in e and "end_offset" in e for e in errs)

    # 4. Malformed (non-64-hex) quote_sha256 or artifact_sha256
    short_hash = copy.deepcopy(_valid_kg_bundle())
    short_hash["evidence_spans"][0]["quote_sha256"] = "deadbeef"
    assert any("quote_sha256" in e for e in kg_bundle_errors(short_hash))

    # 5. Tampered artifact_path file fails closed
    tampered_src = copy.deepcopy(_valid_kg_bundle())
    tampered_src["evidence_spans"][0]["artifact_path"] = "captures/v4_spec.txt"
    errs_tampered = kg_bundle_errors(tampered_src, files={"captures/v4_spec.txt": SOURCE_DOC_BYTES + b"!"})
    assert any("does not match artifact_sha256" in e for e in errs_tampered)


def test_kg_bundle_missing_unit_ucum_on_numeric_assertion_fails_closed():
    bundle = copy.deepcopy(_valid_kg_bundle())
    del bundle["assertions"][1]["unit_ucum"]
    res = _run_validator({"kg.bundle.json": bundle}, validator=NOESIS_KG_BUNDLE)
    assert res.status is CheckStatus.FAIL
    assert res.reason == "noesis_kg_bundle_rejected"
    assert "unit_ucum" in res.stderr


def test_kg_bundle_logos_inferred_missing_receipt_fails_closed():
    bundle = copy.deepcopy(_valid_kg_bundle())
    del bundle["assertions"][2]["logos_receipt_id"]
    res = _run_validator({"kg.bundle.json": bundle}, validator=NOESIS_KG_BUNDLE)
    assert res.status is CheckStatus.FAIL
    assert res.reason == "noesis_kg_bundle_rejected"
    assert "logos_receipt_id" in res.stderr

    # Also reject logos_receipt_id attached to non-LOGOS_INFERRED assertion
    extra_receipt = copy.deepcopy(_valid_kg_bundle())
    extra_receipt["assertions"][0]["logos_receipt_id"] = "lg_unexpected"
    assert any("logos_receipt_id" in e for e in kg_bundle_errors(extra_receipt))


def test_kg_bundle_missing_evidence_span_invalid_enums_and_locators_fail_closed():
    # Assertion with 0 spans
    no_span = copy.deepcopy(_valid_kg_bundle())
    no_span["evidence_spans"] = [s for s in no_span["evidence_spans"] if s["assertion_id"] != "asrt_eip1153"]
    assert any("at least 1 kg_evidence_spans" in e for e in kg_bundle_errors(no_span))

    # Invalid stance
    bad_stance = copy.deepcopy(_valid_kg_bundle())
    bad_stance["assertions"][0]["stance"] = "NEUTRAL"
    assert any("stance" in e for e in kg_bundle_errors(bad_stance))

    # Invalid derivation_kind
    bad_deriv = copy.deepcopy(_valid_kg_bundle())
    bad_deriv["assertions"][0]["derivation_kind"] = "LLM_GUESS"
    assert any("derivation_kind" in e for e in kg_bundle_errors(bad_deriv))

    # Malformed pdf_bbox (x1 <= x0)
    bad_bbox = copy.deepcopy(_valid_kg_bundle())
    bad_bbox["evidence_spans"][3]["bbox_json"] = "[100, 100, 50, 200]"
    assert any("x1 > x0" in e for e in kg_bundle_errors(bad_bbox))

    # Missing metron_row_key row_primary_key
    bad_metron = copy.deepcopy(_valid_kg_bundle())
    del bad_metron["evidence_spans"][2]["row_primary_key"]
    assert any("row_primary_key" in e for e in kg_bundle_errors(bad_metron))

    # Missing bundle in workspace fails closed
    res_missing = _run_validator({}, validator=NOESIS_KG_BUNDLE)
    assert res_missing.status is CheckStatus.FAIL
    assert res_missing.reason == "noesis_kg_bundle_missing"


# ---------------------------------------------------------------------------
# noesis-wiki-bundle: valid cases & TM-4 sabotage gates
# ---------------------------------------------------------------------------


def test_valid_wiki_bundles_pass_for_public_reference_engagement_airgap_and_owner_private():
    # 1. public_reference wiki bundle
    pub_files = _valid_wiki_files(custody_class="public_reference", visibility="public_garden")
    assert wiki_bundle_errors(pub_files) == []
    res_pub = _run_validator(pub_files, validator=NOESIS_WIKI_BUNDLE)
    assert res_pub.status is CheckStatus.PASS
    assert res_pub.reason == "noesis_wiki_bundle_verified"

    # 2. engagement_airgap with visibility: private_vault and public_garden_blocked: true
    airgap_files = _valid_wiki_files(
        custody_class="engagement_airgap",
        visibility="private_vault",
        public_garden_blocked=True,
        allow_public_garden_export=False,
    )
    res_airgap = _run_validator(airgap_files, validator=NOESIS_WIKI_BUNDLE)
    assert res_airgap.status is CheckStatus.PASS

    # 3. owner_private with visibility: private_vault (public_garden_blocked omitted -> not false)
    private_files = _valid_wiki_files(
        custody_class="owner_private",
        visibility="private_vault",
        public_garden_blocked=None,
    )
    res_private = _run_validator(private_files, validator=NOESIS_WIKI_BUNDLE)
    assert res_private.status is CheckStatus.PASS

    # 4. Inline JSON wiki bundle payload
    inline_payload = {
        "kb_id": "mev_hooks_2026",
        "kb_snapshot_sha256": KB_SNAPSHOT_SHA,
        "custody_class": "engagement_airgap",
        "files": {k: v.decode("utf-8") for k, v in airgap_files.items() if k.endswith(".md")},
    }
    assert wiki_bundle_errors(inline_payload) == []
    res_inline = _run_validator({"wiki.bundle.json": inline_payload}, validator=NOESIS_WIKI_BUNDLE)
    assert res_inline.status is CheckStatus.PASS


def test_sabotage_injecting_one_uncited_wiki_claim_in_managed_facts_fails_closed():
    # Case A: uncited claim appended after evidence blocks (with recalculated valid managed SHA-256)
    files = _valid_wiki_files()
    sabotaged_body = "\n".join([
        "## Verified Relationships & Facts",
        "",
        "* **Implements Standard:** [[EIP-1153 Transient Storage]] (`SUPPORTS` · `asrt_7f3a9c2e1d`)",
        "",
        "```noesis-evidence",
        "claim: PoolManager implements EIP-1153 transient storage.",
        "kb_id: mev_hooks_2026",
        "assertion_id: asrt_7f3a9c2e1d",
        "```",
        "",
        "* **Injected Uncited Claim:** PoolManager includes an undocumented admin drain switch.",
    ])
    sabotaged_md = _wiki_page(
        title="Uniswap v4 PoolManager",
        visibility="public_garden",
        aliases=["PoolManager.sol", "v4 Singleton PoolManager"],
        managed_blocks=[_managed_block(sabotaged_body, section="facts")],
    )
    files["wiki/Uniswap v4 PoolManager.md"] = sabotaged_md
    manifest = json.loads(files["wiki/manifest.json"])
    manifest["pages"][1]["sha256"] = sha256_hex(sabotaged_md)
    files["wiki/manifest.json"] = json.dumps(manifest).encode("utf-8")

    res = _run_validator(files, validator=NOESIS_WIKI_BUNDLE)
    assert res.status is CheckStatus.FAIL
    assert res.reason == "noesis_wiki_bundle_rejected"
    assert "uncited claim" in res.stderr

    # Case B: uncited claim inserted right BEFORE an existing bound noesis-evidence block
    files_between = _valid_wiki_files()
    between_body = "\n".join([
        "## Verified Relationships & Facts",
        "",
        "* **Implements Standard:** [[EIP-1153 Transient Storage]] (`SUPPORTS` · `asrt_7f3a9c2e1d`)",
        "* **Sneaky Uncited Claim:** Protocol TVL exceeded $999B yesterday.",
        "",
        "```noesis-evidence",
        "claim: PoolManager implements EIP-1153 transient storage.",
        "kb_id: mev_hooks_2026",
        "assertion_id: asrt_7f3a9c2e1d",
        "```",
    ])
    between_md = _wiki_page(
        title="Uniswap v4 PoolManager",
        visibility="public_garden",
        aliases=["PoolManager.sol", "v4 Singleton PoolManager"],
        managed_blocks=[_managed_block(between_body, section="facts")],
    )
    files_between["wiki/Uniswap v4 PoolManager.md"] = between_md
    manifest2 = json.loads(files_between["wiki/manifest.json"])
    manifest2["pages"][1]["sha256"] = sha256_hex(between_md)
    files_between["wiki/manifest.json"] = json.dumps(manifest2).encode("utf-8")

    res_between = _run_validator(files_between, validator=NOESIS_WIKI_BUNDLE)
    assert res_between.status is CheckStatus.FAIL
    assert "uncited claim" in res_between.stderr


@pytest.mark.parametrize("custody", ["engagement_airgap", "owner_private"])
def test_sabotage_restricted_custody_note_missing_private_vault_fails_closed(custody: str):
    files = _valid_wiki_files(
        custody_class=custody,
        visibility="private_vault",
        public_garden_blocked=True,
    )
    # Sabotage just ONE note (EIP-1153) to omit visibility: private_vault
    leaked_md = files["wiki/EIP-1153 Transient Storage.md"].decode("utf-8").replace(
        "visibility: private_vault\n", "visibility: public_garden\n"
    ).encode("utf-8")
    files["wiki/EIP-1153 Transient Storage.md"] = leaked_md
    manifest = json.loads(files["wiki/manifest.json"])
    manifest["pages"][2]["sha256"] = sha256_hex(leaked_md)
    files["wiki/manifest.json"] = json.dumps(manifest).encode("utf-8")

    res = _run_validator(files, validator=NOESIS_WIKI_BUNDLE)
    assert res.status is CheckStatus.FAIL
    assert res.reason == "noesis_wiki_bundle_rejected"
    assert "visibility: private_vault" in res.stderr

    # Also sabotage public_garden_blocked: false on an airgap/private note
    files_unblocked = _valid_wiki_files(
        custody_class=custody,
        visibility="private_vault",
        public_garden_blocked=True,
    )
    unblocked_md = files_unblocked["wiki/EIP-1153 Transient Storage.md"].decode("utf-8").replace(
        "public_garden_blocked: true", "public_garden_blocked: false"
    ).encode("utf-8")
    files_unblocked["wiki/EIP-1153 Transient Storage.md"] = unblocked_md
    manifest_u = json.loads(files_unblocked["wiki/manifest.json"])
    manifest_u["pages"][2]["sha256"] = sha256_hex(unblocked_md)
    files_unblocked["wiki/manifest.json"] = json.dumps(manifest_u).encode("utf-8")

    res_u = _run_validator(files_unblocked, validator=NOESIS_WIKI_BUNDLE)
    assert res_u.status is CheckStatus.FAIL
    assert "public_garden_blocked: false" in res_u.stderr


def test_sabotage_kb_toml_allow_public_garden_export_false_enforces_private_vault():
    files = _valid_wiki_files(custody_class="topical_corpus", visibility="public_garden")
    files["kb.toml"] = (
        'schema = "noesis.kb-manifest-v1"\n'
        'kb_id = "mev_hooks_2026"\n'
        'custody_class = "topical_corpus"\n'
        "[policy]\n"
        "allow_public_garden_export = false\n"
    ).encode("utf-8")
    res = _run_validator(files, validator=NOESIS_WIKI_BUNDLE)
    assert res.status is CheckStatus.FAIL
    assert "visibility: private_vault" in res.stderr


def test_sabotage_tampered_managed_block_sha256_fails_closed():
    files = _valid_wiki_files()
    tampered = files["wiki/EIP-1153 Transient Storage.md"].decode("utf-8").replace(
        "3 independent origins", "99 independent origins"
    ).encode("utf-8")
    files["wiki/EIP-1153 Transient Storage.md"] = tampered
    manifest = json.loads(files["wiki/manifest.json"])
    manifest["pages"][2]["sha256"] = sha256_hex(tampered)
    files["wiki/manifest.json"] = json.dumps(manifest).encode("utf-8")

    res = _run_validator(files, validator=NOESIS_WIKI_BUNDLE)
    assert res.status is CheckStatus.FAIL
    assert res.reason == "noesis_wiki_bundle_rejected"
    assert "body SHA-256 mismatch" in res.stderr


def test_sabotage_dangling_internal_wikilink_in_managed_section_fails_closed():
    files = _valid_wiki_files()
    dangling_body = "\n".join([
        "## Verified Relationships & Facts",
        "",
        "* **Depends On:** [[Nonexistent Ghost Entity]] (`SUPPORTS` · `asrt_7f3a9c2e1d`)",
        "",
        "```noesis-evidence",
        "claim: Depends on Nonexistent Ghost Entity.",
        "kb_id: mev_hooks_2026",
        "assertion_id: asrt_7f3a9c2e1d",
        "```",
    ])
    dangling_md = _wiki_page(
        title="EIP-1153 Transient Storage",
        visibility="public_garden",
        managed_blocks=[_managed_block(dangling_body, section="facts")],
    )
    files["wiki/EIP-1153 Transient Storage.md"] = dangling_md
    manifest = json.loads(files["wiki/manifest.json"])
    manifest["pages"][2]["sha256"] = sha256_hex(dangling_md)
    files["wiki/manifest.json"] = json.dumps(manifest).encode("utf-8")

    res = _run_validator(files, validator=NOESIS_WIKI_BUNDLE)
    assert res.status is CheckStatus.FAIL
    assert res.reason == "noesis_wiki_bundle_rejected"
    assert "dangling internal wikilink [[Nonexistent Ghost Entity]]" in res.stderr


def test_wiki_invalid_parameters_and_missing_pages_fail_cleanly():
    assert _run_validator({}, validator=NOESIS_WIKI_BUNDLE).status is CheckStatus.FAIL
    assert _run_validator(_valid_wiki_files(), validator=NOESIS_WIKI_BUNDLE, require_manifest="yes").status is CheckStatus.ERROR
    assert _run_validator(_valid_wiki_files(), validator=NOESIS_WIKI_BUNDLE, allow_public_garden_export="no").status is CheckStatus.ERROR
    assert _run_validator({}, validator=NOESIS_KG_BUNDLE, kg_bundle=123).status is CheckStatus.ERROR


# ---------------------------------------------------------------------------
# Host registration & Kernel end-to-end quarantine tests
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("validator_name", [NOESIS_KG_BUNDLE, NOESIS_WIKI_BUNDLE])
def test_kg_and_wiki_validators_registered_in_host_and_block_remote_collision(tmp_path: Path, validator_name: str):
    assert validator_name in BUILTIN_VALIDATORS
    cfg = host_config(tmp_path)
    host = build_host(cfg)
    try:
        assert validator_name in host.kernel.validators
        assert isinstance(host.kernel.validators[validator_name], NoesisBundleValidator)
    finally:
        host.close()

    with pytest.raises(HostConfigError):
        parse_host_config({
            "data_dir": str(tmp_path / "data"),
            "clients": [{"id": "modulo", "token_sha256": token_digest(MODULO), "roles": ["submit", "read"]}],
            "validators": [
                {
                    "name": validator_name,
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


def _run_kernel_wiki(tmp_path: Path, files: dict[str, bytes]):
    encoded = {k: base64.b64encode(v).decode() for k, v in files.items()}

    async def go():
        workspaces = LocalWorkspaces(tmp_path / "ws")
        authority = Authority(execution_defaults=frozenset({"local"}))
        validator = NoesisBundleValidator()
        kernel = Kernel(
            SQLiteStore(tmp_path / "runtime.db"),
            workspaces,
            {"local": LocalProcessExecutor(workspaces)},
            authority=authority,
            validators={NOESIS_KG_BUNDLE: validator, NOESIS_WIKI_BUNDLE: validator},
        )
        contract = Contract(
            required_outputs=("wiki/manifest.json", "wiki/Index.md"),
            validators=(Check("wiki_gate", NOESIS_WIKI_BUNDLE, parameters={"wiki_dir": "wiki"}),),
        )
        canonical = CanonicalDirectory(tmp_path / "canonical")
        (canonical.pointer.resolve() / "sentinel.txt").write_text("prior")
        process = kernel.create(
            ProcessSpec(
                "kb-wiki",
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


def test_kernel_quarantines_airgap_visibility_leak_and_commits_valid_wiki(tmp_path: Path):
    leaked = _valid_wiki_files(
        custody_class="engagement_airgap",
        visibility="private_vault",
        public_garden_blocked=True,
    )
    leaked_md = leaked["wiki/Index.md"].decode("utf-8").replace("visibility: private_vault\n", "").encode("utf-8")
    leaked["wiki/Index.md"] = leaked_md
    manifest = json.loads(leaked["wiki/manifest.json"])
    manifest["pages"][0]["sha256"] = sha256_hex(leaked_md)
    leaked["wiki/manifest.json"] = json.dumps(manifest).encode("utf-8")

    res_bad, canon_bad = _run_kernel_wiki(tmp_path / "bad", leaked)
    assert res_bad.outcome.status == OutcomeStatus.COMPLETED
    assert res_bad.state == State.FAILED
    assert res_bad.verification is not None and res_bad.verification.approved is False
    assert not (canon_bad / "wiki" / "Index.md").exists()

    valid = _valid_wiki_files(
        custody_class="engagement_airgap",
        visibility="private_vault",
        public_garden_blocked=True,
    )
    res_ok, canon_ok = _run_kernel_wiki(tmp_path / "ok", valid)
    assert res_ok.state == State.COMPLETED
    assert res_ok.verification is not None and res_ok.verification.approved is True
    assert (canon_ok / "wiki" / "Index.md").read_bytes() == valid["wiki/Index.md"]
