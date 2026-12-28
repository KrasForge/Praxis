"""``aristoteles.career.bundle-v1``: its shape, its digest, and what of it is printed.

The shape is closed: an unknown field is an error, because nobody would have checked it.
"""

from __future__ import annotations

from collections.abc import Iterator, Mapping
import re
from typing import Any
from urllib.parse import urlsplit

from praxis._shared import canonical_bytes, sha256_hex

BUNDLE_SCHEMA = "aristoteles.career.bundle-v1"
DOSSIER_KB = "kb_career_dossier"
CV_TEMPLATES = {f"templates/{name}": name for name in ("cv_quaesitor_v1.typ", "cv_systems_formal_v2.typ")}
COVER_TEMPLATES = {f"templates/{name}": name for name in ("cover_quaesitor_v1.typ", "cover_concise_engineering_v1.typ")}

_HEX = re.compile(r"[0-9a-f]{64}")
_ID = re.compile(r"[A-Za-z0-9][A-Za-z0-9._:-]{0,127}")
_LOCALE = re.compile(r"(en|de)(-[A-Z]{2})?")
_CONTROL = re.compile(r"[\x00-\x1f\x7f\u200b-\u200f\u202a-\u202e\u2060-\u2069\ufeff]")
_HEADINGS = {
    "en": {"summary": "Summary", "experience": "Experience", "projects": "Projects", "publications": "Publications",
           "education": "Education", "skills": "Skills", "languages": "Languages", "open_source": "Open Source"},
    "de": {"summary": "Profil", "experience": "Berufserfahrung", "projects": "Projekte", "publications": "Publikationen",
           "education": "Ausbildung", "skills": "Kenntnisse", "languages": "Sprachen", "open_source": "Open Source"},
}
_PRESENT = {"en": "Present", "de": "heute"}
CLOSING = {"en": "Kind regards,", "de": "Mit freundlichen Grüßen"}
_MONTHS = {
    "en": ("Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"),
    "de": ("Jan.", "Feb.", "März", "Apr.", "Mai", "Juni", "Juli", "Aug.", "Sep.", "Okt.", "Nov.", "Dez."),
}

# What has no place in text that a model wrote and a stranger reads. Contact data comes from the vault, at compile time.
_FORBIDDEN = (
    ("custody_marker", re.compile(r"TLP:\s?RED|engagement[_ -]?airgap|pdk[_ -]?nda|personal[_ -]?vault", re.I)),
    ("private_key", re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY")),
    ("credential", re.compile(r"\b(?:sk-[A-Za-z0-9_-]{16,}|gh[pousr]_[A-Za-z0-9]{20,}|github_pat_\w{20,}|AKIA[0-9A-Z]{16}"
                              r"|xox[abprs]-[A-Za-z0-9-]{10,}|eyJ[\w-]{10,}\.[\w-]{10,}\.[\w-]{5,})")),
    ("credential", re.compile(r"\b(?:password|passwort|passwd|secret|token|api[_ -]?key)\s*[:=]\s*\S{6,}", re.I)),
    ("iban", re.compile(r"\b[A-Z]{2}\d{2}(?: ?[A-Z0-9]{4}){3,7}(?: ?[A-Z0-9]{1,3})?\b")),
    ("email", re.compile(r"[\w.+-]+@[\w-]+\.[\w.-]+")),
    ("phone", re.compile(r"(?<![\w.])(?:\+|00)\d{1,3}[ ()/.-]*\d(?:[ ()/.-]*\d){6,13}(?!\w)")),
    ("street", re.compile(r"\b[A-ZÄÖÜ][\wäöüß-]*(?:straße|strasse|str\.|weg|allee|platz|gasse)\s+\d{1,4}\s?[a-z]?\b")),
)


class BundleError(ValueError):
    pass


def bundle_sha256(bundle: Mapping[str, Any]) -> str:
    """The digest Noesis signs: SHA-256 of the canonical JSON, not of the file."""
    return sha256_hex(canonical_bytes(bundle))


def _table(value: Any, where: str, required: set[str], optional: frozenset[str] = frozenset()) -> Mapping[str, Any]:
    if not isinstance(value, dict):
        raise BundleError(f"{where}: expected an object")
    if missing := sorted(required - set(value)):
        raise BundleError(f"{where}: {missing[0]} is missing")
    if unknown := sorted(set(value) - required - optional):
        raise BundleError(f"{where}: unknown field {unknown[0]}")
    return value


def _text(value: Any, where: str, most: int, pattern: re.Pattern[str] | None = None) -> str:
    if not isinstance(value, str) or not value.strip() or len(value) > most or _CONTROL.search(value):
        raise BundleError(f"{where}: expected 1 to {most} characters without control characters")
    if pattern is not None and not pattern.fullmatch(value):
        raise BundleError(f"{where}: invalid value")
    return value


def _list(value: Any, where: str, most: int, least: int = 0) -> list[Any]:
    if not isinstance(value, list) or not least <= len(value) <= most:
        raise BundleError(f"{where}: expected {least} to {most} entries")
    return value


def _claim(value: Any, where: str) -> None:
    claim = _table(value, where, {"claim_id", "text", "evidence_spans"})
    _text(claim["claim_id"], f"{where}.claim_id", 128, _ID)
    _text(claim["text"], f"{where}.text", 1200)
    for n, entry in enumerate(_list(claim["evidence_spans"], f"{where}.evidence_spans", 16, 1)):
        at = f"{where}.evidence_spans[{n}]"
        span = _table(entry, at, {"kb_id", "doc_sha256", "byte_start", "byte_end"})
        _text(span["doc_sha256"], f"{at}.doc_sha256", 64, _HEX)
        start, end = span["byte_start"], span["byte_end"]
        if span["kb_id"] != DOSSIER_KB or type(start) is not int or type(end) is not int or not 0 <= start < end:
            raise BundleError(f"{at}: expected bytes of a document in {DOSSIER_KB}")


def check_bundle(value: Any) -> Mapping[str, Any]:
    bundle = _table(value, "bundle", {
        "schema", "bundle_id", "custody_class", "tlp", "vacancy", "template_profile", "tailored_cv_sections",
        "cover_letter", "screening_answers"})
    if (bundle["schema"], bundle["custody_class"], bundle["tlp"]) != (BUNDLE_SCHEMA, "owner_private", "TLP:AMBER"):
        raise BundleError(f"bundle: expected an owner_private, TLP:AMBER {BUNDLE_SCHEMA}")
    _text(bundle["bundle_id"], "bundle_id", 128, _ID)

    vacancy = _table(bundle["vacancy"], "vacancy", {
        "metron_dataset", "vacancy_id", "role_title", "apply_url", "apply_url_sha256"}, frozenset({"employer", "employer_d000_id"}))
    for key in ("metron_dataset", "vacancy_id", "role_title", *(k for k in ("employer", "employer_d000_id") if vacancy.get(k))):
        _text(vacancy[key], f"vacancy.{key}", 300)
    url = _text(vacancy["apply_url"], "vacancy.apply_url", 2000)
    parts = urlsplit(url)
    if parts.scheme != "https" or not parts.hostname or parts.username is not None:
        raise BundleError("vacancy.apply_url: expected an https address")
    if vacancy["apply_url_sha256"] != sha256_hex(url.encode()):
        raise BundleError("vacancy.apply_url_sha256: not the digest of apply_url")

    profile = _table(bundle["template_profile"], "template_profile", {
        "typst_cv_template", "typst_cover_template", "locale", "max_cv_pages"})
    if profile["typst_cv_template"] not in CV_TEMPLATES or profile["typst_cover_template"] not in COVER_TEMPLATES:
        raise BundleError("template_profile: unknown template")
    _text(profile["locale"], "template_profile.locale", 5, _LOCALE)
    if type(profile["max_cv_pages"]) is not int or profile["max_cv_pages"] not in (1, 2):
        raise BundleError("template_profile.max_cv_pages: 1 or 2")

    for n, entry in enumerate(_list(bundle["tailored_cv_sections"], "tailored_cv_sections", 40, 1)):
        at = f"tailored_cv_sections[{n}]"
        section = _table(entry, at, {"section", "bullets"}, frozenset({
            "entry_note_id", "organization", "title", "date_range"}))
        if section["section"] not in _HEADINGS["en"]:
            raise BundleError(f"{at}.section: one of {', '.join(_HEADINGS['en'])}")
        for key in ("entry_note_id", "organization", "title"):
            if key in section:
                _text(section[key], f"{at}.{key}", 300)
        if "date_range" in section:
            dates = _table(section["date_range"], f"{at}.date_range", {"start"}, frozenset({"end"}))
            for key, value in dates.items():
                if not (key == "end" and value == "Present"):
                    _text(value, f"{at}.date_range.{key}", 7, re.compile(r"\d{4}(-(0[1-9]|1[0-2]))?"))
        for m, bullet in enumerate(_list(section["bullets"], f"{at}.bullets", 12, 1)):
            _claim(bullet, f"{at}.bullets[{m}]")

    letter = _table(bundle["cover_letter"], "cover_letter", {"salutation", "paragraphs"})
    if re.search(r"\d", _text(letter["salutation"], "cover_letter.salutation", 120)):
        raise BundleError("cover_letter.salutation: a greeting has no numbers")  # it has no evidence either
    for n, paragraph in enumerate(_list(letter["paragraphs"], "cover_letter.paragraphs", 8, 1)):
        _claim(paragraph, f"cover_letter.paragraphs[{n}]")

    for n, entry in enumerate(_list(bundle["screening_answers"], "screening_answers", 60)):
        at = f"screening_answers[{n}]"
        answer = _table(entry, at, {"field_key", "question_label", "answer_value", "source", "evidence_doc_sha256"})
        _text(answer["field_key"], f"{at}.field_key", 128, _ID)
        _text(answer["question_label"], f"{at}.question_label", 1000)
        _text(answer["answer_value"], f"{at}.answer_value", 4000)
        _text(answer["evidence_doc_sha256"], f"{at}.evidence_doc_sha256", 64, _HEX)
        if answer["source"] != DOSSIER_KB:
            raise BundleError(f"{at}.source: expected {DOSSIER_KB}")
    ids = claim_ids(bundle)
    if len(set(ids)) != len(ids):
        raise BundleError("claim_id: used twice")
    return bundle


def claims(bundle: Mapping[str, Any]) -> Iterator[Mapping[str, Any]]:
    for section in bundle["tailored_cv_sections"]:
        yield from section["bullets"]
    yield from bundle["cover_letter"]["paragraphs"]


def claim_ids(bundle: Mapping[str, Any]) -> list[str]:
    return [str(claim["claim_id"]) for claim in claims(bundle)]


def leaks(value: Any, where: str = "bundle") -> list[str]:
    """Where text holds a secret, a custody marker or contact data. The finding names the place, not the text."""
    if isinstance(value, str):
        return [f"{where}: {kind}" for kind, pattern in _FORBIDDEN if pattern.search(value)]
    if isinstance(value, Mapping):
        return [found for key, entry in value.items() for found in leaks(entry, f"{where}.{key}")]
    if isinstance(value, list):
        return [found for n, entry in enumerate(value) for found in leaks(entry, f"{where}[{n}]")]
    return []


def _date(value: str, lang: str) -> str:
    if value == "Present":
        return _PRESENT[lang]
    year, _, month = value.partition("-")
    return f"{_MONTHS[lang][int(month) - 1]} {year}" if month else year


def cv_document(bundle: Mapping[str, Any]) -> dict[str, Any]:
    """What the CV template prints below its header. Sections of one kind share a heading, in the order given."""
    lang = str(bundle["template_profile"]["locale"])[:2]
    blocks: dict[str, list[dict[str, Any]]] = {}
    for section in bundle["tailored_cv_sections"]:
        dates = section.get("date_range") or {}
        blocks.setdefault(section["section"], []).append({
            "title": section.get("title", ""), "organization": section.get("organization", ""),
            "dates": " – ".join(_date(dates[key], lang) for key in ("start", "end") if key in dates),
            "bullets": [bullet["text"] for bullet in section["bullets"]]})
    return {"lang": lang, "blocks": [{"kind": kind, "heading": _HEADINGS[lang][kind], "entries": entries} for kind, entries in blocks.items()]}


def cover_document(bundle: Mapping[str, Any]) -> dict[str, Any]:
    lang = str(bundle["template_profile"]["locale"])[:2]
    letter = bundle["cover_letter"]
    return {"lang": lang, "salutation": letter["salutation"], "paragraphs": [p["text"] for p in letter["paragraphs"]],
            "closing": CLOSING[lang]}


def printed(document: Mapping[str, Any]) -> list[str]:
    """Every string of a document in the order in which a machine reads the PDF."""
    if "blocks" not in document:
        return [document["salutation"], *document["paragraphs"], document["closing"]]
    found: list[str] = []
    for block in document["blocks"]:
        found.append(block["heading"])
        for entry in block["entries"]:
            found += [part for part in (entry["title"], entry["organization"], entry["dates"]) if part]
            found += entry["bullets"]
    return found
