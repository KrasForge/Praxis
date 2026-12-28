"""The PDFs of an application: compiled without a network, and read back the way an applicant tracking system does.

``compile_documents`` runs Typst on a template of this package. The name and the contact data come from the vault at this
moment. They are in no bundle and pass through no model.

``inspect_pdf`` trusts none of that. It takes the finished PDF and says what is wrong with it: too many pages, a last
page with a stray line, text beyond the edge, images, broken links, and above all text that is not, letter for letter,
the text that was verified.
"""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from importlib import resources
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import tempfile
from typing import Any
from urllib.parse import urlsplit

from praxis.career.bundle import COVER_TEMPLATES, CV_TEMPLATES, cover_document, cv_document, printed

PAGE_BUDGET = "PDF_PAGE_BUDGET_EXCEEDED"
TEXT_MISMATCH = "PDF_TEXT_MISMATCH"
LAYOUT = "PDF_LAYOUT_DEFECT"
LINK = "PDF_BROKEN_LINK"
NOT_ARCHIVAL = "PDF_NOT_A2B"
UNREADABLE = "PDF_UNREADABLE"
EPOCH = "1767225600"  # 2026-01-01: the same bundle gives the same bytes on any day
SECONDS = 30
MAX_PDF = 10 * 1024 * 1024
LEAST_LINES = 4  # on the last page of several: three or fewer are an overflow, not a page
MAX_HEADER = 400


class DocumentError(ValueError):
    def __init__(self, code: str, detail: str = "") -> None:
        self.code = code
        super().__init__(f"{code}: {detail}" if detail else code)


class ToolMissing(DocumentError):
    pass


def check_identity(value: Any) -> dict[str, Any]:
    if not isinstance(value, dict) or set(value) - {"name", "contact", "links"} or not value.get("name"):
        raise DocumentError("invalid_identity", "expected name, contact and links")
    contact, links = value.get("contact", []), value.get("links", [])
    texts = [value["name"], *(contact if isinstance(contact, list) else [None])]
    if not isinstance(links, list) or not all(isinstance(entry, dict) and set(entry) == {"label", "url"} for entry in links):
        raise DocumentError("invalid_identity", "links have label and url")
    texts += [part for entry in links for part in entry.values()]
    if len(texts) > 20 or any(not isinstance(t, str) or not t.strip() or len(t) > 200 or not t.isprintable() for t in texts):
        raise DocumentError("invalid_identity", "expected short, printable texts")
    if any(not _good_link(entry["url"]) for entry in links):
        raise DocumentError("invalid_identity", "links are https addresses")
    return {"name": value["name"], "contact": contact, "links": links}


def _good_link(url: str) -> bool:
    try:
        parts = urlsplit(url)
        return parts.scheme == "https" and bool(parts.hostname) and "." in str(parts.hostname) and " " not in url
    except ValueError:
        return False


def _tool(name: str) -> str:
    found = shutil.which(name)
    if found is None:
        raise ToolMissing("tool_missing", name)
    return found


def _run(argv: Sequence[str], cwd: Path) -> str:
    """No environment but the clock, no shell, and an end after ``SECONDS``."""
    try:
        done = subprocess.run(argv, cwd=cwd, capture_output=True, timeout=SECONDS, stdin=subprocess.DEVNULL, check=False,
                              env={"PATH": os.defpath, "HOME": str(cwd), "LC_ALL": "C.UTF-8", "SOURCE_DATE_EPOCH": EPOCH})
    except subprocess.TimeoutExpired:
        raise DocumentError(UNREADABLE, f"{Path(argv[0]).name} did not finish") from None
    if done.returncode != 0:
        raise DocumentError(UNREADABLE, f"{Path(argv[0]).name}: {done.stderr.decode(errors='replace')[:500]}")
    return done.stdout.decode("utf-8", errors="replace")


def _compile(template: str, document: Mapping[str, Any], identity: Mapping[str, Any]) -> bytes:
    typst = _tool("typst")
    with tempfile.TemporaryDirectory(prefix="career-") as name:
        root = Path(name)
        ours = resources.files("praxis.career").joinpath("templates")
        (root / "main.typ").write_text(ours.joinpath(template).read_text(encoding="utf-8"), encoding="utf-8")
        (root / "quaesitor.typ").write_text(ours.joinpath("quaesitor.typ").read_text(encoding="utf-8"), encoding="utf-8")
        (root / "fonts").mkdir()
        for font in ours.joinpath("fonts").iterdir():
            if font.name.endswith(".ttf"):
                (root / "fonts" / font.name).write_bytes(font.read_bytes())
        data = json.dumps({"document": document, "identity": identity}, ensure_ascii=False)
        (root / "data.json").write_text(data, encoding="utf-8")
        # Only the fonts within Typst and ours, so that the result does not depend on the machine.
        _run([typst, "compile", "--root", str(root), "--ignore-system-fonts", "--font-path", str(root / "fonts"), "--pdf-standard", "a-2b", "main.typ",
              "out.pdf"], root)
        return (root / "out.pdf").read_bytes()


def compile_documents(bundle: Mapping[str, Any], identity: Any) -> dict[str, bytes]:
    """``cv.pdf`` and ``cover_letter.pdf`` of a bundle that ``check_bundle`` has accepted."""
    me = check_identity(identity)
    profile = bundle["template_profile"]
    return {
        "cv.pdf": _compile(CV_TEMPLATES[profile["typst_cv_template"]], cv_document(bundle), me),
        "cover_letter.pdf": _compile(COVER_TEMPLATES[profile["typst_cover_template"]], cover_document(bundle), me),
    }


def page_count(raw: bytes) -> int:
    with tempfile.TemporaryDirectory(prefix="career-") as name:
        (Path(name) / "in.pdf").write_bytes(raw)
        said = _run([_tool("pdfinfo"), "in.pdf"], Path(name))
    return int(found[1]) if (found := re.search(r"^Pages:\s+(\d+)", said, re.M)) else 0


def _squeeze(text: str) -> str:
    """Line breaks are the layout's; bullets are the template's. Everything else has to be exactly as verified."""
    return re.sub(r"[\s•]+", "", text)


def _overflow(pdf: str, root: Path) -> bool:
    page = (0.0, 0.0)
    for line in _run([_tool("pdftotext"), "-bbox", pdf, "-"], root).splitlines():
        if found := re.search(r'<page width="([\d.]+)" height="([\d.]+)"', line):
            page = (float(found[1]), float(found[2]))
        elif box := re.search(r'<word xMin="(-?[\d.]+)" yMin="(-?[\d.]+)" xMax="(-?[\d.]+)" yMax="(-?[\d.]+)"', line):
            left, top, right, bottom = (float(v) for v in box.groups())
            if left < 0 or top < 0 or right > page[0] or bottom > page[1]:
                return True
    return False


def inspect_pdf(raw: bytes, document: Mapping[str, Any], *, max_pages: int) -> list[DocumentError]:
    """Everything that is wrong with a finished PDF. ``document`` is what ``cv_document`` or ``cover_document`` gave."""
    if not raw.startswith(b"%PDF-") or len(raw) > MAX_PDF:
        return [DocumentError(UNREADABLE, "no PDF, or a very large one")]
    found: list[DocumentError] = []
    with tempfile.TemporaryDirectory(prefix="career-") as name:
        root = Path(name)
        (root / "in.pdf").write_bytes(raw)
        try:
            text = _run([_tool("pdftotext"), "-raw", "-enc", "UTF-8", "in.pdf", "-"], root)
            images = _run([_tool("pdfimages"), "-list", "in.pdf"], root).splitlines()[2:]
            urls = _run([_tool("pdfinfo"), "-url", "in.pdf"], root).splitlines()[1:]
            overflow = _overflow("in.pdf", root)
        except ToolMissing:
            raise
        except DocumentError as error:
            return [error]
    pages = text.split("\f")[:-1]
    if len(pages) > max_pages:
        found.append(DocumentError(PAGE_BUDGET, f"{len(pages)} pages, {max_pages} allowed"))
    if len(pages) > 1 and len([line for line in pages[-1].splitlines() if line.strip()]) < LEAST_LINES:
        found.append(DocumentError(PAGE_BUDGET, "the last page has only a few lines"))
    if b"pdfaid:part" not in raw:
        found.append(DocumentError(NOT_ARCHIVAL, "no PDF/A marker"))
    if overflow:
        found.append(DocumentError(LAYOUT, "text beyond the edge of the page"))
    if images:
        found.append(DocumentError(LAYOUT, "a picture: what it shows was not verified"))
    if any(not _good_link(line.split()[-1]) for line in urls if line.strip()):
        found.append(DocumentError(LINK, "a link is no https address"))

    if "\ufffd" in text or re.search(r"[\ue000-\uf8ff\ufb00-\ufb06\x00-\x08]", text):
        found.append(DocumentError(TEXT_MISMATCH, "letters that a machine cannot read"))
    # Only the header (the name and the contact data, which this check does not know) may differ, and it is short.
    whole, expected = _squeeze(text), _squeeze("".join(printed(document)))
    before, middle, after = whole.partition(expected)
    if not middle:
        found.append(DocumentError(TEXT_MISMATCH, "the text is not the text of the bundle"))
    elif len(before) > MAX_HEADER or (after and not before.startswith(after)):
        # After a letter comes the name again, with which its header began. After a CV comes nothing.
        found.append(DocumentError(TEXT_MISMATCH, "there is more text than in the bundle"))
    return found
