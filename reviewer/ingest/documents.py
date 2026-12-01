"""Load ERD/PRD documents into addressable sections.

Every section gets a stable ID (``ERD-3``, ``PRD-7``). Agents must cite these
IDs, and the evidence validator rejects citations to IDs that don't exist —
the document equivalent of file:line validation for code.

Sections follow the document's headings (Markdown ``#``, Word heading styles).
Any section longer than ``DOC_CHUNK_WORDS`` — including a whole document with
no headings — is split into parts at paragraph, then sentence, breaks (never
mid-sentence unless one sentence alone is too long). PDFs carry no reliable
heading structure, so their text is chunked the same way across pages and each
part is titled by the page(s) it came from.
"""

from __future__ import annotations

import hashlib
import io
import re
from dataclasses import dataclass, field
from pathlib import Path

from ..config import DOC_CHUNK_WORDS, MAX_DOC_BYTES, MAX_DOC_CHARS

_MD_HEADING = re.compile(r"^(#{1,6})\s+(.+?)\s*#*\s*$")
SUPPORTED_SUFFIXES = {".md", ".markdown", ".txt", ".pdf", ".docx"}
_PARAGRAPH_BREAK = re.compile(r"\n\s*\n")
_SENTENCE_END = re.compile(r"(?<=[.!?;:])\s+(?=[\"'(\[*\-•A-Z0-9])")


class DocumentError(ValueError):
    pass


@dataclass
class Section:
    id: str
    title: str
    text: str


@dataclass
class Document:
    role: str  # "erd" | "prd"
    filename: str
    sha256: str
    sections: list[Section] = field(default_factory=list)
    truncated: bool = False

    @property
    def chars(self) -> int:
        return sum(len(s.text) for s in self.sections)

    def section_ids(self) -> set[str]:
        return {s.id for s in self.sections}

    def index(self) -> list[dict[str, str]]:
        return [{"id": s.id, "title": s.title} for s in self.sections]

    def render(self, max_chars: int | None = None) -> str:
        """Prompt rendering: untrusted content fenced in an explicit wrapper.

        ``max_chars`` bounds the output for small context windows; whole sections
        are kept in order and the cut is marked so the agent knows text is missing.
        """
        head = f'<document role="{self.role}" filename="{self.filename}">'
        parts, used, cut = [head], len(head), False
        for s in self.sections:
            chunk = f"[{s.id}] {s.title}\n{s.text}"
            if max_chars is not None and used + len(chunk) > max_chars:
                room = max_chars - used
                if room > 400:
                    parts.append(chunk[:room] + "…")
                omitted = [x.id for x in self.sections[self.sections.index(s) + (1 if room > 400 else 0):]]
                parts.append(f"[context budget reached — sections {', '.join(omitted[:20])}{'…' if len(omitted) > 20 else ''} not shown]")
                cut = True
                break
            parts.append(chunk)
            used += len(chunk) + 2
        if self.truncated and not cut:
            parts.append("[document truncated at size limit]")
        parts.append("</document>")
        return "\n\n".join(parts)

def load_document(role: str, filename: str, data: bytes) -> Document:
    if len(data) > MAX_DOC_BYTES:
        raise DocumentError(f"{filename}: exceeds {MAX_DOC_BYTES} byte limit")
    suffix = Path(filename).suffix.lower() or ".txt"
    if suffix not in SUPPORTED_SUFFIXES:
        raise DocumentError(f"{filename}: unsupported type {suffix} (use .md, .txt, .pdf, .docx)")

    if suffix == ".pdf":
        raw_sections = _pdf_sections(data, DOC_CHUNK_WORDS)  # already sized
    else:
        raw = _docx_sections(data) if suffix == ".docx" else _markdown_sections(data.decode("utf-8", errors="replace"))
        raw_sections = _split_long_sections(raw, DOC_CHUNK_WORDS)

    prefix = role.upper()
    doc = Document(role=role, filename=filename, sha256=hashlib.sha256(data).hexdigest())
    budget = MAX_DOC_CHARS
    for i, (title, text) in enumerate((s for s in raw_sections if s[1].strip() or s[0].strip()), start=1):
        text = text.strip()
        if budget <= 0:
            doc.truncated = True
            break
        if len(text) > budget:
            text = text[:budget]
            doc.truncated = True
        budget -= len(text)
        doc.sections.append(Section(id=f"{prefix}-{i}", title=title.strip() or f"Section {i}", text=text))
    if not any(s.text for s in doc.sections):
        raise DocumentError(f"{filename}: no readable text found")
    return doc


def load_text_document(role: str, text: str, filename: str | None = None) -> Document:
    return load_document(role, filename or f"{role}.md", text.encode("utf-8"))


def _markdown_sections(text: str) -> list[tuple[str, str]]:
    sections: list[tuple[str, str]] = []
    title, buf = "Preamble", []
    for line in text.splitlines():
        m = _MD_HEADING.match(line)
        if m:
            # Keep empty parent headings too so section IDs mirror the outline.
            if "\n".join(buf).strip() or title != "Preamble":
                sections.append((title, "\n".join(buf)))
            title, buf = m.group(2), []
        else:
            buf.append(line)
    if "\n".join(buf).strip() or not sections:
        sections.append((title, "\n".join(buf)))
    return sections


def _pdf_sections(data: bytes, target_words: int) -> list[tuple[str, str]]:
    from pypdf import PdfReader

    try:
        reader = PdfReader(io.BytesIO(data))
    except Exception as exc:
        raise DocumentError(f"could not read PDF: {exc}") from exc
    units: list[tuple[str, tuple[int, int]]] = []
    for page_no, page in enumerate(reader.pages, start=1):
        for text, para in _units(page.extract_text() or "", target_words):
            units.append((text, (page_no, para)))
    out = []
    for text, keys in _pack(units, target_words):
        first, last = keys[0][0], keys[-1][0]
        out.append((f"Page {first}" if first == last else f"Pages {first}–{last}", text))
    return out


def _docx_sections(data: bytes) -> list[tuple[str, str]]:
    import docx
    from docx.table import Table

    try:
        document = docx.Document(io.BytesIO(data))
    except Exception as exc:
        raise DocumentError(f"could not read DOCX: {exc}") from exc
    sections: list[tuple[str, str]] = []
    title, buf = "Preamble", []
    # Document order, so a table stays in the section it appears under.
    for block in document.iter_inner_content():
        if isinstance(block, Table):
            rows = [" | ".join(cell.text.strip() for cell in row.cells) for row in block.rows]
            buf.append("\n".join(rows) + "\n")  # blank line after: the table is its own paragraph
            continue
        style = (block.style.name or "").lower() if block.style is not None else ""
        if style.startswith("heading") or style == "title":
            if "\n".join(buf).strip():
                sections.append((title, "\n".join(buf)))
            title, buf = block.text, []
        else:
            buf.append(block.text)
    if "\n".join(buf).strip() or not sections:
        sections.append((title, "\n".join(buf)))
    return sections


# ── chunking ─────────────────────────────────────────────────────────────────


def _words(text: str) -> int:
    return len(text.split())


def _units(text: str, target: int) -> list[tuple[str, int]]:
    """Break text into pieces of at most ``target`` words: paragraphs, else sentences, else word runs.

    Returns ``(text, paragraph_index)`` so pieces from one paragraph can be re-joined with a space.
    """
    out: list[tuple[str, int]] = []
    for para_no, para in enumerate(p.strip() for p in _PARAGRAPH_BREAK.split(text)):
        if not para:
            continue
        if _words(para) <= target:
            out.append((para, para_no))
            continue
        for sentence in _SENTENCE_END.split(para):
            w = sentence.split()
            if len(w) <= target:
                out.append((sentence, para_no))
            else:  # one enormous "sentence" (tables, lists without punctuation)
                out += [(" ".join(w[i:i + target]), para_no) for i in range(0, len(w), target)]
    return out


def _pack(units: list[tuple[str, object]], target: int) -> list[tuple[str, list]]:
    """Greedily join consecutive units into chunks of about ``target`` words.

    Each unit's key is ``(group, paragraph)`` or a paragraph index; units sharing it are joined
    with a space (same paragraph), others with a blank line. A short tail joins the previous chunk.
    """
    chunks: list[tuple[list[str], list, int]] = []  # (parts, keys, words)
    for text, key in units:
        n = _words(text)
        if not chunks or chunks[-1][2] + n > target:
            chunks.append(([], [], 0))
        parts, keys, words = chunks[-1]
        if parts:
            parts.append(" " if keys[-1] == key else "\n\n")
        parts.append(text)
        keys.append(key)
        chunks[-1] = (parts, keys, words + n)
    if len(chunks) > 1 and chunks[-1][2] < target // 4 and chunks[-2][2] + chunks[-1][2] <= target * 5 // 4:
        tail = chunks.pop()
        chunks[-1] = (chunks[-1][0] + ["\n\n"] + tail[0], chunks[-1][1] + tail[1], chunks[-1][2] + tail[2])
    return [("".join(parts), keys) for parts, keys, _ in chunks]


def _split_long_sections(sections: list[tuple[str, str]], target: int) -> list[tuple[str, str]]:
    """Keep heading sections; split any longer than ``target`` words (with some slack) into titled parts."""
    no_headings = len(sections) == 1 and sections[0][0] == "Preamble"
    out = []
    for title, text in sections:
        if _words(text) <= target * 5 // 4:
            out.append(("Document" if no_headings else title, text))
            continue
        parts = _pack(_units(text, target), target)
        base = "Document" if no_headings else title
        out += [(f"{base} (part {i}/{len(parts)})", chunk) for i, (chunk, _) in enumerate(parts, start=1)]
    return out
