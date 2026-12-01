"""OWASP ASVS as a structured requirement checklist (not RAG).

ASVS is used as a *checklist*: every applicable requirement must be assessed and
any requirement that wasn't is visible. Retrieval would silently skip
requirements whose wording doesn't match a query, so instead code:

1. loads the official OWASP export (JSON or CSV) — ``scripts/fetch_asvs.py``;
2. selects requirements by level (L1/L2/L3);
3. skips chapters that clearly don't apply, using cheap repository signals
   (e.g. no WebRTC code → skip a WebRTC chapter), recording why;
4. hands the rest to the ASVS agent in chapter-sized batches.

The parser is tolerant of the column/key naming differences between ASVS
releases; ``scripts/fetch_asvs.py`` prints counts and samples so the loaded
catalog can be checked by eye.
"""

from __future__ import annotations

import csv
import hashlib
import io
import json
import re
from dataclasses import dataclass, field
from pathlib import Path

from .config import ASVS_FILE
from .ingest.files import is_probably_text, iter_repo_files

_REQ_ID = re.compile(r"^V\d+(?:\.\d+){2}$")


class AsvsError(ValueError):
    pass


@dataclass(frozen=True)
class AsvsRequirement:
    id: str              # e.g. "V6.2.1"
    chapter_id: str      # e.g. "V6"
    chapter: str         # chapter name
    section: str         # section name
    text: str
    level: int           # lowest level at which the requirement applies (1-3)
    cwe: tuple[str, ...] = ()

    @property
    def ref(self) -> str:
        """Citation ID used in reports and doc_refs (distinct from ERD-/PRD- IDs)."""
        return f"ASVS-{self.id}"


@dataclass
class AsvsCatalog:
    version: str
    source_file: str
    sha256: str
    requirements: list[AsvsRequirement]

    def by_ref(self) -> dict[str, AsvsRequirement]:
        return {r.ref: r for r in self.requirements}

    def counts_by_level(self) -> dict[int, int]:
        return {lvl: sum(1 for r in self.requirements if r.level <= lvl) for lvl in (1, 2, 3)}


# ── loading ──────────────────────────────────────────────────────────────────


def load_catalog(path: Path | str | None = None) -> AsvsCatalog | None:
    """Load the catalog; ``None`` if the file is absent (ASVS is then skipped)."""
    p = Path(path) if path else ASVS_FILE
    if not p.exists() and path is None and p.with_suffix(".csv").exists():
        p = p.with_suffix(".csv")  # fetch_asvs.py saves CSV when no JSON export is published
    if not p.exists():
        return None
    data = p.read_bytes()
    sha = hashlib.sha256(data).hexdigest()
    text = data.decode("utf-8-sig", errors="replace")
    if p.suffix.lower() == ".json":
        version, reqs = _parse_json(json.loads(text))
    elif p.suffix.lower() == ".csv":
        version, reqs = "unknown", _parse_csv(text)
    else:
        raise AsvsError(f"{p}: expected .json or .csv")
    version_file = p.with_name("VERSION")
    if version_file.exists() and version_file.read_text().strip():
        version = version_file.read_text().strip()  # recorded by scripts/fetch_asvs.py
    reqs = [r for r in reqs if _REQ_ID.match(r.id) and r.text]
    if not reqs:
        raise AsvsError(f"{p}: no ASVS requirements recognized — is this the OWASP ASVS export?")
    reqs.sort(key=lambda r: tuple(int(x) for x in r.id[1:].split(".")))
    return AsvsCatalog(version=version, source_file=p.name, sha256=sha, requirements=reqs)


def _level_from(obj: dict) -> int | None:
    # 4.x style: {"L1": {"Required": true}, ...}
    for lvl in (1, 2, 3):
        v = obj.get(f"L{lvl}")
        if isinstance(v, dict) and v.get("Required"):
            return lvl
        if isinstance(v, bool) and v:
            return lvl
        if isinstance(v, str) and v.strip().lower() in {"✓", "x", "yes", "true", "1", "required"}:
            return lvl
    # 5.x style: a single level field
    for key in ("L", "Level", "level", "req_level"):
        v = obj.get(key)
        if v is not None and str(v).strip().lstrip("L").isdigit():
            return int(str(v).strip().lstrip("L"))
    return None


def _cwe_from(obj: dict) -> tuple[str, ...]:
    raw = obj.get("CWE") or obj.get("cwe") or []
    if isinstance(raw, (int, str)):
        raw = [raw]
    out = []
    for c in raw:
        s = str(c).strip()
        if s and s != "0":
            out.append(s if s.upper().startswith("CWE") else f"CWE-{s}")
    return tuple(out)


def _parse_json(doc: dict) -> tuple[str, list[AsvsRequirement]]:
    version = str(doc.get("Version") or doc.get("version") or "unknown")
    reqs: list[AsvsRequirement] = []
    for chapter in doc.get("Requirements") or doc.get("requirements") or []:
        ch_id = str(chapter.get("Shortcode") or chapter.get("shortcode") or "")
        ch_name = str(chapter.get("Name") or chapter.get("ShortName") or "")
        for section in chapter.get("Items") or chapter.get("items") or []:
            sec_name = str(section.get("Name") or "")
            for item in section.get("Items") or section.get("items") or []:
                rid = str(item.get("Shortcode") or item.get("shortcode") or "").strip()
                level = _level_from(item)
                if level is None:
                    continue  # deprecated / no level
                reqs.append(AsvsRequirement(
                    id=rid, chapter_id=ch_id or rid.split(".")[0], chapter=ch_name, section=sec_name,
                    text=_clean(item.get("Description") or item.get("description") or ""), level=level, cwe=_cwe_from(item),
                ))
    return version, reqs


def _parse_csv(text: str) -> list[AsvsRequirement]:
    reader = csv.DictReader(io.StringIO(text))
    reqs = []
    for row in reader:
        row = {(k or "").strip(): (v or "").strip() for k, v in row.items()}
        rid = row.get("req_id") or row.get("Item") or row.get("Shortcode") or row.get("id") or ""
        rid = rid if rid.startswith("V") else (f"V{rid}" if rid else "")
        level = _level_from(row)
        if level is None:
            continue
        reqs.append(AsvsRequirement(
            id=rid, chapter_id=row.get("chapter_id") or rid.split(".")[0],
            chapter=row.get("chapter_name") or row.get("Area") or "", section=row.get("section_name") or "",
            text=_clean(row.get("req_description") or row.get("Description") or ""), level=level, cwe=_cwe_from(row),
        ))
    return reqs


def _clean(text: str) -> str:
    return re.sub(r"\s+", " ", str(text)).strip()


# ── applicability ────────────────────────────────────────────────────────────

# Chapter-name keyword → repository signal that must be present for the chapter
# to apply. Deliberately conservative: chapters with no gate always apply, and a
# chapter is skipped only when its technology clearly does not appear in code.
_CHAPTER_GATES: list[tuple[str, str]] = [
    ("webrtc", "webrtc"),
    ("oauth", "oauth"),
    ("oidc", "oauth"),
    ("self-contained token", "jwt"),
    ("graphql", "graphql"),
    ("websocket", "websocket"),
    ("file", "file_handling"),
    ("web frontend", "frontend"),
]
_SIGNAL_PATTERNS = {
    "webrtc": re.compile(r"\b(?:RTCPeerConnection|webrtc|getUserMedia|aiortc|pion/webrtc)\b", re.I),
    "oauth": re.compile(r"\b(?:oauth|openid|oidc|authlib|passport-oauth|next-auth|authorization_code)\b", re.I),
    "jwt": re.compile(r"\b(?:jwt|jsonwebtoken|jose|pyjwt|id_token|access_token)\b", re.I),
    "graphql": re.compile(r"\bgraphql\b", re.I),
    "websocket": re.compile(r"\b(?:websocket|socket\.io|ws://|wss://)\b", re.I),
    "file_handling": re.compile(r"\b(?:upload|multipart|send_file|sendFile|FileResponse|open\(|readFile|writeFile|S3|blob)\b", re.I),
    "frontend": re.compile(r"(?:<html|<script|render_template|React|Vue|Angular|innerHTML|document\.)", re.I),
}
_FRONTEND_EXT = {".html", ".htm", ".jsx", ".tsx", ".vue", ".svelte", ".jinja", ".j2", ".hbs", ".ejs"}


def repo_signals(root: Path, max_files: int = 4000) -> set[str]:
    found: set[str] = set()
    for n, (rel, abs_path) in enumerate(iter_repo_files(root)):
        if n >= max_files or len(found) == len(_SIGNAL_PATTERNS):
            break
        if abs_path.suffix.lower() in _FRONTEND_EXT:
            found.add("frontend")
        if not is_probably_text(abs_path):
            continue
        try:
            text = abs_path.read_text(encoding="utf-8", errors="replace")[:200_000]
        except OSError:
            continue
        for name, pattern in _SIGNAL_PATTERNS.items():
            if name not in found and pattern.search(text):
                found.add(name)
    return found


@dataclass
class AsvsSelection:
    level: int
    selected: list[AsvsRequirement] = field(default_factory=list)
    skipped_chapters: dict[str, str] = field(default_factory=dict)  # "V17 WebRTC" -> reason


def select_requirements(catalog: AsvsCatalog, level: int, signals: set[str]) -> AsvsSelection:
    sel = AsvsSelection(level=level)
    for r in catalog.requirements:
        if r.level > level:
            continue
        name = r.chapter.lower()
        gate = next((sig for kw, sig in _CHAPTER_GATES if kw in name), None)
        if gate and gate not in signals:
            sel.skipped_chapters.setdefault(f"{r.chapter_id} {r.chapter}", f"no {gate.replace('_', ' ')} usage found in the code")
            continue
        sel.selected.append(r)
    return sel


def batches(reqs: list[AsvsRequirement], max_per_batch: int) -> list[list[AsvsRequirement]]:
    """Chapter-aligned batches, with small chapters packed together.

    Each batch costs the same few model calls whatever its size, so a 1-requirement
    chapter on its own is mostly overhead. Chapters with at least half a batch get
    their own batch(es), split evenly; smaller chapters share one, up to the limit.
    """
    max_per_batch = max(1, max_per_batch)
    chapters: dict[str, list[AsvsRequirement]] = {}
    for r in reqs:
        chapters.setdefault(r.chapter_id, []).append(r)
    out: list[list[AsvsRequirement]] = []
    small: list[AsvsRequirement] = []
    for chapter in chapters.values():
        if len(chapter) * 2 >= max_per_batch:
            n = -(-len(chapter) // max_per_batch)  # ceil: number of batches
            size = -(-len(chapter) // n)          # split evenly (13 → 7 + 6, not 10 + 3)
            out += [chapter[i:i + size] for i in range(0, len(chapter), size)]
            continue
        if small and len(small) + len(chapter) > max_per_batch:
            out.append(small)
            small = []
        small = small + chapter
    if small:
        out.append(small)
    order = {r.id: n for n, r in enumerate(reqs)}
    return sorted(out, key=lambda b: order[b[0].id])


# Chapter keyword → hotspot labels used to pick evidence excerpts and finding categories.
CHAPTER_HINTS: list[tuple[str, set[str], str]] = [
    ("authentication", {"authentication"}, "authentication"),
    ("session", {"authentication", "secrets_config"}, "authentication"),
    ("authorization", {"authorization"}, "authorization"),
    ("access control", {"authorization"}, "authorization"),
    ("token", {"authentication", "crypto"}, "authentication"),
    ("oauth", {"authentication"}, "authentication"),
    ("crypt", {"crypto", "secrets_config"}, "cryptography"),
    ("encoding", {"sql", "command_exec"}, "injection"),
    ("sanitiz", {"sql", "command_exec"}, "injection"),
    ("validation", {"sql", "command_exec", "deserialization"}, "input_validation"),
    ("injection", {"sql", "command_exec"}, "injection"),
    ("file", {"file_io"}, "path_traversal"),
    ("communication", {"outbound_http"}, "configuration"),
    ("configuration", {"secrets_config"}, "configuration"),
    ("data protection", {"secrets_config"}, "data_exposure"),
    ("logging", {"secrets_config"}, "logging_monitoring"),
    ("error", {"secrets_config"}, "logging_monitoring"),
    ("api", {"authorization", "authentication"}, "authorization"),
    ("frontend", set(), "xss"),
]


def chapter_hints(chapter: str) -> tuple[set[str] | None, str]:
    name = chapter.lower()
    labels: set[str] = set()
    category = "other"
    for kw, lbls, cat in CHAPTER_HINTS:
        if kw in name:
            labels |= lbls
            if category == "other":
                category = cat
    return (labels or None), category
