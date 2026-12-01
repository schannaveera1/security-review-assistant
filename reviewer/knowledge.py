"""Expert-knowledge base for hypothesis generation: OWASP Cheat Sheets + ASVS.

This is the RAG part, used where retrieval fits: *focusing* a model on the
guidance relevant to one piece of code. (Coverage — "was every requirement
checked?" — stays with the ASVS checklist agent.)

Retrieval is topic-driven, not raw-code similarity: code tags each
attack-surface unit with topics (``sql``, ``object_access``, ``admin_function``…)
and each topic maps to plain-English search terms. Matching English queries
against English guidance with BM25 is reliable without an embedding model.

Every chunk has a stable citation ID (``CS:SQL_Injection_Prevention#...`` or
``ASVS-V6.2.1``); the guardrail rejects citations to IDs that don't exist.
"""

from __future__ import annotations

import math
import re
from collections import Counter
from collections.abc import Callable, Iterable
from dataclasses import dataclass, field
from pathlib import Path

from .asvs import AsvsCatalog
from .config import CHEATSHEETS_DIR

_TOKEN = re.compile(r"[a-z][a-z0-9]+")
_STOP = {
    "the", "and", "for", "that", "this", "with", "are", "from", "use", "used", "using", "can", "not", "should", "verify",
    "be", "is", "it", "of", "to", "in", "or", "an", "as", "on", "by", "if", "any", "all", "such", "when", "which", "will",
    "may", "must", "also", "has", "have", "into", "only", "other", "their", "there", "these", "they", "what", "where",
}
_HEADING = re.compile(r"^(#{2,3})\s+(.+?)\s*$")
MAX_CHUNK_CHARS = 1600
# Sections that are link lists or front/back matter, not guidance: retrieving them wastes the model's context.
_LOW_VALUE_HEADING = re.compile(
    r"^(?:references?|further reading|table of contents|contents|bibliography|credits|acknowledge?ments?"
    r"|external (?:links|references)|related (?:articles|cheat ?sheets|resources|links)|resources|links"
    r"|authors?(?: and .*)?|contributors?|tools(?: and resources)?)$",
    re.I,
)


def _stem(t: str) -> str:
    """Light plural folding so 'invoices' (docs) matches 'invoice' (code): no full stemmer needed."""
    if len(t) > 4 and t.endswith("ies"):
        return t[:-3] + "y"
    if len(t) > 3 and t.endswith("s") and not t.endswith(("ss", "us", "is")):
        return t[:-1]
    return t


def tokenize(text: str) -> list[str]:
    return [_stem(t) for t in _TOKEN.findall(text.lower()) if t not in _STOP]


@dataclass(frozen=True)
class Chunk:
    id: str
    kind: str      # "cheatsheet" | "asvs"
    title: str
    text: str

    @property
    def sheet(self) -> str | None:
        """Cheat-sheet stem, e.g. ``SQL_Injection_Prevention`` (None for ASVS chunks)."""
        return self.id[3:].split("#", 1)[0] if self.kind == "cheatsheet" else None


@dataclass
class KnowledgeBase:
    chunks: list[Chunk] = field(default_factory=list)
    cheatsheet_count: int = 0
    asvs_version: str | None = None
    _tf: list[Counter] = field(default_factory=list, repr=False)
    _df: Counter = field(default_factory=Counter, repr=False)
    _len: list[int] = field(default_factory=list, repr=False)

    def ids(self) -> set[str]:
        return {c.id for c in self.chunks}

    @property
    def empty(self) -> bool:
        return not self.chunks

    def _index(self) -> None:
        self._tf, self._df, self._len = [], Counter(), []
        for c in self.chunks:
            toks = tokenize(c.title + " " + c.text)
            tf = Counter(toks)
            self._tf.append(tf)
            self._len.append(len(toks))
            self._df.update(tf.keys())

    def search(self, query: str, k: int = 5, kind: str | None = None,
               where: Callable[[Chunk], bool] | None = None) -> list[Chunk]:
        """BM25 (k1=1.5, b=0.75) over title+text; ``where`` restricts which chunks are eligible."""
        if not self.chunks:
            return []
        q = tokenize(query)
        n = len(self.chunks)
        avg = (sum(self._len) / n) or 1.0
        scored = []
        for i, c in enumerate(self.chunks):
            if (kind and c.kind != kind) or (where and not where(c)):
                continue
            tf, length, score = self._tf[i], self._len[i], 0.0
            for t in q:
                f = tf.get(t)
                if not f:
                    continue
                idf = math.log(1 + (n - self._df[t] + 0.5) / (self._df[t] + 0.5))
                score += idf * f * 2.5 / (f + 1.5 * (1 - 0.75 + 0.75 * length / avg))
            if score > 0:
                scored.append((score, i))
        scored.sort(reverse=True)
        return [self.chunks[i] for _, i in scored[:k]]


def _slug(text: str) -> str:
    return re.sub(r"[^a-z0-9]+", "-", text.lower()).strip("-")[:60]


def cheatsheet_chunks(path: Path) -> list[Chunk]:
    stem = path.stem.replace("_Cheat_Sheet", "")
    lines = path.read_text(encoding="utf-8", errors="replace").splitlines()
    sheet_title = next((l.lstrip("# ").strip() for l in lines if l.startswith("# ")), stem.replace("_", " "))
    chunks, heading, buf = [], "Introduction", []

    def flush():
        if _LOW_VALUE_HEADING.match(heading.strip().rstrip(":").strip()):
            return
        body = re.sub(r"\n{3,}", "\n\n", "\n".join(buf)).strip()
        body = re.sub(r"!\[[^\]]*\]\([^)]*\)", "", body)  # drop images
        if len(body) > 80:
            for n, start in enumerate(range(0, len(body), MAX_CHUNK_CHARS)):
                part = body[start:start + MAX_CHUNK_CHARS]
                cid = f"CS:{stem}#{_slug(heading)}" + (f"-{n + 1}" if n else "")
                chunks.append(Chunk(id=cid, kind="cheatsheet", title=f"{sheet_title} — {heading}", text=part))

    for line in lines:
        m = _HEADING.match(line)
        if m:
            flush()
            heading, buf = m.group(2), []
        elif not line.startswith("# "):
            buf.append(line)
    flush()
    return chunks


def load_knowledge(asvs: AsvsCatalog | None, cheatsheets_dir: Path | None = None) -> KnowledgeBase:
    kb = KnowledgeBase()
    d = cheatsheets_dir or CHEATSHEETS_DIR
    if d.exists():
        sheets = sorted(d.glob("*.md"))
        kb.cheatsheet_count = len(sheets)
        seen: set[str] = set()
        for p in sheets:
            for c in cheatsheet_chunks(p):
                if c.id not in seen:
                    seen.add(c.id)
                    kb.chunks.append(c)
    if asvs is not None:
        kb.asvs_version = asvs.version
        kb.chunks += [Chunk(id=r.ref, kind="asvs", title=f"ASVS {r.id} — {r.chapter} / {r.section}", text=r.text)
                      for r in asvs.requirements]
    kb._index()
    return kb


# ── topics ───────────────────────────────────────────────────────────────────

TOPIC_QUERIES: dict[str, str] = {
    "sql": "SQL injection prevention parameterized queries prepared statements query",
    "command_exec": "OS command injection defense shell execute process arguments",
    "deserialization": "deserialization untrusted data object serialization",
    "file_io": "file upload path traversal file access filename directory",
    "outbound_http": "server side request forgery SSRF outbound request URL allowlist",
    "crypto": "cryptographic storage password storage hashing algorithm key",
    "authentication": "authentication password login credential brute force session",
    "authorization": "authorization access control least privilege deny by default",
    "object_access": "insecure direct object reference object level authorization ownership identifier",
    "admin_function": "administrative functions access control role privileged",
    "state_change": "cross site request forgery CSRF mass assignment state changing request",
    "unauthenticated": "endpoints require authentication access control anonymous",
    "secrets_config": "secrets management hard coded credentials keys configuration",
    "xss": "cross site scripting output encoding escaping template",
}


# The canonical OWASP sheets for each topic, best first. Keyword search alone often
# ranks a passing mention in an unrelated sheet (gRPC, Kubernetes, a logging
# vocabulary) above the sheet written for the topic, so these are tried first and
# search only fills the remaining slots.
TOPIC_SHEETS: dict[str, tuple[str, ...]] = {
    "sql": ("SQL_Injection_Prevention", "Query_Parameterization", "Injection_Prevention"),
    "command_exec": ("OS_Command_Injection_Defense", "Injection_Prevention"),
    "deserialization": ("Deserialization",),
    "file_io": ("File_Upload", "Path_Traversal_Prevention"),
    "outbound_http": ("Server_Side_Request_Forgery_Prevention",),
    "crypto": ("Cryptographic_Storage", "Password_Storage", "Key_Management"),
    "authentication": ("Authentication", "Credential_Stuffing_Prevention", "Multifactor_Authentication"),
    "authorization": ("Authorization", "Access_Control"),
    "object_access": ("Insecure_Direct_Object_Reference_Prevention", "Authorization"),
    "admin_function": ("Authorization", "Access_Control"),
    "state_change": ("Cross-Site_Request_Forgery_Prevention", "Mass_Assignment"),
    "unauthenticated": ("Authentication", "Authorization", "REST_Security"),
    "secrets_config": ("Secrets_Management", "Key_Management"),
    "xss": ("Cross_Site_Scripting_Prevention", "DOM_based_XSS_Prevention"),
}

# Sheets about one framework, language or platform → the stack labels (inventory
# frameworks/languages, see ``stack_labels``) at least one of which must be present.
# Sheets not listed here are general and always eligible.
STACK_SHEETS: dict[str, frozenset[str]] = {
    sheet: frozenset(labels) for sheet, labels in {
        "Laravel": {"Laravel"}, "Symfony": {"Symfony"}, "PHP_Configuration": {"PHP"},
        "Django_Security": {"Django"}, "Django_REST_Framework": {"Django"}, "FastAPI_Security": {"FastAPI"},
        "Ruby_on_Rails": {"Rails"}, "Nextjs_Security": {"Next.js"},
        "Nodejs_Security": {"JavaScript", "TypeScript"}, "NPM_Security": {"JavaScript", "TypeScript"},
        "JavaScript_and_TypeScript_Security": {"JavaScript", "TypeScript"},
        "Prototype_Pollution_Prevention": {"JavaScript", "TypeScript"},
        "Java_Security": {"Java", "Kotlin", "Scala"}, "Injection_Prevention_in_Java": {"Java", "Kotlin", "Scala"},
        "JAAS": {"Java", "Kotlin", "Scala"}, "Bean_Validation": {"Java", "Kotlin", "Scala"},
        "DotNet_Security": {"C#"}, "C-Based_Toolchain_Hardening": {"C", "C++"},
        "GraphQL": {"GraphQL"}, "gRPC_Security": {"gRPC"},
        "Docker_Security": {"Docker"}, "NodeJS_Docker": {"Docker"}, "Kubernetes_Security": {"Kubernetes"},
    }.items()
}


def stack_labels(frameworks: Iterable[str], languages: Iterable[str], iac_files: Iterable[str] = ()) -> set[str]:
    """Technology labels for ``STACK_SHEETS`` gating, from the repo inventory."""
    labels = set(frameworks) | set(languages)
    for f in iac_files:
        name = f.rsplit("/", 1)[-1].lower()
        if name.startswith(("dockerfile", "docker-compose")):
            labels.add("Docker")
        elif name in {"chart.yaml", "kustomization.yaml", "kustomization.yml"}:
            labels.add("Kubernetes")
    return labels


def _fits_stack(c: Chunk, stack: set[str] | None) -> bool:
    required = STACK_SHEETS.get(c.sheet or "")
    return stack is None or required is None or bool(required & stack)


def guidance_for(kb: KnowledgeBase, topics: list[str], per_topic: int = 2, asvs_per_topic: int = 2,
                 stack: set[str] | None = None) -> list[Chunk]:
    """Guidance for a unit's topics: canonical sheets first, then search; ASVS by search.

    ``stack`` (from ``stack_labels``) drops sheets for frameworks/languages the repo
    doesn't use; ``None`` means unknown, so nothing is dropped.
    """
    out: list[Chunk] = []
    seen: set[str] = set()

    def take(chunks: list[Chunk], limit: int) -> int:
        n = 0
        for c in chunks:
            if n >= limit:
                break
            if c.id not in seen:
                seen.add(c.id)
                out.append(c)
                n += 1
        return n

    for t in topics:
        q = TOPIC_QUERIES.get(t)
        if not q:
            continue
        got = 0
        for sheet in TOPIC_SHEETS.get(t, ()):
            if got >= per_topic:
                break
            # best unseen section of this sheet (a few candidates in case the top one was used by another topic)
            got += take(kb.search(q, 3, kind="cheatsheet", where=lambda c, s=sheet: c.sheet == s), 1)
        if got < per_topic:
            take(kb.search(q, per_topic + len(seen), kind="cheatsheet", where=lambda c: _fits_stack(c, stack)), per_topic - got)
        take(kb.search(q, asvs_per_topic + len(seen), kind="asvs"), asvs_per_topic)
    return out


# ── design documents (ERD/PRD) ───────────────────────────────────────────────
#
# Per-run, in-memory index over the ERD/PRD sections so agents examining one
# piece of code see what the documents say it should do. Used to *focus*
# (which rule applies to this handler?), never for coverage — the ERD/PRD agents
# read every section.

# Code words that say nothing about the business domain.
_CODE_STOP = {
    "def", "return", "self", "cls", "none", "true", "false", "null", "import", "async", "await", "const", "let", "var",
    "function", "class", "app", "route", "router", "api", "request", "req", "res", "response", "args", "kwargs", "form",
    "json", "jsonify", "get", "post", "put", "patch", "delete", "method", "db", "execute", "fetchone", "fetchall",
    "select", "where", "insert", "update", "into", "value", "row", "str", "int", "len", "data", "result", "err", "error",
    "print", "elif", "else", "try", "except", "raise", "lambda", "http", "https", "text", "capture", "output", "py", "js", "ts",
}

# Plain-language terms for each topic, as design documents phrase them (not OWASP vocabulary).
TOPIC_DOC_TERMS: dict[str, str] = {
    "sql": "database query search",
    "command_exec": "command diagnostic shell host",
    "deserialization": "import upload format",
    "file_io": "file upload download document attachment",
    "outbound_http": "external callback webhook integration url",
    "crypto": "password hash encrypt key",
    "authentication": "login password authenticate session user",
    "authorization": "role permission access allowed",
    "object_access": "own owner their access authorization read view",
    "admin_function": "admin administrator role",
    "state_change": "create update delete change",
    "unauthenticated": "login authenticate require anonymous public",
    "secrets_config": "secret key credential environment configuration",
    "xss": "display render page html",
}


def load_doc_index(*documents) -> KnowledgeBase:
    """Index ERD/PRD sections (``ingest.documents.Document``; ``None`` entries skipped)."""
    kb = KnowledgeBase()
    for doc in documents:
        if doc is None:
            continue
        for s in doc.sections:
            if s.text.strip():
                kb.chunks.append(Chunk(id=s.id, kind="doc", title=f"{doc.role.upper()} — {s.title}", text=s.text))
    kb._index()
    return kb


def doc_query(label: str, code: str, topics: list[str]) -> str:
    """Search terms for one unit: route/handler words (weighted), domain words from the code, topic terms."""
    code = re.sub(r"^\s*\d+\|", "", code, flags=re.M)  # drop line-number gutters
    head = [t for t in tokenize(label) if t not in _CODE_STOP]
    body = list(dict.fromkeys(t for t in tokenize(code) if t not in _CODE_STOP and len(t) > 2))[:60]
    terms = " ".join(TOPIC_DOC_TERMS.get(t, "") for t in topics)
    return " ".join(head * 2 + body) + " " + terms


def docs_for(index: KnowledgeBase, label: str, code: str, topics: list[str], k: int = 3) -> list[Chunk]:
    return index.search(doc_query(label, code, topics), k) if not index.empty else []
