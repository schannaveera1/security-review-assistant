"""Unit tests for the deterministic layers: documents, repo, tools, inventory, scanners."""

from __future__ import annotations

import os
import shutil
from pathlib import Path

import pytest

from reviewer.ingest.documents import DocumentError, load_document, load_text_document
from reviewer.ingest.files import PathError, resolve_in_repo
from reviewer.ingest.inventory import build_inventory
from reviewer.ingest.repo import RepoError, validate_ref, validate_repo_url
from reviewer.ingest.scanners import collect_pinned_dependencies, redact_line, run_builtin_secrets
from reviewer.tools.repo_tools import RepoToolBox

FIXTURES = Path(__file__).parent / "fixtures"


@pytest.fixture
def repo(tmp_path: Path) -> Path:
    dest = tmp_path / "repo"
    shutil.copytree(FIXTURES / "vuln_app", dest)
    return dest


# ── documents ──

def test_markdown_sections_get_stable_ids():
    doc = load_document("erd", "erd.md", (FIXTURES / "docs" / "erd.md").read_bytes())
    titles = [s.title for s in doc.sections]
    assert titles[0] == "Billing Portal — Engineering Requirements"
    assert "Authorization" in titles
    assert doc.sections[0].id == "ERD-1"
    assert {s.id for s in doc.sections} == {f"ERD-{i}" for i in range(1, len(doc.sections) + 1)}
    rendered = doc.render()
    assert rendered.startswith('<document role="erd"') and "[ERD-5] Authorization" in rendered


def test_document_rejects_unsupported_and_empty():
    with pytest.raises(DocumentError):
        load_document("prd", "prd.exe", b"MZ")
    with pytest.raises(DocumentError):
        load_text_document("prd", "   \n  ")


def test_docx_document(tmp_path: Path):
    import docx

    d = docx.Document()
    d.add_heading("Security", level=1)
    d.add_paragraph("All admin routes need MFA.")
    path = tmp_path / "prd.docx"
    d.save(path)
    doc = load_document("prd", "prd.docx", path.read_bytes())
    assert any(s.title == "Security" and "MFA" in s.text for s in doc.sections)


# ── repo URL / ref validation ──

@pytest.mark.parametrize("url", [
    "https://github.com/org/repo", "https://github.com/org/repo.git", "https://github.com/org/my.repo/",
])
def test_valid_repo_urls(url):
    assert validate_repo_url(url).startswith("https://github.com/org/")


@pytest.mark.parametrize("url", [
    "http://github.com/org/repo", "git@github.com:org/repo.git", "https://evil.com/org/repo",
    "https://user:pw@github.com/org/repo", "https://github.com/org/repo/tree/main",
    "file:///etc/passwd", "https://github.com:8443/org/repo", "https://github.com/org/repo?x=1",
    "ext::sh -c touch% /tmp/pwned",
])
def test_rejected_repo_urls(url):
    with pytest.raises(RepoError):
        validate_repo_url(url)


@pytest.mark.parametrize("ref", ["-upload-pack=evil", "main..dev", "a b", "x" * 300])
def test_rejected_refs(ref):
    with pytest.raises(RepoError):
        validate_ref(ref)


# ── confinement ──

def test_resolve_blocks_traversal_and_symlink_escape(repo: Path, tmp_path: Path):
    outside = tmp_path / "secret.txt"
    outside.write_text("top secret")
    os.symlink(outside, repo / "link.txt")
    with pytest.raises(PathError):
        resolve_in_repo(repo, "../secret.txt")
    with pytest.raises(PathError):
        resolve_in_repo(repo, "link.txt")
    assert resolve_in_repo(repo, "/app.py") == (repo / "app.py").resolve()  # leading slash is repo-relative


def test_tools_read_grep_list_and_dedup(repo: Path):
    tb = RepoToolBox(repo)
    out, err = tb.execute("read_file", {"path": "app.py", "start_line": 1, "end_line": 12})
    assert not err and '    9| AWS_ACCESS_KEY_ID = "AKIA****' in out  # secrets masked in tool output
    out, err = tb.execute("grep", {"pattern": r"shell=True", "path_glob": "**/*.py", "max_results": 10})
    assert not err and out.startswith("app.py:")
    again, _ = tb.execute("grep", {"pattern": r"shell=True", "path_glob": "**/*.py", "max_results": 10})
    assert again.startswith("[duplicate call")
    out, err = tb.execute("read_file", {"path": "../../etc/passwd", "start_line": 1, "end_line": None})
    assert err and "escapes" in out
    out, err = tb.execute("list_dir", {"path": ".", "depth": 1})
    assert "app.py" in out and "requirements.txt" in out
    out, err = tb.execute("read_file", {"path": 5})
    assert err and "Invalid arguments" in out
    out, err = tb.execute("delete_file", {"path": "app.py"})
    assert err


# ── inventory / scanners ──

def test_inventory_detects_routes_frameworks_hotspots(repo: Path):
    inv = build_inventory(repo)
    routes = {r["route"] for r in inv.candidate_routes}
    assert {"/login", "/api/search", "/admin/users", "/admin/ping"} <= routes
    assert "Flask" in inv.frameworks
    assert inv.languages.get("Python")
    signals = inv.hotspot_files[0]["signals"]
    assert "sql" in signals and "command_exec" in signals


def test_builtin_secret_scanner_redacts(repo: Path):
    hits, info = run_builtin_secrets(repo)
    assert info.status == "ok"
    aws = [h for h in hits if h.rule_id == "aws-access-key"]
    assert aws and "AKIAIOSFODNN7EXAMPLE" not in aws[0].snippet
    assert not any(h.rule_id == "generic-credential" and "dev" in h.snippet for h in hits)


def test_redact_line_and_pinned_deps(repo: Path):
    assert "ghp_" in redact_line("token = ghp_" + "a" * 36) and ("a" * 36) not in redact_line("token = ghp_" + "a" * 36)
    deps = collect_pinned_dependencies(repo)
    assert {"ecosystem": "PyPI", "name": "flask", "version": "0.12.2", "file": "requirements.txt", "line": 1} in deps


def test_scanner_control_files_removed_from_owned_clone_only(repo: Path):
    from reviewer.ingest.scanners import neutralize_scanner_controls

    (repo / ".semgrepignore").write_text("app.py\n")
    notes = neutralize_scanner_controls(repo, owned=False)
    assert (repo / ".semgrepignore").exists() and "may have excluded" in notes[0]
    notes = neutralize_scanner_controls(repo, owned=True)
    assert not (repo / ".semgrepignore").exists() and "Removed" in notes[0]


def test_evidence_accepts_snippets_copied_from_redacted_tool_output(repo: Path):
    from reviewer.guardrails.evidence import validate_code_ref
    from reviewer.schemas import CodeRef

    tb = RepoToolBox(repo)
    out, _ = tb.execute("read_file", {"path": "app.py", "start_line": 9, "end_line": 9})
    seen = out.splitlines()[1].split("| ", 1)[1]  # what the agent saw
    assert "AKIA****" in seen
    ref, err = validate_code_ref(repo, CodeRef(file="app.py", start_line=12, end_line=12, snippet=seen))
    assert err is None and ref.start_line == 9 and "AKIAIOSFODNN7EXAMPLE" not in ref.snippet
    ref, err = validate_code_ref(repo, CodeRef(file="app.py", start_line=9, end_line=9, snippet="totally_made_up()"))
    assert ref is None and "snippet not found" in err


# ── document chunking ──

_PARA = ("Customers may only read their own invoices. Admin endpoints require the admin role. "
         "Passwords are stored as bcrypt hashes; sessions use signed cookies. ") * 8  # ~200 words


def test_headingless_document_is_chunked_at_sentence_breaks():
    doc = load_text_document("erd", "\n\n".join([_PARA] * 6), "erd.txt")
    assert len(doc.sections) > 1 and doc.sections[0].title.startswith("Document (part 1/")
    assert all(len(s.text.split()) <= 350 * 5 // 4 for s in doc.sections)
    assert all(s.text.rstrip().endswith(".") for s in doc.sections), "never cut mid-sentence"
    assert " ".join(" ".join(s.text.split()) for s in doc.sections) == " ".join(("\n\n".join([_PARA] * 6)).split()), "no text lost"


def test_long_heading_section_is_split_into_titled_parts_and_short_ones_kept():
    doc = load_text_document("erd", "# Overview\nShort.\n\n# Authorization\n" + "\n\n".join([_PARA] * 4) + "\n\n# Ops\nDiag.", "erd.md")
    titles = [s.title for s in doc.sections]
    assert titles[0] == "Overview" and titles[-1] == "Ops"
    assert titles[1].startswith("Authorization (part 1/") and len(titles) > 3


def test_docx_tables_stay_in_their_section(tmp_path: Path):
    import docx

    d = docx.Document()
    d.add_heading("Roles", level=1)
    t = d.add_table(rows=1, cols=2)
    t.cell(0, 0).text, t.cell(0, 1).text = "customer", "own invoices"
    d.add_heading("Appendix", level=1)
    d.add_paragraph("Glossary.")
    path = tmp_path / "prd.docx"
    d.save(path)
    roles, appendix = load_document("prd", "prd.docx", path.read_bytes()).sections
    assert "customer | own invoices" in roles.text and "customer" not in appendix.text


def test_pdf_chunks_span_pages_and_are_titled_by_page(monkeypatch):
    import pypdf

    class Page:
        def __init__(self, text):
            self.text = text

        def extract_text(self):
            return self.text

    class Reader:
        def __init__(self, _stream):
            self.pages = [Page("Short intro."), Page("Second page continues. " + _PARA), Page(_PARA + "\n\n" + _PARA)]

    monkeypatch.setattr(pypdf, "PdfReader", Reader)
    titles = [s.title for s in load_document("erd", "erd.pdf", b"%PDF-fake").sections]
    assert titles[0] == "Pages 1–2" and all(t.startswith("Page") for t in titles)
