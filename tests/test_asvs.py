"""ASVS checklist: catalog parsing, applicability, batching, guardrail, pipeline + report."""

from __future__ import annotations

import shutil
from pathlib import Path

import pytest

from reviewer.asvs import batches, load_catalog, repo_signals, select_requirements
from reviewer.guardrails.asvs import apply_asvs
from reviewer.ingest import scanners as scanners_mod
from reviewer.pipeline import ReviewInputs, run_review
from reviewer.render import render_markdown
from reviewer.schemas import AsvsBatchResult, AsvsResult, CodeRef, CodeScanResult, DesignReview, FindingDecision, LeadReview

from .fakes import FakeClient, final
from .test_pipeline import _arch, line_of

FIXTURES = Path(__file__).parent / "fixtures"
CATALOG_JSON = FIXTURES / "asvs" / "synthetic_asvs.json"
CATALOG_CSV = FIXTURES / "asvs" / "synthetic_asvs.csv"
PASSWORD_LINE = 'if row and row[1] == request.form["password"]:'


@pytest.fixture
def repo(tmp_path: Path) -> Path:
    dest = tmp_path / "repo"
    shutil.copytree(FIXTURES / "vuln_app", dest)
    return dest


def test_parses_nested_json_export():
    cat = load_catalog(CATALOG_JSON)
    assert cat.version == "test-1.0" and len(cat.requirements) == 6
    assert cat.counts_by_level() == {1: 5, 2: 5, 3: 6}
    v611 = cat.by_ref()["ASVS-V6.1.1"]
    assert v611.level == 1 and v611.chapter == "Authentication" and v611.section == "Password Security" and v611.cwe == ("CWE-916",)
    assert cat.by_ref()["ASVS-V6.1.3"].level == 3
    assert [r.id for r in cat.requirements][-1] == "V17.1.1"  # numeric, not lexical, ordering


def test_parses_flat_csv_export():
    cat = load_catalog(CATALOG_CSV)
    assert [(r.id, r.level) for r in cat.requirements] == [("V6.1.1", 1), ("V6.1.3", 3), ("V17.1.1", 1)]


def test_missing_catalog_returns_none(tmp_path):
    assert load_catalog(tmp_path / "nope.json") is None


def test_level_and_applicability_selection(repo: Path):
    cat = load_catalog(CATALOG_JSON)
    signals = repo_signals(repo)
    assert "webrtc" not in signals
    l1 = select_requirements(cat, 1, signals)
    assert [r.id for r in l1.selected] == ["V6.1.1", "V6.1.2", "V8.2.1", "V8.2.2"]
    assert l1.skipped_chapters == {"V17 WebRTC": "no webrtc usage found in the code"}
    assert "V6.1.3" in [r.id for r in select_requirements(cat, 3, signals).selected]
    (repo / "rtc.js").write_text("const pc = new RTCPeerConnection();\n")
    assert "V17.1.1" in [r.id for r in select_requirements(cat, 1, repo_signals(repo)).selected]


def test_batches_follow_chapters_and_size():
    reqs = load_catalog(CATALOG_JSON).requirements
    assert [[r.id for r in b] for b in batches(reqs, 2)] == [["V6.1.1", "V6.1.2"], ["V6.1.3"], ["V8.2.1", "V8.2.2"], ["V17.1.1"]]


def test_guardrail_enforces_evidence_and_completeness(repo: Path):
    cat = load_catalog(CATALOG_JSON)
    sel = select_requirements(cat, 1, repo_signals(repo))
    pw = line_of(PASSWORD_LINE)
    out = AsvsBatchResult(results=[
        AsvsResult(requirement_id="V6.1.1", status="fail", rationale="Plaintext comparison.", severity_if_failed="high",
                   recommendation="Use bcrypt.", evidence=[CodeRef(file="app.py", start_line=pw, end_line=pw, snippet=PASSWORD_LINE)]),
        AsvsResult(requirement_id="ASVS-V6.1.2", status="pass", rationale="Looks fine.", evidence=[]),           # pass w/o evidence
        AsvsResult(requirement_id="V8.2.1", status="fail", rationale="IDOR.", evidence=[CodeRef(file="ghost.py", start_line=3, end_line=3)]),
        AsvsResult(requirement_id="V99.1.1", status="fail", rationale="not in batch", evidence=[]),               # unknown ID
        # V8.2.2 deliberately missing
    ])
    findings, coverage, summary = apply_asvs(repo, cat, sel, [(sel.selected, out)])
    cov = {c.requirement_id: c for c in coverage}
    assert set(cov) == {"ASVS-V6.1.1", "ASVS-V6.1.2", "ASVS-V8.2.1", "ASVS-V8.2.2"}
    assert cov["ASVS-V6.1.1"].status == "missing"
    assert cov["ASVS-V6.1.2"].status == "unverifiable" and "without verifiable code evidence" in cov["ASVS-V6.1.2"].notes
    assert cov["ASVS-V8.2.1"].status == "missing" and cov["ASVS-V8.2.1"].notes.startswith("[unverified")
    assert cov["ASVS-V8.2.2"].status == "unverifiable" and "not assessed" in cov["ASVS-V8.2.2"].notes
    (a1,) = findings
    assert a1.id == "A1" and a1.source == "asvs" and a1.doc_refs == ["ASVS-V6.1.1"] and a1.cwe == "CWE-916"
    assert a1.category == "authentication" and a1.severity == "high" and a1.evidence[0].start_line == pw
    assert summary.counts == {"missing": 2, "unverifiable": 2} and summary.skipped_chapters
    assert len(summary.notes) == 2


def test_failed_batch_marks_requirements_not_assessed(repo: Path):
    cat = load_catalog(CATALOG_JSON)
    sel = select_requirements(cat, 1, repo_signals(repo))
    b = batches(sel.selected, 2)
    findings, coverage, summary = apply_asvs(repo, cat, sel, [(b[0], "AgentOutputError: boom"), (b[1], AsvsBatchResult(results=[]))])
    assert not findings and all(c.status == "unverifiable" for c in coverage)
    assert "batch failed: AgentOutputError: boom" in coverage[0].notes


def test_pipeline_runs_asvs_and_reports_it(repo: Path, tmp_path: Path, monkeypatch):
    monkeypatch.setattr("reviewer.asvs.ASVS_FILE", CATALOG_JSON)
    monkeypatch.setattr("reviewer.ingest.repo.ALLOW_LOCAL_REPOS", True)

    def offline(root, owned=False):
        return [], [scanners_mod.run_builtin_secrets(root)[1]], []
    monkeypatch.setattr("reviewer.pipeline.run_all_scanners", offline)

    pw = line_of(PASSWORD_LINE)
    batch_auth = AsvsBatchResult(results=[
        AsvsResult(requirement_id="V6.1.1", status="fail", rationale="Plaintext comparison.", severity_if_failed="high", recommendation="Use bcrypt.",
                   evidence=[CodeRef(file="app.py", start_line=pw, end_line=pw, snippet=PASSWORD_LINE)]),
        AsvsResult(requirement_id="V6.1.2", status="unverifiable", rationale="Rate limiting may be at the proxy.", evidence=[]),
    ])
    batch_authz = AsvsBatchResult(results=[
        AsvsResult(requirement_id="V8.2.1", status="unverifiable", rationale="…", evidence=[]),
        AsvsResult(requirement_id="V8.2.2", status="unverifiable", rationale="…", evidence=[]),
    ])
    client = FakeClient({
        "architecture": [final(_arch())],
        "code_scan": [final(CodeScanResult(summary="none", findings=[], scanner_dispositions=[], coverage_notes=[]))],
        "design_review": [final(DesignReview(summary="ok", threats=[], findings=[], requirement_coverage=[], open_questions=[]))],
        "asvs": [final(AsvsBatchResult(results=batch_auth.results + batch_authz.results))],  # small chapters share a batch
        "lead_review": [final(LeadReview(
            executive_summary="Passwords stored and compared in plaintext.", overall_risk="high", risk_rationale="…",
            decisions=[FindingDecision(finding_ids=["A1"], title="Plaintext passwords", severity="high", priority="P1",
                                       rationale="Credential exposure on DB leak.", recommendation="bcrypt", root_cause="No password hashing")],
            rejected=[], root_causes=[], roadmap=[], positive_observations=[], limitations=[]))],
    })
    events: list[dict] = []
    report = run_review(ReviewInputs(repo_path=str(repo)), client=client, workspace=tmp_path / "ws", emit=events.append)

    assert report.asvs and report.asvs.level == 1 and report.asvs.requirements_selected == 4
    assert {a.agent: a.status for a in report.provenance.agents}["asvs"] == "done"
    assert not [e for e in events if e["type"] == "warning" and e.get("agent") == "asvs"]
    assert next(e for e in events if e["type"] == "agent_output" and e["agent"] == "asvs")["data"][0]["requirements"] == ["V6.1.1", "V6.1.2", "V8.2.1", "V8.2.2"]
    assert report.asvs.counts == {"missing": 1, "unverifiable": 3}
    assert {c.requirement_id for c in report.requirement_coverage} >= {"ASVS-V6.1.1", "ASVS-V8.2.2"}
    f = next(f for f in report.findings if f.title == "Plaintext passwords")
    assert f.sources == ["asvs"] and f.doc_refs == ["ASVS-V6.1.1"] and f.cwes == ["CWE-916"]
    assert sum(1 for e in events if e["type"] == "progress" and e["agent"] == "asvs" and e["message"].startswith("batch")) == 1
    assert "A1" in client.calls["lead_review"][0]["messages"][0]["content"]
    md = render_markdown(report)
    assert "## OWASP ASVS" in md and "ASVS-V6.1.1" in md and "V17 WebRTC" in md


def test_asvs_level_zero_skips(repo: Path, tmp_path: Path, monkeypatch):
    monkeypatch.setattr("reviewer.asvs.ASVS_FILE", CATALOG_JSON)
    monkeypatch.setattr("reviewer.ingest.repo.ALLOW_LOCAL_REPOS", True)
    monkeypatch.setattr("reviewer.pipeline.run_all_scanners", lambda root, owned=False: ([], [], []))
    client = FakeClient({
        "architecture": [final(_arch())],
        "code_scan": [final(CodeScanResult(summary="none", findings=[], scanner_dispositions=[], coverage_notes=[]))],
        "design_review": [final(DesignReview(summary="ok", threats=[], findings=[], requirement_coverage=[], open_questions=[]))],
        "lead_review": [final(LeadReview(executive_summary="ok", overall_risk="low", risk_rationale="…", decisions=[], rejected=[],
                                         root_causes=[], roadmap=[], positive_observations=[], limitations=[]))],
    })
    report = run_review(ReviewInputs(repo_path=str(repo), asvs_level=0), client=client, workspace=tmp_path / "ws", emit=lambda e: None)
    assert report.asvs is None and {a.agent: a.status for a in report.provenance.agents}["asvs"] == "skipped"


def test_fetch_picks_nested_json_not_cyclonedx():
    import importlib.util

    spec = importlib.util.spec_from_file_location("fetch_asvs", Path(__file__).parent.parent / "scripts" / "fetch_asvs.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    base = "OWASP_Application_Security_Verification_Standard_5.0.0_en"
    names = [f"{base}.cdx.json", f"{base}.csv", f"{base}.docx", f"{base}.flat.json", f"{base}.json", f"{base}.pdf"]
    assert mod.pick_asset([{"name": n} for n in names])["name"] == f"{base}.json"
    # no nested JSON published → fall back to the CSV, never a derived JSON format
    assert mod.pick_asset([{"name": n} for n in names if n != f"{base}.json"])["name"] == f"{base}.csv"
    assert mod.pick_asset([{"name": f"{base}.cdx.json"}, {"name": f"{base}.pdf"}]) is None


# ── batching, splitting, documentation evidence ─────────────────────────────

def test_small_chapters_share_a_batch_and_big_ones_split_evenly():
    from reviewer.asvs import AsvsRequirement

    def reqs(ch, n):
        return [AsvsRequirement(id=f"V{ch}.1.{i}", chapter_id=f"V{ch}", chapter=f"Ch{ch}", section="s", text="t", level=1) for i in range(1, n + 1)]
    plan = batches(reqs(1, 13) + reqs(2, 1) + reqs(3, 2) + reqs(4, 3), 10)
    assert [len(b) for b in plan] == [7, 6, 6]
    assert {r.chapter_id for r in plan[2]} == {"V2", "V3", "V4"}


def test_failed_batch_is_retried_as_two_halves(repo: Path, monkeypatch):
    from reviewer.agents import asvs as asvs_agent
    from reviewer.agents._base import ReviewContext
    from reviewer.asvs import AsvsRequirement, AsvsSelection
    from reviewer.ingest.inventory import build_inventory
    from reviewer.llm import AgentOutputError, AgentResult, AgentUsage

    reqs = [AsvsRequirement(id=f"V6.1.{i}", chapter_id="V6", chapter="Authentication", section="s", text="t", level=1) for i in range(1, 5)]
    caps = []

    def fake(**kw):
        ids = [l.split()[1] for l in kw["user_content"].splitlines() if l.startswith("- V")]
        caps.append(kw["settings"].max_tokens)
        if len(ids) == 4:
            raise AgentOutputError("asvs: final answer hit num_predict")
        if ids == ["V6.1.3", "V6.1.4"]:
            raise AgentOutputError("still looping")
        return AgentResult(output=AsvsBatchResult(results=[AsvsResult(requirement_id=i, status="unverifiable", rationale="…", evidence=[]) for i in ids]),
                           usage=AgentUsage())

    monkeypatch.setattr(asvs_agent, "run_structured_agent", fake)
    ctx = ReviewContext(repo_root=repo, repo_url=None, commit_sha=None, inventory=build_inventory(repo))
    events = []
    out = asvs_agent.run(ctx, FakeClient({}), events.append, _arch(), AsvsSelection(level=1, selected=reqs)).output
    assert [[r.id for r in b] for b, _ in out] == [["V6.1.1", "V6.1.2"], ["V6.1.3", "V6.1.4"]]
    assert isinstance(out[0][1], AsvsBatchResult) and isinstance(out[1][1], str)
    assert caps[0] < 8192 and caps[1] < caps[0], "output cap scales with the batch"
    assert any("retrying as two smaller batches" in e.get("message", "") for e in events)


def test_documentation_requirement_can_pass_on_a_design_doc_section(repo: Path):
    from reviewer.asvs import AsvsRequirement, AsvsSelection

    doc_req = AsvsRequirement(id="V8.1.1", chapter_id="V8", chapter="Authorization", section="Documentation", level=1,
                              text="Verify that authorization documentation defines rules for restricting access.")
    code_req = AsvsRequirement(id="V8.2.1", chapter_id="V8", chapter="Authorization", section="General", level=1,
                               text="Verify that function-level access is restricted.")
    cat = load_catalog(CATALOG_JSON)
    out = AsvsBatchResult(results=[
        AsvsResult(requirement_id="V8.1.1", status="pass", rationale="ERD-5 defines the rules.", evidence=[], doc_refs=["ERD-5", "ERD-99"]),
        AsvsResult(requirement_id="V8.2.1", status="pass", rationale="The ERD says admins only.", evidence=[], doc_refs=["ERD-5"]),
    ])
    _, coverage, _ = apply_asvs(repo, cat, AsvsSelection(level=1, selected=[doc_req, code_req]), [([doc_req, code_req], out)], {"ERD-5"})
    by = {c.requirement_id: c for c in coverage}
    assert by["ASVS-V8.1.1"].status == "implemented" and "documented in ERD-5" in by["ASVS-V8.1.1"].notes
    assert by["ASVS-V8.2.1"].status == "unverifiable", "a document is not proof that code enforces a control"
