"""Hypothesis ⇄ skeptic engine: knowledge base, units, debate, adjudication, pipeline."""

from __future__ import annotations

import shutil
from pathlib import Path

import pytest

from reviewer.agents import hypotheses as engine
from reviewer.agents._base import ReviewContext
from reviewer.asvs import load_catalog
from reviewer.guardrails.hypotheses import adjudicate
from reviewer.ingest import scanners as scanners_mod
from reviewer.ingest.inventory import build_inventory
from reviewer.knowledge import guidance_for, load_knowledge, stack_labels
from reviewer.pipeline import ReviewInputs, run_review
from reviewer.render import render_markdown
from reviewer.schemas import (
    ArchComponent, ArchitectureModel, CodeRef, CodeScanResult, DesignReview, EntryPoint, FindingDecision, Hypothesis,
    HypothesisBatch, LeadReview, Rebuttal, SkepticVerdict,
)

from .fakes import FakeClient, final
from .test_pipeline import line_of

FIXTURES = Path(__file__).parent / "fixtures"
ADMIN = '@app.route("/admin/users")'
SELECT = 'row = db().execute("SELECT * FROM invoices WHERE id = ?", (invoice_id,)).fetchone()'
AUTHZ_CS = "CS:Synthetic_Authorization#enforce-object-level-authorization"


@pytest.fixture
def repo(tmp_path: Path) -> Path:
    dest = tmp_path / "repo"
    shutil.copytree(FIXTURES / "vuln_app", dest)
    return dest


@pytest.fixture
def kb():
    return load_knowledge(load_catalog(FIXTURES / "asvs" / "synthetic_asvs.json"), FIXTURES / "cheatsheets")


def ref(fragment: str, snippet: str | None = None) -> CodeRef:
    n = line_of(fragment)
    return CodeRef(file="app.py", start_line=n, end_line=n, snippet=snippet or fragment)


def arch() -> ArchitectureModel:
    return ArchitectureModel(
        summary="Flask app", languages=["Python"], frameworks=["Flask"],
        components=[ArchComponent(name="API", kind="api_service", paths=["app.py"], technology="Flask", description="")],
        entry_points=[
            EntryPoint(kind="http_route", route="GET /api/invoices/<invoice_id>", handler=ref("def get_invoice"), authentication="required", notes=""),
            EntryPoint(kind="http_route", route="GET /admin/users", handler=ref("def admin_users"), authentication="none", notes=""),
        ],
        data_stores=[], external_services=[], authentication_mechanism="session", authorization_mechanism="none",
        secrets_management="hard-coded", trust_boundaries=[], data_flows=[], hotspots=[], notes=[],
    )


def ctx_for(repo: Path) -> ReviewContext:
    return ReviewContext(repo_root=repo, repo_url=None, commit_sha=None, inventory=build_inventory(repo))


def hyp(claim, category, severity, evidence, guidance=(), disprove="an ownership check"):
    return Hypothesis(claim=claim, attack_scenario="a logged-in customer changes the ID", category=category, cwe=None,
                      severity=severity, evidence=evidence, guidance_refs=list(guidance), would_disprove=disprove)


def verdict(v, reasoning="…", counter=(), support=()):
    return SkepticVerdict(verdict=v, reasoning=reasoning, counter_evidence=list(counter), supporting_evidence=list(support))


# ── knowledge base ──────────────────────────────────────────────────────────

def test_knowledge_base_chunks_ids_and_topic_retrieval(kb):
    assert kb.cheatsheet_count == 2 and kb.asvs_version == "test-1.0"
    assert AUTHZ_CS in kb.ids() and "ASVS-V8.2.1" in kb.ids()
    top = guidance_for(kb, ["object_access"])
    assert top[0].id == AUTHZ_CS and any(c.id == "ASVS-V8.2.1" for c in top)
    assert guidance_for(kb, ["sql"])[0].id.startswith("CS:Synthetic_SQL_Injection_Prevention")
    assert load_knowledge(None, FIXTURES / "nope").empty


def _sheets(tmp_path, sheets: dict[str, str]):
    for name, body in sheets.items():
        (tmp_path / f"{name}_Cheat_Sheet.md").write_text(body)
    return load_knowledge(None, tmp_path)


_FILLER = "Words that make this section long enough to be kept as its own chunk. " * 2


def test_reference_and_toc_sections_are_not_indexed(tmp_path):
    kb = _sheets(tmp_path, {"SQL_Injection_Prevention": (
        "# SQL Injection Prevention Cheat Sheet\n\n## Table of Contents\n\n- [SQL injection](#a) prepared statements\n" + _FILLER
        + "\n\n## Defense: prepared statements\n\nUse prepared statements for SQL injection prevention. " + _FILLER
        + "\n\n## References\n\n- https://example.org SQL injection prepared statements\n" + _FILLER
    )})
    assert kb.ids() == {"CS:SQL_Injection_Prevention#defense-prepared-statements"}


def test_canonical_sheet_wins_over_passing_mentions(tmp_path):
    mention = "SQL injection prevention parameterized queries prepared statements query. " * 4
    kb = _sheets(tmp_path, {
        "gRPC_Security": f"# gRPC\n\n## Prevent injection attacks\n\n{mention}{_FILLER}",
        "Logging_Vocabulary": f"# Logging\n\n## SQL events\n\n{mention}{_FILLER}",
        "SQL_Injection_Prevention": f"# SQL Injection Prevention\n\n## Defense\n\nBind parameters. SQL injection. {_FILLER}",
        "Query_Parameterization": f"# Query Parameterization\n\n## Examples\n\nUse prepared statements. {_FILLER}",
    })
    got = [c.sheet for c in guidance_for(kb, ["sql"])]
    assert got == ["SQL_Injection_Prevention", "Query_Parameterization"]


def test_stack_specific_sheets_need_the_stack(tmp_path):
    text = "cross site scripting output encoding escaping template. " * 3 + _FILLER
    kb = _sheets(tmp_path, {"Symfony": f"# Symfony\n\n## XSS\n\n{text}", "Laravel": f"# Laravel\n\n## XSS\n\n{text}",
                            "Generic_Output": f"# Output\n\n## Escaping\n\n{text}"})
    flask = stack_labels(["Flask"], ["Python"])
    assert [c.sheet for c in guidance_for(kb, ["xss"], stack=flask)] == ["Generic_Output"]
    assert "Laravel" in {c.sheet for c in guidance_for(kb, ["xss"], stack=stack_labels(["Laravel"], ["PHP"]))}
    assert len(guidance_for(kb, ["xss"], stack=None)) == 2, "unknown stack: nothing filtered"
    assert stack_labels([], [], ["deploy/Dockerfile", "chart/Chart.yaml"]) == {"Docker", "Kubernetes"}


# ── units ───────────────────────────────────────────────────────────────────

def test_units_are_ranked_and_tagged_by_code(repo):
    units = engine.build_units(ctx_for(repo), arch(), limit=5)
    assert [u.id for u in units] == ["U1", "U2"]
    admin, invoice = units  # unauthenticated admin route ranks first
    assert "admin_function" in admin.topics and "unauthenticated" in admin.topics
    assert "object_access" in invoice.topics and "sql" in invoice.topics
    assert f"{line_of(SELECT):>5}| " in invoice.code and "AKIAIOSFODNN7EXAMPLE" not in admin.code + invoice.code
    fallback = engine.build_units(ctx_for(repo), None, limit=10)  # no architecture → inventory routes
    assert any("command_exec" in u.topics for u in fallback) and len(fallback) == 5


# ── debate + adjudication ───────────────────────────────────────────────────

def test_debate_confirm_refute_rebut_and_discard(repo, kb, monkeypatch):
    monkeypatch.setattr(engine, "HYPOTHESIS_ROUNDS", 1)
    client = FakeClient({
        "hypothesis": [
            final(HypothesisBatch(hypotheses=[hyp("Admin user list is unauthenticated", "authorization", "high", [ref(ADMIN)], disprove="a login check")])),
            final(HypothesisBatch(hypotheses=[
                hyp("Any customer can read any invoice (IDOR)", "authorization", "high", [ref(SELECT)], [AUTHZ_CS, "CS:Made_Up#x"]),
                hyp("Phantom bug in a file that does not exist", "other", "low", [CodeRef(file="ghost.py", start_line=1, end_line=1)]),
                hyp("SQL injection in invoice lookup", "injection", "medium", [ref(SELECT)], disprove="a bound parameter"),
            ])),
            final(Rebuttal(stance="defend", argument="No middleware exists; before_request is not defined anywhere.", new_evidence=[ref("def get_invoice")])),
        ],
        "skeptic": [
            final(verdict("confirmed", "No auth decorator or hook.", support=[ref("def admin_users")])),         # H1
            final(verdict("refuted", "Probably checked by middleware.")),                                         # H2, no evidence
            final(verdict("refuted", "Uses a bound parameter.", counter=[ref(SELECT)])),                          # H4
            final(verdict("uncertain", "Cannot find ghost.py.")),                                                 # H3
            final(verdict("confirmed", "Agreed: no ownership check anywhere.", support=[ref(SELECT)])),           # H2 after rebuttal
        ],
    })
    events = []
    out = engine.run(ctx_for(repo), client, events.append, arch(), kb).output
    assert [it.id for it in out.items] == ["H1", "H2", "H4", "H3"]  # severity order
    assert client.calls["skeptic"][0]["tools"], "skeptic gets repo tools to hunt for mitigations"
    assert AUTHZ_CS in client.calls["hypothesis"][1]["messages"][0]["content"], "retrieved guidance reaches the generator"

    findings, discarded, summary, _ = adjudicate(repo, out)
    by = {r.id: r for r in summary.records}
    assert by["H1"].final == "confirmed"
    assert by["H2"].final == "confirmed" and by["H2"].rounds == 1 and by["H2"].guidance_refs == [AUTHZ_CS]
    assert by["H4"].final == "refuted" and by["H4"].counter_evidence[0].start_line == line_of(SELECT)
    assert "H3" not in by and any("H3" in d.title for d in discarded)
    assert {f.id: f.confidence for f in findings} == {"H1": "high", "H2": "high"}
    assert summary.counts == {"confirmed": 2, "refuted": 1} and summary.knowledge["cheatsheets"] == 2


def test_refutation_without_evidence_is_not_accepted(repo, kb, monkeypatch):
    monkeypatch.setattr(engine, "HYPOTHESIS_ROUNDS", 0)
    monkeypatch.setattr(engine, "HYPOTHESIS_UNITS", 1)
    client = FakeClient({
        "hypothesis": [final(HypothesisBatch(hypotheses=[hyp("Admin user list is unauthenticated", "authorization", "critical", [ref(ADMIN)])]))],
        "skeptic": [final(verdict("refuted", "It's probably behind a VPN."))],
    })
    out = engine.run(ctx_for(repo), client, lambda e: None, arch(), kb).output
    findings, _, summary, _ = adjudicate(repo, out)
    (rec,) = summary.records
    assert rec.final == "uncertain" and "without citing a real mitigation" in rec.reason
    (f,) = findings
    assert f.confidence == "low" and "needs human review" in " ".join(f.notes)


def test_vetting_cap_lists_overflow(repo, kb, monkeypatch):
    monkeypatch.setattr(engine, "HYPOTHESIS_MAX_VETTED", 1)
    monkeypatch.setattr(engine, "HYPOTHESIS_UNITS", 1)
    monkeypatch.setattr(engine, "HYPOTHESIS_ROUNDS", 0)
    client = FakeClient({
        "hypothesis": [final(HypothesisBatch(hypotheses=[
            hyp("Admin list unauthenticated", "authorization", "high", [ref(ADMIN)]),
            hyp("Admin list leaks password hashes", "data_exposure", "medium", [ref("def admin_users")]),
        ]))],
        "skeptic": [final(verdict("confirmed", "…", support=[ref(ADMIN)]))],
    })
    out = engine.run(ctx_for(repo), client, lambda e: None, arch(), kb).output
    _, _, summary, limits = adjudicate(repo, out)
    assert [r.final for r in summary.records] == ["confirmed", "not_vetted"]
    assert any("not vetted" in l for l in limits)


# ── pipeline ────────────────────────────────────────────────────────────────

def test_pipeline_runs_hypothesis_engine(repo, tmp_path, monkeypatch):
    monkeypatch.setattr("reviewer.pipeline.HYPOTHESIS_ENABLED", True)
    monkeypatch.setattr("reviewer.ingest.repo.ALLOW_LOCAL_REPOS", True)
    monkeypatch.setattr("reviewer.pipeline.run_all_scanners", lambda root, owned=False: ([], [scanners_mod.run_builtin_secrets(root)[1]], []))
    monkeypatch.setattr("reviewer.config.CHEATSHEETS_DIR", FIXTURES / "cheatsheets")
    monkeypatch.setattr("reviewer.knowledge.CHEATSHEETS_DIR", FIXTURES / "cheatsheets")
    monkeypatch.setattr(engine, "HYPOTHESIS_UNITS", 1)
    monkeypatch.setattr(engine, "HYPOTHESIS_ROUNDS", 0)
    client = FakeClient({
        "architecture": [final(arch())],
        "code_scan": [final(CodeScanResult(summary="none", findings=[], scanner_dispositions=[], coverage_notes=[]))],
        "design_review": [final(DesignReview(summary="ok", threats=[], findings=[], requirement_coverage=[], open_questions=[]))],
        "hypothesis": [final(HypothesisBatch(hypotheses=[hyp("Admin user list is unauthenticated", "authorization", "high", [ref(ADMIN)])]))],
        "skeptic": [final(verdict("confirmed", "No auth anywhere.", support=[ref("def admin_users")]))],
        "lead_review": [final(LeadReview(executive_summary="Unauthenticated admin.", overall_risk="high", risk_rationale="…",
                                         decisions=[FindingDecision(finding_ids=["H1"], title="Unauthenticated admin endpoint", severity="high",
                                                                    priority="P0", rationale="Anyone can list users.", recommendation="Require admin role",
                                                                    root_cause="No authorization layer")],
                                         rejected=[], root_causes=[], roadmap=[], positive_observations=[], limitations=[]))],
    })
    report = run_review(ReviewInputs(repo_path=str(repo), asvs_level=0), client=client, workspace=tmp_path / "ws", emit=lambda e: None)
    assert {a.agent: a.status for a in report.provenance.agents}["hypothesis"] == "done"
    assert report.hypotheses and report.hypotheses.counts == {"confirmed": 1}
    f = next(f for f in report.findings if f.title == "Unauthenticated admin endpoint")
    assert f.sources == ["hypothesis"] and f.confidence == "high"
    md = render_markdown(report)
    assert "## Hypotheses tested" in md and "Admin user list is unauthenticated" in md


def test_second_round_only_when_first_round_brings_new_evidence(repo, kb, monkeypatch):
    monkeypatch.setattr(engine, "HYPOTHESIS_ROUNDS", 2)
    monkeypatch.setattr(engine, "HYPOTHESIS_UNITS", 1)
    client = FakeClient({
        "hypothesis": [
            final(HypothesisBatch(hypotheses=[
                hyp("Admin user list is unauthenticated", "authorization", "high", [ref(ADMIN)]),
                hyp("Any customer can read any invoice (IDOR)", "authorization", "high", [ref(SELECT)]),
            ])),
            # round 1: H1 brings NEW evidence; H2 only repeats what it already cited
            final(Rebuttal(stance="defend", argument="The handler body has no auth check.", new_evidence=[ref("def admin_users")])),
            final(Rebuttal(stance="defend", argument="Still think so.", new_evidence=[ref(SELECT)])),
            # round 2: only H1
            final(Rebuttal(stance="defend", argument="As shown above.", new_evidence=[])),
        ],
        "skeptic": [
            final(verdict("refuted", "Probably behind a gateway.")),             # H1 vet
            final(verdict("uncertain", "Can't tell.")),                          # H2 vet
            final(verdict("uncertain", "Maybe a decorator elsewhere.")),         # H1 round 1
            final(verdict("uncertain", "Still can't tell.")),                    # H2 round 1
            final(verdict("confirmed", "No decorator or hook exists.", support=[ref(ADMIN)])),  # H1 round 2
        ],
    })
    events = []
    out = engine.run(ctx_for(repo), client, events.append, arch(), kb).output
    by = {it.id: it for it in out.items}
    assert len(by["H1"].rebuttals) == 2 and by["H1"].verdicts[-1].verdict == "confirmed"
    assert len(by["H2"].rebuttals) == 1
    assert len(client.calls["skeptic"]) == 5 and len(client.calls["hypothesis"]) == 4
    assert any("no new evidence for H2" in e.get("message", "") for e in events)
    _, _, summary, _ = adjudicate(repo, out)
    assert {r.id: (r.final, r.rounds) for r in summary.records} == {"H1": ("confirmed", 2), "H2": ("uncertain", 1)}


# ── design docs (ERD/PRD) as retrieved context ──────────────────────────────

def test_design_docs_reach_agents_and_doc_citations_are_validated(repo, kb, monkeypatch):
    from reviewer.ingest.documents import load_document

    monkeypatch.setattr(engine, "HYPOTHESIS_ROUNDS", 0)
    ctx = ctx_for(repo)
    ctx.erd = load_document("erd", "erd.md", (FIXTURES / "docs" / "erd.md").read_bytes())
    ctx.prd = load_document("prd", "prd.md", (FIXTURES / "docs" / "prd.md").read_bytes())
    client = FakeClient({
        "hypothesis": [
            final(HypothesisBatch(hypotheses=[])),  # U1 admin
            final(HypothesisBatch(hypotheses=[hyp("Any customer can read any invoice (IDOR)", "authorization", "high",
                                                  [ref(SELECT)], ["ERD-5", "ERD-99"])])),  # U2 invoices
        ],
        "skeptic": [final(verdict("confirmed", "No ownership check; ERD-5 requires one.", support=[ref(SELECT)]))],
    })
    events = []
    out = engine.run(ctx, client, events.append, arch(), kb).output
    invoices = next(u for u in out.units if "invoices" in u.label)
    assert {"ERD-5", "PRD-4"} <= set(invoices.doc_refs), "the ownership rule and the invoice-viewing feature are retrieved"
    prompt = client.calls["hypothesis"][1]["messages"][0]["content"]
    assert "<design_docs>" in prompt and "Customers may only read their own invoices" in prompt
    assert "<design_docs>" in client.calls["skeptic"][0]["messages"][0]["content"]
    assert any("design docs" in (m := e.get("message", "")) and "ERD-5" in m for e in events), "trace shows which sections were used"

    findings, _, summary, _ = adjudicate(repo, out)
    (rec,) = summary.records
    assert rec.guidance_refs == ["ERD-5"] and "dropped unknown guidance IDs ['ERD-99']" in rec.notes
    assert findings[0].doc_refs == ["ERD-5"] and summary.knowledge["design_doc_sections"] > 0


def test_no_design_docs_means_no_block(repo, kb, monkeypatch):
    monkeypatch.setattr(engine, "HYPOTHESIS_UNITS", 1)
    client = FakeClient({"hypothesis": [final(HypothesisBatch(hypotheses=[]))]})
    engine.run(ctx_for(repo), client, lambda e: None, arch(), kb)
    assert "<design_docs>" not in client.calls["hypothesis"][0]["messages"][0]["content"]
