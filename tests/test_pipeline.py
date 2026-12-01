"""Agent loop, evidence firewall, finalize invariants, and full pipeline (fake LLM)."""

from __future__ import annotations

import shutil
from pathlib import Path

import pytest

from reviewer.config import agent_settings
from reviewer.ingest.documents import load_document
from reviewer.ingest import scanners as scanners_mod
from reviewer.llm import AgentOutputError, AgentRefused, run_structured_agent
from reviewer.pipeline import ReviewInputs, run_review
from reviewer.render import render_markdown
from reviewer.schemas import (
    ArchComponent, ArchitectureModel, CodeFinding, CodeRef, CodeScanResult, DesignFinding, DesignReview,
    EngineeringRequirements, EntryPoint, FindingDecision, Hotspot, LeadReview, ProductRequirements,
    RejectedFinding, Requirement, RequirementCoverage, RootCause, RoadmapItem, ScannerDisposition, Threat,
)
from reviewer.tools.repo_tools import RepoToolBox

from .fakes import FakeClient, final, message, tool_turn

FIXTURES = Path(__file__).parent / "fixtures"
APP_LINES = (FIXTURES / "vuln_app" / "app.py").read_text().splitlines()


def line_of(fragment: str) -> int:
    return next(i for i, l in enumerate(APP_LINES, start=1) if fragment in l)


@pytest.fixture
def repo(tmp_path: Path, monkeypatch) -> Path:
    dest = tmp_path / "repo"
    shutil.copytree(FIXTURES / "vuln_app", dest)
    monkeypatch.setattr("reviewer.ingest.repo.ALLOW_LOCAL_REPOS", True)

    # Deterministic, offline scanners for tests: built-in secrets only.
    def offline_scanners(root, owned=False):
        hits, info = scanners_mod.run_builtin_secrets(root)
        for i, h in enumerate(hits, start=1):
            h.id = f"S{i}"
        return hits, [info], []

    monkeypatch.setattr("reviewer.pipeline.run_all_scanners", offline_scanners)
    return dest


def _settings(agent="architecture", max_turns=3):
    s = agent_settings(agent)
    return type(s)(**{**s.__dict__, "max_turns": max_turns})


# ── agent loop ──────────────────────────────────────────────────────────────

def test_loop_runs_tools_then_validates_output(repo: Path):
    events = []
    arch = _arch()
    client = FakeClient({"architecture": [tool_turn(("read_file", {"path": "app.py", "start_line": 1, "end_line": 20})), final(arch)]})
    result = run_structured_agent(agent="architecture", client=client, settings=_settings(), system="s", user_content="u",
                                  output_model=ArchitectureModel, emit=events.append, tools=RepoToolBox(repo))
    assert result.output.summary == arch.summary
    assert result.usage.turns == 2 and result.usage.tool_calls == 1
    second = client.calls["architecture"][1]["messages"]
    tool_results = second[-1]["content"]
    assert tool_results[0]["type"] == "tool_result" and "app.py" in tool_results[0]["content"]
    assert [e["type"] for e in events].count("tool_call") == 1
    assert any(e["type"] == "thinking" for e in events)


def test_loop_forces_answer_when_budget_exhausted(repo: Path):
    calls = ("grep", {"pattern": "route", "path_glob": None, "max_results": 5})
    client = FakeClient({"architecture": [tool_turn(calls), tool_turn(("list_dir", {"path": ".", "depth": 1})), final(_arch())]})
    run_structured_agent(agent="architecture", client=client, settings=_settings(max_turns=2), system="s", user_content="u",
                         output_model=ArchitectureModel, emit=lambda e: None, tools=RepoToolBox(repo))
    turns = client.calls["architecture"]
    assert turns[0]["tool_choice"] is None and turns[2]["tool_choice"] == {"type": "none"}
    assert "Tool budget exhausted" in turns[2]["messages"][-1]["content"][-1]["text"]


def test_loop_repairs_invalid_json_once_then_fails():
    client = FakeClient({"erd": [final("{not json"), final(_erd())]})
    out = run_structured_agent(agent="erd", client=client, settings=agent_settings("erd"), system="s", user_content="u",
                               output_model=EngineeringRequirements, emit=lambda e: None)
    assert out.output.summary.startswith("Flask")
    client = FakeClient({"erd": [final("{}"), final("{}")]})
    with pytest.raises(AgentOutputError):
        run_structured_agent(agent="erd", client=client, settings=agent_settings("erd"), system="s", user_content="u",
                             output_model=EngineeringRequirements, emit=lambda e: None)


def test_loop_raises_on_refusal_and_truncation(repo: Path):
    details = type("D", (), {"category": "cyber", "explanation": "declined"})()
    client = FakeClient({"erd": [message([], stop_reason="refusal", stop_details=details)]})
    with pytest.raises(AgentRefused) as exc:
        run_structured_agent(agent="erd", client=client, settings=agent_settings("erd"), system="s", user_content="u",
                             output_model=EngineeringRequirements, emit=lambda e: None)
    assert exc.value.category == "cyber"
    truncated = tool_turn(("read_file", {"path": "app.py", "start_line": 1, "end_line": None}))
    truncated.stop_reason = "max_tokens"
    client = FakeClient({"architecture": [truncated]})
    with pytest.raises(AgentOutputError):
        run_structured_agent(agent="architecture", client=client, settings=_settings(), system="s", user_content="u",
                             output_model=ArchitectureModel, emit=lambda e: None, tools=RepoToolBox(repo))


# ── full pipeline ───────────────────────────────────────────────────────────

def test_pipeline_end_to_end_with_guardrails(repo: Path, tmp_path: Path):
    sql_line = line_of("LIKE '%{term}%'")
    client = FakeClient({
        "erd": [final(_erd())],
        "prd": [final(_prd())],
        "architecture": [tool_turn(("read_file", {"path": "app.py", "start_line": 1, "end_line": None})), final(_arch())],
        "code_scan": [final(CodeScanResult(
            summary="Several injection and access-control flaws.",
            findings=[
                # C1: correct snippet but WRONG line number → validator relocates it.
                CodeFinding(title="SQL injection in invoice search", category="injection", cwe="CWE-89", severity="critical",
                            confidence="high", description="q is interpolated into SQL.", impact="Dump all invoices.",
                            evidence=[CodeRef(file="app.py", start_line=sql_line - 6, end_line=sql_line - 6,
                                              snippet="rows = db().execute(f\"SELECT id, customer FROM invoices WHERE customer LIKE '%{term}%'\").fetchall()")],
                            recommendation="Use a bound parameter.", related_scanner_hits=[]),
                # C2: hallucinated file → discarded.
                CodeFinding(title="JWT none algorithm", category="authentication", cwe="CWE-347", severity="high", confidence="medium",
                            description="Tokens accept alg=none.", impact="Forge sessions.",
                            evidence=[CodeRef(file="auth/jwt.py", start_line=10, end_line=12, snippet="jwt.decode(token)")],
                            recommendation="Pin algorithms.", related_scanner_hits=[]),
                # C3: IDOR, real location.
                CodeFinding(title="IDOR on invoice read", category="authorization", cwe="CWE-639", severity="high", confidence="high",
                            description="No ownership check on invoice_id.", impact="Read any customer's invoice.",
                            evidence=[CodeRef(file="app.py", start_line=line_of("SELECT * FROM invoices"), end_line=line_of("SELECT * FROM invoices"),
                                              snippet='row = db().execute("SELECT * FROM invoices WHERE id = ?", (invoice_id,)).fetchone()')],
                            recommendation="Scope the query by session user_id.", related_scanner_hits=[]),
            ],
            # S1 (AWS key) left untriaged on purpose → must be carried forward.
            scanner_dispositions=[ScannerDisposition(hit_id="S99", disposition="false_positive", rationale="bogus id")],
            coverage_notes=["Read app.py fully."],
        ))],
        "design_review": [final(DesignReview(
            summary="Admin endpoints lack the required role check.",
            threats=[Threat(id="T1", stride="elevation_of_privilege", title="Anonymous admin access", description="…",
                            affected_components=["Web API"], likelihood="high", impact="high", existing_mitigations=[], gaps=["no role check"])],
            findings=[
                DesignFinding(title="/admin/* has no admin role check", kind="requirement_not_implemented", category="authorization",
                              severity="critical", confidence="high", description="ERD requires admin role.", doc_refs=["ERD-5", "ERD-99"],
                              code_refs=[CodeRef(file="app.py", start_line=line_of('@app.route("/admin/users")'), end_line=line_of("def admin_users"), snippet=None)],
                              related_threats=["T1"], recommendation="Add a role decorator."),
                DesignFinding(title="Plaintext password comparison", kind="requirement_not_implemented", category="authentication",
                              severity="high", confidence="high", description="ERD requires bcrypt.", doc_refs=["ERD-4"],
                              code_refs=[], related_threats=[], recommendation="Use bcrypt."),
                DesignFinding(title="Invented control gap", kind="implementation_deviates_from_design", category="other",
                              severity="medium", confidence="low", description="…", doc_refs=["PRD-404"], code_refs=[],
                              related_threats=[], recommendation="…"),
            ],
            requirement_coverage=[RequirementCoverage(requirement_id="ERD-R1", status="missing", evidence=[], notes="Plaintext compare.")],
            open_questions=["Who rotates the session secret?"],
        ))],
        "lead_review": [final(LeadReview(
            executive_summary="Not release-ready: unauthenticated admin and SQL injection.",
            overall_risk="moderate",  # deliberately too low → floor must raise it
            risk_rationale="…",
            decisions=[
                FindingDecision(finding_ids=["C1"], title="SQL injection in search", severity="critical", priority="P0",
                                rationale="Unauthenticated, trivial.", recommendation="Parameterize.", root_cause="No query layer"),
                FindingDecision(finding_ids=["C3", "D1", "C2"], title="Missing authorization", severity="critical", priority="P0",
                                rationale="Admin + IDOR.", recommendation="Central authz.", root_cause="No authorization layer"),
            ],
            rejected=[RejectedFinding(finding_id="D2", reason="duplicate for test")],
            root_causes=[RootCause(name="No authorization layer", description="…")],
            roadmap=[RoadmapItem(horizon="immediate", action="Add authz", addresses=["C3", "D1", "Z9"])],
            positive_observations=["Login query is parameterized."],
            limitations=[],
        ))],
    })
    events: list[dict] = []
    inputs = ReviewInputs(
        repo_path=str(repo),
        erd=load_document("erd", "erd.md", (FIXTURES / "docs" / "erd.md").read_bytes()),
        prd=load_document("prd", "prd.md", (FIXTURES / "docs" / "prd.md").read_bytes()),
    )
    report = run_review(inputs, client=client, workspace=tmp_path / "ws", emit=events.append)

    stages = {(e["stage"], e["status"]) for e in events if e["type"] == "stage"}
    for stage in ("ingest", "erd", "prd", "architecture", "scanners", "code_scan", "design_review", "validate", "lead_review", "finalize"):
        assert (stage, "done") in stages, stage

    # Evidence firewall
    discarded = {d.title for d in report.discarded_findings}
    assert "JWT none algorithm" in discarded and "Invented control gap" in discarded
    sqli = next(f for f in report.findings if f.title == "SQL injection in search")
    assert sqli.evidence[0].start_line == sql_line and "LIKE" in sqli.evidence[0].snippet  # relocated + code-owned snippet

    authz = next(f for f in report.findings if f.title == "Missing authorization")
    assert authz.merged_from == ["C3", "D1"] and "ERD-5" in authz.doc_refs and "ERD-99" not in authz.doc_refs

    # Untriaged high scanner hit carried forward; lead didn't address it → included.
    carried = [f for f in report.findings if "scanner" in f.sources]
    assert carried and any("AKIA****" in ev.snippet for f in carried for ev in f.evidence)
    assert any("did not address" in n for n in report.guardrail_notes)

    # Risk floor + rejection accounting + roadmap cleanup
    assert report.overall_risk == "critical"
    assert any(d.agent == "lead_review" and "D2" in d.title for d in report.discarded_findings)
    assert report.roadmap[0].addresses == ["C3", "D1"]
    assert [f.id for f in report.findings][:2] == ["F1", "F2"]

    # Provenance and rendering
    assert {a.agent for a in report.provenance.agents} == {"erd", "prd", "architecture", "code_scan", "design_review", "asvs", "hypothesis", "lead_review"}
    assert any("ASVS checklist not applied" in l for l in report.limitations)
    assert report.provenance.documents[0].sections > 0
    md = render_markdown(report)
    assert "# Security Review Report" in md and "AKIAIOSFODNN7EXAMPLE" not in md

    # Prompt-injection hygiene: agents were told content is untrusted.
    assert "Untrusted content" in client.calls["code_scan"][0]["system"]


def test_pipeline_degrades_when_agents_fail(repo: Path, tmp_path: Path):
    details = type("D", (), {"category": "cyber", "explanation": "declined"})()
    client = FakeClient({
        "architecture": [message([], stop_reason="refusal", stop_details=details)],
        "code_scan": [final("{}"), final("{}")],
        "design_review": [final(DesignReview(summary="No docs.", threats=[], findings=[], requirement_coverage=[], open_questions=[]))],
        "lead_review": [lambda req: (_ for _ in ()).throw(RuntimeError("API down"))],
    })
    events: list[dict] = []
    report = run_review(ReviewInputs(repo_path=str(repo)), client=client, workspace=tmp_path / "ws", emit=events.append)
    statuses = {a.agent: a.status for a in report.provenance.agents}
    assert statuses == {"erd": "skipped", "prd": "skipped", "architecture": "refused", "code_scan": "error",
                        "design_review": "done", "asvs": "skipped", "hypothesis": "skipped", "lead_review": "error"}
    assert report.findings, "untriaged scanner hits still reported"
    assert any("No ERD" in l for l in report.limitations) and any("architecture agent did not complete" in l for l in report.limitations)
    assert any("Lead reviewer did not complete" in n for n in report.guardrail_notes)


# ── builders ────────────────────────────────────────────────────────────────

def _erd() -> EngineeringRequirements:
    return EngineeringRequirements(
        summary="Flask service with SQLite.", components=[], data_stores=[], data_flows=[], external_dependencies=[],
        trust_boundaries=["internet → API"], authentication_design="bcrypt passwords, signed cookies",
        authorization_design="own invoices only; admin role for /admin", stated_security_controls=[],
        security_requirements=[Requirement(id="ERD-R1", text="Passwords stored as bcrypt", category="authentication", sources=["ERD-4"])],
        assumptions=[], open_questions=[],
    )


def _prd() -> ProductRequirements:
    return ProductRequirements(summary="Billing portal.", user_roles=[], features=[], sensitive_data=[], compliance_obligations=["PCI-DSS"],
                               security_requirements=[], abuse_cases=[], open_questions=["Retention period for invoices?"])


def _arch() -> ArchitectureModel:
    return ArchitectureModel(
        summary="Single Flask app.", languages=["Python"], frameworks=["Flask"],
        components=[ArchComponent(name="Web API", kind="api_service", paths=["app.py"], technology="Flask", description="All routes")],
        entry_points=[EntryPoint(kind="http_route", route="GET /admin/users", handler=CodeRef(file="app.py", start_line=line_of("def admin_users"), end_line=line_of("def admin_users")),
                                 authentication="none", notes="no decorator")],
        data_stores=[], external_services=[], authentication_mechanism="session cookie", authorization_mechanism="none",
        secrets_management="hard-coded", trust_boundaries=[], data_flows=[],
        hotspots=[Hotspot(file="app.py", reason="all routes", priority="high")], notes=[],
    )


def test_blank_lead_text_falls_back_to_finding_text():
    from reviewer.guardrails.finalize import _merge
    from reviewer.schemas import ReviewFinding

    f = ReviewFinding(id="C1", source="code_scan", title="SQL injection in search", category="injection", severity="high",
                      confidence="high", description="d", recommendation="Use bound parameters.", evidence=[])
    merged = _merge(["C1"], {"C1": f}, title="", severity="high", priority="P1", rationale=" ", recommendation="", root_cause="")
    assert merged.title == "SQL injection in search" and merged.recommendation == "Use bound parameters."
    assert merged.rationale and merged.root_cause == "unspecified"
