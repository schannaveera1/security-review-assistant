"""Code-side triage: dependency advisories per package, fallback titles, evidence correlation."""

from __future__ import annotations

import json
import shutil
import subprocess
from pathlib import Path

import pytest

from reviewer.agents._base import ReviewContext, scanner_summary
from reviewer.guardrails.correlate import correlate, describe
from reviewer.guardrails.evidence import validate_findings
from reviewer.guardrails.finalize import finalize_report
from reviewer.ingest import scanners as scanners_mod
from reviewer.ingest.inventory import build_inventory
from reviewer.ingest.scanners import ScannerHit
from reviewer.schemas import (
    CodeFinding, CodeRef, CodeScanResult, FindingDecision, LeadReview, Provenance, ReviewFinding, ScannerDisposition,
    ValidatedRef,
)

FIXTURES = Path(__file__).parent / "fixtures"


@pytest.fixture
def repo(tmp_path: Path) -> Path:
    dest = tmp_path / "repo"
    shutil.copytree(FIXTURES / "vuln_app", dest)
    return dest


def dep(i, vid, sev, aliases, fixed, package="flask", version="0.12.2", line=1):
    return ScannerHit(scanner="osv-scanner", rule_id=vid, severity=sev, message=f"{package}@{version}: issue {vid}",
                      file="requirements.txt", start_line=line, end_line=line, category="dependency",
                      package=package, version=version, aliases=[vid, *aliases], fixed=fixed, id=f"S{i}")


# ── dependencies ────────────────────────────────────────────────────────────

def test_osv_output_keeps_package_aliases_and_fixed_versions(repo, monkeypatch):
    report = {"results": [{"source": {"path": str(repo / "requirements.txt")}, "packages": [{
        "package": {"name": "flask", "version": "0.12.2", "ecosystem": "PyPI"},
        "vulnerabilities": [{
            "id": "GHSA-562c-5r94-xh97", "aliases": ["CVE-2018-1000656", "PYSEC-2018-66"], "summary": "DoS via JSON",
            "database_specific": {"severity": "HIGH", "cwe_ids": ["CWE-20"]},
            "affected": [{"package": {"name": "Flask", "ecosystem": "PyPI"},
                          "ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "0"}, {"fixed": "0.12.3"}]}]}],
        }],
    }]}]}
    monkeypatch.setattr(scanners_mod.shutil, "which", lambda name: "/usr/bin/osv-scanner")
    monkeypatch.setattr(scanners_mod, "_run", lambda cmd, **kw: subprocess.CompletedProcess(cmd, 1, json.dumps(report), ""))
    monkeypatch.setattr(scanners_mod, "_version", lambda *a: "test")
    (hit,), info = scanners_mod.run_osv_scanner(repo)
    assert info.status == "ok" and hit.package == "flask" and hit.version == "0.12.2"
    assert hit.aliases == ["GHSA-562c-5r94-xh97", "CVE-2018-1000656", "PYSEC-2018-66"] and hit.fixed == ["0.12.3"]
    assert hit.severity == "high" and hit.start_line == 1


def test_advisories_become_one_finding_per_package(repo):
    hits = [
        dep(1, "GHSA-aaaa", "high", ["CVE-2018-1"], ["0.12.3"]),
        dep(2, "PYSEC-2018-1", "medium", ["CVE-2018-1"], ["0.12.3"]),          # same vuln, other ID, no severity
        dep(3, "GHSA-bbbb", "critical", ["CVE-2019-2"], ["1.0", "0.12.5"]),     # two fixed branches
        dep(4, "GHSA-cccc", "medium", [], []),                                   # no fix published
        dep(5, "GHSA-dddd", "high", ["CVE-2018-3"], ["2.20.0"], package="requests", version="2.19.0", line=2),
        ScannerHit(scanner="semgrep", rule_id="sqli", severity="high", message="SQL", file="app.py", start_line=39, end_line=39, id="S6"),
    ]
    code = CodeScanResult(summary="", findings=[], coverage_notes=[], scanner_dispositions=[
        ScannerDisposition(hit_id="S1", disposition="false_positive", rationale="model guessed")])
    out = validate_findings(repo, code, None, hits, set())
    pkgs = {f.id: f for f in out.findings if f.id.startswith("P")}
    flask = next(f for f in pkgs.values() if "flask" in f.title)
    assert flask.title == "Vulnerable dependency: flask 0.12.2 (3 known advisories: 1 critical, 1 high, 1 medium)"
    assert flask.severity == "critical" and flask.confidence == "medium" and flask.scanner_hits == ["S1", "S2", "S3", "S4"]
    assert "to 0.12.5 or later" in flask.recommendation and "1 advisory(ies) have no published fix" in flask.recommendation
    assert flask.evidence[0].snippet == "flask==0.12.2" and "CVE-2018-1" in flask.description
    assert len(pkgs) == 2 and not any(f.id.startswith("U") and f.category == "dependency" for f in out.findings)
    assert any(f.id == "U1" and f.scanner_hits == ["S6"] for f in out.findings), "code hits still carried forward"
    assert not out.false_positive_hits and any("triaged by code per package" in n for n in out.notes)


def test_code_scan_prompt_summarizes_dependencies_in_one_line(repo):
    hits = [dep(1, "GHSA-aaaa", "high", [], []), ScannerHit(scanner="semgrep", rule_id="sqli", severity="high",
                                                            message="SQL", file="app.py", start_line=39, end_line=39, id="S2")]
    ctx = ReviewContext(repo_root=repo, repo_url=None, commit_sha=None, inventory=build_inventory(repo), scanner_hits=hits)
    text = scanner_summary(ctx, include_dependencies=False)
    assert "[S2]" in text and "[S1]" not in text and "1 hit(s) in 1 package(s) (flask 0.12.2)" in text
    assert "[S1]" in scanner_summary(ctx)


# ── titles ──────────────────────────────────────────────────────────────────

def test_blank_titles_get_a_title_from_the_description(repo):
    sql = 'rows = db().execute(f"SELECT id, customer FROM invoices WHERE customer LIKE'
    n = next(i for i, l in enumerate((repo / "app.py").read_text().splitlines(), start=1) if sql in l)
    code = CodeScanResult(summary="", coverage_notes=[], scanner_dispositions=[], findings=[CodeFinding(
        title="  ", category="injection", cwe=None, severity="critical", confidence="high",
        description="The search route builds SQL with an f-string. Anyone can dump the database.",
        impact="", recommendation="Bind parameters.", evidence=[CodeRef(file="app.py", start_line=n, end_line=n, snippet=sql)],
        related_scanner_hits=[])])
    (f,) = validate_findings(repo, code, None, [], set()).findings
    assert f.title == "Injection: The search route builds SQL with an f-string"


# ── correlation ─────────────────────────────────────────────────────────────

def rf(id_, cat, refs, source="code_scan", hits=(), sev="high"):
    return ReviewFinding(id=id_, source=source, title=f"{id_} title", category=cat, severity=sev, confidence="high",
                         description=id_, recommendation=f"fix {id_}", scanner_hits=list(hits),
                         evidence=[ValidatedRef(file="app.py", start_line=a, end_line=b, snippet="x") for a, b in refs])


def test_correlation_merges_only_unambiguous_duplicates():
    fs = [
        rf("C1", "injection", [(38, 39)], hits=["S2"]),
        rf("H5", "injection", [(39, 39)], source="hypothesis"),
        rf("A1", "injection", [(39, 39)], source="asvs"),
        rf("C3", "secrets", [(8, 9)]),
        rf("D1", "authentication", [(8, 8)], source="design_review"),             # same pinpoint line, other category
        rf("A3", "authentication", [(19, 26)], source="asvs"),                     # login handler: distinct issues …
        rf("A5", "authentication", [(18, 25)], source="asvs"),
        rf("H8", "authentication", [(18, 25)], source="hypothesis"),
        rf("U1", "injection", [(50, 51)], source="scanner", hits=["S7"]),
        rf("C2", "injection", [(10, 40)], hits=["S7"]),                            # … tied only by a scanner hit
    ]
    corr = correlate(fs)
    assert sorted(map(sorted, corr.groups)) == [["A1", "C1", "H5"], ["C2", "U1"], ["C3", "D1"]]
    assert [sorted(g) for g in corr.related] == [["A3", "A5", "H8"]], "same handler is a hint, not a merge"
    text = describe(corr, {f.id: f for f in fs})
    assert "SAME ISSUE" in text and "POSSIBLY RELATED" in text


def _prov():
    return Provenance(repo_url=None, repo_ref=None, commit_sha=None, documents=[], scanners=[], agents=[], started_at="", finished_at="")


def test_finalize_folds_undecided_group_members_into_the_leads_decision():
    fs = [rf("C1", "injection", [(39, 39)]), rf("H5", "injection", [(39, 39)], source="hypothesis"),
          rf("A1", "injection", [(39, 39)], source="asvs", sev="medium"),
          rf("D3", "authorization", [(29, 34)], source="design_review"), rf("A8", "authorization", [(29, 34)], source="asvs")]
    groups = correlate(fs).groups
    lead = LeadReview(executive_summary="s", overall_risk="high", risk_rationale="r", rejected=[], root_causes=[], roadmap=[],
                      positive_observations=[], limitations=[], decisions=[FindingDecision(
                          finding_ids=["C1"], title="SQL injection in search", severity="critical", priority="P0",
                          rationale="r", recommendation="bind", root_cause="string SQL")])
    report = finalize_report(lead=lead, findings=fs, design=None, architecture=None, discarded=[], false_positive_hits=[],
                             validation_notes=[], limitations=[], open_questions=[], provenance=_prov(), groups=groups)
    by_title = {f.title: f for f in report.findings}
    assert by_title["SQL injection in search"].merged_from == ["C1", "H5", "A1"]
    assert len(report.findings) == 3, "D3 and A8 are only 'possibly related': listed separately"

    report = finalize_report(lead=None, findings=fs[:3], design=None, architecture=None, discarded=[], false_positive_hits=[],
                             validation_notes=[], limitations=[], open_questions=[], provenance=_prov(), groups=groups)
    (f,) = report.findings
    assert sorted(f.merged_from) == ["A1", "C1", "H5"] and "Merged by code" in f.rationale


def test_transitive_packages_are_labelled_and_never_merged_by_location(repo):
    # osv-scanner resolves the dependency tree: urllib3/certifi are not in requirements.txt.
    lines = (repo / "requirements.txt").read_text().splitlines()
    direct = dep(1, "GHSA-f1", "high", ["CVE-1"], ["0.12.3"])
    trans = [dep(2, "GHSA-u1", "high", ["CVE-2"], ["1.24.2"], package="urllib3", version="1.23.0"),
             dep(3, "GHSA-c1", "critical", ["CVE-3"], ["2026.10.18"], package="certifi", version="2026.7.22")]
    for h in trans:
        h.direct = False
    out = validate_findings(repo, None, None, [direct, *trans], set())
    by = {f.title.split(":")[1].split()[0]: f for f in out.findings}
    assert by["flask"].title.startswith("Vulnerable dependency") and by["flask"].evidence[0].snippet == lines[0]
    assert by["urllib3"].title.startswith("Vulnerable transitive dependency") and not by["urllib3"].evidence
    assert "not declared in requirements.txt" in by["urllib3"].description and "pin urllib3>=1.24.2" in by["urllib3"].recommendation
    assert correlate(out.findings).groups == [], "different packages are never 'the same issue'"


def test_manifest_line_matches_exact_package_names():
    lines = ["flask==0.12.2", "requests==2.19.0", "# urllib3 is transitive", "Jinja2>=2.10"]
    assert scanners_mod._manifest_line(lines, "flask") == 1 and scanners_mod._manifest_line(lines, "jinja2") == 4
    assert scanners_mod._manifest_line(lines, "urllib3") is None and scanners_mod._manifest_line(lines, "ask") is None
