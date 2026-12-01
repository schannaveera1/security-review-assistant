"""Passive-only policy: no active testing, enforced at startup, at runtime, and in the report."""

from __future__ import annotations

import shutil
from pathlib import Path

import pytest

from reviewer.config import agent_settings, load_prompt
from reviewer.guardrails.policy import LIVE_VERIFICATION_NOTE, PASSIVE_TOOLS, PolicyViolation, assert_passive_tools
from reviewer.llm import run_structured_agent
from reviewer.pipeline import ReviewInputs, run_review
from reviewer.render import render_markdown
from reviewer.schemas import ArchitectureModel, CodeScanResult, DesignReview, LeadReview
from reviewer.tools.repo_tools import TOOL_DEFS, RepoToolBox

from .fakes import FakeClient, final, tool_turn
from .test_pipeline import _arch

FIXTURES = Path(__file__).parent / "fixtures"


@pytest.fixture
def repo(tmp_path: Path, monkeypatch) -> Path:
    dest = tmp_path / "repo"
    shutil.copytree(FIXTURES / "vuln_app", dest)
    monkeypatch.setattr("reviewer.ingest.repo.ALLOW_LOCAL_REPOS", True)
    monkeypatch.setattr("reviewer.pipeline.run_all_scanners", lambda root, owned=False: ([], [], []))
    return dest


def test_every_agent_tool_is_passive():
    assert set(TOOL_DEFS) <= set(PASSIVE_TOOLS)
    with pytest.raises(PolicyViolation, match="http_get"):
        assert_passive_tools([*TOOL_DEFS, "http_get"])


def test_review_refuses_to_start_if_a_network_tool_is_added(repo, tmp_path, monkeypatch):
    monkeypatch.setitem(TOOL_DEFS, "http_get", {"name": "http_get", "description": "send a request", "input_schema": {}})
    events: list[dict] = []
    with pytest.raises(PolicyViolation, match="Active testing"):
        run_review(ReviewInputs(repo_path=str(repo)), client=FakeClient({}), workspace=tmp_path / "ws", emit=events.append)
    assert not [e for e in events if e["type"] == "stage"], "no work may start before the policy check passes"


def test_model_request_for_a_non_passive_tool_is_blocked_and_logged(repo):
    events: list[dict] = []
    client = FakeClient({"architecture": [tool_turn(("http_request", {"url": "https://prod.example.com/admin"})), final(_arch())]})
    run_structured_agent(agent="architecture", client=client, settings=agent_settings("architecture"), system="s",
                         user_content="u", output_model=ArchitectureModel, emit=events.append, tools=RepoToolBox(repo))
    blocked = [e for e in events if e["type"] == "policy" and e["status"] == "blocked"]
    assert blocked and blocked[0]["tool"] == "http_request"
    tool_result = client.calls["architecture"][1]["messages"][-1]["content"][0]
    assert tool_result["is_error"] and "BLOCKED by passive-only policy" in tool_result["content"]


def test_ollama_path_blocks_non_passive_tools_too(repo, monkeypatch):
    from .test_ollama import client_with, reply

    monkeypatch.setattr("reviewer.config.PROVIDER", "ollama")
    monkeypatch.setattr("reviewer.config.DEFAULT_MODEL", "gemma4:12b")
    monkeypatch.setattr("reviewer.config.OLLAMA_NUM_PREDICT", 8192)
    client, session = client_with(chat=[reply(tool_calls=[("run_exploit", {"target": "10.0.0.5"})]), reply("done"), reply("Notes: blocked tool; nothing else."), reply(_arch().model_dump_json())])
    events: list[dict] = []
    run_structured_agent(agent="architecture", client=client, settings=agent_settings("architecture"), system="s",
                         user_content="u", output_model=ArchitectureModel, emit=events.append, tools=RepoToolBox(repo))
    assert any(e["type"] == "policy" and e["tool"] == "run_exploit" for e in events)
    tool_msg = next(m for m in session.chat_payloads[1]["messages"] if m["role"] == "tool")
    assert "BLOCKED by passive-only policy" in tool_msg["content"]


def test_toolbox_itself_rejects_non_passive_tools(repo):
    out, err = RepoToolBox(repo).execute("port_scan", {"host": "10.0.0.5"})
    assert err and "passive-only policy" in out


def test_prompts_and_report_state_passive_mode(repo, tmp_path):
    assert "Passive review only" in load_prompt("code_scan") and "must not test, probe" in load_prompt("skeptic")
    client = FakeClient({
        "architecture": [final(_arch())],
        "code_scan": [final(CodeScanResult(summary="none", findings=[], scanner_dispositions=[], coverage_notes=[]))],
        "design_review": [final(DesignReview(summary="ok", threats=[], findings=[], requirement_coverage=[], open_questions=[]))],
        "lead_review": [final(LeadReview(executive_summary="ok", overall_risk="low", risk_rationale="…", decisions=[], rejected=[],
                                         root_causes=[], roadmap=[], positive_observations=[], limitations=[]))],
    })
    events: list[dict] = []
    report = run_review(ReviewInputs(repo_path=str(repo), asvs_level=0), client=client, workspace=tmp_path / "ws", emit=events.append)
    assert events[0]["type"] == "policy" and events[0]["status"] == "enforced"
    assert report.provenance.testing_mode == "passive"
    assert LIVE_VERIFICATION_NOTE in report.limitations
    assert "**Testing mode:** passive" in render_markdown(report)
