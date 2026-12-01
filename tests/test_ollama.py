"""Ollama provider: HTTP client, two-phase agent loop, context safety, schemas, pipeline."""

from __future__ import annotations

import json
import shutil
from pathlib import Path

import pytest
import requests

from reviewer.ingest import scanners as scanners_mod
from reviewer.ingest.documents import load_document, load_text_document
from reviewer.llm import AgentOutputError, OllamaClient, OllamaError, run_structured_agent
from reviewer.llm.ollama import is_loopback, normalize_host
from reviewer.llm.schema import schema_brief, strict_schema
from reviewer.pipeline import ReviewInputs, run_review
from reviewer.schemas import ArchitectureModel, CodeScanResult, DesignReview, EngineeringRequirements, LeadReview
from reviewer.config import agent_settings
from reviewer.tools.repo_tools import RepoToolBox

from .test_pipeline import _arch, _erd

FIXTURES = Path(__file__).parent / "fixtures"


# ── fake Ollama daemon (HTTP level) ─────────────────────────────────────────

class FakeResponse:
    def __init__(self, status: int, data: dict):
        self.status_code, self._data = status, data
        self.text = json.dumps(data)

    def json(self):
        return self._data


class FakeSession:
    """Stands in for requests.Session: serves /api/show, /api/version, and scripted /api/chat."""

    def __init__(self, *, capabilities=("completion", "tools", "thinking"), context_length=131072, chat=None, models=("gemma4:12b",)):
        self.trust_env = True
        self.capabilities, self.context_length, self.models = list(capabilities), context_length, set(models)
        self.chat_script = list(chat or [])
        self.chat_payloads: list[dict] = []

    def request(self, method, url, json=None, timeout=None):
        path = url.split("11434", 1)[1]
        if path == "/api/version":
            return FakeResponse(200, {"version": "0.40.16"})
        if path == "/api/show":
            if json["model"] not in self.models:
                return FakeResponse(404, {"error": f"model '{json['model']}' not found"})
            return FakeResponse(200, {"capabilities": self.capabilities, "details": {"parameter_size": "12B", "quantization_level": "Q4_K_M"},
                                      "model_info": {"general.architecture": "gemma4", "gemma4.context_length": self.context_length}})
        if path == "/api/chat":
            self.chat_payloads.append(__import__("copy").deepcopy(json))
            item = self.chat_script.pop(0)
            return item(json) if callable(item) else FakeResponse(200, item)
        raise AssertionError(path)


def reply(content: str = "", tool_calls=None, thinking=None, done_reason="stop"):
    msg = {"role": "assistant", "content": content}
    if tool_calls:
        msg["tool_calls"] = [{"function": {"name": n, "arguments": a}} for n, a in tool_calls]
    if thinking:
        msg["thinking"] = thinking
    return {"message": msg, "done_reason": done_reason, "prompt_eval_count": 1200, "eval_count": 300}


def client_with(**kw) -> tuple[OllamaClient, FakeSession]:
    session = FakeSession(**kw)
    return OllamaClient(host="http://127.0.0.1:11434", session=session), session


@pytest.fixture(autouse=True)
def ollama_provider(monkeypatch):
    """Pin the provider so these tests don't depend on REVIEW_PROVIDER in the environment."""
    monkeypatch.setattr("reviewer.config.PROVIDER", "ollama")
    monkeypatch.setattr("reviewer.config.DEFAULT_MODEL", "gemma4:12b")
    monkeypatch.setattr("reviewer.config.OLLAMA_NUM_PREDICT", 8192)


@pytest.fixture
def repo(tmp_path: Path) -> Path:
    dest = tmp_path / "repo"
    shutil.copytree(FIXTURES / "vuln_app", dest)
    return dest


def _settings(agent: str, **kw):
    s = agent_settings(agent)
    return type(s)(**{**s.__dict__, **kw})


# ── client basics ───────────────────────────────────────────────────────────

def test_host_normalization_and_loopback_proxy_policy():
    assert normalize_host("0.0.0.0:11434") == "http://127.0.0.1:11434"
    assert normalize_host("localhost") == "http://localhost:11434"
    assert is_loopback("http://127.0.0.1:11434") and is_loopback("http://[::1]:11434") and not is_loopback("http://gpu-box:11434")
    assert OllamaClient(host="http://127.0.0.1:11434", session=requests.Session()).session.trust_env is False
    assert OllamaClient(host="http://gpu-box.internal:11434", session=requests.Session()).session.trust_env is True


def test_model_info_budget_and_errors():
    client, _ = client_with(context_length=8192)
    info = client.model_info("gemma4:12b")
    assert info.capabilities == {"completion", "tools", "thinking"} and info.context_length == 8192
    assert client.budget("gemma4:12b").context_tokens == 8192          # capped by the model's max
    big, _ = client_with(context_length=131072)
    assert big.budget("gemma4:12b").context_tokens == 65536             # capped by REVIEW_OLLAMA_NUM_CTX
    with pytest.raises(OllamaError, match="ollama pull nope:1b"):
        client.model_info("nope:1b")

    class Down(FakeSession):
        def request(self, *a, **k):
            raise requests.ConnectionError("refused")
    with pytest.raises(OllamaError, match="ollama serve"):
        OllamaClient(host="http://127.0.0.1:11434", session=Down()).model_info("gemma4:12b")
    health = OllamaClient(host="http://127.0.0.1:11434", session=Down()).health("gemma4:12b")
    assert health["reachable"] is False and "ollama serve" in health["error"]


def test_strict_schema_is_self_contained_and_fully_required():
    schema = strict_schema(ArchitectureModel)
    text = json.dumps(schema)
    assert "$ref" not in text and "$defs" not in text
    ep = schema["properties"]["entry_points"]["items"]
    assert ep["additionalProperties"] is False and set(ep["required"]) == set(ep["properties"])
    assert set(ep["properties"]["handler"]["required"]) == {"file", "start_line", "end_line", "snippet"}
    brief = schema_brief(ArchitectureModel)
    assert "- entry_points: list of object (EntryPoint) with:" in brief
    assert '"required" | "optional" | "none" | "unknown"' in brief and "Repository-relative path" in brief


# ── agent loop ──────────────────────────────────────────────────────────────

def test_two_phase_loop_explores_with_tools_then_answers_with_format(repo: Path):
    client, session = client_with(chat=[
        reply(tool_calls=[("read_file", {"path": "app.py", "start_line": 1, "end_line": 30})], thinking="look at routes"),
        reply("I have enough context."),
        reply("Notes: app.py:39 builds SQL with an f-string; /admin routes have no auth decorator."),
        reply(_arch().model_dump_json()),
    ])
    events = []
    out = run_structured_agent(agent="architecture", client=client, settings=_settings("architecture"), system="SYS",
                               user_content="task", output_model=ArchitectureModel, emit=events.append, tools=RepoToolBox(repo))
    assert out.output.summary == "Single Flask app." and out.usage.tool_calls == 1 and out.usage.turns == 4
    explore, _, notes, final = session.chat_payloads
    assert "format" not in notes and "tools" not in notes and notes["think"] is True   # scratchpad: think, no schema
    assert "working notes" in notes["messages"][-1]["content"]
    assert any(m["role"] == "assistant" and m["content"].startswith("Notes: app.py:39") for m in final["messages"])
    assert any(e["type"] == "notes" for e in events)
    assert "tools" in explore and "format" not in explore
    assert "format" in final and "tools" not in final and final["format"]["properties"]["entry_points"]
    assert final["options"]["num_ctx"] == 65536 and final["stream"] is False
    assert explore["think"] is True and final["think"] is False   # think while exploring, answer with grammar enforced
    tool_msg = next(m for m in final["messages"] if m["role"] == "tool")
    assert tool_msg["tool_name"] == "read_file" and "AKIA****" in tool_msg["content"]
    assert "## Response format" in final["messages"][0]["content"]
    assert any(e["type"] == "thinking" for e in events)


def test_exploration_reply_that_is_already_valid_json_is_accepted(repo: Path):
    client, session = client_with(chat=[reply(_arch().model_dump_json())])
    out = run_structured_agent(agent="architecture", client=client, settings=_settings("architecture"), system="S",
                               user_content="task", output_model=ArchitectureModel, emit=lambda e: None, tools=RepoToolBox(repo))
    assert out.output.frameworks == ["Flask"] and len(session.chat_payloads) == 1


def test_model_without_tool_support_skips_exploration(repo: Path):
    client, session = client_with(capabilities=("completion",), chat=[reply("Notes: single Flask app."), reply(_arch().model_dump_json())])
    events = []
    run_structured_agent(agent="architecture", client=client, settings=_settings("architecture"), system="S",
                         user_content="task", output_model=ArchitectureModel, emit=events.append, tools=RepoToolBox(repo))
    notes, final = session.chat_payloads
    assert "tools" not in notes and "format" not in notes and "think" not in notes
    assert "tools" not in final and "format" in final and "think" not in final
    assert any("no tool-calling support" in e.get("message", "") for e in events)


def test_effort_low_turns_thinking_off_and_truncation_is_repaired():
    client, session = client_with(chat=[reply('{"summary": "cut', done_reason="length"), reply(_erd().model_dump_json())])
    out = run_structured_agent(agent="erd", client=client, settings=_settings("erd", effort="low"), system="S",
                               user_content="doc", output_model=EngineeringRequirements, emit=lambda e: None)
    assert out.output.summary.startswith("Flask")
    assert session.chat_payloads[0]["think"] is False
    assert "cut off" in session.chat_payloads[1]["messages"][-1]["content"]


def test_missing_text_fields_are_filled_only_after_repair_fails():
    from reviewer.schemas import ProductRequirements

    bad = {"summary": "s", "user_roles": [], "features": [], "sensitive_data": [], "compliance_obligations": [],
           "security_requirements": [], "open_questions": [],
           "abuse_cases": [{"actor": "Customer", "description": "enumerate invoices", "related_features": ["Invoice viewing"]}]}
    client, session = client_with(chat=[reply("Notes: one abuse case."), reply(json.dumps(bad)), reply(json.dumps(bad))])
    events = []
    out = run_structured_agent(agent="prd", client=client, settings=_settings("prd"), system="S", user_content="doc",
                               output_model=ProductRequirements, emit=events.append)
    assert out.output.abuse_cases[0].title == "" and out.output.abuse_cases[0].actor == "Customer"
    assert len(session.chat_payloads) == 3 and any("filled them with empty values" in e.get("message", "") for e in events)


def test_fill_never_invents_code_locations():
    from reviewer.llm.schema import fill_missing_text
    from reviewer.schemas import CodeFinding

    data = {"title": "t", "category": "injection", "severity": "high", "confidence": "low", "description": "d",
            "impact": "i", "recommendation": "r", "related_scanner_hits": [], "evidence": [{"file": "app.py"}]}
    filled = fill_missing_text(CodeFinding, data)
    assert filled["evidence"] == [{"file": "app.py"}] and "cwe" not in filled   # defaulted fields left to Pydantic
    with pytest.raises(Exception):
        CodeFinding.model_validate(filled)  # still invalid: no line numbers were invented


def test_single_call_agent_reasons_in_notes_before_formatting():
    client, session = client_with(chat=[reply("Notes: ERD-4 says bcrypt; ERD-5 says admin role.", thinking="weighing sections"),
                                        reply(_erd().model_dump_json())])
    events = []
    out = run_structured_agent(agent="erd", client=client, settings=_settings("erd"), system="S", user_content="doc",
                               output_model=EngineeringRequirements, emit=events.append)
    assert out.output.summary.startswith("Flask")
    notes, final = session.chat_payloads
    assert notes["think"] is True and "format" not in notes
    assert final["think"] is False and "format" in final
    assert "working notes above" in final["messages"][-1]["content"]
    assert [e["text"] for e in events if e["type"] == "notes"] == ["Notes: ERD-4 says bcrypt; ERD-5 says admin role."]
    assert any(e["type"] == "thinking" for e in events)


def test_notes_skipped_for_low_effort_or_when_answer_can_think(monkeypatch):
    client, session = client_with(chat=[reply(_erd().model_dump_json())])
    run_structured_agent(agent="erd", client=client, settings=_settings("erd", effort="low"), system="S", user_content="doc",
                         output_model=EngineeringRequirements, emit=lambda e: None)
    assert len(session.chat_payloads) == 1
    monkeypatch.setattr("reviewer.llm.ollama.OLLAMA_THINK_ON_ANSWER", True)
    client, session = client_with(chat=[reply(_erd().model_dump_json())])
    run_structured_agent(agent="erd", client=client, settings=_settings("erd"), system="S", user_content="doc",
                         output_model=EngineeringRequirements, emit=lambda e: None)
    (only,) = session.chat_payloads
    assert only["think"] is True and "format" in only


def test_refuses_to_send_a_prompt_that_overflows_the_window():
    client, session = client_with(context_length=4096)
    with pytest.raises(AgentOutputError, match="REVIEW_OLLAMA_NUM_CTX"):
        run_structured_agent(agent="erd", client=client, settings=_settings("erd"), system="S",
                             user_content="x" * 60_000, output_model=EngineeringRequirements, emit=lambda e: None)
    assert session.chat_payloads == []  # nothing was sent


def test_elision_blanks_oldest_tool_outputs_first():
    from reviewer.llm.ollama import _ELIDED, _elide_to_fit, _tokens

    messages = [{"role": "system", "content": "s" * 300}, {"role": "user", "content": "u" * 300}]
    for i in range(4):
        messages += [{"role": "assistant", "content": "", "tool_calls": [{"function": {"name": "read_file", "arguments": {}}}]},
                     {"role": "tool", "tool_name": "read_file", "content": str(i) * 3000}]
    limit = _tokens(messages) - 1500
    assert _elide_to_fit(messages, limit) <= limit
    tool_contents = [m["content"] for m in messages if m["role"] == "tool"]
    assert tool_contents[0] == _ELIDED and tool_contents[-1] == "3" * 3000   # oldest elided, newest kept
    assert messages[0]["content"] == "s" * 300                                # system prompt never touched


def test_small_window_scales_output_reserve(repo: Path):
    client, session = client_with(context_length=16384, chat=[reply("Notes: ERD-4 requires bcrypt."), reply(_erd().model_dump_json())])
    budget = client.budget("gemma4:12b")
    assert budget.output_tokens == 4096 and budget.prompt_tokens == 16384 - 4096 - 1024
    run_structured_agent(agent="erd", client=client, settings=_settings("erd"), system="S", user_content="doc",
                         output_model=EngineeringRequirements, emit=lambda e: None)
    # notes call: capped by the thinking budget; answer call: the scaled output reserve
    assert [p["options"]["num_predict"] for p in session.chat_payloads] == [3072, 4096]


def test_document_render_respects_budget():
    doc = load_text_document("erd", "\n".join(f"# S{i}\n" + "word " * 400 for i in range(20)))
    text = doc.render(max_chars=5000)
    assert len(text) < 5600 and "context budget reached" in text and "ERD-1" in text


# ── full pipeline on the Ollama path ────────────────────────────────────────

class ScriptedOllama(OllamaClient):
    """Real OllamaClient (show/budget/think/tools policy) with per-agent scripted chat replies."""

    def __init__(self, script: dict[str, list[dict]], **kw):
        super().__init__(host="http://127.0.0.1:11434", session=FakeSession(**kw))
        self.script, self.payloads = script, {}

    def chat(self, *, agent, payload):
        self.payloads.setdefault(agent, []).append(payload)
        return self.script[agent].pop(0)


def test_pipeline_end_to_end_on_ollama(repo: Path, tmp_path: Path, monkeypatch):
    monkeypatch.setattr("reviewer.ingest.repo.ALLOW_LOCAL_REPOS", True)

    def offline(root, owned=False):
        hits, info = scanners_mod.run_builtin_secrets(root)
        for i, h in enumerate(hits, 1):
            h.id = f"S{i}"
        return hits, [info], []
    monkeypatch.setattr("reviewer.pipeline.run_all_scanners", offline)

    empty_scan = CodeScanResult(summary="nothing confirmed", findings=[], scanner_dispositions=[], coverage_notes=["evidence pack only"])
    client = ScriptedOllama({
        "erd": [reply("Notes: ERD-4 bcrypt."), reply(_erd().model_dump_json())],
        "architecture": [reply(_arch().model_dump_json())],
        "code_scan": [reply(empty_scan.model_dump_json())],
        "design_review": [reply(DesignReview(summary="ok", threats=[], findings=[], requirement_coverage=[], open_questions=[]).model_dump_json())],
        "lead_review": [reply("Notes: one untriaged secret."), reply(LeadReview(executive_summary="One untriaged secret.", overall_risk="low", risk_rationale="…", decisions=[], rejected=[],
                                         root_causes=[], roadmap=[], positive_observations=[], limitations=[]).model_dump_json())],
    })
    events: list[dict] = []
    erd = load_document("erd", "erd.md", (FIXTURES / "docs" / "erd.md").read_bytes())
    report = run_review(ReviewInputs(repo_path=str(repo), erd=erd), client=client, workspace=tmp_path / "ws", emit=events.append)

    assert any(e["type"] == "llm" and e["data"]["model_available"] for e in events)
    assert {a.agent: a.status for a in report.provenance.agents if a.agent not in ("prd", "asvs", "hypothesis")} == {
        "erd": "done", "architecture": "done", "code_scan": "done", "design_review": "done", "lead_review": "done"}
    assert {a.provider for a in report.provenance.agents if a.status == "done"} == {"ollama"}
    assert any("Local model with a 65,536-token window" in l for l in report.limitations)
    # Code-built evidence pack reached the code reviewer, line-numbered and redacted.
    code_prompt = client.payloads["code_scan"][0]["messages"][1]["content"]
    assert '<file path="app.py"' in code_prompt and "scanner hit S1" in code_prompt and "AKIAIOSFODNN7EXAMPLE" not in code_prompt
    # Untriaged AWS key still reaches the report even though the model reported nothing. It is
    # low-confidence (unconfirmed), so by design it does not raise the overall-risk floor.
    assert [f.merged_from for f in report.findings] == [["U1"]] and report.findings[0].severity == "high"


def test_pipeline_fails_fast_when_model_missing(repo: Path, tmp_path: Path, monkeypatch):
    monkeypatch.setattr("reviewer.ingest.repo.ALLOW_LOCAL_REPOS", True)
    client = ScriptedOllama({}, models=())
    with pytest.raises(OllamaError, match="ollama pull gemma4:12b"):
        run_review(ReviewInputs(repo_path=str(repo)), client=client, workspace=tmp_path / "ws", emit=lambda e: None)


# ── loop watchdog ───────────────────────────────────────────────────────────

def test_looping_detector():
    from reviewer.llm.ollama import looping

    loop = "\n".join(["*   *Wait, I should check if I should include \"x\".* No."] * 40 + ["real note"] * 3)
    assert looping(loop)
    assert looping('{"results": [' + '{"requirement_id": "V1.2.3", "status": "pass"}, ' * 60)
    assert not looping("- ERD-4 requires bcrypt.\n- app.py:22 compares plaintext.\n- V6.2.1 fails.")


def test_looping_notes_are_dropped_and_looping_answer_retried_hot(repo: Path):
    loop_notes = "\n".join(["*   *Wait, I should check the snippet for IDOR.*"] * 50)
    loop_json = '{"summary": "' + "the same words again " * 300
    client, session = client_with(chat=[reply(loop_notes), reply(loop_json, done_reason="length"), reply(_erd().model_dump_json())])
    events = []
    out = run_structured_agent(agent="erd", client=client, settings=_settings("erd"), system="S", user_content="doc",
                               output_model=EngineeringRequirements, emit=events.append).output
    assert out.summary == _erd().summary
    temps = [p["options"]["temperature"] for p in session.chat_payloads]
    assert temps[1] < temps[2] and temps[2] >= 0.8, "retry after a loop runs hotter"
    assert not any(m["content"] == loop_notes for m in session.chat_payloads[1]["messages"]), "looping notes not fed to the answer"
    messages = " ".join(e.get("message", "") for e in events if e["type"] == "warning")
    assert "repeating themselves" in messages and "higher temperature" in messages


def test_ollama_repeat_limit_abort_is_retried(repo: Path):
    def abort(_payload):
        return FakeResponse(500, {"error": "prediction aborted, token repeat limit reached"})

    client, session = client_with(chat=[reply("notes"), abort, reply(_erd().model_dump_json())])
    out = run_structured_agent(agent="erd", client=client, settings=_settings("erd"), system="S", user_content="doc",
                               output_model=EngineeringRequirements, emit=lambda e: None).output
    assert out.summary == _erd().summary and session.chat_payloads[2]["options"]["temperature"] >= 0.8
