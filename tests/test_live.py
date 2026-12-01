"""Live smoke tests against the configured provider — skipped by default.

    uv run pytest -m llm                          # local Ollama (gemma4:12b by default)
    REVIEW_PROVIDER=anthropic uv run pytest -m llm # Claude API

They verify what the fakes can't: that the real backend accepts our schemas,
tool definitions, and options, and returns output that validates.
"""

from __future__ import annotations

from pathlib import Path

import pytest

from reviewer.agents import ReviewContext, architecture, erd
from reviewer.ingest.documents import load_document
from reviewer.ingest.inventory import build_inventory
from reviewer.llm import make_client

FIXTURES = Path(__file__).parent / "fixtures"
pytestmark = pytest.mark.llm


@pytest.fixture(scope="module")
def client():
    return make_client()


@pytest.fixture(scope="module")
def ctx():
    root = FIXTURES / "vuln_app"
    return ReviewContext(
        repo_root=root, repo_url=None, commit_sha=None, inventory=build_inventory(root),
        erd=load_document("erd", "erd.md", (FIXTURES / "docs" / "erd.md").read_bytes()),
    )


def test_live_erd_agent(client, ctx):
    result = erd.run(ctx, client, emit=print, overrides={"effort": "low"})
    reqs = result.output.security_requirements
    assert reqs, "expected at least one security requirement from the ERD"
    valid = ctx.erd.section_ids()
    cited = [src for r in reqs for src in r.sources]
    assert cited and sum(src in valid for src in cited) / len(cited) >= 0.8, f"too many invalid section IDs: {cited}"


def test_live_architecture_agent(client, ctx):
    events: list[dict] = []
    result = architecture.run(ctx, client, emit=events.append)
    used_tools = any(e["type"] == "tool_call" for e in events)
    no_tool_support = any("tool-calling support" in e.get("message", "") or "rejected tool calls" in e.get("message", "") for e in events)
    assert used_tools or no_tool_support or result.output.entry_points
    routes = " ".join((ep.route or "") for ep in result.output.entry_points)
    assert "admin" in routes or "invoice" in routes, f"expected the fixture's routes, got {routes!r}"
