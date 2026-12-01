"""LLM layer: one agent-loop entry point, two providers.

``run_structured_agent`` dispatches on the client's ``provider``:

* ``ollama``    — local models (default gemma4:12b); see ``ollama.py``
* ``anthropic`` — Claude API; see ``anthropic_loop.py``

Select with ``REVIEW_PROVIDER``; ``make_client()`` builds the configured one.
"""

from __future__ import annotations

from typing import Any

from pydantic import BaseModel

from ..budget import GENEROUS, ContextBudget
from ..config import PROVIDER, AgentSettings
from ._common import AgentOutputError, AgentRefused, AgentResult, AgentUsage, Emit, ToolBox
from .anthropic_loop import ClaudeClient, LLMClient, run_anthropic_agent
from .ollama import OllamaClient, OllamaError, run_ollama_agent

__all__ = [
    "AgentOutputError", "AgentRefused", "AgentResult", "AgentUsage", "ClaudeClient", "Emit", "LLMClient",
    "OllamaClient", "OllamaError", "ToolBox", "budget_for", "make_client", "run_structured_agent",
]


def make_client(provider: str | None = None):
    provider = (provider or PROVIDER).lower()
    if provider == "ollama":
        return OllamaClient()
    if provider == "anthropic":
        return ClaudeClient()
    raise ValueError(f"unknown provider {provider!r}")


def budget_for(client: Any, model: str) -> ContextBudget:
    budget = getattr(client, "budget", None)
    return budget(model) if callable(budget) else GENEROUS


def run_structured_agent(
    *,
    agent: str,
    client: Any,
    settings: AgentSettings,
    system: str,
    user_content: str,
    output_model: type[BaseModel],
    emit: Emit,
    tools: ToolBox | None = None,
) -> AgentResult:
    kwargs = dict(agent=agent, client=client, settings=settings, system=system, user_content=user_content,
                  output_model=output_model, emit=emit, tools=tools)
    if getattr(client, "provider", "anthropic") == "ollama":
        return run_ollama_agent(**kwargs)
    return run_anthropic_agent(**kwargs)
