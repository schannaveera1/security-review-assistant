"""① ERD analyst — intended technical design from the Engineering Requirements Doc."""

from ..config import agent_settings, load_prompt
from ..llm import AgentResult, Emit, budget_for, run_structured_agent
from ..schemas import EngineeringRequirements
from ._base import ReviewContext

NAME = "erd"


def run(ctx: ReviewContext, client, emit: Emit, overrides: dict | None = None) -> AgentResult:
    assert ctx.erd is not None
    settings = agent_settings(NAME, overrides)
    budget = budget_for(client, settings.model)
    return run_structured_agent(
        agent=NAME,
        client=client,
        settings=settings,
        system=load_prompt("erd"),
        user_content="Analyze this Engineering Requirements Document.\n\n" + ctx.erd.render(max_chars=budget.doc_chars),
        output_model=EngineeringRequirements,
        emit=emit,
    )
