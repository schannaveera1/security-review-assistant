"""② PRD analyst — roles, features, sensitive data, abuse cases from the PRD."""

from ..config import agent_settings, load_prompt
from ..llm import AgentResult, Emit, budget_for, run_structured_agent
from ..schemas import ProductRequirements
from ._base import ReviewContext

NAME = "prd"


def run(ctx: ReviewContext, client, emit: Emit, overrides: dict | None = None) -> AgentResult:
    assert ctx.prd is not None
    settings = agent_settings(NAME, overrides)
    budget = budget_for(client, settings.model)
    return run_structured_agent(
        agent=NAME,
        client=client,
        settings=settings,
        system=load_prompt("prd"),
        user_content="Analyze this Product Requirements Document.\n\n" + ctx.prd.render(max_chars=budget.doc_chars),
        output_model=ProductRequirements,
        emit=emit,
    )
