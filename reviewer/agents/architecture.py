"""③ Architecture analyst — actual architecture reconstructed from the repository."""

from ..config import agent_settings, load_prompt
from ..llm import AgentResult, Emit, budget_for, run_structured_agent
from ..schemas import ArchitectureModel
from ..tools.repo_tools import RepoToolBox
from ._base import ReviewContext, block
from ._evidence import build_evidence_pack

NAME = "architecture"


def run(ctx: ReviewContext, client, emit: Emit, overrides: dict | None = None) -> AgentResult:
    settings = agent_settings(NAME, overrides)
    budget = budget_for(client, settings.model)
    parts = [
        f"Reconstruct the architecture of the repository {ctx.repo_url or '(local)'} at commit {ctx.commit_sha or 'unknown'}.",
        block("repository_inventory", ctx.inventory.to_prompt(budget=budget)),
    ]
    pack = build_evidence_pack(ctx, "architecture", budget.evidence_pack_chars)
    if pack:
        parts.append(block("code_excerpts", pack))
    return run_structured_agent(
        agent=NAME,
        client=client,
        settings=settings,
        system=load_prompt("architecture"),
        user_content="\n\n".join(parts),
        output_model=ArchitectureModel,
        emit=emit,
        tools=RepoToolBox(ctx.repo_root, budget=budget),
    )
