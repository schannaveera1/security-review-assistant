"""⑤ Security design reviewer — intended vs actual design, STRIDE, requirement coverage."""

from ..config import agent_settings, load_prompt
from ..llm import AgentResult, Emit, budget_for, run_structured_agent
from ..schemas import ArchitectureModel, DesignReview, EngineeringRequirements, ProductRequirements
from ..tools.repo_tools import RepoToolBox
from ._base import ReviewContext, as_json, block
from ._evidence import build_evidence_pack

NAME = "design_review"


def run(
    ctx: ReviewContext,
    client,
    emit: Emit,
    erd: EngineeringRequirements | None,
    prd: ProductRequirements | None,
    architecture: ArchitectureModel | None,
    overrides: dict | None = None,
) -> AgentResult:
    settings = agent_settings(NAME, overrides)
    budget = budget_for(client, settings.model)
    parts = ["Perform the security design review."]
    for label, model, doc in (("erd_analysis", erd, ctx.erd), ("prd_analysis", prd, ctx.prd)):
        if model is not None and doc is not None:
            parts.append(block(label, as_json(model, budget.upstream_json_chars)))
            parts.append(block(f"{label}_section_index", as_json(doc.index(), budget.upstream_json_chars // 4)))
        else:
            parts.append(f"<{label}>not available — the document was not provided or its analysis failed</{label}>")
    if architecture is not None:
        parts.append(block("architecture", as_json(architecture, budget.upstream_json_chars)))
    else:
        parts.append("<architecture>not available — use the tools and inventory directly</architecture>")
        parts.append(block("repository_inventory", ctx.inventory.to_prompt(budget=budget)))
    pack = build_evidence_pack(ctx, "design", budget.evidence_pack_chars // 2, architecture)
    if pack:
        parts.append(block("code_excerpts", pack))
    return run_structured_agent(
        agent=NAME,
        client=client,
        settings=settings,
        system=load_prompt("design_review"),
        user_content="\n\n".join(parts),
        output_model=DesignReview,
        emit=emit,
        tools=RepoToolBox(ctx.repo_root, budget=budget),
    )
