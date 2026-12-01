"""⑥ Lead security reviewer — correlates validated findings into the final judgment."""

from ..config import agent_settings, load_prompt
from ..llm import AgentResult, Emit, budget_for, run_structured_agent
from ..schemas import SEVERITY_ORDER, ArchitectureModel, DesignReview, LeadReview, ReviewFinding
from ._base import ReviewContext, as_json, block

NAME = "lead_review"


def run(
    ctx: ReviewContext,
    client,
    emit: Emit,
    findings: list[ReviewFinding],
    design: DesignReview | None,
    architecture: ArchitectureModel | None,
    limitations: list[str],
    overrides: dict | None = None,
    related: str = "",
) -> AgentResult:
    settings = agent_settings(NAME, overrides)
    budget = budget_for(client, settings.model)
    # Small windows: send the most severe findings; finalize carries the rest forward unmerged.
    ranked = sorted(findings, key=lambda f: (-SEVERITY_ORDER.get(f.severity, 0), f.id))
    shown = ranked[: budget.lead_findings]
    parts = [
        "Produce the final security review decision for these validated findings.",
        block("validated_findings", as_json([f.model_dump() for f in shown], budget.upstream_json_chars * 2)),
    ]
    if related:
        parts.append(block("related_findings", "Code compared the evidence of these findings:\n" + related))
    if len(shown) < len(findings):
        parts.append(f"({len(findings) - len(shown)} lower-severity findings were omitted for space; they will be listed unmerged. "
                     "Only decide on or reject the IDs shown above.)")
    if design is not None:
        parts.append(block("threat_model", as_json([t.model_dump() for t in design.threats], budget.upstream_json_chars // 2)))
        parts.append(block("requirement_coverage", as_json([c.model_dump() for c in design.requirement_coverage], budget.upstream_json_chars // 2)))
    if architecture is not None:
        parts.append(block("architecture_summary", as_json({
            "summary": architecture.summary,
            "components": [c.model_dump() for c in architecture.components],
            "authentication": architecture.authentication_mechanism,
            "authorization": architecture.authorization_mechanism,
            "secrets_management": architecture.secrets_management,
        }, budget.upstream_json_chars // 2)))
    parts.append(block("known_limitations", "\n".join(f"- {l}" for l in limitations) or "(none)"))
    return run_structured_agent(
        agent=NAME,
        client=client,
        settings=settings,
        system=load_prompt("lead_review"),
        user_content="\n\n".join(parts),
        output_model=LeadReview,
        emit=emit,
    )
