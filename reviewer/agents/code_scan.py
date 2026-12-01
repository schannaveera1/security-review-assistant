"""④ Code security reviewer — triages scanner hits and hunts for what scanners miss."""

from ..config import agent_settings, load_prompt
from ..llm import AgentResult, Emit, budget_for, run_structured_agent
from ..schemas import ArchitectureModel, CodeScanResult
from ..tools.repo_tools import RepoToolBox
from ._base import ReviewContext, as_json, block, scanner_summary
from ._evidence import build_evidence_pack

NAME = "code_scan"


def run(
    ctx: ReviewContext,
    client,
    emit: Emit,
    architecture: ArchitectureModel | None,
    overrides: dict | None = None,
) -> AgentResult:
    settings = agent_settings(NAME, overrides)
    budget = budget_for(client, settings.model)
    parts = [f"Review the code of {ctx.repo_url or '(local)'} at commit {ctx.commit_sha or 'unknown'} for exploitable vulnerabilities."]
    if architecture is not None:
        parts.append(block("architecture", as_json(architecture, budget.upstream_json_chars)))
    else:
        parts.append("The architecture analysis is unavailable; use the inventory to find entry points yourself.")
    parts.append(block("repository_inventory", ctx.inventory.to_prompt(include_tree=architecture is None, budget=budget)))
    parts.append(block("scanner_results", scanner_summary(ctx, limit=budget.scanner_hits, include_dependencies=False)))
    pack = build_evidence_pack(ctx, "code", budget.evidence_pack_chars, architecture)
    if pack:
        parts.append(block("code_excerpts", pack))
    return run_structured_agent(
        agent=NAME,
        client=client,
        settings=settings,
        system=load_prompt("code_scan"),
        user_content="\n\n".join(parts),
        output_model=CodeScanResult,
        emit=emit,
        tools=RepoToolBox(ctx.repo_root, scanner_hits=ctx.scanner_hits, include_scanner_tool=True, budget=budget),
    )
