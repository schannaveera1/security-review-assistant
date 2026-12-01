"""⑦ ASVS verifier — checks the code against OWASP ASVS requirements, one batch at a time.

Batches are chapter-aligned (small chapters share one, see ``asvs.batches``).
A failed batch is retried once as two halves — a small model that loops on ten
requirements often answers five cleanly — before its requirements are marked
"not assessed".
"""

from __future__ import annotations

from dataclasses import replace

from ..asvs import AsvsRequirement, AsvsSelection, batches, chapter_hints
from ..config import ASVS_BATCH_SIZE, agent_settings, load_prompt
from ..knowledge import docs_for, load_doc_index
from ..llm import AgentResult, AgentUsage, Emit, budget_for, run_structured_agent
from ..schemas import ArchitectureModel, AsvsBatchResult
from ..tools.repo_tools import RepoToolBox
from ._base import ReviewContext, as_json, block
from ._evidence import build_evidence_pack

NAME = "asvs"


def run(
    ctx: ReviewContext,
    client,
    emit: Emit,
    architecture: ArchitectureModel | None,
    selection: AsvsSelection,
    overrides: dict | None = None,
) -> AgentResult:
    """Returns ``AgentResult(output=[(batch_requirements, AsvsBatchResult | str error), ...])``."""
    settings = agent_settings(NAME, overrides)
    budget = budget_for(client, settings.model)
    system = load_prompt("asvs_check")
    plan = batches(selection.selected, ASVS_BATCH_SIZE)
    usage = AgentUsage()
    outputs: list[tuple[list[AsvsRequirement], AsvsBatchResult | str]] = []
    arch_json = as_json({
        "summary": architecture.summary,
        "components": [c.model_dump() for c in architecture.components],
        "entry_points": [e.model_dump() for e in architecture.entry_points],
        "authentication": architecture.authentication_mechanism,
        "authorization": architecture.authorization_mechanism,
        "secrets_management": architecture.secrets_management,
    }, budget.upstream_json_chars) if architecture is not None else "not available"

    doc_index = load_doc_index(ctx.erd, ctx.prd)

    def check(batch: list[AsvsRequirement]) -> AsvsBatchResult:
        chapters = list(dict.fromkeys(f"{r.chapter_id} {r.chapter}".strip() for r in batch))
        labels: set[str] | None = set()
        for name in dict.fromkeys(r.chapter for r in batch):
            hint, _category = chapter_hints(name)
            labels = None if (hint is None or labels is None) else labels | hint
        pack = build_evidence_pack(ctx, "asvs", budget.evidence_pack_chars // 2, architecture, labels=labels)
        reqs = "\n".join(f"- {r.id} (L{r.level}): {r.text}" for r in batch)
        parts = [
            f"Verify these ASVS requirements — chapter(s) {', '.join(chapters)}; "
            f"section(s): {', '.join(sorted({r.section for r in batch if r.section}))}.",
            block("requirements", reqs),
            block("architecture", arch_json),
        ]
        if pack:
            parts.append(block("code_excerpts", pack))
        docs = docs_for(doc_index, " ".join(chapters), reqs, [], k=2) if not doc_index.empty else []
        if docs:
            parts.append(block("design_docs", "\n\n".join(f"[{c.id}] {c.title}\n{c.text}" for c in docs)[: budget.doc_chars // 4 or 4000]))
        # A result is a few hundred tokens; a cap sized to the batch makes a repetition loop fail
        # in seconds instead of running to the global limit.
        capped = replace(settings, max_tokens=min(settings.max_tokens, 1000 + 450 * len(batch)))
        result = run_structured_agent(
            agent=NAME, client=client, settings=capped, system=system,
            user_content="\n\n".join(parts), output_model=AsvsBatchResult, emit=emit,
            tools=RepoToolBox(ctx.repo_root, budget=budget),
        )
        for field in ("turns", "tool_calls", "input_tokens", "output_tokens", "cache_read_tokens"):
            setattr(usage, field, getattr(usage, field) + getattr(result.usage, field))
        return result.output

    for n, batch in enumerate(plan, start=1):
        chapters = ", ".join(dict.fromkeys(f"{r.chapter_id} {r.chapter}".strip() for r in batch))
        emit({"type": "progress", "agent": NAME, "message": f"batch {n}/{len(plan)}: {chapters} ({len(batch)} requirements)"})
        try:
            outputs.append((batch, check(batch)))
            continue
        except Exception as exc:  # one bad batch must not lose the others
            if len(batch) < 2:
                outputs.append((batch, f"{type(exc).__name__}: {exc}"))
                emit({"type": "warning", "agent": NAME, "message": f"batch {n} ({chapters}) failed: {exc}"})
                continue
            emit({"type": "warning", "agent": NAME, "message": f"batch {n} ({chapters}) failed: {exc}; retrying as two smaller batches"})
        half = (len(batch) + 1) // 2
        for part in (batch[:half], batch[half:]):
            ids = f"{part[0].id}…{part[-1].id}"
            try:
                outputs.append((part, check(part)))
            except Exception as exc:
                outputs.append((part, f"{type(exc).__name__}: {exc}"))
                emit({"type": "warning", "agent": NAME, "message": f"batch {n} part {ids} failed: {exc}"})
    if plan and all(isinstance(o, str) for _, o in outputs):
        raise RuntimeError(f"all {len(plan)} ASVS batches failed; first error: {outputs[0][1]}")
    return AgentResult(output=outputs, usage=usage)
